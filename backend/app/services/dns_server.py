from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import logging
import os
import select
import socket
import subprocess
import threading
import time

import dns.message
import dns.rcode
import dns.rdatatype

from ..database import SessionLocal
from .l2_quarantine import _is_cloud_host
from .web_categorizer import (
    categorize_domain,
    clean_domain,
    evaluate_domain_policy,
    is_noise_domain,
)
from .web_traffic_sniffer import (
    _is_working_hours_now,
    get_or_create_web_policy,
    policy_to_dict,
    record_web_activity,
)

logger = logging.getLogger(__name__)

UPSTREAM_DNS_SERVERS = ["1.1.1.1", "8.8.8.8"]
LISTEN_PORT = 53  # Standard DNS port

_dns_server_running = False
_dns_sockets: list[socket.socket] = []
_bound_ips: list[str] = []
_dns_thread: threading.Thread | None = None
_query_executor: ThreadPoolExecutor | None = None
_log_executor: ThreadPoolExecutor | None = None

# Cached WebFilterPolicy to keep DNS forwarding sub-10ms without blocking on DB
_policy_cache: dict | None = None
_policy_cache_ts: float = 0.0
_policy_cache_lock = threading.Lock()

# Live DNS telemetry counters
_dns_stats_lock = threading.Lock()
_dns_stats = {
    "queries_served": 0,
    "queries_blocked": 0,
    "last_query_at": None,
}
_dns_bind_errors: list[str] = []
_dns_clients_seen: set[str] = set()

# DoH / Apple Private Relay bootstrap domains that tell browsers to use company DNS cleanly
DOH_CANARY_DOMAINS = {
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "doh.opendns.com",
    "dns.quad9.net",
    "doh.cleanbrowsing.org",
    "dns.nextdns.io",
    "mozilla.cloudflare-dns.com",
}


def invalidate_dns_policy_cache() -> None:
    """Force the DNS server to reload WebFilterPolicy on the next query."""
    global _policy_cache_ts
    with _policy_cache_lock:
        _policy_cache_ts = 0.0


def _get_cached_policy() -> dict | None:
    global _policy_cache, _policy_cache_ts
    now = time.time()
    with _policy_cache_lock:
        if _policy_cache is not None and (now - _policy_cache_ts) < 10.0:
            return _policy_cache
    try:
        with SessionLocal() as db:
            pol = policy_to_dict(get_or_create_web_policy(db))
        with _policy_cache_lock:
            _policy_cache = pol
            _policy_cache_ts = now
        return pol
    except Exception as exc:
        logger.debug(f"[DNS_SERVER] Policy cache refresh note: {exc}")
        return _policy_cache


def get_listening_ips() -> list[str]:
    """Retrieve all local IPv4 interface addresses (skipping virtual Docker/link-local)."""
    ips = {"127.0.0.1"}
    try:
        res = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                iface = parts[1]
                ip = parts[3].split("/")[0]
                if iface.startswith(("docker", "br-", "veth", "virbr")):
                    continue
                if not ip.startswith("172.") and not ip.startswith("169.254"):
                    ips.add(ip)
    except Exception:
        pass
    return sorted(ips)


def _get_recommended_lan_ip() -> str | None:
    """Return the primary non-loopback LAN IP suitable for Router DHCP Primary DNS."""
    candidates = [ip for ip in _bound_ips if ip not in ("127.0.0.1", "0.0.0.0")]
    if not candidates:
        candidates = [ip for ip in get_listening_ips() if ip not in ("127.0.0.1", "0.0.0.0")]
    if not candidates:
        return None
    # Prefer the source IP of the default route if bound
    try:
        res = subprocess.run(
            ["ip", "-4", "route", "get", "1.1.1.1"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if "src" in parts:
                src_ip = parts[parts.index("src") + 1]
                if src_ip in candidates:
                    return src_ip
    except Exception:
        pass
    return candidates[0]


def get_dns_server_status() -> dict:
    """Return live status and configuration details for the built-in NETOPS DNS resolver."""
    with _dns_stats_lock:
        stats_copy = dict(_dns_stats)
        unique_clients = len(_dns_clients_seen)
    recommended_ip = None if _is_cloud_host() else _get_recommended_lan_ip()
    return {
        "running": _dns_server_running and len(_dns_sockets) > 0,
        "cloud_mode": _is_cloud_host(),
        "port": LISTEN_PORT,
        "bound_ips": list(_bound_ips),
        "recommended_dns_ip": recommended_ip,
        "upstream_resolvers": UPSTREAM_DNS_SERVERS,
        "unique_clients_seen": unique_clients,
        "bind_errors": list(_dns_bind_errors),
        "warning": (
            "NETOPS DNS is not listening on port 53. Devices cannot use it; free port 53 "
            "(e.g. systemd-resolved) or run the backend with permission to bind it."
            if not (_dns_server_running and len(_dns_sockets) > 0) else None
        ),
        **stats_copy,
    }


def _record_dns_activity_async(client_ip: str, domain: str, action_override: str | None = None):
    """Write DNS web activity to database off the critical DNS response path."""
    try:
        with SessionLocal() as db:
            record_web_activity(
                db,
                client_ip,
                domain,
                protocol="DNS",
                action_override=action_override,
            )
    except Exception as exc:
        logger.debug(f"[DNS_SERVER] Activity record note: {exc}")


def _send_nxdomain(msg: dns.message.Message, server_sock: socket.socket, client_addr: tuple[str, int]):
    try:
        reply = dns.message.make_response(msg)
        reply.set_rcode(dns.rcode.NXDOMAIN)
        server_sock.sendto(reply.to_wire(), client_addr)
    except Exception as exc:
        logger.debug(f"[DNS_SERVER] Error sending NXDOMAIN to {client_addr}: {exc}")


def _handle_dns_query(data: bytes, client_addr: tuple[str, int], server_sock: socket.socket):
    """Process incoming DNS query, enforce company policy, record activity, and forward response."""
    client_ip = client_addr[0]
    domain = None
    msg = None
    try:
        msg = dns.message.from_wire(data)
        if msg.question:
            q = msg.question[0]
            domain = clean_domain(str(q.name))
    except Exception:
        domain = None

    with _dns_stats_lock:
        _dns_stats["queries_served"] += 1
        _dns_stats["last_query_at"] = datetime.now(timezone.utc).isoformat()
        if client_ip and client_ip not in ("127.0.0.1", "::1"):
            _dns_clients_seen.add(client_ip)

    if domain:
        # 1. Sinkhole DoH / Private-Relay canary domains so browsers respect company DNS
        if domain in DOH_CANARY_DOMAINS or domain.endswith(".use-application-dns.net"):
            if msg:
                _send_nxdomain(msg, server_sock, client_addr)
                return

        # 2. Evaluate unified FirewallRule domain/category rules (per-device + global) + company web filtering policy
        should_block = False
        if not is_noise_domain(domain):
            from .firewall_engine import evaluate_firewall_domain_rules
            fw_decision = evaluate_firewall_domain_rules(domain, client_ip=client_ip)
            if fw_decision == "allow":
                should_block = False
            elif fw_decision == "block":
                should_block = True
            else:
                policy = _get_cached_policy()
                category = categorize_domain(domain)
                in_work = _is_working_hours_now()
                is_violation, evaluated_action = evaluate_domain_policy(domain, category, policy, in_work)
                should_block = is_violation and evaluated_action == "blocked"

            # Record asynchronously so client DNS stays instant
            if _log_executor is not None:
                _log_executor.submit(
                    _record_dns_activity_async,
                    client_ip,
                    domain,
                    "blocked" if should_block else None,
                )
            else:
                _record_dns_activity_async(client_ip, domain, "blocked" if should_block else None)

        if should_block and msg is not None:
            with _dns_stats_lock:
                _dns_stats["queries_blocked"] += 1
            _send_nxdomain(msg, server_sock, client_addr)
            return

    # 3. Forward allowed query to upstream DNS resolver
    resp_data = None
    for upstream in UPSTREAM_DNS_SERVERS:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream_sock:
                upstream_sock.settimeout(2.0)
                upstream_sock.sendto(data, (upstream, 53))
                resp_data, _ = upstream_sock.recvfrom(4096)
                if resp_data:
                    break
        except Exception:
            continue

    if resp_data:
        try:
            server_sock.sendto(resp_data, client_addr)
        except Exception as exc:
            logger.debug(f"[DNS_SERVER] Reply error to {client_addr}: {exc}")


def _dns_server_worker():
    """Main UDP listener loop for NetOps DNS forwarder supporting all interface IPs."""
    global _dns_server_running, _dns_sockets, _bound_ips, _query_executor, _log_executor
    listen_ips = get_listening_ips()
    logger.info(f"[DNS_SERVER] Initializing DNS listeners on IPs: {listen_ips} port {LISTEN_PORT}...")

    _dns_sockets = []
    _bound_ips = []
    _dns_bind_errors.clear()
    for ip in listen_ips:
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((ip, LISTEN_PORT))
            _dns_sockets.append(s)
            _bound_ips.append(ip)
            logger.info(f"[DNS_SERVER] Bound successfully to {ip}:{LISTEN_PORT}")
        except Exception as exc:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
            _dns_bind_errors.append(f"{ip}:{LISTEN_PORT} - {exc}")
            logger.warning(f"[DNS_SERVER] Could not bind to {ip}:{LISTEN_PORT}: {exc}")

    if not _dns_sockets:
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", LISTEN_PORT))
            _dns_sockets.append(s)
            _bound_ips.append("0.0.0.0")
            logger.info(f"[DNS_SERVER] Fallback bound to 0.0.0.0:{LISTEN_PORT}")
        except Exception as exc:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
            _dns_bind_errors.append(f"0.0.0.0:{LISTEN_PORT} - {exc}")
            logger.error(f"[DNS_SERVER] Total bind failure: {exc}")
            _dns_server_running = False
            return

    _query_executor = ThreadPoolExecutor(max_workers=16, thread_name_prefix="netops-dns-q")
    _log_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="netops-dns-log")
    logger.info(f"[DNS_SERVER] Live on {len(_dns_sockets)} socket(s) ({_bound_ips}) - Zero-agent LAN DNS visibility & policy enforcement ready.")

    try:
        while _dns_server_running:
            try:
                readable, _, _ = select.select(_dns_sockets, [], [], 1.0)
                for sock in readable:
                    try:
                        data, client_addr = sock.recvfrom(4096)
                        if not data:
                            continue
                        _query_executor.submit(_handle_dns_query, data, client_addr, sock)
                    except Exception as sock_err:
                        logger.debug(f"[DNS_SERVER] Socket recv error: {sock_err}")
            except Exception as exc:
                if _dns_server_running:
                    logger.error(f"[DNS_SERVER] Loop error: {exc}")
                time.sleep(0.5)
    finally:
        for s in _dns_sockets:
            try:
                s.close()
            except Exception:
                pass
        _dns_sockets = []
        _bound_ips = []
        if _query_executor:
            _query_executor.shutdown(wait=False)
            _query_executor = None
        if _log_executor:
            _log_executor.shutdown(wait=False)
            _log_executor = None


def start_dns_server():
    """Start the built-in NetOps DNS forwarder service in a background thread."""
    global _dns_server_running, _dns_thread
    if os.environ.get("PYTEST_CURRENT_TEST") or _is_cloud_host():
        logger.info("[DNS_SERVER] Disabled in cloud/test environment.")
        return
    if _dns_server_running:
        return
    _dns_server_running = True
    _dns_thread = threading.Thread(
        target=_dns_server_worker,
        daemon=True,
        name="netops-dns-forwarder",
    )
    _dns_thread.start()


def stop_dns_server():
    """Stop the DNS forwarder."""
    global _dns_server_running, _dns_sockets
    _dns_server_running = False
    for s in list(_dns_sockets):
        try:
            s.close()
        except Exception:
            pass
    _dns_sockets = []
