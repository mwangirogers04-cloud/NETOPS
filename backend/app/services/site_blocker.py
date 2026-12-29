"""
NETOPS Real-Time Site Blocker
-----------------------------
Enforces blocked web domains at the OS and kernel firewall layers so that
clicking "Block" in Web & App Activities immediately makes unwanted sites
unreachable—even when browsers use DNS-over-HTTPS (DoH) or cached sockets.

Enforcement layers:
1. OS Hosts File Sinkhole (/etc/hosts on Linux/macOS, drivers/etc/hosts on Windows)
   managed cleanly between NETOPS marker lines.
2. Linux iptables / ip6tables dedicated chain (NETOPS_SITE_BLOCK) hooked into
   OUTPUT and FORWARD, rejecting TCP with tcp-reset and dropping UDP (QUIC/HTTP3)
   for the resolved public IPs of blocked domains.
3. OS DNS cache flush (resolvectl / systemd-resolve / ipconfig /flushdns).
"""

from __future__ import annotations

import ipaddress
import logging
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Iterable

logger = logging.getLogger("netops.site_blocker")

MARKER_START = "# >>> NETOPS-SITE-BLOCKER START"
MARKER_END = "# <<< NETOPS-SITE-BLOCKER END"
FW_MARKER_START = "# >>> NETOPS-FW-RULES START"
FW_MARKER_END = "# <<< NETOPS-FW-RULES END"
IPTABLES_CHAIN = "NETOPS_SITE_BLOCK"

# Shared multi-tenant CDN IP ranges (Cloudflare / Fastly) that host thousands of unrelated sites.
# Never block these entire IPs in iptables so unrelated websites remain reachable.
_SHARED_CDN_RANGES = (
    ipaddress.ip_network("104.16.0.0/12"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("2606:4700::/32"),
    ipaddress.ip_network("151.101.0.0/16"),
    ipaddress.ip_network("199.232.0.0/16"),
    ipaddress.ip_network("2a04:4e40::/32"),
)


def _is_shared_cdn_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _SHARED_CDN_RANGES if addr.version == net.version)
    except ValueError:
        return False

_LOCK = threading.Lock()
_LAST_APPLIED_STATE: tuple[frozenset[str], tuple[tuple[str, tuple[str, ...]], ...]] | None = None

_PROTECTED_DOMAINS = {
    "localhost",
    "localhost.localdomain",
    "netops.co.ke",
    "api.netops.co.ke",
    "www.netops.co.ke",
    "github.com",
}

_PROTECTED_IPS = {
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
}

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def normalize_block_domain(raw: str) -> str:
    """Clean a raw domain/URL into a safe lowercase hostname, or return ''."""
    if not raw:
        return ""
    d = str(raw).strip().lower()
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0]
    d = d.strip(".")
    if not d or "." not in d or len(d) > 253:
        return ""
    if not _DOMAIN_RE.match(d):
        return ""
    if d in _PROTECTED_DOMAINS or d.endswith(".netops.co.ke"):
        return ""
    return d


_COMMON_SUBDOMAIN_PREFIXES = (
    "www",
    "m",
    "mobile",
    "ke",
    "www.ke",
    "app",
    "api",
    "live",
    "web",
    "play",
    "d",
    "s",
    "static",
    "cdn",
    "global",
    "local-global",
)


def expand_blocked_domains(domains: Iterable[str], include_common_subdomains: bool = True) -> list[str]:
    """
    Expand a list of domains to include apex, www., and common regional/web subdomains
    (e.g. 'sportpesa.com' -> 'sportpesa.com', 'www.sportpesa.com', 'ke.sportpesa.com',
    'www.ke.sportpesa.com', 'm.sportpesa.com', etc.) because OS hosts files do not
    support wildcard entries.
    """
    expanded: set[str] = set()
    for raw in domains or []:
        d = normalize_block_domain(raw)
        if not d:
            continue
        expanded.add(d)
        apex = d[4:] if (d.startswith("www.") and len(d) > 4 and normalize_block_domain(d[4:])) else d
        expanded.add(apex)

        if include_common_subdomains and apex.count(".") <= 2:
            for prefix in _COMMON_SUBDOMAIN_PREFIXES:
                variant = f"{prefix}.{apex}"
                if len(variant) <= 253:
                    expanded.add(variant)
        else:
            www_variant = f"www.{apex}"
            if len(www_variant) <= 253:
                expanded.add(www_variant)
    return sorted(expanded)


def get_hosts_file_path() -> Path:
    if platform.system().lower() == "windows":
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        return Path(sys_root) / "System32" / "drivers" / "etc" / "hosts"
    return Path("/etc/hosts")


def build_hosts_content(existing_text: str, domains: Iterable[str]) -> str:
    """Return updated hosts file text with our managed NETOPS block replaced cleanly."""
    lines = existing_text.splitlines()
    out: list[str] = []
    inside_block = False
    for line in lines:
        stripped = line.strip()
        if stripped in (MARKER_START, FW_MARKER_START):
            inside_block = True
            continue
        if stripped in (MARKER_END, FW_MARKER_END):
            inside_block = False
            continue
        if not inside_block:
            out.append(line)

    # Strip trailing blank lines before appending managed block
    while out and out[-1].strip() == "":
        out.pop()

    expanded = expand_blocked_domains(domains)
    if expanded:
        out.append("")
        out.append(MARKER_START)
        # Signal Firefox to gracefully disable DNS-over-HTTPS bypass while blocks are active
        out.append("0.0.0.0 use-application-dns.net")
        out.append(":: use-application-dns.net")
        for dom in expanded:
            out.append(f"0.0.0.0 {dom}")
            out.append(f":: {dom}")
        out.append(MARKER_END)

    return "\n".join(out) + "\n"


def sync_hosts_file(domains: Iterable[str], hosts_path: Path | None = None) -> tuple[bool, str]:
    """Write the NETOPS blocklist into the OS hosts file."""
    path = hosts_path or get_hosts_file_path()
    try:
        existing = path.read_text(encoding="utf-8", errors="ignore") if path.exists() else ""
        updated = build_hosts_content(existing, domains)
        if updated == existing:
            return True, "unchanged"
        path.write_text(updated, encoding="utf-8")
        return True, f"updated ({len(expand_blocked_domains(domains))} hostnames)"
    except PermissionError:
        if platform.system().lower() != "windows" and shutil.which("sudo"):
            try:
                res = subprocess.run(
                    ["sudo", "-n", "/usr/bin/tee", str(path)],
                    input=updated,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
                if res.returncode == 0:
                    return True, f"updated via sudo ({len(expand_blocked_domains(domains))} hostnames)"
            except Exception:
                pass
        return False, f"permission denied writing {path}"
    except Exception as exc:
        return False, f"hosts update error: {exc}"


def _dns_query_upstream(domain: str, qtype: int = 1, dns_server: str = "1.1.1.1", timeout: float = 1.5) -> list[str]:
    """
    Minimal pure-Python UDP DNS query (A=1, AAAA=28) sent directly to an upstream
    resolver so /etc/hosts sinkholing never hides the real public IPs needed for iptables.
    """
    try:
        txid = os.urandom(2)
        header = txid + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0)
        qname = b"".join(
            bytes([len(label)]) + label.encode("ascii")
            for label in domain.strip(".").split(".")
            if label
        ) + b"\x00"
        question = qname + struct.pack(">HH", qtype, 1)
        packet = header + question

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (dns_server, 53))
            resp, _ = sock.recvfrom(2048)

        if len(resp) < 12 or resp[:2] != txid:
            return []

        qdcount, ancount = struct.unpack(">HH", resp[4:8])
        offset = 12

        def _skip_name(buf: bytes, pos: int) -> int:
            while pos < len(buf):
                length = buf[pos]
                if length == 0:
                    return pos + 1
                if (length & 0xC0) == 0xC0:
                    return pos + 2
                pos += 1 + length
            return pos

        for _ in range(qdcount):
            offset = _skip_name(resp, offset) + 4

        ips: list[str] = []
        for _ in range(ancount):
            if offset >= len(resp):
                break
            offset = _skip_name(resp, offset)
            if offset + 10 > len(resp):
                break
            rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", resp[offset : offset + 10])
            offset += 10
            rdata = resp[offset : offset + rdlength]
            offset += rdlength
            if rtype == 1 and rdlength == 4:
                ips.append(socket.inet_ntop(socket.AF_INET, rdata))
            elif rtype == 28 and rdlength == 16:
                ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
        return ips
    except Exception:
        return []


_NAT64_WELL_KNOWN_NET = ipaddress.ip_network("64:ff9b::/96")


def _is_safe_public_block_ip(ip_str: str) -> bool:
    """Ensure we NEVER block loopback, private LAN, link-local, or public DNS resolvers."""
    if not ip_str or ip_str in _PROTECTED_IPS:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        # Allow RFC 6052 NAT64 synthesized IPv6 addresses (used by mobile ISPs like Safaricom)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _NAT64_WELL_KNOWN_NET:
            return True
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
            or ip_obj.is_reserved
        ):
            return False
        return True
    except ValueError:
        return False


def resolve_public_ips_for_domains(domains: Iterable[str]) -> tuple[list[str], list[str]]:
    """Resolve public IPv4 and IPv6 addresses for blocked domains in parallel via upstream DNS (and NAT64 synthesis)."""
    v4_set: set[str] = set()
    v6_set: set[str] = set()

    # Keep DNS lookups fast: query apex + high-value web prefixes in parallel
    targets: set[str] = set()
    for raw in domains or []:
        d = normalize_block_domain(raw)
        if not d:
            continue
        targets.add(d)
        apex = d[4:] if (d.startswith("www.") and len(d) > 4 and normalize_block_domain(d[4:])) else d
        targets.add(apex)
        if apex.count(".") <= 2:
            for pfx in ("www", "ke", "www.ke", "m"):
                targets.add(f"{pfx}.{apex}")

    if not targets:
        return [], []

    def _lookup(dom: str) -> tuple[list[str], list[str]]:
        v4 = _dns_query_upstream(dom, qtype=1, dns_server="1.1.1.1", timeout=0.8)
        if not v4:
            v4 = _dns_query_upstream(dom, qtype=1, dns_server="8.8.8.8", timeout=0.8)
        v6 = _dns_query_upstream(dom, qtype=28, dns_server="1.1.1.1", timeout=0.8)
        return v4, v6

    with ThreadPoolExecutor(max_workers=min(16, len(targets))) as pool:
        for v4_list, v6_list in pool.map(_lookup, sorted(targets)):
            for ip in v4_list:
                if _is_safe_public_block_ip(ip) and not _is_shared_cdn_ip(ip):
                    v4_set.add(ip)
                    try:
                        packed = socket.inet_aton(ip)
                        nat64_ip = str(ipaddress.IPv6Address(int.from_bytes(b"\x00\x64\xff\x9b" + b"\x00" * 8 + packed, "big")))
                        v6_set.add(nat64_ip)
                    except Exception:
                        pass
            for ip in v6_list:
                if _is_safe_public_block_ip(ip) and not _is_shared_cdn_ip(ip):
                    v6_set.add(ip)

    return sorted(v4_set), sorted(v6_set)


def _run_iptables_cmd(binary: str, args: list[str]) -> subprocess.CompletedProcess | None:
    bin_path = shutil.which(binary) or f"/usr/sbin/{binary}"
    if not os.path.exists(bin_path):
        return None
    cmd = [bin_path, *args]
    if hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo"):
        cmd = ["sudo", "-n", *cmd]
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except Exception:
        return None


def _sync_iptables_chain(
    binary: str,
    ips: list[str],
    per_client_ips: dict[str, list[str]] | None = None,
) -> tuple[bool, int]:
    """Create/flush NETOPS_SITE_BLOCK chain and populate reject/drop rules for global & per-client IPs."""
    is_v6 = (binary == "ip6tables")
    # Check if binary is available and we have permission
    chk = _run_iptables_cmd(binary, ["-L", IPTABLES_CHAIN, "-n"])
    if chk is None:
        return False, 0

    if chk.returncode != 0:
        # Chain might not exist yet; try creating it
        create_res = _run_iptables_cmd(binary, ["-N", IPTABLES_CHAIN])
        if create_res is None or create_res.returncode != 0:
            # No root/sudo permission or iptables unavailable
            return False, 0

    # Ensure chain is hooked into OUTPUT and FORWARD
    for hook in ("OUTPUT", "FORWARD"):
        check_hook = _run_iptables_cmd(binary, ["-C", hook, "-j", IPTABLES_CHAIN])
        if check_hook is None or check_hook.returncode != 0:
            _run_iptables_cmd(binary, ["-I", hook, "1", "-j", IPTABLES_CHAIN])

    # Flush old rules
    _run_iptables_cmd(binary, ["-F", IPTABLES_CHAIN])

    added = 0
    for ip in ips:
        # TCP: immediate RST so browsers fail right away with "This site can't be reached"
        r1 = _run_iptables_cmd(binary, ["-A", IPTABLES_CHAIN, "-d", ip, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"])
        # UDP (QUIC / HTTP3): drop immediately
        r2 = _run_iptables_cmd(binary, ["-A", IPTABLES_CHAIN, "-d", ip, "-p", "udp", "-j", "DROP"])
        if (r1 and r1.returncode == 0) or (r2 and r2.returncode == 0):
            added += 1

    # Per-computer rules: deny ONLY traffic originating from that specific client IP to those site IPs
    for client_ip, dest_ips in (per_client_ips or {}).items():
        if not client_ip or not dest_ips:
            continue
        if (":" in client_ip) != is_v6:
            continue
        for dip in dest_ips:
            r1 = _run_iptables_cmd(
                binary,
                ["-A", IPTABLES_CHAIN, "-s", client_ip, "-d", dip, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"],
            )
            r2 = _run_iptables_cmd(
                binary,
                ["-A", IPTABLES_CHAIN, "-s", client_ip, "-d", dip, "-p", "udp", "-j", "DROP"],
            )
            if (r1 and r1.returncode == 0) or (r2 and r2.returncode == 0):
                added += 1

    return True, added


def flush_os_dns_cache() -> None:
    """Best-effort OS DNS cache flush so newly blocked/unblocked sites take effect immediately."""
    sys_name = platform.system().lower()
    if sys_name == "windows":
        try:
            subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=5, check=False)
        except Exception:
            pass
        return

    for cmd in (
        ["resolvectl", "flush-caches"],
        ["systemd-resolve", "--flush-caches"],
        ["nscd", "-i", "hosts"],
    ):
        try:
            res = subprocess.run(cmd, capture_output=True, timeout=3, check=False)
            if res.returncode == 0:
                break
        except Exception:
            continue


def is_cloud_runtime() -> bool:
    return (
        os.environ.get("CLOUD_MODE", "").strip().lower() in ("1", "true", "yes")
        or bool(os.environ.get("RENDER"))
    )


def apply_blocked_domains(
    domains: Iterable[str],
    force: bool = False,
    hosts_path: Path | None = None,
    enable_firewall: bool = True,
    per_client_domains: dict[str, list[str]] | None = None,
) -> dict:
    """
    Idempotently enforce the exact list of blocked domains on this machine:
    - Updates /etc/hosts (or Windows hosts) sinkhole block for global/local domains
    - On Linux (root or sudo -n iptables), updates iptables/ip6tables NETOPS_SITE_BLOCK chain
      to defeat browser DoH and active HTTP/2/QUIC connections, including per-client source-IP rules
    - Flushes OS DNS caches
    """
    global _LAST_APPLIED_STATE

    cleaned = sorted({d for d in (normalize_block_domain(x) for x in (domains or [])) if d})
    cleaned_set = frozenset(cleaned)

    norm_per_client: dict[str, list[str]] = {}
    for client_ip, dom_list in (per_client_domains or {}).items():
        cip = (client_ip or "").strip()
        if not cip:
            continue
        c_doms = sorted({d for d in (normalize_block_domain(x) for x in (dom_list or [])) if d})
        if c_doms:
            norm_per_client[cip] = c_doms

    state_key = (
        cleaned_set,
        tuple((k, tuple(v)) for k, v in sorted(norm_per_client.items())),
    )

    with _LOCK:
        if not force and _LAST_APPLIED_STATE is not None and state_key == _LAST_APPLIED_STATE:
            return {
                "status": "unchanged",
                "domains_count": len(cleaned),
                "hosts_ok": True,
                "firewall_ok": True,
                "blocked_ips_count": 0,
            }

        # 1. Immediately update /etc/hosts + flush OS DNS cache (< 5ms)
        hosts_ok, hosts_msg = sync_hosts_file(cleaned, hosts_path=hosts_path)
        if hosts_ok:
            flush_os_dns_cache()

        # 2. Resolve public IPs in parallel via direct upstream DNS (bypasses /etc/hosts)
        #    and enforce iptables / ip6tables NETOPS_SITE_BLOCK chain (supports root and sudo -n)
        v4_ips: list[str] = []
        v6_ips: list[str] = []
        per_client_v4: dict[str, list[str]] = {}
        per_client_v6: dict[str, list[str]] = {}
        fw_ok = False
        fw_count = 0
        if enable_firewall and platform.system().lower() == "linux":
            if cleaned:
                v4_ips, v6_ips = resolve_public_ips_for_domains(cleaned)
            for cip, c_doms in norm_per_client.items():
                cv4, cv6 = resolve_public_ips_for_domains(c_doms)
                if cv4:
                    per_client_v4[cip] = cv4
                if cv6:
                    per_client_v6[cip] = cv6
            v4_ok, v4_added = _sync_iptables_chain("iptables", v4_ips, per_client_ips=per_client_v4)
            v6_ok, v6_added = _sync_iptables_chain("ip6tables", v6_ips, per_client_ips=per_client_v6)
            fw_ok = v4_ok or v6_ok
            fw_count = v4_added + v6_added

        if hosts_ok or fw_ok:
            _LAST_APPLIED_STATE = state_key
            logger.info(
                f"[SiteBlocker] Enforced {len(cleaned)} local/global domain(s), "
                f"{len(norm_per_client)} per-device scope(s) "
                f"(hosts={hosts_msg}, firewall_ips={fw_count})"
            )

        return {
            "status": "applied" if (hosts_ok or fw_ok) else "skipped",
            "domains_count": len(cleaned),
            "domains": cleaned,
            "per_client_count": len(norm_per_client),
            "hosts_ok": hosts_ok,
            "hosts_detail": hosts_msg,
            "firewall_ok": fw_ok,
            "blocked_ips_count": fw_count,
        }
