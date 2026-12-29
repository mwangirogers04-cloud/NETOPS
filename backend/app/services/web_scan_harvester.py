"""
NETOPS On-Demand Network Web Activity Harvester
-----------------------------------------------
Actively harvests live browsed websites across the local host and LAN gateway
when a user clicks "Scan Network" in the Network-Wide Web Activity Monitor:
1. Active Linux sockets (`ss -tn state established`) & netfilter conntrack table
   (`/proc/net/nf_conntrack`) for ports 80/443/8443 -> resolves destination IPs
   to domain names via reverse DNS (with short timeout & concurrency).
2. Local ARP / neighbor table (`ip neigh`) to discover active LAN devices even
   when no external router API driver is configured.
3. Aggregates all discovered sites (from live sockets, DNS/SNI sniffer, and
   agent-reported logs) into a clean per-site summary with connected devices
   and current block status.
"""

from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import ipaddress
import logging
import os
import platform
import re
import socket
import subprocess
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ..models.device import Device
from ..models.web_activity import WebActivityLog
from .web_categorizer import (
    categorize_domain,
    clean_domain,
    extract_root_domain,
    is_noise_domain,
)

logger = logging.getLogger("netops.web_scan_harvester")

_WEB_PORTS = {80, 443, 8080, 8443}
_PTR_CACHE: dict[str, str | None] = {}

# Ignore generic ISP / cloud reverse-DNS hostnames that aren't meaningful browsed sites
_GENERIC_PTR_PATTERNS = (
    ".bc.googleusercontent.com",
    ".compute.amazonaws.com",
    ".compute-1.amazonaws.com",
    ".ec2.internal",
    ".cloudapp.azure.com",
    ".static.",
    ".dynamic.",
    ".in-addr.arpa",
    ".ip6.arpa",
    ".localdomain",
)

# Map recognizable infrastructure PTR suffixes back to their human-facing service domain
_KNOWN_PTR_SERVICE_MAP = (
    ("1e100.net", "google.com"),
    ("googlevideo.com", "youtube.com"),
    ("youtube.com", "youtube.com"),
    ("fbcdn.net", "facebook.com"),
    ("facebook.com", "facebook.com"),
    ("instagram.com", "instagram.com"),
    ("whatsapp.net", "whatsapp.com"),
    ("tiktokcdn.com", "tiktok.com"),
    ("tiktokv.com", "tiktok.com"),
    ("bytedance.com", "tiktok.com"),
    ("nflxvideo.net", "netflix.com"),
    ("netflix.com", "netflix.com"),
    ("twimg.com", "x.com"),
    ("twitter.com", "x.com"),
    ("github.com", "github.com"),
    ("githubusercontent.com", "github.com"),
    ("cloudfront.net", None),
    ("akamaitechnologies.com", None),
    ("fastly.net", None),
)


def _is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return not (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_unspecified
            or addr.is_reserved
        )
    except ValueError:
        return False


def _get_local_primary_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def _ptr_to_browsed_domain(ptr_host: str) -> str | None:
    """Convert a reverse-DNS PTR hostname into a clean root domain, or None if generic/noise."""
    host = clean_domain(ptr_host)
    if not host or "." not in host:
        return None

    for suffix, mapped in _KNOWN_PTR_SERVICE_MAP:
        if host == suffix or host.endswith("." + suffix):
            return mapped

    for generic in _GENERIC_PTR_PATTERNS:
        if host.endswith(generic) or generic in host:
            return None

    root = extract_root_domain(host)
    if not root or is_noise_domain(root):
        return None
    # Skip numeric-only / IP-like labels like 192-168-1-1.isp.net
    first_label = root.split(".")[0]
    if first_label.isdigit():
        return None
    return root


def _resolve_ip_to_domain(ip_str: str) -> str | None:
    if ip_str in _PTR_CACHE:
        return _PTR_CACHE[ip_str]
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(0.8)
        host, _, _ = socket.gethostbyaddr(ip_str)
        dom = _ptr_to_browsed_domain(host)
        _PTR_CACHE[ip_str] = dom
        return dom
    except Exception:
        _PTR_CACHE[ip_str] = None
        return None
    finally:
        socket.setdefaulttimeout(old_timeout)


def _parse_addr_port(token: str) -> tuple[str | None, int | None]:
    """Parse '192.168.0.10:443' or '[2001:db8::1]:443' into (ip, port)."""
    t = token.strip()
    if t.startswith("["):
        if "]:" in t:
            ip_part, port_part = t[1:].rsplit("]:", 1)
            return ip_part, int(port_part) if port_part.isdigit() else None
        return None, None
    if ":" in t:
        ip_part, port_part = t.rsplit(":", 1)
        if ip_part.startswith("::ffff:"):
            ip_part = ip_part[7:]
        return ip_part, int(port_part) if port_part.isdigit() else None
    return None, None


def harvest_local_lan_neighbors() -> list[dict[str, str]]:
    """Read active LAN devices from OS neighbor/ARP table (`ip neigh`)."""
    if platform.system().lower() != "linux" or os.environ.get("PYTEST_CURRENT_TEST"):
        return []
    devices: list[dict[str, str]] = []
    try:
        res = subprocess.run(
            ["ip", "-4", "neigh", "show"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and "lladdr" in parts:
                ip_addr = parts[0]
                state = parts[-1].upper()
                if state in ("FAILED", "INCOMPLETE"):
                    continue
                mac_addr = parts[parts.index("lladdr") + 1].upper()
                if ip_addr and mac_addr and len(mac_addr) == 17:
                    devices.append({"ip_address": ip_addr, "mac_address": mac_addr})
    except Exception as exc:
        logger.debug(f"[HARVESTER] ip neigh note: {exc}")
    return devices


def harvest_live_socket_connections(max_ips: int = 35) -> list[tuple[str, str, str]]:
    """
    Inspect live established web connections (TCP/UDP 80, 443, 8080, 8443) from:
    1. Local host sockets (`ss -tnu state established`)
    2. Gateway forwarded flows (`/proc/net/nf_conntrack`) when acting as router/gateway
    Returns list of (client_ip, domain, protocol).
    """
    if platform.system().lower() != "linux" or os.environ.get("PYTEST_CURRENT_TEST"):
        return []

    raw_pairs: set[tuple[str, str, str]] = set()  # (client_ip, remote_public_ip, proto)
    primary_ip = _get_local_primary_ip()

    # 1. Local established sockets via `ss`
    try:
        res = subprocess.run(
            ["ss", "-tnH", "state", "established"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            local_ip, _ = _parse_addr_port(parts[2])
            remote_ip, remote_port = _parse_addr_port(parts[3])
            if not remote_ip or remote_port not in _WEB_PORTS:
                continue
            if not _is_public_ip(remote_ip):
                continue
            src_ip = local_ip if (local_ip and local_ip not in ("127.0.0.1", "::1", "0.0.0.0")) else primary_ip
            proto = "HTTPS" if remote_port in (443, 8443) else "HTTP"
            raw_pairs.add((src_ip, remote_ip, proto))
    except Exception as exc:
        logger.debug(f"[HARVESTER] ss note: {exc}")

    # 2. Gateway conntrack table (captures forwarded TCP & UDP/QUIC traffic of OTHER LAN devices!)
    conntrack_lines: list[str] = []
    conntrack_path = "/proc/net/nf_conntrack"
    if os.path.exists(conntrack_path):
        try:
            with open(conntrack_path, "r", encoding="utf-8", errors="ignore") as f:
                conntrack_lines = f.readlines()
        except Exception as exc:
            logger.debug(f"[HARVESTER] conntrack file note: {exc}")
    if not conntrack_lines:
        try:
            ct_res = subprocess.run(
                ["conntrack", "-L"],
                capture_output=True,
                text=True,
                check=False,
                timeout=2,
            )
            if ct_res.returncode == 0 and ct_res.stdout:
                conntrack_lines = ct_res.stdout.splitlines()
        except Exception:
            pass

    for line in conntrack_lines:
        if "dport=443 " not in line and "dport=80 " not in line and "dport=8443 " not in line:
            continue
        src_m = re.search(r"src=([0-9.]+)", line)
        dst_m = re.search(r"dst=([0-9.]+)", line)
        dport_m = re.search(r"dport=(\d+)", line)
        if src_m and dst_m and dport_m:
            src_ip = src_m.group(1)
            dst_ip = dst_m.group(1)
            dport = int(dport_m.group(1))
            if dport in _WEB_PORTS and _is_public_ip(dst_ip) and not _is_public_ip(src_ip):
                is_udp = "udp" in line.lower()
                proto = "QUIC_SNI" if (is_udp and dport == 443) else ("HTTPS" if dport in (443, 8443) else "HTTP")
                raw_pairs.add((src_ip, dst_ip, proto))

    if not raw_pairs:
        return []

    unique_remote_ips = list({r_ip for _, r_ip, _ in raw_pairs})[:max_ips]
    ip_to_domain: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=10) as pool:
        futures = {pool.submit(_resolve_ip_to_domain, ip): ip for ip in unique_remote_ips}
        for fut in as_completed(futures, timeout=4.0):
            ip = futures[fut]
            try:
                dom = fut.result()
                if dom:
                    ip_to_domain[ip] = dom
            except Exception:
                pass

    results: list[tuple[str, str, str]] = []
    for src_ip, remote_ip, proto in raw_pairs:
        dom = ip_to_domain.get(remote_ip)
        if dom:
            results.append((src_ip, dom, proto))
    return results


def build_discovered_sites_summary(
    db: Session,
    blocked_domains: set[str],
    minutes: int = 60,
) -> list[dict[str, Any]]:
    """
    Aggregate all sites browsed by devices in the network over the last `minutes`,
    grouped by root domain, with device breakdown and current block status.
    """
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=minutes)
    logs = db.scalars(
        select(WebActivityLog)
        .where(WebActivityLog.timestamp >= cutoff)
        .order_by(desc(WebActivityLog.timestamp))
        .limit(3000)
    ).all()

    # Fallback: if no logs in the last `minutes`, show the most recent historical logs so the user always sees discovered sites
    if not logs:
        logs = db.scalars(
            select(WebActivityLog)
            .order_by(desc(WebActivityLog.timestamp))
            .limit(500)
        ).all()

    site_map: dict[str, dict[str, Any]] = {}
    device_map: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)

    for log in logs:
        root_dom = extract_root_domain(log.domain) or clean_domain(log.domain)
        if not root_dom or is_noise_domain(root_dom):
            continue

        hits = max(1, log.hit_count or 1)
        is_blocked = (
            root_dom in blocked_domains
            or any(root_dom.endswith("." + b) for b in blocked_domains)
            or log.action == "blocked"
        )

        if root_dom not in site_map:
            site_map[root_dom] = {
                "domain": root_dom,
                "category": log.category or categorize_domain(root_dom),
                "is_blocked": is_blocked,
                "is_violation": bool(log.is_violation or is_blocked),
                "hit_count": hits,
                "protocols": {log.protocol or "DNS"},
                "last_seen": log.timestamp.isoformat() if log.timestamp else None,
            }
        else:
            entry = site_map[root_dom]
            entry["hit_count"] += hits
            if entry["category"] == "general" and log.category and log.category != "general":
                entry["category"] = log.category
            if is_blocked:
                entry["is_blocked"] = True
                entry["is_violation"] = True
            if log.protocol:
                entry["protocols"].add(log.protocol)

        if log.ip_address:
            device_map[root_dom][log.ip_address] = {
                "ip_address": log.ip_address,
                "hostname": log.hostname or log.ip_address,
                "mac_address": log.mac_address,
            }

    # Ensure every explicitly blocked domain is also visible so users can easily unblock it
    for bdom in sorted(blocked_domains):
        root_b = extract_root_domain(bdom) or bdom
        if root_b and root_b not in site_map:
            site_map[root_b] = {
                "domain": root_b,
                "category": categorize_domain(root_b),
                "is_blocked": True,
                "is_violation": True,
                "hit_count": 0,
                "protocols": {"FIREWALL"},
                "last_seen": None,
            }

    output: list[dict[str, Any]] = []
    for dom, entry in site_map.items():
        devs = list(device_map.get(dom, {}).values())
        output.append({
            "domain": entry["domain"],
            "category": entry["category"],
            "is_blocked": entry["is_blocked"],
            "is_violation": entry["is_violation"],
            "hit_count": entry["hit_count"],
            "protocols": sorted(entry["protocols"]),
            "devices": devs,
            "device_count": len(devs),
            "last_seen": entry["last_seen"],
        })

    # Sort discovered sites strictly alphabetically (A -> Z, ignoring any leading www.)
    def _alpha_key(item: dict[str, Any]) -> str:
        d = (item.get("domain") or "").strip().lower()
        return d[4:] if d.startswith("www.") else d

    output.sort(key=_alpha_key)
    return output
