import glob
import ipaddress
import logging
import os
import socket
import struct
import subprocess
import threading
import time

logger = logging.getLogger(__name__)

def is_valid_quarantine_ip(ip_address: str | None) -> bool:
    """Return True if an IP is a valid private IPv4 host eligible for local network quarantine."""
    if not ip_address:
        return False
    try:
        obj = ipaddress.ip_address(ip_address.strip())
        return (
            obj.version == 4
            and obj.is_private
            and not obj.is_loopback
            and not obj.is_unspecified
            and not obj.is_link_local
        )
    except Exception:
        return False

STATIC_PROTECTED_IPS = {
    "127.0.0.1",
    "0.0.0.0",
    "192.168.0.1",    # Wi-Fi Router / Gateway (Tenda)
    "192.168.0.2",    # Cisco Core Switch
    "192.168.0.10",   # Sophos Firewall
    "192.168.0.11",   # MikroTik Router
    "192.168.0.13",   # NETOPS Server eth0 static
}

STATIC_PROTECTED_MACS = {
    "50:0F:F5:98:F0:10",  # Router Gateway
    "7C:5A:1C:A4:0B:10",  # Sophos Firewall
    "2C:C8:1B:EA:E5:E2",  # MikroTik Router
    "B4:B6:86:8A:69:02",  # NETOPS Server eth0
    "D4:6D:6D:E6:A2:67",  # NETOPS Server wlan0
}

_cached_protected_ips: set[str] = set(STATIC_PROTECTED_IPS)
_cached_protected_macs: set[str] = set(STATIC_PROTECTED_MACS)
_last_protected_refresh: float = 0.0


def get_all_protected_ips() -> set[str]:
    """Dynamically discover all local host interface IPs, gateways, and infrastructure IPs."""
    global _cached_protected_ips, _cached_protected_macs, _last_protected_refresh
    now = time.time()
    if now - _last_protected_refresh < 10.0 and _cached_protected_ips:
        return _cached_protected_ips

    ips = set(STATIC_PROTECTED_IPS)
    macs = set(STATIC_PROTECTED_MACS)

    # 1. Local interface MACs from /sys/class/net/*/address
    for iface_path in glob.glob("/sys/class/net/*"):
        addr_file = os.path.join(iface_path, "address")
        if os.path.exists(addr_file):
            try:
                with open(addr_file, "r", encoding="utf-8") as f:
                    m = f.read().strip().upper()
                    if len(m) == 17 and m != "00:00:00:00:00:00":
                        macs.add(m)
            except Exception:
                pass

    # 2. Local interface IPs from `ip -4 -o addr show`
    try:
        res = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                ip = parts[3].split("/")[0]
                ips.add(ip)
    except Exception:
        pass

    # 3. Default gateway IPs from `ip -4 route show default`
    try:
        res = subprocess.run(
            ["ip", "-4", "route", "show", "default"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if "via" in parts:
                gw_ip = parts[parts.index("via") + 1]
                ips.add(gw_ip)
    except Exception:
        pass

    _cached_protected_ips = ips
    _cached_protected_macs = macs
    _last_protected_refresh = now
    return _cached_protected_ips


def get_all_protected_macs() -> set[str]:
    """Dynamically discover all local host interface MACs and infrastructure MACs."""
    get_all_protected_ips()
    return _cached_protected_macs


def is_protected(ip_address: str | None, mac_address: str | None = None) -> bool:
    """Return True if an IP or MAC belongs to local server or critical network infrastructure."""
    if not ip_address and not mac_address:
        return False
    protected_ips = get_all_protected_ips()
    protected_macs = get_all_protected_macs()
    if ip_address:
        clean_ip = ip_address.strip()
        if clean_ip in protected_ips or clean_ip.endswith(".1"):
            return True
    if mac_address:
        clean_mac = mac_address.strip().upper()
        if clean_mac in protected_macs:
            return True
    return False


PROTECTED_IPS = STATIC_PROTECTED_IPS

IPTABLES_CHAIN = "NETOPS_L2_QUARANTINE"
_iptables_initialized = False
_iptables_lock = threading.Lock()
_currently_blocked_ips: set[str] = set()
_currently_blocked_macs: set[str] = set()

# Continuous ARP poisoning registry and worker
_active_quarantine_targets: dict[str, dict] = {}
_quarantine_lock = threading.Lock()
_worker_thread: threading.Thread | None = None
_worker_running: bool = False


def _is_test_env() -> bool:
    return bool(os.environ.get("PYTEST_CURRENT_TEST"))


def _is_cloud_host() -> bool:
    if _is_test_env():
        return False
    return (
        os.environ.get("RENDER") is not None
        or os.environ.get("CLOUD_MODE") == "true"
        or os.environ.get("APP_ENV") == "production"
        or os.environ.get("DYNO") is not None
        or (
            not os.path.exists("/sys/class/net/wlan0")
            and not any(os.path.exists(f"/sys/class/net/{i}") for i in ("eth0", "lan0"))
        )
    )


def _mac_to_bytes(mac_str: str) -> bytes:
    parts = mac_str.strip().replace("-", ":").split(":")
    return bytes(int(b, 16) for b in parts)


def _ip_to_bytes(ip_str: str) -> bytes:
    return socket.inet_aton(ip_str.strip())


def _build_arp_packet(
    eth_src_mac: str,
    eth_dst_mac: str,
    arp_op: int,
    sender_mac: str,
    sender_ip: str,
    target_mac: str,
    target_ip: str,
) -> bytes:
    """Construct a raw 42-byte Ethernet + IPv4 ARP packet."""
    eth_dst = _mac_to_bytes(eth_dst_mac)
    eth_src = _mac_to_bytes(eth_src_mac)
    eth_header = struct.pack("!6s6sH", eth_dst, eth_src, 0x0806)

    sha = _mac_to_bytes(sender_mac)
    spa = _ip_to_bytes(sender_ip)
    tha = _mac_to_bytes(target_mac)
    tpa = _ip_to_bytes(target_ip)

    arp_payload = struct.pack(
        "!HHBBH6s4s6s4s",
        1,       # Hardware type: Ethernet (1)
        0x0800,  # Protocol type: IPv4 (0x0800)
        6,       # Hardware address length
        4,       # Protocol address length
        arp_op,  # Opcode: 1=Request, 2=Reply
        sha,
        spa,
        tha,
        tpa,
    )
    return eth_header + arp_payload


def _ipv6_icmp_checksum(src_ip6: bytes, dst_ip6: bytes, icmp_payload: bytes) -> int:
    """Compute RFC 4443 / RFC 8200 ICMPv6 checksum over IPv6 pseudo-header + payload."""
    pseudo = src_ip6 + dst_ip6 + struct.pack("!I3xB", len(icmp_payload), 58)
    data = pseudo + icmp_payload
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _mac_to_eui64_link_local(mac_str: str | None) -> str | None:
    """Derive RFC 4291 EUI-64 IPv6 link-local address (fe80::...) from a MAC address."""
    if not mac_str:
        return None
    try:
        b = _mac_to_bytes(mac_str)
        if len(b) != 6:
            return None
        eui = bytes([b[0] ^ 0x02, b[1], b[2], 0xFF, 0xFE, b[3], b[4], b[5]])
        ip6_bytes = b"\xfe\x80" + b"\x00" * 6 + eui
        return socket.inet_ntop(socket.AF_INET6, ip6_bytes)
    except Exception:
        return None


def _build_ndp_na_packet(
    eth_src_mac: str,
    eth_dst_mac: str,
    src_ipv6: str,
    dst_ipv6: str,
    target_ipv6: str,
    target_link_mac: str,
    *,
    is_router: bool = True,
    solicited: bool = False,
    override: bool = True,
) -> bytes:
    """
    Construct a raw 86-byte Ethernet (0x86DD) + IPv6 + ICMPv6 Neighbor Advertisement (Type 136).
    Hop Limit MUST be 255 per RFC 4861 Section 7.1.2.
    """
    eth_hdr = struct.pack("!6s6sH", _mac_to_bytes(eth_dst_mac), _mac_to_bytes(eth_src_mac), 0x86DD)
    src_b = socket.inet_pton(socket.AF_INET6, src_ipv6.split("%")[0].strip())
    dst_b = socket.inet_pton(socket.AF_INET6, dst_ipv6.split("%")[0].strip())
    tgt_b = socket.inet_pton(socket.AF_INET6, target_ipv6.split("%")[0].strip())

    flags = 0
    if is_router:
        flags |= 0x80000000
    if solicited:
        flags |= 0x40000000
    if override:
        flags |= 0x20000000

    # Option 2: Target Link-Layer Address (type=2, length=1 unit of 8 bytes, 6-byte MAC)
    tlla_opt = struct.pack("!BB6s", 2, 1, _mac_to_bytes(target_link_mac))
    icmp_zero = struct.pack("!BBHI16s", 136, 0, 0, flags, tgt_b) + tlla_opt
    csum = _ipv6_icmp_checksum(src_b, dst_b, icmp_zero)
    icmp_payload = struct.pack("!BBHI16s", 136, 0, csum, flags, tgt_b) + tlla_opt

    # IPv6 header: version=6, tc=0, flow=0, payload_len=32, next_hdr=58 (ICMPv6), hop_limit=255
    ip6_hdr = struct.pack("!IHBB16s16s", 0x60000000, len(icmp_payload), 58, 255, src_b, dst_b)
    return eth_hdr + ip6_hdr + icmp_payload


def _get_ipv6_default_gateways() -> dict[str, list[str]]:
    """Return {iface: [gw_ipv6_ll, ...]} from Linux IPv6 default routes."""
    result: dict[str, list[str]] = {}
    try:
        res = subprocess.run(
            ["ip", "-6", "route", "show", "default"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if "via" in parts and "dev" in parts:
                gw6 = parts[parts.index("via") + 1].split("%")[0].strip()
                iface = parts[parts.index("dev") + 1].strip()
                if gw6 and ":" in gw6:
                    bucket = result.setdefault(iface, [])
                    if gw6 not in bucket:
                        bucket.append(gw6)
    except Exception:
        pass
    return result


def _get_ipv6_neighbors_by_mac() -> dict[str, list[str]]:
    """Return {MAC_UPPER: [ipv6_addr, ...]} from the Linux IPv6 neighbor table."""
    mapping: dict[str, list[str]] = {}
    try:
        res = subprocess.run(
            ["ip", "-6", "neigh", "show"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        for line in res.stdout.splitlines():
            if "FAILED" in line or "INCOMPLETE" in line:
                continue
            parts = line.split()
            if len(parts) >= 5 and "lladdr" in parts:
                ip6 = parts[0].split("%")[0].strip()
                idx = parts.index("lladdr")
                if idx + 1 < len(parts) and ":" in ip6:
                    mac_addr = parts[idx + 1].strip().upper()
                    if len(mac_addr) == 17:
                        bucket = mapping.setdefault(mac_addr, [])
                        if ip6 not in bucket:
                            bucket.append(ip6)
    except Exception:
        pass
    return mapping


def _get_interface_mac_and_ip(iface: str) -> tuple[str | None, str | None]:
    mac = None
    ip = None
    try:
        mac_path = f"/sys/class/net/{iface}/address"
        if os.path.exists(mac_path):
            with open(mac_path, "r", encoding="utf-8") as f:
                mac = f.read().strip().upper()
    except Exception:
        pass

    try:
        res = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "dev", iface, "scope", "global"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and "/" in parts[3]:
                ip = parts[3].split("/")[0]
                break
    except Exception:
        pass

    return mac, ip


def _get_neighbor_mac_map() -> dict[str, str]:
    """Return {ip_address: mac_address} from the kernel neighbor table."""
    mapping: dict[str, str] = {}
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
                idx = parts.index("lladdr")
                if idx + 1 < len(parts):
                    ip_addr = parts[0].strip()
                    mac_addr = parts[idx + 1].strip().upper()
                    if len(mac_addr) == 17:
                        mapping[ip_addr] = mac_addr
    except Exception:
        pass
    return mapping


def _is_interface_carrier_up(iface: str) -> bool:
    """Check if interface is operationally up and has active link carrier."""
    try:
        oper_file = f"/sys/class/net/{iface}/operstate"
        if os.path.exists(oper_file):
            with open(oper_file, "r", encoding="utf-8") as f:
                if f.read().strip().lower() == "down":
                    return False
        carrier_file = f"/sys/class/net/{iface}/carrier"
        if os.path.exists(carrier_file):
            with open(carrier_file, "r", encoding="utf-8") as f:
                if f.read().strip() == "0":
                    return False
        return True
    except Exception:
        return True


def _resolve_ip_mac(ip_addr: str, iface: str) -> str | None:
    """Actively resolve the MAC address of an IP on a specific interface."""
    try:
        # 1. Quick check in kernel neighbor table
        res = subprocess.run(
            ["ip", "-4", "neigh", "show", ip_addr, "dev", iface],
            capture_output=True,
            text=True,
            check=False,
            timeout=1,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if "lladdr" in parts:
                idx = parts.index("lladdr")
                if idx + 1 < len(parts):
                    m = parts[idx + 1].strip().upper()
                    if len(m) == 17:
                        return m

        # 2. Trigger fast kernel ARP resolution via UDP probe (< 20ms)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((ip_addr, 80))
                s.send(b"")
        except Exception:
            pass

        # Check /proc/net/arp or neighbor table after kernel probe
        if os.path.exists("/proc/net/arp"):
            with open("/proc/net/arp", "r", encoding="utf-8") as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 6 and parts[0] == ip_addr:
                        m = parts[3].strip().upper()
                        if len(m) == 17 and m != "00:00:00:00:00:00":
                            return m

        # 3. Fallback arping with tight 200ms timeout
        subprocess.run(
            ["arping", "-c", "1", "-C", "1", "-w", "0.2", "-i", iface, ip_addr],
            capture_output=True,
            check=False,
            timeout=1,
        )
        if os.path.exists("/proc/net/arp"):
            with open("/proc/net/arp", "r", encoding="utf-8") as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 6 and parts[0] == ip_addr:
                        m = parts[3].strip().upper()
                        if len(m) == 17 and m != "00:00:00:00:00:00":
                            return m
    except Exception:
        pass
    return None


_cached_gateway_macs: dict[str, str] = {}


def _get_active_gateways() -> list[dict]:
    """
    Detect all default IPv4 gateways across eth0 and wlan0 along with their MACs.
    Only active interfaces with operational link carrier are used.
    """
    neigh_map = _get_neighbor_mac_map()
    gw6_by_iface = _get_ipv6_default_gateways()
    v6_by_mac = _get_ipv6_neighbors_by_mac()
    gateways: list[dict] = []
    seen: set[tuple[str, str]] = set()

    try:
        res = subprocess.run(
            ["ip", "-4", "route", "show", "default"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if "via" in parts and "dev" in parts:
                gw_ip = parts[parts.index("via") + 1]
                iface = parts[parts.index("dev") + 1]
                key = (iface, gw_ip)
                if key in seen:
                    continue
                seen.add(key)

                iface_mac, iface_ip = _get_interface_mac_and_ip(iface)
                gw_mac = neigh_map.get(gw_ip) or _cached_gateway_macs.get(gw_ip)
                if not gw_mac:
                    gw_mac = _resolve_ip_mac(gw_ip, iface)
                    if gw_mac:
                        _cached_gateway_macs[gw_ip] = gw_mac
                elif gw_mac and gw_ip not in _cached_gateway_macs:
                    _cached_gateway_macs[gw_ip] = gw_mac
                if iface_mac and iface_ip:
                    gw_v6_list: list[str] = list(gw6_by_iface.get(iface, []))
                    if gw_mac:
                        for cand_v6 in v6_by_mac.get(gw_mac, []):
                            if cand_v6.lower().startswith("fe80:") and cand_v6 not in gw_v6_list:
                                gw_v6_list.append(cand_v6)
                        if not gw_v6_list:
                            eui_gw = _mac_to_eui64_link_local(gw_mac)
                            if eui_gw:
                                gw_v6_list.append(eui_gw)
                    gateways.append({
                        "interface": iface,
                        "iface_mac": iface_mac,
                        "iface_ip": iface_ip,
                        "gw_ip": gw_ip,
                        "gw_mac": gw_mac,
                        "gw_ipv6_addrs": gw_v6_list,
                    })
    except Exception:
        pass

    # Keep all active interfaces with operational link carrier (both eth0 and wlan0)
    valid_gateways: list[dict] = []
    seen_ifaces: set[str] = set()
    for gw in gateways:
        iface = gw["interface"]
        if not _is_interface_carrier_up(iface):
            continue
        if iface not in seen_ifaces:
            seen_ifaces.add(iface)
            valid_gateways.append(gw)

    return valid_gateways or gateways


def _run_iptables(args: list[str]) -> bool:
    if _is_cloud_host():
        return True
    for prefix in (["sudo", "-n", "/usr/sbin/iptables"], ["/usr/sbin/iptables"]):
        try:
            res = subprocess.run(
                prefix + args,
                capture_output=True,
                text=True,
                check=False,
                timeout=2,
            )
            if res.returncode == 0:
                return True
        except Exception:
            continue
    return False


def _run_ip6tables(args: list[str]) -> bool:
    for prefix in (["/usr/sbin/ip6tables"], ["sudo", "-n", "/usr/sbin/ip6tables"]):
        try:
            res = subprocess.run(
                prefix + args,
                capture_output=True,
                text=True,
                check=False,
                timeout=2,
            )
            if res.returncode == 0:
                return True
        except Exception:
            continue
    return False


def _select_gateways_for_target(
    gateways: list[dict],
    target_ip: str,
    req_iface: str | None = None,
) -> list[dict]:
    """
    Pick active gateway(s) for L2 quarantine strictly on the same subnet as target_ip.
    Prevents cross-network/stale-subnet ARP poisoning when the host moves to another network,
    while still tolerating stored interface name mismatches (e.g. 'Wi-Fi' vs 'wlan0').
    """
    if not gateways or not target_ip:
        return []
    active_gws = [g for g in gateways if _is_carrier_up(g["interface"])]
    if not active_gws:
        active_gws = list(gateways)

    # Strictly require the target IP to be on the same /24 subnet as an active local gateway
    parts = target_ip.strip().split(".")
    if len(parts) != 4:
        return []
    prefix = f"{parts[0]}.{parts[1]}.{parts[2]}."
    same_subnet = [
        g for g in active_gws
        if str(g.get("iface_ip") or "").startswith(prefix)
        or str(g.get("gw_ip") or "").startswith(prefix)
    ]
    if not same_subnet:
        return []

    if req_iface and req_iface != "all":
        exact = [g for g in same_subnet if g["interface"] == req_iface]
        if exact:
            return exact

    return same_subnet


def ensure_iptables_quarantine_chain() -> None:
    global _iptables_initialized, _currently_blocked_ips
    if _is_test_env() or _iptables_initialized:
        return

    try:
        # Ensure IPv4 chain exists and is hooked at top of FORWARD & INPUT
        _run_iptables(["-N", IPTABLES_CHAIN])
        if not _run_iptables(["-C", "FORWARD", "-j", IPTABLES_CHAIN]):
            _run_iptables(["-I", "FORWARD", "1", "-j", IPTABLES_CHAIN])
        if not _run_iptables(["-C", "INPUT", "-j", IPTABLES_CHAIN]):
            _run_iptables(["-I", "INPUT", "1", "-j", IPTABLES_CHAIN])

        # Also ensure IPv6 chain exists for MAC-based phone quarantine (blocks IPv6 bypass)
        _run_ip6tables(["-N", IPTABLES_CHAIN])
        if not _run_ip6tables(["-C", "FORWARD", "-j", IPTABLES_CHAIN]):
            _run_ip6tables(["-I", "FORWARD", "1", "-j", IPTABLES_CHAIN])
        if not _run_ip6tables(["-C", "INPUT", "-j", IPTABLES_CHAIN]):
            _run_ip6tables(["-I", "INPUT", "1", "-j", IPTABLES_CHAIN])

        # Discover existing rules
        for prefix in (["/usr/sbin/iptables"], ["sudo", "-n", "/usr/sbin/iptables"]):
            try:
                res = subprocess.run(
                    prefix + ["-L", IPTABLES_CHAIN, "-n"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=2,
                )
                if res.returncode == 0:
                    for line in res.stdout.splitlines():
                        parts = line.split()
                        if len(parts) >= 4 and parts[0] in ("REJECT", "DROP"):
                            src = parts[3]
                            if is_valid_quarantine_ip(src):
                                _currently_blocked_ips.add(src)
                            if len(parts) >= 5 and is_valid_quarantine_ip(parts[4]):
                                _currently_blocked_ips.add(parts[4])
                    break
            except Exception:
                continue

        _iptables_initialized = True
    except Exception as exc:
        logger.debug(f"iptables chain init note: {exc}")


def add_iptables_quarantine_ip(ip_address: str, mac_address: str | None = None) -> None:
    if _is_test_env() or not ip_address or is_protected(ip_address, mac_address):
        return
    with _iptables_lock:
        ensure_iptables_quarantine_chain()
        if ip_address not in _currently_blocked_ips:
            # 1. Immediate TCP RST rejection for instant TCP connection drop
            if not _run_iptables(["-C", IPTABLES_CHAIN, "-s", ip_address, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"]):
                _run_iptables(["-I", IPTABLES_CHAIN, "1", "-s", ip_address, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"])
            # 2. Immediate ICMP host-prohibited rejection for UDP (DNS 53, QUIC 443) and ICMP
            if not _run_iptables(["-C", IPTABLES_CHAIN, "-s", ip_address, "-j", "REJECT", "--reject-with", "icmp-host-prohibited"]):
                _run_iptables(["-I", IPTABLES_CHAIN, "2", "-s", ip_address, "-j", "REJECT", "--reject-with", "icmp-host-prohibited"])
            # 3. Fallback drop for outbound & inbound
            if not _run_iptables(["-C", IPTABLES_CHAIN, "-s", ip_address, "-j", "DROP"]):
                _run_iptables(["-I", IPTABLES_CHAIN, "3", "-s", ip_address, "-j", "DROP"])
            if not _run_iptables(["-C", IPTABLES_CHAIN, "-d", ip_address, "-j", "DROP"]):
                _run_iptables(["-I", IPTABLES_CHAIN, "4", "-d", ip_address, "-j", "DROP"])
            _currently_blocked_ips.add(ip_address)

        if mac_address and not is_protected(None, mac_address):
            clean_mac = mac_address.strip().upper()
            if clean_mac not in _currently_blocked_macs:
                if not _run_iptables(["-C", IPTABLES_CHAIN, "-m", "mac", "--mac-source", clean_mac, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"]):
                    _run_iptables(["-I", IPTABLES_CHAIN, "1", "-m", "mac", "--mac-source", clean_mac, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"])
                if not _run_iptables(["-C", IPTABLES_CHAIN, "-m", "mac", "--mac-source", clean_mac, "-j", "REJECT", "--reject-with", "icmp-host-prohibited"]):
                    _run_iptables(["-I", IPTABLES_CHAIN, "2", "-m", "mac", "--mac-source", clean_mac, "-j", "REJECT", "--reject-with", "icmp-host-prohibited"])
                if not _run_iptables(["-C", IPTABLES_CHAIN, "-m", "mac", "--mac-source", clean_mac, "-j", "DROP"]):
                    _run_iptables(["-I", IPTABLES_CHAIN, "3", "-m", "mac", "--mac-source", clean_mac, "-j", "DROP"])
                # Also block IPv6 traffic by hardware MAC so dual-stack phones cannot bypass quarantine over IPv6
                if not _run_ip6tables(["-C", IPTABLES_CHAIN, "-m", "mac", "--mac-source", clean_mac, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"]):
                    _run_ip6tables(["-I", IPTABLES_CHAIN, "1", "-m", "mac", "--mac-source", clean_mac, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"])
                if not _run_ip6tables(["-C", IPTABLES_CHAIN, "-m", "mac", "--mac-source", clean_mac, "-j", "DROP"]):
                    _run_ip6tables(["-I", IPTABLES_CHAIN, "2", "-m", "mac", "--mac-source", clean_mac, "-j", "DROP"])
                _currently_blocked_macs.add(clean_mac)


def remove_iptables_quarantine_ip(ip_address: str, mac_address: str | None = None) -> None:
    if _is_test_env() or not ip_address:
        return
    with _iptables_lock:
        ensure_iptables_quarantine_chain()
        clean_mac = mac_address.strip().upper() if mac_address else None

        for prefix in (["sudo", "-n", "/usr/sbin/iptables"], ["/usr/sbin/iptables"]):
            try:
                res = subprocess.run(
                    prefix + ["-L", IPTABLES_CHAIN, "-n", "--line-numbers"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=2,
                )
                if res.returncode == 0:
                    matching_lines = []
                    for line in res.stdout.splitlines():
                        tokens = line.split()
                        if tokens and tokens[0].isdigit():
                            line_num = int(tokens[0])
                            # Rule line format: <num> <target> <prot> <opt> <source> <destination> ...
                            if (
                                ip_address in tokens
                                or (len(tokens) > 3 and tokens[3].startswith(ip_address))
                                or (len(tokens) > 4 and tokens[4].startswith(ip_address))
                                or (clean_mac and clean_mac in line.upper())
                            ):
                                matching_lines.append(line_num)

                    # Delete matching rules in descending order so line numbers remain valid
                    for num in reversed(matching_lines):
                        subprocess.run(
                            prefix + ["-D", IPTABLES_CHAIN, str(num)],
                            capture_output=True,
                            check=False,
                            timeout=2,
                        )
                    break
            except Exception:
                continue

        if clean_mac:
            for prefix in (["sudo", "-n", "/usr/sbin/ip6tables"], ["/usr/sbin/ip6tables"]):
                try:
                    res = subprocess.run(
                        prefix + ["-L", IPTABLES_CHAIN, "-n", "--line-numbers"],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=2,
                    )
                    if res.returncode == 0:
                        matching_v6 = [
                            int(line.split()[0])
                            for line in res.stdout.splitlines()
                            if line.split() and line.split()[0].isdigit() and clean_mac in line.upper()
                        ]
                        for num in reversed(matching_v6):
                            subprocess.run(
                                prefix + ["-D", IPTABLES_CHAIN, str(num)],
                                capture_output=True,
                                check=False,
                                timeout=2,
                            )
                        break
                except Exception:
                    continue

        _currently_blocked_ips.discard(ip_address)
        if clean_mac:
            _currently_blocked_macs.discard(clean_mac)


def _send_arp_frames(iface: str, frames: list[bytes]) -> None:
    if not frames:
        return
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
        try:
            sock.bind((iface, 0))
            for frame in frames:
                sock.send(frame)
        finally:
            sock.close()
    except Exception as exc:
        logger.debug(f"Raw ARP send on {iface} note: {exc}")


def _send_ipv6_frames(iface: str, frames: list[bytes]) -> None:
    if not frames:
        return
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x86DD))
        try:
            sock.bind((iface, 0))
            for frame in frames:
                sock.send(frame)
        finally:
            sock.close()
    except Exception as exc:
        logger.debug(f"Raw IPv6 NDP send on {iface} note: {exc}")


def _build_ndp_quarantine_frames_for_target(
    clean_mac: str,
    gw: dict,
    target_ipv6_addrs: list[str] | None = None,
) -> list[bytes]:
    """
    Build strictly unicast (eth_dst=clean_mac or gw_mac) ICMPv6 Neighbor Advertisement
    poison frames so dual-stack Windows/Android/iOS devices cannot bypass IPv4 ARP quarantine
    over IPv6 (e.g. Huawei/Safaricom 4G/5G routers on 192.168.8.0/24).
    """
    iface_mac = gw.get("iface_mac")
    gw_mac = gw.get("gw_mac")
    gw_v6_list = gw.get("gw_ipv6_addrs") or []
    if not iface_mac or not clean_mac or not gw_v6_list:
        return []

    frames: list[bytes] = []
    t_v6s = list(target_ipv6_addrs or [])
    for gw_v6 in gw_v6_list[:2]:
        try:
            # Unicast L2 to target_mac with ip6_dst=ff02::1 (updates target's gateway cache even without knowing target's IPv6)
            frames.append(
                _build_ndp_na_packet(
                    eth_src_mac=iface_mac,
                    eth_dst_mac=clean_mac,
                    src_ipv6=gw_v6,
                    dst_ipv6="ff02::1",
                    target_ipv6=gw_v6,
                    target_link_mac=iface_mac,
                    is_router=True,
                    solicited=False,
                    override=True,
                )
            )
            # Direct unicast to target's known link-local IPv6 if present
            for tv6 in t_v6s[:2]:
                if tv6.lower().startswith("fe80:"):
                    frames.append(
                        _build_ndp_na_packet(
                            eth_src_mac=iface_mac,
                            eth_dst_mac=clean_mac,
                            src_ipv6=gw_v6,
                            dst_ipv6=tv6,
                            target_ipv6=gw_v6,
                            target_link_mac=iface_mac,
                            is_router=True,
                            solicited=True,
                            override=True,
                        )
                    )
            # Tell gateway router that target's IPv6 address(es) are at our MAC
            if gw_mac and gw_mac != clean_mac:
                for tv6 in t_v6s[:3]:
                    frames.append(
                        _build_ndp_na_packet(
                            eth_src_mac=iface_mac,
                            eth_dst_mac=gw_mac,
                            src_ipv6=tv6,
                            dst_ipv6=gw_v6,
                            target_ipv6=tv6,
                            target_link_mac=iface_mac,
                            is_router=False,
                            solicited=True,
                            override=True,
                        )
                    )
        except Exception:
            continue
    return frames


def _build_ndp_restore_frames_for_target(
    clean_mac: str,
    gw: dict,
    target_ipv6_addrs: list[str] | None = None,
) -> list[bytes]:
    """Build authentic ICMPv6 Neighbor Advertisement frames restoring IPv6 connectivity."""
    iface_mac = gw.get("iface_mac")
    gw_mac = gw.get("gw_mac")
    gw_v6_list = gw.get("gw_ipv6_addrs") or []
    if not iface_mac or not gw_mac or not clean_mac or not gw_v6_list:
        return []

    frames: list[bytes] = []
    t_v6s = list(target_ipv6_addrs or [])
    for gw_v6 in gw_v6_list[:2]:
        try:
            frames.append(
                _build_ndp_na_packet(
                    eth_src_mac=iface_mac,
                    eth_dst_mac=clean_mac,
                    src_ipv6=gw_v6,
                    dst_ipv6="ff02::1",
                    target_ipv6=gw_v6,
                    target_link_mac=gw_mac,
                    is_router=True,
                    solicited=False,
                    override=True,
                )
            )
            for tv6 in t_v6s[:3]:
                frames.append(
                    _build_ndp_na_packet(
                        eth_src_mac=iface_mac,
                        eth_dst_mac=gw_mac,
                        src_ipv6=tv6,
                        dst_ipv6=gw_v6,
                        target_ipv6=tv6,
                        target_link_mac=clean_mac,
                        is_router=False,
                        solicited=True,
                        override=True,
                    )
                )
        except Exception:
            continue
    return frames


def _is_carrier_up(iface: str) -> bool:
    """Check if the physical network interface link carrier is active."""
    try:
        path = f"/sys/class/net/{iface}/carrier"
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return f.read().strip() == "1"
    except Exception:
        pass
    return False


def _build_quarantine_frames_for_target(
    clean_ip: str,
    clean_mac: str,
    gw: dict,
) -> list[bytes]:
    """
    Construct safe targeted unicast ARP poison frames (both Request op=1 and Reply op=2):
    1. Unicast ARP Request (op=1) and Reply (op=2) to Target Device:
       Tells only the target device (via unicast eth_dst=clean_mac) that the gateway IP is at our MAC.
       Opcode 1 triggers mandatory RFC 826 ARP table updates on modern iOS/Android/Windows hosts
       that ignore unsolicited replies.
    2. Unicast ARP Request (op=1) and Reply (op=2) to Gateway Router:
       Tells only the gateway router (via unicast eth_dst=gw_mac) that target device IP is at our MAC.

    CRITICAL SAFETY RULES:
    - NEVER broadcast with dst_mac=FF:FF:FF:FF:FF:FF: eth_dst MUST always be clean_mac or gw_mac.
    - All frames are strictly point-to-point unicast on L2 so switches never flood them.
    """
    iface_mac = gw["iface_mac"]
    gw_ip = gw["gw_ip"]
    gw_mac = gw.get("gw_mac")
    frames = []

    # 1. Unicast ARP Request (op=1) to Target Device only
    frames.append(
        _build_arp_packet(
            eth_src_mac=iface_mac,
            eth_dst_mac=clean_mac,
            arp_op=1,  # Targeted unicast request
            sender_mac=iface_mac,
            sender_ip=gw_ip,
            target_mac=clean_mac,
            target_ip=clean_ip,
        )
    )

    # 2. Unicast ARP Reply (op=2) to Target Device only
    frames.append(
        _build_arp_packet(
            eth_src_mac=iface_mac,
            eth_dst_mac=clean_mac,
            arp_op=2,  # Targeted unicast reply
            sender_mac=iface_mac,
            sender_ip=gw_ip,
            target_mac=clean_mac,
            target_ip=clean_ip,
        )
    )

    # 3. Unicast ARP Request (op=1) and Reply (op=2) to Gateway Router only
    if gw_mac and gw_mac != clean_mac:
        frames.append(
            _build_arp_packet(
                eth_src_mac=iface_mac,
                eth_dst_mac=gw_mac,
                arp_op=1,  # Targeted unicast request to router
                sender_mac=iface_mac,
                sender_ip=clean_ip,
                target_mac=gw_mac,
                target_ip=gw_ip,
            )
        )
        frames.append(
            _build_arp_packet(
                eth_src_mac=iface_mac,
                eth_dst_mac=gw_mac,
                arp_op=2,  # Targeted unicast reply to router
                sender_mac=iface_mac,
                sender_ip=clean_ip,
                target_mac=gw_mac,
                target_ip=gw_ip,
            )
        )

    return frames


def _get_target_interface(target_ip: str) -> str | None:
    """Determine which physical interface (wlan0 or eth0) the target device is reachable on."""
    try:
        res = subprocess.run(
            ["ip", "-4", "neigh", "show", target_ip],
            capture_output=True,
            text=True,
            check=False,
            timeout=1,
        )
        for line in res.stdout.splitlines():
            # Disregard incomplete or failed entries
            if "FAILED" in line or "INCOMPLETE" in line:
                continue
            parts = line.split()
            if "dev" in parts:
                return parts[parts.index("dev") + 1]
    except Exception:
        pass
    return None


def _continuous_quarantine_worker() -> None:
    """
    Background worker loop that continuously transmits unicast ARP poison frames
    every 0.5 seconds for actively quarantined targets.
    """
    global _worker_running
    logger.info("NETOPS Layer 2 continuous quarantine background worker started.")
    last_gw_refresh = 0.0
    cached_gateways: list[dict] = []
    cached_v6_neigh: dict[str, list[str]] = {}

    while _worker_running:
        try:
            with _quarantine_lock:
                targets = dict(_active_quarantine_targets)

            if not targets:
                time.sleep(0.5)
                continue

            now = time.time()
            if now - last_gw_refresh > 10.0 or not cached_gateways:
                cached_gateways = _get_active_gateways()
                cached_v6_neigh = _get_ipv6_neighbors_by_mac()
                last_gw_refresh = now

            if not cached_gateways:
                time.sleep(0.5)
                continue

            for target_ip, info in list(targets.items()):
                clean_mac = info.get("mac")
                if not clean_mac or is_protected(target_ip, clean_mac):
                    with _quarantine_lock:
                        _active_quarantine_targets.pop(target_ip, None)
                    continue

                req_iface = info.get("interface") or _get_target_interface(target_ip)
                target_v6s = cached_v6_neigh.get(clean_mac, [])

                for gw in _select_gateways_for_target(cached_gateways, target_ip, req_iface):
                    iface = gw["interface"]
                    if target_ip == gw["iface_ip"] or clean_mac == gw["iface_mac"]:
                        continue

                    frames = _build_quarantine_frames_for_target(target_ip, clean_mac, gw)
                    _send_arp_frames(iface, frames)
                    ndp_frames = _build_ndp_quarantine_frames_for_target(clean_mac, gw, target_v6s)
                    if ndp_frames:
                        _send_ipv6_frames(iface, ndp_frames)

        except Exception as exc:
            logger.debug(f"Continuous quarantine worker exception: {exc}")

        time.sleep(0.2)


def _start_quarantine_worker() -> None:
    """Ensure the continuous quarantine worker thread is alive."""
    global _worker_thread, _worker_running
    if _is_test_env() or _is_cloud_host():
        return
    with _quarantine_lock:
        if not _worker_running or _worker_thread is None or not _worker_thread.is_alive():
            _worker_running = True
            _worker_thread = threading.Thread(
                target=_continuous_quarantine_worker,
                daemon=True,
                name="NETOPS_L2_Quarantine_Worker",
            )
            _worker_thread.start()


def quarantine_device_l2(
    ip_address: str | None,
    mac_address: str | None,
    burst: int = 5,
    interface: str | None = None,
) -> bool:
    """
    Immediately cut off a LAN or Wi-Fi (wlan0) device from the internet by:
    1. Blocking its IP in the kernel FORWARD chain (REJECT outbound, DROP inbound)
    2. Enrolling the device into the active continuous ARP quarantine registry
    3. Emitting an immediate rapid burst of dual ARP Reply + Request poison frames
    4. Flushing local kernel neighbor cache
    """
    if _is_test_env() or _is_cloud_host() or not ip_address or not mac_address:
        return False

    clean_ip = ip_address.strip()
    clean_mac = mac_address.strip().upper()
    if is_protected(clean_ip, clean_mac) or not is_valid_quarantine_ip(clean_ip):
        logger.info(f"[IMMUNE] Skipping L2 quarantine for protected/external device: {clean_ip} ({clean_mac})")
        return False

    # 0. Verify target belongs to an active local subnet before touching iptables or ARP
    gateways = _get_active_gateways()
    matched_gateways = _select_gateways_for_target(gateways, clean_ip, interface)
    if not matched_gateways:
        logger.debug(f"[L2 Quarantine] Skipping {clean_ip} ({clean_mac}): not on any active local subnet")
        return False

    # 1. Kernel iptables rule
    add_iptables_quarantine_ip(clean_ip, clean_mac)

    # 2. Register into continuous poison worker
    with _quarantine_lock:
        _active_quarantine_targets[clean_ip] = {
            "mac": clean_mac,
            "interface": interface,
            "enrolled_at": time.time(),
        }

    # 3. Ensure background worker is active
    _start_quarantine_worker()

    # 4. Flush local neighbor cache to drop existing cached routing immediately
    try:
        subprocess.run(
            ["ip", "-4", "neigh", "flush", "to", clean_ip],
            capture_output=True,
            check=False,
            timeout=1,
        )
    except Exception:
        pass
    try:
        subprocess.run(
            ["ss", "-K", "dst", clean_ip],
            capture_output=True,
            check=False,
            timeout=1,
        )
        subprocess.run(
            ["ss", "-K", "src", clean_ip],
            capture_output=True,
            check=False,
            timeout=1,
        )
    except Exception:
        pass

    # 5. Immediate rapid burst for instantaneous (< 20ms) severance (IPv4 ARP + IPv6 NDP)
    target_v6s = _get_ipv6_neighbors_by_mac().get(clean_mac, [])
    for gw in matched_gateways:
        iface = gw["interface"]
        if clean_ip == gw["iface_ip"] or clean_mac == gw["iface_mac"]:
            continue

        frames = _build_quarantine_frames_for_target(clean_ip, clean_mac, gw)
        ndp_frames = _build_ndp_quarantine_frames_for_target(clean_mac, gw, target_v6s)
        for _ in range(max(1, burst)):
            _send_arp_frames(iface, frames)
            if ndp_frames:
                _send_ipv6_frames(iface, ndp_frames)
            if burst > 1:
                time.sleep(0.01)

    return True


def restore_device_l2(
    ip_address: str | None,
    mac_address: str | None,
    burst: int = 5,
    interface: str | None = None,
) -> bool:
    """
    Restore normal internet access for a previously quarantined/isolated device on
    Wi-Fi (wlan0) or LAN (eth0) by:
    1. Deregistering from the continuous poison worker
    2. Removing the kernel iptables blocks
    3. Emitting authentic unicast & Gratuitous ARP (GARP) broadcast restoration frames
       with true hardware Ethernet MACs across all active physical interfaces (< 50ms)
    4. Flushing local kernel neighbor cache
    5. Unblocking router access controls (e.g. Tenda Parental Control)
    """
    if _is_test_env() or _is_cloud_host() or not ip_address or not mac_address:
        return False

    clean_ip = ip_address.strip()
    clean_mac = mac_address.strip().upper()

    # 1. Unregister from continuous poison loop
    with _quarantine_lock:
        _active_quarantine_targets.pop(clean_ip, None)

    # 2. Remove kernel iptables block
    remove_iptables_quarantine_ip(clean_ip, clean_mac)

    # 3. Flush local neighbor cache across all interfaces
    for dev_name in ("eth0", "wlan0", "lan0"):
        try:
            subprocess.run(
                ["ip", "-4", "neigh", "del", clean_ip, "dev", dev_name],
                capture_output=True,
                check=False,
                timeout=1,
            )
        except Exception:
            pass
    try:
        subprocess.run(
            ["ip", "-4", "neigh", "flush", "to", clean_ip],
            capture_output=True,
            check=False,
            timeout=1,
        )
    except Exception:
        pass

    # 4. Restore true ARP & IPv6 NDP mapping between gateway and target device across all active interfaces
    gateways = _get_active_gateways()
    target_v6s = _get_ipv6_neighbors_by_mac().get(clean_mac, [])
    bcast_mac = "FF:FF:FF:FF:FF:FF"
    zero_mac = "00:00:00:00:00:00"

    for gw in gateways:
        iface = gw["interface"]
        gw_ip = gw["gw_ip"]
        gw_mac = gw.get("gw_mac")

        if not gw_mac:
            continue

        frames = [
            # 1. Authentic Unicast to Client: Router is at gw_mac (Reply + Request)
            _build_arp_packet(gw_mac, clean_mac, 2, gw_mac, gw_ip, clean_mac, clean_ip),
            _build_arp_packet(gw_mac, clean_mac, 1, gw_mac, gw_ip, clean_mac, clean_ip),

            # 2. Authentic Unicast to Gateway: Client is at clean_mac (Reply + Request)
            _build_arp_packet(clean_mac, gw_mac, 2, clean_mac, clean_ip, gw_mac, gw_ip),
            _build_arp_packet(clean_mac, gw_mac, 1, clean_mac, clean_ip, gw_mac, gw_ip),

            # 3. Gratuitous ARP (GARP) Broadcasts to update switches, APs, and endpoints
            _build_arp_packet(gw_mac, bcast_mac, 2, gw_mac, gw_ip, bcast_mac, gw_ip),
            _build_arp_packet(gw_mac, bcast_mac, 1, gw_mac, gw_ip, zero_mac, gw_ip),
            _build_arp_packet(clean_mac, bcast_mac, 2, clean_mac, clean_ip, bcast_mac, clean_ip),
            _build_arp_packet(clean_mac, bcast_mac, 1, clean_mac, clean_ip, zero_mac, clean_ip),
        ]
        ndp_restore = _build_ndp_restore_frames_for_target(clean_mac, gw, target_v6s)

        for _ in range(max(1, burst)):
            _send_arp_frames(iface, frames)
            if ndp_restore:
                _send_ipv6_frames(iface, ndp_restore)
            if burst > 1:
                time.sleep(0.01)

    return True


def get_quarantined_l2_targets() -> list[dict]:
    """Return all currently active continuous L2 quarantine targets."""
    with _quarantine_lock:
        return [
            {"ip_address": ip, "mac_address": info["mac"], "interface": info.get("interface")}
            for ip, info in _active_quarantine_targets.items()
        ]


def is_target_quarantined(ip_address: str | None, mac_address: str | None = None) -> bool:
    """Check if an IP or MAC is currently registered in L2 quarantine or blocked in iptables."""
    if not ip_address and not mac_address:
        return False
    if ip_address and ip_address in _currently_blocked_ips:
        return True
    with _quarantine_lock:
        if ip_address and ip_address in _active_quarantine_targets:
            return True
        if mac_address:
            clean_mac = mac_address.strip().upper()
            if any(info.get("mac") == clean_mac for info in _active_quarantine_targets.values()):
                return True
    return False


def clear_all_l2_quarantines() -> None:
    """Restore all quarantined targets and clear active registry."""
    with _quarantine_lock:
        if not _active_quarantine_targets and not _currently_blocked_ips and not _currently_blocked_macs:
            return
        targets = dict(_active_quarantine_targets)
        _active_quarantine_targets.clear()
    for ip, info in targets.items():
        try:
            restore_device_l2(ip, info["mac"], interface=info.get("interface"))
        except Exception:
            pass
    with _iptables_lock:
        _run_iptables(["-F", IPTABLES_CHAIN])
        _run_ip6tables(["-F", IPTABLES_CHAIN])
        _currently_blocked_ips.clear()
        _currently_blocked_macs.clear()


def reconcile_l2_quarantine_targets(
    expected_targets: list[tuple[str, str, str | None]],
) -> None:
    """
    Reconcile live L2 ARP + iptables quarantine state with the database truth:
    1. Immediately restore any previously quarantined IP/MAC no longer in expected_targets
       (fixes allow-vs-schedule race conditions where an approved/allowed device stayed blocked).
    2. Enroll any expected target not yet active in the background L2 worker.
    """
    if _is_test_env() or _is_cloud_host():
        return
    if not expected_targets:
        clear_all_l2_quarantines()
        return

    expected_ips = {ip.strip() for ip, _, _ in expected_targets if ip}
    with _quarantine_lock:
        stale_active = [
            (ip, info.get("mac"), info.get("interface"))
            for ip, info in list(_active_quarantine_targets.items())
            if ip not in expected_ips
        ]
    for stale_ip, stale_mac, stale_iface in stale_active:
        try:
            if stale_mac:
                restore_device_l2(stale_ip, stale_mac, burst=3, interface=stale_iface)
            else:
                remove_iptables_quarantine_ip(stale_ip, None)
        except Exception:
            pass

    # Also strip any orphaned IP rules left in _currently_blocked_ips
    for orphan_ip in list(_currently_blocked_ips):
        if orphan_ip not in expected_ips:
            try:
                remove_iptables_quarantine_ip(orphan_ip, None)
            except Exception:
                pass

    for ip_addr, mac_addr, clean_iface in expected_targets:
        if not is_target_quarantined(ip_addr, mac_addr):
            try:
                quarantine_device_l2(ip_addr, mac_addr, burst=2, interface=clean_iface)
            except Exception:
                pass


def sync_quarantined_targets_from_db(db=None) -> int:
    """
    Enrolls all currently quarantined/isolated devices in the database
    into the active continuous L2 quarantine worker, and flushes/removes
    quarantine rules for any devices that are not marked quarantined.
    """
    if _is_test_env() or _is_cloud_host():
        return 0
    from ..models.device import Device
    close_db = False
    if db is None:
        try:
            from ..database import SessionLocal
            db = SessionLocal()
            close_db = True
        except Exception:
            return 0
    try:
        devices = db.query(Device).filter(
            Device.enforcement_status.in_(["quarantined", "isolated"]),
            Device.ip_address.isnot(None),
        ).all()
        quarantined_ips = {d.ip_address.strip() for d in devices if d.ip_address}

        # If no devices are quarantined in DB, ensure iptables chain is completely clean
        if not quarantined_ips:
            clear_all_l2_quarantines()
            return 0

        # Remove stale entries that are no longer quarantined
        with _quarantine_lock:
            active_ips = list(_active_quarantine_targets.keys())
        for ip in active_ips:
            if ip not in quarantined_ips:
                with _quarantine_lock:
                    target = _active_quarantine_targets.pop(ip, None)
                mac = target.get("mac") if target else None
                remove_iptables_quarantine_ip(ip, mac)

        enrolled = 0
        for dev in devices:
            if dev.ip_address and dev.mac_address and not is_protected(dev.ip_address, dev.mac_address):
                quarantine_device_l2(
                    dev.ip_address,
                    dev.mac_address,
                    burst=3,
                    interface=getattr(dev, "network_interface", None),
                )
                enrolled += 1
        logger.info(f"[L2 Quarantine] Synchronized {enrolled} quarantined target(s) from database.")
        return enrolled
    except Exception as exc:
        logger.debug(f"[L2 Quarantine] Database sync note: {exc}")
        return 0
    finally:
        if close_db and db:
            db.close()

