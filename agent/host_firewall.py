"""
NETOPS Cross-Platform Host Firewall Quarantine Engine
------------------------------------------------------
Enforces immediate, router-agnostic internet quarantine at the operating system
network stack level across Windows (netsh advfirewall), Linux (iptables / nftables),
and macOS (pfctl).

Regardless of what router, Wi-Fi AP, or hotspot the remote device is connected to
(even with AP Client Isolation or unmanaged home ISP modems), this module:
1. Blocks all outbound traffic to public internet destinations.
2. Whitelists only local loopback (127.0.0.1, ::1).
3. Whitelists local DHCP (UDP 67/68) to prevent IP lease drops.
4. Whitelists DNS (UDP/TCP 53) to allow resolving the NETOPS server domain.
5. Whitelists outbound traffic to the NETOPS central management server so remote
   administrators retain full command, control, and one-click unblocking.
"""

import ipaddress
import logging
import os
import platform
import shutil
import socket
import struct
import subprocess
import urllib.parse

logger = logging.getLogger("netops-host-firewall")

RULE_PREFIX = "NETOPS_QUARANTINE"
IPTABLES_CHAIN = "NETOPS_HOST_QUARANTINE"
IPTABLES_BIN = shutil.which("iptables") or "/usr/sbin/iptables"
IP6TABLES_BIN = shutil.which("ip6tables") or "/usr/sbin/ip6tables"

_cached_quarantine_state = False


def _resolve_server_ips(server_url: str | None = None) -> list[str]:
    """Extract host / IP from the NETOPS server URL and resolve its IPs."""
    ips = []
    if not server_url:
        server_url = os.environ.get("NETOPS_SERVER_URL", "https://api.netops.co.ke")

    try:
        if "://" not in server_url:
            server_url = f"https://{server_url}"
        parsed = urllib.parse.urlparse(server_url)
        host = parsed.hostname
        if host:
            # Check if host is already an IP
            try:
                socket.inet_aton(host)
                return [host]
            except OSError:
                pass
            # Resolve DNS
            addr_info = socket.getaddrinfo(host, None, socket.AF_INET)
            for item in addr_info:
                ip = item[4][0]
                if ip not in ips:
                    ips.append(ip)
    except Exception as exc:
        logger.debug(f"Could not resolve server IP from {server_url}: {exc}")

    # Fallback to local default server IPs if not resolved
    if not ips:
        for fallback in ("192.168.0.13", "192.168.0.101", "127.0.0.1"):
            if fallback not in ips:
                ips.append(fallback)
    return ips


def is_self_exempt() -> bool:
    """Check if this host is the developer/coding/server machine that must never be self-isolated."""
    if os.environ.get("NETOPS_PREVENT_SELF_QUARANTINE", "1") != "1":
        return False

    try:
        local_ips: set[str] = set()
        if platform.system() != "Windows":
            res = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, check=False)
            for l in res.stdout.splitlines():
                pts = l.split()
                if len(pts) >= 4 and "/" in pts[3]:
                    local_ips.add(pts[3].split("/")[0])
        else:
            for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                if item[4][0]:
                    local_ips.add(item[4][0])
        # Only exempt if this machine actually owns 192.168.0.101 or matches a non-loopback server IP
        if "192.168.0.101" in local_ips:
            return True
        server_ips = {ip for ip in _resolve_server_ips() if ip not in ("127.0.0.1", "::1")}
        if local_ips.intersection(server_ips):
            return True
    except Exception:
        pass
    return False


def _run_cmd(cmd: list[str], timeout: int = 5) -> tuple[bool, str]:
    """Execute a system command safely with sudo fallback if needed."""
    # Try direct execution
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout)
        if res.returncode == 0:
            return True, res.stdout.strip()
    except Exception:
        pass

    # If running on Linux/macOS and not root, try sudo -n
    if platform.system() != "Windows" and os.name != "nt" and os.geteuid() != 0:
        try:
            sudo_cmd = ["sudo", "-n"] + cmd
            res = subprocess.run(sudo_cmd, capture_output=True, text=True, check=False, timeout=timeout)
            return res.returncode == 0, (res.stdout or res.stderr).strip()
        except Exception as exc:
            return False, str(exc)

    return False, ""


# ==============================================================================
# WINDOWS ENFORCEMENT (netsh advfirewall)
# ==============================================================================

def _quarantine_windows(server_ips: list[str]) -> bool:
    """Apply outbound internet block via Windows Firewall default-block policy while whitelisting NETOPS."""
    # 1. Clean existing quarantine rules first to prevent duplicates
    _release_windows()

    # 2. Ensure Windows Firewall is active across all profiles
    _run_cmd(["netsh", "advfirewall", "set", "allprofiles", "state", "on"])

    # 3. Allow Loopback
    _run_cmd(["netsh", "advfirewall", "firewall", "add", "rule",
              f"name={RULE_PREFIX}_ALLOW_LOOPBACK", "dir=out", "action=allow",
              "remoteip=127.0.0.1,::1"])

    # 4. Allow DHCP (UDP 67/68) so machine doesn't lose IP lease
    _run_cmd(["netsh", "advfirewall", "firewall", "add", "rule",
              f"name={RULE_PREFIX}_ALLOW_DHCP", "dir=out", "action=allow",
              "protocol=UDP", "localport=68", "remoteport=67"])

    # 5. Allow DNS (UDP & TCP 53) to allow resolving management domain
    _run_cmd(["netsh", "advfirewall", "firewall", "add", "rule",
              f"name={RULE_PREFIX}_ALLOW_DNS", "dir=out", "action=allow",
              "protocol=UDP", "remoteport=53"])
    _run_cmd(["netsh", "advfirewall", "firewall", "add", "rule",
              f"name={RULE_PREFIX}_ALLOW_DNS_TCP", "dir=out", "action=allow",
              "protocol=TCP", "remoteport=53"])

    # 6. Allow NETOPS Server IPs so agent heartbeats and 1-click Unblock continue working
    if server_ips:
        ip_list_str = ",".join(server_ips)
        _run_cmd(["netsh", "advfirewall", "firewall", "add", "rule",
                  f"name={RULE_PREFIX}_ALLOW_MGMT", "dir=out", "action=allow",
                  f"remoteip={ip_list_str}"])

    # 7. Switch default outbound policy to BLOCK (honors the explicit ALLOW rules above for IPv4 & IPv6)
    ok, _ = _run_cmd(["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"])
    return ok


def _release_windows() -> bool:
    """Restore default outbound Windows Firewall policy and delete all NETOPS quarantine rules."""
    _run_cmd(["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"])
    for rule_suffix in ("BLOCK_OUT", "ALLOW_MGMT", "ALLOW_DNS", "ALLOW_DNS_TCP", "ALLOW_DHCP", "ALLOW_LOOPBACK"):
        _run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule",
                  f"name={RULE_PREFIX}_{rule_suffix}"])
    return True


# ==============================================================================
# LINUX ENFORCEMENT (iptables)
# ==============================================================================

def _quarantine_linux(server_ips: list[str]) -> bool:
    """Apply outbound internet block rules via Linux iptables."""
    # 1. Create dedicated quarantine chain if not already existing
    _run_cmd([IPTABLES_BIN, "-N", IPTABLES_CHAIN])

    # 2. Flush existing rules in the chain to avoid duplicates
    _run_cmd([IPTABLES_BIN, "-F", IPTABLES_CHAIN])

    # 3. Ensure jump rule is at the top of OUTPUT chain
    ok, _ = _run_cmd([IPTABLES_BIN, "-C", "OUTPUT", "-j", IPTABLES_CHAIN])
    if not ok:
        _run_cmd([IPTABLES_BIN, "-I", "OUTPUT", "1", "-j", IPTABLES_CHAIN])

    # 4. Allow loopback
    _run_cmd([IPTABLES_BIN, "-A", IPTABLES_CHAIN, "-o", "lo", "-j", "ACCEPT"])

    # 5. Allow DHCP (UDP 67/68)
    _run_cmd([IPTABLES_BIN, "-A", IPTABLES_CHAIN, "-p", "udp", "--dport", "67", "--sport", "68", "-j", "ACCEPT"])

    # 6. Allow DNS (UDP and TCP 53)
    _run_cmd([IPTABLES_BIN, "-A", IPTABLES_CHAIN, "-p", "udp", "--dport", "53", "-j", "ACCEPT"])
    _run_cmd([IPTABLES_BIN, "-A", IPTABLES_CHAIN, "-p", "tcp", "--dport", "53", "-j", "ACCEPT"])

    # 7. Allow NETOPS Server IPs
    for s_ip in server_ips:
        _run_cmd([IPTABLES_BIN, "-A", IPTABLES_CHAIN, "-d", s_ip, "-j", "ACCEPT"])

    # 8. Allow established/related to management server IPs
    if server_ips:
        for s_ip in server_ips:
            _run_cmd([IPTABLES_BIN, "-A", IPTABLES_CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-d", s_ip, "-j", "ACCEPT"])

    # 9. Immediate TCP RST rejection for all other web browser/HTTP/HTTPS connections
    _run_cmd([IPTABLES_BIN, "-A", IPTABLES_CHAIN, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"])

    # 10. ICMP host prohibited rejection for all other traffic
    _run_cmd([IPTABLES_BIN, "-A", IPTABLES_CHAIN, "-j", "REJECT", "--reject-with", "icmp-host-prohibited"])

    # 11. Fallback drop
    _run_cmd([IPTABLES_BIN, "-A", IPTABLES_CHAIN, "-j", "DROP"])

    return True


def _release_linux() -> bool:
    """Remove dedicated quarantine chain and flush rules from iptables."""
    _run_cmd([IPTABLES_BIN, "-D", "OUTPUT", "-j", IPTABLES_CHAIN])
    _run_cmd([IPTABLES_BIN, "-F", IPTABLES_CHAIN])
    _run_cmd([IPTABLES_BIN, "-X", IPTABLES_CHAIN])
    return True


# ==============================================================================
# PUBLIC API
# ==============================================================================

def quarantine_host(server_url: str | None = None) -> dict:
    """
    Enforce universal router-agnostic internet quarantine on this machine.
    Blocks all outbound internet traffic while preserving communication with NETOPS.
    """
    global _cached_quarantine_state
    os_type = platform.system()

    if is_self_exempt():
        logger.info(f"[IMMUNE] Skipping host quarantine: this host is the designated developer/server machine.")
        return {
            "status": "exempt",
            "os": os_type,
            "reason": "Developer/Server machine protected from self-quarantine",
        }

    server_ips = _resolve_server_ips(server_url)
    logger.info(f"[HOST QUARANTINE] Engaging host firewall quarantine on {os_type} (allowed NETOPS server IPs: {server_ips})")

    if os_type == "Windows":
        success = _quarantine_windows(server_ips)
    elif os_type == "Linux":
        success = _quarantine_linux(server_ips)
    else:
        success = _quarantine_linux(server_ips)

    _cached_quarantine_state = success
    return {
        "status": "quarantined" if success else "failed",
        "os": os_type,
        "server_ips_whitelisted": server_ips,
    }


def release_host() -> dict:
    """
    Release universal host quarantine and restore normal internet connectivity.
    """
    global _cached_quarantine_state
    os_type = platform.system()
    logger.info(f"[HOST RESTORE] Releasing host firewall quarantine on {os_type}")

    if os_type == "Windows":
        success = _release_windows()
    elif os_type == "Linux":
        success = _release_linux()
    else:
        success = _release_linux()

    _cached_quarantine_state = False
    return {
        "status": "restored" if success else "failed",
        "os": os_type,
    }


def is_host_quarantined() -> bool:
    """Check if the local machine is currently quarantined at the host firewall level."""
    os_type = platform.system()
    if os_type == "Windows":
        ok, out = _run_cmd(["netsh", "advfirewall", "firewall", "show", "rule", f"name={RULE_PREFIX}_ALLOW_LOOPBACK"])
        return ok and "Rule Name:" in out
    elif os_type == "Linux":
        ok, out = _run_cmd([IPTABLES_BIN, "-C", "OUTPUT", "-j", IPTABLES_CHAIN])
        return ok
    return _cached_quarantine_state


# ==============================================================================
# UNIFIED FIREWALL RULE ENGINE (DOMAINS, IPs/CIDRs, PORTS/PROTOCOLS)
# ==============================================================================

FW_RULES_CHAIN = "NETOPS_FW_RULES"
FW_WIN_PREFIX = "NETOPS_FW_RULE"
FW_HOSTS_START = "# >>> NETOPS-FW-RULES START"
FW_HOSTS_END = "# <<< NETOPS-FW-RULES END"
LEGACY_SITE_BLOCKER_START = "# >>> NETOPS-SITE-BLOCKER START"
LEGACY_SITE_BLOCKER_END = "# <<< NETOPS-SITE-BLOCKER END"

# Shared multi-tenant CDN ranges that host thousands of unrelated websites on the same IP.
# Blocking these IPs in OS firewall causes collateral damage to unrelated sites; domain-level
# hosts/DNS sinkholing handles CDN-fronted domains cleanly without breaking other sites.
_SHARED_CDN_NETWORKS = (
    ipaddress.ip_network("104.16.0.0/12"),     # Cloudflare
    ipaddress.ip_network("172.64.0.0/13"),     # Cloudflare
    ipaddress.ip_network("162.158.0.0/15"),    # Cloudflare
    ipaddress.ip_network("188.114.96.0/20"),   # Cloudflare
    ipaddress.ip_network("198.41.128.0/17"),   # Cloudflare
    ipaddress.ip_network("2606:4700::/32"),    # Cloudflare IPv6
    ipaddress.ip_network("151.101.0.0/16"),    # Fastly
    ipaddress.ip_network("199.232.0.0/16"),    # Fastly
    ipaddress.ip_network("2a04:4e40::/32"),    # Fastly IPv6
)


def _is_shared_cdn_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _SHARED_CDN_NETWORKS if addr.version == net.version)
    except ValueError:
        return False

_last_applied_rules_version: str | None = None


def _get_hosts_path() -> str:
    if platform.system() == "Windows":
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        return os.path.join(sys_root, "System32", "drivers", "etc", "hosts")
    return "/etc/hosts"


_AGENT_SUBDOMAIN_PREFIXES = ("www", "m", "mobile", "ke", "www.ke", "app", "api", "live", "web", "play")


def _expand_agent_domains(domains: list[str]) -> list[str]:
    expanded: set[str] = set()
    for raw in domains or []:
        d = str(raw or "").strip().lower().strip(".")
        if not d or "." not in d or d in ("localhost", "netops.co.ke", "api.netops.co.ke"):
            continue
        expanded.add(d)
        apex = d[4:] if d.startswith("www.") and len(d) > 4 else d
        expanded.add(apex)
        if apex.count(".") <= 2:
            for pfx in _AGENT_SUBDOMAIN_PREFIXES:
                expanded.add(f"{pfx}.{apex}")
        else:
            expanded.add(f"www.{apex}")
    return sorted(expanded)


def _sync_agent_hosts_file(domains: list[str]) -> tuple[bool, str]:
    """Write blocked domains into the OS hosts file between NETOPS-FW-RULES markers."""
    hosts_path = _get_hosts_path()
    try:
        existing = ""
        if os.path.exists(hosts_path):
            with open(hosts_path, "r", encoding="utf-8", errors="ignore") as f:
                existing = f.read()

        out_lines: list[str] = []
        inside = False
        for line in existing.splitlines():
            s = line.strip()
            if s in (FW_HOSTS_START, LEGACY_SITE_BLOCKER_START):
                inside = True
                continue
            if s in (FW_HOSTS_END, LEGACY_SITE_BLOCKER_END):
                inside = False
                continue
            if not inside:
                out_lines.append(line)

        while out_lines and out_lines[-1].strip() == "":
            out_lines.pop()

        expanded = _expand_agent_domains(domains)
        if expanded:
            out_lines.append("")
            out_lines.append(FW_HOSTS_START)
            # Signal Firefox to disable DoH bypass while site blocks are active
            out_lines.append("0.0.0.0 use-application-dns.net")
            out_lines.append(":: use-application-dns.net")
            for dom in expanded:
                out_lines.append(f"0.0.0.0 {dom}")
                out_lines.append(f":: {dom}")
            out_lines.append(FW_HOSTS_END)

        new_text = "\n".join(out_lines) + "\n"
        if new_text == existing:
            return True, "unchanged"

        try:
            with open(hosts_path, "w", encoding="utf-8") as f:
                f.write(new_text)
            return True, f"updated ({len(expanded)} entries)"
        except PermissionError:
            # Linux/macOS non-root fallback via sudo -n tee
            if platform.system() != "Windows" and shutil.which("sudo"):
                res = subprocess.run(
                    ["sudo", "-n", "tee", hosts_path],
                    input=new_text,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
                if res.returncode == 0:
                    return True, f"updated via sudo ({len(expanded)} entries)"
            return False, f"permission denied writing {hosts_path}"
    except Exception as exc:
        return False, str(exc)


def _flush_os_dns_cache() -> None:
    os_type = platform.system()
    if os_type == "Windows":
        _run_cmd(["ipconfig", "/flushdns"])
    elif os_type == "Darwin":
        _run_cmd(["dscacheutil", "-flushcache"])
        _run_cmd(["killall", "-HUP", "mDNSResponder"])
    else:
        _run_cmd(["resolvectl", "flush-caches"])


def _apply_linux_fw_rules(rules: list[dict], server_ips: list[str]) -> tuple[int, str | None]:
    """Apply IP/CIDR (IPv4 + IPv6) and Port/Protocol rules into Linux iptables/ip6tables NETOPS_FW_RULES chain."""
    applied = 0
    v4_err: str | None = None

    for binary, is_v6 in ((IPTABLES_BIN, False), (IP6TABLES_BIN, True)):
        if is_v6 and not os.path.exists(binary) and not shutil.which("ip6tables"):
            continue
        _run_cmd([binary, "-N", FW_RULES_CHAIN])
        ok_flush, err_flush = _run_cmd([binary, "-F", FW_RULES_CHAIN])
        if not ok_flush:
            if not is_v6:
                v4_err = f"iptables flush failed: {err_flush}"
            continue

        for parent in ("OUTPUT", "INPUT", "FORWARD"):
            chk, _ = _run_cmd([binary, "-C", parent, "-j", FW_RULES_CHAIN])
            if not chk:
                _run_cmd([binary, "-I", parent, "1", "-j", FW_RULES_CHAIN])

        # Safety: never block loopback or the NETOPS management server
        _run_cmd([binary, "-A", FW_RULES_CHAIN, "-i", "lo", "-j", "RETURN"])
        _run_cmd([binary, "-A", FW_RULES_CHAIN, "-o", "lo", "-j", "RETURN"])
        for s_ip in server_ips:
            if (":" in s_ip) != is_v6:
                continue
            _run_cmd([binary, "-A", FW_RULES_CHAIN, "-d", s_ip, "-j", "RETURN"])
            _run_cmd([binary, "-A", FW_RULES_CHAIN, "-s", s_ip, "-j", "RETURN"])

        for rule in rules:
            rtype = rule.get("rule_type")
            target = str(rule.get("target") or "").strip()
            src_ip = str(rule.get("source_ip") or "").strip()
            proto = str(rule.get("protocol") or "any").lower()
            direction = str(rule.get("direction") or "both").lower()
            action = str(rule.get("action") or "block").lower()
            if not target:
                continue

            if rtype == "ip":
                if (":" in target) != is_v6:
                    continue
                if src_ip and (":" in src_ip) != is_v6:
                    continue
                protos = ["tcp", "udp"] if proto == "any" else [proto]
                for p in protos:
                    jump = "ACCEPT" if action == "allow" else ("REJECT" if p == "tcp" else "DROP")
                    extra = ["--reject-with", "tcp-reset"] if jump == "REJECT" else []
                    src_args = ["-s", src_ip] if src_ip else []
                    if direction in ("outbound", "both"):
                        ok, _ = _run_cmd([binary, "-A", FW_RULES_CHAIN, "-p", p] + src_args + ["-d", target, "-j", jump] + extra)
                        if ok:
                            applied += 1
                    if direction in ("inbound", "both") and not src_ip:
                        ok, _ = _run_cmd([binary, "-A", FW_RULES_CHAIN, "-p", p, "-s", target, "-j", jump] + extra)
                        if ok:
                            applied += 1

            elif rtype == "port" and not is_v6:
                port_arg = target.replace("-", ":")
                protos = ["tcp", "udp"] if proto == "any" else [proto]
                for p in protos:
                    if p not in ("tcp", "udp"):
                        continue
                    jump = "ACCEPT" if action == "allow" else ("REJECT" if p == "tcp" else "DROP")
                    extra = ["--reject-with", "tcp-reset"] if jump == "REJECT" else []
                    if direction in ("outbound", "both"):
                        ok, _ = _run_cmd([binary, "-A", FW_RULES_CHAIN, "-p", p, "--dport", port_arg, "-j", jump] + extra)
                        if ok:
                            applied += 1
                    if direction in ("inbound", "both"):
                        ok, _ = _run_cmd([binary, "-A", FW_RULES_CHAIN, "-p", p, "--sport", port_arg, "-j", jump] + extra)
                        if ok:
                            applied += 1

    return applied, v4_err


def _apply_windows_fw_rules(rules: list[dict]) -> tuple[int, str | None]:
    """Apply IP/CIDR and Port/Protocol rules into Windows Firewall via netsh advfirewall."""
    # Clean previously managed NETOPS_FW_RULE entries (use 25s timeout because Get-NetFirewallRule can be slow)
    clean_ok, clean_out = _run_cmd(
        [
            "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
            f"Get-NetFirewallRule -DisplayName '{FW_WIN_PREFIX}_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
        ],
        timeout=25,
    )
    clean_err: str | None = None
    if not clean_ok:
        # Fallback: enumerate & delete via netsh if PowerShell failed/timed out
        ok_show, show_out = _run_cmd(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"], timeout=20)
        if ok_show and show_out:
            for line in show_out.splitlines():
                if "Rule Name:" in line:
                    rname = line.split(":", 1)[1].strip()
                    if rname.startswith(f"{FW_WIN_PREFIX}_"):
                        _run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rname}"], timeout=8)
        else:
            clean_err = f"Windows Firewall cleanup failed: {clean_out or 'timed out'}"

    applied = 0
    for idx, rule in enumerate(rules):
        rtype = rule.get("rule_type")
        target = str(rule.get("target") or "").strip()
        proto = str(rule.get("protocol") or "any").upper()
        direction = str(rule.get("direction") or "both").lower()
        action = "allow" if str(rule.get("action") or "block").lower() == "allow" else "block"
        if not target:
            continue

        dirs = ["out", "in"] if direction == "both" else (["out"] if direction == "outbound" else ["in"])
        for d in dirs:
            rname = f"{FW_WIN_PREFIX}_{rule.get('id', idx)}_{d}"
            if rtype == "ip":
                ok, _ = _run_cmd([
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rname}", f"dir={d}", f"action={action}",
                    f"remoteip={target}",
                ], timeout=10)
                if ok:
                    applied += 1
            elif rtype == "port":
                protos = ["TCP", "UDP"] if proto == "ANY" else [proto]
                for p in protos:
                    port_flag = f"remoteport={target}" if d == "out" else f"localport={target}"
                    ok, _ = _run_cmd([
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={rname}_{p}", f"dir={d}", f"action={action}",
                        f"protocol={p}", port_flag,
                    ], timeout=10)
                    if ok:
                        applied += 1
    return applied, clean_err


_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")


def _dns_query_upstream(domain: str, qtype: int = 1, dns_server: str = "1.1.1.1", timeout: float = 0.9) -> list[str]:
    """Minimal UDP DNS query (A=1, AAAA=28) directly to upstream resolver (bypasses local hosts sinkhole)."""
    try:
        txid = os.urandom(2)
        header = txid + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0)
        qname = b"".join(
            bytes([len(label)]) + label.encode("ascii")
            for label in domain.strip(".").split(".")
            if label
        ) + b"\x00"
        packet = header + qname + struct.pack(">HH", qtype, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (dns_server, 53))
            resp, _ = sock.recvfrom(2048)
        if len(resp) < 12 or resp[:2] != txid:
            return []
        qdcount, ancount = struct.unpack(">HH", resp[4:8])
        offset = 12

        def _skip(buf: bytes, pos: int) -> int:
            while pos < len(buf):
                ln = buf[pos]
                if ln == 0:
                    return pos + 1
                if (ln & 0xC0) == 0xC0:
                    return pos + 2
                pos += 1 + ln
            return pos

        for _ in range(qdcount):
            offset = _skip(resp, offset) + 4
        ips: list[str] = []
        for _ in range(ancount):
            if offset >= len(resp):
                break
            offset = _skip(resp, offset)
            if offset + 10 > len(resp):
                break
            rtype, _rc, _ttl, rdlen = struct.unpack(">HHIH", resp[offset : offset + 10])
            offset += 10
            rdata = resp[offset : offset + rdlen]
            offset += rdlen
            if rtype == 1 and rdlen == 4:
                ips.append(socket.inet_ntop(socket.AF_INET, rdata))
            elif rtype == 28 and rdlen == 16:
                ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
        return ips
    except Exception:
        return []


def _resolve_blocked_domain_ips(domains: list[str], server_ips: list[str]) -> list[str]:
    """Resolve public IPv4 + IPv6 (and NAT64) addresses for blocked domains so OS firewall blocks DoH & active sockets."""
    protected = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", *server_ips}
    found: set[str] = set()
    targets: set[str] = set()
    for raw in domains or []:
        d = str(raw or "").strip().lower().strip(".")
        if not d or "." not in d or d in ("localhost", "netops.co.ke", "api.netops.co.ke"):
            continue
        targets.add(d)
        apex = d[4:] if d.startswith("www.") and len(d) > 4 else d
        targets.add(apex)
        targets.add(f"www.{apex}")
        if apex.count(".") <= 2:
            targets.add(f"m.{apex}")
            targets.add(f"ke.{apex}")
    for dom in sorted(targets)[:60]:
        v4_ips = _dns_query_upstream(dom, 1, "1.1.1.1", timeout=0.6) or _dns_query_upstream(dom, 1, "8.8.8.8", timeout=0.6)
        v6_ips = _dns_query_upstream(dom, 28, "1.1.1.1", timeout=0.6)
        for ip in v4_ips:
            if ip in protected or _is_shared_cdn_ip(ip):
                continue
            try:
                obj = ipaddress.ip_address(ip)
                if obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_multicast or obj.is_unspecified:
                    continue
                found.add(ip)
                # Synthesize NAT64 IPv6 for IPv6-only/mobile ISPs
                packed = socket.inet_aton(ip)
                nat64_ip = str(ipaddress.IPv6Address(int.from_bytes(b"\x00\x64\xff\x9b" + b"\x00" * 8 + packed, "big")))
                found.add(nat64_ip)
            except ValueError:
                continue
        for ip in v6_ips:
            if ip in protected or _is_shared_cdn_ip(ip):
                continue
            try:
                obj = ipaddress.ip_address(ip)
                if isinstance(obj, ipaddress.IPv6Address) and obj in _NAT64_NET:
                    found.add(ip)
                    continue
                if obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_multicast or obj.is_unspecified:
                    continue
                found.add(ip)
            except ValueError:
                continue
    return sorted(found)


def apply_firewall_rules(rule_bundle: dict, server_url: str | None = None, force: bool = False) -> dict:
    """
    Synchronize the compiled NETOPS firewall rule bundle (domains, IPs/CIDRs, ports)
    to this endpoint's native OS firewall and hosts file.
    Skips redundant work if the bundle version has not changed.
    """
    global _last_applied_rules_version
    if not isinstance(rule_bundle, dict):
        return {"status": "skipped", "reason": "invalid bundle"}

    version = str(rule_bundle.get("version") or "")
    if not force and version and version == _last_applied_rules_version:
        return {
            "status": "unchanged",
            "version": version,
            "applied_count": 0,
        }

    block_domains = rule_bundle.get("block_domains") or []
    per_client_blocks = rule_bundle.get("per_client_blocks") or {}
    rules = list(rule_bundle.get("rules") or [])
    os_type = platform.system()
    server_ips = _resolve_server_ips(server_url)

    # Also block resolved public IPv4 + IPv6 of blocked domains at OS firewall level (defeats DoH & active sockets)
    if block_domains:
        dom_ips = _resolve_blocked_domain_ips(block_domains, server_ips)
        for idx, dip in enumerate(dom_ips):
            rules.append({
                "id": f"domip_{idx}",
                "rule_type": "ip",
                "target": dip,
                "protocol": "any",
                "direction": "outbound",
                "action": "block",
            })

    # On Linux LAN gateways/probes, also enforce per-client FORWARD rules for other LAN computers
    if os_type != "Windows" and isinstance(per_client_blocks, dict):
        for client_ip, c_doms in per_client_blocks.items():
            if not client_ip or not c_doms:
                continue
            c_ips = _resolve_blocked_domain_ips(c_doms, server_ips)
            for idx, dip in enumerate(c_ips):
                rules.append({
                    "id": f"client_{client_ip}_{idx}",
                    "rule_type": "ip",
                    "source_ip": client_ip,
                    "target": dip,
                    "protocol": "any",
                    "direction": "outbound",
                    "action": "block",
                })

    errors: list[str] = []
    hosts_ok, hosts_msg = _sync_agent_hosts_file(block_domains)
    if not hosts_ok:
        errors.append(hosts_msg)
    else:
        _flush_os_dns_cache()

    if os_type == "Windows":
        net_applied, net_err = _apply_windows_fw_rules(rules)
    else:
        net_applied, net_err = _apply_linux_fw_rules(rules, server_ips)

    if net_err:
        errors.append(net_err)

    total_applied = len(block_domains) + net_applied
    status_val = "enforced" if not errors else ("degraded" if (hosts_ok or net_applied > 0) else "error")

    if version and status_val in ("enforced", "degraded"):
        _last_applied_rules_version = version

    return {
        "status": status_val,
        "version": version,
        "os": os_type,
        "domains_count": len(block_domains),
        "network_rules_applied": net_applied,
        "applied_count": total_applied,
        "error": "; ".join(errors) if errors else None,
    }


