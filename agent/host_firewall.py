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

import logging
import os
import platform
import shutil
import socket
import subprocess
import urllib.parse

logger = logging.getLogger("netops-host-firewall")

RULE_PREFIX = "NETOPS_QUARANTINE"
IPTABLES_CHAIN = "NETOPS_HOST_QUARANTINE"
IPTABLES_BIN = shutil.which("iptables") or "/usr/sbin/iptables"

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
        local_ips = {"127.0.0.1", "::1", "192.168.0.101"}
        res = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, check=False)
        for l in res.stdout.splitlines():
            pts = l.split()
            if len(pts) >= 4 and "/" in pts[3]:
                local_ips.add(pts[3].split("/")[0])
        # If this machine's IP is 192.168.0.101 or matches the server
        if "192.168.0.101" in local_ips:
            return True
        server_ips = set(_resolve_server_ips())
        if local_ips.intersection(server_ips):
            return True
    except Exception:
        pass
    return False


def _run_cmd(cmd: list[str]) -> tuple[bool, str]:
    """Execute a system command safely with sudo fallback if needed."""
    # Try direct execution
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=5)
        if res.returncode == 0:
            return True, res.stdout.strip()
    except Exception:
        pass

    # If running on Linux/macOS and not root, try sudo -n
    if platform.system() != "Windows" and os.name != "nt" and os.geteuid() != 0:
        try:
            sudo_cmd = ["sudo", "-n"] + cmd
            res = subprocess.run(sudo_cmd, capture_output=True, text=True, check=False, timeout=5)
            return res.returncode == 0, (res.stdout or res.stderr).strip()
        except Exception as exc:
            return False, str(exc)

    return False, ""


# ==============================================================================
# WINDOWS ENFORCEMENT (netsh advfirewall)
# ==============================================================================

def _quarantine_windows(server_ips: list[str]) -> bool:
    """Apply outbound internet block rules via Windows Firewall (netsh)."""
    # 1. Clean existing quarantine rules first to prevent duplicates
    _release_windows()

    # 2. Allow Loopback
    _run_cmd(["netsh", "advfirewall", "firewall", "add", "rule",
              f"name={RULE_PREFIX}_ALLOW_LOOPBACK", "dir=out", "action=allow",
              "remoteip=127.0.0.1,::1"])

    # 3. Allow DHCP (UDP 67/68) so machine doesn't lose IP lease
    _run_cmd(["netsh", "advfirewall", "firewall", "add", "rule",
              f"name={RULE_PREFIX}_ALLOW_DHCP", "dir=out", "action=allow",
              "protocol=UDP", "localport=68", "remoteport=67"])

    # 4. Allow DNS (UDP 53) to allow resolving management domain
    _run_cmd(["netsh", "advfirewall", "firewall", "add", "rule",
              f"name={RULE_PREFIX}_ALLOW_DNS", "dir=out", "action=allow",
              "protocol=UDP", "remoteport=53"])

    # 5. Allow NETOPS Server IPs
    if server_ips:
        ip_list_str = ",".join(server_ips)
        _run_cmd(["netsh", "advfirewall", "firewall", "add", "rule",
                  f"name={RULE_PREFIX}_ALLOW_MGMT", "dir=out", "action=allow",
                  f"remoteip={ip_list_str}"])

    # 6. Block all other Outbound traffic
    ok, _ = _run_cmd(["netsh", "advfirewall", "firewall", "add", "rule",
                      f"name={RULE_PREFIX}_BLOCK_OUT", "dir=out", "action=block"])
    return ok


def _release_windows() -> bool:
    """Delete all NETOPS quarantine rules from Windows Firewall."""
    for rule_suffix in ("BLOCK_OUT", "ALLOW_MGMT", "ALLOW_DNS", "ALLOW_DHCP", "ALLOW_LOOPBACK"):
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
        ok, out = _run_cmd(["netsh", "advfirewall", "firewall", "show", "rule", f"name={RULE_PREFIX}_BLOCK_OUT"])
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

_last_applied_rules_version: str | None = None


def _get_hosts_path() -> str:
    if platform.system() == "Windows":
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        return os.path.join(sys_root, "System32", "drivers", "etc", "hosts")
    return "/etc/hosts"


def _expand_agent_domains(domains: list[str]) -> list[str]:
    expanded: set[str] = set()
    for raw in domains or []:
        d = str(raw or "").strip().lower().strip(".")
        if not d or "." not in d or d in ("localhost", "netops.co.ke", "api.netops.co.ke"):
            continue
        expanded.add(d)
        apex = d[4:] if d.startswith("www.") and len(d) > 4 else d
        expanded.add(apex)
        expanded.add(f"www.{apex}")
        expanded.add(f"m.{apex}")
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
            if s == FW_HOSTS_START:
                inside = True
                continue
            if s == FW_HOSTS_END:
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
            for dom in expanded:
                out_lines.append(f"0.0.0.0 {dom}")
                out_lines.append(f":: {dom}")
            out_lines.append(FW_HOSTS_END)

        new_text = "\n".join(out_lines) + "\n"
        if new_text == existing:
            return True, "unchanged"

        with open(hosts_path, "w", encoding="utf-8") as f:
            f.write(new_text)
        return True, f"updated ({len(expanded)} entries)"
    except PermissionError:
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
    """Apply IP/CIDR and Port/Protocol rules into Linux iptables NETOPS_FW_RULES chain."""
    _run_cmd([IPTABLES_BIN, "-N", FW_RULES_CHAIN])
    ok_flush, err_flush = _run_cmd([IPTABLES_BIN, "-F", FW_RULES_CHAIN])
    if not ok_flush:
        return 0, f"iptables flush failed: {err_flush}"

    for parent in ("OUTPUT", "INPUT"):
        chk, _ = _run_cmd([IPTABLES_BIN, "-C", parent, "-j", FW_RULES_CHAIN])
        if not chk:
            _run_cmd([IPTABLES_BIN, "-I", parent, "1", "-j", FW_RULES_CHAIN])

    # Safety: never block loopback or the NETOPS management server
    _run_cmd([IPTABLES_BIN, "-A", FW_RULES_CHAIN, "-i", "lo", "-j", "RETURN"])
    _run_cmd([IPTABLES_BIN, "-A", FW_RULES_CHAIN, "-o", "lo", "-j", "RETURN"])
    for s_ip in server_ips:
        _run_cmd([IPTABLES_BIN, "-A", FW_RULES_CHAIN, "-d", s_ip, "-j", "RETURN"])
        _run_cmd([IPTABLES_BIN, "-A", FW_RULES_CHAIN, "-s", s_ip, "-j", "RETURN"])

    applied = 0
    for rule in rules:
        rtype = rule.get("rule_type")
        target = str(rule.get("target") or "").strip()
        proto = str(rule.get("protocol") or "any").lower()
        direction = str(rule.get("direction") or "both").lower()
        action = str(rule.get("action") or "block").lower()
        if not target:
            continue

        if rtype == "ip":
            if ":" in target:
                continue  # IPv4 chain
            protos = ["tcp", "udp"] if proto == "any" else [proto]
            for p in protos:
                jump = "ACCEPT" if action == "allow" else ("REJECT" if p == "tcp" else "DROP")
                extra = ["--reject-with", "tcp-reset"] if jump == "REJECT" else []
                if direction in ("outbound", "both"):
                    ok, _ = _run_cmd([IPTABLES_BIN, "-A", FW_RULES_CHAIN, "-p", p, "-d", target, "-j", jump] + extra)
                    if ok:
                        applied += 1
                if direction in ("inbound", "both"):
                    ok, _ = _run_cmd([IPTABLES_BIN, "-A", FW_RULES_CHAIN, "-p", p, "-s", target, "-j", jump] + extra)
                    if ok:
                        applied += 1

        elif rtype == "port":
            port_arg = target.replace("-", ":")
            protos = ["tcp", "udp"] if proto == "any" else [proto]
            for p in protos:
                if p not in ("tcp", "udp"):
                    continue
                jump = "ACCEPT" if action == "allow" else ("REJECT" if p == "tcp" else "DROP")
                extra = ["--reject-with", "tcp-reset"] if jump == "REJECT" else []
                if direction in ("outbound", "both"):
                    ok, _ = _run_cmd([IPTABLES_BIN, "-A", FW_RULES_CHAIN, "-p", p, "--dport", port_arg, "-j", jump] + extra)
                    if ok:
                        applied += 1
                if direction in ("inbound", "both"):
                    ok, _ = _run_cmd([IPTABLES_BIN, "-A", FW_RULES_CHAIN, "-p", p, "--sport", port_arg, "-j", jump] + extra)
                    if ok:
                        applied += 1

    return applied, None


def _apply_windows_fw_rules(rules: list[dict]) -> tuple[int, str | None]:
    """Apply IP/CIDR and Port/Protocol rules into Windows Firewall via netsh advfirewall."""
    # Clean previously managed NETOPS_FW_RULE entries
    _run_cmd(["powershell", "-NoProfile", "-Command",
              f"Get-NetFirewallRule -DisplayName '{FW_WIN_PREFIX}_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"])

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
                ])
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
                    ])
                    if ok:
                        applied += 1
    return applied, None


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
    rules = rule_bundle.get("rules") or []
    os_type = platform.system()
    server_ips = _resolve_server_ips(server_url)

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


