"""
NETOPS Safe Transparent L2 LAN Web Observer
-------------------------------------------
Provides zero-router-config, zero-endpoint-agent browsing visibility for ALL
non-quarantined devices on the same switched Ethernet / Wi-Fi subnet when the
administrator enables "Transparent L2 LAN Observer" in Web Activity Monitor.

How it works safely without disrupting user internet:
1. Enables kernel IPv4 forwarding (`net.ipv4.ip_forward = 1`) and disables
   ICMP redirects (`send_redirects = 0`) on the active LAN interface(s),
   verifying `ip_forward == 1` BEFORE sending a single ARP frame.
2. Hooks a dedicated `NETOPS_LAN_OBSERVER` iptables chain into `FORWARD`
   *after* `NETOPS_L2_QUARANTINE` / `NETOPS_FW_RULES` / `NETOPS_SITE_BLOCK`
   to ACCEPT forwarded LAN traffic (crucial when Docker/UFW sets `FORWARD`
   default policy to DROP), while keeping quarantined devices and blocked
   sites strictly enforced.
3. Gently steers traffic for approved/online LAN peers on the same subnet
   through this host (`Client <-> NETOPS <-> Router`) via periodic ARP updates,
   so `web_traffic_sniffer` passively extracts DNS, TLS SNI, QUIC/HTTP3 SNI,
   and HTTP Host headers in real time without decrypting or breaking connections.
4. Automatically restores authentic ARP tables (client + gateway), tears down
   the observer iptables chain, and restores original sysctl values on stop or exit.
"""

from __future__ import annotations

import atexit
import logging
import os
import platform
import subprocess
import threading
import time
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select

from ..database import SessionLocal
from ..models.device import Device
from .l2_quarantine import (
    IPTABLES_CHAIN as QUARANTINE_CHAIN,
    _build_arp_packet,
    _get_active_gateways,
    _get_neighbor_mac_map,
    _is_cloud_host,
    _run_iptables,
    _select_gateways_for_target,
    _send_arp_frames,
    ensure_iptables_quarantine_chain,
    is_protected,
    is_target_quarantined,
    is_valid_quarantine_ip,
)

logger = logging.getLogger("netops.lan_web_observer")

OBSERVER_IPTABLES_CHAIN = "NETOPS_LAN_OBSERVER"

_lock = threading.Lock()
_observer_running: bool = False
_observer_thread: threading.Thread | None = None
_stop_event = threading.Event()

# ip_address -> {"mac": str, "iface": str, "iface_mac": str, "gw_ip": str, "gw_mac": str}
_observed_targets: dict[str, dict[str, str]] = {}
_saved_sysctls: dict[str, str] = {}
_forwarding_enabled: bool = False
_last_error: str | None = None
_started_at: str | None = None
_last_refresh_at: str | None = None
_active_interfaces: list[str] = []


def _is_test_env() -> bool:
    return bool(os.environ.get("PYTEST_CURRENT_TEST"))


def _read_sysctl_file(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except Exception:
        return None


def _write_sysctl_file(path: str, value: str) -> bool:
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(f"{value}\n")
        return _read_sysctl_file(path) == value
    except Exception:
        pass
    # Fallback via sudo sysctl -w
    key = path.replace("/proc/sys/", "").replace("/", ".")
    for cmd in (["sysctl", "-w", f"{key}={value}"], ["sudo", "-n", "sysctl", "-w", f"{key}={value}"]):
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=2)
            if res.returncode == 0 and _read_sysctl_file(path) == value:
                return True
        except Exception:
            continue
    return False


def _enable_transparent_forwarding(interfaces: list[str]) -> tuple[bool, str | None]:
    """
    Enable IPv4 forwarding and disable ICMP redirects so forwarded client packets
    route seamlessly without internet disruption. Never proceeds unless ip_forward==1.
    """
    global _forwarding_enabled
    if _is_test_env():
        _forwarding_enabled = True
        return True, None

    if platform.system().lower() != "linux":
        return False, f"Transparent L2 kernel forwarding is supported on Linux hosts (current OS: {platform.system()})"

    ip_fwd_path = "/proc/sys/net/ipv4/ip_forward"
    orig_fwd = _read_sysctl_file(ip_fwd_path)
    if orig_fwd is not None and ip_fwd_path not in _saved_sysctls:
        _saved_sysctls[ip_fwd_path] = orig_fwd

    if orig_fwd != "1":
        if not _write_sysctl_file(ip_fwd_path, "1"):
            _forwarding_enabled = False
            return (
                False,
                "Cannot enable net.ipv4.ip_forward=1 (requires root / CAP_NET_ADMIN). "
                "Refusing to start transparent ARP forwarding to protect client internet.",
            )

    if _read_sysctl_file(ip_fwd_path) != "1":
        _forwarding_enabled = False
        return False, "Kernel IPv4 forwarding verification failed; transparent observation aborted safely."

    # Disable ICMP redirects so the kernel does not tell LAN peers to bypass our observer
    redir_paths = ["/proc/sys/net/ipv4/conf/all/send_redirects"]
    for iface in interfaces:
        redir_paths.append(f"/proc/sys/net/ipv4/conf/{iface}/send_redirects")

    for rpath in redir_paths:
        if os.path.exists(rpath):
            orig = _read_sysctl_file(rpath)
            if orig is not None and rpath not in _saved_sysctls:
                _saved_sysctls[rpath] = orig
            if orig != "0":
                _write_sysctl_file(rpath, "0")

    # Ensure quarantine chain stays BEFORE observer ACCEPT rules in FORWARD
    ensure_iptables_quarantine_chain()
    _run_iptables(["-N", OBSERVER_IPTABLES_CHAIN])
    _run_iptables(["-F", OBSERVER_IPTABLES_CHAIN])
    _run_iptables(["-A", OBSERVER_IPTABLES_CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
    for iface in interfaces:
        _run_iptables(["-A", OBSERVER_IPTABLES_CHAIN, "-i", iface, "-o", iface, "-j", "ACCEPT"])
        _run_iptables(["-A", OBSERVER_IPTABLES_CHAIN, "-i", iface, "-j", "ACCEPT"])
        _run_iptables(["-A", OBSERVER_IPTABLES_CHAIN, "-o", iface, "-j", "ACCEPT"])
    # Append at the end of FORWARD so NETOPS_L2_QUARANTINE, NETOPS_FW_RULES, NETOPS_SITE_BLOCK evaluate first
    if not _run_iptables(["-C", "FORWARD", "-j", OBSERVER_IPTABLES_CHAIN]):
        _run_iptables(["-A", "FORWARD", "-j", OBSERVER_IPTABLES_CHAIN])

    _forwarding_enabled = True
    return True, None


def _restore_forwarding_and_iptables() -> None:
    """Tear down observer iptables rules and restore original kernel sysctl values."""
    global _forwarding_enabled
    if _is_test_env():
        _forwarding_enabled = False
        _saved_sysctls.clear()
        return

    try:
        while _run_iptables(["-C", "FORWARD", "-j", OBSERVER_IPTABLES_CHAIN]):
            if not _run_iptables(["-D", "FORWARD", "-j", OBSERVER_IPTABLES_CHAIN]):
                break
        _run_iptables(["-F", OBSERVER_IPTABLES_CHAIN])
        _run_iptables(["-X", OBSERVER_IPTABLES_CHAIN])
    except Exception:
        pass

    for path, orig_val in list(_saved_sysctls.items()):
        try:
            _write_sysctl_file(path, orig_val)
        except Exception:
            pass
    _saved_sysctls.clear()
    _forwarding_enabled = False


def _collect_eligible_lan_peers(gateways: list[dict]) -> dict[str, dict[str, str]]:
    """
    Build the set of eligible non-protected, non-quarantined LAN IPv4 peers on
    active local gateway subnet(s) from both kernel neighbor table and Device DB.
    """
    if not gateways:
        return {}

    quarantined_ips: set[str] = set()
    quarantined_macs: set[str] = set()
    db_online_candidates: dict[str, str] = {}

    try:
        with SessionLocal() as db:
            devices = db.scalars(select(Device)).all()
            for dev in devices:
                ip = (dev.ip_address or "").strip()
                mac = (dev.mac_address or "").strip().upper()
                is_q = (
                    (dev.enforcement_status in ("quarantined", "isolated"))
                    or (dev.internet_access_authorized is False)
                    or (dev.approval_status in ("rejected", "blocked"))
                )
                if is_q:
                    if ip:
                        quarantined_ips.add(ip)
                    if mac:
                        quarantined_macs.add(mac)
                elif dev.status == "online" and ip and mac and len(mac) == 17:
                    db_online_candidates[ip] = mac
    except Exception as exc:
        logger.debug(f"[LAN-OBSERVER] DB device read note: {exc}")

    neigh_map = _get_neighbor_mac_map()
    candidates: dict[str, str] = dict(db_online_candidates)
    for ip, mac in neigh_map.items():
        if ip and mac and len(mac) == 17:
            candidates[ip] = mac

    eligible: dict[str, dict[str, str]] = {}
    for ip, mac in candidates.items():
        if not is_valid_quarantine_ip(ip):
            continue
        clean_mac = mac.strip().upper()
        if len(clean_mac) != 17 or clean_mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
            continue
        if is_protected(ip, clean_mac):
            continue
        if ip in quarantined_ips or clean_mac in quarantined_macs or is_target_quarantined(ip, clean_mac):
            continue

        matched_gws = _select_gateways_for_target(gateways, ip)
        if not matched_gws:
            continue
        gw = matched_gws[0]
        gw_ip = gw.get("gw_ip")
        gw_mac = gw.get("gw_mac")
        iface = gw.get("interface")
        iface_mac = gw.get("iface_mac")
        iface_ip = gw.get("iface_ip")
        if not (gw_ip and gw_mac and iface and iface_mac):
            continue
        if ip in (gw_ip, iface_ip) or clean_mac in (gw_mac.upper(), iface_mac.upper()):
            continue

        eligible[ip] = {
            "mac": clean_mac,
            "iface": iface,
            "iface_mac": iface_mac,
            "gw_ip": gw_ip,
            "gw_mac": gw_mac,
        }

    return eligible


def _send_observe_arp_for_target(ip: str, info: dict[str, str]) -> None:
    """Send bidirectional transparent forwarding ARP frames (client <-> NETOPS <-> gateway)."""
    iface = info["iface"]
    my_mac = info["iface_mac"]
    client_mac = info["mac"]
    gw_ip = info["gw_ip"]
    gw_mac = info["gw_mac"]
    frames = [
        # Tell client: gateway IP is at our MAC (unicast ARP reply)
        _build_arp_packet(my_mac, client_mac, 2, my_mac, gw_ip, client_mac, ip),
        # Tell gateway: client IP is at our MAC (unicast ARP reply)
        _build_arp_packet(my_mac, gw_mac, 2, my_mac, ip, gw_mac, gw_ip),
    ]
    _send_arp_frames(iface, frames)


def _send_restore_arp_for_target(ip: str, info: dict[str, str], burst: int = 4) -> None:
    """Restore authentic ARP mappings on both client and gateway."""
    iface = info["iface"]
    client_mac = info["mac"]
    gw_ip = info["gw_ip"]
    gw_mac = info["gw_mac"]
    frames = [
        # Tell client: gateway IP is at real gateway MAC
        _build_arp_packet(gw_mac, client_mac, 2, gw_mac, gw_ip, client_mac, ip),
        # Tell gateway: client IP is at real client MAC
        _build_arp_packet(client_mac, gw_mac, 2, client_mac, ip, gw_mac, gw_ip),
    ]
    for _ in range(max(1, burst)):
        _send_arp_frames(iface, frames)
        if burst > 1:
            time.sleep(0.05)


def _restore_all_observed_targets() -> None:
    """Restore ARP tables for every currently observed target and clear tracking."""
    with _lock:
        snapshot = dict(_observed_targets)
        _observed_targets.clear()
    for ip, info in snapshot.items():
        # Do not un-quarantine a device that transitioned to active quarantine
        if is_target_quarantined(ip, info.get("mac")):
            continue
        try:
            _send_restore_arp_for_target(ip, info, burst=4)
        except Exception as exc:
            logger.debug(f"[LAN-OBSERVER] ARP restore note for {ip}: {exc}")


def _observer_worker_loop() -> None:
    """Background loop maintaining transparent L2 forwarding observation for active LAN peers."""
    global _observer_running, _last_error, _last_refresh_at, _active_interfaces

    gateways = _get_active_gateways()
    ifaces = sorted({g["interface"] for g in gateways if g.get("interface") and g.get("gw_mac")})
    if not ifaces:
        _last_error = "No active local LAN/WLAN gateway interface detected on this host."
        _observer_running = False
        logger.warning(f"[LAN-OBSERVER] {_last_error}")
        return

    ok, err = _enable_transparent_forwarding(ifaces)
    if not ok:
        _last_error = err
        _observer_running = False
        logger.warning(f"[LAN-OBSERVER] {err}")
        return

    _active_interfaces = ifaces
    _last_error = None
    logger.info(
        f"[LAN-OBSERVER] Transparent L2 LAN web observer ACTIVE on {ifaces} "
        f"(ip_forward=1, quarantine chain preserved)."
    )

    last_discovery_ts = 0.0
    try:
        while not _stop_event.is_set() and _observer_running:
            now = time.time()
            if now - last_discovery_ts >= 10.0:
                last_discovery_ts = now
                gateways = _get_active_gateways()
                new_ifaces = sorted({g["interface"] for g in gateways if g.get("interface") and g.get("gw_mac")})
                if new_ifaces and new_ifaces != _active_interfaces:
                    _enable_transparent_forwarding(new_ifaces)
                    _active_interfaces = new_ifaces
                eligible = _collect_eligible_lan_peers(gateways)

                # Restore any peer that dropped out (unless it moved into quarantine)
                with _lock:
                    removed = {ip: info for ip, info in _observed_targets.items() if ip not in eligible}
                    _observed_targets.clear()
                    _observed_targets.update(eligible)
                    _last_refresh_at = datetime.now(timezone.utc).isoformat()

                for rem_ip, rem_info in removed.items():
                    if not is_target_quarantined(rem_ip, rem_info.get("mac")):
                        try:
                            _send_restore_arp_for_target(rem_ip, rem_info, burst=3)
                        except Exception:
                            pass

            with _lock:
                targets_snapshot = dict(_observed_targets)

            for ip, info in targets_snapshot.items():
                if _stop_event.is_set() or not _observer_running:
                    break
                if is_target_quarantined(ip, info.get("mac")):
                    with _lock:
                        _observed_targets.pop(ip, None)
                    continue
                try:
                    _send_observe_arp_for_target(ip, info)
                except Exception as send_err:
                    logger.debug(f"[LAN-OBSERVER] ARP keepalive note for {ip}: {send_err}")

            _stop_event.wait(2.5)
    finally:
        _restore_all_observed_targets()
        _restore_forwarding_and_iptables()
        _observer_running = False
        _active_interfaces = []
        logger.info("[LAN-OBSERVER] Stopped cleanly; client & gateway ARP tables restored.")


def start_lan_observer() -> dict[str, Any]:
    """Start the safe Transparent L2 LAN Observer (no-op in cloud/test environments)."""
    global _observer_running, _observer_thread, _last_error, _started_at
    if _is_test_env():
        _observer_running = True
        _last_error = None
        _started_at = datetime.now(timezone.utc).isoformat()
        return get_lan_observer_status()

    if _is_cloud_host():
        _last_error = "Running in cloud mode — Transparent LAN Observer runs on your local NETOPS agent/server."
        return get_lan_observer_status()

    # Ensure passive sniffer is also running to inspect the transparently forwarded frames
    try:
        from .web_traffic_sniffer import start_web_traffic_sniffer
        start_web_traffic_sniffer()
    except Exception:
        pass

    with _lock:
        if _observer_running and _observer_thread and _observer_thread.is_alive():
            return get_lan_observer_status()
        _stop_event.clear()
        _observer_running = True
        _last_error = None
        _started_at = datetime.now(timezone.utc).isoformat()
        _observer_thread = threading.Thread(
            target=_observer_worker_loop,
            daemon=True,
            name="netops-lan-web-observer",
        )
        _observer_thread.start()

    # Give the worker a brief moment to verify ip_forward before returning status
    time.sleep(0.15)
    return get_lan_observer_status()


def stop_lan_observer() -> dict[str, Any]:
    """Stop Transparent L2 LAN Observer and immediately restore client/gateway ARP tables."""
    global _observer_running, _observer_thread
    _observer_running = False
    _stop_event.set()
    t = _observer_thread
    if t and t.is_alive() and t is not threading.current_thread():
        t.join(timeout=3.0)
    _observer_thread = None
    _restore_all_observed_targets()
    _restore_forwarding_and_iptables()
    return get_lan_observer_status()


def get_lan_observer_status() -> dict[str, Any]:
    """Return live telemetry for Transparent L2 LAN Observer."""
    with _lock:
        ips = sorted(_observed_targets.keys())
    return {
        "active": bool(_observer_running and not _is_cloud_host()),
        "cloud_mode": _is_cloud_host(),
        "forwarding_enabled": bool(_forwarding_enabled),
        "observed_devices_count": len(ips),
        "observed_ips": ips,
        "interfaces": list(_active_interfaces),
        "started_at": _started_at,
        "last_refresh_at": _last_refresh_at,
        "last_error": _last_error,
    }


atexit.register(stop_lan_observer)
