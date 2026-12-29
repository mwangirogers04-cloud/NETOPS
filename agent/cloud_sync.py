#!/usr/bin/env python3
"""
NETOPS Local Network Cloud Sync Daemon
---------------------------------------
Continuously monitors local physical network interfaces (wlan0, eth0)
on this machine and pushes live active devices to the cloud-hosted
NETOPS management console (https://api.netops.co.ke).

This ensures that remote users logging into https://www.netops.co.ke
always see the real-time online status and inventory of physical network devices.
"""

import argparse
import atexit
import json
import logging
import os
import platform
import select as py_select
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

# Ensure NETOPS root is on sys.path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

env_file = os.path.join(PROJECT_ROOT, ".env")
if os.path.exists(env_file):
    try:
        from dotenv import load_dotenv
        load_dotenv(env_file)
    except Exception:
        pass

from backend.app.services.discovery import (
    classify_device,
    detect_local_subnets,
    discover_devices,
)
from backend.app.services.hostname_utils import (
    build_synthetic_hostname,
    reconcile_hostname_for_ip,
)
from backend.app.services.l2_quarantine import (
    quarantine_device_l2,
    restore_device_l2,
    is_protected,
    is_target_quarantined,
    is_valid_quarantine_ip,
)
from backend.app.services.site_blocker import apply_blocked_domains
from backend.app.services.lan_web_observer import (
    get_lan_observer_status,
    start_lan_observer,
    stop_lan_observer,
)
from backend.app.services.web_traffic_sniffer import (
    _capture_interfaces,
    _enable_promiscuous,
    _normalize_client_ip_and_mac,
    parse_ethernet_frame_web_activity,
)
try:
    from . import host_firewall
except ImportError:
    try:
        import host_firewall
    except ImportError:
        host_firewall = None
from backend.app.services.sophos_enforcement import (
    is_sophos_configured,
    sophos_block_device,
    sophos_allow_device,
)
from backend.app.services.router.manager import get_active_router_driver

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("netops-cloud-sync")


def get_active_interfaces():
    """Dynamically detect available physical private LAN / WLAN interfaces on this host."""
    try:
        subnets_info = detect_local_subnets()
        detected = [
            item["interface"]
            for item in subnets_info.get("interfaces", [])
            if item.get("interface") and not item.get("is_virtual")
        ]
        if detected:
            # Preserve order while deduplicating
            return list(dict.fromkeys(detected))
    except Exception:
        pass
    interfaces = []
    if os.path.isdir("/sys/class/net"):
        for iface in sorted(os.listdir("/sys/class/net")):
            if iface == "lo" or iface.startswith(("docker", "br-", "veth", "virbr", "tun", "tap", "wg", "tailscale", "ppp")):
                continue
            interfaces.append(iface)
    return interfaces or ["wlan0", "eth0"]


def sweep_local_interfaces(target_interface: str | None = None, target_network: str | None = None):
    """Discover active devices on all local private LAN/WLAN interfaces."""
    subnets_info = detect_local_subnets()
    all_devices = []
    seen_macs = set()

    ifaces = get_active_interfaces()
    if target_interface and target_interface != "all" and target_interface in ifaces:
        ifaces = [target_interface]

    for iface in ifaces:
        net = target_network or subnets_info.get("default_network") or "192.168.0.0/24"
        if not target_network:
            for if_info in subnets_info.get("interfaces", []):
                if if_info.get("interface") == iface and if_info.get("network"):
                    net = if_info["network"]
                    break

        try:
            devs = discover_devices(net, interface=iface)
            for d in devs:
                mac = (d.get("mac_address") or "").upper()
                if not mac or mac in seen_macs:
                    continue
                seen_macs.add(mac)
                d["network_interface"] = iface
                d["interface"] = iface

                # Classify if unknown
                if not d.get("device_type") or d.get("device_type") == "unknown":
                    d["device_type"] = classify_device(
                        hostname=d.get("hostname"),
                        vendor=d.get("vendor"),
                        mac_address=mac,
                    )

                # Reconcile hostname with discovered IP (syncing synthetic HOST-/Phone- names, preserving real names)
                d["hostname"] = reconcile_hostname_for_ip(
                    current_hostname=None,
                    incoming_hostname=d.get("hostname"),
                    ip_address=d.get("ip_address"),
                    device_type=d.get("device_type"),
                    mac_address=mac,
                    default_when_empty=(d.get("device_type") == "phone"),
                )

                all_devices.append(d)
        except Exception as exc:
            logger.warning(f"Error sweeping {iface}: {exc}")

    return all_devices


def _merge_quick_and_cached_devices(
    cached_devices: list[dict],
    quick_devs: list[dict],
    truly_failed_ips: set[str],
) -> list[dict]:
    """
    Merge deep-swept cached devices with rapid kernel neighbor entries without mutating
    the cache in place, ensuring synthetic HOST-/Phone- hostnames always match the
    latest active IP and preventing stale IP collisions across different MACs.
    """
    mac_map: dict[str, dict] = {}
    quick_ip_owner: dict[str, str] = {}
    for qd in quick_devs:
        q_mac = (qd.get("mac_address") or "").upper()
        q_ip = (qd.get("ip_address") or "").strip()
        if q_mac and q_ip:
            quick_ip_owner[q_ip] = q_mac

    for d in cached_devices:
        mac = (d.get("mac_address") or "").upper()
        ip = (d.get("ip_address") or "").strip()
        if not mac or ip in truly_failed_ips:
            continue
        # If another MAC now owns this IP in the live kernel table, do not propagate stale IP
        if ip and ip in quick_ip_owner and quick_ip_owner[ip] != mac:
            continue
        entry = dict(d)
        entry["mac_address"] = mac
        entry["hostname"] = reconcile_hostname_for_ip(
            current_hostname=entry.get("hostname"),
            incoming_hostname=None,
            ip_address=entry.get("ip_address"),
            device_type=entry.get("device_type"),
            mac_address=mac,
            default_when_empty=False,
        )
        mac_map[mac] = entry

    for qd in quick_devs:
        mac = (qd.get("mac_address") or "").upper()
        if not mac:
            continue
        new_ip = (qd.get("ip_address") or "").strip() or None
        if mac not in mac_map:
            entry = dict(qd)
            entry["mac_address"] = mac
            entry["hostname"] = reconcile_hostname_for_ip(
                current_hostname=None,
                incoming_hostname=entry.get("hostname"),
                ip_address=new_ip,
                device_type=entry.get("device_type"),
                mac_address=mac,
                default_when_empty=True,
            )
            mac_map[mac] = entry
        else:
            entry = mac_map[mac]
            entry["status"] = "online"
            effective_ip = new_ip or entry.get("ip_address")
            entry["ip_address"] = effective_ip
            if qd.get("network_interface"):
                entry["network_interface"] = qd["network_interface"]
                entry["interface"] = qd["network_interface"]
            entry["hostname"] = reconcile_hostname_for_ip(
                current_hostname=entry.get("hostname"),
                incoming_hostname=qd.get("hostname"),
                ip_address=effective_ip,
                device_type=entry.get("device_type"),
                mac_address=mac,
                default_when_empty=False,
            )

    return list(mac_map.values())


def _get_quick_kernel_devices() -> list[dict]:
    """Fast extraction of active LAN devices from kernel neighbor table and ARP cache (< 5ms)."""
    state_priority = {
        "PERMANENT": 4,
        "REACHABLE": 3,
        "DELAY": 2,
        "PROBE": 2,
        "STALE": 1,
    }
    by_mac: dict[str, tuple[int, dict]] = {}

    # 1. ip neigh — prioritize active states (REACHABLE/PERMANENT) over STALE entries
    # so a MAC whose DHCP IP changed never sticks to its old STALE IP.
    try:
        res = subprocess.run(
            ["ip", "-4", "neigh", "show"],
            capture_output=True,
            text=True,
            check=False,
            timeout=1,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and "lladdr" in parts and "dev" in parts:
                state = parts[-1].upper() if len(parts) > parts.index("lladdr") + 1 else ""
                if state in ("FAILED", "INCOMPLETE"):
                    continue
                prio = state_priority.get(state, 1)
                ip = parts[0]
                mac = parts[parts.index("lladdr") + 1].upper()
                iface = parts[parts.index("dev") + 1]
                if mac and len(mac) == 17 and is_valid_quarantine_ip(ip):
                    existing = by_mac.get(mac)
                    if existing is None or prio > existing[0]:
                        by_mac[mac] = (
                            prio,
                            {
                                "ip_address": ip,
                                "mac_address": mac,
                                "hostname": build_synthetic_hostname(ip, mac_address=mac),
                                "network_interface": iface,
                                "interface": iface,
                                "status": "online",
                            },
                        )
    except Exception:
        pass

    # Deduplicate by IP across MACs (if an IP moved from one MAC to another, keep highest priority)
    best_by_ip: dict[str, tuple[int, str]] = {}
    for mac, (prio, dev) in by_mac.items():
        ip = dev["ip_address"]
        prev = best_by_ip.get(ip)
        if prev is None or prio > prev[0]:
            best_by_ip[ip] = (prio, mac)
    winning_macs = {mac for _, mac in best_by_ip.values()}
    devices = [dev for mac, (_, dev) in by_mac.items() if mac in winning_macs]
    seen = set(winning_macs)

    # 2. /proc/net/arp fallback
    if not devices and os.path.exists("/proc/net/arp"):
        try:
            with open("/proc/net/arp", "r", encoding="utf-8") as f:
                lines = f.readlines()[1:]
            for line in lines:
                parts = line.split()
                if len(parts) >= 6:
                    ip, mac, iface = parts[0], parts[3].upper(), parts[5]
                    if len(mac) == 17 and mac != "00:00:00:00:00:00" and mac not in seen and is_valid_quarantine_ip(ip):
                        seen.add(mac)
                        devices.append({
                            "ip_address": ip,
                            "mac_address": mac,
                            "hostname": build_synthetic_hostname(ip, mac_address=mac),
                            "network_interface": iface,
                            "interface": iface,
                            "status": "online",
                        })
        except Exception:
            pass

    return devices


_cached_devices: list[dict] = []
_devices_lock = threading.Lock()
_LOCAL_DB_OVERRIDE = os.environ.get("NETOPS_LOCAL_DB_OVERRIDE", "").lower() in ("1", "true", "yes")
_locally_quarantined_ips: set[str] = set()
_synced_router_quarantined_ips: set[str] = set()
_synced_router_allowed_ips: set[str] = set()
_enforcement_initialized: bool = False
_handled_reboot_job_ids: set[int] = set()


def _get_local_db_devices() -> dict[str, dict]:
    """Retrieve device approval and authorization status from local database only when explicitly enabled."""
    if not _LOCAL_DB_OVERRIDE:
        return {}
    local_devs = {}
    try:
        from backend.app.database import SessionLocal
        from backend.app.models.device import Device
        from sqlalchemy import select
        with SessionLocal() as db:
            devs = db.scalars(select(Device)).all()
            for d in devs:
                mac = (d.mac_address or "").replace(":", "").replace("-", "").upper()
                if mac:
                    local_devs[mac] = {
                        "id": d.id,
                        "ip_address": d.ip_address,
                        "mac_address": d.mac_address,
                        "approval_status": d.approval_status,
                        "internet_access_authorized": d.internet_access_authorized,
                        "enforcement_status": d.enforcement_status,
                        "vlan_id": d.vlan_id,
                    }
    except Exception as exc:
        logger.debug("Local DB query note in cloud_sync: %s", exc)
    return local_devs


def _report_job_status_to_cloud(
    server_url: str,
    job_id: int,
    status: str,
    progress_percent: int = 100,
    log_output: str | None = None,
    error_message: str | None = None,
    token: str | None = None,
):
    """Callback to report job execution progress or completion to cloud console."""
    endpoint = f"{server_url.rstrip('/')}/endpoint-updates/jobs/{job_id}/status"
    payload = {
        "status": status,
        "progress_percent": progress_percent,
        "log_output": log_output,
        "error_message": error_message,
    }
    data = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0 NETOPS/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        req = urllib.request.Request(endpoint, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=12) as resp:
            pass
    except Exception as exc:
        logger.warning(f"[RebootWorker] Could not report job #{job_id} status to cloud: {exc}")


def _handle_reboot_commands(server_url: str, reboot_commands: list[dict], token: str | None = None):
    """Execute pending reboot jobs for on-prem endpoints or local host."""
    global _handled_reboot_job_ids
    for cmd in reboot_commands:
        job_id = cmd.get("job_id")
        if not job_id or job_id in _handled_reboot_job_ids:
            continue
        _handled_reboot_job_ids.add(job_id)

        target_ip = (cmd.get("ip_address") or "").strip()
        target_mac = (cmd.get("mac_address") or "").replace(":", "").replace("-", "").upper()
        target_host = (cmd.get("hostname") or "endpoint").strip()
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")

        # Discover all IPs and MACs belonging to this host machine running the agent
        local_ips = {"127.0.0.1", "localhost"}
        try:
            res = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, check=False)
            for l in res.stdout.splitlines():
                pts = l.split()
                if len(pts) >= 4 and "/" in pts[3]:
                    local_ips.add(pts[3].split("/")[0])
        except Exception:
            pass

        local_macs = set()
        try:
            res = subprocess.run(["ip", "link", "show"], capture_output=True, text=True, check=False)
            for l in res.stdout.splitlines():
                pts = l.strip().split()
                if len(pts) >= 2 and pts[0] == "link/ether":
                    local_macs.add(pts[1].replace(":", "").replace("-", "").upper())
        except Exception:
            pass

        local_hostnames = {
            socket.gethostname().lower(),
            platform.node().lower(),
            "kali",
            "localhost",
        }

        is_this_host = (
            (target_ip and target_ip in local_ips)
            or (target_mac and target_mac in local_macs)
            or (target_host and target_host.lower() in local_hostnames)
        )

        if is_this_host:
            logger.info(f"[🔄 REBOOT] Received restart command for this host ({target_host} / {target_ip}). Executing system reboot...")
            _report_job_status_to_cloud(
                server_url=server_url,
                job_id=job_id,
                status="COMPLETED",
                progress_percent=100,
                log_output=(
                    f"[{now_str}] Local system restart instruction acknowledged by agent host ({target_host} / {target_ip}).\n"
                    f"[{now_str}] Dispatching local system command: shutdown -r +1 'NETOPS System Update Reboot'"
                ),
                token=token,
            )
            try:
                subprocess.Popen(["shutdown", "-r", "+1", "NETOPS System Update Reboot"])
            except Exception as e:
                logger.error(f"[!] Local reboot failed: {e}")
        else:
            logger.info(f"[🔄 REBOOT] Attempting remote LAN reboot for {target_host} ({target_ip})...")
            reboot_ok = False
            diag = None
            if target_ip:
                try:
                    res = subprocess.run(
                        ["net", "rpc", "shutdown", "-I", target_ip, "-U", "%", "-t", "5", "-f"],
                        capture_output=True,
                        text=True,
                        timeout=8,
                        check=False,
                    )
                    if res.returncode == 0:
                        reboot_ok = True
                    else:
                        diag = res.stderr.strip() or res.stdout.strip()
                except subprocess.TimeoutExpired:
                    diag = "Connection timed out (Port 445/135 filtered by Windows Defender Firewall)"
                except Exception as ex:
                    diag = str(ex)

            if reboot_ok:
                logger.info(f"[✓] Remote reboot signal delivered to {target_host} ({target_ip}).")
                _report_job_status_to_cloud(
                    server_url=server_url,
                    job_id=job_id,
                    status="COMPLETED",
                    progress_percent=100,
                    log_output=f"[{now_str}] Remote endpoint {target_host} ({target_ip}) accepted reboot signal via Windows RPC.",
                    token=token,
                )
            else:
                err_msg = diag or "Endpoint rejected remote RPC shutdown"
                guidance = (
                    f"Remote endpoint {target_host} ({target_ip}) rejected network shutdown: {err_msg}.\n"
                    f"To reboot remote Windows endpoints over the network:\n"
                    f"  1. Run the NETOPS Windows Agent on that PC (python agent/windows/update_monitor.py), OR\n"
                    f"  2. Configure Administrator credentials and allow remote RPC in Windows Defender Firewall."
                )
                logger.warning(f"[!] Remote reboot failed for {target_ip}: {err_msg}")
                _report_job_status_to_cloud(
                    server_url=server_url,
                    job_id=job_id,
                    status="FAILED",
                    progress_percent=100,
                    error_message=err_msg,
                    log_output=f"[{now_str}] {guidance}",
                    token=token,
                )


_handled_update_job_ids: set = set()
_update_jobs_lock = threading.Lock()
_update_exec_lock = threading.Lock()


def _is_this_host(cmd: dict) -> bool:
    """True if a job targets the machine this agent runs on (hostname, IP or MAC)."""
    host = (cmd.get("hostname") or "").strip().lower()
    ip = (cmd.get("ip_address") or "").strip()
    mac = (cmd.get("mac_address") or "").replace(":", "").replace("-", "").upper()
    if host and host in {socket.gethostname().lower(), platform.node().lower()}:
        return True
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, check=False).stdout
        if ip and any(p.split("/")[0] == ip for l in out.splitlines() for p in l.split()[3:4]):
            return True
        out = subprocess.run(["ip", "link", "show"], capture_output=True, text=True, check=False).stdout
        for l in out.splitlines():
            pts = l.strip().split()
            if mac and len(pts) >= 2 and pts[0] == "link/ether" and pts[1].replace(":", "").upper() == mac:
                return True
    except Exception:
        pass
    return False


def _handle_update_commands(server_url: str, update_commands: list[dict], token: str | None = None):
    """Install OS package updates locally on Linux when the cloud queued a job for this host."""
    if platform.system() != "Linux":
        return
    for cmd in update_commands:
        job_id = cmd.get("job_id")
        if not job_id or not _is_this_host(cmd):
            continue
        with _update_jobs_lock:
            if job_id in _handled_update_job_ids:
                continue
            _handled_update_job_ids.add(job_id)

        if os.geteuid() != 0:
            _report_job_status_to_cloud(
                server_url, job_id, "FAILED", 100,
                log_output="Agent is not running as root; cannot install packages. Restart the agent with sudo.",
                error_message="Agent lacks root privileges",
                token=token,
            )
            continue

        if shutil.which("apt-get"):
            steps = [
                ["apt-get", "-o", "DPkg::Lock::Timeout=300", "update"],
                [
                    "apt-get",
                    "-o", "DPkg::Lock::Timeout=300",
                    "-o", "Dpkg::Options::=--force-confdef",
                    "-o", "Dpkg::Options::=--force-confold",
                    "-y", "--with-new-pkgs", "upgrade",
                ],
            ]
        elif shutil.which("dnf"):
            steps = [["dnf", "-y", "upgrade"]]
        elif shutil.which("yum"):
            steps = [["yum", "-y", "update"]]
        else:
            _report_job_status_to_cloud(
                server_url, job_id, "FAILED", 100,
                error_message="No supported package manager (apt/dnf/yum) found", token=token,
            )
            continue

        logger.info(f"[UPDATE] Installing updates for job #{job_id}...")
        _report_job_status_to_cloud(server_url, job_id, "IN_PROGRESS", 25,
                                    log_output="Agent accepted update job; installing packages.", token=token)
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        output = ""
        try:
            with _update_exec_lock:
                for step in steps:
                    res = subprocess.run(step, capture_output=True, text=True, timeout=1800, env=env, check=False)
                    output += res.stdout[-500:] + res.stderr[-300:]
                    if res.returncode != 0:
                        raise RuntimeError(f"`{' '.join(step)}` exited with code {res.returncode}")
            _report_job_status_to_cloud(server_url, job_id, "COMPLETED", 100,
                                        log_output=f"Packages upgraded via native package manager.\n{output[-600:]}",
                                        token=token)
        except Exception as exc:
            _report_job_status_to_cloud(server_url, job_id, "FAILED", 100,
                                        log_output=output[-600:], error_message=str(exc), token=token)


def _background_discovery_sweep(interval: float = 45.0):
    """Background worker that executes deep subnet discovery without blocking enforcement polling."""
    global _cached_devices
    while True:
        try:
            devs = sweep_local_interfaces()
            if devs:
                with _devices_lock:
                    _cached_devices = devs
                logger.info(f"[Sweeper] Deep interface sweep refreshed {len(devs)} active device(s).")
        except Exception as exc:
            logger.warning(f"[Sweeper] Background sweep note: {exc}")

        time.sleep(interval)


def sync_to_cloud(
    server_url: str,
    devices: list,
    token: str | None = None,
    network_name: str = "Home Network",
    scan_request_id: str | None = None,
) -> bool:
    """Send live discovered devices to NETOPS cloud endpoint and enforce policies rapidly."""
    global _locally_quarantined_ips, _enforcement_initialized
    endpoint = f"{server_url.rstrip('/')}/discovery/agent-sync"
    subnets_info = detect_local_subnets()
    detected_network = subnets_info.get("default_network") or "192.168.0.0/24"
    effective_site = network_name
    if not effective_site or effective_site == "Home Network":
        if subnets_info.get("active_ssid") and not detected_network.startswith("192.168.0."):
            effective_site = f"Wi-Fi ({subnets_info['active_ssid']})"
        elif not detected_network.startswith("192.168.0."):
            effective_site = f"Network ({detected_network})"

    host_name = socket.gethostname() or platform.node() or "netops-host"
    agent_id = f"sync-{host_name}"
    payload = {
        "network": detected_network,
        "interface": "all",
        "network_name": effective_site,
        "devices": devices,
        "agent_id": agent_id,
        "hostname": host_name,
        "os_name": f"{platform.system()} {platform.release()}",
        "interfaces": [i for i in subnets_info.get("interfaces", []) if not i.get("is_virtual")],
        "default_gateway": subnets_info.get("default_gateway"),
        "active_ssid": subnets_info.get("active_ssid"),
        "scan_request_id": scan_request_id,
    }
    data = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 NETOPS/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(endpoint, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode())
            quarantined = body.get("quarantined_devices", [])
            allowed = body.get("allowed_devices", [])

            current_quarantined_map = {
                d["ip_address"]: d
                for d in quarantined
                if d.get("ip_address") and d.get("mac_address") and not is_protected(d.get("ip_address"), d.get("mac_address"))
            }
            current_quarantined_ips = set(current_quarantined_map.keys())
            current_allowed_map = {
                d["ip_address"]: d
                for d in allowed
                if d.get("ip_address") and d.get("mac_address") and d.get("ip_address") not in current_quarantined_ips
            }

            # 0. Universal Host Firewall Protection: the machine running NETOPS cloud_sync must NEVER be self-quarantined
            if host_firewall is not None:
                try:
                    if host_firewall.is_host_quarantined():
                        logger.info("[🛡️ NETOPS HOST PROTECTED] This machine is running NETOPS. Releasing host firewall quarantine...")
                        host_firewall.release_host()
                except Exception:
                    pass

            # Reconcile local DB states so locally allowed devices are never re-quarantined
            local_db_devs = _get_local_db_devices()
            locally_allowed_ips = set()
            for ld in local_db_devs.values():
                if ld.get("approval_status") == "approved" and ld.get("internet_access_authorized") is True:
                    if ld.get("ip_address"):
                        locally_allowed_ips.add(ld["ip_address"])

            # 1. Immediate Layer-2 Restoration for allowed devices (unblock + authentic GARP restoration)
            for ip, dev in current_allowed_map.items():
                if ip in current_quarantined_ips and ip not in locally_allowed_ips:
                    continue
                mac = dev.get("mac_address")
                dev_iface = dev.get("network_interface") or dev.get("interface")
                if ip in _locally_quarantined_ips or is_target_quarantined(ip, mac):
                    try:
                        restore_device_l2(ip, mac, burst=5, interface="all")
                        _locally_quarantined_ips.discard(ip)
                        logger.info(f"[⚡ RESTORED] Rapid ARP unpoisoning & unblocking for {ip} ({mac})")
                    except Exception as r_exc:
                        logger.debug(f"L2 restore call for {ip} note: {r_exc}")

            # 2. Immediate Layer-2 Quarantine for quarantined devices (block + continuous poison)
            for ip, dev in current_quarantined_map.items():
                mac = dev.get("mac_address")
                mac_clean = (mac or "").replace(":", "").replace("-", "").upper()
                if is_protected(ip, mac):
                    continue

                # If device is approved & authorized in local DB, do not re-quarantine it!
                # The cloud (Render) is the single source of truth. The laptop's local DB is only
                # honoured when explicitly enabled (NETOPS_LOCAL_DB_OVERRIDE=true).
                is_local_approved = _LOCAL_DB_OVERRIDE and (
                    ip in locally_allowed_ips
                    or (
                        mac_clean in local_db_devs
                        and local_db_devs[mac_clean].get("approval_status") == "approved"
                        and local_db_devs[mac_clean].get("internet_access_authorized") is True
                    )
                )
                if is_local_approved:
                    if ip in _locally_quarantined_ips or is_target_quarantined(ip, mac):
                        try:
                            restore_device_l2(ip, mac, burst=5, interface="all")
                            _locally_quarantined_ips.discard(ip)
                            logger.info(f"[⚡ LOCAL-ALLOWED] Device {ip} ({mac}) is approved locally; restored L2 access.")
                        except Exception:
                            pass
                    continue

                dev_iface = dev.get("network_interface") or dev.get("interface")
                if ip not in _locally_quarantined_ips or not is_target_quarantined(ip, mac):
                    try:
                        quarantine_device_l2(ip, mac, burst=5, interface=dev_iface)
                        _locally_quarantined_ips.add(ip)
                        logger.info(f"[🔒 QUARANTINED] Rapid L2 ARP poison & blocking enforced for {ip} ({mac})")
                    except Exception as q_exc:
                        logger.debug(f"L2 quarantine call for {ip} note: {q_exc}")

            if not _enforcement_initialized:
                logger.info(
                    f"[✓] Initial cloud sync complete: {len(devices)} device(s) reported | "
                    f"quarantined={len(current_quarantined_map)} | allowed={len(current_allowed_map)}"
                )
                _enforcement_initialized = True

            # 2b. Real-time Site Blocking Enforcement (/etc/hosts + iptables/ip6tables)
            blocked_domains_payload = body.get("blocked_domains")
            if isinstance(blocked_domains_payload, list):
                def _apply_site_blocks_async(dom_list):
                    try:
                        res = apply_blocked_domains(dom_list)
                        if res.get("status") == "applied":
                            logger.info(
                                f"[🚫 SITE BLOCKER] Enforced {res.get('domains_count', 0)} blocked site(s) "
                                f"(hosts={res.get('hosts_detail')}, firewall_ips={res.get('blocked_ips_count', 0)})"
                            )
                    except Exception as sb_err:
                        logger.debug(f"Site blocker sync note: {sb_err}")

                threading.Thread(
                    target=_apply_site_blocks_async,
                    args=(list(blocked_domains_payload),),
                    daemon=True,
                    name="NetopsCloudSiteBlocker",
                ).start()

            # 2c. Sync Transparent L2 LAN Web Observer preference from cloud console
            web_mon = body.get("web_monitoring")
            if isinstance(web_mon, dict):
                _apply_cloud_web_monitoring_mode(web_mon)

            # 3. Synchronize external hardware firewall (Sophos) & local router asynchronously
            def _sync_hardware_async(q_list, a_list):
                global _synced_router_quarantined_ips, _synced_router_allowed_ips
                # A. Router-level enforcement (Tenda, TP-Link, MikroTik, Universal Engine)
                try:
                    router_drv = get_active_router_driver()
                    for d in q_list:
                        ip_d = d.get("ip_address")
                        mac_d = d.get("mac_address")
                        if ip_d and mac_d and ip_d not in _synced_router_quarantined_ips:
                            try:
                                router_drv.block_device(ip_d, mac_d)
                                _synced_router_quarantined_ips.add(ip_d)
                                _synced_router_allowed_ips.discard(ip_d)
                            except Exception:
                                pass
                    for d in a_list:
                        ip_d = d.get("ip_address")
                        mac_d = d.get("mac_address")
                        if ip_d and mac_d and ip_d not in _synced_router_allowed_ips:
                            try:
                                router_drv.allow_device(ip_d, mac_d)
                                _synced_router_allowed_ips.add(ip_d)
                                _synced_router_quarantined_ips.discard(ip_d)
                            except Exception:
                                pass
                except Exception as r_err:
                    logger.debug("Router sync notice: %s", r_err)

                # B. Firewall enforcement (Sophos)
                if is_sophos_configured():
                    for d in q_list:
                        ip_d = d.get("ip_address")
                        if ip_d:
                            try:
                                sophos_block_device(ip_d)
                            except Exception:
                                pass
                    for d in a_list:
                        ip_d = d.get("ip_address")
                        if ip_d:
                            try:
                                sophos_allow_device(ip_d)
                            except Exception:
                                pass

            threading.Thread(
                target=_sync_hardware_async,
                args=(quarantined, allowed),
                daemon=True,
                name="HardwareSyncWorker",
            ).start()

            # 4. Handle remote & local machine reboot instructions from central console
            reboot_commands = body.get("reboot_commands", [])
            if reboot_commands:
                threading.Thread(
                    target=_handle_reboot_commands,
                    args=(server_url, reboot_commands, token),
                    daemon=True,
                    name="RebootWorker",
                ).start()

            update_commands = body.get("update_commands", [])
            if update_commands:
                threading.Thread(
                    target=_handle_update_commands,
                    args=(server_url, update_commands, token),
                    daemon=True,
                    name="UpdateWorker",
                ).start()

            # 5. Handle on-demand Scan triggers from the NETOPS browser UI
            scan_commands = body.get("scan_commands", [])
            if scan_commands:
                def _run_ondemand_scan(cmd):
                    global _cached_devices
                    try:
                        logger.info(
                            f"[⚡ ON-DEMAND SCAN] Triggered from web console: "
                            f"network={cmd.get('network')} iface={cmd.get('interface')}"
                        )
                        fresh_devs = sweep_local_interfaces(
                            target_interface=cmd.get("interface"),
                            target_network=cmd.get("network"),
                        )
                        with _devices_lock:
                            _cached_devices = fresh_devs
                        sync_to_cloud(
                            server_url,
                            fresh_devs,
                            token=token,
                            network_name=cmd.get("network_name") or effective_site,
                            scan_request_id=cmd.get("scan_request_id"),
                        )
                    except Exception as scan_exc:
                        logger.warning(f"[OnDemandScan] Error: {scan_exc}")

                for sc in scan_commands:
                    threading.Thread(
                        target=_run_ondemand_scan,
                        args=(sc,),
                        daemon=True,
                        name="OnDemandScanWorker",
                    ).start()

            return True
    except urllib.error.HTTPError as err:
        logger.error(f"[!] Cloud sync HTTP {err.code}: {err.read().decode()}")
        return False
    except Exception as exc:
        logger.error(f"[!] Cloud sync failed: {exc}")
        return False


_last_synced_web_log_id = 0
_last_synced_web_ts = None
_web_sync_lock = threading.Lock()
_force_lan_observer = False
_lan_observer_desired = False
_lan_sniffer_started = False
_lan_sniffer_stop = threading.Event()
_live_web_buffer_lock = threading.Lock()
# (client_ip, protocol) -> {"mac": str|None, "domains": set[str]}
_live_web_buffer: dict[tuple[str, str], dict] = {}
_live_web_dedup: dict[tuple[str, str], float] = {}


def _apply_cloud_web_monitoring_mode(web_mon: dict) -> None:
    """Start or stop local Transparent L2 LAN Observer to match the cloud WebFilterPolicy."""
    global _lan_observer_desired
    want_observer = bool(_force_lan_observer or web_mon.get("lan_observer_enabled", False))
    if want_observer == _lan_observer_desired:
        return
    _lan_observer_desired = want_observer
    try:
        if want_observer:
            st = start_lan_observer()
            if st.get("active"):
                logger.info(
                    f"[🌐 LAN-OBSERVER] Activated Transparent L2 LAN Observer on {st.get('interfaces')} "
                    "(safe IP forwarding enabled)."
                )
            else:
                logger.warning(f"[🌐 LAN-OBSERVER] Could not activate: {st.get('last_error')}")
        else:
            stop_lan_observer()
            logger.info("[🌐 LAN-OBSERVER] Disabled per cloud policy; client ARP tables restored.")
    except Exception as exc:
        logger.warning(f"[🌐 LAN-OBSERVER] Mode switch error: {exc}")


def _cloud_sync_lan_sniffer_loop() -> None:
    """
    Lightweight raw-socket passive sniffer inside cloud_sync.py so LAN peer DNS,
    TLS SNI, QUIC/HTTP3 SNI, and HTTP Host queries reach the cloud dashboard even
    when no local NETOPS backend server or PostgreSQL instance is running.
    """
    sockets: list[socket.socket] = []
    for iface in _capture_interfaces():
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            sock.bind((iface, 0))
            _enable_promiscuous(sock, iface)
            sock.setblocking(False)
            sockets.append(sock)
        except Exception as exc:
            logger.debug(f"[WebSniffer] Cannot bind raw socket on {iface}: {exc}")

    if not sockets:
        return

    logger.info(f"[🌐 WebSniffer] Live LAN DNS/TLS-SNI/QUIC/HTTP capture active on {len(sockets)} interface(s).")
    try:
        while not _lan_sniffer_stop.is_set():
            try:
                readable, _, _ = py_select.select(sockets, [], [], 1.0)
            except Exception:
                time.sleep(0.5)
                continue
            for s in readable:
                try:
                    frame = s.recv(4096)
                except (BlockingIOError, InterruptedError):
                    continue
                except Exception:
                    continue
                parsed = parse_ethernet_frame_web_activity(frame)
                if not parsed:
                    continue
                raw_ip, domain, proto_label, raw_mac = parsed
                client_ip, corr_mac = _normalize_client_ip_and_mac(raw_ip, raw_mac)
                if not client_ip or client_ip.startswith(("127.", "0.")):
                    continue
                now_ts = time.time()
                dkey = (client_ip, domain)
                if now_ts - _live_web_dedup.get(dkey, 0.0) < 15.0:
                    continue
                _live_web_dedup[dkey] = now_ts
                if len(_live_web_dedup) > 3000:
                    cutoff = now_ts - 60.0
                    for k in [k for k, v in _live_web_dedup.items() if v <= cutoff]:
                        _live_web_dedup.pop(k, None)

                with _live_web_buffer_lock:
                    bucket = _live_web_buffer.setdefault(
                        (client_ip, proto_label),
                        {"mac": corr_mac, "domains": set()},
                    )
                    if corr_mac and not bucket["mac"]:
                        bucket["mac"] = corr_mac
                    if len(bucket["domains"]) < 200:
                        bucket["domains"].add(domain)
    finally:
        for s in sockets:
            try:
                s.close()
            except Exception:
                pass


def _start_cloud_sync_lan_sniffer() -> None:
    global _lan_sniffer_started
    if _lan_sniffer_started or platform.system().lower() != "linux":
        return
    _lan_sniffer_started = True
    _lan_sniffer_stop.clear()
    threading.Thread(
        target=_cloud_sync_lan_sniffer_loop,
        daemon=True,
        name="CloudSyncLanWebSniffer",
    ).start()


def _flush_live_web_buffer_to_cloud(server_url: str, token: str | None = None) -> int:
    """Post all buffered live-sniffed per-device LAN web events to /web-activity/agent-sync."""
    with _live_web_buffer_lock:
        if not _live_web_buffer:
            return 0
        snapshot = {
            k: {"mac": v["mac"], "domains": sorted(v["domains"])}
            for k, v in _live_web_buffer.items()
            if v["domains"]
        }
        _live_web_buffer.clear()

    if not snapshot:
        return 0

    # Enrich hostnames from cached discovered devices
    ip_host_map: dict[str, tuple[str | None, str | None]] = {}
    with _devices_lock:
        for d in _cached_devices:
            dip = d.get("ip_address")
            if dip:
                ip_host_map[dip] = (d.get("hostname"), d.get("mac_address"))

    entries = []
    for (client_ip, proto_label), info in snapshot.items():
        cached_host, cached_mac = ip_host_map.get(client_ip, (None, None))
        entries.append(
            {
                "ip_address": client_ip,
                "hostname": cached_host,
                "mac_address": info["mac"] or cached_mac,
                "protocol": proto_label,
                "domains": info["domains"],
                "blocked_domains": [],
            }
        )

    headers = {"Content-Type": "application/json", "User-Agent": "NETOPS-CloudSync/2.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    endpoint = f"{server_url.rstrip('/')}/web-activity/agent-sync"
    req = urllib.request.Request(
        endpoint,
        data=json.dumps({"entries": entries}).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=12):
            total_doms = sum(len(e["domains"]) for e in entries)
            logger.info(
                f"[WebSync] Streamed {total_doms} live-captured domain(s) across {len(entries)} LAN device stream(s)."
            )
            return total_doms
    except Exception as exc:
        # Put back into buffer so transient cloud glitches don't lose observed sites
        with _live_web_buffer_lock:
            for (client_ip, proto_label), info in snapshot.items():
                bucket = _live_web_buffer.setdefault(
                    (client_ip, proto_label),
                    {"mac": info["mac"], "domains": set()},
                )
                bucket["domains"].update(info["domains"])
        logger.warning(f"[WebSync] Live LAN stream upload failed: {exc}")
        return 0


def _get_local_postgres_dsn() -> str:
    """Resolve the local PostgreSQL connection string for syncing passive DNS logs (no hardcoded credentials)."""
    raw = (os.environ.get("LOCAL_DATABASE_URL") or os.environ.get("DATABASE_URL") or "").strip()
    if raw.startswith("postgresql+psycopg://"):
        return "postgresql://" + raw[len("postgresql+psycopg://"):]
    if raw.startswith("postgresql+psycopg2://"):
        return "postgresql://" + raw[len("postgresql+psycopg2://"):]
    if raw.startswith("postgresql://") or raw.startswith("postgres://"):
        return raw
    return ""


def _connect_local_pg(dsn: str):
    """Open a local PostgreSQL connection using psycopg (v3) with psycopg2 fallback."""
    try:
        import psycopg
        return psycopg.connect(dsn, connect_timeout=4)
    except ImportError:
        import psycopg2
        return psycopg2.connect(dsn, connect_timeout=4)


def _fetch_local_web_activity_rows(cutoff, last_ts, last_id):
    """Fetch new local web_activity_logs from PostgreSQL OR fallback local SQLite DB."""
    dsn = _get_local_postgres_dsn()
    if dsn:
        conn = _connect_local_pg(dsn)
        try:
            with conn.cursor() as cur:
                if last_ts is None:
                    cur.execute(
                        """
                        SELECT id, ip_address, domain, protocol, hostname, mac_address, action, timestamp
                        FROM web_activity_logs
                        WHERE timestamp >= %s
                        ORDER BY timestamp ASC, id ASC
                        LIMIT 500;
                        """,
                        (cutoff,),
                    )
                else:
                    cur.execute(
                        """
                        SELECT id, ip_address, domain, protocol, hostname, mac_address, action, timestamp
                        FROM web_activity_logs
                        WHERE timestamp > %s OR id > %s
                        ORDER BY timestamp ASC, id ASC
                        LIMIT 500;
                        """,
                        (last_ts, last_id),
                    )
                return cur.fetchall()
        finally:
            conn.close()

    # Fallback: read from local SQLite database (backend/netops.db) if present
    sqlite_path = os.path.join(PROJECT_ROOT, "backend", "netops.db")
    if not os.path.exists(sqlite_path):
        return []
    import sqlite3
    conn = sqlite3.connect(sqlite_path, timeout=4.0)
    try:
        cur = conn.cursor()
        if last_ts is None:
            cur.execute(
                """
                SELECT id, ip_address, domain, protocol, hostname, mac_address, action, timestamp
                FROM web_activity_logs
                WHERE timestamp >= ?
                ORDER BY timestamp ASC, id ASC
                LIMIT 500;
                """,
                (cutoff.isoformat(sep=" "),),
            )
        else:
            last_ts_str = last_ts.isoformat(sep=" ") if hasattr(last_ts, "isoformat") else str(last_ts)
            cur.execute(
                """
                SELECT id, ip_address, domain, protocol, hostname, mac_address, action, timestamp
                FROM web_activity_logs
                WHERE timestamp > ? OR id > ?
                ORDER BY timestamp ASC, id ASC
                LIMIT 500;
                """,
                (last_ts_str, last_id),
            )
        return cur.fetchall()
    except Exception:
        return []
    finally:
        conn.close()


def _sync_web_activity_to_cloud(server_url: str, token: str | None = None):
    """Periodically push live-sniffed LAN browsing + local DB web logs to the cloud management console."""
    global _last_synced_web_log_id, _last_synced_web_ts
    if not _web_sync_lock.acquire(blocking=False):
        return
    try:
        # 1. Always flush in-process live LAN sniffer buffer first (works with zero local DB!)
        _flush_live_web_buffer_to_cloud(server_url, token)

        # 2. Also sync rows recorded by local backend / DNS server (Postgres or SQLite)
        from datetime import datetime, timezone, timedelta
        from backend.app.services.web_categorizer import is_noise_domain

        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=30)
        rows = _fetch_local_web_activity_rows(cutoff, _last_synced_web_ts, _last_synced_web_log_id)
        if not rows:
            return

        max_id = max(r[0] for r in rows)
        max_ts = max(r[7] for r in rows if r[7] is not None) if any(r[7] is not None for r in rows) else _last_synced_web_ts

        # Group by (ip_address, protocol) so each batch preserves source metadata
        grouped: dict[tuple[str, str], dict] = {}
        for _, ip, domain, proto, hostname, mac, action, _ts in rows:
            if not ip or not domain or is_noise_domain(domain):
                continue
            key = (ip, proto or "DNS")
            bucket = grouped.setdefault(
                key,
                {
                    "ip_address": ip,
                    "protocol": proto or "DNS",
                    "hostname": hostname,
                    "mac_address": mac,
                    "domains": set(),
                    "blocked_domains": set(),
                },
            )
            if hostname and not bucket["hostname"]:
                bucket["hostname"] = hostname
            if mac and not bucket["mac_address"]:
                bucket["mac_address"] = mac
            if action == "blocked":
                bucket["blocked_domains"].add(domain)
            else:
                bucket["domains"].add(domain)

        if not grouped:
            _last_synced_web_log_id = max(_last_synced_web_log_id, max_id)
            if max_ts is not None:
                _last_synced_web_ts = max_ts
            return

        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        endpoint = f"{server_url.rstrip('/')}/web-activity/agent-sync"
        entries = [
            {
                "ip_address": b["ip_address"],
                "hostname": b["hostname"],
                "mac_address": b["mac_address"],
                "protocol": b["protocol"],
                "domains": sorted(b["domains"]),
                "blocked_domains": sorted(b["blocked_domains"]),
            }
            for b in grouped.values()
        ]
        req = urllib.request.Request(
            endpoint,
            data=json.dumps({"entries": entries}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=12):
                _last_synced_web_log_id = max(_last_synced_web_log_id, max_id)
                if max_ts is not None:
                    _last_synced_web_ts = max_ts
                logger.info(
                    f"[WebSync] Synced {len(rows)} local DB web log(s) across {len(entries)} device stream(s) to cloud."
                )
        except Exception as post_err:
            logger.warning(f"[WebSync] Failed posting local web logs batch: {post_err}")
    except Exception as exc:
        logger.warning(f"[WebSync] Error syncing web activity: {exc}")
    finally:
        _web_sync_lock.release()


def run_sync_loop(server_url: str, interval: float = 2.0, token: str | None = None, network_name: str = "Home Network"):
    """Main continuous daemon loop with high-frequency enforcement polling and background sweeping."""
    logger.info(f"Starting NETOPS Cloud Sync Daemon targeting {server_url} (site={network_name}, polling={interval}s)")

    # 1. Quick initial neighbor read (< 5ms)
    global _cached_devices
    initial_devs = _get_quick_kernel_devices()
    with _devices_lock:
        _cached_devices = initial_devs

    # 2. Start background interface sweeper thread (deep scanning every 45s)
    sweeper_thread = threading.Thread(
        target=_background_discovery_sweep,
        daemon=True,
        name="NetopsSweeperWorker",
    )
    sweeper_thread.start()

    # 3. Start live passive LAN web sniffer + background web activity cloud sync worker (every 10s)
    _start_cloud_sync_lan_sniffer()
    if _force_lan_observer:
        _apply_cloud_web_monitoring_mode({"lan_observer_enabled": True})
    atexit.register(stop_lan_observer)

    def _web_activity_worker():
        while True:
            try:
                _sync_web_activity_to_cloud(server_url, token)
            except Exception:
                pass
            time.sleep(10)

    threading.Thread(
        target=_web_activity_worker,
        daemon=True,
        name="WebActivitySyncWorker",
    ).start()

    # 4. Fast high-frequency enforcement sync loop (with exponential backoff on cloud errors)
    consecutive_failures = 0
    while True:
        sync_ok = False
        try:
            # Rapid neighbor table check (< 5ms)
            quick_devs = _get_quick_kernel_devices()
            valid_ips = {d["ip_address"] for d in quick_devs if d.get("ip_address")}
            failed_ips = set()
            try:
                res = subprocess.run(
                    ["ip", "-4", "neigh", "show"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=1,
                )
                for line in res.stdout.splitlines():
                    pts = line.split()
                    if len(pts) >= 2 and pts[-1].upper() in ("FAILED", "INCOMPLETE"):
                        failed_ips.add(pts[0])
            except Exception:
                pass

            truly_failed_ips = failed_ips - valid_ips

            with _devices_lock:
                devs_to_send = _merge_quick_and_cached_devices(
                    _cached_devices,
                    quick_devs,
                    truly_failed_ips,
                )
                # Enrich with local database approval / authorization states
                local_db_devs = _get_local_db_devices()
                for dev in devs_to_send:
                    m_clean = (dev.get("mac_address") or "").replace(":", "").replace("-", "").upper()
                    if m_clean in local_db_devs:
                        ld = local_db_devs[m_clean]
                        if ld.get("approval_status"):
                            dev["approval_status"] = ld["approval_status"]
                        if ld.get("internet_access_authorized") is not None:
                            dev["internet_access_authorized"] = ld["internet_access_authorized"]
                        if ld.get("enforcement_status"):
                            dev["enforcement_status"] = ld["enforcement_status"]
                        if ld.get("vlan_id") is not None:
                            dev["vlan_id"] = ld["vlan_id"]

            sync_ok = bool(sync_to_cloud(server_url, devs_to_send, token, network_name=network_name))
        except Exception as exc:
            logger.error(f"Unexpected error in sync loop: {exc}")

        if sync_ok:
            consecutive_failures = 0
            time.sleep(interval)
        else:
            consecutive_failures += 1
            backoff = min(60.0, max(interval, 5.0) * (2 ** min(consecutive_failures - 1, 4)))
            logger.warning(f"[!] Cloud unreachable ({consecutive_failures}x); backing off for {backoff:.0f}s")
            time.sleep(backoff)


def _default_server_url() -> str:
    env_url = (os.environ.get("NETOPS_SERVER_URL") or "").strip()
    if env_url:
        return env_url
    netops_env = (os.environ.get("NETOPS_ENV") or "").strip().lower()
    if netops_env in ("development", "dev"):
        return "http://localhost:8000"
    return "https://api.netops.co.ke"


def _validate_agent_target(server_url: str) -> None:
    """Prevent development agents from accidentally uploading test data to production."""
    netops_env = (os.environ.get("NETOPS_ENV") or "").strip().lower()
    allow_prod = os.environ.get("NETOPS_ALLOW_PROD_UPLOAD", "").strip().lower() in ("1", "true", "yes")
    if netops_env in ("development", "dev") and not allow_prod:
        lower_url = (server_url or "").lower()
        if "api.netops.co.ke" in lower_url or "netops.co.ke" in lower_url:
            raise RuntimeError(
                f"[NETOPS-AGENT] Refusing to send development telemetry to production API ({server_url}) "
                "while NETOPS_ENV=development. Target http://localhost:8000 or unset NETOPS_ENV for production."
            )


def main():
    parser = argparse.ArgumentParser(description="NETOPS Cloud Network Sync Daemon")
    parser.add_argument(
        "--server",
        default=_default_server_url(),
        help="Target NETOPS API URL (defaults to NETOPS_SERVER_URL, http://localhost:8000 in dev, or https://api.netops.co.ke in prod)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=float(os.environ.get("NETOPS_SYNC_INTERVAL", "2.0")),
        help="Enforcement sync interval in seconds (default: 2.0)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("NETOPS_AUTH_TOKEN"),
        help="Optional JWT token",
    )
    parser.add_argument(
        "--network-name",
        default=os.environ.get("NETOPS_NETWORK_NAME", "Home Network"),
        help="Network / site name for this enforcer agent (default: Home Network)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run once and exit immediately",
    )
    parser.add_argument(
        "--lan-observer",
        action="store_true",
        help="Force-enable safe Transparent L2 LAN Web Observer for all non-quarantined devices on this LAN",
    )
    args = parser.parse_args()
    global _force_lan_observer
    _force_lan_observer = bool(args.lan_observer)
    _validate_agent_target(args.server)

    if args.once:
        devs = sweep_local_interfaces()
        logger.info(f"Discovered {len(devs)} device(s):")
        for d in devs:
            logger.info(f"  - {d.get('ip_address')} ({d.get('mac_address')}): {d.get('hostname')} [{d.get('network_interface')}]")
        sync_to_cloud(args.server, devs, args.token, network_name=args.network_name)
    else:
        run_sync_loop(args.server, interval=args.interval, token=args.token, network_name=args.network_name)


if __name__ == "__main__":
    main()
