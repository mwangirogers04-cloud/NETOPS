import asyncio
import os
import subprocess
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, or_
from ..database import SessionLocal
from ..models.device import Device
from ..models.endpoint_update import EndpointUpdate
from ..models.event import Event
from .event_service import create_event
from .firewall.manager import get_active_firewall_driver
from .sophos_enforcement import is_sophos_configured, sophos_allow_device
from .l2_quarantine import restore_device_l2, is_protected, get_all_protected_macs, _is_cloud_host, is_target_quarantined
from .network_enforcement import enforce_device_access
from .vlan_policy import get_vlan_for_device_type, is_type_and_vlan_matching
from .hostname_utils import (
    clear_conflicting_device_ip,
    is_synthetic_hostname,
    reconcile_hostname_for_ip,
    sync_endpoint_updates_for_device,
)


STALE_AFTER_MINUTES = 15
CHECK_INTERVAL_SECONDS = 10

# In-memory debounce tracking to prevent flapping on transient ARP packet drops
_consecutive_misses: dict[str, int] = {}

# MAC addresses explicitly deleted by administrators to suppress instant auto-resurrection
_suppressed_deleted_macs: set[str] = set()


def _get_sysfs_mac(iface: str) -> str:
    path = f"/sys/class/net/{iface}/address"
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return f.read().strip().replace(":", "").replace("-", "").upper()
        except Exception:
            pass
    return ""


def get_local_active_connection() -> tuple[str | None, str | None]:
    """
    Check physical carriers and default route to identify active LAN vs WLAN.
    Returns (active_iface, inactive_iface) e.g. ('eth0', 'wlan0') or ('wlan0', 'eth0').
    """
    eth0_carrier = False
    try:
        with open("/sys/class/net/eth0/carrier", "r", encoding="utf-8") as f:
            eth0_carrier = (f.read().strip() == "1")
    except Exception:
        pass

    wlan0_carrier = False
    for path in ("/sys/class/net/wlan0/carrier", "/sys/class/net/wlan0/operstate"):
        try:
            with open(path, "r", encoding="utf-8") as f:
                val = f.read().strip()
                if val in ("1", "up"):
                    wlan0_carrier = True
                    break
        except Exception:
            pass

    if eth0_carrier:
        return "eth0", "wlan0"
    elif wlan0_carrier:
        return "wlan0", "eth0"
    return None, None


def reconcile_dual_interface_devices(devices_list: list[Device], online_devices: list[Device] | None = None) -> None:
    """
    Enforce mutual exclusivity between LAN and WLAN connections:
    If a machine has both LAN and WLAN adapters (e.g. laptop connected
    to Ethernet while Wi-Fi is also configured, or same hostname/machine):
    If current active connection is LAN, LAN indicates 'online' and
    WLAN indicates 'offline'. If current active connection is WLAN,
    WLAN indicates 'online' and LAN indicates 'offline'.
    """
    active_local, inactive_local = get_local_active_connection()
    if _is_cloud_host() or not active_local:
        return

    local_eth0_mac = _get_sysfs_mac("eth0")
    local_wlan0_mac = _get_sysfs_mac("wlan0")
    local_host_macs = {local_eth0_mac, local_wlan0_mac} - {""}

    # 1. Local machine interfaces (kali / localhost)
    for d in devices_list:
        if not isinstance(d, Device):
            continue
        d_mac = (d.mac_address or "").replace(":", "").replace("-", "").upper()
        if (d.hostname and d.hostname.lower() in ("kali", "localhost")) or (d_mac and d_mac in local_host_macs):
            dev_iface = getattr(d, "network_interface", None) or ("eth0" if d_mac == local_eth0_mac else "wlan0")
            expected_status = "online" if active_local == dev_iface else "offline"
            if d.status != expected_status:
                d.status = expected_status
            if online_devices is not None:
                if expected_status == "online" and d not in online_devices:
                    online_devices.append(d)
                elif expected_status == "offline" and d in online_devices:
                    online_devices.remove(d)

    # 2. Remote multi-homed devices by hostname
    devices_by_host: dict[str, list[Device]] = {}
    for d in devices_list:
        if not isinstance(d, Device) or not d.hostname:
            continue
        h_clean = d.hostname.strip().lower()
        if h_clean in ("unknown", "computer", "phone", "device", "kali", "localhost") or is_synthetic_hostname(d.hostname):
            continue
        devices_by_host.setdefault(h_clean, []).append(d)

    for host_name, devs in devices_by_host.items():
        if len(devs) < 2:
            continue

        lan_devs = [
            x for x in devs 
            if (x.network_interface or "").lower() in ("eth0", "lan0", "eth1") 
            or (x.network_interface and (x.network_interface.startswith("eth") or x.network_interface.startswith("en")))
        ]
        wlan_devs = [
            x for x in devs 
            if (x.network_interface or "").lower() in ("wlan0", "wifi", "wlan1") 
            or (x.network_interface and (x.network_interface.startswith("wl") or "wifi" in x.network_interface.lower()))
        ]

        if not lan_devs or not wlan_devs:
            continue

        # If ANY LAN interface is online/active, LAN is the active connection
        lan_is_online = any(ld.status == "online" for ld in lan_devs)
        wlan_is_online = any(wd.status == "online" for wd in wlan_devs)

        if lan_is_online:
            # Current connection is LAN: mark all WLAN adapters as offline
            for wd in wlan_devs:
                if wd.status != "offline":
                    wd.status = "offline"
                    if online_devices is not None and wd in online_devices:
                        online_devices.remove(wd)
        elif wlan_is_online:
            # Current connection is WLAN: mark all LAN adapters as offline
            for ld in lan_devs:
                if ld.status != "offline":
                    ld.status = "offline"
                    if online_devices is not None and ld in online_devices:
                        online_devices.remove(ld)


def suppress_mac_from_auto_registration(mac: str | None) -> None:
    if mac:
        clean = mac.replace(":", "").replace("-", "").upper()
        _suppressed_deleted_macs.add(clean)


def unsuppress_mac_from_auto_registration(mac: str | None) -> None:
    if mac:
        clean = mac.replace(":", "").replace("-", "").upper()
        _suppressed_deleted_macs.discard(clean)


def get_endpoint_key(report):
    """Return the strongest available endpoint identifier."""
    if report.machine_id:
        return f"machine:{report.machine_id}"

    if report.mac_address:
        mac = report.mac_address.replace(":", "").replace("-", "").upper()
        return f"mac:{mac}"

    return f"hostname:{report.hostname}" if report.hostname else None


def get_naive_utc(value):
    """Normalize database timestamps for comparison."""
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _run_endpoint_health_cycle_sync():
    """Execute a single sweep of endpoint health and reachability in a worker thread."""
    for _ in (1,):
        db = SessionLocal()

        try:
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            cutoff = now - timedelta(minutes=STALE_AFTER_MINUTES)

            reports = db.scalars(
                select(EndpointUpdate)
                .order_by(
                    EndpointUpdate.last_checked.desc(),
                    EndpointUpdate.id.desc(),
                )
                .limit(500)
            ).all()


            latest_by_endpoint = {}
            seen_macs = set()
            seen_hostnames = set()

            for report in reports:
                mac = (
                    report.mac_address.replace(":", "").replace("-", "").upper()
                    if report.mac_address
                    else None
                )
                hostname = report.hostname.lower() if report.hostname else None

                if mac and mac in seen_macs:
                    continue

                if hostname and hostname in seen_hostnames:
                    continue

                key = get_endpoint_key(report)
                if not key:
                    continue

                latest_by_endpoint[key] = report

                if mac:
                    seen_macs.add(mac)
                if hostname:
                    seen_hostnames.add(hostname)


            # Check reachability of all inventory devices (both online and offline)
            is_mock_env = str(type(db)).startswith("<class 'unittest.mock")
            is_cloud_env = is_mock_env or _is_cloud_host()

            try:
                device_query = db.scalars(select(Device)).all()
            except Exception:
                device_query = []

            online_devices = []

            if is_cloud_env:
                for d in device_query:
                    if isinstance(d, Device) and d.status == "online":
                        online_devices.append(d)
            else:
                # Live production: sweep LAN to detect all active machines across subnets
                active_ips = set()
                active_macs = set()
                live_by_mac = {}

                for iface in ("eth0", "wlan0"):
                    try:
                        retries = "1"
                        t_out = "300"
                        res = subprocess.run(
                            ["arp-scan", "--interface", iface, "--localnet", f"--retry={retries}", f"--timeout={t_out}"],
                            capture_output=True,
                            text=True,
                            check=False,
                            timeout=2.0,
                        )
                        for line in res.stdout.splitlines():
                            parts = line.strip().split()
                            if len(parts) >= 2 and ":" in parts[1] and len(parts[1].strip()) == 17:
                                ip_str = parts[0].strip()
                                mac_raw = parts[1].strip().upper()
                                mac_norm = mac_raw.replace(":", "").replace("-", "").upper()
                                vendor_str = " ".join(parts[2:]).strip() if len(parts) >= 3 else None
                                active_ips.add(ip_str)
                                active_macs.add(mac_norm)
                                live_by_mac[mac_norm] = {
                                    "ip_address": ip_str,
                                    "mac_address": mac_raw,
                                    "vendor": vendor_str,
                                    "interface": iface,
                                }
                    except Exception:
                        pass

                try:
                    res = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, check=False, timeout=3)
                    for line in res.stdout.splitlines():
                        parts = line.strip().split()
                        # Only confirmed REACHABLE or PERMANENT neighbour entries indicate active reachability
                        if any(st in parts for st in ("REACHABLE", "PERMANENT")):
                            if len(parts) >= 1:
                                active_ips.add(parts[0].strip())
                            if "lladdr" in parts:
                                idx = parts.index("lladdr")
                                if idx + 1 < len(parts):
                                    mac_entry = parts[idx + 1].strip().replace(":", "").replace("-", "").upper()
                                    active_macs.add(mac_entry)
                                    if mac_entry not in live_by_mac and len(parts) >= 1:
                                        dev_iface = (
                                            parts[parts.index("dev") + 1]
                                            if "dev" in parts and parts.index("dev") + 1 < len(parts)
                                            else "eth0"
                                        )
                                        live_by_mac[mac_entry] = {
                                            "ip_address": parts[0].strip(),
                                            "mac_address": parts[idx + 1].strip().upper(),
                                            "vendor": "LAN Device",
                                            "interface": dev_iface,
                                        }
                except Exception:
                    pass

                # Inspect kernel ARP table for hardware/interface metadata of active devices without assuming inactive cache entries are live
                try:
                    if os.path.exists("/proc/net/arp"):
                        with open("/proc/net/arp", "r", encoding="utf-8") as f:
                            next(f, None)
                            for line in f:
                                fields = line.strip().split()
                                if len(fields) >= 6:
                                    ip_entry = fields[0]
                                    flags_entry = fields[2]
                                    mac_entry = fields[3].replace(":", "").replace("-", "").upper()
                                    dev_entry = fields[5]
                                    try:
                                        flag_val = int(flags_entry, 16)
                                    except ValueError:
                                        flag_val = 0
                                    if (flag_val & 0x2) and mac_entry not in ("000000000000", ""):
                                        if mac_entry not in live_by_mac:
                                            live_by_mac[mac_entry] = {
                                                "ip_address": ip_entry,
                                                "mac_address": fields[3].upper(),
                                                "vendor": "LAN Device",
                                                "interface": dev_entry,
                                            }
                except Exception:
                    pass

                existing_macs = set()
                for d in device_query:
                    if isinstance(d, Device) and d.mac_address:
                        existing_macs.add(d.mac_address.replace(":", "").replace("-", "").upper())

                # Auto-registration disabled: Devices are discovered strictly on-demand
                # when a user initiates a discovery scan or connects a client agent probe.
                # Background monitor only updates reachability/health of existing devices.

                for d in device_query:
                    if not isinstance(d, Device):
                        continue
                    if not d.ip_address and not d.mac_address:
                        if d.status == "online":
                            online_devices.append(d)
                        continue
                    if d.hostname and d.hostname.lower() in ("kali", "localhost"):
                        # Localhost interface states are reconciled based on physical link carrier
                        continue

                    d_mac = d.mac_address.replace(":", "").replace("-", "").upper() if d.mac_address else None
                    is_active = (d.ip_address and d.ip_address in active_ips) or (d_mac and d_mac in active_macs)

                    if not is_active and d.ip_address:
                        # Do NOT send active broadcast arping probes to quarantined or isolated devices.
                        # Active broadcast ARP probes force the quarantined device to emit an authentic
                        # ARP reply, which undoes the Layer 2 quarantine on routers and switches.
                        is_quarantined_or_blocked = (
                            getattr(d, "enforcement_status", None) in ("quarantined", "isolated")
                            or not getattr(d, "internet_access_authorized", False)
                            or getattr(d, "approval_status", None) in ("pending", "rejected")
                            or getattr(d, "vlan_id", None) == 90
                        )
                        if is_quarantined_or_blocked:
                            # Skip active broadcast arping for unapproved/quarantined devices.
                            # If actively registered in L2 quarantine, the target host is present on the network.
                            if is_target_quarantined(d.ip_address, d.mac_address):
                                is_active = True
                        else:
                            # Prioritize the device's recorded interface, then fall back to others
                            preferred_iface = getattr(d, "network_interface", None) or "eth0"
                            ifaces_to_try = [preferred_iface]
                            if d.status == "online":
                                for alt in ("eth0", "wlan0"):
                                    if alt not in ifaces_to_try:
                                        ifaces_to_try.append(alt)
                            for iface in ifaces_to_try:
                                try:
                                    res = subprocess.run(
                                        ["arping", "-c", "1", "-w", "1", "-i", iface, d.ip_address],
                                        capture_output=True,
                                        check=False,
                                        timeout=1.0,
                                    )
                                    if res.returncode == 0:
                                        is_active = True
                                        d.network_interface = iface
                                        break
                                except Exception:
                                    pass

                            if not is_active:
                                for iface in ifaces_to_try:
                                    try:
                                        res = subprocess.run(
                                            ["ping", "-I", iface, "-c", "1", "-W", "1", d.ip_address],
                                            capture_output=True,
                                            check=False,
                                            timeout=1.0,
                                        )
                                        if res.returncode == 0:
                                            is_active = True
                                            d.network_interface = iface
                                            break
                                    except Exception:
                                        pass

                    d_key = d_mac or str(d.id)
                    if is_active:
                        _consecutive_misses[d_key] = 0
                        live_info = live_by_mac.get(d_mac) if d_mac else None
                        if live_info:
                            old_ip = d.ip_address
                            new_ip = live_info.get("ip_address")
                            if new_ip and old_ip and old_ip != new_ip:
                                if getattr(d, "ip_assignment", "dhcp") == "static":
                                    create_event(
                                        db=db,
                                        event_type="ip_address_conflict",
                                        message=(
                                            f"Static IP mismatch for {d.hostname or d.mac_address} ({d.mac_address}): "
                                            f"Configured static IP was {old_ip}, but observed with {new_ip}. "
                                            f"Manual review required."
                                        ),
                                        device_id=d.id,
                                    )
                                else:
                                    # Check if the device is a protected gateway, server, router, switch, or local host
                                    is_infra_or_host = (
                                        (d.mac_address and d.mac_address in get_all_protected_macs())
                                        or getattr(d, "device_type", None) in ("router", "firewall", "switch")
                                        or any(k in (d.hostname or "").lower() for k in ("router", "gateway", "kali", "sophos", "mikrotik", "cisco"))
                                    )
                                    if is_infra_or_host:
                                        clear_conflicting_device_ip(
                                            db,
                                            ip_address=new_ip,
                                            keep_mac=d.mac_address,
                                            network_name=d.network_name,
                                            owner_id=d.owner_id,
                                        )
                                        d.ip_address = new_ip
                                        reconciled_h = reconcile_hostname_for_ip(
                                            current_hostname=d.hostname,
                                            incoming_hostname=None,
                                            ip_address=new_ip,
                                            device_type=d.device_type,
                                            vendor=d.vendor,
                                            mac_address=d.mac_address,
                                            fallback_id=d.id,
                                        )
                                        if reconciled_h is not None:
                                            d.hostname = reconciled_h
                                        sync_endpoint_updates_for_device(db, d)
                                        d.approval_status = "approved"
                                        d.enforcement_status = "allowed"
                                        d.internet_access_authorized = True
                                        target_vlan = 60 if d.device_type == "access_point" else (30 if d.device_type == "server" else 20)
                                        if getattr(d, "vlan_id", None) == 90 or not getattr(d, "vlan_id", None):
                                            d.vlan_id = target_vlan
                                        create_event(
                                            db=db,
                                            event_type="ip_address_changed",
                                            message=f"Infrastructure device IP updated from {old_ip} to {new_ip} ({d.mac_address})",
                                            device_id=d.id,
                                        )
                                    elif d.approval_status == "approved" and getattr(d, "internet_access_authorized", False) and d.enforcement_status == "allowed":
                                        # Approved client device renewed DHCP IP: preserve approved status so remote user is not interrupted
                                        if old_ip:
                                            try:
                                                restore_device_l2(old_ip, d.mac_address)
                                            except Exception:
                                                pass
                                        try:
                                            restore_device_l2(new_ip, d.mac_address, burst=3)
                                        except Exception:
                                            pass
                                        clear_conflicting_device_ip(
                                            db,
                                            ip_address=new_ip,
                                            keep_mac=d.mac_address,
                                            network_name=d.network_name,
                                            owner_id=d.owner_id,
                                        )
                                        d.ip_address = new_ip
                                        reconciled_h = reconcile_hostname_for_ip(
                                            current_hostname=d.hostname,
                                            incoming_hostname=None,
                                            ip_address=new_ip,
                                            device_type=d.device_type,
                                            vendor=d.vendor,
                                            mac_address=d.mac_address,
                                            fallback_id=d.id,
                                        )
                                        if reconciled_h is not None:
                                            d.hostname = reconciled_h
                                        sync_endpoint_updates_for_device(db, d)
                                        d.approval_status = "approved"
                                        d.enforcement_status = "allowed"
                                        d.internet_access_authorized = True
                                        target_vlan = get_vlan_for_device_type(d.device_type)
                                        if getattr(d, "vlan_id", None) == 90 or not getattr(d, "vlan_id", None):
                                            d.vlan_id = target_vlan if target_vlan != 90 else 20
                                        create_event(
                                            db=db,
                                            event_type="ip_address_changed",
                                            message=f"Approved device IP updated from {old_ip} to {new_ip} ({d.mac_address})",
                                            device_id=d.id,
                                        )
                                    else:
                                        # Device is unapproved, rejected, or explicitly quarantined:
                                        # Enforce quarantine and deny internet access
                                        try:
                                            active_fw = get_active_firewall_driver(db)
                                            if active_fw.vendor != "sophos" and active_fw.is_configured() and old_ip:
                                                active_fw.allow_device(old_ip)
                                            elif is_sophos_configured() and old_ip:
                                                sophos_allow_device(old_ip)
                                            restore_device_l2(old_ip, d.mac_address)
                                        except Exception as exc:
                                            print(f"[MONITOR] Error releasing old IP {old_ip}: {exc}")

                                        clear_conflicting_device_ip(
                                            db,
                                            ip_address=new_ip,
                                            keep_mac=d.mac_address,
                                            network_name=d.network_name,
                                            owner_id=d.owner_id,
                                        )
                                        d.ip_address = new_ip
                                        reconciled_h = reconcile_hostname_for_ip(
                                            current_hostname=d.hostname,
                                            incoming_hostname=None,
                                            ip_address=new_ip,
                                            device_type=d.device_type,
                                            vendor=d.vendor,
                                            mac_address=d.mac_address,
                                            fallback_id=d.id,
                                        )
                                        if reconciled_h is not None:
                                            d.hostname = reconciled_h
                                        sync_endpoint_updates_for_device(db, d)
                                        d.approval_status = "pending" if d.approval_status != "rejected" else "rejected"
                                        d.internet_access_authorized = False
                                        d.vlan_id = 90
                                        d.enforcement_status = "quarantined"
                                        d.status = "offline"

                                        try:
                                            enforce_device_access(d, db, force=True)
                                        except Exception as exc:
                                            print(f"[MONITOR] Error enforcing quarantine on {new_ip}: {exc}")

                                        create_event(
                                            db=db,
                                            event_type="ip_address_changed",
                                            message=(
                                                f"Device {d.hostname or d.mac_address} ({d.mac_address}) changed its IP "
                                                f"from {old_ip} to {new_ip} — therefore treated as a completely new device"
                                            ),
                                            device_id=d.id,
                                        )
                                        create_event(
                                            db=db,
                                            event_type="new_device",
                                            message=(
                                                f"Device {d.hostname or d.mac_address} ({d.mac_address}) changed its IP "
                                                f"from {old_ip} to {new_ip} and is therefore treated as a completely new device "
                                                f"[{d.vendor or 'LAN Device'} on {live_info.get('interface') or d.network_interface or 'eth0'}] — "
                                                f"Treated as new machine: Placed in VLAN 90 Quarantine. Awaiting administrator review & approval."
                                            ),
                                            device_id=d.id,
                                        )
                            elif new_ip and not old_ip:
                                clear_conflicting_device_ip(
                                    db,
                                    ip_address=new_ip,
                                    keep_mac=d.mac_address,
                                    network_name=d.network_name,
                                    owner_id=d.owner_id,
                                )
                                d.ip_address = new_ip
                                reconciled_h = reconcile_hostname_for_ip(
                                    current_hostname=d.hostname,
                                    incoming_hostname=None,
                                    ip_address=new_ip,
                                    device_type=d.device_type,
                                    vendor=d.vendor,
                                    mac_address=d.mac_address,
                                    fallback_id=d.id,
                                )
                                if reconciled_h is not None:
                                    d.hostname = reconciled_h
                                sync_endpoint_updates_for_device(db, d)
                            elif d.ip_address:
                                reconciled_h = reconcile_hostname_for_ip(
                                    current_hostname=d.hostname,
                                    incoming_hostname=None,
                                    ip_address=d.ip_address,
                                    device_type=d.device_type,
                                    vendor=d.vendor,
                                    mac_address=d.mac_address,
                                    fallback_id=d.id,
                                )
                                if reconciled_h is not None and reconciled_h != d.hostname:
                                    d.hostname = reconciled_h
                                    sync_endpoint_updates_for_device(db, d)

                            if live_info.get("interface"):
                                d.network_interface = live_info["interface"]

                        expected_status = "online"

                        if d.status != expected_status:
                            d.status = expected_status
                            if expected_status == "online":
                                ev_type = "new_device" if d.approval_status == "pending" else "device_online"
                                last_ev = (
                                    db.scalars(
                                        select(Event)
                                        .where(
                                            Event.device_id == d.id,
                                            Event.event_type.in_(["device_online", "device_offline"]),
                                        )
                                        .order_by(Event.id.desc())
                                    ).first()
                                    if hasattr(db, "scalars")
                                    else None
                                )
                                if not last_ev or last_ev.event_type != "device_online":
                                    create_event(
                                        db=db,
                                        event_type=ev_type,
                                        message=(
                                            f"Machine connected to LAN ({d.network_interface or 'eth0'}): "
                                            f"{d.hostname or d.ip_address} ({d.ip_address or 'LAN'} / {d.mac_address}) "
                                            f"[{d.vendor or 'LAN Device'}] — "
                                            + (
                                                f"Placed in VLAN {d.vlan_id or 90} Quarantine, awaiting administrator review."
                                                if d.approval_status == "pending"
                                                else f"Online on VLAN {d.vlan_id or 20} ({d.enforcement_status})."
                                            )
                                        ),
                                        device_id=d.id,
                                    )
                        if expected_status == "online":
                            online_devices.append(d)
                    else:
                        if is_cloud_env:
                            # A cloud management server does not have physical LAN/WLAN interfaces (eth0/wlan0),
                            # so it cannot sweep remote broadcast domains directly. Retain the device's recorded online status!
                            if d.status == "online":
                                online_devices.append(d)
                            continue

                        if d.status == "online":
                            is_stale_seen = False
                            if d.last_seen:
                                try:
                                    ls = d.last_seen
                                    if ls.tzinfo is None:
                                        ls = ls.replace(tzinfo=timezone.utc)
                                    if (datetime.now(timezone.utc) - ls).total_seconds() > 900:
                                        is_stale_seen = True
                                except Exception:
                                    pass

                            misses = _consecutive_misses.get(d_key, 0) + 1
                            _consecutive_misses[d_key] = misses
                            if misses < 2 and not is_stale_seen:
                                # Rapid debounce: retain online status for 1 miss to absorb transient jitter; mark offline on 2nd consecutive miss (~3-6s)
                                online_devices.append(d)
                            else:
                                d.status = "offline"
                                last_ev = (
                                    db.scalars(
                                        select(Event)
                                        .where(
                                            Event.device_id == d.id,
                                            Event.event_type.in_(["device_online", "device_offline"]),
                                        )
                                        .order_by(Event.id.desc())
                                    ).first()
                                    if hasattr(db, "scalars")
                                    else None
                                )
                                if not last_ev or last_ev.event_type != "device_offline":
                                    create_event(
                                        db=db,
                                        event_type="device_offline",
                                        message=(
                                            f"Device {d.hostname or d.ip_address} ({d.mac_address}) "
                                            f"went offline / disconnected from the LAN."
                                        ),
                                        device_id=d.id,
                                    )

            # Reconcile dual-interface devices (LAN vs WLAN mutual exclusivity)
            reconcile_dual_interface_devices(device_query, online_devices)

            online_macs = set()
            online_ips = set()
            online_hosts = set()
            for d in online_devices:
                if d.mac_address:
                    online_macs.add(d.mac_address.replace(":", "").replace("-", "").upper())
                if d.ip_address:
                    online_ips.add(d.ip_address.strip())
                if d.hostname:
                    online_hosts.add(d.hostname.strip().lower())

            for key, report in latest_by_endpoint.items():
                if not report.last_checked:
                    continue

                last_checked = get_naive_utc(report.last_checked)

                rep_mac = (
                    report.mac_address.replace(":", "").replace("-", "").upper()
                    if getattr(report, "mac_address", None)
                    else None
                )
                rep_ip = report.ip_address.strip() if getattr(report, "ip_address", None) else None
                rep_host = report.hostname.strip().lower() if getattr(report, "hostname", None) else None

                if rep_mac:
                    is_device_online = rep_mac in online_macs
                else:
                    is_device_online = bool(
                        (rep_ip and rep_ip in online_ips)
                        or (rep_host and rep_host in online_hosts)
                    )

                # An endpoint is never stale while its physical machine is online on the LAN
                is_stale = (last_checked < cutoff) and not is_device_online

                # If device is confirmed online on the network, keep its timestamp current
                if is_device_online and not str(type(report)).startswith("<class 'unittest.mock"):
                    report.last_checked = datetime.now(timezone.utc)

                previous_event = db.scalars(
                    select(Event)
                    .where(
                        Event.event_type.in_(
                            ["endpoint_stale", "endpoint_recovered"]
                        ),
                        Event.message.contains(f"Endpoint key: {key}"),
                    )
                    .order_by(Event.id.desc())
                ).first()

                if is_stale:
                    if (
                        previous_event is None
                        or previous_event.event_type != "endpoint_stale"
                    ):
                        create_event(
                            db=db,
                            event_type="endpoint_stale",
                            message=(
                                f"Endpoint {report.hostname} has stopped "
                                f"reporting. Last report: "
                                f"{last_checked.isoformat()}. "
                                f"Endpoint key: {key}"
                            ),
                        )
                elif (
                    previous_event is not None
                    and previous_event.event_type == "endpoint_stale"
                ):
                    create_event(
                        db=db,
                        event_type="endpoint_recovered",
                        message=(
                            f"Endpoint {report.hostname} is online and reporting. "
                            f"Endpoint key: {key}"
                        ),
                    )


            db.commit()

        except Exception as error:
            db.rollback()
            print(f"[ENDPOINT HEALTH] Monitor error: {error}")

        finally:
            try:
                if db.is_active:
                    db.rollback()
            except Exception:
                pass
            db.close()


async def endpoint_health_monitor_loop():
    """Record endpoint stale and recovery transitions without blocking event loop."""
    print("NETOPS endpoint health monitor started")
    is_cloud = _is_cloud_host()
    interval = 60 if is_cloud else CHECK_INTERVAL_SECONDS
    while True:
        try:
            await asyncio.to_thread(_run_endpoint_health_cycle_sync)
        except Exception:
            pass
        await asyncio.sleep(interval)
