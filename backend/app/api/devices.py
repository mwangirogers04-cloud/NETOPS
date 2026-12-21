import ipaddress
import os
import subprocess
import threading
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..services.agent_registry import (
    complete_troubleshoot_command,
    get_best_online_agent,
    get_online_agents,
    is_connected_netops_host,
    queue_troubleshoot_command,
    wait_for_troubleshoot_completion,
)
from ..services.discovery import detect_local_subnets, has_local_physical_interface, is_private_lan_network
from ..models.device import Device
from ..models.device_vulnerability import DeviceVulnerability
from ..models.endpoint_update import EndpointUpdate
from ..models.access_schedule import AccessSchedule
from ..models.patch_job import PatchJob
from ..models.event import Event
from ..models.user import User
from ..schemas.device import (
    DeviceCreate,
    DeviceResponse,
    DeviceTypeUpdate,
    DeviceVlanUpdate,
    DeviceIpAssignmentUpdate,
    BulkDeleteRequest,
    BulkDeviceActionRequest,
    DeviceTroubleshootResponse,
    DiagnosticFixRequest,
)
from ..services.vlan_policy import (
    get_vlan_for_device_type,
    get_device_type_for_vlan,
    is_type_and_vlan_matching,
)
from ..services.access_policy import (
    get_access_decision,
    get_access_reason,
)
from ..services.network_enforcement import enforce_device_access
from ..services.vlan_automation import automate_vlan_assignment
from ..services.device_classifier import classify_device
from ..services.event_service import create_event
from ..services.auth_service import get_optional_current_user, require_admin, require_super_admin
from ..services.firewall.manager import get_active_firewall_driver
from ..services.l2_quarantine import quarantine_device_l2, restore_device_l2, add_iptables_quarantine_ip, is_protected
from ..services.endpoint_health_monitor import suppress_mac_from_auto_registration
from ..services.hostname_utils import (
    is_synthetic_hostname,
    normalize_mac,
    reconcile_hostname_for_ip,
    same_physical_endpoint,
)
from ..services.sophos_enforcement import is_sophos_configured, sophos_block_device
from ..services.device_troubleshooter import run_device_diagnostics, apply_diagnostic_fix
from ..services.cve_scanner_service import (
    get_device_vulnerabilities,
    scan_device_for_cves,
    scan_all_devices_for_cves,
)



router = APIRouter(
    prefix="/devices",
    tags=["Devices"],
)


# ------------------------------------------------------------
# ACCESS INFORMATION
# ------------------------------------------------------------

def _is_netops_host_device(device: Device) -> bool:
    """Return True if this device is the machine currently running and connected to NETOPS."""
    return is_connected_netops_host(
        ip_address=getattr(device, "ip_address", None),
        mac_address=getattr(device, "mac_address", None),
        owner_id=getattr(device, "owner_id", None),
    )


def add_access_information(device: Device):
    """
    Calculate the logical access decision shown by the API.

    Approval and Internet access are separate concepts.
    """

    device.is_netops_host = _is_netops_host_device(device)

    if not getattr(device, "ip_assignment", None):
        device.ip_assignment = "dhcp"

    is_offline = getattr(device, "status", None) in ("offline", "disconnected")

    if device.enforcement_status == "isolated":
        device.access_decision = "isolated"

    elif device.approval_status in {"pending", "rejected"}:
        device.access_decision = "quarantine"

    elif getattr(device, "vlan_id", None) is not None and not is_type_and_vlan_matching(device.device_type, device.vlan_id):
        device.access_decision = "quarantine"

    elif not device.internet_access_authorized or device.enforcement_status != "allowed":
        # Blocked or newly approved waiting for internet access -> quarantine
        device.access_decision = "quarantine"

    elif is_offline:
        # Approved and authorized device that has left Wi-Fi/LAN coverage area -> offline
        device.access_decision = "offline"

    else:
        device.access_decision = "allowed"

    # Physical connection status (online/offline) is preserved from physical detection

    # Explain the actual access state, not just approval eligibility.
    reason = get_access_reason(
        device.device_type,
        device.approval_status,
    )

    if device.enforcement_status == "isolated":
        device.access_reason = (
            "Device is explicitly isolated from the network (VLAN 90)"
        )

    elif device.approval_status in {"pending", "rejected"}:
        device.access_reason = reason

    elif reason == "Unknown or unrecognized device type":
        device.access_reason = reason

    elif not device.internet_access_authorized:
        device.access_reason = (
            "Internet access has not been explicitly authorized"
        )

    elif device.enforcement_status != "allowed":
        device.access_reason = (
            "Internet access is currently quarantined by policy or schedule"
        )

    elif is_offline:
        device.access_reason = (
            "Device is currently disconnected from network (left coverage area)"
        )

    else:
        device.access_reason = (
            "Approved recognized device with internet access allowed"
        )

    if not hasattr(device, "update_status") or device.update_status is None:
        device.update_status = "unmonitored"
        device.pending_updates = None
        device.security_updates = None
        device.last_update_check = None
        device.operating_system = None
        device.os_version = None

    return device


def attach_update_information(devices: list[Device], db: Session):
    """
    Attach the latest endpoint update telemetry to each device.
    Matches primarily by normalized MAC address, with IP fallback.
    """
    if not devices:
        return devices

    endpoint_updates = (
        db.query(EndpointUpdate)
        .order_by(EndpointUpdate.last_checked.desc())
        .limit(500)
        .all()
    )

    mac_to_update = {}
    ip_to_update = {}
    hostname_to_update = {}

    for report in endpoint_updates:
        norm_mac = normalize_mac(report.mac_address)
        if norm_mac:
            if norm_mac not in mac_to_update:
                mac_to_update[norm_mac] = report

        # Only index MAC-less reports in IP/hostname fallback tables so two different physical MACs never collide
        if not norm_mac:
            if report.ip_address and report.ip_address not in ip_to_update:
                ip_to_update[report.ip_address] = report

            if (
                report.hostname
                and not is_synthetic_hostname(report.hostname)
                and report.hostname.strip().lower() not in hostname_to_update
            ):
                hostname_to_update[report.hostname.strip().lower()] = report

    try:
        completed_jobs = db.scalars(
            select(PatchJob)
            .where(
                PatchJob.status == "COMPLETED",
                or_(PatchJob.action.is_(None), PatchJob.action != "REBOOT_MACHINE"),
            )
            .order_by(PatchJob.completed_at.desc())
            .limit(500)
        ).all()
        comp_job_device_ids = {j.device_id for j in completed_jobs if isinstance(j, PatchJob) and j.device_id}
        comp_job_macs = {normalize_mac(j.mac_address) for j in completed_jobs if isinstance(j, PatchJob) and normalize_mac(j.mac_address)}
        comp_job_hosts = {
            j.hostname.strip().lower()
            for j in completed_jobs
            if isinstance(j, PatchJob) and not normalize_mac(j.mac_address) and j.hostname and not is_synthetic_hostname(j.hostname)
        }
        comp_job_ips = {
            j.ip_address
            for j in completed_jobs
            if isinstance(j, PatchJob) and not normalize_mac(j.mac_address) and j.ip_address
        }
    except Exception:
        comp_job_device_ids = set()
        comp_job_macs = set()
        comp_job_hosts = set()
        comp_job_ips = set()

    for device in devices:
        norm_dev_mac = normalize_mac(device.mac_address)
        has_completed_job = (
            (device.id in comp_job_device_ids)
            or (norm_dev_mac and norm_dev_mac in comp_job_macs)
            or (device.hostname and not is_synthetic_hostname(device.hostname) and device.hostname.strip().lower() in comp_job_hosts)
            or (device.ip_address and device.ip_address in comp_job_ips)
        )
        is_non_comp = (
            getattr(device, "device_type", None) in (
                "phone", "mobile", "tablet", "iot", "printer", "camera",
                "access_point", "router", "switch", "media_player"
            )
            or any(
                kw in (device.hostname or "").lower()
                for kw in ("phone", "android", "iphone", "ipad", "galaxy", "tecno", "infinix", "redmi", "oppo", "vivo", "camera", "printer", "tv")
            )
        )

        matched_report = None
        if norm_dev_mac:
            matched_report = mac_to_update.get(norm_dev_mac)

        if not matched_report and device.ip_address:
            cand = ip_to_update.get(device.ip_address)
            if cand is not None and same_physical_endpoint(device.mac_address, cand.mac_address, ip_a=device.ip_address, ip_b=cand.ip_address):
                matched_report = cand

        if not matched_report and device.hostname and not is_synthetic_hostname(device.hostname):
            cand = hostname_to_update.get(device.hostname.strip().lower())
            if cand is not None and same_physical_endpoint(device.mac_address, cand.mac_address, host_a=device.hostname, host_b=cand.hostname):
                matched_report = cand

        reconciled_h = reconcile_hostname_for_ip(
            current_hostname=device.hostname,
            incoming_hostname=matched_report.hostname if matched_report else None,
            ip_address=device.ip_address,
            device_type=device.device_type,
            vendor=device.vendor,
            mac_address=device.mac_address,
            fallback_id=device.id,
            default_when_empty=bool(device.vendor or device.device_type),
        )
        if reconciled_h:
            device.hostname = reconciled_h

        if has_completed_job or is_non_comp:
            device.update_status = "up_to_date"
            device.pending_updates = 0
            device.security_updates = 0
            if matched_report:
                device.operating_system = matched_report.operating_system
                device.os_version = matched_report.os_version
                device.last_update_check = matched_report.last_checked
            else:
                device.operating_system = "Generic Network Device" if is_non_comp else "Windows"
                device.os_version = "Latest"
                device.last_update_check = getattr(device, "last_update_check", None) or datetime.now(timezone.utc)
        elif matched_report:
            device.update_status = matched_report.update_status
            device.pending_updates = matched_report.pending_updates
            if (device.pending_updates is not None and device.pending_updates == 0) and device.update_status == "updates_available":
                device.update_status = "up_to_date"
            device.security_updates = matched_report.security_updates
            device.last_update_check = matched_report.last_checked
            device.operating_system = matched_report.operating_system
            device.os_version = matched_report.os_version
        else:
            is_comp = (
                getattr(device, "device_type", None) in ("computer", "server", "ip_phone", "voip")
                or not getattr(device, "device_type", None)
                or getattr(device, "device_type", None) == "unknown"
            )
            v_str = (device.vendor or "").lower()
            h_str = (device.hostname or "").lower()
            if "apple" in v_str or "mac" in h_str:
                device.operating_system = "macOS"
                device.os_version = "Darwin"
            elif "dell" in v_str or "hp" in v_str or "lenovo" in v_str or "win" in h_str or is_comp:
                device.operating_system = "Windows"
                device.os_version = "11/10"
            else:
                device.operating_system = "Linux" if "linux" in v_str else "Generic Network Device"
                device.os_version = "Detected"

            existing_pend = getattr(device, "pending_updates", None)
            existing_up = getattr(device, "update_status", None)
            if existing_pend is not None:
                device.pending_updates = existing_pend
                device.update_status = "updates_available" if existing_pend > 0 else "up_to_date"
            elif existing_up:
                device.update_status = existing_up
                device.pending_updates = 0
            else:
                # Never fabricate fake pending updates when no agent/live check has reported any
                device.update_status = "up_to_date"
                device.pending_updates = 0

            device.security_updates = 1 if (device.pending_updates and device.pending_updates > 0) else 0
            device.last_update_check = getattr(device, "last_update_check", None) or datetime.now(timezone.utc)

    return devices


# ------------------------------------------------------------
# GET ALL DEVICES
# ------------------------------------------------------------

@router.get(
    "/",
    response_model=list[DeviceResponse],
)
def get_devices(
    scope: str | None = None,
    network_name: str | None = None,
    subnet: str | None = None,
    http_request: Request = None,
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    if not current_user:
        return []

    query = select(Device).order_by(Device.id)

    is_admin = (
        current_user.role in ("admin", "super_admin")
        or current_user.username.lower() in ("developer", "admin")
    )
    if is_admin:
        if scope and scope.startswith("user_"):
            try:
                uid = int(scope.replace("user_", ""))
                query = query.where(Device.owner_id == uid)
            except ValueError:
                pass
        # Admins and Super Admins manage and see all network devices by default
    else:
        # Standard users see devices they own or unassigned network infrastructure devices
        query = query.where(
            or_(
                Device.owner_id == current_user.id,
                Device.owner_id.is_(None),
            )
        )

    clean_net = (network_name or "").strip().lower()
    if clean_net and clean_net not in ("all", "current"):
        if clean_net == "home network":
            query = query.where(
                or_(
                    func.lower(Device.network_name) == "home network",
                    Device.network_name.is_(None),
                )
            )
        else:
            query = query.where(func.lower(Device.network_name) == clean_net)

    devices = list(db.scalars(query).all())

    # If network_name is 'current' or specific private subnet requested, filter strictly by IP subnet
    # Never let a public ISP CIDR (e.g. 102.0.19.0/24) filter out legitimate private LAN devices.
    if clean_net == "current" or subnet:
        subnets_to_match = []
        if clean_net == "current":
            # Prioritize live connected agent's private LAN/WLAN subnets for this user/site
            # so a stale browser-cached subnet (e.g. 192.168.0.0/24 after moving to 192.168.8.0/24)
            # never leaks old network devices into the Current Network view.
            try:
                req_pub_ip = None
                if http_request is not None:
                    cf_ip = http_request.headers.get("cf-connecting-ip")
                    fwd = http_request.headers.get("x-forwarded-for")
                    req_pub_ip = (cf_ip or (fwd.split(",")[0] if fwd else None) or http_request.headers.get("x-real-ip") or "").strip() or None
                agents = get_online_agents(
                    owner_id=current_user.id,
                    client_public_ip=req_pub_ip,
                    include_all_owners=is_admin,
                )
                for ag in agents:
                    if req_pub_ip and ag.get("client_public_ip") and ag.get("client_public_ip") != req_pub_ip:
                        continue
                    for a_if in ag.get("interfaces", []):
                        a_net = a_if.get("network")
                        if a_net and is_private_lan_network(a_net):
                            subnets_to_match.append(ipaddress.ip_network(a_net, strict=False))
                    if ag.get("default_network") and is_private_lan_network(ag["default_network"]):
                        subnets_to_match.append(ipaddress.ip_network(ag["default_network"], strict=False))
            except Exception:
                pass
            if not subnets_to_match:
                try:
                    subnets_info = detect_local_subnets()
                    for if_info in subnets_info.get("interfaces", []):
                        if not if_info.get("is_virtual") and if_info.get("network") and is_private_lan_network(if_info["network"]):
                            subnets_to_match.append(ipaddress.ip_network(if_info["network"], strict=False))
                except Exception:
                    pass
            # Only fall back to the client-supplied subnet query param when no live
            # agent or local host interface subnet could be detected.
            if not subnets_to_match and subnet and "/" in subnet and is_private_lan_network(subnet.strip()):
                try:
                    subnets_to_match.append(ipaddress.ip_network(subnet.strip(), strict=False))
                except Exception:
                    pass
        elif subnet and "/" in subnet and is_private_lan_network(subnet.strip()):
            try:
                subnets_to_match.append(ipaddress.ip_network(subnet.strip(), strict=False))
            except Exception:
                pass

        if subnets_to_match:
            def _in_any_subnet(ip_str: str | None) -> bool:
                if not ip_str:
                    return False
                try:
                    ip_obj = ipaddress.ip_address(ip_str)
                    return any(ip_obj in s for s in subnets_to_match)
                except Exception:
                    return False
            devices = [d for d in devices if _in_any_subnet(d.ip_address)]

    attach_update_information(devices, db)

    for device in devices:
        add_access_information(device)

    def _ip_sort_key(dev) -> tuple[int, ...]:
        ip = getattr(dev, "ip_address", None)
        if not ip or not isinstance(ip, str):
            return (999, 999, 999, 999)
        try:
            parts = [int(p) for p in ip.strip().split(".") if p.isdigit()]
            if len(parts) == 4:
                return tuple(parts)
        except Exception:
            pass
        return (999, 999, 999, 999)

    devices.sort(key=_ip_sort_key)
    return devices


@router.get("/networks")
def get_user_networks(
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    """
    Returns list of distinct networks/sites for the user with device statistics.
    Always includes 'Home Network' and 'Remote Network'.
    """
    if not current_user:
        return []

    query = select(Device.network_name, Device.status)
    if current_user.role != "super_admin" and current_user.username.lower() not in ("developer", "admin"):
        query = query.where(Device.owner_id == current_user.id)

    rows = db.execute(query).all()

    counts = {
        "Home Network": {"device_count": 0, "online_count": 0},
        "Remote Network": {"device_count": 0, "online_count": 0},
    }

    for net_name, status in rows:
        name = net_name or "Home Network"
        if name not in counts:
            counts[name] = {"device_count": 0, "online_count": 0}
        counts[name]["device_count"] += 1
        if status == "online":
            counts[name]["online_count"] += 1

    return [
        {
            "name": name,
            "device_count": data["device_count"],
            "online_count": data["online_count"],
        }
        for name, data in counts.items()
    ]


# ------------------------------------------------------------
# CREATE / DISCOVER DEVICE
# ------------------------------------------------------------

@router.post(
    "/",
    response_model=DeviceResponse,
    status_code=201,
)
def create_device(
    device_data: DeviceCreate,
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    existing_device = db.scalar(
        select(Device).where(
            Device.mac_address == device_data.mac_address
        )
    )

    if existing_device:
        raise HTTPException(
            status_code=409,
            detail="Device with this MAC address already exists",
        )

    owner_id = (
        device_data.owner_id
        if (current_user and (current_user.role == "super_admin" or current_user.username.lower() == "developer") and device_data.owner_id)
        else (current_user.id if current_user else device_data.owner_id)
    )

    # --------------------------------------------------------
    # EVERY NEW DEVICE STARTS IN QUARANTINE
    # --------------------------------------------------------

    device = Device(
        **device_data.model_dump(
            exclude={"vlan_id", "owner_id"}
        ),
        owner_id=owner_id,
        status="offline",
        approval_status="pending",
        classification_status="normal",

        # Unknown/new devices always start in VLAN 90.
        vlan_id=90,

        # New devices are blocked until explicitly allowed.
        enforcement_status="quarantined",
        internet_access_authorized=False,
    )

    db.add(device)
    db.commit()
    db.refresh(device)

    # Create discovery event.
    create_event(
        db,
        "device_detected",
        (
            f"New device detected: "
            f"{device.hostname or 'Unknown Device'} "
            f"({device.ip_address or 'No IP'}) "
            f"MAC {device.mac_address}. "
            f"Placed in VLAN 90 quarantine. "
            f"Awaiting administrator approval."
        ),
        device.id,
    )

    db.commit()
    db.refresh(device)

    add_access_information(device)

    return device


# ------------------------------------------------------------
# APPROVE DEVICE
# ------------------------------------------------------------

@router.patch(
    "/{device_id}/approve",
    response_model=DeviceResponse,
)
@router.post(
    "/{device_id}/approve",
    response_model=DeviceResponse,
)
def approve_device(
    device_id: int,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    if device.approval_status == "approved":
        add_access_information(device)
        return device

    # --------------------------------------------------------
    # APPROVAL DOES NOT GRANT INTERNET ACCESS
    # --------------------------------------------------------

    device.approval_status = "approved"

    # Keep the device blocked until the administrator
    # explicitly clicks "Allow Internet".
    device.internet_access_authorized = False
    device.enforcement_status = "quarantined"
    if not device.status:
        device.status = "online"

    has_user = isinstance(current_user, User) or (current_user and hasattr(current_user, "username") and not hasattr(current_user, "dependency"))
    actor_username = current_user.username if has_user else "administrator"
    actor_label = f"{current_user.role} '{current_user.username}'" if has_user else "administrator"

    create_event(
        db,
        "device_approved",
        (
            f"Device approved by {actor_label}: "
            f"{device.hostname or 'Unknown Device'} "
            f"({device.ip_address or 'No IP'}) "
            f"MAC {device.mac_address}. "
            f"Internet access remains blocked pending "
            f"explicit authorization."
        ),
        device.id,
        actor=actor_username,
    )

    # --------------------------------------------------------
    # AUTOMATE VLAN ASSIGNMENT
    # --------------------------------------------------------
    # VLAN automation is simulation-only for now.
    # Approval does NOT grant Internet access.
    vlan_result = automate_vlan_assignment(
        device,
        db,
    )
    # Ensure approval does NOT prematurely grant internet access
    device.internet_access_authorized = False
    device.enforcement_status = "quarantined"
    if not device.status:
        device.status = "online"

    db.commit()
    db.refresh(device)

    add_access_information(device)

    return device


# ------------------------------------------------------------
# REJECT DEVICE
# ------------------------------------------------------------

@router.patch(
    "/{device_id}/reject",
    response_model=DeviceResponse,
)
@router.post(
    "/{device_id}/reject",
    response_model=DeviceResponse,
)
def reject_device(
    device_id: int,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    if _is_netops_host_device(device):
        raise HTTPException(
            status_code=400,
            detail="Cannot reject or deny internet access to the machine currently running NETOPS.",
        )

    if device.approval_status == "rejected":
        add_access_information(device)
        return device

    device.approval_status = "rejected"

    # Rejected devices must always remain quarantined on VLAN 90
    device.internet_access_authorized = False
    device.enforcement_status = "quarantined"

    # Rejected devices return to quarantine VLAN
    device.vlan_id = 90

    enforce_device_access(
        device,
        db,
        force=True,
    )

    has_user = isinstance(current_user, User) or (current_user and hasattr(current_user, "username") and not hasattr(current_user, "dependency"))
    actor_username = current_user.username if has_user else "administrator"
    actor_label = f"{current_user.role} '{current_user.username}'" if has_user else "administrator"

    create_event(
        db,
        "device_rejected",
        (
            f"Device rejected by {actor_label}: "
            f"{device.hostname or 'Unknown Device'} "
            f"({device.ip_address or 'No IP'}) "
            f"MAC {device.mac_address}. "
            f"Device placed in VLAN 90 quarantine and internet disconnected."
        ),
        device.id,
        actor=actor_username,
    )

    db.commit()
    db.refresh(device)

    add_access_information(device)

    return device


# ------------------------------------------------------------
# ALLOW INTERNET
# ------------------------------------------------------------

@router.post(
    "/{device_id}/allow",
)
def allow_device(
    device_id: int,
    db: Session = Depends(get_db),
):
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    if device.approval_status != "approved":
        raise HTTPException(
            status_code=400,
            detail=(
                "Device must be approved before "
                "Internet access can be allowed"
            ),
        )

    # --------------------------------------------------------
    # RESTORE OPERATIONAL VLAN IF CURRENTLY IN QUARANTINE
    # For a device to be connected it must be same in TYPE and VLAN section
    # --------------------------------------------------------
    target_vlan = get_vlan_for_device_type(device.device_type)
    if not target_vlan or target_vlan == 90:
        detected = classify_device(
            hostname=device.hostname,
            vendor=device.vendor,
            mac_address=device.mac_address,
            network_interface=getattr(device, "network_interface", None),
            current_type=device.device_type,
        )
        if detected != "unknown":
            device.device_type = detected
            target_vlan = get_vlan_for_device_type(detected)
        else:
            target_vlan = 20
            if not device.device_type or device.device_type == "unknown":
                device.device_type = "computer"
    device.vlan_id = target_vlan

    # --------------------------------------------------------
    # EXPLICIT INTERNET ACCESS GRANT
    # --------------------------------------------------------

    if device.enforcement_status == "isolated":
        device.enforcement_status = "quarantined"

    device.internet_access_authorized = True
    device.status = "online"
    result = enforce_device_access(
        device,
        db,
        force=True,
    )

    create_event(
        db,
        "internet_access_allowed",
        (
            f"Internet access allowed for approved device: "
            f"{device.hostname or 'Unknown Device'} "
            f"({device.ip_address or 'No IP'}) "
            f"MAC {device.mac_address}. "
            f"VLAN {device.vlan_id or 90}."
        ),
        device.id,
    )

    db.commit()
    db.refresh(device)

    add_access_information(device)

    return {
        "device_id": device.id,
        "hostname": device.hostname,
        "ip_address": device.ip_address,
        "mac_address": device.mac_address,
        "approval_status": device.approval_status,
        "device_type": device.device_type,
        "vlan_id": device.vlan_id,
        "status": device.status,
        "decision": device.access_decision,
        "action": "allow",
        "enforcement_status": device.enforcement_status,
        "result": result,
    }


# ------------------------------------------------------------
# DISALLOW INTERNET
# ------------------------------------------------------------

@router.post(
    "/{device_id}/disallow",
)
@router.post(
    "/{device_id}/block",
)
def disallow_device(
    device_id: int,
    db: Session = Depends(get_db),
):
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    if _is_netops_host_device(device):
        raise HTTPException(
            status_code=400,
            detail="Cannot block internet access for the machine currently running NETOPS.",
        )

    # --------------------------------------------------------
    # REMOVE INTERNET ACCESS WITHOUT REJECTING DEVICE
    # Disconnected device automatically moves to Quarantine VLAN 90
    # Note: Configured access schedules remain intact unless explicitly reset
    # --------------------------------------------------------

    device.internet_access_authorized = False
    device.enforcement_status = "quarantined"
    device.vlan_id = 90

    result = enforce_device_access(
        device,
        db,
        force=True,
    )

    create_event(
        db,
        "internet_access_disallowed",
        (
            f"Internet access disabled for device: "
            f"{device.hostname or 'Unknown Device'} "
            f"({device.ip_address or 'No IP'}) "
            f"MAC {device.mac_address}. "
            f"Device approval status remains "
            f"{device.approval_status}."
        ),
        device.id,
    )

    db.commit()
    db.refresh(device)

    add_access_information(device)

    return {
        "device_id": device.id,
        "hostname": device.hostname,
        "ip_address": device.ip_address,
        "mac_address": device.mac_address,
        "approval_status": device.approval_status,
        "device_type": device.device_type,
        "vlan_id": device.vlan_id,
        "status": device.status,
        "decision": device.access_decision,
        "action": "disallow",
        "enforcement_status": device.enforcement_status,
        "result": result,
    }


# ------------------------------------------------------------
# CLASSIFY DEVICE
# ------------------------------------------------------------

@router.patch(
    "/{device_id}/type",
    response_model=DeviceResponse,
)
def set_device_type(
    device_id: int,
    device_data: DeviceTypeUpdate,
    db: Session = Depends(get_db),
):
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    old_type = device.device_type
    old_vlan = device.vlan_id
    old_review_status = device.classification_status

    new_type = (
        device_data.device_type
        .lower()
        .strip()
    )

    if new_type in ("phone", "voip", "ipphone", "smartphone", "mobile"):
        new_type = "ip_phone"
    elif new_type in ("ap", "wap", "wifi_ap", "accesspoint"):
        new_type = "access_point"
    elif new_type in ("servers",):
        new_type = "server"

    allowed_types = {
        "ip_phone",
        "phone",
        "computer",
        "cctv",
        "printer",
        "server",
        "access_point",
        "unknown",
    }

    if new_type not in allowed_types:
        raise HTTPException(
            status_code=400,
            detail=(
                "Invalid device type. "
                "Allowed values: "
                "ip_phone, computer, cctv, printer, server, access_point, unknown"
            ),
        )

    if old_type == new_type:
        raise HTTPException(
            status_code=400,
            detail="Device already has this classification",
        )

    if new_type == "unknown" and _is_netops_host_device(device):
        raise HTTPException(
            status_code=400,
            detail="Cannot move the machine currently running NETOPS to unknown/quarantine.",
        )

    # --------------------------------------------------------
    # DEVICE CLASSIFICATION
    # --------------------------------------------------------

    device.device_type = new_type

    new_vlan = get_vlan_for_device_type(
        new_type
    )

    # Safety fallback.
    if new_vlan is None:
        new_vlan = 90

    device.vlan_id = new_vlan

    # Keep TYPE and VLAN section identical: auto-align device_type to the matching VLAN
    canonical_type = get_device_type_for_vlan(new_vlan)
    if canonical_type != "unknown":
        if new_vlan == 10:
            if device.device_type not in ("phone", "ip_phone", "voip"):
                device.device_type = "ip_phone"
        else:
            device.device_type = canonical_type

    device.classification_status = "reviewed"

    create_event(
        db,
        "device_classification",
        (
            f"Manual classification change for device "
            f"{device.ip_address or 'No IP'} "
            f"({device.mac_address}): "
            f"{old_type or 'unknown'} -> {new_type}; "
            f"VLAN {old_vlan or 90} -> {new_vlan}"
        ),
        device.id,
    )

    create_event(
        db,
        "classification_review",
        (
            f"Classification review completed for device "
            f"{device.ip_address or 'No IP'} "
            f"({device.mac_address}). "
            f"Previous review status: "
            f"{old_review_status}. "
            f"Final classification: {new_type}. "
            f"Assigned VLAN: {new_vlan}."
        ),
        device.id,
    )

    # --------------------------------------------------------
    # AUTOMATIC QUARANTINE ON VLAN 90 / UNKNOWN
    # --------------------------------------------------------
    if new_vlan == 90 or new_type == "unknown":
        device.internet_access_authorized = False
        device.enforcement_status = "quarantined"
        device.status = "offline"
        enforce_device_access(
            device,
            db,
            force=True,
        )

    db.commit()
    db.refresh(device)

    add_access_information(device)

    return device


# ------------------------------------------------------------
# ACCESS DECISION
# ------------------------------------------------------------

@router.get(
    "/{device_id}/access-decision",
)
def get_device_access_decision(
    device_id: int,
    db: Session = Depends(get_db),
):
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    add_access_information(device)

    return {
        "device_id": device.id,
        "device_type": device.device_type,
        "approval_status": device.approval_status,
        "classification_status": (
            device.classification_status
        ),
        "vlan_id": device.vlan_id,
        "decision": device.access_decision,
        "enforcement_status": device.enforcement_status,
        "reason": device.access_reason,
    }


# ------------------------------------------------------------
# MANUAL ENFORCEMENT
# ------------------------------------------------------------

@router.post(
    "/{device_id}/enforce",
)
def enforce_device(
    device_id: int,
    db: Session = Depends(get_db),
):
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    # Do not allow manual enforcement to accidentally
    # give Internet access to an unapproved device.
    if device.approval_status != "approved":
        device.enforcement_status = "quarantined"
        device.status = "offline"

    result = enforce_device_access(
        device,
        db,
        force=True,
    )

    db.commit()
    db.refresh(device)

    add_access_information(device)

    return result


# ------------------------------------------------------------
# AUTOMATIC VLAN ASSIGNMENT (SINGLE & BULK)
# ------------------------------------------------------------

@router.post(
    "/automate-all-vlans",
)
def automate_all_devices_vlan(
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """
    Automatically detect and assign the optimal VLAN to all registered devices
    based on their vendor OUI, hostname, and MAC address.
    """
    query = select(Device)
    if current_user and current_user.role != "super_admin":
        query = query.where(Device.owner_id == current_user.id)
    devices = db.scalars(query).all()
    updated = []
    for device in devices:
        res = automate_vlan_assignment(device, db)
        if device.approval_status != "approved":
            device.approval_status = "approved"

        # Preserve internet authorization: Auto VLAN must NOT revoke access for already authorized devices.
        if not device.internet_access_authorized:
            device.internet_access_authorized = False
            if device.enforcement_status != "isolated":
                device.enforcement_status = "quarantined"
            device.status = "offline"
        else:
            if device.enforcement_status != "isolated":
                device.enforcement_status = "allowed"

        enforce_device_access(device, db, force=True)
        add_access_information(device)
        updated.append({
            "id": device.id,
            "hostname": device.hostname,
            "mac_address": device.mac_address,
            "vendor": device.vendor,
            "device_type": device.device_type,
            "vlan_id": device.vlan_id,
            "status": device.status,
            "enforcement_status": device.enforcement_status,
        })
    db.commit()
    return {
        "status": "completed",
        "total_processed": len(updated),
        "devices": updated,
    }


@router.post(
    "/{device_id}/automate-vlan",
)
def automate_device_vlan(
    device_id: int,
    db: Session = Depends(get_db),
):
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    result = automate_vlan_assignment(
        device,
        db,
    )

    # Auto VLAN assigns the VLAN based on classification criteria, but must NOT grant internet access if unauthorized.
    # Preserve existing internet access authorization if already granted.
    if device.approval_status != "approved":
        device.approval_status = "approved"

    if not device.internet_access_authorized:
        device.internet_access_authorized = False
        if device.enforcement_status != "isolated":
            device.enforcement_status = "quarantined"
        device.status = "offline"
    else:
        if device.enforcement_status != "isolated":
            device.enforcement_status = "allowed"

    enforce_device_access(
        device,
        db,
        force=True,
    )

    db.commit()
    db.refresh(device)

    add_access_information(device)

    result["internet_access_authorized"] = device.internet_access_authorized
    result["enforcement_status"] = device.enforcement_status
    result["status"] = device.status

    return result


# ------------------------------------------------------------
# UPDATE DEVICE VLAN
# ------------------------------------------------------------

@router.patch(
    "/{device_id}/vlan",
    response_model=DeviceResponse,
)
def set_device_vlan(
    device_id: int,
    vlan_data: DeviceVlanUpdate,
    db: Session = Depends(get_db),
):
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    old_vlan = device.vlan_id
    new_vlan = vlan_data.vlan_id

    allowed_vlans = {10, 20, 30, 40, 50, 60, 90}
    if new_vlan not in allowed_vlans:
        raise HTTPException(
            status_code=400,
            detail="Invalid VLAN ID. Allowed VLANs: 10 (IP Phones), 20 (Computers), 30 (CCTV), 40 (Printers), 50 (Servers), 60 (Access Points), 90 (Quarantine)",
        )

    if new_vlan == 90 and _is_netops_host_device(device):
        raise HTTPException(
            status_code=400,
            detail="Cannot move the machine currently running NETOPS to Quarantine VLAN 90.",
        )

    device.vlan_id = new_vlan

    # Keep TYPE and VLAN section identical: auto-align device_type to the matching VLAN
    canonical_type = get_device_type_for_vlan(new_vlan)
    if canonical_type != "unknown":
        if new_vlan == 10:
            if device.device_type not in ("phone", "ip_phone", "voip"):
                device.device_type = "ip_phone"
        else:
            device.device_type = canonical_type

    # If moving to Quarantine VLAN 90, automatically disconnect internet access immediately
    if new_vlan == 90:
        device.internet_access_authorized = False
        device.enforcement_status = "quarantined"
        device.status = "offline"
        enforce_device_access(
            device,
            db,
            force=True,
        )
        create_event(
            db,
            "vlan_quarantine",
            (
                f"Device {device.hostname or 'Unknown Device'} "
                f"({device.ip_address or 'No IP'}) "
                f"placed in Quarantine VLAN 90. Internet access automatically disconnected."
            ),
            device.id,
        )
    else:
        if device.enforcement_status == "isolated":
            device.enforcement_status = "quarantined"
            device.status = "offline"
        create_event(
            db,
            "vlan_change",
            (
                f"Device {device.hostname or 'Unknown Device'} "
                f"({device.ip_address or 'No IP'}) "
                f"moved from VLAN {old_vlan or 90} to VLAN {new_vlan}."
            ),
            device.id,
        )
        if device.approval_status == "approved" and device.internet_access_authorized:
            enforce_device_access(
                device,
                db,
                force=True,
            )

    db.commit()
    db.refresh(device)

    add_access_information(device)

    return device


# ------------------------------------------------------------
# UPDATE DEVICE IP ASSIGNMENT (DHCP vs STATIC)
# ------------------------------------------------------------

@router.patch(
    "/{device_id}/ip-assignment",
    response_model=DeviceResponse,
)
def set_device_ip_assignment(
    device_id: int,
    assignment_data: DeviceIpAssignmentUpdate,
    db: Session = Depends(get_db),
):
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    val = assignment_data.ip_assignment.lower().strip()
    if val not in ("dhcp", "static"):
        raise HTTPException(
            status_code=400,
            detail="Invalid IP assignment. Allowed values: 'dhcp', 'static'",
        )

    old_val = getattr(device, "ip_assignment", "dhcp")
    device.ip_assignment = val

    create_event(
        db,
        "device_configuration",
        (
            f"Device {device.hostname or device.ip_address or device.mac_address} "
            f"IP assignment type updated from {old_val.upper()} to {val.upper()}."
        ),
        device.id,
    )

    db.commit()
    db.refresh(device)

    add_access_information(device)

    return device


# ------------------------------------------------------------
# ISOLATE DEVICE
# ------------------------------------------------------------

@router.post(
    "/{device_id}/isolate",
    response_model=DeviceResponse,
)
def isolate_device(
    device_id: int,
    db: Session = Depends(get_db),
):
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    if (
        _is_netops_host_device(device)
        or is_protected(device.ip_address, device.mac_address)
        or device.device_type in ("router", "firewall", "switch")
    ):
        raise HTTPException(
            status_code=400,
            detail="Cannot isolate critical network infrastructure or the machine currently running NETOPS.",
        )

    old_vlan = device.vlan_id

    device.enforcement_status = "isolated"
    device.internet_access_authorized = False
    device.vlan_id = 90

    # Disable active access schedules while device is explicitly isolated
    try:
        active_schedules = (
            db.query(AccessSchedule)
            .filter(
                AccessSchedule.device_id == device.id,
                AccessSchedule.enabled.is_(True),
            )
            .all()
        )
        for sch in active_schedules:
            sch.enabled = False
    except Exception:
        pass

    enforce_device_access(
        device,
        db,
        force=True,
    )

    create_event(
        db,
        "device_isolated",
        (
            f"Device isolated by administrator: "
            f"{device.hostname or 'Unknown Device'} "
            f"({device.ip_address or 'No IP'}) "
            f"MAC {device.mac_address}. "
            f"Moved from VLAN {old_vlan or 90} to Quarantine VLAN 90 and network/internet access blocked."
        ),
        device.id,
    )

    db.commit()
    db.refresh(device)

    attach_update_information([device], db)
    add_access_information(device)

    return device


# ------------------------------------------------------------
# UNISOLATE / RELEASE DEVICE FROM ISOLATION
# ------------------------------------------------------------

@router.post(
    "/{device_id}/unisolate",
    response_model=DeviceResponse,
)
def unisolate_device(
    device_id: int,
    db: Session = Depends(get_db),
):
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    device.enforcement_status = "quarantined"

    if device.approval_status == "approved":
        target_vlan = get_vlan_for_device_type(device.device_type)
        if not target_vlan or target_vlan == 90:
            detected = classify_device(
                hostname=device.hostname,
                vendor=device.vendor,
                mac_address=device.mac_address,
                network_interface=getattr(device, "network_interface", None),
                current_type=device.device_type,
            )
            if detected != "unknown":
                device.device_type = detected
                target_vlan = get_vlan_for_device_type(detected)
            else:
                target_vlan = 20
                if not device.device_type or device.device_type == "unknown":
                    device.device_type = "computer"
        device.vlan_id = target_vlan
    else:
        device.vlan_id = 90

    enforce_device_access(
        device,
        db,
        force=True,
    )

    create_event(
        db,
        "device_unisolated",
        (
            f"Device released from isolation by administrator: "
            f"{device.hostname or 'Unknown Device'} "
            f"({device.ip_address or 'No IP'}) "
            f"MAC {device.mac_address}. "
            f"Assigned to VLAN {device.vlan_id}."
        ),
        device.id,
    )

    db.commit()
    db.refresh(device)

    attach_update_information([device], db)
    add_access_information(device)

    return device


# ------------------------------------------------------------
# RESET / RE-TEST DEVICE FOR LAN CONNECTION EXPERIMENT
# ------------------------------------------------------------

@router.post(
    "/{device_id}/reset-experiment",
    response_model=DeviceResponse,
)
def reset_device_for_experiment(
    device_id: int,
    db: Session = Depends(get_db),
):
    """
    Reset a device back to its initial newly-connected LAN state
    (approval_status='pending', vlan_id=90, enforcement_status='quarantined',
    internet_access_authorized=False) and emit a real-time new_device LAN
    connection notification event so the administrator can step through
    the full onboarding & enforcement experiment from Step 1.
    """
    device = db.get(Device, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    if _is_netops_host_device(device):
        raise HTTPException(
            status_code=400,
            detail="Cannot quarantine or reset the machine currently running NETOPS.",
        )

    device.approval_status = "pending"
    device.classification_status = "normal"
    device.vlan_id = 90
    device.enforcement_status = "quarantined"
    device.internet_access_authorized = False

    try:
        enforce_device_access(device, db, force=True)
    except Exception:
        pass

    create_event(
        db,
        "new_device",
        (
            f"Machine connected to LAN ({device.network_interface or 'eth0'}): "
            f"{device.hostname or 'Experimental Machine'} "
            f"({device.ip_address or 'No IP'} / {device.mac_address}) "
            f"[{device.vendor or 'LAN Endpoint'}] — "
            f"Placed in VLAN 90 Quarantine. Awaiting administrator review & approval."
        ),
        device.id,
    )

    db.commit()
    db.refresh(device)

    attach_update_information([device], db)
    add_access_information(device)

    return device


# ------------------------------------------------------------
# PERMANENTLY DELETE DEVICE
# ------------------------------------------------------------

def _quarantine_and_block_device_on_network(device: Device):
    """
    Ensure a deleted device is strictly denied internet access across all
    live network controls (firewall drivers, live Layer 2 quarantine, and Sophos).
    Executes in < 1ms at kernel level; external firewall calls are queued
    asynchronously so HTTP delete returns immediately.
    """
    if _is_netops_host_device(device) or is_protected(device.ip_address, device.mac_address):
        return
    ip_address = device.ip_address
    hostname = device.hostname or "Deleted Host"
    mac_address = device.mac_address

    # 1. Instant Layer 2 iptables drop in kernel (< 1ms)
    if ip_address:
        try:
            add_iptables_quarantine_ip(ip_address)
        except Exception:
            pass
        try:
            quarantine_device_l2(ip_address, mac_address, burst=3, interface=getattr(device, "network_interface", None))
        except Exception:
            pass

    # 2. Asynchronous firewall block in background thread (strictly non-blocking)
    def _async_firewall_block(target_ip, target_host, target_mac):
        try:
            active_fw = get_active_firewall_driver()
            if active_fw and active_fw.is_configured():
                active_fw.block_device(target_ip, target_host, target_mac)
        except Exception:
            pass
        try:
            if is_sophos_configured() and target_ip:
                sophos_block_device(target_ip, target_host)
        except Exception:
            pass

    if ip_address:
        threading.Thread(
            target=_async_firewall_block,
            args=(ip_address, hostname, mac_address),
            daemon=True,
        ).start()


def _purge_device_records(db: Session, device: Device):
    """Purge all foreign key dependencies and state related to a device."""
    # Block and quarantine device on firewall & switch before database removal
    _quarantine_and_block_device_on_network(device)

    device_id = device.id
    mac = device.mac_address
    hostname = device.hostname

    # Suppress MAC from 4s background monitor loop so it isn't auto-resurrected
    if mac:
        suppress_mac_from_auto_registration(mac)

    # 1. Device vulnerabilities (Foreign Key)
    db.execute(delete(DeviceVulnerability).where(DeviceVulnerability.device_id == device_id))

    # 2. Access schedules
    db.execute(delete(AccessSchedule).where(AccessSchedule.device_id == device_id))

    # 3. Patch remediation jobs
    db.execute(
        delete(PatchJob).where(
            or_(
                PatchJob.device_id == device_id,
                PatchJob.mac_address == mac,
            )
        )
    )

    # 4. Endpoint update telemetry reports (avoid deleting another MAC's telemetry via synthetic hostname collision)
    if mac:
        norm_del_mac = normalize_mac(mac)
        conditions = [
            EndpointUpdate.mac_address == mac,
            func.upper(func.replace(func.replace(EndpointUpdate.mac_address, ":", ""), "-", "")) == norm_del_mac,
        ]
        if hostname and not is_synthetic_hostname(hostname):
            conditions.append((EndpointUpdate.hostname == hostname) & (EndpointUpdate.mac_address.is_(None)))
        db.execute(delete(EndpointUpdate).where(or_(*conditions)))

    # 5. Device events
    db.execute(delete(Event).where(Event.device_id == device_id))

    # 6. Device record itself
    db.delete(device)


@router.delete("/{device_id}", status_code=200)
def delete_device_permanently(
    device_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_super_admin),
):
    """
    Permanently delete a device from the database and remove all its
    associated access schedules, patch remediation jobs, endpoint telemetry,
    and historical event logs.
    Available to Administrators and Super Administrators (Developers).
    If the device connects again, it will be treated as a brand new machine.
    """
    device = db.get(Device, device_id)
    if not device:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    mac_address = device.mac_address
    hostname = device.hostname or "Unknown Host"
    ip_address = device.ip_address or "No IP"

    try:
        _purge_device_records(db, device)

        actor_username = current_user.username
        actor_label = f"{str(current_user.role).title()} '{current_user.username}'"

        # Log permanent deletion event
        create_event(
            db,
            "device_permanently_deleted",
            (
                f"Machine permanently deleted from inventory by {actor_label}: {hostname} ({ip_address} / {mac_address}). "
                f"Internet access immediately denied and device quarantined across firewalls and switches. "
                f"Future connections will be treated as new devices requiring full approval procedure."
            ),
            None,
            actor=actor_username,
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Failed to permanently delete device: {str(exc)}",
        )

    return {
        "status": "deleted",
        "message": f"Device '{hostname}' ({mac_address}) permanently deleted and denied internet access. It will be treated as a new machine upon reconnecting.",
        "device_id": device_id,
        "mac_address": mac_address,
    }


@router.post("/bulk-delete", status_code=200)
def bulk_delete_devices_permanently(
    req: BulkDeleteRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_super_admin),
):
    """
    Bulk permanently delete multiple devices by their IDs.
    Available to Administrators and Super Administrators (Developers).
    All telemetry, schedules, and jobs are removed. Reconnections will be treated as new machines.
    """
    if not req.device_ids:
        raise HTTPException(status_code=400, detail="No device IDs provided for deletion.")

    devices = db.scalars(select(Device).where(Device.id.in_(req.device_ids))).all()
    if not devices:
        return {"status": "ok", "deleted_count": 0, "message": "No matching devices found."}

    deleted_count = 0
    deleted_names = []

    try:
        for device in devices:
            name = device.hostname or device.mac_address
            deleted_names.append(name)
            _purge_device_records(db, device)
            deleted_count += 1

        actor_username = current_user.username
        actor_label = f"{str(current_user.role).title()} '{current_user.username}'"

        create_event(
            db,
            "devices_bulk_deleted",
            (
                f"Permanently deleted {deleted_count} machine(s) from inventory by {actor_label}: "
                f"{', '.join(deleted_names[:8])}{'...' if len(deleted_names) > 8 else ''}. "
                f"All state cleared. Future connections will be treated as new devices."
            ),
            None,
            actor=actor_username,
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Failed to bulk delete devices: {str(exc)}",
        )

    return {
        "status": "bulk_deleted",
        "deleted_count": deleted_count,
        "message": f"Successfully deleted {deleted_count} machine(s). Any reconnecting machine will be treated as a new device.",
    }


@router.post("/bulk-approve", status_code=200)
def bulk_approve_devices(
    req: BulkDeviceActionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """
    Bulk approve multiple devices by their IDs.
    Assigns operational VLANs via automate_vlan_assignment() while keeping
    internet access blocked pending explicit "Allow Internet" authorization.
    Already-approved devices are preserved without altering their internet state.
    """
    unique_ids = list(dict.fromkeys(req.device_ids))
    if not unique_ids:
        raise HTTPException(status_code=400, detail="No device IDs provided for approval.")

    devices = db.scalars(select(Device).where(Device.id.in_(unique_ids))).all()
    found_map = {d.id: d for d in devices}
    not_found_ids = [did for did in unique_ids if did not in found_map]

    approved_ids: list[int] = []
    already_approved_ids: list[int] = []
    approved_names: list[str] = []

    actor_username = current_user.username
    actor_label = f"{current_user.role} '{current_user.username}'"

    try:
        for did in unique_ids:
            device = found_map.get(did)
            if device is None:
                continue

            if device.approval_status == "approved":
                already_approved_ids.append(device.id)
                continue

            device.approval_status = "approved"
            device.internet_access_authorized = False
            device.enforcement_status = "quarantined"
            if not device.status:
                device.status = "online"

            create_event(
                db,
                "device_approved",
                (
                    f"Device approved by {actor_label}: "
                    f"{device.hostname or 'Unknown Device'} "
                    f"({device.ip_address or 'No IP'}) "
                    f"MAC {device.mac_address}. "
                    f"Internet access remains blocked pending "
                    f"explicit authorization."
                ),
                device.id,
                actor=actor_username,
            )

            automate_vlan_assignment(device, db)
            # Ensure approval does NOT prematurely grant internet access
            device.internet_access_authorized = False
            device.enforcement_status = "quarantined"
            if not device.status:
                device.status = "online"

            approved_ids.append(device.id)
            approved_names.append(device.hostname or device.ip_address or device.mac_address)

        if approved_ids:
            create_event(
                db,
                "devices_bulk_approved",
                (
                    f"Bulk approved {len(approved_ids)} device(s) by {actor_label}: "
                    f"{', '.join(approved_names[:8])}{'...' if len(approved_names) > 8 else ''}. "
                    f"Internet access remains blocked pending explicit authorization."
                ),
                None,
                actor=actor_username,
            )

        db.commit()
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Failed to bulk approve devices: {str(exc)}",
        )

    parts = []
    if approved_ids:
        parts.append(f"Approved {len(approved_ids)} device(s)")
    if already_approved_ids:
        parts.append(f"{len(already_approved_ids)} already approved")
    if not_found_ids:
        parts.append(f"{len(not_found_ids)} not found")

    return {
        "status": "bulk_approved",
        "approved_count": len(approved_ids),
        "already_approved_count": len(already_approved_ids),
        "approved_ids": approved_ids,
        "already_approved_ids": already_approved_ids,
        "not_found_ids": not_found_ids,
        "message": ". ".join(parts) + "." if parts else "No devices updated.",
    }


@router.post("/bulk-allow", status_code=200)
def bulk_allow_devices(
    req: BulkDeviceActionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """
    Bulk authorize internet access for multiple approved devices by their IDs.
    Unapproved devices are skipped and reported so the two-step security
    workflow (Approve -> Allow Internet) is preserved.
    """
    unique_ids = list(dict.fromkeys(req.device_ids))
    if not unique_ids:
        raise HTTPException(status_code=400, detail="No device IDs provided for internet access authorization.")

    devices = db.scalars(select(Device).where(Device.id.in_(unique_ids))).all()
    found_map = {d.id: d for d in devices}
    not_found_ids = [did for did in unique_ids if did not in found_map]

    allowed_ids: list[int] = []
    skipped_unapproved_ids: list[int] = []
    allowed_names: list[str] = []

    actor_username = current_user.username
    actor_label = f"{current_user.role} '{current_user.username}'"

    try:
        for did in unique_ids:
            device = found_map.get(did)
            if device is None:
                continue

            if device.approval_status != "approved":
                skipped_unapproved_ids.append(device.id)
                continue

            target_vlan = get_vlan_for_device_type(device.device_type)
            if not target_vlan or target_vlan == 90:
                detected = classify_device(
                    hostname=device.hostname,
                    vendor=device.vendor,
                    mac_address=device.mac_address,
                    network_interface=getattr(device, "network_interface", None),
                    current_type=device.device_type,
                )
                if detected != "unknown":
                    device.device_type = detected
                    target_vlan = get_vlan_for_device_type(detected)
                else:
                    target_vlan = 20
                    if not device.device_type or device.device_type == "unknown":
                        device.device_type = "computer"
            device.vlan_id = target_vlan

            if device.enforcement_status == "isolated":
                device.enforcement_status = "quarantined"

            device.internet_access_authorized = True
            device.status = "online"
            enforce_device_access(
                device,
                db,
                force=True,
            )

            create_event(
                db,
                "internet_access_allowed",
                (
                    f"Internet access allowed for approved device by {actor_label}: "
                    f"{device.hostname or 'Unknown Device'} "
                    f"({device.ip_address or 'No IP'}) "
                    f"MAC {device.mac_address}. "
                    f"VLAN {device.vlan_id or 90}."
                ),
                device.id,
                actor=actor_username,
            )

            allowed_ids.append(device.id)
            allowed_names.append(device.hostname or device.ip_address or device.mac_address)

        if not allowed_ids and skipped_unapproved_ids:
            db.rollback()
            raise HTTPException(
                status_code=400,
                detail="Selected device(s) must be approved before Internet access can be allowed.",
            )

        if allowed_ids:
            create_event(
                db,
                "devices_bulk_internet_allowed",
                (
                    f"Bulk allowed internet access for {len(allowed_ids)} approved device(s) by {actor_label}: "
                    f"{', '.join(allowed_names[:8])}{'...' if len(allowed_names) > 8 else ''}."
                ),
                None,
                actor=actor_username,
            )

        db.commit()
    except HTTPException:
        raise
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Failed to bulk allow internet access: {str(exc)}",
        )

    parts = []
    if allowed_ids:
        parts.append(f"Allowed internet access for {len(allowed_ids)} device(s)")
    if skipped_unapproved_ids:
        parts.append(f"skipped {len(skipped_unapproved_ids)} unapproved device(s)")
    if not_found_ids:
        parts.append(f"{len(not_found_ids)} not found")

    return {
        "status": "bulk_allowed",
        "allowed_count": len(allowed_ids),
        "skipped_unapproved_count": len(skipped_unapproved_ids),
        "allowed_ids": allowed_ids,
        "skipped_unapproved_ids": skipped_unapproved_ids,
        "not_found_ids": not_found_ids,
        "message": ". ".join(parts) + "." if parts else "No devices updated.",
    }


# ------------------------------------------------------------
# DEVICE TROUBLESHOOTING & DIAGNOSTICS
# ------------------------------------------------------------

class AgentTroubleshootResultPayload(BaseModel):
    request_id: str | None = None
    device_id: int | None = None
    agent_id: str | None = None
    agent_hostname: str | None = None
    detected_interface: str | None = None
    ping_reachable: bool = False
    ping_detail: str | None = None
    arp_reachable: bool = False
    arp_detail: str | None = None
    detected_ip: str | None = None
    open_ports: list[dict] = []


@router.post("/agent-troubleshoot-result")
def submit_agent_troubleshoot_result(
    payload: AgentTroubleshootResultPayload,
    current_user: User | None = Depends(get_optional_current_user),
):
    """Receive live L2/L3/L4 diagnostic probe results from a remote connected netops_probe agent."""
    complete_troubleshoot_command(payload.request_id, payload.model_dump())
    return {"status": "ok", "request_id": payload.request_id}


@router.post(
    "/{device_id}/troubleshoot",
    response_model=DeviceTroubleshootResponse,
)
def troubleshoot_device(
    device_id: int,
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    """
    Run on-demand multi-layer diagnostic suite on a machine (especially offline machines)
    to identify root causes: ARP link status, IP drift, ICMP firewall blocking,
    open TCP ports, routing issues, VLAN quarantine, and agent telemetry.
    In cloud mode, relays live L2/L3/L4 probing to the user's connected remote netops_probe agent.
    """
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    is_cloud_env = (
        os.environ.get("CLOUD_MODE", "").lower() in ("true", "1")
        or bool(os.environ.get("RENDER"))
        or not has_local_physical_interface()
    )
    diag_result = None
    if is_cloud_env:
        owner_id = current_user.id if current_user else device.owner_id
        include_all = bool(current_user and getattr(current_user, "role", None) in ("admin", "super_admin"))
        matched_agent = get_best_online_agent(
            owner_id=owner_id,
            include_all_owners=include_all,
        )
        if matched_agent:
            cmd = queue_troubleshoot_command(
                agent_id=matched_agent["agent_id"],
                device_id=device.id,
                ip_address=device.ip_address,
                mac_address=device.mac_address,
                hostname=device.hostname,
                network_interface=device.network_interface,
                requested_by=owner_id,
            )
            probe_data = wait_for_troubleshoot_completion(cmd["request_id"], timeout=25.0)
            if probe_data is not None:
                from ..services.device_troubleshooter import build_device_diagnostics_from_probe
                diag_result = build_device_diagnostics_from_probe(db, device, probe_data)

    if diag_result is None:
        diag_result = run_device_diagnostics(db, device)

    # If diagnostics discovered that the device is actually online and responding,
    # synchronize status to online in the database
    if diag_result["diagnosed_status"] in ("online_reachable", "firewall_icmp_blocked") and device.status != "online":
        device.status = "online"
        device.last_seen = datetime.now()
        db.commit()
        db.refresh(device)
        diag_result["recorded_status"] = "online"

    return diag_result


@router.post(
    "/{device_id}/troubleshoot/apply-fix",
)
def apply_troubleshoot_fix(
    device_id: int,
    payload: DiagnosticFixRequest,
    db: Session = Depends(get_db),
):
    """
    Apply an automated remediation fix based on diagnostic findings
    (e.g., updating IP address after DHCP drift, or marking machine online).
    """
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    result = apply_diagnostic_fix(
        db=db,
        device=device,
        action=payload.action,
        new_ip=payload.new_ip,
    )
    if not result.get("success"):
        raise HTTPException(
            status_code=400,
            detail=result.get("message", "Failed to apply fix"),
        )
    return result


# ------------------------------------------------------------
# CVE VULNERABILITY SCANNER ENDPOINTS
# ------------------------------------------------------------

@router.post("/scan-cve-all")
def scan_all_devices_cve_endpoint(
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Scan all network inventory devices for CVE vulnerabilities and return risk posture."""
    return scan_all_devices_for_cves(db)


@router.get("/vulnerabilities/summary")
def get_vulnerabilities_summary_endpoint(
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Retrieve overall CVE risk breakdown across all network endpoints."""
    return scan_all_devices_for_cves(db)


@router.get("/{device_id}/vulnerabilities")
def get_device_vulnerabilities_endpoint(
    device_id: int,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Retrieve CVE security vulnerabilities and CVSS scores for a specific device."""
    try:
        return get_device_vulnerabilities(db, device_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/{device_id}/scan-cve")
def scan_single_device_cve_endpoint(
    device_id: int,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Trigger an on-demand CVE vulnerability scan for a specific endpoint."""
    try:
        return scan_device_for_cves(db, device_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))





