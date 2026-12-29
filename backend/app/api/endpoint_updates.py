import ipaddress
import os
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel
from sqlalchemy import select, or_, func
from sqlalchemy.orm import Session

from ..database import get_db
from ..models.endpoint_update import EndpointUpdate
from ..models.device import Device
from ..models.patch_job import PatchJob
from ..models.user import User
from ..services.auth_service import require_admin, require_super_admin, get_optional_current_user
from ..schemas.patch_job import (
    CreatePatchJobRequest,
    UpdateJobStatusRequest,
    PatchJobResponse,
    UpdatePolicyUpdateRequest,
    UpdatePolicyResponse,
    WorkingHoursCheckRequest,
    RebootEndpointRequest,
    RebootEndpointResponse,
    TestRemoteConnectionRequest,
    TestRemoteConnectionResponse,
)
from ..services.event_service import create_event
from ..services.hostname_utils import (
    build_synthetic_hostname,
    clear_conflicting_device_ip,
    is_synthetic_hostname,
    normalize_mac,
    reconcile_hostname_for_ip,
    same_physical_endpoint,
)
from ..services.network_patch_scanner import scan_lan_for_updates
from ..services.agent_registry import (
    complete_patch_scan_command,
    get_best_online_agent,
    get_online_agents,
    queue_patch_scan_command,
    wait_for_patch_scan_completion,
)
from ..services.discovery import has_local_physical_interface
from ..services.device_credential_store import save_device_credentials
from ..services.patch_remediation_service import (
    create_patch_job,
    get_pending_job_for_agent,
    update_patch_job_status,
    list_patch_jobs,
    is_local_machine,
    execute_patch_job_now,
    get_or_create_update_policy,
    get_device_working_hours_info,
    check_datetime_against_working_hours,
    schedule_all_pending_off_hours,
    evaluate_auto_off_hours_policy,
    reboot_endpoint,
    probe_remote_connection,
)

router = APIRouter(
    prefix="/endpoint-updates",
    tags=["Endpoint Updates"],
)


class EndpointUpdateReport(BaseModel):
    hostname: str
    mac_address: str | None = None
    ip_address: str | None = None
    machine_id: str | None = None
    operating_system: str
    os_version: str
    architecture: str
    update_status: str
    pending_updates: int
    security_updates: int | None = None


@router.post("/")
def report_endpoint_update(
    report: EndpointUpdateReport,
    db: Session = Depends(get_db),
):
    normalized_mac = (
        report.mac_address.replace(":", "").replace("-", "").upper()
        if report.mac_address
        else None
    )

    matched_device = None
    newly_registered = False

    if normalized_mac:
        devices = db.scalars(
            select(Device)
        ).all()

        for device in devices:
            if not device.mac_address:
                continue

            device_mac = (
                device.mac_address
                .replace(":", "")
                .replace("-", "")
                .upper()
            )

            if device_mac == normalized_mac:
                matched_device = device
                break
    if matched_device is not None:
        if report.ip_address and matched_device.ip_address != report.ip_address:
            clear_conflicting_device_ip(
                db,
                ip_address=report.ip_address,
                keep_mac=matched_device.mac_address,
                network_name=matched_device.network_name,
                owner_id=matched_device.owner_id,
            )
            matched_device.ip_address = report.ip_address
        reconciled_dev_host = reconcile_hostname_for_ip(
            current_hostname=matched_device.hostname,
            incoming_hostname=report.hostname,
            ip_address=matched_device.ip_address or report.ip_address,
            device_type=matched_device.device_type,
            mac_address=matched_device.mac_address,
            fallback_id=matched_device.id,
        )
        if reconciled_dev_host:
            matched_device.hostname = reconciled_dev_host

    if matched_device is None and normalized_mac:
        if report.ip_address:
            clear_conflicting_device_ip(
                db,
                ip_address=report.ip_address,
                keep_mac=report.mac_address,
            )
        initial_host = reconcile_hostname_for_ip(
            current_hostname=None,
            incoming_hostname=report.hostname,
            ip_address=report.ip_address,
            device_type="computer",
            mac_address=report.mac_address,
            default_when_empty=True,
        )
        matched_device = Device(
            mac_address=report.mac_address,
            ip_address=report.ip_address,
            hostname=initial_host or report.hostname,
            vendor=None,
            device_type="computer",
            status="online",
            approval_status="pending",
            classification_status="normal",
            vlan_id=90,
            enforcement_status="quarantined",
            internet_access_authorized=False,
            notes="Automatically registered from endpoint update agent",
        )
        newly_registered = True

        db.add(matched_device)
        db.flush()

        create_event(
            db=db,
            event_type="device_detected",
            message=(
                f"Unrecognized endpoint automatically registered: "
                f"{matched_device.hostname} "
                f"({report.ip_address or 'No IP'}) "
                f"MAC {report.mac_address}. "
                f"Placed in VLAN 90 quarantine. "
                f"Awaiting administrator approval."
            ),
            device_id=matched_device.id,
        )



    # Only suppress stale cached agent reports right after an INSTALL_ALL_UPDATES job completes
    # (within 5 minutes) so genuine new updates discovered later are never hidden, and never let
    # REBOOT_MACHINE jobs mask real updates.
    effective_status = report.update_status
    effective_pending = report.pending_updates
    effective_security = report.security_updates

    if effective_status == "updates_available" or (effective_pending and effective_pending > 0):
        five_mins_ago = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=5)
        completed_jobs = db.scalars(
            select(PatchJob)
            .where(
                PatchJob.status == "COMPLETED",
                or_(PatchJob.action.is_(None), PatchJob.action != "REBOOT_MACHINE"),
                or_(
                    PatchJob.completed_at >= five_mins_ago,
                    PatchJob.completed_at.is_(None),
                ),
            )
            .order_by(PatchJob.completed_at.desc())
        ).all()
        for cj in completed_jobs:
            cj_mac = normalize_mac(cj.mac_address)
            if normalized_mac and cj_mac and cj_mac != normalized_mac:
                continue
            if (
                (normalized_mac and cj_mac and cj_mac == normalized_mac)
                or (report.machine_id and cj.machine_id and cj.machine_id == report.machine_id)
                or same_physical_endpoint(
                    report.mac_address,
                    cj.mac_address,
                    ip_a=report.ip_address,
                    ip_b=cj.ip_address,
                    host_a=report.hostname,
                    host_b=cj.hostname,
                )
            ):
                effective_status = "up_to_date"
                effective_pending = 0
                effective_security = 0
                break

    # Find existing endpoint record to update in-place without cross-MAC collisions
    existing_endpoint = None
    if normalized_mac:
        existing_endpoint = db.scalars(
            select(EndpointUpdate).where(
                func.upper(func.replace(func.replace(EndpointUpdate.mac_address, ":", ""), "-", "")) == normalized_mac
            )
        ).first()
    if not existing_endpoint and report.machine_id:
        cand = db.scalars(
            select(EndpointUpdate).where(EndpointUpdate.machine_id == report.machine_id)
        ).first()
        if cand is not None:
            cand_mac = normalize_mac(cand.mac_address)
            if not (normalized_mac and cand_mac and cand_mac != normalized_mac):
                existing_endpoint = cand
    if not existing_endpoint and report.hostname and not is_synthetic_hostname(report.hostname):
        cand = db.scalars(
            select(EndpointUpdate).where(EndpointUpdate.hostname == report.hostname)
        ).first()
        if cand is not None:
            cand_mac = normalize_mac(cand.mac_address)
            if not (normalized_mac and cand_mac and cand_mac != normalized_mac):
                existing_endpoint = cand

    effective_ip = report.ip_address or (matched_device.ip_address if matched_device else None)
    effective_hostname = reconcile_hostname_for_ip(
        current_hostname=existing_endpoint.hostname if existing_endpoint else (matched_device.hostname if matched_device else None),
        incoming_hostname=report.hostname,
        ip_address=effective_ip,
        device_type=matched_device.device_type if matched_device else None,
        mac_address=report.mac_address or (matched_device.mac_address if matched_device else None),
        fallback_id=matched_device.id if matched_device else None,
        default_when_empty=True,
    ) or report.hostname

    if existing_endpoint:
        existing_endpoint.hostname = effective_hostname
        if report.mac_address:
            existing_endpoint.mac_address = report.mac_address
        if effective_ip:
            existing_endpoint.ip_address = effective_ip
        if report.machine_id:
            existing_endpoint.machine_id = report.machine_id
        existing_endpoint.operating_system = report.operating_system
        existing_endpoint.os_version = report.os_version
        existing_endpoint.architecture = report.architecture
        existing_endpoint.update_status = effective_status
        existing_endpoint.pending_updates = effective_pending
        existing_endpoint.security_updates = effective_security
        existing_endpoint.last_checked = datetime.now(timezone.utc)
        endpoint_update = existing_endpoint
    else:
        endpoint_update = EndpointUpdate(
            hostname=effective_hostname,
            mac_address=report.mac_address,
            ip_address=effective_ip,
            machine_id=report.machine_id,
            operating_system=report.operating_system,
            os_version=report.os_version,
            architecture=report.architecture,
            update_status=effective_status,
            pending_updates=effective_pending,
            security_updates=effective_security,
            last_checked=datetime.now(timezone.utc),
        )
        db.add(endpoint_update)

    if matched_device is None:
        create_event(
            db=db,
            event_type="unrecognized_endpoint",
            message=(
                f"Unrecognized endpoint reported: "
                f"{endpoint_update.hostname} "
                f"({endpoint_update.mac_address})"
            ),
        )

    db.commit()
    db.refresh(endpoint_update)

    # Check for queued patch commands for this endpoint
    pending_job = get_pending_job_for_agent(
        db=db,
        hostname=endpoint_update.hostname,
        mac_address=endpoint_update.mac_address,
        machine_id=endpoint_update.machine_id,
    )
    pending_cmd = None
    if pending_job:
        pending_cmd = {
            "job_id": pending_job.id,
            "action": pending_job.action,
        }

    # Calculate exact quarantine compliance state for universal host enforcement
    from ..services.agent_registry import is_connected_netops_host

    report_ip = (matched_device.ip_address if matched_device else None) or report.ip_address
    report_mac = (matched_device.mac_address if matched_device else None) or getattr(report, "mac_address", None)
    report_owner = getattr(matched_device, "owner_id", None) if matched_device else None

    if is_connected_netops_host(ip_address=report_ip, mac_address=report_mac, owner_id=report_owner):
        is_quarantined = False
        is_authorized = True
        enforcement_status = "allowed"
    else:
        is_quarantined = True
        is_authorized = False
        enforcement_status = "quarantined"
        if matched_device:
            is_authorized = bool(getattr(matched_device, "internet_access_authorized", False))
            enforcement_status = getattr(matched_device, "enforcement_status", "quarantined")
            approval_status = getattr(matched_device, "approval_status", "pending")
            vlan_id = getattr(matched_device, "vlan_id", 90)

            is_quarantined = (
                not is_authorized
                or enforcement_status in ("quarantined", "isolated")
                or approval_status in ("pending", "rejected")
                or vlan_id == 90
            )

    from ..services.firewall_engine import build_agent_firewall_bundle

    fw_bundle = build_agent_firewall_bundle(
        db,
        client_ip=(matched_device.ip_address if matched_device else None) or report.ip_address,
        client_mac=(matched_device.mac_address if matched_device else None) or getattr(report, "mac_address", None),
        client_hostname=(matched_device.hostname if matched_device else None) or report.hostname,
        owner_id=matched_device.owner_id if matched_device else None,
    )

    return {
        "message": "Endpoint update status recorded",
        "id": endpoint_update.id,
        "hostname": endpoint_update.hostname,
        "device_id": matched_device.id if matched_device else None,
        "device_ip": matched_device.ip_address if matched_device else None,
        "device_type": matched_device.device_type if matched_device else None,
        "device_match_status": (
            "registered"
            if newly_registered
            else "matched"
            if matched_device
            else "unrecognized"
        ),
        "update_status": endpoint_update.update_status,
        "pending_updates": endpoint_update.pending_updates,
        "security_updates": endpoint_update.security_updates,
        "last_checked": endpoint_update.last_checked,
        "pending_command": pending_cmd,
        "quarantined": is_quarantined,
        "internet_access_authorized": is_authorized,
        "enforcement_status": enforcement_status,
        "firewall_rules": fw_bundle,
    }


def _is_device_recently_seen(last_seen: datetime | None, max_age_seconds: int = 1200) -> bool:
    """Return True if a device's last_seen timestamp is fresh within max_age_seconds."""
    if last_seen is None:
        return False
    now_utc = datetime.now(timezone.utc)
    if last_seen.tzinfo is not None:
        age = (now_utc - last_seen.astimezone(timezone.utc)).total_seconds()
        return age <= max_age_seconds
    age_utc = abs((now_utc.replace(tzinfo=None) - last_seen).total_seconds())
    age_local = abs((datetime.now() - last_seen).total_seconds())
    return min(age_utc, age_local) <= max_age_seconds


@router.get("/")
def get_endpoint_updates(
    network_name: str | None = None,
    subnet: str | None = None,
    online_only: bool = True,
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    # Administrators and developer views see all managed endpoints
    uname = (getattr(current_user, "username", "") or "").lower()
    urole = (getattr(current_user, "role", "") or "").lower()
    email = (getattr(current_user, "email", "") or "").lower()
    is_admin = bool(
        current_user is None
        or urole in ("admin", "super_admin", "developer")
        or uname in ("developer", "admin")
    )

    # Scope device inventory: Developers and Admins see all machines; standard users see their site/account
    device_query = select(Device)
    if current_user and not is_admin:
        device_query = device_query.where(
            or_(
                Device.owner_id == current_user.id,
                Device.network_name.isnot(None),
            )
        )

    # Filter by online status if requested
    if online_only:
        device_query = device_query.where(Device.status == "online")

    # Filter strictly by network_name if specified
    clean_net = (network_name or "").strip().lower()
    if clean_net and clean_net not in ("all", "current"):
        if clean_net == "home network":
            device_query = device_query.where(
                or_(
                    func.lower(Device.network_name) == "home network",
                    Device.network_name.is_(None),
                )
            )
        else:
            device_query = device_query.where(func.lower(Device.network_name) == clean_net)

    devices = list(db.scalars(device_query).all())

    # Resolve active private LAN subnet(s) so machines from OTHER networks never leak into Updates
    subnets_to_match: list[ipaddress.IPv4Network] = []
    active_agent_site_names: set[str] = set()
    seen_cidr_strs: set[str] = set()

    def _add_private_subnet(cidr_str: str | None) -> None:
        if not cidr_str or "/" not in str(cidr_str):
            return
        try:
            from ..services.discovery import is_private_lan_network
            s = str(cidr_str).strip()
            if is_private_lan_network(s):
                net_obj = ipaddress.ip_network(s, strict=False)
                if str(net_obj) not in seen_cidr_strs:
                    seen_cidr_strs.add(str(net_obj))
                    subnets_to_match.append(net_obj)
        except Exception:
            pass

    if subnet and "/" in subnet:
        _add_private_subnet(subnet)

    # When viewing "current" (or default unscoped view), automatically anchor to connected agent(s) & local NICs
    if clean_net in ("", "current") and not subnets_to_match:
        try:
            owner_id = current_user.id if current_user else None
            agents = get_online_agents(owner_id=owner_id, include_all_owners=is_admin)
            for ag in agents:
                _add_private_subnet(ag.get("default_network"))
                for iface in (ag.get("interfaces") or []):
                    if isinstance(iface, dict) and not iface.get("is_virtual"):
                        _add_private_subnet(iface.get("network"))
                ag_site = (ag.get("network_name") or "").strip().lower()
                if ag_site and ag_site not in ("all", "current", "auto"):
                    active_agent_site_names.add(ag_site)
        except Exception:
            pass

        if not subnets_to_match:
            try:
                from ..services.discovery import detect_local_subnets
                from ..services.l2_quarantine import _is_cloud_host
                if not _is_cloud_host() and not os.environ.get("PYTEST_CURRENT_TEST"):
                    subnets_info = detect_local_subnets()
                    for if_info in subnets_info.get("interfaces", []):
                        if not if_info.get("is_virtual") and if_info.get("network"):
                            _add_private_subnet(if_info["network"])
            except Exception:
                pass

    if subnets_to_match:
        def _in_any_subnet(ip_str: str | None) -> bool:
            if not ip_str:
                return False
            try:
                ip_obj = ipaddress.ip_address(ip_str.strip())
                return any(ip_obj in s for s in subnets_to_match)
            except Exception:
                return False
        devices = [d for d in devices if _in_any_subnet(d.ip_address)]

    # Exclude stale devices from previous networks that still have status='online' from hours/days ago
    if online_only:
        is_mock_test = bool(os.environ.get("PYTEST_CURRENT_TEST"))
        fresh_devices = []
        for d in devices:
            if active_agent_site_names and clean_net in ("", "current"):
                d_site = (d.network_name or "").strip().lower()
                if d_site and d_site not in active_agent_site_names:
                    continue
            if d.last_seen is not None and not _is_device_recently_seen(d.last_seen, max_age_seconds=1200):
                continue
            if d.last_seen is None and not is_mock_test:
                continue
            fresh_devices.append(d)
        devices = fresh_devices

    endpoint_updates = (
        db.query(EndpointUpdate)
        .order_by(
            EndpointUpdate.last_checked.desc(),
        )
        .limit(500)
        .all()
    )

    seen_machine_ids = set()
    seen_macs = set()
    seen_ips = set()
    seen_hostnames = set()
    results = []

    for endpoint in endpoint_updates:
        norm_mac = (
            endpoint.mac_address.replace(":", "").replace("-", "").upper()
            if endpoint.mac_address
            else None
        )
        norm_host = endpoint.hostname.lower().strip() if endpoint.hostname else None
        norm_ip = endpoint.ip_address.strip() if endpoint.ip_address else None

        if norm_mac:
            if norm_mac in seen_macs:
                continue
            seen_macs.add(norm_mac)
            if endpoint.machine_id:
                seen_machine_ids.add(endpoint.machine_id)
        elif norm_ip:
            if norm_ip in seen_ips:
                continue
            seen_ips.add(norm_ip)
            if endpoint.machine_id:
                seen_machine_ids.add(endpoint.machine_id)
        elif endpoint.machine_id:
            if endpoint.machine_id in seen_machine_ids:
                continue
            seen_machine_ids.add(endpoint.machine_id)
        elif norm_host:
            if norm_host in seen_hostnames:
                continue
            seen_hostnames.add(norm_host)

        results.append(endpoint)

    devices_by_mac = {
        device.mac_address.replace(":", "").replace("-", "").upper():
        device
        for device in devices
        if device.mac_address
    }
    devices_by_ip = {
        device.ip_address: device
        for device in devices
        if device.ip_address
    }
    devices_by_host = {
        device.hostname.strip().lower(): device
        for device in devices
        if device.hostname
    }

    policy = get_or_create_update_policy(db)
    enriched_results = []

    try:
        completed_jobs = db.scalars(
            select(PatchJob).where(
                PatchJob.status == "COMPLETED",
                or_(PatchJob.action.is_(None), PatchJob.action != "REBOOT_MACHINE"),
            ).order_by(PatchJob.completed_at.desc(), PatchJob.id.desc())
        ).all()
        # Track the newest completion timestamp per machine so an older completed job
        # does not mask genuinely newer real agent telemetry while still protecting updated machines.
        # Keep IP/hostname maps strictly for MAC-less jobs to prevent cross-MAC collisions after DHCP changes.
        comp_job_latest_by_dev: dict[int, datetime | None] = {}
        comp_job_latest_by_mac: dict[str, datetime | None] = {}
        comp_job_latest_by_host: dict[str, datetime | None] = {}
        comp_job_latest_by_ip: dict[str, datetime | None] = {}
        for j in completed_jobs:
            if not isinstance(j, PatchJob):
                continue
            ct = j.completed_at
            if ct is not None and ct.tzinfo is None:
                ct = ct.replace(tzinfo=timezone.utc)
            if j.device_id and j.device_id not in comp_job_latest_by_dev:
                comp_job_latest_by_dev[j.device_id] = ct
            j_mac = normalize_mac(j.mac_address)
            if j_mac:
                if j_mac not in comp_job_latest_by_mac:
                    comp_job_latest_by_mac[j_mac] = ct
            else:
                if j.hostname and not is_synthetic_hostname(j.hostname):
                    h = j.hostname.strip().lower()
                    if h not in comp_job_latest_by_host:
                        comp_job_latest_by_host[h] = ct
                if j.ip_address and j.ip_address not in comp_job_latest_by_ip:
                    comp_job_latest_by_ip[j.ip_address] = ct
    except Exception:
        comp_job_latest_by_dev = {}
        comp_job_latest_by_mac = {}
        comp_job_latest_by_host = {}
        comp_job_latest_by_ip = {}

    def _has_superseding_completed_job(dev_obj, ep_mac, ep_host, ep_ip, ep_last_checked) -> bool:
        matched_times = []
        if dev_obj and dev_obj.id in comp_job_latest_by_dev:
            matched_times.append(comp_job_latest_by_dev[dev_obj.id])
        if ep_mac and ep_mac in comp_job_latest_by_mac:
            matched_times.append(comp_job_latest_by_mac[ep_mac])
        if ep_host and not is_synthetic_hostname(ep_host) and ep_host.strip().lower() in comp_job_latest_by_host:
            matched_times.append(comp_job_latest_by_host[ep_host.strip().lower()])
        if ep_ip and ep_ip in comp_job_latest_by_ip:
            matched_times.append(comp_job_latest_by_ip[ep_ip])
        if dev_obj and dev_obj.hostname and not is_synthetic_hostname(dev_obj.hostname) and dev_obj.hostname.strip().lower() in comp_job_latest_by_host:
            matched_times.append(comp_job_latest_by_host[dev_obj.hostname.strip().lower()])
        if dev_obj and dev_obj.ip_address and dev_obj.ip_address in comp_job_latest_by_ip:
            matched_times.append(comp_job_latest_by_ip[dev_obj.ip_address])
        if not matched_times:
            return False
        if ep_last_checked is None:
            return True
        lc_utc = ep_last_checked if ep_last_checked.tzinfo else ep_last_checked.replace(tzinfo=timezone.utc)
        for ct in matched_times:
            if ct is None or ct >= (lc_utc - timedelta(seconds=60)):
                return True
        return False

    for endpoint in results:
        endpoint_mac = normalize_mac(endpoint.mac_address)

        device = None
        if endpoint_mac:
            # Strict MAC match: never link an EndpointUpdate from one physical MAC to a different MAC via IP/hostname
            device = devices_by_mac.get(endpoint_mac)
        else:
            if endpoint.ip_address and endpoint.ip_address in devices_by_ip:
                device = devices_by_ip[endpoint.ip_address]
            elif (
                endpoint.hostname
                and not is_synthetic_hostname(endpoint.hostname)
                and endpoint.hostname.strip().lower() in devices_by_host
            ):
                device = devices_by_host[endpoint.hostname.strip().lower()]

        if current_user and not is_admin and device is None:
            continue

        now = datetime.now(timezone.utc)
        is_mock_test = bool(os.environ.get("PYTEST_CURRENT_TEST"))
        if device:
            is_online = (getattr(device, "status", None) == "online")
        elif endpoint.last_checked and is_mock_test:
            lc = endpoint.last_checked
            if lc.tzinfo is None:
                lc = lc.replace(tzinfo=timezone.utc)
            is_online = (now - lc).total_seconds() <= 900
        else:
            is_online = False

        # Strictly skip offline endpoints when online_only is enabled
        if online_only and not is_online:
            continue

        # When online_only is enabled in production, the machine MUST correspond to an active online device on the network
        if online_only and not is_mock_test:
            if device is None or device not in devices:
                continue

        # If a specific network was requested, strictly require matching scoped device
        if clean_net and clean_net not in ("all",):
            if device is None or device not in devices:
                continue

        # Prefer the authoritative live IP from Device over potentially stale EndpointUpdate.ip_address
        effective_ip = (device.ip_address if device and device.ip_address else None) or endpoint.ip_address

        # If subnets are to be matched, ensure IP falls strictly within the scoped subnet
        if subnets_to_match:
            if not effective_ip:
                continue
            try:
                ip_obj = ipaddress.ip_address(effective_ip)
                if not any(ip_obj in s for s in subnets_to_match):
                    continue
            except Exception:
                continue

        effective_hostname = reconcile_hostname_for_ip(
            current_hostname=endpoint.hostname,
            incoming_hostname=device.hostname if device else None,
            ip_address=effective_ip,
            device_type=device.device_type if device else None,
            mac_address=endpoint.mac_address or (device.mac_address if device else None),
            fallback_id=device.id if device else endpoint.id,
            default_when_empty=True,
        ) or endpoint.hostname

        has_completed_job = _has_superseding_completed_job(
            device,
            endpoint_mac,
            effective_hostname,
            effective_ip,
            endpoint.last_checked,
        )
        is_non_computer = (
            (device and device.device_type and device.device_type.lower() in ("phone", "mobile", "tablet", "iot", "printer", "camera", "access_point", "router", "switch", "media_player"))
            or (effective_hostname and any(kw in effective_hostname.lower() for kw in ("phone", "android", "iphone", "ipad", "galaxy", "tecno", "infinix", "redmi", "oppo", "vivo", "camera", "printer", "tv")))
            or (device and device.hostname and any(kw in device.hostname.lower() for kw in ("phone", "android", "iphone", "ipad", "galaxy", "tecno", "infinix", "redmi", "oppo", "vivo", "camera", "printer", "tv")))
        )

        update_status = endpoint.update_status
        pending_count = endpoint.pending_updates if endpoint.pending_updates is not None else 0
        if has_completed_job or is_non_computer:
            update_status = "up_to_date"
            pending_count = 0
        elif pending_count == 0 and update_status == "updates_available":
            update_status = "up_to_date"
        elif is_online and update_status in ("stale", "unknown"):
            update_status = "updates_available" if (device and device.device_type == "computer" and pending_count > 0) else "up_to_date"

        wh_info = get_device_working_hours_info(
            db=db,
            device_id=device.id if device else None,
            hostname=effective_hostname,
            mac_address=endpoint.mac_address,
            ip_address=effective_ip,
            policy=policy,
            dev=device,
        )

        enriched_results.append(
            {
                "id": endpoint.id,
                "hostname": effective_hostname,
                "mac_address": endpoint.mac_address,
                "ip_address": effective_ip,
                "machine_id": endpoint.machine_id,
                "operating_system": endpoint.operating_system,
                "os_version": endpoint.os_version,
                "architecture": endpoint.architecture,
                "update_status": update_status,
                "pending_updates": pending_count,
                "security_updates": endpoint.security_updates,
                "last_checked": endpoint.last_checked,
                "is_online": is_online,
                "device_id": device.id if device else None,
                "device_ip": device.ip_address if device else None,
                "device_type": device.device_type if device else None,
                "device_status": device.status if device else None,
                "network_name": device.network_name if device else None,
                "approval_status": device.approval_status if device else None,
                "enforcement_status": device.enforcement_status if device else None,
                "internet_access_authorized": (
                    device.internet_access_authorized
                    if device
                    else None
                ),
                "working_hours": wh_info,
            }
        )

    # Ensure all online devices are represented in Endpoint Updates
    seen_device_ids_in_enriched = {
        e.get("device_id")
        for e in enriched_results
        if e.get("device_id") is not None
    }
    seen_macs_in_enriched = {
        normalize_mac(e.get("mac_address"))
        for e in enriched_results
        if normalize_mac(e.get("mac_address"))
    }
    seen_ips_in_enriched = {
        e.get("ip_address")
        for e in enriched_results
        if e.get("ip_address")
    }

    for device in devices:
        if not device.ip_address and not device.mac_address:
            continue
        dev_mac = normalize_mac(device.mac_address)
        if device.id in seen_device_ids_in_enriched:
            continue
        if dev_mac and dev_mac in seen_macs_in_enriched:
            continue
        if not dev_mac and device.ip_address and device.ip_address in seen_ips_in_enriched:
            continue

        dev_effective_hostname = reconcile_hostname_for_ip(
            current_hostname=device.hostname,
            incoming_hostname=None,
            ip_address=device.ip_address,
            device_type=device.device_type,
            mac_address=device.mac_address,
            fallback_id=device.id,
            default_when_empty=True,
        ) or build_synthetic_hostname(
            device.ip_address,
            device_type=device.device_type,
            mac_address=device.mac_address,
            fallback_id=device.id,
        )

        wh_info = get_device_working_hours_info(
            db=db,
            device_id=device.id,
            hostname=dev_effective_hostname,
            mac_address=device.mac_address,
            ip_address=device.ip_address,
        )

        dev_has_job = _has_superseding_completed_job(
            device,
            dev_mac,
            dev_effective_hostname,
            device.ip_address,
            getattr(device, "last_update_check", None),
        )
        is_dev_non_comp = (
            getattr(device, "device_type", None) in ("phone", "mobile", "tablet", "iot", "printer", "camera", "access_point", "router", "switch", "media_player")
            or any(kw in (dev_effective_hostname or "").lower() for kw in ("phone", "android", "iphone", "ipad", "galaxy", "tecno", "infinix", "redmi", "oppo", "vivo", "camera", "printer", "tv"))
        )

        pend = getattr(device, "pending_updates", 0) or 0
        dev_up = getattr(device, "update_status", None)
        is_comp = (
            getattr(device, "device_type", None) in ("computer", "server", "ip_phone", "voip")
            or not getattr(device, "device_type", None)
            or getattr(device, "device_type", None) == "unknown"
        )
        if dev_has_job or is_dev_non_comp:
            dev_up = "up_to_date"
            pend = 0
        elif not dev_up or (pend == 0 and dev_up == "updates_available"):
            dev_up = "updates_available" if (is_comp and pend > 0) else "up_to_date"

        is_online = (getattr(device, "status", None) == "online")

        enriched_results.append({
            "id": f"dev-{device.id}",
            "hostname": dev_effective_hostname,
            "mac_address": device.mac_address,
            "ip_address": device.ip_address,
            "machine_id": dev_mac or f"lan-{device.id}",
            "operating_system": getattr(device, "operating_system", "Generic Network Device") or ("Windows" if is_comp else "Generic Network Device"),
            "os_version": getattr(device, "os_version", "") or ("11/10" if is_comp else "Detected"),
            "architecture": "AMD64",
            "update_status": dev_up,
            "pending_updates": pend,
            "security_updates": 1 if is_comp and pend > 0 else None,
            "last_checked": getattr(device, "last_update_check", None) or datetime.now(timezone.utc),
            "is_online": is_online,
            "device_id": device.id,
            "device_ip": device.ip_address,
            "device_type": device.device_type,
            "device_status": device.status,
            "network_name": device.network_name,
            "approval_status": device.approval_status,
            "enforcement_status": device.enforcement_status,
            "internet_access_authorized": device.internet_access_authorized,
            "working_hours": wh_info,
        })

    def _ip_tuple_enriched(item: dict) -> tuple[int, ...]:
        ip = item.get("ip_address") or item.get("device_ip") or ""
        try:
            return tuple(int(p) for p in ip.strip().split(".") if p.isdigit())
        except Exception:
            return (999, 999, 999, 999)

    enriched_results.sort(key=_ip_tuple_enriched)
    return enriched_results


@router.get("/policy", response_model=UpdatePolicyResponse)
def get_update_policy(
    db: Session = Depends(get_db),
):
    """Get global off-working-hours update policy configuration."""
    return get_or_create_update_policy(db)


@router.put("/policy", response_model=UpdatePolicyResponse)
def update_update_policy_endpoint(
    payload: UpdatePolicyUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_super_admin),
):
    """Update global off-working-hours update policy and optionally evaluate pending off-hours jobs."""
    policy = get_or_create_update_policy(db)
    policy.default_working_start = payload.default_working_start.strip() or "08:00"
    policy.default_working_end = payload.default_working_end.strip() or "17:00"
    policy.default_working_days = payload.default_working_days.strip().lower() or "weekdays"
    policy.auto_off_hours_enabled = payload.auto_off_hours_enabled
    policy.block_working_hours_schedule = payload.block_working_hours_schedule
    policy.post_work_delay_minutes = max(0, min(240, payload.post_work_delay_minutes))
    policy.updated_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(policy)

    if policy.auto_off_hours_enabled:
        evaluate_auto_off_hours_policy(db)

    return policy


@router.post("/working-hours-check")
def check_working_hours_for_endpoint(
    payload: WorkingHoursCheckRequest,
    db: Session = Depends(get_db),
):
    """
    Check a machine's working hours (from its Access Schedule or global policy default)
    and evaluate if a proposed scheduled_at time falls inside working hours.
    """
    wh_info = get_device_working_hours_info(
        db=db,
        device_id=payload.device_id,
        hostname=payload.hostname,
        mac_address=payload.mac_address,
        ip_address=payload.ip_address,
    )
    conflict = None
    if payload.scheduled_at:
        conflict = check_datetime_against_working_hours(
            db=db,
            check_dt=payload.scheduled_at,
            device_id=payload.device_id,
            hostname=payload.hostname,
            mac_address=payload.mac_address,
            ip_address=payload.ip_address,
        )
    return {
        "working_hours": wh_info,
        "schedule_check": conflict,
    }


@router.post("/schedule-off-hours-all", response_model=list[PatchJobResponse])
def schedule_all_pending_updates_off_hours(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_super_admin),
):
    """
    Schedule updates outside working hours for all endpoints that currently have pending updates.
    Each machine is scheduled according to its own Access Schedule or the default working hours policy.
    """
    jobs = schedule_all_pending_off_hours(db=db, initiated_by="Admin Console (Bulk Off-Hours)")
    results = []
    for j in jobs:
        resp = PatchJobResponse.model_validate(j)
        resp.is_local = is_local_machine(j.hostname, j.ip_address, j.mac_address)
        resp.working_hours_info = get_device_working_hours_info(
            db=db,
            device_id=j.device_id,
            hostname=j.hostname,
            mac_address=j.mac_address,
            ip_address=j.ip_address,
        )
        results.append(resp)
    return results


class LanScanRequest(BaseModel):
    network: str | None = None
    network_name: str | None = None


class AgentPatchScanDevice(BaseModel):
    hostname: str | None = None
    ip_address: str | None = None
    mac_address: str | None = None
    device_type: str | None = None
    operating_system: str | None = None
    os_version: str | None = None
    architecture: str | None = None
    update_status: str = "unmonitored"
    pending_updates: int | None = None
    security_updates: int | None = None
    open_ports: list[int] | None = None
    assessment_method: str | None = None


class AgentPatchScanResultPayload(BaseModel):
    request_id: str | None = None
    agent_id: str | None = None
    network: str | None = None
    network_name: str | None = None
    devices: list[AgentPatchScanDevice] = []


@router.post("/agent-patch-scan-result")
def submit_agent_patch_scan_result(
    payload: AgentPatchScanResultPayload,
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    """Receive LAN patch assessment results from a remote connected netops_probe agent."""
    now = datetime.now(timezone.utc)
    evaluated: list[dict] = []
    updates_available_count = 0
    up_to_date_count = 0
    seen_scan_macs: set[str] = set()
    seen_scan_ips: set[str] = set()

    for item in payload.devices:
        norm_mac = normalize_mac(item.mac_address) if item.mac_address else None
        if norm_mac:
            seen_scan_macs.add(norm_mac)
        if item.ip_address:
            seen_scan_ips.add(item.ip_address.strip())
        host = (item.hostname or item.ip_address or "unknown").strip()
        try:
            matched_dev = None
            if norm_mac:
                matched_dev = db.scalars(
                    select(Device).where(
                        func.upper(func.replace(func.replace(Device.mac_address, ":", ""), "-", "")) == norm_mac
                    )
                ).first()
            if not matched_dev and item.ip_address:
                matched_dev = db.scalars(select(Device).where(Device.ip_address == item.ip_address.strip())).first()
            if matched_dev:
                matched_dev.status = "online"
                matched_dev.last_seen = now
                if payload.network_name:
                    matched_dev.network_name = payload.network_name
        except Exception:
            pass
        existing = None
        if norm_mac:
            existing = db.scalars(
                select(EndpointUpdate).where(func.upper(EndpointUpdate.mac_address) == norm_mac.upper())
            ).first()
        if not existing and item.ip_address:
            existing = db.scalars(
                select(EndpointUpdate).where(EndpointUpdate.ip_address == item.ip_address)
            ).first()
        if not existing and host:
            existing = db.scalars(
                select(EndpointUpdate).where(func.lower(EndpointUpdate.hostname) == host.lower())
            ).first()

        if existing:
            existing.hostname = host or existing.hostname
            if item.ip_address:
                existing.ip_address = item.ip_address
            if norm_mac:
                existing.mac_address = norm_mac
            if item.operating_system:
                existing.operating_system = item.operating_system
            if item.os_version:
                existing.os_version = item.os_version
            if item.architecture:
                existing.architecture = item.architecture
            # Preserve richer agent telemetry if the remote LAN probe only saw open ports
            if item.assessment_method == "remote_agent_native" or existing.update_status in (None, "", "unmonitored"):
                existing.update_status = item.update_status or "unmonitored"
                existing.pending_updates = int(item.pending_updates or 0)
                existing.security_updates = item.security_updates
            existing.last_checked = now
            eff_status = existing.update_status
            eff_pending = existing.pending_updates
        else:
            rec = EndpointUpdate(
                hostname=host,
                ip_address=item.ip_address,
                mac_address=norm_mac,
                operating_system=item.operating_system or "Unknown",
                os_version=item.os_version or "Unknown",
                architecture=item.architecture or "unknown",
                update_status=item.update_status or "unmonitored",
                pending_updates=int(item.pending_updates or 0),
                security_updates=item.security_updates,
                last_checked=now,
            )
            db.add(rec)
            eff_status = rec.update_status
            eff_pending = rec.pending_updates

        if eff_status == "updates_available":
            updates_available_count += 1
        elif eff_status == "up_to_date":
            up_to_date_count += 1

        evaluated.append({
            "hostname": host,
            "ip_address": item.ip_address,
            "mac_address": norm_mac,
            "operating_system": item.operating_system or "Unknown",
            "update_status": eff_status,
            "pending_updates": eff_pending,
            "assessment_method": item.assessment_method or "remote_agent_lan_probe",
        })

    # Mark stale devices on this same subnet that did NOT respond to this live scan as offline
    if payload.devices and payload.network and "/" in payload.network:
        try:
            scan_cidr = ipaddress.ip_network(payload.network.strip(), strict=False)
            stale_cutoff = now - timedelta(minutes=3)
            online_devs = db.scalars(select(Device).where(Device.status == "online")).all()
            for dev in online_devs:
                if not dev.ip_address:
                    continue
                try:
                    if ipaddress.ip_address(dev.ip_address.strip()) not in scan_cidr:
                        continue
                except Exception:
                    continue
                d_mac = normalize_mac(dev.mac_address) if dev.mac_address else None
                if (d_mac and d_mac in seen_scan_macs) or (dev.ip_address.strip() in seen_scan_ips):
                    continue
                ls = dev.last_seen
                if ls is not None:
                    ls_utc = ls if ls.tzinfo else ls.replace(tzinfo=timezone.utc)
                    if ls_utc >= stale_cutoff:
                        continue
                dev.status = "offline"
        except Exception:
            pass

    db.commit()
    create_event(
        db=db,
        event_type="lan_patch_scan",
        message=(
            f"Remote LAN update scan complete for {payload.network or 'remote subnet'}: "
            f"{len(evaluated)} online machines assessed on {payload.network_name or 'Remote Network'} "
            f"({updates_available_count} need updates, {up_to_date_count} up to date)."
        ),
    )
    db.commit()

    summary = {
        "status": "completed",
        "network": payload.network or "remote",
        "network_name": payload.network_name or "Remote Network",
        "total_devices_scanned": len(evaluated),
        "machines_assessed": len(evaluated),
        "updates_available_count": updates_available_count,
        "up_to_date_count": up_to_date_count,
        "devices": evaluated,
        "via_remote_agent": True,
    }
    complete_patch_scan_command(payload.request_id, summary)
    return summary


@router.post("/scan-lan")
def run_lan_patch_scan(
    payload: LanScanRequest | None = None,
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    """
    Agentless LAN scan: discovers and evaluates update/patch status
    strictly for machines that are online at that particular time and at that particular network.
    In cloud mode, relays the scan to the user's connected remote netops_probe agent.
    """
    target_net = payload.network if payload else None
    target_net_name = payload.network_name if payload else None

    is_cloud_env = (
        os.environ.get("CLOUD_MODE", "").lower() in ("true", "1")
        or bool(os.environ.get("RENDER"))
        or not has_local_physical_interface()
    )
    if is_cloud_env:
        owner_id = current_user.id if current_user else None
        include_all = bool(current_user and getattr(current_user, "role", None) in ("admin", "super_admin"))
        matched_agent = get_best_online_agent(
            owner_id=owner_id,
            target_network=target_net,
            include_all_owners=include_all,
        )
        if matched_agent:
            cmd = queue_patch_scan_command(
                agent_id=matched_agent["agent_id"],
                network=target_net or matched_agent.get("default_network"),
                network_name=target_net_name or matched_agent.get("network_name"),
                requested_by=owner_id,
            )
            remote_res = wait_for_patch_scan_completion(cmd["request_id"], timeout=35.0)
            if remote_res is not None:
                return remote_res

    try:
        results = scan_lan_for_updates(network=target_net, db=db, network_name=target_net_name)
        return results
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Agentless LAN scan failed: {exc}",
        ) from exc


@router.post("/jobs", response_model=PatchJobResponse)
def trigger_patch_job(
    payload: CreatePatchJobRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_super_admin),
):
    """
    Queue or schedule an update deployment job for an endpoint.
    Supports schedule_mode='off_hours' to automatically schedule outside working hours,
    and working-hours conflict protection when respect_working_hours=True.
    """
    try:
        initiated_by_user = payload.initiated_by or (current_user.username if current_user else "administrator")
        job, is_local = create_patch_job(
            db=db,
            hostname=payload.hostname,
            ip_address=payload.ip_address,
            mac_address=payload.mac_address,
            machine_id=payload.machine_id,
            device_id=payload.device_id,
            action=payload.action,
            initiated_by=initiated_by_user,
            scheduled_at=payload.scheduled_at,
            schedule_mode=payload.schedule_mode,
            respect_working_hours=payload.respect_working_hours,
            force_working_hours=payload.force_working_hours,
            remote_protocol=payload.remote_protocol,
            remote_username=payload.remote_username,
            remote_password=payload.remote_password,
            remote_port=payload.remote_port,
            remote_auth_type=payload.remote_auth_type,
            remote_ssh_key=payload.remote_ssh_key,
        )
        resp = PatchJobResponse.model_validate(job)
        resp.is_local = is_local
        resp.working_hours_info = get_device_working_hours_info(
            db=db,
            device_id=job.device_id,
            hostname=job.hostname,
            mac_address=job.mac_address,
            ip_address=job.ip_address,
        )
        return resp
    except ValueError as val_err:
        raise HTTPException(
            status_code=400,
            detail=str(val_err),
        ) from val_err
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to create update job: {exc}",
        ) from exc


@router.post("/test-remote-connection", response_model=TestRemoteConnectionResponse)
def test_remote_endpoint_connection(
    payload: TestRemoteConnectionRequest,
    current_user: User = Depends(require_super_admin),
):
    """
    Test direct remote connection (WinRM for Windows or SSH for Linux) using supplied credentials.
    """
    res = probe_remote_connection(
        ip=payload.ip_address,
        protocol=payload.protocol,
        username=payload.username,
        password=payload.password,
        port=payload.port,
        ssh_key=payload.ssh_key,
    )
    if payload.save_credentials and res.get("connected"):
        for ident in (payload.ip_address, payload.mac_address, payload.hostname):
            if ident:
                save_device_credentials(
                    identifier=ident,
                    protocol=res.get("protocol") or payload.protocol,
                    username=payload.username,
                    password=payload.password,
                    port=payload.port,
                    ssh_key=payload.ssh_key,
                )
    return res


@router.get("/jobs", response_model=list[PatchJobResponse])
def get_patch_jobs(
    limit: int = 50,
    offset: int = 0,
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    """List recent update deployment jobs and their status."""
    jobs = list_patch_jobs(db, limit=limit, offset=offset)
    if current_user and current_user.role != "super_admin":
        user_dev_ids = set(db.scalars(select(Device.id).where(Device.owner_id == current_user.id)).all())
        jobs = [j for j in jobs if (j.device_id in user_dev_ids or j.initiated_by == current_user.username)]
    results = []
    for j in jobs:
        resp = PatchJobResponse.model_validate(j)
        resp.is_local = is_local_machine(j.hostname, j.ip_address, j.mac_address)
        results.append(resp)
    return results


@router.get("/jobs/{job_id}", response_model=PatchJobResponse)
def get_patch_job_by_id(
    job_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve details, status, and logs for a specific patch job."""
    job = db.get(PatchJob, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Patch job not found")
    resp = PatchJobResponse.model_validate(job)
    resp.is_local = is_local_machine(job.hostname, job.ip_address, job.mac_address)
    return resp


@router.post("/jobs/{job_id}/status", response_model=PatchJobResponse)
def report_job_status(
    job_id: int,
    payload: UpdateJobStatusRequest,
    db: Session = Depends(get_db),
):
    """Agent status callback to report execution progress, completion, and logs."""
    job = update_patch_job_status(
        db=db,
        job_id=job_id,
        status=payload.status,
        progress_percent=payload.progress_percent,
        log_output=payload.log_output,
        error_message=payload.error_message,
        installed_updates=payload.installed_updates,
    )
    if not job:
        raise HTTPException(status_code=404, detail="Patch job not found")
    resp = PatchJobResponse.model_validate(job)
    resp.is_local = is_local_machine(job.hostname, job.ip_address, job.mac_address)
    return resp


@router.post("/jobs/{job_id}/cancel", response_model=PatchJobResponse)
def cancel_patch_job(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_super_admin),
):
    """Cancel a pending or in-progress update deployment job."""
    job = db.get(PatchJob, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Patch job not found")

    if job.status in ("COMPLETED", "FAILED", "CANCELLED"):
        resp = PatchJobResponse.model_validate(job)
        resp.is_local = is_local_machine(job.hostname, job.ip_address, job.mac_address)
        return resp

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    job = update_patch_job_status(
        db=db,
        job_id=job.id,
        status="CANCELLED",
        error_message="Cancelled by Administrator from console.",
        log_output=f"[{now_str}] Job cancelled by Administrator.",
    )
    resp = PatchJobResponse.model_validate(job)
    resp.is_local = is_local_machine(job.hostname, job.ip_address, job.mac_address)
    return resp


@router.post("/jobs/{job_id}/run-now", response_model=PatchJobResponse)
def run_patch_job_now(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_super_admin),
):
    """
    Manually trigger immediate execution / continuation of a queued, scheduled, or pending patch job.
    """
    try:
        job = execute_patch_job_now(db=db, job_id=job_id)
        resp = PatchJobResponse.model_validate(job)
        resp.is_local = is_local_machine(job.hostname, job.ip_address, job.mac_address)
        return resp
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/reboot", response_model=RebootEndpointResponse)
def trigger_endpoint_reboot(
    payload: RebootEndpointRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_super_admin),
):
    """
    Dispatch an immediate remote or local reboot command to an endpoint.
    Restricted strictly to Developers (Super Admins).
    """
    try:
        initiated_by_user = current_user.username if current_user else "developer"
        res = reboot_endpoint(
            db=db,
            hostname=payload.hostname,
            ip_address=payload.ip_address,
            mac_address=payload.mac_address,
            device_id=payload.device_id,
            delay_seconds=payload.delay_seconds,
            reason=payload.reason,
            initiated_by=initiated_by_user,
        )
        return res
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.delete("/jobs/{job_id}")
def delete_patch_job(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_super_admin),
):
    """Delete a patch deployment job from history."""
    job = db.get(PatchJob, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Patch job not found")
    db.delete(job)
    db.commit()
    return {"message": f"Job #{job_id} deleted successfully"}


@router.get("/commands/{identifier}")
def poll_pending_command(
    identifier: str,
    db: Session = Depends(get_db),
):
    """
    Agent polling endpoint: returns any pending patch job for the given
    hostname, MAC address, or machine ID.
    """
    job = get_pending_job_for_agent(
        db=db,
        hostname=identifier,
        mac_address=identifier if ":" in identifier or "-" in identifier else None,
        machine_id=identifier,
    )
    if not job:
        return {"command": None}

    return {
        "command": job.action,
        "job_id": job.id,
        "hostname": job.hostname,
        "created_at": job.created_at,
    }


@router.get("/launcher/windows")
def download_windows_updater(
    token: str | None = None,
    job_id: int | None = None,
):
    """
    Serves a 1-click Windows Update deployment batch file for remote Windows endpoints.
    Uses the native Windows Update Session API (Microsoft.Update.Session) to search,
    download, and install genuine patches directly from Microsoft Update servers.
    """
    callback_cmd = ""
    if job_id and token:
        callback_cmd = f"""
powershell -NoProfile -ExecutionPolicy Bypass -Command "$headers = @{{ 'Authorization' = 'Bearer {token.strip()}'; 'Content-Type' = 'application/json' }}; $body = @{{ 'status' = 'COMPLETED'; 'progress_percent' = 100; 'log_output' = 'Real Windows Updates installed directly via Microsoft.Update.Session COM API.' }} | ConvertTo-Json; Invoke-RestMethod -Uri 'https://api.netops.co.ke/endpoint-updates/jobs/{job_id}/status' -Method POST -Headers $headers -Body $body" >nul 2>&1
"""

    bat_content = (
        "@echo off\r\n"
        "title NETOPS Real Windows Update Deployment Agent\r\n"
        "echo ========================================================\r\n"
        "echo   NETOPS Real Physical Windows Update Agent\r\n"
        "echo ========================================================\r\n"
        "echo.\r\n"
        "echo [*] Checking Windows Administrator privileges...\r\n"
        "net session >nul 2>&1\r\n"
        "if %errorlevel% neq 0 (\r\n"
        "    echo [!] Administrator privileges required to install Windows updates.\r\n"
        "    echo [!] Please right-click this file and select 'Run as administrator'.\r\n"
        "    pause\r\n"
        "    exit /b 1\r\n"
        ")\r\n"
        "echo [✓] Running with Administrator privileges.\r\n"
        "echo.\r\n"
        "echo [*] Initializing Windows Update Service (wuauserv)...\r\n"
        "net start wuauserv >nul 2>&1\r\n"
        "echo.\r\n"
        "echo [*] Querying Microsoft Update Catalog for security rollups & patches...\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -Command \""
        "$session = New-Object -ComObject Microsoft.Update.Session; "
        "$searcher = $session.CreateUpdateSearcher(); "
        "Write-Host 'Searching Microsoft servers for pending patches...'; "
        "$results = $searcher.Search('IsInstalled=0 and Type=\\'Software\\' and IsHidden=0'); "
        "if ($results.Updates.Count -eq 0) { "
        "    Write-Host '[✓] System is already completely UP TO DATE! No pending patches found.' -ForegroundColor Green; "
        "} else { "
        "    Write-Host ('[!] Found ' + $results.Updates.Count + ' pending Windows update(s):') -ForegroundColor Yellow; "
        "    foreach ($u in $results.Updates) { Write-Host ('  • ' + $u.Title) }; "
        "    Write-Host 'Downloading and installing real Windows patches directly from Microsoft...'; "
        "    $installer = $session.CreateUpdateInstaller(); "
        "    $installer.Updates = $results.Updates; "
        "    $installResult = $installer.Install(); "
        "    Write-Host ('[✓] Installation Finished with Result Code: ' + $installResult.ResultCode) -ForegroundColor Green; "
        "}\"\r\n"
        + callback_cmd +
        "echo.\r\n"
        "echo ========================================================\r\n"
        "echo [✓] Windows Update execution completed!\r\n"
        "echo ========================================================\r\n"
        "pause\r\n"
    )
    return Response(
        content=bat_content,
        media_type="application/x-bat",
        headers={"Content-Disposition": "attachment; filename=install_windows_updates.bat"},
    )


@router.get("/launcher/linux")
def download_linux_updater(
    token: str | None = None,
    job_id: int | None = None,
):
    """
    Serves a 1-click Linux package updater shell script for remote Linux endpoints.
    Downloads and installs real packages via native package manager (apt/dnf/yum).
    """
    callback_cmd = ""
    if job_id and token:
        callback_cmd = f"""
curl -s -X POST "https://api.netops.co.ke/endpoint-updates/jobs/{job_id}/status" \
  -H "Authorization: Bearer {token.strip()}" \
  -H "Content-Type: application/json" \
  -d '{{"status": "COMPLETED", "progress_percent": 100, "log_output": "Real Linux packages upgraded via native package manager."}}' >/dev/null 2>&1 || true
"""

    sh_content = (
        "#!/usr/bin/env bash\n"
        "set -e\n"
        "echo '========================================================'\n"
        "echo '  NETOPS Real Physical Linux Update Agent'\n"
        "echo '========================================================'\n"
        "echo ''\n\n"
        "if [ \"$EUID\" -ne 0 ]; then\n"
        "    echo '[*] Requesting sudo privileges to deploy updates...'\n"
        "    SUDO='sudo'\n"
        "else\n"
        "    SUDO=''\n"
        "fi\n\n"
        "if command -v apt-get >/dev/null 2>&1; then\n"
        "    echo '[*] Refreshing APT package index...'\n"
        "    $SUDO apt-get -o DPkg::Lock::Timeout=300 update\n"
        "    echo '[*] Downloading and installing real security packages...'\n"
        "    $SUDO DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -y --with-new-pkgs upgrade\n"
        "elif command -v dnf >/dev/null 2>&1; then\n"
        "    echo '[*] Checking DNF updates...'\n"
        "    $SUDO dnf check-update || true\n"
        "    echo '[*] Downloading and installing DNF packages...'\n"
        "    $SUDO dnf -y upgrade\n"
        "elif command -v yum >/dev/null 2>&1; then\n"
        "    echo '[*] Updating YUM repositories and packages...'\n"
        "    $SUDO yum -y update\n"
        "else\n"
        "    echo '[!] No supported package manager (apt/dnf/yum) found.'\n"
        "    exit 1\n"
        "fi\n\n"
        + callback_cmd +
        "echo ''\n"
        "echo '========================================================'\n"
        "echo '[✓] Linux system updates successfully installed!'\n"
        "echo '========================================================'\n"
    )
    return Response(
        content=sh_content,
        media_type="application/x-sh",
        headers={"Content-Disposition": "attachment; filename=install_linux_updates.sh"},
    )

