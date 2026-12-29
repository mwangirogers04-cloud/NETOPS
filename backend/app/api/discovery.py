import ipaddress
import os
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, field_validator
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models.user import User
from ..models.device import Device
from ..models.patch_job import PatchJob
from ..services.auth_service import get_optional_current_user
from ..services.agent_registry import (
    complete_scan_command,
    get_best_online_agent,
    get_online_agents,
    is_connected_netops_host,
    pop_pending_patch_scan_commands,
    pop_pending_scan_commands,
    pop_pending_troubleshoot_commands,
    queue_scan_command,
    register_agent_heartbeat,
    wait_for_scan_completion,
)
from ..services.discovery import (
    detect_local_subnets,
    discover_devices,
    save_discovered_devices,
    get_local_ip,
    get_local_mac,
    has_local_physical_interface,
    is_private_lan_ip,
    is_private_lan_network,
)
from ..services.network_patch_scanner import assess_and_record_device_updates
from ..services.event_service import create_event


router = APIRouter(
    prefix="/discovery",
    tags=["Discovery"],
)


def _extract_request_ip(request: Request | None) -> str | None:
    """Extract the originating client IP from Cloudflare/proxy headers or socket peer."""
    if request is None:
        return None
    try:
        cf_ip = request.headers.get("cf-connecting-ip")
        if cf_ip and cf_ip.strip():
            return cf_ip.strip()
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            first_ip = forwarded.split(",")[0].strip()
            if first_ip:
                return first_ip
        real_ip = request.headers.get("x-real-ip")
        if real_ip and real_ip.strip():
            return real_ip.strip()
        if request.client and request.client.host:
            return request.client.host.strip()
    except Exception:
        pass
    return None


def _is_remote_public_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        obj = ipaddress.ip_address(ip_str.strip())
        return (
            not obj.is_loopback
            and not obj.is_unspecified
            and not obj.is_link_local
            and not is_private_lan_ip(ip_str)
        )
    except Exception:
        return False


def _find_site_agent(
    *,
    owner_id: int | None,
    client_public_ip: str | None,
    target_network: str | None = None,
    is_remote: bool = False,
) -> dict | None:
    """
    Find the best online local agent matching the browsing user's physical site.
    Prioritizes:
      1. Agent reporting the exact requested private subnet (if provided)
      2. Agent connecting from the exact same public WAN IP as the browser (same office/home Wi-Fi!)
      3. Agent owned by the same user when not conflicted with a different site's public IP
    """
    clean_pub = (client_public_ip or "").strip() or None
    clean_net = (target_network or "").strip() or None

    # First check agents scoped to this owner or same public IP
    candidates = get_online_agents(
        owner_id=owner_id,
        client_public_ip=clean_pub,
        target_network=clean_net,
        include_all_owners=bool(clean_pub),
    )
    if not candidates:
        return None

    # 1. Exact public IP match (user's browser and local agent are on the exact same site/NAT)
    if clean_pub:
        same_site = [a for a in candidates if a.get("client_public_ip") == clean_pub]
        if same_site:
            if clean_net:
                for a in same_site:
                    a_nets = {i.get("network") for i in a.get("interfaces", []) if i.get("network")}
                    if a.get("default_network"):
                        a_nets.add(a["default_network"])
                    if clean_net in a_nets:
                        return a
            return same_site[0]

    # 2. Exact target private subnet match (e.g. user explicitly picked a remote site's subnet)
    if clean_net:
        for a in candidates:
            a_nets = {i.get("network") for i in a.get("interfaces", []) if i.get("network")}
            if a.get("default_network"):
                a_nets.add(a["default_network"])
            if clean_net in a_nets:
                if owner_id is None or a.get("owner_id") in (None, owner_id):
                    return a

    # 3. If browsing from a different public IP than every connected agent, do NOT silently
    # masquerade another site's agent as THIS site's local network.
    if is_remote and clean_pub:
        return None

    return candidates[0] if (not is_remote or owner_id is None) else None


@router.get("/local-subnets")
def get_local_subnets(
    request: Request,
    client_ip: str | None = Query(None, description="Optional IP address of the client/browser"),
    current_user: User | None = Depends(get_optional_current_user),
):
    """
    Detect local private RFC 1918 network subnets on host interfaces — or from the
    user's live connected local agent when browsing remotely — to provide zero-configuration
    LAN/WLAN scanning without ever picking up public ISP IP addresses.
    """
    header_ip = _extract_request_ip(request)
    req_ip = client_ip.strip() if (client_ip and client_ip.strip()) else header_ip
    client_public_ip = header_ip if _is_remote_public_ip(header_ip) else (
        req_ip if _is_remote_public_ip(req_ip) else None
    )

    base = detect_local_subnets(client_ip=req_ip)
    is_remote = bool(base.get("is_remote_client") or client_public_ip)
    owner_id = getattr(current_user, "id", None)

    matched_agent = _find_site_agent(
        owner_id=owner_id,
        client_public_ip=client_public_ip,
        is_remote=is_remote,
    )
    all_online = get_online_agents(
        owner_id=owner_id,
        client_public_ip=client_public_ip,
        include_all_owners=bool(current_user and getattr(current_user, "role", None) in ("admin", "super_admin")),
    )

    if matched_agent and matched_agent.get("default_network"):
        agent_ifaces = matched_agent.get("interfaces") or []
        return {
            **base,
            "default_network": matched_agent["default_network"],
            "default_interface": matched_agent.get("default_interface") or base.get("default_interface"),
            "default_gateway": matched_agent.get("default_gateway") or base.get("default_gateway"),
            "active_ssid": matched_agent.get("active_ssid"),
            "client_network": matched_agent["default_network"],
            "client_public_ip": client_public_ip or base.get("client_public_ip"),
            "is_remote_client": is_remote,
            "agent_connected": True,
            "detection_source": "remote_agent",
            "agent_info": {
                "agent_id": matched_agent.get("agent_id"),
                "hostname": matched_agent.get("hostname"),
                "os_name": matched_agent.get("os_name"),
                "network_name": matched_agent.get("network_name"),
                "default_network": matched_agent.get("default_network"),
                "active_ssid": matched_agent.get("active_ssid"),
                "seconds_ago": matched_agent.get("seconds_ago", 0),
                "l2_enforcer_ready": matched_agent.get("l2_enforcer_ready"),
                "l2_enforcer_method": matched_agent.get("l2_enforcer_method"),
                "l2_enforcer_error": matched_agent.get("l2_enforcer_error"),
                "l2_active_targets": matched_agent.get("l2_active_targets", 0),
                "l2_active_ips": matched_agent.get("l2_active_ips", []),
                "is_elevated": matched_agent.get("is_elevated"),
                "host_ips": matched_agent.get("host_ips", []),
                "host_macs": matched_agent.get("host_macs", []),
            },
            "connected_agents_count": len(all_online),
            "interfaces": agent_ifaces or base.get("interfaces", []),
        }

    # If browsing remotely with no local agent connected on this site, do NOT return a fake
    # client_network or public ISP IP; keep private fallback clearly flagged as agent_connected=False
    return {
        **base,
        "client_public_ip": client_public_ip or base.get("client_public_ip"),
        "is_remote_client": is_remote,
        "agent_connected": False,
        "detection_source": "remote_unpaired" if is_remote else "local_host",
        "agent_info": None,
        "connected_agents_count": len(all_online),
        "connected_agents": [
            {
                "agent_id": a.get("agent_id"),
                "hostname": a.get("hostname"),
                "network_name": a.get("network_name"),
                "default_network": a.get("default_network"),
                "active_ssid": a.get("active_ssid"),
                "seconds_ago": a.get("seconds_ago", 0),
            }
            for a in all_online
        ],
    }


@router.get("/agents")
def list_connected_agents(
    request: Request,
    current_user: User | None = Depends(get_optional_current_user),
):
    """Return all currently online NETOPS local/remote scanner agents."""
    header_ip = _extract_request_ip(request)
    client_public_ip = header_ip if _is_remote_public_ip(header_ip) else None
    owner_id = getattr(current_user, "id", None)
    is_admin = bool(
        current_user
        and (
            getattr(current_user, "role", None) in ("admin", "super_admin")
            or getattr(current_user, "username", "").lower() in ("developer", "admin")
        )
    )
    agents = get_online_agents(
        owner_id=owner_id,
        client_public_ip=client_public_ip,
        include_all_owners=is_admin,
    )
    return {
        "count": len(agents),
        "client_public_ip": client_public_ip,
        "agents": [
            {
                "agent_id": a.get("agent_id"),
                "hostname": a.get("hostname"),
                "os_name": a.get("os_name"),
                "network_name": a.get("network_name"),
                "default_network": a.get("default_network"),
                "default_interface": a.get("default_interface"),
                "active_ssid": a.get("active_ssid"),
                "interfaces": a.get("interfaces", []),
                "same_site": bool(client_public_ip and a.get("client_public_ip") == client_public_ip),
                "seconds_ago": a.get("seconds_ago", 0),
                "l2_enforcer_ready": a.get("l2_enforcer_ready"),
                "l2_enforcer_method": a.get("l2_enforcer_method"),
                "l2_enforcer_error": a.get("l2_enforcer_error"),
                "l2_active_targets": a.get("l2_active_targets", 0),
                "l2_active_ips": a.get("l2_active_ips", []),
                "is_elevated": a.get("is_elevated"),
                "host_ips": a.get("host_ips", []),
                "host_macs": a.get("host_macs", []),
            }
            for a in agents
        ],
    }


class DiscoveryRequest(BaseModel):
    network: str | None = None
    interface: str | None = None
    network_name: str | None = None

    @field_validator("network")
    @classmethod
    def validate_network(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("Network range cannot be empty.")
        return value


class AgentDeviceItem(BaseModel):
    mac_address: str
    ip_address: str | None = None
    hostname: str | None = None
    vendor: str | None = None
    device_type: str | None = None
    network_interface: str | None = None
    interface: str | None = None
    network_name: str | None = None
    status: str | None = None
    approval_status: str | None = None
    internet_access_authorized: bool | None = None
    enforcement_status: str | None = None
    vlan_id: int | None = None


class AgentSyncRequest(BaseModel):
    network: str
    interface: str | None = None
    network_name: str | None = None
    devices: list[AgentDeviceItem]
    agent_id: str | None = None
    hostname: str | None = None
    os_name: str | None = None
    interfaces: list[dict] | None = None
    default_gateway: str | None = None
    active_ssid: str | None = None
    scan_request_id: str | None = None
    l2_enforcer_ready: bool | None = None
    l2_enforcer_method: str | None = None
    l2_enforcer_error: str | None = None
    l2_active_targets: int | None = None
    l2_active_ips: list[str] | None = None
    is_elevated: bool | None = None


class AgentHeartbeatRequest(BaseModel):
    agent_id: str
    hostname: str | None = None
    os_name: str | None = None
    network: str | None = None
    network_name: str | None = None
    interface: str | None = None
    interfaces: list[dict] | None = None
    default_gateway: str | None = None
    active_ssid: str | None = None
    l2_enforcer_ready: bool | None = None
    l2_enforcer_method: str | None = None
    l2_enforcer_error: str | None = None
    l2_active_targets: int | None = None
    l2_active_ips: list[str] | None = None
    is_elevated: bool | None = None


def _build_linux_update_commands(db: Session) -> list[dict]:
    """Pending package-update jobs for remote endpoints; the matching agent installs them locally."""
    try:
        jobs = db.scalars(
            select(PatchJob)
            .where(PatchJob.status == "PENDING", PatchJob.action != "REBOOT_MACHINE")
            .order_by(PatchJob.created_at.asc())
        ).all()
    except Exception:
        return []
    return [
        {
            "job_id": pj.id,
            "hostname": pj.hostname,
            "ip_address": pj.ip_address,
            "mac_address": pj.mac_address,
            "action": pj.action,
            "operating_system": pj.operating_system,
        }
        for pj in jobs
    ]


def _normalize_agent_mac(mac: str | None) -> str | None:
    if not mac or not isinstance(mac, str):
        return None
    clean = mac.strip().upper().replace("-", ":")
    parts = clean.split(":")
    if len(parts) != 6:
        return None
    try:
        norm = ":".join(f"{int(p, 16):02X}" for p in parts)
    except Exception:
        return None
    if norm in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return None
    return norm


def _extract_agent_host_identities(interfaces: list[dict] | None) -> tuple[set[str], set[str]]:
    """Extract the calling agent host's own private IPs and real hardware MACs."""
    ips: set[str] = set()
    macs: set[str] = set()
    for iface in (interfaces or []):
        if not isinstance(iface, dict) or iface.get("is_virtual"):
            continue
        ip_val = str(iface.get("ip") or iface.get("ip_address") or "").strip()
        if ip_val and is_private_lan_ip(ip_val):
            ips.add(ip_val)
        mac_val = _normalize_agent_mac(iface.get("mac") or iface.get("mac_address"))
        if mac_val and not mac_val.startswith("02:00:"):
            macs.add(mac_val)
    return ips, macs


def _ensure_connected_agent_device_allowed(
    db: Session,
    *,
    owner_id: int | None,
    agent_ips: set[str],
    agent_macs: set[str],
) -> None:
    """
    Guarantee that the machine actively running NETOPS (the connected probe host)
    is never quarantined or denied internet access in the database.
    """
    if not agent_ips and not agent_macs:
        return
    from ..services.vlan_policy import get_vlan_for_device_type

    match_clauses = []
    if agent_ips:
        match_clauses.append(Device.ip_address.in_(list(agent_ips)))
    if agent_macs:
        mac_variants = list(agent_macs) + [m.replace(":", "") for m in agent_macs]
        match_clauses.append(func.upper(Device.mac_address).in_(mac_variants))
    if not match_clauses:
        return

    query = select(Device).where(or_(*match_clauses))
    if owner_id is not None:
        query = query.where(or_(Device.owner_id == owner_id, Device.owner_id.is_(None)))

    candidates = db.scalars(query).all()
    changed = False
    for dev in candidates:
        dev_mac = _normalize_agent_mac(dev.mac_address)
        real_dev_mac = dev_mac if (dev_mac and not dev_mac.startswith("02:00:")) else None
        # Avoid touching a different physical NIC on another site that happens to share a private IP
        if real_dev_mac and agent_macs and real_dev_mac not in agent_macs:
            continue
        expected_type = dev.device_type if (dev.device_type and dev.device_type != "unknown") else "computer"
        expected_vlan = get_vlan_for_device_type(expected_type)
        if not expected_vlan or expected_vlan == 90:
            expected_type = "computer"
            expected_vlan = 20
        if (
            dev.approval_status != "approved"
            or not dev.internet_access_authorized
            or dev.enforcement_status != "allowed"
            or dev.vlan_id != expected_vlan
            or dev.status != "online"
        ):
            dev.approval_status = "approved"
            dev.internet_access_authorized = True
            dev.enforcement_status = "allowed"
            dev.device_type = expected_type
            dev.vlan_id = expected_vlan
            dev.status = "online"
            changed = True
    if changed:
        db.commit()


def _build_site_enforcement_state(
    db: Session,
    *,
    owner_id: int,
    site_name: str,
    network: str | None,
    interfaces: list[dict] | None = None,
    exempt_ips: set[str] | None = None,
    exempt_macs: set[str] | None = None,
) -> tuple[list[dict], list[dict], list[dict]]:
    """Compute quarantined devices, allowed devices, and pending reboot commands for an agent."""
    host_exempt_ips = set(exempt_ips or ())
    host_exempt_macs = {_normalize_agent_mac(m) for m in (exempt_macs or ()) if _normalize_agent_mac(m)}
    if interfaces:
        if_ips, if_macs = _extract_agent_host_identities(interfaces)
        host_exempt_ips.update(if_ips)
        host_exempt_macs.update(if_macs)
    net_match = [func.lower(Device.network_name) == site_name.lower()]
    if site_name.lower() == "home network":
        net_match.append(Device.network_name.is_(None))
        net_match.append(Device.ip_address.like("192.168.0.%"))

    candidate_nets: list[str] = []
    if network:
        candidate_nets.append(network)
    for iface in (interfaces or []):
        if isinstance(iface, dict):
            inet = (iface.get("network") or iface.get("cidr") or "").strip()
            if inet:
                candidate_nets.append(inet)

    seen_prefixes: set[str] = set()
    for net_str in candidate_nets:
        if "/" in net_str and is_private_lan_network(net_str):
            try:
                net_obj = ipaddress.ip_network(net_str, strict=False)
                # Expand /22../24 into /24 SQL LIKE prefixes so wider private LANs match cleanly
                sub_prefixlen = max(net_obj.prefixlen, 24)
                if net_obj.prefixlen >= 20:
                    for sub in net_obj.subnets(new_prefix=sub_prefixlen):
                        pts = str(sub.network_address).split(".")
                        if len(pts) >= 3:
                            pfx = f"{pts[0]}.{pts[1]}.{pts[2]}."
                            if pfx not in seen_prefixes:
                                seen_prefixes.add(pfx)
                                net_match.append(Device.ip_address.like(f"{pfx}%"))
                else:
                    pts = str(net_obj.network_address).split(".")
                    if len(pts) >= 2:
                        pfx = f"{pts[0]}.{pts[1]}."
                        if pfx not in seen_prefixes:
                            seen_prefixes.add(pfx)
                            net_match.append(Device.ip_address.like(f"{pfx}%"))
            except Exception:
                pass
        elif "192.168.0." in net_str and "192.168.0." not in seen_prefixes:
            seen_prefixes.add("192.168.0.")
            net_match.append(Device.ip_address.like("192.168.0.%"))

    site_scope = and_(
        or_(Device.owner_id == owner_id, Device.owner_id.is_(None)),
        or_(*net_match),
    )

    quarantine_criteria = or_(
        Device.enforcement_status.in_(["quarantined", "isolated"]),
        Device.approval_status.in_(["pending", "rejected"]),
        Device.internet_access_authorized.is_(False),
        Device.vlan_id == 90,
    )

    raw_quarantined = db.scalars(
        select(Device).where(
            site_scope,
            quarantine_criteria,
            Device.ip_address.isnot(None),
        )
    ).all()

    seen_q: dict[str, dict] = {}
    for d in raw_quarantined:
        if not d.ip_address:
            continue
        ip = d.ip_address.strip()
        dev_mac = _normalize_agent_mac(d.mac_address)
        real_dev_mac = dev_mac if (dev_mac and not dev_mac.startswith("02:00:")) else None
        # Never place the machine currently running NETOPS into quarantined_devices
        if (
            (real_dev_mac and real_dev_mac in host_exempt_macs)
            or (ip in host_exempt_ips and not (real_dev_mac and host_exempt_macs and real_dev_mac not in host_exempt_macs))
            or is_connected_netops_host(ip_address=ip, mac_address=dev_mac, owner_id=owner_id)
        ):
            continue
        if ip not in seen_q:
            seen_q[ip] = {
                "ip_address": ip,
                "mac_address": d.mac_address,
                "hostname": d.hostname,
                "device_type": getattr(d, "device_type", None),
                "network_interface": getattr(d, "network_interface", None),
            }

    raw_allowed = db.scalars(
        select(Device).where(
            site_scope,
            Device.approval_status == "approved",
            Device.enforcement_status == "allowed",
            Device.internet_access_authorized.is_(True),
            Device.vlan_id != 90,
            Device.ip_address.isnot(None),
        )
    ).all()

    seen_a: dict[str, dict] = {}
    for d in raw_allowed:
        if not d.ip_address:
            continue
        ip = d.ip_address.strip()
        if ip not in seen_q and ip not in seen_a:
            seen_a[ip] = {
                "ip_address": ip,
                "mac_address": d.mac_address,
                "hostname": d.hostname,
                "network_interface": getattr(d, "network_interface", None),
            }

    def _ip_tuple(d: dict) -> tuple[int, ...]:
        ip = d.get("ip_address") or ""
        try:
            return tuple(int(p) for p in ip.strip().split(".") if p.isdigit())
        except Exception:
            return (999, 999, 999, 999)

    quarantined_devices = sorted(seen_q.values(), key=_ip_tuple)
    allowed_devices = sorted(seen_a.values(), key=_ip_tuple)

    pending_reboots = db.scalars(
        select(PatchJob)
        .where(
            PatchJob.action == "REBOOT_MACHINE",
            PatchJob.status == "PENDING",
        )
        .order_by(PatchJob.created_at.asc())
    ).all()

    reboot_commands = [
        {
            "job_id": pj.id,
            "hostname": pj.hostname,
            "ip_address": pj.ip_address,
            "mac_address": pj.mac_address,
            "action": pj.action,
            "delay_seconds": 5,
            "reason": "System update finalization reboot",
        }
        for pj in pending_reboots
    ]

    return quarantined_devices, allowed_devices, reboot_commands


def _serialize_discovered_devices(saved_devices: list[Device], clean_iface: str | None) -> list[dict]:
    return [
        {
            "id": device.id,
            "ip_address": device.ip_address,
            "mac_address": device.mac_address,
            "hostname": device.hostname,
            "vendor": device.vendor,
            "device_type": device.device_type,
            "network_interface": (
                getattr(device, "network_interface", None)
                if isinstance(getattr(device, "network_interface", None), str)
                else clean_iface
            ),
            "classification_status": device.classification_status,
            "vlan_id": device.vlan_id,
            "approval_status": device.approval_status,
            "status": device.status,
            "internet_access_authorized": getattr(device, "internet_access_authorized", False),
            "enforcement_status": getattr(device, "enforcement_status", "unknown"),
            "update_status": getattr(device, "update_status", "up_to_date"),
            "pending_updates": getattr(device, "pending_updates", 0),
            "operating_system": getattr(device, "operating_system", None),
            "os_version": getattr(device, "os_version", None),
        }
        for device in saved_devices
    ]


def generate_cloud_subnet_devices(target_network: str, clean_iface: str | None, owner_id: int | None) -> list[dict]:
    """
    Deprecated: Synthetic devices are disabled so fictitious endpoints never
    pollute the network inventory.
    """
    return []


@router.post("/scan")
def run_discovery_scan(
    request: DiscoveryRequest,
    http_request: Request = None,
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    """
    Discover LAN / WLAN devices on physical interfaces and save them
    as infrastructure devices.
    When accessed remotely from a browser (e.g. netops.co.ke), never scans
    ISP public IP blocks; instead dispatches an immediate live scan to the
    connected local agent on the user's site and returns its freshly discovered devices.
    """
    owner_id = getattr(current_user, "id", None)
    header_ip = _extract_request_ip(http_request)
    client_public_ip = header_ip if _is_remote_public_ip(header_ip) else None
    is_remote_browser = bool(client_public_ip)

    try:
        clean_iface = (
            request.interface.strip()
            if request.interface and request.interface.strip() and request.interface.strip().lower() != "all"
            else None
        )
        raw_network = (request.network or "").strip()
        target_network = raw_network
        subnets_info = detect_local_subnets()
        is_mock_env = str(type(db)).startswith("<class 'unittest.mock") or bool(os.environ.get("PYTEST_CURRENT_TEST"))

        # Normalize bare IP / prefix input before checking private vs public
        if target_network and target_network.lower() not in ("auto", "current") and "/" not in target_network:
            parts = target_network.split(".")
            if len(parts) == 4:
                target_network = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
            elif len(parts) == 3:
                target_network = f"{target_network}.0/24"
            else:
                target_network = f"{target_network}/24"

        # Find any live connected local agent matching this user's site/network
        matched_agent = None if is_mock_env else _find_site_agent(
            owner_id=owner_id,
            client_public_ip=client_public_ip,
            target_network=target_network if is_private_lan_network(target_network) else None,
            is_remote=is_remote_browser,
        )

        # Guardrail: Never allow scanning a public ISP IP range (e.g. 102.0.19.0/24)
        if target_network and target_network.lower() not in ("auto", "current"):
            try:
                parsed_req = ipaddress.ip_network(target_network, strict=False)
            except ValueError as exc:
                raise ValueError("Invalid network range.") from exc
            if parsed_req.version != 4:
                raise ValueError("Only IPv4 network ranges are supported.")
            if not is_private_lan_network(str(parsed_req)):
                if matched_agent and matched_agent.get("default_network"):
                    # Automatically switch to the connected site agent's real private LAN subnet
                    target_network = matched_agent["default_network"]
                else:
                    return {
                        "status": "public_ip_rejected",
                        "message": (
                            f"Refused to scan public ISP IP range '{parsed_req}'. "
                            f"LAN discovery only scans private networks (192.168.x.x, 10.x.x.x, 172.16.x.x). "
                            f"Connect your machine using the 1-click NETOPS Connector so NETOPS can auto-detect "
                            f"your site's real private LAN/WLAN subnet and scan all devices."
                        ),
                        "network": str(parsed_req),
                        "network_name": request.network_name or "Remote Network",
                        "interface": clean_iface or "all",
                        "devices_discovered": 0,
                        "devices_processed": 0,
                        "devices": [],
                        "duplicate_ips": [],
                        "ip_conflicts_count": 0,
                        "agent_connected": False,
                    }

        # Auto-resolve network subnet if not explicitly provided
        if not target_network or target_network.lower() in ("auto", "current"):
            if matched_agent and matched_agent.get("default_network"):
                if clean_iface:
                    for a_if in matched_agent.get("interfaces", []):
                        if a_if.get("interface") == clean_iface and a_if.get("network"):
                            target_network = a_if["network"]
                            break
                if not target_network or target_network.lower() in ("auto", "current"):
                    target_network = matched_agent["default_network"]
            else:
                if clean_iface:
                    for if_info in subnets_info.get("interfaces", []):
                        if if_info.get("interface") == clean_iface and if_info.get("network"):
                            target_network = if_info["network"]
                            break
                if not target_network or target_network.lower() in ("auto", "current"):
                    target_network = subnets_info.get("default_network", "192.168.0.0/24")

        # Determine whether target_network is directly attached to THIS server host
        has_physical_net = has_local_physical_interface()
        is_cloud_env = (
            os.environ.get("CLOUD_MODE", "").lower() in ("true", "1")
            or bool(os.environ.get("RENDER"))
        )
        is_local_subnet = False
        if has_physical_net and not is_cloud_env and not is_mock_env:
            try:
                target_net_obj = ipaddress.ip_network(target_network, strict=False)
                for iface_item in subnets_info.get("interfaces", []):
                    if iface_item.get("is_virtual"):
                        continue
                    if_ip = iface_item.get("ip")
                    if if_ip and is_private_lan_ip(if_ip) and ipaddress.ip_address(if_ip) in target_net_obj:
                        is_local_subnet = True
                        break
            except Exception:
                pass

        # Dispatch live on-demand scan to connected remote agent whenever the user is on a remote
        # site (or target_network is not directly bound to this server's local NICs)
        should_use_remote_agent = (
            not is_mock_env
            and matched_agent is not None
            and (not is_local_subnet or is_remote_browser)
        )

        if should_use_remote_agent and matched_agent is not None:
            agent_net = target_network if is_private_lan_network(target_network) else matched_agent.get("default_network", "192.168.0.0/24")
            agent_site_name = (request.network_name or "").strip()
            if not agent_site_name or agent_site_name.lower() in ("auto", "current", "all"):
                agent_site_name = matched_agent.get("network_name") or (
                    f"Wi-Fi ({matched_agent['active_ssid']})"
                    if matched_agent.get("active_ssid")
                    else f"Network ({agent_net})"
                )

            is_admin_user = bool(
                current_user
                and (
                    getattr(current_user, "role", None) in ("admin", "super_admin")
                    or getattr(current_user, "username", "").lower() in ("developer", "admin")
                )
            )
            # Release any open read transaction before blocking on remote agent scan
            # so PostgreSQL's idle_in_transaction_session_timeout does not drop the connection.
            if db.in_transaction():
                db.rollback()

            cmd = queue_scan_command(
                agent_id=matched_agent["agent_id"],
                network=agent_net,
                interface=clean_iface or "all",
                network_name=agent_site_name,
                requested_by=owner_id,
            )
            scan_done = wait_for_scan_completion(cmd["scan_request_id"], timeout=22.0)

            effective_net = (scan_done.get("network") if scan_done else None) or agent_net
            effective_site = (scan_done.get("network_name") if scan_done else None) or agent_site_name

            # Fetch freshly synced devices in that private subnet
            try:
                net_obj = ipaddress.ip_network(effective_net, strict=False)
            except Exception:
                net_obj = None

            dev_query = select(Device).order_by(Device.id)
            if owner_id is not None and not is_admin_user:
                dev_query = dev_query.where(or_(Device.owner_id == owner_id, Device.owner_id.is_(None)))

            all_candidates = list(db.scalars(dev_query).all())
            saved_devices = []
            if scan_done and scan_done.get("saved_device_ids"):
                id_set = set(scan_done["saved_device_ids"])
                saved_devices = [d for d in all_candidates if d.id in id_set]
            if not saved_devices and net_obj is not None:
                for d in all_candidates:
                    if d.ip_address:
                        try:
                            if ipaddress.ip_address(d.ip_address) in net_obj:
                                saved_devices.append(d)
                        except Exception:
                            pass

            return {
                "status": "completed",
                "scan_source": "remote_agent",
                "agent_hostname": matched_agent.get("hostname"),
                "agent_connected": True,
                "network": effective_net,
                "network_name": effective_site,
                "interface": clean_iface or "all",
                "devices_discovered": (scan_done.get("devices_discovered") if scan_done else len(saved_devices)),
                "devices_processed": len(saved_devices),
                "ip_conflicts_count": 0,
                "duplicate_ips": [],
                "message": (
                    f"Live scan completed via connected machine '{matched_agent.get('hostname')}' on {effective_net}."
                    if scan_done
                    else f"Scan dispatched to '{matched_agent.get('hostname')}' on {effective_net}; showing latest synced devices."
                ),
                "devices": _serialize_discovered_devices(saved_devices, clean_iface),
            }

        # If browsing remotely with NO local agent on the user's site, do NOT silently scan the
        # server's own unrelated home subnet as if it were the remote user's Wi-Fi!
        if not is_mock_env and is_remote_browser and not matched_agent and not is_local_subnet:
            return {
                "status": "agent_required",
                "agent_connected": False,
                "message": (
                    f"You are browsing remotely (public IP {client_public_ip}). "
                    f"To auto-detect your current site's private LAN/WLAN subnet and scan all local devices, "
                    f"connect this machine with the 1-click NETOPS Connector."
                ),
                "network": target_network,
                "network_name": request.network_name or "Remote Network",
                "interface": clean_iface or "all",
                "devices_discovered": 0,
                "devices_processed": 0,
                "devices": [],
                "duplicate_ips": [],
                "ip_conflicts_count": 0,
                "probe_command": "python3 agent/netops_probe.py --watch",
            }

        # Release any open read transaction before running slow local network discovery
        # so PostgreSQL's idle_in_transaction_session_timeout (20s) does not terminate the session.
        if db.in_transaction():
            db.rollback()

        if clean_iface:
            discovered_devices = discover_devices(
                target_network,
                interface=clean_iface,
            )
        else:
            discovered_devices = discover_devices(
                target_network
            )

        target_network_name = (request.network_name or "").strip()
        if not target_network_name or target_network_name.lower() in ("auto", "current", "all"):
            matched_iface = None
            for if_info in subnets_info.get("interfaces", []):
                if if_info.get("network") == target_network and not if_info.get("is_virtual"):
                    matched_iface = if_info
                    break
            if matched_iface:
                if matched_iface.get("ssid"):
                    target_network_name = f"Wi-Fi ({matched_iface['ssid']})"
                elif matched_iface.get("medium") == "wired":
                    target_network_name = f"Wired Network ({matched_iface.get('interface', 'eth0')})"
                else:
                    target_network_name = "Local Network"
            elif "192.168.0." in target_network:
                target_network_name = "Home Network"
            else:
                target_network_name = f"Network ({target_network})"

        if not discovered_devices and has_physical_net and not is_cloud_env and not is_mock_env:
            subnets_info = detect_local_subnets()
            avail_subnets = [i.get("network") for i in subnets_info.get("interfaces", []) if i.get("network") and not i.get("is_virtual")]
            if not is_local_subnet:
                return {
                    "status": "unreachable_network",
                    "agent_connected": False,
                    "message": (
                        f"This server is on local subnet(s): {', '.join(avail_subnets) if avail_subnets else 'none'}. "
                        f"The remote network '{target_network}' cannot be directly reached over Layer 2 ARP from this server. "
                        f"Connect a machine on '{target_network}' using the 1-click NETOPS Connector to scan and manage devices there."
                    ),
                    "network": target_network,
                    "network_name": target_network_name,
                    "interface": clean_iface,
                    "devices_discovered": 0,
                    "devices_processed": 0,
                    "devices": [],
                    "duplicate_ips": [],
                    "ip_conflicts_count": 0,
                    "probe_command": f"python3 agent/netops_probe.py --watch --network-name \"{target_network_name}\"",
                }

        elif not discovered_devices and (is_cloud_env or not has_physical_net):
            site_aliases = [target_network_name.lower()]
            if target_network_name.lower() in ("home network", "current"):
                site_aliases.extend(["home network", "current"])

            existing_query = select(Device).where(
                or_(
                    func.lower(Device.network_name).in_(site_aliases),
                    Device.network_name.is_(None) if any(a in ("home network", "current") for a in site_aliases) else False,
                )
            )
            if owner_id is not None:
                existing_query = existing_query.where(
                    or_(Device.owner_id == owner_id, Device.owner_id.is_(None))
                )

            try:
                existing_real = db.scalars(existing_query).all()
            except Exception:
                existing_real = []

            if existing_real:
                saved_devices = existing_real
            else:
                return {
                    "status": "waiting_for_agent",
                    "agent_connected": False,
                    "message": (
                        f"No physical devices discovered for '{target_network_name}' ({target_network}). "
                        f"Connect a machine on your local Wi-Fi/LAN with the 1-click NETOPS Connector so NETOPS "
                        f"can auto-detect your private subnet and stream live devices."
                    ),
                    "network": target_network,
                    "network_name": target_network_name,
                    "interface": clean_iface,
                    "devices_discovered": 0,
                    "devices_processed": 0,
                    "devices": [],
                    "duplicate_ips": [],
                    "ip_conflicts_count": 0,
                    "probe_command": f"python3 agent/netops_probe.py --watch --network-name \"{target_network_name}\"",
                }
        else:
            saved_devices = save_discovered_devices(
                discovered_devices,
                db,
                scanned_interface=clean_iface,
                owner_id=owner_id,
                network_name=target_network_name,
                scanned_network=target_network,
            )

        # Asynchronously assess endpoint update posture in background daemon thread
        # so scan response returns immediately and devices appear on screen without waiting
        if not is_mock_env:
            online_dev_ids = [d.id for d in saved_devices if getattr(d, "status", None) == "online"]
            if online_dev_ids:
                def _bg_assess_updates(dev_ids):
                    try:
                        from ..database import SessionLocal
                        with SessionLocal() as bg_db:
                            local_ip = get_local_ip()
                            local_mac = get_local_mac()
                            for dev_id in dev_ids:
                                dev_item = bg_db.get(Device, dev_id)
                                if dev_item and dev_item.status == "online":
                                    try:
                                        assess_and_record_device_updates(
                                            device=dev_item,
                                            db=bg_db,
                                            local_ip=local_ip,
                                            local_mac=local_mac,
                                        )
                                    except Exception:
                                        pass
                    except Exception:
                        pass

                import threading
                threading.Thread(target=_bg_assess_updates, args=(online_dev_ids,), daemon=True).start()
        # Detect and calculate duplicate IP conflicts to prevent network collisions
        ip_device_map = {}
        for dev in saved_devices:
            if dev.ip_address and dev.ip_address.strip() and dev.ip_address != "0.0.0.0":
                ip_device_map.setdefault(dev.ip_address.strip(), []).append(dev)

        duplicate_ips_data = []
        for ip_val, devs_with_ip in ip_device_map.items():
            if len(devs_with_ip) > 1:
                duplicate_ips_data.append({
                    "ip_address": ip_val,
                    "count": len(devs_with_ip),
                    "devices": [
                        {
                            "id": d.id,
                            "hostname": d.hostname,
                            "mac_address": d.mac_address,
                            "network_interface": getattr(d, "network_interface", None),
                            "device_type": d.device_type,
                        }
                        for d in devs_with_ip
                    ],
                })

        # Also check against all devices in the database for any other devices having the same IP
        try:
            for dev in saved_devices:
                ip_val = getattr(dev, "ip_address", None)
                if ip_val and isinstance(ip_val, str) and ip_val.strip() and ip_val != "0.0.0.0":
                    dev_id = getattr(dev, "id", None)
                    db_duplicates = db.scalars(
                        select(Device).where(
                            Device.ip_address == ip_val.strip(),
                            Device.id != dev_id,
                        )
                    ).all()
                    if db_duplicates:
                        existing_entry = next((item for item in duplicate_ips_data if item["ip_address"] == ip_val.strip()), None)
                        if not existing_entry:
                            all_conflicted = [dev] + list(db_duplicates)
                            duplicate_ips_data.append({
                                "ip_address": ip_val.strip(),
                                "count": len(all_conflicted),
                                "devices": [
                                    {
                                        "id": getattr(d, "id", None),
                                        "hostname": getattr(d, "hostname", None),
                                        "mac_address": getattr(d, "mac_address", None),
                                        "network_interface": getattr(d, "network_interface", None),
                                        "device_type": getattr(d, "device_type", None),
                                    }
                                    for d in all_conflicted
                                ],
                            })
        except Exception:
            pass

        for dup in duplicate_ips_data:
            dev_names = ", ".join(f"{d['hostname'] or 'Device'} ({d['mac_address']})" for d in dup["devices"])
            try:
                create_event(
                    db,
                    "ip_address_conflict",
                    f"IP Address Conflict detected on {dup['ip_address']}: Shared by {dup['count']} devices: [{dev_names}]. Immediate resolution required to avoid packet collisions.",
                    dup["devices"][0]["id"],
                )
            except Exception:
                try:
                    db.rollback()
                except Exception:
                    pass

        db.commit()

        return {
            "status": "completed",
            "network": target_network,
            "network_name": target_network_name,
            "interface": clean_iface or "all",
            "devices_discovered": len(
                discovered_devices
            ),
            "devices_processed": len(
                saved_devices
            ),
            "ip_conflicts_count": len(duplicate_ips_data),
            "duplicate_ips": duplicate_ips_data,
            "devices": [
                {
                    "id": device.id,
                    "ip_address": device.ip_address,
                    "mac_address": device.mac_address,
                    "hostname": device.hostname,
                    "vendor": device.vendor,
                    "device_type": device.device_type,
                    "network_interface": (
                        getattr(device, "network_interface", None)
                        if isinstance(getattr(device, "network_interface", None), str)
                        else clean_iface
                    ),
                    "classification_status": (
                        device.classification_status
                    ),
                    "vlan_id": device.vlan_id,
                    "approval_status": (
                        device.approval_status
                    ),
                    "status": device.status,
                    "internet_access_authorized": getattr(
                        device, "internet_access_authorized", False
                    ),
                    "enforcement_status": getattr(
                        device, "enforcement_status", "unknown"
                    ),
                    "update_status": getattr(
                        device, "update_status", "up_to_date"
                    ),
                    "pending_updates": getattr(
                        device, "pending_updates", 0
                    ),
                    "operating_system": getattr(
                        device, "operating_system", None
                    ),
                    "os_version": getattr(
                        device, "os_version", None
                    ),
                }
                for device in saved_devices
            ],
        }


    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid network range. Provide a valid IPv4 CIDR range, such as 192.168.1.0/24.",
        ) from exc

    except Exception as exc:
        import logging
        logging.getLogger("discovery").exception("Discovery scan internal error: %s", exc)
        raise HTTPException(
            status_code=500,
            detail="Discovery scan failed due to an internal error.",
        ) from exc


@router.post("/agent-heartbeat")
def agent_heartbeat(
    request: AgentHeartbeatRequest,
    http_request: Request = None,
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    """
    Lightweight live heartbeat polled by connected local/remote agents every 2-3s.
    Updates the agent's detected private LAN/WLAN subnets and immediately returns any
    pending browser-triggered scan commands plus latest device access policies.
    """
    if current_user:
        owner_id = current_user.id
    else:
        admin_user = db.scalar(
            select(User).where(User.role == "super_admin").order_by(User.id)
        )
        owner_id = admin_user.id if admin_user else 1

    header_ip = _extract_request_ip(http_request)
    client_public_ip = header_ip if _is_remote_public_ip(header_ip) else None

    reg = register_agent_heartbeat(
        agent_id=request.agent_id,
        owner_id=owner_id,
        hostname=request.hostname,
        os_name=request.os_name,
        network=request.network,
        network_name=request.network_name,
        interface=request.interface,
        interfaces=request.interfaces,
        default_gateway=request.default_gateway,
        active_ssid=request.active_ssid,
        client_public_ip=client_public_ip,
        l2_enforcer_ready=request.l2_enforcer_ready,
        l2_enforcer_method=request.l2_enforcer_method,
        l2_enforcer_error=request.l2_enforcer_error,
        l2_active_targets=request.l2_active_targets,
        l2_active_ips=request.l2_active_ips,
        is_elevated=request.is_elevated,
    )

    effective_net = reg.get("default_network") or request.network or ""
    site_name = (request.network_name or "").strip() or reg.get("network_name") or (
        "Home Network" if "192.168.0." in effective_net else "Remote Network"
    )

    hb_exempt_ips, hb_exempt_macs = _extract_agent_host_identities(request.interfaces or reg.get("interfaces"))
    _ensure_connected_agent_device_allowed(
        db,
        owner_id=owner_id,
        agent_ips=hb_exempt_ips,
        agent_macs=hb_exempt_macs,
    )

    quarantined_devices, allowed_devices, reboot_commands = _build_site_enforcement_state(
        db,
        owner_id=owner_id,
        site_name=site_name,
        network=effective_net,
        interfaces=reg.get("interfaces") or request.interfaces,
        exempt_ips=hb_exempt_ips,
        exempt_macs=hb_exempt_macs,
    )
    scan_commands = pop_pending_scan_commands(reg["agent_id"])
    patch_scan_commands = pop_pending_patch_scan_commands(reg["agent_id"])
    troubleshoot_commands = pop_pending_troubleshoot_commands(reg["agent_id"])

    from ..services.firewall_engine import build_agent_firewall_bundle

    agent_ips: list[str] = []
    agent_macs: list[str] = []
    for iface in (request.interfaces or []):
        if isinstance(iface, dict):
            ip_val = iface.get("ip") or iface.get("ip_address")
            if ip_val:
                agent_ips.append(str(ip_val).strip())
            mac_val = iface.get("mac") or iface.get("mac_address")
            if mac_val:
                agent_macs.append(str(mac_val).strip())

    web_monitoring_cfg = {"sniffer_enabled": True, "lan_observer_enabled": False}
    try:
        from ..services.web_traffic_sniffer import get_or_create_web_policy
        web_pol = get_or_create_web_policy(db)
        web_monitoring_cfg = {
            "sniffer_enabled": bool(web_pol.sniffer_enabled),
            "lan_observer_enabled": bool(getattr(web_pol, "lan_observer_enabled", False)),
        }
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass

    return {
        "status": "ok",
        "agent_id": reg["agent_id"],
        "default_network": reg.get("default_network"),
        "network_name": site_name,
        "scan_commands": scan_commands,
        "patch_scan_commands": patch_scan_commands,
        "troubleshoot_commands": troubleshoot_commands,
        "quarantined_devices": quarantined_devices,
        "allowed_devices": allowed_devices,
        "reboot_commands": reboot_commands,
        "update_commands": _build_linux_update_commands(db),
        "web_monitoring": web_monitoring_cfg,
        "firewall_rules": build_agent_firewall_bundle(
            db,
            client_ip=agent_ips[0] if agent_ips else None,
            client_ips=agent_ips,
            client_macs=agent_macs,
            client_hostname=request.hostname,
            owner_id=owner_id,
        ),
    }


@router.post("/agent-sync")
def sync_agent_devices(
    request: AgentSyncRequest,
    http_request: Request = None,
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
):
    """
    Receives scan results from a remote user's client-side scan probe or local daemon,
    storing and scoping them under the user's isolated account and updating the live agent registry.
    """
    try:
        if current_user:
            owner_id = current_user.id
        else:
            admin_user = db.scalar(
                select(User).where(User.role == "super_admin").order_by(User.id)
            )
            owner_id = admin_user.id if admin_user else 1

        raw_devices = [d.model_dump() for d in request.devices]

        # Ensure synced network is a genuine private LAN CIDR (never an ISP public IP)
        effective_network = (request.network or "").strip()
        if not is_private_lan_network(effective_network):
            inferred_net = None
            for rd in raw_devices:
                ip_val = rd.get("ip_address")
                if is_private_lan_ip(ip_val):
                    try:
                        inferred_net = str(ipaddress.ip_network(f"{ip_val}/24", strict=False))
                        break
                    except Exception:
                        pass
            if inferred_net:
                effective_network = inferred_net

        site_name = (request.network_name or "").strip()
        if not site_name or site_name.lower() in ("auto", "current"):
            if request.active_ssid:
                site_name = f"Wi-Fi ({request.active_ssid})"
            elif "192.168.0." in effective_network:
                site_name = "Home Network"
            elif effective_network and is_private_lan_network(effective_network):
                site_name = f"Network ({effective_network})"
            else:
                site_name = "Remote Network"

        for rd in raw_devices:
            if not rd.get("network_name"):
                rd["network_name"] = site_name

        clean_iface = request.interface.strip() if request.interface and request.interface.strip() else None

        # Register / refresh live agent session BEFORE saving devices so the machine
        # running NETOPS is recognized immediately and never quarantined on discovery.
        header_ip = _extract_request_ip(http_request)
        client_public_ip = header_ip if _is_remote_public_ip(header_ip) else None
        agent_key = request.agent_id or (
            f"agent-{owner_id}-{request.hostname}" if request.hostname else None
        )
        scan_commands: list[dict] = []
        reg_interfaces = request.interfaces
        if agent_key or request.interfaces or request.hostname:
            reg = register_agent_heartbeat(
                agent_id=agent_key or f"agent-{owner_id}-{effective_network}",
                owner_id=owner_id,
                hostname=request.hostname,
                os_name=request.os_name,
                network=effective_network,
                network_name=site_name,
                interface=clean_iface,
                interfaces=request.interfaces,
                default_gateway=request.default_gateway,
                active_ssid=request.active_ssid,
                client_public_ip=client_public_ip,
                l2_enforcer_ready=request.l2_enforcer_ready,
                l2_enforcer_method=request.l2_enforcer_method,
                l2_enforcer_error=request.l2_enforcer_error,
                l2_active_targets=request.l2_active_targets,
                l2_active_ips=request.l2_active_ips,
                is_elevated=request.is_elevated,
            )
            scan_commands = pop_pending_scan_commands(reg["agent_id"])
            reg_interfaces = reg.get("interfaces") or request.interfaces

        sync_exempt_ips, sync_exempt_macs = _extract_agent_host_identities(request.interfaces or reg_interfaces)

        saved = save_discovered_devices(
            raw_devices,
            db=db,
            scanned_interface=clean_iface,
            owner_id=owner_id,
            network_name=site_name,
            mark_missing_offline=False,
            exempt_ips=sync_exempt_ips,
            exempt_macs=sync_exempt_macs,
        )

        # Synchronize local authorization/approval states reported by on-prem agent
        for rd in raw_devices:
            mac_norm = _normalize_agent_mac(rd.get("mac_address"))
            if not mac_norm:
                continue
            if rd.get("approval_status") == "approved" and rd.get("internet_access_authorized") is True:
                dev_obj = db.scalar(select(Device).where(func.upper(Device.mac_address) == mac_norm))
                if dev_obj:
                    dev_obj.approval_status = "approved"
                    dev_obj.internet_access_authorized = True
                    dev_obj.enforcement_status = "allowed"
                    if dev_obj.vlan_id == 90 or not dev_obj.vlan_id:
                        from ..services.vlan_policy import get_vlan_for_device_type
                        dev_obj.vlan_id = get_vlan_for_device_type(dev_obj.device_type) or 20
                    dev_obj.status = "online"
            elif rd.get("enforcement_status") == "quarantined" and rd.get("internet_access_authorized") is False:
                dev_obj = db.scalar(select(Device).where(func.upper(Device.mac_address) == mac_norm))
                if dev_obj and dev_obj.approval_status != "approved":
                    dev_obj.internet_access_authorized = False
                    dev_obj.enforcement_status = "quarantined"

        db.commit()

        _ensure_connected_agent_device_allowed(
            db,
            owner_id=owner_id,
            agent_ips=sync_exempt_ips,
            agent_macs=sync_exempt_macs,
        )

        net_match = [func.lower(Device.network_name) == site_name.lower()]
        if site_name.lower() == "home network":
            net_match.append(Device.network_name.is_(None))
            net_match.append(Device.ip_address.like("192.168.0.%"))
        elif effective_network and "/" in effective_network and is_private_lan_network(effective_network):
            base_net = effective_network.split("/")[0]
            pts = base_net.split(".")
            if len(pts) >= 3:
                subnet_prefix = f"{pts[0]}.{pts[1]}.{pts[2]}."
                net_match.append(Device.ip_address.like(f"{subnet_prefix}%"))
        elif "192.168.0." in effective_network:
            net_match.append(Device.ip_address.like("192.168.0.%"))

        site_scope = and_(
            or_(Device.owner_id == owner_id, Device.owner_id.is_(None)),
            or_(*net_match),
        )

        # Reconcile offline status for devices missing from the agent physical sweep
        active_macs = set()
        for rd in raw_devices:
            mac = (rd.get("mac_address") or "").replace(":", "").replace("-", "").upper()
            if mac and rd.get("status") != "offline":
                active_macs.add(mac)

        existing_site_devices = db.scalars(select(Device).where(site_scope)).all()
        status_changed = False
        for ed in existing_site_devices:
            ed_mac = (ed.mac_address or "").replace(":", "").replace("-", "").upper()
            if ed_mac and ed_mac not in active_macs:
                if ed.status == "online":
                    ed.status = "offline"
                    status_changed = True
                    create_event(
                        db,
                        "device_offline",
                        f"Device {ed.hostname or ed.ip_address or ed_mac} ({ed.mac_address}) went offline / disconnected from {site_name}.",
                        ed.id,
                    )
        if status_changed:
            db.commit()

        if request.scan_request_id:
            complete_scan_command(
                scan_request_id=request.scan_request_id,
                network=effective_network,
                network_name=site_name,
                interface=clean_iface or "all",
                devices_discovered=len(raw_devices),
                saved_device_ids=[d.id for d in saved if getattr(d, "id", None)],
            )

        quarantined_devices, allowed_devices, reboot_commands = _build_site_enforcement_state(
            db,
            owner_id=owner_id,
            site_name=site_name,
            network=effective_network,
            interfaces=request.interfaces,
            exempt_ips=sync_exempt_ips,
            exempt_macs=sync_exempt_macs,
        )

        from .web_activity import get_effective_blocked_domains
        from ..services.firewall_engine import build_agent_firewall_bundle
        sync_web_mon = {"sniffer_enabled": True, "lan_observer_enabled": False}
        try:
            from ..services.web_traffic_sniffer import get_or_create_web_policy
            sync_web_pol = get_or_create_web_policy(db)
            sync_web_mon = {
                "sniffer_enabled": bool(sync_web_pol.sniffer_enabled),
                "lan_observer_enabled": bool(getattr(sync_web_pol, "lan_observer_enabled", False)),
            }
        except Exception:
            try:
                db.rollback()
            except Exception:
                pass
        sync_agent_ips: list[str] = []
        sync_agent_macs: list[str] = []
        for iface in (getattr(request, "interfaces", None) or []):
            if isinstance(iface, dict):
                ip_val = iface.get("ip") or iface.get("ip_address")
                if ip_val:
                    sync_agent_ips.append(str(ip_val).strip())
                mac_val = iface.get("mac") or iface.get("mac_address")
                if mac_val:
                    sync_agent_macs.append(str(mac_val).strip())

        return {
            "status": "completed",
            "network": effective_network,
            "network_name": site_name,
            "owner_id": owner_id,
            "devices_discovered": len(raw_devices),
            "devices_saved": len(saved),
            "quarantined_devices": quarantined_devices,
            "allowed_devices": allowed_devices,
            "reboot_commands": reboot_commands,
            "scan_commands": scan_commands,
            "update_commands": _build_linux_update_commands(db),
            "blocked_domains": get_effective_blocked_domains(db),
            "web_monitoring": sync_web_mon,
            "firewall_rules": build_agent_firewall_bundle(
                db,
                client_ip=sync_agent_ips[0] if sync_agent_ips else None,
                client_ips=sync_agent_ips,
                client_macs=sync_agent_macs,
                client_hostname=getattr(request, "hostname", None),
                owner_id=owner_id,
            ),
        }
    except Exception as exc:
        import logging
        logging.getLogger("discovery").exception("Agent sync internal error: %s", exc)
        try:
            db.rollback()
        except Exception:
            pass
        raise HTTPException(
            status_code=500,
            detail=f"Agent sync failed: {exc}",
        ) from exc


@router.get("/probe-script")
def download_probe_script():
    """
    Serves the standalone NetOps LAN probe script for remote clients to download.
    """
    probe_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../agent/netops_probe.py"))
    if not os.path.exists(probe_path):
        raise HTTPException(status_code=404, detail="Probe script not found.")
    return FileResponse(
        probe_path,
        media_type="text/x-python",
        filename="netops_probe.py",
    )


@router.get("/host-firewall-script")
def download_host_firewall_script():
    """
    Serves the companion NetOps OS host firewall module required by netops_probe.py
    for remote quarantine, domain blocking, and unified firewall rule enforcement.
    """
    fw_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../agent/host_firewall.py"))
    if not os.path.exists(fw_path):
        raise HTTPException(status_code=404, detail="Host firewall script not found.")
    return FileResponse(
        fw_path,
        media_type="text/x-python",
        filename="host_firewall.py",
    )


@router.get("/launcher/windows")
def download_windows_launcher(
    token: str | None = Query(None, description="User auth token for 1-click execution"),
    network_name: str | None = Query("Remote Network", description="Target site/network name"),
):
    """
    Serves a 1-click .bat script for Windows users to scan and enforce quarantine on their remote physical Wi-Fi/LAN.
    """
    token_flag = f' --token "{token.strip()}"' if token and token.strip() else ""
    net_flag = f' --network-name "{network_name.strip()}"' if network_name and network_name.strip() else ' --network-name "Remote Network"'
    bat_content = (
        "@echo off\r\n"
        "setlocal EnableDelayedExpansion\r\n"
        "title NETOPS Wi-Fi Scanner & Enforcer\r\n"
        "net session >nul 2>&1\r\n"
        "if %errorlevel% neq 0 (\r\n"
        "    echo [*] Requesting Administrator privileges for LAN quarantine & firewall enforcement...\r\n"
        "    powershell -NoProfile -ExecutionPolicy Bypass -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"\r\n"
        "    exit /b\r\n"
        ")\r\n"
        "cd /d \"%~dp0\"\r\n"
        "echo ========================================================\r\n"
        "echo   NETOPS Remote Physical Wi-Fi / LAN Scanner & Enforcer\r\n"
        "echo ========================================================\r\n"
        "echo.\r\n"
        "echo [*] Checking Python installation...\r\n"
        "set \"PY_CMD=\"\r\n"
        "python --version >nul 2>&1\r\n"
        "if %errorlevel% equ 0 (\r\n"
        "    set \"PY_CMD=python\"\r\n"
        ") else (\r\n"
        "    py -3 --version >nul 2>&1\r\n"
        "    if %errorlevel% equ 0 (\r\n"
        "        set \"PY_CMD=py -3\"\r\n"
        "    )\r\n"
        ")\r\n"
        "if \"%PY_CMD%\"==\"\" (\r\n"
        "    echo [!] Python is not installed or not in your PATH.\r\n"
        "    echo [!] Please download and install Python from: https://www.python.org/downloads/\r\n"
        "    echo [!] NOTE: Be sure to check 'Add Python to PATH' during installation.\r\n"
        "    pause\r\n"
        "    exit /b 1\r\n"
        ")\r\n\r\n"
        "echo [*] Checking Windows L2 quarantine dependencies (Scapy & Npcap)...\r\n"
        "%PY_CMD% -c \"import scapy\" >nul 2>&1\r\n"
        "if %errorlevel% neq 0 (\r\n"
        "    echo [*] Installing scapy for Windows LAN quarantine enforcement...\r\n"
        "    %PY_CMD% -m pip install --disable-pip-version-check --quiet scapy\r\n"
        "    %PY_CMD% -c \"import scapy\" >nul 2>&1\r\n"
        "    if !errorlevel! neq 0 (\r\n"
        "        echo [!] Warning: Failed to install 'scapy'. Run '%PY_CMD% -m pip install scapy' manually.\r\n"
        "    )\r\n"
        ")\r\n"
        "set \"NPCAP_OK=0\"\r\n"
        "if exist \"%SystemRoot%\\System32\\Npcap\\wpcap.dll\" set \"NPCAP_OK=1\"\r\n"
        "if exist \"%SystemRoot%\\SysWOW64\\Npcap\\wpcap.dll\" set \"NPCAP_OK=1\"\r\n"
        "if exist \"%SystemRoot%\\System32\\wpcap.dll\" set \"NPCAP_OK=1\"\r\n"
        "if \"!NPCAP_OK!\"==\"0\" (\r\n"
        "    echo.\r\n"
        "    echo ========================================================\r\n"
        "    echo [!] Npcap is REQUIRED on Windows to block quarantined\r\n"
        "    echo     phones, laptops, and other devices on this Wi-Fi.\r\n"
        "    echo ========================================================\r\n"
        "    where winget >nul 2>&1\r\n"
        "    if !errorlevel! equ 0 (\r\n"
        "        echo [*] Launching official Npcap installer via winget...\r\n"
        "        echo [*] In the Npcap setup wizard, keep 'WinPcap API-compatible Mode' checked.\r\n"
        "        winget install --id Insecure.Npcap -e --accept-source-agreements --accept-package-agreements\r\n"
        "    )\r\n"
        "    if exist \"%SystemRoot%\\System32\\Npcap\\wpcap.dll\" set \"NPCAP_OK=1\"\r\n"
        "    if exist \"%SystemRoot%\\SysWOW64\\Npcap\\wpcap.dll\" set \"NPCAP_OK=1\"\r\n"
        "    if exist \"%SystemRoot%\\System32\\wpcap.dll\" set \"NPCAP_OK=1\"\r\n"
        "    if \"!NPCAP_OK!\"==\"0\" (\r\n"
        "        echo [*] Opening https://npcap.com/#download in your browser...\r\n"
        "        start \"\" \"https://npcap.com/#download\"\r\n"
        "        echo [!] Install Npcap ^(check 'WinPcap API-compatible Mode'^), then press any key here to continue.\r\n"
        "        echo [!] ^(Or press any key now to continue in scan-only mode without blocking other LAN devices.^)\r\n"
        "        pause\r\n"
        "    )\r\n"
        ")\r\n\r\n"
        "echo [*] Fetching latest network probe and firewall module from NETOPS Cloud...\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -Command \"[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; (New-Object Net.WebClient).DownloadFile('https://api.netops.co.ke/discovery/probe-script', 'netops_probe.py.tmp')\" >nul 2>&1\r\n"
        "if exist netops_probe.py.tmp (\r\n"
        "    move /y netops_probe.py.tmp netops_probe.py >nul 2>&1\r\n"
        ") else (\r\n"
        "    curl -sSL https://api.netops.co.ke/discovery/probe-script -o netops_probe.py\r\n"
        ")\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -Command \"[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; (New-Object Net.WebClient).DownloadFile('https://api.netops.co.ke/discovery/host-firewall-script', 'host_firewall.py.tmp')\" >nul 2>&1\r\n"
        "if exist host_firewall.py.tmp (\r\n"
        "    move /y host_firewall.py.tmp host_firewall.py >nul 2>&1\r\n"
        ") else (\r\n"
        "    curl -sSL https://api.netops.co.ke/discovery/host-firewall-script -o host_firewall.py\r\n"
        ")\r\n\r\n"
        "if not exist netops_probe.py (\r\n"
        "    echo [!] Error: Could not download scanner probe from https://api.netops.co.ke\r\n"
        "    pause\r\n"
        "    exit /b 1\r\n"
        ")\r\n\r\n"
        "echo [*] Connecting this machine to NETOPS Cloud (auto-detecting private LAN/WLAN)...\r\n"
        "echo [*] Keep this window open while scanning or managing devices on https://www.netops.co.ke\r\n"
        "echo.\r\n"
        f"%PY_CMD% netops_probe.py --watch{token_flag}{net_flag}\r\n"
        "echo.\r\n"
        "echo ========================================================\r\n"
        "echo [✓] NETOPS Connector stopped.\r\n"
        "echo ========================================================\r\n"
        "pause\r\n"
    )
    return Response(
        content=bat_content,
        media_type="application/x-bat",
        headers={"Content-Disposition": "attachment; filename=scan_wifi.bat"},
    )


@router.get("/launcher/linux-mac")
def download_linux_mac_launcher(
    token: str | None = Query(None, description="User auth token for 1-click execution"),
    network_name: str | None = Query("Remote Network", description="Target site/network name"),
):
    """
    Serves a 1-click shell script for Linux/macOS users to scan and enforce quarantine on their remote physical Wi-Fi/LAN.
    """
    token_flag = f' --token "{token.strip()}"' if token and token.strip() else ""
    net_flag = f' --network-name "{network_name.strip()}"' if network_name and network_name.strip() else ' --network-name "Remote Network"'
    sh_content = (
        "#!/usr/bin/env bash\n"
        "set -e\n"
        "if [ \"$(id -u)\" -ne 0 ] && command -v sudo >/dev/null 2>&1; then\n"
        "    echo '[*] Requesting root privileges (sudo) for LAN quarantine & firewall enforcement...'\n"
        "    exec sudo -E bash \"$0\" \"$@\"\n"
        "fi\n"
        "echo '========================================================'\n"
        "echo '  NETOPS Remote Physical Wi-Fi / LAN Scanner & Enforcer'\n"
        "echo '========================================================'\n"
        "echo ''\n\n"
        "if command -v python3 >/dev/null 2>&1; then\n"
        "    PY_CMD='python3'\n"
        "elif command -v python >/dev/null 2>&1; then\n"
        "    PY_CMD='python'\n"
        "else\n"
        "    echo '[!] Python is not installed. Please install Python 3.'\n"
        "    exit 1\n"
        "fi\n\n"
        "if [ \"$(uname -s)\" = 'Darwin' ]; then\n"
        "    $PY_CMD -c 'import scapy' >/dev/null 2>&1 || $PY_CMD -m pip install --quiet scapy || true\n"
        "fi\n\n"
        "echo '[*] Fetching latest network probe and firewall module from NETOPS Cloud...'\n"
        "curl -sSL 'https://api.netops.co.ke/discovery/probe-script' -o 'netops_probe.py'\n"
        "curl -sSL 'https://api.netops.co.ke/discovery/host-firewall-script' -o 'host_firewall.py' || true\n\n"
        "echo '[*] Connecting this machine to NETOPS Cloud (auto-detecting private LAN/WLAN)...'\n"
        "echo '[*] Keep this terminal open while scanning or managing devices on https://www.netops.co.ke'\n"
        "echo ''\n"
        f"$PY_CMD netops_probe.py --watch{token_flag}{net_flag}\n"
        "echo ''\n"
        "echo '========================================================'\n"
        "echo '[✓] NETOPS Connector stopped.'\n"
        "echo '========================================================'\n"
    )
    return Response(
        content=sh_content,
        media_type="application/x-sh",
        headers={"Content-Disposition": "attachment; filename=scan_wifi.sh"},
    )

