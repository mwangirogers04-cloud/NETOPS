from datetime import datetime, timezone, timedelta
import logging
import os
import re
import threading
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select, desc, func
from sqlalchemy.orm import Session

from ..database import get_db
from ..services.auth_service import require_admin, require_super_admin, get_current_user, get_optional_current_user
from ..services.hostname_utils import (
    build_synthetic_hostname,
    clear_conflicting_device_ip,
    normalize_mac,
    reconcile_hostname_for_ip,
    sync_endpoint_updates_for_device,
)
from ..models.device import Device
from ..models.user import User
from ..models.web_activity import WebActivityLog, WebFilterPolicy
from ..services.dns_server import (
    get_dns_server_status,
    invalidate_dns_policy_cache,
)
from ..services.site_blocker import (
    apply_blocked_domains,
    is_cloud_runtime,
    normalize_block_domain,
)
from ..services.web_categorizer import clean_domain, parse_domain_list
from ..services.web_traffic_sniffer import (
    get_or_create_web_policy,
    get_web_activity_analytics,
    get_active_web_sessions,
    get_sniffer_status,
    record_web_activity,
    start_web_traffic_sniffer,
    stop_web_traffic_sniffer,
)
from ..services.lan_web_observer import (
    get_lan_observer_status,
    start_lan_observer,
    stop_lan_observer,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/web-activity", tags=["Web Activity & Policy"])


class WebActivityLogResponse(BaseModel):
    id: int
    device_id: int | None
    ip_address: str
    mac_address: str | None
    hostname: str | None
    domain: str
    category: str
    protocol: str
    is_violation: bool
    action: str
    hit_count: int
    timestamp: datetime

    model_config = ConfigDict(from_attributes=True)


class WebFilterPolicyResponse(BaseModel):
    id: int
    block_streaming_work_hours: bool
    block_gaming_work_hours: bool
    block_social_media_work_hours: bool
    block_adult_always: bool
    enforce_schedule: bool
    custom_blocked_domains: str | None
    custom_allowed_domains: str | None
    sniffer_enabled: bool
    lan_observer_enabled: bool = False
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class UpdateWebFilterPolicyRequest(BaseModel):
    block_streaming_work_hours: bool | None = None
    block_gaming_work_hours: bool | None = None
    block_social_media_work_hours: bool | None = None
    block_adult_always: bool | None = None
    enforce_schedule: bool | None = None
    custom_blocked_domains: str | None = None
    custom_allowed_domains: str | None = None
    sniffer_enabled: bool | None = None
    lan_observer_enabled: bool | None = None


class LanObserverToggleRequest(BaseModel):
    enabled: bool


class ManualLogRequest(BaseModel):
    ip_address: str
    domain: str
    protocol: str = "PROBE"


@router.get("/active-sessions")
def get_active_sessions(
    minutes: int = Query(5, ge=1, le=60),
    network: str | None = Query(None, description="Optional target CIDR filter"),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Retrieve currently connected devices and domains active within the last N minutes."""
    owner_id = current_user.id if current_user else None
    include_all = bool(not current_user or getattr(current_user, "role", None) in ("admin", "super_admin"))
    return get_active_web_sessions(
        db,
        minutes=minutes,
        owner_id=owner_id,
        include_all_owners=include_all,
        network=network,
    )


@router.get("/logs", response_model=list[WebActivityLogResponse])
def get_web_activity_logs(
    category: str | None = None,
    violations_only: bool = False,
    ip_address: str | None = None,
    device_id: int | None = None,
    minutes: int | None = None,
    limit: int = Query(150, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """List recent web activity logs with optional category, IP, minutes, and violation filters."""
    q = select(WebActivityLog).order_by(desc(WebActivityLog.timestamp))

    if minutes is not None and minutes > 0:
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=minutes)
        q = q.where(WebActivityLog.timestamp >= cutoff)
    if category:
        q = q.where(WebActivityLog.category == category)
    if violations_only:
        q = q.where(WebActivityLog.is_violation == True)
    if ip_address:
        q = q.where(WebActivityLog.ip_address == ip_address.strip())
    if device_id:
        q = q.where(WebActivityLog.device_id == device_id)

    q = q.offset(offset).limit(limit)
    return db.scalars(q).all()


@router.delete("/logs")
def clear_web_activity_logs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Clear all historical web activity logs."""
    db.query(WebActivityLog).delete()
    db.commit()
    return {"message": "Web activity logs cleared successfully"}


@router.get("/analytics")
def get_web_analytics(
    hours: int = Query(24, ge=1, le=168),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Retrieve web activity breakdown, top streaming/gaming users, and violation metrics."""
    return get_web_activity_analytics(db, hours=hours)


@router.get("/policy", response_model=WebFilterPolicyResponse)
def get_web_policy(
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Get the current institution web filtering and monitoring policy."""
    return get_or_create_web_policy(db)


@router.put("/policy", response_model=WebFilterPolicyResponse)
def update_web_policy(
    payload: UpdateWebFilterPolicyRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update institution web filtering and monitoring policy."""
    policy = get_or_create_web_policy(db)
    if payload.block_streaming_work_hours is not None:
        policy.block_streaming_work_hours = payload.block_streaming_work_hours
    if payload.block_gaming_work_hours is not None:
        policy.block_gaming_work_hours = payload.block_gaming_work_hours
    if payload.block_social_media_work_hours is not None:
        policy.block_social_media_work_hours = payload.block_social_media_work_hours
    if payload.block_adult_always is not None:
        policy.block_adult_always = payload.block_adult_always
    if payload.enforce_schedule is not None:
        policy.enforce_schedule = payload.enforce_schedule
    if payload.custom_blocked_domains is not None:
        policy.custom_blocked_domains = payload.custom_blocked_domains
    if payload.custom_allowed_domains is not None:
        policy.custom_allowed_domains = payload.custom_allowed_domains
    if payload.sniffer_enabled is not None:
        policy.sniffer_enabled = payload.sniffer_enabled
        if payload.sniffer_enabled:
            start_web_traffic_sniffer()
        else:
            stop_web_traffic_sniffer()
    if payload.lan_observer_enabled is not None:
        policy.lan_observer_enabled = payload.lan_observer_enabled
        if payload.lan_observer_enabled:
            start_lan_observer()
        else:
            stop_lan_observer()

    policy.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(policy)
    invalidate_dns_policy_cache()
    _dispatch_local_site_block_sync(parse_domain_list(policy.custom_blocked_domains))
    return policy


@router.post("/lan-observer")
def toggle_lan_observer(
    payload: LanObserverToggleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    One-click toggle for Transparent L2 LAN Web Observer.
    Persists the preference in WebFilterPolicy (so remote cloud_sync / netops_probe agents
    sync it automatically) and immediately starts or stops the local observer on on-prem hosts.
    """
    policy = get_or_create_web_policy(db)
    policy.lan_observer_enabled = bool(payload.enabled)
    if payload.enabled:
        policy.sniffer_enabled = True
    policy.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(policy)

    if payload.enabled:
        observer_status = start_lan_observer()
        if observer_status.get("cloud_mode"):
            msg = (
                "Transparent LAN Observer enabled — connected NETOPS LAN agents will activate "
                "transparent browsing capture for all devices on your network within seconds."
            )
        elif observer_status.get("active"):
            msg = (
                "Transparent LAN Observer is now ACTIVE — NETOPS is safely forwarding and inspecting "
                "DNS, TLS SNI, QUIC/HTTP3, and HTTP browsing for all connected LAN devices."
            )
        else:
            msg = observer_status.get("last_error") or (
                "Transparent LAN Observer preference saved, but local activation needs root/CAP_NET_ADMIN."
            )
    else:
        observer_status = stop_lan_observer()
        msg = (
            "Transparent LAN Observer stopped — client & gateway ARP tables restored. "
            "Passive DNS/SNI monitoring remains available."
        )

    return {
        "enabled": bool(policy.lan_observer_enabled),
        "lan_observer": {**observer_status, "enabled": bool(policy.lan_observer_enabled)},
        "message": msg,
    }


def get_effective_blocked_domains(db: Session) -> list[str]:
    """Return sorted, normalized blocked domains from WebFilterPolicy + active FirewallRules."""
    domains: set[str] = set()
    try:
        policy = get_or_create_web_policy(db)
        raw_list = parse_domain_list(policy.custom_blocked_domains)
        for x in raw_list:
            nd = normalize_block_domain(x)
            if nd:
                domains.add(nd)
    except Exception:
        pass
    try:
        from ..services.firewall_engine import build_agent_firewall_bundle
        bundle = build_agent_firewall_bundle(db)
        for d in bundle.get("block_domains", []):
            nd = normalize_block_domain(d)
            if nd:
                domains.add(nd)
    except Exception:
        pass
    return sorted(domains)


def _dispatch_local_site_block_sync(domains: list[str]) -> None:
    """Apply hosts/iptables site blocking asynchronously on local (non-cloud, non-test) hosts."""
    if is_cloud_runtime() or os.environ.get("PYTEST_CURRENT_TEST"):
        return
    threading.Thread(
        target=apply_blocked_domains,
        args=(list(domains),),
        kwargs={"force": True},
        daemon=True,
        name="NetopsSiteBlockerSync",
    ).start()


@router.get("/blocked-domains")
def list_effective_blocked_domains(
    db: Session = Depends(get_db),
):
    """Lightweight endpoint for local & Windows endpoint agents to poll active blocked domains."""
    domains = get_effective_blocked_domains(db)
    return {
        "blocked_domains": domains,
        "count": len(domains),
    }


class DomainRuleRequest(BaseModel):
    domain: str
    target_ip: str | None = None
    target_mac: str | None = None
    target_hostname: str | None = None


def _serialize_device_domain_rules(db: Session) -> list[dict[str, Any]]:
    """Return all enabled per-computer domain block/allow FirewallRule rows."""
    from ..models.firewall_rule import FirewallRule
    from ..services.firewall_engine import is_device_scoped_rule

    rules = db.scalars(
        select(FirewallRule)
        .where(
            FirewallRule.enabled == True,
            FirewallRule.rule_type == "domain",
        )
        .order_by(FirewallRule.id.desc())
    ).all()
    out: list[dict[str, Any]] = []
    for r in rules:
        if not is_device_scoped_rule(r):
            continue
        out.append(
            {
                "id": r.id,
                "name": r.name,
                "domain": r.target,
                "action": r.action,
                "target_ip": r.target_device_ip,
                "target_mac": r.target_device_mac,
                "target_hostname": r.target_device_hostname,
            }
        )
    return out


@router.get("/device-blocks")
def list_device_domain_blocks(
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Return active per-computer domain block and allow override rules."""
    items = _serialize_device_domain_rules(db)
    return {"device_blocks": items, "count": len(items)}


@router.get("/dns-status")
def get_web_monitoring_status(
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """
    Live status of NETOPS's built-in port 53 DNS resolver, passive DNS/TLS-SNI/QUIC inspectors,
    Transparent L2 LAN Observer, and zero-agent Router DHCP DNS setup details.
    """
    dns_status = get_dns_server_status()
    sniffer_status = get_sniffer_status()
    observer_status = get_lan_observer_status()
    policy = get_or_create_web_policy(db)
    rec_ip = dns_status.get("recommended_dns_ip") or "192.168.0.111"
    observer_enabled = bool(getattr(policy, "lan_observer_enabled", False))

    online_agents_count = 0
    try:
        from ..services.agent_registry import get_online_agents
        owner_id = current_user.id if current_user else None
        include_all = bool(not current_user or getattr(current_user, "role", None) in ("admin", "super_admin"))
        online_agents_count = len(get_online_agents(owner_id=owner_id, include_all_owners=include_all))
    except Exception:
        pass

    # Build actionable visibility diagnosis so admins immediately see why peer PCs show 0 sites
    dns_clients = int(dns_status.get("unique_clients_seen") or 0)
    if observer_enabled and (observer_status.get("active") or (dns_status.get("cloud_mode") and online_agents_count > 0)):
        vis_diag = {
            "status": "ok",
            "mode": "transparent_l2",
            "reason": (
                "Transparent L2 LAN Observer is active — capturing DNS, TLS SNI, QUIC/HTTP3, "
                "and HTTP browsing across connected LAN devices."
            ),
            "can_enable_observer": False,
        }
    elif dns_clients > 0:
        vis_diag = {
            "status": "ok",
            "mode": "router_dns",
            "reason": f"Router DHCP DNS is active ({dns_clients} LAN client(s) querying NETOPS DNS).",
            "can_enable_observer": not observer_enabled,
        }
    else:
        vis_diag = {
            "status": "needs_setup",
            "mode": "passive_only",
            "reason": (
                "Switched LAN / Wi-Fi traffic from other computers goes directly to your router and "
                "does not pass through this NETOPS host yet. Enable Transparent LAN Observer (no router changes) "
                f"or set your router's DHCP Primary DNS to {rec_ip} so other devices' browsing appears here."
            ),
            "can_enable_observer": not observer_enabled,
        }

    return {
        "dns_server": dns_status,
        "sniffer": sniffer_status,
        "lan_observer": {
            **observer_status,
            "enabled": observer_enabled,
            "online_agents_count": online_agents_count,
        },
        "visibility_diagnosis": vis_diag,
        "policy_summary": {
            "sniffer_enabled": bool(policy.sniffer_enabled),
            "lan_observer_enabled": observer_enabled,
            "enforce_schedule": bool(policy.enforce_schedule),
            "custom_blocked_count": len(parse_domain_list(policy.custom_blocked_domains)),
            "custom_allowed_count": len(parse_domain_list(policy.custom_allowed_domains)),
        },
        "setup_guide": {
            "recommended_dns_ip": dns_status.get("recommended_dns_ip"),
            "display_dns_ip": rec_ip,
            "secondary_dns_ip": "1.1.1.1",
            "steps": [
                "Fastest (No Router Login Needed): Click 'Enable Transparent LAN Observer' in the status bar above. NETOPS safely forwards LAN peer traffic with IP forwarding enabled and passively reads DNS, HTTPS TLS SNI, QUIC/HTTP3 SNI, and HTTP Host headers.",
                f"Router-Level Alternative: Log into your company router admin panel (usually http://192.168.0.1 or http://192.168.1.1) and set DHCP Primary DNS Server to {rec_ip} (leave Secondary DNS blank or set to {rec_ip}).",
                "Managed Switch Option: Configure Port Mirroring (SPAN) on your switch uplink port to mirror traffic to this NETOPS server so passive DNS, TLS SNI, and QUIC SNI capture sees every client automatically.",
            ],
        },
    }


def _get_enforcement_summary(db: Session) -> dict[str, Any]:
    """Return active agent count and cloud-mode warning so users know how enforcement is delivered."""
    from ..models.firewall_rule import FirewallAgentSync
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=5)
    try:
        active_agents = db.scalar(
            select(func.count(FirewallAgentSync.id)).where(FirewallAgentSync.last_synced_at >= cutoff)
        ) or 0
    except Exception:
        active_agents = 0
    cloud = is_cloud_runtime()
    warning = None
    if cloud and active_agents == 0:
        warning = (
            "Rule saved in cloud, but no active NETOPS agent has synced in the last 5 minutes. "
            "Run the NETOPS agent on the target computer/network (or point Router DNS to your NETOPS server) "
            "for the block to take effect."
        )
    return {
        "cloud_mode": cloud,
        "active_agents": int(active_agents),
        "warning": warning,
    }


@router.post("/block-domain")
def quick_block_domain(
    payload: DomainRuleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Add a domain to the blocklist and Unified Firewall Engine, enforcing immediately.
    When target_ip / target_mac / target_hostname is supplied, blocks the site ONLY
    for that particular computer; otherwise blocks network-wide.
    """
    target = clean_domain(payload.domain)
    if not target or "." not in target:
        raise HTTPException(status_code=400, detail="Please enter a valid domain name (e.g. betika.com).")

    from ..models.firewall_rule import FirewallRule
    from ..services.firewall_engine import (
        apply_firewall_rules_locally,
        domain_matches_any_root,
        get_domain_family_roots,
        is_device_scoped_rule,
        rule_matches_device,
    )

    t_ip = (payload.target_ip or "").strip() or None
    t_mac = normalize_mac(payload.target_mac) if payload.target_mac else None
    t_host = (payload.target_hostname or "").strip() or None
    is_per_device = bool(t_ip or t_mac or t_host)

    family_roots = get_domain_family_roots(target)
    policy = get_or_create_web_policy(db)

    if is_per_device:
        dev_label = t_host or t_ip or t_mac or "device"
        # Remove any conflicting per-device ALLOW rules for this device + domain family
        allow_rules = db.scalars(
            select(FirewallRule).where(
                FirewallRule.rule_type == "domain",
                FirewallRule.action == "allow",
            )
        ).all()
        for ar in allow_rules:
            if (
                is_device_scoped_rule(ar)
                and rule_matches_device(ar, client_ip=t_ip, client_mac=t_mac, client_hostname=t_host)
                and domain_matches_any_root(ar.target, family_roots)
            ):
                db.delete(ar)

        # Upsert per-device BLOCK rule
        existing_blocks = db.scalars(
            select(FirewallRule).where(
                FirewallRule.rule_type == "domain",
                FirewallRule.target == target,
                FirewallRule.action == "block",
            )
        ).all()
        matched_rule = next(
            (
                r for r in existing_blocks
                if is_device_scoped_rule(r)
                and rule_matches_device(r, client_ip=t_ip, client_mac=t_mac, client_hostname=t_host)
            ),
            None,
        )
        if matched_rule:
            matched_rule.enabled = True
            matched_rule.scope = "all"
            if t_ip:
                matched_rule.target_device_ip = t_ip
            if t_mac:
                matched_rule.target_device_mac = t_mac
            if t_host:
                matched_rule.target_device_hostname = t_host
        else:
            db.add(
                FirewallRule(
                    name=f"Block {target} on {dev_label}",
                    rule_type="domain",
                    target=target,
                    protocol="any",
                    direction="outbound",
                    action="block",
                    priority=90,
                    enabled=True,
                    scope="all",
                    target_device_ip=t_ip,
                    target_device_mac=t_mac,
                    target_device_hostname=t_host,
                    notes=f"Blocked for {dev_label} ({t_ip or t_mac or ''}) via Network-Wide Web Activity Monitor",
                    created_by=current_user.username,
                    owner_id=current_user.id,
                )
            )

        db.commit()
        db.refresh(policy)
        invalidate_dns_policy_cache()
        try:
            apply_firewall_rules_locally(db)
        except Exception:
            pass

        enf_info = _get_enforcement_summary(db)
        return {
            "status": "blocked",
            "scope": "device",
            "domain": target,
            "target_ip": t_ip,
            "target_mac": t_mac,
            "target_hostname": t_host,
            "blocked_domains": get_effective_blocked_domains(db),
            "device_blocks": _serialize_device_domain_rules(db),
            "custom_blocked_domains": policy.custom_blocked_domains,
            "custom_allowed_domains": policy.custom_allowed_domains,
            "enforcement": enf_info,
            "message": f"Blocked {target} on {dev_label}" + (f" ({t_ip})" if t_ip and t_ip != dev_label else "") + " — internet access to this site is now denied on that computer.",
        }

    blocked = set(parse_domain_list(policy.custom_blocked_domains))
    allowed = {
        a for a in parse_domain_list(policy.custom_allowed_domains)
        if not domain_matches_any_root(a, family_roots)
    }

    blocked.add(target)

    policy.custom_blocked_domains = ", ".join(sorted(blocked))
    policy.custom_allowed_domains = ", ".join(sorted(allowed))
    policy.updated_at = datetime.now(timezone.utc)

    # Remove any conflicting global explicit ALLOW firewall rules for this domain family
    allow_rules = db.scalars(
        select(FirewallRule).where(
            FirewallRule.rule_type == "domain",
            FirewallRule.action == "allow",
        )
    ).all()
    for ar in allow_rules:
        if not is_device_scoped_rule(ar) and domain_matches_any_root(ar.target, family_roots):
            db.delete(ar)

    # Sync into Unified FirewallRule (global) so Firewall Console & connected agents enforce immediately
    existing_rules = db.scalars(
        select(FirewallRule).where(
            FirewallRule.rule_type == "domain",
            FirewallRule.target == target,
            FirewallRule.action == "block",
        )
    ).all()
    existing_rule = next((r for r in existing_rules if not is_device_scoped_rule(r)), None)
    if existing_rule:
        existing_rule.enabled = True
        existing_rule.scope = "all"
    else:
        db.add(
            FirewallRule(
                name=f"Block {target}",
                rule_type="domain",
                target=target,
                protocol="any",
                direction="outbound",
                action="block",
                priority=100,
                enabled=True,
                scope="all",
                notes="Blocked via Network-Wide Web Activity Monitor",
                created_by=current_user.username,
                owner_id=current_user.id,
            )
        )

    db.commit()
    db.refresh(policy)
    invalidate_dns_policy_cache()
    try:
        apply_firewall_rules_locally(db)
    except Exception:
        pass
    blocked_list = get_effective_blocked_domains(db)

    enf_info = _get_enforcement_summary(db)
    return {
        "status": "blocked",
        "scope": "global",
        "domain": target,
        "blocked_domains": blocked_list,
        "device_blocks": _serialize_device_domain_rules(db),
        "custom_blocked_domains": policy.custom_blocked_domains,
        "custom_allowed_domains": policy.custom_allowed_domains,
        "enforcement": enf_info,
        "message": f"Blocked {target} network-wide — enforced via Firewall Engine, DNS sinkhole, hosts file & connected agents.",
    }


@router.post("/unblock-domain")
def quick_unblock_domain(
    payload: DomainRuleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Remove a domain (plus all its subdomains and companion service domains, e.g.
    whatsapp.com <-> *.whatsapp.net) from the blocklist and Unified Firewall Engine
    so the site immediately becomes reachable again.
    When target_ip / target_mac / target_hostname is supplied, releases the block
    for that particular computer (adding a per-device allow override if globally blocked).
    """
    target = clean_domain(payload.domain)
    if not target or "." not in target:
        raise HTTPException(status_code=400, detail="Please enter a valid domain name.")

    from ..models.firewall_rule import FirewallRule
    from ..services.firewall_engine import (
        apply_firewall_rules_locally,
        domain_matches_any_root,
        get_domain_family_roots,
        is_device_scoped_rule,
        rule_matches_device,
    )

    t_ip = (payload.target_ip or "").strip() or None
    t_mac = normalize_mac(payload.target_mac) if payload.target_mac else None
    t_host = (payload.target_hostname or "").strip() or None
    is_per_device = bool(t_ip or t_mac or t_host)

    family_roots = get_domain_family_roots(target)
    policy = get_or_create_web_policy(db)

    if is_per_device:
        dev_label = t_host or t_ip or t_mac or "device"
        # 1. Delete all matching per-device BLOCK rules for this computer + domain family
        domain_block_rules = db.scalars(
            select(FirewallRule).where(
                FirewallRule.rule_type == "domain",
                FirewallRule.action == "block",
            )
        ).all()
        for mr in domain_block_rules:
            if (
                is_device_scoped_rule(mr)
                and rule_matches_device(mr, client_ip=t_ip, client_mac=t_mac, client_hostname=t_host)
                and domain_matches_any_root(mr.target, family_roots)
            ):
                db.delete(mr)

        # 2. Check if the domain is STILL blocked globally (WebFilterPolicy, global domain rule, or category rule)
        still_globally_blocked = any(
            domain_matches_any_root(d, family_roots)
            for d in parse_domain_list(policy.custom_blocked_domains)
        )
        if not still_globally_blocked:
            for mr in domain_block_rules:
                if (
                    not is_device_scoped_rule(mr)
                    and mr.enabled
                    and domain_matches_any_root(mr.target, family_roots)
                ):
                    still_globally_blocked = True
                    break
        if not still_globally_blocked:
            active_category_rules = db.scalars(
                select(FirewallRule).where(
                    FirewallRule.rule_type == "category",
                    FirewallRule.action == "block",
                    FirewallRule.enabled == True,
                )
            ).all()
            if active_category_rules:
                still_globally_blocked = True

        # If globally blocked, add a per-device ALLOW override so THIS computer regains access
        if still_globally_blocked:
            existing_allows = db.scalars(
                select(FirewallRule).where(
                    FirewallRule.rule_type == "domain",
                    FirewallRule.target == target,
                    FirewallRule.action == "allow",
                )
            ).all()
            matched_allow = next(
                (
                    r for r in existing_allows
                    if is_device_scoped_rule(r)
                    and rule_matches_device(r, client_ip=t_ip, client_mac=t_mac, client_hostname=t_host)
                ),
                None,
            )
            if matched_allow:
                matched_allow.enabled = True
            else:
                db.add(
                    FirewallRule(
                        name=f"Allow {target} on {dev_label}",
                        rule_type="domain",
                        target=target,
                        protocol="any",
                        direction="outbound",
                        action="allow",
                        priority=80,
                        enabled=True,
                        scope="all",
                        target_device_ip=t_ip,
                        target_device_mac=t_mac,
                        target_device_hostname=t_host,
                        notes=f"Unblocked for {dev_label} via Network-Wide Web Activity Monitor",
                        created_by=current_user.username,
                        owner_id=current_user.id,
                    )
                )

        db.commit()
        db.refresh(policy)
        invalidate_dns_policy_cache()
        try:
            apply_firewall_rules_locally(db)
        except Exception:
            pass

        return {
            "status": "unblocked",
            "scope": "device",
            "domain": target,
            "target_ip": t_ip,
            "target_mac": t_mac,
            "target_hostname": t_host,
            "blocked_domains": get_effective_blocked_domains(db),
            "device_blocks": _serialize_device_domain_rules(db),
            "custom_blocked_domains": policy.custom_blocked_domains,
            "message": f"Unblocked {target} on {dev_label}" + (f" ({t_ip})" if t_ip and t_ip != dev_label else "") + " — internet access to this site is restored.",
        }

    blocked = [
        d for d in parse_domain_list(policy.custom_blocked_domains)
        if not domain_matches_any_root(d, family_roots)
    ]
    policy.custom_blocked_domains = ", ".join(sorted(set(blocked)))
    policy.updated_at = datetime.now(timezone.utc)

    # Remove all matching domain BLOCK rules (including subdomains, companion domains & per-device blocks)
    domain_block_rules = db.scalars(
        select(FirewallRule).where(
            FirewallRule.rule_type == "domain",
            FirewallRule.action == "block",
        )
    ).all()
    for mr in domain_block_rules:
        if domain_matches_any_root(mr.target, family_roots):
            db.delete(mr)

    # Also clean up per-device ALLOW overrides for this domain family since it's now globally unblocked
    domain_allow_rules = db.scalars(
        select(FirewallRule).where(
            FirewallRule.rule_type == "domain",
            FirewallRule.action == "allow",
        )
    ).all()
    for ar in domain_allow_rules:
        if is_device_scoped_rule(ar) and domain_matches_any_root(ar.target, family_roots):
            db.delete(ar)

    # If a category block rule would still block this domain, add an allowlist entry so unblock ALWAYS wins
    active_category_rules = db.scalars(
        select(FirewallRule).where(
            FirewallRule.rule_type == "category",
            FirewallRule.action == "block",
            FirewallRule.enabled == True,
        )
    ).all()
    if active_category_rules:
        allowed = set(parse_domain_list(policy.custom_allowed_domains))
        allowed.add(target)
        policy.custom_allowed_domains = ", ".join(sorted(allowed))

    db.commit()
    db.refresh(policy)
    invalidate_dns_policy_cache()
    try:
        apply_firewall_rules_locally(db)
    except Exception:
        pass
    blocked_list = get_effective_blocked_domains(db)

    return {
        "status": "unblocked",
        "scope": "global",
        "domain": target,
        "blocked_domains": blocked_list,
        "device_blocks": _serialize_device_domain_rules(db),
        "custom_blocked_domains": policy.custom_blocked_domains,
        "message": f"Unblocked {target} network-wide (including subdomains & companion domains) — site is now reachable.",
    }


@router.post("/log", response_model=WebActivityLogResponse)
def log_activity_entry(
    payload: ManualLogRequest,
    db: Session = Depends(get_db),
):
    """Endpoint for routers, NetOps probes, or agents to post observed DNS/web connections."""
    entry = record_web_activity(
        db=db,
        ip_address=payload.ip_address,
        domain=payload.domain,
        protocol=payload.protocol,
    )
    if not entry:
        raise HTTPException(status_code=400, detail="Invalid domain or IP address.")
    return entry


class AgentWebBatchEntry(BaseModel):
    ip_address: str
    hostname: str | None = None
    mac_address: str | None = None
    domains: list[str] = []
    blocked_domains: list[str] = []
    protocol: str = "DNS"


class AgentWebSyncPayload(BaseModel):
    ip_address: str | None = None
    hostname: str | None = None
    mac_address: str | None = None
    domains: list[str] = []
    blocked_domains: list[str] = []
    protocol: str = "AGENT_CACHE"
    entries: list[AgentWebBatchEntry] = []


@router.post("/agent-sync")
def sync_agent_web_activity(
    payload: AgentWebSyncPayload,
    db: Session = Depends(get_db),
):
    """
    Endpoint for endpoint agents or the local NETOPS Cloud Sync / Probe daemons to report
    observed DNS / TLS SNI / QUIC SNI browsing queries and blocked attempts for one or many LAN devices.
    """
    batches: list[AgentWebBatchEntry] = list(payload.entries or [])
    if (payload.ip_address or "").strip() and (payload.domains or payload.blocked_domains):
        batches.append(
            AgentWebBatchEntry(
                ip_address=payload.ip_address.strip(),
                hostname=payload.hostname,
                mac_address=payload.mac_address,
                domains=payload.domains,
                blocked_domains=payload.blocked_domains,
                protocol=payload.protocol or "AGENT_CACHE",
            )
        )

    if not batches:
        client_ip = (payload.ip_address or "").strip()
        if not client_ip:
            raise HTTPException(status_code=400, detail="Client IP or entries batch is required.")
        return {
            "status": "success",
            "ip_address": client_ip,
            "domains_received": 0,
            "recorded_new_entries": 0,
        }

    total_received = 0
    recorded_count = 0
    for item in batches[:200]:
        client_ip = (item.ip_address or "").strip()
        if not client_ip:
            continue
        total_received += len(item.domains) + len(item.blocked_domains)
        for domain in item.domains[:200]:
            d = (domain or "").strip()
            if d and "." in d:
                entry = record_web_activity(
                    db=db,
                    ip_address=client_ip,
                    domain=d,
                    protocol=item.protocol or "AGENT_CACHE",
                    hostname_hint=item.hostname,
                    mac_hint=item.mac_address,
                )
                if entry:
                    recorded_count += 1

        for domain in item.blocked_domains[:200]:
            d = (domain or "").strip()
            if d and "." in d:
                entry = record_web_activity(
                    db=db,
                    ip_address=client_ip,
                    domain=d,
                    protocol=item.protocol or "DNS",
                    action_override="blocked",
                    hostname_hint=item.hostname,
                    mac_hint=item.mac_address,
                )
                if entry:
                    recorded_count += 1

    return {
        "status": "success",
        "ip_address": (payload.ip_address or batches[0].ip_address).strip(),
        "devices_received": len(batches),
        "domains_received": total_received,
        "recorded_new_entries": recorded_count,
    }


class SyslogEntry(BaseModel):
    ip_address: str
    domain: str
    protocol: str = "ROUTER_DNS"
    action: str | None = None


class SyslogIngestPayload(BaseModel):
    lines: list[str] = []
    entries: list[SyslogEntry] = []
    default_protocol: str = "ROUTER_DNS"


_DNSMASQ_RE = re.compile(
    r"query\[[A-Z0-9]+\]\s+([A-Za-z0-9._-]+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)
_KV_IP_RE = re.compile(
    r"(?:src(?:_?ip)?|client(?:_?ip)?|from)\s*[=:]\s*\"?(\d{1,3}(?:\.\d{1,3}){3})\"?",
    re.IGNORECASE,
)
_KV_DOMAIN_RE = re.compile(
    r"(?:domain|host|qname|query|url|sni)\s*[=:]\s*\"?(?:https?://)?([A-Za-z0-9._-]+\.[A-Za-z]{2,})\"?",
    re.IGNORECASE,
)
_GENERIC_IP_RE = re.compile(r"\b((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3})\b")
_GENERIC_DOMAIN_RE = re.compile(r"\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]{1,63})*\.[a-zA-Z]{2,24})\b")


def _parse_router_syslog_line(line: str) -> tuple[str | None, str | None]:
    """Extract (client_ip, domain) from dnsmasq, OpenWrt, MikroTik, Sophos, or generic router DNS logs."""
    m = _DNSMASQ_RE.search(line)
    if m:
        return m.group(2), m.group(1)

    ip_m = _KV_IP_RE.search(line)
    dom_m = _KV_DOMAIN_RE.search(line)
    if ip_m and dom_m:
        return ip_m.group(1), dom_m.group(1)

    g_ip = _GENERIC_IP_RE.search(line)
    g_dom = _GENERIC_DOMAIN_RE.search(line)
    if g_ip and g_dom:
        return g_ip.group(1), g_dom.group(1)
    return None, None


@router.post("/syslog-ingest")
def ingest_router_syslog(
    payload: SyslogIngestPayload,
    db: Session = Depends(get_db),
):
    """
    Ingest DNS or web proxy logs forwarded from company routers/firewalls
    (MikroTik, Sophos, pfSense, OpenWrt, dnsmasq) for zero-agent network visibility.
    """
    recorded = 0
    parsed = 0

    for item in payload.entries[:500]:
        parsed += 1
        entry = record_web_activity(
            db=db,
            ip_address=item.ip_address,
            domain=item.domain,
            protocol=item.protocol or payload.default_protocol,
            action_override=item.action,
        )
        if entry:
            recorded += 1

    for raw_line in payload.lines[:500]:
        ip_addr, dom = _parse_router_syslog_line(raw_line or "")
        if ip_addr and dom:
            parsed += 1
            entry = record_web_activity(
                db=db,
                ip_address=ip_addr,
                domain=dom,
                protocol=payload.default_protocol or "ROUTER_DNS",
            )
            if entry:
                recorded += 1

    return {
        "status": "success",
        "parsed_count": parsed,
        "recorded_count": recorded,
    }


@router.get("/discovered-sites")
def list_discovered_sites(
    minutes: int = Query(60, ge=5, le=1440),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Return deduplicated list of all sites browsed by devices in the network with current block status."""
    from ..services.web_scan_harvester import build_discovered_sites_summary

    blocked_domains = set(get_effective_blocked_domains(db))
    sites = build_discovered_sites_summary(db, blocked_domains, minutes=minutes)
    return {
        "sites": sites,
        "count": len(sites),
        "blocked_count": sum(1 for s in sites if s["is_blocked"]),
        "blocked_domains": sorted(blocked_domains),
    }


@router.post("/trigger-scan")
def trigger_web_activity_scan(
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """
    On-demand network-wide browsing scan trigger from the dashboard.
    1. Polls router gateway + local ARP/neighbor table for all connected LAN devices.
    2. Actively harvests live web connections (ss / conntrack) to capture sites being browsed right now.
    3. Aggregates all discovered sites across devices with one-click Block / Unblock status.
    """
    import dns.message
    import dns.query
    import dns.rcode
    from ..services.router.manager import get_active_router_driver
    from ..services.web_scan_harvester import (
        build_discovered_sites_summary,
        harvest_live_socket_connections,
        harvest_local_lan_neighbors,
    )

    # 1. Sweep active connected endpoints directly from the router & local ARP/neighbor table
    router_driver = get_active_router_driver(db)
    router_devices = []
    try:
        router_devices = router_driver.get_connected_devices()
    except Exception as exc:
        logger.warning(f"[SCAN] Router query notice: {exc}")

    seen_ips = {d.get("ip_address") for d in router_devices if d.get("ip_address")}
    for neigh in harvest_local_lan_neighbors():
        if neigh["ip_address"] not in seen_ips:
            router_devices.append(neigh)
            seen_ips.add(neigh["ip_address"])

    # Synchronize all active router/network devices into Device table as online
    for rdev in router_devices:
        rip = rdev.get("ip_address")
        rmac = rdev.get("mac_address")
        if rip and rip not in ("127.0.0.1", "0.0.0.0"):
            norm_rmac = normalize_mac(rmac)
            d = None
            if norm_rmac:
                d = db.scalars(
                    select(Device).where(
                        func.upper(func.replace(func.replace(Device.mac_address, ":", ""), "-", "")) == norm_rmac
                    )
                ).first()
            else:
                d = db.query(Device).filter(Device.ip_address == rip).first()
            if d:
                if d.ip_address != rip:
                    if d.mac_address:
                        clear_conflicting_device_ip(
                            db,
                            ip_address=rip,
                            keep_mac=d.mac_address,
                            network_name=d.network_name,
                            owner_id=d.owner_id,
                        )
                    d.ip_address = rip
                reconciled_h = reconcile_hostname_for_ip(
                    current_hostname=d.hostname,
                    incoming_hostname=rdev.get("hostname"),
                    ip_address=d.ip_address,
                    device_type=d.device_type,
                    mac_address=d.mac_address,
                    fallback_id=d.id,
                )
                if reconciled_h:
                    d.hostname = reconciled_h
                sync_endpoint_updates_for_device(db, d)
                d.status = "online"
                d.last_seen = datetime.now(timezone.utc)
            elif rmac:
                clear_conflicting_device_ip(db, ip_address=rip, keep_mac=rmac)
                d = Device(
                    ip_address=rip,
                    mac_address=rmac.upper(),
                    hostname=reconcile_hostname_for_ip(
                        current_hostname=None,
                        incoming_hostname=rdev.get("hostname"),
                        ip_address=rip,
                        mac_address=rmac,
                        default_when_empty=True,
                    ) or build_synthetic_hostname(rip, mac_address=rmac),
                    status="online",
                    last_seen=datetime.now(timezone.utc),
                )
                db.add(d)
    try:
        db.commit()
    except Exception:
        db.rollback()

    # 2. Probe router DNS gateway responsiveness
    router_ip = getattr(router_driver, "url", "http://192.168.0.1").replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
    router_dns_active = False
    try:
        probe_q = dns.message.make_query("connectivitycheck.gstatic.com", "A")
        probe_resp = dns.query.udp(probe_q, router_ip, port=53, timeout=1.5)
        router_dns_active = (probe_resp.rcode() == dns.rcode.NOERROR)
    except Exception:
        router_dns_active = False

    # 2.5 Actively harvest live browsed web connections (host sockets & gateway conntrack)
    live_harvested_count = 0
    try:
        harvested = harvest_live_socket_connections()
        for src_ip, dom, proto in harvested:
            try:
                record_web_activity(db, src_ip, dom, protocol=proto)
                live_harvested_count += 1
            except Exception:
                pass
    except Exception as exc:
        logger.debug(f"[SCAN] Live socket harvest note: {exc}")

    # 3. Retrieve all active and connected devices + aggregated discovered sites for blocking/unblocking
    owner_id = current_user.id if current_user else None
    include_all = bool(not current_user or getattr(current_user, "role", None) in ("admin", "super_admin"))
    active_sessions = get_active_web_sessions(
        db,
        minutes=30,
        include_idle_devices=True,
        owner_id=owner_id,
        include_all_owners=include_all,
    )
    effective_blocked = get_effective_blocked_domains(db)
    discovered_sites = build_discovered_sites_summary(db, set(effective_blocked), minutes=60)
    devices_monitored = max(len(router_devices), db.query(Device).count())

    return {
        "status": "completed",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "router_vendor": router_driver.get_vendor_title(),
        "router_ip": router_ip,
        "router_dns_active": router_dns_active,
        "devices_monitored": devices_monitored,
        "router_connected_count": len(router_devices),
        "live_harvested_count": live_harvested_count,
        "active_sessions_count": len(active_sessions),
        "active_sessions": active_sessions,
        "discovered_sites_count": len(discovered_sites),
        "discovered_sites": discovered_sites,
        "blocked_domains": effective_blocked,
        "message": (
            f"Network scan completed ({devices_monitored} device(s), {len(discovered_sites)} site(s) discovered"
            + (f", {live_harvested_count} live socket(s) captured" if live_harvested_count else "")
            + "). Click Block or Unblock on any site below."
        ),
    }

