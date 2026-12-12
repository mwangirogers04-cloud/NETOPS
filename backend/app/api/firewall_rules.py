from datetime import datetime, timezone
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, desc
from sqlalchemy.orm import Session

from ..database import get_db
from ..models.firewall_rule import FirewallAgentSync, FirewallRule
from ..models.user import User
from ..services.auth_service import get_current_user, get_optional_current_user
from ..services.dns_server import get_dns_server_status
from ..services.event_service import create_event
from ..services.firewall_engine import (
    FIREWALL_PRESETS,
    apply_firewall_rules_locally,
    build_agent_firewall_bundle,
    classify_quick_block_input,
    collect_iptables_hit_counts,
    get_last_enforcement_report,
    normalize_rule_fields,
)

logger = logging.getLogger("netops.api.firewall_rules")

router = APIRouter(prefix="/firewall", tags=["Firewall Rules & Enforcement"])


# ---------------------------------------------------------
# PYDANTIC SCHEMAS
# ---------------------------------------------------------

class FirewallRuleCreate(BaseModel):
    name: str | None = Field(None, max_length=140)
    rule_type: str = Field(..., description="domain | ip | port | device | category")
    target: str = Field(..., min_length=1, max_length=255)
    protocol: str = Field("any", description="any | tcp | udp | icmp")
    direction: str = Field("both", description="both | outbound | inbound")
    action: str = Field("block", description="block | allow")
    priority: int = Field(100, ge=1, le=9999)
    enabled: bool = True
    scope: str = Field("all", description="all | gateway | agents")
    notes: str | None = None


class FirewallRuleUpdate(BaseModel):
    name: str | None = Field(None, max_length=140)
    target: str | None = Field(None, min_length=1, max_length=255)
    protocol: str | None = None
    direction: str | None = None
    action: str | None = None
    priority: int | None = Field(None, ge=1, le=9999)
    enabled: bool | None = None
    scope: str | None = None
    notes: str | None = None


class QuickBlockRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=255, description="Domain, URL, IP, CIDR, port, MAC, or category")
    action: str = Field("block", description="block | allow")
    direction: str | None = None
    scope: str = Field("all", description="all | gateway | agents")
    notes: str | None = None


class PresetToggleRequest(BaseModel):
    preset_id: str
    enabled: bool = True


class AgentAckRequest(BaseModel):
    agent_id: str = Field(..., min_length=1, max_length=120)
    hostname: str | None = None
    ip_address: str | None = None
    os_name: str | None = None
    rules_version: str = ""
    applied_count: int = 0
    status: str = "enforced"
    error: str | None = None


class FirewallRuleResponse(BaseModel):
    id: int
    name: str
    rule_type: str
    target: str
    protocol: str
    direction: str
    action: str
    priority: int
    enabled: bool
    scope: str
    notes: str | None
    hit_count: int
    last_hit_at: datetime | None
    created_by: str | None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


def _serialize_rule(rule: FirewallRule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "name": rule.name,
        "rule_type": rule.rule_type,
        "target": rule.target,
        "protocol": rule.protocol,
        "direction": rule.direction,
        "action": rule.action,
        "priority": rule.priority,
        "enabled": rule.enabled,
        "scope": rule.scope,
        "notes": rule.notes,
        "hit_count": rule.hit_count,
        "last_hit_at": rule.last_hit_at.isoformat() if rule.last_hit_at else None,
        "created_by": rule.created_by,
        "created_at": rule.created_at.isoformat() if rule.created_at else None,
        "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
    }


def _record_fw_event(db: Session, event_type: str, message: str, actor: str | None):
    try:
        create_event(db=db, event_type=event_type, message=message, actor=actor)
    except Exception as exc:
        logger.debug(f"Could not record firewall event: {exc}")


# ---------------------------------------------------------
# FIREWALL RULES CRUD & QUICK-BLOCK
# ---------------------------------------------------------

@router.get("/rules")
def list_firewall_rules(
    rule_type: str | None = Query(None),
    action: str | None = Query(None),
    enabled: bool | None = Query(None),
    search: str | None = Query(None),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """List all firewall rules along with live firewall engine status and agent sync metrics."""
    # Refresh live kernel hit counts if running on Linux host
    try:
        collect_iptables_hit_counts(db)
    except Exception:
        pass

    stmt = select(FirewallRule).order_by(FirewallRule.priority.asc(), FirewallRule.id.desc())
    if rule_type and rule_type != "all":
        stmt = stmt.where(FirewallRule.rule_type == rule_type.strip().lower())
    if action and action != "all":
        stmt = stmt.where(FirewallRule.action == action.strip().lower())
    if enabled is not None:
        stmt = stmt.where(FirewallRule.enabled == enabled)

    rules = list(db.scalars(stmt).all())
    if search and search.strip():
        q = search.strip().lower()
        rules = [
            r for r in rules
            if q in (r.name or "").lower()
            or q in (r.target or "").lower()
            or q in (r.notes or "").lower()
            or q in (r.rule_type or "").lower()
        ]

    all_rules = list(db.scalars(select(FirewallRule)).all())
    bundle = build_agent_firewall_bundle(db)
    agents = list(db.scalars(select(FirewallAgentSync).order_by(desc(FirewallAgentSync.last_synced_at))).all())
    synced_agents = sum(1 for a in agents if a.rules_version == bundle["version"] and a.status == "enforced")

    dns_status = {}
    try:
        dns_status = get_dns_server_status()
    except Exception:
        pass

    return {
        "rules": [_serialize_rule(r) for r in rules],
        "summary": {
            "total_rules": len(all_rules),
            "active_rules": sum(1 for r in all_rules if r.enabled),
            "active_blocks": sum(1 for r in all_rules if r.enabled and r.action == "block"),
            "active_allows": sum(1 for r in all_rules if r.enabled and r.action == "allow"),
            "total_hits": sum(r.hit_count for r in all_rules),
            "rules_version": bundle["version"],
            "blocked_domains_count": len(bundle["block_domains"]),
            "connected_agents": len(agents),
            "synced_agents": synced_agents,
            "dns_running": bool(dns_status.get("running")),
            "dns_queries_blocked": int(dns_status.get("queries_blocked", 0)),
            "enforcement": get_last_enforcement_report(),
        },
    }


@router.post("/rules", status_code=status.HTTP_201_CREATED)
def create_firewall_rule(
    req: FirewallRuleCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Create a firewall rule and immediately enforce it on gateway + connected agents."""
    try:
        norm = normalize_rule_fields(
            rule_type=req.rule_type,
            target=req.target,
            protocol=req.protocol,
            direction=req.direction,
            action=req.action,
            scope=req.scope,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    # Avoid exact duplicate active rule
    existing = db.scalar(
        select(FirewallRule).where(
            FirewallRule.rule_type == norm["rule_type"],
            FirewallRule.target == norm["target"],
            FirewallRule.protocol == norm["protocol"],
            FirewallRule.direction == norm["direction"],
            FirewallRule.action == norm["action"],
        )
    )
    if existing:
        existing.enabled = True
        existing.priority = req.priority
        existing.scope = norm["scope"]
        if req.name:
            existing.name = req.name.strip()
        if req.notes is not None:
            existing.notes = req.notes
        db.commit()
        db.refresh(existing)
        enforcement = apply_firewall_rules_locally(db)
        return {
            "status": "updated",
            "message": f"Existing rule '{existing.name}' re-enabled and enforced.",
            "rule": _serialize_rule(existing),
            "enforcement": enforcement,
        }

    default_name = f"{'Allow' if norm['action'] == 'allow' else 'Block'} {norm['target']}"
    rule = FirewallRule(
        name=(req.name or default_name).strip(),
        rule_type=norm["rule_type"],
        target=norm["target"],
        protocol=norm["protocol"],
        direction=norm["direction"],
        action=norm["action"],
        priority=req.priority,
        enabled=req.enabled,
        scope=norm["scope"],
        notes=req.notes,
        created_by=current_user.username,
        owner_id=current_user.id,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)

    enforcement = apply_firewall_rules_locally(db)
    _record_fw_event(
        db,
        "firewall_rule_created",
        f"Firewall rule created: {rule.action.upper()} {rule.rule_type} '{rule.target}' ({rule.protocol}/{rule.direction})",
        actor=current_user.username,
    )

    return {
        "status": "created",
        "message": f"Rule '{rule.name}' created and enforced immediately.",
        "rule": _serialize_rule(rule),
        "enforcement": enforcement,
    }


@router.post("/rules/quick-block", status_code=status.HTTP_201_CREATED)
def quick_block_anything(
    req: QuickBlockRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    One-click 'Block Anything' endpoint.
    Automatically detects whether input is a domain/URL, IP/CIDR, port/service,
    device MAC/IP, or category, creates the firewall rule, and enforces immediately.
    """
    try:
        classified = classify_quick_block_input(req.target)
        action = (req.action or "block").strip().lower()
        if action not in ("block", "allow"):
            raise ValueError("Action must be 'block' or 'allow'.")
        direction = req.direction.strip().lower() if req.direction else classified["direction"]
        scope = (req.scope or "all").strip().lower()
        norm = normalize_rule_fields(
            rule_type=classified["rule_type"],
            target=classified["target"],
            protocol=classified["protocol"],
            direction=direction,
            action=action,
            scope=scope,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    rule_name = classified["name"]
    if norm["action"] == "allow" and rule_name.startswith("Block "):
        rule_name = "Allow " + rule_name[6:]

    existing = db.scalar(
        select(FirewallRule).where(
            FirewallRule.rule_type == norm["rule_type"],
            FirewallRule.target == norm["target"],
            FirewallRule.protocol == norm["protocol"],
            FirewallRule.action == norm["action"],
        )
    )
    if existing:
        existing.enabled = True
        existing.scope = norm["scope"]
        if req.notes:
            existing.notes = req.notes
        db.commit()
        db.refresh(existing)
        enforcement = apply_firewall_rules_locally(db)
        return {
            "status": "enforced",
            "detected_type": norm["rule_type"],
            "message": f"'{existing.target}' is now actively {norm['action']}ed.",
            "rule": _serialize_rule(existing),
            "enforcement": enforcement,
        }

    rule = FirewallRule(
        name=rule_name,
        rule_type=norm["rule_type"],
        target=norm["target"],
        protocol=norm["protocol"],
        direction=norm["direction"],
        action=norm["action"],
        priority=50 if norm["action"] == "allow" else 100,
        enabled=True,
        scope=norm["scope"],
        notes=req.notes or f"Quick-{norm['action']} via Firewall Console",
        created_by=current_user.username,
        owner_id=current_user.id,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)

    enforcement = apply_firewall_rules_locally(db)
    _record_fw_event(
        db,
        "firewall_quick_block",
        f"Quick {norm['action'].upper()} applied for {norm['rule_type']} '{norm['target']}' by {current_user.username}",
        actor=current_user.username,
    )

    return {
        "status": "enforced",
        "detected_type": norm["rule_type"],
        "message": f"Blocked {norm['rule_type']} '{norm['target']}' immediately across gateway & connected agents."
        if norm["action"] == "block"
        else f"Allowed {norm['rule_type']} '{norm['target']}' immediately.",
        "rule": _serialize_rule(rule),
        "enforcement": enforcement,
    }


@router.patch("/rules/{rule_id}")
def update_firewall_rule(
    rule_id: int,
    req: FirewallRuleUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Toggle or edit a firewall rule and re-enforce immediately."""
    rule = db.scalar(select(FirewallRule).where(FirewallRule.id == rule_id))
    if not rule:
        raise HTTPException(status_code=404, detail="Firewall rule not found.")

    try:
        norm = normalize_rule_fields(
            rule_type=rule.rule_type,
            target=req.target if req.target is not None else rule.target,
            protocol=req.protocol if req.protocol is not None else rule.protocol,
            direction=req.direction if req.direction is not None else rule.direction,
            action=req.action if req.action is not None else rule.action,
            scope=req.scope if req.scope is not None else rule.scope,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if req.name is not None:
        rule.name = req.name.strip()
    rule.target = norm["target"]
    rule.protocol = norm["protocol"]
    rule.direction = norm["direction"]
    rule.action = norm["action"]
    rule.scope = norm["scope"]
    if req.priority is not None:
        rule.priority = req.priority
    if req.enabled is not None:
        rule.enabled = req.enabled
    if req.notes is not None:
        rule.notes = req.notes

    db.commit()
    db.refresh(rule)

    enforcement = apply_firewall_rules_locally(db)
    _record_fw_event(
        db,
        "firewall_rule_updated",
        f"Firewall rule '{rule.name}' ({'ENABLED' if rule.enabled else 'DISABLED'}) updated by {current_user.username}",
        actor=current_user.username,
    )

    return {
        "status": "updated",
        "message": f"Rule '{rule.name}' updated and firewall synchronized.",
        "rule": _serialize_rule(rule),
        "enforcement": enforcement,
    }


@router.delete("/rules/{rule_id}")
def delete_firewall_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Delete a firewall rule and immediately remove its block."""
    rule = db.scalar(select(FirewallRule).where(FirewallRule.id == rule_id))
    if not rule:
        raise HTTPException(status_code=404, detail="Firewall rule not found.")

    name = rule.name
    target = rule.target
    rtype = rule.rule_type
    raction = rule.action

    # If deleting a domain block rule, also clean matching entries from WebFilterPolicy.custom_blocked_domains
    if rtype == "domain" and raction == "block":
        try:
            from ..models.web_activity import WebFilterPolicy
            from ..services.firewall_engine import domain_matches_any_root, get_domain_family_roots
            from ..services.web_categorizer import parse_domain_list

            family_roots = get_domain_family_roots(target)
            policy = db.scalar(select(WebFilterPolicy).limit(1))
            if policy and policy.custom_blocked_domains:
                remaining = [
                    d for d in parse_domain_list(policy.custom_blocked_domains)
                    if not domain_matches_any_root(d, family_roots)
                ]
                policy.custom_blocked_domains = ", ".join(sorted(set(remaining)))
        except Exception:
            pass

    # If deleting a blocked LAN device rule, also trigger L2 restore
    if rtype == "device" and rule.action == "block":
        try:
            from ..services.l2_quarantine import restore_device_l2, _is_cloud_host
            if not _is_cloud_host():
                if ":" in target:
                    restore_device_l2(ip_address=None, mac_address=target)
                else:
                    restore_device_l2(ip_address=target, mac_address=None)
        except Exception:
            pass

    db.delete(rule)
    db.commit()

    enforcement = apply_firewall_rules_locally(db)
    _record_fw_event(
        db,
        "firewall_rule_deleted",
        f"Firewall rule '{name}' ({rtype}: {target}) removed by {current_user.username}",
        actor=current_user.username,
    )

    return {
        "status": "deleted",
        "message": f"Rule '{name}' removed and traffic unblocked.",
        "enforcement": enforcement,
    }


@router.post("/rules/sync-now")
def sync_firewall_now(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Force immediate re-enforcement of all active firewall rules on the local gateway."""
    enforcement = apply_firewall_rules_locally(db)
    return {
        "status": "synced",
        "message": "Firewall rules re-applied to local gateway and queued for connected agents.",
        "enforcement": enforcement,
    }


# ---------------------------------------------------------
# 1-CLICK SECURITY PRESETS
# ---------------------------------------------------------

@router.get("/rules/presets")
def get_firewall_presets(
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Return all built-in 1-click firewall presets with their current active state."""
    existing_rules = list(db.scalars(select(FirewallRule)).all())
    result = []
    for preset in FIREWALL_PRESETS:
        matched = next(
            (
                r for r in existing_rules
                if r.rule_type == preset["rule_type"]
                and r.target == preset["target"]
                and r.action == preset["action"]
            ),
            None,
        )
        result.append({
            **preset,
            "active": bool(matched and matched.enabled),
            "rule_id": matched.id if matched else None,
        })
    return {"presets": result}


@router.post("/rules/presets/toggle")
def toggle_firewall_preset(
    req: PresetToggleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Enable or disable a built-in 1-click firewall preset immediately."""
    preset = next((p for p in FIREWALL_PRESETS if p["id"] == req.preset_id), None)
    if not preset:
        raise HTTPException(status_code=404, detail=f"Unknown preset '{req.preset_id}'.")

    matched = db.scalar(
        select(FirewallRule).where(
            FirewallRule.rule_type == preset["rule_type"],
            FirewallRule.target == preset["target"],
            FirewallRule.action == preset["action"],
        )
    )

    if req.enabled:
        if matched:
            matched.enabled = True
            db.commit()
            db.refresh(matched)
            rule = matched
        else:
            rule = FirewallRule(
                name=preset["name"],
                rule_type=preset["rule_type"],
                target=preset["target"],
                protocol=preset["protocol"],
                direction=preset["direction"],
                action=preset["action"],
                priority=100,
                enabled=True,
                scope="all",
                notes=preset["description"],
                created_by=current_user.username,
                owner_id=current_user.id,
            )
            db.add(rule)
            db.commit()
            db.refresh(rule)
    else:
        if matched:
            matched.enabled = False
            db.commit()
            db.refresh(matched)
            rule = matched
        else:
            rule = None

    enforcement = apply_firewall_rules_locally(db)
    _record_fw_event(
        db,
        "firewall_preset_toggled",
        f"Preset '{preset['name']}' {'ENABLED' if req.enabled else 'DISABLED'} by {current_user.username}",
        actor=current_user.username,
    )

    return {
        "status": "enforced",
        "preset_id": req.preset_id,
        "enabled": req.enabled,
        "rule": _serialize_rule(rule) if rule else None,
        "enforcement": enforcement,
    }


# ---------------------------------------------------------
# AGENT RULE SYNC & LIVE STATUS
# ---------------------------------------------------------

@router.get("/agent-rules")
def get_agent_firewall_rules(
    client_ip: str | None = Query(None),
    client_mac: str | None = Query(None),
    client_hostname: str | None = Query(None),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Return the compiled, versioned firewall rule bundle for connected endpoint agents."""
    return build_agent_firewall_bundle(
        db,
        client_ip=client_ip,
        client_mac=client_mac,
        client_hostname=client_hostname,
        owner_id=current_user.id if current_user else None,
    )


@router.post("/agent-ack")
def acknowledge_agent_firewall_sync(
    req: AgentAckRequest,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Connected agents report back once they apply the latest firewall rule bundle."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    record = db.scalar(select(FirewallAgentSync).where(FirewallAgentSync.agent_id == req.agent_id))
    if record:
        record.hostname = req.hostname or record.hostname
        record.ip_address = req.ip_address or record.ip_address
        record.os_name = req.os_name or record.os_name
        record.rules_version = req.rules_version
        record.applied_count = req.applied_count
        record.status = req.status
        record.last_error = req.error
        record.last_synced_at = now
    else:
        record = FirewallAgentSync(
            agent_id=req.agent_id,
            hostname=req.hostname,
            ip_address=req.ip_address,
            os_name=req.os_name,
            rules_version=req.rules_version,
            applied_count=req.applied_count,
            status=req.status,
            last_error=req.error,
            last_synced_at=now,
        )
        db.add(record)

    db.commit()
    return {"status": "ok", "agent_id": req.agent_id, "rules_version": req.rules_version}


@router.get("/agents-status")
def get_firewall_agents_status(
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
):
    """Return live firewall synchronization status for all connected agents."""
    bundle = build_agent_firewall_bundle(db)
    agents = list(db.scalars(select(FirewallAgentSync).order_by(desc(FirewallAgentSync.last_synced_at))).all())
    return {
        "current_version": bundle["version"],
        "agents": [
            {
                "agent_id": a.agent_id,
                "hostname": a.hostname,
                "ip_address": a.ip_address,
                "os_name": a.os_name,
                "rules_version": a.rules_version,
                "in_sync": a.rules_version == bundle["version"] and a.status == "enforced",
                "applied_count": a.applied_count,
                "status": a.status,
                "last_error": a.last_error,
                "last_synced_at": a.last_synced_at.isoformat() if a.last_synced_at else None,
            }
            for a in agents
        ],
    }
