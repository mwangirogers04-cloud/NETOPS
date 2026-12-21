"""
NETOPS Live Remote Agent Registry & On-Demand Scan Dispatcher
--------------------------------------------------------------
Tracks active local/remote scanner agents connected to the NETOPS backend,
storing their real private RFC 1918 LAN/WLAN subnets and enabling the browser
UI to trigger immediate on-demand scans on a connected machine behind NAT.
"""

from __future__ import annotations

import ipaddress
import threading
import time
import uuid
from typing import Any

# Agents are considered online if a heartbeat/sync was received within this window
AGENT_ONLINE_TTL_SECONDS = 45.0

_registry_lock = threading.Lock()
_agents: dict[str, dict[str, Any]] = {}
_pending_scan_commands: dict[str, list[dict[str, Any]]] = {}
_scan_waiters: dict[str, dict[str, Any]] = {}
_pending_patch_scan_commands: dict[str, list[dict[str, Any]]] = {}
_patch_scan_waiters: dict[str, dict[str, Any]] = {}
_pending_troubleshoot_commands: dict[str, list[dict[str, Any]]] = {}
_troubleshoot_waiters: dict[str, dict[str, Any]] = {}


def _is_private_ipv4_cidr(cidr: str | None) -> bool:
    if not cidr or "/" not in str(cidr):
        return False
    try:
        net = ipaddress.ip_network(str(cidr).strip(), strict=False)
        if net.version != 4 or net.prefixlen < 8:
            return False
        rfc1918 = (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
        )
        return any(net.subnet_of(block) for block in rfc1918)
    except Exception:
        return False


def _sanitize_interfaces(interfaces: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Keep only valid private RFC 1918 LAN/WLAN interface descriptors."""
    if not interfaces or not isinstance(interfaces, list):
        return []
    clean: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in interfaces:
        if not isinstance(item, dict):
            continue
        net = (item.get("network") or "").strip()
        if not _is_private_ipv4_cidr(net):
            continue
        iface_name = (item.get("interface") or "wlan0").strip()
        key = (iface_name, net)
        if key in seen:
            continue
        seen.add(key)
        clean.append({
            "interface": iface_name,
            "ip": item.get("ip"),
            "cidr": item.get("cidr") or net,
            "network": net,
            "is_virtual": bool(item.get("is_virtual", False)),
            "is_wireless": bool(item.get("is_wireless", False)),
            "medium": item.get("medium") or ("wireless" if item.get("is_wireless") else "wired"),
            "ssid": item.get("ssid"),
            "label": item.get("label") or f"{'Wi-Fi WLAN' if item.get('is_wireless') else 'Wired LAN'} ({iface_name})",
            "gateway": item.get("gateway"),
            "is_default": bool(item.get("is_default", False)),
            "from_agent": True,
        })
    return clean


def register_agent_heartbeat(
    *,
    agent_id: str,
    owner_id: int | None = None,
    hostname: str | None = None,
    os_name: str | None = None,
    network: str | None = None,
    network_name: str | None = None,
    interface: str | None = None,
    interfaces: list[dict[str, Any]] | None = None,
    default_gateway: str | None = None,
    active_ssid: str | None = None,
    client_public_ip: str | None = None,
    l2_enforcer_ready: bool | None = None,
    l2_enforcer_method: str | None = None,
    l2_enforcer_error: str | None = None,
    l2_active_targets: int | None = None,
    l2_active_ips: list[str] | None = None,
    is_elevated: bool | None = None,
) -> dict[str, Any]:
    """Register or refresh an active local/remote NETOPS agent session."""
    clean_agent_id = (agent_id or "").strip() or f"agent-{owner_id or 'default'}-{hostname or 'host'}"
    clean_interfaces = _sanitize_interfaces(interfaces)

    clean_network = (network or "").strip()
    if not _is_private_ipv4_cidr(clean_network):
        clean_network = ""

    if not clean_interfaces and clean_network:
        iface_name = (interface or "wlan0").strip()
        is_wifi = iface_name.lower().startswith(("wl", "wifi"))
        clean_interfaces = [
            {
                "interface": iface_name,
                "ip": None,
                "cidr": clean_network,
                "network": clean_network,
                "is_virtual": False,
                "is_wireless": is_wifi,
                "medium": "wireless" if is_wifi else "wired",
                "ssid": active_ssid,
                "label": f"{'Wi-Fi WLAN' if is_wifi else 'Wired LAN'} ({iface_name}{f' • {active_ssid}' if active_ssid else ''})",
                "gateway": default_gateway,
                "is_default": True,
                "from_agent": True,
            }
        ]

    default_net = clean_network
    default_iface = interface
    ssid_resolved = active_ssid
    gw_resolved = default_gateway

    if clean_interfaces:
        primary = next((i for i in clean_interfaces if i.get("is_default") and not i.get("is_virtual")), None)
        if not primary:
            primary = next((i for i in clean_interfaces if not i.get("is_virtual")), clean_interfaces[0])
        if not default_net:
            default_net = primary.get("network")
        if not default_iface or default_iface == "all":
            default_iface = primary.get("interface")
        if not ssid_resolved:
            ssid_resolved = primary.get("ssid")
        if not gw_resolved:
            gw_resolved = primary.get("gateway")

    now = time.time()
    with _registry_lock:
        existing = _agents.get(clean_agent_id, {})
        resolved_l2_ready = (
            bool(l2_enforcer_ready)
            if l2_enforcer_ready is not None
            else existing.get("l2_enforcer_ready")
        )
        resolved_l2_error = (
            l2_enforcer_error
            if (l2_enforcer_error is not None or l2_enforcer_ready is not None)
            else existing.get("l2_enforcer_error")
        )
        record = {
            "agent_id": clean_agent_id,
            "owner_id": owner_id if owner_id is not None else existing.get("owner_id"),
            "hostname": hostname or existing.get("hostname") or "Remote Machine",
            "os_name": os_name or existing.get("os_name") or "Unknown",
            "network_name": (network_name or "").strip() or existing.get("network_name") or "Remote Network",
            "default_network": default_net or existing.get("default_network"),
            "default_interface": default_iface or existing.get("default_interface") or "wlan0",
            "default_gateway": gw_resolved or existing.get("default_gateway"),
            "active_ssid": ssid_resolved or existing.get("active_ssid"),
            "interfaces": clean_interfaces or existing.get("interfaces", []),
            "client_public_ip": (client_public_ip or "").strip() or existing.get("client_public_ip"),
            "l2_enforcer_ready": resolved_l2_ready,
            "l2_enforcer_method": l2_enforcer_method or existing.get("l2_enforcer_method"),
            "l2_enforcer_error": resolved_l2_error,
            "l2_active_targets": (
                int(l2_active_targets)
                if l2_active_targets is not None
                else int(existing.get("l2_active_targets") or 0)
            ),
            "l2_active_ips": (
                list(l2_active_ips)
                if l2_active_ips is not None
                else list(existing.get("l2_active_ips") or [])
            ),
            "is_elevated": (
                bool(is_elevated)
                if is_elevated is not None
                else existing.get("is_elevated")
            ),
            "last_seen": now,
            "connected_at": existing.get("connected_at", now),
        }
        _agents[clean_agent_id] = record
        return dict(record)


def _prune_stale_unlocked(now: float) -> None:
    stale_ids = [
        aid for aid, rec in _agents.items()
        if (now - float(rec.get("last_seen", 0))) > (AGENT_ONLINE_TTL_SECONDS * 4)
    ]
    for aid in stale_ids:
        _agents.pop(aid, None)
        _pending_scan_commands.pop(aid, None)
        _pending_patch_scan_commands.pop(aid, None)
        _pending_troubleshoot_commands.pop(aid, None)

    stale_scans = [
        sid for sid, w in _scan_waiters.items()
        if (now - float(w.get("created_at", 0))) > 120.0
    ]
    for sid in stale_scans:
        _scan_waiters.pop(sid, None)

    for waiter_map in (_patch_scan_waiters, _troubleshoot_waiters):
        stale_keys = [
            rid for rid, w in waiter_map.items()
            if (now - float(w.get("created_at", 0))) > 120.0
        ]
        for rid in stale_keys:
            waiter_map.pop(rid, None)


def get_online_agents(
    *,
    owner_id: int | None = None,
    client_public_ip: str | None = None,
    target_network: str | None = None,
    include_all_owners: bool = False,
) -> list[dict[str, Any]]:
    """Return online agents ordered by relevance (exact subnet > same public IP > same owner > freshest)."""
    now = time.time()
    clean_pub = (client_public_ip or "").strip()
    clean_net = (target_network or "").strip()

    with _registry_lock:
        _prune_stale_unlocked(now)
        online: list[dict[str, Any]] = []
        for rec in _agents.values():
            age = now - float(rec.get("last_seen", 0))
            if age > AGENT_ONLINE_TTL_SECONDS:
                continue
            if not include_all_owners and owner_id is not None and rec.get("owner_id") is not None:
                if rec.get("owner_id") != owner_id and (not clean_pub or rec.get("client_public_ip") != clean_pub):
                    continue
            copy_rec = dict(rec)
            copy_rec["seconds_ago"] = round(age, 1)
            online.append(copy_rec)

    def _score(agent: dict[str, Any]) -> tuple[int, int, int, float]:
        agent_nets = {i.get("network") for i in agent.get("interfaces", []) if i.get("network")}
        if agent.get("default_network"):
            agent_nets.add(agent["default_network"])
        net_match = 0 if (clean_net and clean_net in agent_nets) else 1
        pub_match = 0 if (clean_pub and agent.get("client_public_ip") == clean_pub) else 1
        owner_match = 0 if (owner_id is not None and agent.get("owner_id") == owner_id) else 1
        # Most recently seen first (negative last_seen)
        return (net_match, pub_match, owner_match, -float(agent.get("last_seen", 0)))

    online.sort(key=_score)
    return online


def get_best_online_agent(
    *,
    owner_id: int | None = None,
    client_public_ip: str | None = None,
    target_network: str | None = None,
    include_all_owners: bool = False,
) -> dict[str, Any] | None:
    agents = get_online_agents(
        owner_id=owner_id,
        client_public_ip=client_public_ip,
        target_network=target_network,
        include_all_owners=include_all_owners,
    )
    return agents[0] if agents else None


def queue_scan_command(
    *,
    agent_id: str,
    network: str | None = None,
    interface: str | None = None,
    network_name: str | None = None,
    requested_by: int | None = None,
) -> dict[str, Any]:
    """Queue an on-demand LAN/WLAN scan command for a connected agent."""
    scan_request_id = str(uuid.uuid4())
    cmd = {
        "scan_request_id": scan_request_id,
        "network": network,
        "interface": interface or "all",
        "network_name": network_name,
        "requested_by": requested_by,
        "created_at": time.time(),
    }
    waiter = {
        "event": threading.Event(),
        "created_at": cmd["created_at"],
        "agent_id": agent_id,
        "result": None,
    }
    with _registry_lock:
        _pending_scan_commands.setdefault(agent_id, []).append(cmd)
        # Keep only the 3 most recent commands per agent to prevent stale pileups
        if len(_pending_scan_commands[agent_id]) > 3:
            _pending_scan_commands[agent_id] = _pending_scan_commands[agent_id][-3:]
        _scan_waiters[scan_request_id] = waiter
    return cmd


def pop_pending_scan_commands(agent_id: str) -> list[dict[str, Any]]:
    """Atomically retrieve and clear pending scan commands for an agent."""
    if not agent_id:
        return []
    now = time.time()
    with _registry_lock:
        cmds = _pending_scan_commands.pop(agent_id, [])
        # Drop commands older than 60s
        return [c for c in cmds if (now - float(c.get("created_at", 0))) <= 60.0]


def complete_scan_command(
    *,
    scan_request_id: str | None,
    network: str | None = None,
    network_name: str | None = None,
    interface: str | None = None,
    devices_discovered: int = 0,
    saved_device_ids: list[int] | None = None,
) -> None:
    """Signal completion of an on-demand remote agent scan."""
    if not scan_request_id:
        return
    with _registry_lock:
        waiter = _scan_waiters.get(scan_request_id)
        if waiter:
            waiter["result"] = {
                "scan_request_id": scan_request_id,
                "network": network,
                "network_name": network_name,
                "interface": interface,
                "devices_discovered": devices_discovered,
                "saved_device_ids": saved_device_ids or [],
                "completed_at": time.time(),
            }
            waiter["event"].set()


def wait_for_scan_completion(scan_request_id: str, timeout: float = 22.0) -> dict[str, Any] | None:
    """Block until the remote agent completes the scan request or timeout expires."""
    with _registry_lock:
        waiter = _scan_waiters.get(scan_request_id)
    if not waiter:
        return None
    completed = waiter["event"].wait(timeout=timeout)
    with _registry_lock:
        final_waiter = _scan_waiters.pop(scan_request_id, None)
    if completed and final_waiter and final_waiter.get("result"):
        return final_waiter["result"]
    return None


def queue_patch_scan_command(
    *,
    agent_id: str,
    network: str | None = None,
    network_name: str | None = None,
    requested_by: int | None = None,
) -> dict[str, Any]:
    """Queue an on-demand remote LAN patch assessment command for a connected agent."""
    request_id = str(uuid.uuid4())
    cmd = {
        "request_id": request_id,
        "network": network,
        "network_name": network_name,
        "requested_by": requested_by,
        "created_at": time.time(),
    }
    waiter = {
        "event": threading.Event(),
        "created_at": cmd["created_at"],
        "agent_id": agent_id,
        "result": None,
    }
    with _registry_lock:
        _pending_patch_scan_commands.setdefault(agent_id, []).append(cmd)
        if len(_pending_patch_scan_commands[agent_id]) > 3:
            _pending_patch_scan_commands[agent_id] = _pending_patch_scan_commands[agent_id][-3:]
        _patch_scan_waiters[request_id] = waiter
    return cmd


def pop_pending_patch_scan_commands(agent_id: str) -> list[dict[str, Any]]:
    """Atomically retrieve and clear pending patch scan commands for an agent."""
    if not agent_id:
        return []
    now = time.time()
    with _registry_lock:
        cmds = _pending_patch_scan_commands.pop(agent_id, [])
        return [c for c in cmds if (now - float(c.get("created_at", 0))) <= 90.0]


def complete_patch_scan_command(request_id: str | None, result: dict[str, Any]) -> None:
    """Signal completion of an on-demand remote LAN patch scan."""
    if not request_id:
        return
    with _registry_lock:
        waiter = _patch_scan_waiters.get(request_id)
        if waiter:
            waiter["result"] = result
            waiter["event"].set()


def wait_for_patch_scan_completion(request_id: str, timeout: float = 35.0) -> dict[str, Any] | None:
    """Block until the remote agent completes the patch scan or timeout expires."""
    with _registry_lock:
        waiter = _patch_scan_waiters.get(request_id)
    if not waiter:
        return None
    completed = waiter["event"].wait(timeout=timeout)
    with _registry_lock:
        final_waiter = _patch_scan_waiters.pop(request_id, None)
    if completed and final_waiter and final_waiter.get("result"):
        return final_waiter["result"]
    return None


def queue_troubleshoot_command(
    *,
    agent_id: str,
    device_id: int,
    ip_address: str | None = None,
    mac_address: str | None = None,
    hostname: str | None = None,
    network_interface: str | None = None,
    requested_by: int | None = None,
) -> dict[str, Any]:
    """Queue an on-demand remote device diagnostic probe for a connected agent."""
    request_id = str(uuid.uuid4())
    cmd = {
        "request_id": request_id,
        "device_id": device_id,
        "ip_address": ip_address,
        "mac_address": mac_address,
        "hostname": hostname,
        "network_interface": network_interface,
        "requested_by": requested_by,
        "created_at": time.time(),
    }
    waiter = {
        "event": threading.Event(),
        "created_at": cmd["created_at"],
        "agent_id": agent_id,
        "result": None,
    }
    with _registry_lock:
        _pending_troubleshoot_commands.setdefault(agent_id, []).append(cmd)
        if len(_pending_troubleshoot_commands[agent_id]) > 5:
            _pending_troubleshoot_commands[agent_id] = _pending_troubleshoot_commands[agent_id][-5:]
        _troubleshoot_waiters[request_id] = waiter
    return cmd


def pop_pending_troubleshoot_commands(agent_id: str) -> list[dict[str, Any]]:
    """Atomically retrieve and clear pending device troubleshoot commands for an agent."""
    if not agent_id:
        return []
    now = time.time()
    with _registry_lock:
        cmds = _pending_troubleshoot_commands.pop(agent_id, [])
        return [c for c in cmds if (now - float(c.get("created_at", 0))) <= 60.0]


def complete_troubleshoot_command(request_id: str | None, result: dict[str, Any]) -> None:
    """Signal completion of an on-demand remote device troubleshoot probe."""
    if not request_id:
        return
    with _registry_lock:
        waiter = _troubleshoot_waiters.get(request_id)
        if waiter:
            waiter["result"] = result
            waiter["event"].set()


def wait_for_troubleshoot_completion(request_id: str, timeout: float = 25.0) -> dict[str, Any] | None:
    """Block until the remote agent completes the troubleshoot probe or timeout expires."""
    with _registry_lock:
        waiter = _troubleshoot_waiters.get(request_id)
    if not waiter:
        return None
    completed = waiter["event"].wait(timeout=timeout)
    with _registry_lock:
        final_waiter = _troubleshoot_waiters.pop(request_id, None)
    if completed and final_waiter and final_waiter.get("result"):
        return final_waiter["result"]
    return None


def clear_agent_registry() -> None:
    """Reset in-memory registry (used by tests)."""
    with _registry_lock:
        _agents.clear()
        _pending_scan_commands.clear()
        _scan_waiters.clear()
        _pending_patch_scan_commands.clear()
        _patch_scan_waiters.clear()
        _pending_troubleshoot_commands.clear()
        _troubleshoot_waiters.clear()
