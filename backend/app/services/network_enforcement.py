from datetime import datetime
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models.device import Device
from ..models.event import Event
from ..models.access_schedule import AccessSchedule
from .access_policy import get_access_decision, normalize_device_type
from .access_schedule import is_access_allowed
from .agent_registry import is_connected_netops_host
from .device_classifier import classify_device
from .event_service import create_event
from .firewall.manager import get_active_firewall_driver
from .l2_quarantine import quarantine_device_l2, restore_device_l2, _is_cloud_host
from .sophos_enforcement import (
    is_sophos_configured,
    sophos_block_device,
    sophos_allow_device,
)
from .router.manager import get_active_router_driver
from .switch_enforcement import switch_quarantine_device, switch_restore_device
from .vlan_policy import get_vlan_for_device_type, is_type_and_vlan_matching


def enforce_device_access(
    device: Device,
    db: Session,
    current_datetime: datetime | None = None,
    force: bool = False,
    active_driver=None,
    router_driver=None,
) -> dict:
    """
    Calculate and record the current network enforcement state.

    NETOPS is currently operating in simulation mode.

    Approval determines whether the device is eligible
    for network access.

    enforcement_status records the current simulated
    network state.

    Therefore:

        approved + recognized device
            -> allowed

        pending/rejected/unknown device
            -> quarantined
    """

    old_enforcement_status = (
        device.enforcement_status
    )
    old_approval_status = (
        device.approval_status
    )

    # ---------------------------------------------------------
    # Determine access from approval, authorization,
    # device classification, and access schedule.
    # ---------------------------------------------------------

    has_active_schedule = False
    schedule_allows_access = False
    recognized_type = None

    # The machine actively running NETOPS (connected remote/local agent) must NEVER be denied internet access
    if is_connected_netops_host(
        ip_address=getattr(device, "ip_address", None),
        mac_address=getattr(device, "mac_address", None),
        owner_id=getattr(device, "owner_id", None),
    ):
        device.approval_status = "approved"
        device.internet_access_authorized = True
        if not device.device_type or device.device_type == "unknown":
            device.device_type = "computer"
        target_vlan = get_vlan_for_device_type(device.device_type)
        if not target_vlan or target_vlan == 90:
            device.device_type = "computer"
            target_vlan = 20
        device.vlan_id = target_vlan
        device.status = "online"
        decision = "allowed"

    elif old_enforcement_status == "isolated":
        # Explicitly isolated devices remain isolated in VLAN 90 with no internet access
        device.internet_access_authorized = False
        device.vlan_id = 90
        decision = "isolated"

    else:
        # Check if device has an active access schedule
        try:
            schedule_records = db.query(AccessSchedule).filter(
                AccessSchedule.device_id == device.id,
                AccessSchedule.enabled.is_(True),
            ).all()
            if isinstance(schedule_records, (list, tuple)):
                has_active_schedule = len(schedule_records) > 0
        except Exception:
            has_active_schedule = False

        if has_active_schedule:
            schedule_allows_access = is_access_allowed(
                db,
                device.id,
                current_datetime=current_datetime,
            )
            if schedule_allows_access:
                recognized_type = normalize_device_type(device.device_type)
                if not recognized_type:
                    classified = classify_device(
                        hostname=getattr(device, "hostname", None),
                        vendor=getattr(device, "vendor", None),
                        mac_address=getattr(device, "mac_address", None),
                    )
                    recognized_type = normalize_device_type(classified)
                    if recognized_type:
                        device.device_type = recognized_type

                if device.approval_status == "rejected" or (device.approval_status != "approved" and not recognized_type):
                    decision = "quarantine"
                    device.internet_access_authorized = False
                    device.vlan_id = 90
                else:
                    if device.approval_status != "approved":
                        device.approval_status = "approved"
                    device.internet_access_authorized = True
                    target_vlan = get_vlan_for_device_type(recognized_type) if recognized_type else 20
                    if getattr(device, "vlan_id", None) == 90 or not getattr(device, "vlan_id", None):
                        device.vlan_id = target_vlan
                    device.status = "online"
                    decision = "allowed"
            else:
                # Active schedule currently outside allowed hours -> quarantine on VLAN 90
                decision = "quarantine"
                device.internet_access_authorized = False
                device.vlan_id = 90

        elif device.approval_status in {"pending", "rejected"}:
            decision = "quarantine"

        elif getattr(device, "vlan_id", None) == 90:
            # Devices in Quarantine VLAN 90 are unconditionally quarantined from Internet
            device.internet_access_authorized = False
            decision = "quarantine"

        elif not device.internet_access_authorized:
            # Honor unauthorized internet access: keep decision as quarantine without overwriting assigned operational VLAN
            if not getattr(device, "vlan_id", None):
                device.vlan_id = 90
            decision = "quarantine"

        else:
            decision = get_access_decision(
                device.device_type,
                device.approval_status,
            )

        # Invariant: For a device to be connected it must be same in TYPE and VLAN section
        if decision == "allowed" and getattr(device, "vlan_id", None) is not None and not is_type_and_vlan_matching(device.device_type, device.vlan_id):
            decision = "quarantine"
            device.internet_access_authorized = False

    # ---------------------------------------------------------
    # Determine enforcement action and apply live firewall rules.
    # ---------------------------------------------------------

    is_cloud = _is_cloud_host()
    if active_driver is None:
        active_driver = get_active_firewall_driver(db)
    if router_driver is None and not is_cloud:
        router_driver = get_active_router_driver(db)
    firewall_result = None
    switch_result = None
    router_result = None

    if decision == "allowed":
        action = "allow"
        enforcement_status = "allowed"

        message = (
            f"Internet access allowed for device "
            f"{device.ip_address} "
            f"({device.mac_address}) "
            f"on VLAN {device.vlan_id}"
        )

        status_changed = (old_enforcement_status != enforcement_status)
        if not _is_cloud_host() and (force or status_changed) and device.ip_address:
            try:
                dev_iface = getattr(device, "network_interface", None)
                restore_device_l2(
                    device.ip_address,
                    device.mac_address,
                    burst=5,
                    interface="all",
                )
            except Exception:
                pass
            if active_driver.vendor != "sophos" and active_driver.is_configured():
                try:
                    firewall_result = active_driver.allow_device(device.ip_address, device.mac_address)
                    if firewall_result.get("status") == "allowed":
                        message += f" [{active_driver.vendor_title}: Unblocked]"
                except Exception as exc:
                    message += f" [{active_driver.vendor_title} Warning: {exc}]"
            elif is_sophos_configured():
                try:
                    firewall_result = sophos_allow_device(device.ip_address)
                    if firewall_result.get("status") == "allowed":
                        message += " [Sophos Firewall: Unblocked]"
                except Exception as exc:
                    message += f" [Sophos Warning: {exc}]"

        # Switch-level enforcement (Layer 2 / Layer 3 VLAN restoration)
        try:
            switch_result = switch_restore_device(device, db, target_vlan=device.vlan_id)
            if switch_result.get("status") == "allowed":
                message += f" [Switch: Port {switch_result.get('switch_port')} -> VLAN {switch_result.get('vlan_id')}]"
        except Exception:
            pass

        # Router-level enforcement (Tenda, TP-Link, MikroTik, Universal Router Engine)
        if not is_cloud and router_driver is not None and (force or status_changed) and device.ip_address and device.mac_address:
            try:
                router_result = router_driver.allow_device(device.ip_address, device.mac_address)
                if router_result.get("status") == "allowed":
                    message += f" [{router_driver.get_vendor_title()}: Unblocked]"
            except Exception:
                pass

    else:
        if decision == "isolated":
            action = "isolate"
            enforcement_status = "isolated"
        else:
            action = "quarantine"
            enforcement_status = "quarantined"

        message = (
            f"Internet access blocked for device "
            f"{device.ip_address} "
            f"({device.mac_address}) "
            f"on VLAN {device.vlan_id}"
        )

        status_changed = (old_enforcement_status != enforcement_status)
        if not _is_cloud_host() and (force or status_changed) and device.ip_address:
            try:
                dev_iface = getattr(device, "network_interface", None)
                quarantine_device_l2(
                    device.ip_address,
                    device.mac_address,
                    burst=3,
                    interface=dev_iface if isinstance(dev_iface, str) else None,
                )
            except Exception:
                pass
            if active_driver.vendor != "sophos" and active_driver.is_configured():
                try:
                    firewall_result = active_driver.block_device(device.ip_address, device.hostname, device.mac_address)
                    if firewall_result.get("status") == "blocked":
                        message += f" [{active_driver.vendor_title}: Blocked & Disconnected]"
                    elif firewall_result.get("status") == "protected":
                        message += f" [{active_driver.vendor_title}: Protected Host]"
                except Exception as exc:
                    message += f" [{active_driver.vendor_title} Warning: {exc}]"
            elif is_sophos_configured():
                try:
                    firewall_result = sophos_block_device(device.ip_address, device.hostname)
                    if firewall_result.get("status") == "blocked":
                        message += " [Sophos Firewall: Blocked & Disconnected]"
                    elif firewall_result.get("status") == "protected":
                        message += " [Sophos: Protected Host]"
                except Exception as exc:
                    message += f" [Sophos Warning: {exc}]"

        # Switch-level enforcement (Layer 2 / Layer 3 VLAN 90 quarantine or port shutdown)
        try:
            sw_method = "shutdown" if decision == "isolated" else "vlan"
            switch_result = switch_quarantine_device(device, db, method=sw_method)
            if switch_result.get("status") == "quarantined":
                if sw_method == "shutdown":
                    message += f" [Switch: Port {switch_result.get('switch_port')} Disabled]"
                else:
                    message += f" [Switch: Port {switch_result.get('switch_port')} -> Quarantine VLAN 90]"
        except Exception:
            pass

        # Router-level enforcement (Tenda, TP-Link, MikroTik, Universal Router Engine)
        if not is_cloud and router_driver is not None and (force or status_changed) and device.ip_address and device.mac_address:
            try:
                router_result = router_driver.block_device(device.ip_address, device.mac_address, device.hostname or "")
                if router_result.get("status") == "blocked":
                    message += f" [{router_driver.get_vendor_title()}: Blocked]"
            except Exception:
                pass

    # ---------------------------------------------------------
    # Store current enforcement state.
    # Physical connection status (online/offline) is preserved.
    # ---------------------------------------------------------

    device.enforcement_status = enforcement_status
    if force:
        if (
            enforcement_status in ("quarantined", "isolated")
            or not getattr(device, "internet_access_authorized", False)
            or device.approval_status in ("pending", "rejected")
            or getattr(device, "vlan_id", None) == 90
            or not is_type_and_vlan_matching(device.device_type, getattr(device, "vlan_id", None))
        ):
            device.status = "offline"
        else:
            device.status = "online"
    else:
        # Preserve physical reachability status determined by endpoint health monitor & discovery
        if not device.status:
            device.status = "online"

    # ---------------------------------------------------------
    # Audit event.
    # ---------------------------------------------------------

    latest_event = db.scalar(
        select(Event)
        .where(
            Event.device_id == device.id,
            Event.event_type == "access_enforcement",
        )
        .order_by(Event.id.desc())
        .limit(1)
    )

    if (
        latest_event is None
        or latest_event.message != message
    ):
        create_event(
            db,
            "access_enforcement",
            message,
            device.id,
        )

    # If a recognized device automatically returned online from quarantine per active schedule,
    # record an audit event for scheduled auto-restoration
    if (
        has_active_schedule
        and schedule_allows_access
        and decision == "allowed"
        and (
            old_enforcement_status in ("quarantined", None)
            or old_approval_status in ("pending", "rejected")
        )
    ):
        latest_auto_sched_event = db.scalar(
            select(Event)
            .where(
                Event.device_id == device.id,
                Event.event_type == "scheduled_access_allowed",
            )
            .order_by(Event.id.desc())
            .limit(1)
        )
        auto_sched_message = (
            f"Scheduled access active: Recognized machine "
            f"{device.hostname or device.ip_address} ({device.mac_address}) "
            f"automatically returned online from quarantine on VLAN {device.vlan_id} "
            f"without requiring administrator approval."
        )
        if latest_auto_sched_event is None or latest_auto_sched_event.message != auto_sched_message:
            create_event(
                db,
                "scheduled_access_allowed",
                auto_sched_message,
                device.id,
                actor="System (Schedule)",
            )

    # If a device automatically transitioned to quarantine per active schedule,
    # record an audit event for scheduled auto-quarantine
    if (
        has_active_schedule
        and not schedule_allows_access
        and old_enforcement_status == "allowed"
    ):
        latest_auto_quar_event = db.scalar(
            select(Event)
            .where(
                Event.device_id == device.id,
                Event.event_type == "scheduled_access_quarantined",
            )
            .order_by(Event.id.desc())
            .limit(1)
        )
        auto_quar_message = (
            f"Scheduled access expired: Machine "
            f"{device.hostname or device.ip_address} ({device.mac_address}) "
            f"automatically moved to quarantine on VLAN 90 per active schedule."
        )
        if latest_auto_quar_event is None or latest_auto_quar_event.message != auto_quar_message:
            create_event(
                db,
                "scheduled_access_quarantined",
                auto_quar_message,
                device.id,
                actor="System (Schedule)",
            )

    # ---------------------------------------------------------
    # Return result.
    # ---------------------------------------------------------

    is_live = (active_driver.is_configured() and active_driver.vendor != "simulation")
    is_live_sophos = is_sophos_configured() and (active_driver.vendor == "sophos" or not is_live)
    mode = "live_sophos" if is_live_sophos else (f"live_{active_driver.vendor}" if is_live else "simulation")

    return {
        "device_id": device.id,
        "ip_address": device.ip_address,
        "mac_address": device.mac_address,
        "device_type": device.device_type,
        "approval_status": device.approval_status,
        "vlan_id": device.vlan_id,
        "decision": decision,
        "action": action,
        "enforcement_status": (
            device.enforcement_status
        ),
        "previous_enforcement_status": (
            old_enforcement_status
        ),
        "mode": mode,
        "firewall_vendor": "sophos" if is_live_sophos else active_driver.vendor,
        "firewall_result": firewall_result,
        "sophos_result": firewall_result,
        "switch_result": switch_result,
        "router_result": router_result,
    }
