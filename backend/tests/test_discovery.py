from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database import Base
from backend.app.services.discovery import discover_devices

TEST_DB_URL = "sqlite:///:memory:"
engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


@pytest.fixture
def db_session():
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)



@pytest.mark.parametrize(
    "network",
    [
        "not-a-network",
        "192.168.1.5",
        "192.168.1.0/33",
        "",
    ],
)
def test_discovery_rejects_invalid_network_without_scanning(network):
    with patch(
        "backend.app.services.discovery.subprocess.run"
    ) as mock_run:
        with pytest.raises(ValueError):
            discover_devices(network)

    mock_run.assert_not_called()

def test_discovery_rejects_empty_network_without_scanning():
    from unittest.mock import patch

    with patch(
        "backend.app.services.discovery.subprocess.run"
    ) as mock_run:
        with pytest.raises(ValueError):
            discover_devices("")

    mock_run.assert_not_called()

def test_discovery_nmap_timeout():
    from unittest.mock import patch
    import subprocess

    with (
        patch(
            "backend.app.services.discovery.get_local_ip",
            return_value="192.168.1.10",
        ),
        patch(
            "backend.app.services.discovery.get_local_mac",
            return_value="AA:BB:CC:DD:EE:FF",
        ),
        patch(
            "backend.app.services.discovery.subprocess.run",
            side_effect=subprocess.TimeoutExpired(
                cmd="nmap",
                timeout=60,
            ),
        ) as mock_run,
    ):
        with pytest.raises(subprocess.TimeoutExpired):
            discover_devices("192.168.1.0/24")

    mock_run.assert_called_once()


def test_save_discovered_devices_ip_migration(db_session):
    from backend.app.models.device import Device
    from backend.app.models.event import Event
    from backend.app.services.discovery import save_discovered_devices

    # Device already exists with old IP (unapproved / pending review)
    existing = Device(
        mac_address="F0:1F:AF:4C:6A:E9",
        ip_address="192.168.0.11",
        hostname="DELL-PC",
        vendor="Dell",
        device_type="computer",
        approval_status="pending",
        status="offline",
        internet_access_authorized=False,
        enforcement_status="quarantined",
        vlan_id=90,
    )
    db_session.add(existing)

    # Another stale device with 192.168.0.12
    stale = Device(
        mac_address="AA:BB:CC:11:22:33",
        ip_address="192.168.0.12",
        hostname="OLD-DEVICE",
        status="offline",
    )
    db_session.add(stale)
    db_session.commit()

    discovered = [
        {
            "mac_address": "F0:1F:AF:4C:6A:E9",
            "ip_address": "192.168.0.12",
            "hostname": "DELL-PC",
            "vendor": "Dell",
            "device_type": "computer",
        }
    ]

    with (
        patch("backend.app.services.discovery.is_sophos_configured", return_value=True),
        patch("backend.app.services.discovery.sophos_allow_device") as mock_sophos_allow,
        patch("backend.app.services.discovery.enforce_device_access") as mock_enforce,
    ):
        saved = save_discovered_devices(discovered, db_session)

        # Existing device IP should be updated to 192.168.0.12
        assert len(saved) == 1
        assert saved[0].ip_address == "192.168.0.12"
        assert saved[0].id == existing.id

        # Stale device's conflicting IP should be cleared
        db_session.refresh(stale)
        assert stale.ip_address is None

        # Old IP 192.168.0.11 should be unblocked on Sophos
        mock_sophos_allow.assert_called_once_with("192.168.0.11")

        # enforce_device_access should be called with force=True
        mock_enforce.assert_called_once_with(existing, db_session, force=True)

        # ip_address_changed and new_device events should be logged
        evt = db_session.query(Event).filter(
            Event.device_id == existing.id,
            Event.event_type == "ip_address_changed",
        ).first()
        assert evt is not None
        assert "192.168.0.11 to 192.168.0.12" in evt.message

        # Device is DHCP by default, so it is treated as a new machine (quarantined, pending approval)
        assert saved[0].approval_status == "pending"
        assert saved[0].internet_access_authorized is False
        assert saved[0].vlan_id == 90
        assert saved[0].enforcement_status == "quarantined"

        new_dev_evt = db_session.query(Event).filter(
            Event.device_id == existing.id,
            Event.event_type == "new_device",
        ).first()
        assert new_dev_evt is not None
        assert "Treated as new machine" in new_dev_evt.message


def test_save_discovered_devices_static_ip_mismatch_creates_conflict_event(db_session):
    from backend.app.models.device import Device
    from backend.app.models.event import Event
    from backend.app.services.discovery import save_discovered_devices

    # Device configured with a static IP
    static_dev = Device(
        mac_address="F0:1F:AF:4C:6A:E9",
        ip_address="192.168.0.11",
        hostname="STATIC-SERVER",
        vendor="Dell",
        device_type="computer",
        approval_status="approved",
        status="online",
        ip_assignment="static",
        internet_access_authorized=True,
    )
    db_session.add(static_dev)
    db_session.commit()

    discovered = [
        {
            "mac_address": "F0:1F:AF:4C:6A:E9",
            "ip_address": "192.168.0.12",
            "hostname": "STATIC-SERVER",
            "vendor": "Dell",
            "device_type": "computer",
        }
    ]

    with (
        patch("backend.app.services.discovery.is_sophos_configured", return_value=False),
        patch("backend.app.services.discovery.enforce_device_access"),
    ):
        saved = save_discovered_devices(discovered, db_session)

        assert len(saved) == 1
        assert saved[0].ip_address == "192.168.0.12"

        # Static device should NOT be reset to pending approval, but emit ip_address_conflict
        conflict_evt = db_session.query(Event).filter(
            Event.device_id == static_dev.id,
            Event.event_type == "ip_address_conflict",
        ).first()
        assert conflict_evt is not None
        assert "Static IP mismatch" in conflict_evt.message


def test_save_discovered_devices_marks_disconnected_device_offline(db_session):
    from backend.app.models.device import Device
    from backend.app.models.event import Event
    from backend.app.services.discovery import save_discovered_devices

    # Device exists and is currently marked online
    device_online = Device(
        mac_address="7C:5A:1C:A4:0B:10",
        ip_address="192.168.0.50",
        hostname="WORKSTATION-DISCONNECTED",
        vendor="Intel",
        device_type="computer",
        approval_status="approved",
        status="online",
    )
    db_session.add(device_online)
    db_session.commit()

    # Scan discovers NOTHING (e.g. workstation unplugged)
    saved = save_discovered_devices([], db_session)

    db_session.refresh(device_online)
    assert device_online.status == "offline"

    evt = db_session.query(Event).filter(
        Event.device_id == device_online.id,
        Event.event_type == "device_offline",
    ).first()
    assert evt is not None
    assert "went offline / disconnected from the LAN" in evt.message




def test_save_discovered_devices_marks_offline_when_scanned_on_wlan0_for_eth0_device_in_subnet(db_session):
    from backend.app.models.device import Device
    from backend.app.models.event import Event
    from backend.app.services.discovery import save_discovered_devices

    device_eth0 = Device(
        mac_address="7C:5A:1C:A4:0B:10",
        ip_address="192.168.0.10",
        hostname="LAN-DEVICE-344",
        network_interface="eth0",
        vendor="Intel",
        device_type="computer",
        approval_status="approved",
        status="online",
    )
    db_session.add(device_eth0)
    db_session.commit()

    # Scan on wlan0 for subnet 192.168.0.0/24 discovers empty list
    saved = save_discovered_devices(
        [],
        db_session,
        scanned_interface="wlan0",
        scanned_network="192.168.0.0/24",
    )

    db_session.refresh(device_eth0)
    assert device_eth0.status == "offline"

    evt = db_session.query(Event).filter(
        Event.device_id == device_eth0.id,
        Event.event_type == "device_offline",
    ).first()
    assert evt is not None
    assert "went offline / disconnected from the LAN" in evt.message


def test_agent_sync_marks_disconnected_device_offline(db_session):
    from backend.app.models.device import Device
    from backend.app.models.event import Event
    from backend.app.api.discovery import sync_agent_devices, AgentSyncRequest, AgentDeviceItem

    target_dev = Device(
        mac_address="86:39:DD:44:DC:E8",
        ip_address="192.168.0.114",
        hostname="Phone-192-168-0-114",
        vendor="Samsung",
        device_type="phone",
        network_name="Home Network",
        owner_id=1,
        approval_status="approved",
        status="online",
    )
    other_dev = Device(
        mac_address="50:0F:F5:98:F0:10",
        ip_address="192.168.0.1",
        hostname="Router",
        vendor="TP-Link",
        device_type="router",
        network_name="Home Network",
        owner_id=1,
        approval_status="approved",
        internet_access_authorized=True,
        enforcement_status="allowed",
        vlan_id=20,
        status="online",
    )
    db_session.add_all([target_dev, other_dev])
    db_session.commit()

    # Agent sync reports ONLY the router (phone disconnected)
    req = AgentSyncRequest(
        network="192.168.0.0/24",
        network_name="Home Network",
        devices=[
            AgentDeviceItem(
                mac_address="50:0F:F5:98:F0:10",
                ip_address="192.168.0.1",
                hostname="Router",
                network_name="Home Network",
            )
        ],
    )

    res = sync_agent_devices(request=req, current_user=None, db=db_session)
    assert res["status"] == "completed"

    db_session.refresh(target_dev)
    db_session.refresh(other_dev)

    assert other_dev.status == "online"
    assert target_dev.status == "offline"

    evt = db_session.query(Event).filter(
        Event.device_id == target_dev.id,
        Event.event_type == "device_offline",
    ).first()
    assert evt is not None
    assert "went offline / disconnected from Home Network" in evt.message


def test_detect_local_subnets_with_connected_client_ip():
    from backend.app.services.discovery import detect_local_subnets

    # When client connects from private LAN 192.168.88.100
    res = detect_local_subnets(client_ip="192.168.88.100")
    assert res["default_network"] == "192.168.88.0/24"
    assert res["client_ip"] == "192.168.88.100"
    assert res["client_network"] == "192.168.88.0/24"
    assert res["is_remote_client"] is False
    assert any(i.get("network") == "192.168.88.0/24" for i in res["interfaces"])


@pytest.mark.parametrize("public_ip", ["102.0.19.252", "41.89.10.5", "8.8.8.8", "100.64.12.34"])
def test_detect_local_subnets_rejects_isp_public_ip(public_ip):
    from backend.app.services.discovery import detect_local_subnets, is_private_lan_network

    res = detect_local_subnets(client_ip=public_ip)
    assert res["client_ip"] is None
    assert res["client_network"] is None
    assert res["client_public_ip"] == public_ip
    assert res["is_remote_client"] is True
    assert is_private_lan_network(res["default_network"])
    assert not any(public_ip.rsplit(".", 1)[0] in (i.get("network") or "") for i in res["interfaces"])


@pytest.mark.parametrize("public_cidr", ["102.0.19.0/24", "8.8.8.0/24", "100.64.0.0/24", "169.254.1.0/24"])
def test_discovery_rejects_public_isp_network_without_scanning(public_cidr):
    with patch("backend.app.services.discovery.subprocess.run") as mock_run:
        with pytest.raises(ValueError):
            discover_devices(public_cidr)
    mock_run.assert_not_called()


def test_local_subnets_uses_connected_remote_agent_private_lan():
    from starlette.requests import Request
    from backend.app.api.discovery import get_local_subnets
    from backend.app.services.agent_registry import clear_agent_registry, register_agent_heartbeat

    clear_agent_registry()
    try:
        register_agent_heartbeat(
            agent_id="laptop-office-50",
            owner_id=1,
            hostname="field-laptop",
            os_name="Linux",
            network="192.168.50.0/24",
            network_name="Wi-Fi (ClientOfficeWiFi)",
            interface="wlan0",
            interfaces=[
                {
                    "interface": "wlan0",
                    "ip": "192.168.50.42",
                    "cidr": "192.168.50.42/24",
                    "network": "192.168.50.0/24",
                    "is_virtual": False,
                    "is_wireless": True,
                    "medium": "wireless",
                    "ssid": "ClientOfficeWiFi",
                    "label": "Wi-Fi WLAN (wlan0 • ClientOfficeWiFi)",
                    "gateway": "192.168.50.1",
                    "is_default": True,
                }
            ],
            default_gateway="192.168.50.1",
            active_ssid="ClientOfficeWiFi",
            client_public_ip="102.0.19.252",
        )

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/discovery/local-subnets",
            "headers": [(b"cf-connecting-ip", b"102.0.19.252")],
            "client": ("127.0.0.1", 12345),
        }
        req = Request(scope)
        res = get_local_subnets(request=req, client_ip=None, current_user=None)

        assert res["agent_connected"] is True
        assert res["default_network"] == "192.168.50.0/24"
        assert res["client_network"] == "192.168.50.0/24"
        assert res["client_public_ip"] == "102.0.19.252"
        assert res["active_ssid"] == "ClientOfficeWiFi"
        assert res["agent_info"]["hostname"] == "field-laptop"
        assert any(i.get("network") == "192.168.50.0/24" for i in res["interfaces"])
    finally:
        clear_agent_registry()


def test_scan_rejects_public_isp_cidr_when_no_agent_connected(db_session):
    from starlette.requests import Request
    from backend.app.api.discovery import run_discovery_scan, DiscoveryRequest
    from backend.app.services.agent_registry import clear_agent_registry

    clear_agent_registry()
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/discovery/scan",
        "headers": [(b"cf-connecting-ip", b"102.0.19.252")],
        "client": ("127.0.0.1", 12345),
    }
    req = Request(scope)
    res = run_discovery_scan(
        request=DiscoveryRequest(network="102.0.19.252"),
        http_request=req,
        current_user=None,
        db=db_session,
    )
    assert res["status"] == "public_ip_rejected"
    assert res["devices_discovered"] == 0
    assert res["devices"] == []


def test_remote_agent_ondemand_scan_dispatch_end_to_end(db_session):
    import threading
    import time
    from starlette.requests import Request
    from backend.app.api.discovery import (
        run_discovery_scan,
        sync_agent_devices,
        DiscoveryRequest,
        AgentSyncRequest,
        AgentDeviceItem,
    )
    from backend.app.services.agent_registry import (
        clear_agent_registry,
        pop_pending_scan_commands,
        register_agent_heartbeat,
    )

    clear_agent_registry()
    try:
        register_agent_heartbeat(
            agent_id="remote-office-50",
            owner_id=1,
            hostname="office-pc",
            os_name="Windows 11",
            network="192.168.50.0/24",
            network_name="Wi-Fi (Office50)",
            interface="wlan0",
            active_ssid="Office50",
            client_public_ip="102.0.19.252",
        )

        # Simulate connected agent picking up the queued scan command and syncing discovered devices
        def _agent_worker():
            for _ in range(40):
                cmds = pop_pending_scan_commands("remote-office-50")
                if cmds:
                    cmd = cmds[0]
                    worker_db = TestingSessionLocal()
                    try:
                        sync_req = AgentSyncRequest(
                            network="192.168.50.0/24",
                            interface="wlan0",
                            network_name="Wi-Fi (Office50)",
                            agent_id="remote-office-50",
                            hostname="office-pc",
                            scan_request_id=cmd["scan_request_id"],
                            devices=[
                                AgentDeviceItem(
                                    mac_address="50:0F:F5:11:22:33",
                                    ip_address="192.168.50.1",
                                    hostname="Router-Gateway",
                                    vendor="TP-Link Technologies",
                                    device_type="router",
                                    network_interface="wlan0",
                                ),
                                AgentDeviceItem(
                                    mac_address="A4:83:E7:44:55:66",
                                    ip_address="192.168.50.25",
                                    hostname="Staff-Laptop",
                                    vendor="Apple Inc.",
                                    device_type="computer",
                                    network_interface="wlan0",
                                ),
                            ],
                        )
                        sync_agent_devices(request=sync_req, current_user=None, db=worker_db)
                    finally:
                        worker_db.close()
                    return
                time.sleep(0.05)

        t = threading.Thread(target=_agent_worker, daemon=True)
        t.start()

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/discovery/scan",
            "headers": [(b"cf-connecting-ip", b"102.0.19.252")],
            "client": ("127.0.0.1", 12345),
        }
        req = Request(scope)

        # Temporarily clear PYTEST_CURRENT_TEST so remote-agent dispatch path executes live
        with patch.dict("os.environ", {"PYTEST_CURRENT_TEST": ""}):
            res = run_discovery_scan(
                request=DiscoveryRequest(network="102.0.19.0/24", interface="all"),
                http_request=req,
                current_user=None,
                db=db_session,
            )

        t.join(timeout=3)
        assert res["status"] == "completed"
        assert res["scan_source"] == "remote_agent"
        assert res["agent_hostname"] == "office-pc"
        assert res["network"] == "192.168.50.0/24"
        assert res["devices_discovered"] == 2
        returned_ips = {d["ip_address"] for d in res["devices"]}
        assert returned_ips == {"192.168.50.1", "192.168.50.25"}
    finally:
        clear_agent_registry()


def test_netops_probe_private_lan_filters():
    from agent.netops_probe import (
        is_private_lan_ip,
        is_private_lan_network,
        is_virtual_or_vpn_interface,
    )

    assert is_private_lan_ip("192.168.50.10") is True
    assert is_private_lan_ip("10.10.0.5") is True
    assert is_private_lan_ip("172.16.4.8") is True
    assert is_private_lan_ip("102.0.19.252") is False
    assert is_private_lan_ip("100.64.1.1") is False
    assert is_private_lan_ip("169.254.1.5") is False
    assert is_private_lan_ip("127.0.0.1") is False

    assert is_private_lan_network("192.168.50.0/24") is True
    assert is_private_lan_network("102.0.19.0/24") is False
    assert is_private_lan_network("100.64.0.0/24") is False

    assert is_virtual_or_vpn_interface("docker0") is True
    assert is_virtual_or_vpn_interface("wg0") is True
    assert is_virtual_or_vpn_interface("tailscale0") is True
    assert is_virtual_or_vpn_interface("vEthernet (WSL)") is True
    assert is_virtual_or_vpn_interface("wlan0") is False
    assert is_virtual_or_vpn_interface("wlp2s0") is False
    assert is_virtual_or_vpn_interface("eth0") is False





