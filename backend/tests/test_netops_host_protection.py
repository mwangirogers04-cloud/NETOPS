from unittest.mock import MagicMock

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from agent import netops_probe
from backend.app.database import Base, get_db
from backend.app.main import app
from backend.app.models.device import Device
from backend.app.services.agent_registry import (
    clear_agent_registry,
    is_connected_netops_host,
    register_agent_heartbeat,
)
from backend.app.services.network_enforcement import enforce_device_access


def _make_test_client():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app), TestingSessionLocal


def test_probe_never_self_quarantines_and_releases_leftover_quarantine(monkeypatch):
    fake_fw = MagicMock()
    fake_fw.is_host_quarantined.return_value = True
    fake_fw.release_host.return_value = {"status": "restored"}
    fake_fw.quarantine_host.return_value = {"status": "quarantined"}
    fake_fw.apply_firewall_rules.return_value = {"status": "unchanged"}

    monkeypatch.setattr(netops_probe, "host_firewall", fake_fw)
    monkeypatch.setattr(netops_probe, "_sync_remote_lan_quarantine", lambda *a, **kw: None)
    monkeypatch.setattr(netops_probe, "_report_local_web_activity", lambda *a, **kw: None)

    net_info = {
        "interfaces": [
            {"interface": "wlan0", "ip": "192.168.8.174", "mac": "CC:CC:CC:CC:CC:74", "network": "192.168.8.0/24"}
        ]
    }
    # Even if a server response erroneously lists this machine's own IP as quarantined,
    # netops_probe must NEVER engage host quarantine and MUST release any leftover quarantine.
    netops_probe._apply_host_enforcement(
        "https://api.netops.co.ke",
        {
            "quarantined_devices": [
                {"ip_address": "192.168.8.174", "mac_address": "CC:CC:CC:CC:CC:74"},
            ],
            "allowed_devices": [],
        },
        net_info,
        token="tok",
        agent_id="remote-laptop-1",
    )

    fake_fw.quarantine_host.assert_not_called()
    fake_fw.release_host.assert_called_once()


def test_agent_sync_auto_allows_netops_host_while_quarantining_other_devices():
    clear_agent_registry()
    client, SessionLocal = _make_test_client()
    try:
        resp = client.post(
            "/discovery/agent-sync",
            json={
                "agent_id": "remote-win-controller",
                "hostname": "MY-LAPTOP",
                "os_name": "Windows 11",
                "network": "192.168.8.0/24",
                "network_name": "Remote Office",
                "interface": "wlan0",
                "interfaces": [
                    {
                        "interface": "wlan0",
                        "ip": "192.168.8.100",
                        "mac": "AA:BB:CC:DD:EE:01",
                        "network": "192.168.8.0/24",
                        "is_default": True,
                        "is_virtual": False,
                    }
                ],
                "devices": [
                    {
                        "ip_address": "192.168.8.100",
                        "mac_address": "AA:BB:CC:DD:EE:01",
                        "hostname": "MY-LAPTOP",
                        "vendor": "Local Machine",
                        "device_type": "computer",
                        "network_interface": "wlan0",
                        "status": "online",
                    },
                    {
                        "ip_address": "192.168.8.155",
                        "mac_address": "11:22:33:44:55:66",
                        "hostname": "Guest-Phone",
                        "vendor": "Samsung Electronics",
                        "device_type": "phone",
                        "network_interface": "wlan0",
                        "status": "online",
                    },
                ],
            },
        )
        assert resp.status_code == 200
        body = resp.json()

        q_ips = {d["ip_address"] for d in body["quarantined_devices"]}
        a_ips = {d["ip_address"] for d in body["allowed_devices"]}
        # Machine running NETOPS must NEVER be in quarantined_devices and MUST be allowed
        assert "192.168.8.100" not in q_ips
        assert "192.168.8.100" in a_ips
        # Other remote LAN devices must still be quarantined as before
        assert "192.168.8.155" in q_ips

        with SessionLocal() as db:
            host_dev = db.scalar(select(Device).where(Device.mac_address == "AA:BB:CC:DD:EE:01"))
            phone_dev = db.scalar(select(Device).where(Device.mac_address == "11:22:33:44:55:66"))
            assert host_dev is not None
            assert host_dev.approval_status == "approved"
            assert host_dev.internet_access_authorized is True
            assert host_dev.enforcement_status == "allowed"
            assert host_dev.vlan_id == 20
            assert host_dev.status == "online"

            assert phone_dev is not None
            assert phone_dev.approval_status == "pending"
            assert phone_dev.internet_access_authorized is False
            assert phone_dev.enforcement_status == "quarantined"
            assert phone_dev.vlan_id == 90
    finally:
        clear_agent_registry()
        app.dependency_overrides.clear()


def test_agent_heartbeat_restores_preexisting_quarantined_netops_host():
    clear_agent_registry()
    client, SessionLocal = _make_test_client()
    try:
        with SessionLocal() as db:
            # Suppose this laptop was previously saved in quarantine before connecting
            db.add(
                Device(
                    hostname="REMOTE-ADMIN-PC",
                    mac_address="AA:11:22:33:44:99",
                    ip_address="192.168.8.174",
                    device_type="computer",
                    approval_status="pending",
                    enforcement_status="quarantined",
                    internet_access_authorized=False,
                    vlan_id=90,
                    status="offline",
                    network_name="Remote Site",
                )
            )
            db.commit()

        hb = client.post(
            "/discovery/agent-heartbeat",
            json={
                "agent_id": "remote-admin-pc-1",
                "hostname": "REMOTE-ADMIN-PC",
                "os_name": "Windows 11",
                "network": "192.168.8.0/24",
                "network_name": "Remote Site",
                "interface": "wlan0",
                "interfaces": [
                    {
                        "interface": "wlan0",
                        "ip": "192.168.8.174",
                        "mac": "AA:11:22:33:44:99",
                        "network": "192.168.8.0/24",
                        "is_default": True,
                        "is_virtual": False,
                    }
                ],
            },
        )
        assert hb.status_code == 200
        body = hb.json()
        assert "192.168.8.174" not in {d["ip_address"] for d in body["quarantined_devices"]}
        assert "192.168.8.174" in {d["ip_address"] for d in body["allowed_devices"]}

        with SessionLocal() as db:
            dev = db.scalar(select(Device).where(Device.mac_address == "AA:11:22:33:44:99"))
            assert dev.approval_status == "approved"
            assert dev.internet_access_authorized is True
            assert dev.enforcement_status == "allowed"
            assert dev.vlan_id == 20
            assert dev.status == "online"

        # local-subnets should expose host_ips and host_macs in agent_info
        sub = client.get("/discovery/local-subnets")
        assert sub.status_code == 200
        info = sub.json()["agent_info"]
        assert "192.168.8.174" in info["host_ips"]
        assert "AA:11:22:33:44:99" in info["host_macs"]
    finally:
        clear_agent_registry()
        app.dependency_overrides.clear()


def test_device_actions_cannot_deny_internet_to_connected_netops_host_but_can_block_others():
    clear_agent_registry()
    client, SessionLocal = _make_test_client()
    try:
        with SessionLocal() as db:
            host_dev = Device(
                hostname="NETOPS-HOST-PC",
                mac_address="AA:AA:AA:AA:AA:10",
                ip_address="192.168.50.10",
                device_type="computer",
                approval_status="approved",
                enforcement_status="allowed",
                internet_access_authorized=True,
                vlan_id=20,
                status="online",
                network_name="Branch LAN",
            )
            other_dev = Device(
                hostname="OTHER-PC",
                mac_address="BB:BB:BB:BB:BB:20",
                ip_address="192.168.50.20",
                device_type="computer",
                approval_status="approved",
                enforcement_status="allowed",
                internet_access_authorized=True,
                vlan_id=20,
                status="online",
                network_name="Branch LAN",
            )
            db.add_all([host_dev, other_dev])
            db.commit()
            db.refresh(host_dev)
            db.refresh(other_dev)
            host_id = host_dev.id
            other_id = other_dev.id

        # Connect NETOPS-HOST-PC via heartbeat
        register_agent_heartbeat(
            agent_id="branch-host-1",
            hostname="NETOPS-HOST-PC",
            network="192.168.50.0/24",
            interfaces=[
                {
                    "interface": "wlan0",
                    "ip": "192.168.50.10",
                    "mac": "AA:AA:AA:AA:AA:10",
                    "network": "192.168.50.0/24",
                    "is_default": True,
                }
            ],
        )

        # Every denial/quarantine endpoint must reject denying internet to the NETOPS host
        assert client.post(f"/devices/{host_id}/disallow").status_code == 400
        assert client.post(f"/devices/{host_id}/block").status_code == 400
        assert client.patch(f"/devices/{host_id}/reject").status_code == 400
        assert client.post(f"/devices/{host_id}/isolate").status_code == 400
        assert client.patch(f"/devices/{host_id}/vlan", json={"vlan_id": 90}).status_code == 400
        assert client.patch(f"/devices/{host_id}/type", json={"device_type": "unknown"}).status_code == 400
        assert client.post(f"/devices/{host_id}/reset-experiment").status_code == 400

        # Backend enforcement must also keep the NETOPS host allowed
        with SessionLocal() as db:
            dev = db.get(Device, host_id)
            dev.approval_status = "pending"
            dev.internet_access_authorized = False
            res = enforce_device_access(dev, db, force=True)
            assert res["decision"] == "allowed"
            assert dev.enforcement_status == "allowed"
            assert dev.internet_access_authorized is True
            assert dev.vlan_id == 20

        # Endpoint update report must report quarantined=False for the connected NETOPS host
        upd = client.post(
            "/endpoint-updates/",
            json={
                "hostname": "NETOPS-HOST-PC",
                "ip_address": "192.168.50.10",
                "mac_address": "AA:AA:AA:AA:AA:10",
                "operating_system": "Windows",
                "os_version": "11",
                "architecture": "x86_64",
                "update_status": "up_to_date",
                "pending_updates": 0,
            },
        )
        assert upd.status_code == 200
        assert upd.json()["quarantined"] is False

        # Other devices on the same LAN can still be blocked normally!
        blk = client.post(f"/devices/{other_id}/disallow")
        assert blk.status_code == 200
        assert blk.json()["enforcement_status"] == "quarantined"
    finally:
        clear_agent_registry()
        app.dependency_overrides.clear()


def test_multitenant_same_private_ip_different_mac_is_not_falsely_exempt():
    clear_agent_registry()
    try:
        register_agent_heartbeat(
            agent_id="user-a-agent",
            owner_id=101,
            hostname="USER-A-PC",
            network="192.168.0.0/24",
            interfaces=[
                {
                    "interface": "wlan0",
                    "ip": "192.168.0.100",
                    "mac": "AA:AA:AA:AA:AA:01",
                    "network": "192.168.0.0/24",
                    "is_default": True,
                }
            ],
        )
        # User A's own machine matches by MAC & IP
        assert is_connected_netops_host(ip_address="192.168.0.100", mac_address="AA:AA:AA:AA:AA:01", owner_id=101) is True
        # User B's phone at the same RFC1918 IP but different physical MAC must NOT be falsely exempt
        assert is_connected_netops_host(ip_address="192.168.0.100", mac_address="BB:BB:BB:BB:BB:02", owner_id=202) is False
        # Even for User A, a different physical NIC with a different real MAC is not exempt
        assert is_connected_netops_host(ip_address="192.168.0.100", mac_address="BB:BB:BB:BB:BB:02", owner_id=101) is False
    finally:
        clear_agent_registry()
