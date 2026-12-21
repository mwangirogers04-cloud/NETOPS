import threading
import time
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from agent import netops_probe
from backend.app.database import Base, get_db
from backend.app.main import app
from backend.app.models.device import Device
from backend.app.models.endpoint_update import EndpointUpdate
from backend.app.models.patch_job import PatchJob
from backend.app.services.agent_registry import clear_agent_registry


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


def test_host_firewall_script_and_launchers():
    client, _ = _make_test_client()
    try:
        fw_resp = client.get("/discovery/host-firewall-script")
        assert fw_resp.status_code == 200
        assert "apply_firewall_rules" in fw_resp.text

        win_resp = client.get("/discovery/launcher/windows?token=testtok&network_name=Branch")
        assert win_resp.status_code == 200
        assert "host-firewall-script" in win_resp.text
        assert "host_firewall.py" in win_resp.text

        nix_resp = client.get("/discovery/launcher/linux-mac?token=testtok&network_name=Branch")
        assert nix_resp.status_code == 200
        assert "host-firewall-script" in nix_resp.text
        assert "host_firewall.py" in nix_resp.text
    finally:
        app.dependency_overrides.clear()


def test_web_activity_still_reports_when_host_firewall_missing(monkeypatch):
    called = []
    monkeypatch.setattr(netops_probe, "host_firewall", None)
    monkeypatch.setattr(netops_probe, "_host_firewall_fetch_attempted", True)
    monkeypatch.setattr(
        netops_probe,
        "_report_local_web_activity",
        lambda server_url, token, net_info: called.append((server_url, token)),
    )

    netops_probe._apply_host_enforcement(
        "https://api.netops.co.ke",
        {"quarantined_devices": [], "allowed_devices": []},
        {"interfaces": [{"ip": "192.168.50.10"}]},
        token="tok",
        agent_id="agent-1",
    )
    assert called == [("https://api.netops.co.ke", "tok")]


def test_heartbeat_delivers_windows_and_linux_update_commands():
    clear_agent_registry()
    client, SessionLocal = _make_test_client()
    try:
        with SessionLocal() as db:
            db.add(
                PatchJob(
                    hostname="REMOTE-WIN-PC",
                    ip_address="192.168.88.25",
                    mac_address="AA:BB:CC:DD:EE:01",
                    operating_system="Windows 11",
                    action="INSTALL_ALL_UPDATES",
                    status="PENDING",
                )
            )
            db.commit()

        resp = client.post(
            "/discovery/agent-heartbeat",
            json={
                "agent_id": "remote-win-1",
                "hostname": "REMOTE-WIN-PC",
                "os_name": "Windows 11",
                "network": "192.168.88.0/24",
                "network_name": "Remote Office",
                "interface": "Wi-Fi",
                "interfaces": [{"interface": "Wi-Fi", "ip": "192.168.88.25", "network": "192.168.88.0/24"}],
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert "patch_scan_commands" in body
        assert "troubleshoot_commands" in body
        assert any(c["hostname"] == "REMOTE-WIN-PC" for c in body["update_commands"])
    finally:
        clear_agent_registry()
        app.dependency_overrides.clear()


def test_cloud_patch_scan_relays_to_remote_agent(monkeypatch):
    clear_agent_registry()
    monkeypatch.setenv("CLOUD_MODE", "true")
    client, SessionLocal = _make_test_client()
    try:
        # 1. Register remote agent online via heartbeat
        hb = client.post(
            "/discovery/agent-heartbeat",
            json={
                "agent_id": "remote-agent-patch",
                "hostname": "BRANCH-PC",
                "os_name": "Linux",
                "network": "192.168.77.0/24",
                "network_name": "Branch Office",
                "interface": "wlan0",
                "interfaces": [{"interface": "wlan0", "ip": "192.168.77.10", "network": "192.168.77.0/24"}],
            },
        )
        assert hb.status_code == 200

        # 2. Background worker simulates remote probe polling heartbeat and posting patch scan result
        def agent_worker():
            for _ in range(30):
                poll = client.post(
                    "/discovery/agent-heartbeat",
                    json={
                        "agent_id": "remote-agent-patch",
                        "hostname": "BRANCH-PC",
                        "os_name": "Linux",
                        "network": "192.168.77.0/24",
                        "network_name": "Branch Office",
                        "interface": "wlan0",
                        "interfaces": [{"interface": "wlan0", "ip": "192.168.77.10", "network": "192.168.77.0/24"}],
                    },
                ).json()
                cmds = poll.get("patch_scan_commands") or []
                if cmds:
                    req_id = cmds[0]["request_id"]
                    client.post(
                        "/endpoint-updates/agent-patch-scan-result",
                        json={
                            "request_id": req_id,
                            "agent_id": "remote-agent-patch",
                            "network": "192.168.77.0/24",
                            "network_name": "Branch Office",
                            "devices": [
                                {
                                    "hostname": "BRANCH-PC",
                                    "ip_address": "192.168.77.10",
                                    "mac_address": "AA:BB:CC:DD:EE:10",
                                    "operating_system": "Linux",
                                    "update_status": "updates_available",
                                    "pending_updates": 4,
                                    "assessment_method": "remote_agent_native",
                                }
                            ],
                        },
                    )
                    return
                time.sleep(0.05)

        t = threading.Thread(target=agent_worker, daemon=True)
        t.start()

        scan_resp = client.post("/endpoint-updates/scan-lan", json={"network": "192.168.77.0/24", "network_name": "Branch Office"})
        t.join(timeout=5)
        assert scan_resp.status_code == 200
        data = scan_resp.json()
        assert data["via_remote_agent"] is True
        assert data["machines_assessed"] == 1
        assert data["updates_available_count"] == 1

        with SessionLocal() as db:
            rec = db.scalars(select(EndpointUpdate).where(EndpointUpdate.hostname == "BRANCH-PC")).first()
            assert rec is not None
            assert rec.update_status == "updates_available"
            assert rec.pending_updates == 4
    finally:
        clear_agent_registry()
        app.dependency_overrides.clear()


def test_cloud_troubleshoot_relays_to_remote_agent(monkeypatch):
    clear_agent_registry()
    monkeypatch.setenv("CLOUD_MODE", "true")
    client, SessionLocal = _make_test_client()
    try:
        with SessionLocal() as db:
            dev = Device(
                hostname="REMOTE-LAPTOP",
                mac_address="11:22:33:44:55:66",
                ip_address="192.168.99.40",
                status="offline",
                approval_status="approved",
                vlan_id=10,
                network_name="Remote Branch",
            )
            db.add(dev)
            db.commit()
            db.refresh(dev)
            dev_id = dev.id

        # Register agent
        client.post(
            "/discovery/agent-heartbeat",
            json={
                "agent_id": "remote-agent-diag",
                "hostname": "BRANCH-HOST",
                "os_name": "Windows 11",
                "network": "192.168.99.0/24",
                "network_name": "Remote Branch",
                "interface": "Wi-Fi",
                "interfaces": [{"interface": "Wi-Fi", "ip": "192.168.99.5", "network": "192.168.99.0/24"}],
            },
        )

        def agent_worker():
            for _ in range(30):
                poll = client.post(
                    "/discovery/agent-heartbeat",
                    json={
                        "agent_id": "remote-agent-diag",
                        "hostname": "BRANCH-HOST",
                        "os_name": "Windows 11",
                        "network": "192.168.99.0/24",
                        "network_name": "Remote Branch",
                        "interface": "Wi-Fi",
                        "interfaces": [{"interface": "Wi-Fi", "ip": "192.168.99.5", "network": "192.168.99.0/24"}],
                    },
                ).json()
                cmds = poll.get("troubleshoot_commands") or []
                if cmds:
                    req_id = cmds[0]["request_id"]
                    client.post(
                        "/devices/agent-troubleshoot-result",
                        json={
                            "request_id": req_id,
                            "device_id": dev_id,
                            "agent_id": "remote-agent-diag",
                            "agent_hostname": "BRANCH-HOST",
                            "detected_interface": "Wi-Fi",
                            "ping_reachable": True,
                            "ping_detail": "ICMP Echo Reply received from remote LAN",
                            "arp_reachable": True,
                            "arp_detail": "Active ARP entry matched",
                            "open_ports": [{"port": 445, "service": "SMB Windows File Sharing"}],
                        },
                    )
                    return
                time.sleep(0.05)

        t = threading.Thread(target=agent_worker, daemon=True)
        t.start()

        resp = client.post(f"/devices/{dev_id}/troubleshoot")
        t.join(timeout=5)
        assert resp.status_code == 200
        body = resp.json()
        assert body["diagnosed_status"] == "online_reachable"
        assert body["recorded_status"] == "online"
        assert any("BRANCH-HOST" in c["name"] for c in body["checks"])
    finally:
        clear_agent_registry()
        app.dependency_overrides.clear()


def test_active_web_sessions_excludes_stale_and_other_network_devices():
    from datetime import datetime, timedelta, timezone
    from backend.app.services.web_traffic_sniffer import get_active_web_sessions

    clear_agent_registry()
    _, SessionLocal = _make_test_client()
    now = datetime.now(timezone.utc)
    try:
        with SessionLocal() as db:
            # Current network, freshly seen -> MUST be included
            db.add(
                Device(
                    hostname="CURRENT-PC",
                    mac_address="AA:11:22:33:44:01",
                    ip_address="192.168.0.105",
                    status="online",
                    last_seen=now - timedelta(minutes=2),
                    network_name="Home Network",
                )
            )
            # Other network (192.168.8.x), even if marked online recently -> MUST be excluded
            db.add(
                Device(
                    hostname="HOST-192-168-8-7",
                    mac_address="C8:4F:86:EF:6E:AC",
                    ip_address="192.168.8.7",
                    status="online",
                    last_seen=now - timedelta(minutes=1),
                    network_name="Old Network",
                )
            )
            # Current network, stale (3 days ago) -> MUST be excluded
            db.add(
                Device(
                    hostname="STALE-PC",
                    mac_address="AA:11:22:33:44:03",
                    ip_address="192.168.0.222",
                    status="online",
                    last_seen=now - timedelta(days=3),
                    network_name="Home Network",
                )
            )
            db.commit()

            sessions = get_active_web_sessions(
                db,
                minutes=15,
                include_idle_devices=True,
                network="192.168.0.0/24",
            )
            ips = {s["ip_address"] for s in sessions}
            assert "192.168.0.105" in ips
            assert "192.168.8.7" not in ips
            assert "192.168.0.222" not in ips
    finally:
        clear_agent_registry()
        app.dependency_overrides.clear()


def test_l2_quarantine_select_gateways_falls_back_on_mismatched_interface(monkeypatch):
    from backend.app.services import l2_quarantine

    gateways = [
        {"interface": "wlan0", "iface_ip": "192.168.0.100", "iface_mac": "D4:6D:6D:E6:A2:67", "gw_ip": "192.168.0.1", "gw_mac": "50:0F:F5:98:F0:10"},
        {"interface": "eth0", "iface_ip": "192.168.0.111", "iface_mac": "B4:B6:86:8A:69:02", "gw_ip": "192.168.0.1", "gw_mac": "50:0F:F5:98:F0:10"},
    ]
    # Only wlan0 has carrier up, while phone was saved with Windows interface name "Wi-Fi" or "eth0"
    monkeypatch.setattr(l2_quarantine, "_is_carrier_up", lambda iface: iface == "wlan0")

    selected_win = l2_quarantine._select_gateways_for_target(gateways, "192.168.0.106", req_iface="Wi-Fi")
    assert [g["interface"] for g in selected_win] == ["wlan0"]

    selected_down = l2_quarantine._select_gateways_for_target(gateways, "192.168.0.106", req_iface="eth0")
    assert [g["interface"] for g in selected_down] == ["wlan0"]


def test_remote_probe_enforces_and_releases_lan_quarantine_for_phones(monkeypatch):
    monkeypatch.setattr(netops_probe.platform, "system", lambda: "Linux")
    monkeypatch.setattr(netops_probe.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(
        netops_probe,
        "get_arp_table",
        lambda: {"192.168.50.1": "AA:AA:AA:AA:AA:01", "192.168.50.25": "BB:BB:BB:BB:BB:25"},
    )
    fw_calls = []
    arp_calls = []
    monkeypatch.setattr(netops_probe, "_probe_iptables_quarantine", lambda action, ip, mac=None: fw_calls.append((action, ip, mac)))
    monkeypatch.setattr(netops_probe, "_send_arp_frames_probe", lambda iface, frames: arp_calls.append((iface, len(frames))) or True)
    # Prevent real background thread from looping during test
    monkeypatch.setattr(netops_probe, "_lan_q_worker_thread", type("T", (), {"is_alive": lambda self: True})())
    netops_probe._lan_q_targets.clear()

    net_info = {
        "default_gateway": "192.168.50.1",
        "interfaces": [
            {"interface": "wlan0", "ip": "192.168.50.10", "mac": "CC:CC:CC:CC:CC:10", "network": "192.168.50.0/24", "is_default": True, "is_virtual": False}
        ],
    }

    # 1. Quarantine a phone (192.168.50.25) while ignoring gateway (.1) and probe's own IP (.10)
    netops_probe._sync_remote_lan_quarantine(
        {
            "quarantined_devices": [
                {"ip_address": "192.168.50.1", "mac_address": "AA:AA:AA:AA:AA:01"},
                {"ip_address": "192.168.50.10", "mac_address": "CC:CC:CC:CC:CC:10"},
                {"ip_address": "192.168.50.25", "mac_address": "BB:BB:BB:BB:BB:25"},
            ],
            "allowed_devices": [],
        },
        net_info,
    )
    assert "192.168.50.25" in netops_probe._lan_q_targets
    assert "192.168.50.1" not in netops_probe._lan_q_targets
    assert "192.168.50.10" not in netops_probe._lan_q_targets
    assert ("add", "192.168.50.25", "BB:BB:BB:BB:BB:25") in fw_calls
    assert len(arp_calls) >= 1

    # 2. Approve/Allow the phone -> must remove from targets and restore
    netops_probe._sync_remote_lan_quarantine(
        {
            "quarantined_devices": [],
            "allowed_devices": [{"ip_address": "192.168.50.25", "mac_address": "BB:BB:BB:BB:BB:25"}],
        },
        net_info,
    )
    assert "192.168.50.25" not in netops_probe._lan_q_targets
    assert ("remove", "192.168.50.25", "BB:BB:BB:BB:BB:25") in fw_calls


def test_smart_hostname_identification_from_vendor_mac_and_type():
    from backend.app.services.hostname_utils import (
        build_synthetic_hostname,
        is_synthetic_hostname,
        reconcile_hostname_for_ip,
    )

    # Vendor + device_type produces crisp human-readable hostnames
    assert (
        build_synthetic_hostname("192.168.0.106", device_type="phone", vendor="Samsung Electronics Co.,Ltd")
        == "Samsung-Phone-192-168-0-106"
    )
    assert (
        build_synthetic_hostname("192.168.0.108", device_type="phone", vendor="Apple, Inc.")
        == "iPhone-192-168-0-108"
    )
    assert (
        build_synthetic_hostname("192.168.0.104", device_type="computer", vendor="Dell Inc.")
        == "Dell-PC-192-168-0-104"
    )
    assert (
        build_synthetic_hostname("192.168.0.1", device_type="router", vendor="Tenda Technology Co.,Ltd.")
        == "Tenda-Router-192-168-0-1"
    )
    assert (
        build_synthetic_hostname("192.168.0.30", device_type="cctv", vendor="Hangzhou Hikvision Digital Technology")
        == "Hikvision-CCTV-192-168-0-30"
    )
    # Randomized Wi-Fi MAC with unknown vendor -> Phone
    assert (
        build_synthetic_hostname("192.168.0.119", vendor="Unknown Vendor", mac_address="DA:A1:19:44:55:66")
        == "Phone-192-168-0-119"
    )

    # Smart synthetic names are recognized as synthetic so real hostnames always upgrade them
    assert is_synthetic_hostname("Samsung-Phone-192-168-0-106") is True
    assert (
        reconcile_hostname_for_ip(
            "Samsung-Phone-192-168-0-106",
            "Rogers-Galaxy-S24",
            "192.168.0.106",
            device_type="phone",
            vendor="Samsung Electronics",
        )
        == "Rogers-Galaxy-S24"
    )
    # Existing generic HOST-192-168-0-106 upgrades automatically when vendor is known
    assert (
        reconcile_hostname_for_ip(
            "HOST-192-168-0-106",
            None,
            "192.168.0.106",
            device_type="phone",
            vendor="TECNO MOBILE LIMITED",
        )
        == "Tecno-Phone-192-168-0-106"
    )


def test_windows_probe_enforces_and_restores_lan_quarantine_via_npcap(monkeypatch):
    monkeypatch.setattr(netops_probe.platform, "system", lambda: "Windows")
    monkeypatch.setattr(netops_probe, "_windows_l2_capable", lambda: (True, None))
    monkeypatch.setattr(
        netops_probe,
        "get_arp_table",
        lambda: {"192.168.50.1": "AA:AA:AA:AA:AA:01", "192.168.50.25": "BB:BB:BB:BB:BB:25"},
    )
    sent_calls = []
    monkeypatch.setattr(
        netops_probe,
        "_send_arp_frames_windows",
        lambda iface, frames, iface_ip=None, iface_mac=None: sent_calls.append((iface, iface_ip, len(frames))) or True,
    )
    # Prevent background thread from spinning in test
    monkeypatch.setattr(netops_probe.threading, "Thread", lambda *a, **kw: type("T", (), {"start": lambda self: None, "is_alive": lambda self: True})())

    netops_probe._lan_q_targets.clear()
    netops_probe._lan_q_notice_printed = False

    net_info = {
        "default_gateway": "192.168.50.1",
        "interfaces": [
            {"interface": "Wi-Fi", "ip": "192.168.50.10", "mac": "CC:CC:CC:CC:CC:10", "is_default": True, "is_virtual": False}
        ],
    }
    res_body = {
        "quarantined_devices": [
            {"ip_address": "192.168.50.25", "mac_address": "BB:BB:BB:BB:BB:25"},
            {"ip_address": "192.168.99.44", "mac_address": "DD:DD:DD:DD:DD:44"},  # different subnet -> must be skipped
            {"ip_address": "192.168.50.1", "mac_address": "AA:AA:AA:AA:AA:01"},   # gateway -> must be skipped
        ],
        "allowed_devices": [],
    }

    netops_probe._sync_remote_lan_quarantine(res_body, net_info)
    assert list(netops_probe._lan_q_targets.keys()) == ["192.168.50.25"]
    assert len(sent_calls) >= 1
    assert sent_calls[0][0] == "Wi-Fi"
    assert sent_calls[0][1] == "192.168.50.10"

    # Graceful restore on exit
    sent_calls.clear()
    netops_probe._restore_all_remote_lan_quarantines()
    assert netops_probe._lan_q_targets == {}
    assert len(sent_calls) == 3


def test_windows_launcher_includes_uac_scapy_and_npcap_check():
    from backend.app.api.discovery import download_windows_launcher, download_linux_mac_launcher
    resp = download_windows_launcher(token="tok123", network_name="Branch Wi-Fi")
    body = resp.body.decode("utf-8")
    assert "-Verb RunAs" in body
    assert "import scapy" in body
    assert "Npcap" in body
    assert "Insecure.Npcap" in body
    assert "py -3" in body
    assert "--watch" in body

    sh_resp = download_linux_mac_launcher(token="tok123", network_name="Branch Wi-Fi")
    sh_body = sh_resp.body.decode("utf-8")
    assert "exec sudo -E bash" in sh_body
    assert "scapy" in sh_body
    assert "--watch" in sh_body


def test_windows_probe_uses_os_interface_four_arp_frames_and_resolves_synthetic_mac(monkeypatch):
    monkeypatch.setattr(netops_probe.platform, "system", lambda: "Windows")
    monkeypatch.setattr(netops_probe, "_windows_l2_capable", lambda: (True, None))
    # Initial ARP table has real MACs for both gateway and target (even though server sent synthetic 02:00 MAC)
    monkeypatch.setattr(
        netops_probe,
        "get_arp_table",
        lambda: {"192.168.100.1": "AA:AA:AA:AA:AA:01", "192.168.100.42": "BB:BB:BB:BB:BB:42"},
    )
    sent_calls = []
    monkeypatch.setattr(
        netops_probe,
        "_send_arp_frames_windows",
        lambda iface, frames, iface_ip=None, iface_mac=None: sent_calls.append((iface, iface_ip, frames)) or True,
    )
    monkeypatch.setattr(
        netops_probe.threading,
        "Thread",
        lambda *a, **kw: type("T", (), {"start": lambda self: None, "is_alive": lambda self: True})(),
    )

    netops_probe._lan_q_targets.clear()
    netops_probe._lan_gw_mac_cache.clear()
    netops_probe._lan_q_notice_printed = False

    net_info = {
        "default_gateway": "192.168.100.1",
        "interfaces": [
            {
                "interface": "wlan0",
                "os_interface": "Wi-Fi",
                "description": "Intel Wi-Fi 6",
                "ip": "192.168.100.10",
                "mac": "CC:CC:CC:CC:CC:10",
                "network": "192.168.100.0/24",
                "gateway": "192.168.100.1",
                "is_default": True,
                "is_virtual": False,
            }
        ],
    }
    res_body = {
        "quarantined_devices": [
            # Synthetic placeholder MAC should be replaced by real ARP MAC BB:BB:BB:BB:BB:42
            {"ip_address": "192.168.100.42", "mac_address": "02:00:C0:A8:64:2A", "device_type": "phone"},
            # Router device type must never be quarantined even if not .1
            {"ip_address": "192.168.100.2", "mac_address": "DD:DD:DD:DD:DD:02", "device_type": "router"},
        ],
        "allowed_devices": [],
    }

    netops_probe._sync_remote_lan_quarantine(res_body, net_info)
    assert list(netops_probe._lan_q_targets.keys()) == ["192.168.100.42"]
    target_info = netops_probe._lan_q_targets["192.168.100.42"]
    assert target_info["mac"] == "BB:BB:BB:BB:BB:42"
    assert target_info["iface"] == "Wi-Fi"
    assert len(sent_calls) == 3
    # Each burst must transmit all 4 targeted unicast ARP frames (op=1 + op=2 to target and gateway)
    assert sent_calls[0][0] == "Wi-Fi"
    assert len(sent_calls[0][2]) == 4
    netops_probe._lan_q_targets.clear()


def test_agent_heartbeat_exposes_l2_enforcer_telemetry_and_multi_subnet_quarantine():
    clear_agent_registry()
    client, SessionLocal = _make_test_client()
    try:
        with SessionLocal() as db:
            db.add(
                Device(
                    hostname="REMOTE-PHONE",
                    mac_address="AA:11:22:33:44:55",
                    ip_address="192.168.60.15",
                    device_type="phone",
                    approval_status="pending",
                    enforcement_status="quarantined",
                    internet_access_authorized=False,
                    vlan_id=90,
                    network_name="Secondary NIC LAN",
                )
            )
            db.commit()

        hb = client.post(
            "/discovery/agent-heartbeat",
            json={
                "agent_id": "remote-win-enforcer",
                "hostname": "HOME-WIN-LAPTOP",
                "os_name": "Windows 11",
                "network": "192.168.50.0/24",
                "network_name": "Wi-Fi (HomeWifi)",
                "interface": "wlan0",
                "interfaces": [
                    {"interface": "wlan0", "ip": "192.168.50.10", "network": "192.168.50.0/24", "is_default": True},
                    {"interface": "eth0", "ip": "192.168.60.10", "network": "192.168.60.0/24", "is_default": False},
                ],
                "l2_enforcer_ready": True,
                "l2_enforcer_method": "windows_npcap_scapy",
                "l2_enforcer_error": None,
                "l2_active_targets": 1,
                "l2_active_ips": ["192.168.60.15"],
                "is_elevated": True,
            },
        )
        assert hb.status_code == 200
        hb_body = hb.json()
        # Quarantined phone on secondary NIC subnet must be included with its device_type
        q_ips = {d["ip_address"]: d for d in hb_body["quarantined_devices"]}
        assert "192.168.60.15" in q_ips
        assert q_ips["192.168.60.15"]["device_type"] == "phone"

        subnets = client.get("/discovery/local-subnets")
        assert subnets.status_code == 200
        agent_info = subnets.json()["agent_info"]
        assert agent_info["l2_enforcer_ready"] is True
        assert agent_info["l2_enforcer_method"] == "windows_npcap_scapy"
        assert agent_info["l2_active_targets"] == 1
        assert agent_info["l2_active_ips"] == ["192.168.60.15"]
        assert agent_info["is_elevated"] is True
    finally:
        clear_agent_registry()
        app.dependency_overrides.clear()


def test_ipv6_ndp_quarantine_frames_rfc4861_and_dual_stack_probe(monkeypatch):
    import struct
    from backend.app.services import l2_quarantine

    # 1. Verify RFC 4861 frame layout in both l2_quarantine and netops_probe
    pkt = l2_quarantine._build_ndp_na_packet(
        eth_src_mac="CC:CC:CC:CC:CC:10",
        eth_dst_mac="BB:BB:BB:BB:BB:74",
        src_ipv6="fe80::1",
        dst_ipv6="ff02::1",
        target_ipv6="fe80::1",
        target_link_mac="CC:CC:CC:CC:CC:10",
        is_router=True,
        solicited=False,
        override=True,
    )
    assert len(pkt) == 86
    eth_type = struct.unpack("!H", pkt[12:14])[0]
    assert eth_type == 0x86DD
    next_hdr, hop_limit = struct.unpack("!BB", pkt[20:22])
    assert next_hdr == 58  # ICMPv6
    assert hop_limit == 255  # Mandatory RFC 4861 Hop Limit
    icmp_type, icmp_code = struct.unpack("!BB", pkt[54:56])
    assert icmp_type == 136  # Neighbor Advertisement
    assert icmp_code == 0

    # 2. Verify remote probe on 192.168.8.0/24 dispatches BOTH IPv4 ARP and IPv6 NDP for 192.168.8.174
    monkeypatch.setattr(netops_probe.platform, "system", lambda: "Windows")
    monkeypatch.setattr(netops_probe, "_windows_l2_capable", lambda: (True, None))
    monkeypatch.setattr(
        netops_probe,
        "get_arp_table",
        lambda: {"192.168.8.1": "AA:AA:AA:AA:AA:01", "192.168.8.174": "BB:BB:BB:BB:BB:74"},
    )
    monkeypatch.setattr(
        netops_probe,
        "_get_ipv6_gateways_and_neighbors_probe",
        lambda: (["fe80::1"], {"BB:BB:BB:BB:BB:74": ["fe80::74", "2c0f:fe38::174"]}),
    )
    arp_calls = []
    v6_calls = []
    monkeypatch.setattr(
        netops_probe,
        "_send_arp_frames_windows",
        lambda iface, frames, iface_ip=None, iface_mac=None: arp_calls.append((iface, len(frames))) or True,
    )
    monkeypatch.setattr(
        netops_probe,
        "_send_ipv6_frames_windows",
        lambda iface, frames, iface_ip=None, iface_mac=None: v6_calls.append((iface, frames)) or True,
    )
    monkeypatch.setattr(
        netops_probe.threading,
        "Thread",
        lambda *a, **kw: type("T", (), {"start": lambda self: None, "is_alive": lambda self: True})(),
    )

    netops_probe._lan_q_targets.clear()
    netops_probe._lan_gw_mac_cache.clear()
    net_info = {
        "default_gateway": "192.168.8.1",
        "interfaces": [
            {
                "interface": "wlan0",
                "os_interface": "Wi-Fi",
                "ip": "192.168.8.100",
                "mac": "CC:CC:CC:CC:CC:10",
                "network": "192.168.8.0/24",
                "gateway": "192.168.8.1",
                "is_default": True,
                "is_virtual": False,
            }
        ],
    }
    netops_probe._sync_remote_lan_quarantine(
        {
            "quarantined_devices": [{"ip_address": "192.168.8.174", "mac_address": "BB:BB:BB:BB:BB:74", "device_type": "computer"}],
            "allowed_devices": [],
        },
        net_info,
    )
    assert "192.168.8.174" in netops_probe._lan_q_targets
    assert len(arp_calls) == 3
    assert len(v6_calls) == 3
    assert all(len(f) == 86 for f in v6_calls[0][1])

    # Restoring must dispatch both ARP and IPv6 NDP restoration frames
    v6_calls.clear()
    netops_probe._restore_all_remote_lan_quarantines()
    assert len(v6_calls) == 3
