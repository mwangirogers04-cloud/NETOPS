from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database import Base
from backend.app.models.device import Device
from backend.app.models.endpoint_update import EndpointUpdate
from backend.app.services.hostname_utils import (
    build_synthetic_hostname,
    is_ip_synthetic_hostname,
    is_synthetic_hostname,
    reconcile_all_device_hostname_ip_collisions,
    reconcile_hostname_for_ip,
)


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


def test_reconcile_hostname_for_ip_fixes_collisions_and_preserves_real_names():
    # Reported production collisions: HOST-192-168-0-101 @ .105 and HOST-192-168-0-104 @ .109
    assert (
        reconcile_hostname_for_ip(
            "HOST-192-168-0-101",
            "HOST-192-168-0-101",
            "192.168.0.105",
            device_type="computer",
            mac_address="B8:82:F2:B9:D1:DD",
        )
        == "HOST-192-168-0-105"
    )
    assert (
        reconcile_hostname_for_ip(
            "HOST-192-168-0-104",
            None,
            "192.168.0.109",
            device_type="computer",
            mac_address="A4:4E:31:AD:0E:28",
        )
        == "HOST-192-168-0-109"
    )
    assert (
        reconcile_hostname_for_ip(
            "Host-192-168-0-104",
            None,
            "192.168.0.109",
            mac_address="A4:4E:31:AD:0E:28",
        )
        == "HOST-192-168-0-109"
    )
    assert (
        reconcile_hostname_for_ip(
            "Phone-192-168-0-103",
            None,
            "192.168.0.114",
            device_type="phone",
            mac_address="86:39:DD:44:DC:E8",
        )
        == "Phone-192-168-0-114"
    )

    # Displaced offline device with cleared IP gets MAC-suffix name so it never collides with IP holder
    assert (
        reconcile_hostname_for_ip(
            "HOST-192-168-0-100",
            None,
            None,
            device_type="computer",
            mac_address="24:EE:9A:DB:5E:B6",
        )
        == "HOST-DB5EB6"
    )
    # Reconnecting later upgrades MAC-suffix fallback back to current IP
    assert (
        reconcile_hostname_for_ip(
            "HOST-DB5EB6",
            None,
            "192.168.0.115",
            device_type="computer",
            mac_address="24:EE:9A:DB:5E:B6",
        )
        == "HOST-192-168-0-115"
    )

    # Real hostnames must NEVER be treated as synthetic or overwritten by HOST-<ip>
    for real_name in ("DESKTOP-8N0NNSL", "Host-Laptop", "kali", "DEVICE-A", "OLD-DEVICE", "Router-Gateway"):
        assert is_ip_synthetic_hostname(real_name) is False
        assert is_synthetic_hostname(real_name) is False
        assert (
            reconcile_hostname_for_ip(
                real_name,
                "HOST-192-168-0-105",
                "192.168.0.105",
            )
            == real_name
        )

    # Real incoming hostname upgrades existing synthetic name
    assert (
        reconcile_hostname_for_ip(
            "HOST-192-168-0-105",
            "DESKTOP-WIN11",
            "192.168.0.105",
        )
        == "DESKTOP-WIN11"
    )


def test_save_discovered_devices_heals_stale_synthetic_hostname_and_endpoint_update(db_session):
    from backend.app.services.discovery import save_discovered_devices

    dev_421 = Device(
        mac_address="B8:82:F2:B9:D1:DD",
        ip_address="192.168.0.105",
        hostname="HOST-192-168-0-101",
        vendor="WNC",
        device_type="computer",
        network_name="Home Network",
        approval_status="approved",
        enforcement_status="allowed",
        internet_access_authorized=True,
        vlan_id=20,
        status="online",
    )
    dev_411 = Device(
        mac_address="A4:4E:31:AD:0E:28",
        ip_address="192.168.0.104",
        hostname="HOST-192-168-0-104",
        vendor="Intel Corporate",
        device_type="computer",
        network_name="Home Network",
        approval_status="approved",
        enforcement_status="allowed",
        internet_access_authorized=True,
        vlan_id=20,
        status="online",
    )
    displaced_synth = Device(
        mac_address="BE:E7:AB:28:06:55",
        ip_address="192.168.0.109",
        hostname="Phone-192-168-0-109",
        device_type="phone",
        network_name="Home Network",
        status="offline",
    )
    ep_421 = EndpointUpdate(
        hostname="HOST-192-168-0-101",
        mac_address="B8:82:F2:B9:D1:DD",
        ip_address="192.168.0.105",
        machine_id="B882F2B9D1DD",
        operating_system="Windows",
        os_version="11/10",
        architecture="AMD64",
        update_status="updates_available",
        pending_updates=3,
        last_checked=datetime.now(timezone.utc),
    )
    ep_411 = EndpointUpdate(
        hostname="HOST-192-168-0-104",
        mac_address="A4:4E:31:AD:0E:28",
        ip_address="192.168.0.104",
        machine_id="112233445566",
        operating_system="Windows",
        os_version="11/10",
        architecture="AMD64",
        update_status="up_to_date",
        pending_updates=0,
        last_checked=datetime.now(timezone.utc),
    )
    db_session.add_all([dev_421, dev_411, displaced_synth, ep_421, ep_411])
    db_session.commit()

    # Even if an agent sends a stale synthetic hostname ("HOST-192-168-0-101") alongside the new IP,
    # save_discovered_devices must reconcile both Device and EndpointUpdate to the real IP.
    discovered = [
        {
            "mac_address": "B8:82:F2:B9:D1:DD",
            "ip_address": "192.168.0.105",
            "hostname": "HOST-192-168-0-101",
            "vendor": "WNC",
            "device_type": "computer",
        },
        {
            "mac_address": "A4:4E:31:AD:0E:28",
            "ip_address": "192.168.0.109",
            "hostname": "HOST-192-168-0-104",
            "vendor": "Intel Corporate",
            "device_type": "computer",
        },
    ]

    with (
        patch("backend.app.services.discovery.is_sophos_configured", return_value=False),
        patch("backend.app.services.discovery.enforce_device_access"),
        patch("backend.app.services.discovery.restore_device_l2"),
    ):
        save_discovered_devices(discovered, db_session, network_name="Home Network", mark_missing_offline=False)

    db_session.refresh(dev_421)
    db_session.refresh(dev_411)
    db_session.refresh(displaced_synth)
    db_session.refresh(ep_421)
    db_session.refresh(ep_411)

    assert dev_421.ip_address == "192.168.0.105"
    assert dev_421.hostname == "Wnc-PC-192-168-0-105"
    assert ep_421.ip_address == "192.168.0.105"
    assert ep_421.hostname == "Wnc-PC-192-168-0-105"

    assert dev_411.ip_address == "192.168.0.109"
    assert dev_411.hostname == "Intel-PC-192-168-0-109"
    assert ep_411.ip_address == "192.168.0.109"
    assert ep_411.hostname == "Intel-PC-192-168-0-109"
    assert ep_411.machine_id == "A44E31AD0E28"

    # Displaced offline device had its IP cleared and synthetic hostname disambiguated by MAC
    assert displaced_synth.ip_address is None
    assert displaced_synth.hostname == "Phone-280655"


def test_endpoint_health_monitor_syncs_synthetic_hostname_and_endpoint_update(db_session, monkeypatch):
    from backend.app.services import endpoint_health_monitor as monitor

    dev_411 = Device(
        mac_address="A4:4E:31:AD:0E:28",
        ip_address="192.168.0.104",
        hostname="HOST-192-168-0-104",
        vendor="Intel Corporate",
        device_type="computer",
        network_name="Home Network",
        status="online",
        approval_status="approved",
        enforcement_status="allowed",
        internet_access_authorized=True,
        vlan_id=20,
    )
    dev_421 = Device(
        mac_address="B8:82:F2:B9:D1:DD",
        ip_address=None,
        hostname="HOST-192-168-0-101",
        vendor="WNC",
        device_type="computer",
        network_name="Home Network",
        status="offline",
        approval_status="approved",
        enforcement_status="allowed",
        internet_access_authorized=True,
        vlan_id=20,
    )
    ep_411 = EndpointUpdate(
        hostname="HOST-192-168-0-104",
        mac_address="A4:4E:31:AD:0E:28",
        ip_address="192.168.0.104",
        machine_id="A44E31AD0E28",
        operating_system="Windows",
        os_version="11/10",
        architecture="AMD64",
        update_status="up_to_date",
        pending_updates=0,
        last_checked=datetime.now(timezone.utc),
    )
    ep_421 = EndpointUpdate(
        hostname="HOST-192-168-0-101",
        mac_address="B8:82:F2:B9:D1:DD",
        ip_address="192.168.0.101",
        machine_id="B882F2B9D1DD",
        operating_system="Windows",
        os_version="11/10",
        architecture="AMD64",
        update_status="updates_available",
        pending_updates=3,
        last_checked=datetime.now(timezone.utc),
    )
    db_session.add_all([dev_411, dev_421, ep_411, ep_421])
    db_session.commit()

    # Keep session open across _run_endpoint_health_cycle_sync so we can inspect rows
    orig_close = db_session.close
    monkeypatch.setattr(db_session, "close", lambda: None)
    monkeypatch.setattr(monitor, "SessionLocal", lambda: db_session)
    monkeypatch.setattr(monitor, "_is_cloud_host", lambda: False)
    monkeypatch.setattr(monitor, "reconcile_dual_interface_devices", lambda *a, **kw: None)

    fake_arp = MagicMock()
    fake_arp.returncode = 0
    fake_arp.stdout = (
        "192.168.0.109\tA4:4E:31:AD:0E:28\tIntel Corporate\n"
        "192.168.0.105\tB8:82:F2:B9:D1:DD\tWNC\n"
    )

    try:
        with (
            patch("backend.app.services.endpoint_health_monitor.subprocess.run", return_value=fake_arp),
            patch("backend.app.services.endpoint_health_monitor.restore_device_l2"),
            patch("backend.app.services.endpoint_health_monitor.enforce_device_access"),
        ):
            monitor._run_endpoint_health_cycle_sync()

        db_session.refresh(dev_411)
        db_session.refresh(dev_421)
        db_session.refresh(ep_411)
        db_session.refresh(ep_421)

        assert dev_411.ip_address == "192.168.0.109"
        assert dev_411.hostname == "Intel-PC-192-168-0-109"
        assert ep_411.ip_address == "192.168.0.109"
        assert ep_411.hostname == "Intel-PC-192-168-0-109"

        assert dev_421.ip_address == "192.168.0.105"
        assert dev_421.hostname == "Wnc-PC-192-168-0-105"
        assert ep_421.ip_address == "192.168.0.105"
        assert ep_421.hostname == "Wnc-PC-192-168-0-105"
    finally:
        monkeypatch.setattr(db_session, "close", orig_close)


def test_network_patch_scanner_prevents_cross_mac_endpoint_update_hijack(db_session):
    from backend.app.services.network_patch_scanner import assess_and_record_device_updates

    # Machine A previously held 192.168.0.105 and had an EndpointUpdate row
    ep_a = EndpointUpdate(
        hostname="DESKTOP-MACHINE-A",
        mac_address="AA:AA:AA:AA:AA:01",
        ip_address="192.168.0.105",
        machine_id="AAAAAAAAAAAA",
        operating_system="Windows",
        os_version="11/10",
        architecture="AMD64",
        update_status="up_to_date",
        pending_updates=0,
        last_checked=datetime.now(timezone.utc),
    )
    # Machine B (different MAC) now has 192.168.0.105 with a stale synthetic hostname
    dev_b = Device(
        mac_address="BB:BB:BB:BB:BB:02",
        ip_address="192.168.0.105",
        hostname="HOST-192-168-0-101",
        vendor="Intel Corporate",
        device_type="computer",
        status="online",
    )
    db_session.add_all([ep_a, dev_b])
    db_session.commit()

    with patch(
        "backend.app.services.network_patch_scanner.probe_remote_network_host",
        return_value={
            "hostname": None,
            "operating_system": "Windows",
            "os_version": "11/10",
            "open_ports": [],
        },
    ):
        res = assess_and_record_device_updates(
            device=dev_b,
            db=db_session,
            local_ip="192.168.0.1",
            local_mac="CC:CC:CC:CC:CC:03",
        )
    db_session.commit()

    # Machine B got its own EndpointUpdate with synced hostname HOST-192-168-0-105
    assert res["hostname"] == "HOST-192-168-0-105"
    db_session.refresh(dev_b)
    assert dev_b.hostname == "HOST-192-168-0-105"

    # Machine A's EndpointUpdate row must NOT have been hijacked or overwritten
    db_session.refresh(ep_a)
    assert ep_a.mac_address == "AA:AA:AA:AA:AA:01"
    assert ep_a.hostname == "DESKTOP-MACHINE-A"

    all_eps = db_session.query(EndpointUpdate).all()
    assert len(all_eps) == 2


def test_get_endpoint_updates_reconciles_display_and_blocks_cross_mac_linking(db_session):
    from backend.app.api.endpoint_updates import get_endpoint_updates

    dev_421 = Device(
        mac_address="B8:82:F2:B9:D1:DD",
        ip_address="192.168.0.105",
        hostname="HOST-192-168-0-101",
        device_type="computer",
        network_name="Home Network",
        status="online",
    )
    dev_411 = Device(
        mac_address="A4:4E:31:AD:0E:28",
        ip_address="192.168.0.109",
        hostname="HOST-192-168-0-104",
        device_type="computer",
        network_name="Home Network",
        status="online",
    )
    ep_421 = EndpointUpdate(
        hostname="HOST-192-168-0-101",
        mac_address="B8:82:F2:B9:D1:DD",
        ip_address="192.168.0.101",
        machine_id="B882F2B9D1DD",
        operating_system="Windows",
        os_version="11/10",
        architecture="AMD64",
        update_status="updates_available",
        pending_updates=3,
        last_checked=datetime.now(timezone.utc),
    )
    ep_411 = EndpointUpdate(
        hostname="HOST-192-168-0-104",
        mac_address="A4:4E:31:AD:0E:28",
        ip_address="192.168.0.104",
        machine_id="A44E31AD0E28",
        operating_system="Windows",
        os_version="11/10",
        architecture="AMD64",
        update_status="up_to_date",
        pending_updates=0,
        last_checked=datetime.now(timezone.utc),
    )
    # Offline MAC still carrying 192.168.0.105 must NOT hijack dev_421's row
    ep_foreign_offline = EndpointUpdate(
        hostname="OLD-OFFLINE-PC",
        mac_address="DE:AD:BE:EF:00:01",
        ip_address="192.168.0.105",
        machine_id="DEADBEEF0001",
        operating_system="Linux",
        os_version="6.0",
        architecture="x86_64",
        update_status="updates_available",
        pending_updates=99,
        last_checked=datetime.now(timezone.utc),
    )
    db_session.add_all([dev_421, dev_411, ep_421, ep_411, ep_foreign_offline])
    db_session.commit()

    with patch.dict("os.environ", {"PYTEST_CURRENT_TEST": ""}):
        rows = get_endpoint_updates(online_only=True, current_user=None, db=db_session)

    by_mac = {r["mac_address"]: r for r in rows}
    assert set(by_mac.keys()) == {"B8:82:F2:B9:D1:DD", "A4:4E:31:AD:0E:28"}
    assert by_mac["B8:82:F2:B9:D1:DD"]["hostname"] == "HOST-192-168-0-105"
    assert by_mac["B8:82:F2:B9:D1:DD"]["ip_address"] == "192.168.0.105"
    assert by_mac["A4:4E:31:AD:0E:28"]["hostname"] == "HOST-192-168-0-109"
    assert by_mac["A4:4E:31:AD:0E:28"]["ip_address"] == "192.168.0.109"


def test_cloud_sync_merge_and_kernel_neigh_priority():
    from agent.cloud_sync import _get_quick_kernel_devices, _merge_quick_and_cached_devices

    cached = [
        {
            "mac_address": "B8:82:F2:B9:D1:DD",
            "ip_address": "192.168.0.101",
            "hostname": "HOST-192-168-0-101",
            "device_type": "computer",
            "status": "online",
        },
        {
            "mac_address": "AA:BB:CC:DD:EE:01",
            "ip_address": "192.168.0.102",
            "hostname": "DESKTOP-REAL",
            "device_type": "computer",
            "status": "online",
        },
    ]
    quick = [
        {
            "mac_address": "B8:82:F2:B9:D1:DD",
            "ip_address": "192.168.0.105",
            "hostname": "HOST-192-168-0-105",
            "status": "online",
        },
        {
            "mac_address": "AA:BB:CC:DD:EE:01",
            "ip_address": "192.168.0.108",
            "hostname": "HOST-192-168-0-108",
            "status": "online",
        },
    ]

    merged = _merge_quick_and_cached_devices(cached, quick, set())
    by_mac = {d["mac_address"]: d for d in merged}

    # Synthetic hostname must sync to new IP, and cached dict must not be mutated
    assert by_mac["B8:82:F2:B9:D1:DD"]["ip_address"] == "192.168.0.105"
    assert by_mac["B8:82:F2:B9:D1:DD"]["hostname"] == "HOST-192-168-0-105"
    assert cached[0]["ip_address"] == "192.168.0.101"

    # Real hostname must NOT be clobbered by quick neigh's HOST-192-168-0-108
    assert by_mac["AA:BB:CC:DD:EE:01"]["ip_address"] == "192.168.0.108"
    assert by_mac["AA:BB:CC:DD:EE:01"]["hostname"] == "DESKTOP-REAL"

    # Kernel neighbor parser must prefer REACHABLE over STALE for the same MAC
    neigh_out = (
        "192.168.0.101 dev wlan0 lladdr b8:82:f2:b9:d1:dd STALE\n"
        "192.168.0.105 dev wlan0 lladdr b8:82:f2:b9:d1:dd REACHABLE\n"
        "192.168.0.109 dev eth0 lladdr be:e7:ab:28:06:55 STALE\n"
        "192.168.0.109 dev eth0 lladdr a4:4e:31:ad:0e:28 REACHABLE\n"
    )
    mock_res = MagicMock(stdout=neigh_out, returncode=0)
    with patch("agent.cloud_sync.subprocess.run", return_value=mock_res):
        qdevs = _get_quick_kernel_devices()

    q_by_mac = {d["mac_address"]: d for d in qdevs}
    assert q_by_mac["B8:82:F2:B9:D1:DD"]["ip_address"] == "192.168.0.105"
    assert q_by_mac["B8:82:F2:B9:D1:DD"]["hostname"] == "HOST-192-168-0-105"
    assert "A4:4E:31:AD:0E:28" in q_by_mac
    assert q_by_mac["A4:4E:31:AD:0E:28"]["ip_address"] == "192.168.0.109"
    assert "BE:E7:AB:28:06:55" not in q_by_mac


def test_reconcile_all_device_hostname_ip_collisions_repairs_existing_db(db_session):
    d410 = Device(
        mac_address="2C:C8:1B:EA:E5:E2",
        ip_address="192.168.0.100",
        hostname="HOST-192-168-0-100",
        device_type="access_point",
        network_name="Home Network",
        status="online",
    )
    d411 = Device(
        mac_address="A4:4E:31:AD:0E:28",
        ip_address="192.168.0.109",
        hostname="HOST-192-168-0-104",
        device_type="computer",
        network_name="Home Network",
        status="online",
    )
    d421 = Device(
        mac_address="B8:82:F2:B9:D1:DD",
        ip_address="192.168.0.105",
        hostname="HOST-192-168-0-101",
        device_type="computer",
        network_name="Home Network",
        status="online",
    )
    d422 = Device(
        mac_address="24:EE:9A:DB:5E:B6",
        ip_address=None,
        hostname="HOST-192-168-0-100",
        device_type="computer",
        network_name="Home Network",
        status="offline",
    )
    ep10634 = EndpointUpdate(
        hostname="HOST-192-168-0-104",
        mac_address="A4:4E:31:AD:0E:28",
        ip_address="192.168.0.109",
        machine_id="112233445566",
        operating_system="Windows",
        os_version="11/10",
        architecture="AMD64",
        update_status="up_to_date",
        pending_updates=0,
        last_checked=datetime.now(timezone.utc),
    )
    ep10641 = EndpointUpdate(
        hostname="HOST-192-168-0-101",
        mac_address="B8:82:F2:B9:D1:DD",
        ip_address="192.168.0.105",
        machine_id="B882F2B9D1DD",
        operating_system="Windows",
        os_version="11/10",
        architecture="AMD64",
        update_status="updates_available",
        pending_updates=3,
        last_checked=datetime.now(timezone.utc),
    )
    db_session.add_all([d410, d411, d421, d422, ep10634, ep10641])
    db_session.commit()

    stats = reconcile_all_device_hostname_ip_collisions(db_session)
    db_session.commit()

    assert stats["devices_updated"] == 3
    assert stats["endpoints_updated"] == 2

    db_session.refresh(d410)
    db_session.refresh(d411)
    db_session.refresh(d421)
    db_session.refresh(d422)
    db_session.refresh(ep10634)
    db_session.refresh(ep10641)

    assert d410.hostname == "HOST-192-168-0-100"
    assert d411.hostname == "HOST-192-168-0-109"
    assert d421.hostname == "HOST-192-168-0-105"
    assert d422.hostname == "HOST-DB5EB6"
    assert ep10634.hostname == "HOST-192-168-0-109"
    assert ep10634.machine_id == "A44E31AD0E28"
    assert ep10641.hostname == "HOST-192-168-0-105"
