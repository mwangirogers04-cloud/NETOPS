from unittest.mock import MagicMock, patch
from datetime import datetime, timezone
import pytest

from backend.app.models.device import Device
from backend.app.models.endpoint_update import EndpointUpdate
from backend.app.services.network_patch_scanner import (
    get_default_network,
    check_local_updates,
    probe_remote_network_host,
    assess_and_record_device_updates,
    scan_lan_for_updates,
)


def test_get_default_network_fallback():
    with patch("backend.app.services.network_patch_scanner.subprocess.run", side_effect=Exception("error")):
        net = get_default_network()
        assert net == "192.168.0.0/24"


def test_check_local_updates_parses_apt():
    mock_res = MagicMock()
    mock_res.stdout = "Listing...\nlinux-image-generic/noble-updates 6.8.0-31.31 amd64 [upgradable from: 6.8.0-22.22]\n"
    with patch("backend.app.services.network_patch_scanner.subprocess.run", return_value=mock_res):
        info = check_local_updates()
        assert info["operating_system"] == "Linux"
        assert info["update_status"] == "updates_available"
        assert info["pending_updates"] == 1


def test_check_local_updates_up_to_date():
    mock_res = MagicMock()
    mock_res.stdout = "Listing...\n"
    with patch("backend.app.services.network_patch_scanner.subprocess.run", return_value=mock_res):
        info = check_local_updates()
        assert info["update_status"] == "up_to_date"
        assert info["pending_updates"] == 0


def test_probe_remote_network_host_fingerprints_windows():
    probe = probe_remote_network_host(
        ip="192.168.0.102",
        vendor="Intel Corporate",
        hostname="DESKTOP-TEST",
    )
    assert probe["operating_system"] == "Windows"
    assert probe["hostname"] == "DESKTOP-TEST"


def test_assess_and_record_device_updates_for_local():
    db = MagicMock()
    device = Device(
        id=1,
        ip_address="192.168.0.101",
        mac_address="AA:BB:CC:DD:EE:01",
        hostname="kali",
        status="online",
    )
    with patch("backend.app.services.network_patch_scanner.check_local_updates", return_value={
        "operating_system": "Linux",
        "os_version": "6.0",
        "architecture": "x86_64",
        "update_status": "updates_available",
        "pending_updates": 5,
        "security_updates": None,
    }):
        res = assess_and_record_device_updates(
            device=device,
            db=db,
            local_ip="192.168.0.101",
            local_mac="AA:BB:CC:DD:EE:01",
        )
        assert res["update_status"] == "updates_available"
        assert res["pending_updates"] == 5
        db.add.assert_called_once()


def test_scan_lan_for_updates_workflow():
    db = MagicMock()
    dev1 = Device(
        id=1,
        ip_address="192.168.0.101",
        mac_address="AA:BB:CC:DD:EE:01",
        hostname="kali",
        status="online",
        device_type="computer",
    )
    dev2 = Device(
        id=2,
        ip_address="192.168.0.102",
        mac_address="AA:BB:CC:DD:EE:02",
        hostname="DESKTOP-REMOTE",
        status="online",
        device_type="computer",
    )

    with (
        patch("backend.app.services.network_patch_scanner.discover_devices", return_value=[]),
        patch("backend.app.services.network_patch_scanner.save_discovered_devices", return_value=[dev1, dev2]),
        patch("backend.app.services.network_patch_scanner.get_local_ip", return_value="192.168.0.101"),
        patch("backend.app.services.network_patch_scanner.get_local_mac", return_value="AA:BB:CC:DD:EE:01"),
        patch("backend.app.services.network_patch_scanner.assess_and_record_device_updates") as mock_assess,
        patch("backend.app.services.network_patch_scanner.create_event"),
    ):
        mock_assess.side_effect = [
            {"update_status": "updates_available"},
            {"update_status": "up_to_date"},
        ]
        result = scan_lan_for_updates("192.168.0.0/24", db)
        assert result["status"] == "completed"
        assert result["updates_available_count"] == 1
        assert result["up_to_date_count"] == 1
        assert result["machines_assessed"] == 2


def test_scan_lan_for_updates_strictly_scopes_online_and_network():
    db = MagicMock()
    # 1. Online device on target subnet 192.168.0.0/24
    dev_online_target = Device(
        id=10,
        ip_address="192.168.0.50",
        mac_address="AA:BB:CC:DD:EE:10",
        hostname="ONLINE-HOME-PC",
        status="online",
        network_name="Home Network",
    )
    # 2. Offline device on target subnet 192.168.0.0/24 (MUST BE EXCLUDED)
    dev_offline_target = Device(
        id=20,
        ip_address="192.168.0.60",
        mac_address="AA:BB:CC:DD:EE:20",
        hostname="OFFLINE-HOME-PC",
        status="offline",
        network_name="Home Network",
    )
    # 3. Online device on completely different subnet 192.168.88.0/24 (MUST BE EXCLUDED)
    dev_online_other = Device(
        id=30,
        ip_address="192.168.88.70",
        mac_address="AA:BB:CC:DD:EE:30",
        hostname="ONLINE-OFFICE-PC",
        status="online",
        network_name="Office Network",
    )

    # db.scalars().all() returns all candidate devices
    mock_scalars = MagicMock()
    mock_scalars.all.return_value = [dev_online_target, dev_offline_target, dev_online_other]
    db.scalars.return_value = mock_scalars

    with (
        patch("backend.app.services.network_patch_scanner.discover_devices", return_value=[]),
        patch("backend.app.services.network_patch_scanner.save_discovered_devices", return_value=[]),
        patch("backend.app.services.network_patch_scanner.get_local_ip", return_value="192.168.0.50"),
        patch("backend.app.services.network_patch_scanner.get_local_mac", return_value="AA:BB:CC:DD:EE:10"),
        patch("backend.app.services.network_patch_scanner.assess_and_record_device_updates") as mock_assess,
        patch("backend.app.services.network_patch_scanner.create_event"),
    ):
        mock_assess.return_value = {
            "device_id": 10,
            "hostname": "ONLINE-HOME-PC",
            "update_status": "up_to_date",
            "pending_updates": 0,
        }

        result = scan_lan_for_updates("192.168.0.0/24", db, network_name="Home Network")
        assert result["status"] == "completed"
        # Only 1 device (dev_online_target) must have been assessed!
        assert result["machines_assessed"] == 1
        assert len(result["devices"]) == 1
        assert result["devices"][0]["device_id"] == 10
        mock_assess.assert_called_once_with(
            device=dev_online_target,
            db=db,
            local_ip="192.168.0.50",
            local_mac="AA:BB:CC:DD:EE:10",
        )


def test_assess_and_record_device_updates_respects_completed_patch_job():
    from backend.app.models.patch_job import PatchJob
    db = MagicMock()
    device = Device(
        id=665,
        ip_address="192.168.0.10",
        mac_address="F0:1F:AF:F2:29:0A",
        hostname="Workstation-Office",
        status="online",
        device_type="computer",
    )
    completed_job = PatchJob(
        id=69,
        device_id=665,
        hostname="Workstation-Office",
        status="COMPLETED",
        mac_address="F0:1F:AF:F2:29:0A",
        ip_address="192.168.0.10",
    )
    mock_scalars = MagicMock()
    mock_scalars.all.return_value = []
    mock_scalars.first.return_value = completed_job
    db.scalars.return_value = mock_scalars

    res = assess_and_record_device_updates(
        device=device,
        db=db,
        local_ip="192.168.0.1",
        local_mac="AA:BB:CC:DD:EE:01",
    )
    assert res["update_status"] == "up_to_date"
    assert res["pending_updates"] == 0
    assert device.update_status == "up_to_date"
    assert device.pending_updates == 0


def test_assess_and_record_device_updates_phone_endpoints_default_up_to_date():
    db = MagicMock()
    phone = Device(
        id=667,
        ip_address="192.168.0.101",
        mac_address="BC:D0:74:F2:29:65",
        hostname="Phone-192-168-0-101",
        status="online",
        device_type="phone",
    )
    mock_scalars = MagicMock()
    mock_scalars.all.return_value = []
    mock_scalars.first.return_value = None
    db.scalars.return_value = mock_scalars

    res = assess_and_record_device_updates(
        device=phone,
        db=db,
        local_ip="192.168.0.1",
        local_mac="AA:BB:CC:DD:EE:01",
    )
    assert res["update_status"] == "up_to_date"
    assert res["pending_updates"] == 0
    assert phone.update_status == "up_to_date"
    assert phone.pending_updates == 0


def test_assess_and_record_device_updates_preserves_up_to_date_device():
    db = MagicMock()
    laptop = Device(
        id=666,
        ip_address="192.168.0.12",
        mac_address="3C:52:82:F2:29:0C",
        hostname="Host-Laptop",
        status="online",
        device_type="computer",
    )
    laptop.update_status = "up_to_date"
    laptop.pending_updates = 0
    mock_scalars = MagicMock()
    mock_scalars.all.return_value = []
    mock_scalars.first.return_value = None
    db.scalars.return_value = mock_scalars

    res = assess_and_record_device_updates(
        device=laptop,
        db=db,
        local_ip="192.168.0.1",
        local_mac="AA:BB:CC:DD:EE:01",
    )
    assert res["update_status"] == "up_to_date"
    assert res["pending_updates"] == 0
    assert laptop.update_status == "up_to_date"
    assert laptop.pending_updates == 0


def test_assess_does_not_overwrite_up_to_date_endpoint_with_fake_three_updates():
    """Clicking Scan LAN Updates hours/days after updating must NOT reset up_to_date (0) back to fake 3 updates."""
    db = MagicMock()
    laptop = Device(
        id=668,
        ip_address="192.168.0.109",
        mac_address="A4:4E:31:AD:0E:28",
        hostname="HOST-192-168-0-104",
        status="online",
        device_type="computer",
    )
    existing_ep = EndpointUpdate(
        id=10634,
        hostname="HOST-192-168-0-104",
        mac_address="A4:4E:31:AD:0E:28",
        ip_address="192.168.0.109",
        operating_system="Windows",
        os_version="11/10",
        architecture="AMD64",
        update_status="up_to_date",
        pending_updates=0,
        last_checked=datetime.now(timezone.utc),
    )
    mock_scalars = MagicMock()
    mock_scalars.all.return_value = [existing_ep]
    mock_scalars.first.return_value = None  # No recent PatchJob
    db.scalars.return_value = mock_scalars

    res = assess_and_record_device_updates(
        device=laptop,
        db=db,
        local_ip="192.168.0.111",
        local_mac="B4:B6:86:8A:69:02",
    )
    assert res["update_status"] == "up_to_date"
    assert res["pending_updates"] == 0
    assert existing_ep.update_status == "up_to_date"
    assert existing_ep.pending_updates == 0


def test_check_local_updates_filters_small_held_back_count():
    """Even 1-10 held-back apt packages must be filtered via apt-get -s upgrade so 0 installable reports up_to_date."""
    apt_list_res = MagicMock()
    apt_list_res.returncode = 0
    apt_list_res.stdout = (
        "Listing...\n"
        "pkg1/kali 1.2 amd64 [upgradable from: 1.1]\n"
        "pkg2/kali 2.0 amd64 [upgradable from: 1.9]\n"
        "pkg3/kali 3.0 amd64 [upgradable from: 2.8]\n"
    )
    apt_sim_res = MagicMock()
    apt_sim_res.returncode = 0
    apt_sim_res.stdout = (
        "Reading package lists...\n"
        "The following packages have been kept back:\n"
        "  pkg1 pkg2 pkg3\n"
        "0 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.\n"
    )
    with patch(
        "backend.app.services.network_patch_scanner.subprocess.run",
        side_effect=[apt_list_res, apt_sim_res],
    ):
        info = check_local_updates()
        assert info["update_status"] == "up_to_date"
        assert info["pending_updates"] == 0


def test_winrm_update_marks_failed_on_access_denied_instead_of_completed():
    """A WinRM update hitting E_ACCESSDENIED must be marked FAILED, never COMPLETED."""
    import sys
    import types
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from backend.app.database import Base
    from backend.app.models.patch_job import PatchJob
    from backend.app.services.patch_remediation_service import _run_remote_winrm_update

    eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)
    db = Session()
    try:
        job = PatchJob(
            hostname="WIN-PC",
            ip_address="192.168.0.109",
            mac_address="A4:4E:31:AD:0E:28",
            operating_system="Windows",
            action="INSTALL_ALL_UPDATES",
            status="PENDING",
        )
        db.add(job)
        db.commit()
        db.refresh(job)

        fake_res = MagicMock()
        fake_res.status_code = 0
        fake_res.std_out = b"WINRM_CONNECT_OK: Connected to Windows Host\nFOUND_COUNT: 1\nINSTALL_RESULT: \n"
        fake_res.std_err = b"Access is denied. (Exception from HRESULT: 0x80070005 (E_ACCESSDENIED))"

        fake_session = MagicMock()
        fake_session.run_ps.return_value = fake_res
        fake_winrm = types.SimpleNamespace(Session=MagicMock(return_value=fake_session))

        with patch.dict(sys.modules, {"winrm": fake_winrm}):
            _run_remote_winrm_update(db, job, "192.168.0.109", "Admin", "secret", 5985)

        db.refresh(job)
        assert job.status == "FAILED"
        assert job.error_message
    finally:
        db.close()
        Base.metadata.drop_all(bind=eng)


def test_winrm_update_marks_completed_when_system_task_installs_successfully():
    """A WinRM SYSTEM scheduled task that confirms FINAL_STATUS: INSTALLED_OK and REMAINING_COUNT: 0 marks COMPLETED."""
    import sys
    import types
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from backend.app.database import Base
    from backend.app.models.patch_job import PatchJob
    from backend.app.services.patch_remediation_service import _run_remote_winrm_update

    eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)
    db = Session()
    try:
        ep = EndpointUpdate(
            hostname="WIN-PC",
            ip_address="192.168.0.109",
            mac_address="A4:4E:31:AD:0E:28",
            operating_system="Windows",
            os_version="11",
            architecture="AMD64",
            update_status="updates_available",
            pending_updates=1,
            last_checked=datetime.now(timezone.utc),
        )
        job = PatchJob(
            hostname="WIN-PC",
            ip_address="192.168.0.109",
            mac_address="A4:4E:31:AD:0E:28",
            operating_system="Windows",
            action="INSTALL_ALL_UPDATES",
            status="PENDING",
        )
        db.add_all([ep, job])
        db.commit()
        db.refresh(job)

        fake_res = MagicMock()
        fake_res.status_code = 0
        fake_res.std_out = (
            b"WINRM_CONNECT_OK: Connected to Windows Host\n"
            b"FOUND_COUNT: 1\n"
            b"UPDATE_ITEM: Security Intelligence Update for Microsoft Defender - KB2267602\n"
            b"DOWNLOAD_RESULT: 2\n"
            b"INSTALL_RESULT: 2\n"
            b"REBOOT_REQUIRED: False\n"
            b"REMAINING_COUNT: 0\n"
            b"FINAL_STATUS: INSTALLED_OK\n"
        )
        fake_res.std_err = b""

        fake_session = MagicMock()
        fake_session.run_ps.return_value = fake_res
        fake_winrm = types.SimpleNamespace(Session=MagicMock(return_value=fake_session))

        with patch.dict(sys.modules, {"winrm": fake_winrm}):
            _run_remote_winrm_update(db, job, "192.168.0.109", "Admin", "secret", 5985)

        db.refresh(job)
        db.refresh(ep)
        assert job.status == "COMPLETED"
        assert job.progress_percent == 100
        assert ep.update_status == "up_to_date"
        assert ep.pending_updates == 0
    finally:
        db.close()
        Base.metadata.drop_all(bind=eng)


