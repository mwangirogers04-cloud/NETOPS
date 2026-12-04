import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database import Base, get_db
from backend.app.main import app
from backend.app.models.device import Device
from backend.app.models.event import Event
from backend.app.models.user import User
from backend.app.services.auth_service import create_access_token, hash_password


TEST_DB_URL = "sqlite:///:memory:"
engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


client = TestClient(app)


@pytest.fixture(autouse=True)
def setup_database():
    Base.metadata.create_all(bind=engine)
    app.dependency_overrides[get_db] = override_get_db

    db = TestingSessionLocal()
    db.add_all([
        User(
            username="dev_admin",
            email="dev@netops.local",
            hashed_password=hash_password("DevPass@123"),
            role="super_admin",
            is_active=True,
            is_verified=True,
        ),
        User(
            username="netops_admin",
            email="admin@netops.local",
            hashed_password=hash_password("AdminPass@123"),
            role="admin",
            is_active=True,
            is_verified=True,
        ),
        User(
            username="normal_user",
            email="user@netops.local",
            hashed_password=hash_password("UserPass@123"),
            role="user",
            is_active=True,
            is_verified=True,
        ),
    ])
    db.commit()
    db.close()

    yield
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)


def get_auth_headers(role: str = "admin"):
    if role == "super_admin":
        token = create_access_token({"sub": "dev_admin", "role": "super_admin"})
    elif role == "admin":
        token = create_access_token({"sub": "netops_admin", "role": "admin"})
    else:
        token = create_access_token({"sub": "normal_user", "role": "user"})
    return {"Authorization": f"Bearer {token}"}


def seed_devices():
    db = TestingSessionLocal()
    d1 = Device(
        hostname="PC-PENDING-1",
        ip_address="192.168.10.11",
        mac_address="AA:BB:CC:00:00:01",
        device_type="computer",
        vlan_id=90,
        approval_status="pending",
        internet_access_authorized=False,
        enforcement_status="quarantined",
        status="online",
    )
    d2 = Device(
        hostname="PC-PENDING-2",
        ip_address="192.168.10.12",
        mac_address="AA:BB:CC:00:00:02",
        device_type="printer",
        vlan_id=90,
        approval_status="pending",
        internet_access_authorized=False,
        enforcement_status="quarantined",
        status="online",
    )
    d3 = Device(
        hostname="PC-ALREADY-ONLINE",
        ip_address="192.168.10.13",
        mac_address="AA:BB:CC:00:00:03",
        device_type="computer",
        vlan_id=20,
        approval_status="approved",
        internet_access_authorized=True,
        enforcement_status="allowed",
        status="online",
    )
    db.add_all([d1, d2, d3])
    db.commit()
    ids = [d1.id, d2.id, d3.id]
    db.close()
    return ids


def test_bulk_approve_approves_pending_and_preserves_already_approved():
    d1_id, d2_id, d3_id = seed_devices()

    resp = client.post(
        "/devices/bulk-approve",
        json={"device_ids": [d1_id, d2_id, d3_id]},
        headers=get_auth_headers("admin"),
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "bulk_approved"
    assert data["approved_count"] == 2
    assert data["already_approved_count"] == 1
    assert set(data["approved_ids"]) == {d1_id, d2_id}
    assert data["already_approved_ids"] == [d3_id]

    db = TestingSessionLocal()
    d1 = db.get(Device, d1_id)
    d2 = db.get(Device, d2_id)
    d3 = db.get(Device, d3_id)

    assert d1.approval_status == "approved"
    assert d1.internet_access_authorized is False
    assert d1.enforcement_status == "quarantined"
    assert d1.vlan_id == 20

    assert d2.approval_status == "approved"
    assert d2.internet_access_authorized is False
    assert d2.enforcement_status == "quarantined"
    assert d2.vlan_id == 40

    # Already approved device must keep its internet access intact
    assert d3.approval_status == "approved"
    assert d3.internet_access_authorized is True
    assert d3.enforcement_status == "allowed"

    bulk_events = db.scalars(
        select(Event).where(Event.event_type == "devices_bulk_approved")
    ).all()
    assert len(bulk_events) == 1
    db.close()


def test_bulk_allow_authorizes_approved_and_skips_unapproved():
    d1_id, d2_id, d3_id = seed_devices()

    # Approve only d1 first
    approve_resp = client.post(
        "/devices/bulk-approve",
        json={"device_ids": [d1_id]},
        headers=get_auth_headers("admin"),
    )
    assert approve_resp.status_code == 200

    # Now bulk-allow both d1 (approved) and d2 (still pending)
    allow_resp = client.post(
        "/devices/bulk-allow",
        json={"device_ids": [d1_id, d2_id]},
        headers=get_auth_headers("admin"),
    )
    assert allow_resp.status_code == 200, allow_resp.text
    data = allow_resp.json()
    assert data["status"] == "bulk_allowed"
    assert data["allowed_count"] == 1
    assert data["skipped_unapproved_count"] == 1
    assert data["allowed_ids"] == [d1_id]
    assert data["skipped_unapproved_ids"] == [d2_id]

    db = TestingSessionLocal()
    d1 = db.get(Device, d1_id)
    d2 = db.get(Device, d2_id)
    assert d1.internet_access_authorized is True
    assert d1.enforcement_status == "allowed"
    assert d2.approval_status == "pending"
    assert d2.internet_access_authorized is False
    db.close()


def test_bulk_allow_rejects_when_all_selected_are_unapproved():
    d1_id, d2_id, _ = seed_devices()

    resp = client.post(
        "/devices/bulk-allow",
        json={"device_ids": [d1_id, d2_id]},
        headers=get_auth_headers("admin"),
    )
    assert resp.status_code == 400
    assert "approved" in resp.json()["detail"].lower()


def test_bulk_actions_require_admin_role_and_non_empty_ids():
    d1_id, _, _ = seed_devices()

    # Standard user forbidden
    resp = client.post(
        "/devices/bulk-approve",
        json={"device_ids": [d1_id]},
        headers=get_auth_headers("user"),
    )
    assert resp.status_code == 403

    resp2 = client.post(
        "/devices/bulk-allow",
        json={"device_ids": [d1_id]},
        headers=get_auth_headers("user"),
    )
    assert resp2.status_code == 403

    # Empty device_ids returns 400
    resp3 = client.post(
        "/devices/bulk-approve",
        json={"device_ids": []},
        headers=get_auth_headers("admin"),
    )
    assert resp3.status_code == 400

    resp4 = client.post(
        "/devices/bulk-allow",
        json={"device_ids": []},
        headers=get_auth_headers("admin"),
    )
    assert resp4.status_code == 400


def test_current_network_prioritizes_live_agent_subnet_over_stale_query_subnet(monkeypatch):
    db = TestingSessionLocal()
    old_dev = Device(
        hostname="OLD-SUBNET-PC",
        ip_address="192.168.0.55",
        mac_address="AA:BB:CC:11:00:01",
        device_type="computer",
        vlan_id=20,
        approval_status="approved",
        internet_access_authorized=True,
        enforcement_status="allowed",
        status="online",
    )
    new_dev = Device(
        hostname="NEW-SUBNET-PC",
        ip_address="192.168.8.47",
        mac_address="AA:BB:CC:11:00:02",
        device_type="computer",
        vlan_id=20,
        approval_status="approved",
        internet_access_authorized=True,
        enforcement_status="allowed",
        status="online",
    )
    db.add_all([old_dev, new_dev])
    db.commit()
    db.close()

    from backend.app.api import devices as devices_api

    monkeypatch.setattr(
        devices_api,
        "get_online_agents",
        lambda **kwargs: [
            {
                "agent_id": "sync-kali",
                "default_network": "192.168.8.0/24",
                "interfaces": [{"interface": "wlan0", "network": "192.168.8.0/24"}],
            }
        ],
    )

    resp = client.get(
        "/devices/?scope=all&network_name=current&subnet=192.168.0.0/24",
        headers=get_auth_headers("admin"),
    )
    assert resp.status_code == 200, resp.text
    ips = [d["ip_address"] for d in resp.json()]
    assert "192.168.8.47" in ips
    assert "192.168.0.55" not in ips
