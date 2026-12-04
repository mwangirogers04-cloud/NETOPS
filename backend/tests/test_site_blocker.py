from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database import Base, get_db
from backend.app.main import app
from backend.app.models.user import User
from backend.app.services.auth_service import create_access_token, hash_password
from backend.app.services.site_blocker import (
    MARKER_END,
    MARKER_START,
    apply_blocked_domains,
    build_hosts_content,
    expand_blocked_domains,
    normalize_block_domain,
    _is_safe_public_block_ip,
)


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
    db.add(
        User(
            username="netops_admin",
            email="admin@netops.local",
            hashed_password=hash_password("AdminPass@123"),
            role="admin",
            is_active=True,
            is_verified=True,
        )
    )
    db.commit()
    db.close()
    yield
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)


def admin_headers():
    token = create_access_token({"sub": "netops_admin", "role": "admin"})
    return {"Authorization": f"Bearer {token}"}


def test_normalize_and_expand_domains_protects_netops_and_localhost():
    assert normalize_block_domain("https://Betika.com/sports?x=1") == "betika.com"
    assert normalize_block_domain("api.netops.co.ke") == ""
    assert normalize_block_domain("netops.co.ke") == ""
    assert normalize_block_domain("localhost") == ""

    expanded = expand_blocked_domains(["betika.com", "www.tiktok.com"])
    for expected in (
        "betika.com",
        "www.betika.com",
        "ke.betika.com",
        "www.ke.betika.com",
        "m.betika.com",
        "tiktok.com",
        "www.tiktok.com",
    ):
        assert expected in expanded


def test_hosts_file_sync_adds_updates_and_removes_cleanly(tmp_path: Path):
    hosts_file = tmp_path / "hosts"
    original = "127.0.0.1 localhost\n::1 localhost\n"
    hosts_file.write_text(original, encoding="utf-8")

    res1 = apply_blocked_domains(
        ["betika.com", "tiktok.com"],
        force=True,
        hosts_path=hosts_file,
        enable_firewall=False,
    )
    assert res1["status"] == "applied"
    assert res1["hosts_ok"] is True
    text1 = hosts_file.read_text(encoding="utf-8")
    assert "127.0.0.1 localhost" in text1
    assert MARKER_START in text1
    assert "0.0.0.0 betika.com" in text1
    assert "0.0.0.0 www.betika.com" in text1
    assert ":: tiktok.com" in text1
    assert MARKER_END in text1

    # Unblock everything -> marker block removed completely, original content intact
    res2 = apply_blocked_domains(
        [],
        force=True,
        hosts_path=hosts_file,
        enable_firewall=False,
    )
    assert res2["hosts_ok"] is True
    text2 = hosts_file.read_text(encoding="utf-8")
    assert MARKER_START not in text2
    assert "betika.com" not in text2
    assert text2.strip() == original.strip()


def test_safe_public_ip_guardrail():
    assert _is_safe_public_block_ip("104.18.22.10") is True
    assert _is_safe_public_block_ip("127.0.0.1") is False
    assert _is_safe_public_block_ip("192.168.8.1") is False
    assert _is_safe_public_block_ip("10.0.0.1") is False
    assert _is_safe_public_block_ip("1.1.1.1") is False
    assert _is_safe_public_block_ip("8.8.8.8") is False


def test_block_unblock_and_blocked_domains_endpoint():
    r1 = client.post(
        "/web-activity/block-domain",
        json={"domain": "betika.com"},
        headers=admin_headers(),
    )
    assert r1.status_code == 200, r1.text
    assert "betika.com" in r1.json()["blocked_domains"]

    r2 = client.get("/web-activity/blocked-domains")
    assert r2.status_code == 200
    assert r2.json()["blocked_domains"] == ["betika.com"]
    assert r2.json()["count"] == 1

    r3 = client.post(
        "/web-activity/unblock-domain",
        json={"domain": "betika.com"},
        headers=admin_headers(),
    )
    assert r3.status_code == 200
    assert r3.json()["blocked_domains"] == []

    r4 = client.get("/web-activity/blocked-domains")
    assert r4.status_code == 200
    assert r4.json()["blocked_domains"] == []


def test_root_domain_collapsing_in_sessions_and_analytics():
    from backend.app.models.web_activity import WebActivityLog
    from backend.app.services.web_categorizer import extract_root_domain
    from backend.app.services.web_traffic_sniffer import (
        get_active_web_sessions,
        get_web_activity_analytics,
    )

    assert extract_root_domain("www.betika.com") == "betika.com"
    assert extract_root_domain("api.live.betika.com") == "betika.com"
    assert extract_root_domain("www.safaricom.co.ke") == "safaricom.co.ke"

    db = TestingSessionLocal()
    db.add_all([
        WebActivityLog(
            ip_address="192.168.8.47",
            hostname="kali",
            domain="www.betika.com",
            category="adult_gambling",
            protocol="DNS",
            action="monitored",
            hit_count=3,
        ),
        WebActivityLog(
            ip_address="192.168.8.47",
            hostname="kali",
            domain="api.betika.com",
            category="general",
            protocol="DNS",
            action="monitored",
            hit_count=4,
        ),
        WebActivityLog(
            ip_address="192.168.8.47",
            hostname="kali",
            domain="static.betika.com",
            category="general",
            protocol="TLS_SNI",
            action="monitored",
            hit_count=2,
        ),
    ])
    db.commit()

    sessions = get_active_web_sessions(db, minutes=15, include_idle_devices=False)
    assert len(sessions) == 1
    assert sessions[0]["domain"] == "betika.com"
    assert sessions[0]["hit_count"] == 9
    assert sessions[0]["category"] == "adult_gambling"

    analytics = get_web_activity_analytics(db, hours=24)
    assert len(analytics["top_domains"]) == 1
    assert analytics["top_domains"][0]["domain"] == "betika.com"
    assert analytics["top_domains"][0]["hits"] == 9
    db.close()
