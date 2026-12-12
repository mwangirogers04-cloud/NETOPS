from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from agent import host_firewall
from backend.app.database import Base, get_db
from backend.app.main import app
from backend.app.models.user import User
from backend.app.services.auth_service import get_current_user, get_optional_current_user
from backend.app.services.firewall_engine import (
    classify_quick_block_input,
    normalize_rule_fields,
)


def _make_test_db():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return TestingSessionLocal


def _fake_standard_user():
    return User(
        id=42,
        username="connected_user",
        email="user@example.com",
        hashed_password="x",
        role="user",
        is_active=True,
        is_verified=True,
    )


def test_quick_block_smart_classification():
    assert classify_quick_block_input("https://www.YouTube.com/watch?v=123")["rule_type"] == "domain"
    assert classify_quick_block_input("https://www.YouTube.com/watch?v=123")["target"] == "youtube.com"

    ip_res = classify_quick_block_input("185.220.101.0/24")
    assert ip_res["rule_type"] == "ip"
    assert ip_res["target"] == "185.220.101.0/24"

    pub_ip = classify_quick_block_input("185.220.101.4")
    assert pub_ip["rule_type"] == "ip"
    assert pub_ip["target"] == "185.220.101.4"

    lan_dev = classify_quick_block_input("192.168.0.55")
    assert lan_dev["rule_type"] == "device"
    assert lan_dev["target"] == "192.168.0.55"

    mac_dev = classify_quick_block_input("aa-bb-cc-dd-ee-ff")
    assert mac_dev["rule_type"] == "device"
    assert mac_dev["target"] == "AA:BB:CC:DD:EE:FF"

    port_res = classify_quick_block_input("tcp:3389")
    assert port_res["rule_type"] == "port"
    assert port_res["target"] == "3389"
    assert port_res["protocol"] == "tcp"

    range_res = classify_quick_block_input("6881-6889")
    assert range_res["rule_type"] == "port"
    assert range_res["target"] == "6881-6889"

    alias_res = classify_quick_block_input("rdp")
    assert alias_res["rule_type"] == "port"
    assert alias_res["target"] == "3389"
    assert alias_res["protocol"] == "tcp"

    cat_res = classify_quick_block_input("social_media")
    assert cat_res["rule_type"] == "category"
    assert cat_res["target"] == "social_media"


def test_firewall_safety_guardrails():
    for dangerous in ("127.0.0.1", "0.0.0.0/0", "1.1.1.1", "localhost", "api.netops.co.ke"):
        with pytest.raises(ValueError):
            classify_quick_block_input(dangerous)

    with pytest.raises(ValueError):
        normalize_rule_fields("port", "99999")


def test_unified_firewall_api_end_to_end():
    TestingSessionLocal = _make_test_db()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    user = _fake_standard_user()
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_optional_current_user] = lambda: user

    try:
        client = TestClient(app)

        # 1. Any connected standard user can Quick-Block a domain, port, and IP subnet
        r1 = client.post("/firewall/rules/quick-block", json={"target": "tiktok.com"})
        assert r1.status_code == 201, r1.text
        d1 = r1.json()
        assert d1["detected_type"] == "domain"
        assert d1["rule"]["target"] == "tiktok.com"
        assert d1["rule"]["created_by"] == "connected_user"

        r2 = client.post("/firewall/rules/quick-block", json={"target": "tcp:3389"})
        assert r2.status_code == 201, r2.text
        assert r2.json()["detected_type"] == "port"
        rule2_id = r2.json()["rule"]["id"]

        r3 = client.post("/firewall/rules/quick-block", json={"target": "185.220.101.0/24"})
        assert r3.status_code == 201, r3.text
        assert r3.json()["detected_type"] == "ip"

        # 2. List rules and inspect summary
        lst = client.get("/firewall/rules")
        assert lst.status_code == 200
        body = lst.json()
        assert body["summary"]["total_rules"] == 3
        assert body["summary"]["active_blocks"] == 3
        assert "tiktok.com" in [r["target"] for r in body["rules"]]

        # 3. Toggle a 1-Click Preset (Social Media)
        p_on = client.post(
            "/firewall/rules/presets/toggle",
            json={"preset_id": "preset_social_media", "enabled": True},
        )
        assert p_on.status_code == 200
        assert p_on.json()["enabled"] is True

        # 4. Agent pulls versioned rule bundle
        bundle_res = client.get("/firewall/agent-rules")
        assert bundle_res.status_code == 200
        bundle = bundle_res.json()
        assert bundle["version"]
        assert "tiktok.com" in bundle["block_domains"]
        assert "facebook.com" in bundle["block_domains"]  # expanded from social_media preset
        assert any(r["rule_type"] == "port" and r["target"] == "3389" for r in bundle["rules"])

        # 5. Agent acknowledges sync -> shows up as SYNCED in agents-status
        ack = client.post(
            "/firewall/agent-ack",
            json={
                "agent_id": "laptop-test-01",
                "hostname": "dev-laptop",
                "ip_address": "192.168.0.77",
                "os_name": "Linux 6.12",
                "rules_version": bundle["version"],
                "applied_count": 42,
                "status": "enforced",
            },
        )
        assert ack.status_code == 200

        st = client.get("/firewall/agents-status")
        assert st.status_code == 200
        agents = st.json()["agents"]
        assert len(agents) == 1
        assert agents[0]["in_sync"] is True
        assert agents[0]["hostname"] == "dev-laptop"

        # 6. Pause and delete rule
        upd = client.patch(f"/firewall/rules/{rule2_id}", json={"enabled": False})
        assert upd.status_code == 200
        assert upd.json()["rule"]["enabled"] is False

        dl = client.delete(f"/firewall/rules/{rule2_id}")
        assert dl.status_code == 200
        assert dl.json()["status"] == "deleted"
    finally:
        app.dependency_overrides.clear()


def test_agent_apply_firewall_rules_cross_platform(tmp_path):
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    bundle = {
        "version": "abc123def456",
        "block_domains": ["youtube.com", "tiktok.com"],
        "allow_domains": [],
        "rules": [
            {"id": 1, "rule_type": "port", "target": "3389", "protocol": "tcp", "direction": "both", "action": "block"},
            {"id": 2, "rule_type": "ip", "target": "185.220.101.4", "protocol": "any", "direction": "outbound", "action": "block"},
        ],
    }

    host_firewall._last_applied_rules_version = None
    with (
        patch.object(host_firewall, "_get_hosts_path", return_value=str(hosts_file)),
        patch.object(host_firewall, "_flush_os_dns_cache"),
        patch.object(host_firewall, "_run_cmd", return_value=(True, "")) as mock_cmd,
        patch("platform.system", return_value="Linux"),
    ):
        res = host_firewall.apply_firewall_rules(bundle, server_url="http://192.168.0.13:8000")
        assert res["status"] == "enforced"
        assert res["domains_count"] == 2
        assert res["network_rules_applied"] >= 4
        assert mock_cmd.called

        content = hosts_file.read_text(encoding="utf-8")
        assert "0.0.0.0 youtube.com" in content
        assert "0.0.0.0 www.tiktok.com" in content

        # Calling again with same version is a fast no-op
        res2 = host_firewall.apply_firewall_rules(bundle, server_url="http://192.168.0.13:8000")
        assert res2["status"] == "unchanged"


def test_web_activity_scan_discovers_sites_and_blocks_via_firewall():
    TestingSessionLocal = _make_test_db()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    user = _fake_standard_user()
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_optional_current_user] = lambda: user

    try:
        client = TestClient(app)

        # Simulate two LAN devices browsing sites (via agent-sync or sniffer)
        s1 = client.post(
            "/web-activity/agent-sync",
            json={
                "ip_address": "192.168.0.41",
                "hostname": "Sales-Laptop",
                "domains": ["youtube.com", "tiktok.com"],
            },
        )
        assert s1.status_code == 200

        s2 = client.post(
            "/web-activity/agent-sync",
            json={
                "ip_address": "192.168.0.42",
                "hostname": "Finance-PC",
                "domains": ["youtube.com", "github.com"],
            },
        )
        assert s2.status_code == 200

        # Click "Scan Network" -> returns deduplicated discovered_sites with device breakdown
        with (
            patch(
                "backend.app.services.web_scan_harvester.harvest_live_socket_connections",
                return_value=[("192.168.0.41", "netflix.com", "HTTPS")],
            ),
            patch(
                "backend.app.services.web_scan_harvester.harvest_local_lan_neighbors",
                return_value=[],
            ),
        ):
            scan_res = client.post("/web-activity/trigger-scan")
            assert scan_res.status_code == 200, scan_res.text
            scan_body = scan_res.json()
            assert scan_body["live_harvested_count"] == 1
            sites_by_dom = {s["domain"]: s for s in scan_body["discovered_sites"]}
            assert "youtube.com" in sites_by_dom
            assert "tiktok.com" in sites_by_dom
            assert "netflix.com" in sites_by_dom
            assert sites_by_dom["youtube.com"]["device_count"] == 2
            assert sites_by_dom["youtube.com"]["is_blocked"] is False

        # Connected standard user blocks youtube.com from Web Activity Monitor
        blk = client.post("/web-activity/block-domain", json={"domain": "youtube.com"})
        assert blk.status_code == 200, blk.text
        assert "youtube.com" in blk.json()["blocked_domains"]

        # Verify it is now synced to Unified Firewall Console & agent rule bundle!
        fw_rules = client.get("/firewall/rules").json()["rules"]
        assert any(r["rule_type"] == "domain" and r["target"] == "youtube.com" and r["enabled"] for r in fw_rules)

        disc = client.get("/web-activity/discovered-sites").json()["sites"]
        yt = next(s for s in disc if s["domain"] == "youtube.com")
        assert yt["is_blocked"] is True

        # Now unblock youtube.com -> removed from both Web Activity Monitor and Firewall Console
        unblk = client.post("/web-activity/unblock-domain", json={"domain": "youtube.com"})
        assert unblk.status_code == 200, unblk.text
        assert "youtube.com" not in unblk.json()["blocked_domains"]

        fw_rules_after = client.get("/firewall/rules").json()["rules"]
        assert not any(r["rule_type"] == "domain" and r["target"] == "youtube.com" for r in fw_rules_after)
    finally:
        app.dependency_overrides.clear()


def test_whatsapp_block_and_unblock_cleans_companion_subdomains():
    """Blocking whatsapp.com blocks whatsapp.net too; unblocking whatsapp.com cleans ALL *.whatsapp.net entries."""
    TestingSessionLocal = _make_test_db()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    user = _fake_standard_user()
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_optional_current_user] = lambda: user

    try:
        client = TestClient(app)

        # Simulate stale companion subdomains already blocked (exact bug reproduced!)
        client.post("/web-activity/block-domain", json={"domain": "webtp.whatsapp.net"})
        client.post("/web-activity/block-domain", json={"domain": "media.fmba5-2.fna.whatsapp.net"})
        blk = client.post("/web-activity/block-domain", json={"domain": "whatsapp.com"})
        assert blk.status_code == 200
        blocked_set = set(blk.json()["blocked_domains"])
        assert "whatsapp.com" in blocked_set
        assert "whatsapp.net" in blocked_set

        # Unblocking whatsapp.com must remove whatsapp.com AND all *.whatsapp.net companion domains
        unblk = client.post("/web-activity/unblock-domain", json={"domain": "whatsapp.com"})
        assert unblk.status_code == 200
        remaining = unblk.json()["blocked_domains"]
        assert not any("whatsapp" in d for d in remaining), f"Leftover whatsapp blocks: {remaining}"

        bundle = client.get("/firewall/agent-rules").json()
        assert not any("whatsapp" in d for d in bundle["block_domains"])
    finally:
        app.dependency_overrides.clear()


def test_per_computer_site_block_and_unblock():
    from backend.app.services.firewall_engine import build_agent_firewall_bundle

    TestingSessionLocal = _make_test_db()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    user = _fake_standard_user()
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_optional_current_user] = lambda: user

    try:
        client = TestClient(app)

        # 1. Block youtube.com ONLY for PC-ALICE (192.168.8.50)
        res = client.post(
            "/web-activity/block-domain",
            json={
                "domain": "youtube.com",
                "target_ip": "192.168.8.50",
                "target_hostname": "PC-ALICE",
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["scope"] == "device"
        assert "youtube.com" not in (data.get("custom_blocked_domains") or "")
        assert any(
            b["domain"] == "youtube.com" and b["target_ip"] == "192.168.8.50" and b["action"] == "block"
            for b in data["device_blocks"]
        )

        # Verify agent bundle: PC-ALICE gets youtube.com blocked; PC-BOB does NOT
        with TestingSessionLocal() as db:
            alice_bundle = build_agent_firewall_bundle(db, client_ip="192.168.8.50", client_hostname="PC-ALICE")
            bob_bundle = build_agent_firewall_bundle(db, client_ip="192.168.8.60", client_hostname="PC-BOB")
            assert "youtube.com" in alice_bundle["block_domains"]
            assert "googlevideo.com" in alice_bundle["block_domains"]
            assert "youtube.com" not in bob_bundle["block_domains"]

        # 2. Unblock youtube.com for PC-ALICE -> access restored immediately
        res_unblk = client.post(
            "/web-activity/unblock-domain",
            json={
                "domain": "youtube.com",
                "target_ip": "192.168.8.50",
                "target_hostname": "PC-ALICE",
            },
        )
        assert res_unblk.status_code == 200
        assert res_unblk.json()["scope"] == "device"
        assert len(res_unblk.json()["device_blocks"]) == 0

        with TestingSessionLocal() as db:
            alice_bundle_after = build_agent_firewall_bundle(db, client_ip="192.168.8.50", client_hostname="PC-ALICE")
            assert "youtube.com" not in alice_bundle_after["block_domains"]

        # 3. Global block betika.com, then unblock specifically for PC-ALICE
        client.post("/web-activity/block-domain", json={"domain": "betika.com"})
        client.post(
            "/web-activity/unblock-domain",
            json={"domain": "betika.com", "target_ip": "192.168.8.50", "target_hostname": "PC-ALICE"},
        )
        with TestingSessionLocal() as db:
            alice_b = build_agent_firewall_bundle(db, client_ip="192.168.8.50", client_hostname="PC-ALICE")
            bob_b = build_agent_firewall_bundle(db, client_ip="192.168.8.60", client_hostname="PC-BOB")
            assert "betika.com" not in alice_b["block_domains"]
            assert "betika.com" in bob_b["block_domains"]
    finally:
        app.dependency_overrides.clear()


