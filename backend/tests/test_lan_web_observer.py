import hashlib
import hmac
import socket
import sqlite3
import struct
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database import Base, get_db
from backend.app.main import app
from backend.app.models.device import Device
from backend.app.models.user import User
from backend.app.services import lan_web_observer
from backend.app.services.auth_service import create_access_token, hash_password
from backend.app.services.web_traffic_sniffer import (
    _QUIC_V1_SALT,
    _QUIC_V2_SALT,
    _hkdf_expand_label,
    extract_quic_sni,
    extract_tls_sni,
    parse_ethernet_frame_web_activity,
    record_web_activity,
)

TEST_DB_URL = "sqlite:///:memory:"
engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


@pytest.fixture(autouse=True)
def setup_db():
    Base.metadata.create_all(bind=engine)
    yield
    lan_web_observer.stop_lan_observer()
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def db_session():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def client(db_session):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    test_client = TestClient(app)

    admin = User(
        username="observer_admin",
        email="observer_admin@example.com",
        hashed_password=hash_password("Admin@1234"),
        role="super_admin",
        is_active=True,
        is_verified=True,
    )
    db_session.add(admin)
    db_session.commit()
    token = create_access_token({"sub": admin.username, "role": admin.role, "user_id": admin.id})
    test_client.headers.update({"Authorization": f"Bearer {token}"})

    yield test_client
    app.dependency_overrides.clear()


def _build_tls_client_hello_handshake(hostname: str) -> bytes:
    """Build raw RFC 8446 / RFC 6066 TLS ClientHello Handshake message (0x01 ...)."""
    host_b = hostname.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(host_b)) + host_b
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext
    body = (
        b"\x03\x03"
        + (b"\x22" * 32)
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + extensions
    )
    return b"\x01" + len(body).to_bytes(3, "big") + body


def _encode_quic_varint(n: int) -> bytes:
    if n < 64:
        return bytes([n])
    if n < 16384:
        return struct.pack("!H", 0x4000 | n)
    return struct.pack("!I", 0x80000000 | n)


def _build_quic_initial_packet(hostname: str, version: int = 0x00000001) -> bytes:
    """Build a valid RFC 9001 QUIC v1 or v2 Initial packet carrying a TLS 1.3 ClientHello CRYPTO frame."""
    if version == 0x00000001:
        salt = _QUIC_V1_SALT
        lbl_key, lbl_iv, lbl_hp = b"quic key", b"quic iv", b"quic hp"
        first_byte_unmasked = 0xC0 | 0x01  # Long Header, Fixed, Type=0 (Initial), pn_len=2 (0x01)
    else:
        salt = _QUIC_V2_SALT
        lbl_key, lbl_iv, lbl_hp = b"quicv2 key", b"quicv2 iv", b"quicv2 hp"
        first_byte_unmasked = 0xD0 | 0x01  # Long Header, Fixed, Type=1 (QUICv2 Initial), pn_len=2

    dcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08"
    scid = b"\x01\x02\x03\x04"
    pn = 42
    pn_bytes = pn.to_bytes(2, "big")

    hello = _build_tls_client_hello_handshake(hostname)
    crypto_frame = b"\x06" + _encode_quic_varint(0) + _encode_quic_varint(len(hello)) + hello
    # Pad plaintext so sample offset (pn_offset + 4 + 16) is well inside ciphertext
    plaintext = crypto_frame + (b"\x00" * 64)

    init_secret = hmac.new(salt, dcid, hashlib.sha256).digest()
    client_secret = _hkdf_expand_label(init_secret, b"client in", 32)
    key = _hkdf_expand_label(client_secret, lbl_key, 16)
    iv = _hkdf_expand_label(client_secret, lbl_iv, 12)
    hp = _hkdf_expand_label(client_secret, lbl_hp, 16)

    pkt_len = len(pn_bytes) + len(plaintext) + 16  # 16-byte GCM tag
    header_without_pn = (
        bytes([first_byte_unmasked])
        + struct.pack("!I", version)
        + bytes([len(dcid)]) + dcid
        + bytes([len(scid)]) + scid
        + b"\x00"  # token_len = 0
        + _encode_quic_varint(pkt_len)
    )
    aad = header_without_pn + pn_bytes
    pn_padded = pn.to_bytes(12, "big")
    nonce = bytes(iv[i] ^ pn_padded[i] for i in range(12))
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)

    sample_start = 4 - len(pn_bytes)
    sample = ciphertext[sample_start:sample_start + 16]
    mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask_bytes = mask.update(sample) + mask.finalize()

    masked_first = first_byte_unmasked ^ (mask_bytes[0] & 0x0F)
    masked_pn = bytes(pn_bytes[i] ^ mask_bytes[1 + i] for i in range(len(pn_bytes)))
    return bytes([masked_first]) + header_without_pn[1:] + masked_pn + ciphertext


def _wrap_eth_ipv4(src_mac: bytes, src_ip: str, dst_ip: str, proto: int, l4: bytes, vlan_id: int | None = None) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + src_mac
    if vlan_id is not None:
        eth += struct.pack("!HHH", 0x8100, vlan_id, 0x0800)
    else:
        eth += struct.pack("!H", 0x0800)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + l4


def _wrap_eth_ipv6(src_mac: bytes, src_ip6: str, dst_ip6: str, next_hdr: int, l4: bytes) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + src_mac + struct.pack("!H", 0x86DD)
    ip6_hdr = struct.pack(
        "!IHBB16s16s",
        0x60000000, len(l4), next_hdr, 64,
        socket.inet_pton(socket.AF_INET6, src_ip6),
        socket.inet_pton(socket.AF_INET6, dst_ip6),
    )
    return eth + ip6_hdr + l4


def _build_udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def _build_tcp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 0, 0x50, 0x18, 65535, 0, 0) + payload


def test_quic_v1_and_v2_initial_sni_extraction():
    quic_v1_pkt = _build_quic_initial_packet("www.youtube.com", version=0x00000001)
    assert extract_quic_sni(quic_v1_pkt) == "www.youtube.com"

    quic_v2_pkt = _build_quic_initial_packet("m.tiktok.com", version=0x6B3343CF)
    assert extract_quic_sni(quic_v2_pkt) == "m.tiktok.com"

    # Raw TLS Handshake ClientHello (without 5-byte TLS record header) also works
    raw_hello = _build_tls_client_hello_handshake("www.netflix.com")
    assert extract_tls_sni(raw_hello) == "www.netflix.com"


def test_parse_ethernet_frame_ipv4_ipv6_vlan_quic_and_probe_parity():
    from agent.netops_probe import _probe_parse_eth_frame_web_activity

    mac_bytes = bytes.fromhex("112233445566")

    # 1. IPv4 QUIC Initial over 802.1Q VLAN 20
    quic_pkt = _build_quic_initial_packet("www.youtube.com", version=0x00000001)
    vlan_frame = _wrap_eth_ipv4(mac_bytes, "192.168.0.140", "142.250.180.14", 17, _build_udp(51234, 443, quic_pkt), vlan_id=20)
    assert parse_ethernet_frame_web_activity(vlan_frame) == ("192.168.0.140", "www.youtube.com", "QUIC_SNI", "11:22:33:44:55:66")
    assert _probe_parse_eth_frame_web_activity(vlan_frame) == ("192.168.0.140", "www.youtube.com", "QUIC_SNI", "11:22:33:44:55:66")

    # 2. IPv6 TLS SNI (TCP 443)
    hello = _build_tls_client_hello_handshake("github.com")
    tls_rec = b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello
    v6_tls_frame = _wrap_eth_ipv6(mac_bytes, "2001:db8::140", "2606:50c0:8000::154", 6, _build_tcp(54321, 443, tls_rec))
    assert parse_ethernet_frame_web_activity(v6_tls_frame) == ("2001:db8::140", "github.com", "HTTPS_SNI", "11:22:33:44:55:66")
    assert _probe_parse_eth_frame_web_activity(v6_tls_frame) == ("2001:db8::140", "github.com", "HTTPS_SNI", "11:22:33:44:55:66")

    # 3. IPv6 QUIC Initial (UDP 443)
    v6_quic_frame = _wrap_eth_ipv6(mac_bytes, "2001:db8::140", "2606:4700::1111", 17, _build_udp(54322, 443, quic_pkt))
    assert parse_ethernet_frame_web_activity(v6_quic_frame) == ("2001:db8::140", "www.youtube.com", "QUIC_SNI", "11:22:33:44:55:66")


def test_ipv6_mac_correlation_maps_to_device_ipv4(db_session):
    dev = Device(
        mac_address="AA:BB:CC:11:22:33",
        ip_address="192.168.0.145",
        hostname="STAFF-LAPTOP",
        device_type="computer",
        status="online",
        approval_status="approved",
    )
    db_session.add(dev)
    db_session.commit()

    entry = record_web_activity(
        db=db_session,
        ip_address="fe80::a8bb:ccff:fe11:2233",
        domain="www.facebook.com",
        protocol="QUIC_SNI",
        mac_hint="AA:BB:CC:11:22:33",
    )
    assert entry is not None
    assert entry.device_id == dev.id
    assert entry.ip_address == "192.168.0.145"
    assert entry.hostname == "STAFF-LAPTOP"
    assert entry.protocol == "QUIC_SNI"


def test_agent_sync_multi_device_batch_and_lan_observer_api(client, db_session):
    # 1. Batch sync across two different LAN peer devices
    batch_res = client.post(
        "/web-activity/agent-sync",
        json={
            "entries": [
                {
                    "ip_address": "192.168.0.151",
                    "hostname": "PC-FINANCE",
                    "mac_address": "00:11:22:33:44:51",
                    "protocol": "QUIC_SNI",
                    "domains": ["youtube.com", "docs.google.com"],
                },
                {
                    "ip_address": "192.168.0.152",
                    "hostname": "PHONE-RECEPTION",
                    "mac_address": "00:11:22:33:44:52",
                    "protocol": "HTTPS_SNI",
                    "domains": ["tiktok.com"],
                },
            ]
        },
    )
    assert batch_res.status_code == 200
    body = batch_res.json()
    assert body["devices_received"] == 2
    assert body["domains_received"] == 3
    assert body["recorded_new_entries"] == 3

    # 2. Check dns-status initially reports passive_only diagnosis
    st_off = client.get("/web-activity/dns-status").json()
    assert st_off["lan_observer"]["enabled"] is False
    assert st_off["visibility_diagnosis"]["status"] == "needs_setup"

    # 3. Enable Transparent LAN Observer via quick-toggle API
    on_res = client.post("/web-activity/lan-observer", json={"enabled": True})
    assert on_res.status_code == 200
    assert on_res.json()["enabled"] is True

    st_on = client.get("/web-activity/dns-status").json()
    assert st_on["lan_observer"]["enabled"] is True
    assert st_on["visibility_diagnosis"]["mode"] == "transparent_l2"

    # 4. Agent heartbeat & agent-sync propagate web_monitoring.lan_observer_enabled=True
    hb_res = client.post(
        "/discovery/agent-heartbeat",
        json={
            "agent_id": "test-lan-agent",
            "hostname": "NETOPS-HOST",
            "network": "192.168.0.0/24",
            "interface": "wlan0",
        },
    )
    assert hb_res.status_code == 200
    assert hb_res.json()["web_monitoring"]["lan_observer_enabled"] is True

    # 5. Disable Transparent LAN Observer cleanly
    off_res = client.post("/web-activity/lan-observer", json={"enabled": False})
    assert off_res.status_code == 200
    assert off_res.json()["enabled"] is False


def test_lan_observer_safety_excludes_protected_and_quarantined_and_blocks_without_ip_forward(monkeypatch, db_session):
    # Add one approved online peer and one quarantined peer
    ok_dev = Device(
        mac_address="10:20:30:40:50:60",
        ip_address="192.168.50.25",
        hostname="APPROVED-PC",
        status="online",
        approval_status="approved",
        internet_access_authorized=True,
        enforcement_status="allowed",
    )
    q_dev = Device(
        mac_address="10:20:30:40:50:61",
        ip_address="192.168.50.26",
        hostname="BLOCKED-PHONE",
        status="online",
        approval_status="rejected",
        internet_access_authorized=False,
        enforcement_status="quarantined",
    )
    db_session.add_all([ok_dev, q_dev])
    db_session.commit()

    monkeypatch.setattr(lan_web_observer, "SessionLocal", TestingSessionLocal)
    monkeypatch.setattr(
        lan_web_observer,
        "_get_neighbor_mac_map",
        lambda: {
            "192.168.50.1": "AA:AA:AA:AA:AA:01",   # gateway
            "192.168.50.10": "AA:AA:AA:AA:AA:10",  # local host
            "192.168.50.25": "10:20:30:40:50:60",  # approved peer
            "192.168.50.26": "10:20:30:40:50:61",  # quarantined peer
        },
    )
    monkeypatch.setattr(lan_web_observer, "is_protected", lambda ip, mac=None: ip in ("192.168.50.1", "192.168.50.10"))
    monkeypatch.setattr(lan_web_observer, "is_target_quarantined", lambda ip, mac=None: ip == "192.168.50.26")

    gateways = [
        {
            "interface": "eth0",
            "iface_mac": "AA:AA:AA:AA:AA:10",
            "iface_ip": "192.168.50.10",
            "gw_ip": "192.168.50.1",
            "gw_mac": "AA:AA:AA:AA:AA:01",
        }
    ]
    eligible = lan_web_observer._collect_eligible_lan_peers(gateways)
    assert list(eligible.keys()) == ["192.168.50.25"]
    assert "192.168.50.26" not in eligible
    assert "192.168.50.1" not in eligible
    assert "192.168.50.10" not in eligible

    # Verify _enable_transparent_forwarding refuses safely when ip_forward cannot be written
    monkeypatch.setattr(lan_web_observer, "_is_test_env", lambda: False)
    monkeypatch.setattr(lan_web_observer.platform, "system", lambda: "Linux")
    monkeypatch.setattr(lan_web_observer, "_read_sysctl_file", lambda _p: "0")
    monkeypatch.setattr(lan_web_observer, "_write_sysctl_file", lambda _p, _v: False)
    ok, err = lan_web_observer._enable_transparent_forwarding(["eth0"])
    assert ok is False
    assert "ip_forward" in (err or "")


def test_cloud_sync_sqlite_fallback_reads_web_logs(tmp_path, monkeypatch):
    from agent import cloud_sync

    fake_root = tmp_path / "netops_proj"
    backend_dir = fake_root / "backend"
    backend_dir.mkdir(parents=True)
    db_file = backend_dir / "netops.db"

    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute(
            """
            CREATE TABLE web_activity_logs (
                id INTEGER PRIMARY KEY,
                ip_address TEXT,
                domain TEXT,
                protocol TEXT,
                hostname TEXT,
                mac_address TEXT,
                action TEXT,
                timestamp TEXT
            )
            """
        )
        now_str = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(sep=" ")
        conn.execute(
            "INSERT INTO web_activity_logs VALUES (1, '192.168.0.180', 'youtube.com', 'QUIC_SNI', 'PC-1', 'AA:BB:CC:DD:EE:01', 'monitored', ?)",
            (now_str,),
        )
        conn.commit()
    finally:
        conn.close()

    monkeypatch.setattr(cloud_sync, "PROJECT_ROOT", str(fake_root))
    monkeypatch.setattr(cloud_sync, "_get_local_postgres_dsn", lambda: "")

    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=30)
    rows = cloud_sync._fetch_local_web_activity_rows(cutoff, None, 0)
    assert len(rows) == 1
    assert rows[0][1] == "192.168.0.180"
    assert rows[0][2] == "youtube.com"
    assert rows[0][3] == "QUIC_SNI"


def test_discovered_sites_and_scan_are_sorted_alphabetically(client, db_session):
    for dom in ("youtube.com", "amazon.com", "netflix.com", "betika.com", "github.com"):
        client.post(
            "/web-activity/log",
            json={"ip_address": "192.168.0.160", "domain": dom, "protocol": "DNS"},
        )

    disc_res = client.get("/web-activity/discovered-sites?minutes=60")
    assert disc_res.status_code == 200
    disc_domains = [s["domain"] for s in disc_res.json()["sites"]]
    assert disc_domains == sorted(disc_domains, key=str.lower)
    assert disc_domains[:5] == ["amazon.com", "betika.com", "github.com", "netflix.com", "youtube.com"]

    scan_res = client.post("/web-activity/trigger-scan")
    assert scan_res.status_code == 200
    scan_domains = [s["domain"] for s in scan_res.json()["discovered_sites"]]
    assert scan_domains == sorted(scan_domains, key=str.lower)


def test_endpoint_updates_strictly_excludes_other_network_and_stale_machines(client, db_session):
    from backend.app.services.agent_registry import clear_agent_registry

    clear_agent_registry()
    now = datetime.now(timezone.utc)
    stale_time = now - timedelta(hours=3)

    # Active device on CURRENT network (192.168.55.0/24, Wi-Fi Office)
    dev_current = Device(
        mac_address="AA:BB:CC:55:00:01",
        ip_address="192.168.55.20",
        hostname="OFFICE-PC-1",
        device_type="computer",
        status="online",
        network_name="Wi-Fi (Office)",
        last_seen=now,
    )
    # Device from ANOTHER subnet (192.168.0.0/24) still marked online
    dev_other_subnet = Device(
        mac_address="AA:BB:CC:00:00:02",
        ip_address="192.168.0.50",
        hostname="HOME-PC-OLD",
        device_type="computer",
        status="online",
        network_name="Home Network",
        last_seen=now,
    )
    # Stale device on SAME subnet (192.168.55.0/24) from 3 hours ago
    dev_stale_same_subnet = Device(
        mac_address="AA:BB:CC:55:00:03",
        ip_address="192.168.55.99",
        hostname="STALE-GHOST-PC",
        device_type="computer",
        status="online",
        network_name="Wi-Fi (Office)",
        last_seen=stale_time,
    )
    db_session.add_all([dev_current, dev_other_subnet, dev_stale_same_subnet])
    db_session.commit()

    hb = client.post(
        "/discovery/agent-heartbeat",
        json={
            "agent_id": "office-probe-1",
            "hostname": "OFFICE-GATEWAY",
            "network": "192.168.55.0/24",
            "network_name": "Wi-Fi (Office)",
            "interface": "wlan0",
            "interfaces": [{"interface": "wlan0", "ip": "192.168.55.10", "network": "192.168.55.0/24", "is_virtual": False}],
        },
    )
    assert hb.status_code == 200
    try:
        res = client.get("/endpoint-updates/?network_name=current&online_only=true")
        assert res.status_code == 200
        rows = res.json()
        ips = [r["ip_address"] for r in rows]
        assert "192.168.55.20" in ips
        assert "192.168.0.50" not in ips
        assert "192.168.55.99" not in ips
    finally:
        clear_agent_registry()


