import hashlib
import hmac
import ipaddress
import logging
import os
import re
import select as py_select
import shutil
import socket
import struct
import subprocess
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone, timedelta

from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from ..database import SessionLocal
from ..models.device import Device
from ..models.event import Event
from ..models.web_activity import WebActivityLog, WebFilterPolicy
from .l2_quarantine import _is_cloud_host
from .web_categorizer import (
    categorize_domain,
    clean_domain,
    evaluate_domain_policy,
    extract_root_domain,
    is_noise_domain,
)
from .websocket_manager import manager

logger = logging.getLogger(__name__)
_recent_dns_dedup: dict[tuple[str, str], float] = {}

# Global sniffer process control
_sniffer_process: subprocess.Popen | None = None
_sniffer_thread: threading.Thread | None = None
_sni_thread: threading.Thread | None = None
_sniffer_running: bool = False
_sni_running: bool = False
_sniffer_lock = threading.Lock()

# Live capture counters
_sniffer_stats = {
    "dns_packets_captured": 0,
    "sni_packets_captured": 0,
    "quic_packets_captured": 0,
    "http_packets_captured": 0,
    "last_capture_at": None,
    "capture_interfaces": [],
    "last_error": None,
}

# Cache for correlating IPv6 addresses -> MAC -> IPv4 via kernel neighbor tables
_ipv6_to_mac_cache: dict[str, str] = {}
_mac_to_ipv4_cache: dict[str, str] = {}
_neigh_cache_ts: float = 0.0
_neigh_cache_lock = threading.Lock()

# In-memory aggregation buffer: (client_ip, domain) -> last_logged_ts
_recent_hits_buffer: dict[tuple[str, str], float] = {}
_buffer_lock = threading.Lock()


def get_or_create_web_policy(db: Session) -> WebFilterPolicy:
    """Retrieve or initialize the system-wide web filter policy."""
    policy = db.scalars(select(WebFilterPolicy)).first()
    if not policy:
        policy = WebFilterPolicy(
            block_streaming_work_hours=True,
            block_gaming_work_hours=True,
            block_social_media_work_hours=False,
            block_adult_always=True,
            enforce_schedule=True,
            custom_blocked_domains="",
            custom_allowed_domains="",
            sniffer_enabled=True,
            lan_observer_enabled=False,
        )
        db.add(policy)
        db.commit()
        db.refresh(policy)
    return policy


def policy_to_dict(policy: WebFilterPolicy) -> dict:
    return {
        "block_streaming_work_hours": bool(policy.block_streaming_work_hours),
        "block_gaming_work_hours": bool(policy.block_gaming_work_hours),
        "block_social_media_work_hours": bool(policy.block_social_media_work_hours),
        "block_adult_always": bool(policy.block_adult_always),
        "enforce_schedule": bool(policy.enforce_schedule),
        "custom_blocked_domains": policy.custom_blocked_domains or "",
        "custom_allowed_domains": policy.custom_allowed_domains or "",
        "sniffer_enabled": bool(policy.sniffer_enabled),
        "lan_observer_enabled": bool(getattr(policy, "lan_observer_enabled", False)),
    }


def _is_working_hours_now() -> bool:
    """Check if current local time (Africa/Nairobi) falls into working hours (Mon-Fri 08:00 - 17:00)."""
    try:
        import zoneinfo
        now = datetime.now(zoneinfo.ZoneInfo("Africa/Nairobi"))
    except Exception:
        now = datetime.now()
    if now.weekday() >= 5:  # Saturday or Sunday
        return False
    return 8 <= now.hour < 17


def _extract_sni_from_client_hello_body(body: bytes, start_pos: int = 0) -> str | None:
    """Parse RFC 6066 SNI extension starting at ClientHello legacy_version (2 bytes) + random (32 bytes)."""
    try:
        pos = start_pos + 34  # 2 version + 32 random
        if pos >= len(body):
            return None
        session_id_len = body[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(body):
            return None
        cipher_suites_len = struct.unpack("!H", body[pos:pos + 2])[0]
        pos += 2 + cipher_suites_len
        if pos >= len(body):
            return None
        comp_methods_len = body[pos]
        pos += 1 + comp_methods_len
        if pos + 2 > len(body):
            return None
        extensions_len = struct.unpack("!H", body[pos:pos + 2])[0]
        pos += 2
        end = min(len(body), pos + extensions_len)
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", body[pos:pos + 4])
            pos += 4
            if ext_type == 0x0000 and pos + 5 <= end:  # server_name
                list_len = struct.unpack("!H", body[pos:pos + 2])[0]
                name_type = body[pos + 2]
                name_len = struct.unpack("!H", body[pos + 3:pos + 5])[0]
                if name_type == 0x00 and pos + 5 + name_len <= min(end, pos + 2 + list_len):
                    host = body[pos + 5:pos + 5 + name_len].decode("ascii", errors="ignore").strip().lower()
                    if host and "." in host and not host.replace(".", "").isdigit():
                        return host
                return None
            pos += ext_len
    except Exception:
        return None
    return None


def extract_tls_sni(payload: bytes) -> str | None:
    """
    Passively parse standard TLS ClientHello SNI hostname (RFC 6066) from TCP port 443 payload
    or a raw TLS Handshake ClientHello message (as embedded inside QUIC CRYPTO frames).
    Does not decrypt user traffic; reads only the cleartext Server Name Indication extension.
    """
    try:
        if len(payload) < 40:
            return None
        # Standard TLS Record (0x16), major version 0x03, Handshake type ClientHello (0x01)
        if payload[0] == 0x16 and payload[1] == 0x03 and len(payload) >= 43 and payload[5] == 0x01:
            return _extract_sni_from_client_hello_body(payload, start_pos=9)
        # Raw TLS Handshake message: HandshakeType=ClientHello (0x01) + 3-byte length + body (QUIC CRYPTO)
        if payload[0] == 0x01 and len(payload) >= 40:
            return _extract_sni_from_client_hello_body(payload, start_pos=4)
    except Exception:
        return None
    return None


_QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
_QUIC_V2_SALT = bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")


def _quic_read_varint(buf: bytes, pos: int) -> tuple[int | None, int]:
    """Read a QUIC RFC 9000 variable-length integer starting at pos."""
    if pos >= len(buf):
        return None, pos
    first = buf[pos]
    prefix = first >> 6
    length = 1 << prefix
    if pos + length > len(buf):
        return None, pos
    val = first & 0x3F
    for i in range(1, length):
        val = (val << 8) | buf[pos + i]
    return val, pos + length


def _hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    """RFC 8446 / RFC 9001 HKDF-Expand-Label (SHA-256, empty context, length <= 32)."""
    full_label = b"tls13 " + label
    hkdf_label = struct.pack("!HB", length, len(full_label)) + full_label + b"\x00"
    return hmac.new(secret, hkdf_label + b"\x01", hashlib.sha256).digest()[:length]


def extract_quic_sni(payload: bytes) -> str | None:
    """
    Passively extract the TLS 1.3 ClientHello SNI hostname from a QUIC v1 / v2 Initial packet
    (UDP port 443, RFC 9000 / RFC 9001 / RFC 9369).
    Uses only the publicly known RFC initial salt and packet DCID — no private keys required.
    """
    try:
        if len(payload) < 64:
            return None
        first_byte = payload[0]
        # Long Header bit (0x80) and Fixed bit (0x40) must be set
        if (first_byte & 0xC0) != 0xC0:
            return None
        version = struct.unpack("!I", payload[1:5])[0]
        pkt_type = (first_byte & 0x30) >> 4
        if version == 0x00000001 and pkt_type == 0:
            salt = _QUIC_V1_SALT
            lbl_key, lbl_iv, lbl_hp = b"quic key", b"quic iv", b"quic hp"
        elif version == 0x6B3343CF and pkt_type == 1:
            salt = _QUIC_V2_SALT
            lbl_key, lbl_iv, lbl_hp = b"quicv2 key", b"quicv2 iv", b"quicv2 hp"
        else:
            return None

        pos = 5
        if pos >= len(payload):
            return None
        dcid_len = payload[pos]
        pos += 1
        if dcid_len > 20 or pos + dcid_len >= len(payload):
            return None
        dcid = payload[pos:pos + dcid_len]
        pos += dcid_len

        scid_len = payload[pos]
        pos += 1
        if scid_len > 20 or pos + scid_len >= len(payload):
            return None
        pos += scid_len

        token_len, pos = _quic_read_varint(payload, pos)
        if token_len is None or pos + token_len >= len(payload):
            return None
        pos += token_len

        pkt_len, pos = _quic_read_varint(payload, pos)
        if pkt_len is None or pkt_len < 20 or pos + pkt_len > len(payload):
            return None

        pn_offset = pos
        sample_offset = pn_offset + 4
        if sample_offset + 16 > len(payload):
            return None

        # Derive RFC 9001 client initial keys
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        initial_secret = hmac.new(salt, dcid, hashlib.sha256).digest()
        client_secret = _hkdf_expand_label(initial_secret, b"client in", 32)
        key = _hkdf_expand_label(client_secret, lbl_key, 16)
        iv = _hkdf_expand_label(client_secret, lbl_iv, 12)
        hp = _hkdf_expand_label(client_secret, lbl_hp, 16)

        # Remove header protection (AES-128-ECB on 16-byte sample)
        sample = payload[sample_offset:sample_offset + 16]
        enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
        mask = enc.update(sample) + enc.finalize()

        unmasked_first = first_byte ^ (mask[0] & 0x0F)
        pn_len = (unmasked_first & 0x03) + 1
        if pn_offset + pn_len >= pn_offset + pkt_len:
            return None

        pn_bytes = bytes(payload[pn_offset + i] ^ mask[1 + i] for i in range(pn_len))
        pn = int.from_bytes(pn_bytes, "big")

        aad = bytes([unmasked_first]) + payload[1:pn_offset] + pn_bytes
        pn_padded = pn.to_bytes(12, "big")
        nonce = bytes(iv[i] ^ pn_padded[i] for i in range(12))
        ciphertext = payload[pn_offset + pn_len:pn_offset + pkt_len]

        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)

        # Parse QUIC frames to collect CRYPTO (0x06) payload
        crypto_chunks: dict[int, bytes] = {}
        fpos = 0
        plen = len(plaintext)
        while fpos < plen:
            ftype = plaintext[fpos]
            fpos += 1
            if ftype == 0x00 or ftype == 0x01:  # PADDING or PING
                continue
            if ftype == 0x06:  # CRYPTO frame
                off, fpos = _quic_read_varint(plaintext, fpos)
                clen, fpos = _quic_read_varint(plaintext, fpos)
                if off is None or clen is None or fpos + clen > plen:
                    break
                crypto_chunks[off] = plaintext[fpos:fpos + clen]
                fpos += clen
            elif ftype in (0x02, 0x03):  # ACK frame - skip cleanly
                _, fpos = _quic_read_varint(plaintext, fpos)  # largest_ack
                _, fpos = _quic_read_varint(plaintext, fpos)  # ack_delay
                range_cnt, fpos = _quic_read_varint(plaintext, fpos)
                _, fpos = _quic_read_varint(plaintext, fpos)  # first_ack_range
                if range_cnt is None:
                    break
                for _ in range(range_cnt):
                    _, fpos = _quic_read_varint(plaintext, fpos)
                    _, fpos = _quic_read_varint(plaintext, fpos)
                if ftype == 0x03:
                    for _ in range(3):
                        _, fpos = _quic_read_varint(plaintext, fpos)
            else:
                # Unknown frame in Initial packet; stop scanning frames
                break

        if not crypto_chunks:
            return None

        # Reassemble contiguous CRYPTO stream starting at offset 0
        assembled = bytearray()
        cursor = 0
        while cursor in crypto_chunks:
            chunk = crypto_chunks[cursor]
            assembled.extend(chunk)
            cursor += len(chunk)
        if not assembled:
            # Fallback to lowest offset chunk
            assembled = bytearray(crypto_chunks[min(crypto_chunks)])

        return extract_tls_sni(bytes(assembled))
    except Exception:
        return None


def extract_http_host(payload: bytes) -> str | None:
    """Passively extract HTTP Host header from cleartext TCP port 80 requests."""
    try:
        if not payload.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")):
            return None
        head = payload[:1024].decode("latin-1", errors="ignore")
        for line in head.split("\r\n")[1:]:
            if line.lower().startswith("host:"):
                host = line.split(":", 1)[1].strip().split(":", 1)[0].lower()
                if host and "." in host and not host.replace(".", "").isdigit():
                    return host
                return None
    except Exception:
        return None
    return None


def record_web_activity(
    db: Session,
    ip_address: str,
    domain: str,
    protocol: str = "DNS",
    custom_timestamp: datetime | None = None,
    action_override: str | None = None,
    hostname_hint: str | None = None,
    mac_hint: str | None = None,
) -> WebActivityLog | None:
    """
    Record and classify a web activity visit by an endpoint.
    Aggregates repeat hits within a 5-minute window to keep storage fast and compact.
    """
    clean_d = clean_domain(domain)
    if not clean_d or "." not in clean_d or clean_d.endswith((".arpa", ".local", ".lan")):
        return None

    client_ip = (ip_address or "").strip()
    if not client_ip or client_ip in ("127.0.0.1", "::1"):
        return None

    # Deduplication throttling: skip rapid sub-15s bursts for passive sniffers
    # (allow explicit manual/blocked events immediately)
    buf_key = (client_ip, clean_d)
    now_ts = time.time()
    if protocol in ("DNS", "HTTPS_SNI", "QUIC_SNI", "HTTP") and action_override != "blocked":
        with _buffer_lock:
            last_ts = _recent_hits_buffer.get(buf_key, 0)
            if now_ts - last_ts < 15:
                return None
            _recent_hits_buffer[buf_key] = now_ts
            if len(_recent_hits_buffer) > 2000:
                cutoff_ts = now_ts - 120
                stale = [k for k, v in _recent_hits_buffer.items() if v <= cutoff_ts]
                for k in stale:
                    _recent_hits_buffer.pop(k, None)

    # Correlate client device (by IP first, then fallback to normalized MAC for IPv6 / DHCP mobility)
    device = db.scalars(select(Device).where(Device.ip_address == client_ip)).first()
    if device is None and mac_hint:
        norm_mac = mac_hint.strip().replace("-", ":").upper()
        norm_hex = norm_mac.replace(":", "")
        if len(norm_hex) == 12:
            device = db.scalars(
                select(Device).where(
                    func.upper(func.replace(func.replace(Device.mac_address, ":", ""), "-", "")) == norm_hex
                )
            ).first()
            if device and device.ip_address and ":" in client_ip:
                # Map IPv6 traffic back onto the device's primary IPv4 address so it groups on the same device card
                client_ip = device.ip_address
    dev_id = device.id if device else None
    dev_host = (device.hostname if device else None) or hostname_hint or f"HOST-{client_ip.replace('.', '-').replace(':', '-')}"
    dev_mac = (device.mac_address if device else None) or mac_hint

    # Classify domain & evaluate company policy (including custom block/allow lists)
    category = categorize_domain(clean_d)
    in_work_hours = _is_working_hours_now()
    policy = get_or_create_web_policy(db)
    policy_dict = policy_to_dict(policy)

    is_violation, _evaluated_action = evaluate_domain_policy(
        clean_d,
        category,
        policy_dict,
        in_work_hours,
    )
    action = action_override or ("flagged" if is_violation else "monitored")
    if action == "blocked":
        is_violation = True

    now_utc = custom_timestamp or datetime.now(timezone.utc)
    agg_cutoff = now_utc.replace(tzinfo=None) - timedelta(minutes=5)

    existing_recent = db.scalars(
        select(WebActivityLog)
        .where(
            WebActivityLog.ip_address == client_ip,
            WebActivityLog.domain == clean_d,
            WebActivityLog.timestamp >= agg_cutoff,
        )
        .order_by(desc(WebActivityLog.timestamp))
        .limit(1)
    ).first()

    if existing_recent is not None:
        existing_recent.hit_count = (existing_recent.hit_count or 1) + 1
        existing_recent.timestamp = now_utc
        existing_recent.category = category
        existing_recent.is_violation = is_violation or existing_recent.is_violation
        if action == "blocked" or existing_recent.action != "blocked":
            existing_recent.action = action
        if dev_id and not existing_recent.device_id:
            existing_recent.device_id = dev_id
        if dev_host:
            existing_recent.hostname = dev_host
        if dev_mac and not existing_recent.mac_address:
            existing_recent.mac_address = dev_mac
        entry = existing_recent
    else:
        entry = WebActivityLog(
            device_id=dev_id,
            ip_address=client_ip,
            mac_address=dev_mac,
            hostname=dev_host,
            domain=clean_d,
            category=category,
            protocol=protocol,
            is_violation=is_violation,
            action=action,
            hit_count=1,
            timestamp=now_utc,
        )
        db.add(entry)

        # Record event once per 5-minute window if prohibited activity detected
        if is_violation:
            evt_type = f"prohibited_{category}"
            cat_title = category.replace("_", " ").title()
            verb = "blocked from" if action == "blocked" else "accessed"
            db.add(
                Event(
                    device_id=dev_id,
                    event_type=evt_type,
                    message=f"{dev_host} ({client_ip}) {verb} {cat_title} site: {clean_d} ({action}).",
                )
            )

    db.commit()
    db.refresh(entry)

    # Broadcast event via WebSockets if event loop is active
    try:
        import asyncio
        loop = asyncio.get_event_loop()
        if loop.is_running():
            asyncio.run_coroutine_threadsafe(
                manager.broadcast({
                    "type": "web_activity",
                    "data": {
                        "id": entry.id,
                        "ip_address": entry.ip_address,
                        "hostname": entry.hostname,
                        "domain": entry.domain,
                        "category": entry.category,
                        "protocol": entry.protocol,
                        "is_violation": entry.is_violation,
                        "action": entry.action,
                        "hit_count": entry.hit_count,
                        "timestamp": entry.timestamp.isoformat(),
                    }
                }),
                loop,
            )
    except Exception:
        pass

    return entry


def _refresh_neighbor_correlation_cache() -> None:
    """Refresh kernel IPv6->MAC and MAC->IPv4 maps every 15s so dual-stack traffic lands on the right IPv4 device."""
    global _neigh_cache_ts
    now = time.time()
    with _neigh_cache_lock:
        if now - _neigh_cache_ts < 15.0:
            return
        _neigh_cache_ts = now

    v6_to_mac: dict[str, str] = {}
    mac_to_v4: dict[str, str] = {}
    try:
        r4 = subprocess.run(["ip", "-4", "neigh", "show"], capture_output=True, text=True, check=False, timeout=1.5)
        for line in r4.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and "lladdr" in parts and parts[-1].upper() not in ("FAILED", "INCOMPLETE"):
                ip4 = parts[0].strip()
                mac = parts[parts.index("lladdr") + 1].strip().upper()
                if len(mac) == 17:
                    mac_to_v4[mac] = ip4
    except Exception:
        pass
    try:
        r6 = subprocess.run(["ip", "-6", "neigh", "show"], capture_output=True, text=True, check=False, timeout=1.5)
        for line in r6.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and "lladdr" in parts and parts[-1].upper() not in ("FAILED", "INCOMPLETE"):
                ip6 = parts[0].split("%")[0].strip().lower()
                mac = parts[parts.index("lladdr") + 1].strip().upper()
                if len(mac) == 17 and ":" in ip6:
                    v6_to_mac[ip6] = mac
    except Exception:
        pass

    with _neigh_cache_lock:
        _ipv6_to_mac_cache.clear()
        _ipv6_to_mac_cache.update(v6_to_mac)
        _mac_to_ipv4_cache.clear()
        _mac_to_ipv4_cache.update(mac_to_v4)


def _normalize_client_ip_and_mac(src_ip: str, src_mac: str | None = None) -> tuple[str, str | None]:
    """Map an IPv6 client address back to its LAN IPv4 address using MAC/neighbor correlation when known."""
    mac = src_mac.strip().upper() if src_mac else None
    if ":" not in src_ip:
        return src_ip, mac
    _refresh_neighbor_correlation_cache()
    with _neigh_cache_lock:
        if not mac:
            mac = _ipv6_to_mac_cache.get(src_ip.split("%")[0].strip().lower())
        if mac and mac in _mac_to_ipv4_cache:
            return _mac_to_ipv4_cache[mac], mac
    return src_ip, mac


def _build_tcpdump_cmd() -> list[str] | None:
    """Build tcpdump command without requiring sudo when already running as root."""
    tcpdump_bin = shutil.which("tcpdump") or ("/usr/sbin/tcpdump" if os.path.exists("/usr/sbin/tcpdump") else None)
    if not tcpdump_bin:
        return None
    base = [tcpdump_bin, "-l", "-n", "-i", "any", "udp dst port 53"]
    try:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return base
    except Exception:
        pass
    if shutil.which("sudo"):
        return ["sudo", "-n"] + base
    return base


def _sniffer_loop():
    """Background loop reading live IPv4 & IPv6 DNS packets via tcpdump."""
    global _sniffer_process, _sniffer_running, _recent_dns_dedup
    logger.info("[WEB_SNIFFER] Starting live passive DNS capture...")

    # Matches both IPv4 (`IP 192.168.0.104.54321 > ...`) and IPv6 (`IP6 fe80::1.54321 > ...`) DNS queries
    dns_pattern_v4 = re.compile(
        r"IP\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+\s*>\s*[0-9\.]+\.53:\s+.*?(?:A|AAAA|HTTPS)\?\s+([a-zA-Z0-9\-\.\_]+)\."
    )
    dns_pattern_v6 = re.compile(
        r"IP6\s+([0-9a-fA-F:]+)\.[0-9]+\s*>\s*[0-9a-fA-F:]+\.53:\s+.*?(?:A|AAAA|HTTPS)\?\s+([a-zA-Z0-9\-\.\_]+)\."
    )

    cmd = _build_tcpdump_cmd()
    if not cmd:
        _sniffer_stats["last_error"] = "tcpdump binary not found (relying on raw socket SNI/DNS/QUIC sniffer)"
        _sniffer_running = False
        return

    backoff_seconds = 5

    while _sniffer_running:
        proc = None
        started_at = time.time()
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            _sniffer_process = proc

            for line in iter(proc.stdout.readline, ""):
                if not _sniffer_running:
                    break
                if not line:
                    continue

                match = dns_pattern_v4.search(line) or dns_pattern_v6.search(line)
                if match:
                    raw_src_ip = match.group(1)
                    raw_domain = match.group(2)

                    if raw_domain and not is_noise_domain(raw_domain):
                        src_ip, src_mac = _normalize_client_ip_and_mac(raw_src_ip)
                        now_ts = time.time()
                        query_key = (src_ip, raw_domain.lower())
                        last_seen = _recent_dns_dedup.get(query_key, 0.0)
                        if now_ts - last_seen < 15.0:
                            continue
                        _recent_dns_dedup[query_key] = now_ts
                        if len(_recent_dns_dedup) > 1000:
                            cutoff = now_ts - 30.0
                            stale_keys = [k for k, v in _recent_dns_dedup.items() if v <= cutoff]
                            for k in stale_keys:
                                _recent_dns_dedup.pop(k, None)

                        _sniffer_stats["dns_packets_captured"] += 1
                        _sniffer_stats["last_capture_at"] = datetime.now(timezone.utc).isoformat()
                        try:
                            with SessionLocal() as db:
                                record_web_activity(db, src_ip, raw_domain, protocol="DNS", mac_hint=src_mac)
                        except Exception as exc:
                            logger.error(f"[WEB_SNIFFER] Error recording web activity: {exc}")

        except Exception as exc:
            _sniffer_stats["last_error"] = str(exc)
            logger.error(f"[WEB_SNIFFER] Sniffer error: {exc}")
        finally:
            if proc is not None:
                try:
                    if proc.stderr and proc.poll() not in (None, 0):
                        err_out = proc.stderr.read().strip()
                        if err_out:
                            _sniffer_stats["last_error"] = err_out.splitlines()[-1][:200]
                except Exception:
                    pass
                for pipe in (proc.stdout, proc.stderr):
                    try:
                        if pipe:
                            pipe.close()
                    except Exception:
                        pass
                try:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=2)
                    else:
                        proc.wait(timeout=1)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=1)
                    except Exception:
                        pass
                if _sniffer_process is proc:
                    _sniffer_process = None

        if not _sniffer_running:
            break

        runtime = time.time() - started_at
        if runtime < 3.0:
            time.sleep(backoff_seconds)
            backoff_seconds = min(backoff_seconds * 2, 60)
        else:
            backoff_seconds = 5
            time.sleep(3)


def extract_dns_query_name(payload: bytes) -> str | None:
    """Parse the first question name from a raw DNS query (UDP payload)."""
    try:
        if len(payload) < 17:
            return None
        flags = struct.unpack("!H", payload[2:4])[0]
        qdcount = struct.unpack("!H", payload[4:6])[0]
        if flags & 0x8000 or qdcount < 1:  # response or no question
            return None
        pos, labels = 12, []
        while pos < len(payload):
            n = payload[pos]
            if n == 0:
                break
            if n & 0xC0 or pos + 1 + n > len(payload):
                return None
            labels.append(payload[pos + 1:pos + 1 + n].decode("ascii", errors="ignore"))
            pos += 1 + n
        name = ".".join(labels).strip().lower()
        return name if name and "." in name else None
    except Exception:
        return None


_IPV6_EXT_HEADERS = {0, 43, 44, 50, 51, 60}


def parse_ethernet_frame_web_activity(frame: bytes) -> tuple[str, str, str, str | None] | None:
    """
    Parse a raw Ethernet frame (with optional 802.1Q / 802.1ad VLAN tags) and extract
    (src_ip, domain, protocol_label, src_mac) for IPv4 & IPv6 DNS (UDP 53),
    TLS SNI (TCP 443/8443), QUIC/HTTP3 Initial SNI (UDP 443), and HTTP Host (TCP 80/8080).
    Returns None if the frame does not carry an observable web hostname.
    """
    try:
        if len(frame) < 42:
            return None

        src_mac = ":".join(f"{b:02X}" for b in frame[6:12])
        ip_start = 14
        ethertype = struct.unpack("!H", frame[12:14])[0]
        while ethertype in (0x8100, 0x88A8) and len(frame) >= ip_start + 4:
            ethertype = struct.unpack("!H", frame[ip_start + 2:ip_start + 4])[0]
            ip_start += 4

        src_ip: str | None = None
        proto: int = 0
        l4_start: int = 0

        if ethertype == 0x0800:  # IPv4
            if len(frame) < ip_start + 20:
                return None
            ver_ihl = frame[ip_start]
            if (ver_ihl >> 4) != 4:
                return None
            ihl = (ver_ihl & 0x0F) * 4
            if ihl < 20 or len(frame) < ip_start + ihl + 8:
                return None
            proto = frame[ip_start + 9]
            l4_start = ip_start + ihl
            src_ip = socket.inet_ntoa(frame[ip_start + 12:ip_start + 16])
            if not src_ip or src_ip.startswith(("127.", "0.")):
                return None
        elif ethertype == 0x86DD:  # IPv6
            if len(frame) < ip_start + 40:
                return None
            if (frame[ip_start] >> 4) != 6:
                return None
            proto = frame[ip_start + 6]
            src_ip = socket.inet_ntop(socket.AF_INET6, frame[ip_start + 8:ip_start + 24])
            if not src_ip or src_ip in ("::1", "::"):
                return None
            l4_start = ip_start + 40
            # Skip standard IPv6 extension headers cleanly
            for _ in range(4):
                if proto not in _IPV6_EXT_HEADERS or l4_start + 2 > len(frame):
                    break
                if proto == 44:  # Fragment header (fixed 8 bytes)
                    if l4_start + 8 > len(frame):
                        return None
                    proto = frame[l4_start]
                    l4_start += 8
                else:
                    next_hdr = frame[l4_start]
                    hdr_len = (frame[l4_start + 1] + 1) * 8
                    if l4_start + hdr_len > len(frame):
                        return None
                    proto = next_hdr
                    l4_start += hdr_len
            if len(frame) < l4_start + 8:
                return None
        else:
            return None

        dst_port = struct.unpack("!H", frame[l4_start + 2:l4_start + 4])[0]
        host: str | None = None
        proto_label = "HTTPS_SNI"

        if proto == 17:  # UDP
            udp_payload = frame[l4_start + 8:]
            if dst_port == 53:
                host = extract_dns_query_name(udp_payload)
                proto_label = "DNS"
            elif dst_port == 443:
                host = extract_quic_sni(udp_payload)
                proto_label = "QUIC_SNI"
            else:
                return None
        elif proto == 6 and dst_port in (80, 443, 8080, 8443):  # TCP
            if len(frame) < l4_start + 20:
                return None
            data_offset = ((frame[l4_start + 12] >> 4) & 0x0F) * 4
            payload_start = l4_start + data_offset
            if data_offset < 20 or payload_start >= len(frame):
                return None
            payload = frame[payload_start:]
            if dst_port in (443, 8443):
                host = extract_tls_sni(payload)
                proto_label = "HTTPS_SNI"
            else:
                host = extract_http_host(payload)
                proto_label = "HTTP"
        else:
            return None

        if not host or is_noise_domain(host):
            return None
        return src_ip, host, proto_label, src_mac
    except Exception:
        return None


def _capture_interfaces() -> list[str]:
    """Physical/wireless interfaces to sniff (override with NETOPS_SNIFF_INTERFACES=eth0,eth1)."""
    env = os.environ.get("NETOPS_SNIFF_INTERFACES", "").strip()
    if env:
        return [i.strip() for i in env.split(",") if i.strip() and os.path.exists(f"/sys/class/net/{i.strip()}")]
    try:
        names = os.listdir("/sys/class/net")
    except Exception:
        return []
    return sorted(n for n in names if n.startswith(("eth", "en", "wlan", "wl")))


def _enable_promiscuous(sock: socket.socket, iface: str) -> None:
    """Enable promiscuous mode for the socket's lifetime (needed to see SPAN/mirror traffic)."""
    try:
        mreq = struct.pack("iHH8s", socket.if_nametoindex(iface), 1, 0, b"\x00" * 8)  # PACKET_MR_PROMISC
        sock.setsockopt(263, 1, mreq)  # SOL_PACKET, PACKET_ADD_MEMBERSHIP
    except Exception as exc:
        logger.warning(f"[WEB_SNIFFER] Could not enable promiscuous mode on {iface}: {exc}")


def _sni_sniffer_loop():
    """
    Passive raw-socket DNS, TLS SNI (TCP 443/8443), QUIC/HTTP3 SNI (UDP 443), and HTTP Host inspector.
    Supports IPv4, IPv6, and 802.1Q VLAN-tagged SPAN/mirror or transparently forwarded LAN traffic.
    """
    global _sni_running
    sockets: list[socket.socket] = []
    bound_ifaces: list[str] = []
    for iface in _capture_interfaces():
        try:
            # ETH_P_ALL so 802.1Q-tagged frames from a SPAN/mirror port are received too
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            sock.bind((iface, 0))
            _enable_promiscuous(sock, iface)
            sock.setblocking(False)
            sockets.append(sock)
            bound_ifaces.append(iface)
        except Exception as exc:
            _sniffer_stats["last_error"] = f"Raw capture on {iface}: {exc}"
            logger.debug(f"[WEB_SNIFFER] Cannot capture on {iface}: {exc}")

    _sniffer_stats["capture_interfaces"] = bound_ifaces
    if not sockets:
        _sni_running = False
        return

    logger.info(
        f"[WEB_SNIFFER] Passive DNS / TLS SNI / QUIC SNI / HTTP Host capture active on {bound_ifaces}."
    )

    try:
        while _sni_running:
            try:
                readable, _, _ = py_select.select(sockets, [], [], 1.0)
            except Exception:
                time.sleep(0.5)
                continue

            for s in readable:
                try:
                    frame = s.recv(4096)
                except (BlockingIOError, InterruptedError):
                    continue
                except Exception:
                    continue

                parsed = parse_ethernet_frame_web_activity(frame)
                if not parsed:
                    continue
                raw_src_ip, host, proto_label, src_mac = parsed
                src_ip, corr_mac = _normalize_client_ip_and_mac(raw_src_ip, src_mac)

                now_ts = time.time()
                query_key = (src_ip, host)
                if now_ts - _recent_dns_dedup.get(query_key, 0.0) < 15.0:
                    continue
                _recent_dns_dedup[query_key] = now_ts
                if len(_recent_dns_dedup) > 2000:
                    cutoff = now_ts - 60.0
                    for k in [k for k, v in _recent_dns_dedup.items() if v <= cutoff]:
                        _recent_dns_dedup.pop(k, None)

                if proto_label == "DNS":
                    _sniffer_stats["dns_packets_captured"] += 1
                elif proto_label == "HTTPS_SNI":
                    _sniffer_stats["sni_packets_captured"] += 1
                elif proto_label == "QUIC_SNI":
                    _sniffer_stats["quic_packets_captured"] += 1
                else:
                    _sniffer_stats["http_packets_captured"] += 1
                _sniffer_stats["last_capture_at"] = datetime.now(timezone.utc).isoformat()

                try:
                    with SessionLocal() as db:
                        record_web_activity(db, src_ip, host, protocol=proto_label, mac_hint=corr_mac)
                except Exception as exc:
                    logger.debug(f"[WEB_SNIFFER] SNI record note: {exc}")
    finally:
        for s in sockets:
            try:
                s.close()
            except Exception:
                pass
        _sni_running = False


def get_sniffer_status() -> dict:
    return {
        "sniffer_running": _sniffer_running,
        "sni_running": _sni_running,
        **_sniffer_stats,
    }


def start_web_traffic_sniffer():
    """Start passive DNS + TLS SNI traffic sniffer threads if enabled."""
    global _sniffer_thread, _sni_thread, _sniffer_running, _sni_running
    if os.environ.get("PYTEST_CURRENT_TEST") or _is_cloud_host():
        logger.info("[WEB_SNIFFER] Disabled in cloud/test environment.")
        return
    with _sniffer_lock:
        if not _sniffer_running:
            _sniffer_running = True
            _sniffer_thread = threading.Thread(
                target=_sniffer_loop,
                daemon=True,
                name="web-traffic-sniffer",
            )
            _sniffer_thread.start()
            logger.info("[WEB_SNIFFER] DNS sniffer thread launched successfully.")

        if not _sni_running:
            _sni_running = True
            _sni_thread = threading.Thread(
                target=_sni_sniffer_loop,
                daemon=True,
                name="web-sni-sniffer",
            )
            _sni_thread.start()


def stop_web_traffic_sniffer():
    """Stop live passive DNS & TLS SNI capture."""
    global _sniffer_process, _sniffer_running, _sni_running
    with _sniffer_lock:
        _sniffer_running = False
        _sni_running = False
        if _sniffer_process:
            try:
                _sniffer_process.terminate()
            except Exception:
                pass
            _sniffer_process = None


def get_web_activity_analytics(db: Session, hours: int = 24) -> dict:
    """Generate aggregated web activity statistics for the dashboard."""
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=hours)

    base_q = (
        select(WebActivityLog)
        .where(WebActivityLog.timestamp >= cutoff)
        .order_by(desc(WebActivityLog.timestamp))
        .limit(5000)
    )
    all_logs = db.scalars(base_q).all()

    total_queries = 0
    category_counts = defaultdict(int)
    streaming_devices = defaultdict(int)
    gaming_devices = defaultdict(int)
    social_devices = defaultdict(int)
    domain_counts = defaultdict(int)
    unique_devices = set()
    violations_count = 0
    blocked_count = 0

    for log in all_logs:
        hits = max(1, log.hit_count or 1)
        root_dom = extract_root_domain(log.domain) or log.domain
        total_queries += hits
        category_counts[log.category] += hits
        domain_counts[root_dom] += hits
        if log.ip_address:
            unique_devices.add(log.ip_address)
        if log.is_violation:
            violations_count += hits
        if log.action == "blocked":
            blocked_count += hits

        dev_name = log.hostname or log.ip_address
        if log.category == "streaming":
            streaming_devices[dev_name] += hits
        elif log.category == "gaming":
            gaming_devices[dev_name] += hits
        elif log.category == "social_media":
            social_devices[dev_name] += hits

    top_streaming = [
        {"device": k, "hits": v}
        for k, v in sorted(streaming_devices.items(), key=lambda x: x[1], reverse=True)[:5]
    ]

    top_gaming = [
        {"device": k, "hits": v}
        for k, v in sorted(gaming_devices.items(), key=lambda x: x[1], reverse=True)[:5]
    ]

    top_social = [
        {"device": k, "hits": v}
        for k, v in sorted(social_devices.items(), key=lambda x: x[1], reverse=True)[:5]
    ]

    top_domains = [
        {"domain": k, "hits": v, "category": categorize_domain(k)}
        for k, v in sorted(domain_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    ]

    return {
        "time_window_hours": hours,
        "total_queries": total_queries,
        "unique_devices_count": len(unique_devices),
        "violations_count": violations_count,
        "blocked_count": blocked_count,
        "category_counts": dict(category_counts),
        "top_streaming_devices": top_streaming,
        "top_gaming_devices": top_gaming,
        "top_social_devices": top_social,
        "top_domains": top_domains,
    }


def _get_active_network_cidrs(
    owner_id: int | None = None,
    include_all_owners: bool = True,
    explicit_network: str | None = None,
) -> list[ipaddress.IPv4Network]:
    """Return the private IPv4 subnet(s) currently active on this host or connected remote agent(s)."""
    cidrs: list[ipaddress.IPv4Network] = []
    seen: set[str] = set()

    def _add(cidr_str: str | None) -> None:
        if not cidr_str or "/" not in str(cidr_str):
            return
        try:
            net = ipaddress.ip_network(str(cidr_str).strip(), strict=False)
            if net.version == 4 and net.is_private and str(net) not in seen:
                seen.add(str(net))
                cidrs.append(net)
        except Exception:
            pass

    if explicit_network:
        _add(explicit_network)
        if cidrs:
            return cidrs

    # 1. Active remote agents (important in cloud mode or multi-site setups)
    try:
        from .agent_registry import get_online_agents
        for agent in get_online_agents(owner_id=owner_id, include_all_owners=include_all_owners):
            _add(agent.get("default_network"))
            for iface in agent.get("interfaces", []):
                if not iface.get("is_virtual"):
                    _add(iface.get("network"))
    except Exception:
        pass

    # 2. Local physical LAN/WLAN interfaces when running on an on-prem host
    if not _is_cloud_host() and not os.environ.get("PYTEST_CURRENT_TEST"):
        try:
            from .discovery import detect_local_subnets, has_local_physical_interface
            if has_local_physical_interface():
                subnets_info = detect_local_subnets()
                for iface in subnets_info.get("interfaces", []):
                    if not iface.get("is_virtual"):
                        _add(iface.get("network"))
                if not cidrs:
                    _add(subnets_info.get("default_network"))
        except Exception:
            pass

    return cidrs


def _is_ip_in_cidrs(ip_str: str | None, cidrs: list[ipaddress.IPv4Network]) -> bool:
    if not ip_str or not cidrs:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return addr.version == 4 and any(addr in net for net in cidrs)
    except Exception:
        return False


def _is_recently_seen(last_seen: datetime | None, max_age_seconds: int) -> bool:
    """Return True if a device's last_seen timestamp is within max_age_seconds (handles UTC or local naive timestamps)."""
    if last_seen is None:
        return False
    now_utc = datetime.now(timezone.utc)
    if last_seen.tzinfo is not None:
        age = (now_utc - last_seen.astimezone(timezone.utc)).total_seconds()
        return age <= max_age_seconds
    # Naive timestamps in SQLite/Postgres may be UTC or local wall-clock; accept if fresh under either
    age_utc = abs((now_utc.replace(tzinfo=None) - last_seen).total_seconds())
    age_local = abs((datetime.now() - last_seen).total_seconds())
    return min(age_utc, age_local) <= max_age_seconds


def get_active_web_sessions(
    db: Session,
    minutes: int = 5,
    include_idle_devices: bool = True,
    owner_id: int | None = None,
    include_all_owners: bool = True,
    network: str | None = None,
) -> list[dict]:
    """
    Returns devices and domains actively communicating within the last `minutes`.
    Also includes currently online devices on the *active* network subnet(s)
    (excluding stale devices from previous networks seen hours/days ago).
    """
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=minutes)
    q = (
        select(WebActivityLog)
        .where(WebActivityLog.timestamp >= cutoff)
        .order_by(desc(WebActivityLog.timestamp))
        .limit(2000)
    )
    recent_logs = db.scalars(q).all()
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    sessions: dict[tuple[str, str], dict] = {}
    for log in recent_logs:
        log_time = log.timestamp
        if log_time.tzinfo is not None:
            log_time = log_time.replace(tzinfo=None)

        root_dom = extract_root_domain(log.domain) or log.domain
        hits = max(1, log.hit_count or 1)
        key = (log.ip_address, root_dom)
        if key not in sessions:
            seconds_ago = max(0, int((now - log_time).total_seconds()))
            status = "active" if seconds_ago < 120 else "idle"
            sessions[key] = {
                "id": log.id,
                "device_id": log.device_id,
                "ip_address": log.ip_address,
                "mac_address": log.mac_address,
                "hostname": log.hostname or log.ip_address,
                "domain": root_dom,
                "category": log.category,
                "protocol": log.protocol,
                "is_violation": log.is_violation,
                "action": log.action,
                "hit_count": hits,
                "last_seen": log.timestamp.isoformat(),
                "seconds_ago": seconds_ago,
                "status": status,
            }
        else:
            sessions[key]["hit_count"] += hits
            if sessions[key]["category"] == "general" and log.category and log.category != "general":
                sessions[key]["category"] = log.category
            if log.is_violation:
                sessions[key]["is_violation"] = True
            if log.action == "blocked":
                sessions[key]["action"] = "blocked"
                sessions[key]["is_violation"] = True

    # Include currently online devices belonging to the active network subnet(s) and recently seen
    if include_idle_devices:
        active_cidrs = _get_active_network_cidrs(
            owner_id=owner_id,
            include_all_owners=include_all_owners,
            explicit_network=network,
        )
        freshness_seconds = max(minutes, 15) * 60
        device_ips_in_sessions = {s["ip_address"] for s in sessions.values()}

        dev_query = select(Device).where(Device.status == "online")
        if not include_all_owners and owner_id is not None:
            dev_query = dev_query.where(Device.owner_id == owner_id)

        online_devices = db.scalars(dev_query).all()
        for dev in online_devices:
            if not dev.ip_address or dev.ip_address in device_ips_in_sessions:
                continue
            # Exclude stale devices from old networks that haven't been seen recently
            if not _is_recently_seen(dev.last_seen, freshness_seconds):
                continue
            # Exclude devices outside the currently active LAN/WLAN subnet(s)
            if active_cidrs and not _is_ip_in_cidrs(dev.ip_address, active_cidrs):
                continue
            sessions[(dev.ip_address, "__idle__")] = {
                "id": None,
                "device_id": dev.id,
                "ip_address": dev.ip_address,
                "mac_address": dev.mac_address,
                "hostname": dev.hostname or dev.ip_address,
                "domain": None,
                "category": "general",
                "protocol": "NETWORK",
                "is_violation": False,
                "action": "monitored",
                "hit_count": 0,
                "last_seen": dev.last_seen.isoformat() if dev.last_seen else None,
                "seconds_ago": 9999,
                "status": "online_idle",
            }

    return sorted(list(sessions.values()), key=lambda s: s["seconds_ago"])
