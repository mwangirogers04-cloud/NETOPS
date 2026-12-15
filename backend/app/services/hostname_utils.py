import re
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..models.device import Device
from ..models.endpoint_update import EndpointUpdate


# Matches synthetic hostnames embedding an IPv4 address (with dashes or dots), e.g.:
#   HOST-192-168-0-101, Host-192-168-0-105, HOST-192.168.0.105,
#   LAN-HOST-192-168-0-101, Phone-192-168-0-114,
#   Samsung-Phone-192-168-0-106, Dell-PC-192-168-0-104, Tenda-Router-192-168-0-1
_IP_EMBEDDED_SYNTHETIC_RE = re.compile(
    r"^(?P<prefix>[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z][A-Za-z0-9]*){0,2})-"
    r"(?P<octets>\d{1,3}(?:[-.]\d{1,3}){3})$"
)

# Matches synthetic hostnames generated from numeric IDs or MAC suffixes, e.g.:
#   HOST-403, DEVICE-403, LAN-DEVICE-403, HOST-B9D1DD, Phone-BEE7AB, Phone-44-DC-E8,
#   Samsung-Phone-BEE7AB, Dell-PC-B9D1DD
# Deliberately does NOT match real/custom hostnames like "Host-Laptop", "DEVICE-A", "DESKTOP-8N0NNSL".
_ID_OR_MAC_SYNTHETIC_RE = re.compile(
    r"^(?P<prefix>HOST|Host|host|LAN-HOST|lan-host|LAN-DEVICE|lan-device|DEVICE|device|Phone|phone|"
    r"[A-Za-z][A-Za-z0-9]*-(?:Phone|Mobile|PC|Laptop|Server|Printer|CCTV|Router|Switch|Firewall|AP|IPPhone|TV|IoT|Device))-"
    r"(?P<ident>\d+|[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){2,5}|[0-9A-Fa-f]{6,12})$"
)

_MAC_SUFFIX_SYNTHETIC_RE = re.compile(
    r"^(?P<prefix>HOST|Host|host|LAN-HOST|lan-host|Phone|phone|"
    r"[A-Za-z][A-Za-z0-9]*-(?:Phone|Mobile|PC|Laptop|Server|Printer|CCTV|Router|Switch|Firewall|AP|IPPhone|TV|IoT|Device))-"
    r"(?P<ident>[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){2,5}|[0-9A-Fa-f]{6,12})$"
)

_VENDOR_BRAND_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("apple",), "Apple"),
    (("samsung",), "Samsung"),
    (("tecno",), "Tecno"),
    (("infinix",), "Infinix"),
    (("itel mobile", "itel "), "Itel"),
    (("transsion",), "Transsion"),
    (("xiaomi", "redmi", "poco"), "Xiaomi"),
    (("huawei",), "Huawei"),
    (("honor",), "Honor"),
    (("oppo",), "Oppo"),
    (("realme",), "Realme"),
    (("oneplus",), "OnePlus"),
    (("vivo",), "Vivo"),
    (("google", "pixel"), "Google"),
    (("nokia", "hmd"), "Nokia"),
    (("motorola",), "Motorola"),
    (("sony",), "Sony"),
    (("lg electronics", "lg innotek", "lge"), "LG"),
    (("zte",), "ZTE"),
    (("dell",), "Dell"),
    (("hewlett", "hp inc", "hp ", "hpe"), "HP"),
    (("lenovo",), "Lenovo"),
    (("asus",), "Asus"),
    (("acer",), "Acer"),
    (("intel",), "Intel"),
    (("microsoft",), "Microsoft"),
    (("toshiba",), "Toshiba"),
    (("msi", "micro-star"), "MSI"),
    (("tenda",), "Tenda"),
    (("tp-link", "tplink"), "TPLink"),
    (("mikrotik", "routerboard"), "MikroTik"),
    (("cisco",), "Cisco"),
    (("sophos",), "Sophos"),
    (("ubiquiti", "unifi"), "Ubiquiti"),
    (("netgear",), "Netgear"),
    (("d-link", "dlink"), "DLink"),
    (("linksys",), "Linksys"),
    (("fortinet",), "Fortinet"),
    (("aruba",), "Aruba"),
    (("hikvision",), "Hikvision"),
    (("dahua",), "Dahua"),
    (("axis",), "Axis"),
    (("canon",), "Canon"),
    (("epson", "seiko epson"), "Epson"),
    (("brother",), "Brother"),
    (("kyocera",), "Kyocera"),
    (("xerox",), "Xerox"),
    (("yealink",), "Yealink"),
    (("grandstream",), "Grandstream"),
    (("polycom",), "Polycom"),
    (("espressif",), "ESP32"),
    (("raspberry",), "RaspberryPi"),
)

_GENERIC_VENDOR_TOKENS = {
    "unknown",
    "unknown vendor",
    "lan device",
    "lan endpoint",
    "generic",
    "private",
    "randomized",
    "locally administered",
    "mobile phone (wi-fi private mac)",
    "none",
    "n/a",
}

_DEVICE_TYPE_ROLE_LABELS: dict[str, str] = {
    "phone": "Phone",
    "mobile": "Phone",
    "ip_phone": "IPPhone",
    "computer": "PC",
    "workstation": "PC",
    "laptop": "Laptop",
    "server": "Server",
    "printer": "Printer",
    "cctv": "CCTV",
    "camera": "CCTV",
    "router": "Router",
    "gateway": "Router",
    "switch": "Switch",
    "firewall": "Firewall",
    "access_point": "AP",
    "tv": "TV",
    "iot": "IoT",
}


def _is_randomized_mac(mac_address: str | None) -> bool:
    """Return True if the MAC address has the IEEE locally-administered (randomized Wi-Fi) bit set."""
    norm = normalize_mac(mac_address)
    if not norm or len(norm) < 2:
        return False
    try:
        first_octet = int(norm[:2], 16)
        return bool(first_octet & 0x02) and not bool(first_octet & 0x01)
    except ValueError:
        return False


def extract_clean_vendor_brand(vendor: str | None) -> str | None:
    """Normalize a raw IEEE OUI vendor string into a crisp, readable brand token for hostnames."""
    if not vendor or not isinstance(vendor, str):
        return None
    raw = vendor.strip()
    low = raw.lower()
    if not raw or low in _GENERIC_VENDOR_TOKENS or "unknown" in low or "private mac" in low or "randomized" in low:
        return None
    for keywords, brand in _VENDOR_BRAND_RULES:
        if any(k in low for k in keywords):
            return brand
    # Generic fallback: clean first alphanumeric token
    first_word = re.split(r"[\s,./()_-]+", raw)[0]
    cleaned = re.sub(r"[^A-Za-z0-9]", "", first_word)
    if len(cleaned) >= 2:
        return cleaned[:14].capitalize() if cleaned.islower() or cleaned.isupper() else cleaned[:14]
    return None

_HEX12_RE = re.compile(r"^[0-9A-F]{12}$")


def normalize_mac(mac: str | None) -> str | None:
    """Return uppercase 12-char hex MAC without separators, or None if empty."""
    if not mac or not isinstance(mac, str):
        return None
    cleaned = mac.strip().replace(":", "").replace("-", "").upper()
    return cleaned or None


def is_ip_synthetic_hostname(hostname: str | None) -> bool:
    """Return True if hostname is an auto-generated IP-embedded fallback name."""
    if not hostname or not isinstance(hostname, str):
        return False
    m = _IP_EMBEDDED_SYNTHETIC_RE.match(hostname.strip())
    if not m:
        return False
    parts = re.split(r"[-.]", m.group("octets"))
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def extract_ip_from_synthetic_hostname(hostname: str | None) -> str | None:
    """Extract dotted IPv4 string from an IP-embedded synthetic hostname, or None."""
    if not hostname or not isinstance(hostname, str):
        return None
    m = _IP_EMBEDDED_SYNTHETIC_RE.match(hostname.strip())
    if not m:
        return None
    parts = re.split(r"[-.]", m.group("octets"))
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return ".".join(str(int(p)) for p in parts)
    return None


def is_synthetic_hostname(hostname: str | None) -> bool:
    """Return True for any auto-generated fallback hostname (IP-, MAC-, or ID-based)."""
    if not hostname or not isinstance(hostname, str):
        return False
    h = hostname.strip()
    if not h:
        return False
    return is_ip_synthetic_hostname(h) or bool(_ID_OR_MAC_SYNTHETIC_RE.match(h))


def is_mac_synthetic_hostname(hostname: str | None) -> bool:
    """Return True for a MAC-suffix synthetic hostname (e.g. HOST-B9D1DD or Phone-BEE7AB)."""
    if not hostname or not isinstance(hostname, str):
        return False
    return bool(_MAC_SUFFIX_SYNTHETIC_RE.match(hostname.strip()))


def _resolve_synthetic_prefix(
    device_type: str | None = None,
    current_hostname: str | None = None,
    incoming_hostname: str | None = None,
    vendor: str | None = None,
    mac_address: str | None = None,
) -> str:
    dtype = (device_type or "").strip().lower()
    brand = extract_clean_vendor_brand(vendor)
    role = _DEVICE_TYPE_ROLE_LABELS.get(dtype)

    if brand:
        if brand == "Apple" and role == "Phone":
            return "iPhone"
        if brand == "Apple" and role in ("PC", "Laptop"):
            return "Apple-Mac"
        if role:
            return f"{brand}-{role}"
        return brand

    if dtype in ("phone", "mobile"):
        return "Phone"
    if role and role in ("Router", "Switch", "Firewall", "Printer", "CCTV", "IPPhone", "TV", "IoT", "Server"):
        return role
    if role and vendor is not None and role != "PC":
        return role
    for cand in (incoming_hostname, current_hostname):
        if cand and cand.strip().lower().startswith("phone-"):
            return "Phone"
    if not dtype and mac_address and _is_randomized_mac(mac_address) and vendor is not None:
        return "Phone"
    return "HOST"


def build_synthetic_hostname(
    ip_address: str | None,
    *,
    device_type: str | None = None,
    vendor: str | None = None,
    mac_address: str | None = None,
    fallback_id: int | str | None = None,
    current_hostname: str | None = None,
    incoming_hostname: str | None = None,
) -> str:
    """
    Build a collision-free, human-readable synthetic hostname.
    - When vendor/device_type are known: e.g. Samsung-Phone-192-168-0-106, Dell-PC-192-168-0-104,
      Tenda-Router-192-168-0-1, iPhone-192-168-0-108.
    - Otherwise falls back to HOST-192-168-0-105 or Phone-192-168-0-105.
    - When IP is absent (e.g. cleared after DHCP reassignment): <Prefix>-<MAC6>
      so offline devices never collide with active IP-derived hostnames.
    """
    prefix = _resolve_synthetic_prefix(
        device_type=device_type,
        current_hostname=current_hostname,
        incoming_hostname=incoming_hostname,
        vendor=vendor,
        mac_address=mac_address,
    )
    clean_ip = (ip_address or "").strip()
    if clean_ip and clean_ip not in ("0.0.0.0", "None"):
        return f"{prefix}-{clean_ip.replace('.', '-')}"

    norm_mac = normalize_mac(mac_address)
    if norm_mac:
        return f"{prefix}-{norm_mac[-6:]}"

    if fallback_id is not None:
        return f"{prefix}-{fallback_id}"

    return f"{prefix}-UNKNOWN"


def reconcile_hostname_for_ip(
    current_hostname: str | None,
    incoming_hostname: str | None,
    ip_address: str | None,
    *,
    device_type: str | None = None,
    vendor: str | None = None,
    mac_address: str | None = None,
    fallback_id: int | str | None = None,
    default_when_empty: bool = False,
) -> str | None:
    """
    Determine the authoritative hostname for a device/endpoint given its current IP.

    Rules:
    1. A real (non-synthetic) incoming hostname always wins.
    2. Otherwise, an existing real (non-synthetic) hostname is preserved (never clobbered by HOST-...).
    3. If both are synthetic (or one is missing and the other is synthetic):
       - When ip_address is present, any IP-embedded or MAC-suffix synthetic name is synced to
         the current IP and upgraded with vendor/role prefix when known (e.g. Samsung-Phone-192-168-0-105).
       - When ip_address is None, any IP-embedded synthetic name is converted to a MAC-based
         fallback (e.g. HOST-B9D1DD) so it never collides with the new owner of that IP.
    4. If neither hostname is set, returns a synthetic hostname only when default_when_empty=True.
    """
    cur = (current_hostname or "").strip() or None
    inc = (incoming_hostname or "").strip() or None
    clean_ip = (ip_address or "").strip() or None
    if clean_ip in ("0.0.0.0", "None"):
        clean_ip = None

    # 1. Real incoming hostname always wins
    if inc and not is_synthetic_hostname(inc):
        return inc

    # 2. Preserve existing real hostname (never overwrite with synthetic HOST-...)
    if cur and not is_synthetic_hostname(cur):
        return cur

    # 3. Both cur and inc are None or synthetic
    if not cur and not inc:
        if default_when_empty:
            return build_synthetic_hostname(
                clean_ip,
                device_type=device_type,
                vendor=vendor,
                mac_address=mac_address,
                fallback_id=fallback_id,
            )
        return None

    if clean_ip:
        # If either hostname is IP-embedded or MAC-based (or device is a phone), always align with current IP
        if (
            is_ip_synthetic_hostname(cur)
            or is_ip_synthetic_hostname(inc)
            or is_mac_synthetic_hostname(cur)
            or is_mac_synthetic_hostname(inc)
            or (device_type or "").strip().lower() in ("phone", "mobile")
            or default_when_empty
        ):
            return build_synthetic_hostname(
                clean_ip,
                device_type=device_type,
                vendor=vendor,
                mac_address=mac_address,
                fallback_id=fallback_id,
                current_hostname=cur,
                incoming_hostname=inc,
            )
        # Preserve stable non-IP ID fallback (e.g. LAN-DEVICE-344) when no IP-based name was requested
        return cur or inc

    # ip_address is None: never retain an IP-embedded synthetic name claiming an IP no longer owned
    if is_ip_synthetic_hostname(cur) or is_ip_synthetic_hostname(inc):
        return build_synthetic_hostname(
            None,
            device_type=device_type,
            vendor=vendor,
            mac_address=mac_address,
            fallback_id=fallback_id,
            current_hostname=cur,
            incoming_hostname=inc,
        )

    return cur or inc


def same_physical_endpoint(
    mac_a: str | None,
    mac_b: str | None,
    *,
    ip_a: str | None = None,
    ip_b: str | None = None,
    host_a: str | None = None,
    host_b: str | None = None,
) -> bool:
    """
    Return True if two records refer to the same physical machine without allowing
    cross-MAC collisions when DHCP rotates IPs or synthetic hostnames.
    """
    norm_a = normalize_mac(mac_a)
    norm_b = normalize_mac(mac_b)

    # When both MACs are known, MAC identity is strictly authoritative.
    if norm_a and norm_b:
        return norm_a == norm_b

    # Only fall back to IP or non-synthetic hostname when at least one side lacks a MAC.
    clean_ip_a = (ip_a or "").strip()
    clean_ip_b = (ip_b or "").strip()
    if clean_ip_a and clean_ip_b and clean_ip_a == clean_ip_b:
        return True

    clean_host_a = (host_a or "").strip()
    clean_host_b = (host_b or "").strip()
    if (
        clean_host_a
        and clean_host_b
        and not is_synthetic_hostname(clean_host_a)
        and not is_synthetic_hostname(clean_host_b)
        and clean_host_a.lower() == clean_host_b.lower()
    ):
        return True

    return False


def clear_conflicting_device_ip(
    db: Session,
    *,
    ip_address: str | None,
    keep_mac: str | None,
    network_name: str | None = None,
    owner_id: int | None = None,
) -> list[Device]:
    """
    Clear ip_address on any other Device currently holding ip_address in the same scope,
    and convert any IP-embedded synthetic hostname on those displaced devices to a MAC-based
    fallback so they cannot collide with the new owner of that IP.
    """
    clean_ip = (ip_address or "").strip()
    norm_keep = normalize_mac(keep_mac)
    if not clean_ip or not norm_keep:
        return []

    conditions = [Device.ip_address == clean_ip]
    clean_net = (network_name or "").strip()
    if clean_net:
        if clean_net.lower() == "home network":
            conditions.append(
                or_(
                    func.lower(Device.network_name) == "home network",
                    Device.network_name.is_(None),
                )
            )
        else:
            conditions.append(func.lower(Device.network_name) == clean_net.lower())
    if owner_id is not None:
        conditions.append(Device.owner_id == owner_id)

    displaced: list[Device] = []
    candidates = db.scalars(select(Device).where(*conditions)).all()
    for other in candidates:
        if not isinstance(other, Device):
            continue
        if normalize_mac(other.mac_address) == norm_keep:
            continue
        other.ip_address = None
        if is_ip_synthetic_hostname(other.hostname):
            other.hostname = build_synthetic_hostname(
                None,
                device_type=other.device_type,
                mac_address=other.mac_address,
                fallback_id=other.id,
                current_hostname=other.hostname,
            )
        sync_endpoint_updates_for_device(db, other)
        displaced.append(other)

    return displaced


def sync_endpoint_updates_for_device(db: Session, device: Device) -> int:
    """
    Keep EndpointUpdate rows belonging to `device` (matched strictly by normalized MAC)
    consistent with the device's current IP address and reconciled hostname.
    Also repairs machine_id when it was previously corrupted to another MAC's 12-hex ID.
    """
    norm_mac = normalize_mac(getattr(device, "mac_address", None))
    if not norm_mac:
        return 0

    updated = 0
    try:
        rows = db.scalars(
            select(EndpointUpdate).where(
                func.upper(func.replace(func.replace(EndpointUpdate.mac_address, ":", ""), "-", "")) == norm_mac
            )
        ).all()
    except Exception:
        return 0

    for ep in rows:
        if not isinstance(ep, EndpointUpdate):
            continue
        changed = False

        if ep.ip_address != device.ip_address:
            ep.ip_address = device.ip_address
            changed = True

        target_host = reconcile_hostname_for_ip(
            current_hostname=ep.hostname,
            incoming_hostname=device.hostname,
            ip_address=device.ip_address,
            device_type=getattr(device, "device_type", None),
            vendor=getattr(device, "vendor", None),
            mac_address=device.mac_address,
            fallback_id=getattr(device, "id", None),
            default_when_empty=True,
        )
        if target_host and ep.hostname != target_host:
            ep.hostname = target_host
            changed = True

        # Repair machine_id if it looks like a stale 12-hex MAC belonging to a different device
        if ep.machine_id:
            mid_clean = ep.machine_id.strip().upper()
            if _HEX12_RE.match(mid_clean) and mid_clean != norm_mac:
                ep.machine_id = norm_mac
                changed = True

        if changed:
            updated += 1

    return updated


def reconcile_all_device_hostname_ip_collisions(db: Session) -> dict[str, int]:
    """
    Idempotent reconciliation pass across all Device and EndpointUpdate rows:
    1. Resolves duplicate active IP assignments across different MACs (keeping the online/most-recently-seen device).
    2. Aligns every IP-embedded synthetic hostname with the device's actual current IP (or MAC suffix if IP is None).
    3. Synchronizes EndpointUpdate records with their authoritative Device (by normalized MAC), fixing stale IPs,
       mismatched synthetic hostnames, and cross-MAC corrupted machine_ids.
    """
    devices_updated = 0
    endpoints_updated = 0
    duplicate_ips_cleared = 0

    devices = list(db.scalars(select(Device).order_by(Device.id)).all())

    # 1. Resolve duplicate IPs within the same network scope (prefer online, then most recent last_seen, then highest id)
    by_scope_ip: dict[tuple[str, str], list[Device]] = {}
    for d in devices:
        if not isinstance(d, Device):
            continue
        ip = (d.ip_address or "").strip()
        if not ip or ip == "0.0.0.0":
            continue
        net_key = (d.network_name or "Home Network").strip().lower()
        by_scope_ip.setdefault((net_key, ip), []).append(d)

    for (_net_key, _ip), group in by_scope_ip.items():
        if len(group) <= 1:
            continue
        group.sort(
            key=lambda dev: (
                1 if dev.status == "online" else 0,
                dev.last_seen.timestamp() if dev.last_seen else 0.0,
                dev.id or 0,
            ),
            reverse=True,
        )
        for loser in group[1:]:
            loser.ip_address = None
            duplicate_ips_cleared += 1

    # 2. Reconcile synthetic hostnames on all devices
    devices_by_mac: dict[str, Device] = {}
    for d in devices:
        if not isinstance(d, Device):
            continue
        norm_mac = normalize_mac(d.mac_address)
        if norm_mac:
            devices_by_mac[norm_mac] = d

        reconciled = reconcile_hostname_for_ip(
            current_hostname=d.hostname,
            incoming_hostname=None,
            ip_address=d.ip_address,
            device_type=d.device_type,
            mac_address=d.mac_address,
            fallback_id=d.id,
            default_when_empty=False,
        )
        if reconciled != d.hostname:
            d.hostname = reconciled
            devices_updated += 1

    # 3. Reconcile EndpointUpdate rows against their matching Device (strictly by MAC)
    endpoints = list(db.scalars(select(EndpointUpdate).order_by(EndpointUpdate.id)).all())
    for ep in endpoints:
        if not isinstance(ep, EndpointUpdate):
            continue
        ep_mac = normalize_mac(ep.mac_address)
        dev = devices_by_mac.get(ep_mac) if ep_mac else None
        changed = False

        if dev is not None:
            if ep.ip_address != dev.ip_address:
                ep.ip_address = dev.ip_address
                changed = True
            target_host = reconcile_hostname_for_ip(
                current_hostname=ep.hostname,
                incoming_hostname=dev.hostname,
                ip_address=dev.ip_address,
                device_type=dev.device_type,
                mac_address=dev.mac_address,
                fallback_id=dev.id,
                default_when_empty=True,
            )
            if target_host and ep.hostname != target_host:
                ep.hostname = target_host
                changed = True
            if ep.machine_id and ep_mac:
                mid_clean = ep.machine_id.strip().upper()
                if _HEX12_RE.match(mid_clean) and mid_clean != ep_mac:
                    ep.machine_id = ep_mac
                    changed = True
        else:
            # Orphan EndpointUpdate without a matching Device: still align any mismatched synthetic hostname to its IP
            target_host = reconcile_hostname_for_ip(
                current_hostname=ep.hostname,
                incoming_hostname=None,
                ip_address=ep.ip_address,
                mac_address=ep.mac_address,
                fallback_id=ep.id,
                default_when_empty=False,
            )
            if target_host and ep.hostname != target_host:
                ep.hostname = target_host
                changed = True

        if changed:
            endpoints_updated += 1

    return {
        "devices_updated": devices_updated,
        "endpoints_updated": endpoints_updated,
        "duplicate_ips_cleared": duplicate_ips_cleared,
    }
