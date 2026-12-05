"""
NETOPS Unified Firewall Policy & Enforcement Engine
---------------------------------------------------
Compiles FirewallRule rows into:
1. Local / Gateway OS Enforcement:
   - Domain & Category blocks -> /etc/hosts sinkhole + NETOPS_SITE_BLOCK iptables chain + built-in DNS sinkhole
   - IP / CIDR & Port / Protocol rules -> dedicated iptables/ip6tables chain NETOPS_FW_RULES (INPUT/OUTPUT/FORWARD)
   - Device IP/MAC blocks -> L2 quarantine & active external firewall driver
2. Versioned Agent Rule Bundles:
   - Deterministic SHA-256 ruleset version pushed to all connected Linux/Windows/macOS agents
     so clicking "Block" in NETOPS enforces across every connected machine automatically.
3. Smart Quick-Block Classifier:
   - Accepts any raw user input (domain, URL, IP, CIDR, port, protocol:port, MAC, or category)
     and classifies + validates it with safety guardrails.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import platform
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models.firewall_rule import FirewallRule
from ..models.web_activity import WebFilterPolicy
from .site_blocker import (
    apply_blocked_domains,
    is_cloud_runtime,
    normalize_block_domain,
)
from .web_categorizer import (
    GAMBLING_ADULT_DOMAINS,
    GAMING_DOMAINS,
    SOCIAL_MEDIA_DOMAINS,
    STREAMING_DOMAINS,
    parse_domain_list,
)

logger = logging.getLogger("netops.firewall_engine")

FW_IPTABLES_CHAIN = "NETOPS_FW_RULES"

_ENFORCE_LOCK = threading.Lock()
_LAST_ENFORCE_REPORT: dict[str, Any] = {
    "enforced_at": None,
    "rules_version": "",
    "active_rules": 0,
    "domains_blocked": 0,
    "iptables_rules": 0,
    "mode": "idle",
    "details": [],
}

# Fast cached domain lookup for built-in DNS server
_DNS_FW_CACHE_LOCK = threading.Lock()
_DNS_FW_CACHE: dict[str, Any] = {
    "ts": 0.0,
    "block_domains": set(),
    "allow_domains": set(),
}

DOH_BYPASS_DOMAINS = {
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "doh.opendns.com",
    "dns.quad9.net",
    "doh.cleanbrowsing.org",
    "dns.nextdns.io",
    "mozilla.cloudflare-dns.com",
    "mask.icloud.com",
    "mask-h2.icloud.com",
}

CATEGORY_DOMAIN_MAP: dict[str, set[str]] = {
    "social_media": set(SOCIAL_MEDIA_DOMAINS),
    "streaming": set(STREAMING_DOMAINS),
    "gaming": set(GAMING_DOMAINS),
    "gambling_adult": set(GAMBLING_ADULT_DOMAINS),
    "adult": {
        "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com",
        "onlyfans.com", "redtube.com", "youporn.com", "chaturbate.com",
    },
    "gambling": {
        "betway.com", "betway.co.ke", "sportpesa.com", "sportpesa.co.ke",
        "betika.com", "1xbet.com", "22bet.com", "mozzartbet.co.ke",
        "mozzartbet.com", "odibets.com", "betpawa.co.ke", "shabiki.com",
        "bangbet.com", "cheza.co.ke", "maybets.com", "betlion.ke",
        "kwikbet.co.ke", "helabet.com", "melbet.com", "pokerstars.com",
        "888casino.com", "bet365.com", "stake.com",
    },
    "doh_bypass": set(DOH_BYPASS_DOMAINS),
}

SERVICE_PORT_ALIASES: dict[str, tuple[str, str, str]] = {
    "ssh": ("22", "tcp", "Block SSH (TCP 22)"),
    "telnet": ("23", "tcp", "Block Telnet (TCP 23)"),
    "ftp": ("21", "tcp", "Block FTP (TCP 21)"),
    "smtp": ("25", "tcp", "Block SMTP (TCP 25)"),
    "http": ("80", "tcp", "Block HTTP (TCP 80)"),
    "smb": ("445", "tcp", "Block SMB (TCP 445)"),
    "rdp": ("3389", "tcp", "Block RDP (TCP 3389)"),
    "vnc": ("5900", "tcp", "Block VNC (TCP 5900)"),
    "bittorrent": ("6881-6889", "any", "Block BitTorrent (6881-6889)"),
    "torrent": ("6881-6889", "any", "Block BitTorrent (6881-6889)"),
}

FIREWALL_PRESETS: list[dict[str, Any]] = [
    {
        "id": "preset_social_media",
        "name": "Block Social Media",
        "description": "Blocks TikTok, Facebook, Instagram, X/Twitter, Reddit, Snapchat, Telegram & WhatsApp Web",
        "rule_type": "category",
        "target": "social_media",
        "protocol": "any",
        "direction": "outbound",
        "action": "block",
        "icon": "users",
    },
    {
        "id": "preset_streaming",
        "name": "Block Video & Audio Streaming",
        "description": "Blocks YouTube, Netflix, Twitch, Prime Video, Showmax, Spotify & online movie/radio streams",
        "rule_type": "category",
        "target": "streaming",
        "protocol": "any",
        "direction": "outbound",
        "action": "block",
        "icon": "tv",
    },
    {
        "id": "preset_gambling_adult",
        "name": "Block Betting & Adult Sites",
        "description": "Blocks SportPesa, Betika, Betway, 1xBet, OdiBets, casinos & adult content",
        "rule_type": "category",
        "target": "gambling_adult",
        "protocol": "any",
        "direction": "outbound",
        "action": "block",
        "icon": "shield-alert",
    },
    {
        "id": "preset_gaming",
        "name": "Block Online Gaming",
        "description": "Blocks Steam, Roblox, Epic Games, Discord, PlayStation, Xbox & Riot Games",
        "rule_type": "category",
        "target": "gaming",
        "protocol": "any",
        "direction": "outbound",
        "action": "block",
        "icon": "gamepad",
    },
    {
        "id": "preset_doh_bypass",
        "name": "Block DNS-over-HTTPS Bypass",
        "description": "Prevents browsers from bypassing firewall DNS filtering via Cloudflare/Google DoH & iCloud Relay",
        "rule_type": "category",
        "target": "doh_bypass",
        "protocol": "any",
        "direction": "outbound",
        "action": "block",
        "icon": "lock",
    },
    {
        "id": "preset_rdp",
        "name": "Block Remote Desktop (RDP 3389)",
        "description": "Blocks TCP port 3389 to stop unauthorized RDP sessions & ransomware lateral movement",
        "rule_type": "port",
        "target": "3389",
        "protocol": "tcp",
        "direction": "both",
        "action": "block",
        "icon": "monitor-off",
    },
    {
        "id": "preset_telnet",
        "name": "Block Insecure Telnet (TCP 23)",
        "description": "Blocks cleartext Telnet traffic on TCP port 23",
        "rule_type": "port",
        "target": "23",
        "protocol": "tcp",
        "direction": "both",
        "action": "block",
        "icon": "terminal",
    },
    {
        "id": "preset_smb",
        "name": "Block SMB File Sharing (TCP 445)",
        "description": "Blocks Windows SMB port 445 to mitigate worm/ransomware propagation",
        "rule_type": "port",
        "target": "445",
        "protocol": "tcp",
        "direction": "both",
        "action": "block",
        "icon": "folder-lock",
    },
    {
        "id": "preset_bittorrent",
        "name": "Block BitTorrent P2P (6881-6889)",
        "description": "Blocks standard BitTorrent peer-to-peer ports (TCP & UDP 6881-6889)",
        "rule_type": "port",
        "target": "6881-6889",
        "protocol": "any",
        "direction": "both",
        "action": "block",
        "icon": "ban",
    },
]

_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
_PORT_SPEC_RE = re.compile(
    r"^(?:(?P<proto>tcp|udp|any)\s*[:/\s]\s*)?(?:port\s+)?(?P<start>\d{1,5})(?:\s*[-:]\s*(?P<end>\d{1,5}))?$",
    re.IGNORECASE,
)

_PROTECTED_INFRA_IPS = {"127.0.0.1", "::1", "0.0.0.0", "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}

# Multi-domain service families: blocking/unblocking any domain in a family
# keeps all companion domains (CDNs, WebSockets, short links) in sync so
# blocking genuinely denies access and unblocking genuinely restores reachability.
COMPANION_DOMAIN_FAMILIES: tuple[set[str], ...] = (
    {"whatsapp.com", "whatsapp.net"},
    {"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com"},
    {"facebook.com", "fbcdn.net", "fbsbx.com", "messenger.com"},
    {"instagram.com", "cdninstagram.com"},
    {"tiktok.com", "tiktokcdn.com", "tiktokv.com", "tiktokcdn-eu.com", "tiktokcdn-us.com", "bytedance.com"},
    {"netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com"},
    {"x.com", "twitter.com", "twimg.com"},
    {"discord.com", "discordapp.com", "discord.gg", "discordapp.net"},
    {"telegram.org", "t.me"},
    {"flashscore.com", "flashscore.co.ke", "flashscore.ninja", "flashscore.mobi"},
)


def get_domain_family_roots(domain: str) -> set[str]:
    """
    Return the root domain plus any companion service root domains.
    Example: 'webtp.whatsapp.net' -> {'whatsapp.com', 'whatsapp.net'}
    """
    from .web_categorizer import clean_domain, extract_root_domain

    cleaned = clean_domain(domain)
    if not cleaned:
        return set()
    root = extract_root_domain(cleaned) or cleaned
    roots = {root}
    if cleaned != root:
        roots.add(cleaned)
    for family in COMPANION_DOMAIN_FAMILIES:
        if root in family or any(cleaned == f or cleaned.endswith("." + f) for f in family):
            roots.update(family)
    return roots


def domain_matches_any_root(candidate: str, roots: set[str]) -> bool:
    """Return True if candidate equals or is a subdomain of any root in `roots`."""
    from .web_categorizer import clean_domain

    c = clean_domain(candidate)
    if not c or not roots:
        return False
    return any(c == r or c.endswith("." + r) for r in roots)


def invalidate_firewall_dns_cache() -> None:
    """Force the built-in DNS server to reload FirewallRule domain rules immediately."""
    with _DNS_FW_CACHE_LOCK:
        _DNS_FW_CACHE["ts"] = 0.0
    try:
        from .dns_server import invalidate_dns_policy_cache
        invalidate_dns_policy_cache()
    except Exception:
        pass


def validate_port_spec(spec: str) -> str:
    """Validate and normalize a port or port range ('3389' or '6881-6889'). Raises ValueError if invalid."""
    cleaned = spec.strip().replace(":", "-")
    if "-" in cleaned:
        parts = cleaned.split("-", 1)
        if not (parts[0].isdigit() and parts[1].isdigit()):
            raise ValueError(f"Invalid port range: {spec}")
        p1, p2 = int(parts[0]), int(parts[1])
        if not (1 <= p1 <= 65535 and 1 <= p2 <= 65535 and p1 <= p2):
            raise ValueError(f"Port range must be between 1 and 65535: {spec}")
        return f"{p1}-{p2}" if p1 != p2 else str(p1)
    if not cleaned.isdigit():
        raise ValueError(f"Invalid port number: {spec}")
    p = int(cleaned)
    if not (1 <= p <= 65535):
        raise ValueError(f"Port must be between 1 and 65535: {spec}")
    return str(p)


def validate_ip_or_cidr(raw: str) -> str:
    """Validate and normalize an IPv4/IPv6 address or CIDR subnet with safety checks."""
    cleaned = raw.strip()
    if "/" in cleaned:
        net = ipaddress.ip_network(cleaned, strict=False)
        if net.prefixlen == 0:
            raise ValueError("Refusing to block 0.0.0.0/0 or ::/0 (entire internet).")
        if net.is_loopback:
            raise ValueError("Refusing to block loopback subnet.")
        return str(net)
    addr = ipaddress.ip_address(cleaned)
    if addr.is_loopback or addr.is_unspecified or str(addr) in _PROTECTED_INFRA_IPS:
        raise ValueError(f"Refusing to block protected address: {cleaned}")
    return str(addr)


def normalize_rule_fields(
    rule_type: str,
    target: str,
    protocol: str = "any",
    direction: str = "both",
    action: str = "block",
    scope: str = "all",
) -> dict[str, str]:
    """Validate and normalize fields for creating or updating a FirewallRule."""
    rtype = (rule_type or "").strip().lower()
    if rtype not in {"domain", "ip", "port", "device", "category"}:
        raise ValueError(f"Unsupported rule_type '{rule_type}'. Must be domain, ip, port, device, or category.")

    proto = (protocol or "any").strip().lower()
    if proto not in {"any", "tcp", "udp", "icmp"}:
        raise ValueError(f"Unsupported protocol '{protocol}'. Must be any, tcp, udp, or icmp.")

    dir_norm = (direction or "both").strip().lower()
    if dir_norm not in {"both", "outbound", "inbound"}:
        raise ValueError(f"Unsupported direction '{direction}'. Must be both, outbound, or inbound.")

    act = (action or "block").strip().lower()
    if act not in {"block", "allow"}:
        raise ValueError(f"Unsupported action '{action}'. Must be block or allow.")

    scope_norm = (scope or "all").strip().lower()
    if scope_norm not in {"all", "gateway", "agents"}:
        raise ValueError(f"Unsupported scope '{scope}'. Must be all, gateway, or agents.")

    raw_target = (target or "").strip()
    if not raw_target:
        raise ValueError("Target cannot be empty.")

    if rtype == "domain":
        norm_target = normalize_block_domain(raw_target)
        if not norm_target:
            raise ValueError(f"Invalid or protected domain: '{raw_target}'")
    elif rtype == "ip":
        norm_target = validate_ip_or_cidr(raw_target)
    elif rtype == "port":
        norm_target = validate_port_spec(raw_target)
        if proto == "icmp":
            proto = "tcp"
    elif rtype == "device":
        if _MAC_RE.match(raw_target):
            norm_target = raw_target.replace("-", ":").upper()
        else:
            norm_target = validate_ip_or_cidr(raw_target)
    elif rtype == "category":
        cat = raw_target.lower().replace(" ", "_").replace("-", "_")
        if cat not in CATEGORY_DOMAIN_MAP:
            valid = ", ".join(sorted(CATEGORY_DOMAIN_MAP.keys()))
            raise ValueError(f"Unknown category '{raw_target}'. Valid categories: {valid}")
        norm_target = cat
    else:
        norm_target = raw_target

    return {
        "rule_type": rtype,
        "target": norm_target,
        "protocol": proto,
        "direction": dir_norm,
        "action": act,
        "scope": scope_norm,
    }


def classify_quick_block_input(raw_input: str) -> dict[str, str]:
    """
    Smart classifier for the 'Block Anything' bar.
    Accepts domains, URLs, IPs, CIDRs, ports (e.g. '3389', 'tcp:22', 'port 445', 'rdp'),
    MAC addresses, or category names, and returns normalized rule fields + a clean name.
    """
    text = (raw_input or "").strip()
    if not text:
        raise ValueError("Please enter a domain, IP/subnet, port, MAC address, or category to block.")

    lower = text.lower().strip()

    # 1. Exact category match
    cat_key = lower.replace(" ", "_").replace("-", "_")
    if cat_key in CATEGORY_DOMAIN_MAP:
        pretty = cat_key.replace("_", " ").title()
        return {
            "name": f"Block {pretty}",
            "rule_type": "category",
            "target": cat_key,
            "protocol": "any",
            "direction": "outbound",
            "action": "block",
            "scope": "all",
        }

    # 2. Well-known service name alias (rdp, ssh, telnet, smb, bittorrent...)
    if lower in SERVICE_PORT_ALIASES:
        port_val, proto_val, label = SERVICE_PORT_ALIASES[lower]
        return {
            "name": label,
            "rule_type": "port",
            "target": port_val,
            "protocol": proto_val,
            "direction": "both",
            "action": "block",
            "scope": "all",
        }

    # 3. MAC address -> device
    if _MAC_RE.match(text):
        mac = text.replace("-", ":").upper()
        return {
            "name": f"Block Device {mac}",
            "rule_type": "device",
            "target": mac,
            "protocol": "any",
            "direction": "both",
            "action": "block",
            "scope": "all",
        }

    # 4. Port specification (e.g. "3389", "tcp:22", "udp/5353", "port 445", "6881-6889")
    m = _PORT_SPEC_RE.match(text)
    if m:
        proto = (m.group("proto") or "any").lower()
        start = m.group("start")
        end = m.group("end")
        port_spec = validate_port_spec(f"{start}-{end}" if end else start)
        proto_label = proto.upper() if proto != "any" else "TCP/UDP"
        return {
            "name": f"Block Port {port_spec} ({proto_label})",
            "rule_type": "port",
            "target": port_spec,
            "protocol": proto,
            "direction": "both",
            "action": "block",
            "scope": "all",
        }

    # 5. IP address or CIDR subnet
    try:
        if "/" in text:
            net_str = validate_ip_or_cidr(text)
            return {
                "name": f"Block Subnet {net_str}",
                "rule_type": "ip",
                "target": net_str,
                "protocol": "any",
                "direction": "both",
                "action": "block",
                "scope": "all",
            }
        addr = ipaddress.ip_address(text)
        ip_str = validate_ip_or_cidr(text)
        if addr.version == 4 and addr.is_private:
            return {
                "name": f"Block LAN Device {ip_str}",
                "rule_type": "device",
                "target": ip_str,
                "protocol": "any",
                "direction": "both",
                "action": "block",
                "scope": "all",
            }
        return {
            "name": f"Block IP {ip_str}",
            "rule_type": "ip",
            "target": ip_str,
            "protocol": "any",
            "direction": "both",
            "action": "block",
            "scope": "all",
        }
    except ValueError as exc:
        # If it looked like an IP/CIDR and failed safety validation, re-raise the clear safety error
        if "Refusing to block" in str(exc):
            raise

    # 6. Domain or URL
    dom = normalize_block_domain(text)
    if dom:
        if dom.startswith("www.") and normalize_block_domain(dom[4:]):
            dom = dom[4:]
        return {
            "name": f"Block {dom}",
            "rule_type": "domain",
            "target": dom,
            "protocol": "any",
            "direction": "outbound",
            "action": "block",
            "scope": "all",
        }

    raise ValueError(
        f"Could not recognize '{text}' as a valid domain, IP/subnet, port, MAC address, or category."
    )


def _expand_rule_domains(rules: list[FirewallRule], include_web_policy: bool = True, db: Session | None = None) -> tuple[list[str], list[str]]:
    """Return (blocked_domains, allowed_domains) derived from active FirewallRules (+ WebFilterPolicy)."""
    blocked: set[str] = set()
    allowed: set[str] = set()

    for rule in rules:
        if not rule.enabled:
            continue
        if rule.rule_type == "domain":
            dom = normalize_block_domain(rule.target)
            if not dom:
                continue
            family_roots = get_domain_family_roots(dom)
            if rule.action == "allow":
                allowed.add(dom)
                allowed.update(family_roots)
            else:
                blocked.add(dom)
                blocked.update(family_roots)
        elif rule.rule_type == "category":
            cat_domains = CATEGORY_DOMAIN_MAP.get(rule.target.lower(), set())
            if rule.action == "allow":
                allowed.update(cat_domains)
            else:
                blocked.update(cat_domains)

    if include_web_policy and db is not None:
        try:
            policy = db.scalar(select(WebFilterPolicy).limit(1))
            if policy and policy.custom_blocked_domains:
                for d in parse_domain_list(policy.custom_blocked_domains):
                    nd = normalize_block_domain(d)
                    if nd:
                        blocked.add(nd)
            if policy and policy.custom_allowed_domains:
                for d in parse_domain_list(policy.custom_allowed_domains):
                    nd = normalize_block_domain(d)
                    if nd:
                        allowed.add(nd)
                        allowed.update(get_domain_family_roots(nd))
        except Exception:
            pass

    # Explicit ALLOW overrides BLOCK (including subdomains and companion service domains)
    effective_blocked = sorted(
        b for b in blocked if not domain_matches_any_root(b, allowed)
    )
    return effective_blocked, sorted(allowed)


def evaluate_firewall_domain_rules(domain: str) -> str | None:
    """
    Fast cached check for the built-in DNS server.
    Returns 'allow', 'block', or None if no FirewallRule matches this domain.
    """
    if not domain:
        return None
    dom = domain.strip().lower().rstrip(".")
    now = time.time()

    with _DNS_FW_CACHE_LOCK:
        cache_stale = (now - _DNS_FW_CACHE["ts"]) > 5.0

    if cache_stale:
        try:
            from ..database import SessionLocal
            with SessionLocal() as db:
                rules = db.scalars(
                    select(FirewallRule)
                    .where(FirewallRule.enabled == True)
                    .where(FirewallRule.rule_type.in_(["domain", "category"]))
                    .order_by(FirewallRule.priority.asc(), FirewallRule.id.asc())
                ).all()
                blk, alw = _expand_rule_domains(list(rules), include_web_policy=False)
            with _DNS_FW_CACHE_LOCK:
                _DNS_FW_CACHE["block_domains"] = set(blk)
                _DNS_FW_CACHE["allow_domains"] = set(alw)
                _DNS_FW_CACHE["ts"] = now
        except Exception:
            pass

    with _DNS_FW_CACHE_LOCK:
        allow_set = _DNS_FW_CACHE["allow_domains"]
        block_set = _DNS_FW_CACHE["block_domains"]

    for a in allow_set:
        if dom == a or dom.endswith("." + a):
            return "allow"
    for b in block_set:
        if dom == b or dom.endswith("." + b):
            return "block"
    return None


def build_agent_firewall_bundle(db: Session) -> dict[str, Any]:
    """
    Compile all enabled firewall rules applicable to connected agents into a
    deterministic, versioned JSON payload.
    """
    all_rules = db.scalars(
        select(FirewallRule)
        .where(FirewallRule.enabled == True)
        .order_by(FirewallRule.priority.asc(), FirewallRule.id.asc())
    ).all()

    agent_rules = [r for r in all_rules if r.scope in ("all", "agents")]
    block_domains, allow_domains = _expand_rule_domains(agent_rules, include_web_policy=True, db=db)

    serialized_rules = [
        {
            "id": r.id,
            "name": r.name,
            "rule_type": r.rule_type,
            "target": r.target,
            "protocol": r.protocol,
            "direction": r.direction,
            "action": r.action,
            "priority": r.priority,
        }
        for r in agent_rules
        if r.rule_type in ("ip", "port", "device")
    ]

    canonical_payload = {
        "block_domains": block_domains,
        "allow_domains": allow_domains,
        "rules": serialized_rules,
    }
    version_hash = hashlib.sha256(
        json.dumps(canonical_payload, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]

    return {
        "version": version_hash,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "rule_count": len(agent_rules),
        **canonical_payload,
    }


def _run_iptables(binary: str, args: list[str]) -> tuple[bool, str]:
    """Execute iptables/ip6tables safely (with sudo -n fallback if non-root)."""
    bin_path = shutil.which(binary) or f"/usr/sbin/{binary}"
    if not os.path.exists(bin_path):
        return False, f"{binary} not installed"
    cmd = [bin_path] + args
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=5)
        if res.returncode == 0:
            return True, res.stdout
        if hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo"):
            sres = subprocess.run(["sudo", "-n"] + cmd, capture_output=True, text=True, check=False, timeout=5)
            return sres.returncode == 0, (sres.stdout or sres.stderr)
        return False, res.stderr.strip()
    except Exception as exc:
        return False, str(exc)


def _sync_iptables_firewall_rules(rules: list[FirewallRule]) -> dict[str, Any]:
    """
    Apply enabled IP/CIDR and Port/Protocol rules into Linux iptables/ip6tables
    dedicated chain NETOPS_FW_RULES hooked into INPUT, OUTPUT, and FORWARD.
    """
    if platform.system().lower() != "linux" or is_cloud_runtime() or os.environ.get("PYTEST_CURRENT_TEST"):
        return {
            "status": "skipped",
            "reason": "non-linux, cloud, or test runtime",
            "applied_count": 0,
        }

    applied_count = 0
    errors: list[str] = []

    for binary in ("iptables", "ip6tables"):
        is_v6 = (binary == "ip6tables")
        ok_new, _ = _run_iptables(binary, ["-N", FW_IPTABLES_CHAIN])
        ok_flush, err_flush = _run_iptables(binary, ["-F", FW_IPTABLES_CHAIN])
        if not ok_flush and not ok_new:
            if not is_v6:
                errors.append(f"{binary}: {err_flush}")
            continue

        # Hook chain at top of INPUT, OUTPUT, FORWARD if not already linked
        for parent in ("INPUT", "OUTPUT", "FORWARD"):
            chk_ok, _ = _run_iptables(binary, ["-C", parent, "-j", FW_IPTABLES_CHAIN])
            if not chk_ok:
                _run_iptables(binary, ["-I", parent, "1", "-j", FW_IPTABLES_CHAIN])

        # Always preserve loopback traffic so local backend/UI never locks itself out
        _run_iptables(binary, ["-A", FW_IPTABLES_CHAIN, "-i", "lo", "-j", "RETURN"])
        _run_iptables(binary, ["-A", FW_IPTABLES_CHAIN, "-o", "lo", "-j", "RETURN"])

        # Apply rules in priority order
        for rule in rules:
            if not rule.enabled or rule.scope not in ("all", "gateway"):
                continue

            if rule.rule_type == "ip":
                try:
                    net = ipaddress.ip_network(rule.target, strict=False)
                except ValueError:
                    continue
                if (net.version == 6) != is_v6:
                    continue

                protos = ["tcp", "udp"] if rule.protocol == "any" else [rule.protocol]
                for proto in protos:
                    jump = "ACCEPT" if rule.action == "allow" else ("REJECT" if proto == "tcp" else "DROP")
                    extra_jump = ["--reject-with", "tcp-reset"] if jump == "REJECT" else []
                    comment = f"netops_rule_{rule.id}"

                    if rule.direction in ("outbound", "both"):
                        args = ["-A", FW_IPTABLES_CHAIN, "-p", proto, "-d", str(net),
                                "-m", "comment", "--comment", comment, "-j", jump] + extra_jump
                        ok, _ = _run_iptables(binary, args)
                        if ok:
                            applied_count += 1
                    if rule.direction in ("inbound", "both"):
                        args = ["-A", FW_IPTABLES_CHAIN, "-p", proto, "-s", str(net),
                                "-m", "comment", "--comment", comment, "-j", jump] + extra_jump
                        ok, _ = _run_iptables(binary, args)
                        if ok:
                            applied_count += 1

            elif rule.rule_type == "port":
                port_arg = rule.target.replace("-", ":")
                protos = ["tcp", "udp"] if rule.protocol == "any" else [rule.protocol]
                for proto in protos:
                    if proto not in ("tcp", "udp"):
                        continue
                    jump = "ACCEPT" if rule.action == "allow" else ("REJECT" if proto == "tcp" else "DROP")
                    extra_jump = ["--reject-with", "tcp-reset"] if jump == "REJECT" else []
                    comment = f"netops_rule_{rule.id}"

                    if rule.direction in ("outbound", "both"):
                        args = ["-A", FW_IPTABLES_CHAIN, "-p", proto, "--dport", port_arg,
                                "-m", "comment", "--comment", comment, "-j", jump] + extra_jump
                        ok, _ = _run_iptables(binary, args)
                        if ok:
                            applied_count += 1
                    if rule.direction in ("inbound", "both"):
                        args = ["-A", FW_IPTABLES_CHAIN, "-p", proto, "--sport", port_arg,
                                "-m", "comment", "--comment", comment, "-j", jump] + extra_jump
                        ok, _ = _run_iptables(binary, args)
                        if ok:
                            applied_count += 1

    return {
        "status": "enforced" if not errors else "degraded",
        "applied_count": applied_count,
        "errors": errors,
    }


def collect_iptables_hit_counts(db: Session) -> dict[int, int]:
    """Read live packet hit counts from NETOPS_FW_RULES iptables comments and persist deltas."""
    if platform.system().lower() != "linux" or is_cloud_runtime() or os.environ.get("PYTEST_CURRENT_TEST"):
        return {}

    hits: dict[int, int] = {}
    for binary in ("iptables", "ip6tables"):
        ok, out = _run_iptables(binary, ["-L", FW_IPTABLES_CHAIN, "-v", "-n", "-x"])
        if not ok or not out:
            continue
        for line in out.splitlines():
            m = re.search(r"netops_rule_(\d+)", line)
            if not m:
                continue
            rule_id = int(m.group(1))
            parts = line.split()
            if parts and parts[0].isdigit():
                pkts = int(parts[0])
                hits[rule_id] = hits.get(rule_id, 0) + pkts

    if hits:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        rules = db.scalars(select(FirewallRule).where(FirewallRule.id.in_(list(hits.keys())))).all()
        changed = False
        for r in rules:
            if hits.get(r.id, 0) > r.hit_count:
                r.hit_count = hits[r.id]
                r.last_hit_at = now
                changed = True
        if changed:
            db.commit()
    return hits


def apply_firewall_rules_locally(db: Session) -> dict[str, Any]:
    """
    Enforce all active FirewallRules on the local NETOPS host/gateway immediately:
    - Domain & Category rules -> site_blocker (/etc/hosts + NETOPS_SITE_BLOCK) + DNS cache invalidation
    - IP & Port rules -> NETOPS_FW_RULES iptables/ip6tables chain
    - Device rules -> L2 quarantine (when on LAN host)
    """
    with _ENFORCE_LOCK:
        all_rules = db.scalars(
            select(FirewallRule)
            .where(FirewallRule.enabled == True)
            .order_by(FirewallRule.priority.asc(), FirewallRule.id.asc())
        ).all()

        gateway_rules = [r for r in all_rules if r.scope in ("all", "gateway")]
        block_domains, _ = _expand_rule_domains(gateway_rules, include_web_policy=True, db=db)

        details: list[str] = []

        # 1. Domain & Category enforcement
        invalidate_firewall_dns_cache()
        site_result: dict[str, Any] = {"status": "skipped"}
        if not os.environ.get("PYTEST_CURRENT_TEST"):
            try:
                site_result = apply_blocked_domains(block_domains, force=True)
                details.append(f"Domains/Categories: {len(block_domains)} blocked ({site_result.get('hosts', 'ok')})")
            except Exception as exc:
                details.append(f"Domain enforcement note: {exc}")

        # 2. IP & Port kernel iptables enforcement
        ipt_result = _sync_iptables_firewall_rules(gateway_rules)
        details.append(
            f"Kernel iptables: {ipt_result.get('applied_count', 0)} rules ({ipt_result.get('status')})"
        )

        # 3. Device rules -> L2 quarantine when running on LAN host
        device_blocks = [r for r in gateway_rules if r.rule_type == "device" and r.action == "block"]
        if device_blocks and not is_cloud_runtime() and not os.environ.get("PYTEST_CURRENT_TEST"):
            try:
                from .l2_quarantine import quarantine_device_l2
                for dr in device_blocks:
                    if ":" in dr.target:
                        quarantine_device_l2(ip_address=None, mac_address=dr.target)
                    else:
                        quarantine_device_l2(ip_address=dr.target, mac_address=None)
                details.append(f"LAN Devices quarantined: {len(device_blocks)}")
            except Exception as exc:
                details.append(f"Device L2 note: {exc}")

        bundle = build_agent_firewall_bundle(db)
        mode = "cloud-relay" if is_cloud_runtime() else "gateway+agents"

        report = {
            "enforced_at": datetime.now(timezone.utc).isoformat(),
            "rules_version": bundle["version"],
            "active_rules": len(all_rules),
            "domains_blocked": len(block_domains),
            "iptables_rules": ipt_result.get("applied_count", 0),
            "mode": mode,
            "details": details,
        }
        _LAST_ENFORCE_REPORT.update(report)
        return report


def get_last_enforcement_report() -> dict[str, Any]:
    return dict(_LAST_ENFORCE_REPORT)
