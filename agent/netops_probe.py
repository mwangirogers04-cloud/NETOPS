#!/usr/bin/env python3
"""
NETOPS Remote LAN / WLAN Connector & Scanner Agent
---------------------------------------------------
Cross-platform client agent that connects your machine on any home, office, or
remote branch network to your NETOPS dashboard (https://www.netops.co.ke).

Key Capabilities:
- Strictly detects private RFC 1918 LAN & WLAN subnets (10/8, 172.16/12, 192.168/16)
  and NEVER selects public ISP WAN IPs, CGNAT, loopback, VPN, or virtual adapters.
- Multi-layer Zero-Blindspot Discovery across wired LAN and Wi-Fi WLAN:
  * Multi-protocol device awakening (NetBIOS, mDNS, SSDP, LLMNR)
  * Layer 2 ARP sweep (arp-scan on Linux when available) + OS ARP/neighbor harvest
  * Concurrent ICMP ping & TCP SYN connect probes
  * Expanded IEEE OUI MAC vendor resolution & device classification
- Live Connected Mode (--watch):
  * Registers this machine's real private LAN/WLAN subnet(s) with NETOPS Cloud
  * Automatically adapts when switching Wi-Fi or Ethernet networks
  * Responds within seconds when you click the Scan icon in netops.co.ke
  * Continuously syncs Approve, Reject, Block, Allow/Deny Internet & Schedule policies

Usage:
    python netops_probe.py --watch --server https://api.netops.co.ke --token YOUR_JWT_TOKEN
    python netops_probe.py --once  --server https://api.netops.co.ke --token YOUR_JWT_TOKEN
"""

import argparse
import atexit
import concurrent.futures
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

# Ensure agent directory is on sys.path for optional host_firewall
PROBE_DIR = os.path.dirname(os.path.abspath(__file__))
if PROBE_DIR not in sys.path:
    sys.path.insert(0, PROBE_DIR)

try:
    import host_firewall
except ImportError:
    host_firewall = None


RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

VIRTUAL_OR_VPN_KEYWORDS = (
    "lo",
    "loopback",
    "docker",
    "br-",
    "veth",
    "virbr",
    "vmnet",
    "vmware",
    "vbox",
    "virtualbox",
    "hyper-v",
    "vethernet",
    "wsl",
    "cni",
    "flannel",
    "cali",
    "tun",
    "tap",
    "wg",
    "wireguard",
    "tailscale",
    "zerotier",
    "zt",
    "utun",
    "ppp",
    "openvpn",
    "nordlynx",
    "warp",
    "cloudflare",
    "wwan",
    "rmnet",
    "ccmni",
    "bluetooth",
    "teredo",
    "isatap",
    "npcap",
)

COMMON_OUI_MAP = {
    # Sophos Security Gateways
    "7C:5A:1C": "Sophos",
    "00:1A:8C": "Sophos",
    # MikroTik / Routerboard
    "2C:C8:1B": "Routerboard.com",
    "48:8F:5A": "Routerboard.com",
    "6C:3B:6B": "Routerboard.com",
    "B8:69:F4": "Routerboard.com",
    "DC:2C:6E": "Routerboard.com",
    # Dell
    "F0:1F:AF": "Dell Inc.",
    "18:66:DA": "Dell Inc.",
    "B4:B5:2F": "Dell Inc.",
    "00:14:22": "Dell Inc.",
    "44:A8:42": "Dell Inc.",
    "5C:F9:DD": "Dell Inc.",
    "D4:BE:D9": "Dell Inc.",
    "E4:54:E8": "Dell Inc.",
    # HP / Hewlett Packard
    "3C:52:82": "HP Inc.",
    "70:5A:0F": "HP Inc.",
    "00:1E:0B": "HP Inc.",
    "9C:B6:54": "HP Inc.",
    "10:60:4B": "HP Inc.",
    "B4:99:BA": "HP Inc.",
    "C8:D3:FF": "HP Inc.",
    # Apple
    "BC:D0:74": "Apple Inc.",
    "A4:83:E7": "Apple Inc.",
    "86:39:DD": "Apple Inc.",
    "38:F9:D3": "Apple Inc.",
    "00:17:F2": "Apple Inc.",
    "AC:DE:48": "Apple Inc.",
    "F4:34:F0": "Apple Inc.",
    "7C:04:D0": "Apple Inc.",
    # TP-Link
    "50:0F:F5": "TP-Link Technologies",
    "E8:48:B8": "TP-Link Technologies",
    "D8:0D:17": "TP-Link Technologies",
    "00:0A:EB": "TP-Link Technologies",
    "A0:F3:C1": "TP-Link Technologies",
    "60:32:B1": "TP-Link Technologies",
    "98:DA:C4": "TP-Link Technologies",
    # Tenda
    "04:95:E6": "Tenda Technology",
    "C8:3A:35": "Tenda Technology",
    "00:1E:58": "Tenda Technology",
    # Cisco Systems
    "00:08:E3": "Cisco Systems",
    "00:1B:54": "Cisco Systems",
    "00:26:99": "Cisco Systems",
    "F4:CF:E2": "Cisco Systems",
    # Canon
    "70:85:C2": "Canon Inc.",
    "00:00:85": "Canon Inc.",
    "00:1E:8F": "Canon Inc.",
    # Intel Corporate
    "B4:B6:86": "Intel Corporate",
    "00:24:D7": "Intel Corporate",
    "00:26:55": "Intel Corporate",
    "00:19:D1": "Intel Corporate",
    # Realtek Semiconductor
    "D4:6D:6D": "Realtek Semiconductor",
    "00:E0:4C": "Realtek Semiconductor",
    "52:54:00": "QEMU Virtual NIC",
    # Samsung Electronics
    "58:20:B1": "Samsung Electronics",
    "B0:BE:76": "Samsung Electronics",
    "AC:5F:3E": "Samsung Electronics",
    # Raspberry Pi Foundation
    "EC:FA:BC": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation",
    "B8:27:EB": "Raspberry Pi Foundation",
    # Microsoft
    "00:15:5D": "Microsoft Corporation",
    "00:1A:11": "Microsoft Corporation",
    # VMware
    "00:0C:29": "VMware Inc.",
    "00:50:56": "VMware Inc.",
    # Espressif IoT
    "24:0A:C4": "Espressif Inc.",
    "30:AE:A4": "Espressif Inc.",
    "84:F3:EB": "Espressif Inc.",
    "A4:CF:12": "Espressif Inc.",
    # Amazon
    "FC:65:DE": "Amazon Technologies",
    "50:DC:E7": "Amazon Technologies",
    "74:C2:46": "Amazon Technologies",
    # Google
    "54:60:09": "Google LLC",
    "F4:F5:D8": "Google LLC",
    "D8:6C:63": "Google LLC",
    # Ubiquiti Networks
    "F0:9F:C2": "Ubiquiti Networks",
    "B4:FB:E4": "Ubiquiti Networks",
    "78:8A:20": "Ubiquiti Networks",
    # Hikvision & Dahua
    "C4:2F:90": "Hikvision Digital",
    "BC:BA:C2": "Dahua Technology",
    # Brother / Epson
    "00:80:77": "Brother Industries",
    "00:26:AB": "Seiko Epson Corp.",
    # Synology / QNAP NAS
    "00:11:32": "Synology Inc.",
    "00:08:9B": "QNAP Systems",
    # Lenovo / Huawei / Xiaomi / ZTE / ASUS / Netgear / D-Link
    "70:72:3C": "Lenovo",
    "00:E0:FC": "Huawei Technologies",
    "64:09:80": "Xiaomi Communications",
    "00:1F:C6": "ASUSTek Computer",
    "00:14:6C": "Netgear",
    "00:1B:11": "D-Link Corporation",
}


def is_private_lan_ip(ip_address):
    """Return True strictly for RFC 1918 private IPv4 LAN addresses (excludes public/ISP, CGNAT, loopback, link-local)."""
    if not ip_address or not isinstance(ip_address, str):
        return False
    try:
        obj = ipaddress.ip_address(ip_address.strip())
        if obj.version != 4:
            return False
        return any(obj in block for block in RFC1918_NETWORKS)
    except Exception:
        return False


def is_private_lan_network(network_cidr):
    """Return True strictly for RFC 1918 private IPv4 CIDR subnets."""
    if not network_cidr or not isinstance(network_cidr, str) or "/" not in network_cidr:
        return False
    try:
        net = ipaddress.ip_network(network_cidr.strip(), strict=False)
        if net.version != 4 or net.prefixlen < 8:
            return False
        return any(net.subnet_of(block) for block in RFC1918_NETWORKS)
    except Exception:
        return False


def is_virtual_or_vpn_interface(name, description=""):
    """Return True if an interface name/description corresponds to a virtual, loopback, Docker, or VPN adapter."""
    n = (name or "").strip().lower()
    d = (description or "").strip().lower()
    if not n or n == "lo":
        return True
    for kw in VIRTUAL_OR_VPN_KEYWORDS:
        if n.startswith(kw) or (len(kw) >= 4 and (kw in n or kw in d)):
            return True
    return False


def resolve_mac_vendor(mac_address):
    """Resolve IEEE manufacturer OUI or detect randomized private mobile MAC."""
    if not mac_address or len(mac_address) < 8:
        return None
    mac_clean = mac_address.strip().upper().replace("-", ":")
    oui = mac_clean[:8]
    if oui in COMMON_OUI_MAP:
        return COMMON_OUI_MAP[oui]
    try:
        first_byte = int(mac_clean.split(":")[0], 16)
        if first_byte & 0x02:
            return "Mobile Phone (Private Wi-Fi MAC)"
    except Exception:
        pass
    return None


def classify_device_type(mac, hostname, vendor):
    """Classify endpoint device type from MAC, hostname, and vendor metadata."""
    v_low = (vendor or "").lower()
    h_low = (hostname or "").lower()

    if any(k in v_low for k in ("sophos", "routerboard", "cisco", "tenda", "tp-link", "netgear", "d-link")) or any(
        k in h_low for k in ("router", "gateway", "modem")
    ):
        return "router"
    if any(k in v_low for k in ("canon", "brother", "epson")) or any(
        k in h_low for k in ("printer", "laserjet", "deskjet")
    ):
        return "printer"
    if any(k in v_low for k in ("apple", "xiaomi", "mobile", "phone")) or "phone" in h_low:
        return "phone"
    if any(k in v_low for k in ("espressif", "amazon", "google", "hikvision", "dahua", "raspberry")) or any(
        k in h_low for k in ("tv", "cam", "iot", "sensor", "echo", "chromecast")
    ):
        return "iot"
    if any(k in v_low for k in ("dell", "hp", "intel", "lenovo", "microsoft", "vmware", "realtek", "asus")) or any(
        k in h_low for k in ("pc", "laptop", "workstation", "desktop", "server")
    ):
        return "computer"

    try:
        first_byte = int((mac or "").split(":")[0], 16)
        if first_byte & 0x02:
            return "phone"
    except Exception:
        pass

    return "computer"


def _normalize_mac(mac):
    if not mac:
        return None
    clean = mac.strip().upper().replace("-", ":")
    octets = clean.split(":")
    if len(octets) != 6:
        return None
    try:
        norm = ":".join(f"{int(o, 16):02X}" for o in octets)
    except Exception:
        return None
    if norm in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return None
    return norm


def _is_linux_wireless(iface):
    if not iface:
        return False
    low = iface.lower()
    if low.startswith(("wlan", "wl", "wifi", "ath", "ra")):
        return True
    return os.path.isdir(f"/sys/class/net/{iface}/wireless") or os.path.isdir(f"/sys/class/net/{iface}/phy80211")


def _get_linux_ssid(iface):
    try:
        out = subprocess.check_output(["iw", "dev", iface, "link"], text=True, stderr=subprocess.DEVNULL, timeout=2)
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("SSID:"):
                return s.split("SSID:", 1)[1].strip() or None
    except Exception:
        pass
    try:
        out = subprocess.check_output(["iwgetid", iface, "-r"], text=True, stderr=subprocess.DEVNULL, timeout=2)
        if out.strip():
            return out.strip()
    except Exception:
        pass
    return None


def _get_windows_wifi_ssid():
    try:
        out = subprocess.check_output(["netsh", "wlan", "show", "interfaces"], text=True, stderr=subprocess.DEVNULL, timeout=3)
        for line in out.splitlines():
            if re.match(r"^\s*SSID\s*:", line) and "BSSID" not in line:
                ssid = line.split(":", 1)[1].strip()
                if ssid:
                    return ssid
    except Exception:
        pass
    return None


def _detect_linux_private_interfaces():
    interfaces = []
    default_iface = None
    default_gw = None
    default_src = None

    try:
        out = subprocess.check_output(["ip", "-4", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL, timeout=2)
        for line in out.splitlines():
            parts = line.split()
            if "via" in parts and "dev" in parts:
                gw = parts[parts.index("via") + 1]
                dev = parts[parts.index("dev") + 1]
                src = parts[parts.index("src") + 1] if "src" in parts else None
                if not is_virtual_or_vpn_interface(dev):
                    default_iface = dev
                    default_gw = gw if is_private_lan_ip(gw) else None
                    default_src = src if is_private_lan_ip(src) else None
                    break
    except Exception:
        pass

    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "scope", "global"], text=True, stderr=subprocess.DEVNULL, timeout=2)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            iface = parts[1]
            cidr = parts[3]
            ip_only = cidr.split("/")[0]
            if not is_private_lan_ip(ip_only):
                continue
            if is_virtual_or_vpn_interface(iface):
                continue
            try:
                net_obj = ipaddress.ip_interface(cidr).network
                # Clamp overly wide masks to /24 for local scanning if > /22
                scan_net = str(net_obj) if net_obj.prefixlen >= 22 else str(ipaddress.ip_network(f"{ip_only}/24", strict=False))
                if not is_private_lan_network(scan_net):
                    continue
            except Exception:
                continue

            wireless = _is_linux_wireless(iface)
            ssid = _get_linux_ssid(iface) if wireless else None
            mac = None
            sysfs_mac = f"/sys/class/net/{iface}/address"
            if os.path.exists(sysfs_mac):
                try:
                    with open(sysfs_mac, "r", encoding="utf-8") as f:
                        mac = _normalize_mac(f.read().strip())
                except Exception:
                    pass

            is_default = (default_src and ip_only == default_src) or (default_iface and iface == default_iface)
            interfaces.append({
                "interface": iface,
                "ip": ip_only,
                "mac": mac,
                "cidr": cidr,
                "network": scan_net,
                "is_virtual": False,
                "is_wireless": wireless,
                "medium": "wireless" if wireless else "wired",
                "ssid": ssid,
                "label": f"{'Wi-Fi WLAN' if wireless else 'Wired LAN'} ({iface}{f' • {ssid}' if ssid else ''})",
                "gateway": default_gw if iface == default_iface else None,
                "is_default": bool(is_default),
            })
    except Exception:
        pass

    return interfaces, default_iface, default_gw


def _detect_windows_private_interfaces():
    interfaces = []
    default_iface = None
    default_gw = None
    wifi_ssid = _get_windows_wifi_ssid()

    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' };"
        "$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric });"
        "$defIdx = if ($routes.Count -gt 0) { $routes[0].ifIndex } else { -1 };"
        "$defGw = if ($routes.Count -gt 0) { $routes[0].NextHop } else { '' };"
        "$gwMap = @{}; foreach ($r in $routes) { if (-not $gwMap.ContainsKey($r.ifIndex)) { $gwMap[$r.ifIndex] = $r.NextHop } };"
        "$out = @();"
        "foreach ($a in $adapters) {"
        "  $ips = Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4;"
        "  foreach ($ip in $ips) {"
        "    $out += [PSCustomObject]@{"
        "      alias=$a.Name; desc=$a.InterfaceDescription; mac=$a.MacAddress;"
        "      ip=$ip.IPAddress; prefix=$ip.PrefixLength; ifIndex=$a.ifIndex;"
        "      isDefault=($a.ifIndex -eq $defIdx); gw=if($gwMap.ContainsKey($a.ifIndex)){$gwMap[$a.ifIndex]}elseif($a.ifIndex -eq $defIdx){$defGw}else{''}"
        "    }"
        "  }"
        "};"
        "$out | ConvertTo-Json -Compress"
    )
    try:
        raw = subprocess.check_output(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=6,
        ).strip()
        if raw:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                parsed = [parsed]
            for item in parsed:
                ip_only = (item.get("ip") or "").strip()
                alias = (item.get("alias") or "").strip()
                desc = (item.get("desc") or "").strip()
                if not is_private_lan_ip(ip_only):
                    continue
                if is_virtual_or_vpn_interface(alias, desc):
                    continue
                prefix = int(item.get("prefix") or 24)
                cidr = f"{ip_only}/{prefix}"
                net_obj = ipaddress.ip_interface(cidr).network
                scan_net = str(net_obj) if net_obj.prefixlen >= 22 else str(ipaddress.ip_network(f"{ip_only}/24", strict=False))
                if not is_private_lan_network(scan_net):
                    continue
                wireless = any(k in f"{alias} {desc}".lower() for k in ("wi-fi", "wifi", "wireless", "wlan", "802.11"))
                norm_iface = "wlan0" if wireless else "eth0"
                gw = (item.get("gw") or "").strip()
                if gw and not is_private_lan_ip(gw):
                    gw = None
                is_def = bool(item.get("isDefault"))
                if is_def:
                    default_iface = norm_iface
                    default_gw = gw
                ssid = wifi_ssid if wireless else None
                interfaces.append({
                    "interface": norm_iface,
                    "os_interface": alias,
                    "description": desc,
                    "ip": ip_only,
                    "mac": _normalize_mac(item.get("mac")),
                    "cidr": cidr,
                    "network": scan_net,
                    "is_virtual": False,
                    "is_wireless": wireless,
                    "medium": "wireless" if wireless else "wired",
                    "ssid": ssid,
                    "label": f"{'Wi-Fi WLAN' if wireless else 'Wired LAN'} ({alias}{f' • {ssid}' if ssid else ''})",
                    "gateway": gw,
                    "is_default": is_def,
                })
    except Exception:
        pass

    # Fallback: recover default gateway via `route print 0.0.0.0` if PowerShell omitted it
    if not default_gw:
        try:
            rt_out = subprocess.check_output(
                ["route", "print", "0.0.0.0"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=4,
            )
            for line in rt_out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    cand_gw = parts[2].strip()
                    if is_private_lan_ip(cand_gw):
                        default_gw = cand_gw
                        break
        except Exception:
            pass

    if default_gw:
        for item in interfaces:
            if not item.get("gateway") and item.get("is_default"):
                item["gateway"] = default_gw

    return interfaces, default_iface, default_gw


def _detect_macos_private_interfaces():
    interfaces = []
    default_iface = None
    default_gw = None
    try:
        out = subprocess.check_output(["route", "-n", "get", "default"], text=True, stderr=subprocess.DEVNULL, timeout=2)
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("interface:"):
                default_iface = s.split(":", 1)[1].strip()
            elif s.startswith("gateway:"):
                gw = s.split(":", 1)[1].strip()
                if is_private_lan_ip(gw):
                    default_gw = gw
    except Exception:
        pass

    try:
        out = subprocess.check_output(["ifconfig"], text=True, stderr=subprocess.DEVNULL, timeout=3)
        current_iface = None
        current_mac = None
        for line in out.splitlines():
            if not line.startswith(("\t", " ")) and ":" in line:
                current_iface = line.split(":", 1)[0].strip()
                current_mac = None
                continue
            if not current_iface or is_virtual_or_vpn_interface(current_iface):
                continue
            s = line.strip()
            if s.startswith("ether "):
                current_mac = _normalize_mac(s.split()[1])
            elif s.startswith("inet "):
                pts = s.split()
                ip_only = pts[1]
                if not is_private_lan_ip(ip_only):
                    continue
                mask_prefix = 24
                if "netmask" in pts:
                    try:
                        hex_mask = pts[pts.index("netmask") + 1]
                        mask_int = int(hex_mask, 16)
                        mask_prefix = bin(mask_int).count("1")
                    except Exception:
                        mask_prefix = 24
                cidr = f"{ip_only}/{mask_prefix}"
                net_obj = ipaddress.ip_interface(cidr).network
                scan_net = str(net_obj) if net_obj.prefixlen >= 22 else str(ipaddress.ip_network(f"{ip_only}/24", strict=False))
                if not is_private_lan_network(scan_net):
                    continue
                wireless = current_iface == "en0"
                is_def = current_iface == default_iface
                interfaces.append({
                    "interface": current_iface,
                    "ip": ip_only,
                    "mac": current_mac,
                    "cidr": cidr,
                    "network": scan_net,
                    "is_virtual": False,
                    "is_wireless": wireless,
                    "medium": "wireless" if wireless else "wired",
                    "ssid": None,
                    "label": f"{'Wi-Fi WLAN' if wireless else 'Wired LAN'} ({current_iface})",
                    "gateway": default_gw if is_def else None,
                    "is_default": is_def,
                })
    except Exception:
        pass

    return interfaces, default_iface, default_gw


def detect_private_interfaces():
    """
    Detect all active private RFC 1918 LAN & WLAN interfaces on this machine.
    Guarantees ISP public IPs, CGNAT, loopback, VPNs, and virtual bridges are excluded.
    """
    system = platform.system().lower()
    if system == "linux":
        interfaces, default_iface, default_gw = _detect_linux_private_interfaces()
    elif system == "windows":
        interfaces, default_iface, default_gw = _detect_windows_private_interfaces()
    elif system == "darwin":
        interfaces, default_iface, default_gw = _detect_macos_private_interfaces()
    else:
        interfaces, default_iface, default_gw = [], None, None

    # Socket fallback (strictly verified as private RFC 1918 IP)
    if not interfaces:
        local_ip = None
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            cand = s.getsockname()[0]
            if is_private_lan_ip(cand):
                local_ip = cand
        except Exception:
            pass
        finally:
            s.close()

        if local_ip:
            subnet = str(ipaddress.ip_network(f"{local_ip}/24", strict=False))
            iface_name = default_iface or ("wlan0" if system == "windows" else "eth0")
            interfaces.append({
                "interface": iface_name,
                "ip": local_ip,
                "mac": None,
                "cidr": f"{local_ip}/24",
                "network": subnet,
                "is_virtual": False,
                "is_wireless": iface_name.startswith(("wl", "wifi")),
                "medium": "wireless" if iface_name.startswith(("wl", "wifi")) else "wired",
                "ssid": _get_windows_wifi_ssid() if system == "windows" else None,
                "label": f"Local Network ({iface_name})",
                "gateway": default_gw,
                "is_default": True,
            })

    # Ensure exactly one primary/default interface appears first
    interfaces.sort(key=lambda x: (not x.get("is_default", False), x.get("is_virtual", False)))
    if interfaces and not any(i.get("is_default") for i in interfaces):
        interfaces[0]["is_default"] = True

    primary = interfaces[0] if interfaces else None
    return {
        "default_network": primary["network"] if primary else None,
        "default_ip": primary["ip"] if primary else None,
        "default_interface": (primary["interface"] if primary else default_iface) or "wlan0",
        "default_gateway": (primary.get("gateway") if primary else None) or default_gw,
        "active_ssid": primary.get("ssid") if primary else None,
        "interfaces": interfaces,
    }


def get_local_ip_and_subnet():
    """Detect primary private RFC 1918 local IP and subnet range."""
    info = detect_private_interfaces()
    if info.get("default_ip") and info.get("default_network"):
        return info["default_ip"], info["default_network"]
    return "127.0.0.1", "127.0.0.1/32"


def get_local_interface():
    """Detect primary local active private LAN/WLAN interface name."""
    info = detect_private_interfaces()
    return info.get("default_interface") or "wlan0"


def get_stable_agent_id(net_info):
    """Build a deterministic agent ID for this host machine."""
    host = socket.gethostname() or platform.node() or "netops-host"
    macs = sorted({i.get("mac") for i in net_info.get("interfaces", []) if i.get("mac")})
    seed = f"{host}|{'|'.join(macs)}|{platform.system()}"
    short_hash = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:10]
    safe_host = re.sub(r"[^a-zA-Z0-9_-]", "-", host)[:24]
    return f"{safe_host}-{short_hash}"


def awaken_silent_devices(network_cidr):
    """
    Transmit multi-protocol awakening broadcast and multicast frames
    (NetBIOS UDP 137, mDNS UDP 5353, SSDP UDP 1900, LLMNR UDP 5355).
    """
    try:
        net = ipaddress.ip_network(network_cidr, strict=False)
        bcast_ip = str(net.broadcast_address)
    except Exception:
        bcast_ip = "255.255.255.255"

    # NetBIOS Name Query Broadcast (UDP 137)
    try:
        nb_query = (
            b'\x80\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00'
            b'\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00'
            b'\x00\x21\x00\x01'
        )
        s_nb = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_nb.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s_nb.settimeout(0.2)
        try:
            s_nb.sendto(nb_query, (bcast_ip, 137))
            s_nb.sendto(nb_query, ("255.255.255.255", 137))
        finally:
            s_nb.close()
    except Exception:
        pass

    # mDNS Multicast (UDP 5353 to 224.0.0.251)
    try:
        mdns_query = b'\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\t_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01'
        s_m = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s_m.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s_m.settimeout(0.2)
        try:
            s_m.sendto(mdns_query, ("224.0.0.251", 5353))
        finally:
            s_m.close()
    except Exception:
        pass

    # SSDP / UPnP Multicast (UDP 1900 to 239.255.255.250)
    try:
        ssdp_query = (
            b'M-SEARCH * HTTP/1.1\r\n'
            b'HOST: 239.255.255.250:1900\r\n'
            b'MAN: "ssdp:discover"\r\n'
            b'MX: 1\r\n'
            b'ST: ssdp:all\r\n\r\n'
        )
        s_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s_s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s_s.settimeout(0.2)
        try:
            s_s.sendto(ssdp_query, ("239.255.255.250", 1900))
        finally:
            s_s.close()
    except Exception:
        pass

    # LLMNR Multicast (UDP 5355 to 224.0.0.252)
    try:
        llmnr_query = (
            b'\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00'
            b'\x04wpad\x00\x00\x01\x00\x01'
        )
        s_l = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s_l.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s_l.settimeout(0.2)
        try:
            s_l.sendto(llmnr_query, ("224.0.0.252", 5355))
        finally:
            s_l.close()
    except Exception:
        pass


def _run_linux_arp_scan(network_cidr, interface=None):
    """Use arp-scan on Linux when available for fast Layer-2 LAN/WLAN discovery."""
    if platform.system().lower() != "linux" or not shutil.which("arp-scan"):
        return {}
    found = {}
    cmd = ["arp-scan", "--retry=2", "--timeout=600"]
    if interface and interface != "all" and os.path.exists(f"/sys/class/net/{interface}"):
        cmd.extend(["--interface", interface])
    cmd.append(network_cidr)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10)
        for line in res.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and is_private_lan_ip(parts[0]):
                mac = _normalize_mac(parts[1])
                if mac:
                    found[parts[0]] = mac
    except Exception:
        pass
    return found


def get_arp_table():
    """Read local OS ARP / Neighbour cache across Windows, Linux, and macOS."""
    mac_table = {}
    system = platform.system().lower()

    try:
        if system == "windows":
            output = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL, timeout=4)
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 2 and is_private_lan_ip(parts[0]):
                    mac = _normalize_mac(parts[1])
                    if mac:
                        mac_table[parts[0]] = mac
        else:
            if os.path.exists("/proc/net/arp"):
                try:
                    with open("/proc/net/arp", "r", encoding="utf-8") as f:
                        for line in f.readlines()[1:]:
                            p = line.split()
                            if len(p) >= 4 and is_private_lan_ip(p[0]) and p[2] in ("0x2", "0x6", "0x4"):
                                mac = _normalize_mac(p[3])
                                if mac:
                                    mac_table[p[0]] = mac
                except Exception:
                    pass

            try:
                output = subprocess.check_output(["ip", "-4", "neigh", "show"], text=True, stderr=subprocess.DEVNULL, timeout=3)
                for line in output.splitlines():
                    parts = line.split()
                    if len(parts) >= 5 and "lladdr" in parts:
                        state = parts[-1].upper()
                        if state in ("FAILED", "INCOMPLETE"):
                            continue
                        ip = parts[0]
                        if is_private_lan_ip(ip):
                            mac = _normalize_mac(parts[parts.index("lladdr") + 1])
                            if mac:
                                mac_table[ip] = mac
            except Exception:
                pass

            try:
                output = subprocess.check_output(["arp", "-an"], text=True, stderr=subprocess.DEVNULL, timeout=3)
                for line in output.splitlines():
                    parts = line.split()
                    if len(parts) >= 4:
                        ip = parts[1].strip("()")
                        if is_private_lan_ip(ip):
                            mac = _normalize_mac(parts[3])
                            if mac:
                                mac_table[ip] = mac
            except Exception:
                pass
    except Exception:
        pass

    return mac_table


def probe_host(ip):
    """
    Multi-vector probe for a single IP address:
    1. ICMP ping
    2. TCP SYN connect probes to high-frequency service ports (80, 443, 445, 139, 22, 5357)
    Even if firewalled, the TCP probe forces the local OS kernel to issue a Layer 2 ARP request.
    """
    system = platform.system().lower()
    ping_cmd = ["ping", "-n", "1", "-w", "350", ip] if system == "windows" else ["ping", "-c", "1", "-W", "1", ip]

    try:
        res = subprocess.run(ping_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.2)
        if res.returncode == 0:
            return ip
    except Exception:
        pass

    for port in (80, 443, 445, 139, 22, 5357, 8080, 3389):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.10)
            code = s.connect_ex((ip, port))
            s.close()
            if code in (0, 111, 10061):
                return ip
        except Exception:
            pass

    return None


def resolve_hostname(ip):
    """Attempt reverse DNS resolution with clean fallback."""
    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(0.5)
        try:
            name = socket.gethostbyaddr(ip)[0]
        finally:
            socket.setdefaulttimeout(old_timeout)
        if name and name != ip:
            return name
    except Exception:
        pass
    return f"HOST-{ip.replace('.', '-')}"


def scan_local_subnet(network_cidr, max_workers=64, interface=None, local_ip=None, local_mac=None):
    """
    Zero-Blindspot local subnet scan for a private RFC 1918 LAN/WLAN CIDR.
    """
    if not is_private_lan_network(network_cidr):
        print(f"[!] Refusing to scan non-private/ISP subnet '{network_cidr}'. Only private LAN/WLAN ranges are allowed.")
        return []

    if not interface:
        interface = get_local_interface()
    print(f"[*] Sweeping private subnet {network_cidr} (Interface: {interface}) ...")
    net = ipaddress.ip_network(network_cidr, strict=False)
    hosts = [str(ip) for ip in net.hosts()][:254]

    # Step 1: Awaken quiet, sleeping, and firewalled endpoints
    awaken_silent_devices(network_cidr)

    # Step 2: Optional fast Layer-2 arp-scan on Linux
    arp_scan_map = _run_linux_arp_scan(network_cidr, interface=interface)

    # Step 3: Concurrent ICMP + TCP SYN sweep across subnet IPs
    live_ips = set(arp_scan_map.keys())
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(probe_host, ip): ip for ip in hosts}
        for future in concurrent.futures.as_completed(futures):
            try:
                res = future.result()
                if res:
                    live_ips.add(res)
            except Exception:
                pass

    arp_cache = get_arp_table()
    arp_cache.update(arp_scan_map)

    all_candidate_ips = set(live_ips)
    for arp_ip in arp_cache:
        try:
            if ipaddress.ip_address(arp_ip) in net:
                all_candidate_ips.add(arp_ip)
        except Exception:
            pass

    # Always include this machine itself if its IP belongs to this subnet
    if local_ip and is_private_lan_ip(local_ip):
        try:
            if ipaddress.ip_address(local_ip) in net:
                all_candidate_ips.add(local_ip)
                if local_mac:
                    arp_cache[local_ip] = local_mac
        except Exception:
            pass

    devices = []
    sorted_ips = sorted(list(all_candidate_ips), key=lambda x: [int(p) for p in x.split(".")])

    for ip in sorted_ips:
        mac = arp_cache.get(ip)
        if not mac:
            hex_ip = "".join(f"{int(o):02X}" for o in ip.split("."))
            mac = f"02:00:{hex_ip[:2]}:{hex_ip[2:4]}:{hex_ip[4:6]}:{hex_ip[6:]}"

        is_self = bool(local_ip and ip == local_ip)
        hostname = socket.gethostname() if is_self else resolve_hostname(ip)
        vendor = "Local Machine" if is_self else (resolve_mac_vendor(mac) or "Local Network Device")
        dev_type = "computer" if is_self else classify_device_type(mac, hostname, vendor)

        if not is_self:
            if dev_type == "router" and not hostname.lower().startswith("router"):
                hostname = "Router-Gateway"
            elif dev_type == "phone" and (not hostname or hostname.lower().startswith(("host-", "lan-host-"))):
                hostname = f"Phone-{ip.replace('.', '-')}"

        dev_entry = {
            "ip_address": ip,
            "mac_address": mac,
            "hostname": hostname,
            "vendor": vendor,
            "device_type": dev_type,
            "network_interface": interface,
            "status": "online",
        }
        if is_self:
            # The machine actively running NETOPS must always remain approved & allowed internet access
            dev_entry["approval_status"] = "approved"
            dev_entry["internet_access_authorized"] = True
            dev_entry["enforcement_status"] = "allowed"
            dev_entry["vlan_id"] = 20
        devices.append(dev_entry)

    print(f"[✓] Discovered {len(devices)} active LAN/WLAN device(s) on {network_cidr} ({interface}).")
    return devices


def scan_all_private_interfaces(net_info, target_network=None, target_interface=None):
    """
    Scan all active private LAN & WLAN interfaces (or a specific requested interface/subnet),
    returning deduplicated devices plus the primary scanned private network.
    """
    ifaces = net_info.get("interfaces") or []
    clean_req_iface = (target_interface or "").strip().lower()
    if clean_req_iface in ("", "all"):
        clean_req_iface = None

    clean_req_net = (target_network or "").strip()
    if clean_req_net and not is_private_lan_network(clean_req_net):
        print(f"[!] Ignoring non-private requested network '{clean_req_net}'; using auto-detected private LAN.")
        clean_req_net = ""

    selected_targets = []
    for item in ifaces:
        if item.get("is_virtual"):
            continue
        if_name = item.get("interface") or "wlan0"
        if clean_req_iface:
            if clean_req_iface in ("wlan0", "wifi", "wireless") and not item.get("is_wireless") and if_name.lower() != clean_req_iface:
                continue
            if clean_req_iface in ("eth0", "lan", "wired") and item.get("is_wireless") and if_name.lower() != clean_req_iface:
                continue
            if clean_req_iface not in ("wlan0", "wifi", "wireless", "eth0", "lan", "wired") and if_name.lower() != clean_req_iface:
                continue
        net_cidr = clean_req_net or item.get("network")
        if net_cidr and is_private_lan_network(net_cidr):
            selected_targets.append((net_cidr, if_name, item.get("ip"), item.get("mac")))

    if not selected_targets:
        fb_net = clean_req_net or net_info.get("default_network")
        if fb_net and is_private_lan_network(fb_net):
            selected_targets.append((fb_net, net_info.get("default_interface") or "wlan0", net_info.get("default_ip"), None))

    # Avoid scanning the exact same subnet twice on identical interface
    seen_targets = set()
    by_mac = {}
    primary_net = None
    for net_cidr, if_name, lip, lmac in selected_targets:
        key = (net_cidr, if_name)
        if key in seen_targets:
            continue
        seen_targets.add(key)
        if not primary_net:
            primary_net = net_cidr
        found = scan_local_subnet(net_cidr, interface=if_name, local_ip=lip, local_mac=lmac)
        for dev in found:
            mac = (dev.get("mac_address") or "").upper()
            if mac and mac not in by_mac:
                by_mac[mac] = dev

    return list(by_mac.values()), (primary_net or net_info.get("default_network") or "192.168.0.0/24")


def login_for_token(server_url, username, password):
    """Authenticate with NETOPS credentials and obtain JWT access token."""
    endpoint = f"{server_url.rstrip('/')}/auth/login"
    payload = json.dumps({"username": username, "password": password}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "NETOPS-Agent/3.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
            return data.get("access_token")
    except Exception as e:
        print(f"[!] Authentication failed on {server_url}: {e}")
        return None


def _send_firewall_ack(server_url, token, agent_id, net_info, fw_result):
    """Report firewall rule sync status back to NETOPS so the Firewall Console shows live sync."""
    if not server_url or not isinstance(fw_result, dict):
        return
    try:
        endpoint = f"{server_url.rstrip('/')}/firewall/agent-ack"
        primary_ip = None
        for iface in (net_info or {}).get("interfaces", []):
            if iface.get("ip"):
                primary_ip = iface.get("ip")
                break
        payload = {
            "agent_id": agent_id or (socket.gethostname() or platform.node()),
            "hostname": socket.gethostname() or platform.node(),
            "ip_address": primary_ip,
            "os_name": f"{platform.system()} {platform.release()}",
            "rules_version": fw_result.get("version") or "",
            "applied_count": int(fw_result.get("applied_count") or 0),
            "status": fw_result.get("status") or "enforced",
            "error": fw_result.get("error"),
        }
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "NETOPS-Agent/3.0",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8):
            pass
    except Exception:
        pass


_last_web_activity_sync_ts = 0.0


def _collect_local_browsed_domains(max_ips=20):
    """Harvest domains actively browsed by this machine via OS DNS cache (Windows) or active sockets (Linux/macOS)."""
    domains = set()
    os_type = platform.system()
    try:
        if os_type == "Windows":
            res = subprocess.run(["ipconfig", "/displaydns"], capture_output=True, text=True, check=False, timeout=4)
            for line in res.stdout.splitlines():
                if "Record Name" in line and ":" in line:
                    dom = line.split(":", 1)[1].strip().lower().rstrip(".")
                    if dom and "." in dom and not dom.endswith(".local") and not dom.endswith(".arpa"):
                        domains.add(dom)
        elif os_type == "Linux":
            res = subprocess.run(["ss", "-tnH", "state", "established"], capture_output=True, text=True, check=False, timeout=3)
            remote_ips = set()
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) < 4:
                    continue
                peer = parts[3]
                if ":" not in peer:
                    continue
                ip_part, port_part = peer.rsplit(":", 1)
                ip_part = ip_part.strip("[]").replace("::ffff:", "")
                if port_part in ("80", "443", "8080", "8443"):
                    try:
                        addr = ipaddress.ip_address(ip_part)
                        if not (addr.is_private or addr.is_loopback or addr.is_link_local):
                            remote_ips.add(ip_part)
                    except ValueError:
                        pass
            old_to = socket.getdefaulttimeout()
            socket.setdefaulttimeout(0.7)
            try:
                for rip in list(remote_ips)[:max_ips]:
                    try:
                        host, _, _ = socket.gethostbyaddr(rip)
                        host = host.strip().lower().rstrip(".")
                        if host and "." in host and not host.endswith(".arpa"):
                            domains.add(host)
                    except Exception:
                        pass
            finally:
                socket.setdefaulttimeout(old_to)
    except Exception:
        pass
    return sorted(domains)[:60]


def _report_local_web_activity(server_url, token, net_info):
    """Periodically post actively browsed domains from this endpoint to /web-activity/agent-sync."""
    global _last_web_activity_sync_ts
    now = time.time()
    if now - _last_web_activity_sync_ts < 30.0:
        return
    _last_web_activity_sync_ts = now

    domains = _collect_local_browsed_domains()
    if not domains:
        return
    primary_ip = None
    for iface in (net_info or {}).get("interfaces", []):
        if iface.get("ip"):
            primary_ip = iface.get("ip")
            break
    if not primary_ip:
        return

    try:
        endpoint = f"{server_url.rstrip('/')}/web-activity/agent-sync"
        payload = {
            "ip_address": primary_ip,
            "hostname": socket.gethostname() or platform.node(),
            "domains": domains,
            "blocked_domains": [],
        }
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "NETOPS-Agent/3.0",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8):
            pass
    except Exception:
        pass


_host_firewall_fetch_attempted = False


def _ensure_host_firewall(server_url):
    """Auto-download companion host_firewall.py if only netops_probe.py was downloaded."""
    global host_firewall, _host_firewall_fetch_attempted
    if host_firewall is not None or _host_firewall_fetch_attempted or not server_url:
        return host_firewall
    _host_firewall_fetch_attempted = True
    try:
        fw_url = f"{server_url.rstrip('/')}/discovery/host-firewall-script"
        fw_path = os.path.join(PROBE_DIR, "host_firewall.py")
        req = urllib.request.Request(fw_url, headers={"User-Agent": "NETOPS-Agent/3.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            content = resp.read()
        if content and b"apply_firewall_rules" in content:
            with open(fw_path, "wb") as fh:
                fh.write(content)
            import importlib
            host_firewall = importlib.import_module("host_firewall")
            print("[🛡️] Auto-downloaded companion host_firewall.py for remote enforcement.")
    except Exception:
        pass
    return host_firewall


def _apply_host_enforcement(server_url, res_body, net_info, token=None, agent_id=None):
    """Apply unified firewall rules and L2 LAN enforcement while guaranteeing THIS NETOPS host is never denied internet."""
    if not isinstance(res_body, dict):
        return

    fw_mod = _ensure_host_firewall(server_url)
    if fw_mod is not None:
        # The machine actively running NETOPS (netops_probe.py) must NEVER be denied internet access.
        # If a prior run left host quarantine active on this machine, immediately release it.
        try:
            if fw_mod.is_host_quarantined():
                print("[🛡️ NETOPS HOST PROTECTED] This machine is running NETOPS. Releasing host quarantine to keep internet access active...")
                fw_mod.release_host()
        except Exception:
            pass

        # Apply unified firewall rules (domains, IPs/CIDRs, ports/protocols)
        fw_bundle = res_body.get("firewall_rules")
        if isinstance(fw_bundle, dict) and hasattr(fw_mod, "apply_firewall_rules"):
            fw_res = fw_mod.apply_firewall_rules(fw_bundle, server_url=server_url)
            if fw_res.get("status") in ("enforced", "degraded", "error"):
                print(
                    f"[🛡️ FIREWALL SYNC] Applied rules v{fw_res.get('version', '')}: "
                    f"{fw_res.get('domains_count', 0)} domains, {fw_res.get('network_rules_applied', 0)} IP/port rules "
                    f"({fw_res.get('status')})"
                )
                _send_firewall_ack(server_url, token, agent_id, net_info, fw_res)

    # Enforce L2 LAN quarantine/restore for OTHER quarantined devices (phones, laptops) on this remote LAN
    _sync_remote_lan_quarantine(res_body, net_info)

    # Always report actively browsed sites from this machine to Web Activity Monitor
    _report_local_web_activity(server_url, token, net_info)


_lan_q_lock = threading.Lock()
_lan_q_targets = {}  # ip -> {"mac": str, "iface": str, "iface_ip": str, "gw_ip": str, "gw_mac": str, "iface_mac": str}
_lan_q_worker_thread = None
_lan_q_notice_printed = False
_lan_q_last_send_error = None
_lan_q_last_error_ts = 0.0
_lan_gw_mac_cache = {}  # gw_ip -> mac
_win_scapy_iface_cache = {}  # (iface_hint, iface_ip, iface_mac) -> scapy iface object/name
_win_iface_desc_map = {}  # (iface_hint, iface_ip) -> adapter description
_win_l2_sockets = {}  # scapy_iface_key -> open L2socket
_win_l2_sock_lock = threading.Lock()
_win_npcap_path_added = False
_win_ip_router_warned = False


def _is_process_elevated():
    """Return True if the probe process runs with Administrator (Windows) or root (Linux/macOS) rights."""
    if platform.system() == "Windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return bool(hasattr(os, "geteuid") and os.geteuid() == 0)


def _is_synthetic_mac(mac):
    """Return True if MAC is a synthetic placeholder (02:00:XX:XX:XX:XX) created when ARP lookup missed."""
    norm = _normalize_mac(mac)
    return bool(norm and norm.startswith("02:00:"))


def _ensure_windows_npcap_dll_path():
    """Ensure Windows Python 3.8+ can locate Npcap's wpcap.dll / Packet.dll before importing Scapy."""
    global _win_npcap_path_added
    if _win_npcap_path_added or platform.system() != "Windows":
        return
    _win_npcap_path_added = True
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    for npcap_dir in (
        os.path.join(sys_root, "System32", "Npcap"),
        os.path.join(sys_root, "SysWOW64", "Npcap"),
    ):
        if os.path.isdir(npcap_dir):
            cur_path = os.environ.get("PATH", "")
            if npcap_dir.lower() not in cur_path.lower():
                os.environ["PATH"] = npcap_dir + os.pathsep + cur_path
            if hasattr(os, "add_dll_directory"):
                try:
                    os.add_dll_directory(npcap_dir)
                except Exception:
                    pass


def _check_windows_ip_forwarding_warning():
    """Warn once if Windows IP routing (IPEnableRouter) is enabled, which would forward poisoned packets."""
    global _win_ip_router_warned
    if _win_ip_router_warned or platform.system() != "Windows":
        return
    _win_ip_router_warned = True
    try:
        import winreg  # type: ignore
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "IPEnableRouter")
            if int(val) == 1:
                print(
                    "[!] WARNING: Windows IP Routing (IPEnableRouter=1) is enabled on this PC. "
                    "Quarantined LAN traffic may still be forwarded unless IPEnableRouter is set to 0."
                )
    except Exception:
        pass


def _mac_to_bytes_probe(mac_str):
    parts = mac_str.strip().replace("-", ":").split(":")
    return bytes(int(b, 16) for b in parts)


def _build_arp_frame_probe(eth_src, eth_dst, op, sha, spa, tha, tpa):
    eth_hdr = struct.pack("!6s6sH", _mac_to_bytes_probe(eth_dst), _mac_to_bytes_probe(eth_src), 0x0806)
    arp_body = struct.pack(
        "!HHBBH6s4s6s4s",
        1, 0x0800, 6, 4, op,
        _mac_to_bytes_probe(sha), socket.inet_aton(spa),
        _mac_to_bytes_probe(tha), socket.inet_aton(tpa),
    )
    return eth_hdr + arp_body


def _build_quarantine_arp_frames_probe(my_mac, target_mac, target_ip, gw_mac, gw_ip):
    """Build 4 targeted unicast ARP frames (Request op=1 + Reply op=2 to both target and gateway)."""
    return [
        # Target device: tell it gateway IP is at our MAC (op=1 Request + op=2 Reply)
        _build_arp_frame_probe(my_mac, target_mac, 1, my_mac, gw_ip, target_mac, target_ip),
        _build_arp_frame_probe(my_mac, target_mac, 2, my_mac, gw_ip, target_mac, target_ip),
        # Gateway router: tell it target IP is at our MAC (op=1 Request + op=2 Reply)
        _build_arp_frame_probe(my_mac, gw_mac, 1, my_mac, target_ip, gw_mac, gw_ip),
        _build_arp_frame_probe(my_mac, gw_mac, 2, my_mac, target_ip, gw_mac, gw_ip),
    ]


def _build_restore_arp_frames_probe(my_mac, target_mac, target_ip, gw_mac, gw_ip):
    """Build authentic ARP restoration frames (including AP-safe eth_src=my_mac variants for Wi-Fi)."""
    frames = [
        _build_arp_frame_probe(gw_mac, target_mac, 2, gw_mac, gw_ip, target_mac, target_ip),
        _build_arp_frame_probe(target_mac, gw_mac, 2, target_mac, target_ip, gw_mac, gw_ip),
        _build_arp_frame_probe(gw_mac, "FF:FF:FF:FF:FF:FF", 2, gw_mac, gw_ip, "00:00:00:00:00:00", gw_ip),
    ]
    if my_mac:
        frames.extend([
            _build_arp_frame_probe(my_mac, target_mac, 2, gw_mac, gw_ip, target_mac, target_ip),
            _build_arp_frame_probe(my_mac, gw_mac, 2, target_mac, target_ip, gw_mac, gw_ip),
        ])
    return frames


def _ipv6_icmp_checksum_probe(src_ip6, dst_ip6, icmp_payload):
    """Compute RFC 4443 / RFC 8200 ICMPv6 checksum over IPv6 pseudo-header + payload."""
    pseudo = src_ip6 + dst_ip6 + struct.pack("!I3xB", len(icmp_payload), 58)
    data = pseudo + icmp_payload
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _mac_to_eui64_link_local_probe(mac_str):
    if not mac_str:
        return None
    try:
        b = _mac_to_bytes_probe(mac_str)
        if len(b) != 6:
            return None
        eui = bytes([b[0] ^ 0x02, b[1], b[2], 0xFF, 0xFE, b[3], b[4], b[5]])
        return socket.inet_ntop(socket.AF_INET6, b"\xfe\x80" + b"\x00" * 6 + eui)
    except Exception:
        return None


def _build_ndp_na_frame_probe(
    eth_src,
    eth_dst,
    src_ipv6,
    dst_ipv6,
    target_ipv6,
    target_link_mac,
    is_router=True,
    solicited=False,
    override=True,
):
    """Build raw 86-byte Ethernet (0x86DD) + IPv6 (hop_limit=255) + ICMPv6 Neighbor Advertisement."""
    eth_hdr = struct.pack("!6s6sH", _mac_to_bytes_probe(eth_dst), _mac_to_bytes_probe(eth_src), 0x86DD)
    src_b = socket.inet_pton(socket.AF_INET6, src_ipv6.split("%")[0].strip())
    dst_b = socket.inet_pton(socket.AF_INET6, dst_ipv6.split("%")[0].strip())
    tgt_b = socket.inet_pton(socket.AF_INET6, target_ipv6.split("%")[0].strip())

    flags = 0
    if is_router:
        flags |= 0x80000000
    if solicited:
        flags |= 0x40000000
    if override:
        flags |= 0x20000000

    tlla_opt = struct.pack("!BB6s", 2, 1, _mac_to_bytes_probe(target_link_mac))
    icmp_zero = struct.pack("!BBHI16s", 136, 0, 0, flags, tgt_b) + tlla_opt
    csum = _ipv6_icmp_checksum_probe(src_b, dst_b, icmp_zero)
    icmp_payload = struct.pack("!BBHI16s", 136, 0, csum, flags, tgt_b) + tlla_opt
    ip6_hdr = struct.pack("!IHBB16s16s", 0x60000000, len(icmp_payload), 58, 255, src_b, dst_b)
    return eth_hdr + ip6_hdr + icmp_payload


def _get_ipv6_gateways_and_neighbors_probe():
    """Collect default IPv6 router link-local address(es) and {MAC: [ipv6, ...]} neighbors on Windows/Linux/macOS."""
    gw_v6s = []
    v6_by_mac = {}
    sys_name = platform.system()
    try:
        if sys_name == "Windows":
            ps = (
                "$ErrorActionPreference='SilentlyContinue';"
                "$gws = @(Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' | Where-Object { $_.NextHop -and $_.NextHop -ne '::' } | Select-Object -ExpandProperty NextHop);"
                "$nb = @(Get-NetNeighbor -AddressFamily IPv6 | Where-Object { $_.LinkLayerAddress -and $_.State -notin @('Unreachable','Incomplete') } | ForEach-Object { [PSCustomObject]@{ ip=$_.IPAddress; mac=$_.LinkLayerAddress } });"
                "[PSCustomObject]@{ gws=$gws; nb=$nb } | ConvertTo-Json -Compress -Depth 3"
            )
            raw = subprocess.check_output(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=4,
            ).strip()
            if raw:
                parsed = json.loads(raw)
                gws_raw = parsed.get("gws") or []
                if isinstance(gws_raw, str):
                    gws_raw = [gws_raw]
                for g in gws_raw:
                    clean_g = str(g).split("%")[0].strip()
                    if clean_g and ":" in clean_g and clean_g not in gw_v6s:
                        gw_v6s.append(clean_g)
                nb_raw = parsed.get("nb") or []
                if isinstance(nb_raw, dict):
                    nb_raw = [nb_raw]
                for item in nb_raw:
                    ip6 = str(item.get("ip") or "").split("%")[0].strip()
                    mac = _normalize_mac(item.get("mac"))
                    if ip6 and ":" in ip6 and mac:
                        bucket = v6_by_mac.setdefault(mac, [])
                        if ip6 not in bucket:
                            bucket.append(ip6)
        elif sys_name == "Linux":
            rt = subprocess.run(["ip", "-6", "route", "show", "default"], capture_output=True, text=True, check=False, timeout=2)
            for line in rt.stdout.splitlines():
                parts = line.split()
                if "via" in parts:
                    g = parts[parts.index("via") + 1].split("%")[0].strip()
                    if g and ":" in g and g not in gw_v6s:
                        gw_v6s.append(g)
            nb = subprocess.run(["ip", "-6", "neigh", "show"], capture_output=True, text=True, check=False, timeout=2)
            for line in nb.stdout.splitlines():
                if "FAILED" in line or "INCOMPLETE" in line:
                    continue
                parts = line.split()
                if len(parts) >= 5 and "lladdr" in parts:
                    ip6 = parts[0].split("%")[0].strip()
                    mac = _normalize_mac(parts[parts.index("lladdr") + 1])
                    if ip6 and ":" in ip6 and mac:
                        bucket = v6_by_mac.setdefault(mac, [])
                        if ip6 not in bucket:
                            bucket.append(ip6)
        elif sys_name == "Darwin":
            rt = subprocess.run(["route", "-n", "get", "-inet6", "default"], capture_output=True, text=True, check=False, timeout=2)
            for line in rt.stdout.splitlines():
                s = line.strip()
                if s.startswith("gateway:"):
                    g = s.split(":", 1)[1].split("%")[0].strip()
                    if g and ":" in g and g not in gw_v6s:
                        gw_v6s.append(g)
    except Exception:
        pass
    return gw_v6s, v6_by_mac


def _build_ndp_quarantine_frames_probe(my_mac, target_mac, gw_mac, gw_v6_list, target_v6_list=None):
    """Build unicast ICMPv6 Neighbor Advertisement frames to block dual-stack IPv6 bypass."""
    if not (my_mac and target_mac and gw_v6_list):
        return []
    frames = []
    t_v6s = list(target_v6_list or [])
    for gw_v6 in gw_v6_list[:2]:
        try:
            frames.append(
                _build_ndp_na_frame_probe(my_mac, target_mac, gw_v6, "ff02::1", gw_v6, my_mac, is_router=True, solicited=False, override=True)
            )
            for tv6 in t_v6s[:2]:
                if tv6.lower().startswith("fe80:"):
                    frames.append(
                        _build_ndp_na_frame_probe(my_mac, target_mac, gw_v6, tv6, gw_v6, my_mac, is_router=True, solicited=True, override=True)
                    )
            if gw_mac and gw_mac != target_mac:
                for tv6 in t_v6s[:3]:
                    frames.append(
                        _build_ndp_na_frame_probe(my_mac, gw_mac, tv6, gw_v6, tv6, my_mac, is_router=False, solicited=True, override=True)
                    )
        except Exception:
            continue
    return frames


def _build_ndp_restore_frames_probe(my_mac, target_mac, gw_mac, gw_v6_list, target_v6_list=None):
    """Build authentic ICMPv6 Neighbor Advertisement frames restoring IPv6 on allow/exit."""
    if not (my_mac and target_mac and gw_mac and gw_v6_list):
        return []
    frames = []
    t_v6s = list(target_v6_list or [])
    for gw_v6 in gw_v6_list[:2]:
        try:
            frames.append(
                _build_ndp_na_frame_probe(my_mac, target_mac, gw_v6, "ff02::1", gw_v6, gw_mac, is_router=True, solicited=False, override=True)
            )
            for tv6 in t_v6s[:3]:
                frames.append(
                    _build_ndp_na_frame_probe(my_mac, gw_mac, tv6, gw_v6, tv6, target_mac, is_router=False, solicited=True, override=True)
                )
        except Exception:
            continue
    return frames


def _windows_l2_capable():
    """Return (True, None) if Windows has Admin rights + Scapy + Npcap available for raw L2 ARP framing."""
    if platform.system() != "Windows":
        return False, "Not Windows"
    _ensure_windows_npcap_dll_path()
    if not _is_process_elevated():
        return (
            False,
            "Probe is not running as Administrator (right-click scan_wifi.bat and select 'Run as administrator')",
        )
    try:
        from scapy.all import conf  # type: ignore
        if not getattr(conf, "use_pcap", False):
            # Force-check whether Npcap DLL exists and retry enabling pcap mode
            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            has_dll = any(
                os.path.exists(p)
                for p in (
                    os.path.join(sys_root, "System32", "Npcap", "wpcap.dll"),
                    os.path.join(sys_root, "SysWOW64", "Npcap", "wpcap.dll"),
                    os.path.join(sys_root, "System32", "wpcap.dll"),
                )
            )
            if has_dll:
                try:
                    conf.use_pcap = True
                except Exception:
                    pass
        if not getattr(conf, "use_pcap", False):
            return False, "Npcap is not installed (install from https://npcap.com/ with WinPcap API-compatible mode)"
        _check_windows_ip_forwarding_warning()
        return True, None
    except ImportError:
        return False, "Python package 'scapy' is not installed (run: pip install scapy)"
    except Exception as exc:
        return False, f"Npcap/Scapy L2 unavailable: {exc}"


def _macos_l2_capable():
    """Return (True, None) if macOS has root rights + Scapy available for raw L2 ARP framing."""
    if platform.system() != "Darwin":
        return False, "Not macOS"
    if not _is_process_elevated():
        return False, "Probe is not running as root (restart with: sudo bash scan_wifi.sh)"
    try:
        import scapy.all  # type: ignore  # noqa: F401
        return True, None
    except ImportError:
        return False, "Python package 'scapy' is not installed (run: sudo pip3 install scapy)"
    except Exception as exc:
        return False, f"Scapy L2 unavailable on macOS: {exc}"


def get_l2_enforcer_status(net_info=None):
    """Return live Layer-2 LAN quarantine capability and active target telemetry for heartbeats and UI."""
    sys_name = platform.system()
    elevated = _is_process_elevated()
    with _lan_q_lock:
        active_ips = sorted(_lan_q_targets.keys())

    if sys_name == "Linux":
        if not elevated:
            ready, method, err = (
                False,
                "unavailable",
                "Probe is not running as root (restart with: sudo python3 netops_probe.py --watch)",
            )
        elif not hasattr(socket, "AF_PACKET"):
            ready, method, err = False, "unavailable", "Raw AF_PACKET sockets unavailable on this Linux host"
        else:
            ready, method, err = True, "linux_raw_arp_iptables", _lan_q_last_send_error
    elif sys_name == "Windows":
        win_ok, win_reason = _windows_l2_capable()
        if win_ok:
            ready, method, err = True, "windows_npcap_scapy", _lan_q_last_send_error
        else:
            ready, method, err = False, "unavailable", win_reason
    elif sys_name == "Darwin":
        mac_ok, mac_reason = _macos_l2_capable()
        if mac_ok:
            ready, method, err = True, "macos_bpf_scapy", _lan_q_last_send_error
        else:
            ready, method, err = False, "unavailable", mac_reason
    else:
        ready, method, err = False, "unavailable", f"Unsupported OS for L2 quarantine: {sys_name}"

    return {
        "l2_enforcer_ready": bool(ready),
        "l2_enforcer_method": method,
        "l2_enforcer_error": err,
        "l2_active_targets": len(active_ips),
        "l2_active_ips": active_ips,
        "is_elevated": bool(elevated),
    }


def _resolve_windows_scapy_iface(iface_hint=None, iface_ip=None, iface_mac=None):
    """Map a Windows adapter name/description/IP/MAC to the corresponding Scapy/Npcap interface."""
    cache_key = (iface_hint or "", iface_ip or "", (iface_mac or "").upper())
    if cache_key in _win_scapy_iface_cache:
        return _win_scapy_iface_cache[cache_key]
    try:
        _ensure_windows_npcap_dll_path()
        from scapy.all import get_working_ifaces, conf  # type: ignore
        target_mac = _normalize_mac(iface_mac) if iface_mac else None
        target_ip = (iface_ip or "").strip()
        target_name = (iface_hint or "").strip().lower()
        target_desc = (_win_iface_desc_map.get((iface_hint or "", target_ip)) or "").strip().lower()

        candidates = list(get_working_ifaces() or [])
        if not candidates and getattr(conf, "ifaces", None):
            try:
                candidates = list(conf.ifaces.values())
            except Exception:
                candidates = []

        by_ip = None
        by_mac = None
        by_name = None
        by_desc = None
        for sc_if in candidates:
            sc_ip = (getattr(sc_if, "ip", None) or "").strip()
            sc_ips = {sc_ip} if sc_ip else set()
            for extra_ip in (getattr(sc_if, "ips", None) or {}).get(4, []) if isinstance(getattr(sc_if, "ips", None), dict) else []:
                if extra_ip:
                    sc_ips.add(str(extra_ip).strip())
            sc_mac = _normalize_mac(getattr(sc_if, "mac", None) or "")
            sc_name = (getattr(sc_if, "name", None) or "").strip().lower()
            sc_desc = (getattr(sc_if, "description", None) or "").strip().lower()
            sc_net_name = (getattr(sc_if, "network_name", None) or "").strip().lower()

            if target_ip and target_ip in sc_ips:
                by_ip = sc_if
                break
            if target_mac and sc_mac and sc_mac == target_mac and by_mac is None:
                by_mac = sc_if
            if target_name and target_name not in ("wlan0", "eth0") and (
                target_name == sc_name or target_name in sc_desc or target_name == sc_net_name
            ) and by_name is None:
                by_name = sc_if
            if target_desc and (target_desc in sc_desc or sc_desc in target_desc) and by_desc is None:
                by_desc = sc_if

        chosen = by_ip or by_mac or by_name or by_desc or getattr(conf, "iface", None)
        if chosen is not None:
            _win_scapy_iface_cache[cache_key] = chosen
        return chosen
    except Exception:
        return None


def _send_arp_frames_windows(iface_hint, frames, iface_ip=None, iface_mac=None):
    """Transmit raw 42-byte Ethernet+ARP frames on Windows via Npcap + Scapy using a reusable L2 socket."""
    global _lan_q_last_send_error, _lan_q_last_error_ts
    if not frames:
        return False
    try:
        _ensure_windows_npcap_dll_path()
        from scapy.all import Ether, conf, sendp  # type: ignore
        scapy_iface = _resolve_windows_scapy_iface(iface_hint, iface_ip, iface_mac)
        if not scapy_iface:
            err_msg = f"Could not resolve Npcap interface for {iface_hint or iface_ip}"
            _lan_q_last_send_error = err_msg
            now = time.time()
            if now - _lan_q_last_error_ts > 15.0:
                _lan_q_last_error_ts = now
                print(f"[!] Windows L2 ARP send error: {err_msg}")
            return False

        pkts = [Ether(raw) for raw in frames]
        sock_key = str(getattr(scapy_iface, "network_name", None) or getattr(scapy_iface, "name", None) or scapy_iface)
        with _win_l2_sock_lock:
            sock = _win_l2_sockets.get(sock_key)
            if sock is None:
                try:
                    sock = conf.L2socket(iface=scapy_iface)
                    _win_l2_sockets[sock_key] = sock
                except Exception:
                    sock = None
            if sock is not None:
                try:
                    for pkt in pkts:
                        sock.send(pkt)
                    _lan_q_last_send_error = None
                    return True
                except Exception:
                    try:
                        sock.close()
                    except Exception:
                        pass
                    _win_l2_sockets.pop(sock_key, None)

        sendp(pkts, iface=scapy_iface, verbose=False)
        _lan_q_last_send_error = None
        return True
    except Exception as exc:
        _lan_q_last_send_error = str(exc)
        now = time.time()
        if now - _lan_q_last_error_ts > 15.0:
            _lan_q_last_error_ts = now
            print(f"[!] Windows L2 ARP send error on {iface_hint or iface_ip}: {exc}")
        return False


def _send_arp_frames_macos(iface_hint, frames):
    """Transmit raw 42-byte Ethernet+ARP frames on macOS via Scapy BPF."""
    global _lan_q_last_send_error, _lan_q_last_error_ts
    if not frames:
        return False
    try:
        from scapy.all import Ether, sendp  # type: ignore
        pkts = [Ether(raw) for raw in frames]
        sendp(pkts, iface=iface_hint, verbose=False)
        _lan_q_last_send_error = None
        return True
    except Exception as exc:
        _lan_q_last_send_error = str(exc)
        now = time.time()
        if now - _lan_q_last_error_ts > 15.0:
            _lan_q_last_error_ts = now
            print(f"[!] macOS L2 ARP send error on {iface_hint}: {exc}")
        return False


def _send_arp_frames_probe(iface, frames):
    global _lan_q_last_send_error, _lan_q_last_error_ts
    if not frames or not hasattr(socket, "AF_PACKET"):
        return False
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
        try:
            sock.bind((iface, 0))
            for frame in frames:
                sock.send(frame)
        finally:
            sock.close()
        _lan_q_last_send_error = None
        return True
    except Exception as exc:
        _lan_q_last_send_error = str(exc)
        now = time.time()
        if now - _lan_q_last_error_ts > 15.0:
            _lan_q_last_error_ts = now
            print(f"[!] Linux L2 ARP send error on {iface}: {exc}")
        return False


def _dispatch_arp_frames_probe(iface, frames, iface_ip=None, iface_mac=None):
    if not frames:
        return False
    sys_name = platform.system()
    if sys_name == "Windows":
        return _send_arp_frames_windows(iface, frames, iface_ip=iface_ip, iface_mac=iface_mac)
    if sys_name == "Darwin":
        return _send_arp_frames_macos(iface, frames)
    return _send_arp_frames_probe(iface, frames)


def _send_ipv6_frames_windows(iface_hint, frames, iface_ip=None, iface_mac=None):
    """Transmit raw 86-byte Ethernet+IPv6+ICMPv6 NDP frames on Windows via Npcap + Scapy."""
    if not frames:
        return False
    try:
        _ensure_windows_npcap_dll_path()
        from scapy.all import Ether, conf, sendp  # type: ignore
        scapy_iface = _resolve_windows_scapy_iface(iface_hint, iface_ip, iface_mac)
        if not scapy_iface:
            return False
        pkts = [Ether(raw) for raw in frames]
        sock_key = str(getattr(scapy_iface, "network_name", None) or getattr(scapy_iface, "name", None) or scapy_iface)
        with _win_l2_sock_lock:
            sock = _win_l2_sockets.get(sock_key)
            if sock is None:
                try:
                    sock = conf.L2socket(iface=scapy_iface)
                    _win_l2_sockets[sock_key] = sock
                except Exception:
                    sock = None
            if sock is not None:
                try:
                    for pkt in pkts:
                        sock.send(pkt)
                    return True
                except Exception:
                    try:
                        sock.close()
                    except Exception:
                        pass
                    _win_l2_sockets.pop(sock_key, None)
        sendp(pkts, iface=scapy_iface, verbose=False)
        return True
    except Exception:
        return False


def _send_ipv6_frames_linux(iface, frames):
    if not frames or not hasattr(socket, "AF_PACKET"):
        return False
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x86DD))
        try:
            sock.bind((iface, 0))
            for frame in frames:
                sock.send(frame)
        finally:
            sock.close()
        return True
    except Exception:
        return False


def _dispatch_ipv6_frames_probe(iface, frames, iface_ip=None, iface_mac=None):
    if not frames:
        return False
    sys_name = platform.system()
    if sys_name == "Windows":
        return _send_ipv6_frames_windows(iface, frames, iface_ip=iface_ip, iface_mac=iface_mac)
    if sys_name == "Darwin":
        return _send_arp_frames_macos(iface, frames)
    return _send_ipv6_frames_linux(iface, frames)


def _resolve_ip_mac_probe(ip_addr, arp_table=None, use_cache=False):
    """Resolve the real hardware MAC of a local LAN IP (gateway or endpoint), waking OS ARP cache if needed."""
    if not ip_addr or not is_private_lan_ip(ip_addr):
        return None
    if isinstance(arp_table, dict):
        m = _normalize_mac(arp_table.get(ip_addr))
        if m and not _is_synthetic_mac(m):
            if use_cache:
                _lan_gw_mac_cache[ip_addr] = m
            return m
    if use_cache and ip_addr in _lan_gw_mac_cache:
        return _lan_gw_mac_cache[ip_addr]

    # Trigger kernel ARP resolution with a fast non-blocking UDP poke + short ping
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.15)
        try:
            s.connect((ip_addr, 80))
            s.send(b"")
        finally:
            s.close()
    except Exception:
        pass

    try:
        ping_cmd = (
            ["ping", "-n", "1", "-w", "300", ip_addr]
            if platform.system() == "Windows"
            else ["ping", "-c", "1", "-W", "1", ip_addr]
        )
        subprocess.run(ping_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.2, check=False)
    except Exception:
        pass

    fresh_arp = get_arp_table()
    m = _normalize_mac(fresh_arp.get(ip_addr))
    if m and not _is_synthetic_mac(m):
        if isinstance(arp_table, dict):
            arp_table[ip_addr] = m
        if use_cache:
            _lan_gw_mac_cache[ip_addr] = m
        return m

    # Scapy fallback on Windows / macOS
    if platform.system() in ("Windows", "Darwin"):
        try:
            from scapy.all import getmacbyip  # type: ignore
            sc_mac = _normalize_mac(getmacbyip(ip_addr))
            if sc_mac and not _is_synthetic_mac(sc_mac):
                if isinstance(arp_table, dict):
                    arp_table[ip_addr] = sc_mac
                if use_cache:
                    _lan_gw_mac_cache[ip_addr] = sc_mac
                return sc_mac
        except Exception:
            pass
    return None


def _probe_iptables_quarantine(action, ip_addr, mac_addr=None):
    """Add or remove IPv4/IPv6 NETOPS_L2_QUARANTINE rules on Linux remote probes."""
    if platform.system() != "Linux":
        return
    chain = "NETOPS_L2_QUARANTINE"
    clean_mac = _normalize_mac(mac_addr) if mac_addr else None

    def _run_fw(binary, args):
        bin_path = shutil.which(binary) or f"/usr/sbin/{binary}"
        if not os.path.exists(bin_path):
            return False
        res = subprocess.run([bin_path] + args, capture_output=True, text=True, check=False, timeout=2)
        return res.returncode == 0

    if action == "add":
        for binary in ("iptables", "ip6tables"):
            _run_fw(binary, ["-N", chain])
            for hook in ("FORWARD", "INPUT"):
                if not _run_fw(binary, ["-C", hook, "-j", chain]):
                    _run_fw(binary, ["-I", hook, "1", "-j", chain])
        if ip_addr:
            if not _run_fw("iptables", ["-C", chain, "-s", ip_addr, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"]):
                _run_fw("iptables", ["-I", chain, "1", "-s", ip_addr, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"])
            if not _run_fw("iptables", ["-C", chain, "-s", ip_addr, "-j", "DROP"]):
                _run_fw("iptables", ["-I", chain, "2", "-s", ip_addr, "-j", "DROP"])
            if not _run_fw("iptables", ["-C", chain, "-d", ip_addr, "-j", "DROP"]):
                _run_fw("iptables", ["-I", chain, "3", "-d", ip_addr, "-j", "DROP"])
        if clean_mac:
            for binary in ("iptables", "ip6tables"):
                if not _run_fw(binary, ["-C", chain, "-m", "mac", "--mac-source", clean_mac, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"]):
                    _run_fw(binary, ["-I", chain, "1", "-m", "mac", "--mac-source", clean_mac, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"])
                if not _run_fw(binary, ["-C", chain, "-m", "mac", "--mac-source", clean_mac, "-j", "DROP"]):
                    _run_fw(binary, ["-I", chain, "2", "-m", "mac", "--mac-source", clean_mac, "-j", "DROP"])
    else:
        for binary in ("iptables", "ip6tables"):
            bin_path = shutil.which(binary) or f"/usr/sbin/{binary}"
            if not os.path.exists(bin_path):
                continue
            res = subprocess.run([bin_path, "-L", chain, "-n", "--line-numbers"], capture_output=True, text=True, check=False, timeout=2)
            if res.returncode != 0:
                continue
            nums = []
            for line in res.stdout.splitlines():
                toks = line.split()
                if not toks or not toks[0].isdigit():
                    continue
                if (ip_addr and binary == "iptables" and ip_addr in line) or (clean_mac and clean_mac in line.upper()):
                    nums.append(int(toks[0]))
            for n in reversed(nums):
                subprocess.run([bin_path, "-D", chain, str(n)], capture_output=True, check=False, timeout=2)


def _lan_l2_quarantine_worker():
    """Background loop continuously maintaining L2 ARP quarantine for remote LAN targets (Linux, Windows/Npcap, macOS)."""
    while True:
        with _lan_q_lock:
            targets = list(_lan_q_targets.items())
        if not targets:
            time.sleep(0.5)
            continue
        for t_ip, info in targets:
            try:
                iface = info["iface"]
                iface_ip = info.get("iface_ip")
                t_mac = info["mac"]
                gw_ip = info["gw_ip"]
                gw_mac = info["gw_mac"]
                my_mac = info["iface_mac"]
                if not (iface and t_mac and gw_ip and gw_mac and my_mac):
                    continue
                frames = _build_quarantine_arp_frames_probe(my_mac, t_mac, t_ip, gw_mac, gw_ip)
                _dispatch_arp_frames_probe(iface, frames, iface_ip=iface_ip, iface_mac=my_mac)
                gw_v6s = info.get("gw_v6s") or []
                if gw_v6s:
                    ndp_frames = _build_ndp_quarantine_frames_probe(my_mac, t_mac, gw_mac, gw_v6s, info.get("target_v6s"))
                    if ndp_frames:
                        _dispatch_ipv6_frames_probe(iface, ndp_frames, iface_ip=iface_ip, iface_mac=my_mac)
            except Exception:
                pass
        time.sleep(0.25)


def _restore_all_remote_lan_quarantines():
    """Restore all actively L2-quarantined LAN targets when the probe exits."""
    with _lan_q_lock:
        if not _lan_q_targets:
            return
        targets = list(_lan_q_targets.items())
        _lan_q_targets.clear()
    for r_ip, r_info in targets:
        try:
            r_mac = r_info.get("mac")
            gw_ip = r_info.get("gw_ip")
            gw_mac = r_info.get("gw_mac")
            iface = r_info.get("iface")
            iface_ip = r_info.get("iface_ip")
            my_mac = r_info.get("iface_mac")
            _probe_iptables_quarantine("remove", r_ip, r_mac)
            if iface and r_mac and gw_ip and gw_mac:
                restore_frames = _build_restore_arp_frames_probe(my_mac, r_mac, r_ip, gw_mac, gw_ip)
                ndp_restore = _build_ndp_restore_frames_probe(my_mac, r_mac, gw_mac, r_info.get("gw_v6s") or [], r_info.get("target_v6s"))
                for _ in range(3):
                    _dispatch_arp_frames_probe(iface, restore_frames, iface_ip=iface_ip, iface_mac=my_mac)
                    if ndp_restore:
                        _dispatch_ipv6_frames_probe(iface, ndp_restore, iface_ip=iface_ip, iface_mac=my_mac)
        except Exception:
            pass
    with _win_l2_sock_lock:
        for sock in _win_l2_sockets.values():
            try:
                sock.close()
            except Exception:
                pass
        _win_l2_sockets.clear()


atexit.register(_restore_all_remote_lan_quarantines)


def _match_interface_for_ip(target_ip, active_ifaces):
    """Find the local non-virtual interface whose subnet contains target_ip."""
    if not target_ip or not active_ifaces:
        return None
    try:
        ip_obj = ipaddress.ip_address(target_ip)
    except Exception:
        return None

    for item in active_ifaces:
        net_str = (item.get("network") or item.get("cidr") or "").strip()
        if net_str and "/" in net_str:
            try:
                if ip_obj in ipaddress.ip_network(net_str, strict=False):
                    return item
            except Exception:
                pass

    # Fallback: /24 prefix match against interface IP or gateway
    parts = target_ip.split(".")
    if len(parts) == 4:
        prefix = f"{parts[0]}.{parts[1]}.{parts[2]}."
        for item in active_ifaces:
            if str(item.get("ip") or "").startswith(prefix) or str(item.get("gateway") or "").startswith(prefix):
                return item
    return None


def _sync_remote_lan_quarantine(res_body, net_info):
    """Enforce Layer-2 LAN quarantine/restore for other quarantined devices (phones, laptops) on this remote LAN."""
    global _lan_q_worker_thread, _lan_q_notice_printed
    if not isinstance(res_body, dict) or not isinstance(net_info, dict):
        return

    q_devs = res_body.get("quarantined_devices") or []
    a_devs = res_body.get("allowed_devices") or []

    active_ifaces = [i for i in (net_info.get("interfaces") or []) if not i.get("is_virtual")]
    active_ifaces.sort(key=lambda x: (not x.get("is_default", False),))
    if not active_ifaces:
        return

    local_ips = {(i.get("ip") or "").strip() for i in active_ifaces if i.get("ip")}
    local_macs = {_normalize_mac(i.get("mac")) for i in active_ifaces if i.get("mac")}
    try:
        for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            if is_private_lan_ip(item[4][0]):
                local_ips.add(item[4][0])
    except Exception:
        pass
    try:
        import uuid as _uuid
        raw_node = f"{_uuid.getnode():012X}"
        node_mac = _normalize_mac(":".join(raw_node[k:k + 2] for k in range(0, 12, 2)))
        if node_mac:
            local_macs.add(node_mac)
    except Exception:
        pass
    local_macs.discard(None)
    default_gw = (net_info.get("default_gateway") or "").strip()
    known_gws = {default_gw} if default_gw else set()
    for item in active_ifaces:
        if item.get("gateway"):
            known_gws.add(str(item["gateway"]).strip())
        if platform.system() == "Windows":
            os_if = item.get("os_interface") or item.get("interface") or ""
            if item.get("description") and (os_if or item.get("ip")):
                _win_iface_desc_map[(os_if, (item.get("ip") or "").strip())] = item["description"]

    # Filter to OTHER private LAN devices belonging to one of this host's active local subnets
    other_q = {}  # ip -> (mac, matched_iface_dict)
    for d in q_devs:
        ip = (d.get("ip_address") or "").strip()
        mac = _normalize_mac(d.get("mac_address"))
        dev_type = (d.get("device_type") or "").strip().lower()
        if not ip or not is_private_lan_ip(ip) or ip in local_ips or ip in known_gws or ip.endswith(".1"):
            continue
        if not known_gws and ip.endswith(".254"):
            continue
        if dev_type in ("router", "gateway", "firewall", "switch"):
            continue
        if mac and mac in local_macs:
            continue
        matched_if = _match_interface_for_ip(ip, active_ifaces)
        if not matched_if:
            continue
        other_q[ip] = (mac, matched_if)

    sys_name = platform.system()
    if sys_name == "Linux":
        if not _is_process_elevated():
            if other_q and not _lan_q_notice_printed:
                _lan_q_notice_printed = True
                print(
                    f"[!] {len(other_q)} other LAN device(s) are in NETOPS Quarantine, but probe is not running as root. "
                    "Restart with 'sudo python3 netops_probe.py --watch' to enforce L2 quarantine on phones/devices."
                )
            return
    elif sys_name == "Windows":
        win_ok, win_reason = _windows_l2_capable()
        if not win_ok:
            if other_q and not _lan_q_notice_printed:
                _lan_q_notice_printed = True
                print(
                    f"[!] {len(other_q)} other LAN device(s) are in NETOPS Quarantine, but Windows L2 enforcement is unavailable: {win_reason}. "
                    "Install Npcap (https://npcap.com/ with WinPcap API-compatible mode) + 'pip install scapy' and run as Administrator."
                )
            return
    elif sys_name == "Darwin":
        mac_ok, mac_reason = _macos_l2_capable()
        if not mac_ok:
            if other_q and not _lan_q_notice_printed:
                _lan_q_notice_printed = True
                print(
                    f"[!] {len(other_q)} other LAN device(s) are in NETOPS Quarantine, but macOS L2 enforcement is unavailable: {mac_reason}."
                )
            return
    else:
        if other_q and not _lan_q_notice_printed:
            _lan_q_notice_printed = True
            print(
                f"[i] {len(other_q)} other LAN device(s) are in NETOPS Quarantine. "
                "To cut off phones/other devices on this Wi-Fi, run the probe as root on Linux/macOS or Administrator+Npcap on Windows."
            )
        return

    arp_table = get_arp_table()
    gw_v6_global, v6_by_mac = _get_ipv6_gateways_and_neighbors_probe()

    # 1. Release devices no longer quarantined (or explicitly allowed)
    allowed_ips = {(d.get("ip_address") or "").strip() for d in a_devs if d.get("ip_address")}
    with _lan_q_lock:
        to_release = [ip for ip in list(_lan_q_targets.keys()) if ip not in other_q or ip in allowed_ips]
        released_infos = [(ip, _lan_q_targets.pop(ip)) for ip in to_release]

    for r_ip, r_info in released_infos:
        r_mac = r_info.get("mac")
        r_gw_ip = r_info.get("gw_ip")
        r_gw_mac = r_info.get("gw_mac")
        r_iface = r_info.get("iface")
        r_iface_ip = r_info.get("iface_ip")
        r_my_mac = r_info.get("iface_mac")
        _probe_iptables_quarantine("remove", r_ip, r_mac)
        if r_iface and r_mac and r_gw_ip and r_gw_mac:
            restore_frames = _build_restore_arp_frames_probe(r_my_mac, r_mac, r_ip, r_gw_mac, r_gw_ip)
            ndp_restore = _build_ndp_restore_frames_probe(r_my_mac, r_mac, r_gw_mac, r_info.get("gw_v6s") or [], r_info.get("target_v6s"))
            for _ in range(3):
                _dispatch_arp_frames_probe(r_iface, restore_frames, iface_ip=r_iface_ip, iface_mac=r_my_mac)
                if ndp_restore:
                    _dispatch_ipv6_frames_probe(r_iface, ndp_restore, iface_ip=r_iface_ip, iface_mac=r_my_mac)
        print(f"[🔓 LAN RESTORE] Restored internet access for {r_ip} ({r_mac or 'unknown MAC'}) on {r_iface}.")

    if not other_q:
        return

    # 2. Enroll or update quarantined LAN devices per matching local interface
    newly_added = []
    for q_ip, (q_mac, matched_if) in other_q.items():
        if q_ip in allowed_ips:
            continue
        iface_ip = (matched_if.get("ip") or "").strip()
        iface = (
            matched_if.get("os_interface") or matched_if.get("interface")
            if sys_name == "Windows"
            else matched_if.get("interface")
        )
        gw_ip = (matched_if.get("gateway") or "").strip()
        if not gw_ip and default_gw and iface_ip:
            if default_gw.split(".")[:3] == iface_ip.split(".")[:3]:
                gw_ip = default_gw
        if not gw_ip and iface_ip and len(iface_ip.split(".")) == 4:
            # Infer .1 gateway on same /24 if OS route table omitted it
            p = iface_ip.split(".")
            gw_ip = f"{p[0]}.{p[1]}.{p[2]}.1"

        gw_mac = _resolve_ip_mac_probe(gw_ip, arp_table=arp_table, use_cache=True) if gw_ip else None
        if not gw_ip or not gw_mac:
            if not _lan_q_notice_printed:
                _lan_q_notice_printed = True
                print(
                    f"[!] L2 quarantine waiting for gateway MAC on {iface or iface_ip}: "
                    f"gateway={gw_ip or 'unknown'} not yet in ARP table."
                )
            continue

        my_mac = _normalize_mac(matched_if.get("mac"))
        if not my_mac and iface and sys_name == "Linux":
            try:
                with open(f"/sys/class/net/{iface}/address", "r", encoding="utf-8") as fh:
                    my_mac = _normalize_mac(fh.read().strip())
            except Exception:
                pass
        if not my_mac and sys_name == "Windows":
            sc_if = _resolve_windows_scapy_iface(iface, iface_ip, None)
            if sc_if is not None:
                my_mac = _normalize_mac(getattr(sc_if, "mac", None) or "")
        if not iface or not my_mac:
            continue

        # Prefer real hardware MAC over synthetic 02:00:... placeholders
        eff_mac = q_mac if (q_mac and not _is_synthetic_mac(q_mac)) else None
        if not eff_mac:
            eff_mac = _resolve_ip_mac_probe(q_ip, arp_table=arp_table, use_cache=False)
        if not eff_mac or eff_mac == gw_mac or eff_mac in local_macs:
            continue

        # Resolve IPv6 gateway link-local + target IPv6 addresses to block dual-stack IPv6 bypass
        gw_v6s = list(gw_v6_global)
        for cand_v6 in v6_by_mac.get(gw_mac, []):
            if cand_v6.lower().startswith("fe80:") and cand_v6 not in gw_v6s:
                gw_v6s.append(cand_v6)
        if not gw_v6s:
            eui_gw = _mac_to_eui64_link_local_probe(gw_mac)
            if eui_gw:
                gw_v6s.append(eui_gw)
        target_v6s = list(v6_by_mac.get(eff_mac, []))

        new_entry = {
            "mac": eff_mac,
            "iface": iface,
            "iface_ip": iface_ip,
            "gw_ip": gw_ip,
            "gw_mac": gw_mac,
            "iface_mac": my_mac,
            "gw_v6s": gw_v6s,
            "target_v6s": target_v6s,
        }
        with _lan_q_lock:
            existing = _lan_q_targets.get(q_ip)
            if existing != new_entry:
                _lan_q_targets[q_ip] = new_entry
                if existing is None or existing.get("mac") != eff_mac or existing.get("iface") != iface:
                    newly_added.append((q_ip, new_entry))
            if _lan_q_targets and (_lan_q_worker_thread is None or not _lan_q_worker_thread.is_alive()):
                _lan_q_worker_thread = threading.Thread(target=_lan_l2_quarantine_worker, daemon=True)
                _lan_q_worker_thread.start()

    for q_ip, entry in newly_added:
        q_mac = entry["mac"]
        iface = entry["iface"]
        iface_ip = entry["iface_ip"]
        my_mac = entry["iface_mac"]
        gw_ip = entry["gw_ip"]
        gw_mac = entry["gw_mac"]
        _probe_iptables_quarantine("add", q_ip, q_mac)
        burst_frames = _build_quarantine_arp_frames_probe(my_mac, q_mac, q_ip, gw_mac, gw_ip)
        ndp_burst = _build_ndp_quarantine_frames_probe(my_mac, q_mac, gw_mac, entry.get("gw_v6s") or [], entry.get("target_v6s"))
        sent_ok = False
        for _ in range(3):
            if _dispatch_arp_frames_probe(iface, burst_frames, iface_ip=iface_ip, iface_mac=my_mac):
                sent_ok = True
            if ndp_burst:
                _dispatch_ipv6_frames_probe(iface, ndp_burst, iface_ip=iface_ip, iface_mac=my_mac)
        if sent_ok:
            v6_note = " + IPv6 NDP" if ndp_burst else ""
            print(f"[🔒 LAN QUARANTINE] Enforcing L2 quarantine (IPv4 ARP{v6_note}) on {q_ip} ({q_mac}) via {iface} ({sys_name}).")
        else:
            print(
                f"[!] Failed to transmit L2 quarantine ARP frames for {q_ip} ({q_mac}) on {iface}: "
                f"{_lan_q_last_send_error or 'check Npcap / Administrator privileges'}."
            )


_handled_reboot_job_ids = set()
_handled_update_job_ids = set()
_job_state_lock = threading.Lock()
_update_exec_lock = threading.Lock()


def _post_json(server_url, path, payload, token=None, timeout=15):
    """Helper to POST JSON to the NETOPS API."""
    endpoint = f"{server_url.rstrip('/')}{path}"
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "NETOPS-Agent/3.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
        return json.loads(raw) if raw.strip() else {}


def _is_this_host(cmd, net_info):
    """Return True if a command targets the machine running this probe."""
    target_ip = (cmd.get("ip_address") or "").strip()
    target_mac = (cmd.get("mac_address") or "").replace(":", "").replace("-", "").upper()
    target_host = (cmd.get("hostname") or "").strip().lower()

    local_hosts = {
        (socket.gethostname() or "").strip().lower(),
        (platform.node() or "").strip().lower(),
    }
    if target_host and target_host in local_hosts:
        return True

    local_ips = {i.get("ip") for i in (net_info or {}).get("interfaces", []) if i.get("ip")}
    try:
        for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            local_ips.add(item[4][0])
    except Exception:
        pass
    if target_ip and target_ip in local_ips:
        return True

    local_macs = {
        (i.get("mac") or "").replace(":", "").replace("-", "").upper()
        for i in (net_info or {}).get("interfaces", [])
        if i.get("mac")
    }
    try:
        import uuid as _uuid
        node_mac = f"{_uuid.getnode():012X}"
        local_macs.add(node_mac)
    except Exception:
        pass
    if target_mac and target_mac in local_macs:
        return True
    return False


def _report_job_status(server_url, job_id, status, progress_percent=100, log_output=None, error_message=None, token=None):
    """Report patch/reboot job progress or completion back to NETOPS Cloud."""
    try:
        _post_json(
            server_url,
            f"/endpoint-updates/jobs/{job_id}/status",
            {
                "status": status,
                "progress_percent": progress_percent,
                "log_output": log_output,
                "error_message": error_message,
            },
            token=token,
            timeout=12,
        )
    except Exception as exc:
        print(f"[!] Could not report job #{job_id} status: {exc}")


def _check_local_host_updates():
    """Evaluate pending OS updates on this machine (Linux / Windows / macOS)."""
    os_name = platform.system()
    os_ver = platform.release()
    arch = platform.machine()

    if os_name == "Linux":
        try:
            if shutil.which("apt"):
                res = subprocess.run(["apt", "list", "--upgradable"], capture_output=True, text=True, check=False, timeout=20)
                lines = [l.strip() for l in res.stdout.splitlines() if l.strip() and not l.startswith("Listing...")]
                if lines and shutil.which("apt-get"):
                    sim = subprocess.run(["apt-get", "-s", "--with-new-pkgs", "upgrade"], capture_output=True, text=True, check=False, timeout=20)
                    if sim.returncode == 0 and sim.stdout:
                        inst = [l.strip() for l in sim.stdout.splitlines() if l.strip().startswith("Inst ")]
                        lines = inst
                return {
                    "operating_system": "Linux",
                    "os_version": os_ver,
                    "architecture": arch,
                    "update_status": "updates_available" if lines else "up_to_date",
                    "pending_updates": len(lines),
                    "security_updates": None,
                }
            if shutil.which("dnf") or shutil.which("yum"):
                mgr = "dnf" if shutil.which("dnf") else "yum"
                res = subprocess.run([mgr, "check-update", "-q"], capture_output=True, text=True, check=False, timeout=30)
                pkgs = [l.strip() for l in res.stdout.splitlines() if l.strip() and not l.startswith(("Last metadata", "Obsoleting"))]
                return {
                    "operating_system": "Linux",
                    "os_version": os_ver,
                    "architecture": arch,
                    "update_status": "updates_available" if res.returncode == 100 and pkgs else "up_to_date",
                    "pending_updates": len(pkgs) if res.returncode == 100 else 0,
                    "security_updates": None,
                }
        except Exception:
            pass
    elif os_name == "Windows":
        try:
            ps = (
                "$s = New-Object -ComObject Microsoft.Update.Session; "
                "$u = $s.CreateUpdateSearcher().Search('IsInstalled=0 and Type=''Software'''); "
                "Write-Output $u.Updates.Count"
            )
            res = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, check=False, timeout=45)
            cnt_txt = (res.stdout or "").strip().splitlines()
            cnt = int(cnt_txt[-1].strip()) if cnt_txt and cnt_txt[-1].strip().isdigit() else 0
            return {
                "operating_system": "Windows",
                "os_version": os_ver,
                "architecture": arch,
                "update_status": "updates_available" if cnt > 0 else "up_to_date",
                "pending_updates": cnt,
                "security_updates": None,
            }
        except Exception:
            pass
    elif os_name == "Darwin":
        try:
            res = subprocess.run(["softwareupdate", "-l"], capture_output=True, text=True, check=False, timeout=30)
            out = (res.stdout or "") + "\n" + (res.stderr or "")
            items = [l for l in out.splitlines() if l.strip().startswith(("*", "- Label:"))]
            return {
                "operating_system": "macOS",
                "os_version": os_ver,
                "architecture": arch,
                "update_status": "updates_available" if items else "up_to_date",
                "pending_updates": len(items),
                "security_updates": None,
            }
        except Exception:
            pass

    return {
        "operating_system": os_name or "Unknown",
        "os_version": os_ver,
        "architecture": arch,
        "update_status": "up_to_date",
        "pending_updates": 0,
        "security_updates": None,
    }


def _handle_reboot_commands(server_url, reboot_commands, net_info, token=None):
    """Execute pending reboot jobs for this host (or attempt LAN reboot) from NETOPS Cloud."""
    if not reboot_commands:
        return
    os_name = platform.system()
    for cmd in reboot_commands:
        job_id = cmd.get("job_id")
        if not job_id:
            continue
        with _job_state_lock:
            if job_id in _handled_reboot_job_ids:
                continue
            _handled_reboot_job_ids.add(job_id)

        target_ip = (cmd.get("ip_address") or "").strip()
        target_host = (cmd.get("hostname") or "endpoint").strip()
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")

        if _is_this_host(cmd, net_info):
            print(f"[🔄 REBOOT] Received restart command for this host ({target_host}). Scheduling reboot...")
            _report_job_status(
                server_url,
                job_id,
                "COMPLETED",
                100,
                log_output=f"[{now_str}] Remote probe on {target_host} acknowledged restart command and scheduled OS reboot.",
                token=token,
            )
            try:
                if os_name == "Windows":
                    subprocess.Popen(["shutdown", "/r", "/t", "60", "/c", "NETOPS System Update Reboot"])
                else:
                    subprocess.Popen(["shutdown", "-r", "+1", "NETOPS System Update Reboot"])
            except Exception as exc:
                print(f"[!] Local reboot failed: {exc}")
        else:
            reboot_ok = False
            diag = None
            if target_ip:
                try:
                    if os_name == "Windows":
                        res = subprocess.run(
                            ["shutdown", "/r", "/m", f"\\\\{target_ip}", "/t", "15", "/f"],
                            capture_output=True, text=True, timeout=10, check=False,
                        )
                        reboot_ok = res.returncode == 0
                        diag = res.stderr.strip() or res.stdout.strip()
                    elif shutil.which("net"):
                        res = subprocess.run(
                            ["net", "rpc", "shutdown", "-I", target_ip, "-U", "%", "-t", "5", "-f"],
                            capture_output=True, text=True, timeout=10, check=False,
                        )
                        reboot_ok = res.returncode == 0
                        diag = res.stderr.strip() or res.stdout.strip()
                    else:
                        diag = "Remote RPC shutdown tool not available on this host"
                except Exception as exc:
                    diag = str(exc)

            if reboot_ok:
                _report_job_status(
                    server_url, job_id, "COMPLETED", 100,
                    log_output=f"[{now_str}] Remote LAN reboot signal delivered to {target_host} ({target_ip}).",
                    token=token,
                )
            else:
                _report_job_status(
                    server_url, job_id, "FAILED", 100,
                    error_message=diag or "Target rejected remote shutdown",
                    log_output=f"[{now_str}] Could not remotely reboot {target_host} ({target_ip}): {diag or 'Access denied'}. Run netops_probe.py on that endpoint directly for local reboot support.",
                    token=token,
                )


def _handle_update_commands(server_url, update_commands, net_info, token=None):
    """Execute pending OS update jobs targeted at this machine (Linux / Windows / macOS)."""
    if not update_commands:
        return
    os_name = platform.system()
    for cmd in update_commands:
        job_id = cmd.get("job_id")
        if not job_id or not _is_this_host(cmd, net_info):
            continue
        with _job_state_lock:
            if job_id in _handled_update_job_ids:
                continue
            _handled_update_job_ids.add(job_id)

        print(f"[⬆️ UPDATE] Accepted update job #{job_id} for this machine ({os_name})...")
        _report_job_status(
            server_url, job_id, "IN_PROGRESS", 20,
            log_output=f"NETOPS remote agent ({socket.gethostname()}) accepted update job #{job_id}; starting native OS updater.",
            token=token,
        )

        output = ""
        try:
            with _update_exec_lock:
                if os_name == "Linux":
                    if hasattr(os, "geteuid") and os.geteuid() != 0:
                        raise RuntimeError("Agent is not running as root; restart netops_probe.py with sudo to install updates.")
                    if shutil.which("apt-get"):
                        steps = [
                            ["apt-get", "-o", "DPkg::Lock::Timeout=300", "update"],
                            [
                                "apt-get", "-o", "DPkg::Lock::Timeout=300",
                                "-o", "Dpkg::Options::=--force-confdef",
                                "-o", "Dpkg::Options::=--force-confold",
                                "-y", "--with-new-pkgs", "upgrade",
                            ],
                        ]
                    elif shutil.which("dnf"):
                        steps = [["dnf", "-y", "upgrade"]]
                    elif shutil.which("yum"):
                        steps = [["yum", "-y", "update"]]
                    else:
                        raise RuntimeError("No supported Linux package manager (apt-get/dnf/yum) found.")
                    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
                    for step in steps:
                        res = subprocess.run(step, capture_output=True, text=True, timeout=1800, env=env, check=False)
                        output += (res.stdout or "")[-500:] + (res.stderr or "")[-300:]
                        if res.returncode != 0:
                            raise RuntimeError(f"`{' '.join(step)}` exited with code {res.returncode}")
                elif os_name == "Windows":
                    ps_script = (
                        "$ErrorActionPreference='Stop'; "
                        "$s = New-Object -ComObject Microsoft.Update.Session; "
                        "$search = $s.CreateUpdateSearcher().Search('IsInstalled=0 and Type=''Software'''); "
                        "if ($search.Updates.Count -eq 0) { Write-Output 'No pending Windows updates.'; exit 0 } "
                        "$toInstall = New-Object -ComObject Microsoft.Update.UpdateColl; "
                        "foreach ($u in $search.Updates) { if ($u.EulaAccepted -eq $false) { $u.AcceptEula() }; [void]$toInstall.Add($u) } "
                        "$dl = $s.CreateUpdateDownloader(); $dl.Updates = $toInstall; $dlRes = $dl.Download(); "
                        "$inst = $s.CreateUpdateInstaller(); $inst.Updates = $toInstall; $instRes = $inst.Install(); "
                        "Write-Output ('Installed ' + $toInstall.Count + ' update(s), ResultCode=' + $instRes.ResultCode)"
                    )
                    res = subprocess.run(
                        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
                        capture_output=True, text=True, timeout=1800, check=False,
                    )
                    output = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
                    if res.returncode != 0:
                        raise RuntimeError(output[-400:] or f"Windows Update exited with code {res.returncode}")
                elif os_name == "Darwin":
                    res = subprocess.run(["softwareupdate", "-i", "-a"], capture_output=True, text=True, timeout=1800, check=False)
                    output = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
                    if res.returncode != 0:
                        raise RuntimeError(output[-400:] or f"softwareupdate exited with code {res.returncode}")
                else:
                    raise RuntimeError(f"Unsupported OS for automated updates: {os_name}")

            _report_job_status(
                server_url, job_id, "COMPLETED", 100,
                log_output=f"Updates installed successfully.\n{output[-600:]}",
                token=token,
            )
            # Push fresh update telemetry so dashboard badge refreshes immediately
            try:
                status_info = _check_local_host_updates()
                primary_if = next((i for i in (net_info or {}).get("interfaces", []) if i.get("ip")), {})
                _post_json(
                    server_url,
                    "/endpoint-updates/report",
                    {
                        "hostname": socket.gethostname() or platform.node(),
                        "ip_address": primary_if.get("ip"),
                        "mac_address": primary_if.get("mac"),
                        "operating_system": status_info.get("operating_system"),
                        "os_version": status_info.get("os_version"),
                        "architecture": status_info.get("architecture"),
                        "update_status": status_info.get("update_status"),
                        "pending_updates": status_info.get("pending_updates", 0),
                        "security_updates": status_info.get("security_updates"),
                    },
                    token=token,
                    timeout=12,
                )
            except Exception:
                pass
        except Exception as exc:
            _report_job_status(
                server_url, job_id, "FAILED", 100,
                log_output=output[-600:] if output else str(exc),
                error_message=str(exc),
                token=token,
            )


def _probe_tcp_port_fast(ip, port, timeout=0.5):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        res = sock.connect_ex((ip, port))
        sock.close()
        return res == 0
    except Exception:
        return False


def _handle_patch_scan_command(server_url, token, cmd, net_info, agent_id=None):
    """Execute an on-demand remote LAN patch assessment and report results to NETOPS Cloud."""
    request_id = cmd.get("request_id")
    target_net = cmd.get("network") or (net_info or {}).get("default_network")
    site_name = cmd.get("network_name") or _derive_site_name(None, net_info or {})
    print(f"[⚡ PATCH SCAN] Running remote LAN patch assessment on {target_net}...")

    local_updates = _check_local_host_updates()
    local_ips = {i.get("ip") for i in (net_info or {}).get("interfaces", []) if i.get("ip")}
    local_macs = {
        _normalize_mac(i.get("mac"))
        for i in (net_info or {}).get("interfaces", [])
        if i.get("mac")
    }

    devices, scanned_net = scan_all_private_interfaces(net_info or {}, target_network=target_net)
    assessed = []
    for dev in devices:
        ip = dev.get("ip_address")
        mac = _normalize_mac(dev.get("mac_address"))
        host = dev.get("hostname") or ip or "unknown"
        is_self = (ip in local_ips) or (mac and mac in local_macs)
        if is_self:
            assessed.append({
                "hostname": socket.gethostname() or host,
                "ip_address": ip,
                "mac_address": mac,
                "device_type": dev.get("device_type") or "Workstation",
                "operating_system": local_updates["operating_system"],
                "os_version": local_updates["os_version"],
                "architecture": local_updates["architecture"],
                "update_status": local_updates["update_status"],
                "pending_updates": local_updates["pending_updates"],
                "security_updates": local_updates["security_updates"],
                "assessment_method": "remote_agent_native",
            })
        else:
            open_ports = [p for p in (445, 135, 139, 5985, 22) if ip and _probe_tcp_port_fast(ip, p, timeout=0.35)]
            if any(p in open_ports for p in (445, 135, 139, 5985)):
                os_guess = "Windows"
            elif 22 in open_ports:
                os_guess = "Linux"
            else:
                os_guess = dev.get("device_type") or "Unknown"
            assessed.append({
                "hostname": host,
                "ip_address": ip,
                "mac_address": mac,
                "device_type": dev.get("device_type") or "Unknown",
                "operating_system": os_guess,
                "os_version": None,
                "architecture": None,
                "update_status": "unmonitored",
                "pending_updates": None,
                "security_updates": None,
                "open_ports": open_ports,
                "assessment_method": "remote_agent_lan_probe",
            })

    try:
        _post_json(
            server_url,
            "/endpoint-updates/agent-patch-scan-result",
            {
                "request_id": request_id,
                "agent_id": agent_id,
                "network": scanned_net or target_net,
                "network_name": site_name,
                "devices": assessed,
            },
            token=token,
            timeout=20,
        )
        print(f"[✓ PATCH SCAN] Reported {len(assessed)} assessed endpoint(s) to NETOPS Cloud.")
    except Exception as exc:
        print(f"[!] Failed to report patch scan result: {exc}")


def _handle_troubleshoot_command(server_url, token, cmd, net_info, agent_id=None):
    """Run live L2/L3/L4 diagnostics from this remote LAN and report back to NETOPS Cloud."""
    request_id = cmd.get("request_id")
    device_id = cmd.get("device_id")
    target_ip = (cmd.get("ip_address") or "").strip()
    target_mac = _normalize_mac(cmd.get("mac_address"))
    print(f"[🩺 TROUBLESHOOT] Probing {target_ip or target_mac} on local LAN...")

    os_name = platform.system()
    ping_ok = False
    ping_detail = "No target IP address"
    if target_ip:
        try:
            ping_cmd = ["ping", "-n", "2", "-w", "1500", target_ip] if os_name == "Windows" else ["ping", "-c", "2", "-W", "2", target_ip]
            res = subprocess.run(ping_cmd, capture_output=True, text=True, check=False, timeout=8)
            ping_ok = res.returncode == 0
            ping_detail = "ICMP Echo Reply received from remote LAN" if ping_ok else "100% packet loss (timeout or ICMP blocked)"
        except Exception as exc:
            ping_detail = str(exc)

    # Check ARP/neighbor table and detect MAC->IP drift
    arp_table = get_arp_table()
    arp_reachable = False
    detected_ip = None
    arp_detail = "No ARP entry found in local neighbor cache"
    if target_ip and target_ip in arp_table:
        arp_reachable = True
        arp_detail = f"Active ARP entry found ({target_ip} -> {arp_table[target_ip]})"
    if target_mac:
        for ip_k, mac_v in arp_table.items():
            if _normalize_mac(mac_v) == target_mac:
                arp_reachable = True
                if target_ip and ip_k != target_ip:
                    detected_ip = ip_k
                    arp_detail = f"MAC {target_mac} responded at new IP {ip_k} (DHCP IP drift from {target_ip})"
                else:
                    arp_detail = f"Active ARP entry matched MAC {target_mac} at {ip_k}"
                break

    common_ports = [
        (80, "HTTP Web Server"),
        (443, "HTTPS Web Server"),
        (22, "SSH Remote Shell"),
        (445, "SMB Windows File Sharing"),
        (3389, "RDP Remote Desktop"),
        (8291, "MikroTik Winbox Administration"),
        (53, "DNS Service"),
        (8080, "Alternative Web Server"),
    ]
    probe_ip = detected_ip or target_ip
    open_ports = []
    if probe_ip:
        for port_num, desc in common_ports:
            if _probe_tcp_port_fast(probe_ip, port_num, timeout=0.5):
                open_ports.append({"port": port_num, "service": desc})

    try:
        _post_json(
            server_url,
            "/devices/agent-troubleshoot-result",
            {
                "request_id": request_id,
                "device_id": device_id,
                "agent_id": agent_id,
                "agent_hostname": socket.gethostname() or platform.node(),
                "detected_interface": (net_info or {}).get("default_interface"),
                "ping_reachable": ping_ok,
                "ping_detail": ping_detail,
                "arp_reachable": arp_reachable,
                "arp_detail": arp_detail,
                "detected_ip": detected_ip,
                "open_ports": open_ports,
            },
            token=token,
            timeout=15,
        )
        print(f"[✓ TROUBLESHOOT] Reported probe results for device #{device_id} (ping={ping_ok}, arp={arp_reachable}, ports={len(open_ports)}).")
    except Exception as exc:
        print(f"[!] Failed to report troubleshoot result: {exc}")


def send_heartbeat(server_url, token, agent_id, net_info, network_name="Remote Network"):
    """Register/refresh this machine's private LAN/WLAN subnets and poll for browser Scan triggers & policies."""
    endpoint = f"{server_url.rstrip('/')}/discovery/agent-heartbeat"
    l2_status = get_l2_enforcer_status(net_info)
    payload = {
        "agent_id": agent_id,
        "hostname": socket.gethostname() or platform.node(),
        "os_name": f"{platform.system()} {platform.release()}",
        "network": net_info.get("default_network"),
        "network_name": network_name,
        "interface": net_info.get("default_interface"),
        "interfaces": net_info.get("interfaces", []),
        "default_gateway": net_info.get("default_gateway"),
        "active_ssid": net_info.get("active_ssid"),
        **l2_status,
    }
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "NETOPS-Agent/3.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            res_body = json.loads(resp.read().decode())
            _apply_host_enforcement(server_url, res_body, net_info, token=token, agent_id=agent_id)
            return res_body
    except Exception as exc:
        print(f"[!] Heartbeat note: {exc}")
        return None


def sync_to_netops(
    server_url,
    token,
    network,
    devices,
    network_name="Remote Network",
    interface=None,
    agent_id=None,
    net_info=None,
    scan_request_id=None,
):
    """Upload discovered devices to NETOPS cloud endpoint and apply returned policies."""
    if not interface:
        interface = (net_info.get("default_interface") if net_info else None) or get_local_interface()
    endpoint = f"{server_url.rstrip('/')}/discovery/agent-sync"
    l2_status = get_l2_enforcer_status(net_info)
    payload = {
        "network": network,
        "interface": interface,
        "network_name": network_name,
        "devices": devices,
        "agent_id": agent_id,
        "hostname": socket.gethostname() or platform.node(),
        "os_name": f"{platform.system()} {platform.release()}",
        "interfaces": (net_info.get("interfaces") if net_info else None),
        "default_gateway": (net_info.get("default_gateway") if net_info else None),
        "active_ssid": (net_info.get("active_ssid") if net_info else None),
        "scan_request_id": scan_request_id,
        **l2_status,
    }
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "NETOPS-Agent/3.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            res_body = json.loads(resp.read().decode())
            print(
                f"[✓] Synced {res_body.get('devices_saved', len(devices))} device(s) on "
                f"{res_body.get('network', network)} ({res_body.get('network_name', network_name)})"
            )
            if net_info:
                _apply_host_enforcement(server_url, res_body, net_info, token=token, agent_id=agent_id)
            return res_body
    except urllib.error.HTTPError as e:
        print(f"[!] Server returned error: HTTP {e.code} - {e.read().decode()}")
        return None
    except Exception as e:
        print(f"[!] Failed to connect to NETOPS server: {e}")
        return None


def _derive_site_name(explicit_name, net_info):
    clean = (explicit_name or "").strip()
    if clean and clean.lower() not in ("auto", "current", "remote network"):
        return clean
    if net_info.get("active_ssid"):
        return f"Wi-Fi ({net_info['active_ssid']})"
    if net_info.get("default_network"):
        if net_info["default_network"].startswith("192.168.0."):
            return "Home Network"
        return f"Network ({net_info['default_network']})"
    return clean or "Remote Network"


def run_watch_loop(server_url, token, network_override=None, network_name_arg=None, interface_override=None, poll_interval=2.5, rescan_interval=45.0):
    """
    Live connected agent loop:
    1. Auto-detects private LAN/WLAN subnets (re-detects automatically if Wi-Fi/LAN changes).
    2. Registers with NETOPS Cloud so https://www.netops.co.ke immediately shows the real private subnet.
    3. Immediately scans and streams all LAN/WLAN devices on startup.
    4. Responds within seconds whenever the user clicks Scan in the browser.
    5. Keeps device status and Approve/Block/Reject/Allow/Deny/Schedule enforcement in sync.
    """
    net_info = detect_private_interfaces()
    agent_id = get_stable_agent_id(net_info)
    site_name = _derive_site_name(network_name_arg, net_info)

    l2_init = get_l2_enforcer_status(net_info)
    print("=" * 68)
    print("  NETOPS Live Local LAN / WLAN Connector (Connected Mode)")
    print(f"  Server       : {server_url}")
    print(f"  Agent ID     : {agent_id}")
    print(f"  Private LAN  : {net_info.get('default_network') or 'Detecting...'}")
    if net_info.get("default_gateway"):
        print(f"  Gateway      : {net_info['default_gateway']}")
    if net_info.get("active_ssid"):
        print(f"  Wi-Fi SSID   : {net_info['active_ssid']}")
    if l2_init["l2_enforcer_ready"]:
        print(f"  L2 Enforcer  : READY ({l2_init['l2_enforcer_method']})")
    else:
        print(f"  L2 Enforcer  : UNAVAILABLE ({l2_init['l2_enforcer_error']})")
    print("  Active NICs  :")
    for item in net_info.get("interfaces", []):
        print(f"    - {item.get('label')} -> {item.get('ip')} ({item.get('network')})")
    print("=" * 68)
    print("[*] Connected! Keep this window open while scanning or managing devices at https://www.netops.co.ke")
    print("[*] Press Ctrl+C to disconnect.\n")

    # 0. Immediately ensure THIS machine (running NETOPS) is never stuck under host quarantine
    fw_init = _ensure_host_firewall(server_url)
    if fw_init is not None:
        try:
            if fw_init.is_host_quarantined():
                print("[🛡️ NETOPS HOST PROTECTED] Releasing pre-existing host firewall quarantine on this NETOPS machine...")
                fw_init.release_host()
        except Exception:
            pass

    # 1. Immediate heartbeat so UI lights up "Machine Connected" right away
    send_heartbeat(server_url, token, agent_id, net_info, network_name=site_name)

    # 2. Immediate initial LAN/WLAN scan so devices appear right away
    devices, primary_net = scan_all_private_interfaces(
        net_info,
        target_network=network_override,
        target_interface=interface_override,
    )
    sync_to_netops(
        server_url,
        token,
        primary_net,
        devices,
        network_name=site_name,
        interface=interface_override or "all",
        agent_id=agent_id,
        net_info=net_info,
    )

    last_rescan_at = time.time()
    last_subnet = net_info.get("default_network")
    scan_lock = threading.Lock()

    def _execute_scan_job(cmd_net, cmd_iface, cmd_site, scan_req_id=None):
        if not scan_lock.acquire(blocking=False):
            return
        try:
            fresh_info = detect_private_interfaces()
            eff_site = _derive_site_name(cmd_site or network_name_arg, fresh_info)
            found_devs, scanned_net = scan_all_private_interfaces(
                fresh_info,
                target_network=cmd_net or network_override,
                target_interface=cmd_iface or interface_override,
            )
            sync_to_netops(
                server_url,
                token,
                scanned_net,
                found_devs,
                network_name=eff_site,
                interface=cmd_iface or "all",
                agent_id=agent_id,
                net_info=fresh_info,
                scan_request_id=scan_req_id,
            )
        finally:
            scan_lock.release()

    try:
        while True:
            time.sleep(poll_interval)
            net_info = detect_private_interfaces()
            site_name = _derive_site_name(network_name_arg, net_info)
            current_subnet = net_info.get("default_network")

            # Auto-detect network change (e.g. switched Wi-Fi or plugged into a different site LAN)
            if current_subnet and current_subnet != last_subnet:
                print(f"[*] Network change detected: {last_subnet} -> {current_subnet} ({site_name}). Rescanning...")
                last_subnet = current_subnet
                last_rescan_at = time.time()
                threading.Thread(
                    target=_execute_scan_job,
                    args=(current_subnet, interface_override, site_name, None),
                    daemon=True,
                ).start()

            hb = send_heartbeat(server_url, token, agent_id, net_info, network_name=site_name)
            if hb:
                if hb.get("scan_commands"):
                    for cmd in hb["scan_commands"]:
                        print(
                            f"[⚡ SCAN TRIGGERED FROM WEB CONSOLE] "
                            f"subnet={cmd.get('network') or current_subnet} iface={cmd.get('interface') or 'all'}"
                        )
                        last_rescan_at = time.time()
                        threading.Thread(
                            target=_execute_scan_job,
                            args=(cmd.get("network"), cmd.get("interface"), cmd.get("network_name"), cmd.get("scan_request_id")),
                            daemon=True,
                        ).start()

                if hb.get("reboot_commands"):
                    threading.Thread(
                        target=_handle_reboot_commands,
                        args=(server_url, hb["reboot_commands"], net_info, token),
                        daemon=True,
                    ).start()

                if hb.get("update_commands"):
                    threading.Thread(
                        target=_handle_update_commands,
                        args=(server_url, hb["update_commands"], net_info, token),
                        daemon=True,
                    ).start()

                if hb.get("patch_scan_commands"):
                    for pcmd in hb["patch_scan_commands"]:
                        threading.Thread(
                            target=_handle_patch_scan_command,
                            args=(server_url, token, pcmd, net_info, agent_id),
                            daemon=True,
                        ).start()

                if hb.get("troubleshoot_commands"):
                    for tcmd in hb["troubleshoot_commands"]:
                        threading.Thread(
                            target=_handle_troubleshoot_command,
                            args=(server_url, token, tcmd, net_info, agent_id),
                            daemon=True,
                        ).start()

            # Periodic background sweep so newly connected/disconnected devices stay fresh
            if (time.time() - last_rescan_at) >= rescan_interval:
                last_rescan_at = time.time()
                threading.Thread(
                    target=_execute_scan_job,
                    args=(network_override, interface_override, site_name, None),
                    daemon=True,
                ).start()
    except KeyboardInterrupt:
        print("\n[*] Disconnecting NETOPS Connector. Goodbye!")


def _default_probe_server_url() -> str:
    env_url = (os.environ.get("NETOPS_SERVER_URL") or "").strip()
    if env_url:
        return env_url
    if (os.environ.get("NETOPS_ENV") or "").strip().lower() in ("development", "dev"):
        return "http://localhost:8000"
    return "https://api.netops.co.ke"


def main():
    parser = argparse.ArgumentParser(description="NETOPS Remote Physical LAN/WLAN Connector & Scanner")
    parser.add_argument(
        "--server",
        default=_default_probe_server_url(),
        help="NETOPS backend URL (defaults to NETOPS_SERVER_URL, http://localhost:8000 in dev, or https://api.netops.co.ke in prod)",
    )
    parser.add_argument("--token", help="Your NETOPS user authentication JWT token")
    parser.add_argument("--username", help="Your NETOPS account username")
    parser.add_argument("--password", help="Your NETOPS account password")
    parser.add_argument("--network", help="Optional private RFC 1918 subnet override (auto-detected by default)")
    parser.add_argument("--network-name", default=os.environ.get("NETOPS_NETWORK_NAME", ""), help="Site / network label")
    parser.add_argument("--interface", default=None, help="Optional interface filter (all, wlan0, eth0)")
    parser.add_argument("--watch", "--daemon", dest="watch", action="store_true", help="Stay connected live to respond to browser scans & access actions")
    parser.add_argument("--once", action="store_true", help="Run a single scan and exit")
    parser.add_argument("--interval", type=float, default=2.5, help="Heartbeat polling interval in seconds (default: 2.5)")
    parser.add_argument("--interactive", action="store_true", help="Prompt interactively for credentials")

    args = parser.parse_args()

    server_url = (args.server or _default_probe_server_url()).strip().rstrip("/")
    netops_env = (os.environ.get("NETOPS_ENV") or "").strip().lower()
    allow_prod = os.environ.get("NETOPS_ALLOW_PROD_UPLOAD", "").strip().lower() in ("1", "true", "yes")
    if netops_env in ("development", "dev") and not allow_prod and "netops.co.ke" in server_url.lower():
        print(f"[!] Refusing to connect development probe to production server ({server_url}) while NETOPS_ENV=development.")
        sys.exit(1)
    token = args.token

    if not token and (args.username and args.password):
        print(f"[*] Authenticating with {server_url} as {args.username}...")
        token = login_for_token(server_url, args.username, args.password)
        if not token:
            print("[!] Exiting due to authentication failure.")
            sys.exit(1)

    if not token:
        print("=" * 64)
        print("  NETOPS Remote Physical LAN / WLAN Connector")
        print(f"  Target Cloud Server: {server_url}")
        print("=" * 64)
        try:
            uname = input("Username / Email: ").strip()
            import getpass
            pwd = getpass.getpass("Password: ").strip()
            token = login_for_token(server_url, uname, pwd)
            if not token:
                print("[!] Authentication failed. Please verify your credentials.")
                sys.exit(1)
            print("[✓] Authenticated successfully!")
        except (KeyboardInterrupt, EOFError):
            print("\n[!] Canceled.")
            sys.exit(0)

    if args.watch and not args.once:
        run_watch_loop(
            server_url=server_url,
            token=token,
            network_override=args.network,
            network_name_arg=args.network_name,
            interface_override=args.interface,
            poll_interval=max(1.5, args.interval),
        )
        return

    # Single-shot scan mode
    net_info = detect_private_interfaces()
    agent_id = get_stable_agent_id(net_info)
    site_name = _derive_site_name(args.network_name, net_info)

    if args.network and not is_private_lan_network(args.network):
        print(f"[!] Ignoring public/invalid --network '{args.network}'. Auto-detecting private LAN instead...")
        args.network = None

    devices, primary_net = scan_all_private_interfaces(
        net_info,
        target_network=args.network,
        target_interface=args.interface,
    )
    print(f"[*] Discovered {len(devices)} device(s) on private network {primary_net}.")
    for d in devices:
        print(f"    - IP: {d['ip_address']:16} MAC: {d['mac_address']:17} [{d['vendor']}] Name: {d['hostname']}")

    sync_to_netops(
        server_url,
        token,
        primary_net,
        devices,
        network_name=site_name,
        interface=args.interface or net_info.get("default_interface") or "all",
        agent_id=agent_id,
        net_info=net_info,
    )
    print("=" * 64)
    print("  All done! Refresh your dashboard at https://www.netops.co.ke")
    print("=" * 64)


if __name__ == "__main__":
    main()
