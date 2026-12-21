from concurrent.futures import ThreadPoolExecutor
import ipaddress
import os
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..models.device import Device
from ..models.event import Event
from .event_service import create_event
from .vlan_policy import get_vlan_for_device_type, is_type_and_vlan_matching
from .firewall.manager import get_active_firewall_driver
from .sophos_enforcement import (
    is_sophos_configured,
    sophos_allow_device,
    sophos_block_device,
)
from .l2_quarantine import restore_device_l2, quarantine_device_l2, is_protected, get_all_protected_macs, _is_cloud_host
from .agent_registry import is_connected_netops_host
from .network_enforcement import enforce_device_access

from .device_classifier import classify_device
from .endpoint_health_monitor import (
    unsuppress_mac_from_auto_registration,
    get_local_active_connection,
    reconcile_dual_interface_devices,
)
from .hostname_utils import (
    clear_conflicting_device_ip,
    reconcile_hostname_for_ip,
    sync_endpoint_updates_for_device,
)


RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

VIRTUAL_OR_VPN_IFACE_PREFIXES = (
    "lo",
    "docker",
    "br-",
    "veth",
    "virbr",
    "vmnet",
    "vboxnet",
    "cni",
    "flannel",
    "cali",
    "tun",
    "tap",
    "wg",
    "tailscale",
    "zt",
    "utun",
    "ppp",
    "wwan",
    "rmnet",
    "ccmni",
    "dummy",
    "sit",
    "gre",
)


def is_valid_ip_address(ip_address: str | None) -> bool:
    if not ip_address:
        return False

    try:
        ipaddress.ip_address(ip_address)
        return True
    except ValueError:
        return False


def is_private_lan_ip(ip_address: str | None) -> bool:
    """Return True strictly for RFC 1918 private IPv4 LAN addresses (excludes public/ISP, CGNAT, loopback, link-local)."""
    if not ip_address or not isinstance(ip_address, str):
        return False
    try:
        obj = ipaddress.ip_address(ip_address.strip())
        if obj.version != 4:
            return False
        return any(obj in net for net in RFC1918_NETWORKS)
    except ValueError:
        return False


def is_private_lan_network(network: str | None) -> bool:
    """Return True strictly for RFC 1918 private IPv4 CIDR ranges (10/8, 172.16/12, 192.168/16)."""
    if not network or not isinstance(network, str) or "/" not in network:
        return False
    try:
        net = ipaddress.ip_network(network.strip(), strict=False)
        if net.version != 4 or net.prefixlen < 8:
            return False
        return any(net.subnet_of(block) for block in RFC1918_NETWORKS)
    except ValueError:
        return False


def is_virtual_or_vpn_interface(interface: str | None) -> bool:
    if not interface:
        return True
    name = interface.strip().lower()
    return name == "lo" or name.startswith(VIRTUAL_OR_VPN_IFACE_PREFIXES)


def has_local_physical_interface() -> bool:
    """Return True if this host has at least one non-virtual physical network adapter."""
    if not os.path.isdir("/sys/class/net"):
        return False
    try:
        for iface in os.listdir("/sys/class/net"):
            if not is_virtual_or_vpn_interface(iface):
                return True
    except Exception:
        pass
    return False

DISCOVERY_INTERFACE = "eth0"


from .mac_vendor import COMMON_OUI_MAP, resolve_mac_vendor, is_private_mac


def find_binary(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    for p in ("/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/local/bin", "/usr/local/sbin"):
        full = os.path.join(p, name)
        if os.path.isfile(full) and os.access(full, os.X_OK):
            return full
    return name


def get_default_interface() -> str:
    """Find the active physical network interface for the default route or local IP."""
    ip_cmd = find_binary("ip")
    try:
        res = subprocess.run(
            [ip_cmd, "-4", "route", "get", "8.8.8.8"],
            capture_output=True,
            text=True,
            check=False,
            timeout=3,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if "dev" in parts:
                return parts[parts.index("dev") + 1]
    except Exception:
        pass

    try:
        res = subprocess.run(
            [ip_cmd, "-4", "route", "show", "default"],
            capture_output=True,
            text=True,
            check=False,
            timeout=3,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if "dev" in parts:
                return parts[parts.index("dev") + 1]
    except Exception:
        pass

    return "eth0"


def is_wireless_interface(interface: str | None) -> bool:
    """Return True if the network interface is a wireless (Wi-Fi / WLAN) adapter."""
    if not interface:
        return False
    iface = interface.strip()
    if iface.startswith(("wlan", "wl", "wifi", "ath", "ra")):
        return True
    return os.path.isdir(f"/sys/class/net/{iface}/wireless") or os.path.isdir(
        f"/sys/class/net/{iface}/phy80211"
    )


def get_wireless_ssid(interface: str) -> str | None:
    """Attempt to read the connected Wi-Fi SSID for a wireless interface."""
    if not is_wireless_interface(interface):
        return None
    try:
        res = subprocess.run(
            ["iw", "dev", interface, "link"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        for line in res.stdout.splitlines():
            stripped = line.strip()
            if stripped.startswith("SSID:"):
                return stripped.split("SSID:", 1)[1].strip() or None
    except Exception:
        pass
    try:
        res = subprocess.run(
            ["iwgetid", interface, "-r"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        ssid = res.stdout.strip()
        if ssid:
            return ssid
    except Exception:
        pass
    return None


def get_local_ip(interface: str | None = None):
    ip_cmd = find_binary("ip")
    if interface and interface != "all":
        try:
            res = subprocess.run(
                [ip_cmd, "-4", "-o", "addr", "show", "dev", interface, "scope", "global"],
                capture_output=True,
                text=True,
                check=False,
                timeout=2,
            )
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 4 and "/" in parts[3]:
                    return parts[3].split("/")[0]
        except Exception:
            pass

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    try:
        sock.connect(("8.8.8.8", 80))
        local_ip = sock.getsockname()[0]
    finally:
        sock.close()

    return local_ip


def get_local_mac(interface: str | None = None) -> str | None:
    target_interface = interface or get_default_interface()

    # Fast direct read from sysfs if available
    if target_interface:
        sysfs_path = f"/sys/class/net/{target_interface}/address"
        if os.path.exists(sysfs_path):
            try:
                with open(sysfs_path, "r") as f:
                    mac = f.read().strip()
                if mac and mac != "00:00:00:00:00:00":
                    return mac.upper()
            except Exception:
                pass

    ip_cmd = find_binary("ip")
    try:
        result = subprocess.run(
            [ip_cmd, "link", "show", target_interface],
            capture_output=True,
            text=True,
            check=True,
            timeout=3,
        )

        for line in result.stdout.splitlines():
            line = line.strip()

            if line.startswith("link/ether"):
                return line.split()[1].upper()
    except Exception as exc:
        pass

    # Fallback to standard physical interfaces
    for alt in ("eth0", "wlan0", "enp0s3", "ens33"):
        if alt == target_interface:
            continue
        sysfs_path = f"/sys/class/net/{alt}/address"
        if os.path.exists(sysfs_path):
            try:
                with open(sysfs_path, "r") as f:
                    mac = f.read().strip()
                if mac and mac != "00:00:00:00:00:00":
                    return mac.upper()
            except Exception:
                pass
        try:
            res = subprocess.run(
                [ip_cmd, "link", "show", alt],
                capture_output=True,
                text=True,
                check=False,
                timeout=2,
            )
            for line in res.stdout.splitlines():
                line = line.strip()
                if line.startswith("link/ether"):
                    return line.split()[1].upper()
        except Exception:
            pass

    return None


def _is_test_env() -> bool:
    return bool(os.environ.get("PYTEST_CURRENT_TEST"))


def awaken_silent_devices(network: str | None = None, interface: str | None = None) -> None:
    """
    Broadcast multi-protocol awakening probes (NetBIOS UDP 137, mDNS UDP 5353,
    SSDP UDP 1900, LLMNR UDP 5355, WS-Discovery UDP 3702, ICMP broadcast)
    to force firewalled Windows laptops, smartphones in 802.11 PSM,
    and smart devices to wake up and reply, populating the local ARP cache.
    """
    if _is_test_env() or not network:
        return

    bcast_ip = "255.255.255.255"
    if "/" in network:
        try:
            bcast_ip = str(ipaddress.ip_network(network, strict=False).broadcast_address)
        except Exception:
            pass

    # 1. Paced fping pre-sweep if fping is available
    try:
        cmd = ["fping", "-a", "-g", network, "-r", "0", "-t", "50"]
        if interface and interface != "all":
            cmd.extend(["-I", interface])
        subprocess.run(cmd, capture_output=True, check=False, timeout=2.5)
    except Exception:
        pass

    # 2. Broadcast ICMP ping (wakes up multi-homed or legacy endpoints)
    if bcast_ip != "255.255.255.255":
        try:
            b_cmd = ["ping", "-b", "-c", "1", "-W", "1"]
            if interface and interface != "all":
                b_cmd.extend(["-I", interface])
            b_cmd.append(bcast_ip)
            subprocess.run(b_cmd, capture_output=True, check=False, timeout=1.2)
        except Exception:
            pass

    # 3. NetBIOS Name Query Broadcast (UDP 137) - forces Windows workstations to reply
    try:
        nb_query = (
            b'\x80\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00'
            b'\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00'
            b'\x00\x21\x00\x01'
        )
        sock_nb = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock_nb.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock_nb.settimeout(0.2)
        try:
            sock_nb.sendto(nb_query, (bcast_ip, 137))
            sock_nb.sendto(nb_query, ("255.255.255.255", 137))
        finally:
            sock_nb.close()
    except Exception:
        pass

    # 4. mDNS Multicast Probe (UDP 5353 to 224.0.0.251) - wakes up Apple (iOS/macOS) & smart speakers
    try:
        mdns_query = b'\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\t_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01'
        sock_m = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock_m.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock_m.settimeout(0.2)
        try:
            sock_m.sendto(mdns_query, ("224.0.0.251", 5353))
        finally:
            sock_m.close()
    except Exception:
        pass

    # 5. SSDP / UPnP Discovery (UDP 1900 to 239.255.255.250) - wakes up Smart TVs, printers, IoT
    try:
        ssdp_query = (
            b'M-SEARCH * HTTP/1.1\r\n'
            b'HOST: 239.255.255.250:1900\r\n'
            b'MAN: "ssdp:discover"\r\n'
            b'MX: 1\r\n'
            b'ST: ssdp:all\r\n\r\n'
        )
        sock_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock_s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock_s.settimeout(0.2)
        try:
            sock_s.sendto(ssdp_query, ("239.255.255.250", 1900))
        finally:
            sock_s.close()
    except Exception:
        pass

    # 6. LLMNR Multicast (UDP 5355 to 224.0.0.252) - wakes up Windows 10/11 endpoints
    try:
        llmnr_query = (
            b'\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00'
            b'\x04wpad\x00\x00\x01\x00\x01'
        )
        sock_l = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock_l.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock_l.settimeout(0.2)
        try:
            sock_l.sendto(llmnr_query, ("224.0.0.252", 5355))
        finally:
            sock_l.close()
    except Exception:
        pass

    # 7. WS-Discovery Probe (UDP 3702 to 239.255.255.250) - wakes up network printers and IP cameras
    try:
        wsd_probe = (
            b'<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
            b'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
            b'<soap:Header>'
            b'<wsa:To>urn:schemas-xmlsoap-org:ws:2005/04/discovery</wsa:To>'
            b'<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>'
            b'</soap:Header>'
            b'<soap:Body><Probe xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery"/></soap:Body>'
            b'</soap:Envelope>'
        )
        sock_w = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock_w.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock_w.settimeout(0.2)
        try:
            sock_w.sendto(wsd_probe, ("239.255.255.250", 3702))
        finally:
            sock_w.close()
    except Exception:
        pass


def _fast_subnet_probe_sweep(network: str, interface: str | None = None, max_hosts: int = 254) -> None:
    """
    Rapidly sweep hosts across the CIDR subnet using concurrent ICMP and TCP SYN probes.
    Targeting common ports (80, 443, 445, 139, 22, 5357) forces the operating system kernel
    to issue Layer 2 ARP requests even for endpoints that drop ICMP ping (e.g. Windows Firewall),
    populating /proc/net/arp and the neighbor table.
    """
    if _is_test_env() or not network or "/" not in network:
        return

    try:
        net = ipaddress.ip_network(network, strict=False)
        hosts = list(net.hosts())[:max_hosts]
    except Exception:
        return

    def _probe_ip(ip_str: str) -> None:
        cmd = ["ping", "-c", "1", "-W", "1"]
        if interface and interface != "all":
            cmd.extend(["-I", interface])
        cmd.append(ip_str)
        ping_responded = False
        try:
            res = subprocess.run(cmd, capture_output=True, check=False, timeout=1.2)
            ping_responded = (res.returncode == 0)
        except Exception:
            pass

        # If ping did not reply, trigger quick TCP socket connect to prime kernel ARP table
        if not ping_responded:
            for port in (80, 443, 445, 139, 22):
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(0.12)
                    s.connect_ex((ip_str, port))
                    s.close()
                    break
                except Exception:
                    pass

    try:
        workers = min(40, len(hosts) or 1)
        with ThreadPoolExecutor(max_workers=workers) as executor:
            list(executor.map(_probe_ip, [str(h) for h in hosts]))
    except Exception as exc:
        print(f"[DISCOVERY] Note during probe sweep: {exc}")


_fast_subnet_ping_sweep = _fast_subnet_probe_sweep


def _verify_device_liveness(ip: str, iface: str | None = None) -> bool:
    """
    Multi-mode liveness verification for a single IP address:
    1. Kernel /proc/net/arp check
    2. arping (Layer 2) across specified and active candidate interfaces
    3. ICMP ping (Layer 3) across specified and active candidate interfaces
    4. Fast TCP socket connection (Layer 4 - ports 80, 443, 445, 139, 22, 5357)
    Returns True if any check confirms the device is reachable.
    """
    if not ip or not is_valid_ip_address(ip):
        return False

    # 1. Kernel neighbor table resolution check
    try:
        res = subprocess.run(
            ["ip", "-4", "neigh", "show", ip],
            capture_output=True,
            text=True,
            check=False,
            timeout=1,
        )
        for line in res.stdout.splitlines():
            line_upper = line.upper()
            if any(st in line_upper for st in ("REACHABLE", "PERMANENT", "STALE", "DELAY")):
                if "LLADDR" in line_upper:
                    return True
    except Exception:
        pass

    # Gather candidate interfaces: prioritize requested iface, then active physical ones, then default routing
    candidate_ifaces = []
    if iface and iface != "all":
        candidate_ifaces.append(iface)
    for alt in ("wlan0", "eth0"):
        if alt not in candidate_ifaces and os.path.exists(f"/sys/class/net/{alt}"):
            candidate_ifaces.append(alt)
    if None not in candidate_ifaces:
        candidate_ifaces.append(None)

    # 2. arping Layer 2 probe
    for cand in candidate_ifaces:
        try:
            if cand:
                carrier_file = f"/sys/class/net/{cand}/carrier"
                if os.path.exists(carrier_file):
                    try:
                        with open(carrier_file, "r") as cf:
                            if cf.read().strip() == "0":
                                continue
                    except Exception:
                        pass
            probe_cmd = ["arping", "-c", "1", "-w", "1"]
            if cand:
                probe_cmd.extend(["-i", cand])
            probe_cmd.append(ip)
            res = subprocess.run(probe_cmd, capture_output=True, check=False, timeout=1.2)
            if res.returncode == 0:
                return True
        except Exception:
            pass

    # 3. ICMP ping
    for cand in candidate_ifaces:
        try:
            p_cmd = ["ping", "-c", "1", "-W", "1"]
            if cand:
                p_cmd.extend(["-I", cand])
            p_cmd.append(ip)
            res = subprocess.run(p_cmd, capture_output=True, check=False, timeout=1.0)
            if res.returncode == 0:
                return True
        except Exception:
            pass

    # 4. Fast TCP connect probe
    for port in (80, 443, 445, 139, 22, 5357):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.15)
            code = s.connect_ex((ip, port))
            s.close()
            # 0 = open, 111 (ECONNREFUSED) = host active and sent TCP RST
            if code in (0, 111):
                return True
        except Exception:
            pass

    return False


def get_proc_net_arp_devices() -> list[dict]:
    """
    Directly read Linux kernel ARP table from /proc/net/arp.
    Captures active IP and MAC bindings observed by the network stack.
    """
    devices = []
    if not os.path.exists("/proc/net/arp"):
        return devices
    try:
        with open("/proc/net/arp", "r") as f:
            lines = f.readlines()
        for line in lines[1:]:
            parts = line.split()
            if len(parts) >= 6:
                ip_addr = parts[0]
                flags = parts[2]
                mac_addr = parts[3].upper()
                dev_iface = parts[5]
                # Flags 0x2 is ATF_COM (completed), 0x4 is ATF_PERM (permanent)
                if flags in ("0x2", "0x6", "0x4") and len(mac_addr) == 17 and mac_addr != "00:00:00:00:00:00":
                    if is_valid_ip_address(ip_addr):
                        vendor = resolve_mac_vendor(mac_addr)
                        devices.append({
                            "ip_address": ip_addr,
                            "mac_address": mac_addr,
                            "interface": dev_iface,
                            "medium": "wireless" if is_wireless_interface(dev_iface) else "wired",
                            "hostname": None,
                            "vendor": vendor,
                            "device_type": classify_device(
                                hostname=None,
                                vendor=vendor,
                                mac_address=mac_addr,
                            ),
                        })
    except Exception as exc:
        print(f"[DISCOVERY] Error reading /proc/net/arp: {exc}")
    return devices


def _run_arp_scan_on_interface(network: str | None, target_iface: str | None) -> list[dict]:
    cmd = ["arp-scan"]
    if target_iface:
        cmd.extend(["--interface", target_iface])

    if network:
        cmd.append(network)
    else:
        cmd.append("--localnet")

    is_wireless = is_wireless_interface(target_iface) if target_iface else False

    # Awaken sleeping or firewalled devices
    if network:
        awaken_silent_devices(network, target_iface)

    # Smartphones (Android/iOS) on Wi-Fi use power-saving sleep (802.11 PSM / DTIM)
    # Using 3 retries and generous timeout ensures sleeping phones respond without lagging the HTTP scan
    if is_wireless:
        cmd.extend(["--retry=3", "--timeout=1000", "--backoff=1.5"])
    else:
        cmd.extend(["--retry=3", "--timeout=600", "--backoff=1.2"])

    discovered = []
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=12)
        for line in res.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                ip_cand = parts[0].strip()
                mac_cand = parts[1].strip()
                vendor_cand = " ".join(parts[2:]).strip() if len(parts) >= 3 else None

                if is_valid_ip_address(ip_cand) and len(mac_cand) == 17 and ":" in mac_cand:
                    clean_vendor = vendor_cand if vendor_cand and "unknown" not in vendor_cand.lower() else None
                    if not clean_vendor:
                        clean_vendor = resolve_mac_vendor(mac_cand)
                    dev_type = classify_device(
                        hostname=None,
                        vendor=clean_vendor,
                        mac_address=mac_cand.upper(),
                    )
                    # Detect smartphone / mobile device with randomized/private Wi-Fi MAC
                    try:
                        first_byte = int(mac_cand.split(":")[0], 16)
                        if (first_byte & 0x02) and (is_wireless or not clean_vendor):
                            if not clean_vendor or "locally administered" in vendor_cand.lower():
                                clean_vendor = "Mobile Phone (Private Wi-Fi MAC)"
                            if dev_type == "unknown" or dev_type == "computer":
                                dev_type = "phone"
                    except Exception:
                        pass

                    dev_hostname = f"Phone-{ip_cand.replace('.', '-')}" if dev_type == "phone" else None

                    discovered.append({
                        "ip_address": ip_cand,
                        "mac_address": mac_cand.upper(),
                        "interface": target_iface,
                        "medium": "wireless" if is_wireless else "wired",
                        "hostname": dev_hostname,
                        "vendor": clean_vendor,
                        "device_type": dev_type,
                    })
    except Exception as exc:
        print(f"[DISCOVERY] arp-scan discovery note on {target_iface}: {exc}")

    return discovered


def get_arp_scan_devices(network: str | None = None, interface: str | None = None) -> list[dict]:
    """
    Rapidly discover LAN and WLAN (Wi-Fi) devices using arp-scan.
    arp-scan directly issues Layer 2 ARP requests on the local wire or wireless interface,
    discovering all connected machines in 1-2 seconds even when firewalls block ICMP ping.
    When interface is None or 'all', scans across all active physical interfaces (e.g. eth0 + wlan0).
    When scanning eth0 on a network shared with wlan0, cooperatively co-scans on wlan0
    to ensure wireless stations behind AP client isolation or 802.11 power saving are not missed.
    """
    target_ifaces: list[str] = []
    if interface and interface != "all":
        # Strictly scan ONLY the requested interface (e.g. wlan0 or eth0)
        target_ifaces.append(interface)
    else:
        try:
            subnets_info = detect_local_subnets()
            for item in subnets_info.get("interfaces", []):
                if not item.get("is_virtual"):
                    iface_name = item.get("interface")
                    if iface_name and iface_name not in target_ifaces:
                        if not network or item.get("network") == network:
                            target_ifaces.append(iface_name)
        except Exception:
            pass

    if not target_ifaces:
        default_iface = get_default_interface()
        if default_iface:
            target_ifaces.append(default_iface)

    by_mac: dict[str, dict] = {}
    for iface in target_ifaces:
        for dev in _run_arp_scan_on_interface(network, iface):
            mac = dev["mac_address"]
            if mac not in by_mac:
                by_mac[mac] = dev
            else:
                if not by_mac[mac].get("vendor") and dev.get("vendor"):
                    by_mac[mac]["vendor"] = dev["vendor"]

    return list(by_mac.values())


def detect_local_subnets(client_ip: str | None = None) -> dict:
    """
    Detect local private RFC 1918 IPv4 subnets across wired (LAN) and wireless (WLAN/Wi-Fi) interfaces.
    Identifies the active default gateway interface and returns detected interfaces with medium metadata.
    Accepts an optional client_ip from the browsing client/device:
      - If client_ip is a genuine private LAN IP (10/8, 172.16/12, 192.168/16), prioritizes that LAN subnet.
      - If client_ip is a public ISP / CGNAT IP (e.g. 102.0.19.252 from a remote browser), records it as
        client_public_ip / is_remote_client=True and NEVER treats it as a scannable LAN subnet.
    """
    detected = []
    default_iface = None
    default_gw = None
    default_src = None

    # Parse and validate optional client IP (strictly RFC 1918 private LAN only!)
    clean_client_ip = None
    client_net_str = None
    client_public_ip = None
    is_remote_client = False
    if client_ip and isinstance(client_ip, str):
        candidate_ip = client_ip.strip()
        try:
            parsed_c = ipaddress.ip_address(candidate_ip)
            if is_private_lan_ip(candidate_ip):
                clean_client_ip = candidate_ip
                client_net_str = str(ipaddress.ip_network(f"{candidate_ip}/24", strict=False))
            elif not parsed_c.is_loopback and not parsed_c.is_unspecified and not parsed_c.is_link_local:
                # Public / ISP / CGNAT address from a remote browser — never scan as LAN
                client_public_ip = candidate_ip
                is_remote_client = True
        except Exception:
            clean_client_ip = None
            client_net_str = None

    # 1. Determine active default gateway interface and default source IP from system routing table
    # Skip local OS interface subprocesses in cloud containers where no physical LAN exists
    skip_local_net_probes = _is_cloud_host() and not _is_test_env()
    if not skip_local_net_probes:
        try:
            route_res = subprocess.run(
                ["ip", "-4", "route", "show"],
                capture_output=True,
                text=True,
                check=False,
                timeout=2,
            )
            for line in route_res.stdout.splitlines():
                parts = line.split()
                if "default" in parts and "via" in parts and "dev" in parts:
                    gw = parts[parts.index("via") + 1]
                    dev = parts[parts.index("dev") + 1]
                    src = parts[parts.index("src") + 1] if "src" in parts else None
                    if not default_iface and not is_virtual_or_vpn_interface(dev):
                        default_iface = dev
                        default_gw = gw if is_private_lan_ip(gw) else None
                        default_src = src if is_private_lan_ip(src) else None
                    break
        except Exception:
            pass

        # 2. Enumerate all global IPv4 addresses (strictly private RFC 1918 LAN/WLAN subnets only)
        try:
            cmd = ["ip", "-4", "-o", "addr", "show", "scope", "global"]
            res = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=2)
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    iface = parts[1]
                    cidr = parts[3]
                    ip_only = cidr.split("/")[0]
                    # Strictly exclude ISP / public / CGNAT / link-local addresses from LAN discovery
                    if not is_private_lan_ip(ip_only):
                        continue
                    is_virtual = is_virtual_or_vpn_interface(iface)
                    wireless = is_wireless_interface(iface)
                    medium = "virtual" if is_virtual else ("wireless" if wireless else "wired")
                    ssid = get_wireless_ssid(iface) if wireless else None
                    if wireless:
                        label = f"Wi-Fi WLAN ({iface}{f' • {ssid}' if ssid else ''})"
                    elif is_virtual:
                        label = f"Virtual ({iface})"
                    else:
                        label = f"Wired LAN ({iface})"
                    try:
                        net = ipaddress.ip_interface(cidr).network
                        if not is_private_lan_network(str(net)):
                            continue

                        is_primary = False
                        if default_src and ip_only == default_src:
                            is_primary = True
                        elif default_iface and iface == default_iface and not default_src:
                            is_primary = True

                        detected.append({
                            "interface": iface,
                            "ip": ip_only,
                            "cidr": cidr,
                            "network": str(net),
                            "is_virtual": is_virtual,
                            "is_wireless": wireless,
                            "medium": medium,
                            "ssid": ssid,
                            "label": label,
                            "gateway": default_gw if (iface == default_iface) else None,
                            "is_default": is_primary,
                        })
                    except Exception:
                        continue
        except Exception as exc:
            print(f"[DISCOVERY] Error detecting local subnets: {exc}")

    # If client network was detected from a PRIVATE client_ip, check if it matches an existing interface
    client_matched = False
    if client_net_str and is_private_lan_network(client_net_str):
        for d in detected:
            if d.get("network") == client_net_str and not d.get("is_virtual"):
                d["is_default"] = True
                client_matched = True
                break
        # If client machine is on a private network not directly bound to the server interfaces
        # (e.g. host is bridged/containerized/NAT or client connects via routed private LAN 192.168.88.x)
        if not client_matched:
            detected.insert(0, {
                "interface": default_iface or "eth0",
                "ip": clean_client_ip,
                "cidr": f"{clean_client_ip}/24",
                "network": client_net_str,
                "is_virtual": False,
                "is_wireless": False,
                "medium": "wired",
                "ssid": None,
                "label": f"Wired ({default_iface or 'eth0'}) • Client ({clean_client_ip})",
                "gateway": default_gw,
                "is_default": True,
                "is_client_network": True,
            })
            client_matched = True

    # Fallback only when absolutely no private interfaces were found (e.g., cloud container or bare test env)
    if not detected:
        fb_net = client_net_str or "192.168.0.0/24"
        fb_ip = clean_client_ip or "192.168.0.1"
        detected = [
            {
                "interface": "eth0",
                "ip": fb_ip,
                "cidr": f"{fb_ip}/24",
                "network": fb_net,
                "is_virtual": False,
                "is_wireless": False,
                "medium": "wired",
                "ssid": None,
                "label": "Wired LAN (eth0)",
                "is_default": True,
            }
        ]

    # Select the default subnet:
    default_sub = None
    active_ssid = None

    # Priority 1: Connected private client network (if detected from private client_ip)
    if client_net_str and client_matched:
        default_sub = client_net_str
        for d in detected:
            if d.get("network") == client_net_str:
                active_ssid = d.get("ssid")
                break

    # Priority 2: From active default gateway interface
    if not default_sub and default_iface:
        for d in detected:
            if d["interface"] == default_iface and not d["is_virtual"]:
                if default_src and d["ip"] == default_src:
                    default_sub = d["network"]
                    active_ssid = d.get("ssid")
                    break
                elif not default_src:
                    default_sub = d["network"]
                    active_ssid = d.get("ssid")
                    break
        if not default_sub:
            for d in detected:
                if d["interface"] == default_iface and not d["is_virtual"]:
                    default_sub = d["network"]
                    active_ssid = d.get("ssid")
                    break

    # Priority 3: First non-virtual physical interface
    if not default_sub:
        physical = [d for d in detected if not d["is_virtual"]]
        if physical:
            default_sub = physical[0]["network"]
            active_ssid = physical[0].get("ssid")
            if not default_iface:
                default_iface = physical[0]["interface"]
        else:
            default_sub = detected[0]["network"] if detected else (client_net_str or "192.168.0.0/24")

    # Sort so default/primary physical interface appears first
    detected.sort(key=lambda x: (not x.get("is_default", False), x.get("is_virtual", False)))

    return {
        "default_network": default_sub,
        "default_interface": default_iface,
        "default_gateway": default_gw,
        "active_ssid": active_ssid,
        "client_ip": clean_client_ip,
        "client_network": client_net_str,
        "client_public_ip": client_public_ip,
        "is_remote_client": is_remote_client,
        "interfaces": detected,
    }


def get_neighbor_devices():
    """
    Read devices known by the Linux ARP/neighbour table.

    This acts as a fallback when subnet-wide Nmap discovery
    misses a device temporarily.
    """
    devices = []
    try:
        result = subprocess.run(
            [
                "ip",
                "neigh",
                "show",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if result.returncode != 0:
            return devices

        for line in result.stdout.splitlines():
            parts = line.split()

            if not parts:
                continue

            ip_address = parts[0]

            if "lladdr" not in parts:
                continue

            lladdr_index = parts.index("lladdr")

            if lladdr_index + 1 >= len(parts):
                continue

            mac_address = parts[lladdr_index + 1].upper()

            if len(mac_address) != 17:
                continue

            # Check neighbor state (last token in 'ip neigh show')
            state = parts[-1].upper() if len(parts) > lladdr_index + 1 else "UNKNOWN"
            dev_iface = parts[parts.index("dev") + 1] if "dev" in parts and parts.index("dev") + 1 < len(parts) else None

            # Exclude failed or incomplete resolution
            if state in ("FAILED", "INCOMPLETE"):
                continue

            n_vendor = resolve_mac_vendor(mac_address)
            n_type = classify_device(
                hostname=None,
                vendor=n_vendor,
                mac_address=mac_address,
            )
            devices.append(
                {
                    "ip_address": ip_address,
                    "mac_address": mac_address,
                    "state": state,
                    "interface": dev_iface,
                    "hostname": None,
                    "vendor": n_vendor,
                    "device_type": n_type,
                }
            )
    except Exception as exc:
        print(f"[DISCOVERY] Error reading neighbor table: {exc}")

    return devices


def discover_devices(network: str, interface: str | None = None):
    """
    Discover LAN and WLAN (Wi-Fi) devices using Nmap ARP discovery,
    arp-scan across wired/wireless interfaces, and the Linux neighbour table.

    Nmap provides vendor/hostname information where available.
    The Linux neighbour table acts as a fallback for devices
    that Nmap misses during a subnet-wide scan.
    """
    if not isinstance(network, str) or "/" not in network:
        raise ValueError(
            "A network range in CIDR notation is required."
        )

    clean_net = network.strip()
    try:
        parsed_network = ipaddress.ip_network(
            clean_net,
            strict=False,
        )
    except ValueError as exc:
        raise ValueError(
            "A valid IPv4 or IPv6 network range is required."
        ) from exc

    if parsed_network.version != 4:
        raise ValueError(
            "Only IPv4 network ranges are supported for discovery."
        )

    if not is_private_lan_network(str(parsed_network)):
        raise ValueError(
            f"Refusing to scan public/ISP network '{parsed_network}'. "
            "Only private LAN IPv4 ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) are allowed."
        )

    network = str(parsed_network)
    specific_iface = (
        interface.strip()
        if interface and interface.strip() and interface.strip().lower() != "all"
        else None
    )

    if not _is_test_env():
        if specific_iface and not os.path.exists(f"/sys/class/net/{specific_iface}"):
            return []
        if not specific_iface and os.path.exists("/sys/class/net"):
            host_has_network = False
            for if_name in os.listdir("/sys/class/net"):
                if_ip = get_local_ip(if_name)
                if if_ip:
                    try:
                        if ipaddress.ip_address(if_ip) in parsed_network:
                            host_has_network = True
                            break
                    except Exception:
                        pass
            if not host_has_network:
                return []

    if specific_iface:
        local_ip = get_local_ip(specific_iface)
        local_mac = get_local_mac(specific_iface)
    else:
        local_ip = get_local_ip()
        local_mac = get_local_mac()

    discovered_by_mac = {}

    # ---------------------------------------------------------
    # 1. Multi-Vector Awakening & Probing Pre-Sweep
    # Forces sleep-mode Wi-Fi stations, firewalled Windows endpoints,
    # and smart devices to wake up and populate the kernel ARP table.
    # ---------------------------------------------------------
    awaken_silent_devices(network, specific_iface)
    _fast_subnet_probe_sweep(network, specific_iface)

    # ---------------------------------------------------------
    # 2. Process Nmap results (if nmap is available)
    # Probes across Layer 2 (ARP), Layer 3 (ICMP Echo & Timestamp),
    # and Layer 4 (TCP SYN & UDP) simultaneously.
    # ---------------------------------------------------------
    nmap_bin = shutil.which("nmap")
    if nmap_bin:
        command = [
            nmap_bin,
            "-sn",
            "-PR",
            "-PE",
            "-PP",
            "-PS80,443,445,22,8080,5357",
            "-PU53,137,1900",
            "-n",
            "--max-retries",
            "2",
            "--min-rate",
            "350",
            "--host-timeout",
            "4s",
        ]
        if specific_iface and os.path.exists(f"/sys/class/net/{specific_iface}"):
            command.extend(["--privileged", "-e", specific_iface])
        command.extend([
            network,
            "-oX",
            "-",
        ])

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )

            if result.returncode == 0 and result.stdout:
                root = ET.fromstring(result.stdout)
                for host in root.findall("host"):
                    status = host.find("status")

                    if status is None or status.get("state") != "up":
                        continue

                    ip_address = None
                    mac_address = None
                    vendor = None
                    hostname = None

                    for address in host.findall("address"):
                        addr_type = address.get("addrtype")

                        if addr_type == "ipv4":
                            ip_address = address.get("addr")

                        elif addr_type == "mac":
                            mac_address = address.get("addr")
                            vendor = address.get("vendor")

                    hostnames = host.find("hostnames")

                    if hostnames is not None:
                        hostname_entry = hostnames.find("hostname")

                        if hostname_entry is not None:
                            hostname = hostname_entry.get("name")

                    if ip_address == local_ip and not mac_address:
                        mac_address = local_mac
                        vendor = "Local Machine"

                    if not mac_address:
                        continue

                    mac_address = mac_address.upper()
                    clean_vendor = vendor if vendor and "unknown" not in vendor.lower() else None
                    if not clean_vendor:
                        clean_vendor = resolve_mac_vendor(mac_address)

                    discovered_by_mac[mac_address] = {
                        "ip_address": ip_address,
                        "mac_address": mac_address,
                        "interface": specific_iface,
                        "medium": (
                            "wireless"
                            if specific_iface and is_wireless_interface(specific_iface)
                            else ("wired" if specific_iface else None)
                        ),
                        "hostname": hostname,
                        "vendor": clean_vendor,
                        "device_type": classify_device(
                            hostname=hostname,
                            vendor=clean_vendor,
                            mac_address=mac_address,
                        ),
                    }
        except subprocess.TimeoutExpired:
            raise
        except Exception as exc:
            print(f"[DISCOVERY] Note executing Nmap: {exc}")

    # ---------------------------------------------------------
    # 3. Process Layer 2 ARP discovery (arp-scan)
    # ---------------------------------------------------------

    try:
        arp_devices = get_arp_scan_devices(network=network, interface=specific_iface)
        for arp_dev in arp_devices:
            mac = arp_dev["mac_address"]
            if mac in discovered_by_mac:
                existing = discovered_by_mac[mac]
                if not existing.get("ip_address") and arp_dev.get("ip_address"):
                    existing["ip_address"] = arp_dev["ip_address"]
                if not existing.get("vendor") and arp_dev.get("vendor"):
                    existing["vendor"] = arp_dev["vendor"]
                if not existing.get("interface") and arp_dev.get("interface"):
                    existing["interface"] = arp_dev["interface"]
                    existing["medium"] = arp_dev.get("medium")
            else:
                discovered_by_mac[mac] = arp_dev
    except Exception as exc:
        print(f"[DISCOVERY] Multi-vector ARP scan note: {exc}")

    # ---------------------------------------------------------
    # 4. Process Direct Linux Kernel ARP Table (/proc/net/arp)
    # ---------------------------------------------------------

    for k_dev in get_proc_net_arp_devices():
        if specific_iface and k_dev.get("interface") != specific_iface:
            continue
        try:
            if ipaddress.ip_address(k_dev["ip_address"]) not in parsed_network:
                continue
        except Exception:
            continue

        k_mac = k_dev["mac_address"]
        if k_mac in discovered_by_mac:
            existing = discovered_by_mac[k_mac]
            if not existing.get("ip_address") and k_dev.get("ip_address"):
                existing["ip_address"] = k_dev["ip_address"]
            if not existing.get("vendor") and k_dev.get("vendor"):
                existing["vendor"] = k_dev["vendor"]
        else:
            # Only add un-discovered kernel ARP entries if confirmed live
            if _verify_device_liveness(k_dev["ip_address"], k_dev.get("interface")):
                discovered_by_mac[k_mac] = k_dev

    # ---------------------------------------------------------
    # 5. Process Linux neighbour-table fallback (ip neigh)
    # ---------------------------------------------------------

    neighbor_devices = get_neighbor_devices()

    for neighbor in neighbor_devices:
        if specific_iface and neighbor.get("interface") != specific_iface:
            continue
        try:
            if ipaddress.ip_address(neighbor["ip_address"]) not in parsed_network:
                continue
        except Exception:
            continue

        mac_address = neighbor["mac_address"]

        if mac_address in discovered_by_mac:
            existing = discovered_by_mac[mac_address]

            if not existing.get("ip_address"):
                existing["ip_address"] = neighbor["ip_address"]
            if not existing.get("interface") and neighbor.get("interface"):
                existing["interface"] = neighbor["interface"]
                existing["medium"] = "wireless" if is_wireless_interface(neighbor["interface"]) else "wired"

            continue

        # If not discovered by nmap or arp-scan, verify reachability
        state = neighbor.get("state")
        ip_addr = neighbor.get("ip_address")
        iface = specific_iface or neighbor.get("interface")

        if state not in ("REACHABLE", "PERMANENT"):
            is_active = False
            if ip_addr:
                try:
                    from .l2_quarantine import _currently_blocked_ips
                    if ip_addr in _currently_blocked_ips and state in ("STALE", "DELAY", "PROBE"):
                        is_active = True
                except Exception:
                    pass
            if not is_active and ip_addr:
                is_active = _verify_device_liveness(ip_addr, iface)

            if not is_active:
                # Disconnected machine: do not add to discovered devices
                continue

        if (
            neighbor["ip_address"] == local_ip
            and mac_address == local_mac
        ):
            neighbor["vendor"] = "Local Machine"
            neighbor["device_type"] = "computer"

        else:
            n_vendor = neighbor.get("vendor") or resolve_mac_vendor(mac_address)
            neighbor["vendor"] = n_vendor
            neighbor["device_type"] = classify_device(
                hostname=neighbor.get("hostname"),
                vendor=n_vendor,
                mac_address=mac_address,
            )

        neighbor["interface"] = iface
        neighbor["medium"] = "wireless" if is_wireless_interface(iface) else "wired"
        discovered_by_mac[mac_address] = neighbor

    # ---------------------------------------------------------
    # 6. Ingest Connected Devices from Active Router / AP Client Table
    # Pulls devices registered in the router/AP (including sleeping mobile devices)
    # ---------------------------------------------------------
    try:
        from .router.manager import get_active_router_driver
        router_engine = get_active_router_driver()
        router_devs = router_engine.get_connected_devices()
        for r_dev in router_devs:
            r_ip = r_dev.get("ip_address")
            r_mac = r_dev.get("mac_address")
            if not r_mac or not r_ip:
                continue
            try:
                if ipaddress.ip_address(r_ip) not in parsed_network:
                    continue
            except Exception:
                continue
            r_mac = r_mac.upper()
            if r_mac in discovered_by_mac:
                if not discovered_by_mac[r_mac].get("ip_address"):
                    discovered_by_mac[r_mac]["ip_address"] = r_ip
            else:
                r_vendor = resolve_mac_vendor(r_mac)
                r_iface = r_dev.get("interface") or specific_iface
                discovered_by_mac[r_mac] = {
                    "ip_address": r_ip,
                    "mac_address": r_mac,
                    "interface": r_iface,
                    "medium": "wireless" if (r_iface and is_wireless_interface(r_iface)) else "wired",
                    "hostname": r_dev.get("hostname"),
                    "vendor": r_vendor,
                    "device_type": classify_device(
                        hostname=r_dev.get("hostname"),
                        vendor=r_vendor,
                        mac_address=r_mac,
                    ),
                }
    except Exception as r_err:
        pass

    # Ensure the local host interface IP/MAC is present when scanning
    if specific_iface:
        host_ifaces = [specific_iface]
    elif os.path.isdir("/sys/class/net"):
        host_ifaces = [i for i in os.listdir("/sys/class/net") if not is_virtual_or_vpn_interface(i)]
    else:
        host_ifaces = ["eth0", "wlan0"]
    for h_iface in host_ifaces:
        if h_iface and os.path.exists(f"/sys/class/net/{h_iface}"):
            h_ip = get_local_ip(h_iface)
            h_mac = get_local_mac(h_iface)
            if h_ip and h_mac:
                try:
                    if ipaddress.ip_address(h_ip) in parsed_network:
                        norm_h_mac = h_mac.upper()
                        if norm_h_mac not in discovered_by_mac:
                            discovered_by_mac[norm_h_mac] = {
                                "ip_address": h_ip,
                                "mac_address": norm_h_mac,
                                "interface": h_iface,
                                "medium": "wireless" if is_wireless_interface(h_iface) else "wired",
                                "hostname": socket.gethostname(),
                                "vendor": "Local Machine",
                                "device_type": "computer",
                            }
                except Exception:
                    pass

    return list(discovered_by_mac.values())


# In-memory debounce tracking to prevent flapping on transient missed sweeps
_discovery_consecutive_misses: dict[str, int] = {}


def save_discovered_devices(
    devices: list[dict],
    db: Session,
    scanned_interface: str | None = None,
    owner_id: int | None = None,
    network_name: str | None = None,
    mark_missing_offline: bool = True,
    scanned_network: str | None = None,
    exempt_ips: set[str] | None = None,
    exempt_macs: set[str] | None = None,
):
    """
    Save discovered devices and update their state.

    Existing database information is used to enrich devices
    discovered through the Linux neighbour-table fallback.

    Classification mismatches are flagged for manual review.

    Duplicate mismatch events are prevented when the same
    mismatch has already been recorded.
    """

    saved_devices = []

    discovered_macs = {
        device.get("mac_address", "").replace(":", "").replace("-", "").upper()
        for device in devices
        if device.get("mac_address")
    }

    clean_network_name = (network_name or "").strip() or None
    existing_query = select(Device)
    if owner_id is not None:
        existing_query = existing_query.where(Device.owner_id == owner_id)
    if clean_network_name:
        existing_query = existing_query.where(
            func.lower(Device.network_name) == clean_network_name.lower()
        )
    existing_devices = db.scalars(existing_query).all()

    # ---------------------------------------------------------
    # Mark missing devices offline (scoped to scanned_interface if specified)
    # ---------------------------------------------------------

    is_mock_env = str(type(db)).startswith("<class 'unittest.mock") or bool(os.environ.get("PYTEST_CURRENT_TEST"))
    is_cloud_host = (
        not is_mock_env
        and not has_local_physical_interface()
    )

    # Do not mark devices offline if:
    # 1. Running on a cloud VPS that has no physical access to the LAN/WLAN broadcast domain.
    # 2. The scan returned zero devices (inconclusive / failed scan, or interface unattached).
    # 3. The scanned interface does not physically exist on this machine.
    can_verify_offline = (
        mark_missing_offline
        and (
            is_mock_env or (
                not is_cloud_host
                and (not scanned_interface or scanned_interface == "all" or os.path.exists(f"/sys/class/net/{scanned_interface}"))
            )
        )
    )

    if can_verify_offline:
        for existing_device in existing_devices:
            # If performing a single-interface scan (e.g. wlan0 or eth0), do not mark devices on other interfaces offline
            # UNLESS:
            # 1. The device's assigned interface is currently down / NO-CARRIER (e.g. eth0 unplugged), OR
            # 2. The device's IP belongs to the subnet being scanned.
            if scanned_interface and scanned_interface != "all":
                dev_iface = (existing_device.network_interface or "").lower()
                if dev_iface and dev_iface != scanned_interface.lower():
                    dev_iface_carrier = False
                    carrier_path = f"/sys/class/net/{dev_iface}/carrier"
                    if os.path.exists(carrier_path):
                        try:
                            with open(carrier_path, "r") as cf:
                                dev_iface_carrier = (cf.read().strip() == "1")
                        except Exception:
                            pass
                    ip_in_scanned = False
                    if scanned_network and existing_device.ip_address:
                        try:
                            ip_in_scanned = ipaddress.ip_address(existing_device.ip_address) in ipaddress.ip_network(scanned_network, strict=False)
                        except Exception:
                            pass
                    if dev_iface_carrier and not ip_in_scanned:
                        continue

            dev_mac = (
                existing_device.mac_address.replace(":", "").replace("-", "").upper()
                if existing_device.mac_address
                else ""
            )

            # Reconcile local machine interfaces based on physical active connection
            local_host_macs = {
                (get_local_mac("eth0") or "").replace(":", "").replace("-", "").upper(): "eth0",
                (get_local_mac("wlan0") or "").replace(":", "").replace("-", "").upper(): "wlan0",
            }
            if dev_mac in local_host_macs:
                active_local, _ = get_local_active_connection()
                dev_iface = local_host_macs[dev_mac]
                expected_status = "online" if active_local == dev_iface else "offline"
                if existing_device.status != expected_status:
                    existing_device.status = expected_status
                continue

            if (
                existing_device.status == "online"
                and dev_mac not in discovered_macs
            ):
                # Debounce in live environments: require consecutive missed sweeps before marking offline.
                # BUT if device has not been seen for > 10 minutes, do NOT debounce: mark offline immediately!
                is_stale_seen = False
                if existing_device.last_seen:
                    try:
                        ls = existing_device.last_seen
                        if ls.tzinfo is None:
                            ls = ls.replace(tzinfo=timezone.utc)
                        if (datetime.now(timezone.utc) - ls).total_seconds() > 600:
                            is_stale_seen = True
                    except Exception:
                        pass
                else:
                    is_stale_seen = True

                if not is_mock_env and not is_stale_seen:
                    miss_count = _discovery_consecutive_misses.get(dev_mac, 0) + 1
                    _discovery_consecutive_misses[dev_mac] = miss_count
                    if miss_count < 2:
                        continue

                # Verify if device is actually unreachable before marking offline
                is_still_reachable = False
                if existing_device.ip_address:
                    try:
                        res = subprocess.run(
                            ["ip", "neigh", "show", existing_device.ip_address],
                            capture_output=True,
                            text=True,
                            timeout=2,
                        )
                        for line in res.stdout.splitlines():
                            if any(st in line for st in ("REACHABLE", "PERMANENT")):
                                is_still_reachable = True
                                break
                    except Exception:
                        pass
                    if not is_still_reachable:
                        is_still_reachable = _verify_device_liveness(
                            existing_device.ip_address,
                            existing_device.network_interface,
                        )

                if is_still_reachable:
                    _discovery_consecutive_misses[dev_mac] = 0
                elif existing_device.status == "online":
                    existing_device.status = "offline"
                    last_ev = db.scalar(
                        select(Event)
                        .where(
                            Event.device_id == existing_device.id,
                            Event.event_type.in_(["device_online", "device_offline"]),
                        )
                        .order_by(Event.id.desc())
                        .limit(1)
                    )
                    if not last_ev or last_ev.event_type != "device_offline":
                        create_event(
                            db,
                            "device_offline",
                            (
                                f"Device {existing_device.hostname or existing_device.ip_address or dev_mac} "
                                f"({existing_device.mac_address}) went offline / disconnected from the LAN."
                            ),
                            existing_device.id,
                        )

    # ---------------------------------------------------------
    # Process discovered devices
    # ---------------------------------------------------------

    for discovered in devices:
        mac_address = discovered.get("mac_address")

        if not mac_address:
            continue

        mac_address = mac_address.upper()
        ip_address = discovered.get("ip_address")

        if ip_address and not is_valid_ip_address(ip_address):
            print(
                f"[DISCOVERY] Ignoring invalid IP address: "
                f"{ip_address} "
                f"({mac_address})"
            )
            continue
        # Check by MAC address first. Since mac_address is unique across the database,
        # match this physical device regardless of previous null owner/network assignment.
        existing_device = db.scalar(
            select(Device).where(func.upper(Device.mac_address) == mac_address)
        )

        if existing_device:
            if existing_device.mac_address != mac_address:
                existing_device.mac_address = mac_address
            if owner_id is not None:
                existing_device.owner_id = owner_id
            if clean_network_name:
                existing_device.network_name = clean_network_name
            elif not existing_device.network_name:
                existing_device.network_name = "Home Network"

        incoming_hostname = discovered.get("hostname")
        vendor = discovered.get("vendor")
        effective_ip = ip_address or (existing_device.ip_address if existing_device else None)

        # -----------------------------------------------------
        # Enrich information from existing database record
        # -----------------------------------------------------

        hostname = reconcile_hostname_for_ip(
            current_hostname=existing_device.hostname if existing_device else None,
            incoming_hostname=incoming_hostname,
            ip_address=effective_ip,
            device_type=discovered.get("device_type") or (existing_device.device_type if existing_device else None),
            mac_address=mac_address,
            fallback_id=existing_device.id if existing_device else None,
            default_when_empty=False,
        )

        if existing_device:
            if not vendor or vendor.lower() in ("unknown", "lan device"):
                vendor = resolve_mac_vendor(mac_address) or existing_device.vendor if existing_device else resolve_mac_vendor(mac_address)

        if not vendor or vendor.lower() in ("unknown", "lan device"):
            vendor = resolve_mac_vendor(mac_address) or vendor

        # -----------------------------------------------------
        # Classify device
        # -----------------------------------------------------

        detected_type = discovered.get("device_type")
        if not detected_type or detected_type == "unknown":
            detected_type = classify_device(
                hostname=hostname,
                vendor=vendor,
                mac_address=mac_address,
            )

        if detected_type == "phone":
            hostname = reconcile_hostname_for_ip(
                current_hostname=existing_device.hostname if existing_device else None,
                incoming_hostname=incoming_hostname,
                ip_address=effective_ip,
                device_type="phone",
                vendor=vendor,
                mac_address=mac_address,
                fallback_id=existing_device.id if existing_device else None,
                default_when_empty=True,
            )
            if not vendor or vendor == "LAN Device":
                vendor = discovered.get("vendor") or "Mobile Phone (Wi-Fi Private MAC)"

        unsuppress_mac_from_auto_registration(mac_address)

        # -----------------------------------------------------
        # Existing device
        # -----------------------------------------------------

        if existing_device:
            norm_m = mac_address.replace(":", "").replace("-", "").upper() if mac_address else ""
            if norm_m:
                _discovery_consecutive_misses[norm_m] = 0

            old_ip = existing_device.ip_address
            new_ip = discovered.get("ip_address")
            ip_changed = bool(new_ip and old_ip and old_ip != new_ip)

            if new_ip:
                clear_conflicting_device_ip(
                    db,
                    ip_address=new_ip,
                    keep_mac=mac_address,
                    network_name=clean_network_name,
                    owner_id=owner_id,
                )

            if ip_changed:
                if is_sophos_configured() and old_ip:
                    try:
                        sophos_allow_device(old_ip)
                    except Exception as exc:
                        print(
                            f"[DISCOVERY] Error releasing old IP {old_ip} on Sophos: {exc}"
                        )
                else:
                    active_fw = get_active_firewall_driver(db)
                    if active_fw.is_configured() and old_ip:
                        try:
                            active_fw.allow_device(old_ip)
                        except Exception as exc:
                            print(f"[DISCOVERY] Error releasing old IP {old_ip} on {active_fw.vendor_title}: {exc}")
                if old_ip:
                    try:
                        restore_device_l2(old_ip, existing_device.mac_address)
                    except Exception:
                        pass

                existing_device.ip_address = new_ip

                # Auto-sync synthetic fallback hostnames with the new IP without clobbering real names
                reconciled_name = reconcile_hostname_for_ip(
                    current_hostname=existing_device.hostname,
                    incoming_hostname=hostname,
                    ip_address=new_ip,
                    device_type=detected_type if detected_type != "unknown" else existing_device.device_type,
                    vendor=vendor or existing_device.vendor,
                    mac_address=existing_device.mac_address,
                    fallback_id=existing_device.id,
                    default_when_empty=False,
                )
                if reconciled_name is not None:
                    existing_device.hostname = reconciled_name

                dev_label = existing_device.hostname or existing_device.mac_address or "LAN Device"
                create_event(
                    db,
                    "ip_address_changed",
                    (
                        f"Device {dev_label} ({existing_device.mac_address}) changed its IP "
                        f"from {old_ip} to {new_ip} — therefore treated as a completely new device"
                    ),
                    existing_device.id,
                )

                if getattr(existing_device, "ip_assignment", "dhcp") == "static":
                    create_event(
                        db,
                        "ip_address_conflict",
                        (
                            f"Static IP mismatch for {existing_device.hostname or existing_device.mac_address} "
                            f"({existing_device.mac_address}): Configured static IP was {old_ip}, but observed with {new_ip}. "
                            f"Manual review required."
                        ),
                        existing_device.id,
                    )
                else:
                    is_infra_or_host = (
                        (existing_device.mac_address and existing_device.mac_address in get_all_protected_macs())
                        or getattr(existing_device, "device_type", None) in ("router", "firewall", "switch")
                        or any(k in (existing_device.hostname or "").lower() for k in ("router", "gateway", "kali", "sophos", "mikrotik"))
                    )
                    is_previously_approved = (
                        existing_device.approval_status == "approved"
                        and getattr(existing_device, "internet_access_authorized", False)
                        and existing_device.enforcement_status == "allowed"
                    )
                    if is_infra_or_host:
                        existing_device.approval_status = "approved"
                        existing_device.enforcement_status = "allowed"
                        existing_device.internet_access_authorized = True
                        if getattr(existing_device, "vlan_id", None) == 90 or not getattr(existing_device, "vlan_id", None):
                            existing_device.vlan_id = 10
                    elif is_previously_approved:
                        # Existing APPROVED device renewed or changed its DHCP lease:
                        # Retain approval and internet authorization so remote users / workstations are not locked out!
                        if old_ip:
                            try:
                                restore_device_l2(old_ip, existing_device.mac_address)
                            except Exception:
                                pass
                        try:
                            restore_device_l2(new_ip, existing_device.mac_address, burst=3)
                        except Exception:
                            pass
                        existing_device.approval_status = "approved"
                        existing_device.enforcement_status = "allowed"
                        existing_device.internet_access_authorized = True
                        if getattr(existing_device, "vlan_id", None) == 90 or not getattr(existing_device, "vlan_id", None):
                            target_vlan = get_vlan_for_device_type(existing_device.device_type)
                            existing_device.vlan_id = target_vlan if target_vlan != 90 else 20
                    else:
                        # Device is unapproved, rejected, or explicitly quarantined:
                        # Deny internet access and keep in VLAN 90 quarantine
                        existing_device.approval_status = "pending" if existing_device.approval_status != "rejected" else "rejected"
                        existing_device.internet_access_authorized = False
                        existing_device.vlan_id = 90
                        existing_device.enforcement_status = "quarantined"
                        existing_device.status = "offline"
                        if new_ip and existing_device.mac_address:
                            try:
                                quarantine_device_l2(
                                    new_ip,
                                    existing_device.mac_address,
                                    burst=3,
                                    interface=existing_device.network_interface or scanned_interface,
                                )
                            except Exception:
                                pass
                        create_event(
                            db,
                            "new_device",
                            (
                                f"Device {existing_device.hostname or 'LAN Device'} ({existing_device.mac_address}) "
                                f"changed its IP from {old_ip} to {new_ip} and is therefore treated as a completely new device "
                                f"[{existing_device.vendor or 'LAN Endpoint'} on {existing_device.network_interface or scanned_interface or 'eth0'}] — "
                                f"Treated as new machine: Placed in VLAN 90 Quarantine. Awaiting administrator review & approval."
                            ),
                            existing_device.id,
                        )
            elif new_ip and not old_ip:
                existing_device.ip_address = new_ip

            final_hostname = reconcile_hostname_for_ip(
                current_hostname=existing_device.hostname,
                incoming_hostname=hostname,
                ip_address=existing_device.ip_address,
                device_type=detected_type if detected_type != "unknown" else existing_device.device_type,
                vendor=vendor or existing_device.vendor,
                mac_address=existing_device.mac_address,
                fallback_id=existing_device.id,
                default_when_empty=bool(vendor or (detected_type and detected_type != "unknown")),
            )
            if final_hostname is not None:
                existing_device.hostname = final_hostname

            sync_endpoint_updates_for_device(db, existing_device)

            if vendor:
                existing_device.vendor = vendor

            disc_iface = (
                discovered.get("network_interface")
                or discovered.get("interface")
                or (scanned_interface if scanned_interface and scanned_interface != "all" else None)
            )
            if not disc_iface and not is_cloud_host:
                disc_iface = get_default_interface()
            if disc_iface:
                existing_device.network_interface = disc_iface

            existing_type = existing_device.device_type

            # -------------------------------------------------
            # Device previously had no classification
            # -------------------------------------------------

            if (
                detected_type != "unknown"
                and existing_type in (None, "unknown")
            ):
                existing_device.device_type = detected_type

                if existing_device.approval_status != "pending":
                    existing_device.vlan_id = (
                        get_vlan_for_device_type(
                            detected_type
                        )
                    )

                existing_device.classification_status = (
                    "reviewed"
                )

                create_event(
                    db,
                    "device_classification",
                    (
                        f"Device classified as "
                        f"{detected_type}: "
                        f"{existing_device.ip_address} "
                        f"({existing_device.mac_address})"
                    ),
                    existing_device.id,
                )

            # -------------------------------------------------
            # Classification mismatch
            # -------------------------------------------------

            elif (
                detected_type != "unknown"
                and existing_type not in (None, "unknown")
                and existing_type != detected_type
            ):
                existing_device.classification_status = (
                    "review_required"
                )

                mismatch_message = (
                    f"Classification mismatch for device "
                    f"{existing_device.ip_address} "
                    f"({existing_device.mac_address}): "
                    f"existing={existing_type}, "
                    f"detected={detected_type}. "
                    f"Manual review required."
                )

                # ---------------------------------------------
                # Prevent duplicate mismatch events
                # ---------------------------------------------

                latest_mismatch = db.scalar(
                    select(Event)
                    .where(
                        Event.device_id == existing_device.id,
                        Event.event_type == (
                            "classification_mismatch"
                        ),
                    )
                    .order_by(Event.id.desc())
                    .limit(1)
                )

                if (
                    latest_mismatch is None
                    or latest_mismatch.message
                    != mismatch_message
                ):
                    create_event(
                        db,
                        "classification_mismatch",
                        mismatch_message,
                        existing_device.id,
                    )

            # -------------------------------------------------
            # Classification agrees with existing record
            # -------------------------------------------------

            elif (
                detected_type != "unknown"
                and existing_type == detected_type
            ):
                if existing_device.approval_status != "pending":
                    existing_device.vlan_id = (
                        get_vlan_for_device_type(
                            detected_type
                        )
                    )

                if (
                    existing_device.classification_status
                    != "review_required"
                ):
                    existing_device.classification_status = (
                        "normal"
                    )

            # Keep the machine currently running NETOPS approved & allowed internet access
            norm_ex_mac = (existing_device.mac_address or "").strip().upper().replace("-", ":")
            ex_ip = (existing_device.ip_address or "").strip()
            is_existing_netops_host = (
                (exempt_macs and norm_ex_mac and norm_ex_mac in exempt_macs)
                or (exempt_ips and ex_ip and ex_ip in exempt_ips)
                or is_connected_netops_host(
                    ip_address=ex_ip,
                    mac_address=norm_ex_mac,
                    owner_id=owner_id if owner_id is not None else existing_device.owner_id,
                )
            )
            if is_existing_netops_host:
                existing_device.approval_status = "approved"
                existing_device.internet_access_authorized = True
                existing_device.enforcement_status = "allowed"
                if not existing_device.device_type or existing_device.device_type == "unknown":
                    existing_device.device_type = "computer"
                expected_vlan = get_vlan_for_device_type(existing_device.device_type)
                if not expected_vlan or expected_vlan == 90:
                    existing_device.device_type = "computer"
                    expected_vlan = 20
                existing_device.vlan_id = expected_vlan
                existing_device.status = "online"

            # If the device is disconnected/quarantined from internet, status indicates offline
            if (
                existing_device.enforcement_status in ("quarantined", "isolated")
                or not getattr(existing_device, "internet_access_authorized", False)
                or getattr(existing_device, "approval_status", None) in ("pending", "rejected")
                or getattr(existing_device, "vlan_id", None) == 90
            ):
                existing_device.status = "offline"
            else:
                was_offline = (existing_device.status != "online")
                existing_device.status = "online"
                if was_offline:
                    last_ev = db.scalar(
                        select(Event)
                        .where(
                            Event.device_id == existing_device.id,
                            Event.event_type.in_(["device_online", "device_offline"]),
                        )
                        .order_by(Event.id.desc())
                        .limit(1)
                    )
                    if not last_ev or last_ev.event_type != "device_online":
                        create_event(
                            db,
                            "device_online",
                            (
                                f"Device {existing_device.hostname or existing_device.ip_address} "
                                f"({existing_device.mac_address}) reconnected and is back online on the LAN."
                            ),
                            existing_device.id,
                        )
            saved_devices.append(existing_device)

            if ip_changed:
                try:
                    enforce_device_access(existing_device, db, force=True)
                except Exception as exc:
                    print(
                        f"[DISCOVERY] Error re-enforcing device access for "
                        f"{existing_device.ip_address}: {exc}"
                    )
                existing_device.status = "online"

        # -----------------------------------------------------
        # New device
        # -----------------------------------------------------

        else:
            new_ip = discovered.get("ip_address")
            if new_ip:
                clear_conflicting_device_ip(
                    db,
                    ip_address=new_ip,
                    keep_mac=mac_address,
                    network_name=clean_network_name,
                    owner_id=owner_id,
                )

            device_type = (
                None
                if detected_type == "unknown"
                else detected_type
            )

            new_ip = discovered.get("ip_address")
            effective_new_type = device_type or ("router" if new_ip and new_ip.endswith(".1") else None)
            hostname = reconcile_hostname_for_ip(
                current_hostname=None,
                incoming_hostname=hostname,
                ip_address=new_ip,
                device_type=effective_new_type,
                vendor=vendor,
                mac_address=mac_address,
                default_when_empty=bool(vendor or effective_new_type),
            )
            clean_mac_u = mac_address.upper().replace("-", ":") if mac_address else ""
            clean_new_ip = (new_ip or "").strip()
            is_netops_host = (
                (exempt_macs and clean_mac_u and clean_mac_u in exempt_macs)
                or (exempt_ips and clean_new_ip and clean_new_ip in exempt_ips)
                or is_connected_netops_host(
                    ip_address=clean_new_ip,
                    mac_address=clean_mac_u,
                    owner_id=owner_id,
                )
            )
            is_infra_or_host = (
                is_netops_host
                or is_protected(new_ip, clean_mac_u)
                or device_type in ("router", "firewall", "switch")
                or (new_ip and (new_ip.endswith(".1") or new_ip.endswith(".254")))
                or any(k in (hostname or "").lower() for k in ("router", "gateway", "kali", "sophos", "mikrotik"))
            )
            resolved_dev_type = device_type or ("router" if new_ip and new_ip.endswith(".1") else ("computer" if is_netops_host else None))
            if is_netops_host:
                op_vlan = get_vlan_for_device_type(resolved_dev_type)
                if not op_vlan or op_vlan == 90:
                    resolved_dev_type = "computer"
                    op_vlan = 20
            elif is_infra_or_host:
                op_vlan = get_vlan_for_device_type(resolved_dev_type)
                if not op_vlan or op_vlan == 90:
                    op_vlan = 10
            else:
                op_vlan = 90

            new_device = Device(
                mac_address=mac_address,
                ip_address=new_ip,
                hostname=hostname,
                vendor=vendor,
                device_type=resolved_dev_type,
                network_name=clean_network_name or discovered.get("network_name") or "Home Network",
                network_interface=(
                    discovered.get("network_interface")
                    or discovered.get("interface")
                    or (scanned_interface if scanned_interface and scanned_interface != "all" else None)
                    or ("wlan0" if is_cloud_host else get_default_interface())
                ),
                owner_id=owner_id,
                classification_status="normal",
                status="online",
                approval_status="approved" if is_infra_or_host else "pending",
                ip_assignment="static" if is_infra_or_host else "dhcp",
                vlan_id=op_vlan,
                enforcement_status="allowed" if is_infra_or_host else "quarantined",
                internet_access_authorized=True if is_infra_or_host else False,
            )

            db.add(new_device)
            db.flush()

            sync_endpoint_updates_for_device(db, new_device)

            saved_devices.append(new_device)

            try:
                enforce_device_access(new_device, db, force=True)
            except Exception:
                pass
            if not is_infra_or_host:
                new_device.status = "offline"

            create_event(
                db,
                "new_device",
                (
                    f"New device discovered: "
                    f"{new_device.ip_address} "
                    f"({new_device.mac_address})"
                ),
                new_device.id,
            )

            if detected_type != "unknown":
                create_event(
                    db,
                    "device_classification",
                    (
                        f"New device classified as "
                        f"{detected_type}: "
                        f"{new_device.ip_address} "
                        f"({new_device.mac_address})"
                    ),
                    new_device.id,
                )

    # Enforce LAN vs WLAN mutual exclusivity across all devices in DB
    all_db_devices = db.scalars(select(Device)).all()
    reconcile_dual_interface_devices(all_db_devices)

    db.commit()

    for device in saved_devices:
        db.refresh(device)

    return saved_devices
