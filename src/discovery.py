"""
Device discovery — works WITHOUT Npcap.

Default path (no driver, no admin needed):
  1. Ping every address in the subnet in parallel (also records the reply TTL,
     which gives a rough OS guess the way nmap's TTL heuristics do).
  2. Read the operating system's own ARP cache (`arp -a` on Windows,
     `ip neigh` on Linux). Any device we talked to is in there with its MAC,
     even if it ignored the ping (Windows PCs and phones often do).
Optional path:
  If Npcap (Windows) or root (Linux) plus Scapy are available, an ARP sweep is
  added on top. It finds a few more silent devices. If it is not available the
  app simply skips it — it never crashes because of it.

Interfaces are read with psutil instead of Scapy, so no capture driver is
needed just to list the network adapters.
"""
import concurrent.futures
import ipaddress
import os
import re
import socket
import subprocess
import sys

import psutil

from gateway_utils import CREATE_NO_WINDOW, get_default_gateway
from names import lookup_names
from vendor import lookup_vendor, normalize_mac

IGNORED_SUBNET_PREFIX = "192.168.56."  # VirtualBox Host-Only — not a real network
HOTSPOT_PREFIX = "192.168.137."        # Windows Mobile Hotspot / ICS always uses this
MAX_SCAN_HOSTS = 1024                   # never sweep more than this many addresses

BLOCKED_NAME_KEYWORDS = [
    "bluetooth", "loopback", "teredo", "isatap", "virtualbox", "vmware",
    "hyper-v", "npcap loopback", "tap-windows", "vethernet", "docker", "wsl",
    "tailscale", "zerotier", "veth", "br-", "virbr",
]

PREFERRED_NAME_KEYWORDS = ("wi-fi", "wifi", "wireless", "wlan", "wlp", "ethernet", "eth", "enp", "en0")


# ----------------------------------------------------------------- interfaces

def _is_blocked_iface(ip, name):
    if not ip or ip.startswith("169.254.") or ip.startswith("127.") or ip == "0.0.0.0":
        return True
    if ip.startswith(IGNORED_SUBNET_PREFIX):
        return True
    name_l = (name or "").lower()
    return any(kw in name_l for kw in BLOCKED_NAME_KEYWORDS)


def scan_subnet_for(ip, netmask):
    """
    The subnet to sweep for this interface. Uses the real netmask; if the
    network is huge (e.g. a /16 on campus Wi-Fi = 65,534 addresses) it falls
    back to the /24 around our own address so a scan stays quick.
    Returns (subnet_str, note_or_None).
    """
    try:
        real = ipaddress.IPv4Network(f"{ip}/{netmask or '255.255.255.0'}", strict=False)
    except ValueError:
        real = ipaddress.IPv4Network(f"{ip}/24", strict=False)
    if real.num_addresses - 2 > MAX_SCAN_HOSTS:
        small = ipaddress.IPv4Network(f"{ip}/24", strict=False)
        return str(small), (f"This network is {real} ({real.num_addresses - 2:,} addresses). "
                            f"Only the part around you, {small}, is scanned to keep it fast.")
    return str(real), None


def list_interfaces():
    """Every usable IPv4 interface: name, ip, netmask, mac, subnet to scan."""
    results = []
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
    except Exception:
        return results
    link_families = {getattr(psutil, "AF_LINK", -1), getattr(socket, "AF_PACKET", -2)}
    for name, entries in addrs.items():
        st = stats.get(name)
        if st is not None and not st.isup:
            continue
        mac = None
        for e in entries:
            if e.family in link_families and e.address:
                mac = normalize_mac(e.address)
        for e in entries:
            if e.family != socket.AF_INET:
                continue
            if _is_blocked_iface(e.address, name):
                continue
            subnet, note = scan_subnet_for(e.address, e.netmask)
            try:
                real = str(ipaddress.IPv4Network(f"{e.address}/{e.netmask or '255.255.255.0'}", strict=False))
            except ValueError:
                real = subnet
            results.append({
                "name": name, "description": name, "ip": e.address,
                "netmask": e.netmask, "mac": mac,
                "subnet": subnet, "real_subnet": real, "scan_note": note,
            })
    return results


def get_local_ip_via_socket():
    """
    The local IP the OS uses for internet traffic. A UDP connect() sends no
    packet; it only asks the OS which route it would use. No admin needed.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return None
    finally:
        s.close()


def detect_networks():
    """Finds the laptop's main network (Wi-Fi/Ethernet) and its Mobile Hotspot."""
    networks = {"laptop": None, "hotspot": None}
    candidates = list_interfaces()

    for c in candidates:
        name_l = c["name"].lower()
        if c["ip"].startswith(HOTSPOT_PREFIX) or "hotspot" in name_l or "wi-fi direct" in name_l:
            networks["hotspot"] = dict(c, gateway=c["ip"])  # the laptop IS the hotspot's gateway
            break

    gw = get_default_gateway() or {}
    local_ip = get_local_ip_via_socket()
    pool = [c for c in candidates if not networks["hotspot"] or c["ip"] != networks["hotspot"]["ip"]]

    chosen = None
    if local_ip:
        chosen = next((c for c in pool if c["ip"] == local_ip), None)
    if chosen is None and gw.get("interface"):
        chosen = next((c for c in pool if gw["interface"] in (c["ip"], c["name"])), None)
    if chosen is None:
        preferred = [c for c in pool if any(k in c["name"].lower() for k in PREFERRED_NAME_KEYWORDS)]
        chosen = (preferred or pool or [None])[0]

    if chosen:
        gateway = gw.get("gateway")
        try:
            if gateway and ipaddress.IPv4Address(gateway) not in ipaddress.IPv4Network(chosen["real_subnet"]):
                gateway = None  # default route belongs to another adapter (e.g. VPN)
        except ValueError:
            gateway = None
        networks["laptop"] = dict(chosen, gateway=gateway)
    return networks


# ------------------------------------------------------------------ ping sweep

TTL_RE = re.compile(r"ttl[=:\s]+(\d+)", re.IGNORECASE)


def ping_command(ip, timeout_ms=500):
    if sys.platform == "win32":
        return ["ping", "-n", "1", "-w", str(timeout_ms), str(ip)]
    if sys.platform == "darwin":
        return ["ping", "-c", "1", "-W", str(timeout_ms), str(ip)]
    return ["ping", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000))), str(ip)]


def parse_ping_ttl(output):
    """TTL from a ping reply, or None if there was no real reply.
    ("Destination host unreachable" replies have no TTL, so they don't count.)"""
    m = TTL_RE.search(output or "")
    return int(m.group(1)) if m else None


def os_guess_from_ttl(ttl):
    """Rough guess from the starting TTL each OS family uses (64 / 128 / 255)."""
    if ttl is None:
        return ""
    if ttl <= 64:
        return "Linux / Android / iOS / macOS"
    if ttl <= 128:
        return "Windows"
    return "Router / network device"


def ping_sweep(subnet, max_workers=32, timeout_ms=500, exclude=()):
    """Pings every host. Returns {ip: ttl} for the hosts that replied."""
    network = ipaddress.IPv4Network(subnet, strict=False)
    hosts = [str(h) for h in network.hosts() if str(h) not in exclude][:MAX_SCAN_HOSTS]

    def ping_host(ip):
        try:
            out = subprocess.run(
                ping_command(ip, timeout_ms), capture_output=True, text=True,
                timeout=3, creationflags=CREATE_NO_WINDOW, errors="ignore",
            ).stdout
            return ip, parse_ping_ttl(out)
        except Exception:
            return ip, None

    alive = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        for ip, ttl in ex.map(ping_host, hosts):
            if ttl is not None:
                alive[ip] = ttl
    return alive


# ------------------------------------------------------------------- ARP cache

WIN_HEADER_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s+-+\s+0x[0-9a-f]+", re.IGNORECASE)
WIN_ENTRY_RE = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+\S+")
LINUX_NEIGH_RE = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+).*?lladdr\s+([0-9a-f:]{17})\s+(\S+)", re.IGNORECASE)


def _keep_entry(ip, mac, network):
    if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or mac.startswith("01:00:5e"):
        return False
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if addr.is_multicast or addr == network.broadcast_address or addr == network.network_address:
        return False
    return addr in network


def parse_windows_arp(output, subnet, local_ip):
    """
    `arp -a` lists the cache of EVERY adapter under "Interface: <ip> --- 0x.."
    headers. Only the section for our adapter is used (the report's bug 5.2).
    Header words and the 'dynamic/static' column are translated on
    non-English Windows, so only the numbers are matched.
    """
    network = ipaddress.IPv4Network(subnet, strict=False)
    devices, in_section = [], False
    for line in output.splitlines():
        line = line.strip()
        header = WIN_HEADER_RE.search(line)
        if header:
            in_section = header.group(1) == local_ip
            continue
        if not in_section:
            continue
        m = WIN_ENTRY_RE.match(line)
        if not m:
            continue
        ip, mac = m.group(1), normalize_mac(m.group(2))
        if _keep_entry(ip, mac, network):
            devices.append({"ip": ip, "mac": mac})
    return devices


def parse_linux_neigh(output, subnet):
    network = ipaddress.IPv4Network(subnet, strict=False)
    devices = []
    for line in output.splitlines():
        m = LINUX_NEIGH_RE.match(line.strip())
        if not m:
            continue
        ip, _dev, mac, state = m.groups()
        if state.upper() in ("FAILED", "INCOMPLETE"):
            continue
        mac = normalize_mac(mac)
        if _keep_entry(ip, mac, network):
            devices.append({"ip": ip, "mac": mac})
    return devices


def get_os_arp_table(subnet, local_ip):
    try:
        if sys.platform == "win32":
            out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=8,
                                 creationflags=CREATE_NO_WINDOW, errors="ignore").stdout
            return parse_windows_arp(out, subnet, local_ip)
        out = subprocess.run(["ip", "-4", "neigh", "show"], capture_output=True, text=True,
                             timeout=8, errors="ignore").stdout
        return parse_linux_neigh(out, subnet)
    except Exception:
        return []


# ------------------------------------------------------ optional Npcap/Scapy

def npcap_enabled():
    """Npcap/Scapy extras are opt-in: only used when NETSIGHT_USE_NPCAP=1.
    Default runs use only built-in OS features (ping, arp -a, raw socket)."""
    return os.environ.get("NETSIGHT_USE_NPCAP", "").strip().lower() in ("1", "true", "yes")


def npcap_available():
    """True if an Npcap install is present (detection only; see npcap_enabled)."""
    if sys.platform == "win32":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        return os.path.isfile(os.path.join(root, "System32", "Npcap", "wpcap.dll"))
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def scapy_arp_scan(subnet, iface=None, timeout=2):
    """Optional extra: Scapy ARP sweep. Returns [] (never raises) if unavailable or not enabled."""
    if not (npcap_enabled() and npcap_available()):
        return []
    try:
        from scapy.all import ARP, Ether, srp  # imported only when really used
        answered, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
                          timeout=timeout, iface=iface, verbose=False)
        return [{"ip": r.psrc, "mac": normalize_mac(r.hwsrc)} for _s, r in answered]
    except Exception:
        return []


# -------------------------------------------------------------- enrichment

def resolve_hostnames(ips, wait_seconds=3.0):
    """Reverse-DNS names in parallel with one overall time limit.
    (The old code changed Python's GLOBAL socket timeout to do this.)"""
    names = {ip: "" for ip in ips}
    if not ips:
        return names
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(32, len(ips)))
    futures = {ex.submit(socket.gethostbyaddr, ip): ip for ip in ips}
    done, _ = concurrent.futures.wait(futures, timeout=wait_seconds)
    for f in done:
        try:
            names[futures[f]] = f.result()[0]
        except Exception:
            pass
    ex.shutdown(wait=False, cancel_futures=True)
    return names


def scan_network(subnet, local_ip, iface=None, use_npcap=True, progress=None):
    """Find devices on one subnet. Returns a list of device dicts (self excluded)."""
    if progress:
        progress(f"Pinging every address in {subnet} ...")
    ttl_by_ip = ping_sweep(subnet, exclude=(local_ip,))

    found = {}
    if use_npcap:
        for d in scapy_arp_scan(subnet, iface=iface):
            found[d["ip"]] = d["mac"]
    if progress:
        progress("Reading the ARP table ...")
    for d in get_os_arp_table(subnet, local_ip):
        found.setdefault(d["ip"], d["mac"])
    found.pop(local_ip, None)

    # A host that answered ping but has no ARP entry yet (rare) still counts.
    for ip in ttl_by_ip:
        found.setdefault(ip, "")

    if progress:
        progress("Looking up names and vendors ...")
    names = resolve_hostnames(list(found.keys()))
    unnamed = [ip for ip in found if not names.get(ip)]
    if unnamed:
        names.update(lookup_names(unnamed))  # NetBIOS / mDNS names (one packet each)
    devices = []
    for ip, mac in found.items():
        ttl = ttl_by_ip.get(ip)
        devices.append({
            "ip": ip, "mac": mac,
            "vendor": lookup_vendor(mac) if mac else "Unknown",
            "hostname": names.get(ip, ""),
            "ttl": ttl,
            "os_guess": os_guess_from_ttl(ttl),
            "responds_to_ping": ttl is not None,
            "status": "Online",
        })
    devices.sort(key=lambda d: ipaddress.IPv4Address(d["ip"]))
    return devices


def self_device(info, segment):
    """A row for this laptop itself (it never appears in its own ARP table)."""
    try:
        hostname = socket.gethostname()
    except Exception:
        hostname = ""
    mac = info.get("mac") or ""
    return {
        "ip": info["ip"], "mac": mac,
        "vendor": lookup_vendor(mac) if mac else "Unknown",
        "hostname": f"{hostname} (this PC)" if hostname else "This PC",
        "ttl": None,
        "os_guess": {"win32": "Windows", "darwin": "macOS"}.get(sys.platform, "Linux"),
        "responds_to_ping": True, "status": "Online",
        "is_self": True,
        "is_gateway": segment == "hotspot",
        "segment": segment,
    }


def gateway_device(gateway_ip, info):
    """
    The router can sit outside the /24 we scan on a big network (e.g. you are
    10.20.30.40 on a /16 whose gateway is 10.20.0.1). It is still in the OS ARP
    cache (every internet packet goes through it), so take it from there.
    """
    real = info.get("real_subnet") or info["subnet"]
    entry = next((d for d in get_os_arp_table(real, info["ip"]) if d["ip"] == gateway_ip), None)
    if entry is None:
        return None
    mac = entry["mac"]
    return {"ip": gateway_ip, "mac": mac, "vendor": lookup_vendor(mac) if mac else "Unknown",
            "hostname": "", "ttl": None, "os_guess": "", "responds_to_ping": False, "status": "Online"}


def discover_devices(info, segment, use_npcap=True, progress=None):
    gateway_ip = info.get("gateway")
    devices = scan_network(info["subnet"], local_ip=info["ip"], iface=info.get("name"),
                           use_npcap=use_npcap, progress=progress)
    if gateway_ip and gateway_ip != info["ip"] and not any(d["ip"] == gateway_ip for d in devices):
        gw = gateway_device(gateway_ip, info)
        if gw:
            devices.insert(0, gw)
    for d in devices:
        d["is_gateway"] = gateway_ip is not None and d["ip"] == gateway_ip
        d["is_self"] = False
        d["segment"] = segment
    devices.insert(0, self_device(info, segment))
    return {
        "gateway_ip": gateway_ip, "subnet": info["subnet"], "segment": segment,
        "devices": devices, "iface": info, "scan_note": info.get("scan_note"),
        "others_found": len(devices) - 1,
        # devices that are neither this PC nor the router: 0 usually means
        # client isolation (university / public Wi-Fi), not a scanner bug
        "peers_found": sum(1 for d in devices if not d.get("is_self") and not d.get("is_gateway")),
    }


def discover_both_networks(networks=None, use_npcap=True, progress=None):
    networks = networks or detect_networks()
    results = {}
    for key in ("laptop", "hotspot"):
        info = networks.get(key)
        results[key] = discover_devices(info, key, use_npcap, progress) if info else None
    return results


if __name__ == "__main__":
    nets = detect_networks()
    print(f"Laptop network : {nets['laptop']}")
    print(f"Hotspot        : {nets['hotspot']}")
