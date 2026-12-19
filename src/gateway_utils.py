"""
gateway_utils.py — reconstructed.

The original file was lost (only its compiled .pyc survived). It did two jobs:
  * check_admin_privileges()  -> is this process running as Administrator/root?
  * get_default_gateway()     -> the default gateway IP and the interface it is on

The original used `netifaces`, which has no ready-made wheels for new Python
versions on Windows (it needs Microsoft C++ Build Tools to install). This
version still uses netifaces if it happens to be installed, but otherwise reads
the OS routing table directly, so nothing extra has to be installed.
"""
import ipaddress
import os
import re
import subprocess
import sys

# Hide the black console window that would otherwise flash for every command
# when running as a windowed program on Windows.
CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _run(cmd, timeout=5):
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout,
        creationflags=CREATE_NO_WINDOW, errors="ignore",
    ).stdout


def check_admin_privileges():
    """True if running as Administrator (Windows) or root (Linux/macOS)."""
    try:
        if sys.platform == "win32":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def _is_ipv4(text):
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


def _gateway_via_netifaces():
    try:
        import netifaces  # optional
    except ImportError:
        return None
    try:
        gws = netifaces.gateways()
        default = gws.get("default", {}).get(netifaces.AF_INET)
        if default:
            return {"gateway": default[0], "interface": default[1]}
    except Exception:
        pass
    return None


def parse_windows_route_print(output):
    """
    Parse `route print -4`. The active default route line looks like:
        0.0.0.0          0.0.0.0      192.168.0.1    192.168.0.105     35
    (destination, netmask, gateway, interface IP, metric). The column titles are
    translated on non-English Windows, so only the numbers are relied on.
    Picks the route with the lowest metric. Returns gateway + interface IP.
    """
    best = None
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] != "0.0.0.0" or parts[1] != "0.0.0.0":
            continue
        gw, iface_ip, metric = parts[2], parts[3], parts[4]
        if not (_is_ipv4(gw) and _is_ipv4(iface_ip)):
            continue  # "On-link" or a translated word
        try:
            metric = int(metric)
        except ValueError:
            metric = 9999
        if best is None or metric < best[2]:
            best = (gw, iface_ip, metric)
    if best:
        return {"gateway": best[0], "interface": best[1]}
    return None


def parse_linux_proc_route(text):
    """Parse /proc/net/route (hex, little-endian addresses)."""
    best = None
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8:
            continue
        iface, dest, gw_hex, flags, metric = fields[0], fields[1], fields[2], fields[3], fields[6]
        if dest != "00000000":
            continue
        if not int(flags, 16) & 0x2:  # RTF_GATEWAY
            continue
        gw = ".".join(str(b) for b in bytes.fromhex(gw_hex)[::-1])
        metric = int(metric)
        if best is None or metric < best[2]:
            best = (gw, iface, metric)
    if best:
        return {"gateway": best[0], "interface": best[1]}
    return None


def parse_macos_route_get(output):
    gw = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", output)
    iface = re.search(r"interface:\s*(\S+)", output)
    if gw:
        return {"gateway": gw.group(1), "interface": iface.group(1) if iface else None}
    return None


def get_default_gateway():
    """
    Returns {"gateway": "<ip>", "interface": "<interface name or interface IP>"}
    or None if there is no default route (e.g. not connected).
    On Windows "interface" is the local IP of the adapter that owns the route.
    """
    result = _gateway_via_netifaces()
    if result:
        return result
    try:
        if sys.platform == "win32":
            return parse_windows_route_print(_run(["route", "print", "-4"]))
        if sys.platform.startswith("linux"):
            with open("/proc/net/route", encoding="ascii") as f:
                return parse_linux_proc_route(f.read())
        if sys.platform == "darwin":
            return parse_macos_route_get(_run(["route", "-n", "get", "default"]))
    except Exception:
        return None
    return None


if __name__ == "__main__":
    print(f"Admin/root      : {check_admin_privileges()}")
    print(f"Default gateway : {get_default_gateway()}")
