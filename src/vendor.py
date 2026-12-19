"""
MAC address -> manufacturer ("vendor") lookup, fully offline.

Uses the Wireshark manufacturer list that ships inside Scapy
(scapy/libs/manuf.py). Only that one data file is imported, not Scapy itself,
so this works without Npcap and without internet. The old code used
mac-vendor-lookup, which downloads its list from the internet on first use and
silently answered "Unknown" for everything when offline.
"""
import threading

_lock = threading.Lock()
_table = None  # {prefix_bits: {int_prefix: vendor}}


def _load():
    global _table
    with _lock:
        if _table is not None:
            return _table
        table = {}
        try:
            from scapy.libs import manuf
            data = manuf.DATA
        except Exception:
            data = ""
        for line in data.splitlines():
            parts = line.split("\t")
            if len(parts) < 2 or not parts[0].strip():
                continue
            prefix = parts[0].strip()
            name = (parts[2] if len(parts) > 2 and parts[2].strip() else parts[1]).strip()
            if "/" in prefix:
                hexpart, bits = prefix.split("/")
                bits = int(bits)
            else:
                hexpart, bits = prefix, 24
            digits = hexpart.replace(":", "").replace("-", "")
            try:
                value = int(digits, 16) << (4 * (12 - len(digits)))
            except ValueError:
                continue
            value >>= (48 - bits)
            table.setdefault(bits, {})[value] = name
        _table = table
        return table


def normalize_mac(mac):
    if not mac:
        return ""
    return mac.strip().lower().replace("-", ":")


def is_randomized_mac(mac):
    """
    Phones and Windows 10/11 use 'private' random MACs on Wi-Fi. They have the
    locally-administered bit set (2nd hex digit is 2, 6, A or E) and no real
    manufacturer, so a lookup can never name them.
    """
    mac = normalize_mac(mac)
    try:
        first = int(mac.split(":")[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(first & 0x02) and not bool(first & 0x01)


def lookup_vendor(mac):
    mac = normalize_mac(mac)
    if not mac:
        return "Unknown"
    try:
        value = int(mac.replace(":", ""), 16)
    except ValueError:
        return "Unknown"
    table = _load()
    for bits in sorted(table.keys(), reverse=True):  # most specific first (/36, /28, /24)
        name = table[bits].get(value >> (48 - bits))
        if name:
            return name
    if is_randomized_mac(mac):
        return "Private (randomized MAC)"
    return "Unknown"
