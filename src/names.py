"""
Real device names for devices that have no reverse-DNS name.

Two polite, standard, single-packet questions sent only to devices that the
scan already found (normal UDP sockets: no admin, no driver, no flooding):
  * NetBIOS node status (UDP 137) — Windows PCs, NAS boxes, printers, many
    smart TVs answer with their computer name.
  * mDNS reverse lookup (unicast to UDP 5353) — Apple devices, many Android
    phones, Chromecasts and printers answer with "<name>.local".
Each device gets at most one packet of each kind, with a short timeout.
"""
import concurrent.futures
import random
import socket
import struct

from dns_parse import parse_dns_qname

_NBSTAT_NAME = b"\x20" + b"CK" + b"A" * 30 + b"\x00"   # the wildcard name "*", encoded


def build_nbstat_query(tid):
    return struct.pack("!HHHHHH", tid, 0, 1, 0, 0, 0) + _NBSTAT_NAME + struct.pack("!HH", 0x21, 1)


def parse_nbstat_response(data, tid=None):
    """-> the device's unique workstation name, or ''."""
    if len(data) < 57:
        return ""
    if tid is not None and struct.unpack("!H", data[:2])[0] != tid:
        return ""
    count = data[56]
    pos = 57
    for _ in range(count):
        if pos + 18 > len(data):
            break
        name = data[pos:pos + 15].decode("ascii", errors="ignore").strip()
        suffix = data[pos + 15]
        flags = struct.unpack("!H", data[pos + 16:pos + 18])[0]
        pos += 18
        if suffix == 0x00 and not flags & 0x8000 and name:  # unique (not group) workstation name
            return name
    return ""


def build_mdns_ptr_query(ip, tid):
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    qname = b"".join(bytes([len(p)]) + p.encode() for p in rev.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", tid, 0, 1, 0, 0, 0) + qname + struct.pack("!HH", 12, 1)


def parse_mdns_ptr_response(data):
    """-> 'Name' from the first PTR answer ('Name.local' with .local removed), or ''."""
    if len(data) < 12:
        return ""
    _tid, flags, qd, an = struct.unpack("!HHHH", data[:8])
    if not flags & 0x8000 or an < 1:
        return ""
    pos = 12
    for _ in range(qd):
        _n, pos = parse_dns_qname(data, pos)
        if _n is None:
            return ""
        pos += 4
    for _ in range(an):
        _n, pos = parse_dns_qname(data, pos)
        if _n is None or pos + 10 > len(data):
            return ""
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
        pos += 10
        if rtype == 12:
            name, _ = parse_dns_qname(data, pos)
            if name:
                return name[:-6] if name.endswith(".local") else name
        pos += rdlen
    return ""


def _ask(ip, port, packet, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.sendto(packet, (ip, port))
        data, _addr = s.recvfrom(2048)
        return data
    except OSError:
        return b""
    finally:
        s.close()


def nbns_name(ip, timeout=1.0):
    tid = random.randint(0, 0xFFFF)
    return parse_nbstat_response(_ask(ip, 137, build_nbstat_query(tid), timeout), tid)


def mdns_name(ip, timeout=1.0):
    return parse_mdns_ptr_response(_ask(ip, 5353, build_mdns_ptr_query(ip, random.randint(0, 0xFFFF)), timeout))


def lookup_names(ips, timeout=1.0, max_workers=16):
    """{ip: name} for the devices that answered. Takes at most ~2 x timeout per batch."""
    def one(ip):
        return ip, (nbns_name(ip, timeout) or mdns_name(ip, timeout))
    if not ips:
        return {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(ips))) as ex:
        return {ip: name for ip, name in ex.map(one, ips) if name}
