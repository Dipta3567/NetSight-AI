"""
Tiny, dependency-free parser: raw IPv4 packet bytes -> DNS query (if any).

Used by the no-Npcap capture path, where Windows hands us raw IP packets and
there is no Scapy to decode them.
"""
import socket
import struct


def parse_dns_qname(payload, offset):
    """Read a DNS name starting at offset. Returns (name, next_offset) or (None, offset)."""
    labels, jumps, pos, end_pos = [], 0, offset, None
    while True:
        if pos >= len(payload):
            return None, offset
        length = payload[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            if pos + 1 >= len(payload) or jumps > 10:
                return None, offset
            if end_pos is None:
                end_pos = pos + 2
            pos = ((length & 0x3F) << 8) | payload[pos + 1]
            jumps += 1
            continue
        if length > 63 or pos + 1 + length > len(payload):
            return None, offset
        labels.append(payload[pos + 1:pos + 1 + length].decode("ascii", errors="replace"))
        pos += 1 + length
        if len(labels) > 127:
            return None, offset
    name = ".".join(labels).rstrip(".").lower()
    return name, (end_pos if end_pos is not None else pos)


def parse_dns_query_payload(dns):
    """DNS message bytes -> queried name if it is a standard query, else None."""
    if len(dns) < 12:
        return None
    _id, flags, qdcount = struct.unpack("!HHH", dns[:6])
    if flags & 0x8000:      # QR bit set = response, we only keep queries
        return None
    if (flags >> 11) & 0xF != 0:  # opcode must be QUERY
        return None
    if qdcount < 1:
        return None
    name, _ = parse_dns_qname(dns, 12)
    return name or None


def parse_ipv4_dns_query(packet, dns_port=53):
    """
    Raw IPv4 packet -> {"src_ip", "dst_ip", "domain"} if it is a UDP DNS query
    to port 53, otherwise None.
    """
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl + 8:
        return None
    if packet[9] != 17:  # UDP only
        return None
    frag = struct.unpack("!H", packet[6:8])[0]
    if frag & 0x1FFF:    # not the first fragment -> no UDP header here
        return None
    src_ip = socket.inet_ntoa(packet[12:16])
    dst_ip = socket.inet_ntoa(packet[16:20])
    _sport, dport, _ulen = struct.unpack("!HHH", packet[ihl:ihl + 6])
    if dport != dns_port:
        return None
    domain = parse_dns_query_payload(packet[ihl + 8:])
    if not domain:
        return None
    return {"src_ip": src_ip, "dst_ip": dst_ip, "domain": domain}


def build_test_query(src_ip, dst_ip, domain, response=False, dport=53):
    """Builds a raw IPv4/UDP/DNS packet. Only used by the unit tests."""
    qname = b"".join(bytes([len(p)]) + p.encode() for p in domain.split(".")) + b"\x00"
    dns = struct.pack("!HHHHHH", 0x1234, 0x8180 if response else 0x0100, 1, 0, 0, 0) + qname + b"\x00\x01\x00\x01"
    udp = struct.pack("!HHHH", 50000, dport, 8 + len(dns), 0) + dns
    total = 20 + len(udp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 17, 0,
                     socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    return ip + udp
