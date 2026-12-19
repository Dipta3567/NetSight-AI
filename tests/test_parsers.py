from datetime import datetime, timedelta

from discovery import (os_guess_from_ttl, parse_linux_neigh, parse_ping_ttl, parse_windows_arp,
                       scan_subnet_for)
from dns_parse import build_test_query, parse_ipv4_dns_query
from gateway_utils import parse_linux_proc_route, parse_macos_route_get, parse_windows_route_print
from sniffer import NatDeduper, allowed_source

WIN_ARP = """
Interface: 192.168.0.105 --- 0xb
  Internet Address      Physical Address      Type
  192.168.0.1           a4-2b-b0-11-22-33     dynamic
  192.168.0.120         3c-22-fb-aa-bb-cc     dynamic
  192.168.0.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static

Interface: 192.168.56.1 --- 0x10
  Internet Address      Physical Address      Type
  192.168.56.255        ff-ff-ff-ff-ff-ff     static
  192.168.0.77          11-22-33-44-55-66     dynamic
"""

GERMAN_ARP = """
Schnittstelle: 192.168.137.1 --- 0x12
  Internetadresse       Physische Adresse     Typ
  192.168.137.42        da-a1-19-00-11-22     dynamisch
"""


def test_windows_arp_only_our_interface():
    devs = parse_windows_arp(WIN_ARP, "192.168.0.0/24", "192.168.0.105")
    assert devs == [{"ip": "192.168.0.1", "mac": "a4:2b:b0:11:22:33"},
                    {"ip": "192.168.0.120", "mac": "3c:22:fb:aa:bb:cc"}]


def test_windows_arp_non_english():
    devs = parse_windows_arp(GERMAN_ARP, "192.168.137.0/24", "192.168.137.1")
    assert devs == [{"ip": "192.168.137.42", "mac": "da:a1:19:00:11:22"}]


def test_linux_neigh():
    out = ("192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
           "192.168.1.9 dev wlan0  FAILED\n"
           "192.168.1.7 dev wlan0 lladdr 11:22:33:44:55:66 STALE\n")
    assert [d["ip"] for d in parse_linux_neigh(out, "192.168.1.0/24")] == ["192.168.1.1", "192.168.1.7"]


def test_ping_ttl():
    assert parse_ping_ttl("Reply from 192.168.0.1: bytes=32 time=2ms TTL=64") == 64
    assert parse_ping_ttl("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=3 ms") == 57
    assert parse_ping_ttl("Reply from 192.168.0.105: Destination host unreachable.") is None
    assert os_guess_from_ttl(128) == "Windows"
    assert os_guess_from_ttl(60).startswith("Linux")
    assert os_guess_from_ttl(254).startswith("Router")


def test_big_subnet_is_capped():
    subnet, note = scan_subnet_for("10.20.30.40", "255.255.0.0")
    assert subnet == "10.20.30.0/24" and note
    subnet, note = scan_subnet_for("192.168.0.5", "255.255.255.0")
    assert subnet == "192.168.0.0/24" and note is None


def test_route_parsers():
    win = """
IPv4 Route Table
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.0.1    192.168.0.105     35
          0.0.0.0          0.0.0.0         10.8.0.1       10.8.0.6     90
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
"""
    assert parse_windows_route_print(win) == {"gateway": "192.168.0.1", "interface": "192.168.0.105"}
    proc = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
            "wlan0\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\n")
    assert parse_linux_proc_route(proc) == {"gateway": "192.168.0.1", "interface": "wlan0"}
    assert parse_macos_route_get("   gateway: 10.0.0.1\n  interface: en0\n")["gateway"] == "10.0.0.1"


def test_dns_parse_query_and_response():
    pkt = build_test_query("192.168.0.105", "8.8.8.8", "www.YouTube.com")
    assert parse_ipv4_dns_query(pkt) == {"src_ip": "192.168.0.105", "dst_ip": "8.8.8.8", "domain": "www.youtube.com"}
    assert parse_ipv4_dns_query(build_test_query("8.8.8.8", "192.168.0.105", "a.com", response=True)) is None
    assert parse_ipv4_dns_query(build_test_query("1.1.1.1", "2.2.2.2", "a.com", dport=5353)) is None
    assert parse_ipv4_dns_query(b"\x45" + b"\x00" * 10) is None
    assert parse_ipv4_dns_query(pkt[:30]) is None  # truncated must not crash


def test_privacy_filter():
    # laptop: only our own IP
    assert allowed_source("laptop", "192.168.0.105", "192.168.0.105", "192.168.0.0/24")
    assert not allowed_source("laptop", "192.168.0.120", "192.168.0.105", "192.168.0.0/24")
    # hotspot: only clients of our own hotspot subnet
    assert allowed_source("hotspot", "192.168.137.42", "192.168.137.1", "192.168.137.0/24")
    assert not allowed_source("hotspot", "192.168.0.120", "192.168.137.1", "192.168.137.0/24")
    assert not allowed_source("other", "192.168.0.105", "192.168.0.105", "192.168.0.0/24")
    assert not allowed_source("laptop", "garbage", "192.168.0.105", "192.168.0.0/24")


def test_nat_dedupe_across_batches():
    d = NatDeduper(window=2)
    t0 = datetime(2026, 1, 1, 12, 0, 0)
    first = d.filter([{"segment": "hotspot", "domain": "x.com", "timestamp": t0.isoformat()}])
    assert len(first) == 1
    second = d.filter([
        {"segment": "laptop", "domain": "x.com", "timestamp": (t0 + timedelta(seconds=1)).isoformat()},
        {"segment": "laptop", "domain": "y.com", "timestamp": (t0 + timedelta(seconds=1)).isoformat()},
    ])
    assert [e["domain"] for e in second] == ["y.com"]
