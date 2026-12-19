"""Tests for the fixes made in the December 2026 safety audit."""
import socket
import struct
from datetime import datetime, timedelta

import pytest

import database
import discovery
import sniffer
from dnscache import parse_displaydns
from names import (build_mdns_ptr_query, build_nbstat_query, parse_mdns_ptr_response,
                   parse_nbstat_response)
from sitefilter import classify
from topology import PAGE, aggregate_sites, count_visits


# ---------------------------------------------------------------- classifier

@pytest.mark.parametrize("domain,label,kind", [
    # substring false positives that the old matcher hid
    ("www.localnews.com", "localnews.com", "site"),          # "local"
    ("parceltracking.com", "parceltracking.com", "site"),    # "tracking"
    ("pixelcut.ai", "pixelcut.ai", "site"),                  # "pixel"
    ("www.uploads.example.com", "example.com", "site"),      # "ads"
    # whole-label keyword matches still hidden
    ("printer.local", "printer.local", "background"),
    ("analytics.tiktok.com", "tiktok.com", "background"),
    ("ocsp2.apple.com", "apple.com", "background"),
    ("crl3.digicert.com", "digicert.com", "background"),
    ("browser-telemetry.example.net", "example.net", "background"),
    ("update.discord.com", "discord.com", "background"),
    # more specific service beats a broader ignore rule
    ("search.brave.com", "Brave Search", "service"),
    ("youtubei.googleapis.com", "YouTube", "service"),
    ("config.office.com", "office.com", "background"),
    ("www.office.com", "Office / Microsoft 365", "service"),
    ("www.thedailystar.net", "The Daily Star", "service"),
])
def test_classifier_label_boundaries(domain, label, kind):
    assert classify(domain) == (label, kind)


def test_visits_merge_bursts():
    t0 = datetime(2026, 12, 19, 10, 0, 0)
    ts = [(t0 + timedelta(seconds=s)).isoformat() for s in (0, 1, 2, 30, 200, 900, 905)]
    assert count_visits(ts) == 2  # 0..200 s is one visit, 900 s starts another
    events = [{"src_ip": "1.1.1.1", "domain": "r1.googlevideo.com", "timestamp": t} for t in ts]
    yt = aggregate_sites(events)["1.1.1.1"]["YouTube"]
    assert yt["count"] == 7 and yt["visits"] == 2


# ------------------------------------------------------------- safety fixes

def test_map_stops_physics_and_has_no_endless_timer():
    assert "setInterval" not in PAGE
    assert "physics:{enabled:false}" in PAGE
    assert "addEventListener('resize'" in PAGE and "net.fit(" in PAGE  # re-centres after resize


def test_npcap_is_opt_in(monkeypatch):
    monkeypatch.delenv("NETSIGHT_USE_NPCAP", raising=False)
    assert discovery.npcap_enabled() is False
    called = []
    monkeypatch.setattr(discovery, "npcap_available", lambda: called.append(1) or True)
    assert discovery.scapy_arp_scan("192.168.0.0/24") == []  # never touches Scapy/Npcap
    monkeypatch.setenv("NETSIGHT_USE_NPCAP", "1")
    assert discovery.npcap_enabled() is True


def test_sniffer_without_npcap_never_uses_scapy(monkeypatch):
    monkeypatch.delenv("NETSIGHT_USE_NPCAP", raising=False)
    sn = sniffer.DNSSniffer("192.168.0.5", "192.168.0.0/24", prefer="scapy-npcap")
    with pytest.raises(RuntimeError, match="turned off"):
        sn._start_scapy_npcap()


def test_recv_loop_closes_socket_on_error():
    class BrokenSock:
        closed = False

        def recv(self, n):
            raise OSError("adapter went away")

        def ioctl(self, *a):
            pass

        def close(self):
            BrokenSock.closed = True

    sn = sniffer.DNSSniffer("192.168.0.5", "192.168.0.0/24")
    sn._sock = BrokenSock()
    sn._recv_loop()
    assert BrokenSock.closed and sn._sock is None and "adapter went away" in sn.error


def test_dns_events_are_pruned(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setattr(database, "DNS_MAX_ROWS", 50)
    database.init_db()
    old = (datetime.now() - timedelta(days=30)).isoformat(timespec="seconds")
    now = datetime.now().isoformat(timespec="seconds")
    database.insert_dns_events_batch([{"src_ip": "a", "domain": "old.com", "timestamp": old}])
    database.insert_dns_events_batch([{"src_ip": "a", "domain": f"d{i}.com", "timestamp": now}
                                      for i in range(120)])
    events = database.get_all_dns_events(limit=1000)
    assert len(events) == 50
    assert all(e["domain"] != "old.com" for e in events)


def test_gateway_outside_scanned_slash24_is_kept(monkeypatch):
    monkeypatch.setattr(discovery, "scan_network", lambda *a, **k: [])
    monkeypatch.setattr(discovery, "get_os_arp_table",
                        lambda subnet, ip: [{"ip": "10.20.0.1", "mac": "a4:2b:b0:11:22:33"}])
    info = {"ip": "10.20.30.40", "subnet": "10.20.30.0/24", "real_subnet": "10.20.0.0/16",
            "gateway": "10.20.0.1", "mac": ""}
    res = discovery.discover_devices(info, "laptop")
    gw = [d for d in res["devices"] if d["is_gateway"]]
    assert [d["ip"] for d in gw] == ["10.20.0.1"]
    assert res["peers_found"] == 0  # only router + this PC -> isolation hint


# ----------------------------------------------------------- DNS cache reader

DISPLAYDNS = """
Windows IP Configuration

    www.youtube.com
    ----------------------------------------
    Record Name . . . . . : www.youtube.com
    Record Type . . . . . : 5
    CNAME Record  . . . . : youtube-ui.l.google.com

    Record Name . . . . . : youtube-ui.l.google.com
    A (Host) Record . . . : 142.250.193.110

    ads.blocked.example
    ----------------------------------------
    Record Name . . . . . : ads.blocked.example
    A (Host) Record . . . : 0.0.0.0

    1.0.168.192.in-addr.arpa
    ----------------------------------------
    Record Name . . . . . : 1.0.168.192.in-addr.arpa
    PTR Record  . . . . . : router.lan

    github.com
    ----------------------------------------
    Nombre de registro. . : github.com
    Registro A (host) . . : 20.205.243.166
"""


def test_displaydns_parser():
    assert parse_displaydns(DISPLAYDNS) == {"www.youtube.com", "github.com"}
    assert parse_displaydns("") == set()


# -------------------------------------------------------- NetBIOS / mDNS names

def test_nbstat_roundtrip():
    q = build_nbstat_query(0x1234)
    assert q[:2] == b"\x12\x34" and q.endswith(b"\x00\x21\x00\x01")
    entries = (b"WORKGROUP      " + b"\x00" + b"\x84\x00" +     # group name -> skipped
               b"DIPTA-PC       " + b"\x00" + b"\x04\x00")      # unique workstation name
    resp = (struct.pack("!HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0) + q[12:12 + 34] +
            struct.pack("!HHIH", 0x21, 1, 0, 1 + len(entries)) + bytes([2]) + entries)
    assert parse_nbstat_response(resp, 0x1234) == "DIPTA-PC"
    assert parse_nbstat_response(resp, 0x9999) == ""
    assert parse_nbstat_response(b"\x00" * 10) == ""


def test_mdns_ptr_roundtrip():
    q = build_mdns_ptr_query("192.168.0.7", 7)
    target = b"\x0cJohns-iPhone\x05local\x00"
    resp = (struct.pack("!HHHHHH", 7, 0x8400, 1, 1, 0, 0) + q[12:] +
            b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, 120, len(target)) + target)
    assert parse_mdns_ptr_response(resp) == "johns-iphone"
    assert parse_mdns_ptr_response(q) == ""  # a query, not a response


def test_name_lookup_gets_no_answer_quickly():
    # nothing listens on these loopback ports -> empty name, no exception, no hang
    from names import mdns_name, nbns_name
    assert nbns_name("127.0.0.1", timeout=0.3) == ""
    assert mdns_name("127.0.0.1", timeout=0.3) == ""


def test_dnscache_refusal_is_reported_not_hidden(monkeypatch):
    import subprocess

    import dnscache

    class Refused:
        returncode = 1
        stdout = "The requested operation requires elevation.\n"
        stderr = ""
    monkeypatch.setattr(dnscache.sys, "platform", "win32")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: Refused())
    with pytest.raises(RuntimeError, match="administrators"):
        dnscache.read_dns_cache()


@pytest.mark.parametrize("domain", [
    "shiva.mshome.net",                          # Windows hotspot's own host names
    "browser-intake-us5-datadoghq.com",          # analytics
    "www.clarity.ms", "epdg.epc.mnc001.mcc470.pub.3gppnetwork.org", "yt3.ggpht.com",
    "stdj.vivoglobal.com", "api.infird.com",
    "keystone.mwbsys.com", "shepherd.avast.com", "honzik.avcdn.net",   # antivirus telemetry seen in a live test
])
def test_real_noise_from_field_capture_is_hidden(domain):
    # domains taken from a real hotspot capture that used to leak into "sites"
    assert classify(domain)[1] == "background"


def test_autorefresh_only_on_live_views():
    # a refresh restarts the script and would cancel an AI report being written
    import os
    src = open(os.path.join(os.path.dirname(__file__), "..", "src", "app.py"), encoding="utf-8").read()
    before, guarded = src.split("if view in VIEWS[:2]:", 1)
    assert "st_autorefresh(" not in before          # no refresh outside the guard
    assert guarded.count("st_autorefresh(") == 2    # scan progress + live monitor


def test_map_shows_drawing_message_until_ready():
    assert "Drawing map…" in PAGE and "drawing.style.display='none'" in PAGE
