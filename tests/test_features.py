import json
import socket
import threading

import pytest

from portscan import guess_service, parse_port_spec, scan_host
from sitefilter import classify
from topology import build_graph, device_type, render_html
from vendor import is_randomized_mac, lookup_vendor


def test_vendor_lookup_offline():
    assert "Apple" in lookup_vendor("3C:22:FB:00:11:22")
    assert lookup_vendor("f2:6e:0b:00:11:22") == "Private (randomized MAC)"
    assert is_randomized_mac("02:00:00:00:00:01")
    assert not is_randomized_mac("3c:22:fb:00:11:22")
    assert lookup_vendor("") == "Unknown"


@pytest.mark.parametrize("domain,label,kind", [
    ("r3---sn-ab5l6n7s.googlevideo.com", "YouTube", "service"),
    ("www.youtube.com", "YouTube", "service"),
    ("scontent.xx.fbcdn.net", "Facebook", "service"),
    ("graph.facebook.com", "facebook.com", "background"),
    ("firebaseinstallations.googleapis.com", "googleapis.com", "background"),
    ("youtubei.googleapis.com", "YouTube", "service"),
    ("www.google-analytics.com", "google-analytics.com", "background"),
    ("d1234.cloudfront.net", "cloudfront.net", "background"),
    ("news.example.org", "example.org", "site"),
    ("www.prothomalo.com", "Prothom Alo", "service"),
    ("www.msftconnecttest.com", "msftconnecttest.com", "background"),
    ("accounts.google.com", "google.com", "background"),
])
def test_site_classification(domain, label, kind):
    assert classify(domain) == (label, kind)


def test_port_spec():
    assert parse_port_spec("22, 80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert len(parse_port_spec("1-65535")) == 1024
    assert parse_port_spec("0,70000,443") == [443]


def test_guess_service():
    assert guess_service(2222, "SSH-2.0-OpenSSH_9.6") == "ssh"
    assert guess_service(8080, "nginx/1.25") == "http"
    assert guess_service(9100, "") == "jetdirect (printer)"


def test_real_connect_scan_and_banner(monkeypatch):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def serve():
        for _ in range(3):
            try:
                c, _ = srv.accept()
                c.sendall(b"SSH-2.0-TestServer\r\n")
                c.close()
            except OSError:
                return
    threading.Thread(target=serve, daemon=True).start()
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    closed_port = closed.getsockname()[1]
    closed.close()

    import portscan
    monkeypatch.setattr(portscan, "GREETING_PORTS", portscan.GREETING_PORTS | {port})  # no leak into other tests
    res = scan_host("127.0.0.1", [port, closed_port])
    srv.close()
    assert [r["port"] for r in res] == [port]
    assert res[0]["service"] == "ssh" and "TestServer" in res[0]["banner"]


def test_device_types():
    assert device_type({"is_gateway": True}) == "router"
    assert device_type({"vendor": "HP Inc."}, [{"port": 9100}]) == "printer"
    assert device_type({"vendor": "Private (randomized MAC)"}) == "phone"
    assert device_type({"vendor": "x"}, [{"port": 3389}]) == "computer"
    assert device_type({"vendor": "Google"}, [{"port": 8009}]) == "tv"


def _sample():
    devices = [
        {"ip": "192.168.0.105", "is_self": True, "hostname": "DIPTA-PC (this PC)", "vendor": "Intel", "status": "Online"},
        {"ip": "192.168.0.1", "is_gateway": True, "vendor": "TP-Link", "status": "Online"},
        {"ip": "192.168.0.50", "hostname": "<img src=x onerror=alert(1)></script>", "vendor": "Samsung", "status": "Online"},
    ]
    ports = {"192.168.0.1": [{"port": 80, "service": "http", "banner": "</script><script>alert(2)</script>"}]}
    now = "2099-01-01T00:00:00"
    dns = [{"src_ip": "192.168.0.105", "domain": "r1.googlevideo.com", "segment": "laptop", "timestamp": now},
           {"src_ip": "192.168.0.105", "domain": "www.youtube.com", "segment": "laptop", "timestamp": now},
           {"src_ip": "192.168.0.105", "domain": "graph.facebook.com", "segment": "laptop", "timestamp": now}]
    return devices, ports, dns


def test_graph_links_this_pc_to_real_sites_only():
    devices, ports, dns = _sample()
    nodes, edges, stats = build_graph(devices, ports, dns, site_mode="real")
    ids = {n["id"] for n in nodes}
    assert "dev:192.168.0.105" in ids            # this PC is on the map (was missing before)
    assert "site:YouTube" in ids
    assert "site:facebook.com" not in ids          # telemetry hidden in "real" mode
    assert stats == {"devices": 3, "open_ports": 1, "sites": 1, "types": stats["types"]}
    hub_edges = [e for e in edges if e["kind"] == "lan"]
    assert all(e["from"] == "dev:192.168.0.1" for e in hub_edges) and len(hub_edges) == 2
    nodes_all, _, _ = build_graph(devices, ports, dns, site_mode="all")
    assert "site:facebook.com" in {n["id"] for n in nodes_all}


def test_html_cannot_be_injected():
    devices, ports, dns = _sample()
    nodes, edges, stats = build_graph(devices, ports, dns)
    html = render_html(nodes, edges, stats, "")
    data_part = html.split("const DATA = ", 1)[1].split(";\nfunction tipEl", 1)[0]
    assert "<" not in data_part and ">" not in data_part
    assert json.loads(data_part)["stats"]["devices"] == 3
    assert html.count("</script>") == 2
