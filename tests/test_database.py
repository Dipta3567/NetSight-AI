from datetime import datetime

import database


def test_roundtrip_and_offline_marking(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "t.db"))
    database.init_db()
    r1 = {"segment": "laptop", "devices": [
        {"ip": "192.168.0.105", "mac": "aa:aa:aa:aa:aa:aa", "vendor": "Intel", "hostname": "me", "is_self": True},
        {"ip": "192.168.0.7", "mac": "bb:bb:bb:bb:bb:bb", "vendor": "Apple", "hostname": "phone", "os_guess": "Linux"}]}
    database.save_discovery_result(r1)
    assert database.get_device_count("laptop") == 2
    r2 = {"segment": "laptop", "devices": [r1["devices"][0]]}
    database.save_discovery_result(r2)
    assert database.get_device_count("laptop") == 1
    allrows = database.get_all_devices("laptop")
    assert {d["ip"]: d["status"] for d in allrows} == {"192.168.0.105": "Online", "192.168.0.7": "Offline"}
    assert next(d for d in allrows if d["ip"] == "192.168.0.7")["hostname"] == "phone"
    database.save_port_results("laptop", {"192.168.0.7": [{"port": 22, "service": "ssh", "banner": "x"}]})
    assert database.get_ports("laptop")["192.168.0.7"][0]["port"] == 22
    now = datetime.now().isoformat(timespec="seconds")  # older than 7 days would be pruned
    database.insert_dns_events_batch([{"src_ip": "192.168.0.105", "domain": "a.com", "segment": "laptop",
                                       "timestamp": now, "dst_ip": "8.8.8.8"}])
    assert database.get_dns_event_count("laptop") == 1
    database.clear_all_data()
    assert database.get_device_count() == 0
