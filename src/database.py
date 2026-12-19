"""SQLite storage for discovered hosts, open ports and DNS events."""
import os
import sqlite3
import threading
from datetime import datetime, timedelta

from paths import data_dir

DB_PATH = os.path.join(data_dir(), "netsight.db")
_init_lock = threading.Lock()

HOST_COLS = ["ip", "segment", "mac", "vendor", "hostname", "os_guess", "ttl",
             "is_gateway", "is_self", "status", "first_seen", "last_seen"]


def get_connection():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def _now():
    return datetime.now().isoformat(timespec="seconds")


def init_db():
    with _init_lock:
        conn = get_connection()
        cur = conn.cursor()
        # "hosts" replaces the old "devices" table: one row per (ip, segment),
        # and it keeps hostname / OS guess, which the old table silently dropped.
        cur.execute("""
            CREATE TABLE IF NOT EXISTS hosts (
                ip TEXT NOT NULL, segment TEXT NOT NULL DEFAULT 'laptop',
                mac TEXT, vendor TEXT, hostname TEXT, os_guess TEXT, ttl INTEGER,
                is_gateway INTEGER DEFAULT 0, is_self INTEGER DEFAULT 0,
                status TEXT, first_seen TEXT, last_seen TEXT,
                PRIMARY KEY (ip, segment)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS ports (
                ip TEXT NOT NULL, segment TEXT NOT NULL, port INTEGER NOT NULL,
                service TEXT, banner TEXT, last_seen TEXT,
                PRIMARY KEY (ip, segment, port)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS dns_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, src_ip TEXT NOT NULL,
                domain TEXT NOT NULL, segment TEXT DEFAULT 'laptop', timestamp TEXT NOT NULL
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_dns_segment_ts ON dns_events(segment, timestamp)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_dns_src_ip ON dns_events(src_ip)")
        conn.commit()
        conn.close()


# ------------------------------------------------------------------- hosts

def save_discovery_result(result):
    """Upsert every found host; hosts of that segment that were NOT found this
    time are marked Offline (the old code showed them 'Online' forever)."""
    segment = result["segment"]
    now = _now()
    conn = get_connection()
    cur = conn.cursor()
    seen = []
    for d in result["devices"]:
        seen.append(d["ip"])
        cur.execute("""
            INSERT INTO hosts (ip, segment, mac, vendor, hostname, os_guess, ttl,
                               is_gateway, is_self, status, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Online', ?, ?)
            ON CONFLICT(ip, segment) DO UPDATE SET
                mac=COALESCE(NULLIF(excluded.mac, ''), hosts.mac),
                vendor=excluded.vendor,
                hostname=COALESCE(NULLIF(excluded.hostname, ''), hosts.hostname),
                os_guess=COALESCE(NULLIF(excluded.os_guess, ''), hosts.os_guess),
                ttl=COALESCE(excluded.ttl, hosts.ttl),
                is_gateway=excluded.is_gateway, is_self=excluded.is_self,
                status='Online', last_seen=excluded.last_seen
        """, (d["ip"], segment, d.get("mac", ""), d.get("vendor", "Unknown"), d.get("hostname", ""),
              d.get("os_guess", ""), d.get("ttl"), int(bool(d.get("is_gateway"))),
              int(bool(d.get("is_self"))), now, now))
    if seen:
        marks = ",".join("?" * len(seen))
        cur.execute(f"UPDATE hosts SET status='Offline' WHERE segment=? AND ip NOT IN ({marks})",
                    [segment, *seen])
    conn.commit()
    conn.close()


def get_all_devices(segment=None, online_only=False):
    conn = get_connection()
    cur = conn.cursor()
    sql = f"SELECT {', '.join(HOST_COLS)} FROM hosts"
    where, args = [], []
    if segment:
        where.append("segment=?")
        args.append(segment)
    if online_only:
        where.append("status='Online'")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY is_self DESC, is_gateway DESC, ip"
    rows = cur.execute(sql, args).fetchall()
    conn.close()
    return [dict(zip(HOST_COLS, r)) for r in rows]


def get_device_count(segment=None, online_only=True):
    return len(get_all_devices(segment, online_only=online_only))


# ------------------------------------------------------------------- ports

def save_port_results(segment, results):
    """results = {ip: [{port, service, banner}]}; replaces old results per host."""
    now = _now()
    conn = get_connection()
    cur = conn.cursor()
    for ip, ports in results.items():
        cur.execute("DELETE FROM ports WHERE ip=? AND segment=?", (ip, segment))
        cur.executemany(
            "INSERT INTO ports (ip, segment, port, service, banner, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
            [(ip, segment, p["port"], p["service"], p["banner"], now) for p in ports])
    conn.commit()
    conn.close()


def get_ports(segment=None):
    """{ip: [{port, service, banner}]}"""
    conn = get_connection()
    cur = conn.cursor()
    if segment:
        rows = cur.execute("SELECT ip, port, service, banner FROM ports WHERE segment=? ORDER BY ip, port",
                           (segment,)).fetchall()
    else:
        rows = cur.execute("SELECT ip, port, service, banner FROM ports ORDER BY ip, port").fetchall()
    conn.close()
    out = {}
    for ip, port, service, banner in rows:
        out.setdefault(ip, []).append({"port": port, "service": service, "banner": banner})
    return out


# -------------------------------------------------------------- DNS events

DNS_KEEP_DAYS = 7          # older DNS events are deleted
DNS_MAX_ROWS = 200_000     # hard cap so the database can never grow without limit


def prune_dns_events(conn, keep_days=None, max_rows=None):
    keep_days = DNS_KEEP_DAYS if keep_days is None else keep_days
    max_rows = DNS_MAX_ROWS if max_rows is None else max_rows
    cutoff = (datetime.now() - timedelta(days=keep_days)).isoformat(timespec="seconds")
    conn.execute("DELETE FROM dns_events WHERE timestamp < ?", (cutoff,))
    conn.execute("DELETE FROM dns_events WHERE id <= (SELECT MAX(id) FROM dns_events) - ?", (max_rows,))


def insert_dns_events_batch(events):
    if not events:
        return
    rows = [(e["src_ip"], e["domain"], e.get("segment", "laptop"), e["timestamp"]) for e in events]
    conn = get_connection()
    conn.executemany("INSERT INTO dns_events (src_ip, domain, segment, timestamp) VALUES (?, ?, ?, ?)", rows)
    prune_dns_events(conn)
    conn.commit()
    conn.close()


def get_all_dns_events(limit=2000, segment=None):
    conn = get_connection()
    cur = conn.cursor()
    if segment:
        rows = cur.execute("SELECT src_ip, domain, segment, timestamp FROM dns_events WHERE segment=? "
                           "ORDER BY timestamp DESC LIMIT ?", (segment, limit)).fetchall()
    else:
        rows = cur.execute("SELECT src_ip, domain, segment, timestamp FROM dns_events "
                           "ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [{"src_ip": r[0], "domain": r[1], "segment": r[2], "timestamp": r[3]} for r in rows]


def get_dns_event_count(segment=None):
    conn = get_connection()
    cur = conn.cursor()
    if segment:
        n = cur.execute("SELECT COUNT(*) FROM dns_events WHERE segment=?", (segment,)).fetchone()[0]
    else:
        n = cur.execute("SELECT COUNT(*) FROM dns_events").fetchone()[0]
    conn.close()
    return n


def clear_all_data():
    conn = get_connection()
    for table in ("hosts", "ports", "dns_events"):
        conn.execute(f"DELETE FROM {table}")
    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print(f"Database ready at: {DB_PATH}")
