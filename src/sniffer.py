"""
DNS monitor — shows which domains THIS laptop, and phones/devices joined to
THIS laptop's own Mobile Hotspot, look up. Works without Npcap.

PRIVACY LIMIT (by design, not a missing feature):
  * "laptop" segment  -> only DNS queries whose source IP is this laptop.
  * "hotspot" segment -> only DNS queries from clients of this laptop's own
    Windows Mobile Hotspot (they joined it, and their traffic is routed
    through this laptop anyway).
  Everything else is dropped in `allowed_source()` before it is stored or
  shown. There is no promiscuous mode, no ARP spoofing and no interception of
  other people's traffic. On a shared Wi-Fi network, NetSight never shows
  other people's browsing.

Capture backends, tried in order:
  1. "windows-raw": Windows' built-in raw socket with SIO_RCVALL set to
     RCVALL_IPLEVEL (IP-level only, the adapter is NOT put in promiscuous
     mode). No driver needed. Needs "Run as administrator".
  2. "scapy-npcap": Scapy + Npcap (promisc=False, BPF filter on our own
     source addresses). OFF unless NETSIGHT_USE_NPCAP=1 is set, so a normal
     run never touches a third-party capture driver even if one is installed.
  3. "linux-raw":   AF_PACKET socket, for running from source on Linux (root).
If none works, the reason is reported to the dashboard instead of crashing.

Note: browsers that use "Secure DNS" (DNS-over-HTTPS) hide their lookups from
every DNS monitor, including Wireshark. Background apps and the OS usually
still use normal DNS, which is why background domains show up the most.
"""
import collections
import ipaddress
import queue
import socket
import sys
import threading
from datetime import datetime

from dns_parse import parse_ipv4_dns_query

dns_event_queue = queue.Queue(maxsize=20000)

SIO_RCVALL = getattr(socket, "SIO_RCVALL", 0x98000001)
RCVALL_OFF = 0
RCVALL_IPLEVEL = 3  # receive IP packets to/from this host, no promiscuous mode


def allowed_source(segment, src_ip, own_ip, subnet):
    """
    The privacy filter. True only for traffic we are allowed to show:
    our own laptop's queries, or queries from clients of our own hotspot.
    """
    try:
        src = ipaddress.IPv4Address(src_ip)
    except ValueError:
        return False
    if segment == "laptop":
        return src_ip == own_ip
    if segment == "hotspot":
        try:
            net = ipaddress.IPv4Network(subnet, strict=False)
        except ValueError:
            return False
        return src in net and src_ip != own_ip
    return False


def _make_event(parsed, segment):
    return {
        "src_ip": parsed["src_ip"], "dst_ip": parsed["dst_ip"],
        "domain": parsed["domain"], "segment": segment,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
    }


def _enqueue(event):
    try:
        dns_event_queue.put_nowait(event)
    except queue.Full:
        pass  # dashboard not draining (e.g. tab closed) — drop instead of eating RAM


class DNSSniffer:
    """Captures DNS queries for ONE segment on ONE interface."""

    def __init__(self, own_ip, subnet, segment="laptop", iface=None, prefer="auto"):
        self.own_ip = own_ip
        self.subnet = subnet
        self.segment = segment
        self.iface = iface
        self.prefer = prefer
        self.backend = None
        self.error = None
        self.captured = 0
        self._stop = threading.Event()
        self._thread = None
        self._sock = None
        self._sock_lock = threading.Lock()
        self._scapy = None

    # ------------------------------------------------------------ public
    def start(self):
        if self.is_alive():
            return True
        self._stop.clear()
        self.error = None
        errors = []
        for name in self._backend_order():
            try:
                getattr(self, f"_start_{name.replace('-', '_')}")()
                self.backend = name
                return True
            except Exception as e:  # try the next backend
                errors.append(f"{name}: {e}")
        self.backend = None
        self.error = " | ".join(errors) or "No capture method is available on this system."
        return False

    def stop(self):
        self._stop.set()
        if self._scapy is not None:
            try:
                self._scapy.stop()
            except Exception:
                pass
            self._scapy = None
        self._close_socket()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=2.0)  # recv() times out every 1 s

    def _close_socket(self):
        with self._sock_lock:
            sock, self._sock = self._sock, None
        if sock is None:
            return
        try:
            if sys.platform == "win32":
                sock.ioctl(SIO_RCVALL, RCVALL_OFF)
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass

    def is_running(self):
        return self.is_alive()

    def is_alive(self):
        if self._scapy is not None:
            t = getattr(self._scapy, "thread", None)
            return t is not None and t.is_alive()
        return self._thread is not None and self._thread.is_alive() and not self._stop.is_set()

    # ---------------------------------------------------------- internals
    def _backend_order(self):
        if sys.platform == "win32":
            order = ["windows-raw", "windows-dnscache", "scapy-npcap"]
        elif sys.platform.startswith("linux"):
            order = ["linux-raw", "scapy-npcap"]
        else:
            order = ["scapy-npcap"]
        if self.prefer in order:
            order.remove(self.prefer)
            order.insert(0, self.prefer)
        return order

    def _handle_packet_bytes(self, data):
        parsed = parse_ipv4_dns_query(data)
        if parsed and allowed_source(self.segment, parsed["src_ip"], self.own_ip, self.subnet):
            self.captured += 1
            _enqueue(_make_event(parsed, self.segment))

    def _recv_loop(self):
        sock = self._sock
        while not self._stop.is_set():
            try:
                data = sock.recv(65535)
            except socket.timeout:
                continue
            except OSError as e:
                if not self._stop.is_set():
                    self.error = f"Capture stopped: {e}"
                break
            self._handle_packet_bytes(data)
        # Thread is ending (stop or error): release the raw socket right away
        # instead of leaving an open handle with SIO_RCVALL still enabled.
        self._close_socket()

    def _start_windows_raw(self):
        if sys.platform != "win32":
            raise RuntimeError("Windows only")
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        except PermissionError:
            raise RuntimeError("needs 'Run as administrator'")
        try:
            s.bind((self.own_ip, 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            s.ioctl(SIO_RCVALL, RCVALL_IPLEVEL)
            s.settimeout(1.0)
        except Exception:
            s.close()
            raise
        self._sock = s
        self._thread = threading.Thread(target=self._recv_loop, name=f"dns-{self.segment}", daemon=True)
        self._thread.start()

    def _start_windows_dnscache(self, interval=10.0):
        """No-admin fallback for THIS PC only: poll Windows' own DNS cache."""
        if sys.platform != "win32":
            raise RuntimeError("Windows only")
        if self.segment != "laptop":
            raise RuntimeError("the DNS cache only shows this PC's lookups, not hotspot devices")
        from dnscache import read_dns_cache
        first = read_dns_cache()  # raises if it can't be read

        def loop(seen):
            self._emit_names(seen)
            while not self._stop.wait(interval):
                try:
                    names = read_dns_cache()
                except Exception as e:  # keep going; one failed poll is not fatal
                    self.error = f"DNS cache read failed: {e}"
                    continue
                self.error = None
                self._emit_names(names - seen)
                seen = names  # a name that expired and comes back is a new lookup

        self._thread = threading.Thread(target=loop, args=(first,), name=f"dnscache-{self.segment}",
                                        daemon=True)
        self._thread.start()

    def _emit_names(self, names):
        ts = datetime.now().isoformat(timespec="seconds")
        for name in sorted(names):
            self.captured += 1
            _enqueue({"src_ip": self.own_ip, "dst_ip": "", "domain": name,
                      "segment": self.segment, "timestamp": ts})

    def _start_linux_raw(self):
        if not sys.platform.startswith("linux"):
            raise RuntimeError("Linux only")
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
        except PermissionError:
            raise RuntimeError("needs root (sudo)")
        if self.iface:
            s.bind((self.iface, 0))
        s.settimeout(1.0)
        self._sock = s
        self._thread = threading.Thread(target=self._recv_loop, name=f"dns-{self.segment}", daemon=True)
        self._thread.start()

    def _start_scapy_npcap(self):
        from discovery import npcap_available, npcap_enabled
        if not npcap_enabled():
            raise RuntimeError("Npcap capture is turned off (set NETSIGHT_USE_NPCAP=1 to allow it)")
        if not npcap_available():
            raise RuntimeError("Npcap is not installed (optional)")
        from scapy.all import AsyncSniffer, IP, UDP, raw  # optional, imported only here
        if self.segment == "laptop":
            bpf = f"udp dst port 53 and src host {self.own_ip}"
        else:
            bpf = f"udp dst port 53 and src net {self.subnet} and not src host {self.own_ip}"

        def on_packet(pkt):
            if pkt.haslayer(IP) and pkt.haslayer(UDP):
                self._handle_packet_bytes(raw(pkt[IP]))

        self._scapy = AsyncSniffer(iface=self.iface, filter=bpf, prn=on_packet,
                                   store=False, promisc=False)
        self._scapy.start()


# ----------------------------------------------------------- NAT de-duplication

class NatDeduper:
    """
    Windows Mobile Hotspot (ICS) forwards a hotspot client's DNS query out of
    the laptop's Wi-Fi adapter with the LAPTOP's IP as source, so the same
    lookup is seen twice: once on "hotspot" (correct) and once on "laptop".
    A laptop event is dropped if the same domain was seen on the hotspot within
    `window` seconds. Unlike the old version, it remembers hotspot lookups
    between dashboard refreshes, so echoes split across two refreshes are
    caught too.
    """

    def __init__(self, window=2.0, memory=2000):
        self.window = window
        self.recent = collections.deque(maxlen=memory)  # (datetime, domain)

    def filter(self, events):
        events = sorted(events, key=lambda e: e["timestamp"])
        for e in events:
            if e["segment"] == "hotspot":
                self.recent.append((datetime.fromisoformat(e["timestamp"]), e["domain"]))
        kept = []
        for e in events:
            if e["segment"] == "laptop":
                ts = datetime.fromisoformat(e["timestamp"])
                if any(d == e["domain"] and abs((ts - t).total_seconds()) <= self.window
                       for t, d in self.recent):
                    continue
            kept.append(e)
        return kept


def drain_queue(max_items=1000):
    events = []
    for _ in range(max_items):
        try:
            events.append(dns_event_queue.get_nowait())
        except queue.Empty:
            break
    return events


if __name__ == "__main__":
    import time
    from discovery import detect_networks
    net = detect_networks()["laptop"]
    if not net:
        sys.exit("No network detected.")
    sn = DNSSniffer(own_ip=net["ip"], subnet=net["real_subnet"], segment="laptop", iface=net["name"])
    if not sn.start():
        sys.exit(f"Could not start: {sn.error}")
    print(f"Capturing this PC's DNS lookups with {sn.backend} (Ctrl+C to stop)...")
    try:
        while True:
            time.sleep(2)
            for e in drain_queue():
                print(f"[{e['timestamp']}] {e['src_ip']} -> {e['domain']}")
    except KeyboardInterrupt:
        sn.stop()
