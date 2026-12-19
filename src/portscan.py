"""
nmap-style TCP port & service scan, in pure Python.

Uses a normal TCP "connect" scan (the same as `nmap -sT`): for each port it
tries to open a connection. If the device accepts, the port is open. This
needs no driver, no raw packets and no admin rights.

For open ports it then makes one light, polite attempt to identify the
service: it reads the greeting some services send (SSH, FTP, SMTP ...), or
sends a single HTTP HEAD request and reads the "Server:" header. It never
logs in, never sends exploits and never tries passwords.

Only scan devices on networks you own or have permission to scan.
"""
import concurrent.futures
import re
import socket
import ssl

# port -> service name (the usual meaning; a device can run anything on any port)
COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 389: "ldap", 443: "https", 445: "microsoft-ds (SMB)", 465: "smtps",
    515: "printer (LPD)", 548: "afp", 554: "rtsp (camera/stream)", 587: "smtp-submission",
    631: "ipp (printer)", 873: "rsync", 993: "imaps", 995: "pop3s", 1080: "socks",
    1433: "mssql", 1723: "pptp", 1883: "mqtt", 2049: "nfs", 3000: "http-dev",
    3306: "mysql", 3389: "rdp (Remote Desktop)", 5000: "upnp / http-dev", 5060: "sip",
    5222: "xmpp", 5357: "wsdapi", 5432: "postgresql", 5555: "adb (Android debug)",
    5900: "vnc", 6379: "redis", 7000: "airplay", 8000: "http-alt", 8008: "http (Chromecast)",
    8009: "cast (Chromecast)", 8080: "http-proxy", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9100: "jetdirect (printer)", 27017: "mongodb", 49152: "upnp",
    62078: "iphone-sync (lockdownd)",
}

PROFILES = {
    "Quick (20 ports)": [21, 22, 23, 53, 80, 135, 139, 443, 445, 554, 3389, 5000,
                         5555, 5900, 8008, 8009, 8080, 8443, 9100, 62078],
    "Common (55 ports)": sorted(COMMON_PORTS),
}

HTTP_PORTS = {80, 3000, 5000, 8000, 8008, 8080, 8888, 9000, 49152}
TLS_PORTS = {443, 8443}
GREETING_PORTS = {21, 22, 23, 25, 110, 143, 587, 3306, 5900, 6379}

MAX_PORTS = 1024


def parse_port_spec(spec):
    """'22,80,8000-8100' -> sorted list of ports (1-65535), at most MAX_PORTS."""
    ports = set()
    for part in (spec or "").replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            a, b = int(a), int(b)
            if a > b:
                a, b = b, a
            ports.update(range(max(1, a), min(65535, b) + 1))
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)[:MAX_PORTS]


def clean_text(raw, limit=80):
    """Make a banner safe to show: printable ASCII only, one line, short."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    text = re.sub(r"[^\x20-\x7e]+", " ", raw or "").strip()
    return text[:limit]


def _http_server_header(sock, host):
    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: NetSight-AI\r\n\r\n".encode())
    data = sock.recv(1024).decode("latin-1", errors="replace")
    m = re.search(r"^server:\s*(.+)$", data, re.IGNORECASE | re.MULTILINE)
    if m:
        return clean_text(m.group(1))
    first = data.split("\r\n", 1)[0]
    return clean_text(first) if first.startswith("HTTP/") else ""


def grab_banner(ip, port, timeout=1.5):
    """One short, read-only look at what is listening. Returns '' if nothing."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port in TLS_PORTS:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE  # local devices use self-signed certs
                with ctx.wrap_socket(sock, server_hostname=ip) as tls:
                    return _http_server_header(tls, ip) or f"TLS ({tls.version()})"
            if port in HTTP_PORTS:
                return _http_server_header(sock, ip)
            if port in GREETING_PORTS:
                return clean_text(sock.recv(256))
    except Exception:
        return ""
    return ""


def guess_service(port, banner):
    b = (banner or "").lower()
    if b.startswith("ssh-"):
        return "ssh"
    if "http/" in b or "server" in b or any(s in b for s in ("nginx", "apache", "iis", "lighttpd")):
        return "https" if port in TLS_PORTS else "http"
    if b.startswith("220") and "ftp" in b:
        return "ftp"
    if b.startswith("220"):
        return "smtp/ftp"
    if b.startswith("rfb"):
        return "vnc"
    return COMMON_PORTS.get(port, "unknown")


def is_port_open(ip, port, timeout=0.6):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, port)) == 0
    except Exception:
        return False
    finally:
        s.close()


def scan_host(ip, ports, timeout=0.6, grab=True, max_workers=50):
    """Scan one host. Returns [{port, service, banner}] for open ports."""
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        for port, is_open in zip(ports, ex.map(lambda p: is_port_open(ip, p, timeout), ports)):
            if is_open:
                open_ports.append(port)
    results = []
    for port in open_ports:
        banner = grab_banner(ip, port) if grab else ""
        results.append({"port": port, "service": guess_service(port, banner), "banner": banner})
    return results


def scan_hosts(ips, ports, timeout=0.6, grab=True, progress=None):
    """Scan several hosts (a few at a time). Returns {ip: [open port dicts]}."""
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futures = {ex.submit(scan_host, ip, ports, timeout, grab): ip for ip in ips}
        for i, f in enumerate(concurrent.futures.as_completed(futures), 1):
            ip = futures[f]
            try:
                results[ip] = f.result()
            except Exception:
                results[ip] = []
            if progress:
                progress(i, len(ips), ip)
    return results
