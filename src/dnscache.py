"""
Read THIS PC's DNS cache (`ipconfig /displaydns`) — real lookups, no admin, no driver.

Used by the live monitor when the app is NOT running as administrator (the raw
socket needs admin). Some Windows versions allow this without admin; newer
Windows 11 builds (tested: build 26300) refuse with "requires elevation", in
which case the monitor reports that it needs admin. Windows keeps every name this PC resolved in its DNS
client cache until the record's TTL runs out, so polling the cache and noting
names that newly appear gives the domains this PC looked up.

Limits (shown honestly in the dashboard):
  * timestamps are "seen at the next poll" (every ~10 s), not exact;
  * it covers this PC only, never other devices;
  * a name looked up again while still cached is not seen a second time;
  * browsers using Secure DNS (DNS-over-HTTPS) bypass the Windows cache.
"""
import ipaddress
import re
import subprocess
import sys

from gateway_utils import CREATE_NO_WINDOW

_DASHES = re.compile(r"^-{8,}$")
_IP_AFTER_COLON = re.compile(r":\s*([0-9a-fA-F:.]+)\s*$")
_NAME = re.compile(r"^[a-z0-9_.-]+\.[a-z0-9_-]+$", re.IGNORECASE)


def _is_block_address(text):
    """0.0.0.0 / loopback answers come from hosts-file blocklists, not real lookups."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return ip.is_unspecified or ip.is_loopback


def parse_displaydns(output):
    """
    -> set of domain names in the cache.
    The record header looks like:
        www.youtube.com
        ----------------------------------------
    and the field names below it are translated on non-English Windows, so only
    the header layout and the IP values are relied on.
    """
    lines = [ln.strip() for ln in (output or "").splitlines()]
    names, current, answers = set(), None, []

    def finish():
        if current and _NAME.match(current) and not current.endswith(".arpa"):
            flags = [f for f in answers if f is not None]
            if not flags or not all(flags):  # skip names that only map to 0.0.0.0/127.x
                names.add(current.lower().rstrip("."))

    for i, line in enumerate(lines):
        if i + 1 < len(lines) and _DASHES.match(lines[i + 1]) and line and " " not in line:
            finish()
            current, answers = line, []
            continue
        m = _IP_AFTER_COLON.search(line)
        if current and m:
            answers.append(_is_block_address(m.group(1)))
    finish()
    return names


def read_dns_cache(timeout=10):
    if sys.platform != "win32":
        raise RuntimeError("Windows only")
    out = subprocess.run(["ipconfig", "/displaydns"], capture_output=True, text=True,
                         timeout=timeout, creationflags=CREATE_NO_WINDOW, errors="ignore")
    if out.returncode != 0:
        # Newer Windows 11 builds answer "The requested operation requires
        # elevation." (exit code 1) for non-admin users. Report it instead of
        # pretending the monitor is running with an empty cache.
        msg = (out.stdout or out.stderr or "").strip().splitlines()
        raise RuntimeError("Windows only lets administrators read the DNS cache on this PC"
                           + (f" ({msg[0]})" if msg else f" (exit code {out.returncode})"))
    return parse_displaydns(out.stdout)
