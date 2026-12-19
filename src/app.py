"""NetSight-AI dashboard (Streamlit)."""
import threading
from datetime import datetime

import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

from ai_diagnostics import ai_configured, try_generate_report
from database import (clear_all_data, get_all_devices, get_all_dns_events, get_dns_event_count,
                      get_ports, init_db, insert_dns_events_batch, save_discovery_result,
                      save_port_results)
from discovery import detect_networks, discover_devices, npcap_available, npcap_enabled
from gateway_utils import check_admin_privileges
from portscan import PROFILES, parse_port_spec, scan_hosts
from sitefilter import classify, config_path, reload_rules
from sniffer import DNSSniffer, NatDeduper, drain_queue
from topology import TYPE_STYLE, aggregate_sites, device_type, generate_topology_html

st.set_page_config(page_title="NetSight-AI", layout="wide", page_icon="🛰️")

st.markdown("""
<style>
  .block-container {padding-top: 1.6rem; max-width: 1400px;}
  .ns-hero {padding: 18px 22px; margin-bottom: 14px; border-radius: 16px;
            border: 1px solid #1f2a44;
            background: radial-gradient(circle at 12% 0%, #0e3a4a 0%, #0b1222 45%, #0a0f1c 100%);}
  .ns-title {font-size: 30px; font-weight: 750; letter-spacing: .3px; color: #f8fafc;}
  .ns-title span {background: linear-gradient(90deg,#22d3ee,#60a5fa,#a78bfa);
                  -webkit-background-clip: text; background-clip: text; color: transparent;}
  .ns-sub {color:#8b9bb8; font-size:14px; margin: 2px 0 10px 0;}
  .ns-chip {display:inline-block;padding:3px 10px;margin:0 6px 4px 0;border-radius:999px;
            font-size:12.5px;border:1px solid #2b3a5c;background:#0b1222;color:#cbd5e1}
  .ns-ok {border-color:#14532d;color:#86efac} .ns-warn {border-color:#713f12;color:#fde68a}
  [data-testid="stMetric"] {background:#0f172a; border:1px solid #1f2a44; border-radius:14px;
                            padding:12px 16px;}
  [data-testid="stMetricValue"] {color:#f8fafc;}
  [data-testid="stMetricLabel"] p {color:#8b9bb8; text-transform:uppercase; letter-spacing:.8px;
                                   font-size:12px;}
  .stButton button {border-radius:10px; font-weight:600; transition: transform .08s ease;}
  .stButton button:hover {transform: translateY(-1px);}
  .stButton button[kind="primary"], button[data-testid="stBaseButton-primary"] {
      background: linear-gradient(135deg,#06b6d4,#3b82f6); border: 0; color: #fff;}
  [data-testid="stSidebar"] {background: #0a0f1c; border-right: 1px solid #1a2440;}
  [data-testid="stSidebar"] h4 {color:#cbd5e1; margin-top: .6rem;}
</style>""", unsafe_allow_html=True)

init_db()


# ------------------------------------------------------------ shared state

class Monitor:
    """One DNS monitor for the whole app (not one per browser tab)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.sniffers = {}
        self.dedupe = NatDeduper()

    def start(self, segment, net):
        with self.lock:
            old = self.sniffers.get(segment)
            if old and old.is_alive():
                return old
            if old:
                old.stop()  # release the dead monitor's socket before replacing it
            sn = DNSSniffer(own_ip=net["ip"], subnet=net["real_subnet"], segment=segment, iface=net["name"])
            sn.start()
            self.sniffers[segment] = sn
            return sn

    def stop_all(self):
        with self.lock:
            for sn in self.sniffers.values():
                sn.stop()
            self.sniffers.clear()

    def status(self, segment):
        sn = self.sniffers.get(segment)
        if sn is None:
            return "off", None
        if sn.is_alive():
            return "on", sn
        return "error", sn


@st.cache_resource
def get_monitor():
    return Monitor()


class ScanJob:
    def __init__(self):
        self.lock = threading.Lock()
        self.thread = None
        self.log = []
        self.summary = {}
        self.finished_at = None
        self.progress = 0.0

    def running(self):
        return self.thread is not None and self.thread.is_alive()

    def start(self, nets, ports):
        if self.running():
            return
        self.log, self.summary, self.progress = [], {}, 0.0
        self.thread = threading.Thread(target=self._run, args=(nets, ports), daemon=True)
        self.thread.start()

    def _say(self, msg):
        with self.lock:
            self.log.append(msg)

    def _run(self, nets, ports):
        try:
            for seg, net in nets:
                label = "Your network" if seg == "laptop" else "Your hotspot"
                self._say(f"**{label}** ({net['subnet']})")
                self.progress = 0.0
                result = discover_devices(net, seg, progress=lambda m: self._say(f"• {m}"))
                save_discovery_result(result)
                summary = {"found": result["others_found"], "peers": result["peers_found"],
                           "ports": 0, "note": result.get("scan_note")}
                if ports:
                    targets = [d["ip"] for d in result["devices"]]
                    self._say(f"• Port scan: {len(ports)} ports on {len(targets)} host(s) ...")

                    def prog(i, n, ip):
                        self.progress = i / n
                    res = scan_hosts(targets, ports, progress=prog)
                    save_port_results(seg, res)
                    summary["ports"] = sum(len(v) for v in res.values())
                self.summary[seg] = summary
                self._say(f"✅ {summary['found']} other device(s), {summary['ports']} open port(s)")
        except Exception as e:
            self._say(f"❌ Scan failed: {e}")
        finally:
            self.finished_at = datetime.now().strftime("%H:%M:%S")


@st.cache_resource
def get_scan_job():
    return ScanJob()


@st.cache_data(ttl=20, show_spinner=False)
def cached_networks():
    return detect_networks()


monitor = get_monitor()
networks = cached_networks()
is_admin = check_admin_privileges()
has_npcap = npcap_available()

for key, default in {"ai_report": None, "ai_error": None, "scan_summary": {}, "last_scan": None}.items():
    st.session_state.setdefault(key, default)

# store any DNS events captured since the last refresh
events = drain_queue(2000)
if events:
    insert_dns_events_batch(monitor.dedupe.filter(events))


# ---------------------------------------------------------------- sidebar

with st.sidebar:
    st.markdown("## 🛰️ NetSight-AI")
    st.caption("See your network: devices, open ports, and what your own PC and hotspot reach.")

    st.markdown("#### Networks")
    lap, hot = networks.get("laptop"), networks.get("hotspot")
    if lap:
        st.success(f"💻 **{lap['name']}** · {lap['ip']}\n\nScanning {lap['subnet']} · gateway {lap.get('gateway') or 'unknown'}")
        if lap.get("scan_note"):
            st.caption(lap["scan_note"])
    else:
        st.warning("💻 No network connection found.")
    if hot:
        st.success(f"📡 **Mobile Hotspot** · {hot['ip']} ({hot['subnet']})")
    else:
        st.caption("📡 Mobile Hotspot is off. Turn it on in Windows Settings to see devices that join it.")

    st.markdown("#### Scan")
    # Off by default: a port scan of other people's devices can break the rules
    # of university / office / public networks. Turn it on only on your own network.
    profile = st.selectbox("Port scan", ["Off"] + list(PROFILES) + ["Custom…"], index=0,
                           help="TCP connect scan, like `nmap -sT`. Only scan networks you own or may scan.")
    if profile != "Off":
        st.caption("⚠️ Only port-scan your own network (home router or your hotspot). "
                   "University, office and public Wi-Fi rules usually forbid it.")
    custom = ""
    if profile == "Custom…":
        custom = st.text_input("Ports", "22,80,443,8000-8100", help="Comma list and ranges, max 1024 ports.")
    scan_clicked = st.button("🔍 Scan now", type="primary", width="stretch",
                             disabled=not (lap or hot) or get_scan_job().running())

    st.markdown("#### Live sites & apps")
    st.caption("Only for **this PC** and devices **connected to this PC's hotspot**. "
               "Other people's browsing on shared Wi-Fi is never captured.")
    any_on = any(monitor.status(s)[0] == "on" for s in ("laptop", "hotspot"))
    if not any_on:
        if st.button("▶️ Start live monitor", width="stretch", disabled=not (lap or hot)):
            for seg, net in (("laptop", lap), ("hotspot", hot)):
                if net:
                    monitor.start(seg, net)
            st.rerun()
    else:
        if st.button("⏹️ Stop live monitor", width="stretch"):
            monitor.stop_all()
            st.rerun()
    if not is_admin:
        st.caption("ℹ️ Not administrator. The live monitor needs **Run as administrator** for hotspot devices, "
                   "and on newer Windows 11 builds also for this PC (older builds let it read the Windows DNS "
                   "cache without admin, with ~10 s timing). No Npcap or other driver is needed either way.")

    site_mode_label = st.radio("Show", ["Real sites & apps", "Everything (incl. CDN / telemetry)"],
                               index=0, horizontal=False)
    site_mode = "real" if site_mode_label.startswith("Real") else "all"
    show_offline = st.checkbox("Show offline devices", value=False)

    st.markdown("#### View")
    auto_refresh = st.checkbox("Auto-refresh every 5 s (while live monitor runs)", value=True)
    if st.button("🔄 Refresh now", width="stretch"):
        cached_networks.clear()
        reload_rules()
        st.rerun()
    with st.expander("Edit site/app rules"):
        st.caption("Which domains count as which app, and which are hidden as background noise:")
        st.code(config_path(), language=None)
        st.caption("Edit that file, then press Refresh now.")
    if st.button("🗑️ Clear all data", width="stretch"):
        clear_all_data()
        st.session_state.ai_report = None
        st.session_state.scan_summary = {}
        st.rerun()

# ------------------------------------------------------------------ scan
# The scan runs in a background thread so that auto-refresh (or the user
# clicking around) can never interrupt it halfway.

job = get_scan_job()

if scan_clicked and not job.running():
    if profile == "Off":
        scan_ports = []
    elif profile == "Custom…":
        try:
            scan_ports = parse_port_spec(custom)
        except ValueError:
            scan_ports = None
            st.sidebar.error("Couldn't read that port list.")
    else:
        scan_ports = PROFILES[profile]
    if scan_ports is not None:
        job.start([(s, n) for s, n in (("laptop", lap), ("hotspot", hot)) if n], scan_ports)

if job.running():
    with st.status("Scanning…", expanded=True):
        for line in list(job.log)[-8:]:
            st.write(line)
        if job.progress:
            st.progress(job.progress, text="Port scan")
elif job.finished_at:
    st.session_state.scan_summary = job.summary
    st.session_state.last_scan = job.finished_at



# ----------------------------------------------------------------- header

BACKEND_LABELS = {
    "windows-raw": "Windows raw socket (exact, admin)",
    "windows-dnscache": "Windows DNS cache (no admin, ~10 s timing)",
    "scapy-npcap": "Npcap",
    "linux-raw": "raw socket",
}

chips = [
    ("Administrator" if is_admin else "Not administrator", "ns-ok" if is_admin else "ns-warn"),
    ("Npcap enabled (NETSIGHT_USE_NPCAP=1)" if npcap_enabled() and has_npcap
     else "No driver used (built-in Windows features only)", "ns-ok"),
]
for seg, name in (("laptop", "PC monitor"), ("hotspot", "Hotspot monitor")):
    state, sn = monitor.status(seg)
    if state == "on":
        chips.append((f"{name}: live via {BACKEND_LABELS.get(sn.backend, sn.backend)}", "ns-ok"))
    elif state == "error":
        chips.append((f"{name}: stopped", "ns-warn"))
if st.session_state.last_scan:
    chips.append((f"Last scan {st.session_state.last_scan}", ""))

st.markdown(
    '<div class="ns-hero"><div class="ns-title">🛰️ <span>NetSight-AI</span></div>'
    '<div class="ns-sub">Live network map · device discovery · nmap-style port scan · '
    'sites & apps for this PC and its hotspot</div>'
    + "".join(f'<span class="ns-chip {c}">{t}</span>' for t, c in chips)
    + "</div>", unsafe_allow_html=True)

for seg in ("laptop", "hotspot"):
    state, sn = monitor.status(seg)
    if state == "error" and sn is not None and sn.error:
        if not is_admin:
            who = "hotspot devices'" if seg == "hotspot" else "this PC's"
            st.warning(f"The live monitor for {who} sites & apps needs **Run as administrator** "
                       "(Windows only lets admin programs read DNS traffic or the DNS cache here). "
                       "Close the app and start it again with right-click → Run as administrator.")
            with st.expander("Technical details"):
                st.code(sn.error)
        else:
            hint = " Try starting the app with right-click → **Run as administrator**." if not is_admin else ""
            st.error(f"Live monitor ({'this PC' if seg == 'laptop' else 'hotspot'}) couldn't run: "
                     f"{sn.error}.{hint}")


# --------------------------------------------------------------- sections

ISOLATION_HELP = """
**No other devices were found (only this PC and the router).** That usually isn't a bug. Common reasons:

- **University, office, café and hotel Wi-Fi** use *client isolation*: the access point refuses to pass
  traffic between users, so no scanner can see other devices. nmap hits exactly the same wall.
- **WPA2/WPA3-Enterprise** networks (where everyone signs in with their own ID and password) give every
  user a separate encryption key, so their traffic is unreadable to others by design.
- Phones and Windows PCs often **ignore ping** and hide until they talk on the network.

What works: your **home router network**, or turn on **Windows Mobile Hotspot** and connect your phone to it.
"""


def device_rows(devices, ports_by_ip):
    rows = []
    for d in devices:
        ports = ports_by_ip.get(d["ip"], [])
        kind = device_type(d, ports)
        role = "🏠 Gateway" if d.get("is_gateway") else ("⭐ This PC" if d.get("is_self") else "")
        rows.append({
            "Type": TYPE_STYLE[kind][0], "IP": d["ip"], "Role": role,
            "Name": d.get("hostname") or "", "Vendor": d.get("vendor") or "",
            "MAC": d.get("mac") or "", "OS guess": d.get("os_guess") or "",
            "Open ports": ", ".join(f"{p['port']} {p['service']}" for p in ports),
            "Status": d.get("status"), "Last seen": d.get("last_seen"),
        })
    return pd.DataFrame(rows)


def render_segment(seg, net):
    if net is None:
        if seg == "hotspot":
            st.info("Mobile Hotspot is off. Turn it on in **Settings → Network & internet → Mobile hotspot**, "
                    "connect your phone to it, then press **Scan now**. You'll see the phone, its open ports, "
                    "and the apps it reaches.")
        else:
            st.warning("No network connection found on this PC.")
        return

    devices = get_all_devices(seg, online_only=not show_offline)
    ports_by_ip = get_ports(seg)
    dns = get_all_dns_events(limit=3000, segment=seg)
    online = [d for d in devices if d.get("status") == "Online"]
    sites = aggregate_sites(dns, mode=site_mode)
    site_totals = {}  # label -> visits (lookups < 5 min apart = one visit)
    for per in sites.values():
        for label, s in per.items():
            site_totals[label] = site_totals.get(label, 0) + s["visits"]

    c = st.columns(4)
    c[0].metric("Devices online", len(online))
    c[1].metric("Open ports", sum(len(ports_by_ip.get(d["ip"], [])) for d in online))
    c[2].metric("Sites & apps seen", len(site_totals))
    c[3].metric("DNS lookups logged", get_dns_event_count(seg))

    summary = st.session_state.scan_summary.get(seg)
    if summary and summary.get("peers", summary["found"]) == 0:
        st.warning(ISOLATION_HELP if seg == "laptop" else
                   "No devices are connected to your hotspot yet. Connect your phone to it and scan again.")
    if summary and summary.get("note"):
        st.caption(f"ℹ️ {summary['note']}")

    empty = ("No devices yet. Press “Scan now” in the sidebar." if not devices
             else "")
    html, stats = generate_topology_html(devices, ports_by_ip, dns, site_mode=site_mode,
                                         show_offline=show_offline, empty_message=empty)
    st.iframe(html, height=640)
    st.caption("Drag to move · scroll to zoom · hover a node for details · "
               "yellow dashed links = active in the last 2 minutes")

    left, right = st.columns([3, 2])
    with left:
        st.markdown("##### 📋 Devices")
        if devices:
            st.dataframe(device_rows(devices, ports_by_ip), hide_index=True, width="stretch")
        else:
            st.caption("Nothing scanned yet.")
    with right:
        st.markdown("##### ⚡ Live activity")
        feed = []
        names = {d["ip"]: (d.get("hostname") or d.get("vendor") or d["ip"]) for d in devices}
        for e in dns[:400]:
            label, kind = classify(e["domain"])
            if kind == "background" and site_mode != "all":
                continue
            feed.append({"Time": e["timestamp"][11:19], "Device": names.get(e["src_ip"], e["src_ip"]),
                         "Site / app": label})
            if len(feed) >= 30:
                break
        if feed:
            st.dataframe(pd.DataFrame(feed), hide_index=True, width="stretch", height=300)
        else:
            st.caption("Start the live monitor (sidebar) to see the sites and apps this "
                       + ("PC" if seg == "laptop" else "hotspot's devices") + " reach.")
        if site_totals:
            st.markdown("##### 🏆 Top sites & apps")
            top = pd.DataFrame(sorted(site_totals.items(), key=lambda kv: kv[1], reverse=True)[:12],
                               columns=["Site / app", "Visits"]).set_index("Site / app")
            st.bar_chart(top, horizontal=True, height=320)


# A radio instead of st.tabs: st.tabs builds every tab on every refresh, which
# meant two full network maps (each ~0.5 MB of HTML) re-rendered every few
# seconds. Now only the view you are looking at is built.
VIEWS = ["💻 My network", "📡 My hotspot", "🤖 AI report", "ℹ️ What it can see"]
view = st.segmented_control("View", VIEWS, default=VIEWS[0], label_visibility="collapsed",
                            key="view") or VIEWS[0]

# Auto-refresh only where live data is shown. A refresh restarts the script,
# so on the AI report tab it would cancel a report that is still being written.
if view in VIEWS[:2]:
    if job.running():
        st_autorefresh(interval=1500, key="scan_refresh")
    elif auto_refresh and any_on:
        # only while the live monitor collects data; otherwise nothing changes
        st_autorefresh(interval=5000, key="autorefresh")

if view.endswith("My network"):
    render_segment("laptop", networks.get("laptop"))
elif view.endswith("My hotspot"):
    render_segment("hotspot", networks.get("hotspot"))
elif view.endswith("AI report"):
    st.markdown("An AI-written health check of your scan: risky open ports, what's on the network, advice.")
    key_override = st.text_input("API key for this session (optional)", type="password",
                                 help="Not saved anywhere. Or put GOOGLE_API_KEY=... in a .env file next to the app.")
    overrides = {"google_key": key_override} if key_override else {}
    if not ai_configured(overrides):
        st.caption("No API key found — you'll get a plain summary instead of an AI report.")
    if st.button("🤖 Generate report"):
        with st.spinner("Writing report…"):
            st.session_state.ai_report, st.session_state.ai_error = try_generate_report(overrides)
    if st.session_state.ai_report:
        st.markdown(st.session_state.ai_report)
    if st.session_state.ai_error:
        with st.expander("Error details"):
            st.code(st.session_state.ai_error)

else:
    st.markdown("""
### What NetSight-AI can see
- **Devices on your network**: IP, MAC address, manufacturer, name, and a rough OS guess (from ping TTL).
- **Open ports and services** on those devices (TCP connect scan, like `nmap -sT`), with a short
  read-only look at the service banner.
- **Sites and apps** reached by **this PC**, and by **devices connected to this PC's Mobile Hotspot**
  (they chose to join it, and their traffic already goes through this PC).

### What it cannot see — on purpose
- **Other people's browsing on shared Wi-Fi.** It never captures it, never puts the adapter in
  promiscuous mode, and never does ARP spoofing or man-in-the-middle tricks.
- **Devices on university / enterprise Wi-Fi**: client isolation and per-user encryption block every
  scanner, nmap included.
- **Lookups done with Secure DNS (DNS-over-HTTPS)** in Chrome/Edge/Firefox. Turn it off in the browser
  settings if you want your own browsing to appear.

- **Websites of a phone on your router's Wi-Fi**: its traffic goes phone → router, never through this PC.
  Connect the phone to **this PC's Mobile Hotspot** instead, and its apps appear.

### Permissions
- Scanning, device names, the map and the port scan work as a normal user.
- The live sites & apps monitor needs **Run as administrator** (Windows' own raw socket in IP-level
  mode). No Npcap or any other driver is installed or used.
""")
