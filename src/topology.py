"""
The live network map.

Builds one self-contained HTML page (vis-network bundled inline, works
offline) that shows:
  * the gateway in the centre, every discovered device around it,
    each with an icon for its guessed type (router, phone, PC, printer, TV ...)
  * nmap-style port badges under each device ("22 ssh · 80 http")
  * for THIS PC and for clients of THIS PC's hotspot only: the real sites and
    apps they reached (YouTube, Facebook ...), drawn as app-style bubbles,
    with recently active links glowing

Security: every piece of text that came from the network (hostnames, banners,
domain names) is passed to the page as JSON and inserted with textContent,
never as HTML, so a device with a hostile name cannot inject script.
"""
import base64
import colorsys
import hashlib
import json
import os
from datetime import datetime, timedelta

from paths import resource_dir
from sitefilter import classify

_VIS_JS = None


def _vis_js():
    global _VIS_JS
    if _VIS_JS is None:
        with open(os.path.join(resource_dir(), "assets", "vis-network.min.js"), encoding="utf-8") as f:
            _VIS_JS = f.read()
    return _VIS_JS


# ---------------------------------------------------------------- device type

PHONE_VENDORS = ("samsung", "xiaomi", "oppo", "vivo", "realme", "huawei", "honor", "oneplus",
                 "motorola", "nokia", "tecno", "infinix", "itel", "transsion", "google", "zte mobile",
                 "symphony", "walton", "nothing")
NET_VENDORS = ("tp-link", "tplink", "tenda", "netgear", "mikrotik", "ubiquiti", "d-link", "dlink",
               "cisco", "linksys", "asus", "mercusys", "cudy", "zte", "huawei", "fiberhome", "aruba")
PRINTER_VENDORS = ("hewlett", "hp inc", "canon", "epson", "brother", "kyocera", "ricoh", "xerox", "lexmark")
CAMERA_VENDORS = ("hikvision", "dahua", "ezviz", "imou", "reolink", "wyze", "axis")
TV_VENDORS = ("lg electronics", "tcl", "sony", "hisense", "roku", "amazon technologies", "chromecast")

TYPE_STYLE = {
    "this-pc": ("This PC", "#22d3ee"),
    "router": ("Router / gateway", "#f43f5e"),
    "phone": ("Phone / tablet", "#a78bfa"),
    "computer": ("Computer", "#60a5fa"),
    "printer": ("Printer", "#fbbf24"),
    "tv": ("TV / cast device", "#f472b6"),
    "camera": ("Camera", "#fb923c"),
    "network": ("Network device", "#34d399"),
    "unknown": ("Unknown device", "#94a3b8"),
}


def device_type(d, ports=()):
    if d.get("is_self"):
        return "this-pc"
    if d.get("is_gateway"):
        return "router"
    v = (d.get("vendor") or "").lower()
    h = (d.get("hostname") or "").lower()
    os_g = (d.get("os_guess") or "").lower()
    p = {x["port"] for x in ports}
    if p & {9100, 631, 515} or any(k in v for k in PRINTER_VENDORS):
        return "printer"
    if 554 in p or any(k in v for k in CAMERA_VENDORS):
        return "camera"
    if p & {8008, 8009, 7000} or any(k in v for k in TV_VENDORS) or "tv" in h:
        return "tv"
    if 62078 in p or 5555 in p or any(k in h for k in ("iphone", "ipad", "android", "galaxy", "redmi", "phone")):
        return "phone"
    if p & {445, 139, 3389, 135} or "windows" in os_g or any(k in h for k in ("desktop-", "laptop-", "pc")):
        return "computer"
    if "apple" in v:
        return "phone" if not p & {22, 445, 548, 5900} else "computer"
    if any(k in v for k in NET_VENDORS):
        return "network"
    if any(k in v for k in PHONE_VENDORS) or "randomized" in v:
        return "phone"
    if "router" in os_g:
        return "network"
    return "unknown"


# --------------------------------------------------------------------- icons

ICON_PATHS = {
    "router": '<rect x="14" y="34" width="36" height="14" rx="3"/><path d="M22 34 L18 18 M42 34 L46 18"/><circle cx="23" cy="41" r="1.8" fill="#fff"/><circle cx="31" cy="41" r="1.8" fill="#fff"/>',
    "phone": '<rect x="22" y="12" width="20" height="40" rx="4"/><path d="M29 46 h6"/>',
    "computer": '<rect x="13" y="16" width="38" height="25" rx="2"/><path d="M26 49 h12 M32 41 v8"/>',
    "this-pc": '<rect x="15" y="18" width="34" height="22" rx="2"/><path d="M10 46 h44 l-4 -6 h-36 z"/>',
    "printer": '<rect x="21" y="13" width="22" height="12"/><rect x="13" y="25" width="38" height="16" rx="3"/><rect x="21" y="37" width="22" height="13"/>',
    "tv": '<rect x="11" y="16" width="42" height="27" rx="3"/><path d="M25 51 h14 M32 43 v8"/>',
    "camera": '<rect x="12" y="22" width="30" height="20" rx="4"/><path d="M42 28 l11 -6 v20 l-11 -6 z"/>',
    "network": '<rect x="12" y="24" width="40" height="16" rx="3"/><path d="M18 32 h4 M26 32 h4 M34 32 h4 M42 32 h4"/>',
    "unknown": '<path d="M25 25 a7 7 0 1 1 9 7 c-2 1 -2 2 -2 5"/><circle cx="32" cy="44" r="1.6" fill="#fff"/>',
}


def _data_uri(svg):
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()


def device_icon(kind):
    color = TYPE_STYLE.get(kind, TYPE_STYLE["unknown"])[1]
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">'
           f'<circle cx="32" cy="32" r="31" fill="{color}"/>'
           f'<g fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">'
           f'{ICON_PATHS.get(kind, ICON_PATHS["unknown"])}</g></svg>')
    return _data_uri(svg)


def service_color(name):
    h = int(hashlib.md5(name.encode()).hexdigest()[:6], 16) / 0xFFFFFF
    r, g, b = colorsys.hls_to_rgb(h, 0.55, 0.65)
    return "#%02x%02x%02x" % (int(r * 255), int(g * 255), int(b * 255))


def site_icon(name):
    letter = next((ch for ch in name if ch.isalnum()), "?").upper()
    letter = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}.get(letter, letter)
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">'
           f'<rect x="2" y="2" width="60" height="60" rx="16" fill="{service_color(name)}"/>'
           f'<text x="32" y="43" font-family="Segoe UI,Arial,sans-serif" font-size="30" font-weight="700" '
           f'text-anchor="middle" fill="#fff">{letter}</text></svg>')
    return _data_uri(svg)


# ---------------------------------------------------------------- the graph

def port_badge(ports, limit=4):
    if not ports:
        return ""
    shown = " · ".join(f"{p['port']}" for p in ports[:limit])
    more = f" +{len(ports) - limit}" if len(ports) > limit else ""
    return f"⦿ {shown}{more}"


VISIT_GAP = timedelta(minutes=5)


def count_visits(timestamps, gap=VISIT_GAP):
    """Number of separate uses: lookups less than `gap` apart are one visit.
    (Opening YouTube once makes dozens of DNS lookups; that is 1 visit.)"""
    visits, prev = 0, None
    for ts in sorted(timestamps):
        try:
            t = datetime.fromisoformat(ts)
        except ValueError:
            continue
        if prev is None or t - prev > gap:
            visits += 1
        prev = t
    return visits


def aggregate_sites(dns_events, mode="real", recent_minutes=2):
    """
    -> {src_ip: {label: {"count": lookups, "visits": n, "kind": k, "last": iso, "domains": set}}}
    mode "real": only known services and real-looking sites
    mode "all":  also CDN / API / telemetry ("background")
    """
    now = datetime.now()
    out = {}
    for e in dns_events:
        label, kind = classify(e["domain"])
        if kind == "background" and mode != "all":
            continue
        entry = out.setdefault(e["src_ip"], {}).setdefault(
            label, {"count": 0, "kind": kind, "last": "", "domains": set(), "_ts": []})
        entry["count"] += 1
        entry["domains"].add(e["domain"])
        entry["_ts"].append(e["timestamp"])
        if e["timestamp"] > entry["last"]:
            entry["last"] = e["timestamp"]
    for sites in out.values():
        for s in sites.values():
            s["visits"] = count_visits(s.pop("_ts"))
            try:
                s["recent"] = now - datetime.fromisoformat(s["last"]) <= timedelta(minutes=recent_minutes)
            except ValueError:
                s["recent"] = False
    return out


def build_graph(devices, ports_by_ip=None, dns_events=None, site_mode="real",
                max_sites_per_device=15, show_offline=False):
    """Returns (nodes, edges, stats) ready for the vis-network page."""
    ports_by_ip = ports_by_ip or {}
    dns_events = dns_events or []
    nodes, edges = [], []
    devices = [d for d in devices if show_offline or d.get("status") != "Offline"]

    hub = next((d for d in devices if d.get("is_gateway")), None) or next(
        (d for d in devices if d.get("is_self")), None)
    type_counts = {}

    for d in devices:
        ports = ports_by_ip.get(d["ip"], [])
        kind = device_type(d, ports)
        type_counts[kind] = type_counts.get(kind, 0) + 1
        name = d.get("hostname") or d.get("vendor") or "Unknown"
        badge = port_badge(ports)
        label = f"{d['ip']}\n{name[:28]}" + (f"\n{badge}" if badge else "")
        tip = [f"{TYPE_STYLE[kind][0]} — {d['ip']}",
               f"Name: {d.get('hostname') or '—'}",
               f"Vendor: {d.get('vendor') or 'Unknown'}",
               f"MAC: {d.get('mac') or '—'}",
               f"OS guess (TTL): {d.get('os_guess') or '—'}",
               f"Status: {d.get('status') or '—'}"]
        if ports:
            tip.append("Open ports:")
            tip += [f"  {p['port']}/tcp  {p['service']}" + (f"  — {p['banner']}" if p.get("banner") else "")
                    for p in ports]
        is_hub = hub is not None and d["ip"] == hub["ip"]
        nodes.append({
            "id": f"dev:{d['ip']}", "label": label, "tip": tip, "group": "device",
            "shape": "circularImage", "image": device_icon(kind),
            "size": 38 if is_hub else (30 if d.get("is_self") else 24),
            "offline": d.get("status") == "Offline",
            "color": TYPE_STYLE[kind][1], "kind": kind,
            "ports": len(ports), "search": f"{d['ip']} {name} {d.get('vendor', '')}".lower(),
        })
        if hub is not None and not is_hub:
            edges.append({"from": f"dev:{hub['ip']}", "to": f"dev:{d['ip']}", "kind": "lan"})

    # Sites: only for devices whose DNS we are allowed to see (filtered at capture)
    device_ips = {d["ip"] for d in devices}
    sites = aggregate_sites(dns_events, mode=site_mode)
    site_nodes = {}
    for src_ip, per_site in sites.items():
        if src_ip not in device_ips:
            continue
        top = sorted(per_site.items(), key=lambda kv: kv[1]["count"], reverse=True)[:max_sites_per_device]
        biggest = max((s["count"] for _l, s in top), default=1)
        for label, s in top:
            sid = f"site:{label}"
            node = site_nodes.get(sid)
            if node is None:
                node = {"id": sid, "label": label, "group": "site", "shape": "image",
                        "image": site_icon(label), "size": 14, "count": 0, "visits": 0, "kind": s["kind"],
                        "recent": False, "domains": set(), "search": label.lower()}
                site_nodes[sid] = node
            node["count"] += s["count"]
            node["visits"] += s["visits"]
            node["recent"] = node["recent"] or s["recent"]
            node["domains"] |= s["domains"]
            edges.append({"from": f"dev:{src_ip}", "to": sid, "kind": "site", "count": s["count"],
                          "recent": s["recent"], "weight": s["count"] / biggest})

    max_count = max((n["count"] for n in site_nodes.values()), default=1)
    for n in site_nodes.values():
        n["size"] = 14 + 14 * (n["count"] / max_count)
        kind_txt = {"service": "App / site", "site": "Website", "background": "Background service"}[n["kind"]]
        doms = sorted(n.pop("domains"))
        n["tip"] = [f"{n['label']}  ({kind_txt})", f"{n['visits']} visit(s) · {n['count']} DNS lookups"] + \
                   ["Domains:"] + [f"  {x}" for x in doms[:12]] + ([f"  … +{len(doms) - 12} more"] if len(doms) > 12 else [])
        nodes.append(n)

    stats = {
        "devices": len(devices),
        "open_ports": sum(len(ports_by_ip.get(d["ip"], [])) for d in devices),
        "sites": len(site_nodes),
        "types": type_counts,
    }
    return nodes, edges, stats


# ---------------------------------------------------------------- the page

PAGE = r"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<style>
  html,body{margin:0;height:100%;background:#070b14;color:#e2e8f0;font-family:"Segoe UI",Inter,Arial,sans-serif;overflow:hidden}
  #net{position:absolute;inset:0;background:radial-gradient(circle at 50% 45%,#111a2e 0%,#070b14 70%)}
  .grid{position:absolute;inset:0;pointer-events:none;background-image:linear-gradient(#1e293b22 1px,transparent 1px),linear-gradient(90deg,#1e293b22 1px,transparent 1px);background-size:40px 40px}
  .panel{position:absolute;background:rgba(9,14,26,.86);border:1px solid #1f2a44;border-radius:12px;padding:10px 14px;backdrop-filter:blur(4px);box-shadow:0 6px 24px rgba(0,0,0,.45);font-size:12.5px}
  #hud{top:12px;left:12px;display:flex;gap:18px}
  .stat b{display:block;font-size:20px;color:#f8fafc;letter-spacing:.5px}
  .stat span{color:#7c8aa5;font-size:11px;text-transform:uppercase;letter-spacing:1px}
  #legend{top:12px;right:12px;max-width:210px}
  #legend .t{color:#7c8aa5;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px}
  .row{display:flex;align-items:center;gap:8px;margin:3px 0}
  .sw{width:11px;height:11px;border-radius:50%;flex:none}
  #search{bottom:12px;left:12px;padding:6px 8px}
  #search input{background:#0b1222;border:1px solid #243049;color:#e2e8f0;border-radius:8px;padding:6px 10px;width:210px;outline:none}
  #empty{top:50%;left:50%;transform:translate(-50%,-50%);text-align:center;max-width:420px;line-height:1.5;display:none}
  div.vis-tooltip{background:#0b1222!important;color:#e2e8f0!important;border:1px solid #2b3a5c!important;border-radius:10px!important;padding:8px 10px!important;font-family:Consolas,"Cascadia Mono",monospace!important;font-size:12px!important;white-space:pre!important;box-shadow:0 8px 28px rgba(0,0,0,.5)!important}
</style></head><body>
<div id="net"></div><div class="grid"></div>
<div id="hud" class="panel"></div>
<div id="legend" class="panel"><div class="t">Legend</div><div id="legrows"></div></div>
<div id="search" class="panel"><input id="q" placeholder="Find a device or site…" autocomplete="off"></div>
<div id="empty" class="panel"></div>
<div id="drawing" class="panel" style="top:50%;left:50%;transform:translate(-50%,-50%);display:block">Drawing map…</div>
<script>__VIS__</script>
<script>
const DATA = __DATA__;
function tipEl(lines){const d=document.createElement('div');d.textContent=lines.join('\n');return d;}
const hud=document.getElementById('hud');
[["devices","Devices"],["open_ports","Open ports"],["sites","Sites & apps"]].forEach(([k,l])=>{
  const s=document.createElement('div');s.className='stat';const b=document.createElement('b');b.textContent=DATA.stats[k];
  const sp=document.createElement('span');sp.textContent=l;s.append(b,sp);hud.append(s);});
const leg=document.getElementById('legrows');
DATA.legend.forEach(([label,color])=>{const r=document.createElement('div');r.className='row';
  const sw=document.createElement('span');sw.className='sw';sw.style.background=color;sw.style.boxShadow='0 0 8px '+color;
  const t=document.createElement('span');t.textContent=label;r.append(sw,t);leg.append(r);});
const drawing=document.getElementById('drawing');if(!DATA.nodes.length)drawing.style.display='none';
if(!DATA.nodes.length){const e=document.getElementById('empty');e.style.display='block';e.textContent=DATA.empty;}
const nodes=new vis.DataSet(DATA.nodes.map(n=>({id:n.id,label:n.label,title:tipEl(n.tip),shape:n.shape,image:n.image,size:n.size,
  borderWidth:n.group==='device'?3:0,
  color:{border:n.offline?'#475569':(n.color||'#334155'),background:'#0b1222',highlight:{border:'#f8fafc',background:'#0b1222'}},
  opacity:n.offline?0.35:1,
  shadow:{enabled:true,color:n.group==='site'?(n.recent?'rgba(250,204,21,.75)':'rgba(0,0,0,.5)'):(n.color||'#000')+'88',size:n.recent?22:14,x:0,y:0},
  font:{color:n.offline?'#64748b':'#e2e8f0',size:n.group==='site'?12:13,face:'Segoe UI, Arial',multi:false,strokeWidth:3,strokeColor:'#070b14'},
  _search:n.search,_group:n.group})));
const edges=new vis.DataSet(DATA.edges.map((e,i)=>e.kind==='lan'?
  {id:i,from:e.from,to:e.to,color:{color:'#2b3a5c',highlight:'#94a3b8'},width:2,dashes:false,smooth:false,length:170}:
  {id:i,from:e.from,to:e.to,arrows:{to:{enabled:true,scaleFactor:.45}},width:1+4*e.weight,
   color:{color:e.recent?'#facc15':'#3b82f680',highlight:'#facc15'},dashes:e.recent?[6,6]:false,
   smooth:{type:'continuous',roundness:.25},length:120,_recent:e.recent}));
const net=new vis.Network(document.getElementById('net'),{nodes,edges},{
  interaction:{hover:true,tooltipDelay:90,navigationButtons:false,keyboard:true},
  physics:{solver:'forceAtlas2Based',forceAtlas2Based:{gravitationalConstant:-80,centralGravity:.012,springLength:140,springConstant:.06,damping:.45,avoidOverlap:.7},
           stabilization:{iterations:250,fit:true}},
  nodes:{shapeProperties:{useBorderWithImage:true,interpolation:true}},
  edges:{selectionWidth:1.5,hoverWidth:1}});
// Stop the physics simulation once the layout has settled, so the map uses no
// CPU while it is just being looked at (dragging a node still works).
net.once('stabilizationIterationsDone',()=>{net.setOptions({physics:{enabled:false}});drawing.style.display='none';});
net.once('afterDrawing',()=>{drawing.style.display='none';});
setTimeout(()=>net.setOptions({physics:{enabled:false}}),8000);  // hard stop, whatever happens
// Re-centre when the frame is resized (with physics frozen the view would otherwise stay off-screen).
let rz;window.addEventListener('resize',()=>{clearTimeout(rz);rz=setTimeout(()=>net.fit({animation:false}),150);});
document.getElementById('q').addEventListener('input',ev=>{const q=ev.target.value.trim().toLowerCase();
  if(!q){net.unselectAll();return;}const hit=nodes.get({filter:n=>n._search&&n._search.includes(q)});
  if(hit.length){net.selectNodes(hit.map(n=>n.id));net.focus(hit[0].id,{scale:1.2,animation:{duration:500}});}});
</script></body></html>"""


def render_html(nodes, edges, stats, empty_message):
    legend = [(label, color) for key, (label, color) in TYPE_STYLE.items()
              if stats["types"].get(key)]
    if stats["sites"]:
        legend.append(("Site / app (size = lookups)", "#64748b"))
        legend.append(("Active in the last 2 min", "#facc15"))
    data = {"nodes": nodes, "edges": edges, "stats": stats, "legend": legend, "empty": empty_message}
    payload = json.dumps(data, ensure_ascii=False)
    # Make sure nothing inside the data can close the <script> tag.
    payload = payload.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    payload = payload.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    head, rest = PAGE.split("__VIS__")
    mid, tail = rest.split("__DATA__")
    return head + _vis_js() + mid + payload + tail


def generate_topology_html(devices, ports_by_ip=None, dns_events=None, site_mode="real",
                           show_offline=False, empty_message="No devices yet — run a scan."):
    nodes, edges, stats = build_graph(devices, ports_by_ip, dns_events, site_mode=site_mode,
                                      show_offline=show_offline)
    return render_html(nodes, edges, stats, empty_message), stats
