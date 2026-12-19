"""
Optional AI-written network health report (Gemini or OpenAI).

The API key is read from a .env file that YOU create next to the .exe (or in
the project folder when running from source). It is never bundled into the
.exe and never committed to Git. Without a key, a plain summary is shown.

What is sent to the AI provider: a short summary (device count, IPs, vendors,
open ports, top sites/apps). Nothing is sent unless you press the button.
"""
import os
import traceback

from dotenv import load_dotenv

from database import get_all_devices, get_all_dns_events, get_dns_event_count, get_ports
from paths import find_env_file
from topology import aggregate_sites

DEFAULT_GEMINI_MODEL = "gemini-3.6-flash"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"


def _settings(overrides=None):
    env = find_env_file()
    if env:
        load_dotenv(env, override=False)
    s = {
        "provider": os.getenv("AI_PROVIDER", "gemini").lower(),
        "google_key": os.getenv("GOOGLE_API_KEY", ""),
        "openai_key": os.getenv("OPENAI_API_KEY", ""),
        "gemini_model": os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL),
        "openai_model": os.getenv("OPENAI_MODEL", DEFAULT_OPENAI_MODEL),
    }
    for k, v in (overrides or {}).items():
        if v:
            s[k] = v
    return s


def ai_configured(overrides=None):
    s = _settings(overrides)
    return bool(s["openai_key"] if s["provider"] == "openai" else s["google_key"])


def gather_metrics():
    devices = get_all_devices(online_only=True)
    ports = get_ports()
    sites = aggregate_sites(get_all_dns_events(limit=3000), mode="real")
    totals = {}
    for per in sites.values():
        for label, s in per.items():
            totals[label] = totals.get(label, 0) + s["count"]
    top_sites = sorted(totals.items(), key=lambda kv: kv[1], reverse=True)[:10]
    return {"devices": devices, "ports": ports, "top_sites": top_sites,
            "dns_event_count": get_dns_event_count()}


def build_prompt(m):
    dev_lines = []
    for d in m["devices"]:
        tags = []
        if d.get("is_gateway"):
            tags.append("GATEWAY")
        if d.get("is_self"):
            tags.append("THIS PC")
        open_ports = ", ".join(f"{p['port']}/{p['service']}" for p in m["ports"].get(d["ip"], []))
        dev_lines.append(f"- [{d['segment']}] {d['ip']} {d.get('vendor') or 'Unknown'}"
                         f"{' [' + ', '.join(tags) + ']' if tags else ''}"
                         f"{' | open: ' + open_ports if open_ports else ''}")
    site_lines = [f"- {name}: {n} lookups" for name, n in m["top_sites"]]
    return f"""You are a network diagnostics assistant for NetSight-AI, a LAN scanner.

Devices online ({len(m['devices'])}):
{chr(10).join(dev_lines) or 'None detected.'}

Top sites/apps looked up by this PC and its own hotspot clients ({m['dns_event_count']} DNS lookups logged):
{chr(10).join(site_lines) or 'No DNS activity recorded.'}

Write a concise network health report (max 220 words) with:
1. Overall summary
2. Security observations about open ports (e.g. telnet, SMB, RDP, ADB, VNC exposed on the LAN) and what each risk means
3. Usage observations
4. Two practical recommendations
Be factual. Do not invent devices or numbers."""


def _gemini(prompt, s):
    from google import genai
    client = genai.Client(api_key=s["google_key"])
    return client.models.generate_content(model=s["gemini_model"], contents=prompt).text.strip()


def _openai(prompt, s):
    from openai import OpenAI
    client = OpenAI(api_key=s["openai_key"])
    r = client.chat.completions.create(model=s["openai_model"], max_tokens=500,
                                       messages=[{"role": "user", "content": prompt}])
    return r.choices[0].message.content.strip()


def fallback_report(m, error=None):
    lines = ["**AI report unavailable — plain summary instead.**", "",
             f"- Devices online: {len(m['devices'])}",
             f"- Open ports found: {sum(len(v) for v in m['ports'].values())}",
             f"- DNS lookups logged: {m['dns_event_count']}",
             f"- Most used site/app: {m['top_sites'][0][0] if m['top_sites'] else 'N/A'}"]
    risky = {23: "Telnet", 445: "SMB", 3389: "RDP", 5555: "ADB", 5900: "VNC", 21: "FTP"}
    for ip, ports in m["ports"].items():
        for p in ports:
            if p["port"] in risky:
                lines.append(f"- ⚠️ {ip} has {risky[p['port']]} (port {p['port']}) open on the network.")
    if error:
        lines += ["", f"Reason: {error}"]
    return "\n".join(lines)


def try_generate_report(overrides=None):
    """Returns (report_markdown, error_traceback_or_None)."""
    m = gather_metrics()
    s = _settings(overrides)
    try:
        if s["provider"] == "openai":
            if not s["openai_key"]:
                raise RuntimeError("OPENAI_API_KEY is not set (put it in a .env file next to the app).")
            return _openai(build_prompt(m), s), None
        if not s["google_key"]:
            raise RuntimeError("GOOGLE_API_KEY is not set (put it in a .env file next to the app).")
        return _gemini(build_prompt(m), s), None
    except Exception as e:
        return fallback_report(m, error=str(e)), traceback.format_exc()
