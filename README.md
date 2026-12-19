# NetSight-AI

A visual network monitor for Windows that maps the devices on a local network and shows which real websites and apps a PC and its Mobile Hotspot clients use, without installing any capture driver.

**⬇️ Download for Windows: [NetSight-AI.exe (latest release)](https://github.com/Dipta3567/NetSight-AI/releases/latest)**. It runs on your own PC because it scans your local network, so there is no online demo.

NetSight-AI only observes. It never spoofs, intercepts or redirects anyone's traffic, never puts the network adapter in promiscuous mode, and never changes router, firewall, registry or adapter settings.

---

## Features

- **Device discovery.** A rate-limited ping sweep of the local subnet (32 at a time) plus the operating system's own ARP cache (`arp -a`). Each device shows its IP, MAC address, manufacturer (offline vendor list), name, an OS guess from the ping TTL, and online/offline status.
- **Real device names.** Reverse DNS, then one NetBIOS and one mDNS name query per discovered device (for example `DIPTA-PC` or `johns-iphone`).
- **Live topology map.** The router sits at the centre, with each device drawn as an icon coloured by type (phone, computer, printer, camera, TV, router). The map has a search box and a legend. It works offline (vis-network is bundled), and its physics simulation stops once the layout settles, so an idle map uses no CPU.
- **Websites and apps, without the noise.** DNS lookups are grouped into recognizable services such as YouTube, Facebook, Instagram, WhatsApp, GitHub and ChatGPT (about 100 services). CDN, API, advertising and telemetry domains are hidden by default. Counts are shown as *visits*: lookups less than 5 minutes apart count as one. The rules live in an editable `services.json`.
- **Port and service scan (optional, off by default).** A TCP connect scan of common ports, like `nmap -sT`, with a short read-only banner check. It is meant for networks the user owns.
- **Honest status messages.** When a network blocks visibility (client isolation, enterprise Wi-Fi, missing administrator rights), the dashboard says so instead of showing placeholder data.
- **AI health report (optional).** A short summary (device count, open ports, top apps) can be sent to Google Gemini or OpenAI when the user presses the button. Without an API key, a built-in offline summary is shown.
- **Control window for the `.exe`.** Buttons to open the dashboard, restart as administrator, open the data folder, and stop the app.

## Network visibility and technical scope

A Wi-Fi adapter in normal mode only receives traffic addressed to its own PC, and WPA2/WPA3 encrypts each device's traffic with its own key. No legitimate tool can read other people's browsing from an ordinary client device. NetSight-AI therefore shows:

| Network | Devices on the network | Websites and apps |
|---|---|---|
| **Home Wi-Fi / own router** | Yes: every device that answers ping or ARP | This PC only |
| **This PC's Windows Mobile Hotspot** | Yes: every connected client (Windows allows up to 8) | This PC **and every hotspot client**, because their traffic is routed through this PC |
| **University / enterprise Wi-Fi (802.1X)** | Usually only this PC and the gateway: client isolation blocks the rest | This PC only |
| **Public Wi-Fi (café, hotel, airport)** | Usually only this PC and the gateway: client isolation | This PC only |

Further limits that apply to every network:

- Browsers or devices using **Secure DNS (DNS-over-HTTPS / DNS-over-TLS)** hide their lookups from every DNS-based monitor.
- A phone connected to the router's Wi-Fi (not to this PC's hotspot) is listed as a device, but its websites cannot be seen. To see a phone's apps, connect it to this PC's Mobile Hotspot.
- Port scanning other people's devices is usually forbidden on university, office and public networks. The port scan is off by default.

### Permissions

| Feature | Administrator needed? |
|---|---|
| Device discovery, names, topology map, port scan | No |
| Live websites and apps (this PC and hotspot clients) | **Yes.** It uses the raw socket built into Windows (`SIO_RCVALL` in IP-level mode, not promiscuous mode). On Windows builds that still allow non-admin access to the DNS cache, this PC's sites are read from there instead (about 10 s timing). Newer Windows 11 builds (tested: 26300) require administrator for both. |
| Npcap, WinPcap or any other driver | **Not needed and not used.** Npcap code runs only if `NETSIGHT_USE_NPCAP=1` is set. |

## Tech stack

- Python 3.12+ (developed and tested with 3.14 on Windows 11)
- [Streamlit](https://streamlit.io/) dashboard, served on `127.0.0.1` only
- [vis-network](https://github.com/visjs/vis-network) 9.1.2 for the topology map (bundled)
- psutil (network interfaces), tldextract (domain parsing with its bundled public suffix list), SQLite (local storage)
- The Wireshark manufacturer list shipped in [Scapy](https://scapy.net/), used as a data file only
- Tkinter control window; PyInstaller for the single-file `.exe`

## Download and run (Windows 10/11)

1. Download `NetSight-AI.exe` from this repository's [**Releases** page](https://github.com/Dipta3567/NetSight-AI/releases/latest). Each release also lists the file's SHA-256 checksum.
2. Double-click it. The executable is not code-signed, so Windows SmartScreen may show "Windows protected your PC". Choose **More info → Run anyway**.
3. A splash screen appears while the single-file `.exe` unpacks (about 10–20 s on first start). Then the NetSight-AI control window opens, and the dashboard opens in the default browser at `http://localhost:8501`.
4. Press **Scan now** in the dashboard sidebar.
5. For live websites and apps, press **Restart as administrator** in the control window and accept the Windows prompt. Then press **Start live monitor** in the dashboard.
6. To stop NetSight-AI, press **Stop & exit** or close the control window.

No Python installation and no Npcap are required.

## Setup and installation from source

### Windows

```powershell
git clone https://github.com/Dipta3567/NetSight-AI.git
cd NetSight-AI
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

### macOS / Linux

```bash
git clone https://github.com/Dipta3567/NetSight-AI.git
cd NetSight-AI
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

On Linux the live monitor uses an `AF_PACKET` socket and needs `sudo`. macOS has no built-in capture path, so only discovery, the map and the port scan work there. Running from source on macOS and Linux has not been tested by the maintainers yet.

## Configuration / environment variables

Copy `.env.example` to `.env` (in the project folder, or next to `NetSight-AI.exe`). All settings are optional.

| Variable | Default | Purpose |
|---|---|---|
| `AI_PROVIDER` | `gemini` | `gemini` or `openai`, for the optional AI report |
| `GOOGLE_API_KEY` | – | Gemini API key |
| `GEMINI_MODEL` | `gemini-3.6-flash` | Gemini model name |
| `OPENAI_API_KEY` | – | OpenAI API key |
| `OPENAI_MODEL` | `gpt-4o-mini` | OpenAI model name |
| `NETSIGHT_USE_NPCAP` | off | Set to `1` to allow the optional Npcap/Scapy extras (running from source only) |

`.env` is listed in `.gitignore` and is never bundled into the `.exe`.

Other files:
- `src/services.json` holds the website/app rules. The `.exe` copies it to `%LOCALAPPDATA%\NetSight-AI\services.json`, where it can be edited; press **Refresh now** afterwards.
- Scan history (SQLite) is stored in `data/netsight.db` when running from source, and in `%LOCALAPPDATA%\NetSight-AI\netsight.db` for the `.exe`. DNS history is kept for 7 days, with a cap of 200,000 rows.
- `.streamlit/config.toml` keeps the dashboard on `127.0.0.1` and turns off Streamlit's usage statistics.

## How to run

From the project folder, with the virtual environment active:

```powershell
streamlit run src/app.py
```

Then open `http://localhost:8501`. Alternatively, `python src/launcher.py` opens the same control window as the `.exe`. For the live monitor, start the terminal with **Run as administrator** (or use `sudo` on Linux).

## How to run tests

```powershell
pip install -r requirements-dev.txt
python -m pytest -q
```

The tests use only loopback addresses and temporary files: no LAN traffic and no administrator rights. They cover the ARP, route, ping and `ipconfig /displaydns` parsers (including non-English Windows output), the DNS packet parser, the privacy filter, hotspot de-duplication, NetBIOS/mDNS name parsing, vendor lookup, the website/app classifier (including real CDN/telemetry noise), visit counting, the Npcap opt-in, socket clean-up, DNS history pruning, a real local port scan, the map builder (including HTML-injection safety) and the database. They pass on Windows 11 with Python 3.14. The GitHub Actions workflow runs them with Python 3.12.

## Building the `.exe`

```powershell
pip install -r requirements-dev.txt
pyinstaller netsight.spec --noconfirm --clean
```

The result is `dist\NetSight-AI.exe`. The GitHub Actions workflow (`.github/workflows/build.yml`) builds and smoke-tests the executable on every push, and attaches it to a GitHub Release when a `v*` tag is pushed.

## Project structure

```
netsight-ai/
├── .github/workflows/build.yml   CI: tests, .exe build, smoke test, release upload
├── .streamlit/config.toml        dashboard bound to 127.0.0.1, no usage stats
├── src/
│   ├── app.py                    Streamlit dashboard
│   ├── launcher.py               .exe entry point and control window
│   ├── discovery.py              interfaces, ping sweep, ARP cache, device list
│   ├── names.py                  NetBIOS / mDNS device names
│   ├── gateway_utils.py          default gateway, administrator check
│   ├── vendor.py                 offline MAC vendor lookup
│   ├── portscan.py               TCP connect scan and banners
│   ├── sniffer.py                live DNS monitor (raw socket / DNS cache)
│   ├── dns_parse.py              raw IPv4/UDP/DNS parser
│   ├── dnscache.py               Windows DNS cache reader
│   ├── sitefilter.py             website/app classifier
│   ├── services.json             editable website/app and noise rules
│   ├── topology.py               topology map (HTML + vis-network)
│   ├── database.py               SQLite storage
│   ├── ai_diagnostics.py         optional AI health report
│   ├── paths.py                  file locations (source vs .exe)
│   └── assets/                   vis-network.min.js, netsight.ico, splash.png
├── tests/                        pytest suite
├── netsight.spec                 PyInstaller build definition
├── requirements.txt              runtime dependencies
├── requirements-dev.txt          + pytest, PyInstaller
├── .env.example                  template for optional settings
├── LICENSE
└── README.md
```

## Troubleshooting

- **No other devices found.** The network probably uses client isolation (common on university, office and public Wi-Fi), so no scanner can see other devices. On a home network, phones may also be asleep: wake the phone and scan again.
- **No websites appear.** Make sure NetSight-AI runs as administrator and the live monitor is started. If a browser uses Secure DNS (DoH), turn it off in the browser settings for that browser's sites to appear.
- **The hotspot tab says the hotspot is off.** Turn on *Settings → Network & internet → Mobile hotspot*, connect a device, then press **Scan now**.
- **SmartScreen warning.** The `.exe` is not code-signed. Compare the downloaded file's SHA-256 with the checksum on the Releases page (`Get-FileHash NetSight-AI.exe`).
- **The dashboard stopped unexpectedly.** The log is in `%LOCALAPPDATA%\NetSight-AI\netsight.log`.

## Credits

- Map drawing: [vis-network](https://github.com/visjs/vis-network) 9.1.2 (Apache-2.0 / MIT), bundled in `src/assets/`.
- MAC vendor names: Wireshark's manufacturer list as shipped in [Scapy](https://scapy.net/) (GPL-2.0).
- Domain parsing: [tldextract](https://github.com/john-kurkowski/tldextract) with its bundled public suffix list.
- Dashboard: [Streamlit](https://streamlit.io/).

## License

Released under the MIT License. See [LICENSE](./LICENSE).
