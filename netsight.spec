# PyInstaller spec for NetSight-AI -> one single NetSight-AI.exe
# Build (on Windows):  pyinstaller netsight.spec --noconfirm
# The GitHub Actions workflow in .github/workflows/build.yml runs exactly this.
#
# The .env file (your API key) is deliberately NOT included. Users put their
# own .env next to the .exe if they want the AI report.

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

SRC = "src"

datas = [
    (f"{SRC}/app.py", "."),            # Streamlit runs this file as a script
    (f"{SRC}/services.json", "."),
    (f"{SRC}/assets", "assets"),
]
datas += collect_data_files("streamlit")
datas += collect_data_files("streamlit_autorefresh")
datas += collect_data_files("tldextract")
datas += copy_metadata("streamlit")
datas += copy_metadata("streamlit-autorefresh")
datas += copy_metadata("tldextract")

hiddenimports = [
    # our own modules (imported by app.py at run time, so PyInstaller can't see them)
    "ai_diagnostics", "database", "discovery", "dns_parse", "dnscache", "gateway_utils", "names",
    "paths", "portscan", "sitefilter", "sniffer", "topology", "vendor",
    "scapy.libs.manuf",          # only the offline MAC-vendor list, not Scapy's capture code
    "streamlit_autorefresh",
    "dotenv",
]
hiddenimports += collect_submodules("streamlit.web")
hiddenimports += collect_submodules("streamlit.runtime")

# Optional AI report providers: bundled if installed in the build environment.
# Scapy's capture layers (scapy.all / Npcap) are deliberately NOT bundled: the
# .exe only uses built-in Windows features and never loads a capture driver.
for optional in ("google.genai", "openai"):
    try:
        # skip the libraries' own test suites (they only add size)
        hiddenimports += collect_submodules(optional, filter=lambda name: ".tests" not in name)
    except Exception:
        pass

block_cipher = None

a = Analysis(
    [f"{SRC}/launcher.py"],
    pathex=[SRC],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=["matplotlib", "IPython", "jupyter", "notebook", "pytest", "pyvis", "networkx",
              "scapy.all", "scapy.layers", "scapy.arch", "scapy.sendrecv"],
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

# Shown the moment the .exe is double-clicked, while the single-file .exe
# unpacks itself (10-20 s on first start); launcher.py closes it.
splash = Splash(
    f"{SRC}/assets/splash.png",
    binaries=a.binaries,
    datas=a.datas,
    text_pos=None,
    always_on_top=False,
)

exe = EXE(
    pyz,
    a.scripts,
    splash,
    splash.binaries,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="NetSight-AI",
    debug=False,
    strip=False,
    upx=False,
    console=False,         # the NetSight-AI control window (launcher.py) replaces the console
    icon=f"{SRC}/assets/netsight.ico",
)
