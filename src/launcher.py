"""
Entry point of NetSight-AI.exe.

Normal start (double-click): a small NetSight-AI control window opens with
buttons to open the dashboard, restart as administrator, open the data folder
and stop the app. The Streamlit dashboard server runs as a hidden child
process bound to 127.0.0.1 (only this PC can open it). Closing the window
stops the server; the server also stops by itself if the window's process
disappears, so nothing is ever left running in the background.

Modes:
  NetSight-AI.exe                      control window + dashboard (normal use)
  NetSight-AI.exe --serve PORT PARENT  dashboard server only (started by the window)
  NetSight-AI.exe --no-browser         dashboard server only, no window (CI smoke test)
"""
import os
import socket
import subprocess
import sys
import threading
import time
import webbrowser

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _free_port(preferred=8501):
    for port in [preferred] + list(range(8502, 8600)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    return preferred


def _port_open(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.4):
            return True
    except OSError:
        return False


def _log_path():
    from paths import data_dir
    return os.path.join(data_dir(), "netsight.log")


# ------------------------------------------------------------------- server

def run_server(port):
    """Run the Streamlit dashboard in this process (blocks)."""
    from paths import resource_dir
    from streamlit.web import cli as stcli
    sys.argv = [
        "streamlit", "run", os.path.join(resource_dir(), "app.py"),
        "--global.developmentMode=false",
        "--server.headless=true",
        "--server.address=127.0.0.1",      # only this PC can open the dashboard
        f"--server.port={port}",
        "--server.fileWatcherType=none",
        "--browser.gatherUsageStats=false",
        "--client.toolbarMode=viewer",
        "--theme.base=dark",
    ]
    sys.exit(stcli.main())


def _send_output_to_log():
    """A windowed .exe has no console (sys.stdout is None): write to a log file."""
    log = open(_log_path(), "w", encoding="utf-8", buffering=1, errors="replace")
    sys.stdout = sys.stderr = log


def _exit_when_parent_dies(parent_pid):
    import psutil
    try:
        parent = psutil.Process(parent_pid)
    except psutil.Error:
        os._exit(0)

    def watch():
        while True:
            time.sleep(2)
            if not parent.is_running():
                os._exit(0)
    threading.Thread(target=watch, daemon=True).start()


def serve_child(port, parent_pid):
    _send_output_to_log()
    _exit_when_parent_dies(parent_pid)
    run_server(port)


# ------------------------------------------------------------ control window

def _self_command(*args):
    """Command that starts this program again (works for the .exe and from source)."""
    if getattr(sys, "frozen", False):
        return [sys.executable, *args]
    return [sys.executable, os.path.abspath(__file__), *args]


class ControlWindow:
    BG, CARD, LINE = "#0b1020", "#121a2e", "#22304d"
    TEXT, MUTED = "#e2e8f0", "#8b9bb8"
    CYAN, GREEN, AMBER, RED = "#22d3ee", "#34d399", "#fbbf24", "#f43f5e"

    def __init__(self):
        import tkinter as tk
        from gateway_utils import check_admin_privileges
        self.tk = tk
        self.is_admin = check_admin_privileges()
        self.port = _free_port()
        self.url = f"http://localhost:{self.port}"
        self.proc = None
        self.opened_browser = False
        self.ready = False

        self.root = root = tk.Tk()
        root.title("NetSight-AI")
        root.configure(bg=self.BG)
        root.resizable(False, False)
        self._set_icon()
        root.protocol("WM_DELETE_WINDOW", self.quit)

        wrap = tk.Frame(root, bg=self.BG, padx=26, pady=22)
        wrap.pack(fill="both", expand=True)

        tk.Label(wrap, text="NetSight-AI", font=("Segoe UI Semibold", 22), fg=self.TEXT,
                 bg=self.BG).pack(anchor="w")
        tk.Label(wrap, text="Live network map  ·  devices  ·  sites & apps", font=("Segoe UI", 10),
                 fg=self.MUTED, bg=self.BG).pack(anchor="w", pady=(0, 14))

        card = tk.Frame(wrap, bg=self.CARD, highlightbackground=self.LINE, highlightthickness=1,
                        padx=16, pady=14)
        card.pack(fill="x")
        row = tk.Frame(card, bg=self.CARD)
        row.pack(fill="x")
        self.dot = tk.Canvas(row, width=14, height=14, bg=self.CARD, highlightthickness=0)
        self.dot_id = self.dot.create_oval(2, 2, 12, 12, fill=self.AMBER, outline="")
        self.dot.pack(side="left", padx=(0, 8))
        self.status = tk.Label(row, text="Starting the dashboard…", font=("Segoe UI Semibold", 11),
                               fg=self.TEXT, bg=self.CARD)
        self.status.pack(side="left")
        self.addr = tk.Label(card, text=self.url, font=("Consolas", 10), fg=self.CYAN, bg=self.CARD,
                             cursor="hand2")
        self.addr.pack(anchor="w", pady=(6, 8))
        self.addr.bind("<Button-1>", lambda _e: self.open_dashboard())

        self._badge(card, "Administrator — live sites & apps monitor available" if self.is_admin
                    else "Standard user — scanning works; live sites & apps need administrator",
                    self.GREEN if self.is_admin else self.AMBER)
        self._badge(card, "No Npcap or other driver needed", self.GREEN)

        btns = tk.Frame(wrap, bg=self.BG)
        btns.pack(fill="x", pady=(16, 0))
        self.open_btn = self._button(btns, "Open dashboard", self.open_dashboard, primary=True)
        self.open_btn.pack(fill="x")
        if not self.is_admin:
            self._button(btns, "Restart as administrator", self.restart_as_admin).pack(fill="x", pady=(8, 0))
        two = tk.Frame(btns, bg=self.BG)
        two.pack(fill="x", pady=(8, 0))
        self._button(two, "Open data folder", self.open_data_folder).pack(side="left", fill="x",
                                                                          expand=True, padx=(0, 4))
        self._button(two, "Stop & exit", self.quit, danger=True).pack(side="left", fill="x",
                                                                      expand=True, padx=(4, 0))

        tk.Label(wrap, text="Only this PC can open the dashboard. Closing this window stops NetSight-AI.",
                 font=("Segoe UI", 9), fg=self.MUTED, bg=self.BG, wraplength=380,
                 justify="left").pack(anchor="w", pady=(14, 0))

    # ---- widgets
    def _badge(self, parent, text, color):
        tk = self.tk
        f = tk.Frame(parent, bg=self.CARD)
        f.pack(anchor="w", pady=2)
        tk.Label(f, text="●", font=("Segoe UI", 9), fg=color, bg=self.CARD).pack(side="left")
        tk.Label(f, text=" " + text, font=("Segoe UI", 9), fg=self.MUTED, bg=self.CARD).pack(side="left")

    def _button(self, parent, text, command, primary=False, danger=False):
        tk = self.tk
        bg = self.CYAN if primary else ("#3b1220" if danger else "#1a2540")
        fg = "#04131a" if primary else (self.RED if danger else self.TEXT)
        hover = "#67e8f9" if primary else ("#4c1528" if danger else "#24335a")
        b = tk.Label(parent, text=text, font=("Segoe UI Semibold", 11), bg=bg, fg=fg,
                     padx=14, pady=9, cursor="hand2")
        b.bind("<Enter>", lambda _e: b.configure(bg=hover))
        b.bind("<Leave>", lambda _e: b.configure(bg=bg))
        b.bind("<Button-1>", lambda _e: command())
        return b

    def _set_icon(self):
        try:
            from paths import resource_dir
            ico = os.path.join(resource_dir(), "assets", "netsight.ico")
            if os.path.isfile(ico):
                self.root.iconbitmap(ico)
        except Exception:
            pass

    def _set_status(self, text, color):
        self.status.configure(text=text)
        self.dot.itemconfigure(self.dot_id, fill=color)

    # ---- actions
    def start_server(self):
        env = dict(os.environ, PYINSTALLER_SUPPRESS_SPLASH_SCREEN="1")  # no splash for the hidden server
        self.proc = subprocess.Popen(_self_command("--serve", str(self.port), str(os.getpid())),
                                     env=env, creationflags=CREATE_NO_WINDOW, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.root.after(500, self.poll)

    def poll(self):
        if self.proc is None:
            return
        if self.proc.poll() is not None:
            self._set_status("The dashboard stopped unexpectedly", self.RED)
            self.addr.configure(text=f"Details: {_log_path()}", fg=self.MUTED)
            return
        if _port_open(self.port):
            if not self.ready:
                self.ready = True
                self._set_status("Running", self.GREEN)
            if not self.opened_browser:
                self.opened_browser = True
                webbrowser.open(self.url)
        self.root.after(1000, self.poll)

    def open_dashboard(self):
        if self.ready:
            webbrowser.open(self.url)

    def open_data_folder(self):
        from paths import data_dir
        if sys.platform == "win32":
            os.startfile(data_dir())

    def restart_as_admin(self):
        import ctypes
        cmd = _self_command()
        params = subprocess.list2cmdline(cmd[1:])
        # Shows the normal Windows UAC prompt; the user decides.
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", cmd[0], params, None, 1)
        if rc > 32:
            self.quit()
        else:
            self._set_status("Administrator start was cancelled", self.AMBER)

    def stop_server(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

    def quit(self):
        self.stop_server()
        self.root.destroy()

    def run(self):
        self.start_server()
        self.root.update_idletasks()
        _close_splash()  # the window is ready; hide the startup splash
        self.root.mainloop()
        self.stop_server()


def _close_splash():
    """Close the PyInstaller splash image (only exists inside the .exe)."""
    try:
        import pyi_splash
        pyi_splash.close()
    except Exception:
        pass


def main():
    args = sys.argv[1:]
    if "--serve" in args:
        _close_splash()
        i = args.index("--serve")
        serve_child(int(args[i + 1]), int(args[i + 2]))
    elif "--no-browser" in args:
        _close_splash()
        if sys.stdout is None:
            _send_output_to_log()
        run_server(_free_port())
    else:
        if sys.platform == "win32":
            try:
                import ctypes
                ctypes.windll.shcore.SetProcessDpiAwareness(1)  # crisp text on high-DPI screens
            except Exception:
                pass
        ControlWindow().run()


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    main()
