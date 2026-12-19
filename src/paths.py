"""
Where NetSight-AI keeps its files.

Running from source  -> data lives in <repo>/data
Running as the .exe  -> data lives in %LOCALAPPDATA%\\NetSight-AI (always writable,
                        even if the .exe sits in Program Files or Downloads)
"""
import os
import sys

APP_NAME = "NetSight-AI"


def is_frozen():
    """True when running inside the PyInstaller-built .exe."""
    return getattr(sys, "frozen", False)


def resource_dir():
    """Folder that holds the bundled source files (app.py etc.)."""
    if is_frozen():
        return getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def data_dir():
    if is_frozen():
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        path = os.path.join(base, APP_NAME)
    else:
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
    os.makedirs(path, exist_ok=True)
    return path


def env_file_candidates():
    """
    Places a .env file is looked for, first match wins.
    The .env is NEVER bundled inside the .exe: users put their own next to it.
    """
    candidates = []
    if is_frozen():
        candidates.append(os.path.join(os.path.dirname(sys.executable), ".env"))
    else:
        candidates.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"))
    candidates.append(os.path.join(os.getcwd(), ".env"))
    candidates.append(os.path.join(data_dir(), ".env"))
    return candidates


def find_env_file():
    for path in env_file_candidates():
        if os.path.isfile(path):
            return path
    return None
