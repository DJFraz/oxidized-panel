"""Tells admins when a newer panel release is out: asks GitHub for the newest release (not pre-releases) at most
twice a day, in the background. Sends nothing but the request itself. Turn it off with PANEL_UPDATE_CHECK=0."""
import json
import os
import re
import threading
import time

import requests

import core

REPO = os.environ.get("PANEL_UPDATE_REPO", "DJFraz/oxidized-panel")
API = os.environ.get("PANEL_UPDATE_API", "https://api.github.com")
ENABLED = os.environ.get("PANEL_UPDATE_CHECK", "1") != "0"
EVERY = 12 * 3600
FILE = os.path.join(core.DATA_DIR, "update-check.json")
_lock = threading.Lock()


def _ver(v):
    """(1, 2, 3) for "v1.2.3" / "1.2.3"; None for anything else (pre-releases, "dev")."""
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", (v or "").strip())
    return tuple(int(x) for x in m.groups()) if m else None


def newer(latest, current=None):
    a, b = _ver(latest), _ver(current or core.VERSION)
    return bool(a and b and a > b)


def load():
    try:
        with open(FILE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def check():
    """Ask GitHub now. Returns the saved state: latest, url, notes, published, checked (epoch), error."""
    with _lock:
        st = load()
        st["checked"] = int(time.time())
        try:
            r = requests.get(f"{API}/repos/{REPO}/releases/latest", timeout=10,
                             headers={"Accept": "application/vnd.github+json",
                                      "User-Agent": f"oxidized-panel/{core.VERSION}"})
            if r.status_code != 200:
                raise RuntimeError(f"GitHub answered {r.status_code}")
            j = r.json()
            tag = str(j.get("tag_name") or "")
            if not _ver(tag):
                raise RuntimeError(f"the newest release has an unexpected name ({tag[:40]})")
            url = str(j.get("html_url") or "")
            st.update(latest=tag.lstrip("v"), error="",
                      url=url if url.startswith("https://github.com/") else f"https://github.com/{REPO}/releases",
                      notes=str(j.get("body") or "")[:20000], published=str(j.get("published_at") or "")[:10])
        except (requests.RequestException, ValueError, RuntimeError) as e:
            st["error"] = str(e)[:200]
        tmp = FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(st, f)
        os.replace(tmp, FILE)
        return st


def available():
    """{"version", "url"} when a newer release is known, else None. Reads the saved result only (no network)."""
    if not ENABLED:
        return None
    st = load()
    return {"version": st["latest"], "url": st.get("url", "")} if newer(st.get("latest")) else None


def start_background():
    if not ENABLED:
        return

    def loop():
        time.sleep(30)                       # let the panel start first
        while True:
            if time.time() - load().get("checked", 0) >= EVERY:
                try:
                    check()
                except OSError:
                    pass
            time.sleep(1800)
    threading.Thread(target=loop, daemon=True, name="update-check").start()
