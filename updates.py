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



# ---------- release notes: a small, safe Markdown renderer
# The notes come from GitHub, so they are treated as untrusted: everything is HTML-escaped first, then only the
# Markdown that release notes use is turned back on (headings, lists, paragraphs, bold, italics, inline code, code
# blocks, http(s) links). No raw HTML from the notes ever reaches the page.
_LINK = re.compile(r"\[([^\]\n]+)\]\((https?://[^\s)]+)\)")
_BARE = re.compile(r"(?<![\"=/\w])(https?://[^\s<]+[^\s<.,;:!?)\]])")


def _inline(text):
    from markupsafe import escape
    codes = []

    def keep(m):
        codes.append(f"<code>{escape(m.group(1))}</code>")
        return f"\x00{len(codes) - 1}\x00"
    text = re.sub(r"`([^`\n]+)`", keep, text)
    s = str(escape(text))
    s = _LINK.sub(lambda m: f'<a href="{m.group(2)}" target="_blank" rel="noopener noreferrer">{m.group(1)}</a>', s)
    s = _BARE.sub(lambda m: f'<a href="{m.group(1)}" target="_blank" rel="noopener noreferrer">{m.group(1)}</a>', s)
    s = re.sub(r"\*\*(\S(?:.*?\S)?)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"(?<![\w*])\*(\S(?:[^*]*?\S)?)\*(?![\w*])", r"<i>\1</i>", s)
    return re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], s)


def render_markdown(md):
    """Release notes (Markdown from GitHub) -> safe HTML (markupsafe.Markup)."""
    from markupsafe import Markup, escape
    out, para, lst, code = [], [], None, None

    def flush_para():
        if para:
            out.append("<p>" + _inline(" ".join(para)) + "</p>")
            para.clear()

    def close_list():
        nonlocal lst
        if lst:
            out.append(f"</li></{lst}>")
            lst = None

    for raw in str(md or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.rstrip()
        if code is not None:
            if line.strip().startswith("```"):
                out.append("<pre><code>" + str(escape("\n".join(code))) + "</code></pre>")
                code = None
            else:
                code.append(raw)
            continue
        if line.strip().startswith("```"):
            flush_para(); close_list(); code = []
            continue
        if not line.strip():
            flush_para(); close_list()
            continue
        h = re.match(r"^(#{1,6})\s+(.*?)\s*#*$", line)
        if h:
            flush_para(); close_list()
            level = 3 if len(h.group(1)) <= 2 else 4
            out.append(f"<h{level}>{_inline(h.group(2))}</h{level}>")
            continue
        item = re.match(r"^\s*(?:([-*+])|(\d+)[.)])\s+(.*)$", line)
        if item:
            flush_para()
            kind = "ul" if item.group(1) else "ol"
            if lst != kind:
                close_list()
                out.append(f"<{kind}><li>")
                lst = kind
            else:
                out.append("</li><li>")
            out.append(_inline(item.group(3)))
            continue
        if lst and raw[:1] in (" ", "\t"):      # an indented line continues the list item
            out.append(" " + _inline(line.strip()))
            continue
        close_list()
        para.append(line.strip())
    if code is not None:
        out.append("<pre><code>" + str(escape("\n".join(code))) + "</code></pre>")
    flush_para(); close_list()
    return Markup("\n".join(out))

def _ver(v):
    """A comparable tuple for "v1.2.3" / "1.2.3"; a pre-release or dev build ("1.2.0-dev", "1.2.0-beta.1") sorts
    just before its release. None for anything else."""
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?", (v or "").strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if m.group(4) else 1)


def newer(latest, current=None):
    """True if release `latest` is newer than the running version. Pre-releases are never offered."""
    a, b = _ver(latest), _ver(current or core.VERSION)
    return bool(a and b and a[3] == 1 and a > b)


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
            if not _ver(tag) or _ver(tag)[3] == 0:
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
