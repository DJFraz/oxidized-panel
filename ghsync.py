"""Pushing the config history to a git server (GitHub, GitLab, Gitea...). Two ways, chosen on the GitHub page:

* "panel" (default): the panel pushes. Oxidized names each backup after the device ("default/core-1"), without an
  extension; the panel keeps its own copy of the repository in which every file gets an extension chosen by the
  device's model (e.g. RouterOS ".rsc"), commit for commit, and pushes that. The sync never changes Oxidized's
  repository (only an admin removing left-over files on the Changes page does, with a normal commit that this copies).
* "oxidized": Oxidized's own githubrepo hook pushes its repository as it is (no extensions). See app.py.

The copy is made with git fast-export | (rename paths) | git fast-import, with marks files so each sync only
handles new commits. The result is deterministic: rebuilding it from scratch gives the same commit ids, so a
rebuild never conflicts with what is already on GitHub.
"""

import datetime
import json
import os
import re
import shutil
import subprocess
import threading

import core

EXPORT_DIR = os.path.join(core.DATA_DIR, "github-export.git")
SRC_MARKS = os.path.join(core.DATA_DIR, "github-export.src-marks")
DST_MARKS = os.path.join(core.DATA_DIR, "github-export.dst-marks")
GH_KEY = os.path.join(core.OX_DIR, ".ssh", "github")
KNOWN_HOSTS = os.path.join(core.DATA_DIR, "known_hosts")
NAMES_FILE = os.path.join(core.DATA_DIR, "github-export.names.json")
EXTENSIONS = {"routeros": ".rsc", "junos": ".conf", "ios": ".cfg", "iosxe": ".cfg", "nxos": ".cfg",
              "eos": ".cfg", "edgeos": ".txt", "vyos": ".txt", "fortios": ".conf", "procurve": ".cfg",
              "cambium": ".cfg"}
DEFAULT_EXT = ".txt"
EXT_RE = re.compile(r"^(\.[A-Za-z0-9_-]{1,10})?$")
_lock = threading.Lock()
# The panel runs as root; Oxidized's repository belongs to Oxidized's user, and git refuses a repository owned by
# someone else ("dubious ownership") unless told otherwise. Every git call here starts with GIT.
GIT = ["git", "-c", "safe.directory=*"]


def ssh_opts():
    os.makedirs(core.DATA_DIR, exist_ok=True)
    return ["-i", GH_KEY, "-o", "IdentitiesOnly=yes", "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
            "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]


def ext_table(st=None):
    """(model -> extension, extension for other models) from the settings, else the built-in defaults."""
    st = st or core.load_state()
    table = st.get("github_ext")
    default = st.get("github_ext_default")
    return (dict(EXTENSIONS) if table is None else dict(table)), (DEFAULT_EXT if default is None else default)


def ext_for_model(model, table, default):
    return table.get((model or "").lower(), default)


def parse_ext_table(text):
    """'model = .ext' lines from the GitHub page -> dict. Raises ValueError on a bad line."""
    out = {}
    for n, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        model, sep, ext = (x.strip() for x in line.partition("="))
        ext = ext if not ext or ext.startswith(".") else "." + ext
        if not sep or not re.match(r"^[A-Za-z0-9_-]+$", model) or not EXT_RE.match(ext):
            raise ValueError(f"Extensions, line {n}: use 'model = .ext', e.g. 'routeros = .rsc'")
        out[model.lower()] = ext
    return out


class Namer:
    """Gives each file name its extension, once: a name keeps the extension it got first, even if the device later
    leaves the device list, so rebuilding the copy always gives the same commits."""

    def __init__(self, models, default_model, table, default):
        self.models, self.default_model, self.table, self.default = models, default_model, table, default
        self.sig = json.dumps([table, default], sort_keys=True)
        try:
            with open(NAMES_FILE) as f:
                saved = json.load(f)
        except (OSError, ValueError):
            saved = {}
        self.names = saved.get("names", {}) if saved.get("sig") == self.sig else {}
        self.changed = saved.get("sig") not in (None, self.sig)   # the table was edited: everything is renamed

    def ext(self, name):
        if name not in self.names:
            self.names[name] = ext_for_model(self.models.get(name) or self.default_model, self.table, self.default)
        return self.names[name]

    def save(self):
        tmp = NAMES_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"sig": self.sig, "names": self.names}, f)
        os.replace(tmp, NAMES_FILE)


def _add_ext(path, namer):
    """Add the extension to a path from a fast-export stream (bytes; C-quoted if it has special characters)."""
    quoted = path.startswith(b'"') and path.endswith(b'"') and len(path) > 1
    raw = path[1:-1] if quoted else path
    name = raw.rsplit(b"/", 1)[-1].decode("utf-8", "replace")
    ext = namer.ext(name).encode()
    if not ext or raw.endswith(ext):
        return path
    return b'"' + raw + ext + b'"' if quoted else raw + ext


def rewrite(src, dst, namer):
    """Copy a fast-export stream, adding extensions to file paths. Data blocks are copied byte for byte, so a
    config that happens to contain a line like "M 100644 ..." is never touched."""
    while True:
        line = src.readline()
        if not line:
            break
        if line.startswith(b"data "):
            n = int(line[5:].strip())
            dst.write(line)
            dst.write(src.read(n))
            continue
        if line.startswith(b"M "):
            parts = line.rstrip(b"\n").split(b" ", 3)
            if len(parts) == 4:
                parts[3] = _add_ext(parts[3], namer)
                line = b" ".join(parts) + b"\n"
        elif line.startswith(b"D "):
            line = b"D " + _add_ext(line[2:].rstrip(b"\n"), namer) + b"\n"
        dst.write(line)


def _source_repo():
    found = core.repos()
    if not found:
        raise RuntimeError("No local config repository yet; it appears after Oxidized's first successful backup.")
    if len(found) > 1:
        raise RuntimeError("Oxidized keeps several repositories (" + ", ".join(os.path.basename(r) for r in found) +
                           "), which can't share one remote. Set single_repo: true under output.git first.")
    return found[0]


def _reset_export():
    shutil.rmtree(EXPORT_DIR, ignore_errors=True)
    for p in (SRC_MARKS, DST_MARKS):         # (NAMES_FILE stays: names keep their extension across rebuilds)
        if os.path.exists(p):
            os.remove(p)


def export(full=False):
    """Bring the panel's copy up to date with Oxidized's repository. Returns the number of new commits."""
    src = _source_repo()
    cfg, _ = core.load_config()
    namer = Namer({n.get("hostname"): n.get("os") for n in core.cached_source() or []},
                  (cfg or {}).get("model") or "", *ext_table())
    if full or namer.changed:
        _reset_export()
    if not os.path.isdir(EXPORT_DIR):
        for p in (SRC_MARKS, DST_MARKS):        # marks without the copy they describe are useless
            if os.path.exists(p):
                os.remove(p)
        subprocess.run([*GIT, "init", "-q", "--bare", EXPORT_DIR], check=True, capture_output=True, timeout=30)
    before = _count(EXPORT_DIR)
    # --import-marks only when the file exists (older git has no --import-marks-if-exists for fast-export)
    src_in = [f"--import-marks={SRC_MARKS}"] if os.path.exists(SRC_MARKS) else []
    dst_in = [f"--import-marks={DST_MARKS}"] if os.path.exists(DST_MARKS) else []
    fe = subprocess.Popen([*GIT, "-C", src, "fast-export", "--all", "--signed-tags=strip", "--reencode=yes",
                           *src_in, f"--export-marks={SRC_MARKS}.new"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    fi = subprocess.Popen([*GIT, f"--git-dir={EXPORT_DIR}", "fast-import", "--quiet",
                           *dst_in, f"--export-marks={DST_MARKS}.new"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        rewrite(fe.stdout, fi.stdin, namer)
    finally:
        fi.stdin.close()
    fe_err = fe.stderr.read().decode("utf-8", "replace")
    fi.stdout.read()
    fi_err = fi.stderr.read()
    if fe.wait(timeout=60) or fi.wait(timeout=300):
        _reset_export()                         # start clean next time; the rebuild gives the same commits
        raise RuntimeError("Copying the history failed: " + (fe_err + fi_err.decode("utf-8", "replace")).strip()[-800:])
    for marks in (SRC_MARKS, DST_MARKS):        # git writes no marks file when there was nothing new
        if os.path.exists(marks + ".new"):
            os.replace(marks + ".new", marks)
    namer.save()
    return _count(EXPORT_DIR) - before


def _count(repo):
    r = subprocess.run([*GIT, f"--git-dir={repo}", "rev-list", "--all", "--count"], capture_output=True, text=True)
    return int(r.stdout.strip() or 0) if r.returncode == 0 else 0


def source_head():
    try:
        r = core.git(_source_repo(), "for-each-ref", "--format=%(objectname) %(refname)")
        return r.stdout.strip()
    except RuntimeError:
        return ""


def newest_change():
    """Date of the newest commit in Oxidized's repository, in local time ("" if there's none)."""
    try:
        r = core.git(_source_repo(), "log", "-1", "--all", "--format=%aI")
        return core.local_time(r.stdout.strip())
    except RuntimeError:
        return ""


def nothing_new(output):
    """True if git's porcelain push output says every branch was already on the server."""
    lines = [ln for ln in output.splitlines() if ln.startswith(("=", "*", " ", "+", "-", "!"))]
    return bool(lines) and all(ln.startswith("=") for ln in lines)


def push(remote, full=False, force=False, mode=None):
    """Push the history: the panel's renamed copy ("panel"), or Oxidized's repository as it is ("oxidized").
    force replaces what's on the server. Returns (ok, output)."""
    mode = mode or core.load_state().get("github_mode", "panel")
    with _lock:
        try:
            head = source_head()
            if mode == "oxidized":
                repo, new = _source_repo(), 0
            else:
                repo, new = EXPORT_DIR, export(full=full)
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            return False, str(e)
        env = {**os.environ, "GIT_SSH_COMMAND": "ssh " + " ".join(ssh_opts())}
        r = subprocess.run([*GIT, f"--git-dir={repo}", "push", "--porcelain", *(["--force"] if force else []),
                            remote, "--all"], capture_output=True, text=True, env=env, timeout=300)
        out = (r.stdout + r.stderr).strip()
        if r.returncode == 0:
            core.update_state(lambda st: st.__setitem__("github_synced", head))
        else:
            out += ("\n\nThe server has commits this history doesn't: the repository was made with a README, holds "
                    "files from before, or the push method or file extensions changed since the last push. Either "
                    "recreate the repository empty (no README) and push again, or use 'Replace what's on the "
                    "server'." if "fetch first" in out or "non-fast-forward" in out or "rejected" in out else "")
        return r.returncode == 0, (f"{new} new commit(s) copied.\n" if new else "") + out


def sync_if_needed():
    """Called by the background loop: push when Oxidized's repository has changed since the last good push."""
    st = core.load_state()
    if not st.get("github_auto") or not st.get("github_remote") or st.get("github_mode", "panel") != "panel":
        return None
    head = source_head()
    if not head or head == st.get("github_synced"):
        return None
    ok, out = push(st["github_remote"])
    last = {"at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "ok": ok, "output": out[-3000:],
            "auto": True}
    core.update_state(lambda s: s.__setitem__("github_last", last))
    return ok
