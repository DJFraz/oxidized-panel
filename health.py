"""Backup health: how long since each device's last good backup (stale warnings), and config checks.

Oxidized only reports each device's most recent attempt, so the monitor records when it sees a device succeed
(panel-data/health.json). The last saved change in git also proves a good backup at that time, so the newer of the
two counts. Config checks are rules every device's current config must (or must not) contain; results are worked
out again whenever a config, a rule or the device list changes.
"""

import calendar
import hashlib
import json
import os
import re
import subprocess
import threading
import time

import core

FILE = os.path.join(core.DATA_DIR, "health.json")
_lock = threading.Lock()
MAX_PATTERN = 500
COMMENT_RE = re.compile(r"^\s*[#!]")


# --------------------------------------------------------------------------- storage

def load():
    try:
        with open(FILE) as f:
            h = json.load(f)
    except (FileNotFoundError, ValueError):
        h = {}
    return {"last_ok": {}, "first_seen": {}, "stale_sent": [], "checks": {"key": "", "results": {}, "devices": {}},
            "check_sent": {}} | h


def save(h):
    os.makedirs(core.DATA_DIR, exist_ok=True)
    tmp = FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(h, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, FILE)


def _epoch(oxidized_time):
    """Oxidized's "2026-12-27 17:51:37 UTC" -> epoch seconds, or None."""
    try:
        return calendar.timegm(time.strptime(str(oxidized_time).replace(" UTC", ""), "%Y-%m-%d %H:%M:%S"))
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- last good backup

_commit_cache = {"key": None, "times": {}}


def _last_commits():
    """{path: epoch of its last commit} for every file in every repository (one git log per repository, cached
    until a repository's HEAD moves)."""
    heads = tuple((r, core.git(r, "rev-parse", "HEAD").stdout.strip()) for r in core.repos())
    if _commit_cache["key"] == heads:
        return _commit_cache["times"]
    times = {}
    for repo, head in heads:
        if not head:
            continue
        out = core.git(repo, "log", "--format=@%ct", "--name-only", "--diff-filter=AMRCT", timeout=120).stdout
        when = None
        for line in out.splitlines():
            if line.startswith("@"):
                when = int(line[1:] or 0)
            elif line.strip() and when:
                key = (repo, line.strip())
                if key not in times:
                    times[key] = when
    _commit_cache.update(key=heads, times=times)
    return times


def _device_paths(n):
    name, group = n.get("name") or "", n.get("group")
    return ([f"{group}/{name}"] if group else []) + [name]


def last_good(nodes, h=None):
    """{name: epoch of the last good backup or None} for Oxidized's devices."""
    h = h or load()
    commits = _last_commits()
    by_path = {}
    for (repo, path), t in commits.items():
        base = os.path.basename(repo)[:-4]
        for key in (path, f"{base}/{path}"):
            by_path[key] = max(by_path.get(key, 0), t)
    out = {}
    for n in nodes:
        seen = h["last_ok"].get(n["name"])
        saved = max((by_path.get(p, 0) for p in _device_paths(n)), default=0) or None
        if n.get("_status") == "success":
            seen = max(seen or 0, _epoch((n.get("last") or {}).get("end")) or 0) or seen
        out[n["name"]] = max(x for x in (seen, saved, 0) if x is not None) or None
    return out


def stale_hours(st=None):
    return int((st or core.load_state()).get("stale_hours", 48) or 0)


def stale(nodes, st=None, h=None, now=None):
    """{name: {"since": epoch or None, "age_h": hours}} for devices without a good backup within stale_hours.
    A device that has never backed up counts once it has been in the list that long. Empty when turned off."""
    limit = stale_hours(st)
    if not limit:
        return {}
    h = h or load()
    now = now or time.time()
    good = last_good(nodes, h)
    out = {}
    for n in nodes:
        since = good.get(n["name"])
        start = since or h["first_seen"].get(n["name"])
        if start and now - start > limit * 3600:
            out[n["name"]] = {"since": since, "age_h": int((now - start) // 3600)}
    return out


def age_text(hours):
    if hours is None:
        return ""
    if hours < 48:
        return f"{hours} h"
    return f"{hours // 24} days"


def record(nodes):
    """Called by the monitor with Oxidized's device list: remember successes and when each device was first seen.
    Returns the saved state."""
    with _lock:
        h = load()
        now = int(time.time())
        for n in nodes:
            h["first_seen"].setdefault(n["name"], now)
            if n.get("_status") == "success":
                t = _epoch((n.get("last") or {}).get("end"))
                if t and t > h["last_ok"].get(n["name"], 0):
                    h["last_ok"][n["name"]] = t
        names = {n["name"] for n in nodes}
        for k in ("last_ok", "first_seen"):           # forget removed devices
            h[k] = {x: v for x, v in h[k].items() if x in names}
        save(h)
        return h


# --------------------------------------------------------------------------- config checks

def new_rule_id():
    return hashlib.sha1(os.urandom(16)).hexdigest()[:10]


def validate_rule(r):
    """Clean a rule from the form; raises ValueError with a message for the page."""
    name = (r.get("name") or "").strip()[:100]
    pattern = (r.get("pattern") or "").strip("\r\n")
    if not name:
        raise ValueError("Give the check a name.")
    if not pattern.strip():
        raise ValueError("Enter the text to look for.")
    if len(pattern) > MAX_PATTERN:
        raise ValueError(f"The text to look for can be at most {MAX_PATTERN} characters.")
    kind = "absent" if r.get("kind") == "absent" else "present"
    regex = bool(r.get("regex"))
    if regex:
        try:
            re.compile(pattern, re.M)
        except re.error as e:
            raise ValueError(f"That isn't a valid regular expression: {e}") from None

    def lst(v):
        if isinstance(v, str):
            v = re.split(r"[,\s]+", v)
        return sorted({x.strip() for x in v or [] if x.strip()})[:50]
    return {"id": r.get("id") or new_rule_id(), "name": name, "kind": kind, "pattern": pattern, "regex": regex,
            "models": sorted({m.lower() for m in lst(r.get("models"))}), "groups": lst(r.get("groups")),
            "tags": lst(r.get("tags")), "enabled": bool(r.get("enabled", True)),
            "notes": (r.get("notes") or "").strip()[:300]}


def applies(rule, node, tags):
    if rule["models"] and (node.get("model") or "").lower() not in rule["models"]:
        return False
    if rule["groups"] and (node.get("group") or "") not in rule["groups"]:
        return False
    if rule["tags"] and not set(rule["tags"]) & set(tags.get(node["name"], [])):
        return False
    return True


def _found(rule, text):
    lines = "\n".join(ln for ln in text.splitlines() if not COMMENT_RE.match(ln))
    if rule["regex"]:
        return re.search(rule["pattern"], lines, re.M) is not None
    return all(p.strip() in lines for p in rule["pattern"].splitlines() if p.strip())


def passes(rule, text):
    return _found(rule, text) == (rule["kind"] == "present")


def current_configs(nodes):
    """{name: config text} of each device's current file, read in one git process per repository."""
    want = {}
    for repo in core.repos():
        files = set(core.git(repo, "ls-tree", "-r", "--name-only", "HEAD").stdout.splitlines())
        for n in nodes:
            if n["name"] in want:
                continue
            for p in _device_paths(n):
                if p in files:
                    want[n["name"]] = (repo, p)
                    break
    out = {}
    by_repo = {}
    for name, (repo, path) in want.items():
        by_repo.setdefault(repo, []).append((name, path))
    for repo, items in by_repo.items():
        req = "".join(f"HEAD:{p}\n" for _n, p in items).encode()
        r = subprocess.run(["git", "-c", "safe.directory=*", "--git-dir", repo, "cat-file", "--batch"], input=req,
                           capture_output=True, timeout=120)
        data, pos = r.stdout, 0
        for name, _p in items:
            nl = data.find(b"\n", pos)
            if nl < 0:
                break
            head = data[pos:nl].split()
            pos = nl + 1
            if len(head) < 3 or head[1] != b"blob":
                continue
            size = int(head[2])
            out[name] = data[pos:pos + size].decode("utf-8", "replace")
            pos += size + 1
    return out


def run_checks(nodes, st=None, force=False):
    """Work out every rule for every device if anything changed. Returns
    {"results": {rule_id: {"fail": [names], "pass": n}}, "devices": {name: [failed rule ids]}}."""
    st = st or core.load_state()
    rules = [r for r in st.get("checks", []) if r.get("enabled", True)]
    tags = core.tags_by_name()
    heads = [core.git(r, "rev-parse", "HEAD").stdout.strip() for r in core.repos()]
    key = hashlib.sha1(json.dumps([rules, heads, sorted((n["name"], n.get("model"), n.get("group")) for n in nodes),
                                   sorted(tags.items())], sort_keys=True).encode()).hexdigest()
    with _lock:
        h = load()
        if not force and h["checks"]["key"] == key:
            return h["checks"]
    texts = current_configs(nodes) if rules else {}
    results, devices = {}, {}
    for r in rules:
        res = {"fail": [], "pass": 0}
        for n in nodes:
            if n["name"] not in texts or not applies(r, n, tags):
                continue
            if passes(r, texts[n["name"]]):
                res["pass"] += 1
            else:
                res["fail"].append(n["name"])
                devices.setdefault(n["name"], []).append(r["id"])
        res["fail"].sort()
        results[r["id"]] = res
    checks = {"key": key, "results": results, "devices": devices, "at": int(time.time())}
    with _lock:
        h = load()
        h["checks"] = checks
        save(h)
    return checks


def new_check_failures(checks):
    """[(device, rule id)] that fail now but didn't when last reported; remembers what was reported."""
    with _lock:
        h = load()
        before = {(d, r) for d, rs in h["check_sent"].items() for r in rs}
        now = {(d, r) for d, rs in checks["devices"].items() for r in rs}
        h["check_sent"] = checks["devices"]
        save(h)
    return sorted(now - before)


def new_stale(stale_now):
    """Devices that became stale since the last report; remembers them (a device that recovers can alert again).
    The very first call only records, so updating the panel doesn't report every device that's already stale."""
    with _lock:
        h = load()
        first = not h.get("stale_started")
        before = set(h["stale_sent"])
        h["stale_sent"] = sorted(stale_now)
        h["stale_started"] = True
        save(h)
    return [] if first else sorted(set(stale_now) - before)   # the first run (e.g. just updated) is a baseline
