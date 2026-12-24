"""Run commands on devices over SSH, Unimus "mass config push" style.

A job runs in a background thread, a few devices at a time. Each device's output, status and timing is saved to
/data/jobs/<id>.json as it finishes, so the job page can show progress and keep the history.
"""

import concurrent.futures
import datetime
import glob
import json
import os
import re
import secrets
import threading

import paramiko

import core

JOBS_DIR = os.path.join(core.DATA_DIR, "jobs")
KNOWN_HOSTS = os.path.join(core.DATA_DIR, "device_known_hosts")
_hk_lock = threading.Lock()
JOB_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
MAX_OUTPUT = 200_000

# Output that means the device rejected something, even though SSH itself worked.
ERROR_RE = re.compile(
    r"^\s*(failure:|syntax error|expected end of command|bad command name|input does not match|no such item|"
    r"invalid value|ambiguous value|script error|error:|invalid input|% ?invalid|% ?incomplete|unknown command|"
    r"command not found|not enough permissions|permission denied)", re.I | re.M)

_lock = threading.RLock()
_cancel = {}


def _now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _path(jid):
    if not JOB_ID_RE.match(jid or ""):
        raise ValueError("bad job id")
    return os.path.join(JOBS_DIR, jid + ".json")


def save_job(job):
    os.makedirs(JOBS_DIR, exist_ok=True)
    with _lock:
        p = _path(job["id"])
        tmp = p + ".tmp"
        with open(tmp, "w") as f:
            json.dump(job, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)


def load_job(jid):
    with _lock, open(_path(jid)) as f:
        return json.load(f)


_NUM_RE = re.compile(r"\d+")
STATUS_ORDER = {"error": 0, "warning": 1, "running": 2, "pending": 3, "ok": 4, "skipped": 5}


def group_results(job, loose=False):
    """Devices with the same result, problems first. loose=True treats all numbers as equal (uptime, counters)."""
    groups = {}
    for name, r in job["results"].items():
        out = "\n".join(line.rstrip() for line in (r.get("output") or "").strip().splitlines())
        key = (r["status"], _NUM_RE.sub("#", out) if loose else out)
        g = groups.setdefault(key, {"status": r["status"], "output": r.get("output") or "", "devices": [],
                                    "varies": False})
        if g["devices"] and out != "\n".join(x.rstrip() for x in g["output"].strip().splitlines()):
            g["varies"] = True                      # numbers differ between these devices
        g["devices"].append({"name": name, "ip": r.get("ip"), "model": r.get("model"), "ended": r.get("ended")})
    return sorted(groups.values(), key=lambda g: (STATUS_ORDER.get(g["status"], 9), -len(g["devices"])))


def summarize(job):
    counts = {}
    for r in job["results"].values():
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return counts


def list_jobs(limit=200):
    out = []
    for p in sorted(glob.glob(os.path.join(JOBS_DIR, "*.json")), reverse=True)[:limit]:
        try:
            with open(p) as f:
                j = json.load(f)
        except (OSError, ValueError):
            continue
        out.append({k: j.get(k) for k in ("id", "name", "user", "created", "finished", "status", "cred", "mode")}
                   | {"counts": summarize(j), "targets": len(j["results"])})
    return out


class _RememberFirstKey(paramiko.MissingHostKeyPolicy):
    """Trust a device's SSH key the first time, remember it, and refuse to connect if it ever changes: a changed key
    may mean someone is intercepting the connection to capture the password the panel is about to send."""

    def missing_host_key(self, client, hostname, key):
        with _hk_lock:
            keys = paramiko.HostKeys()
            if os.path.exists(KNOWN_HOSTS):
                keys.load(KNOWN_HOSTS)
            keys.add(hostname, key.get_name(), key)
            os.makedirs(core.DATA_DIR, exist_ok=True)
            tmp = KNOWN_HOSTS + ".tmp"
            keys.save(tmp)
            os.chmod(tmp, 0o600)
            os.replace(tmp, KNOWN_HOSTS)


def forget_host_keys(host=None):
    """Forget one device's saved SSH key (all ports), or every device's. Returns how many were removed."""
    with _hk_lock:
        if not os.path.exists(KNOWN_HOSTS):
            return 0
        if host is None:
            keys = paramiko.HostKeys(KNOWN_HOSTS)
            os.remove(KNOWN_HOSTS)
            return len(keys)
        keys = paramiko.HostKeys(KNOWN_HOSTS)
        gone = [k for k in list(keys.keys()) if k == host or k.startswith(f"[{host}]:")]
        for k in gone:
            del keys[k]
        tmp = KNOWN_HOSTS + ".tmp"
        keys.save(tmp)
        os.chmod(tmp, 0o600)
        os.replace(tmp, KNOWN_HOSTS)
        return len(gone)


def ssh_test(host, port, username, password, timeout=10):
    """Log in over SSH and out again, to check an address and account before a device is added. Raises on failure."""
    client = paramiko.SSHClient()
    with _hk_lock:
        if os.path.exists(KNOWN_HOSTS):
            client.get_host_keys().load(KNOWN_HOSTS)
    client.set_missing_host_key_policy(_RememberFirstKey())
    try:
        client.connect(host, port=int(port or 22), username=username, password=password, look_for_keys=False,
                       allow_agent=False, timeout=timeout, banner_timeout=timeout, auth_timeout=timeout)
    except paramiko.BadHostKeyException:
        raise RuntimeError(f"{host}'s SSH key has changed since the panel first connected.") from None
    finally:
        client.close()


def ssh_run(host, port, username, password, command, mode, timeout):
    """Run a command (or each line separately) over one SSH connection. Returns the combined output."""
    client = paramiko.SSHClient()
    with _hk_lock:
        if os.path.exists(KNOWN_HOSTS):
            client.get_host_keys().load(KNOWN_HOSTS)
    client.set_missing_host_key_policy(_RememberFirstKey())
    try:
        client.connect(host, port=int(port or 22), username=username, password=password, look_for_keys=False,
                       allow_agent=False, timeout=timeout, banner_timeout=timeout, auth_timeout=timeout)
    except paramiko.BadHostKeyException:
        client.close()
        raise RuntimeError(f"{host}'s SSH key has changed since the panel first connected, so nothing was sent. "
                           "Someone may be intercepting the connection. If the device was replaced or reset, "
                           "forget its saved key on the Service page and run again.") from None
    try:
        command = command.replace("\r\n", "\n").strip()
        chunks = [command] if mode == "script" else [ln for ln in command.splitlines() if ln.strip()]
        out = []
        for chunk in chunks:
            _stdin, stdout, stderr = client.exec_command(chunk, timeout=timeout)
            o = stdout.read().decode("utf-8", "replace")
            e = stderr.read().decode("utf-8", "replace")
            if mode != "script":
                out.append(f">>> {chunk}\n")
            out.append(o)
            if e:
                out.append(e)
            if sum(len(x) for x in out) > MAX_OUTPUT:
                out.append("\n[output cut off]\n")
                break
        return "".join(out).replace("\r", "")
    finally:
        client.close()


def start_job(user, name, command, mode, cred, targets, threads=5, timeout=30, stop_on_error=True,
              backup_after=False):
    jid = datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    job = {"id": jid, "name": name or "Ad-hoc command", "user": user, "created": _now(), "finished": None,
           "status": "running", "command": command, "mode": mode, "cred": cred, "threads": threads,
           "timeout": timeout, "stop_on_error": stop_on_error, "backup_after": backup_after, "backups": None,
           "results": {t["name"]: {"ip": t["ip"], "model": t.get("model"), "group": t.get("group"),
                                   "status": "pending", "output": "", "started": None, "ended": None}
                       for t in targets}}
    save_job(job)
    ev = threading.Event()
    _cancel[jid] = ev
    threading.Thread(target=_run, args=(job, targets, ev), daemon=True, name=f"job-{jid}").start()
    return jid


def stop_job(jid):
    ev = _cancel.get(jid)
    if ev:
        ev.set()
        return True
    return False


def _run(job, targets, ev):
    cfg, _err = core.load_config()
    st = core.load_state()

    def update(name, **kw):
        with _lock:
            job["results"][name].update(kw)
            save_job(job)

    def one(t):
        name = t["name"]
        if ev.is_set():
            update(name, status="skipped", output="Skipped: the job was stopped.")
            return
        acc = core.resolve_access(cfg, st, name, t.get("model"), t.get("group"), job["cred"])
        if not acc["username"]:
            update(name, status="error", output=f"No username for this device in the {job['cred']} credentials.")
        elif acc["vars"].get("ssh_proxy"):
            update(name, status="error", output="This device uses a jump host, which the command runner can't use.")
        else:
            update(name, status="running", started=_now())
            try:
                out = ssh_run(t["ip"], acc["vars"].get("ssh_port", 22), acc["username"], acc["password"],
                              job["command"], job["mode"], job["timeout"])
                status = "warning" if ERROR_RE.search(out) else "ok"
            except Exception as e:  # noqa: BLE001 - report any SSH failure per device
                out, status = f"{type(e).__name__}: {e}", "error"
            update(name, status=status, output=out, ended=_now())
        if job["stop_on_error"] and job["results"][name]["status"] in ("error", "warning"):
            ev.set()

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(job["threads"], 20))) as ex:
            list(ex.map(one, targets))
        if job["backup_after"]:
            queued = []
            for name, r in job["results"].items():
                if r["status"] in ("ok", "warning"):
                    try:
                        core.ox_next(name)
                        queued.append(name)
                    except Exception:  # noqa: BLE001
                        pass
            job["backups"] = queued
    finally:
        with _lock:
            job["status"] = "stopped" if ev.is_set() else "done"
            job["finished"] = _now()
            save_job(job)
        _cancel.pop(job["id"], None)
