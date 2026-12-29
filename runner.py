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
import time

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
        out.append({k: j.get(k) for k in ("id", "name", "user", "created", "finished", "status", "cred", "mode",
                                       "login_user")}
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
              backup_after=False, on_done=None, login=None):
    """Start a job in a background thread and return its id. on_done(job) is called when it ends.
    cred "once" with login=(username, password): that account on every device, for this job only. The password
    stays in memory: the job file records only the username."""
    if cred == "once" and not (login and login[0]):
        raise ValueError("A one-time account needs a username.")
    jid = datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    job = {"id": jid, "name": name or "Ad-hoc command", "user": user, "created": _now(), "finished": None,
           "status": "running", "command": command, "mode": mode, "cred": cred,
           "login_user": login[0] if cred == "once" else None, "threads": threads,
           "timeout": timeout, "stop_on_error": stop_on_error, "backup_after": backup_after, "backups": None,
           "results": {t["name"]: {"ip": t["ip"], "model": t.get("model"), "group": t.get("group"),
                                   "status": "pending", "output": "", "started": None, "ended": None}
                       for t in targets}}
    save_job(job)
    ev = threading.Event()
    _cancel[jid] = ev
    threading.Thread(target=_run, args=(job, targets, ev, on_done, login if cred == "once" else None), daemon=True,
                     name=f"job-{jid}").start()
    return jid


def stop_job(jid):
    ev = _cancel.get(jid)
    if ev:
        ev.set()
        return True
    return False


def _run(job, targets, ev, on_done=None, login=None):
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
        if login:                              # one-time account: the device's port and jump host, this login
            acc = core.resolve_access(cfg, st, name, t.get("model"), t.get("group"), "push")
            acc = {**acc, "username": login[0], "password": login[1]}
        else:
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
        if on_done:
            try:
                on_done(job)
            except Exception:  # noqa: BLE001, S110 - a failed alert must not hide the job's own result
                pass


# --------------------------------------------------------------------------- restore a saved config (RouterOS)

RESTORE_FILE = "panel-restore.rsc"
RESTORE_ACTIONS = {
    "upload": "Upload only",
    "dryrun": "Upload and check (dry run)",
    "import": "Upload and import onto the running router",
    "reset": "Upload, reset and restore (full restore)",
}


def restore_commands(action, from_line=None, fname=RESTORE_FILE):
    """The RouterOS commands a restore action runs after the upload (none for "upload")."""
    if action == "dryrun":
        return [f"/import file-name={fname} verbose=yes dry-run"]
    if action == "import":
        return [f"/import file-name={fname} verbose=yes" + (f" from-line={int(from_line)}" if from_line else "")]
    if action == "reset":
        return [f"/system reset-configuration no-defaults=yes skip-backup=yes keep-users=yes run-after-reset={fname}"]
    return []


LOG_TAG = "panel restore"      # + the job's short id: what the router logs for this run
RESET_FIRST_WAIT = 20          # seconds before looking for the router after a reset
RESET_UP_LIMIT = 360           # how long the router may take to answer SSH again
RESET_SCRIPT_LIMIT = 180       # then how long the restore script may take (RouterOS stops it after a few minutes)
RESET_POLL = 10


def _menu_line(line):
    """An export's menu line ("/ip dhcp-client"): a path, no command arguments."""
    return line.startswith("/") and "=" not in line and "[" not in line and '"' not in line


def wrap_script(text, tag=LOG_TAG):
    """The export with every command wrapped so a line that fails is logged on the router and the script carries
    on. Menu lines stay as they are (RouterOS keeps the menu for commands inside :do). Long lines that the export
    split with a trailing backslash are joined first."""
    out, cmd, start, menu = [], None, 0, ""
    src = text.replace("\r\n", "\n").split("\n")

    def flush():
        if cmd is None:
            return
        verb = cmd.split(None, 1)[0] if cmd.split() else ""
        what = re.sub(r"[^A-Za-z0-9 /_.-]", "", f"{menu} {verb}".strip())[:80]
        out.append(f':do {{ {cmd} }} on-error={{ :log warning "{tag}: line {start} failed ({what})" }}')

    for i, line in enumerate(src, 1):
        if cmd is not None:                       # continuation of a split line
            cmd += line.lstrip()
            if cmd.endswith("\\"):
                cmd = cmd[:-1]
                continue
            flush()
            cmd = None
            continue
        s = line.strip()
        if not s or s.startswith("#"):
            out.append(line)
        elif _menu_line(s):
            menu = s
            out.append(s)
        else:
            cmd, start = s, i
            if cmd.endswith("\\"):
                cmd = cmd[:-1]
                continue
            flush()
            cmd = None
    flush()
    return "\n".join(out)


def restore_text(text, action, delay=True, carry=False, tag=LOG_TAG):
    """The file to upload: the saved export (each command wrapped to carry on past errors, if asked), with a short
    wait first for a full restore so interfaces are up, and a line at the end that tells the panel it finished."""
    text = text.replace("\r\n", "\n")
    if carry and action in ("import", "reset"):
        text = wrap_script(text, tag)
    if action == "reset":
        if delay:
            text = ":delay 15s\n" + text
        text = text.rstrip("\n") + f'\n:log info "{tag}: finished"\n'
    return text


def _read_log(client, tag, timeout, also=""):
    q = f'/log print without-paging where message~"{tag}' + (f"|{also}" if also else "") + '"'
    _i, o, _e = client.exec_command(q, timeout=timeout)
    return [x.strip() for x in o.read().decode("utf-8", "replace").replace("\r", "").split("\n") if x.strip()]


def _remove_restore_file(client, timeout, out):
    """Delete the uploaded file once the router no longer needs it: it holds a whole config."""
    try:
        client.exec_command(f'/file remove [find where name~"{RESTORE_FILE}"]', timeout=timeout)[1].read()
        out.append(f">>> removed {RESTORE_FILE} from the router\n")
    except Exception:  # noqa: BLE001 - not worth failing the job for
        out.append(f">>> couldn't remove {RESTORE_FILE} from the router; delete it under Files\n")


def _after_reset(host, port, username, password, timeout, out, tag=LOG_TAG):
    """After a full restore: wait for the router to answer again (accepting its new SSH key: a reset makes one),
    then read what the restore script logged. Returns "ok" or "warning"."""
    forget_host_keys(host)
    out.append(f"\n>>> waiting for {host} to come back (up to {RESET_UP_LIMIT // 60} minutes)…\n")
    time.sleep(RESET_FIRST_WAIT)
    t0, client = time.time(), None
    while time.time() - t0 < RESET_UP_LIMIT:
        try:
            client = _connect(host, port, username, password, min(timeout, 15))
            break
        except RuntimeError:                  # caught the old key just before the reboot: forget it again
            forget_host_keys(host)
        except Exception:  # noqa: BLE001 - still rebooting
            pass
        time.sleep(RESET_POLL)
    if client is None:
        out.append(f">>> {host} didn't answer SSH within {RESET_UP_LIMIT // 60} minutes. Check it from the console: "
                   "the restore may have changed its address or turned SSH off.\n")
        return "warning"
    out.append(f">>> {host} is back (it has a new SSH key after the reset; the panel saved it).\n")
    lines, t1 = [], time.time()
    try:
        while True:
            lines = _read_log(client, tag, timeout, "run-after-reset")
            done = any(f"{tag}: finished" in x for x in lines) or any("run-after-reset" in x for x in lines)
            if done or time.time() - t1 > RESET_SCRIPT_LIMIT:
                break
            time.sleep(RESET_POLL)
        if done:
            _remove_restore_file(client, timeout, out)
    finally:
        client.close()
    failed = [x for x in lines if "failed" in x or "error" in x.lower()]
    finished = any(f"{tag}: finished" in x for x in lines)
    if lines:
        out.append(">>> from the router's log:\n" + "\n".join(lines) + "\n")
    if finished and not failed:
        out.append(">>> The restore script ran to the end with no errors.\n")
        return "ok"
    if finished:
        out.append(f">>> The restore script ran to the end, but {len(failed)} line{'s' if len(failed) != 1 else ''} "
                   "failed (above). Check those settings on the router.\n")
    else:
        out.append(">>> The restore script stopped before the end (see the error above), so the settings after "
                   "that line weren't applied. Turn on \"Carry on past lines that fail\" to restore the rest, or "
                   "fix the line on the router.\n" if failed else
                   ">>> The panel didn't see the restore script finish. Check the router's log.\n")
    return "warning"


def _restore(job, host, port, username, password, text, cmds, timeout, tag=LOG_TAG):
    name = next(iter(job["results"]))

    def update(**kw):
        with _lock:
            job["results"][name].update(kw)
            save_job(job)
    update(status="running", started=_now())
    out = []
    client = paramiko.SSHClient()
    with _hk_lock:
        if os.path.exists(KNOWN_HOSTS):
            client.get_host_keys().load(KNOWN_HOSTS)
    client.set_missing_host_key_policy(_RememberFirstKey())
    status = "ok"
    try:
        try:
            client.connect(host, port=int(port or 22), username=username, password=password, look_for_keys=False,
                           allow_agent=False, timeout=timeout, banner_timeout=timeout, auth_timeout=timeout)
        except paramiko.BadHostKeyException:
            raise RuntimeError(f"{host}'s SSH key has changed since the panel first connected, so nothing was "
                               "sent. If the device was replaced or reset, forget its saved key on the Service "
                               "page and try again.") from None
        sftp = client.open_sftp()
        try:
            with sftp.open(RESTORE_FILE, "w") as f:
                f.write(text.encode())
            size = sftp.stat(RESTORE_FILE).st_size
        finally:
            sftp.close()
        out.append(f">>> uploaded {RESTORE_FILE} ({size} bytes)\n")
        for c in cmds:
            out.append(f">>> {c}\n")
            stdin, stdout, stderr = client.exec_command(c, timeout=timeout)
            if "reset-configuration" in c:
                try:                            # answers "Dangerous! Reset anyway? [y/N]" if the router asks
                    stdin.write("y\n")
                    stdin.flush()
                except OSError:
                    pass
            try:
                o = stdout.read().decode("utf-8", "replace") + stderr.read().decode("utf-8", "replace")
            except OSError:                     # the router dropped the session: expected when it resets
                o = ""
            out.append(o.replace("\r", "") or "(no output)\n")
        refused = re.search(r"not enough permissions|bad command name|expected end of command|failure:", out[-1] if out
                            else "", re.I)
        if any("reset-configuration" in c for c in cmds) and refused:
            out.append("\n>>> RouterOS refused the reset, so nothing was changed on the router. A full restore needs "
                       "an account whose group has ssh, read, write, ftp, reboot and policy "
                       "(see the README's RouterOS permissions).\n")
            status = "error"
        elif any("reset-configuration" in c for c in cmds):
            status = _after_reset(host, port, username, password, timeout, out, tag)
        elif job["restore"].get("carry") and any(c.startswith("/import") for c in cmds):
            failed = [x for x in _read_log(client, tag, timeout) if "failed" in x]
            if failed:
                out.append(f"\n>>> {len(failed)} line{'s' if len(failed) != 1 else ''} failed and {'were' if len(failed) != 1 else 'was'}"
                           " skipped (from the router's log):\n" + "\n".join(failed) + "\n")
                status = "warning"
        if cmds and (refused or not any("reset-configuration" in c for c in cmds)):
            _remove_restore_file(client, timeout, out)       # dry run, import, or a reset that never started
        text_out = "".join(out)
        if status == "ok" and (ERROR_RE.search(text_out) or re.search(r"^\s*(failure|error)\b", text_out, re.I | re.M)
                or re.search(r"\(line \d+ column \d+\)", text_out)):     # RouterOS names the failing line
            status = "warning"
            hint = import_hint(text_out, text)
            if hint:
                out.append("\n>>> " + hint + "\n")
    except Exception as e:  # noqa: BLE001 - report any failure on the job page
        out.append(f"{type(e).__name__}: {e}\n")
        status = "error"
    finally:
        client.close()
    update(status=status, output="".join(out)[-MAX_OUTPUT:],
           ended=_now())
    with _lock:
        job["status"] = "done"
        job["finished"] = _now()
        save_job(job)


def import_hint(output, script):
    """A plain explanation after an import that RouterOS stopped. output: the verbose import's output; script: the
    file sent. Returns "" when there's nothing to add."""
    lines = re.findall(r"^#line (\d+)\s*$", output, re.M)
    m = re.search(r"(?:Script Error: )?failure: (.+)$", output, re.M) or re.search(r"^(.*\(line \d+ column \d+\))", output, re.M)
    if not m or "dry-run" in output.split(">>> ")[-1].split("\n")[0]:
        return ""
    at = int(lines[-1]) if lines else None
    src = script.splitlines()
    what = src[at - 1].strip() if at and 0 < at <= len(src) else ""
    msg = "RouterOS stopped" + (f" at line {at}" if at else "") + (f" ({what})" if what else "") + f": {m.group(1).strip()}."
    if "already exists" in m.group(1):
        msg += (" That item is already on the router: importing an export onto a router that has its config adds"
                " everything again, so it stops at the first item that's already there. The lines before it stayed"
                " applied. To put the whole saved config back, use the full restore (reset and restore). To add the"
                " rest anyway, import again from line " + (str(at + 1) if at else "the next line") + ".")
    elif at:
        msg += f" The lines before it stayed applied. Fix it on the router, then import again from line {at + 1}."
    return msg


def start_restore(user, target, text, action, from_line=None, delay=True, timeout=60, access=None, version="",
                  carry=False):
    """Upload a saved config to one RouterOS device and run the chosen action, as a job. access: the command
    account from core.resolve_access(). Returns the job id."""
    if action not in RESTORE_ACTIONS:
        raise ValueError("Unknown restore action.")
    cmds = restore_commands(action, from_line)
    jid = datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    carry = carry and action in ("import", "reset")
    tag = f"{LOG_TAG} {jid[-6:]}"
    shown = ([f"(upload version {version[:8]} as {RESTORE_FILE}"
              + (", each line set to carry on past errors)" if carry else ")")] + cmds)
    job = {"id": jid, "name": f"Restore {target['name']}: {RESTORE_ACTIONS[action].lower()}", "user": user,
           "created": _now(), "finished": None, "status": "running", "command": "\n".join(shown), "mode": "lines",
           "cred": "push", "threads": 1, "timeout": timeout, "stop_on_error": True, "backup_after": False,
           "backups": None, "restore": {"action": action, "version": version, "from_line": from_line, "carry": carry},
           "results": {target["name"]: {"ip": target["ip"], "model": target.get("model"), "group": target.get("group"),
                                        "status": "pending", "output": "", "started": None, "ended": None}}}
    save_job(job)
    threading.Thread(target=_restore, args=(job, target["ip"], access["vars"].get("ssh_port", 22), access["username"],
                                            access["password"], restore_text(text, action, delay, carry, tag), cmds, timeout, tag),
                     daemon=True, name=f"restore-{jid}").start()
    return jid


# --------------------------------------------------------------------------- RouterOS binary backups (.backup)

BIN_DIR = os.path.join(core.DATA_DIR, "binary-backups")
BIN_KEEP = 24 * 3600                      # a job's .backup files are deleted after a day
KEPT_DIR = os.path.join(BIN_DIR, "devices")   # scheduled ones: devices/<device>/, the newest few kept
KEEP_RANGE = (1, 100)
BACKUP_PW_RE = re.compile(r"^[\x21-\x7e]{1,64}$")   # printable, no spaces or quotes problems below


def _connect(host, port, username, password, timeout):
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
                           "If the device was replaced or reset, forget its saved key on the Service page.") from None
    return client


def binary_backup(host, port, username, password, enc_password=None, timeout=60):
    """Make a RouterOS binary backup on the device, download it over SFTP and delete it from the device.
    Returns the file's bytes. enc_password encrypts the file (RouterOS asks for it when restoring)."""
    if enc_password is not None and not BACKUP_PW_RE.match(enc_password):
        raise ValueError("The backup password can have letters, digits and symbols, no spaces, up to 64.")
    if enc_password and any(c in enc_password for c in "\"\\$"):
        raise ValueError("The backup password can't contain \" \\ or $.")
    name = "panel-" + secrets.token_hex(4)
    opt = f'password="{enc_password}"' if enc_password else "dont-encrypt=yes"
    client = _connect(host, port, username, password, timeout)
    try:
        _in, out, err = client.exec_command(f"/system backup save name={name} {opt}", timeout=timeout)
        said = (out.read() + err.read()).decode("utf-8", "replace").replace("\r", "").strip()
        if ERROR_RE.search(said) or "saved" not in said.lower():
            said = said.replace(enc_password, "***") if enc_password else said
            raise RuntimeError(f"RouterOS didn't save the backup: {said[:300] or 'no answer'}")
        sftp = client.open_sftp()
        try:
            data = None
            for path in (f"{name}.backup", f"flash/{name}.backup"):   # devices with a flash folder keep it there
                try:
                    with sftp.open(path, "rb") as f:
                        data = f.read()
                    break
                except OSError:
                    continue
        finally:
            sftp.close()
        if not data:
            raise RuntimeError("The backup was saved on the device but couldn't be downloaded over SFTP.")
        return data
    finally:
        try:
            _i, o, _e = client.exec_command(f'/file remove [find where name~"{name}"]', timeout=timeout)
            o.read()
        except Exception:  # noqa: BLE001, S110 - best effort: the device may have closed the session
            pass
        client.close()


def bin_dir(jid):
    if not JOB_ID_RE.match(jid or ""):
        raise ValueError("bad job id")
    return os.path.join(BIN_DIR, jid)


def safe_file_name(name):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "device"


def kept_dir(name):
    return os.path.join(KEPT_DIR, safe_file_name(name))


def kept_backups(name):
    """The kept (scheduled) .backup files of a device, newest first: [{"file", "size", "at"}]."""
    d = kept_dir(name)
    out = []
    for f in glob.glob(os.path.join(d, "*.backup")):
        st = os.stat(f)
        out.append({"file": os.path.basename(f), "size": st.st_size, "at": st.st_mtime})
    return sorted(out, key=lambda x: (x["at"], x["file"]), reverse=True)


def kept_summary():
    """{device dir name: (count, newest mtime, total bytes)} for every device with kept files."""
    out = {}
    for d in glob.glob(os.path.join(KEPT_DIR, "*")):
        files = glob.glob(os.path.join(d, "*.backup"))
        if files:
            out[os.path.basename(d)] = (len(files), max(os.path.getmtime(f) for f in files),
                                        sum(os.path.getsize(f) for f in files))
    return out


def store_kept(name, data, keep, stamp=None):
    """Save a .backup as one of the device's kept files and prune to the newest `keep`.
    Returns (file name, how many older were deleted)."""
    stamp = stamp or datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    os.makedirs(BIN_DIR, mode=0o700, exist_ok=True)
    os.makedirs(KEPT_DIR, mode=0o700, exist_ok=True)
    d = kept_dir(name)
    os.makedirs(d, mode=0o700, exist_ok=True)
    fname = f"{safe_file_name(name)}-{stamp}.backup"
    path = os.path.join(d, fname)
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, 0o600)
    return fname, prune_kept(name, keep)


def delete_kept(dname, fname=None):
    """Delete one kept file of a device folder, or (fname None) all of them. dname is the folder name as listed
    (safe_file_name). Returns how many files were deleted."""
    import shutil
    if safe_file_name(dname) != dname or (fname is not None and (not re.fullmatch(r"[A-Za-z0-9._-]+\.backup", fname)
                                                                 or fname.startswith("."))):
        raise ValueError("bad file name")
    d = os.path.join(KEPT_DIR, dname)
    if fname is not None:
        p = os.path.join(d, fname)
        if not os.path.isfile(p):
            return 0
        os.remove(p)
        if not os.listdir(d):
            os.rmdir(d)
        return 1
    n = len(glob.glob(os.path.join(d, "*.backup")))
    shutil.rmtree(d, ignore_errors=True)
    return n


def prune_kept(name, keep):
    """Delete all but the newest `keep` kept files of a device. Returns how many were deleted."""
    gone = 0
    for x in kept_backups(name)[keep:]:
        try:
            os.remove(os.path.join(kept_dir(name), x["file"]))
            gone += 1
        except OSError:
            pass
    return gone


def start_binary_job(user, targets, accesses, enc_password=None, threads=3, timeout=60, keep=None,
                     name=None, on_done=None):
    """Binary backups of several RouterOS devices as a job. accesses: {name: core.resolve_access(..., "push")}.
    Without keep the files go to panel-data/binary-backups/<job id>/ and are deleted after BIN_KEEP; with keep
    (scheduled runs) to devices/<device>/, where the newest `keep` of each device stay. Returns the job id."""
    jid = datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    job = {"id": jid, "name": name or f"Binary backups ({len(targets)} device{'s' if len(targets) != 1 else ''})",
           "user": user, "created": _now(), "finished": None, "status": "running",
           "command": "/system backup save " + ("password=*** (encrypted)" if enc_password else "dont-encrypt=yes")
                      + ", then download over SFTP and delete it from the device",
           "mode": "lines", "cred": "push", "threads": threads, "timeout": timeout, "stop_on_error": False,
           "backup_after": False, "backups": None, "binary": {"files": {}, "encrypted": bool(enc_password),
                                                               "kept": bool(keep),
                                                               "expires": int(datetime.datetime.now().timestamp()) + BIN_KEEP},
           "results": {t["name"]: {"ip": t["ip"], "model": t.get("model"), "group": t.get("group"),
                                   "status": "pending", "output": "", "started": None, "ended": None}
                       for t in targets}}
    save_job(job)
    os.makedirs(BIN_DIR, mode=0o700, exist_ok=True)
    if not keep:
        os.makedirs(bin_dir(jid), mode=0o700, exist_ok=True)

    def one(t):
        name = t["name"]
        acc = accesses.get(name) or {}

        def update(**kw):
            with _lock:
                job["results"][name].update(kw)
                save_job(job)
        if not acc.get("username"):
            update(status="error", output="No command account for this device (Credentials page).")
            return
        if acc["vars"].get("ssh_proxy"):
            update(status="error", output="This device uses a jump host, which the panel can't use for this.")
            return
        update(status="running", started=_now())
        try:
            data = binary_backup(t["ip"], acc["vars"].get("ssh_port", 22), acc["username"], acc["password"],
                                 enc_password, timeout)
            gone = 0
            if keep:
                fname, gone = store_kept(name, data, keep, stamp)
                path = os.path.join(kept_dir(name), fname)
            else:
                fname = f"{safe_file_name(name)}-{stamp}.backup"
                path = os.path.join(bin_dir(jid), fname)
                with open(path, "wb") as f:
                    f.write(data)
                os.chmod(path, 0o600)
            with _lock:
                job["binary"]["files"][name] = os.path.relpath(path, BIN_DIR)
            msg = f"Saved {fname} ({len(data):,} bytes)."
            if keep:
                msg += f" Keeping the newest {keep}" + (f"; {gone} older deleted." if gone else ".")
            update(status="ok", output=msg, ended=_now())
        except Exception as e:  # noqa: BLE001 - report per device
            update(status="error", output=f"{type(e).__name__}: {e}", ended=_now())

    def run():
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(threads, 10))) as ex:
                list(ex.map(one, targets))
        finally:
            with _lock:
                job["status"] = "done"
                job["finished"] = _now()
                save_job(job)
            if on_done:
                try:
                    on_done(job)
                except Exception:  # noqa: BLE001, S110 - a failed notification mustn't break the job
                    pass
    threading.Thread(target=run, daemon=True, name=f"binary-{jid}").start()
    return jid


def job_backups(name):
    """A device's .backup files from one-off jobs that are still on the panel (deleted BIN_KEEP after the job),
    newest first: [{"jid", "file", "size", "at", "expires", "encrypted"}]. Kept copies are in kept_backups."""
    out = []
    kept = os.path.realpath(KEPT_DIR) + os.sep
    for d in glob.glob(os.path.join(BIN_DIR, "*")):
        jid = os.path.basename(d)
        if not os.path.isdir(d) or os.path.realpath(d) + os.sep == kept:
            continue
        try:
            j = load_job(jid)
        except (ValueError, OSError):
            continue
        rel = ((j.get("binary") or {}).get("files") or {}).get(name)
        if not rel:
            continue
        p = os.path.realpath(os.path.join(BIN_DIR, rel if "/" in rel else os.path.join(jid, rel)))
        if p.startswith(kept) or not p.startswith(os.path.realpath(BIN_DIR) + os.sep) or not os.path.isfile(p):
            continue
        at = os.path.getmtime(p)
        out.append({"jid": jid, "file": os.path.basename(p), "size": os.path.getsize(p), "at": at,
                    "expires": at + BIN_KEEP, "encrypted": bool(j["binary"].get("encrypted"))})
    return sorted(out, key=lambda x: x["at"], reverse=True)


def clean_binary_backups(now=None):
    """Delete job folders of .backup files older than BIN_KEEP. Returns how many folders were removed."""
    import shutil
    now = now or datetime.datetime.now().timestamp()
    gone = 0
    for d in glob.glob(os.path.join(BIN_DIR, "*")):
        if os.path.basename(d) == "devices":          # kept files: pruned per device by count instead
            continue
        if os.path.isdir(d) and now - os.path.getmtime(d) > BIN_KEEP:
            shutil.rmtree(d, ignore_errors=True)
            gone += 1
    return gone
