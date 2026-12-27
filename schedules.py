"""Scheduled command jobs: a saved preset can run by itself, daily or weekly at a set time (the panel's time zone),
on the devices that match its tags, groups, models or names at that moment. The monitor loop calls run_due().

A schedule is kept on its preset: {"every": "daily"|"weekly", "time": "HH:MM", "day": 0-6 (Monday = 0),
"tags": [], "groups": [], "models": [], "names": [], "threads": 5, "timeout": 30, "alert": True,
"last_run": epoch, "last_job": id}. A run that was missed while the panel was down happens once when it's back,
if it's less than a day late.
"""

import datetime
import re
import time

import core

TIME_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
LATE_LIMIT = 24 * 3600


def validate(form_get, form_getlist):
    """A schedule from the preset form, or None for "not scheduled". Raises ValueError with a message."""
    every = form_get("sched_every", "off")
    if every not in ("daily", "weekly"):
        return None
    m = TIME_RE.match(form_get("sched_time", "").strip())
    if not m:
        raise ValueError("Enter the time to run as HH:MM, for example 03:30.")
    try:
        day = int(form_get("sched_day", "0"))
        threads = int(form_get("sched_threads", "5") or 5)
        timeout = int(form_get("sched_timeout", "30") or 30)
    except ValueError:
        raise ValueError("Day, devices at a time and timeout must be numbers.") from None
    if not 0 <= day <= 6 or not 1 <= threads <= 20 or not 5 <= timeout <= 600:
        raise ValueError("Devices at a time is 1 to 20 and the timeout 5 to 600 seconds.")

    def lst(name):
        return sorted({x.strip() for x in re.split(r"[,\n]+", form_get(name, "")) if x.strip()})[:200]
    s = {"every": every, "time": f"{int(m.group(1)):02d}:{m.group(2)}", "day": day, "tags": lst("sched_tags"),
         "groups": lst("sched_groups"), "models": [x.lower() for x in lst("sched_models")], "names": lst("sched_names"),
         "threads": threads, "timeout": timeout, "alert": bool(form_get("sched_alert"))}
    if not (s["tags"] or s["groups"] or s["models"] or s["names"]):
        raise ValueError("Pick which devices the schedule runs on: tags, groups, models or device names.")
    return s


def describe(s):
    if not s:
        return ""
    when = f"daily at {s['time']}" if s["every"] == "daily" else f"every {DAYS[s['day']]} at {s['time']}"
    on = []
    for k, label in (("tags", "tag"), ("groups", "group"), ("models", "model"), ("names", "device")):
        if s.get(k):
            on.append(f"{label}{'s' if len(s[k]) > 1 else ''} " + ", ".join(s[k]))
    return when + ", on " + "; ".join(on)


def last_due(s, now=None):
    """The latest moment at or before now when the schedule was due (local time), as epoch seconds."""
    now = now or time.time()
    local = datetime.datetime.fromtimestamp(now)
    hh, mm = map(int, s["time"].split(":"))
    due = local.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if s["every"] == "weekly":
        due -= datetime.timedelta(days=(due.weekday() - s["day"]) % 7)
    if due > local:
        due -= datetime.timedelta(days=7 if s["every"] == "weekly" else 1)
    return due.timestamp()


def next_due(s, now=None):
    return last_due(s, now) + (7 if s["every"] == "weekly" else 1) * 86400


def targets(s, nodes, tags):
    """Devices the schedule runs on now: any that match a listed tag, group, model or name."""
    out = []
    for n in nodes:
        if (n["name"] in s["names"] or (n.get("group") or "") in s["groups"]
                or (n.get("model") or "").lower() in s["models"]
                or set(s["tags"]) & set(tags.get(n["name"], []))):
            out.append({"name": n["name"], "ip": n.get("ip") or n["name"], "model": n.get("model"),
                        "group": n.get("group")})
    return out


def run_due(nodes, alert, now=None):
    """Start every preset whose time has come. alert(text) is called (from the job's thread) for a run with errors.
    Returns the started job ids."""
    import runner                      # imported here: runner imports core, as this module does
    now = now or time.time()
    st = core.load_state()
    started = []
    for pname, p in st["presets"].items():
        s = p.get("schedule")
        if not s:
            continue
        due = last_due(s, now)
        if (s.get("last_run") or 0) >= due or now - due > LATE_LIMIT:
            continue
        if not s.get("last_run") and s.get("created", now) > due:   # saved after this time: wait for the next one
            continue

        def mark(st2, pname=pname, jid=None):
            if pname in st2["presets"] and st2["presets"][pname].get("schedule"):
                st2["presets"][pname]["schedule"].update(last_run=int(now), last_job=jid)
        tg = targets(s, nodes, core.tags_by_name())
        if not tg:
            core.update_state(mark)
            alert(f"Scheduled preset \"{pname}\" found no devices to run on.") if s.get("alert", True) else None
            continue
        cred = p.get("cred", "backup")

        def done(job, pname=pname, s=s):
            bad = [n for n, r in job["results"].items() if r["status"] in ("error", "warning")]
            if bad and s.get("alert", True):
                alert(f"Scheduled preset \"{pname}\": {len(bad)} of {len(job['results'])} device(s) had problems: "
                      + ", ".join(sorted(bad)[:15]) + (" …" if len(bad) > 15 else ""))
        jid = runner.start_job(f"schedule: {pname}", f"{pname} (scheduled)", p.get("command", ""),
                               p.get("mode", "script"), cred, tg, threads=s.get("threads", 5),
                               timeout=s.get("timeout", 30), stop_on_error=False, on_done=done)
        core.update_state(lambda st2, pname=pname, jid=jid: mark(st2, pname, jid))
        core.audit("schedule", "-", "scheduled command run", f"job {jid}: preset {pname}, {len(tg)} device(s), "
                   f"{cred} account")
        started.append(jid)
    return started
