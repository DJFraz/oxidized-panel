"""Scheduled command jobs: a saved preset can run by itself every few hours, daily, on chosen days of the week or
monthly (the panel's time zone), on the devices that match its tags, groups, models or names at that moment. The
monitor loop calls run_due().

A schedule is kept on its preset: {"every": "hourly"|"daily"|"weekly"|"monthly", "times": ["HH:MM", ...] (daily,
weekly, monthly), "hours": 1-12 and "minute": 0-59 (hourly: every N hours from midnight), "days": [0-6] (weekly,
Monday = 0), "mday": 1-28 or 0 for the last day (monthly), "tags": [], "groups": [], "models": [], "names": [],
"threads": 5, "timeout": 30, "alert": True, "last_run": epoch, "last_job": id}. A run that was missed while the
panel was down happens once when it's back, if it's less than a day late.
"""

import datetime
import re
import time

import core

TIME_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
LATE_LIMIT = 24 * 3600


EVERY = {"hourly": "Every few hours", "daily": "Every day", "weekly": "On chosen days",
         "monthly": "Once a month"}
HOUR_STEPS = (1, 2, 3, 4, 6, 8, 12)


def normalize(s):
    """The schedule in the current form. Schedules saved by earlier 1.3 builds had one "time" and one "day"."""
    if not s:
        return s
    s = dict(s)
    if "times" not in s:
        s["times"] = [s["time"]] if s.get("time") else ["03:00"]
    if s.get("every") == "weekly" and "days" not in s:
        s["days"] = [int(s.get("day", 0))]
    s.setdefault("days", [])
    s.setdefault("hours", 1)
    s.setdefault("minute", 0)
    s.setdefault("mday", 1)
    for k in ("tags", "groups", "models", "names"):
        s.setdefault(k, [])
    return s


def day_times(s):
    """["HH:MM", ...] on a day the schedule runs, sorted."""
    s = normalize(s)
    if s["every"] == "hourly":
        return [f"{h:02d}:{s['minute']:02d}" for h in range(0, 24, s["hours"])]
    return sorted(s["times"])


def runs_on(s, day):
    """Whether the schedule runs on this date."""
    s = normalize(s)
    if s["every"] == "weekly":
        return day.weekday() in s["days"]
    if s["every"] == "monthly":
        if s["mday"] == 0:                                    # the last day of the month
            return (day + datetime.timedelta(days=1)).month != day.month
        return day.day == s["mday"]
    return True


def _times(form_get):
    raw = [x.strip() for x in re.split(r"[,\s]+", form_get("sched_time", "")) if x.strip()]
    if not raw:
        raise ValueError("Enter the time to run as HH:MM, for example 03:30.")
    out = set()
    for x in raw:
        m = TIME_RE.match(x)
        if not m:
            raise ValueError(f"{x} isn't a time. Use HH:MM (24-hour), for example 03:30, and commas between "
                             "several times.")
        out.add(f"{int(m.group(1)):02d}:{m.group(2)}")
    if len(out) > 24:
        raise ValueError("At most 24 times a day.")
    return sorted(out)


def validate(form_get, form_getlist):
    """A schedule from the preset form, or None for "not scheduled". Raises ValueError with a message."""
    every = form_get("sched_every", "off")
    if every not in EVERY:
        return None
    try:
        threads = int(form_get("sched_threads", "5") or 5)
        timeout = int(form_get("sched_timeout", "30") or 30)
        hours = int(form_get("sched_hours", "1") or 1)
        minute = int(form_get("sched_minute", "0") or 0)
        mday = int(form_get("sched_mday", "1") or 1)
        days = sorted({int(d) for d in form_getlist("sched_days")})
    except ValueError:
        raise ValueError("Devices at a time, timeout, hours, minute and day must be numbers.") from None
    if not 1 <= threads <= 20 or not 5 <= timeout <= 600:
        raise ValueError("Devices at a time is 1 to 20 and the timeout 5 to 600 seconds.")
    s = {"every": every, "times": [], "days": [], "hours": 1, "minute": 0, "mday": 1}
    if every == "hourly":
        if hours not in HOUR_STEPS or not 0 <= minute <= 59:
            raise ValueError("Pick how many hours apart, and a minute from 0 to 59.")
        s.update(hours=hours, minute=minute)
    else:
        s["times"] = _times(form_get)
    if every == "weekly":
        if not days or any(not 0 <= d <= 6 for d in days):
            raise ValueError("Tick at least one day of the week.")
        s["days"] = days
    if every == "monthly":
        if not 0 <= mday <= 28:
            raise ValueError("Pick a day of the month from 1 to 28, or the last day.")
        s["mday"] = mday

    def lst(name):
        return sorted({x.strip() for x in re.split(r"[,\n]+", form_get(name, "")) if x.strip()})[:200]
    s.update(tags=lst("sched_tags"), groups=lst("sched_groups"), models=sorted({x.lower() for x in lst("sched_models")}),
             names=lst("sched_names"), threads=threads, timeout=timeout, alert=bool(form_get("sched_alert")))
    if not (s["tags"] or s["groups"] or s["models"] or s["names"]):
        raise ValueError("Pick which devices the schedule runs on: tags, groups, models or device names.")
    return s


def _join(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def describe(s):
    if not s:
        return ""
    s = normalize(s)
    at = "at " + _join(day_times(s))
    if s["every"] == "hourly":
        when = ("every hour" if s["hours"] == 1 else f"every {s['hours']} hours") + f" at :{s['minute']:02d}"
    elif s["every"] == "daily":
        when = "daily " + at
    elif s["every"] == "weekly":
        d = s["days"]
        names = ("weekdays" if d == [0, 1, 2, 3, 4] else "weekends" if d == [5, 6] else "every day" if len(d) == 7
                 else _join(DAYS[x] for x in d))
        when = ("every " if len(d) == 1 else "on ") + names + " " + at if len(d) != 7 else "daily " + at
    else:
        when = ("on the last day of each month " if s["mday"] == 0
                else f"on day {s['mday']} of each month ") + at
    on = []
    for k, label in (("tags", "tag"), ("groups", "group"), ("models", "model"), ("names", "device")):
        if s.get(k):
            on.append(f"{label}{'s' if len(s[k]) > 1 else ''} " + ", ".join(s[k]))
    return when + ", on " + "; ".join(on)


def _due_times(s, start_day, step, now):
    """Due moments (datetime) going backwards (step -1) or forwards (+1) from start_day, nearest first."""
    times = day_times(s)
    for i in range(0, 64):
        day = start_day + datetime.timedelta(days=i * step)
        if not runs_on(s, day):
            continue
        for t in (reversed(times) if step < 0 else times):
            hh, mm = map(int, t.split(":"))
            yield datetime.datetime.combine(day, datetime.time(hh, mm))


def last_due(s, now=None):
    """The latest moment at or before now when the schedule was due (local time), as epoch seconds; 0 if none in
    the last two months."""
    local = datetime.datetime.fromtimestamp(now or time.time())
    for due in _due_times(s, local.date(), -1, local):
        if due <= local:
            return due.timestamp()
    return 0


def next_due(s, now=None):
    """The next moment after now when the schedule is due, as epoch seconds; 0 if none in the next two months."""
    local = datetime.datetime.fromtimestamp(now or time.time())
    for due in _due_times(s, local.date(), 1, local):
        if due > local:
            return due.timestamp()
    return 0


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


def _due_now(s, now):
    """The due time to run now, or 0 (already run, too late, or saved after it)."""
    due = last_due(s, now)
    if not due or (s.get("last_run") or 0) >= due or now - due > LATE_LIMIT:
        return 0
    if not s.get("last_run") and s.get("created", now) > due:
        return 0
    return due


def binary_targets(s, nodes, tags):
    """The schedule's devices that are RouterOS (binary backups are RouterOS only)."""
    return [t for t in targets(s, nodes, tags) if (t.get("model") or "").lower() == "routeros"]


def run_binary(alert, nodes, now=None, who="schedule"):
    """Start the binary backup job for the schedule's devices now. Returns the job id, or None with no devices."""
    import runner
    now = now or time.time()
    st = core.load_state()
    b = st["binary"]
    s = normalize(b.get("schedule"))
    tg = binary_targets(s, nodes, core.tags_by_name())

    def mark(st2, jid=None):
        if st2["binary"].get("schedule"):
            st2["binary"]["schedule"].update(last_run=int(now), last_job=jid)
    if not tg:
        core.update_state(mark)
        if s.get("alert", True):
            alert("Scheduled binary backups found no RouterOS devices. Check the tags, groups, models and names on "
                  "the Binary backups page.", None)
        return None
    cfg, _err = core.load_config()
    acc = {t["name"]: core.resolve_access(cfg, st, t["name"], t.get("model"), t.get("group"), "push") for t in tg}

    def done(job):
        bad = [n for n, r in job["results"].items() if r["status"] in ("error", "warning")]
        if bad and s.get("alert", True):
            alert(f"Binary backups ({job['id']}): {len(bad)} of {len(job['results'])} device(s) failed: "
                  + ", ".join(sorted(bad)[:15]) + (" …" if len(bad) > 15 else ""), job["id"])
    jid = runner.start_binary_job(who, tg, acc, b.get("password") or None, threads=s.get("threads", 3),
                                  timeout=s.get("timeout", 60), keep=int(b.get("keep") or 7),
                                  name=f"Binary backups (scheduled, {len(tg)} device{'s' if len(tg) != 1 else ''})",
                                  on_done=done)
    core.update_state(lambda st2: mark(st2, jid))
    core.audit(who, "-", "scheduled binary backups", f"job {jid}: {len(tg)} device(s)")
    return jid


def run_binary_due(nodes, alert, now=None):
    """Start the scheduled binary backups if they're due. Returns the job id or None."""
    now = now or time.time()
    s = normalize(core.load_state()["binary"].get("schedule"))
    if not s or not _due_now(s, now):
        return None
    return run_binary(alert, nodes, now)


def run_due(nodes, alert, now=None):
    """Start every preset whose time has come. alert(text, jid) is called (from the job's thread) for a run with
    errors, or with jid None when a preset found no devices.
    Returns the started job ids."""
    import runner                      # imported here: runner imports core, as this module does
    now = now or time.time()
    st = core.load_state()
    started = []
    for pname, p in st["presets"].items():
        s = normalize(p.get("schedule"))
        if not s:
            continue
        due = last_due(s, now)
        if not due:
            continue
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
            if s.get("alert", True):
                alert(f"Scheduled preset \"{pname}\" found no devices to run on. Check its tags, groups, models "
                      "and names on Run commands.", None)
            continue
        cred = p.get("cred", "backup")

        def done(job, pname=pname, s=s):
            bad = [n for n, r in job["results"].items() if r["status"] in ("error", "warning")]
            if bad and s.get("alert", True):
                alert(f"Job \"{job['name']}\" ({job['id']}): {len(bad)} of {len(job['results'])} device(s) had "
                      "problems: " + ", ".join(sorted(bad)[:15]) + (" …" if len(bad) > 15 else ""), job["id"])
        jid = runner.start_job(f"schedule: {pname}", f"{pname} (scheduled)", p.get("command", ""),
                               p.get("mode", "script"), cred, tg, threads=s.get("threads", 5),
                               timeout=s.get("timeout", 30), stop_on_error=False, on_done=done)
        core.update_state(lambda st2, pname=pname, jid=jid: mark(st2, pname, jid))
        core.audit("schedule", "-", "scheduled command run", f"job {jid}: preset {pname}, {len(tg)} device(s), "
                   f"{cred} account")
        started.append(jid)
    return started
