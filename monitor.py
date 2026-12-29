"""Background monitor: notices failed or recovered backups and config changes, and sends notifications.

Every PANEL_MONITOR_INTERVAL seconds it compares Oxidized's node statuses and the git history with what it saw last
time. The first run only records a baseline, so starting the panel never floods you with old changes.
"""

import datetime
import json
import os
import smtplib
import ssl
import threading
import time
import re
from email.message import EmailMessage
from urllib.parse import quote, urlsplit, urlunsplit

import requests

import core
import health

MON_FILE = os.path.join(core.DATA_DIR, "monitor.json")
INTERVAL = int(os.environ.get("PANEL_MONITOR_INTERVAL", "60"))
DIFF_LIMIT = 6000
TELEGRAM_API = "https://api.telegram.org"
TELEGRAM_LIMIT = 4096                       # Telegram's longest message
TG_TOKEN_RE = re.compile(r"^\d{5,}:[A-Za-z0-9_-]{30,}$")
TG_CHAT_RE = re.compile(r"^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$")


def _now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def load_mon():
    try:
        with open(MON_FILE) as f:
            m = json.load(f)
    except (FileNotFoundError, ValueError):
        m = {}
    return {"status": {}, "heads": {}, "last_run": None, "last_error": None, "last_sent": None, "log": []} | m


def save_mon(m):
    os.makedirs(core.DATA_DIR, exist_ok=True)
    m["log"] = m["log"][-200:]
    tmp = MON_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(m, f)
    os.replace(tmp, MON_FILE)


def link(n, path):
    """A full link into the panel for a message, or "" when the panel's address isn't set."""
    base = (n.get("panel_url") or "").strip().rstrip("/")
    return base + path if base else ""


def node_link(n, full):
    return link(n, "/node/" + quote(full, safe="/"))


def _when(epoch):
    if not epoch:
        return "never"
    t = datetime.datetime.fromtimestamp(epoch)
    days = (datetime.datetime.now() - t).total_seconds() / 86400
    ago = f"{int(days)} day{'s' if int(days) != 1 else ''} ago" if days >= 1 else \
        f"{max(1, int(days * 24))} hour{'s' if int(days * 24) != 1 else ''} ago"
    fmt = "%b %d %H:%M" if t.year == datetime.datetime.now().year else "%b %d %Y %H:%M"
    return t.strftime(fmt).replace(" 0", " ", 1) + f" ({ago})"


def stale_text(name, info, status):
    """tower-north: last good backup Dec 24 14:02 (3 days ago); last attempt: no_connection"""
    if info.get("since"):
        first = f"last good backup {_when(info['since'])}"
    else:
        first = f"never backed up (listed for {health.age_text(info.get('age_h'))})"
    return f"{name}: {first}; last attempt: {status or 'unknown'}"


def check_text(name, rule):
    text = f'{name}: fails config check "{rule.get("name", "?")}"'
    return text + (f". Note: {rule['notes']}" if rule.get("notes") else "")


def _bad(status):
    return status not in ("success", "never", None)


def cycle(send=True):
    st = core.load_state()
    n = st["notify"]
    mon = load_mon()
    events = []
    mon["last_error"] = None

    try:
        nodes = core.ox_nodes_raw()
    except Exception as e:  # noqa: BLE001
        nodes = None
        mon["last_error"] = (None if core.oxidized_waiting() else f"Oxidized isn't answering: {e}")
    failing = []
    if nodes is not None:
        for x in nodes:
            name, s = x["name"], x["_status"]
            prev = mon["status"].get(name)
            if _bad(s):
                failing.append(name)
            if name in mon["status"]:
                if _bad(s) and not _bad(prev) and n["events"]["fail"]:
                    events.append({"kind": "fail", "device": name, "text": f"{name}: backup failed ({s})",
                                   "url": node_link(n, x["_full"])})
                elif _bad(prev) and s == "success" and n["events"]["recover"]:
                    events.append({"kind": "recover", "device": name, "text": f"{name}: backup works again",
                                   "url": node_link(n, x["_full"])})
            mon["status"][name] = s
        try:
            h = health.record(nodes)
            stale_now = health.stale(nodes, st, h)
            gone_stale = health.new_stale(stale_now)
            by = {x["name"]: x for x in nodes}
            if n["events"].get("stale", True):
                events += [{"kind": "stale", "device": d, "text": stale_text(d, stale_now[d], by[d]["_status"]),
                            "url": node_link(n, by[d]["_full"])} for d in gone_stale]
            checks = health.run_checks(nodes, st)
            failed = health.new_check_failures(checks)
            if n["events"].get("check", True):
                rules = {r["id"]: r for r in st.get("checks", [])}
                events += [{"kind": "check", "device": d, "text": check_text(d, rules.get(r, {"name": r})),
                            "url": node_link(n, by[d]["_full"]) if d in by else ""} for d, r in failed]
        except Exception as e:  # noqa: BLE001 - health checks must never stop the monitor
            mon["last_error"] = f"Backup health check failed: {e}"

    for repo in core.repos():
        rn = os.path.basename(repo)
        head = core.git(repo, "rev-parse", "HEAD").stdout.strip()
        if not head:
            continue
        last = mon["heads"].get(rn)
        if last and last != head and n["events"]["change"]:
            out = core.git(repo, "log", "--reverse", "--format=@@%H", "--name-only", f"{last}..{head}").stdout
            oid = None
            for line in out.splitlines():
                if line.startswith("@@"):
                    oid = line[2:]
                elif line.strip() and oid:
                    diff = ""
                    if n["include_diff"]:
                        diff = core.git(repo, "show", "--format=", "--no-color", oid, "--", line.strip()).stdout
                        if len(diff) > DIFF_LIMIT:
                            diff = diff[:DIFF_LIMIT] + "\n[diff cut off]"
                    events.append({"kind": "change", "device": line.strip(), "oid": oid,
                                   "text": f"{line.strip()}: config changed", "diff": diff,
                                   "url": link(n, f"/node-diff/{quote(line.strip(), safe='/')}?new={oid}")})
        mon["heads"][rn] = head

    if n["kuma"]["enabled"] and n["kuma"]["url"]:
        if nodes is None:
            status, msg = "down", "Oxidized isn't answering"
        elif failing:
            status, msg = "down", f"{len(failing)} failing: " + ", ".join(sorted(failing)[:10])
        else:
            status, msg = "up", f"{len(nodes)} devices backed up"
        try:
            push_kuma(n["kuma"]["url"], status, msg)
        except Exception as e:  # noqa: BLE001
            mon["last_error"] = f"Uptime Kuma push failed: {e}"

    if events and send:
        try:
            sent_to = send_events(n, events)
            mon["last_sent"] = _now()
            mon["log"].append({"at": _now(), "events": [e["text"] for e in events], "sent_to": sent_to})
        except Exception as e:  # noqa: BLE001
            mon["last_error"] = f"Sending the notification failed: {e}"
            mon["log"].append({"at": _now(), "events": [e2["text"] for e2 in events], "error": str(e)})
    mon["last_run"] = _now()
    save_mon(mon)
    return events


def push_kuma(url, status, msg):
    parts = urlsplit(url)
    base = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    r = requests.get(base, params={"status": status, "msg": msg[:250], "ping": ""}, timeout=15)
    r.raise_for_status()


def render(events):
    fails = [e for e in events if e["kind"] == "fail"]
    recov = [e for e in events if e["kind"] == "recover"]
    changes = [e for e in events if e["kind"] == "change"]
    stale = [e for e in events if e["kind"] == "stale"]
    checks = [e for e in events if e["kind"] == "check"]
    jobs = [e for e in events if e["kind"] == "job"]
    parts = []
    if fails:
        parts.append(f"{len(fails)} failed")
    if recov:
        parts.append(f"{len(recov)} recovered")
    if changes:
        parts.append(f"{len(changes)} changed")
    if stale:
        parts.append(f"{len(stale)} without a recent backup")
    if checks:
        parts.append(f"{len(checks)} failing config check{'s' if len(checks) != 1 else ''}")
    if jobs:
        parts.append(f"{len(jobs)} scheduled job problem{'s' if len(jobs) != 1 else ''}")
    subject = "Oxidized: " + ", ".join(parts)
    body = []
    for title, group in (("Backups failing", fails), ("Backups working again", recov),
                         ("No good backup recently", stale), ("Config checks failing", checks),
                         ("Scheduled jobs", jobs), ("Config changes", changes)):
        if group:
            body.append(f"== {title} ==")
            for e in group:
                body.append(e["text"])
                if e.get("url"):
                    body.append("  " + e["url"])
            body.append("")
    short = "\n".join(body).strip()
    full = [short]
    for e in changes:
        if e.get("diff"):
            full.append(f"\n----- {e['device']} ({e['oid'][:8]}) -----\n{e['diff']}")
    return subject, short, "\n".join(full)


def send_events(n, events):
    subject, short, full = render(events)
    return send(n, subject, short, full)


def send(n, subject, short, full):
    sent = []
    errors = []
    em = n["email"]
    if em["enabled"] and em["host"] and em["to"]:
        try:
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = em["sender"] or em["username"]
            msg["To"] = ", ".join(em["to"])
            msg.set_content(full)
            port = int(em["port"] or (465 if em["security"] == "ssl" else 587))
            if em["security"] == "ssl":
                s = smtplib.SMTP_SSL(em["host"], port, timeout=20, context=ssl.create_default_context())
            else:
                s = smtplib.SMTP(em["host"], port, timeout=20)
                if em["security"] == "starttls":
                    s.starttls(context=ssl.create_default_context())
            with s:
                if em["username"]:
                    s.login(em["username"], em["password"])
                s.send_message(msg)
            sent.append("email")
        except Exception as e:  # noqa: BLE001
            errors.append(f"email: {e}")
    wh = n["webhook"]
    if wh["enabled"] and wh["url"]:
        try:
            text = f"*{subject}*\n{short}"
            r = requests.post(wh["url"], json={"text": text, "content": text[:1900]}, timeout=15)
            r.raise_for_status()
            sent.append("webhook")
        except Exception as e:  # noqa: BLE001
            errors.append(f"webhook: {e}")
    tg = n["telegram"]
    if tg["enabled"] and tg["token"] and tg["chat_id"]:
        try:
            text = f"{subject}\n\n{full}"
            if len(text) > TELEGRAM_LIMIT:
                tail = "\n… (cut: open the panel for the rest)"
                text = text[:TELEGRAM_LIMIT - len(tail)] + tail
            telegram_call(tg["token"], "sendMessage",
                          {"chat_id": tg["chat_id"], "text": text, "disable_web_page_preview": True})
            sent.append("Telegram")
        except Exception as e:  # noqa: BLE001
            errors.append(f"Telegram: {e}")
    if errors:
        raise RuntimeError("; ".join(errors) + (f" (sent by {', '.join(sent)})" if sent else ""))
    return sent


def telegram_call(token, method, payload=None):
    """Call the Telegram Bot API. Errors never include the token, which is part of the URL."""
    if not TG_TOKEN_RE.match(token or ""):
        raise ValueError("the bot token doesn't look right (it's like 123456789:ABC..., from @BotFather)")
    try:
        r = requests.post(f"{TELEGRAM_API}/bot{token}/{method}", json=payload or {}, timeout=15)
    except requests.RequestException as e:
        raise RuntimeError(f"can't reach Telegram: {type(e).__name__}") from None
    try:
        body = r.json()
    except ValueError:
        body = {}
    if not body.get("ok"):
        desc = str(body.get("description") or f"HTTP {r.status_code}").replace(token, "***")
        raise RuntimeError(desc)
    return body.get("result")


def telegram_chats(token):
    """Chats that recently messaged the bot, for the Find chat ID button: [(id, name)]."""
    chats = {}
    for u in telegram_call(token, "getUpdates", {"timeout": 0}) or []:
        for key in ("message", "channel_post", "my_chat_member", "edited_message"):
            c = (u.get(key) or {}).get("chat")
            if c and "id" in c:
                name = c.get("title") or " ".join(x for x in (c.get("first_name"), c.get("last_name")) if x)
                chats[c["id"]] = f"{name or c.get('username') or '?'} ({c.get('type', '?')})"
    return sorted(chats.items(), key=lambda x: str(x[1]))


SAMPLES = {
    "fail": ("A backup fails", lambda n: [{"kind": "fail", "device": "example-router",
                                            "text": "example-router: backup failed (no_connection)",
                                            "url": node_link(n, "example-group/example-router")}]),
    "stale": ("No good backup for too long", lambda n: [{"kind": "stale", "device": "example-router",
              "text": stale_text("example-router", {"since": time.time() - 3 * 86400 - 7200}, "no_connection"),
              "url": node_link(n, "example-group/example-router")}]),
    "check": ("A config check fails", lambda n: [{"kind": "check", "device": "example-router",
              "text": check_text("example-router", {"name": "Telnet off",
                                                    "notes": "/ip service set telnet disabled=yes"}),
              "url": node_link(n, "example-group/example-router")}]),
    "change": ("A config changes", lambda n: [{"kind": "change", "device": "example-group/example-router",
               "oid": "0123456789abcdef", "text": "example-group/example-router: config changed",
               "diff": "@@ -3 +3 @@\n-set telnet disabled=no\n+set telnet disabled=yes" if n["include_diff"] else "",
               "url": link(n, "/node-diff/example-group/example-router?new=0123456789abcdef")}]),
    "job": ("A scheduled run has errors", lambda n: [{"kind": "job", "device": "",
            "text": 'Job "Weekly update check (scheduled)" (20270101-030000-abc123): 2 of 14 device(s) had '
                    "problems: example-router, example-switch", "url": link(n, "/jobs/20270101-030000-abc123")}]),
}


def send_sample(n, kind):
    """Send an example of one kind of message, marked as a sample, to every way that's turned on."""
    subject, short, full = render(SAMPLES[kind][1](n))
    note = "(Sample from the Notifications page: the device and job here are made up.)\n\n"
    return send(n, "[Sample] " + subject, note + short, note + full)


def send_test(n):
    return send(n, "Oxidized Panel: test notification", "This is a test from the Oxidized Panel.",
                "This is a test from the Oxidized Panel. If you can read it, notifications work.")


def _run_schedules():
    import schedules           # imported here: schedules imports runner, which imports core
    try:
        nodes = core.ox_nodes_raw()
    except Exception:  # noqa: BLE001 - Oxidized down: run later, while the run is still due
        return []

    def alert(text, jid=None):
        st = core.load_state()
        n = st["notify"]
        m = load_mon()
        if n["events"].get("job", True):
            try:
                sent = send_events(n, [{"kind": "job", "device": "", "text": text,
                                        "url": link(n, f"/jobs/{jid}") if jid else link(n, "/commands")}])
                m["log"].append({"at": _now(), "events": [text], "sent_to": sent})
            except Exception as e:  # noqa: BLE001
                m["log"].append({"at": _now(), "events": [text], "error": str(e)})
                m["last_error"] = f"Sending the notification failed: {e}"
            save_mon(m)
    started = schedules.run_due(nodes, alert)
    jid = schedules.run_binary_due(nodes, alert)
    return started + ([jid] if jid else [])


def start_background():
    def loop():
        time.sleep(10)
        while True:
            try:
                core.ensure_starter_config()   # in case Oxidized wrote its own defaults after the panel started
                core.sync_source_config()      # keep Oxidized's key and per-device settings current
                if core.sync_model_patches()[0]:   # e.g. just updated to a panel with a new patch
                    core.restart_oxidized()
                core.clear_waiting_crash()
                import runner           # imported here, as ghsync below
                runner.clean_binary_backups()     # .backup files from jobs are kept for a day
            except Exception:  # noqa: BLE001, S110
                pass
            try:
                import ghsync           # imported here: ghsync imports core, as monitor does
                ghsync.sync_if_needed()
            except Exception:  # noqa: BLE001, S110 - the result is recorded on the GitHub page
                pass
            try:
                _run_schedules()
            except Exception as e:  # noqa: BLE001
                try:
                    m = load_mon()
                    m["last_error"] = f"Scheduled jobs: {e}"
                    save_mon(m)
                except Exception:  # noqa: BLE001, S110
                    pass
            try:
                cycle()
            except Exception as e:  # noqa: BLE001 - keep the monitor alive
                try:
                    m = load_mon()
                    m["last_error"] = f"Monitor error: {e}"
                    save_mon(m)
                except Exception:  # noqa: BLE001, S110
                    pass
            time.sleep(INTERVAL)
    threading.Thread(target=loop, daemon=True, name="monitor").start()
