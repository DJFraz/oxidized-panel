"""Backup health (stale warnings, config checks), scheduled presets and sending a saved RouterOS config back to the
device. Run through tests/run.py (S = an empty temporary folder, P = the project folder)."""
import os, re, subprocess, sys, threading, time, socket, datetime, json
S = os.environ["S"]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import fakes
W = S + "/work"; os.makedirs(W); os.makedirs(S + "/ox"); os.makedirs(S + "/data")
def _g(*a, cwd=W): return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout
_g("init", "-q", "-b", "master"); _g("config", "user.email", "t@t"); _g("config", "user.name", "t")
def save(path, text, when):
    os.makedirs(os.path.dirname(W + "/" + path) or W, exist_ok=True)
    open(W + "/" + path, "w").write(text); _g("add", "-A")
    subprocess.run(["git", "commit", "-qm", "update " + path], cwd=W, check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when})
    return _g("rev-parse", "HEAD").strip()
RSC1 = "# 2026-12-01 by RouterOS 7.16\n# set telnet disabled=yes (comment only)\n/ip service\nset telnet disabled=no\n/system identity\nset name=core-1\n"
v1 = save("core/core-1", RSC1, "2026-12-01T10:00:00+00:00")
RSC2 = "/ip service\nset telnet disabled=yes\nset ftp disabled=yes\n/system identity\nset name=core-1\n"
v2 = save("core/core-1", RSC2, "2026-12-20T10:00:00+00:00")
save("core/core-2", "/ip service\nset telnet disabled=yes\n/user\nadd name=admin group=full\n", "2026-12-20T11:00:00+00:00")
save("olt/olt-1", "set system host-name olt-1\n", "2026-01-01T00:00:00+00:00")       # a year old: stale
_g("clone", "-q", "--bare", W, S + "/ox/configs.git", cwd=S)
open(S + "/ox/config", "w").write("""---
username: oxidized
password: x
model: routeros
vars: {remove_secret: true}
output: {default: git, git: {single_repo: true, repo: /home/oxidized/.config/oxidized/configs.git}}
""")

# ---------- a fake RouterOS: SSH with SFTP; remembers uploaded files and commands
import paramiko
HOSTKEY = paramiko.RSAKey.generate(2048)
FILES, CMDS, LOGINS, REMOVED = {}, [], [], {}   # REMOVED: files the panel deleted from the "router" afterwards
RAN_SRC, FINISH, REFUSE = "", True, False          # the saved config being restored (its lines with fail-me "fail"); script finishes
FLASH = False
class Handle(paramiko.SFTPHandle):
    def __init__(self, path, new=True):
        super().__init__(); self.path = path
        if new: FILES[path] = b""
    def read(self, offset, length): return FILES[self.path][offset:offset + length]
    def write(self, offset, data): FILES[self.path] = FILES[self.path][:offset] + data; return paramiko.SFTP_OK
    def stat(self): a = paramiko.SFTPAttributes(); a.st_size = len(FILES[self.path]); return a
class SftpIf(paramiko.SFTPServerInterface):
    def open(self, path, flags, attr):
        p = path.lstrip("/")
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT): return Handle(p)
        return Handle(p, new=False) if p in FILES else paramiko.SFTP_NO_SUCH_FILE
    def stat(self, path):
        p = path.lstrip("/")
        if p not in FILES: return paramiko.SFTP_NO_SUCH_FILE
        a = paramiko.SFTPAttributes(); a.st_size = len(FILES[p]); return a
    lstat = stat
class SrvIf(paramiko.ServerInterface):
    def check_auth_password(self, u, p):
        LOGINS.append(u)
        return paramiko.AUTH_SUCCESSFUL if (u, p) in (("pushuser", "pushpw"), ("onceadmin", "Once-Secret-77")) else paramiko.AUTH_FAILED
    def get_allowed_auths(self, u): return "password"
    def check_channel_request(self, kind, cid): return paramiko.OPEN_SUCCEEDED
    def check_channel_exec_request(self, ch, command):
        c = command.decode(); CMDS.append(c)
        def respond():
            time.sleep(0.05)
            out = "line 3: expected end of command (line 3 column 5)\n" if "from-line=3" in c else f"done: {c}\n"
            if REFUSE and c.startswith("/system reset"):
                out = "not enough permissions (9) (/system/reset-configuration; line 1)\n"
            m = re.match(r"/system backup save name=(\S+) (.*)$", c)
            if m:
                where = "flash/" if FLASH else ""
                FILES[where + m.group(1) + ".backup"] = b"BINARY-BACKUP " + m.group(2).encode()
                out = "Configuration backup saved\n"
            if c.startswith("/log print"):        # what the uploaded restore script would have logged
                tag = re.search(r'message~"([^"|]+)', c).group(1)
                script = FILES.get("panel-restore.rsc", b"").decode()
                logged = [f'12:00:0{i % 10} script,warning {m2}' for i, m2 in
                          enumerate(re.findall(r'on-error=\{ :log warning "([^"]+)" \}', script))
                          if tag in m2 and any("fail-me" in ln and m2.split(": line ")[1].split()[0] == str(n)
                                               for n, ln in enumerate(RAN_SRC.split("\n"), 1))]
                if FINISH and f'{tag}: finished' in script:
                    logged.append(f"12:00:30 script,info {tag}: finished")
                if not FINISH:
                    logged.append("12:00:20 system,error,critical error while running run-after-reset script: failure: "
                                  "client with such name already exists (/ip/dhcp-client/add; line 3)")
                out = "\n".join(logged) + "\n"
            m = re.match(r'/file remove \[find where name~"(\S+)"\]', c)
            if m:
                for k in [k for k in FILES if m.group(1) in k]: REMOVED[k] = FILES.pop(k)
                out = ""
            ch.sendall(out.encode()); ch.send_exit_status(0); ch.close()
        threading.Thread(target=respond, daemon=True).start(); return True
ssock = socket.socket(); ssock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ssock.bind(("127.0.0.1", 0)); ssock.listen(20)
SSHP = ssock.getsockname()[1]
def ssh_serve():
    while True:
        conn, _ = ssock.accept()
        def handle(conn):
            t = paramiko.Transport(conn); t.add_server_key(HOSTKEY)
            t.set_subsystem_handler("sftp", paramiko.SFTPServer, SftpIf)
            t.start_server(server=SrvIf())
            while t.is_active(): time.sleep(0.05)
        threading.Thread(target=handle, args=(conn,), daemon=True).start()
threading.Thread(target=ssh_serve, daemon=True).start()

OXURL, _LN, SOCK = fakes.start(S)
os.environ.update(OXIDIZED_URL=OXURL, OXIDIZED_DIR=S + "/ox", PANEL_DATA=S + "/data", PANEL_MONITOR="0",
                  DOCKER_SOCK=SOCK, PANEL_ADMIN_PASSWORD="test-password-123", OXIDIZED_UID=str(os.getuid()))
sys.path.insert(0, os.environ["P"]); import app as A, core, health, schedules, runner, monitor
NOW_UTC = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
NODES = [{"name": "core-1", "full_name": "core/core-1", "ip": "127.0.0.1", "group": "core", "model": "routeros",
          "last": {"status": "success", "end": NOW_UTC}},
         {"name": "core-2", "full_name": "core/core-2", "ip": "127.0.0.1", "group": "core", "model": "routeros",
          "last": {"status": "success", "end": NOW_UTC}},
         {"name": "olt-1", "full_name": "olt/olt-1", "ip": "127.0.0.2", "group": "olt", "model": "edgeos",
          "last": {"status": "no_connection", "end": NOW_UTC}}]
def raw(*a, **k): return [dict(n, _full=n["full_name"], _status=n["last"]["status"], _end="", _time=None) for n in NODES]
core.ox_nodes_raw = raw
c = A.app.test_client()
def csrf(h): return re.search(r'name="csrf" value="([0-9a-f]+)"', h).group(1)
t = csrf(c.get("/login").get_data(as_text=True))
assert c.post("/login", data={"csrf": t, "username": "admin", "password": "test-password-123"}).status_code == 302
# a device list is set up, so the Devices page lists Oxidized's devices (not the Getting started card)
core.update_state(lambda st: st.__setitem__("extra_devices", [{"hostname": "core-1", "ip": "127.0.0.1", "model": "routeros", "group": "core"}]))
def get(u): r = c.get(u); assert r.status_code == 200, (u, r.status_code); return r.get_data(as_text=True)
def post(u, data, ok=(302,)):
    data = {"csrf": csrf(get("/health")), **data}
    r = c.post(u, data=data); assert r.status_code in ok, (u, r.status_code, r.get_data(as_text=True)[:400]); return r
def flashes(): return get("/health")

# ---------- 1. config check matching
rule = health.validate_rule({"name": "telnet off", "pattern": "set telnet disabled=yes"})
assert rule["kind"] == "present" and rule["models"] == [] and rule["enabled"]
assert not health.passes(rule, RSC1), "a comment line must not count"
assert health.passes(rule, RSC2)
multi = health.validate_rule({"name": "both off", "pattern": "set telnet disabled=yes\nset ftp disabled=yes"})
assert health.passes(multi, RSC2) and not health.passes(multi, RSC1.replace("=no", "=yes"))
absent = health.validate_rule({"name": "no admin", "kind": "absent", "pattern": "add name=admin"})
assert health.passes(absent, RSC2) and not health.passes(absent, "/user\nadd name=admin group=full\n")
rx = health.validate_rule({"name": "rx", "pattern": r"^set name=core-\d+$", "regex": "1"})
assert health.passes(rx, RSC2)
for bad, msg in (({"name": "", "pattern": "x"}, "name"), ({"name": "x", "pattern": " "}, "look for"),
                 ({"name": "x", "pattern": "(", "regex": 1}, "regular expression"),
                 ({"name": "x", "pattern": "a" * 501}, "at most")):
    try: health.validate_rule(bad); raise AssertionError(bad)
    except ValueError as e: assert msg in str(e), (e, msg)
assert health.validate_rule({"name": "m", "pattern": "x", "models": "RouterOS, edgeos"})["models"] == ["edgeos", "routeros"]

# ---------- 2. checks through the page
h = get("/health"); assert "No checks yet" in h and "Backup health" in h
post("/health", {"action": "save_check", "name": "Telnet off", "kind": "present", "pattern": "set telnet disabled=yes",
                 "models": "routeros", "enabled": "1"})
post("/health", {"action": "save_check", "name": "No admin user", "kind": "absent", "pattern": "add name=admin",
                 "enabled": "1", "notes": "rename the default admin"})
rules = core.load_state()["checks"]; assert [r["name"] for r in rules] == ["Telnet off", "No admin user"], rules
h = get("/health")
assert "all 2 pass" in h, "both routeros devices have telnet off now"
assert "1 fail" in h and "core-2" in h and "rename the default admin" in h
h = get("/node/core/core-2"); assert "Fails 1 config check" in h and "No admin user" in h
assert "Fails" not in get("/node/core/core-1")
_h = get("/"); assert 'id="sortsel"' in _h and "function pickSort" in _h, "phone sort control"
assert "fails a config check" in _h, re.findall(r"flash[^>]*>([^<]*)", _h)
# editing keeps the position; a bad regex isn't saved
rid = rules[1]["id"]
post("/health", {"action": "save_check", "id": rid, "name": "No admin user", "kind": "absent", "pattern": "add name=root",
                 "enabled": "1"})
assert core.load_state()["checks"][1]["pattern"] == "add name=root" and len(core.load_state()["checks"]) == 2
r = post("/health", {"action": "save_check", "name": "bad", "pattern": "(", "regex": "1"})
assert "edit=new" in r.headers["Location"] and len(core.load_state()["checks"]) == 2
assert "all 2 pass" in get("/health") and "1 fail" not in get("/health")
post("/health", {"action": "delete_check", "id": rid}); assert len(core.load_state()["checks"]) == 1
# non-admins can look but not change
core.update_state(lambda s: s["users"].__setitem__("viewer1", {"hash": A.generate_password_hash("viewer-pass-123"), "role": "viewer"}))
c2 = A.app.test_client(); t2 = csrf(c2.get("/login").get_data(as_text=True))
c2.post("/login", data={"csrf": t2, "username": "viewer1", "password": "viewer-pass-123"})
assert c2.get("/health").status_code == 200 and "Add a check" not in c2.get("/health").get_data(as_text=True)
assert c2.post("/health", data={"csrf": csrf(c2.get("/health").get_data(as_text=True)), "action": "delete_check",
                                "id": "x"}).status_code == 403
assert c2.post("/node-restore/core/core-1", data={"csrf": t2}).status_code in (400, 403)

# ---------- 3. stale backups
h = get("/health"); assert "olt-1" in h and "1 of 3" in h, "olt-1's last saved change is a year old and it's failing"
assert "has had no good backup recently" in get("/")
hs = health.record(raw())
assert set(hs["last_ok"]) == {"core-1", "core-2"} and set(hs["first_seen"]) == {"core-1", "core-2", "olt-1"}
assert set(health.stale(raw(), {"stale_hours": 1})) == {"olt-1"}
assert health.stale(raw(), {"stale_hours": 0}) == {}
# a new device with no backup at all only counts once it has been listed that long
NODES.append({"name": "new-1", "full_name": "new-1", "ip": "127.0.0.3", "group": "", "model": "routeros",
              "last": {"status": "never", "end": None}})
health.record(raw()); assert "new-1" not in health.stale(raw(), {"stale_hours": 1})
assert "new-1" in health.stale(raw(), {"stale_hours": 1}, now=time.time() + 7200)
NODES.pop()
assert health.new_stale(["olt-1"]) == [], "the first run is a baseline"
assert health.new_stale([]) == [] and health.new_stale(["olt-1"]) == ["olt-1"] and health.new_stale(["olt-1"]) == [], "alerted once"
post("/health", {"action": "stale", "stale_hours": "0"}); assert "Turned off" in get("/health")
post("/health", {"action": "stale", "stale_hours": "48"})

# ---------- 4. the monitor sends one alert for a stale device and one for a new check failure
sent = []
monitor.send_events = lambda n, ev: sent.append(ev) or ["test"]
health.save(health.load() | {"stale_sent": [], "check_sent": {}})
monitor.cycle()                          # first run: a baseline for statuses, but stale/check alerts are fresh
kinds = sorted(e["kind"] for e in sent[-1]) if sent else []
assert kinds == ["stale"], kinds         # "Telnet off" passes everywhere now
post("/health", {"action": "save_check", "name": "SNMP v3", "kind": "present", "pattern": "/snmp community", "enabled": "1"})
sent.clear(); monitor.cycle()
assert sorted(e["text"] for e in sent[0]) == ['core-1: fails config check "SNMP v3"', 'core-2: fails config check "SNMP v3"',
                                               'olt-1: fails config check "SNMP v3"'], sent
assert all(e["url"] == "" for e in sent[0]), "no panel address set: no links"
sent.clear(); monitor.cycle(); assert sent == [], "no repeat alerts"
# message text: stale says when and why; checks carry their note; links when the panel's address is set
txt = monitor.stale_text("olt-1", {"since": time.time() - 3 * 86400 - 600, "age_h": 72}, "no_connection")
assert re.match(r"olt-1: last good backup \w{3} \d{1,2} \d\d:\d\d \(3 days ago\); last attempt: no_connection$", txt), txt
assert monitor.stale_text("new-1", {"since": None, "age_h": 50}, "never") == "new-1: never backed up (listed for 2 days); last attempt: never"
assert monitor.stale_text("x", {"since": time.time() - 5 * 3600}, "timeout").startswith("x: last good backup")
assert "(5 hours ago)" in monitor.stale_text("x", {"since": time.time() - 5 * 3600 - 60}, "timeout")
assert monitor.check_text("core-2", {"name": "Telnet off", "notes": "/ip service set telnet disabled=yes"}) == \
    'core-2: fails config check "Telnet off". Note: /ip service set telnet disabled=yes'
r = post("/notifications", {"action": "save", "panel_url": "javascript:alert(1)", "email_port": "587"})
assert core.load_state()["notify"]["panel_url"] == "" and "address" in get("/notifications")
post("/notifications", {"action": "save", "panel_url": "https://backups.example.com/", "email_port": "587",
                        "ev_stale": "1", "ev_check": "1", "ev_job": "1", "ev_fail": "1", "ev_change": "1", "include_diff": "1"})
n = core.load_state()["notify"]; assert n["panel_url"] == "https://backups.example.com"
assert monitor.node_link(n, "core/core 1") == "https://backups.example.com/node/core/core%201"
health.save(health.load() | {"stale_sent": [], "check_sent": {}})
sent.clear(); monitor.cycle()
ev = {e["kind"] + ":" + e["device"]: e for e in sent[0]}
assert ev["stale:olt-1"]["url"] == "https://backups.example.com/node/olt/olt-1", ev
assert "last attempt: no_connection" in ev["stale:olt-1"]["text"] and "days ago)" in ev["stale:olt-1"]["text"], ev["stale:olt-1"]
assert ev["check:core-2"]["url"] == "https://backups.example.com/node/core/core-2"
subj, short, full = monitor.render(sent[0])
assert "\n  https://backups.example.com/node/core/core-2\n" in short, short
# a scheduled run's alert names the job and links to it
alerts2 = []
monitor.send_events = lambda n, ev: alerts2.append(ev) or ["test"]
import schedules as _sc
_orig = _sc.run_due
_sc.run_due = lambda nodes, alert, now=None: alert('Job "x (scheduled)" (20270101-030000-abcdef): 1 of 2 device(s) had problems: core-2', "20270101-030000-abcdef") or []
monitor._run_schedules(); _sc.run_due = _orig
assert alerts2[0][0]["url"] == "https://backups.example.com/jobs/20270101-030000-abcdef" and alerts2[0][0]["kind"] == "job"
# samples: each kind renders, is marked, and goes through send()
got = []
monitor.send = lambda n, s, sh, f: got.append((s, f)) or ["email"]
for k in monitor.SAMPLES:
    r = post("/notifications", {"action": "sample", "kind": k})
    assert got[-1][0].startswith("[Sample] Oxidized: ") and "made up" in got[-1][1], got[-1]
assert "example-router: last good backup" in [f for s, f in got if "without a recent" in s][0]
assert "https://backups.example.com/node/example-group/example-router" in got[0][1]
assert "+set telnet disabled=yes" in [f for s, f in got if "changed" in s][0]
post("/notifications", {"action": "sample", "kind": "nope"}, ok=(400,))
assert 'value="stale"' in get("/notifications") and "Send a sample" in get("/notifications")
monitor.send_events = lambda n, ev: sent.append(ev) or ["test"]
subj, short, _full = monitor.render([{"kind": "stale", "device": "x", "text": "x: no good backup"},
                                     {"kind": "check", "device": "x", "text": "x: fails"}])
assert "without a recent backup" in subj and "1 failing config check" in subj and "checks" not in subj and "== Config checks failing ==" in short

# ---------- 5. schedules
class F(dict):
    def get(self, k, d=None): return super().get(k, d)
    def getlist(self, k): v = super().get(k, []); return v if isinstance(v, list) else [v]
def val(**kw): f = F(kw); return schedules.validate(f.get, f.getlist)
def D(*a): return datetime.datetime(*a).timestamp()
def dt(e): return datetime.datetime.fromtimestamp(e)
assert val(sched_every="off") is None
s = val(sched_every="weekly", sched_time="3:05", sched_days=["6"], sched_tags="core, edge", sched_alert="1")
assert s["times"] == ["03:05"] and s["days"] == [6] and s["tags"] == ["core", "edge"] and s["alert"]
assert schedules.describe(s) == "every Sunday at 03:05, on tags core, edge", schedules.describe(s)
s = val(sched_every="weekly", sched_time="17:00, 08:30", sched_days=["0", "1", "2", "3", "4"], sched_names="x")
assert s["times"] == ["08:30", "17:00"] and schedules.describe(s) == "on weekdays at 08:30 and 17:00, on device x"
s = val(sched_every="hourly", sched_hours="6", sched_minute="15", sched_names="x")
assert schedules.day_times(s) == ["00:15", "06:15", "12:15", "18:15"] and schedules.describe(s).startswith("every 6 hours at :15")
s = val(sched_every="monthly", sched_time="02:00", sched_mday="0", sched_names="x")
assert schedules.describe(s).startswith("on the last day of each month at 02:00")
for bad in ({"sched_every": "daily", "sched_time": "25:00", "sched_names": "x"}, {"sched_every": "daily", "sched_time": "03:00"},
            {"sched_every": "daily", "sched_time": "03:00", "sched_names": "x", "sched_threads": "50"},
            {"sched_every": "daily", "sched_time": "03:00, nope", "sched_names": "x"},
            {"sched_every": "weekly", "sched_time": "03:00", "sched_names": "x"},                  # no day ticked
            {"sched_every": "hourly", "sched_hours": "5", "sched_names": "x"},
            {"sched_every": "hourly", "sched_minute": "60", "sched_names": "x"},
            {"sched_every": "monthly", "sched_time": "03:00", "sched_mday": "31", "sched_names": "x"}):
    try: val(**bad); raise AssertionError(bad)
    except ValueError: pass
d = {"every": "daily", "time": "03:00", "day": 0}                         # saved by an earlier 1.3 build
noon = D(2026, 12, 27, 12, 0)                                             # a Sunday
assert dt(schedules.last_due(d, noon)) == datetime.datetime(2026, 12, 27, 3, 0)
assert dt(schedules.next_due(d, noon)) == datetime.datetime(2026, 12, 28, 3, 0)
assert dt(schedules.last_due(d, D(2026, 12, 27, 2, 0))) == datetime.datetime(2026, 12, 26, 3, 0)
wk = {"every": "weekly", "time": "03:00", "day": 0}
assert dt(schedules.last_due(wk, noon)) == datetime.datetime(2026, 12, 21, 3, 0)
two = {"every": "daily", "times": ["08:30", "17:00"]}
assert dt(schedules.last_due(two, noon)) == datetime.datetime(2026, 12, 27, 8, 30)
assert dt(schedules.next_due(two, noon)) == datetime.datetime(2026, 12, 27, 17, 0)
hr = {"every": "hourly", "hours": 6, "minute": 15}
assert dt(schedules.last_due(hr, noon)) == datetime.datetime(2026, 12, 27, 6, 15)
assert dt(schedules.next_due(hr, D(2026, 12, 27, 23, 0))) == datetime.datetime(2026, 12, 28, 0, 15)
days = {"every": "weekly", "times": ["07:00"], "days": [1, 3]}                    # Tue, Thu
assert dt(schedules.last_due(days, noon)) == datetime.datetime(2026, 12, 24, 7, 0)
assert dt(schedules.next_due(days, noon)) == datetime.datetime(2026, 12, 29, 7, 0)
last = {"every": "monthly", "times": ["02:00"], "mday": 0}
assert dt(schedules.next_due(last, noon)) == datetime.datetime(2026, 12, 31, 2, 0)
assert dt(schedules.next_due(last, D(2027, 1, 31, 3, 0))) == datetime.datetime(2027, 2, 28, 2, 0)
assert dt(schedules.last_due({"every": "monthly", "times": ["02:00"], "mday": 15}, noon)) == datetime.datetime(2026, 12, 15, 2, 0)
tg = schedules.targets({"tags": [], "groups": ["core"], "models": [], "names": ["olt-1"]}, raw(), {})
assert sorted(x["name"] for x in tg) == ["core-1", "core-2", "olt-1"]
# save through the Run commands page
r = post("/commands", {"action": "save_preset", "preset_name": "nightly", "command": "/system resource print",
                       "mode": "script", "cred": "backup", "sched_every": "daily", "sched_time": "03:00",
                       "sched_groups": "core", "sched_threads": "5", "sched_timeout": "30", "sched_alert": "1"})
p = core.load_state()["presets"]["nightly"]; assert p["schedule"]["groups"] == ["core"] and p["schedule"]["created"]
h = get("/commands"); assert "Scheduled presets" in h and "daily at 03:00, on group core" in h
r = post("/commands", {"action": "save_preset", "preset_name": "bad", "command": "x", "sched_every": "daily",
                       "sched_time": "03:00"})
# the page saves several weekdays and times; changing the timing starts afresh, other edits keep the last run
post("/commands", {"action": "save_preset", "preset_name": "multi", "command": "x", "sched_every": "weekly",
                   "sched_time": "17:00,08:30", "sched_days": ["1", "3"], "sched_names": "core-1"})
assert core.load_state()["presets"]["multi"]["schedule"]["days"] == [1, 3]
assert "on Tuesday and Thursday at 08:30 and 17:00, on device core-1" in get("/commands")
core.update_state(lambda st: st["presets"]["multi"]["schedule"].update(last_run=123, created=5))
post("/commands", {"action": "save_preset", "preset_name": "multi", "command": "y", "sched_every": "weekly",
                   "sched_time": "08:30, 17:00", "sched_days": ["1", "3"], "sched_names": "core-1, core-2"})
assert core.load_state()["presets"]["multi"]["schedule"]["last_run"] == 123
post("/commands", {"action": "save_preset", "preset_name": "multi", "command": "y", "sched_every": "hourly",
                   "sched_hours": "4", "sched_minute": "0", "sched_names": "core-1"})
sm = core.load_state()["presets"]["multi"]["schedule"]; assert sm["last_run"] is None and sm["created"] > 5, sm
assert 'name="sched_hours"' in get("/commands?preset=multi")
core.update_state(lambda st: st["presets"].pop("multi"))
assert "bad" not in core.load_state()["presets"]
# run_due: saved after today's 03:00, so it waits for tomorrow; then runs once
started = []
_real_start_job = runner.start_job
runner.start_job = lambda *a, **k: started.append((a, k)) or "20261227-030000-abcdef"
core.update_state(lambda st: st["presets"]["nightly"]["schedule"].__setitem__("created", int(noon)))
assert schedules.run_due(raw(), print, now=noon) == []
tomorrow = datetime.datetime(2026, 12, 28, 3, 1).timestamp()
assert schedules.run_due(raw(), print, now=tomorrow) == ["20261227-030000-abcdef"]
a, k = started[0]
assert a[0] == "schedule: nightly" and a[4] == "backup" and sorted(x["name"] for x in a[5]) == ["core-1", "core-2"]
assert k["stop_on_error"] is False and callable(k["on_done"])
assert schedules.run_due(raw(), print, now=tomorrow + 60) == [], "only once per due time"
# a weekly run missed by more than a day (panel was down) is skipped until next week
core.update_state(lambda st: st["presets"].__setitem__("weekly", {"command": "x", "mode": "script", "cred": "backup",
    "schedule": {"every": "weekly", "time": "03:00", "day": 0, "tags": [], "groups": [], "models": [], "names": ["core-1"],
                 "created": 0}}))
def names_run(now): n = len(started); schedules.run_due(raw(), print, now=now); return sorted(x[0][0] for x in started[n:])
assert names_run(datetime.datetime(2026, 12, 30, 12, 0).timestamp()) == ["schedule: nightly"], "weekly is late: skipped"
assert names_run(datetime.datetime(2027, 1, 4, 3, 30).timestamp()) == ["schedule: nightly", "schedule: weekly"]
core.update_state(lambda st: st["presets"].pop("weekly"))
alerts = []
k["on_done"]({"name": "nightly (scheduled)", "id": "20270105-030100-abcdef", "results": {"core-1": {"status": "ok"}, "core-2": {"status": "error"}}})
assert started and not alerts
msgs = []
schedules.run_due(raw(), lambda text, jid: msgs.append((text, jid)), now=datetime.datetime(2027, 1, 5, 3, 1).timestamp())
started[-1][1]["on_done"]({"name": "nightly (scheduled)", "id": "20270105-030100-abcdef", "results": {"core-1": {"status": "ok"}, "core-2": {"status": "error"}}})
assert msgs == [('Job "nightly (scheduled)" (20270105-030100-abcdef): 1 of 2 device(s) had problems: core-2',
                 "20270105-030100-abcdef")], msgs

# ---------- 6. restore window and sending a config
h = get("/node/core/core-1")
assert ">Restore</button>" in h and 'id="rs-ver"' in h and v1 in h and v2 in h
assert "/import file-name=restore.rsc verbose=yes dry-run" in h and "keep-users=yes run-after-reset=restore.rsc" in h
assert '"ip": "127.0.0.1"' in h or "127.0.0.1" in h
assert "isn't set up for this" in h, "no command account yet"
assert "Saved configs leave secrets out" in h
assert "rs-form" not in get("/node/olt/olt-1") and "Version to restore" not in get("/node/olt/olt-1")
core.update_state(lambda st: st["push_creds"].__setitem__("default", {"username": "pushuser", "password": "pushpw"}))
core.update_state(lambda st: st["overrides"].__setitem__("core-1", {"ssh_port": str(SSHP)}))
h = get("/node/core/core-1"); assert 'id="rs-form"' in h and "logging in as <b>pushuser</b>" in h
assert "pushpw" not in h
# wrong confirmation, wrong kind, bad oid
r = post("/node-restore/core/core-1", {"oid": v1, "action": "dryrun", "confirm": "core-2"})
assert "type the device" in get("/node/core/core-1")
post("/node-restore/olt/olt-1", {"oid": v1, "action": "dryrun", "confirm": "olt-1"})
assert "only for MikroTik RouterOS" in get("/node/olt/olt-1")
post("/node-restore/core/core-1", {"oid": "zz", "action": "dryrun", "confirm": "core-1"}, ok=(400, 404))
post("/node-restore/core/core-1", {"oid": v1, "action": "rm -rf", "confirm": "core-1"}, ok=(400,))
# dry run of the older version
def wait(loc):
    jid = loc.rsplit("/", 1)[1]
    for _ in range(100):
        j = runner.load_job(jid)
        if j["status"] == "done": return j
        time.sleep(0.1)
    raise AssertionError("restore job didn't finish")
r = post("/node-restore/core/core-1", {"oid": v1, "action": "dryrun", "confirm": "core-1"})
j = wait(r.headers["Location"]); res = j["results"]["core-1"]
assert res["status"] == "ok", res
assert REMOVED["panel-restore.rsc"].decode() == RSC1, "uploads that exact version"
assert "panel-restore.rsc" not in FILES and "removed panel-restore.rsc" in res["output"], "deleted after the dry run"
assert CMDS[-2] == "/import file-name=panel-restore.rsc verbose=yes dry-run" and CMDS[-1].startswith("/file remove")
assert "uploaded panel-restore.rsc" in res["output"] and j["cred"] == "push" and v1[:8] in j["command"]
h = get(r.headers["Location"]); assert "core-1" in h
# import from a line: the device reports an error -> warning
r = post("/node-restore/core/core-1", {"oid": v2, "action": "import", "from_line": "3", "confirm": "core-1"})
j = wait(r.headers["Location"]); assert j["results"]["core-1"]["status"] == "warning", j["results"]
assert CMDS[-2] == "/import file-name=panel-restore.rsc verbose=yes from-line=3" and CMDS[-1].startswith("/file remove")
assert REMOVED["panel-restore.rsc"].decode() == RSC2
# full restore: delay line first, keep-users
runner.RESET_FIRST_WAIT, runner.RESET_POLL = 0, 0.2
r = post("/node-restore/core/core-1", {"oid": v2, "action": "reset", "delay": "1", "confirm": "core-1"})
j = wait(r.headers["Location"])
assert REMOVED["panel-restore.rsc"].decode().startswith(":delay 15s\n/ip service")
assert [x for x in CMDS if x.startswith("/system reset")][-1].startswith("/system reset-configuration no-defaults=yes skip-backup=yes keep-users=yes run-after-reset=panel-restore.rsc")
assert CMDS[-2].startswith("/log print") and CMDS[-1].startswith("/file remove"), CMDS[-3:]
j = runner.load_job(r.headers["Location"].rsplit("/", 1)[1])
out = j["results"]["core-1"]["output"]
assert j["results"]["core-1"]["status"] == "ok" and "ran to the end with no errors" in out and "is back" in out, out
assert j["restore"]["carry"] is False and REMOVED["panel-restore.rsc"].decode().rstrip().endswith(': finished"')
# wrapping: menu lines kept, commands wrapped, split lines joined, tag and line numbers
w = runner.wrap_script("# c\n/ip address\nadd address=192.0.2.1/24 \\\n    interface=ether1\nset [ find ] disabled=no\n/system identity\nset name=x\n", "T")
assert w.rstrip("\n").split("\n") == ["# c", "/ip address",
    ':do { add address=192.0.2.1/24 interface=ether1 } on-error={ :log warning "T: line 3 failed (/ip address add)" }',
    ':do { set [ find ] disabled=no } on-error={ :log warning "T: line 5 failed (/ip address set)" }', "/system identity",
    ':do { set name=x } on-error={ :log warning "T: line 7 failed (/system identity set)" }'], w
assert runner.restore_text("x\n", "dryrun", carry=True) == "x\n", "a dry run is sent as saved"
# full restore that carries on: one line fails, the rest runs -> warning listing it
RAN_SRC = RSC2.replace("set ftp disabled=yes", "set ftp disabled=yes fail-me")
v3 = save("core/core-1", RAN_SRC, "2026-12-21T10:00:00+00:00"); _g("push", "-q", S + "/ox/configs.git", "master")
r = post("/node-restore/core/core-1", {"oid": v3, "action": "reset", "delay": "1", "carry_reset": "1", "confirm": "core-1"})
j = wait(r.headers["Location"]); out = j["results"]["core-1"]["output"]
up = REMOVED["panel-restore.rsc"].decode(); assert up.startswith(":delay 15s\n/ip service\n:do { set telnet disabled=yes }"), up
assert j["results"]["core-1"]["status"] == "warning" and "1 line failed" in out and "line 3 failed (/ip service set)" in out, out
assert j["restore"]["carry"] is True and "each line set to carry on past errors" in j["command"]
# without carrying on, a failing line stops the script before the end -> warning that says so
FINISH = False
r = post("/node-restore/core/core-1", {"oid": v3, "action": "reset", "confirm": "core-1"})
j = wait(r.headers["Location"]); out = j["results"]["core-1"]["output"]
assert j["results"]["core-1"]["status"] == "warning" and "stopped before the end" in out and "run-after-reset" in out, out
FINISH = True
# a refused reset is reported at once, without waiting for the router
REFUSE = True
r = post("/node-restore/core/core-1", {"oid": v3, "action": "reset", "confirm": "core-1"})
j = wait(r.headers["Location"]); out = j["results"]["core-1"]["output"]
assert j["results"]["core-1"]["status"] == "error" and "refused the reset" in out and "waiting for" not in out, out
REFUSE = False
# import that carries on: the failed line is listed
r = post("/node-restore/core/core-1", {"oid": v3, "action": "import", "carry_import": "1", "confirm": "core-1"})
j = wait(r.headers["Location"]); out = j["results"]["core-1"]["output"]
assert j["results"]["core-1"]["status"] == "warning" and "1 line failed and was skipped" in out, out
RAN_SRC = ""
# upload only
n = len(CMDS); r = post("/node-restore/core/core-1", {"oid": v2, "action": "upload", "confirm": "core-1"})
wait(r.headers["Location"]); assert len(CMDS) == n
audit = open(S + "/data/audit.log").read()
assert "config sent to device" in audit and "pushpw" not in audit
# a device without a command account login
core.update_state(lambda st: st["push_creds"].__setitem__("default", {}))
post("/node-restore/core/core-1", {"oid": v2, "action": "dryrun", "confirm": "core-1"})
assert "Set up the command account" in get("/node/core/core-1")

# ---------- 6b. one-time account for a command run: used for the job only, password never stored
runner.start_job = _real_start_job
core.update_state(lambda st: st["overrides"].__setitem__("core-2", {"ssh_port": str(SSHP)}))
core.update_state(lambda st: st["push_creds"].__setitem__("default", {}))           # no command account at all
h = get("/commands"); assert 'value="once"' in h and 'name="once_user"' in h
base = {"action": "run", "names": ["core-1", "core-2"], "command": "/user add name=x group=read", "mode": "script",
        "cred": "once", "once_user": "onceadmin", "once_password": "Once-Secret-77", "threads": "2", "timeout": "10"}
r = post("/commands", dict(base, confirm="1")); assert "type the number of devices (2)" in flashes()
r = post("/commands", dict(base, once_user="")); assert "Enter the username" in flashes()
n = len(LOGINS)
r = post("/commands", dict(base, confirm="2")); j = wait(r.headers["Location"])
assert all(x["status"] == "ok" for x in j["results"].values()), j["results"]
assert LOGINS[n:] == ["onceadmin", "onceadmin"], LOGINS[n:]
assert j["cred"] == "once" and j["login_user"] == "onceadmin"
jf = open(S + f"/data/jobs/{j['id']}.json").read(); assert "Once-Secret-77" not in jf
assert "Once-Secret-77" not in open(S + "/data/audit.log").read()
assert "one-time account onceadmin" in open(S + "/data/audit.log").read()
assert "Once-Secret-77" not in json.dumps(core.load_state())
h = get(f"/jobs/{j['id']}"); assert "one-time account: onceadmin" in h and "Once-Secret-77" not in h
assert "onceadmin" in get("/jobs")
# a wrong password fails per device, nothing else used instead
r = post("/commands", dict(base, confirm="2", once_password="wrong")); j = wait(r.headers["Location"])
assert all(x["status"] == "error" for x in j["results"].values())
# viewers can't use it; saving a preset never keeps it
assert c2.post("/commands", data=dict(base, confirm="2", csrf=csrf(c2.get("/health").get_data(as_text=True)))).status_code == 403
post("/commands", {"action": "save_preset", "preset_name": "oncetest", "command": "x", "cred": "once",
                   "once_user": "onceadmin", "once_password": "Once-Secret-77"})
p = core.load_state()["presets"]["oncetest"]; assert p["cred"] == "backup" and "Once-Secret-77" not in json.dumps(p)
assert "isn&#39;t saved with a preset" in flashes()
core.update_state(lambda st: st["presets"].pop("oncetest"))
core.update_state(lambda st: st["push_creds"].__setitem__("default", {"username": "pushuser", "password": "pushpw"}))

# ---------- 7. EdgeOS wide-terminal patch
MP = S + "/ox/model/edgeos.rb"
assert core.load_state()["edgeos_wide"] is True
assert core.sync_model_patches() == (True, []) and open(MP).read().startswith(core.PATCH_MARK)
assert "pty_options(chars_wide: 1000)" in open(MP).read() and "MODEL_DIR, 'edgeos.rb'" in open(MP).read()
assert oct(os.stat(MP).st_mode & 0o777) == "0o644"
assert core.sync_model_patches() == (False, []), "nothing to do the second time"
import oxmodels; assert "edgeos" not in oxmodels.custom() and oxmodels.is_known("edgeos")
restarts = []
core.restart_oxidized = lambda: restarts.append(1)
f = {k: v for k, v in [("csrf", "")]}
h = get("/settings"); assert 'name="edgeos_wide" value="1" checked' in h
c.post("/settings", data={"csrf": csrf(h)}); assert not os.path.exists(MP) and restarts, "turned off: removed, Oxidized restarted"
assert core.load_state()["edgeos_wide"] is False
open(MP, "w").write("class Edgeos < Oxidized::Model\nend\n")             # someone's own model
core.update_state(lambda s: s.__setitem__("edgeos_wide", True))
ch, notes = core.sync_model_patches(); assert not ch and "your own" in notes[0] and open(MP).read().startswith("class Edgeos")
os.remove(MP); assert core.sync_model_patches()[0]

# ---------- 8. RouterOS binary backups
core.update_state(lambda st: st["push_creds"].__setitem__("default", {"username": "pushuser", "password": "pushpw"}))
data = runner.binary_backup("127.0.0.1", SSHP, "pushuser", "pushpw", None, 10)
assert data == b"BINARY-BACKUP dont-encrypt=yes" and not [k for k in FILES if k.endswith(".backup")], "downloaded and removed"
FLASH = True
assert runner.binary_backup("127.0.0.1", SSHP, "pushuser", "pushpw", "s3cret!", 10) == b'BINARY-BACKUP password="s3cret!"'
assert not [k for k in FILES if k.endswith(".backup")]
FLASH = False
for bad in ("has space", 'q"uote', "a$b", "x" * 65):
    try: runner.binary_backup("127.0.0.1", SSHP, "pushuser", "pushpw", bad, 10); raise AssertionError(bad)
    except ValueError: pass
# device page: button and window for RouterOS admins only
h = get("/node/core/core-1"); assert "openBinary()" in h and 'id="bindlg"' in h
assert "openBinary()" not in get("/node/olt/olt-1")
# one device, download only: the file comes straight back, nothing kept
assert 'name="keep_copy" value="1" checked' in h and 'name="download" value="1" onchange' in h, "keep is the default"
r = c.post("/node-binary/core/core-1", data={"csrf": csrf(h), "enc_password": "", "enc_password2": ""})
assert r.status_code == 302 and "Tick Keep on the panel, Download it now, or both" in get("/node/core/core-1")
r = c.post("/node-binary/core/core-1", data={"csrf": csrf(h), "enc_password": "", "enc_password2": "", "download": "1"})
assert r.status_code == 200 and r.data == b"BINARY-BACKUP dont-encrypt=yes", (r.status_code, r.data[:200])
assert re.search(r'filename="core-1-\d{8}-\d{4}\.backup"', r.headers["Content-Disposition"])
assert not os.path.exists(S + "/data/binary-backups") or not os.listdir(S + "/data/binary-backups")
r = c.post("/node-binary/core/core-1", data={"csrf": csrf(h), "enc_password": "abc", "enc_password2": "abd"})
assert r.status_code == 302 and "passwords don&#39;t match" in get("/node/core/core-1")
r = c.post("/node-binary/core/core-1", data={"csrf": csrf(h), "keep_copy": "1"})
assert r.status_code == 302 and "always encrypted: type a password" in get("/node/core/core-1")
r = c.post("/node-binary/olt/olt-1", data={"csrf": csrf(h)}); assert r.status_code == 302
assert "only for MikroTik RouterOS" in get("/node/olt/olt-1")
# several devices: a job, files kept for a day, zip download; non-RouterOS left out
core.update_state(lambda st: st["overrides"].__setitem__("core-2", {"ssh_port": str(SSHP)}))
h = get("/"); assert 'onclick="openBinary(selectedNames())"' in h and 'action="/binary-backups"' in h
r = c.post("/binary-backups", data={"csrf": csrf(h), "names": ["core-1", "core-2", "olt-1"], "enc_password": "pw-123",
                                    "enc_password2": "pw-123"})
jid = r.headers["Location"].rsplit("/", 1)[1]
for _ in range(100):
    j = runner.load_job(jid)
    if j["status"] == "done": break
    time.sleep(0.1)
assert set(j["results"]) == {"core-1", "core-2"} and all(x["status"] == "ok" for x in j["results"].values()), j["results"]
assert j["binary"]["encrypted"] and "pw-123" not in json.dumps(j), "the password is never stored"
d = S + "/data/binary-backups/" + jid; assert sorted(jid + "/" + f for f in os.listdir(d)) == sorted(j["binary"]["files"].values())
assert oct(os.stat(d).st_mode & 0o777) == "0o700" and all(oct(os.stat(d + "/" + f).st_mode & 0o777) == "0o600" for f in os.listdir(d))
h = get(f"/jobs/{jid}"); assert "Download all (2, .zip)" in h and "Encrypted with the password" in h and ">Stop<" not in h
# the device's page lists the job's file too, with its download link and when it's deleted
h = get("/node/core/core-2"); assert 'id="binary"' in h and f"/jobs/{jid}/binary?name=core-2" in h and "One-off" in h
assert runner.job_backups("core-2")[0]["jid"] == jid and runner.job_backups("core-1")[0]["encrypted"]
assert 'id="binary"' not in c2.get("/node/core/core-2").get_data(as_text=True), "viewers don't see them"
assert 'id="binary"' not in get("/node/olt/olt-1"), "no section for a device that can't have any"
import zipfile, io as _io
r = c.get(f"/jobs/{jid}/binary"); z = zipfile.ZipFile(_io.BytesIO(r.data))
assert len(z.namelist()) == 2 and z.read(z.namelist()[0]).startswith(b'BINARY-BACKUP password="pw-123"')
r = c.get(f"/jobs/{jid}/binary?name=core-2"); assert r.data.startswith(b"BINARY-BACKUP")
assert c.get(f"/jobs/{jid}/binary?name=../../etc").status_code == 404
assert c.get("/jobs/..%2F..%2Fetc/binary").status_code == 404
assert c2.get(f"/jobs/{jid}/binary").status_code in (302, 403), "viewers can't download them"
assert runner.clean_binary_backups() == 0
assert runner.clean_binary_backups(now=time.time() + 2 * 86400) == 1 and not os.path.exists(d)
r = c.get(f"/jobs/{jid}/binary"); assert r.status_code == 302 and "deleted a day after" in get(f"/jobs/{jid}")
r = c.post("/binary-backups", data={"csrf": csrf(get("/")), "names": ["olt-1"]})
assert "None of the selected devices" in get("/")
assert "binary backup downloaded" in open(S + "/data/audit.log").read()

# ---------- 8a. a stopped import explains itself (output as RouterOS 7.24 gives it)
script = "# comment\n/ip dhcp-client\nadd interface=ether1 name=client1\n/system clock\nset time-zone-name=UTC\n"
out = (">>> uploaded panel-restore.rsc (99 bytes)\n>>> /import file-name=panel-restore.rsc verbose=yes\n#line 1\n# comment\n"
       "#line 2\n/ip dhcp-client\n#line 3\nadd interface=ether1 name=client1\n"
       "Script Error: failure: client with such name already exists\n")
hint = runner.import_hint(out, script)
assert hint.startswith("RouterOS stopped at line 3 (add interface=ether1 name=client1): client with such name already exists.")
assert "full restore" in hint and "import again from line 4" in hint
assert runner.import_hint(out.replace("verbose=yes\n", "verbose=yes dry-run\n", 1), script) == ""
assert runner.import_hint(">>> /import file-name=x verbose=yes\nNo syntax errors\n", script) == ""
other = out.replace("Script Error: failure: client with such name already exists", "expected end of command (line 3 column 5)")
assert "import again from line 4" in runner.import_hint(other, script) and "already on the router" not in runner.import_hint(other, script)

# ---------- 8b. scheduled binary backups, kept per device outside git
import schedules
h = get("/binary"); assert "Not scheduled." in h and "None yet." in h and 'href="/binary"' in h
assert c2.get("/binary").status_code in (302, 403), "admins only"
form = {"csrf": csrf(h), "sched_every": "daily", "sched_time": "02:00", "sched_tags": "core", "sched_models": "routeros",
        "sched_threads": "3", "sched_timeout": "60", "sched_alert": "1", "keep": "2"}
assert '<details class="card sched-card" id="schedule" >' in h, "folded by default"
r = c.post("/binary", data=form); assert r.headers["Location"].endswith("/binary?edit=1#schedule")
h = get("/binary?edit=1"); assert "Set a password" in h and core.load_state()["binary"]["schedule"] is None
assert '<details class="card sched-card" id="schedule" open>' in h, "open again after an error"
c.post("/binary", data=dict(form, enc_password="k-1", enc_password2="k-2")); assert "match" in get("/binary")
c.post("/binary", data=dict(form, enc_password="Bin-Pass-1", enc_password2="Bin-Pass-1"))
b = core.load_state()["binary"]; assert b["schedule"]["every"] == "daily" and b["keep"] == 2 and b["password"] == "Bin-Pass-1"
h = get("/binary"); assert "Bin-Pass-1" not in h and "daily at 02:00" in h and "2 RouterOS devices match" in h, h[h.find("<dl"):h.find("</dl>")]
# blank password keeps the stored one
c.post("/binary", data=dict(form, keep="3")); assert core.load_state()["binary"]["password"] == "Bin-Pass-1"
# not due right after saving; due the next day at 02:00
nodes = core.ox_nodes_raw()
created = core.load_state()["binary"]["schedule"]["created"]
assert schedules.run_binary_due(nodes, lambda *a: None, now=created + 60) is None
nxt = schedules.next_due(core.load_state()["binary"]["schedule"], created)
alerts = []
jids = []
for i in range(4):          # four runs, keep 3: the oldest is deleted
    jid = schedules.run_binary(lambda text, jid=None: alerts.append(text), nodes, now=nxt + i)
    for _ in range(100):
        j = runner.load_job(jid)
        if j["status"] == "done": break
        time.sleep(0.1)
    assert all(x["status"] == "ok" for x in j["results"].values()), j["results"]
    jids.append(jid); time.sleep(1.05)        # file names carry the second
assert set(j["results"]) == {"core-1", "core-2"} and j["binary"]["kept"]
kept = runner.kept_backups("core-1"); assert len(kept) == 3, kept
assert open(runner.kept_dir("core-1") + "/" + kept[0]["file"], "rb").read() == b'BINARY-BACKUP password="Bin-Pass-1"'
assert "Keeping the newest 3; 1 older deleted." in j["results"]["core-1"]["output"]
assert oct(os.stat(runner.KEPT_DIR).st_mode & 0o777) == "0o700"
assert core.load_state()["binary"]["schedule"]["last_job"] == jids[-1]
# due logic: already run for this due time
assert schedules.run_binary_due(nodes, lambda *a: None, now=nxt + 120) is None
assert runner.clean_binary_backups(now=time.time() + 10 * 86400) >= 0 and len(runner.kept_backups("core-1")) == 3, \
    "the daily cleanup leaves kept files alone"
h = get("/binary"); assert "core-1" in h and kept[0]["file"] in h and "/binary/core-1/" in h
r = c.get(f"/binary/core-1/{kept[0]['file']}"); assert r.data.startswith(b"BINARY-BACKUP") and r.status_code == 200
for bad in ("/binary/core-1/..%2F..%2Fpanel.json", "/binary/..%2F/x.backup", "/binary/core-1/.backup",
            "/binary/core-1/nothere.backup", "/binary/core-1/x.txt"):
    r = c.get(bad); assert r.status_code in (404, 308) and b"BINARY" not in r.data and b"secret_key" not in r.data, bad
assert c2.get(f"/binary/core-1/{kept[0]['file']}").status_code in (302, 403)
h = get(f"/jobs/{jids[-1]}"); assert "Download all (2, .zip)" in h and "Kept on the" in h
z = zipfile.ZipFile(_io.BytesIO(c.get(f"/jobs/{jids[-1]}/binary").data)); assert len(z.namelist()) == 2
assert kept[0]["file"] in get("/node/core/core-1"), "the device page lists kept files"
h = get("/node/core/core-1"); assert "Delete all 3 kept" in h and 'name="next" value="/node/core/core-1"' in h
r = c.post("/binary", data={"csrf": csrf(h), "action": "delete_file", "dname": "core-1", "fname": kept[-1]["file"],
                            "next": "/node/core/core-1"})
assert r.status_code == 302 and r.headers["Location"].endswith("/node/core/core-1#binary") and len(runner.kept_backups("core-1")) == 2
for bad in ("https://evil.example/", "//evil.example/node/", "/node/..\\x"):     # never redirects off the panel
    r = c.post("/binary", data={"csrf": csrf(h), "action": "delete_file", "dname": "core-1", "fname": "nope.backup", "next": bad})
    assert r.headers["Location"].endswith("/binary"), (bad, r.headers["Location"])
store_kept_again = runner.store_kept("core-1", b'BINARY-BACKUP password="Bin-Pass-1"', 3, time.strftime("%Y%m%d-%H%M%S", time.localtime(time.time() - 7200)))
kept = runner.kept_backups("core-1"); assert len(kept) == 3
# Run now; an error alerts
core.update_state(lambda st: st["overrides"].__setitem__("core-2", {"ssh_port": "1"}))
r = c.post("/binary", data={"csrf": csrf(get("/binary")), "action": "run_now"}); jid = r.headers["Location"].rsplit("/", 1)[1]
for _ in range(200):
    j = runner.load_job(jid)
    if j["status"] == "done": break
    time.sleep(0.1)
assert j["results"]["core-2"]["status"] == "error" and j["results"]["core-1"]["status"] == "ok"
schedules.run_binary(lambda text, jid=None: alerts.append(text), nodes, now=nxt + 9)
for _ in range(200):
    if alerts: break
    time.sleep(0.1)
assert alerts and "1 of 2 device(s) failed: core-2" in alerts[0], alerts
core.update_state(lambda st: st["overrides"].__setitem__("core-2", {"ssh_port": str(SSHP)}))
# turning it off keeps the files
c.post("/binary", data={"csrf": csrf(get("/binary")), "sched_every": "off", "keep": "3"})
assert core.load_state()["binary"]["schedule"] is None and len(runner.kept_backups("core-1")) == 3
# Keep a copy: one device (download + kept, with the page's password), several devices (kept job)
assert "Keep on the panel" in get("/node/core/core-1")
# keep only (the default): saved on the panel with the page's password, no download, back to the device page
before = {x["file"] for x in runner.kept_backups("core-1")}
time.sleep(1.05)
r = c.post("/node-binary/core/core-1", data={"csrf": csrf(get("/node/core/core-1")), "keep_copy": "1"})
assert r.status_code == 302 and r.headers["Location"].endswith("/node/core/core-1#binary"), r.headers.get("Location")
h = get("/node/core/core-1"); assert "Binary backup saved on the panel" in h
now_kept = runner.kept_backups("core-1"); assert now_kept[0]["file"] not in before and now_kept[0]["file"] in h
assert open(runner.kept_dir("core-1") + "/" + now_kept[0]["file"], "rb").read() == b'BINARY-BACKUP password="Bin-Pass-1"'
assert "binary backup made" in open(S + "/data/audit.log").read()
# keep and download
before = {x["file"] for x in runner.kept_backups("core-1")}
time.sleep(1.05)
r = c.post("/node-binary/core/core-1", data={"csrf": csrf(get("/node/core/core-1")), "keep_copy": "1", "download": "1"})
assert r.status_code == 200 and r.data == b'BINARY-BACKUP password="Bin-Pass-1"', r.data[:100]
now_kept = runner.kept_backups("core-1"); assert len(now_kept) == 3 and now_kept[0]["file"] not in before
assert now_kept[0]["file"] in r.headers["Content-Disposition"]
assert "saved on the panel and downloaded" in get("/node/core/core-1"), "shown when the page reloads"
time.sleep(1.05)
r = c.post("/node-binary/core/core-1", data={"csrf": csrf(get("/node/core/core-1")), "keep_copy": "1", "download": "1",
                                             "enc_password": "Other-9", "enc_password2": "Other-9"})
assert r.data == b'BINARY-BACKUP password="Other-9"' and len(runner.kept_backups("core-1")) == 3
r = c.post("/binary-backups", data={"csrf": csrf(get("/")), "names": ["core-1", "core-2"], "keep_copy": "1"})
jid = r.headers["Location"].rsplit("/", 1)[1]
for _ in range(100):
    j = runner.load_job(jid)
    if j["status"] == "done": break
    time.sleep(0.1)
assert j["binary"]["kept"] and all(v.startswith("devices/") for v in j["binary"]["files"].values()), j["binary"]
assert "Kept on the" in get(f"/jobs/{jid}")
assert "binary backup schedule saved" in open(S + "/data/audit.log").read()
# deleting: one file, all of a device's, a one-off job's files; bad names refused; viewers can't
h = get("/binary"); assert 'value="delete_file"' in h and 'value="delete_device"' in h
one = runner.kept_backups("core-1")[0]["file"]
c.post("/binary", data={"csrf": csrf(h), "action": "delete_file", "dname": "core-1", "fname": one})
assert one not in {x["file"] for x in runner.kept_backups("core-1")} and len(runner.kept_backups("core-1")) == 2
assert "Deleted 1 file." in get("/binary")
for bad in ({"dname": "../data", "fname": None}, {"dname": "core-1", "fname": "../../panel.json"},
            {"dname": "core-1", "fname": ".backup"}):
    d = {"csrf": csrf(get("/binary")), "action": "delete_file" if bad["fname"] else "delete_device", "dname": bad["dname"]}
    if bad["fname"]: d["fname"] = bad["fname"]
    assert c.post("/binary", data=d).status_code == 400, bad
assert os.path.exists(S + "/data/panel.json")
assert c2.post("/binary", data={"csrf": csrf(c2.get("/health").get_data(as_text=True)), "action": "delete_device",
                                "dname": "core-2"}).status_code == 403
assert runner.kept_backups("core-2")
c.post("/binary", data={"csrf": csrf(get("/binary")), "action": "delete_device", "dname": "core-2"})
assert runner.kept_backups("core-2") == [] and not os.path.exists(runner.kept_dir("core-2"))
r = c.post("/binary-backups", data={"csrf": csrf(get("/")), "names": ["core-1"]})
jid = r.headers["Location"].rsplit("/", 1)[1]
for _ in range(100):
    if runner.load_job(jid)["status"] == "done": break
    time.sleep(0.1)
h = get(f"/jobs/{jid}"); assert "Delete now" in h
c.post(f"/jobs/{jid}/binary/delete", data={"csrf": csrf(h)})
assert not os.path.exists(runner.bin_dir(jid)) and "none (deleted" in get(f"/jobs/{jid}")
assert "Delete now" not in get(f"/jobs/{jids[-1]}"), "kept jobs are deleted on the Binary backups page"
assert c.post("/jobs/..%2F..%2Fx/binary/delete", data={"csrf": csrf(h)}).status_code in (404, 308)
assert "binary backups deleted" in open(S + "/data/audit.log").read()
assert "Bin-Pass-1" not in open(S + "/data/audit.log").read()

# ---------- 9. notification settings keep the new events
post("/notifications", {"action": "save", "ev_fail": "1", "ev_stale": "1", "email_port": "587"})
ev = core.load_state()["notify"]["events"]; assert ev["stale"] and not ev["check"] and not ev["job"] and ev["fail"]
print("ok")
