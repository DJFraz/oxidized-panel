"""The panel without LibreNMS: devices come only from "Extra devices", and every page still works.
Run through tests/run.py (S = an empty temporary folder, P = the project folder)."""
import json, os, re, subprocess, sys
S = os.environ["S"]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import fakes
W = S + "/work"; os.makedirs(W); os.makedirs(S + "/ox"); os.makedirs(S + "/data")
def _g(*a, cwd=W): subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True)
_g("init", "-q", "-b", "master"); _g("config", "user.email", "t@t"); _g("config", "user.name", "t")
open(W + "/10.20.0.1", "w").write("/system identity\nset name=a\n"); _g("add", "-A"); _g("commit", "-qm", "v1")
_g("clone", "-q", "--bare", W, S + "/ox/configs.git", cwd=S)
open(S + "/ox/config", "w").write("""---
username: oxidized
password: x
model: routeros
output: {default: git, git: {single_repo: true, repo: /home/oxidized/.config/oxidized/configs.git}}
source: {default: csv, csv: {file: /home/oxidized/.config/oxidized/router.db, delimiter: !ruby/regexp '/:/', map: {name: 0, model: 1}}}
""")
OXURL, _LN, SOCK = fakes.start(S)
os.environ.update(OXIDIZED_URL=OXURL, OXIDIZED_DIR=S + "/ox", PANEL_DATA=S + "/data", PANEL_MONITOR="0",
                  DOCKER_SOCK=SOCK, PANEL_ADMIN_PASSWORD="test-password-123", OXIDIZED_UID=str(os.getuid()))
sys.path.insert(0, os.environ["P"]); import app as A, core
c = A.app.test_client()
def csrf(h): return re.search(r'name="csrf" value="([0-9a-f]+)"', h).group(1)
t = csrf(c.get("/login").get_data(as_text=True))
assert c.post("/login", data={"csrf": t, "username": "admin", "password": "test-password-123"}).status_code == 302
assert not core.load_state()["librenms_url"]

# 1. Oxidized keeps its own source (here a CSV file): every page works, nothing asks LibreNMS
for url in ["/", "/changes", "/search?q=identity", "/compare", "/commands", "/jobs", "/source", "/credentials",
            "/notifications", "/github", "/settings", "/raw", "/service", "/users", "/audit", "/help/restore",
            "/node/10.20.0.1", "/nodes-status.json"]:
    r = c.get(url, follow_redirects=True); assert r.status_code == 200, (url, r.status_code)
h = c.get("/inventory").get_data(as_text=True)
assert "LibreNMS URL and token are not set" in h, "inventory explains it needs LibreNMS"
assert "identity" in c.get("/search?q=identity").get_data(as_text=True)

# 2. devices typed in on the Source page; the panel serves them to Oxidized
h = c.get("/source").get_data(as_text=True); t = csrf(h)
assert re.search(r'<button class="primary" disabled>Point Oxidized at this panel', h), "no devices yet: button off"
c.post("/source/point", data={"csrf": t, "target": "panel"})
assert core.load_config()[0]["source"]["default"] == "csv", "refused with no devices"
r = c.post("/source", data={"csrf": t, "form": "rules", "group_rules": "", "tag_rules": "hostname ^core core",
                            "extra_devices": "core-1 routeros core 10.0.0.1\nsw-2 junos\nfw-3 fortios default 10.0.0.3",
                            "name_by": "display"})
assert r.status_code == 302
h = c.get("/source").get_data(as_text=True)
for n in ("core-1", "sw-2", "fw-3"): assert n in h, n
assert re.search(r'<button class="primary" >Point Oxidized at this panel', h), "button on once there are devices"
tok = core.load_state()["source_token"]
nodes = c.get("/source/nodes.json", headers={"X-Auth-Token": tok}).get_json()
by = {n["hostname"]: n for n in nodes}
assert set(by) == {"core-1", "sw-2", "fw-3"}, by
assert by["core-1"]["ip"] == "10.0.0.1" and by["core-1"]["os"] == "routeros" and by["core-1"]["group"] == "core"
assert by["sw-2"]["os"] == "junos" and by["sw-2"]["ip"] == "sw-2"
assert c.get("/source/nodes.json").status_code in (401, 403)
assert core.tags_by_name().get("core-1") == ["core"]

# 3. point Oxidized at the panel: only the source section changes, then Oxidized restarts
r = c.post("/source/point", data={"csrf": t, "target": "panel"}); assert r.status_code == 302
cfg, err = core.load_config(); assert cfg, err
assert cfg["source"]["default"] == "http" and cfg["source"]["http"]["url"].endswith("/source/nodes.json"), cfg["source"]
assert "restart" in open(S + "/restarted").read()
# panel data reset while Oxidized's config was kept: Oxidized holds an old key and gets 401; the panel fixes it
cfg = core.load_config()[0]; cfg["source"]["http"]["headers"]["X-Auth-Token"] = "stale-key"; core.save_config(cfg)
assert c.get("/source/nodes.json", headers={"X-Auth-Token": "stale-key"}).status_code == 401
open(S + "/restarted", "w").close()
assert core.sync_source_config() is True and "restart" in open(S + "/restarted").read()
new = core.load_config()[0]["source"]["http"]["headers"]["X-Auth-Token"]
assert new == core.load_state()["source_token"] and c.get("/source/nodes.json", headers={"X-Auth-Token": new}).status_code == 200
open(S + "/restarted", "w").close()
assert core.sync_source_config() is False and open(S + "/restarted").read() == "", "nothing to do: no restart"
# a config written by an older panel lacks newer per-device settings in vars_map: added, Oxidized restarted
cfg = core.load_config()[0]; cfg["source"]["http"]["vars_map"] = {"ssh_port": "ssh_port", "enable": "enable", "ssh_proxy": "ssh_proxy"}; core.save_config(cfg)
assert core.sync_source_config() is True and "restart" in open(S + "/restarted").read()
assert core.load_config()[0]["source"]["http"]["vars_map"]["ssh_host_key"] == "ssh_host_key"
open(S + "/restarted", "w").close(); assert core.sync_source_config() is False
# a new key on the Source page goes to Oxidized straight away
r = c.post("/source", data={"csrf": t, "form": "regen_token"}, follow_redirects=True).get_data(as_text=True)
assert "Oxidized was given it and restarted" in r
assert core.load_config()[0]["source"]["http"]["headers"]["X-Auth-Token"] == core.load_state()["source_token"] != new
# ...and back to the CSV source, Ruby regexp tag intact (Oxidized needs it to split the CSV lines)
r = c.post("/source/point", data={"csrf": t, "target": "previous"}); assert r.status_code == 302
cfg = core.load_config()[0]; d = cfg["source"]["csv"]["delimiter"]
assert cfg["source"]["default"] == "csv" and d == "/:/" and d.tag == "!ruby/regexp", (d, getattr(d, "tag", None))
text = core.read_config_text(); assert re.search(r"delimiter: !ruby/regexp '?/:/'?\n", text), text
# the other forms that save the config keep it too
h = c.get("/settings").get_data(as_text=True); assert "not valid YAML" not in h
h = c.get("/credentials").get_data(as_text=True); assert "not valid YAML" not in h
core.save_config(core.load_config()[0]); assert re.search(r"!ruby/regexp '?/:/'?", core.read_config_text())
# tags on lists and maps, and a Python tag (kept as data, never turned into an object)
core.write_config_text("---\na: !ruby/sym x\nb: !custom [1, 2]\nc: !custom {k: v}\nd: !!python/object:os.system {}\n")
cfg = core.load_config()[0]; core.save_config(cfg); cfg2 = core.load_config()[0]
assert cfg2 == {"a": "x", "b": [1, 2], "c": {"k": "v"}, "d": {}} and cfg2["b"].tag == "!custom" and cfg2["d"].tag.endswith("python/object:os.system")
# ---------- fresh install: the panel writes Oxidized's config
import yaml, shutil
cfgfile = core.CONFIG_FILE
saved = """---
username: oxidized
model: routeros
source:
  default: csv
  csv: {file: /home/oxidized/.config/oxidized/router.db, delimiter: !ruby/regexp '/:/', map: {name: 0, model: 1}}
"""
open(cfgfile, "w").write(saved)
# 1. a config someone chose (csv with default:) is left alone
assert core.ensure_starter_config() is False and open(cfgfile).read() == saved
# 2. no config at all -> starter config pointed at the panel, with the settings the panel needs
os.remove(cfgfile)
open(S + "/restarted", "w").close()
assert core.ensure_starter_config() is True
cfg = core.load_config()[0]
assert core.source_is_panel(cfg) and cfg["source"]["http"]["headers"]["X-Auth-Token"] == core.load_state()["source_token"]
assert cfg["rest"] == "0.0.0.0:8888" and cfg["output"]["git"]["single_repo"] is True and cfg["vars"]["remove_secret"] is True
assert "restart" in open(S + "/restarted").read(), "Oxidized restarted to pick it up"
assert core.ensure_starter_config() is False, "only once"
# 3. what Oxidized writes on its own first start (source without default:, csv router.db) -> replaced, rest kept
open(cfgfile, "w").write("""---
username: username
password: password
model: junos
rest: 127.0.0.1:8888
source:
  csv:
    file: "/home/oxidized/.config/oxidized/router.db"
    delimiter: !ruby/regexp /:/
""")
placeholder = open(cfgfile).read()
assert core.any_history() and core.ensure_starter_config() is False, "Oxidized has saved configs: never replaced"
real_hist = core.any_history; core.any_history = lambda: False
assert core.ensure_starter_config() is True, "no history, no router.db: Oxidized's own placeholder is replaced"
cfg = core.load_config()[0]
assert core.source_is_panel(cfg) and cfg["model"] == "junos" and cfg["rest"] == "127.0.0.1:8888", cfg
starter_text = open(cfgfile).read()
# a working CSV source without default: (Oxidized uses CSV then) is someone's real setup: left alone
open(cfgfile, "w").write(placeholder)
open(os.path.join(S, "ox", "router.db"), "w").write("core-1:routeros\n")
assert core.ensure_starter_config() is False and open(cfgfile).read() == placeholder
os.remove(os.path.join(S, "ox", "router.db"))
core.any_history = real_hist
# ---------- setup check (an existing Oxidized moved into the folder)
open(cfgfile, "w").write("""---
model: routeros
source:
  default: csv
  csv: {file: /var/lib/oxidized/router.db, delimiter: !ruby/regexp '/:/', map: {name: 0, model: 1}}
output:
  default: git
  git: {single_repo: true, repo: /var/lib/oxidized/devices.git}
""")
open(os.path.join(S, "ox", "router.db"), "w").write("core-1:routeros\n")
ids = sorted(p["id"] for p in core.setup_problems())
assert ids == ["csv", "repo", "rest"], ids               # the test folder is owned by the test user = OX_UID
p = {x["id"]: x for x in core.setup_problems()}
assert "isn't in the folder yet" in p["repo"]["fix"] and p["csv"]["fix"] == f"set file: {core.OX_HOME_DIR}/router.db"
assert "points at the old location" in p["csv"]["text"] and "outside Oxidized's folder" in p["repo"]["text"]
os.remove(os.path.join(S, "ox", "router.db"))
q = {x["id"]: x for x in core.setup_problems()}
assert q["csv"]["fix"] == "" and "Copy router.db into the folder" in q["csv"]["text"], "no fix until the file is there"
open(os.path.join(S, "ox", "router.db"), "w").write("core-1:routeros\n")
h = c.get("/service").get_data(as_text=True)
assert "Setup check: 3 problems" in h and "Fix these" in h
real_url = core.OX_URL; core.OX_URL = "http://127.0.0.1:9"
h = c.get("/").get_data(as_text=True); core.OX_URL = real_url
assert "Setup check: 3 problems" in h and "not answering" not in h, "admin sees the notice, not the raw error"
tok = re.search(r'name="csrf" value="([0-9a-f]+)"', h).group(1)
open(S + "/restarted", "w").close()
r = c.post("/service/fix-setup", data={"csrf": tok}, follow_redirects=True).get_data(as_text=True)
assert f"Fixed: set rest: 0.0.0.0:{core._api_port()}" in r and "Oxidized restarted" in r, re.findall(r"class=\"flash (\\w+)\">([^<]*)", r)
cfg = core.load_config()[0]
assert cfg["rest"] == f"0.0.0.0:{core._api_port()}" and cfg["source"]["csv"]["file"] == core.OX_HOME_DIR + "/router.db"
assert cfg["output"]["git"]["repo"] == core.OX_HOME_DIR + "/devices.git" and str(cfg["source"]["csv"]["delimiter"].tag) == "!ruby/regexp"
assert "restart" in open(S + "/restarted").read() and core.setup_problems() == []
assert "Setup check" not in c.get("/service").get_data(as_text=True)
# wrong owner is found (the test runs as one user, so pretend Oxidized is another uid)
real_uid = core.OX_UID; core.OX_UID = real_uid + 1
assert "owner" in [x["id"] for x in core.setup_problems()]
core.OX_UID = real_uid
# file output -> switch to git
open(cfgfile, "w").write(f"---\nrest: 0.0.0.0:{core._api_port()}\noutput:\n  default: file\n  file: {{directory: /home/oxidized/.config/oxidized/configs}}\n")
assert [x["id"] for x in core.setup_problems()] == ["git"]
core.fix_setup_problems(); cfg = core.load_config()[0]
assert cfg["output"]["default"] == "git" and cfg["output"]["git"]["repo"] == core.OX_HOME_DIR + "/configs.git"
assert cfg["output"]["file"]["directory"].endswith("/configs"), "old settings kept"
os.remove(os.path.join(S, "ox", "router.db"))
open(cfgfile, "w").write(starter_text); cfg = core.load_config()[0]
# Getting started card: shown with no devices, steps ticked as they're done
st = core.load_state(); st["extra_devices"] = []; core.save_state(st)
h = c.get("/").get_data(as_text=True)
assert "Getting started" in h and "not answering" not in h, "new install: card, no error"
assert '<li class="done"><b>Oxidized takes its device list' in h and '<li class=""><b>Set the backup login' in h
st["extra_devices"] = [{"hostname": "core-1", "ip": "10.0.0.1", "model": "routeros", "group": None}]; core.save_state(st)
cfg["username"] = "backup"; core.save_config(cfg)
h = c.get("/").get_data(as_text=True); assert "Getting started" not in h or '<li class="done"><b>Add your devices' in h
open(cfgfile, "w").write(saved)
# the "no devices yet" crash report goes once Oxidized answers with devices; other reports stay
crash = os.path.join(S, "ox", "crash")
open(crash, "w").write("source returns no usable nodes")
assert core.clear_waiting_crash() is True and not os.path.exists(crash)      # fake Oxidized lists devices
open(crash, "w").write("undefined method `each' for nil")
assert core.clear_waiting_crash() is False and os.path.exists(crash)
os.remove(crash)
# Oxidized not answering while it waits for devices: reload restarts it, pages say it's waiting
real_url = core.OX_URL
core.OX_URL = "http://127.0.0.1:9"                      # nothing listens there
open(S + "/restarted", "w").close()
assert core.reload_devices() == "restarted" and "restart" in open(S + "/restarted").read()
open(crash, "w").write("source returns no usable nodes [Oxidized::Core::NoNodesFound]")
assert core.oxidized_waiting()
h = c.get("/", follow_redirects=True).get_data(as_text=True)
assert "waiting for its first device" in h and "not answering" not in h, "friendly message, no raw error"
h = c.get("/service").get_data(as_text=True)
assert "waiting for its first device" in h and "Oxidized crash report" not in h
r = c.get("/nodes", environ_overrides={"SERVER_PORT": "8081"})       # Oxidized web through the panel
assert r.status_code == 503 and b"waiting for its first device" in r.data, (r.status_code, r.data[:150])
r = c.get("/nodes-status.json"); assert r.status_code == 502 and "waiting for its first device" in r.get_json()["error"]
h = c.get("/source").get_data(as_text=True)
import re as _re
tok = _re.search(r'name="csrf" value="([0-9a-f]+)"', h).group(1)
r = c.post("/source", data={"csrf": tok, "form": "rules", "group_rules": "", "tag_rules": "", "name_by": "hostname",
           "extra_devices": "core-1 routeros", "apply": "1"}, follow_redirects=True).get_data(as_text=True)
assert "was restarted with this device list" in r and "reload failed" not in r, r[r.find("flash"):][:300]
os.remove(crash)
_cfg = core.load_config()[0]; _cfg["rest"] = f"0.0.0.0:{core._api_port()}"; _cfg["output"] = json.loads(json.dumps(core.STARTER_DEFAULTS["output"])); core.save_config(_cfg)
assert core.setup_problems() == [], core.setup_problems()
h = c.get("/", follow_redirects=True).get_data(as_text=True)
assert "not answering" in h, "a real outage with a good setup still shows the error"
r = c.get("/nodes", environ_overrides={"SERVER_PORT": "8081"})
assert r.status_code == 503 and b"isn't answering" in r.data, (r.status_code, r.data[:150])
e = c.get("/nodes-status.json").get_json()["error"]          # the Devices page's Refresh: plain words, no raw error
assert "restarts after device changes" in e and "HTTPConnectionPool" not in e, e
core.OX_URL = real_url
print("fresh install ok")
print("ALL NO-LIBRENMS TESTS PASSED")
