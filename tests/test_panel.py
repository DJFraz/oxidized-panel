"""End-to-end tests for the Oxidized Panel with fake Oxidized, LibreNMS, Docker, SSH, SMTP and webhook servers.
Run through tests/run.py (S = an empty temporary folder, P = the project folder)."""
import json, os, re, shutil, socket, socketserver, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

S = os.environ["S"]; P = os.environ["P"]
for d in ("ox", "data", "work", "remote.git"):
    shutil.rmtree(os.path.join(S, d), ignore_errors=True)
os.makedirs(S + "/ox"); os.makedirs(S + "/data")

# ---------- git fixture: bare repo with default/10.20.0.1 (2 versions) and 10.255.0.2
W = S + "/work"
def sh(*a, cwd=W): subprocess.run(a, cwd=cwd, check=True, capture_output=True)
os.makedirs(W + "/default"); sh("git", "init", "-q", "-b", "master"); sh("git", "config", "user.email", "t@t"); sh("git", "config", "user.name", "t")
open(W + "/default/10.20.0.1", "w").write("/ip address\nadd address=10.20.0.1/24 interface=ether1\n")
open(W + "/10.255.0.2", "w").write("/system identity\nset name=aspen\n/ip address\nadd address=10.20.0.1/24 interface=ether1\n")
sh("git", "add", "-A"); sh("git", "commit", "-qm", "v1")
open(W + "/default/10.20.0.1", "a").write("add address=10.20.1.1/24 interface=ether2\n"); sh("git", "commit", "-qam", "v2")
sh("git", "clone", "-q", "--bare", W, S + "/ox/configs.git", cwd=S)

open(S + "/ox/config", "w").write("""---
username: 'oxidized'
password: 'secret1'
model: routeros
interval: 86400
threads: 10
timeout: 30
retries: 2
vars: {remove_secret: true}
input: {default: ssh, ssh: {secure: false}}
output: {default: git, git: {user: Oxidized, email: oxidized@localhost, repo: /home/oxidized/.config/oxidized/configs.git}}
source: {default: http, http: {url: 'https://librenms.example/api/v0/oxidized', map: {name: hostname, model: os, group: group}, headers: {X-Auth-Token: 'tok'}}}
groups: {switches: {username: 'swuser', password: 'swpass', vars: {ssh_port: 2222}}}
models: {routeros: {username: 'rosuser'}}
""")

# ---------- fake servers
NEXT = []; STATUS = {"10.20.0.1": "success", "10.255.0.2": "success"}; HOOKS = []; KUMA = []; MAILS = []; TG = []
TG_TOKEN = "123456789:AAH" + "x" * 32
class Ox(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/nodes.json":
            body = json.dumps([
                {"name": "10.20.0.1", "full_name": "default/10.20.0.1", "ip": "127.0.0.1", "group": "default", "model": "RouterOS",
                 "last": {"status": STATUS["10.20.0.1"], "end": "2026-12-23 10:00:00 UTC", "time": 2.3}},
                {"name": "10.255.0.2", "full_name": "10.255.0.2", "ip": "127.0.0.1", "group": None, "model": "RouterOS",
                 "last": {"status": STATUS["10.255.0.2"], "end": "2026-12-23 10:01:00 UTC", "time": 0.24}}])
        elif self.path.startswith("/node/next/") or self.path == "/reload":
            NEXT.append(self.path); body = '"ok"'
        elif self.path.startswith("/nodes?"):
            b = ("<html>nodes host=" + self.headers.get("Host", "") + " cookie=" + self.headers.get("Cookie", "") + "</html>").encode()
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Set-Cookie", "rack=1")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return
        elif self.path == "/go":
            self.send_response(302); self.send_header("Location", os.environ["OXIDIZED_URL"] + "/nodes?x=1"); self.send_header("Content-Length", "0"); self.end_headers(); return
        else:
            self.send_response(404); self.end_headers(); return
        self.send_response(200); self.end_headers(); self.wfile.write(body.encode())
class Lnms(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.headers.get("X-Auth-Token") != "lnmstok": self.send_response(401); self.end_headers(); return
        p = self.path
        if p == "/api/v0/oxidized": body = [{"hostname": "10.20.0.1", "os": "RouterOS", "ip": "10.20.0.1", "group": "default"}, {"hostname": "10.255.0.2", "os": "RouterOS", "ip": "10.255.0.2"}, {"hostname": "10.206.15.42", "os": "Airfiber", "ip": "10.206.15.42"}, {"hostname": "10.30.0.5", "os": "RouterOS", "ip": "10.30.0.5"}]
        elif p == "/api/v0/devices": body = {"devices": [
            {"device_id": 1, "hostname": "10.20.0.1", "sysName": "Aspen", "display": "Aspen Tower", "hardware": "RB5009", "os": "routeros", "version": "7.20", "serial": "HEX1", "uptime": 864000, "status": 1},
            {"device_id": 2, "hostname": "10.255.0.2", "sysName": "Midhill-core", "display": "{{ $sysName }}-rtr", "hardware": "CCR2116", "os": "routeros", "version": "7.19", "serial": "HEX2", "uptime": 86400, "status": 1},
            {"device_id": 3, "hostname": "10.206.15.42", "sysName": "af-1", "hardware": "AF5XHD", "os": "airos-af", "status": 0},
            {"device_id": 4, "hostname": "10.30.0.5", "sysName": "Midhill-sw", "hardware": "CRS317-1G-16S+", "os": "routeros", "status": 1}]}
        elif p == "/api/v0/devicegroups": body = {"groups": [{"name": "Network Devices"}, {"name": "Towers"}]}
        elif p.startswith("/api/v0/devicegroups/Network"): body = {"devices": [{"device_id": 1}, {"device_id": 2}, {"device_id": 4}]}
        else: self.send_response(404); self.end_headers(); return
        self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(body).encode())
class Hooks(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.startswith("/bot"):                      # fake Telegram Bot API
            token, method = self.path[4:].split("/", 1)
            if token != TG_TOKEN:
                out = {"ok": False, "error_code": 401, "description": f"Unauthorized for bot{token}"}
            elif method == "sendMessage":
                TG.append(body); out = {"ok": True, "result": {"message_id": len(TG)}}
            elif method == "getUpdates":
                out = {"ok": True, "result": [{"update_id": 1, "message": {"chat": {"id": -1001234567890, "title": "NOC", "type": "supergroup"}}},
                                              {"update_id": 2, "message": {"chat": {"id": 42, "first_name": "Pat", "type": "private"}}}]}
            b = json.dumps(out).encode()
            self.send_response(200 if out["ok"] else 401); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            return
        HOOKS.append(body); self.send_response(200); self.end_headers()
    def do_GET(self):
        KUMA.append(self.path); self.send_response(200); self.end_headers(); self.wfile.write(b'{"ok":true}')
class Dock(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def address_string(self): return "unix"
    def do_GET(self):
        if self.path.startswith("/containers/oxidized/json"):
            b = json.dumps({"State": {"Status": "running", "StartedAt": "2026-12-23T09:00:00.1Z"}, "Config": {"Image": "oxidized/oxidized:latest"}, "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}}}).encode()
        elif "/logs" in self.path:
            d = b"I, INFO -- : Configuration updated\n"; b = bytes([1, 0, 0, 0]) + len(d).to_bytes(4, "big") + d
        else: self.send_response(404); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        RESTARTS.append(self.path); self.send_response(204); self.end_headers()
RESTARTS = []
class SMTPH(socketserver.StreamRequestHandler):
    def handle(self):
        w = lambda s: self.wfile.write((s + "\r\n").encode())
        w("220 fake"); data = False; buf = []
        while True:
            line = self.rfile.readline().decode()
            if not line: break
            if data:
                if line.strip() == ".": data = False; MAILS.append("".join(buf)); buf = []; w("250 ok"); continue
                buf.append(line); continue
            cmd = line[:4].upper()
            if cmd in ("EHLO", "HELO"): w("250-fake"); w("250 AUTH PLAIN LOGIN")
            elif cmd == "AUTH": w("235 ok")
            elif cmd == "DATA": data = True; w("354 go")
            elif cmd == "QUIT": w("221 bye"); break
            else: w("250 ok")
class US(socketserver.ThreadingMixIn, socketserver.UnixStreamServer): pass
class TS(socketserver.ThreadingMixIn, socketserver.TCPServer): allow_reuse_address = True
sock = S + "/docker.sock"
if os.path.exists(sock): os.remove(sock)
servers = [HTTPServer(("127.0.0.1", 0), Ox), HTTPServer(("127.0.0.1", 0), Lnms), HTTPServer(("127.0.0.1", 0), Hooks), US(sock, Dock), TS(("127.0.0.1", 0), SMTPH)]
for s in servers: threading.Thread(target=s.serve_forever, daemon=True).start()
OXP, LNP, HKP, SMP = servers[0].server_address[1], servers[1].server_address[1], servers[2].server_address[1], servers[4].server_address[1]

# fake SSH server
import paramiko
HOSTKEY = paramiko.RSAKey.generate(2048)
SSH_LOG = []
class SrvIf(paramiko.ServerInterface):
    def check_auth_password(self, u, p):
        self.user = u
        return paramiko.AUTH_SUCCESSFUL if (u, p) in (("rosuser", "secret1"), ("pushuser", "pushpw"), ("devuser", "devpw")) else paramiko.AUTH_FAILED
    def get_allowed_auths(self, u): return "password"
    def check_channel_request(self, kind, cid): return paramiko.OPEN_SUCCEEDED
    def check_channel_exec_request(self, ch, command):
        c = command.decode(); SSH_LOG.append((self.user, c))
        def respond():
            time.sleep(0.05)   # reply after the exec request is acknowledged, as a real device does
            if "slow" in c: time.sleep(1.5)
            out = "bad command name bad (line 1 column 1)\n" if "bad" in c else f"ran[{self.user}]: {c}\n"
            ch.sendall(out.encode()); ch.send_exit_status(0); ch.close()
        threading.Thread(target=respond, daemon=True).start(); return True
ssock = socket.socket(); ssock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ssock.bind(("127.0.0.1", 0)); ssock.listen(20)
SSHP = ssock.getsockname()[1]
def ssh_serve():
    while True:
        conn, _ = ssock.accept()
        def handle(conn):
            t = paramiko.Transport(conn); t.add_server_key(HOSTKEY); t.start_server(server=SrvIf())
            while t.is_active(): time.sleep(0.05)
        threading.Thread(target=handle, args=(conn,), daemon=True).start()
threading.Thread(target=ssh_serve, daemon=True).start()

# ---------- the app
os.environ.update(OXIDIZED_URL=f"http://127.0.0.1:{OXP}", OXIDIZED_DIR=S + "/ox", PANEL_DATA=S + "/data", DOCKER_SOCK=sock,
                  PANEL_ADMIN_PASSWORD="admin-password-123", OXIDIZED_UID=str(os.getuid()), PANEL_MONITOR="0")
sys.path.insert(0, P)
import app as A, core, monitor, runner
c = A.app.test_client()
def csrf(h): return re.search(r'name="csrf" value="([0-9a-f]+)"', h).group(1)
def login(client, u, p):
    t = csrf(client.get("/login").get_data(as_text=True))
    r = client.post("/login", data={"csrf": t, "username": u, "password": p}); assert r.status_code == 302, (u, r.status_code)
    return csrf(client.get("/account").get_data(as_text=True))
def get(u, code=200, cl=None):
    r = (cl or c).get(u); assert r.status_code == code, (u, r.status_code, r.get_data(as_text=True)[:300]); return r.get_data(as_text=True)
def post(u, data, code=302, cl=None, tok=None):
    r = (cl or c).post(u, data={"csrf": tok or T, **data}); assert r.status_code == code, (u, r.status_code, re.findall(r'class="flash \w+">([^<]*)', r.get_data(as_text=True)) or r.get_data(as_text=True)[:500]); return r
def flashes(cl=None): return re.findall(r'class="flash (\w+)">([^<]*)', get("/account", cl=cl))
def wait_job(jid):
    for _ in range(100):
        j = runner.load_job(jid)
        if j["status"] != "running": return j
        time.sleep(0.1)
    raise AssertionError("job did not finish")

# login page: no username filled in; after a wrong password the typed name stays (escaped), the password doesn't
lc = A.app.test_client(); h = lc.get("/login").get_data(as_text=True)
assert 'name="username" value=""' in h and 'value="admin"' not in h and re.search(r'name="username"[^>]*autofocus', h), h
r = lc.post("/login", data={"csrf": csrf(h), "username": 'ops"<b>', "password": "wrong"}); h = r.get_data(as_text=True)
form = re.search(r"<form.*?</form>", h, re.S).group(0)
assert r.status_code == 200 and 'value="ops&#34;&lt;b&gt;"' in form and "<b>" not in form, form
assert re.search(r'name="password"[^>]*autofocus', h) and "Wrong username or password" in h
T = login(c, "admin", "admin-password-123")
h = get("/"); assert "10.255.0.2" in h and "Run command" in h and "Audit log" in h
print("1 login + dashboard ok")

# ---------- users & roles
post("/users", {"action": "save", "name": "op", "role": "operator", "password": "operator-pass-1"})
post("/users", {"action": "save", "name": "view", "role": "viewer", "password": "viewer-pass-12"})
post("/users", {"action": "save", "name": "weak", "role": "viewer", "password": "short"}); assert any("12 characters" in m for _, m in flashes())
# messages pop up bottom right, after the page body; errors don't close by themselves, others do
post("/users", {"action": "save", "name": "weak", "role": "viewer", "password": "short"})
h = get("/account")
assert h.find('<div id="toasts"') > h.find("</main>") > 0 and 'role="alert" class="flash error"' in h, h[h.find("</main>"):][:400]
assert 'aria-label="Close"' in h and "classList.contains('error')) continue" in h
assert '<div id="toasts"' not in get("/account"), "shown once"
post("/users", {"action": "delete", "name": "admin", "role": "admin"}); assert any("delete yourself" in m for _, m in flashes())
post("/users", {"action": "save", "name": "admin", "role": "viewer"}); assert any("admin role away" in m for _, m in flashes())
op = A.app.test_client(); OT = login(op, "op", "operator-pass-1")
vw = A.app.test_client(); VT = login(vw, "view", "viewer-pass-12")
h = get("/", cl=vw); assert "Back up all" not in h and "Run commands" not in h and "Source &amp; filters" not in h
for u in ("/commands", "/source", "/credentials", "/users", "/audit", "/raw", "/service", "/notifications", "/github"):
    get(u, 403, cl=vw)
for u in ("/source", "/credentials", "/users", "/raw", "/service", "/notifications", "/github"):
    get(u, 403, cl=op)
for u in ("/", "/changes", "/search?q=aspen", "/compare", "/inventory", "/jobs", "/node/10.255.0.2"):
    get(u, cl=vw)
post("/action/next", {"which": "10.20.0.1"}, 403, cl=vw, tok=VT)
post("/action/next", {"which": "selected", "names": ["10.20.0.1", "10.255.0.2"]}, cl=op, tok=OT)
assert NEXT[-2:] == ["/node/next/10.20.0.1", "/node/next/10.255.0.2"], NEXT
print("2 users + roles ok")

# ---------- source with extra devices and per-device settings
post("/source", {"form": "librenms", "librenms_url": f"http://127.0.0.1:{LNP}", "librenms_token": "lnmstok", "verify_tls": "1"})
post("/source", {"form": "rules", "include_groups": ["Network Devices"], "exclude_os": ["Airfiber"], "exclude_hosts": "",
                 "group_rules": "hardware CRS\\d switches", "extra_devices": "shop-sw routeros switches 10.9.9.9\nbad line with too many parts here\nlab1 edgeos", "name_by": "hostname"})
assert any("wrong format" in m for _, m in flashes())
h = get("/source"); assert "5 backed up, 1 skipped" in h and ">extra</span>" in h, re.findall(r"\d+ backed up[^<]*", h)
post("/node-settings/10.255.0.2", {"username": "devuser", "password": "devpw", "enable": "en-secret", "ssh_port": str(SSHP), "group": ""})
# a link with only the name (Extra devices) goes to the device's group/name page, not "Oxidized doesn't list"
r = c.get("/node/10.20.0.1"); assert r.status_code == 302 and r.headers["Location"].endswith("/node/default/10.20.0.1"), r.headers.get("Location")
assert "doesn't list this device" not in get("/node/default/10.20.0.1")
h = get("/node/10.255.0.2"); assert "devpw" not in h and "en-secret" not in h and "(set; blank keeps it)" in h and str(SSHP) in h
post("/node-settings/10.255.0.2", {"username": "devuser", "ssh_port": "99999"}); assert any("between" in m for _, m in flashes())
post("/source/point", {"target": "panel"})
cfg = core.load_config()[0]
assert cfg["source"]["http"]["vars_map"] == {k: k for k in core.SOURCE_VARS} and cfg["source"]["http"]["map"]["password"] == "password"
st = core.load_state()
nodes = {n["hostname"]: n for n in c.get("/source/nodes.json", headers={"X-Auth-Token": st["source_token"]}).get_json()}
assert set(nodes) == {"10.20.0.1", "10.255.0.2", "10.30.0.5", "shop-sw", "lab1"}, set(nodes)
assert nodes["10.255.0.2"]["username"] == "devuser" and nodes["10.255.0.2"]["password"] == "devpw" and nodes["10.255.0.2"]["enable"] == "en-secret" and nodes["10.255.0.2"]["ssh_port"] == SSHP
assert nodes["10.20.0.1"]["username"] == "rosuser" and nodes["10.20.0.1"]["password"] == "secret1" and "ssh_port" not in nodes["10.20.0.1"]
assert nodes["10.30.0.5"]["group"] == "switches" and nodes["10.30.0.5"]["username"] == "swuser" and nodes["10.30.0.5"]["ssh_port"] == 2222
assert nodes["shop-sw"]["ip"] == "10.9.9.9" and nodes["shop-sw"]["username"] == "swuser" and nodes["lab1"]["os"] == "edgeos" and nodes["lab1"]["username"] == "oxidized"
assert c.get("/source/nodes.json").status_code == 401
# name by sysName: override saved under the IP still applies; extra devices keep their name
base = {"form": "rules", "include_groups": ["Network Devices"], "exclude_os": ["Airfiber"], "exclude_hosts": "Midhill-sw",
        "group_rules": "hardware CRS\\d switches", "extra_devices": "shop-sw routeros switches 10.9.9.9"}
post("/source", {**base, "name_by": "sysname"})
nodes = {n["hostname"]: n for n in c.get("/source/nodes.json", headers={"X-Auth-Token": st["source_token"]}).get_json()}
assert set(nodes) == {"Aspen", "Midhill-core", "shop-sw"}, set(nodes)          # Midhill-sw excluded by sysName
assert nodes["Aspen"]["ip"] == "10.20.0.1" and nodes["Midhill-core"]["username"] == "devuser" and nodes["Midhill-core"]["ssh_port"] == SSHP
h = get("/source"); assert "<b>Aspen</b>" in h and 'value="sysname" checked' in h
assert core.safe_name("Tower 3 / AP#2") == "Tower 3 - AP#2" and core.safe_name(" a\tb. ") == "a b" and core.safe_name('x:y*"z') == "x-y-z"
# LibreNMS display name (default): text, template, and fallback to sysName / hostname
post("/source", {**base, "name_by": "display", "exclude_hosts": ""})
nodes = {n["hostname"]: n for n in c.get("/source/nodes.json", headers={"X-Auth-Token": st["source_token"]}).get_json()}
assert set(nodes) == {"Aspen Tower", "Midhill-core-rtr", "Midhill-sw", "shop-sw"}, set(nodes)
assert nodes["Aspen Tower"]["ip"] == "10.20.0.1" and nodes["Midhill-core-rtr"]["username"] == "devuser"
assert core.display_name({"hostname": "10.1.1.1"}) == "10.1.1.1" and core.display_name({"hostname": "h", "sysName": "s", "display": " "}) == "s"
assert core.display_name({"hostname": "h", "sysName": "", "display": "{{ $sysName_fallback }}"}) == "h"
h = get("/inventory"); assert "Aspen Tower" in h and "Midhill-core-rtr" in h
post("/source", {**base, "name_by": "sysname", "exclude_hosts": ""}); c.get("/source/nodes.json", headers={"X-Auth-Token": st["source_token"]})
# custom name: stored under the LibreNMS hostname, keeps the other settings, clashes rejected or resolved
post("/node-settings/Midhill-core", {"name": "Maple-Core", "username": "devuser", "ssh_port": str(SSHP)})
st = core.load_state(); assert st["overrides"]["10.255.0.2"]["name"] == "Maple-Core" and "Midhill-core" not in st["overrides"]
nodes = {n["hostname"]: n for n in c.get("/source/nodes.json", headers={"X-Auth-Token": st["source_token"]}).get_json()}
assert "Maple-Core" in nodes and nodes["Maple-Core"]["password"] == "devpw" and nodes["Maple-Core"]["_key"] == "10.255.0.2", nodes
assert core.override_key(st, "Maple-Core") == "10.255.0.2"
assert "Maple-Core" in get("/node/Maple-Core") and 'value="Maple-Core"' in get("/node/Maple-Core")
post("/node-settings/Maple-Core", {"name": "aspen", "username": "devuser", "ssh_port": str(SSHP)}); assert any("already called" in m for _, m in flashes())
post("/node-settings/Maple-Core", {"name": "bad/name", "username": "devuser"}); assert any("contain /" in m for _, m in flashes())
post("/node-settings/Maple-Core", {"name": "Maple Core", "username": "devuser", "ssh_port": str(SSHP)})
assert "Maple Core" in {n["hostname"] for n in c.get("/source/nodes.json", headers={"X-Auth-Token": st["source_token"]}).get_json()}
h = get("/node/Maple%20Core"); assert 'value="Maple Core"' in h
r = post("/action/next", {"which": "Maple Core", "back": "/node/Maple Core"}); assert r.headers["Location"].endswith("/node/Maple%20Core"), r.headers["Location"]
assert NEXT[-1] == "/node/next/Maple%20Core", NEXT[-1]
post("/node-settings/Maple Core", {"name": "Maple-Core", "username": "devuser", "ssh_port": str(SSHP)})
core.update_state(lambda s: s["overrides"]["10.255.0.2"].__setitem__("name", "Aspen"))   # clash slipped past: custom gives way
res = {r["facts"]["hostname"]: r for r in core.compute_nodes(core.load_state())}
assert res["10.255.0.2"]["node"]["hostname"] == "Midhill-core" and res["10.255.0.2"].get("name_clash") and res["10.20.0.1"]["node"]["hostname"] == "Aspen"
assert "name clash" in get("/source")
core.update_state(lambda s: s["overrides"]["10.255.0.2"].pop("name"))
post("/source", {**base, "name_by": "hostname", "exclude_hosts": "", "extra_devices": "shop-sw routeros switches 10.9.9.9\nlab1 edgeos"})
# OS -> model map: applies to LibreNMS and extra devices; the preview shows where a model came from and warns
post("/source", {**base, "name_by": "hostname", "exclude_hosts": "", "exclude_os": [],
                 "extra_devices": "shop-sw routeros switches 10.9.9.9\nlab1 edgeos\nolt-9 EdgeOSOLT\nodd-1 nosuchmodel",
                 "map_from": ["Airfiber", "edgeosolt", "x"], "map_to": ["airos", "edgeos", ""]})
st = core.load_state(); assert st["rules"]["os_map"] == {"airfiber": "airos", "edgeosolt": "edgeos"}, st["rules"]["os_map"]
assert any("Ignored line" in m and "x" in m for _, m in flashes()), "half-filled map row reported"
facts = {r["facts"]["name"]: r["facts"] for r in core.compute_nodes(st)}
assert facts["olt-9"]["os"] == "edgeos" and facts["olt-9"]["os_by"] == "map" and facts["olt-9"]["src_os"] == "EdgeOSOLT"
assert facts["10.206.15.42"]["os"] == "airos" and facts["shop-sw"]["os"] == "routeros" and facts["shop-sw"]["os_by"] == "source"
h = get("/source")
assert "from EdgeOSOLT" in h and 'value="edgeosolt"' in h and 'list="ox-models"' in h and '<option value="routeros">' in h
row = h[h.find("<b>odd-1</b>"):]; row = row[:row.find("</tr>")]
assert "Oxidized has no such model" in row and "Oxidized has no such model" not in h[h.find("<b>shop-sw</b>"):][:600].split("</tr>")[0]
post("/source", {**base, "name_by": "hostname", "exclude_hosts": "", "extra_devices": "a-1 routeros", "map_from": ["foo"], "map_to": ["notamodel"]})
assert any("no model called" in m and "notamodel" in m for _, m in flashes())
post("/source", {**base, "name_by": "hostname", "exclude_hosts": "", "extra_devices": "shop-sw routeros switches 10.9.9.9\nlab1 edgeos"})
assert core.load_state()["rules"]["os_map"] == {}
print("3 source + extra devices + device settings ok")

# ---------- credential precedence (backup and push)
post("/credentials", {"action": "global", "username": "oxidized", "ssh_port": str(SSHP), "restart": "1"})
post("/credentials", {"action": "push_default", "username": "pushuser", "password": "pushpw"})
post("/credentials", {"action": "push_save", "kind": "groups", "name": "switches", "username": "swpush", "password": "x"})
st = core.load_state(); cfg = core.load_config()[0]
assert core.resolve_access(cfg, st, "10.20.0.1", "RouterOS", "default", "push") == {"username": "pushuser", "password": "pushpw", "vars": {"remove_secret": True, "ssh_port": SSHP}}
assert core.resolve_access(cfg, st, "x", "routeros", "switches", "push")["username"] == "swpush"
assert core.resolve_access(cfg, st, "x", "routeros", "switches")["vars"]["ssh_port"] == 2222
h = get("/credentials"); assert "pushpw" not in h and "swpass" not in h and "secret1" not in h and "pushuser" in h
# enable per model / per group (backup account): password, "no password" (true), keep, remove
post("/credentials", {"action": "save", "kind": "models", "name": "EdgeSwitch", "username": "sw", "password": "swpw", "enable": "en-secret"})
assert core.load_config()[0]["models"]["edgeswitch"]["vars"]["enable"] == "en-secret"
post("/credentials", {"action": "save", "kind": "models", "name": "edgeswitch", "username": "sw"})       # blank keeps it
e = core.load_config()[0]["models"]["edgeswitch"]; assert e["vars"]["enable"] == "en-secret" and e["password"] == "swpw"
assert core.resolve_access(core.load_config()[0], core.load_state(), "x", "edgeswitch", "default")["vars"]["enable"] == "en-secret"
post("/credentials", {"action": "save", "kind": "groups", "name": "switches", "username": "sw2", "enable_nopass": "1"})
assert core.load_config()[0]["groups"]["switches"]["vars"]["enable"] is True
h = get("/credentials"); assert "en-secret" not in h and "password set" in h and "no password" in h and '<option value="routeros">' in h
post("/credentials", {"action": "save", "kind": "models", "name": "edgeswitch", "username": "sw", "clear_enable": "1"})
assert "vars" not in core.load_config()[0]["models"]["edgeswitch"], "empty vars removed"
post("/credentials", {"action": "delete", "kind": "models", "name": "edgeswitch"}); post("/credentials", {"action": "delete", "kind": "groups", "name": "switches"})
# older SSH algorithms: per model (blank keeps, preset, clear, validation) and per device (served to Oxidized)
post("/credentials", {"action": "save", "kind": "models", "name": "edgeswitch", "username": "sw", "ssh_host_key": "ssh-rsa"})
assert core.load_config()[0]["models"]["edgeswitch"]["vars"] == {"ssh_host_key": "ssh-rsa"}
post("/credentials", {"action": "save", "kind": "models", "name": "edgeswitch", "username": "sw2"})
assert core.load_config()[0]["models"]["edgeswitch"]["vars"]["ssh_host_key"] == "ssh-rsa", "blank keeps"
post("/credentials", {"action": "save", "kind": "models", "name": "edgeswitch", "username": "sw2", "legacy_ssh": "1"})
v = core.load_config()[0]["models"]["edgeswitch"]["vars"]; assert v == core.LEGACY_SSH_PRESET and "ssh-rsa" in v["ssh_host_key"], v
assert "older SSH algorithms" in get("/credentials")
post("/credentials", {"action": "save", "kind": "models", "name": "edgeswitch", "username": "sw2", "ssh_kex": "bad;rm -rf"})
assert any("ssh_kex" in m for k, m in flashes() if k == "error")
post("/credentials", {"action": "save", "kind": "models", "name": "edgeswitch", "username": "sw2", "legacy_ssh_clear": "1"})
assert "vars" not in core.load_config()[0]["models"]["edgeswitch"]
post("/credentials", {"action": "delete", "kind": "models", "name": "edgeswitch"})
# edit existing per-model / per-group entries: the row carries its values; renaming moves the entry
post("/credentials", {"action": "save", "kind": "models", "name": "edgeos", "username": "eo", "password": "eopw", "ssh_port": "2201", "ssh_kex": "diffie-hellman-group14-sha1"})
h = get("/credentials")
assert "editEntry(this, &#39;models&#39;)" in h or "editEntry(this, 'models')" in h, "Edit button"
row = next(x for x in re.findall(r'data-entry="([^"]*)"', h) if "&#34;name&#34;: &#34;edgeos&#34;" in x)
assert "&#34;ssh_port&#34;: 2201" in row and "diffie-hellman-group14-sha1" in row and "eopw" not in h, row
post("/credentials", {"action": "save", "kind": "models", "orig": "edgeos", "name": "vyos", "username": "eo", "ssh_port": "2201"})
m = core.load_config()[0]["models"]
assert "edgeos" not in m and m["vyos"]["password"] == "eopw" and m["vyos"]["vars"] == {"ssh_port": 2201}, m.get("vyos")
post("/credentials", {"action": "save", "kind": "models", "name": "routeros2", "username": "x"})
post("/credentials", {"action": "save", "kind": "models", "orig": "vyos", "name": "routeros2", "username": "eo"})
assert any("already an entry called routeros2" in m for k, m in flashes() if k == "error") and "vyos" in core.load_config()[0]["models"]
post("/credentials", {"action": "delete", "kind": "models", "name": "vyos"}); post("/credentials", {"action": "delete", "kind": "models", "name": "routeros2"})
post("/credentials", {"action": "push_save", "kind": "groups", "name": "core", "username": "pc", "password": "pcpw"})
post("/credentials", {"action": "push_save", "kind": "groups", "orig": "core", "name": "core-routers", "username": "pc"})
pg = core.load_state()["push_creds"]["groups"]; assert "core" not in pg and pg["core-routers"] == {"username": "pc", "password": "pcpw"}, pg
post("/credentials", {"action": "push_delete", "kind": "groups", "name": "core-routers"})
post("/node-settings/lab1", {"ssh_host_key": "ssh-rsa, ssh-dss", "enable_nopass": "1"})
n = {r["node"]["hostname"]: r["node"] for r in core.compute_nodes(core.load_state(), core.load_config()[0])}["lab1"]
assert n["ssh_host_key"] == "ssh-rsa, ssh-dss" and n["enable"] is True and "ssh_kex" not in n, n
h = get("/node/lab1"); assert 'value="ssh-rsa, ssh-dss"' in h and "<details class=\"legacy-ssh\" open" in h
post("/node-settings/lab1", {})
assert core.load_state()["overrides"]["lab1"] == {"enable": True}, "blank removes the algorithms; enable, a secret, stays"
post("/node-settings/lab1", {"clear_enable": "1", "enable_nopass": "1"})
assert "lab1" not in core.load_state()["overrides"], "remove wins over no-password"
assert set(core.SOURCE_VARS) <= set(core.panel_source_config("t")["http"]["vars_map"])
post("/credentials", {"action": "push_delete", "kind": "groups", "name": "switches"}); assert "switches" not in core.load_state()["push_creds"]["groups"]
print("4 credentials ok")

# ---------- run commands
h = get("/commands?names=10.20.0.1", cl=op); assert 'value="10.20.0.1" checked' in h and 'value="push"' not in h
post("/commands", {"action": "run", "names": ["10.20.0.1"], "command": "/system x", "cred": "push", "mode": "script", "confirm": "1"}, 403, cl=op, tok=OT)
r = post("/commands", {"action": "run", "names": ["10.20.0.1", "10.255.0.2"], "command": "/system resource print\n/ip address print",
                      "cred": "backup", "mode": "lines", "threads": "2", "stop_on_error": "1"}, cl=op, tok=OT)
jid = r.headers["Location"].rsplit("/", 1)[1]; j = wait_job(jid)
assert j["status"] == "done" and j["results"]["10.20.0.1"]["status"] == "ok", j["results"]
assert "ran[rosuser]: /ip address print" in j["results"]["10.20.0.1"]["output"] and ">>> /system resource print" in j["results"]["10.20.0.1"]["output"]
assert "ran[devuser]" in j["results"]["10.255.0.2"]["output"]          # per-device override login used
h = get(f"/jobs/{jid}", cl=vw); assert "ran[rosuser]" in h
assert get(f"/jobs/{jid}?format=json", cl=vw).count('"ok"') >= 2
assert "ran[devuser]" in get(f"/jobs/{jid}?download=1", cl=vw)
# error output -> warning, stop on error with one thread skips the rest
r = post("/commands", {"action": "run", "names": ["10.20.0.1", "10.255.0.2"], "command": "bad thing", "cred": "backup", "mode": "script", "threads": "1", "stop_on_error": "1"})
j = wait_job(r.headers["Location"].rsplit("/", 1)[1])
assert sorted(x["status"] for x in j["results"].values()) == ["skipped", "warning"], j["results"] ; assert j["status"] == "stopped"
# push account: needs typed confirmation, uses pushuser, backs up afterwards
post("/commands", {"action": "run", "names": ["10.20.0.1", "10.255.0.2"], "command": "/ip dns set servers=1.1.1.1", "cred": "push", "mode": "script", "confirm": "1"})
assert any("type the number" in m for _, m in flashes())
n0 = len(NEXT)
r = post("/commands", {"action": "run", "names": ["10.20.0.1", "10.255.0.2"], "command": "/ip dns set servers=1.1.1.1", "cred": "push", "mode": "script", "confirm": "2", "backup_after": "1"})
j = wait_job(r.headers["Location"].rsplit("/", 1)[1])
assert all("ran[pushuser]" in x["output"] for x in j["results"].values()) and sorted(j["backups"]) == ["10.20.0.1", "10.255.0.2"] and len(NEXT) == n0 + 2
# bad login -> error, not crash
core.update_state(lambda s: s["overrides"]["10.255.0.2"].__setitem__("password", "wrong"))
r = post("/commands", {"action": "run", "names": ["10.255.0.2"], "command": "x", "cred": "backup", "mode": "script"})
j = wait_job(r.headers["Location"].rsplit("/", 1)[1]); assert j["results"]["10.255.0.2"]["status"] == "error" and "Authentication" in j["results"]["10.255.0.2"]["output"]
# stop a running job
r = post("/commands", {"action": "run", "names": ["10.20.0.1", "10.255.0.2"], "command": "slow", "cred": "backup", "mode": "script", "threads": "1"})
jid = r.headers["Location"].rsplit("/", 1)[1]; time.sleep(0.3); post(f"/jobs/{jid}/stop", {}, cl=op, tok=OT)
j = wait_job(jid); assert j["status"] == "stopped" and "skipped" in [x["status"] for x in j["results"].values()]
# presets: admin only
post("/commands", {"action": "save_preset", "preset_name": "resources", "command": "/system resource print", "mode": "script", "description": "CPU/RAM"})
assert "resources" in core.load_state()["presets"]
assert "/system resource print" in get("/commands?preset=resources", cl=op)
post("/commands", {"action": "save_preset", "preset_name": "evil", "command": "x"}, 403, cl=op, tok=OT)
post("/commands", {"action": "delete_preset", "preset_name": "resources"}); assert "resources" not in core.load_state()["presets"]
# presets keep the account; the page says which user each account logs in as on each device
post("/commands", {"action": "save_preset", "preset_name": "dns", "command": "/ip dns set servers=1.1.1.1", "mode": "script", "cred": "push"})
assert core.load_state()["presets"]["dns"]["cred"] == "push"
h = get("/commands?preset=dns")
assert re.search(r'name="cred" value="push"[^>]*checked', h) and not re.search(r'name="cred" value="backup"[^>]*checked', h), "preset restores the command account"
assert 'data-bu="rosuser"' in h and 'data-pu="pushuser"' in h, "per-device users for the summary"
assert 'id="changewarn"' in h and "acctSummary" in h
h = get("/commands?preset=dns", cl=op)                         # operators can't use the command account
assert 'value="push"' not in h and 'data-pu=""' in h and "pushuser" not in h and re.search(r'name="cred" value="backup"[^>]*checked', h)
assert "only admins can use" in h
post("/commands", {"action": "delete_preset", "preset_name": "dns"})
h = get("/jobs", cl=vw); assert h.count("/jobs/2") >= 4 and "write" in h
# grouped results: identical outputs together, problems first, "ignore numbers" merges counters/uptime
base_job = runner.load_job(runner.list_jobs()[0]["id"])
fake = dict(base_job, id="20261223-120000-abcdef", name="grouping")
def res(st, out): return {"ip": "10.0.0.1", "model": "routeros", "group": None, "status": st, "output": out, "started": "", "ended": "x"}
fake["results"] = {f"r{i}": res("ok", "uptime: 3d\nversion: 7.20\n") for i in range(4)}
fake["results"]["r4"] = res("ok", "uptime: 9d\nversion: 7.20\n")
fake["results"]["bad1"] = res("warning", "bad command name foo (line 1 column 1)\n")
runner.save_job(fake)
g = runner.group_results(fake)
assert [x["status"] for x in g] == ["warning", "ok", "ok"] and [len(x["devices"]) for x in g] == [1, 4, 1], g
gl = runner.group_results(fake, loose=True); assert [len(x["devices"]) for x in gl] == [1, 5] and gl[1]["varies"], gl
h = get("/jobs/" + fake["id"], cl=vw); assert "3 different results from 6 devices" in h and "problem" in h and "4 devices" in h
assert h.index("bad command name") < h.index("uptime: 3d")                              # problems first
h = get("/jobs/" + fake["id"] + "?view=loose", cl=vw); assert "2 different results" in h and "numbers vary" in h
h = get("/jobs/" + fake["id"] + "?view=devices", cl=vw); assert h.count("uptime:") == 5 and "different result" not in h
txt = get("/jobs/" + fake["id"] + "?download=grouped", cl=vw); assert "===== 4 device(s) [ok]: r0, r1, r2, r3 =====" in txt
assert get("/jobs/" + fake["id"] + "?view=bogus", cl=vw).count('class="on"') >= 1
print("5b grouped results ok")
print("5 command runner ok")

# ---------- notifications
post("/notifications", {"action": "save", "ev_fail": "1", "ev_recover": "1", "ev_change": "1", "include_diff": "1",
                        "email_enabled": "1", "email_host": "127.0.0.1", "email_port": str(SMP), "email_security": "none",
                        "email_username": "u", "email_password": "p", "email_sender": "ox@example.com", "email_to": "a@example.com, b@example.com",
                        "webhook_enabled": "1", "webhook_url": f"http://127.0.0.1:{HKP}/hook",
                        "kuma_enabled": "1", "kuma_url": f"http://127.0.0.1:{HKP}/api/push/abc?status=up&msg=OK",
                        "telegram_enabled": "1", "telegram_token": TG_TOKEN, "telegram_chat_id": ""})
monitor.TELEGRAM_API = f"http://127.0.0.1:{HKP}"
h = get("/notifications"); assert TG_TOKEN not in h and "(set; blank keeps it)" in h, "token never shown"
post("/notifications", {"action": "tg_chats"}); f = [m for _, m in flashes()]
assert "Telegram chat -1001234567890: NOC (supergroup)" in f and "Telegram chat 42: Pat (private)" in f, f
NOTE = {"action": "save", "ev_fail": "1", "ev_recover": "1", "ev_change": "1", "include_diff": "1", "email_enabled": "1",
        "email_host": "127.0.0.1", "email_port": str(SMP), "email_security": "none", "email_username": "u", "email_sender": "ox@example.com",
        "email_to": "a@example.com, b@example.com", "webhook_enabled": "1", "webhook_url": f"http://127.0.0.1:{HKP}/hook",
        "kuma_enabled": "1", "kuma_url": f"http://127.0.0.1:{HKP}/api/push/abc?status=up&msg=OK", "telegram_enabled": "1"}
post("/notifications", dict(NOTE, telegram_chat_id="1; rm -rf")); assert any("chat ID is a number" in m for _, m in flashes())
post("/notifications", dict(NOTE, telegram_token="abc/../../x")); assert any("look right" in m for _, m in flashes()), flashes()
post("/notifications", dict(NOTE, telegram_chat_id="-1001234567890"))     # blank token keeps the saved one
assert A.core.load_state()["notify"]["telegram"] == {"enabled": True, "token": TG_TOKEN, "chat_id": "-1001234567890"}
post("/notifications", {"action": "test"}); assert any("Test sent by email, webhook, Telegram" in m for _, m in flashes()), flashes()
assert TG[-1]["chat_id"] == "-1001234567890" and TG[-1]["text"].startswith("Oxidized Panel: test notification")
bad = "987654321:BBH" + "y" * 32                                     # Telegram refuses it: the error must not show it
try: monitor.telegram_call(bad, "getMe"); raise AssertionError("should fail")
except RuntimeError as e: assert bad not in str(e) and "Unauthorized" in str(e), e
real = monitor.TELEGRAM_API; monitor.TELEGRAM_API = "http://127.0.0.1:9"
try: monitor.telegram_call(TG_TOKEN, "getMe"); raise AssertionError("should fail")
except RuntimeError as e: assert TG_TOKEN not in str(e) and "can't reach Telegram" in str(e), e
monitor.TELEGRAM_API = real
n = A.core.load_state()["notify"]; n2 = json.loads(json.dumps(n)); n2["email"]["enabled"] = n2["webhook"]["enabled"] = False
monitor.send(n2, "S", "short", "x" * 9000); assert len(TG[-1]["text"]) == 4096 and TG[-1]["text"].endswith("open the panel for the rest)")
assert "test from the Oxidized Panel" in MAILS[-1] and "a@example.com, b@example.com" in MAILS[-1] and HOOKS[-1]["text"].startswith("*Oxidized Panel: test")
assert monitor.cycle() == []                                  # baseline
assert KUMA[-1].startswith("/api/push/abc?status=up")
STATUS["10.255.0.2"] = "no_connection"
open(W + "/10.255.0.2", "a").write("/ip dns\nset servers=1.1.1.1\n"); sh("git", "commit", "-qam", "dns"); sh("git", "push", "-q", S + "/ox/configs.git", "HEAD:master")
nm = len(MAILS); ev = monitor.cycle()
kinds = sorted(e["kind"] for e in ev); assert kinds == ["change", "fail"], ev
assert len(MAILS) == nm + 1 and "Oxidized: 1 failed, 1 changed" in MAILS[-1] and "set servers=1.1.1.1" in MAILS[-1]
assert "10.255.0.2: backup failed (no_connection)" in HOOKS[-1]["text"] and "diff" not in HOOKS[-1]
assert "Oxidized: 1 failed, 1 changed" in TG[-1]["text"] and "set servers=1.1.1.1" in TG[-1]["text"], "Telegram gets the diff"
assert "status=down" in KUMA[-1] and "10.255.0.2" in KUMA[-1]
STATUS["10.255.0.2"] = "success"; ev = monitor.cycle(); assert [e["kind"] for e in ev] == ["recover"]
assert monitor.cycle() == []                                  # nothing new
h = get("/notifications"); assert "Recently sent" in h and "backup works again" in h and 'value="p"' not in h
print("6 notifications ok")

# ---------- diff page: the previous version of this device's file, labelled correctly
def oids(path): return subprocess.run(["git", "--git-dir", S + "/ox/configs.git", "log", "--format=%H", "--", path],
                                      capture_output=True, text=True, check=True).stdout.split()
d1, d2 = oids("default/10.20.0.1")[:2], oids("10.255.0.2")
h = get(f"/node-diff/default/10.20.0.1?new={d1[0]}")
assert f"{d1[1][:8]} → {d1[0][:8]}" in h and "add address=10.20.1.1/24" in h, h[h.find("<h1"):][:200]
h = get(f"/node-diff/10.255.0.2?new={d2[0]}")    # another device's commit lies in between: skipped
assert f"{d2[1][:8]} → {d2[0][:8]}" in h and "set servers=1.1.1.1" in h and d1[0][:8] not in h.split("<h1", 1)[1][:200]
h = get(f"/node-diff/10.255.0.2?new={d2[-1]}")
assert f"first version {d2[-1][:8]}" in h and "set name=aspen" in h
h = get(f"/node-diff/10.255.0.2?new={d2[0]}&old={d2[-1]}"); assert f"{d2[-1][:8]} → {d2[0][:8]}" in h
print("6b diff page ok")

# ---------- changes, compare, inventory, search, audit, service
h = get("/changes", cl=vw); assert h.count("what changed") == 4, h.count("what changed")
h = get("/compare?a=default/10.20.0.1&b=10.255.0.2", cl=vw); assert 'class="add">+set name=aspen' in h and 'class="del">-add address=10.20.1.1' in h
h = get("/inventory", cl=vw); assert "HEX1" in h and "7.20" in h and "10.0" in h
r = vw.get("/inventory?csv=1"); assert r.headers["Content-Type"].startswith("text/csv") and "HEX2" in r.get_data(as_text=True)
assert "1 match" in get("/search?q=1.1.1.1", cl=vw)
h = get("/audit"); assert "command run" in h and h.count("login failed") == 1 and "user save" in h and "backup now" in h  # 1 = the login-page test
open(S + "/ox/crash", "w").write("undefined method `default' for nil")
h = get("/service"); assert "crash report" in h and "undefined method" in h
post("/service/clear-crash", {}); assert not os.path.exists(S + "/ox/crash")
print("7 changes/compare/inventory/search/audit/service ok")
# restore help: page (both tabs), device window filled in for that device, downloads named like on GitHub
from html.parser import HTMLParser
class Bal(HTMLParser):
    VOID = {"input", "br", "hr", "meta", "link", "img"}
    def __init__(s): super().__init__(); s.stack = []; s.err = []
    def handle_starttag(s, tag, a):
        if tag not in s.VOID: s.stack.append(tag)
    def handle_endtag(s, tag):
        if tag in s.VOID: return
        if not s.stack or s.stack[-1] != tag: s.err.append((tag, list(s.stack[-3:])))
        if tag in s.stack:
            while s.stack and s.stack.pop() != tag: pass
h = get("/help/restore", cl=vw); assert "MikroTik RouterOS (.rsc)" in h and "EdgeOS / UFiber OLT" in h and "commit-confirm 10" in h
assert "keep-users=yes run-after-reset=restore.rsc" in h and "verbose=yes dry-run" in h and "verbose=yes from-line=120" in h
assert "querySelectorAll('pre.cmd')" in h and "copy-cmd" in h, "command boxes get a Copy button"
assert "run-after-reset=restore.rsc" in h and "&lt;router-ip&gt;" in h and "Restoring configs" in h
b = Bal(); b.feed(h); assert not b.err and not b.stack, (b.err[:3], b.stack)
h = get("/node/default/10.20.0.1", cl=vw)
assert 'id="restoredlg"' in h and "Restore 10.20.0.1" in h and "MikroTik RouterOS" in h and "admin@127.0.0.1" in h
assert "commit-confirm" not in h and h.count("<title>") == 1 and "<dialog" not in h.split("</title>")[0]
b = Bal(); b.feed(h); assert not b.err and not b.stack, (b.err[:3], b.stack)
r = vw.get("/node-version/default/10.20.0.1?oid=" + re.search(r"oid=([0-9a-f]{40})", h).group(1) + "&download=1")
cd = r.headers["Content-Disposition"]; assert '.rsc"' in cd and "filename*=UTF-8''10.20.0.1-" in cd, cd
assert A.download_header("Café Tower-1a2b.rsc") == 'attachment; filename="Caf_ Tower-1a2b.rsc"; filename*=UTF-8\'\'Caf%C3%A9%20Tower-1a2b.rsc'
print("7b restore help ok")
# Oxidized web through the panel: port 8081 only, login and operator role, not from other sites
PX = {"SERVER_PORT": "8081"}
anon = A.app.test_client()
r = anon.get("/nodes?a=1", environ_overrides=PX, headers={"Host": "ox.lan:8081"})
assert r.status_code == 302 and r.headers["Location"].startswith("http://ox.lan:8640/login?next=%2Foxidized-web%3Fpath%3D%252Fnodes%253Fa%253D1"), r.headers
r = vw.get("/nodes?a=1", environ_overrides=PX); assert r.status_code == 403
op.set_cookie("rack", "7")
r = op.get("/nodes?a=1", environ_overrides=PX)
body = r.get_data(as_text=True)
# the browser's Host here has no port (like behind Nginx Proxy Manager); Oxidized must still get the public port
assert r.status_code == 200 and "host=localhost:8641 " in body and "rack=7" in body and "session=" not in body, (r.status_code, body[:300])
op.delete_cookie("rack")
assert r.headers.get("Set-Cookie") == "rack=1", r.headers
r = op.get("/go", environ_overrides=PX); assert r.status_code == 302 and r.headers["Location"] == "/nodes?x=1", r.headers
r = op.get("/nodes?a=1", environ_overrides=PX, headers={"Sec-Fetch-Site": "cross-site"}); assert r.status_code == 403
r = op.get("/nodes?a=1", environ_overrides=PX, headers={"Sec-Fetch-Site": "same-site"}); assert r.status_code == 200
r = op.post("/source", environ_overrides=PX, data={"x": "1"}); assert r.status_code == 501   # never the panel's pages
r = op.get("/dashboard", environ_overrides=PX); assert r.status_code == 404
# the panel side: sidebar link (operator), redirect to the proxy port
_ox = 'target="_blank" rel="noopener" class="ext"'
assert _ox in get("/changes", cl=op) and _ox not in get("/changes", cl=vw), "sidebar link for operators, on every page"
assert 'class="oxweb"' not in get("/", cl=op), "no longer in the Devices toolbar"
assert core.VERSION == open(os.path.join(os.path.dirname(core.__file__), "VERSION")).read().strip() != "unknown"
assert f"<span>v{core.VERSION}</span>" in get("/changes", cl=vw), "version in the sidebar"
r = op.get("/oxidized-web?path=/nodes%3Fa%3D1")
assert r.headers["Location"] == "http://localhost:8641/nodes?a=1", r.headers
r = op.get("/oxidized-web?path=//evil.com"); assert r.headers["Location"] == "http://localhost:8641/"
r = anon.get("/oxidized-web?path=/nodes"); assert r.headers["Location"].endswith("/login?next=/oxidized-web?path%3D/nodes"), r.headers
h = get("/", cl=op); assert "Oxidized Panel" in h and h.index("Restoring configs") > h.index("Job history")
print("7c oxidized web proxy ok")

# ---------- settings: connection methods
post("/settings", {"interval": "3600", "inputs": ["ssh", "telnet", "bogus"], "remove_secret": "1"})
cfg = core.load_config()[0]; assert cfg["input"]["default"] == "ssh, telnet" and cfg["interval"] == 3600
print("8 settings ok")
# ---------- tags: rules (all matches), typed on a device, LibreNMS groups; used on Devices and Run commands
post("/source", {"form": "rules", "include_groups": ["Network Devices"], "exclude_os": ["Airfiber"], "exclude_hosts": "", "name_by": "hostname",
                 "group_rules": "", "extra_devices": "", "lnms_group_tags": "1",
                 "tag_rules": "hardware ^CCR core\nsysname ^Midhill maple\nos routeros \"RouterOS 7\"\nbroken"})
assert any("wrong format" in m for _, m in flashes())                     # 4-part line and 1-part line rejected
assert [r["tag"] for r in core.load_state()["rules"]["tag_rules"]] == ["core", "maple"]
post("/node-settings/10.20.0.1", {"tags": "Tower, Maple  aspen", "username": ""})
assert core.load_state()["overrides"]["10.20.0.1"]["tags"] == ["aspen", "maple", "tower"]
tg = core.tags_by_name()
assert tg["10.20.0.1"] == ["aspen", "maple", "network-devices", "tower"], tg
assert tg["10.255.0.2"] == ["core", "maple", "network-devices"] and tg["10.30.0.5"] == ["maple", "network-devices"], tg
h = get("/source"); assert '<span class="badge">core</span>' in h and 'name="lnms_group_tags" value="1" checked' in h
h = get("/"); assert 'data-tag="core"' in h and 'data-tag="tower"' in h
h = get("/node/default/10.20.0.1"); assert 'value="aspen, maple, tower"' in h and '<span class="badge">network-devices</span>' in h
h = get("/commands", cl=op); assert '<option value="maple">maple</option>' in h and 'data-tags=" core maple network-devices "' in h
post("/node-settings/10.20.0.1", {"tags": "", "username": ""}); assert "tower" not in core.tags_by_name()["10.20.0.1"]
post("/node-settings/10.20.0.1", {"tags": "tower", "username": ""})
post("/node-settings/10.20.0.1", {"tags": "tower", "name": "Aspen-Twr", "username": ""})   # rename keeps tags
assert core.tags_by_name()["Aspen-Twr"] == ["network-devices", "tower"], core.tags_by_name()
# tags already in use are suggested, most used first, with how many devices have them
items = core.tag_items(); assert ["network-devices", "3 devices"] in items and ["tower", "1 device"] in items, items
assert items == sorted(items, key=lambda x: (-int(x[1].split()[0]), x[0]))
h = get("/node/Aspen-Twr"); assert "suggest.js" in h and '["tower", "1 device"]' in h and "{multi: true}" in h
h = get("/"); assert "suggest(document.getElementById('tagin')" in h and '"tower"' in h
assert "suggest(" not in get("/", cl=op), "the tag editor is for admins"
assert c.get("/static/suggest.js").status_code == 200
# device type: suggestions (models in use first, then all Oxidized has), where the default comes from, warnings
h = get("/node/Aspen-Twr"); assert "suggest(m, " in h and '["routeros", "' in h and "from LibreNMS or the OS map" in h
assert "Oxidized has no model called" not in h
h = get("/"); assert "input[name=model]')" in h and "Oxidized skips" not in h
core.write_source_cache(core.cached_source() + [{"hostname": "odd-9", "ip": "10.9.9.99", "os": "edgeosolt", "group": "default"}])
h = get("/"); assert "Oxidized skips 1 device" in h and "odd-9</a> (edgeosolt)" in h, h[h.find("skips"):][:300]
assert "Oxidized has no model called <b>edgeosolt</b>" in get("/node/odd-9")
assert "Oxidized skips" not in get("/", cl=op)
core.write_source_cache([x for x in core.cached_source() if x["hostname"] != "odd-9"])
print("8b tags ok")
j = vw.get("/nodes-status.json").get_json(); assert {x["name"] for x in j} == {"10.20.0.1", "10.255.0.2"} and j[0]["status"] in ("success", "no_connection"), j
assert A.app.test_client().get("/nodes-status.json").status_code == 302      # needs a login
h = get("/"); assert 'id="refbtn"' in h and "Re-read device list" in h and 'data-name="10.255.0.2"' in h and 'class="st"' in h
print("8c refresh ok")
# Edit settings window: one device or many; only "changed" fields are touched; tags added/removed per device
post("/node-settings/Aspen-Twr", {"name": "", "tags": "tower", "username": ""})        # back to its IP name
SAVE = "/devices/settings"
post(SAVE, {"names": ["10.20.0.1", "10.255.0.2"], "tags_add": "Fiber,POP", "tags_remove": ""})
tg = core.tags_by_name(); assert {"fiber", "pop"} <= set(tg["10.20.0.1"]) and {"fiber", "pop"} <= set(tg["10.255.0.2"]), tg
assert core.load_state()["overrides"]["10.255.0.2"]["username"] == "devuser"         # untouched fields kept
post(SAVE, {"names": ["10.20.0.1", "10.255.0.2"], "changed": ["group", "ssh_port"], "group": "pops", "ssh_port": "2200",
            "username": "IGNORED", "tags_remove": "pop,core"})
ov = core.load_state()["overrides"]
assert ov["10.20.0.1"]["group"] == "pops" and ov["10.255.0.2"]["ssh_port"] == 2200 and ov["10.255.0.2"]["username"] == "devuser"
assert "username" not in ov["10.20.0.1"] and "pop" not in core.tags_by_name()["10.255.0.2"] and "core" in core.tags_by_name()["10.255.0.2"]
assert any("tag rule or LibreNMS group" in m for _, m in flashes())
post(SAVE, {"names": ["10.20.0.1", "10.255.0.2"], "changed": ["group", "password"], "group": "", "password": ""})
ov = core.load_state()["overrides"]; assert "group" not in ov["10.20.0.1"] and "password" not in ov["10.255.0.2"]
core.update_state(lambda s: s["overrides"]["10.255.0.2"].__setitem__("password", "devpw"))
post(SAVE, {"names": ["10.20.0.1", "10.255.0.2"], "changed": ["name"], "name": "X"}); assert any("one device at a time" in m for _, m in flashes())
post(SAVE, {"names": ["10.20.0.1"], "changed": ["ssh_port"], "ssh_port": "99999"}); assert any("between 1 and 65535" in m for _, m in flashes())
post(SAVE, {"names": ["10.20.0.1"], "changed": ["name"], "name": "10.255.0.2"}); assert any("already called" in m for _, m in flashes())
post(SAVE, {"names": ["10.20.0.1"]}); assert any("Nothing was changed" in m for _, m in flashes())
post(SAVE, {"names": ["10.20.0.1"], "changed": ["password"], "password": "s3cret!"}); assert core.load_state()["overrides"]["10.20.0.1"]["password"] == "s3cret!"
post(SAVE, {"names": ["10.20.0.1"], "tags_add": "x"}, 403, cl=op, tok=OT)
h = get("/"); assert 'id="editor"' in h and "Edit settings" in h and "s3cret" not in h and '"has_password": true' in h
info = json.loads(re.search(r'<script id="devinfo" type="application/json">(.*?)</script>', h, re.S).group(1))
assert info["10.255.0.2"]["ov"]["ssh_port"] == 2200 and "password" not in info["10.255.0.2"]["ov"] and info["10.20.0.1"]["has_password"]
h = get("/", cl=op); assert 'id="editor"' not in h and 'id="selbar"' in h and "openEditor(selectedNames())" not in h and 'title="Edit settings"' not in h
assert "device settings saved" in get("/audit")
core.update_state(lambda s: s["overrides"]["10.20.0.1"].pop("password"))
print("8d edit window ok")

# ---------- v1 state migration
st = json.load(open(S + "/data/panel.json")); st["admin_hash"] = st["users"]["admin"]["hash"]; st["users"] = {}
json.dump(st, open(S + "/data/panel.json", "w"))
assert core.load_state()["users"]["admin"]["role"] == "admin"
print("9 v1 migration ok")
# time zone: Oxidized, git and Docker times shown in the TZ of the container
import time as _time
os.environ["TZ"] = "America/Los_Angeles"; _time.tzset()
assert core.local_time("2026-12-23 17:00:00 UTC") == "2026-12-23 09:00:00"            # Oxidized, winter: UTC-8
assert core.local_time("2026-07-01T17:00:00+00:00") == "2026-07-01 10:00:00"          # git, summer: UTC-7
assert core.local_time("2026-07-01T19:00:00+02:00") == "2026-07-01 10:00:00"          # other offsets too
assert core.local_time("2026-12-23T17:00:00.123456789Z") == "2026-12-23 09:00:00"     # Docker
assert core.local_time("2026-12-23 17:00:00 +0000") == "2026-12-23 09:00:00"
assert core.local_time("2026-12-23 09:00:00") == "2026-12-23 09:00:00"                # no zone: as it is
assert core.local_time("") == "" and core.local_time(None) == "" and core.local_time("soon") == "soon"
h = get("/node/default/10.20.0.1"); assert "2026-12-23 02:00:00" in h, "last run in local time"   # fake: 10:00 UTC
assert ">America/Los_Angeles</span>" in h, "time zone in the sidebar footer"
del os.environ["TZ"]; _time.tzset()
print("10 time zone ok")
# ---------- security
# redirects after login stay on this site
for bad in ["//evil.com", "/\\evil.com", "/\\/evil.com", "https://evil.com", "/ok\nSet-Cookie:x", "evil"]:
    assert A.safe_next(bad) == "", bad
assert A.safe_next("/node/default/x?a=1") == "/node/default/x?a=1"
post("/users", {"action": "save", "name": "secuser", "role": "viewer", "password": "secuser-pass-123"})
anon2 = A.app.test_client(); tk = csrf(anon2.get("/login").get_data(as_text=True))
r = anon2.post("/login?next=/%5Cevil.com", data={"csrf": tk, "username": "secuser", "password": "secuser-pass-123"})
assert r.status_code == 302 and r.headers["Location"] == "/", (r.status_code, re.findall(r"flash \w+\">([^<]*)", r.get_data(as_text=True)))
# unknown user: same answer as a wrong password
tk = csrf(anon2.get("/login").get_data(as_text=True))
assert "Wrong username or password" in anon2.post("/login", data={"csrf": tk, "username": "nobody", "password": "x"}).get_data(as_text=True)
# headers on the panel's pages
r = c.get("/"); hd = r.headers
assert hd["X-Frame-Options"] == "DENY" and hd["X-Content-Type-Options"] == "nosniff" and "frame-ancestors 'none'" in hd["Content-Security-Policy"]
assert hd["Cache-Control"] == "no-store" and "no-store" not in c.get("/static/style.css").headers.get("Cache-Control", "")
# a password reset by an admin logs that user out everywhere; changing your own keeps this session
sec1 = A.app.test_client(); login(sec1, "secuser", "secuser-pass-123"); assert sec1.get("/").status_code == 200
post("/users", {"action": "save", "name": "secuser", "role": "viewer", "password": "brand-new-pass-99"})
r = sec1.get("/"); assert r.status_code == 302 and "/login" in r.headers["Location"], "old session ended"
r = anon2.get("/"); assert r.status_code == 302, "every old session ended"
sec2 = A.app.test_client(); login(sec2, "secuser", "brand-new-pass-99"); assert sec2.get("/").status_code == 200
sec3 = A.app.test_client(); login(sec3, "secuser", "brand-new-pass-99")
tk = csrf(sec2.get("/account").get_data(as_text=True))
r = sec2.post("/account", data={"csrf": tk, "current": "brand-new-pass-99", "new": "brand-new-pass-77", "confirm": "brand-new-pass-77"})
assert sec2.get("/").status_code == 200, "own session kept"
assert sec3.get("/").status_code == 302, "the user's other session ended"
# values from devices/users never become JavaScript source
h = c.get("/").get_data(as_text=True)
assert not re.search(r"""on(click|submit)="[^"]*\{\{""", open(os.path.join(P, "templates", "dashboard.html")).read())
assert "data-st=" in h and "setStatus(this.dataset.st)" in h
# device SSH keys: remembered on first use, a changed key is refused, forgetting it allows it again
import runner as R
if os.path.exists(R.KNOWN_HOSTS): os.remove(R.KNOWN_HOSTS)
assert "ran[rosuser]: hi" in R.ssh_run("127.0.0.1", SSHP, "rosuser", "secret1", "hi", "script", 5)
assert os.path.exists(R.KNOWN_HOSTS) and oct(os.stat(R.KNOWN_HOSTS).st_mode & 0o777) == "0o600"
assert "ran[rosuser]: hi" in R.ssh_run("127.0.0.1", SSHP, "rosuser", "secret1", "hi", "script", 5)
HOSTKEY = paramiko.RSAKey.generate(2048)          # the "device" now answers with another key
before = len(SSH_LOG)
try:
    R.ssh_run("127.0.0.1", SSHP, "rosuser", "secret1", "hi", "script", 5); raise AssertionError("changed key accepted")
except RuntimeError as e:
    assert "has changed" in str(e)
assert len(SSH_LOG) == before, "nothing was run"
post("/service/forget-host-keys", {"host": "127.0.0.1"})
assert any("Forgot 1 saved" in m for _, m in flashes())
assert "ran[rosuser]: hi" in R.ssh_run("127.0.0.1", SSHP, "rosuser", "secret1", "hi", "script", 5)
post("/service/forget-host-keys", {"host": "bad host; rm"}); assert any("IP address or host name" in m for _, m in flashes())
# files the panel writes are private
assert oct(os.stat(os.path.join(S, "data", "panel.json")).st_mode & 0o777) == "0o600"
tok = core.load_state()["source_token"]
assert c.get("/source/nodes.json", headers={"X-Auth-Token": tok}).status_code == 200
assert c.get("/source/nodes.json", headers={"X-Auth-Token": tok, "X-Forwarded-For": "1.2.3.4"}).status_code == 404
print("11 security ok")
# ---------- files left behind by renamed/removed devices: listed for admins, removed by a commit, history kept
REPO = S + "/ox/configs.git"
def ls(): return subprocess.run(["git", "--git-dir", REPO, "ls-tree", "-r", "--name-only", "HEAD"], capture_output=True, text=True, check=True).stdout.split()
sh("git", "pull", "-q", REPO, "master")
os.makedirs(W + "/old", exist_ok=True)
open(W + "/default/10.20.0-1", "w").write("old name of 10.20.0.1\n")        # a renamed device's old file
open(W + "/old/gone-router", "w").write("removed device\n")
sh("git", "add", "-A"); sh("git", "commit", "-qm", "old files"); sh("git", "push", "-q", REPO, "HEAD:master")
h = get("/changes")
assert "Files with no current device (2)" in h and 'value="configs.git|default/10.20.0-1"' in h and 'value="configs.git|old/gone-router"' in h, h[h.find("leftover"):][:600]
assert 'value="configs.git|default/10.20.0.1"' not in h and 'value="configs.git|10.255.0.2"' not in h, "current devices are never listed"
assert "<td>10.20.0.1</td>" in h, "the renamed file's likely current device"
post("/users", {"action": "save", "name": "op2", "role": "operator", "password": "operator-pass-22"})
op2 = A.app.test_client(); OT2 = login(op2, "op2", "operator-pass-22")
assert "Files with no current device" not in get("/changes", cl=op2), "admins only"
post("/changes/remove-files", {"file": ["configs.git|default/10.20.0-1"]}, 403, cl=op2, tok=OT2)
before = ls()
post("/changes/remove-files", {"file": ["configs.git|default/10.20.0-1", "configs.git|default/10.20.0.1", "configs.git|../x"]})
after = ls()
assert "default/10.20.0-1" not in after and "default/10.20.0.1" in after and "10.255.0.2" in after and "old/gone-router" in after, after
assert set(before) - set(after) == {"default/10.20.0-1"}, "a current device's file is never removed, whatever is posted"
assert any("Removed 1 file(s)" in m for _, m in flashes())
log1 = subprocess.run(["git", "--git-dir", REPO, "log", "--format=%an|%s", "--", "default/10.20.0-1"], capture_output=True, text=True).stdout.splitlines()
assert len(log1) == 2 and log1[0].startswith("Oxidized Panel|Remove 1 file(s)") and "by admin" in log1[0], log1
assert subprocess.run(["git", "--git-dir", REPO, "show", "HEAD~1:default/10.20.0-1"], capture_output=True, text=True).stdout == "old name of 10.20.0.1\n", "history kept"
assert "Files with no current device (1)" in get("/changes")
assert any("removed files with no current device" in l for l in open(S + "/data/audit.log"))
print("12 left-over files ok")
# ---------- extra devices page: existing ones carry over unchanged; add, check, rename, remove, test, CSV import
before = [dict(e) for e in core.load_state()["extra_devices"]]
core.update_state(lambda s: s["extra_devices"].append({"hostname": "old-sw", "model": "routeros", "ip": "10.77.0.1"}))
core.update_state(lambda s: s["overrides"].__setitem__("old-sw", {"tags": ["legacy"], "username": "olduser", "password": "oldpw"}))
h = get("/extra-devices")
assert "<b>old-sw</b>" in h or ">old-sw</a></b>" in h, h[h.find("<tbody>"):][:500]
assert "10.77.0.1" in h and "olduser" in h and "legacy" in h and "oldpw" not in h, "existing device shown with its settings, no secrets"
assert core.load_state()["extra_devices"] == before + [{"hostname": "old-sw", "model": "routeros", "ip": "10.77.0.1"}], "viewing changes nothing"
get("/extra-devices", 403, cl=op2)
def fl_after(): return flashes()
post("/extra-devices/save", {"hostname": "new sw", "model": "routeros"}); assert any("no spaces" in m for _, m in fl_after())
post("/extra-devices/save", {"hostname": "new-sw", "model": "nosuch"}); assert any("no model called" in m for _, m in fl_after())
post("/extra-devices/save", {"hostname": "new-sw", "model": "routeros", "ip": "10.77.0.1"}); assert any("already uses the address" in m for _, m in fl_after())
post("/extra-devices/save", {"hostname": "old-sw", "model": "routeros"}); assert any("already called old-sw" in m for _, m in fl_after())
post("/extra-devices/save", {"hostname": "new-sw", "model": "RouterOS", "ip": "10.77.0.2", "group": "switches", "tags": "Core, north",
                             "username": "u1", "password": "p1", "ssh_port": "2200"})
st = core.load_state()
assert {"hostname": "new-sw", "model": "routeros", "ip": "10.77.0.2", "group": "switches"} in st["extra_devices"]
assert st["overrides"]["new-sw"] == {"tags": ["core", "north"], "username": "u1", "password": "p1", "ssh_port": 2200}
n = {r["node"]["hostname"]: r["node"] for r in core.compute_nodes(st, core.load_config()[0])}["new-sw"]
assert n["ip"] == "10.77.0.2" and n["group"] == "switches" and n["username"] == "u1" and n["ssh_port"] == 2200
# edit: blank password keeps it; rename moves its settings
post("/extra-devices/save", {"orig": "new-sw", "hostname": "new-sw2", "model": "routeros", "ip": "10.77.0.2", "group": "switches", "tags": "core", "username": "u1"})
st = core.load_state(); assert "new-sw" not in st["overrides"] and st["overrides"]["new-sw2"]["password"] == "p1" and st["overrides"]["new-sw2"]["tags"] == ["core"]
_f = fl_after(); assert any("start a new file" in m for _, m in _f), _f
assert [e["hostname"] for e in st["extra_devices"]].count("new-sw2") == 1 and "new-sw" not in [e["hostname"] for e in st["extra_devices"]]
# test connection: the fake SSH server
r = c.post("/extra-devices/test", data={"csrf": T, "hostname": "t1", "ip": "127.0.0.1", "model": "routeros", "username": "devuser", "password": "devpw", "ssh_port": str(SSHP)}).get_json()
assert r["ok"] and "as devuser" in r["message"], r
r = c.post("/extra-devices/test", data={"csrf": T, "hostname": "t1", "ip": "127.0.0.1", "model": "routeros", "username": "devuser", "password": "wrong", "ssh_port": str(SSHP)}).get_json()
assert not r["ok"] and "Authentication" in r["message"], r
# CSV: preview first, then only the good lines are added
csvtext = "name,address,model,group\ncsv-1,10.77.1.1,routeros,switches\ncsv-2,,edgeos,\nbad one,10.77.1.3,routeros,\ncsv-1,10.77.1.4,routeros,\ncsv-5,10.77.1.5,nosuch,"
h = post("/extra-devices/import", {"csvtext": csvtext, "action": "preview"}, 200).get_data(as_text=True)
assert "Preview: 2 to add, 3 with errors" in h and "Add 2 device(s)" in h, h[h.find("Preview"):][:300]
assert "csv-1" not in [e["hostname"] for e in core.load_state()["extra_devices"]], "preview adds nothing"
post("/extra-devices/import", {"csvtext": csvtext, "action": "import"})
names = [e["hostname"] for e in core.load_state()["extra_devices"]]
assert names.count("csv-1") == 1 and "csv-2" in names and "csv-5" not in names and "bad one" not in names
assert any("Added 2 device(s). 3 line(s)" in m for _, m in fl_after())
big = "\n".join(f"bulk-{i},10.88.{i // 250}.{i % 250 + 1},routeros,bulk" for i in range(400))
h = post("/extra-devices/import", {"csvtext": big, "action": "preview"}, 200).get_data(as_text=True)
assert "Preview: 400 to add, 0 with errors" in h and len(c.get_cookie("session").value) < 3000, "preview not kept in the cookie"
assert "bulk-0" not in [e["hostname"] for e in core.load_state()["extra_devices"]]
r = c.post("/extra-devices/import", data={"csrf": T, "csvtext": "x" * (5 * 1024 * 1024)}); assert r.status_code == 413, r.status_code
# the text bulk edit on Source & filters keeps an address without a group as an address
h = get("/source"); txt = h[h.find('name="extra_devices"'):]; txt = txt[txt.find(">") + 1:txt.find("</textarea>")]
assert "old-sw routeros default 10.77.0.1" in txt, txt
post("/source", {"form": "rules", "name_by": "hostname", "extra_devices": txt.replace("&#39;", "'")})
assert {"hostname": "old-sw", "model": "routeros", "group": "default", "ip": "10.77.0.1"} in core.load_state()["extra_devices"]
# remove: gone with its settings; history isn't touched
post("/extra-devices/remove", {"hostname": "new-sw2"})
st = core.load_state(); assert "new-sw2" not in [e["hostname"] for e in st["extra_devices"]] and "new-sw2" not in st["overrides"]
assert any("history is kept" in m for _, m in fl_after())
post("/extra-devices/remove", {"hostname": "csv-1"}, 403, cl=op2, tok=OT2)
assert "+ Add device" in get("/") and "+ Add device" not in get("/", cl=op2) and "openDev();" in get("/extra-devices?add=1")
print("13 extra devices ok")
# ---------- update check: GitHub's newest release, shown to admins only
import updates
REL = {"status": 200, "tag": "v99.1.0"}
class GH(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        assert self.path == "/repos/DJFraz/oxidized-panel/releases/latest", self.path
        b = json.dumps({"tag_name": REL["tag"], "html_url": "https://github.com/DJFraz/oxidized-panel/releases/tag/" + REL["tag"],
                        "body": "## New\r\n- <script>alert(1)</script> things\n- **Bold** and `code` and [docs](https://example.com/x)\n- [bad](javascript:alert(2)) <img src=x onerror=alert(3)>\n\nA paragraph.", "published_at": "2027-01-02T03:04:05Z"}).encode()
        self.send_response(REL["status"]); self.end_headers(); self.wfile.write(b)
gh = HTTPServer(("127.0.0.1", 0), GH); threading.Thread(target=gh.serve_forever, daemon=True).start()
updates.API = f"http://127.0.0.1:{gh.server_address[1]}"
assert updates.newer("1.10.0", "1.9.9") and not updates.newer("1.0.0", "1.0.0") and not updates.newer("2.0.0-beta.1", "1.0.0")
assert not updates.newer("2.0.0", "dev") and updates.available() is None
assert updates.newer("1.2.0", "1.2.0-dev") and not updates.newer("1.1.0", "1.2.0-dev") and updates.newer("1.2.1", "1.2.0")
assert "Update available" not in get("/")
post("/update/check", {}); assert any("99.1.0 is available" in m for _, m in flashes())
h = get("/"); assert "Update available: 99.1.0" in h
h = get("/update"); assert "update available" in h and "&lt;script&gt;alert(1)" in h and "<script>alert(1)" not in h and "2027-01-02" in h
# release notes are rendered as Markdown, with nothing from GitHub reaching the page as HTML
assert "<h3>New</h3>" in h and "<li>" in h and "<b>Bold</b>" in h and "<code>code</code>" in h and "<p>A paragraph.</p>" in h
assert '<a href="https://example.com/x" target="_blank" rel="noopener noreferrer">docs</a>' in h
assert "javascript:alert(2)" not in h.split("[bad]")[0][-200:] and 'href="javascript' not in h and "<img src=x" not in h
assert "Update available" not in get("/", cl=op2), "admins only"
get("/update", 403, cl=op2); post("/update/check", {}, 403, cl=op2, tok=OT2)
REL["tag"] = "v0.0.1"; post("/update/check", {}); assert any("up to date" in m for _, m in flashes()) and "Update available" not in get("/")
REL["status"] = 500; post("/update/check", {}); assert any("check for updates: GitHub answered 500" in m for _, m in flashes())
REL["tag"] = "v0.0.1-rc.1"; REL["status"] = 200; post("/update/check", {}); assert any("unexpected name" in m for _, m in flashes())
assert updates.load()["latest"] == "0.0.1", "a bad answer keeps the last good result"
gh.shutdown()
print("14 update check ok")
# ---------- Raw config: secrets never reach the browser; placeholders keep them; typed values replace them
import html as _html
before = core.read_config_text(); cfg0 = core.load_config()[0]
st0 = core.load_state()
h = get("/raw"); txt = _html.unescape(h[h.find('name="text"'):].split(">", 1)[1].split("</textarea>")[0])
secrets_now = [cfg0.get("password"), core.dig(cfg0, "source", "http", "headers", "X-Auth-Token")] + \
              [e.get("password") for e in (cfg0.get("models") or {}).values() if isinstance(e, dict) and e.get("password")]
assert all(s and str(s) not in txt for s in secrets_now if s), "no secret in the editor"
assert "<hidden:" in txt and "secret" in h and "hidden</b>" in h
_r = c.post("/raw", data={"csrf": T, "text": txt}); assert _r.status_code == 302, re.findall(r"class=\"flash \w+\">([^<]*)", _r.get_data(as_text=True)); assert core.read_config_text() == before, "saving unchanged text keeps the file byte for byte"
post("/raw", {"text": txt.replace("interval:", "# a comment\ninterval:", 1)})
now = core.read_config_text(); assert "# a comment" in now and core.load_config()[0]["password"] == cfg0["password"]
t2 = re.sub(r'(?m)^password: "<hidden:[0-9a-f]+>"', "password: 'brand-new-pw'", txt, count=1)
assert t2 != txt; post("/raw", {"text": t2}); assert core.load_config()[0]["password"] == "brand-new-pw"
r = post("/raw", {"text": txt}, 200)          # stale: the password changed since the page was opened
assert "Not saved: The hidden value at password isn" in r.get_data(as_text=True), "stale placeholder refused"
flashes()
assert core.load_config()[0]["password"] == "brand-new-pw"
core.write_config_text(before)
print("15 raw config secrets hidden ok")
# ---------- more Oxidized settings in the GUI
before = core.read_config_text()
cfg = core.load_config()[0]
for k in ("resolve_dns", "use_max_threads", "next_adds_job"): cfg.pop(k, None)
cfg.get("input", {}).pop("http", None); core.save_config(cfg)
form = {"interval": str(cfg.get("interval", 3600)), "threads": "", "timeout": "", "retries": "", "timelimit": "600",
        "history_size": "25", "model": "RouterOS", "remove_secret": "1", "inputs": ["ssh", "telnet"],
        "next_adds_job": "1", "auth_methods": ["publickey", "password"], "ssh_keys": "/home/oxidized/.config/oxidized/keys/id_ed25519",
        "ssh_no_keepalive": "1", "resolve_dns": "1", "http_ssl_verify": "1"}
post("/settings", form)
c2 = core.load_config()[0]
assert c2["timelimit"] == 600 and c2["stats"] == {"history_size": 25} and c2["model"] == "routeros" and c2["next_adds_job"] is True
assert "threads" not in c2 and "timeout" not in c2, "blank removes, so Oxidized's default applies"
assert "resolve_dns" not in c2 and "use_max_threads" not in c2 and "http" not in c2.get("input", {}), ("untouched defaults aren't written", {k: c2.get(k) for k in ("resolve_dns", "use_max_threads", "input")})
assert c2["resolve_dns"] if "resolve_dns" in c2 else True
assert c2["vars"]["auth_methods"] == ["publickey", "password"] and c2["vars"]["ssh_no_keepalive"] is True and c2["input"]["default"] == "ssh, telnet"
h = get("/settings"); assert 'value="600"' in h and "Oxidized&#39;s default: 30" in h or "Oxidized's default: 30" in h
post("/settings", {**form, "resolve_dns": ""}); assert core.load_config()[0]["resolve_dns"] is False, "turning a default off is written"
post("/settings", {**form, "model": "nosuch"}); assert any("no model called nosuch" in m for k, m in flashes() if k == "error")
post("/settings", {**form, "timelimit": "abc"}); assert any("whole number" in m for k, m in flashes() if k == "error")
post("/settings", {**form, "ssh_keys": "keys/id; rm -rf /"}); assert any("SSH key file" in m for k, m in flashes() if k == "error")
post("/settings", {**form, "auth_methods": [], "ssh_keys": "", "ssh_no_keepalive": ""})
assert not any(k in (core.load_config()[0].get("vars") or {}) for k in ("auth_methods", "ssh_keys", "ssh_no_keepalive"))
# per model / group: connection methods and SSH login options
post("/credentials", {"action": "save", "kind": "models", "name": "ios", "username": "u", "inputs": ["telnet"], "ssh_no_exec": "1"})
m = core.load_config()[0]["models"]["ios"]; assert m["input"] == "telnet" and m["vars"] == {"ssh_no_exec": True}, m
h = get("/credentials"); assert "connects by telnet" in h and "SSH login options" in h
post("/credentials", {"action": "save", "kind": "models", "name": "ios", "username": "u2"})        # add form: blank keeps
m = core.load_config()[0]["models"]["ios"]; assert m["input"] == "telnet" and m["vars"]["ssh_no_exec"] is True and m["username"] == "u2"
post("/credentials", {"action": "save", "kind": "models", "orig": "ios", "name": "ios", "username": "u2"})   # edit: cleared
m = core.load_config()[0]["models"]["ios"]; assert "input" not in m and "vars" not in m, m
post("/credentials", {"action": "delete", "kind": "models", "name": "ios"})
core.write_config_text(before)
print("16 more settings in the GUI ok")
# ---------- restore guides: the Help page has every guide; a device page only its own
h = get("/help/restore")
for tab in ("routeros", "edgeos", "edgeswitch", "airos", "other"): assert f'data-tab="{tab}"' in h, tab
assert "UFiber OLTs" in h and "nvram:startup-config" in h and "cfgmtd -w -p /etc/" in h
assert A.device_kind("x", "EdgeSwitch")[0] == "edgeswitch" and A.device_kind("x", "airos")[0] == "airos"
assert A.device_kind("x", "ios")[0] == "other" and A.device_kind("x", "routeros")[0] == "routeros"
with A.app.test_request_context():
    from flask import render_template_string
    one = render_template_string('{% from "_restore.html" import restore_help %}{{ restore_help("edgeswitch", "sw1", "192.0.2.9", "sw1-abc.txt") }}')
assert 'data-tab="edgeswitch"' in one and 'data-tab="routeros"' not in one and 'data-tab="airos"' not in one
assert "192.0.2.9" in one and "sw1-abc.txt" in one and "class=\"seg tabs\"" not in one
print("17 restore guides ok")
# ---------- hardening: names and groups never leave Oxidized's folder; hidden values can't be moved to show them
import rawmask
for bad in ("..", ".", "-x", "../etc", "a/b", ".hidden"):
    post("/extra-devices/save", {"hostname": bad, "model": "routeros"}); assert any(k == "error" for k, _ in flashes()), bad
    post("/extra-devices/save", {"hostname": "okname", "model": "routeros", "group": bad}); assert any(k == "error" for k, _ in flashes()), bad
assert "okname" not in [e["hostname"] for e in core.load_state()["extra_devices"]]
post("/node-settings/10.20.0.1", {"group": "../../tmp"}); assert any("A group can" in m for k, m in flashes() if k == "error")
post("/devices/settings", {"names": ["10.20.0.1"], "changed": ["group"], "group": ".."}); assert any("A group can" in m for k, m in flashes() if k == "error")
core.update_state(lambda s: s["overrides"].setdefault("10.20.0.1", {}).update({"group": "../../evil"}))   # e.g. an older install
core.update_state(lambda s: s["extra_devices"].append({"hostname": "..", "model": "routeros"}))
rows = core.compute_nodes(core.load_state(), core.load_config()[0])
assert all(".." not in r["node"]["group"].split("/") and "/" not in r["node"]["group"] for r in rows), [r["node"]["group"] for r in rows]
dd = [r for r in rows if r["node"].get("_key") == ".."]; assert dd and dd[0]["excluded"], "a device whose name can't be a file is left out"
core.update_state(lambda s: (s["overrides"]["10.20.0.1"].pop("group"), s["extra_devices"].remove({"hostname": "..", "model": "routeros"})))
k = "k"; base = "---\npassword: s3cret-value\ninterval: 60\nx: &a anchored-secret\nmodels:\n  m: {password: *a}\n"
m, n = rawmask.mask(base, k); assert n == 2 and "s3cret" not in m and "anchored-secret" not in m and rawmask.unmask(m, base, k) == base
ph = re.search(r'password: ("<hidden:[0-9a-f]+>")', m).group(1)
for attack in (m.replace("interval: 60", "interval: " + ph), m + "note: [" + ph + "]\n"):
    try: rawmask.unmask(attack, base, k); raise AssertionError("moved placeholder accepted")
    except ValueError as e: assert "can only stay under" in str(e)
try: rawmask.mask("---\n" + "".join("  " * i + f"k{i}:\n" for i in range(300)) + "  " * 300 + "x: 1\n", k); raise AssertionError("deep")
except rawmask.TooComplex: pass
print("18 hardening ok")
# ---------- logging out ends that login for good, even for a copy of the cookie; other logins stay
def login_client():
    cl = A.app.test_client(); login(cl, "admin", "admin-password-123"); return cl
l1, l2 = login_client(), login_client()
copy = A.app.test_client(); copy.set_cookie("session", l1.get_cookie("session").value)
assert copy.get("/").status_code == 200
tk = re.search(r'name="csrf" value="([0-9a-f]+)"', l1.get("/").get_data(as_text=True)).group(1)
l1.post("/logout", data={"csrf": tk})
assert copy.get("/").status_code == 302, "a copied cookie stops working after logout"
assert l2.get("/").status_code == 200, "the user's other logins keep working"
print("19 logout ok")
for bad in ("ssh://-oProxyCommand@github.com/x/y.git", "git@-oProxyCommand:x/y.git", "ssh://git@-x/a.git"):
    assert not A.REMOTE_RE.match(bad), bad
assert A.REMOTE_RE.match("git@github.com:someone/configs.git") and A.REMOTE_RE.match("ssh://git@ssh.github.com:443/someone/configs.git")
print("20 remote names ok")
# ---------- two-factor sign-in (authenticator app codes + recovery codes)
import twofactor as TF, base64 as _b64
s0 = _b64.b32encode(b"12345678901234567890").decode()
for ts, want in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")):
    assert TF.code_at(s0, ts) == want, "RFC 6238 test vectors"
post("/users", {"action": "save", "name": "tfa1", "role": "admin", "password": "tfa-user-password-1"})
def fresh(secret):
    """A code that hasn't been used yet: forget which step was used last (the real wait would be 30 s)."""
    def fn(s):
        tt = s["users"]["tfa1"].get("totp")
        if tt: tt["last_step"] = 0
    core.update_state(fn); return TF.code_at(secret, time.time())
def cl_login(name, pw, follow_code=None):
    cl = A.app.test_client(); tk = csrf(cl.get("/login").get_data(as_text=True))
    r = cl.post("/login", data={"csrf": tk, "username": name, "password": pw})
    return cl, r
u1, r = cl_login("tfa1", "tfa-user-password-1"); assert r.status_code == 302 and r.headers["Location"].endswith("/"), "no 2FA yet: straight in"
other, _ = cl_login("tfa1", "tfa-user-password-1")
tk = csrf(u1.get("/account").get_data(as_text=True))
h = u1.post("/account", data={"csrf": tk, "action": "2fa_start"}).get_data(as_text=True)
assert "<svg" in h and 'class="key"' in h, "QR code and key shown"
sec = core.load_state()["users"]["tfa1"]["totp_pending"]; assert "totp" not in core.load_state()["users"]["tfa1"]
assert other.get("/").status_code == 200, "starting setup changes nothing yet"
h = u1.post("/account", data={"csrf": tk, "action": "2fa_confirm", "code": "000000"}).get_data(as_text=True)
assert "isn&#39;t right" in h or "isn't right" in h
now = time.time()
h = u1.post("/account", data={"csrf": tk, "action": "2fa_confirm", "code": TF.code_at(sec, now)}).get_data(as_text=True)
codes = re.search(r'<pre class="codes" id="codes">(.*?)</pre>', h, re.S).group(1).split()
assert len(codes) == 10 and all(re.fullmatch(r"[a-z2-9]{4}-[a-z2-9]{4}-[a-z2-9]{4}", c) for c in codes)
assert "totp" in core.load_state()["users"]["tfa1"] and "totp_pending" not in core.load_state()["users"]["tfa1"]
assert codes[0] not in json.dumps(core.load_state()), "recovery codes are stored only as hashes"
assert u1.get("/").status_code == 200 and other.get("/").status_code == 302, "this session stays, others end"
assert codes[0] not in u1.get("/account").get_data(as_text=True), "codes are shown once"
# login now needs the code; the password alone gives nothing
c2, r = cl_login("tfa1", "tfa-user-password-1"); assert r.headers["Location"].endswith("/login/code")
assert c2.get("/").status_code == 302 and c2.get("/nodes-status.json").status_code == 302, "no access before the code"
tk2 = csrf(c2.get("/login/code").get_data(as_text=True))
assert c2.post("/login/code", data={"csrf": tk2, "code": "123456"}).status_code == 200 and c2.get("/").status_code == 302
assert c2.post("/login/code", data={"csrf": tk2, "code": TF.code_at(sec, now)}).status_code == 200, "a used code can't be used again"
r = c2.post("/login/code", data={"csrf": tk2, "code": TF.code_at(sec, now + 30)}); assert r.status_code == 302 and c2.get("/").status_code == 200
# recovery code: works once
c3, _ = cl_login("tfa1", "tfa-user-password-1"); tk3 = csrf(c3.get("/login/code").get_data(as_text=True))
assert c3.post("/login/code", data={"csrf": tk3, "code": codes[0].upper()}).status_code == 302 and c3.get("/").status_code == 200
assert len(core.load_state()["users"]["tfa1"]["totp"]["recovery"]) == 9
c4, _ = cl_login("tfa1", "tfa-user-password-1"); tk4 = csrf(c4.get("/login/code").get_data(as_text=True))
assert c4.post("/login/code", data={"csrf": tk4, "code": codes[0]}).status_code == 200 and c4.get("/").status_code == 302, "a recovery code works once"
# wrong codes lock the user out for a minute, from any address
for i in range(5): c4.post("/login/code", data={"csrf": tk4, "code": "000000"})
h = c4.post("/login/code", data={"csrf": tk4, "code": codes[1]}).get_data(as_text=True); assert "Too many wrong codes" in h and c4.get("/").status_code == 302
A._code_fails.clear()
# new recovery codes need a current code; old ones stop working
tk = csrf(u1.get("/account").get_data(as_text=True))
h = u1.post("/account", data={"csrf": tk, "action": "2fa_recovery", "code": fresh(sec)}).get_data(as_text=True)
codes2 = re.search(r'<pre class="codes" id="codes">(.*?)</pre>', h, re.S).group(1).split(); assert len(codes2) == 10 and codes2[0] != codes[1]
c5, _ = cl_login("tfa1", "tfa-user-password-1"); tk5 = csrf(c5.get("/login/code").get_data(as_text=True))
assert c5.post("/login/code", data={"csrf": tk5, "code": codes[1]}).status_code == 200, "old recovery codes stop working"
assert u1.get("/").status_code == 200, "new codes keep the session"
# the Oxidized web proxy and the session check: a half-done login (password only) gets nothing there either
# admin reset: their 2FA is gone and their sessions end
h = get("/users"); assert "tfa1" in h and 'class="badge good">on' in h
post("/users", {"action": "reset_2fa", "name": "tfa1", "role": "admin"})
assert "totp" not in core.load_state()["users"]["tfa1"] and u1.get("/").status_code == 302 and c3.get("/").status_code == 302
# policy: required for admins -> an admin without it is sent to set it up; viewers aren't affected
post("/users", {"action": "twofactor_policy", "policy": "admins"})
assert any("for yourself first" in m for k, m in flashes() if k == "error") and core.load_state()["twofactor_policy"] == "off"
core.update_state(lambda s: s.__setitem__("twofactor_policy", "admins"))      # as if set by an admin who has it on
u6, r = cl_login("tfa1", "tfa-user-password-1"); assert r.status_code == 302
r = u6.get("/"); assert r.status_code == 302 and r.headers["Location"].endswith("/account"), "sent to set it up"
assert u6.get("/source").status_code == 302 and u6.get("/account").status_code == 200
tk6 = csrf(u6.get("/account").get_data(as_text=True)); u6.post("/account", data={"csrf": tk6, "action": "2fa_start"})
sec6 = core.load_state()["users"]["tfa1"]["totp_pending"]; t6 = time.time()
u6.post("/account", data={"csrf": tk6, "action": "2fa_confirm", "code": TF.code_at(sec6, t6)})
assert u6.get("/source").status_code == 200, "once set up, everything opens"
assert "required, not set up" in get("/users", cl=u6), "the Users page shows who still has to set it up"
h = u6.post("/account", data={"csrf": tk6, "action": "2fa_off", "current": "tfa-user-password-1", "code": fresh(sec6)}).get_data(as_text=True)
assert "required for your account" in h and "totp" in core.load_state()["users"]["tfa1"], "can't turn off what's required"
core.update_state(lambda s: s.__setitem__("twofactor_policy", "off"))
h = u6.post("/account", data={"csrf": tk6, "action": "2fa_off", "current": "wrong-password", "code": fresh(sec6)}).get_data(as_text=True)
assert "Current password is wrong" in h and "totp" in core.load_state()["users"]["tfa1"]
u6.post("/account", data={"csrf": tk6, "action": "2fa_off", "current": "tfa-user-password-1", "code": fresh(sec6)})
assert "totp" not in core.load_state()["users"]["tfa1"] and u6.get("/").status_code == 200
# last resort on the server
core.update_state(lambda s: s["users"]["tfa1"].__setitem__("totp", {"secret": sec6, "last_step": 0, "recovery": []}))
assert TF.main(["twofactor.py", "off", "tfa1"]) == 0 and "totp" not in core.load_state()["users"]["tfa1"]
assert TF.main(["twofactor.py", "off", "nobody"]) == 1
post("/users", {"action": "twofactor_policy", "policy": "sometimes"}, 400)
post("/users", {"action": "twofactor_policy", "policy": "off"}, 403, cl=op2, tok=OT2)
post("/users", {"action": "delete", "name": "tfa1", "role": "admin"})
import glob as _g
for f in _g.glob(os.path.join(os.path.dirname(A.__file__), "templates", "*.html")):
    assert "navigator.clipboard" not in open(f).read() or f.endswith("base.html"), f"{f}: use data-copy, not the clipboard API directly"
assert "closest('[data-copy]')" in get("/account"), "the copy handler loads on every page, with or without a message"
assert 'data-copy="pub"' in open(os.path.join(os.path.dirname(A.__file__), "templates", "github.html")).read()
assert re.search(r'href="/static/style\.css\?v=[0-9a-f]{10}"', get("/account")), "stylesheet address changes with its content"
print("21 two-factor ok; copy buttons ok")
print("ALL PANEL TESTS PASSED")
