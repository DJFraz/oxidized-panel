"""A device moved to another group keeps its history: Oxidized starts a new file (newgroup/name) and leaves the
old one, and the panel shows both as one history. Run through tests/run.py (S = an empty temporary folder,
P = the project folder)."""
import os, re, subprocess, sys
S = os.environ["S"]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import fakes
W = S + "/work"; os.makedirs(W); os.makedirs(S + "/ox"); os.makedirs(S + "/data")
def _g(*a, cwd=W): return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout
_g("init", "-q", "-b", "master"); _g("config", "user.email", "t@t"); _g("config", "user.name", "t")
def save(path, text, when):
    os.makedirs(os.path.dirname(W + "/" + path), exist_ok=True)
    open(W + "/" + path, "w").write(text); _g("add", "-A")
    subprocess.run(["git", "commit", "-qm", "update " + path], cwd=W, check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when})
    return _g("rev-parse", "HEAD").strip()
v1 = save("default/radio-1", "name=radio-1\nfreq=5180\n", "2026-12-01T10:00:00+00:00")
v2 = save("default/radio-1", "name=radio-1\nfreq=5200\n", "2026-12-02T10:00:00-08:00")
save("default/twin", "name=old twin\n", "2026-12-01T09:00:00+00:00")
save("towers/twin", "name=OTHER twin\n", "2026-12-01T09:30:00+00:00")       # two devices called twin
other = save("lab/twin", "name=lab twin\n", "2026-12-01T09:40:00+00:00")
_g("clone", "-q", "--bare", W, S + "/ox/configs.git", cwd=S)
REPO = S + "/ox/configs.git"
def push(): _g("push", "-q", REPO, "HEAD:master")
open(S + "/ox/config", "w").write("""---
username: oxidized
password: x
model: routeros
output: {default: git, git: {single_repo: true, repo: /home/oxidized/.config/oxidized/configs.git}}
""")
OXURL, _LN, SOCK = fakes.start(S)
os.environ.update(OXIDIZED_URL=OXURL, OXIDIZED_DIR=S + "/ox", PANEL_DATA=S + "/data", PANEL_MONITOR="0",
                  DOCKER_SOCK=SOCK, PANEL_ADMIN_PASSWORD="test-password-123", OXIDIZED_UID=str(os.getuid()))
sys.path.insert(0, os.environ["P"]); import app as A, core
NODES = [{"name": "radio-1", "full_name": "wireless/radio-1", "ip": "10.0.0.9", "group": "wireless", "model": "cambium",
          "last": None},
         {"name": "twin", "full_name": "towers/twin", "ip": "10.0.0.8", "group": "towers", "model": "cambium", "last": None},
         {"name": "twin", "full_name": "lab/twin", "ip": "10.0.0.7", "group": "lab", "model": "cambium", "last": None}]
core.ox_nodes_raw = lambda *a, **k: [dict(n, _full=n["full_name"], _status="never", _end="", _time=None) for n in NODES]
c = A.app.test_client()
def csrf(h): return re.search(r'name="csrf" value="([0-9a-f]+)"', h).group(1)
t = csrf(c.get("/login").get_data(as_text=True))
assert c.post("/login", data={"csrf": t, "username": "admin", "password": "test-password-123"}).status_code == 302
def get(u): r = c.get(u); assert r.status_code == 200, (u, r.status_code); return r.get_data(as_text=True)

# 0. two listed devices share a name: the old default/twin could be either's, so each shows only its own file
assert core.locate_all("twin", "towers", ["lab"]) == [(REPO, "towers/twin")]
h = get("/node/towers/twin"); assert "OTHER twin" in h and "old twin" not in h and "lab twin" not in h and "(1 version)" in h
h = get("/node/lab/twin"); assert "lab twin" in h and "old twin" not in h and "(1 version)" in h

# 1. moved to "wireless", not backed up there yet: the newest config from "default" is shown, with a note
locs = core.locate_all("radio-1", "wireless", [])
assert locs[0] == (REPO, "default/radio-1"), locs
h = get("/node/wireless/radio-1")
assert "freq=5200" in h and "twin" not in h, "shows the newest saved config"
assert "hasn't been backed up there yet" in h and "<b>default</b>" in h
assert "(2 versions)" in h

# 2. first backup in the new group: history continues across the move
v3 = save("wireless/radio-1", "name=radio-1\nfreq=5220\n", "2026-12-04T10:00:00+00:00"); push()
locs = core.locate_all("radio-1", "wireless", [])
assert locs[0] == (REPO, "wireless/radio-1") and (REPO, "default/radio-1") in locs, locs
h = get("/node/wireless/radio-1")
assert "(3 versions)" in h and "hasn't been backed up there yet" not in h and "freq=5220" in h
assert h.index(v3[:8]) < h.index(v2[:8]) < h.index(v1[:8]), "newest first, by real time across time zones"
assert '<th title="The group the version was saved under">Group</th>' in h and "<td>default</td>" in h
# each version opens from the file it was saved in
assert "freq=5180" in get(f"/node-version/wireless/radio-1?oid={v1}")
assert "freq=5220" in get(f"/node-version/wireless/radio-1?oid={v3}")
assert c.get(f"/node-version/wireless/radio-1?oid={other}").status_code == 404, "another device's version"
# "what changed" on the first version after the move compares with the last one before it
h = get(f"/node-diff/wireless/radio-1?new={v3}")
assert "moved from default to wireless" in h and "-freq=5200" in h and "+freq=5220" in h, h[-1500:]
h = get(f"/node-diff/wireless/radio-1?old={v1}&new={v3}"); assert "-freq=5180" in h and "+freq=5220" in h
h = get(f"/node-diff/wireless/radio-1?new={v2}"); assert "-freq=5180" in h and "moved" not in h
h = get(f"/node-diff/wireless/radio-1?new={v1}"); assert "first version" in h
# Compare uses the current file
h = get("/compare?a=wireless/radio-1&b=towers/twin"); assert "+name=OTHER twin" in h and "-freq=5220" in h

# 3. the old file removed on Changes: its versions still show, and the removal isn't a version
_g("rm", "-q", "default/radio-1"); _g("commit", "-qm", "remove"); push()
h = get("/node/wireless/radio-1"); assert "(3 versions)" in h and "freq=5220" in h
assert "freq=5180" in get(f"/node-version/wireless/radio-1?oid={v1}")

# 4. one repository per group (no single_repo): the old group's repository holds the old file
for r in (S + "/ox/default.git", S + "/ox/wireless.git"):
    subprocess.run(["git", "init", "-q", "--bare", "-b", "master", r], check=True)
os.rename(REPO, S + "/configs.git.off")
W2 = S + "/w2"; os.makedirs(W2)
def g2(*a): return subprocess.run(["git", *a], cwd=W2, check=True, capture_output=True, text=True).stdout
g2("init", "-q", "-b", "master"); g2("config", "user.email", "t@t"); g2("config", "user.name", "t")
open(W2 + "/radio-1", "w").write("freq=1\n"); g2("add", "-A"); g2("commit", "-qm", "a")
g2("push", "-q", S + "/ox/default.git", "HEAD:master")
NODES[:] = [{"name": "radio-1", "full_name": "wireless/radio-1", "ip": "x", "group": "wireless", "model": "cambium", "last": None}]
h = get("/node/wireless/radio-1"); assert "freq=1" in h and "<b>default</b>" in h, "old group's repository"
open(W2 + "/radio-1", "w").write("freq=2\n"); g2("commit", "-qam", "b"); new = g2("rev-parse", "HEAD").strip()
g2("push", "-q", S + "/ox/wireless.git", "HEAD:master")
h = get("/node/wireless/radio-1"); assert "freq=2" in h and "(2 versions)" in h and "hasn't been backed up" not in h
h = get(f"/node-diff/wireless/radio-1?new={new}"); assert "-freq=1" in h and "+freq=2" in h, h[-800:]
print("GROUP MOVE TESTS PASSED")
