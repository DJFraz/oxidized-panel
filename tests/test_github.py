"""GitHub page and push tests: both push methods, file extensions, incremental export, Replace, automatic push.
Run through tests/run.py (S = an empty temporary folder, P = the project folder)."""
import os, re, sys, stat, subprocess
S=os.environ["S"]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import fakes
# fixture: a work tree with 3 commits, Oxidized's bare repository cloned from it, an Oxidized config with hooks
W=S+"/work"; os.makedirs(W+"/default"); os.makedirs(S+"/ox"); os.makedirs(S+"/data")
def _g(*a, cwd=W): subprocess.run(["git",*a], cwd=cwd, check=True, capture_output=True)
_g("init","-q","-b","master"); _g("config","user.email","t@t"); _g("config","user.name","t")
open(W+"/default/10.20.0.1","w").write("/ip address\nadd address=10.20.0.1/24 interface=ether1\n"); _g("add","-A"); _g("commit","-qm","v1")
open(W+"/default/10.20.0.1","a").write("add address=10.20.1.1/24 interface=ether2\n"); _g("commit","-qam","v2")
open(W+"/10.255.0.2","w").write("/ip dns\nset servers=1.1.1.1\n"); _g("add","-A"); _g("commit","-qm","dns")
_g("clone","-q","--bare",W,S+"/ox/configs.git",cwd=S); _g("init","-q","--bare",S+"/remote.git",cwd=S)
open(S+"/ox/config","w").write("""---
username: oxidized
password: x
model: routeros
output: {default: git, git: {single_repo: true, repo: /home/oxidized/.config/oxidized/configs.git}}
source: {default: http, http: {url: 'http://x/api/v0/oxidized'}}
hooks: {push_to_github: {type: githubrepo, events: [post_store], remote_repo: 'git@github.com:old/x.git'}, other: {type: exec, events: [node_fail], cmd: 'echo hi'}}
""")
OXURL, _LNURL, SOCK = fakes.start(S)
os.environ.update(OXIDIZED_URL=OXURL, OXIDIZED_DIR=S+"/ox", PANEL_DATA=S+"/data", PANEL_MONITOR="0",
                  DOCKER_SOCK=SOCK, PANEL_ADMIN_PASSWORD="test-password-123", OXIDIZED_UID=str(os.getuid()))
sys.path.insert(0, os.environ["P"]); import app as A, core
c=A.app.test_client()
def csrf(h): return re.search(r'name="csrf" value="([0-9a-f]+)"', h).group(1)
t=csrf(c.get("/login").get_data(as_text=True))
assert c.post("/login", data={"csrf":t,"username":"admin","password":"test-password-123"}).status_code==302
t=csrf(c.get("/github").get_data(as_text=True))
def page(): return c.get("/github").get_data(as_text=True)
def post(d): r=c.post("/github", data={"csrf":t, **d}); assert r.status_code==302, r.status_code
def fl(): return re.findall(r'class="flash (\w+)">([^<]*)', page())
h=page(); assert "Make a deploy key" in h and "<span class=\"badge bad\">off</span>" in h and "Make the repository private" in h
# save before key -> error
post({"action":"save","remote":"git@github.com:org/net.git"}); assert any("deploy key first" in m for _,m in fl())
post({"action":"genkey"}); h=page()
pub=re.search(r'id="pub">([^<]+)<', h).group(1); assert pub.startswith("ssh-ed25519 ") and "oxidized-backups" in pub
assert stat.S_IMODE(os.stat(S+"/ox/.ssh/github").st_mode)==0o600 and stat.S_IMODE(os.stat(S+"/ox/.ssh").st_mode)==0o700
# bad remotes rejected
for bad in ["https://github.com/org/x.git", "git@github.com:org/x.git; rm -rf /", "-oProxyCommand=x", "file:///etc"]:
    post({"action":"test","remote":bad}); assert any("SSH address" in m for _,m in fl()), bad
# save -> hook written, other hook kept, oxidized restarted
post({"action":"save","remote":"git@github.com:org/net.git"})
import ghsync, json
# every git command the sync runs must allow a repository owned by Oxidized's user (the panel runs as root)
_real_run, _real_popen = ghsync.subprocess.run, ghsync.subprocess.Popen
GITCALLS = []
def _chk(args):
    if args and args[0] == "git": GITCALLS.append(list(args)); assert args[1:3] == ["-c", "safe.directory=*"], args
class _Sub:
    def __getattr__(s, k): return getattr(subprocess, k)
    def run(s, args, *a, **k): _chk(args); return _real_run(args, *a, **k)
    def Popen(s, args, *a, **k): _chk(args); return _real_popen(args, *a, **k)
ghsync.subprocess = _Sub()
cfg=core.load_config()[0]
assert "push_to_github" not in cfg.get("hooks", {}) and cfg["hooks"]["other"]["type"]=="exec" and os.path.exists(S+"/restarted"), cfg
st=core.load_state(); assert st["github_auto"] and st["github_remote"]=="git@github.com:org/net.git"
h=page(); assert 'badge good">on</span>' in h and "git@github.com:org/net.git" in h and "Turn off automatic push" in h and ".rsc" in h
G=lambda repo,*a: subprocess.run(["git","-c","core.quotePath=false","--git-dir",repo,*a],capture_output=True,text=True).stdout
SRC=S+"/ox/configs.git"; REM=S+"/remote.git"; W=S+"/work"
def sh(*a): subprocess.run(a,cwd=W,check=True,capture_output=True)
def commit(msg): sh("git","add","-A"); sh("git","commit","-q","--allow-empty","-m",msg); sh("git","push","-q",SRC,"HEAD:master")
# a non-RouterOS device, a tricky config, a name with spaces and one with a non-ASCII name
core.write_source_cache([{"hostname":"sw1","os":"edgeos"},{"hostname":"Aspen Tower","os":"routeros"}])
os.makedirs(W+"/default",exist_ok=True)
open(W+"/default/sw1","w").write("set system host-name sw1\n")
open(W+"/default/Aspen Tower","w").write("/system identity\nset name=Aspen\ndata 5\nM 100644 :1 evil\nD gone\n")
open(W+"/Café","w").write("x\n")
commit("three new devices")
# real push to a local bare remote standing in for GitHub
ok,out=ghsync.push(REM); assert ok, out
files=sorted(G(REM,"ls-tree","-r","--name-only","master").splitlines())
src_files=sorted(G(SRC,"ls-tree","-r","--name-only","master").splitlines())
assert len(files)==len(src_files) and all(f.endswith((".rsc",".txt")) for f in files), files
assert "default/sw1.txt" in files and "default/Aspen Tower.rsc" in files and "Café.rsc" in files, files
assert G(REM,"show","master:default/Aspen Tower.rsc")==open(W+"/default/Aspen Tower").read()   # content byte for byte
src_log=G(SRC,"log","--format=%an|%ad|%s","master"); rem_log=G(REM,"log","--format=%an|%ad|%s","master")
assert src_log==rem_log and len(src_log.splitlines())>=3, (src_log, rem_log)
# incremental: a change and a deletion
open(W+"/default/sw1","a").write("set service ssh\n"); os.remove(W+"/Café"); commit("sw1 changed, Café removed")
ok,out=ghsync.push(REM); assert ok and "1 new commit(s) copied" in out, out
files=G(REM,"ls-tree","-r","--name-only","master").splitlines()
assert not any("Caf" in f for f in files) and "set service ssh" in G(REM,"show","master:default/sw1.txt")
assert G(SRC,"rev-list","--count","master")==G(REM,"rev-list","--count","master")
# nothing new -> up to date; a full rebuild gives identical commits, so the push is still a fast-forward
head=G(REM,"rev-parse","master"); ok,out=ghsync.push(REM); assert ok and "new commit" not in out, out
assert ghsync.nothing_new(out), out
h=page(); assert "everything up to date" in h and "newest config change" in h, "status card"
_re=A.REMOTE_RE; A.REMOTE_RE=re.compile(r".+")
r=c.post("/github", data={"csrf":t,"action":"push","remote":REM}); assert any("Everything is up to date" in m for _,m in fl()), fl()
A.REMOTE_RE=_re; core.update_state(lambda s: s.update(github_remote="git@github.com:org/net.git"))
ok,out=ghsync.push(REM, full=True); assert ok, out; assert G(REM,"rev-parse","master")==head
# automatic sync: only when Oxidized's repository changed
core.update_state(lambda s: s.update(github_remote=REM))
assert ghsync.sync_if_needed() is None                                  # already synced
open(W+"/default/sw1","a").write("set x\n"); commit("auto")
assert ghsync.sync_if_needed() is True and core.load_state()["github_last"]["auto"]
assert "set x" in G(REM,"show","master:default/sw1.txt")
h=page(); assert "Last push (automatic)" in h
# GitHub has commits we don't -> clear advice
subprocess.run(["git","init","-q","--bare",S+"/other.git"]); tmp=S+"/tmpclone"
subprocess.run(["git","clone","-q",S+"/other.git",tmp],capture_output=True)
open(tmp+"/README.md","w").write("hi"); subprocess.run(["git","-C",tmp,"add","-A"]); subprocess.run(["git","-C",tmp,"-c","user.email=a@b","-c","user.name=a","commit","-qm","Initial commit"])
subprocess.run(["git","-C",tmp,"push","-q","origin","HEAD:master"],capture_output=True)
ok,out=ghsync.push(S+"/other.git"); assert not ok and "recreate the repository empty" in out, out
# several local repos -> refused
os.makedirs(S+"/ox/switches.git"); ok,out=ghsync.push(REM); assert not ok and "single_repo" in out; os.rmdir(S+"/ox/switches.git")
# test connection to unreachable host -> error flash, no crash
post({"action":"test","remote":"ssh://git@127.0.0.1:1/org/net.git"}); assert any("Not connected" in m for _,m in fl())
assert A._remote_host("ssh://git@gitea.lan:2222/a/b.git")==("git","gitea.lan","2222")
assert A._remote_host("git@github.com:a/b.git")==("git","github.com","22")
# disable
# --- extension table: custom mapping, stable names, change -> rejected, then Replace
h=page(); assert "routeros = .rsc" in h and 'value="panel" checked' in h
A.REMOTE_RE = re.compile(r".+")          # the "server" here is a local folder
post({"action":"save","remote":REM,"mode":"panel","ext_table":"bogus line"}); assert any("line 1" in m for _,m in fl())
post({"action":"save","remote":REM,"mode":"panel","ext_table":"routeros = .rsc\nedgeos = boot","ext_default":".cfg"})
assert any("Replace what" in m for _,m in fl()), fl()        # extensions changed after a push
assert core.load_state()["github_ext"]=={"routeros":".rsc","edgeos":".boot"}
ok,out=ghsync.push(REM); assert not ok and "Replace what" in out, out
post({"action":"replace","remote":REM}); assert "replace" in page()
files=G(REM,"ls-tree","-r","--name-only","master").splitlines(); assert "default/sw1.boot" in files and "default/Aspen Tower.rsc" in files and "10.255.0.2.rsc" in files, files
# a device leaving the device list keeps its extension on a rebuild (same commits)
head=G(REM,"rev-parse","master"); core.write_source_cache([{"hostname":"Aspen Tower","os":"routeros"}])
ok,out=ghsync.push(REM, full=True); assert ok and G(REM,"rev-parse","master")==head, out
# no extension at all
post({"action":"save","remote":REM,"mode":"panel","ext_table":"","ext_default":""}); post({"action":"replace","remote":REM})
files=G(REM,"ls-tree","-r","--name-only","master").splitlines(); assert "default/sw1" in files, files
# --- Oxidized's own hook
post({"action":"save","remote":"git@github.com:org/net.git","mode":"oxidized"})
cfg=core.load_config()[0]; st=core.load_state()
assert cfg["hooks"]["push_to_github"]["type"]=="githubrepo" and cfg["hooks"]["push_to_github"]["remote_repo"]=="git@github.com:org/net.git" and "other" in cfg["hooks"]
assert st["github_mode"]=="oxidized" and not st["github_auto"] and ghsync.sync_if_needed() is None
h=page(); assert "Oxidized&#39;s own hook" in h and 'badge good">on</span>' in h and 'id="extbox" class="ext" hidden' in h
ok,out=ghsync.push(REM, force=True); assert ok, out                      # Oxidized's repository as it is
assert sorted(G(REM,"ls-tree","-r","--name-only","master").splitlines())==sorted(G(SRC,"ls-tree","-r","--name-only","master").splitlines())
# back to the panel: hook removed again
post({"action":"save","remote":REM,"mode":"panel"}); cfg=core.load_config()[0]
assert "push_to_github" not in cfg["hooks"] and core.load_state()["github_auto"]
post({"action":"save","remote":"git@github.com:org/net.git","mode":"oxidized"})
post({"action":"disable"}); assert not core.load_state()["github_auto"] and "push_to_github" not in core.load_config()[0]["hooks"]; h=page(); assert 'badge bad">off</span>' in h
assert ghsync.sync_if_needed() is None
post({"action":"genkey"}); assert re.search(r'id="pub">([^<]+)<', page()).group(1)!=pub
assert len(GITCALLS) > 20, len(GITCALLS)
assert ghsync.ext_for_model("Cambium", ghsync.EXTENSIONS, ".txt") == ".cfg", "Cambium PMP 450 configs are .cfg files"
print("GITHUB TESTS PASSED")
