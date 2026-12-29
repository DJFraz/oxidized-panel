"""Shared plumbing for the Oxidized Panel: settings, Oxidized's config file, its git repo, Docker and LibreNMS."""

import copy
import datetime
import glob
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from urllib.parse import quote

import requests
import yaml

OX_URL = os.environ.get("OXIDIZED_URL", "http://oxidized:8888").rstrip("/")
OX_DIR = os.environ.get("OXIDIZED_DIR", "/oxidized")
OX_CONTAINER = os.environ.get("OXIDIZED_CONTAINER", "oxidized")
OX_UID = int(os.environ.get("OXIDIZED_UID", "30000"))
# Where Oxidized's config folder is mounted *inside the Oxidized container* (used for paths written into its config).
OX_HOME_DIR = os.environ.get("OXIDIZED_HOME_DIR", "/home/oxidized/.config/oxidized").rstrip("/")
DATA_DIR = os.environ.get("PANEL_DATA", "/data")
os.umask(0o077)   # files the panel makes (settings, jobs, keys, temp files) are private to it unless chmod-ed
DOCKER_SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")
PANEL_SOURCE_URL = os.environ.get("PANEL_SOURCE_URL", "http://panel:5000/source/nodes.json")

CONFIG_FILE = os.path.join(OX_DIR, "config")


def _read_version():
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "VERSION")) as f:
            return f.read().strip() or "unknown"
    except OSError:
        return "unknown"


VERSION = _read_version()
STATE_FILE = os.path.join(DATA_DIR, "panel.json")
SOURCE_CACHE = os.path.join(DATA_DIR, "source_cache.json")
AUDIT_FILE = os.path.join(DATA_DIR, "audit.log")
BACKUP_KEEP = 20

ROLES = {"viewer": 1, "operator": 2, "admin": 3}
GROUP_RULE_FIELDS = ["hostname", "display", "sysname", "os", "ip", "hardware", "location"]

_lock = threading.RLock()

DEFAULT_STATE = {
    "secret_key": None,
    "users": {},                 # name -> {"hash": ..., "role": viewer|operator|admin, "totp"?: {...}}
    "twofactor_policy": "off",   # off | admins | all: who must use two-factor sign-in (twofactor.py)
    "librenms_url": "",
    "librenms_token": "",
    "librenms_verify_tls": True,
    "source_token": None,
    "previous_source": None,     # Oxidized's source: section before "Point at this panel", as YAML text (keeps tags)
    "rules": {"include_groups": [], "exclude_os": [], "exclude_hosts": [], "group_rules": [],
              "name_by": "display",
              "tag_rules": [],              # [{"field","regex","tag"}]: every matching rule adds its tag
              "lnms_group_tags": False,     # each LibreNMS device group is also a tag
              "os_map": {}},                # LibreNMS OS (lower case) -> Oxidized model, e.g. edgeosolt -> edgeos   # device name in Oxidized: LibreNMS "display" name, "sysname" or "hostname"
    "extra_devices": [],         # [{"hostname", "ip", "model", "group"}] not in LibreNMS
    "overrides": {},             # LibreNMS hostname (older: device name) -> {"name","username","password","ssh_port",
                                 #   "enable","ssh_proxy","model","group"}
    "push_creds": {"default": {}, "models": {}, "groups": {}},   # write-capable account for command runs
    "presets": {},               # name -> {"command": ..., "mode": "script"|"lines", "description": ...,
                                 #   "schedule": {...} (optional, see schedules.py)}
    "binary": {"schedule": None,  # scheduled RouterOS binary backups (schedules.run_binary_due), kept outside git
               "keep": 7,         #   newest files kept per device
               "password": ""},   #   encrypts them (RouterOS asks for it on load); stored like the account passwords
    "edgeos_wide": True,         # model/edgeos.rb patch: wide terminal so long prompts don't cut backups short
    "stale_hours": 48,           # warn when a device has had no good backup for this long (0 = off), health.py
    "checks": [],                # config checks: [{"id","name","kind": present|absent,"pattern","regex","models",
                                 #   "groups","tags","enabled","notes"}], health.py
    "github_remote": "",
    "github_auto": False,        # the panel pushes to github_remote (files get .rsc/.txt), see ghsync.py
    "github_synced": "",         # Oxidized repository refs at the last good push
    "github_last": None,
    "notify": {
        "events": {"fail": True, "recover": True, "change": True, "stale": True, "check": True, "job": True},
        "include_diff": True,
        "email": {"enabled": False, "host": "", "port": 587, "security": "starttls", "username": "",
                  "password": "", "sender": "", "to": []},
        "webhook": {"enabled": False, "url": ""},
        "telegram": {"enabled": False, "token": "", "chat_id": ""},
        "kuma": {"enabled": False, "url": ""},
        "panel_url": "",            # e.g. https://backups.example.com: messages link to the device or job page
    },
}


# --------------------------------------------------------------------------- state

def _merge(defaults, saved):
    out = copy.deepcopy(defaults)
    for k, v in (saved or {}).items():
        if isinstance(out.get(k), dict) and isinstance(v, dict) and k not in ("users", "overrides", "presets"):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load_state():
    with _lock:
        saved = {}
        if os.path.exists(STATE_FILE):
            with open(STATE_FILE) as f:
                saved = json.load(f)
        st = _merge(DEFAULT_STATE, saved)
        # v1 stored a single admin password hash
        if st.get("admin_hash") and not st["users"]:
            st["users"] = {"admin": {"hash": st["admin_hash"], "role": "admin"}}
        st.pop("admin_hash", None)
        return st


def save_state(st):
    with _lock:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(st, f, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, STATE_FILE)


REVOKED_FILE = os.path.join(DATA_DIR, "logged-out.json")
SESSION_HOURS = 12
_revoked_lock = threading.Lock()


def _revoked():
    try:
        with open(REVOKED_FILE) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def revoke_session(sid):
    """Log out one login for good: the session is a signed browser cookie, so clearing it in the browser isn't
    enough if it was copied. Kept until the login would have expired anyway."""
    if not sid:
        return
    with _revoked_lock:
        now = time.time()
        d = {k: v for k, v in _revoked().items() if v > now}
        d[sid] = now + SESSION_HOURS * 3600 + 600
        tmp = REVOKED_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(d, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, REVOKED_FILE)


def needs_twofactor_setup(st, user):
    """True when the policy requires two-factor sign-in for this user and it isn't set up yet."""
    import twofactor
    return bool(user) and not user.get("totp") and \
        twofactor.required_for(st.get("twofactor_policy", "off"), user.get("role"))


def session_matches(sess, user):
    """A login is valid while the user exists, its password hasn't been changed or reset since, and it wasn't
    logged out (a copy of a logged-out session cookie is refused)."""
    if not user or sess.get("sv", "") != user.get("sv", ""):
        return False
    sid = sess.get("sid")
    return not sid or sid not in _revoked()


def update_state(fn):
    """Load, change and save the state under the lock. fn(state) may return a value."""
    with _lock:
        st = load_state()
        result = fn(st)
        save_state(st)
        return result


def audit(user, ip, action, detail=""):
    os.makedirs(DATA_DIR, exist_ok=True)
    line = json.dumps({"at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "user": user, "ip": ip,
                       "action": action, "detail": str(detail)[:500]})
    with _lock, open(AUDIT_FILE, "a") as f:
        f.write(line + "\n")


def read_audit(limit=500):
    try:
        with open(AUDIT_FILE) as f:
            lines = f.readlines()[-limit:]
    except FileNotFoundError:
        return []
    return [json.loads(x) for x in reversed(lines) if x.strip()]


# --------------------------------------------------------------------------- oxidized REST

def ox(path, method="GET", timeout=15):
    r = requests.request(method, OX_URL + path, timeout=timeout)
    r.raise_for_status()
    return r


_FRAC_RE = re.compile(r"(\.\d{6})\d+")
_OFFSET_RE = re.compile(r"\s*([+-]\d{2}):?(\d{2})$")


def local_time(s):
    """A timestamp from Oxidized ("2026-12-23 17:00:00 UTC"), git ("2026-12-23T17:00:00+00:00") or Docker
    ("...T17:00:00.123456789Z") shown in the panel's time zone (the TZ environment variable) as
    "YYYY-MM-DD HH:MM:SS". Anything it can't read comes back unchanged."""
    s = str(s or "").strip()
    if not s:
        return ""
    t = _FRAC_RE.sub(r"\1", s)
    t = re.sub(r"\s*(UTC|Z)$", "+00:00", t)
    t = _OFFSET_RE.sub(r"\1:\2", t)                  # "+0000" or " +00:00" -> "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(t)
    except ValueError:
        return s
    if dt.tzinfo is None:
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def tz_name():
    return os.environ.get("TZ") or time.strftime("%Z") or "UTC"


def ox_nodes_raw():
    nodes = ox("/nodes.json").json()
    for n in nodes:
        last = n.get("last") or {}
        n["_status"] = last.get("status") or n.get("status") or "never"
        n["_end"] = local_time(last.get("end"))
        n["_time"] = last.get("time")
        n["_full"] = n.get("full_name") or n.get("name")
    nodes.sort(key=lambda n: (n["_status"] == "success", n["name"]))
    return nodes


def ox_next(name):
    ox("/node/next/" + quote(name, safe=""))


# --------------------------------------------------------------------------- git repo

def git(repo, *args, timeout=30, env=None):
    return subprocess.run(["git", "-c", "safe.directory=*", "--git-dir", repo, *args],
                          capture_output=True, text=True, timeout=timeout, env=env)


def repos():
    return sorted(p for p in glob.glob(os.path.join(OX_DIR, "*.git")) if os.path.isdir(p))


def locate(name, group=None):
    candidates = ([f"{group}/{name}"] if group else []) + [name]
    for repo in repos():
        for path in candidates:
            if git(repo, "cat-file", "-e", f"HEAD:{path}").returncode == 0:
                return repo, path
    return None, None


def _when(iso):
    """A git ISO date as a comparable UTC timestamp (0 when missing or unreadable)."""
    try:
        return datetime.datetime.fromisoformat(iso).timestamp()
    except (TypeError, ValueError):
        return 0.0


def _file_group(repo, path):
    """The group a config file belongs to: its folder (one repository for all groups) or, with a repository per
    group, the repository's name; "" for a file outside any group."""
    if "/" in path:
        return path.rsplit("/", 1)[0]
    base = os.path.basename(repo)[:-4]
    return base if len(repos()) > 1 else ""


def locate_all(name, group=None, others=()):
    """Every file in git that has held this device's config, newest home first: [(repo, path)].

    Oxidized stores a device in a group as group/name (or in the group's own repository) and never moves a file,
    so after a group change the old versions stay in the old file. The first entry is the file for the current
    group if it has a backup yet, else the most recently changed one. others: the groups of other listed devices
    with the same name; when there are any, an old file could be either's, so only this group's own file counts."""
    found = []
    for repo in repos():
        out = git(repo, "log", "--format=", "--name-only").stdout
        for p in dict.fromkeys(x.strip() for x in out.splitlines()):
            if p and p.rsplit("/", 1)[-1] == name:
                found.append((repo, p))
    if not found:
        return []
    mine = {(r, p) for r, p in found
            if (p == f"{group}/{name}") or (p == name and (not group or os.path.basename(r) == f"{group}.git"
                                                         or len(repos()) == 1))}
    if others:       # another listed device has this name too: an old file could be either's, so use only our own
        found = [f for f in found if f in mine]
    last = {f: _when(git(f[0], "log", "-1", "--format=%cI", "--", f[1]).stdout.strip()) for f in found}
    found.sort(key=lambda f: last[f], reverse=True)
    found.sort(key=lambda f: f not in mine or git(f[0], "cat-file", "-e", f"HEAD:{f[1]}").returncode != 0)
    return found


def history_all(locs, limit=200):
    """History across all of a device's files (locate_all), newest first; each row also has repo, path and
    group (the group it was saved under)."""
    rows, seen = [], set()
    for repo, path in locs:
        for r in history(repo, path, limit):
            if r["oid"] in seen:      # the same commit reached through a second file or repository: list it once
                continue
            seen.add(r["oid"])
            r.update(repo=repo, path=path, group=_file_group(repo, path))
            rows.append(r)
    rows.sort(key=lambda r: _when(r["iso"]), reverse=True)
    return rows[:limit]


def version_file(locs, oid):
    """(repo, path) of the device file that commit oid saved, or (None, None) if it saved none of them."""
    for repo, path in locs:
        if git(repo, "cat-file", "-e", f"{oid}^{{commit}}").returncode == 0:
            touched = git(repo, "show", "--format=", "--name-only", oid).stdout.splitlines()
            if path in touched:
                return repo, path
    return None, None


def split_full(full):
    return full.split("/")[-1], (full.split("/")[0] if "/" in full else None)


def history(repo, path, limit=200):
    # --diff-filter=AMRCT (not D): a commit that removed the file (a left-behind file cleaned up on Changes) is no version
    out = git(repo, "log", f"-{limit}", "--diff-filter=AMRCT", "--format=%H%x09%aI%x09%s", "--", path).stdout
    rows = []
    for line in out.splitlines():
        oid, date, subject = (line.split("\t", 2) + ["", ""])[:3]
        rows.append({"oid": oid, "short": oid[:8], "date": local_time(date), "iso": date, "subject": subject})
    return rows


def recent_changes(limit=200):
    """Newest config changes across all repos: [{oid, date, repo, path}]."""
    rows = []
    for repo in repos():
        out = git(repo, "log", f"-{limit}", "--format=@@%H%x09%aI", "--name-only").stdout
        oid = date = None
        for line in out.splitlines():
            if line.startswith("@@"):
                oid, date = line[2:].split("\t", 1)
            elif line.strip() and oid:
                rows.append({"oid": oid, "date": local_time(date), "repo": os.path.basename(repo),
                             "path": line.strip()})
    rows.sort(key=lambda r: r["date"], reverse=True)
    return rows[:limit]


OID_RE = re.compile(r"^[0-9a-f]{7,40}$")
_git_write_lock = threading.Lock()


def _squash(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def orphan_files(nodes):
    """Files in Oxidized's repositories that belong to no current device: left behind when a device is renamed or
    removed (Oxidized never deletes a file). [{repo, path, date, guess}], guess = the current device it most likely
    belonged to, or "". Needs Oxidized's current device list: with none, nothing is listed (all would look
    orphaned)."""
    if not nodes:
        return []
    current, by_squash = set(), {}
    for n in nodes:
        name, group = n.get("name") or "", n.get("group")
        current |= {name, f"{group}/{name}" if group else name, n.get("full_name") or name}
        by_squash.setdefault(_squash(name), name)
    out = []
    for repo in repos():
        ls = git(repo, "ls-tree", "-r", "--name-only", "HEAD")
        if ls.returncode != 0:
            continue
        for path in ls.stdout.splitlines():
            if path in current:
                continue
            date = git(repo, "log", "-1", "--format=%aI", "--", path).stdout.strip()
            out.append({"repo": os.path.basename(repo), "path": path, "date": local_time(date) if date else "",
                        "guess": by_squash.get(_squash(path.rsplit("/", 1)[-1]), "")})
    out.sort(key=lambda r: (r["repo"], r["path"].lower()))
    return out


def remove_files(repo_name, paths, who):
    """Remove files from an Oxidized repository with one commit, so every earlier version stays in its history.
    Oxidized builds each new commit on the current HEAD, so the files stay removed. Returns the new commit id."""
    repo = next((r for r in repos() if os.path.basename(r) == repo_name), None)
    if not repo or not paths:
        raise ValueError("Nothing to remove.")
    with _git_write_lock:
        ref = git(repo, "symbolic-ref", "-q", "HEAD").stdout.strip() or "HEAD"
        old = git(repo, "rev-parse", "--verify", "HEAD").stdout.strip()
        if not old:
            raise RuntimeError("The repository has no commits yet.")
        tmp_index = os.path.join(DATA_DIR, f"remove-files.{os.getpid()}.index")
        tmp_tree = os.path.join(DATA_DIR, f"remove-files.{os.getpid()}.tree")   # empty: git wants a work tree here
        os.makedirs(tmp_tree, exist_ok=True)
        env = {**os.environ, "GIT_INDEX_FILE": tmp_index, "GIT_WORK_TREE": tmp_tree,
               "GIT_AUTHOR_NAME": "Oxidized Panel", "GIT_AUTHOR_EMAIL": "oxidized@localhost",
               "GIT_COMMITTER_NAME": "Oxidized Panel", "GIT_COMMITTER_EMAIL": "oxidized@localhost"}
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            for args in (["read-tree", old], ["update-index", "--force-remove", "--", *paths]):
                r = git(repo, *args, env=env)
                if r.returncode:
                    raise RuntimeError(r.stderr.strip() or "git " + args[0] + " failed")
            tree = git(repo, "write-tree", env=env).stdout.strip()
            msg = (f"Remove {len(paths)} file(s) that belong to no current device (by {who} in the panel)\n\n" +
                   "\n".join(f"- {p}" for p in paths) + "\n")
            new = subprocess.run(["git", "-c", "safe.directory=*", "--git-dir", repo, "commit-tree", tree, "-p", old],
                                 input=msg, capture_output=True, text=True, timeout=30, env=env).stdout.strip()
            if not new:
                raise RuntimeError("Could not make the commit.")
            # only if HEAD hasn't moved meanwhile (Oxidized saving a backup): no change of Oxidized's is lost
            r = git(repo, "update-ref", "-m", "panel: remove files", ref, new, old)
            if r.returncode:
                raise RuntimeError("Oxidized saved a backup at the same moment; nothing was removed. Try again.")
        finally:
            if os.path.exists(tmp_index):
                os.remove(tmp_index)
            shutil.rmtree(tmp_tree, ignore_errors=True)
        for root, dirs, files in os.walk(repo):          # new objects belong to Oxidized, which writes here next
            for p in [root] + [os.path.join(root, x) for x in files + dirs]:
                try:
                    os.lchown(p, OX_UID, OX_UID)
                except OSError:
                    pass
    return new


# --------------------------------------------------------------------------- oxidized config file

class TaggedStr(str):
    """A YAML scalar with a tag the panel doesn't interpret (e.g. Oxidized's `delimiter: !ruby/regexp /:/`): used as
    a plain string, written back with its tag."""
    tag = None


class TaggedList(list):
    tag = None


class TaggedDict(dict):
    tag = None


def _tagged(cls, tag, value):
    v = cls(value)
    v.tag = tag
    return v


class _KeepTagsLoader(yaml.SafeLoader):
    """SafeLoader that keeps unknown tags (such as Ruby's) instead of failing, so the forms can edit configs that
    contain them. It still builds only strings, lists and dicts."""


def _construct_tagged(loader, suffix, node):
    tag = node.tag
    if isinstance(node, yaml.ScalarNode):
        return _tagged(TaggedStr, tag, loader.construct_scalar(node))
    if isinstance(node, yaml.SequenceNode):
        return _tagged(TaggedList, tag, loader.construct_sequence(node, deep=True))
    return _tagged(TaggedDict, tag, loader.construct_mapping(node, deep=True))


_KeepTagsLoader.add_multi_constructor("!", _construct_tagged)
_KeepTagsLoader.add_multi_constructor("tag:", lambda loader, suffix, node: _construct_tagged(loader, suffix, node))


class _KeepTagsDumper(yaml.SafeDumper):
    pass


_KeepTagsDumper.add_representer(TaggedStr, lambda d, v: d.represent_scalar(v.tag, str(v)))
_KeepTagsDumper.add_representer(TaggedList, lambda d, v: d.represent_sequence(v.tag, list(v)))
_KeepTagsDumper.add_representer(TaggedDict, lambda d, v: d.represent_mapping(v.tag, dict(v)))


def _tags_of(x, path="", out=None):
    """{path: tag} for every tagged value, to check that a save keeps them all."""
    out = {} if out is None else out
    if isinstance(x, (TaggedStr, TaggedList, TaggedDict)):
        out[path] = x.tag
    if isinstance(x, dict):
        for k, v in x.items():
            _tags_of(v, f"{path}/{k}", out)
    elif isinstance(x, list):
        for i, v in enumerate(x):
            _tags_of(v, f"{path}/{i}", out)
    return out


def dump_keep_tags(data):
    return yaml.dump(data, Dumper=_KeepTagsDumper, default_flow_style=False, sort_keys=False, allow_unicode=True)


def load_keep_tags(text):
    return yaml.load(text, Loader=_KeepTagsLoader)  # noqa: S506 - SafeLoader subclass


def read_config_text():
    with open(CONFIG_FILE) as f:
        return f.read()


def load_config():
    """Returns (dict or None, error or None). A None dict means structured editing is unavailable."""
    try:
        text = read_config_text()
    except FileNotFoundError:
        return None, f"{CONFIG_FILE} not found. Is the Oxidized config folder mounted at {OX_DIR}?"
    try:
        return yaml.load(text, Loader=_KeepTagsLoader) or {}, None  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as e:
        return None, f"The config is not valid YAML: {e}"


def backup_config():
    if not os.path.exists(CONFIG_FILE):
        return
    bdir = os.path.join(DATA_DIR, "config-backups")
    os.makedirs(bdir, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    dst = os.path.join(bdir, f"config.{stamp}")
    shutil.copy2(CONFIG_FILE, dst)
    os.chmod(dst, 0o600)
    for old in sorted(glob.glob(os.path.join(bdir, "config.*")))[:-BACKUP_KEEP]:
        os.remove(old)


def own(path, mode):
    os.chmod(path, mode)
    try:
        os.chown(path, OX_UID, OX_UID)
    except PermissionError:
        pass


def write_config_text(text):
    yaml.load(text, Loader=_KeepTagsLoader)  # raises on invalid YAML  # noqa: S506
    with _lock:
        backup_config()
        tmp = CONFIG_FILE + ".panel-tmp"
        with open(tmp, "w") as f:
            f.write(text)
        own(tmp, 0o600)
        os.replace(tmp, CONFIG_FILE)


def save_config(cfg):
    text = "---\n" + yaml.dump(cfg, Dumper=_KeepTagsDumper, default_flow_style=False, sort_keys=False,
                                allow_unicode=True)
    back = yaml.load(text, Loader=_KeepTagsLoader)  # noqa: S506
    if back != cfg or _tags_of(back) != _tags_of(cfg):
        raise ValueError("config did not survive a YAML round trip; not saved")
    write_config_text(text)


def dig(d, *keys, default=None):
    for k in keys:
        if not isinstance(d, dict) or k not in d:
            return default
        d = d[k]
    return d


def put(d, value, *keys):
    for k in keys[:-1]:
        if not isinstance(d.get(k), dict):
            d[k] = {}
        d = d[k]
    d[keys[-1]] = value


def _layer(x):
    return x if isinstance(x, dict) else {}


def resolve_access(cfg, st, name, model, group, kind="backup"):
    """Effective login for a device: node override > group > model > default, as Oxidized resolves it.

    kind="backup" uses Oxidized's (read-only) credentials; kind="push" uses the panel's command account.
    SSH port, enable secret and jump host always come from the Oxidized config plus the device override.
    """
    cfg = cfg or {}
    model_l = (model or "").lower()
    ox_layers = [cfg, _layer(_layer(cfg.get("models")).get(model_l)), _layer(_layer(cfg.get("groups")).get(group))]
    user = pw = None
    vars_ = {}
    for layer in ox_layers:
        user = layer.get("username") or user
        pw = layer.get("password") or pw
        vars_.update({k: v for k, v in _layer(layer.get("vars")).items() if v not in (None, "")})
    ov = _layer(st["overrides"].get(override_key(st, name)))
    if kind == "push":
        pc = st["push_creds"]
        user = pw = None
        for layer in (_layer(pc.get("default")), _layer(_layer(pc.get("models")).get(model_l)),
                      _layer(_layer(pc.get("groups")).get(group))):
            user = layer.get("username") or user
            pw = layer.get("password") or pw
    else:
        user = ov.get("username") or user
        pw = ov.get("password") or pw
    for k in SOURCE_VARS:
        if ov.get(k) not in (None, ""):
            vars_[k] = ov[k]
    return {"username": user, "password": pw, "vars": vars_}


# --------------------------------------------------------------------------- docker

class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout=30):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


def docker(method, path, timeout=30):
    c = _UnixHTTP(DOCKER_SOCK, timeout=timeout)
    try:
        c.request(method, path)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def demux_logs(raw):
    if len(raw) >= 8 and raw[0] in (0, 1, 2) and raw[1:4] == b"\x00\x00\x00":
        out, i = [], 0
        while i + 8 <= len(raw):
            size = int.from_bytes(raw[i + 4:i + 8], "big")
            out.append(raw[i + 8:i + 8 + size])
            i += 8 + size
        raw = b"".join(out)
    return raw.decode("utf-8", "replace")


def reload_devices():
    """Tell Oxidized to re-read its device list. If it isn't answering, which on a new install means it's waiting
    for its first device, restart its container so it starts with the new list. Returns "reloaded" or
    "restarted"; raises if neither works."""
    try:
        ox("/reload", timeout=10)
        return "reloaded"
    except requests.ConnectionError:
        restart_oxidized()
        return "restarted"


def oxidized_waiting():
    """True while Oxidized is down only because it has no devices yet: its crash report says so."""
    try:
        with open(os.path.join(OX_DIR, "crash")) as f:
            return "no usable nodes" in f.read()
    except OSError:
        return False


# Oxidized loads <config>/model/<name>.rb instead of its own model when the file exists. This one loads Oxidized's
# own EdgeOS model and only asks for a wide terminal: at the default 80 columns a long prompt plus
# "show configuration commands | no-more" wraps, the redrawn line looks like a prompt, and the backup stops after
# "show version" (seen on UFiber OLTs with long hostnames).
PATCH_MARK = "# Written by Oxidized Panel"
MODEL_PATCHES = {
    "edgeos": PATCH_MARK + """ (Settings: "Wide terminal for EdgeOS and UFiber OLTs"). Changes to this
# file are overwritten; to use your own edgeos.rb, turn that setting off first.
# Loads Oxidized's own EdgeOS model, then asks for a 1000-column terminal so a long prompt plus a command never
# wraps (a wrapped line can look like the prompt and cut the backup short).
require File.join(Oxidized::Config::MODEL_DIR, 'edgeos.rb')

class Edgeos
  cfg :ssh do
    pty_options(chars_wide: 1000)
  end
end
""",
}


def sync_model_patches(st=None):
    """Write or remove the panel's model patches to match the settings. A model file the panel didn't write is
    never touched. Returns (changed, notes): changed means Oxidized must restart to use it."""
    st = st or load_state()
    want = {"edgeos": bool(st.get("edgeos_wide", True))}
    changed, notes = False, []
    mdir = os.path.join(OX_DIR, "model")
    for name, on in want.items():
        path = os.path.join(mdir, name + ".rb")
        try:
            with open(path) as f:
                cur = f.read()
        except FileNotFoundError:
            cur = None
        except OSError as e:
            notes.append(f"{path}: {e}")
            continue
        if cur is not None and not cur.startswith(PATCH_MARK):
            if on:
                notes.append(f"model/{name}.rb is your own, so the panel leaves it as it is.")
            continue
        if on and cur != MODEL_PATCHES[name]:
            if not os.path.isdir(OX_DIR):
                continue
            os.makedirs(mdir, exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w") as f:
                f.write(MODEL_PATCHES[name])
            own(tmp, 0o644)
            os.replace(tmp, path)
            changed = True
        elif not on and cur is not None:
            os.remove(path)
            changed = True
    return changed, notes


def restart_oxidized():
    status, body = docker("POST", f"/containers/{OX_CONTAINER}/restart?t=10", timeout=60)
    if status not in (204, 200):
        raise RuntimeError(f"Docker returned {status}: {body[:200]!r}")


# --------------------------------------------------------------------------- librenms + node source

def librenms_get(st, path):
    if not st["librenms_url"] or not st["librenms_token"]:
        raise RuntimeError("LibreNMS URL and token are not set (Source & filters page).")
    r = requests.get(st["librenms_url"].rstrip("/") + "/api/v0/" + path,
                     headers={"X-Auth-Token": st["librenms_token"]},
                     timeout=30, verify=st["librenms_verify_tls"])
    r.raise_for_status()
    return r.json()


def compute_nodes(st, cfg=None):
    """Every candidate device (LibreNMS + extra devices) with the include/exclude decision and its Oxidized entry."""
    rules = st["rules"]
    offered, devices = [], []
    if st["librenms_url"] and st["librenms_token"]:
        offered = librenms_get(st, "oxidized")
        devices = librenms_get(st, "devices").get("devices", [])
    by_host = {d.get("hostname"): d for d in devices}

    members = {}                    # LibreNMS device group -> device ids, fetched only when needed
    wanted_groups = set(rules["include_groups"]) if offered else set()
    if rules.get("lnms_group_tags") and offered:
        wanted_groups |= {g.get("name") for g in librenms_get(st, "devicegroups").get("groups", []) if g.get("name")}
    for g in wanted_groups:
        try:
            data = librenms_get(st, "devicegroups/" + quote(g, safe=""))
        except Exception:  # noqa: BLE001
            if g in rules["include_groups"]:
                raise           # never guess which devices an include filter covers
            data = {}           # tag-only group: LibreNMS answers 404 for a group with no devices
        members[g] = {d.get("device_id") for d in data.get("devices", [])}
    include_ids = None
    if rules["include_groups"] and offered:
        include_ids = set().union(*(members.get(g, set()) for g in rules["include_groups"]))
    tag_rx = []
    for tr in rules.get("tag_rules", []):
        try:
            tag_rx.append((tr["field"], re.compile(tr["regex"], re.I), tr["tag"]))
        except re.error:
            continue

    exclude_hosts = {h.strip().lower() for h in rules["exclude_hosts"] if h.strip()}
    exclude_os = {o.lower() for o in rules["exclude_os"]}
    os_map = {str(k).lower(): str(v) for k, v in (rules.get("os_map") or {}).items() if k and v}
    compiled = []
    for gr in rules["group_rules"]:
        try:
            compiled.append((gr["field"], re.compile(gr["regex"], re.I), gr["group"]))
        except re.error:
            continue

    candidates = [(n, "librenms") for n in offered]
    wanted = {}
    for n in offered:
        s = safe_name(preferred_name(by_host.get(n.get("hostname"), {}), n, rules.get("name_by")))
        if s:
            wanted.setdefault(s.lower(), []).append(n.get("hostname"))
    candidates += [({"hostname": e["hostname"], "ip": e.get("ip") or e["hostname"], "os": e.get("model", ""),
                     "group": e.get("group") or None}, "manual") for e in st["extra_devices"]]
    result = []
    for n, origin in candidates:
        host = n.get("hostname", "")
        d = by_host.get(host, {})
        auto = host
        if origin == "librenms":
            s = safe_name(preferred_name(d, n, rules.get("name_by")))
            if s and len(wanted.get(s.lower(), [])) == 1:       # duplicates and blanks keep the hostname/IP
                auto = s
        # Settings are stored under the LibreNMS hostname, which never changes; older ones under the device name.
        ov_key = host if host in st["overrides"] else (auto if auto in st["overrides"] else host)
        ov = _layer(st["overrides"].get(ov_key))
        name = safe_name(ov.get("name") or "") or auto
        src_os = n.get("os") or ""
        mapped = os_map.get(src_os.lower())
        facts = {"hostname": host, "sysname": d.get("sysName") or "", "os": ov.get("model") or mapped or src_os,
                 "src_os": src_os, "os_by": "device" if ov.get("model") else ("map" if mapped else "source"),
                 "ip": n.get("ip") or host, "hardware": d.get("hardware") or "", "location": d.get("location") or "",
                 "origin": origin, "name": name, "display": display_name(d, n) if d else ""}
        if {host.lower(), facts["sysname"].lower(), facts["display"].lower(), name.lower()} & exclude_hosts:
            reason = "excluded by name"
        elif origin == "librenms" and {facts["os"].lower(), src_os.lower()} & exclude_os:
            reason = f"OS {src_os or facts['os']} excluded"
        elif origin == "librenms" and include_ids is not None and d.get("device_id") not in include_ids:
            reason = "not in an included LibreNMS group"
        else:
            reason = None
        group = n.get("group") or "default"
        for field, rx, g in compiled:
            if rx.search(str(facts.get(field, ""))):
                group = g
                break
        group = ov.get("group") or group
        # Names and groups become file and folder names in Oxidized's repository: never pass on one that would
        # point outside it ("..", "a/b", ...). Safe ones come through unchanged.
        group = safe_name(group).lstrip("-") or "default"
        name = safe_name(name).lstrip("-")
        if not name:
            name, reason = safe_name(host) or "unnamed", reason or "its name can't be used as a file name"
        # "hostname" is what Oxidized's source map reads as the device name; the connection uses "ip".
        tags = {norm_tag(x) for x in ov.get("tags") or []}
        tags |= {tag for field, rx, tag in tag_rx if rx.search(str(facts.get(field, "")))}
        if rules.get("lnms_group_tags") and d.get("device_id") is not None:
            tags |= {norm_tag(g) for g, ids in members.items() if d["device_id"] in ids}
        tags.discard("")
        facts["tags"] = sorted(tags)
        # "_key" and "_tags" are ignored by Oxidized; the panel uses them for renamed devices and tags.
        node = {"hostname": name, "ip": facts["ip"], "os": facts["os"], "group": group, "_key": ov_key,
                "_tags": facts["tags"],
                # also ignored by Oxidized: the model this device gets without its own setting, for the device page
                "_default_os": mapped or src_os}
        if cfg is not None:
            acc = resolve_access(cfg, st, ov_key, facts["os"], group)
            node.update({"username": acc["username"], "password": acc["password"]})
            for k in SOURCE_VARS:
                if k in acc["vars"]:
                    node[k] = acc["vars"][k]
        result.append({"node": node, "facts": facts, "excluded": reason, "override": bool(ov), "auto": auto,
                       "custom": name != auto})
    _dedupe_names(result)
    result.sort(key=lambda r: (r["excluded"] is not None, r["facts"]["sysname"] or r["facts"]["hostname"]))
    return result


def _dedupe_names(result):
    """Two devices can't share a name (they'd share a config file): custom names give way first, then the IP."""
    for step in ("custom", "all"):
        seen = {}
        for r in result:
            seen.setdefault(r["node"]["hostname"].lower(), []).append(r)
        for group in seen.values():
            if len(group) < 2:
                continue
            for r in group:
                if step == "all" or r["custom"]:
                    r["node"]["hostname"] = r["auto"] if step == "custom" else r["facts"]["hostname"]
                    r["custom"] = False
                    r["name_clash"] = True
    for r in result:
        r["facts"]["name"] = r["node"]["hostname"]


_TEMPLATE_RE = re.compile(r"\{\{\s*\$(\w+)\s*\}\}")


def display_name(d, n=None):
    """LibreNMS's display name: the device's own "display" field (text or a template such as
    "{{ $sysName }}"), else LibreNMS's default, which is the sysName or, without one, the hostname."""
    host = d.get("hostname") or (n or {}).get("hostname") or ""
    values = {"hostname": host, "sysName": d.get("sysName") or "", "sysName_fallback": d.get("sysName") or host,
              "ip": d.get("ip") or (n or {}).get("ip") or ""}
    disp = (d.get("display") or "").strip()
    if disp:
        disp = _TEMPLATE_RE.sub(lambda m: str(values.get(m.group(1), "")), disp).strip()
    return disp or values["sysName_fallback"]


def preferred_name(d, n, name_by):
    if name_by == "display":
        return display_name(d, n)
    if name_by == "sysname":
        return d.get("sysName") or ""
    return ""


def norm_tag(s):
    """Tags are lower case with '-' for spaces: "Network Devices" -> "network-devices"."""
    return re.sub(r"[^a-z0-9._-]+", "-", str(s).lower()).strip("-.")[:60]


def refresh_source_cache(st=None):
    """Recompute the node list and save it, as Oxidized's next fetch would. Returns the nodes."""
    st = st or load_state()
    cfg, _ = load_config()
    nodes = [r["node"] for r in compute_nodes(st, cfg) if not r["excluded"]]
    write_source_cache(nodes)
    return nodes


def tags_by_name():
    """Device name -> tags, from the last node list served to Oxidized (or saved by refresh_source_cache)."""
    return {n["hostname"]: n.get("_tags", []) for n in cached_source() or [] if n.get("hostname")}


def tag_items():
    """[[tag, "N devices"], ...] for tag suggestions, most used first."""
    counts = {}
    for tags in tags_by_name().values():
        for t in tags:
            counts[t] = counts.get(t, 0) + 1
    return [[t, f"{n} device{'s' if n != 1 else ''}"] for t, n in sorted(counts.items(), key=lambda x: (-x[1], x[0]))]


def override_key(st, name):
    """Where a device's own settings are stored: its LibreNMS hostname if known, else its Oxidized name."""
    if name in st["overrides"]:
        return name
    for n in cached_source() or []:
        if n.get("hostname") == name and n.get("_key"):
            return n["_key"]
    return name


def safe_name(s):
    """A device name that is safe as a git file name on Linux and Windows: spaces and most punctuation stay;
    / \\ : * ? " < > | and control characters become '-'; no leading/trailing spaces or dots."""
    s = re.sub(r"\s+", " ", str(s))
    s = re.sub(r'[\\/:*?"<>|\x00-\x1f]+', "-", s)
    return s.strip(" .")[:100]


def bad_file_name(s):
    """An error message if s can't be a device name or group as typed: Oxidized uses both as file and folder names
    in its repository (or a group as a repository's name). None when it's fine."""
    s = str(s or "")
    if not s.strip():
        return None
    if safe_name(s) != s or s.startswith("-"):
        return ('can\'t contain / \\ : * ? " < > |, start with "-", or start or end with a space or dot')
    return None


# Oxidized vars the panel can set per device; they reach Oxidized through the http source's vars_map.
LEGACY_SSH_VARS = ("ssh_host_key", "ssh_kex", "ssh_encryption", "ssh_hmac")
SOURCE_VARS = ("ssh_port", "enable", "ssh_proxy") + LEGACY_SSH_VARS
# "Allow older SSH algorithms": modern ones first, so a device that has them still uses them (Oxidized also adds
# every other algorithm it supports after these).
LEGACY_SSH_PRESET = {
    "ssh_host_key": "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256,ssh-rsa",
    "ssh_kex": "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1,"
               "diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1",
    "ssh_encryption": "aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr,aes256-cbc,aes128-cbc,"
                      "3des-cbc",
    "ssh_hmac": "hmac-sha2-512,hmac-sha2-256,hmac-sha1",
}
ALGO_LIST_RE = re.compile(r"^[A-Za-z0-9@._+-]+(,\s*[A-Za-z0-9@._+-]+)*$")


def panel_source_config(token):
    return {"default": "http", "http": {
        "url": PANEL_SOURCE_URL,
        "map": {"name": "hostname", "ip": "ip", "model": "os", "group": "group",
                "username": "username", "password": "password"},
        "vars_map": {k: k for k in SOURCE_VARS},
        "headers": {"X-Auth-Token": token}}}


STARTER_DEFAULTS = {
    "rest": "0.0.0.0:8888",                    # the panel reaches Oxidized's API over Docker's network
    "interval": 3600,
    "vars": {"remove_secret": True},           # keep passwords and keys out of the saved configs
    "output": {"default": "git", "git": {"single_repo": True, "user": "Oxidized", "email": "oxidized@localhost",
                                         "repo": OX_HOME_DIR + "/configs.git"}},
}


def needs_starter(cfg):
    """A new install: no config yet, or only what Oxidized writes on its own first start (a `source:` without a
    `default:`, pointing at a router.db that doesn't exist). A source someone chose is never replaced."""
    if cfg is None:
        return not os.path.exists(CONFIG_FILE)
    src = cfg.get("source")
    if not isinstance(src, dict) or not src:
        return True
    if src.get("default") or set(src) - {"csv"}:
        return False                     # someone chose a source
    # Only `csv:` without `default:`. Oxidized uses CSV then, so this is a real source if its file exists. Replace it
    # only when the file is missing from this folder and Oxidized has never saved a config.
    local = to_local(str(dig(src, "csv", "file", default="") or ""))
    return bool(local) and not os.path.exists(local) and not any_history()


def to_local(path):
    """A path as Oxidized sees it -> the same path inside the panel, or None if it's outside Oxidized's folder."""
    path = (path or "").strip()
    for base in (OX_HOME_DIR, "~/.config/oxidized"):
        if path == base:
            return OX_DIR
        if path.startswith(base + "/"):
            return os.path.join(OX_DIR, path[len(base) + 1:])
    return None


def any_history():
    return any(git(r, "rev-parse", "-q", "--verify", "HEAD").returncode == 0 for r in repos())


def _api_port():
    from urllib.parse import urlsplit
    try:
        return urlsplit(OX_URL).port or 80
    except ValueError:
        return 8888


def setup_problems(cfg=None):
    """What stops the panel from working fully with this Oxidized, for the Service page's Setup check.
    [{"id", "text", "fix"}]: fix is a short description of what Fix these does, or "" if it's for you to do."""
    if cfg is None:
        cfg, err = load_config()
        if cfg is None:
            if not os.path.exists(CONFIG_FILE) and needs_starter(None):
                return []                # a new install: the starter config comes on the next check
            return [{"id": "config", "text": err or "Oxidized's config can't be read.", "fix": ""}]
    out = []
    port = _api_port()
    rest = cfg.get("rest", "127.0.0.1:8888")     # Oxidized's own default when the line is missing
    host = str(rest).rsplit(":", 1)[0].strip("[]") if rest else ""
    rport = str(rest).rsplit(":", 1)[-1] if rest and ":" in str(rest) else ""
    if not rest or host in ("127.0.0.1", "localhost", "::1") or rport != str(port):
        shown = "turned off" if not rest else f"set to {rest}"
        out.append({"id": "rest", "text": f"Oxidized's API (rest:) is {shown}, so the panel can't reach it at "
                    f"{OX_URL}.", "fix": f"set rest: 0.0.0.0:{port}"})
    output = cfg.get("output") if isinstance(cfg.get("output"), dict) else {}
    default_out = output.get("default", "file")
    if default_out != "git":
        out.append({"id": "git", "text": f"Oxidized saves configs as {default_out} output, not git. History, Changes, "
                    "Search, Compare, diffs and the GitHub push need git.",
                    "fix": "switch to git output (one repository, configs.git); history starts from the next backup, "
                           "and the old files stay where they are"})
    else:
        repo = str(dig(output, "git", "repo", default="") or "")
        local = to_local(repo)
        if not repo:
            out.append({"id": "repo", "text": "Git output has no repo: path.",
                        "fix": f"set repo: {OX_HOME_DIR}/configs.git"})
        elif local is None:
            name = os.path.basename(repo.rstrip("/")) or "configs.git"
            if os.path.isdir(os.path.join(OX_DIR, name)):
                text = (f"The git repository path ({repo}) points at the old location. The copy of {name} in "
                        "Oxidized's folder is the one to use.")
                fix = f"set repo: {OX_HOME_DIR}/{name}"
            else:
                text = f"The git repository ({repo}) is outside Oxidized's folder, so the panel can't read it."
                fix = (f"set repo: {OX_HOME_DIR}/{name} (it isn't in the folder yet: copy it in first to keep the "
                       "history, or Oxidized starts a new one)")
            out.append({"id": "repo", "text": text, "fix": fix})
        elif os.path.dirname(local.rstrip("/")) != OX_DIR.rstrip("/"):
            out.append({"id": "repo_deep", "text": f"The git repository ({repo}) is in a subfolder; the panel only "
                        f"finds repositories directly in {OX_HOME_DIR}.", "fix": ""})
    src = cfg.get("source") if isinstance(cfg.get("source"), dict) else {}
    kind = src.get("default") or ("csv" if "csv" in src else "")
    if kind == "csv":
        f = str(dig(src, "csv", "file", default="") or "")
        if f and to_local(f) is None:
            name = os.path.basename(f)
            there = os.path.exists(os.path.join(OX_DIR, name))
            if there:
                text = (f"The device list path ({f}) points at the old location. The copy of {name} in Oxidized's "
                        "folder is the one to use.")
            else:
                text = (f"The device list ({f}) is outside Oxidized's folder, so Oxidized can't read it in Docker. "
                        f"Copy {name} into the folder; then it can be fixed here.")
            out.append({"id": "csv", "text": text, "fix": f"set file: {OX_HOME_DIR}/{name}" if there else ""})
    if OX_UID and os.path.isdir(OX_DIR):
        # The folder, its files, and the top of each repository: enough to catch a copy with the wrong owner without
        # reading every git object on each page load. Fix these changes everything.
        check = [OX_DIR] + [os.path.join(OX_DIR, x) for x in os.listdir(OX_DIR)]
        for repo in [x for x in check if x.endswith(".git") and os.path.isdir(x)]:
            check += [os.path.join(repo, x) for x in ("HEAD", "config", "objects", "refs") if os.path.exists(os.path.join(repo, x))]
        wrong = 0
        for p in check:
            try:
                wrong += os.lstat(p).st_uid != OX_UID
            except OSError:
                pass
        if wrong:
            out.append({"id": "owner", "text": f"Some files in Oxidized's folder aren't owned by uid {OX_UID}, the "
                        "user Oxidized runs as, so it can't write to them.",
                        "fix": f"give the folder to uid {OX_UID}"})
    return out


def fix_setup_problems():
    """Apply every fix setup_problems() offers, save the config once and restart Oxidized. Returns what was done."""
    probs = [p for p in setup_problems() if p["fix"]]
    if not probs:
        return []
    done = []
    cfg, _ = load_config()
    changed = False
    for p in probs:
        if cfg is None and p["id"] != "owner":
            continue
        if p["id"] == "rest":
            cfg["rest"] = f"0.0.0.0:{_api_port()}"
        elif p["id"] == "git":
            cfg.setdefault("output", {})
            cfg["output"]["default"] = "git"
            g = cfg["output"].get("git") if isinstance(cfg["output"].get("git"), dict) else {}
            g.setdefault("single_repo", True)
            g.setdefault("user", "Oxidized")
            g.setdefault("email", "oxidized@localhost")
            g["repo"] = OX_HOME_DIR + "/configs.git"
            cfg["output"]["git"] = g
        elif p["id"] == "repo":
            old = str(dig(cfg, "output", "git", "repo", default="") or "")
            put(cfg, f"{OX_HOME_DIR}/{os.path.basename(old.rstrip('/')) or 'configs.git'}", "output", "git", "repo")
        elif p["id"] == "csv":
            put(cfg, f"{OX_HOME_DIR}/{os.path.basename(cfg['source']['csv']['file'])}", "source", "csv", "file")
        elif p["id"] == "owner":
            continue                       # after saving, so the new config file is included
        changed = changed or p["id"] != "owner"
        done.append(p["fix"])
    if changed:
        save_config(cfg)
    if any(p["id"] == "owner" for p in probs) or changed:
        for root, dirs, files in os.walk(OX_DIR):
            for p in [root] + [os.path.join(root, x) for x in files + dirs]:
                try:
                    os.lchown(p, OX_UID, OX_UID)
                except OSError:
                    pass
        if any(p["id"] == "owner" for p in probs):
            done.append(next(p["fix"] for p in probs if p["id"] == "owner"))
    try:
        restart_oxidized()
    except Exception:  # noqa: BLE001, S110 - the Service page shows Oxidized's state
        pass
    audit("-", "-", "setup fixes: " + "; ".join(done))
    return done


def ensure_starter_config(st=None):
    """On a fresh install, make Oxidized's folder writable by Oxidized and give it a config that takes its device
    list from this panel. Oxidized then starts by itself as soon as the panel has a device. Returns True if it
    wrote a config."""
    try:
        if os.path.isdir(OX_DIR) and os.stat(OX_DIR).st_uid == 0 and OX_UID != 0:
            own(OX_DIR, 0o755)                 # Docker made the folder as root; Oxidized couldn't write to it
    except OSError:
        pass
    cfg, _err = load_config()
    if not needs_starter(cfg):
        return False
    st = st or load_state()
    cfg = cfg or {}
    for key, value in STARTER_DEFAULTS.items():
        cfg.setdefault(key, copy.deepcopy(value))
    cfg["source"] = panel_source_config(st["source_token"])
    save_config(cfg)
    try:
        restart_oxidized()
    except Exception:  # noqa: BLE001, S110 - Oxidized also retries on its own
        pass
    audit("-", "-", "starter Oxidized config written")
    return True


def sync_source_config(st=None):
    """Keep Oxidized's source section in step with the panel, when Oxidized takes its devices from it:
    - the key: if Oxidized holds a different one (the panel's data was reset while Oxidized's config was kept, or a
      new key was made), Oxidized gets 401 and stops;
    - vars_map: the per-device settings the panel serves (a config written by an older panel lacks newer ones).
    Fixes what differs and restarts Oxidized. Returns True if it changed anything."""
    cfg, _err = load_config()
    if not cfg or not source_is_panel(cfg):
        return False
    st = st or load_state()
    token = st["source_token"]
    http = cfg["source"]["http"]
    headers = http.get("headers") if isinstance(http.get("headers"), dict) else {}
    vmap = http.get("vars_map") if isinstance(http.get("vars_map"), dict) else {}
    changes = []
    if token and headers.get("X-Auth-Token") != token:
        http["headers"] = {**headers, "X-Auth-Token": token}
        changes.append("key for the device list")
    missing = [k for k in SOURCE_VARS if k not in vmap]
    if missing:
        http["vars_map"] = {**vmap, **{k: k for k in missing}}
        changes.append("per-device settings (" + ", ".join(missing) + ")")
    if not changes:
        return False
    save_config(cfg)
    try:
        restart_oxidized()
    except Exception:  # noqa: BLE001, S110 - Oxidized also retries on its own
        pass
    audit("-", "-", "Oxidized's source settings updated: " + "; ".join(changes))
    return True


def clear_waiting_crash():
    """Oxidized writes a crash report when it starts with no devices ("source returns no usable nodes"), which is
    just how a new install waits. Once Oxidized answers with devices, that report is stale: remove it. Any other
    crash report is left for an admin to read."""
    crash_file = os.path.join(OX_DIR, "crash")
    try:
        with open(crash_file) as f:
            if "no usable nodes" not in f.read():
                return False
        if not ox("/nodes.json", timeout=5).json():
            return False
        os.remove(crash_file)
        return True
    except (OSError, ValueError, requests.RequestException):
        return False


def setup_status(cfg=None, st=None):
    """What a new install still needs, for the Devices page's Getting started card."""
    st = st or load_state()
    if cfg is None:
        cfg, _ = load_config()
    cfg = cfg or {}
    has_devices = bool((st["librenms_url"] and st["librenms_token"]) or st["extra_devices"])
    login = cfg.get("username") not in (None, "", "username")
    panel_source = source_is_panel(cfg)
    return {"devices": has_devices, "login": login, "panel_source": panel_source,
            "ready": has_devices and login and panel_source}


def source_is_panel(cfg):
    return dig(cfg or {}, "source", "http", "url") == PANEL_SOURCE_URL


def cached_source():
    try:
        with open(SOURCE_CACHE) as f:
            return json.load(f)["nodes"]
    except (FileNotFoundError, KeyError, ValueError):
        return None


def write_source_cache(nodes):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = SOURCE_CACHE + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"at": time.time(), "nodes": nodes}, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, SOURCE_CACHE)
