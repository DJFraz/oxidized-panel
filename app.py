"""Oxidized control panel: web pages. Plumbing lives in core.py, the command runner in runner.py and
notifications in monitor.py."""

import csv
import datetime
import difflib
import functools
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import subprocess
import time

from urllib.parse import quote

import requests
import yaml
from flask import (Flask, Response, abort, flash, jsonify, redirect,
                   render_template, request, session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

import core
import ghsync
import monitor
import extra_devices
import health
import oxmodels
import oxweb
import rawmask
import runner
import schedules
import twofactor
import updates
from core import dig, put

HOOK_NAME = "push_to_github"
# user and host start with a letter or digit, so ssh can never read them as an option
REMOTE_RE = re.compile(r"^(git@[A-Za-z0-9][A-Za-z0-9.-]*:[A-Za-z0-9._/-]+|"
                       r"ssh://[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.-]*(:\d+)?/[A-Za-z0-9._/-]+)$")
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_login_fails = {}


# --------------------------------------------------------------------------- bootstrap

def bootstrap():
    def fn(st):
        if not st["secret_key"]:
            st["secret_key"] = secrets.token_hex(32)
        if not st["source_token"]:
            st["source_token"] = secrets.token_urlsafe(32)
        if not st["users"] and os.environ.get("PANEL_ADMIN_PASSWORD"):
            st["users"] = {"admin": {"hash": generate_password_hash(os.environ["PANEL_ADMIN_PASSWORD"]),
                                     "role": "admin"}}
        return st["secret_key"]
    return core.update_state(fn)


app = Flask(__name__)
app.jinja_env.filters["markdown"] = updates.render_markdown     # release notes on the Update page
app.secret_key = bootstrap()
BEHIND_PROXY = os.environ.get("PANEL_BEHIND_PROXY") == "1"   # set when Caddy is the only way in
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                  SESSION_COOKIE_SECURE=BEHIND_PROXY,      # Caddy serves HTTPS only
                  PERMANENT_SESSION_LIFETIME=datetime.timedelta(hours=core.SESSION_HOURS),
                  MAX_CONTENT_LENGTH=4 * 1024 * 1024)     # nothing the panel takes is bigger (CSV import: 1 MB)
if BEHIND_PROXY:
    # Trust Caddy's X-Forwarded-For/-Proto/-Host: real client IPs in the audit log, https:// links, no :8640.
    # Only safe when the panel's own ports aren't published, so nothing but Caddy can send these headers.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.wsgi_app = oxweb.remember_listen_port(app.wsgi_app)
try:
    core.ensure_starter_config()              # fresh install: give Oxidized a config that uses this panel
    core.sync_source_config()                 # e.g. panel data reset but Oxidized's config kept: give it the new key
except Exception as _e:  # noqa: BLE001 - the panel must start even if Oxidized's folder isn't there
    print(f"Starter config not written: {_e}", flush=True)
if os.environ.get("PANEL_MONITOR", "1") == "1":
    monitor.start_background()
    updates.start_background()


# --------------------------------------------------------------------------- auth, roles, csrf, audit

def require(role="viewer"):
    def deco(f):
        @functools.wraps(f)
        def wrapper(*a, **kw):
            user = session.get("user")
            if not user:
                return redirect(url_for("login", next=request.full_path if request.query_string else request.path))
            st = core.load_state()
            u = st["users"].get(user)
            if not core.session_matches(session, u):   # user deleted, or password changed since this login
                session.clear()
                return redirect(url_for("login"))
            session["role"] = u["role"]
            if core.needs_twofactor_setup(st, u) and request.endpoint not in ("account", "logout"):
                flash("Set up two-factor sign-in to continue: it's required for your account.", "error")
                return redirect(url_for("account"))
            if core.ROLES[u["role"]] < core.ROLES[role]:
                abort(403, f"This needs the {role} role.")
            return f(*a, **kw)
        return wrapper
    return deco


def can(role):
    return core.ROLES.get(session.get("role", ""), 0) >= core.ROLES[role]


def log(action, detail=""):
    core.audit(session.get("user", "-"), request.remote_addr, action, detail)


@app.before_request
def oxidized_web_proxy():
    """Requests on the proxy port go to Oxidized's web interface (see oxweb.py), never to the panel."""
    if oxweb.is_proxy_request():
        return oxweb.handle()


@app.route("/oxidized-web")
@require(oxweb.MIN_ROLE)
def oxidized_web():
    path = request.args.get("path", "/")
    if not path.startswith("/") or path.startswith("//"):
        path = "/"
    return redirect(oxweb.public_url(path))


@app.before_request
def csrf_protect():
    if request.path == "/source/nodes.json":
        return
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method == "POST":
        if not hmac.compare_digest(request.form.get("csrf", ""), session["csrf"]):
            abort(400, "Invalid or missing CSRF token; reload the page and try again.")


@app.after_request
def security_headers(resp):
    if oxweb.is_proxy_request():            # Oxidized's pages: passed through as they are
        return resp
    h = resp.headers
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("Referrer-Policy", "same-origin")
    h.setdefault("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                 "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
                 "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
    if request.path != "/healthz" and not request.path.startswith("/static/"):
        h.setdefault("Cache-Control", "no-store")   # pages hold configs; keep them out of shared caches
    return resp


def _static_version():
    """Changes whenever a static file changes, so browsers fetch the new CSS/JS after an update."""
    h = hashlib.sha256()
    folder = os.path.join(app.root_path, "static")
    for name in sorted(os.listdir(folder)):
        with open(os.path.join(folder, name), "rb") as f:
            h.update(name.encode() + f.read())
    return h.hexdigest()[:10]


STATIC_V = _static_version()


@app.url_defaults
def _static_cache_bust(endpoint, values):
    if endpoint == "static" and "v" not in values:
        values["v"] = STATIC_V


@app.context_processor
def inject_globals():
    return {"csrf": session.get("csrf", ""), "user": session.get("user"), "role": session.get("role"), "can": can,
            "tz": core.tz_name(), "version": core.VERSION,
            "update": updates.available() if session.get("role") == "admin" else None}


@app.errorhandler(403)
def forbidden(e):
    return render_template("message.html", title="Not allowed", text=e.description), 403


_DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


def safe_next(nxt):
    """Only a path on this site: not "//evil", not "/\\evil" (browsers read both as another host), no control
    characters."""
    if (not nxt.startswith("/") or nxt.startswith("//") or "\\" in nxt
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in nxt)):
        return ""
    return nxt


@app.route("/login", methods=["GET", "POST"])
def login():
    st = core.load_state()
    if not st["users"]:
        return render_template("setup_needed.html")
    if request.method == "POST":
        ip = request.remote_addr or "?"
        fails, until = _login_fails.get(ip, (0, 0))
        if until > time.time():
            flash(f"Too many failed logins. Try again in {int(until - time.time())} s.", "error")
            return render_template("login.html", username=request.form.get("username", "")[:64])
        name = request.form.get("username", "")
        u = st["users"].get(name)
        # check a hash even for unknown users, so the response time doesn't tell which usernames exist
        ok = check_password_hash(u["hash"] if u else _DUMMY_HASH, request.form.get("password", ""))
        if u and ok:
            _login_fails.pop(ip, None)
            nxt = safe_next(request.args.get("next", ""))
            if u.get("totp"):
                # password right; no access until the code is: only this, not "user", goes in the session
                session.clear()
                session.update(tfa_user=name, tfa_until=time.time() + 300, tfa_sv=u.get("sv", ""),
                               tfa_next=nxt, csrf=secrets.token_hex(16))
                return redirect(url_for("login_code"))
            _start_session(name, u)
            core.audit(name, ip, "login")
            return redirect(nxt or url_for("dashboard"))
        fails += 1
        _login_fails[ip] = (fails, time.time() + 60 if fails >= 5 else 0)
        core.audit(name or "-", ip, "login failed")
        time.sleep(1)
        flash("Wrong username or password.", "error")
        return render_template("login.html", username=name[:64])   # keep what was typed, ask for the password again
    return render_template("login.html")


def _start_session(name, u):
    session.clear()
    session.permanent = True
    session.update(user=name, role=u["role"], csrf=secrets.token_hex(16), sv=u.get("sv", ""),
                   sid=secrets.token_hex(16))


_code_fails = {}       # username -> (failures, locked until): wrong two-factor codes, whatever the address


@app.route("/login/code", methods=["GET", "POST"])
def login_code():
    name = session.get("tfa_user")
    st = core.load_state()
    u = st["users"].get(name) if name else None
    if not u or not u.get("totp") or session.get("tfa_until", 0) < time.time() or \
            session.get("tfa_sv") != u.get("sv", ""):
        session.clear()
        flash("Log in again.", "error")
        return redirect(url_for("login"))
    if request.method == "POST":
        ip = request.remote_addr or "?"
        fails, until = _code_fails.get(name, (0, 0))
        if until > time.time():
            flash(f"Too many wrong codes. Try again in {int(until - time.time())} s.", "error")
            return render_template("login_code.html")
        entered = request.form.get("code", "")
        how = {}

        def fn(s):
            uu = s["users"].get(name)
            t = (uu or {}).get("totp")
            if not t:
                return
            step = twofactor.check_code(t["secret"], entered, t.get("last_step", 0))
            if step:
                t["last_step"] = step              # the same code can't be used twice
                how["ok"] = "code"
            elif twofactor.use_recovery_code(t, entered):
                how["ok"] = "recovery"
                how["left"] = len(t.get("recovery") or [])
        core.update_state(fn)
        if how.get("ok"):
            _code_fails.pop(name, None)
            nxt = session.get("tfa_next") or ""
            _start_session(name, core.load_state()["users"][name])
            if how["ok"] == "recovery":
                core.audit(name, ip, "login with a recovery code", f"{how['left']} left")
                flash(f"You used a recovery code; {how['left']} left. Make new ones on your Account page if you're "
                      "running low, and check your authenticator app.", "error" if how["left"] < 3 else "ok")
            else:
                core.audit(name, ip, "login")
            return redirect(nxt or url_for("dashboard"))
        fails += 1
        _code_fails[name] = (fails, time.time() + 60 if fails >= 5 else 0)
        core.audit(name, ip, "two-factor code wrong")
        time.sleep(1)
        flash("That code isn't right. Use the current code from your app, or a recovery code.", "error")
    return render_template("login_code.html")


@app.post("/logout")
def logout():
    core.revoke_session(session.get("sid"))
    session.clear()
    return redirect(url_for("login"))


@app.route("/account", methods=["GET", "POST"])
@require("viewer")
def account():
    user = session["user"]
    shown = {}                        # recovery codes: shown once, in this response only (never in the cookie)
    if request.method == "POST":
        action = request.form.get("action", "password")
        out = {}

        def fn(st):
            u = st["users"][user]
            t = u.get("totp")
            if action == "password":
                if not check_password_hash(u["hash"], request.form.get("current", "")):
                    return "Current password is wrong."
                if len(request.form.get("new", "")) < 12:
                    return "New password must be at least 12 characters."
                if request.form["new"] != request.form.get("confirm"):
                    return "New passwords don't match."
                u["hash"] = generate_password_hash(request.form["new"])
            elif action == "2fa_start":
                if t:
                    return "Two-factor sign-in is already on."
                u["totp_pending"] = twofactor.new_secret()
                return None                              # sessions stay: nothing has changed yet
            elif action == "2fa_cancel":
                u.pop("totp_pending", None)
                return None
            elif action == "2fa_confirm":
                secret = u.get("totp_pending")
                if not secret:
                    return "Start the setup again."
                step = twofactor.check_code(secret, request.form.get("code"), 0)
                if not step:
                    return "That code isn't right. Check the time on your phone, and enter the current code."
                codes, hashes = twofactor.new_recovery_codes()
                u["totp"] = {"secret": secret, "last_step": step, "recovery": hashes}
                u.pop("totp_pending", None)
                out["codes"] = codes
            elif action in ("2fa_off", "2fa_recovery"):
                if not t:
                    return "Two-factor sign-in isn't on."
                if action == "2fa_off" and not check_password_hash(u["hash"], request.form.get("current", "")):
                    return "Current password is wrong."
                step = twofactor.check_code(t["secret"], request.form.get("code"), t.get("last_step", 0))
                if not step:
                    return "That code isn't right: enter the current code from your app."
                t["last_step"] = step
                if action == "2fa_off":
                    if twofactor.required_for(st.get("twofactor_policy", "off"), u["role"]):
                        return "Two-factor sign-in is required for your account, so it can't be turned off."
                    u.pop("totp")
                else:
                    out["codes"], t["recovery"] = twofactor.new_recovery_codes()
                    return None                          # same sign-in: sessions stay
            else:
                abort(400)
            u["sv"] = secrets.token_hex(8)              # logs out every other session of this user
            session["sv"] = u["sv"]
            return None
        err = core.update_state(fn)
        if err:
            flash(err, "error")
        else:
            msgs = {"password": ("password changed", "Password changed. Any other sessions of yours are logged out."),
                    "2fa_confirm": ("two-factor turned on", "Two-factor sign-in is on. Your other sessions are "
                                    "logged out. Keep the recovery codes below somewhere safe."),
                    "2fa_off": ("two-factor turned off", "Two-factor sign-in is off. Your other sessions are logged out."),
                    "2fa_recovery": ("recovery codes replaced", "New recovery codes made; the old ones no longer work.")}
            if action in msgs:
                log(msgs[action][0])
                flash(msgs[action][1], "ok")
            shown = out
    st = core.load_state()
    u = st["users"][user]
    pending = u.get("totp_pending")
    setup = None
    if pending and not u.get("totp"):
        uri = twofactor.otpauth_uri(pending, user)
        setup = {"svg": twofactor.qr_svg(uri), "key": " ".join(pending[i:i + 4] for i in range(0, len(pending), 4))}
    return render_template("account.html", tfa_on=bool(u.get("totp")), setup=setup, codes=shown.get("codes"),
                           recovery_left=len((u.get("totp") or {}).get("recovery") or []),
                           required=twofactor.required_for(st.get("twofactor_policy", "off"), u["role"]))


@app.route("/users", methods=["GET", "POST"])
@require("admin")
def users():
    if request.method == "POST":
        action = request.form.get("action")
        if action == "twofactor_policy":
            policy = request.form.get("policy", "off")
            if policy not in twofactor.POLICIES:
                abort(400)
            me = core.load_state()["users"].get(session["user"], {})
            if twofactor.required_for(policy, me.get("role")) and not me.get("totp"):
                flash("Set up two-factor sign-in for yourself first (Account page), then require it for others.",
                      "error")
                return redirect(url_for("users"))
            core.update_state(lambda s: s.__setitem__("twofactor_policy", policy))
            log("two-factor policy", policy)
            flash(f"Two-factor sign-in: {twofactor.POLICIES[policy].lower()}." +
                  ("" if policy == "off" else " Anyone it covers without it set up is sent to set it up next "
                   "time they open a page."), "ok")
            return redirect(url_for("users"))
        name = request.form.get("name", "").strip()
        role = request.form.get("role", "viewer")
        if not NAME_RE.match(name) or role not in core.ROLES:
            abort(400)
        if action == "reset_2fa":
            def reset(s):
                uu = s["users"].get(name)
                if uu:
                    uu.pop("totp", None)
                    uu.pop("totp_pending", None)
                    uu["sv"] = secrets.token_hex(8)    # their sessions end
                    if name == session["user"]:
                        session["sv"] = uu["sv"]
            core.update_state(reset)
            log("two-factor reset", name)
            flash(f"Two-factor sign-in reset for {name}: they log in with their password and set it up again.", "ok")
            return redirect(url_for("users"))

        def fn(st):
            if action == "delete":
                if name == session["user"]:
                    return "You can't delete yourself."
                st["users"].pop(name, None)
                return None
            pw = request.form.get("password", "")
            if name not in st["users"] and len(pw) < 12:
                return "New users need a password of at least 12 characters."
            if pw and len(pw) < 12:
                return "Passwords must be at least 12 characters."
            if name == session["user"] and role != "admin":
                return "You can't take the admin role away from yourself."
            u = st["users"].setdefault(name, {})
            u["role"] = role
            if pw:
                u["hash"] = generate_password_hash(pw)
                u["sv"] = secrets.token_hex(8)      # a reset password logs that user out everywhere
            return None
        err = core.update_state(fn)
        if err:
            flash(err, "error")
        else:
            log(f"user {action}", f"{name} ({role})")
            flash("Saved.", "ok")
        return redirect(url_for("users"))
    st = core.load_state()
    return render_template("users.html", users=sorted((n, u["role"]) for n, u in st["users"].items()),
                           roles=list(core.ROLES), tfa={n: bool(u.get("totp")) for n, u in st["users"].items()},
                           policy=st.get("twofactor_policy", "off"), policies=twofactor.POLICIES,
                           required=lambda r: twofactor.required_for(st.get("twofactor_policy", "off"), r))


@app.route("/audit")
@require("admin")
def audit_page():
    return render_template("audit.html", rows=core.read_audit(1000))


# --------------------------------------------------------------------------- helpers

def refresh_tags():
    """Keep the saved device list (names, tags) current after a change, even before Oxidized fetches it."""
    try:
        core.refresh_source_cache()
    except Exception as e:  # noqa: BLE001
        app.logger.warning("could not refresh the device list: %s", e)


def download_header(fname):
    """Content-Disposition for any file name (spaces, accents): a plain fallback plus the UTF-8 name."""
    plain = re.sub(r'[^A-Za-z0-9 ._-]', "_", fname)
    return f"attachment; filename=\"{plain}\"; filename*=UTF-8''{quote(fname, safe='')}"


def nodes_or_flash():
    try:
        return core.ox_nodes_raw()
    except Exception as e:  # noqa: BLE001
        if core.oxidized_waiting():
            flash("Oxidized is waiting for its first device. Add devices on Source & filters; it starts within "
                  "about a minute of the first one.", "ok")
        elif can("admin") and core.setup_problems():
            pass                # the Setup check notice says why; the raw connection error adds nothing
        else:
            flash(f"Oxidized is not answering at {core.OX_URL}: {e}", "error")
        return []


def check_oid(oid):
    if not core.OID_RE.match(oid or ""):
        abort(400, "bad version id")
    return oid


def int_field(name, default=None, lo=None, hi=None):
    v = request.form.get(name, "").strip()
    if not v:
        return default
    v = int(v)
    if (lo is not None and v < lo) or (hi is not None and v > hi):
        raise ValueError(f"{name} must be between {lo} and {hi}")
    return v


# --------------------------------------------------------------------------- devices

@app.route("/")
@require("viewer")
def dashboard():
    setup = core.setup_status()
    if setup["devices"] or not setup["panel_source"]:
        nodes = nodes_or_flash()
    else:
        nodes = []          # new install without devices: Oxidized is waiting for one; the card says what to do
    counts = {}
    for n in nodes:
        counts[n["_status"]] = counts.get(n["_status"], 0) + 1
    tags = core.tags_by_name()
    devinfo = {}
    if can("admin"):                      # what the Edit settings window needs; never the secrets themselves
        st = core.load_state()
        for n in nodes:
            ov = st["overrides"].get(core.override_key(st, n["name"]), {})
            devinfo[n["name"]] = {
                "tags": tags.get(n["name"], []), "typed": ov.get("tags", []),
                "ov": {k: ov.get(k, "") for k in DEVICE_FIELDS if k not in ("password", "enable")},
                "has_password": bool(ov.get("password")), "has_enable": bool(ov.get("enable")),
                "group": n.get("group") or "", "model": n.get("model") or ""}
    problems = core.setup_problems() if can("admin") else []
    hstate = health.load()
    try:
        n_stale = len(health.stale(nodes, None, hstate)) if nodes else 0
    except Exception:  # noqa: BLE001 - never let the summary break the Devices page
        n_stale = 0
    names = {n["name"] for n in nodes}
    n_check = len([d for d in hstate["checks"]["devices"] if d in names])
    return render_template("dashboard.html", bin_has_pw=bool(core.load_state()["binary"].get("password")), nodes=nodes, n_stale=n_stale, n_check=n_check, counts=counts, tags=tags, devinfo=devinfo, problems=problems,
                           tag_items=core.tag_items() if can("admin") else [],
                           model_items=_model_items() if can("admin") else [],
                           unknown_models=[{"name": x["hostname"], "model": x["os"]} for x in core.cached_source() or []
                                           if x.get("os") and not oxmodels.is_known(x["os"])] if can("admin") else [],
                           group_items=[[g, ""] for g in sorted({n.get("group") or "" for n in nodes} - {""})],
                           setup=setup if not nodes and not setup["ready"] else None)


def _model_items():
    """[[model, note]] for model suggestions: models in use first (with counts), then every model Oxidized has."""
    used = {}
    for x in core.cached_source() or []:
        if x.get("os"):
            used[x["os"].lower()] = used.get(x["os"].lower(), 0) + 1
    custom = set(oxmodels.custom())
    items = [[m, f"{c} device{'s' if c != 1 else ''}" + ("" if oxmodels.is_known(m) else ", unknown to Oxidized")]
             for m, c in sorted(used.items(), key=lambda x: (-x[1], x[0]))]
    items += [[m, "custom model" if m in custom else ""] for m in oxmodels.known() if m not in used]
    return items


@app.get("/nodes-status.json")
@require("viewer")
def nodes_status():
    """Status of every device, for the Devices page's Refresh (no reload of Oxidized's device list)."""
    try:
        nodes = core.ox_nodes_raw()
    except Exception as e:  # noqa: BLE001
        if core.oxidized_waiting():
            msg = "Oxidized is waiting for its first device (add devices on Source & filters)."
        elif isinstance(e, requests.ConnectionError):
            msg = ("Oxidized isn't answering. It restarts after device changes, which takes about a minute; "
                   "if this lasts, the Service page shows why.")
        else:
            msg = str(e)
        return jsonify(error=msg), 502
    return jsonify([{"name": n["name"], "status": n["_status"], "end": n["_end"],
                     "time": round(n["_time"], 1) if isinstance(n["_time"], (int, float)) else ""} for n in nodes])


@app.post("/action/next")
@require("operator")
def action_next():
    which = request.form.get("which", "")
    if which in ("all", "failed"):
        targets = [n["name"] for n in nodes_or_flash() if which == "all" or n["_status"] != "success"]
    elif which == "selected":
        targets = request.form.getlist("names")
    else:
        targets = [which]
    done, errors = 0, []
    for t in targets:
        try:
            core.ox_next(t)
            done += 1
        except Exception as e:  # noqa: BLE001
            errors.append(f"{t}: {e}")
    log("backup now", f"{which}: {done} device(s)")
    flash(f"Queued {done} backup(s). Results appear as they finish; refresh in a minute.", "ok")
    for e in errors[:5]:
        flash(e, "error")
    back = request.form.get("back") or ""
    if back.startswith("/") and not back.startswith("//"):
        return redirect(quote(back, safe="/"))
    return redirect(url_for("dashboard"))


DEVICE_FIELDS = ("name", "group", "model", "username", "password", "enable", "ssh_port", "ssh_proxy") + core.LEGACY_SSH_VARS


@app.post("/devices/settings")
@require("admin")
def devices_settings():
    """Save the Edit settings window, for one device or many. Only fields listed in "changed" are touched;
    an empty value removes that device setting. Tags are added/removed per device, keeping the others."""
    names = request.form.getlist("names")
    changed = [f for f in request.form.getlist("changed") if f in DEVICE_FIELDS]
    split = lambda s: sorted({core.norm_tag(x) for x in re.split(r"[,\s]+", s or "")} - {""})  # noqa: E731
    add, remove = split(request.form.get("tags_add")), split(request.form.get("tags_remove"))
    if not names:
        flash("No devices selected.", "error")
        return redirect(url_for("dashboard"))
    if not changed and not add and not remove:
        flash("Nothing was changed.", "ok")
        return redirect(url_for("dashboard"))
    st0 = core.load_state()
    keys = {n: core.override_key(st0, n) for n in names}
    values = {f: request.form.get(f, "").strip() for f in changed}
    try:
        if "name" in changed:
            if len(names) != 1:
                raise ValueError("A name can only be set for one device at a time.")
            new = values["name"]
            if new and core.bad_file_name(new):
                raise ValueError("A name " + core.bad_file_name(new) + ".")
            taken = {n.get("hostname", "").lower(): n.get("_key") for n in core.cached_source() or []}
            if new and new.lower() in taken and taken[new.lower()] != keys[names[0]]:
                raise ValueError(f"Another device is already called {new}.")
        if "group" in changed and core.bad_file_name(values["group"]):
            raise ValueError("A group " + core.bad_file_name(values["group"]) + ".")
        if values.get("ssh_port"):
            port = int(values["ssh_port"]) if values["ssh_port"].isdigit() else 0
            if not 1 <= port <= 65535:
                raise ValueError("SSH port must be between 1 and 65535.")
            values["ssh_port"] = port
    except ValueError as e:
        flash(f"Not saved: {e}", "error")
        return redirect(url_for("dashboard"))

    def fn(st):
        for key in keys.values():
            ov = st["overrides"].get(key, {})
            for f in changed:
                if values[f] in ("", None):
                    ov.pop(f, None)
                else:
                    ov[f] = values[f]
            if add or remove:
                tags = (set(ov.get("tags") or []) | set(add)) - set(remove)
                if tags:
                    ov["tags"] = sorted(tags)
                else:
                    ov.pop("tags", None)
            if ov:
                st["overrides"][key] = ov
            else:
                st["overrides"].pop(key, None)
    core.update_state(fn)
    refresh_tags()
    if changed:                           # tags are the panel's own; anything else changes what Oxidized gets
        try:
            core.reload_devices()
        except Exception:  # noqa: BLE001, S110
            pass
    what = [f.replace("ssh_", "SSH ").replace("_", " ") for f in changed]
    what += [f"+{t}" for t in add] + [f"−{t}" for t in remove]
    log("device settings saved", f"{len(names)} device(s): {', '.join(what)}")
    who = names[0] if len(names) == 1 else f"{len(names)} devices"
    flash(f"Saved for {who}: {', '.join(what)}." + (" Oxidized reloads its device list to use them." if changed else ""),
          "ok")
    if "name" in changed and values["name"] and values["name"] != names[0]:
        flash(f"Click Back up now for {values['name']} to save its config under the new name.", "ok")
    left = [n for n, t in core.tags_by_name().items() if n in keys and set(remove) & set(t)]
    if left:
        flash(f"{len(left)} device(s) still have a removed tag from a tag rule or LibreNMS group (Source & filters), "
              f"e.g. {', '.join(left[:3])}.", "error")
    return redirect(url_for("dashboard"))


@app.post("/action/reload")
@require("operator")
def action_reload():
    try:
        how = core.reload_devices()
        log("reload node list")
        flash("Oxidized is reloading its node list." if how == "reloaded" else
              "Oxidized wasn't running, so it was restarted with the current device list.", "ok")
    except Exception as e:  # noqa: BLE001
        flash(f"Reload failed: {e}", "error")
    return redirect(url_for("dashboard"))


def _same_name_groups(nodes, name, me=None):
    """Groups of the other listed devices called `name`: their config files are theirs, not this device's."""
    return [x.get("group") for x in nodes if x.get("name") == name and x is not me]


def _device_files(name, group):
    """This device's config files in git (core.locate_all), using Oxidized's list when it answers."""
    try:
        nodes = core.ox_nodes_raw()
    except Exception:  # noqa: BLE001 - without the list, every file with this name counts
        nodes = []
    me = next((x for x in nodes if x.get("name") == name and (x.get("group") or None) == (group or None)), None)
    return core.locate_all(name, group, _same_name_groups(nodes, name, me))


@app.route("/node/<path:full>")
@require("viewer")
def node(full):
    nodes = {n["_full"]: n for n in nodes_or_flash()}
    n = nodes.get(full)
    if n is None and "/" not in full:
        # A link that only knows the name (Extra devices, the unknown-model notice): Oxidized lists a device in a
        # group as "group/name", so go to that device's page if exactly one listed device has this name.
        same = [x for x in nodes.values() if x.get("name") == full]
        if len(same) == 1:
            return redirect(url_for("node", full=same[0]["_full"]))
    name, group = (n["name"], n.get("group")) if n else core.split_full(full)
    locs = core.locate_all(name, group, _same_name_groups(nodes.values(), name, n))
    versions = core.history_all(locs)
    repo = path = None
    current, saved_in = "", None
    if versions:      # newest saved version, wherever it is (after a group change: the old group's file until
        v = versions[0]   # the first backup in the new one)
        repo, path = v["repo"], v["path"]
        current = core.git(repo, "show", f"{v['oid']}:{path}").stdout
        if n is not None and (v["group"] or "") != (group or ""):
            saved_in = v["group"] or "no group"
    st = core.load_state()
    ov = dict(st["overrides"].get(core.override_key(st, name), {}))
    ov["has_password"] = bool(ov.pop("password", None))
    ov["has_enable"] = bool(ov.pop("enable", None))
    ov["tags_text"] = ", ".join(ov.pop("tags", []) or [])
    served = next((x for x in core.cached_source() or [] if x.get("hostname") == name), {})
    model_now = served.get("os") or (n or {}).get("model") or ""
    model_default = served.get("_default_os", "")
    cfg, _ = core.load_config()
    kind, ext = device_kind(name, (n or {}).get("model"))
    push_user = login_user = ""
    if n is not None and can("operator"):
        login_user = core.resolve_access(cfg, st, name, n.get("model"), group, "backup")["username"] or ""
        if can("admin"):
            push_user = core.resolve_access(cfg, st, name, n.get("model"), group, "push")["username"] or ""
    checks = health.load()["checks"]
    failed_checks = [r for r in st["checks"] if r["id"] in checks["devices"].get(name, [])]
    return render_template("node.html", full=full, n=n, name=name, versions=versions, current=current,
                           push_user=push_user, login_user=login_user, restore_actions=runner.RESTORE_ACTIONS, restore_file=runner.RESTORE_FILE,
                           kept_bin=runner.kept_backups(name) if can("admin") else [], kept_dir=runner.safe_file_name(name),
                           job_bin=runner.job_backups(name) if can("admin") else [],
                           bin_has_pw=bool(st["binary"].get("password")),
                           bin_keep=st["binary"].get("keep", 7), bin_sched=bool(st["binary"].get("schedule")),
                           fmt_ts=lambda x: datetime.datetime.fromtimestamp(x).strftime("%Y-%m-%d %H:%M"),
                           failed_checks=failed_checks, secrets_hidden=bool((cfg or {}).get("vars", {})
                                                                            .get("remove_secret")),
                           kind=kind, file=f"{name}-{versions[0]['short']}{ext}" if versions else f"{name}{ext}",
                           tags=core.tags_by_name().get(name, []), tag_items=core.tag_items(),
                           model_items=_model_items(), model_now=model_now, model_default=model_default,
                           model_known=oxmodels.is_known(model_now) if model_now else True,
                           have_repo=bool(repo), saved_in=saved_in,
                           moved=len({v["group"] for v in versions}) > 1, ov=ov, using_panel=core.source_is_panel(cfg))


@app.post("/node-settings/<path:name>")
@require("admin")
def node_settings(name):
    key = core.override_key(core.load_state(), name)
    if request.form.get("action") == "clear":
        core.update_state(lambda st: st["overrides"].pop(key, None))
        refresh_tags()
        log("device settings cleared", name)
        flash("Device settings removed.", "ok")
    else:
        new_name = request.form.get("name", "").strip()
        try:
            port = int_field("ssh_port", lo=1, hi=65535)
            legacy = _legacy_ssh_form(prefilled=True)
            if core.bad_file_name(request.form.get("group", "").strip()):
                raise ValueError("A group " + core.bad_file_name(request.form.get("group", "").strip()) + ".")
            if new_name:
                if core.bad_file_name(new_name):
                    raise ValueError("A name " + core.bad_file_name(new_name) + ".")
                taken = {n.get("hostname", "").lower(): n.get("_key") for n in core.cached_source() or []}
                if new_name.lower() in taken and taken[new_name.lower()] != key:
                    raise ValueError(f"Another device is already called {new_name}.")
        except ValueError as e:
            flash(str(e), "error")
            return redirect(url_for("node", full=name))

        def fn(st):
            ov = st["overrides"].get(key, {})
            for k in ("name", "username", "ssh_proxy", "model", "group"):
                v = request.form.get(k, "").strip()
                if v:
                    ov[k] = v
                else:
                    ov.pop(k, None)
            for k in ("password", "enable"):          # secrets: blank keeps the current value
                if request.form.get(k):
                    ov[k] = request.form[k]
                if request.form.get(f"clear_{k}"):
                    ov.pop(k, None)
            if request.form.get("enable_nopass") and not request.form.get("clear_enable"):
                ov["enable"] = True                    # Oxidized runs enable; the device asks for no password
            for k, v in legacy.items():
                if v:
                    ov[k] = v
                else:
                    ov.pop(k, None)
            if port:
                ov["ssh_port"] = port
            else:
                ov.pop("ssh_port", None)
            tags = sorted({core.norm_tag(x) for x in re.split(r"[,\s]+", request.form.get("tags", ""))} - {""})
            if tags:
                ov["tags"] = tags
            else:
                ov.pop("tags", None)
            if ov:
                st["overrides"][key] = ov
            else:
                st["overrides"].pop(key, None)
        core.update_state(fn)
        refresh_tags()
        try:
            core.reload_devices()
        except Exception:  # noqa: BLE001, S110
            pass
        log("device settings saved", name + (f" (name: {new_name})" if new_name else ""))
        if new_name and new_name != name:
            flash(f"Saved. Oxidized reloads its node list; the device appears as {new_name} once the panel is "
                  "Oxidized's source. Back it up now to save its config under the new name.", "ok")
            return redirect(url_for("dashboard"))
        flash("Device settings saved. Oxidized reloads its node list to use them.", "ok")
    return redirect(url_for("node", full=name))


@app.get("/node-version/<path:full>")
@require("viewer")
def node_version(full):
    oid = check_oid(request.args.get("oid"))
    name, group = core.split_full(full)
    repo, path = core.version_file(_device_files(name, group), oid)
    if not repo:
        abort(404)
    text = core.git(repo, "show", f"{oid}:{path}").stdout
    if request.args.get("download"):
        log("config downloaded", f"{name} {oid[:8]}")
        return Response(text, mimetype="text/plain",
                        headers={"Content-Disposition": download_header(f"{name}-{oid[:8]}{device_kind(name)[1]}")})
    return render_template("version.html", full=full, name=name, oid=oid, text=text)


@app.post("/node-restore/<path:full>")
@require("admin")
def node_restore(full):
    """Send a saved RouterOS version back to the device with the command account (see runner.start_restore)."""
    oid = check_oid(request.form.get("oid"))
    action = request.form.get("action", "")
    nodes = {n["_full"]: n for n in nodes_or_flash()}
    n = nodes.get(full)
    back = redirect(url_for("node", full=full))
    if n is None:
        flash("Oxidized doesn't list this device right now, so the panel doesn't know where to send the config.",
              "error")
        return back
    name = n["name"]
    if device_kind(name, n.get("model"))[0] != "routeros":
        flash("Sending a config to the device is only for MikroTik RouterOS so far.", "error")
        return back
    if action not in runner.RESTORE_ACTIONS:
        abort(400)
    if request.form.get("confirm", "").strip() != name:
        flash(f"To send the config, type the device's name ({name}) to confirm.", "error")
        return back
    from_line = None
    if action == "import" and request.form.get("from_line", "").strip():
        try:
            from_line = int_field("from_line", 0, 1, 10_000_000)
        except ValueError as e:
            flash(str(e), "error")
            return back
    repo, path = core.version_file(_device_files(name, n.get("group")), oid)
    if not repo:
        abort(404)
    text = core.git(repo, "show", f"{oid}:{path}").stdout
    if not text.strip():
        flash("That version is empty.", "error")
        return back
    cfg, _err = core.load_config()
    acc = core.resolve_access(cfg, core.load_state(), name, n.get("model"), n.get("group"), "push")
    if not acc["username"]:
        flash("Set up the command account on the Credentials page first: sending a config needs an account that "
              "can change it.", "error")
        return back
    if acc["vars"].get("ssh_proxy"):
        flash("This device uses a jump host, which the panel can't use to send a config.", "error")
        return back
    jid = runner.start_restore(session["user"], {"name": name, "ip": n.get("ip") or name, "model": n.get("model"),
                                                 "group": n.get("group")},
                               text, action, from_line=from_line, delay=bool(request.form.get("delay")),
                               access=acc, version=oid, carry=bool(request.form.get(f"carry_{action}")))
    log("config sent to device", f"{name}: {runner.RESTORE_ACTIONS[action]}, version {oid[:8]}, job {jid}")
    return redirect(url_for("job", jid=jid))


def _enc_password():
    """(password or None, keep count or None) from the Binary backup window. A kept copy is always encrypted: with
    the password typed, or else the Binary backups page's one."""
    pw = request.form.get("enc_password", "")
    if pw != request.form.get("enc_password2", pw):
        raise ValueError("The two backup passwords don't match.")
    if pw and (not runner.BACKUP_PW_RE.match(pw) or any(c in pw for c in "\"\\$")):
        raise ValueError("The backup password can have letters, digits and symbols except \" \\ and $, no spaces, "
                         "up to 64.")
    keep = None
    if request.form.get("keep_copy"):
        b = core.load_state()["binary"]
        pw = pw or b.get("password") or ""
        if not pw:
            raise ValueError("A copy kept on the panel is always encrypted: type a password, or set one on the "
                             "Binary backups page.")
        keep = int(b.get("keep") or 7)
    return pw or None, keep


@app.post("/node-binary/<path:full>")
@require("admin")
def node_binary(full):
    """A RouterOS binary backup (.backup) made on the spot with the command account: kept on the panel
    (keep_copy), sent to the browser (download), or both."""
    nodes = {n["_full"]: n for n in nodes_or_flash()}
    n = nodes.get(full)
    back = redirect(url_for("node", full=full))
    if n is None or device_kind(n["name"], n.get("model"))[0] != "routeros":
        flash("Binary backups are only for MikroTik RouterOS devices that Oxidized lists.", "error")
        return back
    cfg, _err = core.load_config()
    acc = core.resolve_access(cfg, core.load_state(), n["name"], n.get("model"), n.get("group"), "push")
    if not acc["username"]:
        flash("Set up the command account on the Credentials page first: a binary backup needs an account that can "
              "write files on the router.", "error")
        return back
    if acc["vars"].get("ssh_proxy"):
        flash("This device uses a jump host, which the panel can't use for this.", "error")
        return back
    want_dl = bool(request.form.get("download"))
    try:
        enc, keep = _enc_password()
    except ValueError as e:
        flash(str(e), "error")
        return back
    if not keep and not want_dl:
        flash("Tick Keep on the panel, Download it now, or both.", "error")
        return back
    try:
        data = runner.binary_backup(n.get("ip") or n["name"], acc["vars"].get("ssh_port", 22), acc["username"],
                                    acc["password"], enc)
    except Exception as e:  # noqa: BLE001 - shown on the page
        flash(f"Binary backup failed: {e}", "error")
        return back
    fname = f"{runner.safe_file_name(n['name'])}-{datetime.datetime.now().strftime('%Y%m%d-%H%M')}.backup"
    if keep:
        kept, _gone = runner.store_kept(n["name"], data, keep)
        fname = kept
    if not want_dl:
        log("binary backup made", f"{n['name']} ({len(data)} bytes, encrypted), kept as {fname}")
        flash(f"Binary backup saved on the panel: {fname} ({len(data) / 1024:.1f} KB, encrypted). It's listed under "
              "Binary backups below.", "ok")
        return redirect(url_for("node", full=full) + "#binary")
    log("binary backup downloaded", f"{n['name']} ({len(data)} bytes, {'encrypted' if enc else 'not encrypted'})"
        + (f"; copy kept as {fname}" if keep else ""))
    if keep:                      # shown when the page reloads to list the new file
        flash(f"Binary backup saved on the panel and downloaded: {fname} ({len(data) / 1024:.1f} KB, encrypted).",
              "ok")
    return Response(data, mimetype="application/octet-stream", headers={"Content-Disposition": download_header(fname)})


@app.post("/binary-backups")
@require("admin")
def binary_backups():
    """Binary backups of the selected RouterOS devices, as a job."""
    names = request.form.getlist("names")
    by = {n["name"]: n for n in nodes_or_flash()}
    picked = [by[x] for x in names if x in by]
    ros = [n for n in picked if device_kind(n["name"], n.get("model"))[0] == "routeros"]
    if not ros:
        flash("None of the selected devices is a MikroTik RouterOS device.", "error")
        return redirect(url_for("dashboard"))
    try:
        enc, keep = _enc_password()
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("dashboard"))
    cfg, _err = core.load_config()
    st = core.load_state()
    acc = {n["name"]: core.resolve_access(cfg, st, n["name"], n.get("model"), n.get("group"), "push") for n in ros}
    targets = [{"name": n["name"], "ip": n.get("ip") or n["name"], "model": n.get("model"), "group": n.get("group")}
               for n in ros]
    jid = runner.start_binary_job(session["user"], targets, acc, enc, keep=keep)
    skipped = len(picked) - len(ros)
    log("binary backups started", f"job {jid}: {len(ros)} device(s), {'encrypted' if enc else 'not encrypted'}")
    if skipped:
        flash(f"{skipped} selected device{'s are' if skipped != 1 else ' is'} not RouterOS and {'were' if skipped != 1 else 'was'} left out.", "ok")
    return redirect(url_for("job", jid=jid))


SCHED_TIMING = ("every", "times", "days", "hours", "minute", "mday")


@app.route("/binary", methods=["GET", "POST"])
@require("admin")
def binary_page():
    """Scheduled RouterOS binary backups, kept per device outside git."""
    st = core.load_state()
    b = st["binary"]
    if request.method == "POST":
        action = request.form.get("action")
        if action in ("delete_file", "delete_device"):
            dname, fname = request.form.get("dname", ""), request.form.get("fname") if action == "delete_file" else None
            try:
                n = runner.delete_kept(dname, fname)
            except ValueError:
                abort(400)
            log("binary backups deleted", f"{dname}: {fname or 'all'} ({n} file{'s' if n != 1 else ''})")
            flash(f"Deleted {n} file{'s' if n != 1 else ''}." if n else "Nothing to delete: it was already gone.",
                  "ok")
            nxt = request.form.get("next", "")
            if nxt.startswith("/node/") and "//" not in nxt and "\\" not in nxt:     # back to the device's page
                return redirect(nxt + "#binary")
            return redirect(url_for("binary_page"))
        if action == "run_now":
            if not b.get("schedule"):
                flash("Save a schedule first: Run now uses its devices, password and how many to keep.", "error")
                return redirect(url_for("binary_page"))
            jid = schedules.run_binary(lambda text, jid=None: None, nodes_or_flash(), who=session["user"])
            if not jid:
                flash("The schedule's tags, groups, models and names match no RouterOS device.", "error")
                return redirect(url_for("binary_page"))
            return redirect(url_for("job", jid=jid))
        try:
            sched = schedules.validate(request.form.get, request.form.getlist)
            keep = int_field("keep", 7, *runner.KEEP_RANGE)
            pw = request.form.get("enc_password", "")
            if pw != request.form.get("enc_password2", ""):
                raise ValueError("The two passwords don't match.")
            if pw and (not runner.BACKUP_PW_RE.match(pw) or any(c in pw for c in "\"\\$")):
                raise ValueError("The password can have letters, digits and symbols except \" \\ and $, no spaces, "
                                 "up to 64.")
            if sched and not (pw or b.get("password")):
                raise ValueError("Set a password: kept files are always encrypted, as they hold the routers' users "
                                 "and keys.")
        except ValueError as e:
            flash(str(e) + " Nothing was saved.", "error")
            return redirect(url_for("binary_page", edit=1) + "#schedule")      # the schedule stays open
        if sched:
            old = schedules.normalize(b.get("schedule")) or {}
            if not old or {k: old.get(k) for k in SCHED_TIMING} != {k: sched[k] for k in SCHED_TIMING}:
                old = {"last_job": old.get("last_job")}        # new timing: wait for its next due time
            sched.update(last_run=old.get("last_run"), last_job=old.get("last_job"),
                         created=old.get("created") or int(time.time()))

        def upd(s):
            s["binary"]["schedule"] = sched
            s["binary"]["keep"] = keep
            if pw:
                s["binary"]["password"] = pw
        core.update_state(upd)
        log("binary backup schedule saved", (f"runs {schedules.describe(sched)}, keeps {keep}" if sched else "off")
            + ("; password changed" if pw else ""))
        flash(("Saved. Binary backups run " + schedules.describe(sched) + f", keeping the newest {keep} of each "
               "device.") if sched else "Saved. Scheduled binary backups are off; files already kept stay.", "ok")
        return redirect(url_for("binary_page"))
    nodes = nodes_or_flash()
    sc = schedules.normalize(b.get("schedule"))
    nd = schedules.next_due(sc) if sc else 0
    full = {runner.safe_file_name(n["name"]): n for n in nodes}
    kept = []
    for d, (count, newest, size) in sorted(runner.kept_summary().items()):
        n = full.get(d)
        kept.append({"dir": d, "name": n["name"] if n else d, "full": n["_full"] if n else None, "count": count,
                     "newest": datetime.datetime.fromtimestamp(newest).strftime("%Y-%m-%d %H:%M"),
                     "size": size, "files": runner.kept_backups(n["name"] if n else d)})
    return render_template("binary.html", sc=sc, keep=b.get("keep", 7), has_pw=bool(b.get("password")),
                           open_sched=request.args.get("edit") == "1",
                           desc=schedules.describe(sc) if sc else "",
                           next=datetime.datetime.fromtimestamp(nd).strftime("%a %Y-%m-%d %H:%M") if nd else "",
                           count=len(schedules.binary_targets(sc, nodes, core.tags_by_name())) if sc else 0,
                           last_job=(sc or {}).get("last_job"), kept=kept, days=schedules.DAYS,
                           every=schedules.EVERY, hour_steps=schedules.HOUR_STEPS, keep_range=runner.KEEP_RANGE,
                           fmt_ts=lambda x: datetime.datetime.fromtimestamp(x).strftime("%Y-%m-%d %H:%M"))


@app.get("/binary/<dname>/<fname>")
@require("admin")
def binary_file(dname, fname):
    """Download one kept .backup file."""
    if runner.safe_file_name(dname) != dname or not re.fullmatch(r"[A-Za-z0-9._-]+\.backup", fname) \
            or fname.startswith("."):
        abort(404)
    path = os.path.join(runner.kept_dir(dname), fname)
    if not os.path.isfile(path):
        abort(404)
    log("binary backup downloaded", f"{fname} (kept)")
    with open(path, "rb") as f:
        return Response(f.read(), mimetype="application/octet-stream",
                        headers={"Content-Disposition": download_header(fname)})


@app.post("/jobs/<jid>/binary/delete")
@require("admin")
def job_binary_delete(jid):
    """Delete a one-off job's .backup files now instead of after a day. Kept files are deleted on Binary backups."""
    import shutil
    try:
        d = runner.bin_dir(jid)
        runner.load_job(jid)
    except (ValueError, FileNotFoundError):
        abort(404)
    if os.path.isdir(d):
        shutil.rmtree(d, ignore_errors=True)
        log("binary backups deleted", f"job {jid}")
        flash("The job's backup files are deleted.", "ok")
    return redirect(url_for("job", jid=jid))


@app.get("/jobs/<jid>/binary")
@require("admin")
def job_binary(jid):
    """The job's .backup files: one (?name=) or all of them as a zip."""
    import zipfile
    try:
        j = runner.load_job(jid)
        d = runner.bin_dir(jid)
    except (ValueError, FileNotFoundError):
        abort(404)
    files = {k: (v if "/" in v else os.path.join(jid, v)) for k, v in ((j.get("binary") or {}).get("files") or {}).items()}
    files = {k: os.path.join(runner.BIN_DIR, v) for k, v in files.items()}
    files = {k: v for k, v in files.items() if os.path.isfile(v) and
             os.path.realpath(v).startswith(os.path.realpath(runner.BIN_DIR) + os.sep)}
    if not files:
        flash("These backup files are gone: they're deleted a day after the job.", "error")
        return redirect(url_for("job", jid=jid))
    want = request.args.get("name")
    if want:
        if want not in files:
            abort(404)
        log("binary backup downloaded", f"{want} from job {jid}")
        with open(files[want], "rb") as f:
            return Response(f.read(), mimetype="application/octet-stream",
                            headers={"Content-Disposition": download_header(os.path.basename(files[want]))})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path in files.values():
            z.write(path, os.path.basename(path))
    log("binary backups downloaded", f"job {jid}: {len(files)} file(s)")
    return Response(buf.getvalue(), mimetype="application/zip",
                    headers={"Content-Disposition": download_header(f"binary-backups-{jid}.zip")})


@app.route("/health", methods=["GET", "POST"])
@require("viewer")
def health_page():
    if request.method == "POST":
        if not can("admin"):
            abort(403)
        action = request.form.get("action")
        if action == "stale":
            try:
                hours = int_field("stale_hours", 48, 0, 24 * 90)
            except ValueError as e:
                flash(str(e), "error")
                return redirect(url_for("health_page"))
            core.update_state(lambda s: s.__setitem__("stale_hours", hours))
            log("stale warning set", f"{hours} h")
            flash("Saved. " + (f"Devices without a good backup for {health.age_text(hours)} are listed and alerted."
                               if hours else "Stale-backup warnings are off."), "ok")
        elif action == "save_check":
            f = request.form
            try:
                rule = health.validate_rule({"id": f.get("id") or None, "name": f.get("name"), "kind": f.get("kind"),
                                             "pattern": f.get("pattern"), "regex": f.get("regex"),
                                             "models": f.get("models"), "groups": f.get("groups"),
                                             "tags": f.get("tags"), "enabled": bool(f.get("enabled")),
                                             "notes": f.get("notes")})
            except ValueError as e:
                flash(str(e), "error")
                return redirect(url_for("health_page", edit=f.get("id") or "new"))

            def fn(s):
                rules = [r for r in s["checks"] if r["id"] != rule["id"]]
                old = [i for i, r in enumerate(s["checks"]) if r["id"] == rule["id"]]
                rules.insert(old[0] if old else len(rules), rule)
                s["checks"] = rules[:200]
            core.update_state(fn)
            log("config check saved", rule["name"])
            flash(f"Check \"{rule['name']}\" saved.", "ok")
        elif action == "delete_check":
            rid = request.form.get("id", "")
            core.update_state(lambda s: s.__setitem__("checks", [r for r in s["checks"] if r["id"] != rid]))
            log("config check deleted", rid)
            flash("Check deleted.", "ok")
        return redirect(url_for("health_page"))

    nodes = nodes_or_flash()
    st = core.load_state()
    h = health.load()
    stale = health.stale(nodes, st, h)
    good = health.last_good(nodes, h)
    fmt = lambda e: datetime.datetime.fromtimestamp(e).strftime("%Y-%m-%d %H:%M") if e else "never"  # noqa: E731
    by = {n["name"]: n for n in nodes}
    stale_rows = sorted(({"name": k, "full": by[k]["_full"], "status": by[k]["_status"], "since": fmt(v["since"]),
                          "age": health.age_text(v["age_h"])} for k, v in stale.items()),
                        key=lambda r: r["since"])
    checks = health.run_checks(nodes, st)
    rules = st["checks"]
    edit = request.args.get("edit", "")
    editing = next((r for r in rules if r["id"] == edit), None) if edit and edit != "new" else None
    return render_template("health.html", stale=stale_rows, hours=health.stale_hours(st), rules=rules,
                           results=checks["results"], by=by, editing=editing, new=edit == "new",
                           total=len(nodes), last_good={k: fmt(v) for k, v in good.items()},
                           model_items=_model_items() if can("admin") else [],
                           tag_items=core.tag_items() if can("admin") else [],
                           groups=[[g, ""] for g in sorted({n.get("group") or "" for n in nodes} - {""})])


def diff_lines(text):
    lines = []
    for line in (text or "No differences.").splitlines():
        kind = ("add" if line.startswith("+") and not line.startswith("+++") else
                "del" if line.startswith("-") and not line.startswith("---") else
                "hunk" if line.startswith("@@") else "ctx")
        lines.append((kind, line))
    return lines


@app.get("/node-diff/<path:full>")
@require("viewer")
def node_diff(full):
    name, group = core.split_full(full)
    locs = _device_files(name, group)
    new = check_oid(request.args.get("new"))
    repo, path = core.version_file(locs, new)
    if not repo:
        abort(404)
    old = request.args.get("old")
    if old:
        old = check_oid(old)
        orepo, opath = core.version_file(locs, old)
        if not orepo:
            abort(404)
    else:            # the device's version before `new`, across a group change too, not just the commit before
        hist = core.history_all(locs, limit=100000)
        idx = next((i for i, v in enumerate(hist) if v["oid"] == new and v["path"] == path), None)
        prev = hist[idx + 1] if idx is not None and idx + 1 < len(hist) else None
        old, orepo, opath = (prev["oid"], prev["repo"], prev["path"]) if prev else (None, None, None)
    if old and orepo == repo:
        out = core.git(repo, "diff", "--no-color", "-U4", f"{old}:{opath}", f"{new}:{path}")
        text = out.stdout or out.stderr
        title = f"{old[:8]} → {new[:8]}"
    elif old:        # the two versions are in different repositories (one repository per group)
        a = core.git(orepo, "show", f"{old}:{opath}").stdout.splitlines()
        b = core.git(repo, "show", f"{new}:{path}").stdout.splitlines()
        text = "\n".join(difflib.unified_diff(a, b, opath, path, lineterm="", n=4))
        title = f"{old[:8]} → {new[:8]}"
    else:                                # the device's first version: everything is new
        text = core.git(repo, "show", "--no-color", "--format=", "-U4", new, "--", path).stdout
        title = f"first version {new[:8]}"
    if old and opath != path:
        title += f" (moved from {core._file_group(orepo, opath) or 'no group'} to {core._file_group(repo, path) or 'no group'})"
    return render_template("diff.html", full=full, name=name, title=title, lines=diff_lines(text))


@app.route("/compare")
@require("viewer")
def compare():
    nodes = sorted(nodes_or_flash(), key=lambda n: n["name"])
    a, b = request.args.get("a", ""), request.args.get("b", "")
    lines = None
    if a and b:
        texts = []
        for full in (a, b):
            name, group = core.split_full(full)
            hist = core.history_all(_device_files(name, group), limit=1)
            texts.append(core.git(hist[0]["repo"], "show", f"{hist[0]['oid']}:{hist[0]['path']}").stdout if hist else "")
        lines = diff_lines("\n".join(difflib.unified_diff(texts[0].splitlines(), texts[1].splitlines(),
                                                           a, b, lineterm="", n=3)))
    return render_template("compare.html", nodes=nodes, a=a, b=b, lines=lines)


@app.route("/changes")
@require("viewer")
def changes():
    orphans = None
    if can("admin"):
        try:
            orphans = core.orphan_files(core.ox_nodes_raw())
        except Exception:  # noqa: BLE001 - Oxidized not answering: without its device list nothing can be judged
            orphans = None
    return render_template("changes.html", rows=core.recent_changes(300), orphans=orphans)


@app.post("/changes/remove-files")
@require("admin")
def remove_files():
    wanted = set(request.form.getlist("file"))
    try:
        nodes = core.ox_nodes_raw()
    except Exception:  # noqa: BLE001
        flash("Oxidized isn't answering, so the panel can't tell which files still belong to a device. "
              "Nothing was removed.", "error")
        return redirect(url_for("changes"))
    by_repo = {}
    for o in core.orphan_files(nodes):              # only files that are still orphans now, whatever was posted
        if f"{o['repo']}|{o['path']}" in wanted:
            by_repo.setdefault(o["repo"], []).append(o["path"])
    if not by_repo:
        flash("Pick at least one file to remove.", "error")
        return redirect(url_for("changes"))
    done = 0
    for repo, paths in by_repo.items():
        try:
            core.remove_files(repo, paths, session["user"])
            done += len(paths)
            log("removed files with no current device", f"{repo}: " + ", ".join(paths))
        except Exception as e:  # noqa: BLE001
            flash(f"{repo}: {e}", "error")
    if done:
        flash(f"Removed {done} file(s). Their history is kept: earlier versions can still be viewed and restored "
              "from the device's history or git. The next GitHub push removes them there too.", "ok")
    return redirect(url_for("changes"))


@app.route("/help/restore")
@require("viewer")
def help_restore():
    return render_template("help_restore.html")


def device_kind(name, model=None):
    """The restore guide for a device ("routeros", "edgeos", "edgeswitch", "airos", or "other") and the file
    extension used for downloads (same as on GitHub)."""
    cfg, _ = core.load_config()
    models = {n.get("hostname"): n.get("os") for n in core.cached_source() or []}
    m = (model or models.get(name) or (cfg or {}).get("model") or "").lower()
    ext = ghsync.ext_for_model(m, *ghsync.ext_table()) or ".txt"
    return (m if m in RESTORE_GUIDES else "other"), ext


RESTORE_GUIDES = ("routeros", "edgeos", "edgeswitch", "airos")


@app.route("/search")
@require("viewer")
def search():
    q = request.args.get("q", "").strip()
    regex = bool(request.args.get("regex"))
    results, error = [], None
    if q:
        for repo in core.repos():
            args = ["grep", "-n", "-I", "-i", "--max-count=20"]
            args += ["-E", "-e", q] if regex else ["-F", "-e", q]
            out = core.git(repo, *args, "HEAD")
            if out.returncode not in (0, 1):
                error = out.stderr.strip()
                continue
            for line in out.stdout.splitlines()[:1000]:
                parts = line.split(":", 3)
                if len(parts) == 4:
                    results.append({"path": parts[1], "line": parts[2], "text": parts[3]})
    return render_template("search.html", q=q, regex=regex, results=results, error=error)


@app.route("/inventory")
@require("viewer")
def inventory():
    st = core.load_state()
    rows, error = [], None
    try:
        for d in core.librenms_get(st, "devices").get("devices", []):
            up = d.get("uptime") or 0
            rows.append({"name": core.display_name(d), "sysname": d.get("sysName") or "", "hostname": d.get("hostname") or "",
                         "os": d.get("os") or "", "hardware": d.get("hardware") or "",
                         "version": d.get("version") or "", "serial": d.get("serial") or "",
                         "location": d.get("location") or "", "status": "up" if d.get("status") in (1, True) else "down",
                         "uptime_days": round(int(up) / 86400, 1) if str(up).isdigit() else ""})
    except Exception as e:  # noqa: BLE001
        error = str(e)
    rows.sort(key=lambda r: r["name"].lower())
    if request.args.get("csv"):
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=list(rows[0]) if rows else ["sysname"])
        w.writeheader()
        w.writerows(rows)
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="inventory.csv"'})
    return render_template("inventory.html", rows=rows, error=error)


# --------------------------------------------------------------------------- commands

@app.route("/commands", methods=["GET", "POST"])
@require("operator")
def commands():
    nodes = sorted(nodes_or_flash(), key=lambda n: n["name"])
    st = core.load_state()
    if request.method == "POST":
        action = request.form.get("action")
        if action in ("save_preset", "delete_preset"):
            if not can("admin"):
                abort(403, "Only admins can change presets.")
            pname = request.form.get("preset_name", "").strip()
            if not pname or len(pname) > 80:
                flash("Give the preset a name.", "error")
            elif action == "delete_preset":
                core.update_state(lambda s: s["presets"].pop(pname, None))
                log("preset deleted", pname)
                flash(f"Preset '{pname}' deleted.", "ok")
            else:
                cred = "push" if request.form.get("cred") == "push" else "backup"
                try:
                    sched = schedules.validate(request.form.get, request.form.getlist)
                except ValueError as e:
                    flash(str(e) + " The preset wasn't saved.", "error")
                    return redirect(url_for("commands", preset=pname if pname in st["presets"] else None))
                preset = {"command": request.form.get("command", ""), "mode": request.form.get("mode", "script"),
                          "cred": cred, "description": request.form.get("description", "")[:200]}
                if not preset["command"].strip():
                    flash("Enter the commands before saving a preset.", "error")
                    return redirect(url_for("commands"))
                if sched:
                    old = (st["presets"].get(pname) or {}).get("schedule") or {}
                    if schedules.normalize(old) and {k: v for k, v in schedules.normalize(old).items()
                                                     if k in ("every", "times", "days", "hours", "minute", "mday")} != \
                            {k: sched[k] for k in ("every", "times", "days", "hours", "minute", "mday")}:
                        old = {"last_job": old.get("last_job")}     # new timing: wait for its next due time
                    sched.update(last_run=old.get("last_run"), last_job=old.get("last_job"),
                                 created=old.get("created") or int(time.time()))
                    preset["schedule"] = sched
                core.update_state(lambda s: s["presets"].__setitem__(pname, preset))
                log("preset saved", pname + (f" (scheduled {schedules.describe(sched)})" if sched else ""))
                flash(f"Preset '{pname}' saved." + (f" It runs {schedules.describe(sched)}." if sched else "")
                      + (" A one-time account isn't saved with a preset: it uses the backup account; pick the "
                         "account each time you run it." if request.form.get("cred") == "once" else ""), "ok")
            return redirect(url_for("commands", preset=pname))

        names = request.form.getlist("names")
        by_name = {n["name"]: n for n in nodes}
        targets = [{"name": nm, "ip": by_name[nm].get("ip") or nm, "model": by_name[nm].get("model"),
                    "group": by_name[nm].get("group")} for nm in names if nm in by_name]
        command = request.form.get("command", "").strip()
        cred = request.form.get("cred", "backup")
        mode = request.form.get("mode", "script")
        try:
            threads = int_field("threads", 5, 1, 20)
            timeout = int_field("timeout", 30, 5, 600)
        except ValueError as e:
            flash(str(e), "error")
            return redirect(url_for("commands"))
        if cred not in ("backup", "push", "once") or mode not in ("script", "lines"):
            abort(400)
        if cred in ("push", "once") and not can("admin"):
            abort(403, "Only admins can run commands with the write-capable account or another account.")
        login = None
        if cred == "once":
            login = (request.form.get("once_user", "").strip(), request.form.get("once_password", ""))
            if not login[0] or len(login[0]) > 100 or any(c.isspace() for c in login[0]):
                flash("Enter the username to log in with (no spaces).", "error")
                return redirect(url_for("commands"))
        if not targets or not command:
            flash("Pick at least one device and enter a command.", "error")
            return redirect(url_for("commands"))
        if cred in ("push", "once") and request.form.get("confirm", "").strip() != str(len(targets)):
            flash(f"To run with the write account, type the number of devices ({len(targets)}) to confirm.", "error")
            return redirect(url_for("commands"))
        jid = runner.start_job(session["user"], request.form.get("job_name", "").strip()[:100], command, mode, cred,
                               targets, threads=threads, timeout=timeout,
                               stop_on_error=bool(request.form.get("stop_on_error")),
                               backup_after=bool(request.form.get("backup_after")), login=login)
        acct = f"one-time account {login[0]}" if login else f"{cred} account"
        log("command run", f"job {jid}: {len(targets)} device(s), {acct}: {command[:200]}")
        return redirect(url_for("job", jid=jid))

    preselect = set(request.args.getlist("names"))
    preset_name = request.args.get("preset", "")
    preset = st["presets"].get(preset_name, {})
    push_ready = bool(st["push_creds"]["default"].get("username") or st["push_creds"]["models"]
                      or st["push_creds"]["groups"])
    tags = core.tags_by_name()
    # Which user each account logs in as on each device, so the page can say who a run will log in as.
    cfg, _err = core.load_config()
    users = {}
    for n in nodes:
        kinds = ("backup", "push") if can("admin") else ("backup",)
        users[n["name"]] = {k: core.resolve_access(cfg, st, n["name"], n.get("model"), n.get("group"), k)["username"]
                            or "" for k in kinds}
    want_cred = preset.get("cred", "backup")
    if want_cred == "push" and not (can("admin") and push_ready):
        if preset:
            flash("This preset uses the command account, which " + ("isn't set up yet (Credentials page)."
                  if can("admin") else "only admins can use.") + " The backup account is selected instead.", "error")
        want_cred = "backup"
    scheduled = [{"name": k, "desc": schedules.describe(p["schedule"]), "cred": p.get("cred", "backup"),
                  "next": (datetime.datetime.fromtimestamp(schedules.next_due(p["schedule"])).strftime("%a %Y-%m-%d %H:%M")
                          if schedules.next_due(p["schedule"]) else "—"),
                  "last_job": p["schedule"].get("last_job"),
                  "count": len(schedules.targets(p["schedule"], nodes, tags))}
                 for k, p in sorted(st["presets"].items()) if p.get("schedule")]
    return render_template("commands.html", nodes=nodes, preselect=preselect, presets=st["presets"],
                           scheduled=scheduled, days=schedules.DAYS, every=schedules.EVERY,
                           sched_now=schedules.normalize(preset.get("schedule")),
                           hour_steps=schedules.HOUR_STEPS,
                           users=users, want_cred=want_cred,
                           tags=tags, all_tags=sorted({x for v in tags.values() for x in v}),
                           preset_name=preset_name if preset else "", preset=preset, push_ready=push_ready,
                           groups=sorted({n.get("group") or "" for n in nodes} - {""}),
                           models=sorted({n.get("model") or "" for n in nodes} - {""}))


@app.route("/jobs")
@require("viewer")
def jobs():
    return render_template("jobs.html", jobs=runner.list_jobs())


@app.route("/jobs/<jid>")
@require("viewer")
def job(jid):
    try:
        j = runner.load_job(jid)
    except (ValueError, FileNotFoundError):
        abort(404)
    if request.args.get("format") == "json":
        return jsonify({"status": j["status"], "counts": runner.summarize(j),
                        "results": {k: {"status": v["status"]} for k, v in j["results"].items()}})
    view = request.args.get("view", "grouped")
    if view not in ("grouped", "loose", "devices"):
        view = "grouped"
    if request.args.get("download") == "grouped":
        text = "\n".join(
            f"===== {len(g['devices'])} device(s) [{g['status']}]: {', '.join(d['name'] for d in g['devices'])} =====\n"
            f"{g['output']}\n" for g in runner.group_results(j, loose=view == "loose"))
        return Response(f"Job {j['id']}: {j['name']}\nCommand:\n{j['command']}\n\n{text}", mimetype="text/plain",
                        headers={"Content-Disposition": f'attachment; filename="job-{j["id"]}-grouped.txt"'})
    if request.args.get("download"):
        text = "\n".join(f"===== {name} ({r['ip']}) [{r['status']}] =====\n{r['output']}\n"
                         for name, r in j["results"].items())
        return Response(f"Job {j['id']}: {j['name']}\nCommand:\n{j['command']}\n\n{text}", mimetype="text/plain",
                        headers={"Content-Disposition": f'attachment; filename="job-{j["id"]}.txt"'})
    groups = runner.group_results(j, loose=view == "loose") if view != "devices" else None
    bin_left = None
    if j.get("binary"):
        try:
            runner.bin_dir(j["id"])
            bin_left = [k for k, v in j["binary"]["files"].items()
                        if os.path.exists(os.path.join(runner.BIN_DIR, v if "/" in v else os.path.join(j["id"], v)))]
        except ValueError:
            bin_left = []
    return render_template("job.html", j=j, counts=runner.summarize(j), view=view, groups=groups, bin_left=bin_left)


@app.post("/jobs/<jid>/stop")
@require("operator")
def job_stop(jid):
    if runner.stop_job(jid):
        log("command run stopped", jid)
        flash("Stopping: devices already running finish; the rest are skipped.", "ok")
    else:
        flash("That job isn't running.", "error")
    return redirect(url_for("job", jid=jid))


# --------------------------------------------------------------------------- source & filters

@app.get("/source/nodes.json")
def source_nodes():
    """Node list for Oxidized's http source. Authenticated by the source token, not the login."""
    if request.headers.get("X-Forwarded-For") is not None:
        abort(404)      # came through a proxy (Caddy): only Oxidized, on Docker's network, gets the device list
    st = core.load_state()
    token = request.headers.get("X-Auth-Token", "")
    if not st["source_token"] or not hmac.compare_digest(token, st["source_token"]):
        abort(401)
    try:
        nodes = core.refresh_source_cache(st)
    except Exception as e:  # noqa: BLE001
        nodes = core.cached_source()        # never hand Oxidized an empty list because LibreNMS hiccuped
        if nodes is None:
            app.logger.error("source: LibreNMS failed and no cache: %s", e)
            abort(503)
        app.logger.warning("source: LibreNMS failed (%s); served %d cached nodes", e, len(nodes))
    return jsonify(nodes)


@app.route("/source", methods=["GET", "POST"])
@require("admin")
def source():
    if request.method == "POST":
        form = request.form.get("form")
        if form == "librenms":
            def fn(st):
                st["librenms_url"] = request.form.get("librenms_url", "").strip()
                if request.form.get("librenms_token"):
                    st["librenms_token"] = request.form["librenms_token"].strip()
                st["librenms_verify_tls"] = bool(request.form.get("verify_tls"))
            core.update_state(fn)
            log("librenms connection saved")
            flash("LibreNMS connection saved.", "ok")
        elif form == "rules":
            bad = []
            rules = []
            for line in request.form.get("group_rules", "").splitlines():
                parts = line.split()
                if not parts:
                    continue
                try:
                    if len(parts) != 3 or parts[0] not in core.GROUP_RULE_FIELDS or core.bad_file_name(parts[2]):
                        raise ValueError
                    re.compile(parts[1])
                    rules.append({"field": parts[0], "regex": parts[1], "group": parts[2]})
                except (ValueError, re.error):
                    bad.append(line)
            tag_rules = []
            for line in request.form.get("tag_rules", "").splitlines():
                parts = line.split()
                if not parts:
                    continue
                try:
                    if len(parts) != 3 or parts[0] not in core.GROUP_RULE_FIELDS or not core.norm_tag(parts[2]):
                        raise ValueError
                    re.compile(parts[1])
                    tag_rules.append({"field": parts[0], "regex": parts[1], "tag": core.norm_tag(parts[2])})
                except (ValueError, re.error):
                    bad.append(line)
            extra = []
            for line in request.form.get("extra_devices", "").splitlines():
                parts = line.split()
                if not parts:
                    continue
                if len(parts) < 2 or len(parts) > 4 or not all(NAME_RE.match(p) for p in parts) or \
                        not extra_devices.NAME_RE.match(parts[0]) or \
                        (len(parts) > 2 and not extra_devices.NAME_RE.match(parts[2])):
                    bad.append(line)
                    continue
                e = {"hostname": parts[0], "model": parts[1]}
                if len(parts) > 2:
                    e["group"] = parts[2]
                if len(parts) > 3:
                    e["ip"] = parts[3]
                extra.append(e)

            os_map = {}
            for frm, to in zip(request.form.getlist("map_from"), request.form.getlist("map_to")):
                frm, to = frm.strip().lower(), to.strip().lower()
                if not frm and not to:
                    continue
                if not (frm and to and NAME_RE.match(frm) and NAME_RE.match(to)):
                    bad.append(f"{frm or '?'} → {to or '?'}")
                    continue
                os_map[frm] = to
                if not oxmodels.is_known(to):
                    flash(f"Oxidized has no model called '{to}' (map for {frm}); those devices will be skipped by "
                          "Oxidized until it does.", "error")

            def fn(st):
                r = st["rules"]
                r["os_map"] = os_map
                r["include_groups"] = request.form.getlist("include_groups")
                r["exclude_os"] = request.form.getlist("exclude_os")
                r["exclude_hosts"] = [h.strip() for h in request.form.get("exclude_hosts", "").splitlines()
                                      if h.strip()]
                r["group_rules"] = rules
                r["tag_rules"] = tag_rules
                r["lnms_group_tags"] = bool(request.form.get("lnms_group_tags"))
                nb = request.form.get("name_by")
                r["name_by"] = nb if nb in ("display", "sysname", "hostname") else "display"
                st["extra_devices"] = extra
            core.update_state(fn)
            refresh_tags()
            log("source rules saved")
            for b in bad:
                flash(f"Ignored line (wrong format): {b}", "error")
            if request.form.get("apply"):
                try:
                    how = core.reload_devices()
                    flash("Rules saved and Oxidized told to reload its node list." if how == "reloaded" else
                          "Rules saved. Oxidized wasn't running (a new install waits for its first device), so it "
                          "was restarted with this device list; it's ready in about a minute.", "ok")
                except Exception as e:  # noqa: BLE001
                    flash(f"Rules saved, but Oxidized couldn't be reloaded or restarted: {e}", "error")
            else:
                flash("Rules saved. The preview below shows the result.", "ok")
        elif form == "regen_token":
            core.update_state(lambda st: st.__setitem__("source_token", secrets.token_urlsafe(32)))
            log("source token regenerated")
            if core.sync_source_config():
                flash("New source token made. Oxidized was given it and restarted.", "ok")
            else:
                flash("New source token made. Click 'Point Oxidized at this panel' so Oxidized uses it.", "ok")
        return redirect(url_for("source"))

    st = core.load_state()
    preview, groups, os_seen, error = [], [], set(), None
    try:
        preview = core.compute_nodes(st)
        os_seen = {r["facts"]["src_os"] for r in preview if r["facts"]["src_os"] and r["facts"]["origin"] == "librenms"}
        if st["librenms_url"] and st["librenms_token"]:
            groups = [g.get("name") for g in core.librenms_get(st, "devicegroups").get("groups", [])]
    except Exception as e:  # noqa: BLE001
        error = str(e)
    os_seen |= set(st["rules"]["exclude_os"])
    cfg, _ = core.load_config()
    src_url = dig(cfg or {}, "source", "http", "url", default="")
    included = sum(1 for r in preview if not r["excluded"])
    rules_text = "\n".join(f"{g['field']} {g['regex']} {g['group']}" for g in st["rules"]["group_rules"])
    tag_text = "\n".join(f"{g['field']} {g['regex']} {g['tag']}" for g in st["rules"].get("tag_rules", []))
    # positional: a device with an address but no group gets "default", or the address would read back as a group
    extra_text = "\n".join(" ".join(x for x in (e["hostname"], e.get("model", ""),
                                                e.get("group") or ("default" if e.get("ip") else ""), e.get("ip", ""))
                                    if x) for e in st["extra_devices"])
    return render_template("source.html", st=st, preview=preview, groups=groups, os_seen=sorted(os_seen),
                           error=error, using_panel=core.source_is_panel(cfg), src_url=src_url, included=included,
                           rules_text=rules_text, tag_text=tag_text, extra_text=extra_text, fields=core.GROUP_RULE_FIELDS,
                           panel_url=core.PANEL_SOURCE_URL, models=oxmodels.known())


@app.post("/source/point")
@require("admin")
def source_point():
    st = core.load_state()
    cfg, err = core.load_config()
    if cfg is None:
        flash(err, "error")
        return redirect(url_for("source"))
    if request.form.get("target") == "panel":
        if not ((st["librenms_url"] and st["librenms_token"]) or st["extra_devices"]):
            flash("The panel has no devices to give Oxidized yet: set up LibreNMS or add extra devices first.",
                  "error")
            return redirect(url_for("source"))
        if not core.source_is_panel(cfg):
            st["previous_source"] = core.dump_keep_tags(cfg.get("source"))
        cfg["source"] = core.panel_source_config(st["source_token"])
        msg = "Oxidized now takes its node list from this panel."
    else:
        if not st["previous_source"]:
            flash("No earlier source is saved to go back to.", "error")
            return redirect(url_for("source"))
        prev = st["previous_source"]
        cfg["source"] = core.load_keep_tags(prev) if isinstance(prev, str) else prev   # dict: saved by an older version
        msg = "Oxidized's original source is restored."
    try:
        core.save_config(cfg)
        core.save_state(st)
        core.restart_oxidized()
        log("source switched", request.form.get("target"))
        flash(msg + " Oxidized was restarted to pick it up.", "ok")
    except Exception as e:  # noqa: BLE001
        flash(f"Could not apply: {e}", "error")
    return redirect(url_for("source"))


# --------------------------------------------------------------------------- credentials

def _apply_entry(section, name, lower=False):
    if lower:
        name = name.lower()
    entry = section.get(name) if isinstance(section.get(name), dict) else {}
    user = request.form.get("username", "").strip()
    if user:
        entry["username"] = user
    else:
        entry.pop("username", None)
    if request.form.get("password"):
        entry["password"] = request.form["password"]
    if request.form.get("clear_password"):
        entry.pop("password", None)
    return name, entry


def _legacy_ssh_form(prefilled=False):
    """Older-SSH settings from a form: {var: value, or None to remove}. With prefilled=False (a form that starts
    empty, e.g. a new credentials row) a blank field leaves the setting as it is; with prefilled=True (device page,
    or a credentials row opened with Edit, whose fields show the current values) a blank field removes it."""
    if request.form.get("legacy_ssh_clear"):
        return dict.fromkeys(core.LEGACY_SSH_VARS)
    if request.form.get("legacy_ssh"):
        return dict(core.LEGACY_SSH_PRESET)
    out = {}
    for k in core.LEGACY_SSH_VARS:
        v = request.form.get(k, "").strip()
        if v:
            if not core.ALGO_LIST_RE.match(v):
                raise ValueError(f"{k}: give algorithm names separated by commas")
            out[k] = ", ".join(x.strip() for x in v.split(","))
        elif prefilled:
            out[k] = None
    return out


def _rename_entry(section, orig, name, lower=False):
    """Editing a per-model/per-group entry under a new name: move it, so no copy stays under the old name."""
    orig = (orig or "").strip()
    if lower:
        orig, name = orig.lower(), name.lower()
    if not orig or orig == name or orig not in section:
        return
    if name in section:
        raise ValueError(f"There is already an entry called {name}; edit or delete that one.")
    section[name] = section.pop(orig)


def _set_var(entry, key, value):
    """Set or (value None) remove one of Oxidized's vars in a models/groups entry, dropping an empty vars."""
    if value is not None:
        put(entry, value, "vars", key)
    elif isinstance(entry.get("vars"), dict):
        entry["vars"].pop(key, None)
        if not entry["vars"]:
            entry.pop("vars")


@app.route("/credentials", methods=["GET", "POST"])
@require("admin")
def credentials():
    cfg, err = core.load_config()
    if request.method == "POST":
        action = request.form.get("action")
        kind = request.form.get("kind")
        name = request.form.get("name", "").strip()
        try:
            if action and action.startswith("push_"):
                if action != "push_default" and not NAME_RE.match(name):
                    raise ValueError("Name may only use letters, digits, '-', '_' and '.'")

                def fn(st):
                    pc = st["push_creds"]
                    if action == "push_default":
                        _n, pc["default"] = _apply_entry({"d": pc["default"]}, "d")
                    elif action == "push_delete":
                        pc[kind].pop(name.lower() if kind == "models" else name, None)
                    elif action == "push_save" and kind in ("models", "groups"):
                        _rename_entry(pc[kind], request.form.get("orig"), name, lower=(kind == "models"))
                        n2, entry = _apply_entry(pc[kind], name, lower=(kind == "models"))
                        pc[kind][n2] = entry
                core.update_state(fn)
                log("command account changed", f"{action} {kind or ''} {name}")
                flash("Command account saved.", "ok")
                return redirect(url_for("credentials"))
            if cfg is None:
                raise ValueError(err)
            if action == "global":
                cfg["username"] = request.form.get("username", "").strip()
                if request.form.get("password"):
                    cfg["password"] = request.form["password"]
                port = int_field("ssh_port", lo=1, hi=65535)
                if port:
                    put(cfg, port, "vars", "ssh_port")
                elif isinstance(cfg.get("vars"), dict):
                    cfg["vars"].pop("ssh_port", None)
            elif action in ("save", "delete") and kind in ("models", "groups"):
                if not NAME_RE.match(name):
                    raise ValueError("Name may only use letters, digits, '-', '_' and '.'")
                section = cfg.get(kind) if isinstance(cfg.get(kind), dict) else {}
                if action == "delete":
                    section.pop(name.lower() if kind == "models" else name, None)
                else:
                    _rename_entry(section, request.form.get("orig"), name, lower=(kind == "models"))
                    n2, entry = _apply_entry(section, name, lower=(kind == "models"))
                    port = int_field("ssh_port", lo=1, hi=65535)
                    _set_var(entry, "ssh_port", port or None)
                    if request.form.get("clear_enable"):
                        _set_var(entry, "enable", None)
                    elif request.form.get("enable_nopass"):
                        _set_var(entry, "enable", True)            # Oxidized: run enable, no password asked
                    elif request.form.get("enable"):
                        _set_var(entry, "enable", request.form["enable"])
                    editing = bool(request.form.get("orig"))
                    for k, v in _legacy_ssh_form(prefilled=editing).items():
                        _set_var(entry, k, v)
                    inputs = [x for x in request.form.getlist("inputs") if x in INPUTS]
                    if inputs:
                        entry["input"] = ", ".join(inputs)
                    elif editing:
                        entry.pop("input", None)
                    ev = entry.get("vars") if isinstance(entry.get("vars"), dict) else {}
                    _ssh_options_form(ev, prefilled=editing)
                    if ev:
                        entry["vars"] = ev
                    else:
                        entry.pop("vars", None)
                    section[n2] = entry
                cfg[kind] = section
                if not section:
                    cfg.pop(kind, None)
            else:
                abort(400)
            core.save_config(cfg)
            restart = bool(request.form.get("restart"))
            if restart:
                core.restart_oxidized()
            log("backup credentials changed", f"{action} {kind or ''} {name}")
            flash("Saved." + (" Oxidized restarted." if restart else
                              " Restart Oxidized (Service page) for it to take effect."), "ok")
        except (ValueError, RuntimeError, OSError) as e:
            flash(f"Not saved: {e}", "error")
        return redirect(url_for("credentials"))

    def rows(section):
        out = []
        for name, e in sorted((section or {}).items()):
            e = e if isinstance(e, dict) else {}
            en = dig(e, "vars", "enable", default=None)
            out.append({"name": name, "username": e.get("username", ""), "has_password": bool(e.get("password")),
                        "ssh_port": dig(e, "vars", "ssh_port", default=""),
                        "enable": "" if en in (None, False, "") else ("no password" if en is True else "password set"),
                        "legacy": {k: dig(e, "vars", k, default="") or "" for k in core.LEGACY_SSH_VARS},
                        "inputs": [x.strip() for x in str(e.get("input") or "").split(",") if x.strip()],
                        "ssh": _ssh_options(e.get("vars")),
                        "other": sorted(k for k in e if k not in ("username", "password", "vars", "input")) +
                                 (["older SSH algorithms"] if any(dig(e, "vars", k) for k in core.LEGACY_SSH_VARS)
                                  else []) +
                                 (["connects by " + e["input"]] if e.get("input") else []) +
                                 (["SSH login options"] if any(dig(e, "vars", k) for k in
                                                               ("auth_methods", "ssh_keys", "ssh_no_exec",
                                                                "ssh_no_keepalive")) else [])})
        return out

    st = core.load_state()
    pc = st["push_creds"]
    g = {"username": (cfg or {}).get("username", ""), "has_password": bool((cfg or {}).get("password")),
         "ssh_port": dig(cfg or {}, "vars", "ssh_port", default="")}
    return render_template("credentials.html", err=err, g=g, all_models=oxmodels.known(), all_inputs=INPUTS,
                           auth_methods=AUTH_METHODS, key_hint=core.OX_HOME_DIR + "/keys/id_ed25519",
                           models=rows((cfg or {}).get("models")) if cfg else [],
                           groups=rows((cfg or {}).get("groups")) if cfg else [],
                           pd={"username": pc["default"].get("username", ""),
                               "has_password": bool(pc["default"].get("password"))},
                           pmodels=rows(pc["models"]), pgroups=rows(pc["groups"]))


# --------------------------------------------------------------------------- settings & raw config

# (key, label, path in Oxidized's config, type, Oxidized's default, help). A blank number or text field removes the
# setting, so Oxidized uses its default; a tick box always writes true or false.
SETTINGS = [
    ("Backups", [
        ("interval", "Backup interval (seconds)", ("interval",), int, 3600, "How often each device is backed up. 3600 = hourly, 86400 = daily."),
        ("threads", "Parallel threads", ("threads",), int, 30, "How many devices are backed up at the same time."),
        ("timeout", "Timeout (seconds)", ("timeout",), int, 20, "How long to wait for a device to connect or answer a command before giving up."),
        ("timelimit", "Time limit per backup (seconds)", ("timelimit",), int, 300,
         "A backup still running after this long is stopped, so one stuck device can't hold up the others."),
        ("retries", "Retries", ("retries",), int, 3, "How many more times to try a device after a failed backup."),
        ("remove_secret", "Hide secrets in saved configs", ("vars", "remove_secret"), bool, False,
         "Leaves passwords and keys out of the saved configs. Untick only if you want backups you can restore in "
         "full and the backup account is allowed to read secrets."),
        ("model", "Default model", ("model",), "model", "junos",
         "Used for a device with no model. The panel gives every device a model, so this rarely matters."),
    ]),
    ("Connections", [
        ("resolve_dns", "Look up device names in DNS", ("resolve_dns",), bool, True,
         "Unticked, Oxidized connects to each device's address exactly as the panel gives it."),
        ("ssh_secure", "Strict SSH (reject old algorithms, check host keys)", ("input", "ssh", "secure"), bool, False,
         "Refuses old SSH algorithms and unknown host keys. Leave unticked if you have older gear such as RouterOS 6."),
        ("http_ssl_verify", "Check HTTPS certificates", ("input", "http", "ssl_verify"), bool, True,
         "Only for device types backed up over HTTPS. Untick if they use self-signed certificates."),
    ]),
    ("Queue", [
        ("next_adds_job", "\"Back up now\" starts at once", ("next_adds_job",), bool, False,
         "Clicking Back up now starts that backup right away, instead of waiting for a free thread."),
        ("use_max_threads", "Always use every thread", ("use_max_threads",), bool, False,
         "Unticked, Oxidized uses only as many threads as it needs to back up every device within the interval."),
        ("history_size", "Runs remembered per device", ("stats", "history_size"), int, 10,
         "How many past backup attempts Oxidized lists for each device on its own web pages."),
    ]),
    ("Troubleshooting", [
        ("input_debug", "Record SSH session logs", ("input", "debug"), bool, False,
         "Saves everything sent and received to Oxidized's logs/ folder. Turn it off when you're done: the logs can "
         "include passwords."),
        ("debug", "Debug logging", ("debug",), bool, False, "Makes Oxidized's own log (Service page) much more detailed."),
    ]),
]
SETTINGS_FLAT = [s for _sec, items in SETTINGS for s in items]
INPUTS = ("ssh", "telnet", "scp", "ftp", "tftp", "http")
AUTH_METHODS = ("none", "publickey", "password", "keyboard-interactive")
KEY_PATH_RE = re.compile(r"^/[\w./-]{1,250}$")


def _remove_path(cfg, *path):
    """Remove cfg[path...], and any parent mapping left empty."""
    d, chain = cfg, []
    for k in path[:-1]:
        if not isinstance(d, dict) or not isinstance(d.get(k), dict):
            return
        chain.append((d, k)); d = d[k]
    if isinstance(d, dict):
        d.pop(path[-1], None)
    for parent, k in reversed(chain):
        if parent[k] == {}:
            parent.pop(k)


def _ssh_options_form(target_vars, prefilled=True):
    """SSH login options from a form into a vars dict: auth methods, key file, no exec, no keepalive.
    prefilled=False (a form that starts empty): leave unset what wasn't given."""
    methods = [m for m in request.form.getlist("auth_methods") if m in AUTH_METHODS]
    if methods:
        target_vars["auth_methods"] = methods
    elif prefilled:
        target_vars.pop("auth_methods", None)
    key = request.form.get("ssh_keys", "").strip()
    if key:
        if not KEY_PATH_RE.match(key):
            raise ValueError("SSH key file: give the full path of the key file as Oxidized sees it, e.g. "
                             f"{core.OX_HOME_DIR}/keys/id_ed25519")
        target_vars["ssh_keys"] = key
    elif prefilled:
        target_vars.pop("ssh_keys", None)
    for k in ("ssh_no_exec", "ssh_no_keepalive"):
        if request.form.get(k):
            target_vars[k] = True
        elif prefilled:
            target_vars.pop(k, None)


def _ssh_options(v):
    v = v if isinstance(v, dict) else {}
    am = v.get("auth_methods")
    return {"auth_methods": [str(x) for x in am] if isinstance(am, list) else
                            [x.strip() for x in str(am).split(",")] if am else [],
            "ssh_keys": v.get("ssh_keys") or "", "ssh_no_exec": bool(v.get("ssh_no_exec")),
            "ssh_no_keepalive": bool(v.get("ssh_no_keepalive"))}


@app.route("/settings", methods=["GET", "POST"])
@require("admin")
def settings():
    cfg, err = core.load_config()
    if request.method == "POST" and cfg is not None:
        try:
            for key, label, path, typ, default, _help in SETTINGS_FLAT:
                if typ is bool:
                    on = bool(request.form.get(key))
                    if dig(cfg, *path) is not None or on != default:     # don't write defaults that weren't there
                        put(cfg, on, *path)
                    continue
                val = request.form.get(key, "").strip()
                if not val:
                    _remove_path(cfg, *path)
                elif typ is int:
                    if not val.isdigit() or int(val) < (0 if key == "retries" else 1):
                        raise ValueError(f"{label}: give a whole number")
                    put(cfg, int(val), *path)
                elif typ == "model":
                    if not oxmodels.is_known(val.lower()):
                        raise ValueError(f"{label}: Oxidized has no model called {val}")
                    put(cfg, val.lower(), *path)
            inputs = [x for x in request.form.getlist("inputs") if x in INPUTS]
            if inputs:
                put(cfg, ", ".join(inputs), "input", "default")
            v = cfg.get("vars") if isinstance(cfg.get("vars"), dict) else {}
            _ssh_options_form(v)
            if v:
                cfg["vars"] = v
            else:
                cfg.pop("vars", None)
            core.save_config(cfg)
            wide = bool(request.form.get("edgeos_wide"))
            core.update_state(lambda s: s.__setitem__("edgeos_wide", wide))
            patched, notes = core.sync_model_patches()
            for note in notes:
                flash(note, "error")
            restart = bool(request.form.get("restart")) or patched
            if restart:
                core.restart_oxidized()
            log("oxidized settings changed")
            flash("Settings saved." + (" Oxidized restarted." if restart else
                                       " Restart Oxidized for them to take effect."), "ok")
        except (ValueError, RuntimeError, OSError) as e:
            flash(f"Not saved: {e}", "error")
        return redirect(url_for("settings"))
    sections = [(sec, [{"key": k, "label": label, "type": typ if isinstance(typ, str) else typ.__name__,
                        "value": dig(cfg or {}, *path, default=(default if typ is bool else "")),
                        "default": default, "help": h} for k, label, path, typ, default, h in items])
                for sec, items in SETTINGS]
    inputs = [x.strip() for x in str(dig(cfg or {}, "input", "default", default="ssh")).split(",")]
    return render_template("settings.html", sections=sections, err=err, inputs=inputs, all_inputs=INPUTS,
                           edgeos_wide=core.load_state().get("edgeos_wide", True),
                           ssh=_ssh_options((cfg or {}).get("vars")), auth_methods=AUTH_METHODS,
                           all_models=oxmodels.known(), key_hint=core.OX_HOME_DIR + "/keys/id_ed25519")


@app.route("/raw", methods=["GET", "POST"])
@require("admin")
def raw():
    if request.method == "POST":
        text = request.form.get("text", "").replace("\r\n", "\n")
        try:
            try:
                current = core.read_config_text()
            except FileNotFoundError:
                current = ""
            core.write_config_text(rawmask.unmask(text, current, app.secret_key))
            log("raw config saved")
            if request.form.get("restart"):
                core.restart_oxidized()
            flash("Config saved." + (" Oxidized restarted." if request.form.get("restart") else ""), "ok")
            return redirect(url_for("raw"))
        except yaml.YAMLError as e:
            flash(f"Not saved, the YAML is invalid: {e}", "error")
            return render_template("raw.html", text=text, hidden=0)
        except ValueError as e:
            flash(f"Not saved: {e}", "error")
            return render_template("raw.html", text=text, hidden=0)
        except (RuntimeError, OSError) as e:
            flash(f"Saved, but restart failed: {e}", "error")
            return redirect(url_for("raw"))
    hidden = 0
    try:
        text = core.read_config_text()
        try:
            text, hidden = rawmask.mask(text, app.secret_key)
        except (yaml.YAMLError, rawmask.TooComplex):
            flash("The config isn't valid YAML, so its passwords can't be hidden here. Fix it on the server, or "
                  "restore the previous version from the Service page.", "error")
            text = "# The config isn't valid YAML and is not shown, to keep its passwords off the screen.\n"
    except FileNotFoundError:
        text = ""
        flash(f"{core.CONFIG_FILE} not found.", "error")
    return render_template("raw.html", text=text, hidden=hidden)


# --------------------------------------------------------------------------- notifications

@app.route("/notifications", methods=["GET", "POST"])
@require("admin")
def notifications():
    if request.method == "POST":
        action = request.form.get("action")
        if action == "save":
            try:
                port = int_field("email_port", 587, 1, 65535)
                token = request.form.get("telegram_token", "").strip()
                chat_id = request.form.get("telegram_chat_id", "").strip()
                if token and not monitor.TG_TOKEN_RE.match(token):
                    raise ValueError("That Telegram bot token doesn't look right. It's like 123456789:ABC-def..., "
                                     "and @BotFather gives it to you.")
                if chat_id and not monitor.TG_CHAT_RE.match(chat_id):
                    raise ValueError("A Telegram chat ID is a number (groups start with -) or a @channelname.")
                panel_url = request.form.get("panel_url", "").strip().rstrip("/")
                if panel_url and not re.match(r"^https?://[A-Za-z0-9.\[\]:-]+(/[A-Za-z0-9._~/-]*)?$", panel_url):
                    raise ValueError("The panel's address is the start of its web address, like "
                                     "https://backups.example.com or http://192.0.2.10:8640.")
            except ValueError as e:
                flash(str(e), "error")
                return redirect(url_for("notifications"))

            def fn(st):
                n = st["notify"]
                n["events"] = {k: bool(request.form.get(f"ev_{k}"))
                               for k in ("fail", "recover", "change", "stale", "check", "job")}
                n["include_diff"] = bool(request.form.get("include_diff"))
                n["panel_url"] = panel_url
                em = n["email"]
                em.update(enabled=bool(request.form.get("email_enabled")),
                          host=request.form.get("email_host", "").strip(), port=port,
                          security=request.form.get("email_security", "starttls"),
                          username=request.form.get("email_username", "").strip(),
                          sender=request.form.get("email_sender", "").strip(),
                          to=[x.strip() for x in re.split(r"[,\s]+", request.form.get("email_to", "")) if x.strip()])
                if request.form.get("email_password"):
                    em["password"] = request.form["email_password"]
                n["webhook"].update(enabled=bool(request.form.get("webhook_enabled")),
                                    url=request.form.get("webhook_url", "").strip())
                tg = n["telegram"]
                tg["enabled"] = bool(request.form.get("telegram_enabled"))
                tg["chat_id"] = chat_id
                if token:
                    tg["token"] = token
                n["kuma"].update(enabled=bool(request.form.get("kuma_enabled")),
                                 url=request.form.get("kuma_url", "").strip())
            core.update_state(fn)
            log("notification settings saved")
            flash("Notification settings saved.", "ok")
        elif action == "sample":
            kind = request.form.get("kind", "")
            if kind not in monitor.SAMPLES:
                abort(400)
            try:
                sent = monitor.send_sample(core.load_state()["notify"], kind)
                flash(f"Sample \"{monitor.SAMPLES[kind][0]}\" sent by "
                      + (", ".join(sent) or "nothing: turn on at least one way to send first") + ".",
                      "ok" if sent else "error")
            except Exception as e:  # noqa: BLE001
                flash(f"Sending the sample failed: {e}", "error")
        elif action == "test":
            try:
                sent = monitor.send_test(core.load_state()["notify"])
                flash("Test sent by " + (", ".join(sent) or "nothing: turn on at least one way to send first") + ".",
                      "ok" if sent else "error")
            except Exception as e:  # noqa: BLE001
                flash(f"Test failed: {e}", "error")
        elif action == "tg_chats":
            token = core.load_state()["notify"]["telegram"]["token"]
            try:
                if not token:
                    raise ValueError("save the bot token first")
                chats = monitor.telegram_chats(token)
                if chats:
                    for cid, name in chats[:10]:
                        flash(f"Telegram chat {cid}: {name}", "ok")
                    flash("Copy the right number into Chat ID, then save and send a test.", "ok")
                else:
                    flash("No chats yet. Send your bot a message (or add it to the group and post there), then "
                          "click Find chat ID again.", "error")
            except Exception as e:  # noqa: BLE001
                flash(f"Couldn't ask Telegram: {e}", "error")
        elif action == "check":
            events = monitor.cycle()
            flash(f"Checked now: {len(events)} new event(s).", "ok")
        return redirect(url_for("notifications"))
    st = core.load_state()
    return render_template("notifications.html", n=st["notify"], mon=monitor.load_mon(), samples=monitor.SAMPLES,
                           interval=monitor.INTERVAL)


# --------------------------------------------------------------------------- github

def gh_generate_key():
    d = os.path.dirname(ghsync.GH_KEY)
    os.makedirs(d, exist_ok=True)
    for p in (ghsync.GH_KEY, ghsync.GH_KEY + ".pub"):
        if os.path.exists(p):
            os.remove(p)
    r = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "oxidized-backups", "-f", ghsync.GH_KEY],
                       capture_output=True, text=True, timeout=30)
    if r.returncode:
        raise RuntimeError(r.stderr.strip() or "ssh-keygen failed")
    core.own(d, 0o700)
    core.own(ghsync.GH_KEY, 0o600)
    core.own(ghsync.GH_KEY + ".pub", 0o644)


def gh_pubkey():
    try:
        with open(ghsync.GH_KEY + ".pub") as f:
            return f.read().strip()
    except FileNotFoundError:
        return ""


def _remote_host(remote):
    if remote.startswith("ssh://"):
        user, hostport = remote[6:].split("/", 1)[0].split("@", 1)
        host, _, port = hostport.partition(":")
        return user, host, port or "22"
    user, rest = remote.split("@", 1)
    return user, rest.split(":", 1)[0], "22"


def gh_test(remote):
    user, host, port = _remote_host(remote)
    r = subprocess.run(["ssh", *ghsync.ssh_opts(), "-p", port, "-T", "--", f"{user}@{host}"],
                       capture_output=True, text=True, timeout=40)
    out = (r.stdout + r.stderr).strip()
    return "successfully authenticated" in out.lower(), out


def gh_hook(cfg):
    for name, h in ((cfg or {}).get("hooks") or {}).items():
        if isinstance(h, dict) and h.get("type") == "githubrepo":
            return name, h
    return None, None


def _remove_oxidized_hook(cfg):
    """Remove Oxidized's githubrepo hook (other hooks stay). Returns True if there was one."""
    name, _ = gh_hook(cfg)
    if not name or cfg is None:
        return False
    cfg["hooks"].pop(name)
    if not cfg["hooks"]:
        cfg.pop("hooks")
    core.save_config(cfg)
    core.restart_oxidized()
    return True


def _set_oxidized_hook(cfg, remote):
    """Oxidized pushes by itself after every stored config, with the panel's deploy key."""
    name, _ = gh_hook(cfg)
    hooks = cfg.get("hooks") if isinstance(cfg.get("hooks"), dict) else {}
    hooks[name or HOOK_NAME] = {
        "type": "githubrepo", "events": ["post_store"], "remote_repo": remote,
        "publickey": f"{core.OX_HOME_DIR}/.ssh/github.pub", "privatekey": f"{core.OX_HOME_DIR}/.ssh/github"}
    cfg["hooks"] = hooks
    core.save_config(cfg)
    core.restart_oxidized()


def _record_push(ok, out, how):
    last = {"at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "ok": ok, "output": out[-3000:],
            "how": how}
    core.update_state(lambda st: st.__setitem__("github_last", last))
    log("github " + how, "ok" if ok else "failed")


@app.route("/github", methods=["GET", "POST"])
@require("admin")
def github():
    cfg, err = core.load_config()
    if request.method == "POST":
        action = request.form.get("action")
        remote = request.form.get("remote", "").strip()
        try:
            if action == "genkey":
                gh_generate_key()
                log("github key generated")
                flash("New deploy key made. Add the public key below to the repository "
                      "(on GitHub: Settings → Deploy keys, with write access).", "ok")
            elif action in ("test", "save", "push", "replace"):
                if not REMOTE_RE.match(remote):
                    raise ValueError("Use an SSH address like git@github.com:your-org/network-configs.git")
                if not os.path.exists(ghsync.GH_KEY):
                    raise ValueError("Make a deploy key first (step 1).")
                core.update_state(lambda st: st.__setitem__("github_remote", remote))
                st = core.load_state()
                if action == "test":
                    ok, out = gh_test(remote)
                    flash(("Connected: " if ok else "Not connected: ") + out[:400], "ok" if ok else "error")
                elif action in ("push", "replace"):
                    force = action == "replace"
                    ok, out = ghsync.push(remote, force=force)
                    _record_push(ok, out, "replace" if force else "push")
                    if ok and ghsync.nothing_new(out):
                        msg = "Everything is up to date: the server already had every config change."
                    elif ok:
                        msg = "Replaced the server's history with this one." if force else "Pushed the new changes."
                    else:
                        msg = "Push failed; see the output below."
                    flash(msg, "ok" if ok else "error")
                else:
                    mode = request.form.get("mode", "panel")
                    if mode not in ("panel", "oxidized"):
                        abort(400)
                    if cfg is None:
                        raise ValueError(err)
                    upd = {"github_mode": mode, "github_auto": mode == "panel"}
                    if mode == "panel" and "ext_table" in request.form:
                        default = request.form.get("ext_default", "").strip()
                        default = default if not default or default.startswith(".") else "." + default
                        if not ghsync.EXT_RE.match(default):
                            raise ValueError("Extension for other models: a dot and up to 10 letters, or empty.")
                        upd.update(github_ext=ghsync.parse_ext_table(request.form.get("ext_table", "")),
                                   github_ext_default=default)
                    changed = (st.get("github_synced") or (st.get("github_last") or {}).get("ok")) and (
                        st.get("github_mode", "panel") != mode
                        or ("github_ext" in upd and ghsync.ext_table(st) != (upd["github_ext"], upd["github_ext_default"])))
                    core.update_state(lambda s: s.update(upd))
                    if mode == "panel":
                        removed = _remove_oxidized_hook(cfg)
                        msg = ("Automatic push is on: within a minute of a config change, the panel pushes it."
                               + (" Oxidized's own hook was removed and Oxidized restarted." if removed else ""))
                    else:
                        _set_oxidized_hook(cfg, remote)
                        msg = ("Oxidized's own push is on and Oxidized restarted: it pushes after every changed "
                               "config, with plain file names.")
                    log("github push enabled", f"{mode} {remote}")
                    if changed:
                        msg += (" The file names on the server will change, so its history no longer matches: "
                                "use 'Replace what's on the server' once (or push to a new, empty repository).")
                    else:
                        msg += " Use 'Push everything now' once to send the existing history."
                    flash(msg, "ok")
            elif action == "disable":
                core.update_state(lambda st: st.__setitem__("github_auto", False))
                _remove_oxidized_hook(cfg)
                log("github push disabled")
                flash("Automatic push turned off. Nothing on the server was changed.", "ok")
            else:
                abort(400)
        except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as e:
            flash(f"{e}", "error")
        return redirect(url_for("github"))

    st = core.load_state()
    _name, hook = gh_hook(cfg)
    mode = st.get("github_mode", "panel")
    table, default = ghsync.ext_table(st)
    on = bool(hook) if mode == "oxidized" else bool(st.get("github_auto"))
    head = ghsync.source_head()
    sync = {"newest": ghsync.newest_change(),
            # only the panel's own pushes are tracked; Oxidized's hook pushes without telling the panel
            "up_to_date": (bool(head) and head == st.get("github_synced")) if mode == "panel" else None}
    return render_template("github.html", err=err, on=on, mode=mode, ox_hook=hook,
                           stray_hook=bool(hook) and mode == "panel",
                           remote=st.get("github_remote") or (hook or {}).get("remote_repo") or "",
                           pubkey=gh_pubkey(), repo_names=[os.path.basename(r) for r in core.repos()],
                           last=st.get("github_last"), ext_default=default, sync=sync,
                           ext_text="\n".join(f"{m} = {e}" for m, e in sorted(table.items())))


# --------------------------------------------------------------------------- service

@app.route("/service")
@require("admin")
def service():
    info, error = {}, None
    try:
        status, body = core.docker("GET", f"/containers/{core.OX_CONTAINER}/json")
        if status == 200:
            j = json.loads(body)
            info = {"state": j["State"]["Status"], "started": core.local_time(j["State"].get("StartedAt", "")),
                    "image": j["Config"].get("Image"),
                    "policy": j["HostConfig"].get("RestartPolicy", {}).get("Name")}
        else:
            error = f"Docker returned {status} for container '{core.OX_CONTAINER}'."
    except OSError as e:
        error = f"Can't reach the Docker socket at {core.DOCKER_SOCK}: {e}"
    tail = request.args.get("tail", "300")
    tail = int(tail) if tail.isdigit() else 300
    logs = ""
    if not error:
        try:
            _s, body = core.docker("GET", f"/containers/{core.OX_CONTAINER}/logs?stdout=1&stderr=1"
                                          f"&timestamps=1&tail={min(tail, 5000)}")
            logs = core.demux_logs(body)
        except OSError as e:
            logs = f"(could not read logs: {e})"
    repo_info = []
    for repo in core.repos():
        count = core.git(repo, "rev-list", "--count", "HEAD").stdout.strip() or "0"
        files = len(core.git(repo, "ls-tree", "-r", "--name-only", "HEAD").stdout.split())
        repo_info.append({"name": os.path.basename(repo), "commits": count, "files": files})
    import glob as _glob
    backups = sorted((os.path.basename(p) for p in _glob.glob(os.path.join(core.DATA_DIR, "config-backups",
                                                                          "config.*"))), reverse=True)
    core.clear_waiting_crash()
    crash = ""
    crash_file = os.path.join(core.OX_DIR, "crash")
    if os.path.exists(crash_file):
        with open(crash_file) as f:
            crash = f.read()[-8000:]
    return render_template("service.html", info=info, error=error, logs=logs, tail=tail,
                           repos=repo_info, backups=backups, crash=crash, problems=core.setup_problems())


@app.post("/service/fix-setup")
@require("admin")
def service_fix_setup():
    try:
        done = core.fix_setup_problems()
        log("setup fixed", "; ".join(done))
        flash(("Fixed: " + "; ".join(done) + ". Oxidized restarted.") if done else "Nothing to fix.", "ok")
    except Exception as e:  # noqa: BLE001
        flash(f"Fixing failed: {e}", "error")
    return redirect(url_for("service"))


@app.post("/service/restart")
@require("admin")
def service_restart():
    try:
        core.restart_oxidized()
        log("oxidized restarted")
        flash("Oxidized restarted.", "ok")
    except Exception as e:  # noqa: BLE001
        flash(f"Restart failed: {e}", "error")
    return redirect(url_for("service"))


@app.get("/update")
@require("admin")
def update_page():
    st = updates.load()
    checked = (core.local_time(datetime.datetime.fromtimestamp(st["checked"], datetime.timezone.utc).isoformat())
               if st.get("checked") else "")
    return render_template("update.html", st=st, enabled=updates.ENABLED, newer=updates.newer, checked_text=checked,
                           repo=updates.REPO, every_h=updates.EVERY // 3600)


@app.post("/update/check")
@require("admin")
def update_check():
    if not updates.ENABLED:
        flash("Update checks are turned off (PANEL_UPDATE_CHECK=0).", "error")
        return redirect(url_for("update_page"))
    st = updates.check()
    if st.get("error"):
        flash(f"Couldn't check for updates: {st['error']}", "error")
    elif updates.newer(st.get("latest")):
        flash(f"Version {st['latest']} is available.", "ok")
    else:
        flash(f"You're up to date ({core.VERSION}).", "ok")
    return redirect(url_for("update_page"))


@app.post("/service/restore")
@require("admin")
def service_restore():
    name = request.form.get("backup", "")
    if not re.match(r"^config\.\d{8}-\d{6}$", name):
        abort(400)
    with open(os.path.join(core.DATA_DIR, "config-backups", name)) as f:
        text = f.read()
    core.write_config_text(text)
    log("config restored", name)
    flash(f"Restored {name} (the config it replaced was backed up first). Restart Oxidized to use it.", "ok")
    return redirect(url_for("service"))


@app.post("/service/clear-crash")
@require("admin")
def service_clear_crash():
    crash_file = os.path.join(core.OX_DIR, "crash")
    if os.path.exists(crash_file):
        os.remove(crash_file)
        log("crash report cleared")
    return redirect(url_for("service"))


@app.post("/service/forget-host-keys")
@require("admin")
def service_forget_host_keys():
    host = request.form.get("host", "").strip()
    if host and not re.match(r"^[A-Za-z0-9.:_-]{1,253}$", host):
        flash("Enter a device's IP address or host name.", "error")
        return redirect(url_for("service"))
    n = runner.forget_host_keys(host or None)
    log("device ssh keys forgotten", host or "all")
    flash(f"Forgot {n} saved SSH key(s). The next command run trusts and saves the device's current key.", "ok")
    return redirect(url_for("service"))


@app.get("/healthz")
def healthz():
    return jsonify(ok=True)


extra_devices.register(app, require, log, refresh_tags, _model_items)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)  # noqa: S104
