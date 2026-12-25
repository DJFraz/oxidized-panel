"""Extra devices (not in LibreNMS): the Add device form, the list with Edit/Remove, CSV import, Test connection.

They are stored as before, in state["extra_devices"] ([{"hostname", "model", "group"?, "ip"?}]), and their own
settings (tags, login, enable, SSH port) in state["overrides"] under the same name, as the device page keeps them.
So devices added with the older text box keep working unchanged, with their settings and backup history."""

import csv
import io
import ipaddress
import re

from flask import flash, jsonify, redirect, render_template, request, url_for

import core
import oxmodels

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")   # starts with a letter or digit: never "." or ".."
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$")


def valid_address(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return bool(HOST_RE.match(s))


def check(d, st, orig=None, pending=()):
    """Errors for one device {"hostname", "ip", "model", "group"}: [(field, message)]. orig: the name it had before
    (when editing). pending: devices being added in the same import, checked for duplicates too."""
    errs = []
    name, ip, model, group = d.get("hostname", ""), d.get("ip", ""), d.get("model", ""), d.get("group", "")
    if not NAME_RE.match(name):
        errs.append(("hostname", "Name: letters, digits, '-', '_' and '.' only (no spaces), starting with a letter or digit."))
    if ip and not valid_address(ip):
        errs.append(("ip", "Address: an IP address or a host name."))
    if not model:
        errs.append(("model", "Pick a model."))
    elif not oxmodels.is_known(model):
        errs.append(("model", f"Oxidized has no model called '{model}'."))
    if group and not NAME_RE.match(group):
        errs.append(("group", "Group: letters, digits, '-', '_' and '.' only, starting with a letter or digit."))
    others = [e for e in st["extra_devices"] if e["hostname"].lower() != (orig or "").lower()] + list(pending)
    served = [n for n in core.cached_source() or [] if n.get("_key", n.get("hostname", "")).lower() != (orig or "").lower()
              and n.get("_key", "").lower() not in {e["hostname"].lower() for e in st["extra_devices"]}]
    if name and (any(e["hostname"].lower() == name.lower() for e in others) or
                 any(n.get("hostname", "").lower() == name.lower() for n in served)):
        errs.append(("hostname", f"Another device is already called {name}."))
    addr = (ip or name).lower()
    if addr and (any((e.get("ip") or e["hostname"]).lower() == addr for e in others) or
                 any((n.get("ip") or "").lower() == addr for n in served)):
        errs.append(("ip", f"Another device already uses the address {ip or name}."))
    return errs


def _form_device():
    d = {"hostname": request.form.get("hostname", "").strip(), "model": request.form.get("model", "").strip().lower()}
    for k in ("ip", "group"):
        v = request.form.get(k, "").strip()
        if v:
            d[k] = v
    return d


def _rows(st):
    nodes = {}
    try:
        nodes = {n["name"]: n for n in core.ox_nodes_raw()}
    except Exception:  # noqa: BLE001, S110 - the list still shows, without status
        pass
    served = {n.get("_key"): n for n in core.cached_source() or []}
    rows = []
    for e in st["extra_devices"]:
        ov = st["overrides"].get(e["hostname"], {})
        name = (served.get(e["hostname"]) or {}).get("hostname") or ov.get("name") or e["hostname"]
        n = nodes.get(name)
        rows.append({**e, "name": name, "tags": ov.get("tags", []), "username": ov.get("username", ""),
                     "has_password": bool(ov.get("password")), "has_enable": bool(ov.get("enable")),
                     "ssh_port": ov.get("ssh_port", ""), "status": n["_status"] if n else "",
                     "last": n["_end"] if n else "", "known": oxmodels.is_known(e.get("model"))})
    return rows

def _apply_settings(ov):
    """Tags and login from the form into a device's own settings (blank password/enable keep the current one)."""
    tags = sorted({core.norm_tag(x) for x in re.split(r"[,\s]+", request.form.get("tags", ""))} - {""})
    if tags:
        ov["tags"] = tags
    else:
        ov.pop("tags", None)
    user = request.form.get("username", "").strip()
    if user:
        ov["username"] = user
    else:
        ov.pop("username", None)
    for k in ("password", "enable"):
        if request.form.get(k):
            ov[k] = request.form[k]
        if request.form.get(f"clear_{k}"):
            ov.pop(k, None)
    port = request.form.get("ssh_port", "").strip()
    if port:
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ValueError("SSH port must be between 1 and 65535.")
        ov["ssh_port"] = int(port)
    else:
        ov.pop("ssh_port", None)


def _reload():
    try:
        how = core.reload_devices()
        return " Oxidized is reloading its device list." if how == "reloaded" else \
            " Oxidized was restarted with the new device list; it's ready in about a minute."
    except Exception as e:  # noqa: BLE001
        return f" (Oxidized couldn't be told to reload: {e})"


def parse_csv(text, st):
    """Rows of name,address,model,group (header optional). [{"line", "device", "errors"}]."""
    out, pending = [], []
    reader = csv.reader(io.StringIO(text))
    for i, row in enumerate(reader, 1):
        row = [c.strip() for c in row]
        if not any(row) or row[0].startswith("#"):
            continue
        if i == 1 and row[0].lower() in ("name", "hostname"):
            continue
        row += [""] * (4 - len(row))
        d = {"hostname": row[0], "model": row[2].lower()}
        if row[1]:
            d["ip"] = row[1]
        if row[3]:
            d["group"] = row[3]
        errs = [m for _f, m in check(d, st, pending=pending)]
        if len(row) > 4 and any(row[4:]):
            errs.append("Too many columns (name, address, model, group).")
        out.append({"line": i, "device": d, "errors": errs})
        if not errs:
            pending.append(d)
    return out


def register(app, require, log, refresh_tags, model_items):
    """Add the extra-devices pages to the app (called from app.py, which has the login checks)."""

    def render(preview=None):
        st = core.load_state()
        groups = sorted({n.get("group") or "" for n in core.cached_source() or []} - {""})
        return render_template("extra_devices.html", rows=_rows(st), model_items=model_items(),
                               group_items=[[g, ""] for g in groups], tag_items=core.tag_items(),
                               preview=preview, open_add=request.args.get("add") == "1")

    @app.route("/extra-devices", endpoint="extra_devices")
    @require("admin")
    def page():
        return render()


    @app.post("/extra-devices/save", endpoint="extra_save")
    @require("admin")
    def save():
        orig = request.form.get("orig", "").strip()
        d = _form_device()
        st = core.load_state()
        if orig and not any(e["hostname"] == orig for e in st["extra_devices"]):
            flash(f"{orig} is no longer in the list.", "error")
            return redirect(url_for("extra_devices"))
        errs = check(d, st, orig=orig)
        if errs:
            for _f, m in errs:
                flash(m, "error")
            return redirect(url_for("extra_devices", add="1" if not orig else None))
        try:
            def fn(s):
                ov = s["overrides"].pop(orig, {}) if orig and orig != d["hostname"] else s["overrides"].get(d["hostname"], {})
                _apply_settings(ov)
                if ov:
                    s["overrides"][d["hostname"]] = ov
                else:
                    s["overrides"].pop(d["hostname"], None)
                if orig:
                    s["extra_devices"] = [d if e["hostname"] == orig else e for e in s["extra_devices"]]
                else:
                    s["extra_devices"].append(d)
            core.update_state(fn)
        except ValueError as e:
            flash(f"Not saved: {e}", "error")
            return redirect(url_for("extra_devices"))
        refresh_tags()
        log("extra device " + ("changed" if orig else "added"), d["hostname"] + (f" (was {orig})" if orig and orig != d["hostname"] else ""))
        msg = f"{d['hostname']} saved."
        if orig and orig != d["hostname"]:
            msg += (f" Its backups start a new file under the new name; {orig}'s file and history stay (remove the old "
                    "file on the Changes page if you like).")
        flash(msg + _reload(), "ok")
        return redirect(url_for("extra_devices"))


    @app.post("/extra-devices/remove", endpoint="extra_remove")
    @require("admin")
    def remove():
        name = request.form.get("hostname", "")

        def fn(s):
            before = len(s["extra_devices"])
            s["extra_devices"] = [e for e in s["extra_devices"] if e["hostname"] != name]
            if len(s["extra_devices"]) != before:
                s["overrides"].pop(name, None)
            return before != len(s["extra_devices"])
        if core.update_state(fn):
            refresh_tags()
            log("extra device removed", name)
            flash(f"{name} removed. Its backup history is kept." + _reload(), "ok")
        else:
            flash(f"{name} is not in the list.", "error")
        return redirect(url_for("extra_devices"))


    @app.post("/extra-devices/test", endpoint="extra_test")
    @require("admin")
    def test():
        import runner
        d = _form_device()
        host = d.get("ip") or d["hostname"]
        if not host or not valid_address(host):
            return jsonify(ok=False, message="Enter a valid address first.")
        st = core.load_state()
        cfg, _ = core.load_config()
        acc = core.resolve_access(cfg, st, request.form.get("orig") or d["hostname"], d.get("model"), d.get("group") or "default")
        user = request.form.get("username", "").strip() or acc["username"]
        pw = request.form.get("password") or acc["password"]
        port = request.form.get("ssh_port", "").strip() or acc["vars"].get("ssh_port", 22)
        if not user:
            return jsonify(ok=False, message="No username: enter one, or set the backup account on the Credentials page.")
        try:
            runner.ssh_test(host, port, user, pw)
        except Exception as e:  # noqa: BLE001
            return jsonify(ok=False, message=f"{type(e).__name__}: {e}"[:300])
        return jsonify(ok=True, message=f"Logged in to {host} as {user}.")


    @app.post("/extra-devices/import", endpoint="extra_import")
    @require("admin")
    def import_csv():
        f = request.files.get("csvfile")
        text = (f.read(1_000_000).decode("utf-8-sig", "replace") if f and f.filename else request.form.get("csvtext", ""))
        if len(text) > 1_000_000 or text.count("\n") > 5000:
            flash("That's too long to import at once: up to 5,000 lines.", "error")
            return redirect(url_for("extra_devices"))
        st = core.load_state()
        rows = parse_csv(text, st)
        if not rows:
            flash("Nothing to import: paste lines of name,address,model,group or pick a CSV file.", "error")
            return redirect(url_for("extra_devices"))
        if request.form.get("action") != "import":
            # shown straight away, not kept: the session is a browser cookie, too small for a long list
            return render(preview={"text": text, "rows": rows})
        good = [r["device"] for r in rows if not r["errors"]]
        if good:
            core.update_state(lambda s: s["extra_devices"].extend(good))
            refresh_tags()
            log("extra devices imported", ", ".join(d["hostname"] for d in good)[:400])
        bad = len(rows) - len(good)
        flash(f"Added {len(good)} device(s)." + (f" {bad} line(s) with errors were skipped." if bad else "") +
              (_reload() if good else ""), "ok" if good else "error")
        return redirect(url_for("extra_devices"))
