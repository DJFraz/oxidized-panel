"""Oxidized's own web interface, through the panel.

The panel's container also listens on OXWEB_PORT (8081). Everything that arrives there is passed to Oxidized
(OXIDIZED_URL), but only for someone logged in to the panel with the operator role or higher, and only when the
browser says the request came from this site (the panel or the proxy itself), not from another website.
Oxidized's own port (8888) should then be published nowhere: the panel reaches it over Docker's network.
"""

import os
from urllib.parse import quote, urlsplit

import requests
from flask import Response, abort, redirect, request, session

import core

PORT = os.environ.get("OXWEB_PORT", "8081")             # port inside the container (gunicorn binds it)
PUBLIC_PORT = os.environ.get("OXWEB_PUBLIC_PORT", "8641")  # port the browser uses for it
PANEL_PORT = os.environ.get("PANEL_PUBLIC_PORT", "8640")  # port the browser uses for the panel
MIN_ROLE = "operator"
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "host", "content-length"}


LISTEN_KEY = "panel.listen_port"


def remember_listen_port(wsgi_app):
    """Outermost WSGI wrapper: note the port the request really arrived on, before ProxyFix replaces SERVER_PORT
    with the browser's port."""
    def wrapped(environ, start_response):
        environ.setdefault(LISTEN_KEY, environ.get("SERVER_PORT"))
        return wsgi_app(environ, start_response)
    return wrapped


def is_proxy_request():
    return request.environ.get(LISTEN_KEY, request.environ.get("SERVER_PORT")) == PORT


def _host():
    return request.host.rsplit(":", 1)[0] if not request.host.endswith("]") else request.host


def _origin(port):
    default = {"http": "80", "https": "443"}.get(request.scheme)
    return f"{request.scheme}://{_host()}" + ("" if str(port) == default else f":{port}")


def public_url(path="/"):
    return _origin(PUBLIC_PORT) + path


def _strip_panel_cookie(cookie_header):
    keep = [c for c in (cookie_header or "").split(";") if c.strip() and not c.strip().startswith("session=")]
    return ";".join(keep).strip()


def handle():
    """Runs before everything else for requests on the proxy port; returns the response."""
    # Another website can't use the operator's login here (SameSite cookies stop most of it; this stops the rest).
    if request.headers.get("Sec-Fetch-Site", "same-site") not in ("same-origin", "same-site", "none"):
        abort(403, "Oxidized's web pages can only be opened from the panel.")
    user = session.get("user")
    u = core.load_state()["users"].get(user) if user else None
    if not core.session_matches(session, u):
        path = request.full_path if request.query_string else request.path
        return redirect(_origin(PANEL_PORT) + "/login?next="
                        + quote("/oxidized-web?path=" + quote(path, safe=""), safe=""))
    if core.ROLES[u["role"]] < core.ROLES[MIN_ROLE]:
        abort(403, f"Oxidized's web pages need the {MIN_ROLE} role.")
    if core.needs_twofactor_setup(core.load_state(), u):
        abort(403, "Set up two-factor sign-in on your Account page first.")
    headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP and k.lower() != "cookie"}
    cookie = _strip_panel_cookie(request.headers.get("Cookie"))
    if cookie:
        headers["Cookie"] = cookie
    # Oxidized builds its links and redirects from this, so give it the public address from our settings: some
    # proxies (Nginx Proxy Manager) pass the name without the port, and Oxidized would then link to the panel.
    headers["Host"] = urlsplit(_origin(PUBLIC_PORT)).netloc
    headers["X-Forwarded-For"] = request.remote_addr or ""
    headers["X-Forwarded-Proto"] = request.scheme
    try:
        path = request.full_path if request.query_string else request.path
        r = requests.request(request.method, core.OX_URL + path, headers=headers, data=request.get_data(),
                             stream=True, allow_redirects=False, timeout=(5, 120))
    except requests.RequestException as e:
        if core.oxidized_waiting():
            msg = ("Oxidized is waiting for its first device, so its web pages aren't up yet. Add devices on the "
                   "panel's Source & filters page; Oxidized starts within about a minute of the first one.")
        else:
            msg = f"Oxidized isn't answering: {e}"
        return Response(msg, status=503, mimetype="text/plain")
    out = [(k, v) for k, v in r.raw.headers.items() if k.lower() not in HOP]
    out = [(k, _local(v) if k.lower() == "location" else v) for k, v in out]
    return Response(r.raw.stream(64 * 1024, decode_content=False), status=r.status_code, headers=out,
                    direct_passthrough=True)


def _local(location):
    """A redirect to Oxidized's internal address becomes a path on the proxy."""
    ox = urlsplit(core.OX_URL)
    u = urlsplit(location)
    if u.netloc and u.netloc == ox.netloc:
        return (u.path or "/") + (f"?{u.query}" if u.query else "")
    return location
