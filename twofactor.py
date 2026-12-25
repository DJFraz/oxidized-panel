"""Two-factor sign-in with an authenticator app (TOTP, RFC 6238: 6 digits, 30 s, SHA-1, what every app uses) and
one-time recovery codes.

A user's record in the panel's settings gets "totp": {"secret", "last_step", "recovery": [hashes]} once it's on.
While being set up, the new secret waits in "totp_pending" until a code from the app confirms it.

Last resort, if nobody who can reset it can log in:
    docker exec oxidized-panel python twofactor.py off <username>
"""
import base64
import hashlib
import hmac
import secrets
import struct
import sys
import time
from urllib.parse import quote

from werkzeug.security import check_password_hash, generate_password_hash

STEP = 30
DIGITS = 6
WINDOW = 1                      # also accept the code just before and after: phone clocks drift a little
ISSUER = "Oxidized Panel"
POLICIES = {"off": "Optional for everyone", "admins": "Required for admins", "all": "Required for everyone"}


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _code(secret, step, digits=DIGITS):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    n = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(n % 10 ** digits).zfill(digits)


def code_at(secret, t):
    return _code(secret, int(t) // STEP)


def check_code(secret, code, last_step=0, now=None):
    """The time step the code belongs to if it's right and newer than last_step (a code is good once), else None."""
    code = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(code) != DIGITS:
        return None
    step = int(now if now is not None else time.time()) // STEP
    for s in range(step - WINDOW, step + WINDOW + 1):
        if s > (last_step or 0) and hmac.compare_digest(_code(secret, s), code):
            return s
    return None


def otpauth_uri(secret, username):
    label = quote(f"{ISSUER}:{username}", safe="")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(ISSUER)}&digits={DIGITS}&period={STEP}"


def qr_svg(uri):
    """The setup QR code as inline SVG (no image file, nothing sent anywhere)."""
    import segno
    return segno.make(uri, error="m").svg_inline(scale=5, dark="#000", light="#fff", border=2)


def new_recovery_codes(n=10):
    """(codes to show once, their hashes to keep). Codes look like k7mq-2xrp-9cvd."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    codes = ["-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)) for _ in range(n)]
    return codes, [generate_password_hash(c) for c in codes]


def use_recovery_code(totp, code):
    """True and the code removed from totp["recovery"] if it's one of them."""
    code = (code or "").strip().lower().replace(" ", "")
    if len(code.replace("-", "")) != 12:
        return False
    if "-" not in code:
        code = "-".join(code[i:i + 4] for i in (0, 4, 8))
    for h in list(totp.get("recovery") or []):
        if check_password_hash(h, code):
            totp["recovery"].remove(h)
            return True
    return False


def required_for(policy, role):
    return policy == "all" or (policy == "admins" and role == "admin")


def main(argv):
    if len(argv) != 3 or argv[1] != "off":
        print(__doc__.strip().splitlines()[-1].strip())
        return 2
    import core
    name = argv[2]

    def fn(st):
        u = st["users"].get(name)
        if not u:
            return f"No user called {name}."
        u.pop("totp", None)
        u.pop("totp_pending", None)
        u["sv"] = secrets.token_hex(8)
        return None
    err = core.update_state(fn)
    if err:
        print(err)
        return 1
    core.audit("-", "server", "two-factor turned off from the server", name)
    print(f"Two-factor sign-in is off for {name}. They can log in with their password and set it up again.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
