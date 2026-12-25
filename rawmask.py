"""Hide secrets in the Raw config editor without touching anything else in the text.

mask(text, key) swaps each secret value (passwords, enable, tokens, communities, header values) for a placeholder
"<hidden:ID>", where ID is an HMAC of the value's place and the value. unmask(new_text, current_text, key) puts
the exact original text back for every placeholder still in the edited text, looking it up in the config as it
is on disk now. A placeholder is refused when its value is no longer there, and when it stands anywhere but under
a secret setting: moved under a harmless one, the next page would show the real value. Only the placeholders are
replaced: comments, order and formatting stay as they were typed.

This keeps secrets off the screen. It doesn't stop an admin who sets out to read them (an admin can point a device
at a host of their own, for one); it stops them showing up while someone edits or shares their screen.
"""
import hashlib
import hmac
import json
import re
import sys

import yaml

SECRET_KEY_RE = re.compile(r"(?i)^(password|passwd|pass|enable|secret|.*_secret|secret_.*|token|.*_token|api_?key|"
                           r"community|.*community|privatekey_pass(word)?|auth(entication)?_?key|private_key|psk)$")
HEADER_MAPS = {"headers"}               # every value under a headers: map is secret (auth headers)
STR, INT = "tag:yaml.org,2002:str", "tag:yaml.org,2002:int"
PLACEHOLDER_RE = re.compile(r"^<hidden:([0-9a-f]{12})>$")
MAX_DEPTH = 60


class TooComplex(ValueError):
    pass


def _compose(text):
    old = sys.getrecursionlimit()
    try:
        sys.setrecursionlimit(max(old, 3000))
        return yaml.compose(text, Loader=yaml.SafeLoader)
    except RecursionError:
        raise TooComplex("The config is nested too deeply to be shown here.") from None
    finally:
        sys.setrecursionlimit(old)


def _scalars(root):
    """[(node, path, secret)] for every scalar, each (node, secret) once, in document order. secret: the scalar sits
    under a secret key (or inside a list or map under one), or is a value in a headers: map. Each node is visited at
    most twice (as secret and not), so aliases can't make this slow."""
    out, seen = [], set()

    def walk(node, path, secret, depth):
        if depth > MAX_DEPTH:
            raise TooComplex("The config is nested too deeply to be shown here.")
        if (id(node), secret) in seen:
            return
        seen.add((id(node), secret))
        if isinstance(node, yaml.MappingNode):
            headers = bool(path) and path[-1] in HEADER_MAPS
            for k, v in node.value:
                key = str(k.value) if isinstance(k, yaml.ScalarNode) else "?"
                walk(v, path + (key,), secret or headers or bool(SECRET_KEY_RE.match(key)), depth + 1)
        elif isinstance(node, yaml.SequenceNode):
            for i, v in enumerate(node.value):
                walk(v, path + (str(i),), secret, depth + 1)
        elif isinstance(node, yaml.ScalarNode):
            out.append((node, path, secret))
    if root is not None:
        walk(root, (), False, 0)
    return out


def _secrets(text):
    """[(start, end, path, value, source)] for each secret scalar in the YAML text, each node once (an alias of a
    secret hides its anchored definition, wherever that is)."""
    found = {}
    for node, path, secret in _scalars(_compose(text)):
        # only text and numbers: "enable: true" is a switch, not a secret; empty values hide nothing
        if secret and node.value != "" and node.tag in (STR, INT) and not PLACEHOLDER_RE.match(node.value) \
                and id(node) not in found:
            s, e = node.start_mark.index, node.end_mark.index
            e = s + len(text[s:e].rstrip("\r\n "))          # a block value (|) ends with its line break
            # an anchored value starts with "&name ": keep the anchor, hide what follows it
            m = re.match(r"&[^\s]+\s+", text[s:e])
            if m:
                s += m.end()
            found[id(node)] = (s, e, path, node.value, text[s:e])
    return sorted(found.values(), key=lambda x: x[0])


def _id(key, path, value):
    msg = json.dumps([list(path), value]).encode()
    return hmac.new(key.encode() if isinstance(key, str) else key, msg, hashlib.sha256).hexdigest()[:12]


def mask(text, key):
    """The text with every secret value replaced by "<hidden:ID>". Returns (text, count)."""
    found = _secrets(text)
    for start, end, path, value, _src in reversed(found):
        text = text[:start] + f'"<hidden:{_id(key, path, value)}>"' + text[end:]
    return text, len(found)


def unmask(new_text, current_text, key):
    """The edited text with placeholders turned back into exactly the text they replaced in current_text (the file
    on disk). Raises ValueError, naming the setting, for a placeholder that isn't under a secret setting or whose
    value isn't in the current config."""
    known = {_id(key, path, value): src for _s, _e, path, value, src in _secrets(current_text or "")}
    hits = {}
    scalars = _scalars(_compose(new_text))
    secret_nodes = {id(node) for node, _p, secret in scalars if secret}     # used under a secret key anywhere
    for node, path, _secret in scalars:
        m = PLACEHOLDER_RE.match(node.value or "") if node.tag == STR else None
        if not m or id(node) in hits:
            continue
        where = ".".join(path) or "the top"
        if id(node) not in secret_nodes:
            raise ValueError(f"A hidden value can only stay under a password, enable, token or similar setting, "
                             f"not at {where}. Type the value there instead.")
        s, e = node.start_mark.index, node.end_mark.index
        anchor = re.match(r"&[^\s]+\s+", new_text[s:e])          # keep an anchor in front of the placeholder
        hits[id(node)] = (s + (anchor.end() if anchor else 0), e, where, m.group(1))
    for start, end, where, ident in sorted(hits.values(), reverse=True):
        if ident not in known:
            raise ValueError(f"The hidden value at {where} isn't in the config any more (it was changed since you "
                             "opened this page). Type the value there, or reload the page.")
        new_text = new_text[:start] + known[ident] + new_text[end:]
    return new_text
