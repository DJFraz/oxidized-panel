"""Hide secrets in the Raw config editor without touching anything else in the text.

mask(text, key) swaps each secret value (passwords, enable, tokens, communities, header values) for a placeholder
"<hidden:ID>", where ID is an HMAC of the value's place and the value. unmask(new_text, current_text, key) puts
the real value back for every placeholder still in the edited text, looking it up in the config as it is on disk
now; a placeholder whose value is no longer there is an error, so nothing is lost or invented silently. Only the
placeholders are replaced: comments, order and formatting stay as they were typed.
"""
import hashlib
import hmac
import json
import re

import yaml

SECRET_KEY_RE = re.compile(r"(?i)^(password|passwd|pass|enable|secret|.*_secret|secret_.*|token|.*_token|api_?key|"
                           r"community|.*community|privatekey_pass(word)?|auth(entication)?_?key|private_key)$")
HEADER_MAPS = {"headers"}               # every value under a headers: map is treated as secret (auth headers)
STR, INT = "tag:yaml.org,2002:str", "tag:yaml.org,2002:int"
PLACEHOLDER_RE = re.compile(r"^<hidden:([0-9a-f]{12})>$")


def _secrets(text):
    """[(start, end, path, value, source)] for each secret scalar in the YAML text, in document order."""
    out = []

    def walk(node, path, under_headers=False):
        if isinstance(node, yaml.MappingNode):
            for k, v in node.value:
                key = k.value if isinstance(k, yaml.ScalarNode) else "?"
                p = path + (str(key),)
                if isinstance(v, yaml.ScalarNode):
                    secret = under_headers or SECRET_KEY_RE.match(str(key))
                    # only text and numbers: "enable: true" is a switch, not a secret; empty values hide nothing
                    if secret and v.value != "" and v.tag in (STR, INT) and not PLACEHOLDER_RE.match(v.value):
                        s, e = v.start_mark.index, v.end_mark.index
                        e = s + len(text[s:e].rstrip("\r\n "))     # a block value (|) ends with its line break
                        out.append((s, e, p, v.value, text[s:e]))
                else:
                    walk(v, p, str(key) in HEADER_MAPS)
        elif isinstance(node, yaml.SequenceNode):
            for i, v in enumerate(node.value):
                walk(v, path + (str(i),))
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    if root is not None:
        walk(root, ())
    return out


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
    """The edited text with placeholders turned back into the real values from current_text (the file on disk).
    Raises ValueError naming the setting if a placeholder's value isn't in the current config."""
    known = {_id(key, path, value): src for _s, _e, path, value, src in _secrets(current_text or "")}
    hits = []

    def walk(node, path):
        if isinstance(node, yaml.MappingNode):
            for k, v in node.value:
                walk(v, path + ((k.value if isinstance(k, yaml.ScalarNode) else "?"),))
        elif isinstance(node, yaml.SequenceNode):
            for i, v in enumerate(node.value):
                walk(v, path + (str(i),))
        elif isinstance(node, yaml.ScalarNode):
            m = PLACEHOLDER_RE.match(node.value or "")
            if m:
                hits.append((node.start_mark.index, node.end_mark.index, path, m.group(1)))
    root = yaml.compose(new_text, Loader=yaml.SafeLoader)
    if root is not None:
        walk(root, ())
    for start, end, path, ident in reversed(hits):
        if ident not in known:
            raise ValueError(f"The hidden value at {'.'.join(path)} isn't in the config any more (it was changed "
                             "since you opened this page). Type the value there, "
                             "or reload the page.")
        new_text = new_text[:start] + known[ident] + new_text[end:]     # exactly as it was written, quotes and all
    return new_text
