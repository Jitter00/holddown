"""Secrets in what a router shows: taken out before the text leaves Holddown.

A router shows its login the hashed passwords, the reversibly encoded keys (Junos $9$,
Cisco type 7) and a few plain ones (SNMP communities) of its configuration, and an agent
may read the configuration. The proxy passes every reply to the agent through scrub(), and
every diff it hands to an approver, to Slack, to the audit log or to another program.

The text can be a configuration in braces, as set commands, as Cisco lines, as XML or as
JSON, from a read tool or from a show command, so nothing here goes by the tool or the
router: the same rules read every text. They are of three kinds:

1. what a value looks like, wherever it stands: `$6$...`, `$9$...`, a private key in PEM;
2. a word that takes a secret and the value after it on a command line: `password 7 0822..`,
   `key-string abc`, `snmp-server community public RO`;
3. the same words as the names of XML elements and JSON members.

This is a list of patterns, and a secret no pattern knows passes. A value is replaced by
MARK whole; too much is replaced now and then (a word after "password" in prose), which
costs little. The rules that judge a change read the router's text as it came, not this.
"""
import re

MARK = "REDACTED-BY-HOLDDOWN"
# What an agent is told with every tool that shows it a router's text.
TOLD = (f"Passwords, keys and SNMP communities in what a router shows are replaced by "
        f"{MARK}. That is not their value: never put it in a change, and leave out of a "
        f"change the statements that hold a secret you do not mean to set.")

# 1. Values by their shape: $id$..., as crypt(3), Junos, IOS and SR Linux write them.
SHAPE = re.compile(r"\$[0-9A-Za-z]{1,8}\$[^\s\"'<>;,\\\])}]{4,}")
PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
                 r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S)
# Two things a show command prints that are not configuration lines.
PRINTED = (
    re.compile(r"(?im)^\s*community name:\s*(\S+)"),                 # show snmp community
    re.compile(r"(?im)^\s*key \d+ -- text \"(.*)\"\s*$"),            # show key chain
)

# 2. Words that take a secret on a command line.
WORD = re.compile(
    r"^(?:[\w-]*(?:password|secret|passphrase)\d*|password-hashed|hashed-password"
    r"|authentication-key|message-digest-key|key-string|pre-shared-key|[\w-]*psk"
    r"|auth-key|secret-key|shared-secret)$")
# What can stand between such a word and its value: the kind of encoding, a key number.
BETWEEN = re.compile(
    r"^(?:\d{1,2}|=|encrypted|clear|cleartext|sha512|sha256|sha1|sha|md5|scrypt|pbkdf2"
    r"|hmac-[\w-]+|cmac-[\w-]+|aes-[\w-]+|text|ascii|ascii-text|hex|hexadecimal|local"
    r"|remote|level|type\d*|password)$")
# After "password" or "secret" these are not a value: `service password encryption`,
# "password recovery is enabled".
NOT_A_VALUE = {"encryption", "recovery", "policy", "prompt", "required", "is", "--",
               "strength-check", "format", "minimum", "expired", "aging", "change",
               "address", "hostname", "ipv6", "key-chain", "keychain", "mode", "none",
               # SR Linux: the settings of its password rules
               "complexity-rules", "change-on-first-login", "history", "lockout-policy",
               "require-ntp-sync", "hashing-method", "{", "[", "}"}
# Lines that are read for `key`: the plain Cisco forms. Junos and SR Linux lines are not,
# their keys are always written in a form SHAPE knows.
KEY_BEFORE = {"tacacs-server", "radius-server", "server-private", "isakmp",
              "pre-shared-key", "authentication"}
AUTH_BEFORE = {"standby", "vrrp", "glbp", "nhrp"}
SNMP = re.compile(r"^snmp[\w-]*$")
TOKEN = re.compile(r'"[^"]*"[;,]?|\S+')
STRING_END = re.compile(r'(?<!\\)"[,}\]]')      # where a JSON string ends, and its line
HEADER = re.compile(r"^\[edit\s*(.*)\]$")

# 3. The same in XML and JSON. A name that holds a secret, and the members of such an
# element that say how it is encoded and are kept.
NAMED = re.compile(
    r"(?:password|secret|passphrase|authentication-key|auth-key|key-string"
    r"|pre-shared-key|psk)(?!-encryption|s?-?control)", re.I)
KEPT = {"encryption", "enctype", "type", "auth-type", "level", "id", "name", "algorithm",
        "key-id", "@", "attributes"}
XML_LEAF = re.compile(r"<([\w:.-]+)(?:\s[^<>]*)?>([^<>]+)</\1>")
XML_OPEN = re.compile(r"<([\w:.-]+)(?:\s[^<>]*)?>")
JSON_MEMBER = re.compile(r'"((?:[^"\\]|\\.)*)"\s*:\s*')
JSON_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
COMMUNITY_NAMES = {"name", "community-name", "community", "community-string"}


def _local(tag):
    return tag.rsplit(":", 1)[-1].lower()


def _named(name):
    """Whether an XML element or a JSON member of this name holds a secret."""
    name = _local(name)
    return bool(NAMED.search(name)) and not name.endswith(
        ("-prompt", "-policy", "-recovery", "-mode"))


def _core(token):
    """(start, end) of a token's value inside it: without its quotes and a closing ; or ,"""
    end = len(token)
    if token[-1:] in ";,":
        end -= 1
    start = 0
    if end - start >= 2 and token[start] == '"' and token[end - 1] == '"':
        start, end = start + 1, end - 1
    elif '"' in token[1:end]:               # the last word inside a JSON string: abc"}
        end = token.index('"', 1)
    return start, end


def _line(line, at, snmp, found, raw):
    """The secrets of one command line that starts at `at` in the text: their spans are
    added to `found`. `snmp` is True inside the SNMP part of a configuration in braces."""
    tokens = [(m.group(), at + m.start()) for m in TOKEN.finditer(line)]
    words = [t.lower().rstrip(";,") for t, _ in tokens]
    if not words or "permissions" in words:      # a Junos login class lists `secret`
        return
    if words[0] in "+-!" and len(words) > 1:    # a diff's mark
        tokens, words = tokens[1:], words[1:]
    elif words[0][:1] in "+-" and len(words[0]) > 1:
        words[0] = words[0][1:]

    def take(i):
        if i < len(tokens):
            token, where = tokens[i]
            start, end = _core(token)
            if raw[where + end - 1:where + end] == "\\":     # of an escaped quote after it
                end -= 1
            if end > start:
                found.append((where + start, where + end))

    braces = line.rstrip().endswith(("{", ";")) or words[0] in (
        "set", "delete", "activate", "deactivate", "insert", "replace")
    snmp_line = snmp or any(SNMP.match(w) for w in words[:-1])
    i, had = 0, len(found)
    while i < len(words):
        word, before = words[i], words[:i]
        j = i + 1
        if "[" in before and "]" not in before:
            pass            # a word in a list of words: [ publickey password ]
        elif WORD.match(word):
            if not (j < len(words) and words[j] in NOT_A_VALUE):
                while j < len(words) - 1 and BETWEEN.match(words[j]) \
                        and not WORD.match(words[j]):
                    j += 1
                number = j < len(words) and words[j].isdigit() and len(words[j]) <= 2
                if j < len(words) and not number and (
                        not WORD.match(words[j]) or j == len(words) - 1):
                    take(j)
                    i = j
        elif word == "key" and not braces:
            rest = words[j:]
            typed = len(rest) >= 2 and rest[0] in ("0", "5", "6", "7", "8")
            if KEY_BEFORE & set(before) and before[-1:] != ["config-key"]:
                take(j + 1 if typed else j)
            elif i == 0 and typed and len(rest) == 2:               # key 7 0822455D0A16
                take(j + 1)
            elif i == 0 and len(rest) == 3 and rest[1] in ("0", "7"):   # MACsec: key ID 7 ..
                take(j + 2)
            elif i == 0 and len(rest) == 1 and not rest[0].isdigit():   # key abc
                take(j)
        elif word == "password-encrypt" and "config-key" in before:
            take(j)
        elif word == "authentication" and AUTH_BEFORE & set(before) and j < len(words):
            if words[j] == "text":
                take(j + 1)
            elif words[j] not in ("md5", "key-chain", "mode", "ah", "esp"):
                take(j)
        elif word == "community" and snmp_line:
            if j < len(words) and words[j] not in ("{", "[", "="):
                take(j)
        elif word == "host" and "snmp-server" in before:
            # snmp-server host 10.0.0.1 [vrf X] [traps|informs] [version 1|2c] community
            j += 1
            while j < len(words):
                if words[j] == "vrf":
                    j += 2
                elif words[j] in ("traps", "informs", "version", "1", "2c"):
                    j += 1
                else:
                    break
            if "3" not in words[i:j + 1] and j < len(words):
                take(j)
        elif word in ("auth", "priv") and words[:2] == ["snmp-server", "user"]:
            j += 1                                              # the algorithm
            if j < len(words) and words[j].isdigit():
                j += 1                                          # aes 128
            take(j)
            i = j
        i += 1
    # Junos marks every statement it holds for a secret. One no rule above knows is
    # redacted on the router's word: the value before the mark.
    if words[-2:] == ["##", "secret-data"] and len(words) > 3 and len(found) == had:
        take(len(words) - 3)


def _loose_community(body, text, after):
    """Whether a `community NAME` statement with nothing around it is SNMP's. Output that
    starts inside the SNMP part (`show configuration snmp`) has no `snmp {` above its
    communities. The only other Junos community is a BGP one in policy-options, which
    always lists its `members`: a community block without them is taken for SNMP's, so an
    unknown one is redacted rather than shown."""
    words = body.split()
    if len(words) < 2 or words[0] != "community":
        return False
    if not body.endswith("{"):
        return True                     # community NAME;  (an SNMP community, no settings)
    depth = 1
    for line in text[after:].splitlines():
        inner = line.strip()
        if inner.split()[:1] == ["members"] and depth == 1:
            return False
        depth += inner.endswith("{") - inner.startswith("}")
        if depth <= 0:
            break
    return True


def _lines(text, found):
    """Every command line of a text. A configuration in braces is followed down its
    levels, to know which lines are SNMP's."""
    # Inside a JSON string a configuration has its line ends and quotes escaped: read as
    # what they stand for, in a copy where every character keeps its place.
    raw = text
    text = STRING_END.sub('"\n', text)
    for escaped, plain in (("\\n", " \n"), ("\\r", "  "), ("\\t", "  "), ('\\"', ' "')):
        text = text.replace(escaped, plain)
    stack, at = [], 0
    for line in text.splitlines(keepends=True):
        bare = line.strip()
        body = bare[1:].strip() if bare[:1] in "+-!" and not bare.startswith("--") else bare
        header = HEADER.match(body)
        if header:
            stack = [[part] for part in header.group(1).split()]
        inside = any(SNMP.match(frame[0]) for frame in stack if frame) or (
            not stack and not header and _loose_community(body, text, at + len(line)))
        if bare and "<" not in bare[:1]:
            _line(line, at, inside, found, raw)
        if not header:
            if body.endswith("{"):
                stack.append(body[:-1].split()[:1] or [""])
            elif body.startswith("}") and stack:
                stack.pop()
        at += len(line)


def _close(text, start):
    """Where the { or [ at `start` of a JSON text closes; the end of the text if it does
    not."""
    depth, i, quoted = 0, start, False
    while i < len(text):
        char = text[i]
        if quoted:
            if char == "\\":
                i += 1
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "{[":
            depth += 1
        elif char in "}]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def _all(key):
    return key not in KEPT


def _json(text, found):
    for member in JSON_MEMBER.finditer(text):
        name, at = _local(member.group(1)), member.end()
        opener = text[at:at + 1]
        if _named(name):
            if opener == '"':
                value = JSON_STRING.match(text, at)
                if value:
                    found.append((value.start(1), value.end(1)))
            elif opener in ("{", "["):
                _json_strings(text, at, _close(text, at), found, _all)
        elif SNMP.match(name) and opener in ("{", "["):
            end = _close(text, at)
            for inner in JSON_MEMBER.finditer(text, at, end):
                if not inner.group(1).lower().startswith("community"):
                    continue
                where = inner.end()
                if text[where:where + 1] == '"':
                    value = JSON_STRING.match(text, where)
                    if value:
                        found.append((value.start(1), value.end(1)))
                elif text[where:where + 1] in ("{", "["):
                    _json_strings(text, where, _close(text, where), found,
                                  lambda key: key in COMMUNITY_NAMES)


def _json_strings(text, start, end, found, wanted):
    """The string values between start and end: those of the members `wanted` says, and
    the ones that stand in a list."""
    i = start
    while i < end:
        string = JSON_STRING.search(text, i, end)
        if not string:
            return
        after = JSON_MEMBER.match(text, string.start(), end)
        if after:                                   # a member's name
            i = after.end()
            value = JSON_STRING.match(text, i, end)
            if value:
                if wanted(after.group(1).lower()):
                    found.append((value.start(1), value.end(1)))
                i = value.end()
            elif text[i:i + 1] in ("{", "[") and wanted(after.group(1).lower()) \
                    and wanted is not _all:
                close = min(_close(text, i), end)
                _json_strings(text, i, close, found, _all)
                i = close
        else:
            if wanted(""):                          # a string in a list
                found.append((string.start(1), string.end(1)))
            i = string.end()


def _xml(text, found):
    for leaf in XML_LEAF.finditer(text):
        name, value = _local(leaf.group(1)), leaf.group(2)
        if not value.strip():
            continue
        if _named(name) or name == "key" and not value.strip().isdigit():
            found.append((leaf.start(2), leaf.end(2)))
    for opener in XML_OPEN.finditer(text):
        name = _local(opener.group(1))
        if not (_named(name) or SNMP.match(name)):
            continue
        close = text.find(f"</{opener.group(1)}>", opener.end())
        end = close if close >= 0 else len(text)
        if SNMP.match(name):
            _xml_communities(text, opener.end(), end, found)
            continue
        for leaf in XML_LEAF.finditer(text, opener.end(), end):
            if _local(leaf.group(1)) not in KEPT and leaf.group(2).strip():
                found.append((leaf.start(2), leaf.end(2)))


def _xml_communities(text, start, end, found):
    for opener in XML_OPEN.finditer(text, start, end):
        if not _local(opener.group(1)).startswith("community"):
            continue
        leaf = XML_LEAF.match(text, opener.start(), end)
        if leaf:                                    # <community>public</community>
            found.append((leaf.start(2), leaf.end(2)))
            continue
        close = text.find(f"</{opener.group(1)}>", opener.end(), end)
        for inner in XML_LEAF.finditer(text, opener.end(), close if close >= 0 else end):
            if _local(inner.group(1)) in COMMUNITY_NAMES:
                found.append((inner.start(2), inner.end(2)))


def spans(text, also=()):
    """The (start, end) of every secret in a text, in order and not overlapping."""
    found = []
    for pattern in (SHAPE, PEM):
        found += [m.span() for m in pattern.finditer(text)]
    for pattern in (*PRINTED, *also):
        found += [m.span(1 if pattern.groups else 0) for m in pattern.finditer(text)]
    _lines(text, found)
    if "<" in text:
        _xml(text, found)
    if '"' in text and ":" in text:
        _json(text, found)
    merged = []
    for start, end in sorted(span for span in found if span[1] > span[0]):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def scrub(text, also=()):
    """(the text with every secret replaced by MARK, how many were replaced)."""
    if not isinstance(text, str) or not text:
        return text, 0
    out, at, count = [], 0, 0
    for start, end in spans(text, also):
        if text[start:end] == MARK:
            continue
        out += [text[at:start], MARK]
        at, count = end, count + 1
    out.append(text[at:])
    return "".join(out), count


def scrub_value(value, also=(), _under=None):
    """The same for what an upstream returns as structured content: (the value with the
    secrets in its strings replaced, how many). `_under` is how the strings of this part
    are judged: "secret" inside a member that holds one, "snmp" inside SNMP's."""
    if isinstance(value, str):
        if _under == "secret":
            return (value, 0) if value in ("", MARK) else (MARK, 1)
        return scrub(value, also)
    if isinstance(value, list):
        done = [scrub_value(item, also, _under) for item in value]
        return [item for item, _ in done], sum(n for _, n in done)
    if isinstance(value, dict):
        out, count = {}, 0
        for key, item in value.items():
            name = _local(str(key))
            under = _under
            if _under == "secret":
                under = None if name in KEPT else "secret"
            elif _named(name):
                under = "secret"
            elif SNMP.match(name):
                under = "snmp"
            elif _under == "snmp" and name.startswith("community"):
                under = "community"
            elif _under == "community":
                under = "secret" if name in COMMUNITY_NAMES else None
            if under == "community" and isinstance(item, str):
                under = "secret"
            out[key], n = scrub_value(item, also, under)
            count += n
        return out, count
    return value, 0


class Redactor:
    """What a policy says of redaction: whether, and the site's own patterns."""

    def __init__(self, on=True, also=()):
        self.on, self.also = on, tuple(also)

    def text(self, text):
        return scrub(text, self.also)[0] if self.on else text

    def counted(self, text):
        return scrub(text, self.also) if self.on else (text, 0)

    def value(self, value):
        return scrub_value(value, self.also) if self.on else (value, 0)


def load(said):
    """The `redact` part of a policy file. Left out, secrets are redacted."""
    said = {} if said is None else said
    if not isinstance(said, dict) or not set(said) <= {"secrets", "also"}:
        raise ValueError("redact: takes `secrets` (true or false) and `also` (a list of "
                         "regular expressions)")
    on = said.get("secrets", True)
    if not isinstance(on, bool):
        raise ValueError("redact: secrets is true or false")
    patterns = said.get("also") or []
    if not isinstance(patterns, list):
        raise ValueError("redact: also is a list of regular expressions")
    try:
        also = [re.compile(str(pattern)) for pattern in patterns]
    except re.error as error:
        raise ValueError(f"redact: also: not a regular expression: {error}") from None
    return Redactor(on, also)
