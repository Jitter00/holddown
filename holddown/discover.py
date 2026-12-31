"""What `holddown init --network` makes of an inventory: the platform and the MCP server of
each router, and the policy and device list that follow from them.

It does not guess. The platform decides which classifier reads a router's diff, so a device
whose platform is not known for certain is left out, with the reason, and a person says what
it is (`--platform`). The platforms found are written into the policy, where a person can
read them; the proxy does not take them from the inventory by itself. It reads them there
again with platform_of(), and changes no router whose platform there is another by then
(policy.platform_mismatch).

Nothing here writes a file or talks to a router: see cli.cmd_init.
"""
import json
import re
from dataclasses import dataclass, field

import yaml

# How inventories spell each platform, without punctuation and in small letters: the usual
# slugs, and the network drivers of netutils and netmiko.
SPELLINGS = {
    "junos": ("junos", "juniperjunos"),
    "iosxe": ("iosxe", "ciscoxe", "ciscoiosxe"),
    "iosxr": ("iosxr", "ciscoxr", "ciscoiosxr"),
    "ios": ("ios", "ciscoios"),
    "nxos": ("nxos", "cisconxos"),
    "eos": ("eos", "aristaeos"),
    "srlinux": ("srlinux", "nokiasrlinux", "nokiasrl", "srl"),
}
PLATFORM = {spelling: name for name, all_of_it in SPELLINGS.items() for spelling in all_of_it}
# A vendor that leaves one platform. Not Cisco, which has four here, and not Nokia, whose
# SR OS is not SR Linux.
VENDOR = {"juniper": "junos", "junipernetworks": "junos",
          "arista": "eos", "aristanetworks": "eos"}
# The MCP server for each platform. Junos has another one: see `junos` in found().
SERVER = {"junos": "netconf_mcp", "iosxe": "netconf_mcp", "iosxr": "netconf_mcp",
          "eos": "netconf_mcp", "ios": "holddown_ios_mcp", "nxos": "holddown_nxos_mcp",
          "srlinux": "holddown_srlinux_mcp"}
JUNOS_SERVER = "junos_mcp_server"


@dataclass(frozen=True)
class Device:
    """A device as an inventory module's devices() gives it."""
    name: str
    status: str = ""
    platforms: tuple = ()         # what the source calls its platform, the driver first
    vendor: str = ""
    address: str = ""             # the primary address, with or without a length


@dataclass(frozen=True)
class Router:
    name: str
    address: str
    platform: str
    server: str
    why: str                      # what in the source says so


def plain(name):
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def overrides(given):
    """{plain name: platform} from NAME=PLATFORM words, or a policy's mapping."""
    pairs = given.items() if isinstance(given, dict) else [
        (word.rpartition("=")[0], word.rpartition("=")[2]) for word in given or ()]
    found = {}
    for name, platform in pairs:
        if not plain(name) or platform not in SERVER:
            raise SystemExit(f"holddown: --platform {name}={platform}: give the platform's name "
                             f"in the inventory, and one of {', '.join(SERVER)}")
        found[plain(name)] = platform
    return found


def platform_of(device, own=None):
    """(platform, what says so), or (None, why it is not known)."""
    own = own or {}
    names = [name for name in device.platforms if plain(name)]
    for name in names:
        if plain(name) in own:
            return own[plain(name)], f"platform {name}, as given"
    known = {PLATFORM[plain(name)]: name for name in names if plain(name) in PLATFORM}
    if len(known) > 1:
        return None, (f"its platform reads as {' and as '.join(sorted(known))} "
                      f"({', '.join(names)})")
    if known:
        [(platform, name)] = known.items()
        return platform, f"platform {name}"
    if names:
        return None, f"platform {names[0]} is not one Holddown knows"
    if plain(device.vendor) in VENDOR:
        return VENDOR[plain(device.vendor)], f"vendor {device.vendor}"
    return None, ("it has no platform" + (f", and {device.vendor} has several"
                                          if device.vendor else ""))


def found(devices, own=None, junos=SERVER["junos"]):
    """([Router], [(name, why it is left out)]) of the devices of an inventory."""
    routers, left_out, seen = [], [], {}
    for device in devices:
        seen[device.name] = seen.get(device.name, 0) + 1
    for device in sorted(devices, key=lambda one: one.name or ""):
        platform, why = platform_of(device, own)
        if not device.name:
            reason = "it has no name"
        elif seen[device.name] > 1:
            reason = f"{seen[device.name]} devices have this name"
        elif device.status.lower() != "active":
            reason = f"its status is {device.status or 'not known'}"
        elif platform is None:
            reason = why
        elif not device.address:
            reason = "it has no primary address"
        else:
            routers.append(Router(device.name, device.address.split("/")[0], platform,
                                  junos if platform == "junos" else SERVER[platform], why))
            continue
        if (device.name, reason) not in left_out:
            left_out.append((device.name, reason))
    return routers, left_out


# The login's fields. Both empty: by SSH key.
EMPTY = {"username": "", "password_env": ""}


def entry(router):
    """A router's entry in the device list, with the login left empty. junos-mcp-server has a
    format, and so a file, of its own."""
    if router.server == JUNOS_SERVER:
        return {"ip": router.address, "port": 22}
    return {"host": router.address, "platform": router.platform, **EMPTY}


def merge(listed, routers):
    """(the device list with these routers in it, what changed). What a person added to a
    router (its login, a port) stays, and so does a router that is not among these."""
    merged, changed = {name: dict(its) for name, its in listed.items()}, []
    for router in routers:
        new, old = entry(router), merged.get(router.name)
        if old is None:
            merged[router.name] = new
            continue
        for key in ("host", "ip", "platform"):
            if key in new and old.get(key) != new[key]:
                changed.append(f"{router.name}: {key} {old.get(key) or 'none'} -> {new[key]}")
                old[key] = new[key]
        if "username" in new and "username" not in old:
            old.update({key: its for key, its in EMPTY.items() if key not in old})
            changed.append(f"{router.name}: login fields added")
    return merged, changed


def login_help(server):
    if server == JUNOS_SERVER:
        return ('add "username" and "auth", for example {"type": "ssh_key", "private_key_path": '
                '"/path/to/key"}')
    if server in NO_KEYS:
        return ("this server has no login by SSH key. Fill in `username`, and in `password_env` "
                "the name of the environment variable that holds the password")
    return "a password needs a `username` too"


# SR Linux's JSON-RPC takes a name and a password only.
NO_KEYS = ("holddown_srlinux_mcp",)


def logins(listed, server):
    """(routers whose login lacks something, routers that are logged in to by SSH key)."""
    waiting, by_key = [], []
    for name, its in listed.items():
        user = its.get("username")
        password = its.get("password_env") or its.get("password")
        if server == JUNOS_SERVER:
            if not (user and its.get("auth")):
                waiting.append(name)
        elif not user and password or server in NO_KEYS and not password:
            waiting.append(name)
        elif not password:
            by_key.append(name)
    return waiting, by_key


# The policy's `devices` and `upstreams` sections, edited as text so that everything else in
# the file, a person's comments above all, stays as it is.
_KEY = r"(?P<key>\"[^\"]*\"|'[^']*'|[^\s#'\"{\[:][^:#]*?)"
_ENTRY = re.compile(rf"^(?P<indent>[ ]+){_KEY}[ ]*:[ ]+(?P<value>\{{[^{{}}#]*\}}|[\w.-]+)"
                    r"(?P<rest>[ ]*(?:#.*)?)$")


def _word(text):
    """A string as a YAML word: quoted where it would read as something else."""
    simple = re.fullmatch(r"[A-Za-z_][\w./-]*", text) and yaml.safe_load(text) == text
    return text if simple else json.dumps(text)


def listing(router):
    """What a policy's `devices` says of a router: its platform, and its server too where
    another one has that platform."""
    if router.server == JUNOS_SERVER:
        return {"platform": router.platform, "server": router.server}
    return router.platform


def device_line(name, its, indent="  "):
    if isinstance(its, dict):
        its = "{" + ", ".join(f"{key}: {value}" for key, value in its.items()) + "}"
    return f"{indent}{_word(name)}: {its}"


@dataclass
class Edited:
    text: str = ""                                  # the policy, or "" where it was not edited
    problem: str = ""                               # why it was not
    lines: list = field(default_factory=list)       # what a person has to add then


def _section(lines, name):
    """(first line, line after the last, "") of a section, or (0, 0, why it is left alone)."""
    starts = [at for at, line in enumerate(lines) if re.match(rf"{name}[ ]*:", line)]
    if len(starts) != 1:
        return 0, 0, f"it has no `{name}` section of its own"
    start = starts[0]
    if not re.fullmatch(rf"{name}[ ]*:[ ]*(\{{\}}[ ]*)?(#.*)?", lines[start]):
        return 0, 0, f"its `{name}` section is written on one line"
    end = next((at for at in range(start + 1, len(lines))
                if lines[at] and not lines[at][0].isspace() and lines[at][0] != "#"), len(lines))
    return start, end, ""


def with_devices(text, wanted):
    """A policy's text with {router: its entry} in its `devices` section, as Edited."""
    def refuse(problem):
        return Edited(problem=problem, lines=[device_line(*one) for one in wanted.items()])

    lines = text.split("\n")
    start, end, problem = _section(lines, "devices")
    if problem:
        return refuse(problem)
    left, last, indent = dict(wanted), start, "  "
    for at in range(start + 1, end):
        if not lines[at].strip() or lines[at].lstrip().startswith("#"):
            continue
        match = _ENTRY.match(lines[at])
        if not match:
            return refuse("its `devices` section has an entry on more than one line")
        name = str(yaml.safe_load(match["key"]))
        last, indent = at, match["indent"]
        if name in left:
            lines[at] = device_line(name, left.pop(name), indent) + match["rest"]
    lines[start] = re.sub(r"\{\}[ ]*", "", lines[start]).rstrip()
    lines[last + 1:last + 1] = [device_line(name, its, indent) for name, its in left.items()]
    return _checked(text, "\n".join(lines), "devices", wanted, refuse)


def with_upstreams(text, wanted, write):
    """A policy's text with {server: its settings} added to its `upstreams` section, as
    Edited. `write` gives a server's lines at an indent."""
    def refuse(problem):
        return Edited(problem=problem, lines=[write(name, "  ") for name in wanted])

    lines = text.split("\n")
    start, end, problem = _section(lines, "upstreams")
    if problem:
        return refuse(problem)
    inside = [at for at in range(start + 1, end)
              if lines[at].strip() and not lines[at].lstrip().startswith("#")]
    if not inside:
        return refuse("its `upstreams` section is empty")
    indent = re.match(r"[ ]*", lines[inside[0]])[0]
    lines[inside[-1] + 1:inside[-1] + 1] = [write(name, indent) for name in wanted]
    return _checked(text, "\n".join(lines), "upstreams", wanted, refuse)


def _checked(text, after_text, section, wanted, refuse):
    """An edit is checked by what it says and not by how it looks: the wanted entries, and
    nothing else, are different."""
    before = yaml.safe_load(text)
    try:
        after = yaml.safe_load(after_text)
        had = {str(name): its for name, its in (before.pop(section) or {}).items()}
        has = {str(name): its for name, its in (after.pop(section) or {}).items()}
    except (yaml.YAMLError, AttributeError, KeyError):
        return refuse(f"its `{section}` section could not be edited safely")
    if before != after or has != {**had, **wanted}:
        return refuse(f"its `{section}` section could not be edited safely")
    return Edited(text=after_text)
