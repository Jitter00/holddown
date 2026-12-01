"""Cisco IOS XE over NETCONF, through the small MCP server in lab/netconf_mcp.py."""
import re
import xml.etree.ElementTree as ET

from . import ADDRESS, Adapter, expectations
from .ios import KEYWORDS, bgp_states

NATIVE = "{http://cisco.com/ns/yang/Cisco-IOS-XE-native}native"

# The upstream's dry run compares the candidate with the running configuration and prints
# one line per leaf that differs, as its path in the native model with list keys in brackets:
#   + interface GigabitEthernet[2] description = to xe2
#   + router bgp[65001] neighbor[10.0.2.2] shutdown
# The router has parsed the change by then, so there are no abbreviations to allow for.
# First match wins.
FINDING_PATTERNS = [
    # As for the ios adapter: who can reach and log in to the router, every access list and
    # where one is applied, control-plane policing with its class and policy maps, VRFs,
    # and what runs commands later or changes what a command means.
    ("lockout", re.compile(
        r"^(?:line|username|aaa|enable|login|privilege|tacacs|tacacs-server|radius"
        r"|radius-server|crypto|control-plane|event|kron|access-list|archive|alias|parser"
        r"|vrf|policy|class-map|policy-map|netconf-yang|restconf|scripting|guestshell|iox"
        r"|ip (?:ssh|scp|access-list|http|vrf|tacacs|radius|telnet|tftp|ftp)"
        r"|ipv6 access-list)(?:[ \[]|$)"
        r"|^interface [\w-]+\[[^\]]+\] (?:ip access-group|ipv6 traffic-filter"
        r"|vrf|ip vrf)(?:[ \[]|$)")),
    ("description", re.compile(r"^interface [\w-]+\[[^\]]+\] description(?: = .*)?$")),
    ("bgp", re.compile(r"^router bgp(?:[ \[]|$)")),
    ("routing", re.compile(
        r"^(?:ip (?:route|prefix-list|prefix-lists|as-path|community-list)|route-map"
        r"|router (?:ospf|ospfv3|eigrp|isis|rip))(?:[ \[]|$)")),
]


def diff_of(dry_run_text):
    """The change list inside a successful dry-run reply."""
    return dry_run_text.split("Changes:", 1)[1].strip() if "Changes:" in dry_run_text else ""


# The management interface, where no inventory names it: the lab's.
DEFAULT_MGMT = ("GigabitEthernet1",)


def _mgmt(names):
    """Matches the path of anything on one of these interfaces: GigabitEthernet1 is
    `interface GigabitEthernet[1]` in the native model."""
    paths = []
    for name in names:
        kind, number = re.match(r"([A-Za-z-]*) ?(.*)", name).groups()
        paths.append(rf"{re.escape(kind)}\[{re.escape(number)}(?:\.\d+)?\]")
    return re.compile(rf"^interface (?:{'|'.join(paths)})(?: |$)")


def classify(diff, patterns, management):
    """Findings for a change list of `+ path` and `- path` lines: lockout for anything on a
    management interface, else by the first pattern that matches the path."""
    found = set()
    for line in diff.splitlines():
        sign, _, path = line.strip().partition(" ")
        if not line.strip():
            continue
        if sign not in ("+", "-") or not path:
            found.add("other")          # a line this parser does not know is never ignored
            continue
        if management.search(path):
            found.add("lockout")
            continue
        for name, pattern in patterns:
            if pattern.search(path):
                found.add(name)
                break
        else:
            found.add("other")
    return tuple(sorted(found))


def findings(diff, mgmt=None):
    """Classify every line of the upstream's change list. `mgmt` names the router's
    management interfaces; without it, the lab's."""
    return classify(diff, FINDING_PATTERNS, _mgmt(mgmt or DEFAULT_MGMT))


def neighbor_touches(diff, pattern):
    """(neighbour, sign, kind) for the lines of a change list under a BGP neighbour.
    `pattern` finds the neighbour: what stands between `router bgp` and it (a VRF, an
    address family), its address, and the rest of the line."""
    touches = []
    for line in diff.splitlines():
        sign, _, path = line.strip().partition(" ")
        found = pattern.match(path) if sign in ("+", "-") else None
        if not found:
            continue
        between, peer, what = found.group(1), found.group(2), found.group(3) or ""
        if between or not ADDRESS.match(peer):
            kind = "any"                # one address family or VRF, or a peer group
        else:
            kind = ("shutdown" if what.startswith("shutdown") else
                    "self" if what.startswith("remote-as") else "other")
        touches.append((peer, sign, kind))
    return touches


NEIGHBOR = re.compile(r"^router bgp\[[^\]]*\] (.*?)neighbor\[([^\]]+)\](?: (.*))?$")


def bgp_expect(diff):
    touches = neighbor_touches(diff, NEIGHBOR)
    # A peer group's lines take down sessions the change list does not name.
    wide = any(not ADDRESS.match(peer) for peer, _, _ in touches)
    return expectations(t for t in touches if ADDRESS.match(t[0])), wide


def xml_problem(text, accepted, wanted):
    """Why this text is not a change the dry run would show in full, or "". `accepted` says
    whether a top-level element's tag is in the model the dry run compares."""
    if re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.I):
        return "The config may not carry a DOCTYPE or entity declarations."
    try:
        root = ET.fromstring(text.strip())
    except ET.ParseError as error:
        return f"The config must be well-formed XML: {error}"
    tops = list(root) if root.tag.rpartition("}")[2] == "config" else [root]
    for top in tops:
        if not accepted(top.tag):
            return (f"Every top-level element of the config must be {wanted}; this one is "
                    f"{top.tag!r}.")
    return "" if tops else "The config is empty."


def config_problem(text):
    """The dry run compares the native model only, so a change has to be written in it:
    one made through another model (ietf-interfaces, openconfig, NACM) would not be seen."""
    return xml_problem(text, lambda tag: tag == NATIVE,
                       '<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">')


ADAPTER = Adapter(
    name="iosxe",
    router="router_name",
    routers=None,
    command="command",
    config="config_text",
    format=None,
    dry_run="dry_run",
    timer="confirm_timeout_secs",
    timer_seconds=1,
    timer_example=120,
    dry_run_ok="Dry run: validated by",
    commit_ok="Configuration committed on",
    confirm_ok="Commit confirmed on",
    failure_prefixes=("Error",),
    diff_of=diff_of,
    findings=findings,
    bgp_command="show ip bgp summary",
    bgp_states=bgp_states,
    bgp_expect=bgp_expect,
    command_banned=("|",),
    command_keywords=KEYWORDS,
    command_refusal=("Only 'show' commands may be run, without a pipe ('| redirect', "
                     "'| tee' and '| append' write files). Commands that change state "
                     "(clear, configure, reload, copy, ...) are not allowed, and neither "
                     "is a show command with one of the words tech-support, to-file, "
                     "extract-pcap, clear or leaks, in full or cut short: those write a "
                     "file, reset counters or disturb the router."),
    example_check="show ip bgp summary",
    config_problem=config_problem,
    tools={
        "hidden": [],
        "read": ["get_router_list", "get_config"],
        "command": ["execute_command"],
        "commit": "load_and_commit_config",
        "confirm": "confirm_commit",
    },
    allow_prefixes=("show",),
    upstream=("uv", "run", "lab/netconf_mcp.py", "-f", "lab/cml-iosxe/devices.json"),
    upstream_hint="  # cwd: /path/to/holddown\n",
)
