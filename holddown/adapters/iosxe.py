"""Cisco IOS XE over NETCONF, through multivendor-netconf-mcp
(https://github.com/Jitter00/multivendor-netconf-mcp)."""
import re
import xml.etree.ElementTree as ET

from .. import effects as fx
from .. import facts
from . import ADDRESS, Platform, Server, carries, expectations, group_members, ios, vlan
from .ios import BASELINE, BGP_RECEIVED, IGP, KEYWORDS, ROUTE, bgp_states, neighbor_role, ping

NATIVE = "{http://cisco.com/ns/yang/Cisco-IOS-XE-native}native"
# The upstream of the NETCONF adapters, at the release they were tried with. Holddown reads
# its replies, so a later release is taken on here, with the tests, and not by itself.
NETCONF_MCP = "multivendor-netconf-mcp==0.6.0"

# The upstream's dry run compares the candidate with the running configuration and prints
# one line per leaf that differs, as its path in the native model with list keys in brackets:
#   + interface GigabitEthernet[2] description = to xe2
#   + router bgp[65001] neighbor[10.0.2.2] shutdown
# A line is parsed into its steps, (element name, list key or None), and the rules below are
# matched against the element names only: a key or a value, which the change's author
# chooses, can never read as part of the path.
STEP = re.compile(r"([^\s\[\]=][^\s\[\]]*)(?:\[((?:[^\]\\]|\\.)*)\])?")


def parse_line(line):
    """(sign, steps, value) of one line of a change list, or None when it is not one.
    In a key the upstream writes `]` as `\\]` and `\\` as `\\\\`; the value runs to the end
    of the line."""
    sign, _, rest = line.strip().partition(" ")
    if sign not in ("+", "-") or not rest:
        return None
    steps, at = [], 0
    while True:
        step = STEP.match(rest, at)
        if not step:
            return None
        key = step.group(2)
        steps.append((step.group(1),
                      None if key is None else re.sub(r"\\([\]\\])", r"\1", key)))
        at = step.end()
        if at == len(rest):
            return sign, tuple(steps), None
        if rest.startswith(" = ", at):
            return sign, tuple(steps), rest[at + 3:]
        if rest[at] != " ":
            return None
        at += 1


# A rule is a path of element names from the top of the model. One place in it is a name,
# a set of names, or ANY; a rule matches every path that starts with it, or with END as its
# last place only the path of that length.
ANY, END = object(), object()


def matches(names, rule):
    if rule[-1] is END:
        rule = rule[:-1]
        if len(names) != len(rule):
            return False
    return len(names) >= len(rule) and all(
        want is ANY or (name in want if isinstance(want, frozenset) else name == want)
        for name, want in zip(names, rule, strict=False))


def _any_of(text):
    return frozenset(text.split())


# First match wins.
_IFX = ("interface", ANY)
FINDING_RULES = [
    # As for the ios adapter: who can reach and log in to the router, every access list and
    # where one is applied, control-plane policing with its class and policy maps, VRFs,
    # and what runs commands later or changes what a command means.
    ("lockout.mgmt", (("vrf",), ("ip", "vrf"), (*_IFX, "vrf"), (*_IFX, "ip", "vrf"))),
    ("lockout.aaa", (
        (_any_of("username aaa enable login privilege tacacs tacacs-server radius "
                 "radius-server"),),
        ("ip", _any_of("tacacs radius")),
    )),
    ("lockout.access", (
        (_any_of("line crypto netconf-yang restconf snmp-server"),),
        ("ip", _any_of("ssh scp http telnet tftp ftp")),
    )),
    ("lockout.filter", (
        (_any_of("access-list control-plane policy class-map policy-map"),),
        ("vlan", _any_of("access-map filter")),
        ("ip", "access-list"),
        ("ipv6", "access-list"),
        (*_IFX, "ip", "access-group"),
        (*_IFX, "ipv6", "traffic-filter"),
    )),
    ("lockout.automation", ((_any_of("event kron archive alias parser scripting guestshell "
                                     "iox"),),)),
    # The IGP on one interface: `ip router isis`, `ip router-ospf ospf cost`, `isis ...`.
    ("routing.igp", ((*_IFX, _any_of("ip ipv6"), _any_of("router router-ospf ospf")),
                     (*_IFX, "isis"))),
    ("description", ((*_IFX, "description", END),)),
    ("interface.admin", ((*_IFX, "shutdown", END),)),
    ("interface.address", ((*_IFX, _any_of("ip ipv6"), "address"),)),
    ("interface.l2", (("vlan",), (*_IFX, _any_of("switchport channel-group encapsulation")))),
    ("interface.physical", ((*_IFX, _any_of("mtu speed duplex negotiation")),)),
    ("bgp", (("router", "bgp"),)),
    ("routing.static", ((_any_of("ip ipv6"), "route"),)),
    ("routing.igp", (("router", _any_of("ospf ospfv3 eigrp isis rip router-ospf "
                                        "router-ospfv3 isis-container")),)),
    ("routing.policy", (
        ("ip", _any_of("prefix-list prefix-lists as-path community-list")),
        ("ipv6", "prefix-list"),
        ("route-map",),
    )),
    ("routing.mpls", (("mpls",),)),
    ("system.time", ((_any_of("ntp clock"),),)),
    ("system.logging", (("logging",),)),
    ("system.name", (("hostname",), ("ip", _any_of("domain name-server")))),
    ("system.discovery", ((_any_of("lldp cdp"),),)),
]


# SNMP that only reads: where it sends traps, what it says about the router, and a
# read-only community. A read-write community, a user, a group, a view or the access list
# of a community is a way in, and stays lockout.access.
VALUE_RULES = [
    ("system.snmp", ("snmp-server", _any_of("location contact host host-config trap-source "
                                            "enable chassis-id")), None),
    ("system.snmp", ("snmp-server", _any_of("community community-config"), "name", END), None),
    ("system.snmp", ("snmp-server", "community", "RO", END), None),
    ("system.snmp", ("snmp-server", "community-config", "permission", END),
     frozenset(("ro",))),
]


def diff_of(dry_run_text):
    """The change list inside a successful dry-run reply."""
    return dry_run_text.split("Changes:", 1)[1].strip() if "Changes:" in dry_run_text else ""


# The management interface, where no inventory names it: the lab's.
DEFAULT_MGMT = ("GigabitEthernet1",)


def _mgmt(names):
    """Tells whether a path is on one of these interfaces (see carries()):
    GigabitEthernet1 is `interface GigabitEthernet[1]` in the native model."""
    wanted = tuple(name.replace(" ", "") for name in names)

    def management(steps):
        if len(steps) < 2 or steps[0][0] != "interface" or steps[1][1] is None:
            return False
        return carries(wanted, steps[1][0] + steps[1][1])
    return management


def by_value(names, value, value_rules):
    """The finding of the first value rule this line meets: its path matches, and its
    value is one of the rule's values (any value, for None). Read before the path rules,
    for the few settings whose meaning is in the value (an SNMP community's access)."""
    for finding, rule, values in value_rules:
        if matches(names, rule) and (values is None or (value or "").lower() in values):
            return finding
    return None


def judge(diff, rules, management, value_rules=(), vlans=None, mgmt=()):
    """(line, parsed, finding) for each line of a change list of `+ path` and `- path`
    lines: lockout for anything on a management interface, else by the first value rule,
    else by the first rule that matches the path. `vlans` takes (sign, steps, value,
    vlan.Changes) and says of a line that is about a VLAN whether it adds one, and which:
    (added, VLANs), or None. A VLAN with one of the `mgmt` interfaces in it is a lockout."""
    lines = [(line, parse_line(line)) for line in diff.splitlines() if line.strip()]
    changes = vlan.Changes(parsed for _, parsed in lines if parsed)
    for line, parsed in lines:
        if parsed is None:
            yield line, None, "other"   # a line this parser does not know is never ignored
            continue
        sign, steps, value = parsed
        names = tuple(name for name, _ in steps)
        if management(steps):
            yield line, parsed, "lockout.mgmt"
            continue
        finding = by_value(names, value, value_rules) or next(
            (finding for finding, paths in rules
             if any(matches(names, rule) for rule in paths)), "other")
        about = vlans(sign, steps, value, changes) if vlans and finding in (
            "interface.l2", "other") else None
        if about:
            finding = ("lockout.mgmt" if vlan.on_management(about[1], mgmt)
                       else vlan.judged(about[0]))
        yield line, parsed, finding


def found_in(judgements):
    return tuple(sorted({finding for _, _, finding in judgements}))


def _vlans(sign, steps, value, changes):
    names = [name for name, _ in steps]
    added = sign == "+"
    if names[:2] == ["vlan", "vlan-list"]:
        at = steps[:2]
        return (added and changes.new(at, "id") and names[2:] in (["id"], ["name"]),
                vlan.members(at[1][1] or (value if names[2:] == ["id"] else "")))
    if names[0] != "interface" or len(steps) < 3 or steps[1][1] is None:
        return None
    (kind, key), below = steps[1], names[2:]
    if below == ["name"]:
        svi = kind in ("Vlan", "BDI")
        return (added and changes.new(steps[:2], "name"),
                {int(key)} if svi and key.isdigit() else set()) if (
            svi or "." in key) else None
    if below[0] == "encapsulation" and "dot1Q" in below:
        return (added and changes.new(steps[:2], "name") and "native" not in below,
                vlan.members(value) if below[-1] == "vlan-id" else set())
    if below[0] in ("switchport", "switchport-config") and "vlan" in below:
        return "allowed" in below and changes.grown(steps), vlan.members(value)
    return None


def _judge(diff, mgmt):
    return judge(diff, FINDING_RULES, _mgmt(mgmt or DEFAULT_MGMT), VALUE_RULES, _vlans, mgmt)


def findings(diff, mgmt=None):
    """Classify every line of the upstream's change list. `mgmt` names the router's
    management interfaces; without it, the lab's."""
    return found_in(_judge(diff, mgmt))


def path_effects(judgements, place):
    """The effects of a change list of paths, once each, from its judge()d lines. `place`
    takes (sign, steps, value, finding) and returns the line's effects."""
    found = []
    for line, parsed, finding in judgements:
        if parsed is None:
            found.append(fx.Effect(fx.UNKNOWN, "unparsed line"))
            continue
        sign, steps, value = parsed
        found += fx.placed(place(sign, steps, value, finding), sign, finding,
                           line.strip()[1:])
    return fx.settle(found)


def _area(steps):
    return " ".join(name for name, _ in steps[:2])


def vrf_in(steps):
    """The VRF a path is in: the key of its `vrf` step (`address-family with-vrf ipv4[unicast]
    vrf[CUST]` on IOS XE, `vrfs vrf[CUST]` on IOS XR), or "" for the default."""
    return next((key for name, key in steps if name == "vrf" and key is not None), "")


def bgp_place(sign, finding, between, peer, below, area, vrf=""):
    """The effects of a line under a BGP neighbour, on the Cisco platforms. `between` is
    what stands between `router bgp` and the neighbour: an address family or a VRF."""
    keyword = below[0][0] if below else ""
    vrf = vrf or vrf_in(between)
    role = neighbor_role(keyword, in_family=bool(between))
    if keyword == "remote-as":
        # In the models a neighbour is made and removed with its key (id, neighbor-address):
        # its remote-as changed, added or taken away on its own starts the session again.
        role = fx.SETTING
    if not ADDRESS.match(peer):             # a peer group
        return fx.of_finding(sign, finding, role=fx.SETTING if role == fx.WHOLE else role,
                             group=peer, keyword=keyword, area=area, vrf=vrf)
    return fx.of_finding(sign, finding, role=role, neighbor=peer, keyword=keyword, area=area,
                         vrf=vrf)


_IGP_NAMES = ("ospf", "ospfv3", "isis", "eigrp", "rip")


def igp_on_interface(name, below):
    """The words fx.routing_effect reads for an IGP setting under an interface, from the
    names below it (IOS XE native: `ip router isis tag`, `ip router-ospf ospf cost`,
    `isis network point-to-point`): the protocol, the interface and the setting. A tag,
    process or area alone is the interface joining or leaving the IGP."""
    protocol = next((n for n in below if n in _IGP_NAMES), "")
    rest = [n for n in below[below.index(protocol) + 1:] if n not in (
        "tag", "process-id", "id", "area")] if protocol else []
    return f"{protocol} {name}" + (" " + " ".join(rest) if rest else "")


def _place(sign, steps, value, finding):
    names = [name for name, _ in steps]
    area = _area(steps)
    if (names[:1] == ["interface"] and len(steps) > 2 and steps[1][1] is not None
            and not finding.startswith("lockout")):
        name, below = steps[1][0] + steps[1][1], names[2:]
        if finding == "routing.igp":
            return [fx.routing_effect(sign, finding, igp_on_interface(name, below))]
        role = (fx.WHOLE if below == ["name"] else
                fx.SHUT if below == ["shutdown"] else
                fx.ADDRESS if finding == "interface.address" else fx.SETTING)
        return fx.of_finding(sign, finding, role=role, interface=name, keyword=below[0])
    if finding == "bgp":
        found = _neighbor(steps)
        if found:
            return bgp_place(sign, finding, *found, area)
        if names[2:] in ([], ["id"]):
            return fx.of_finding(sign, finding, role=fx.WHOLE, group="")
        return fx.of_finding(sign, finding, group="",
                             keyword=names[2] if len(names) > 2 else "")
    return fx.of_finding(sign, finding, area=area,
                         keyword=names[1] if len(names) > 1 else "")


def effects(diff, mgmt=None):
    """What each line of the upstream's change list does to the network
    (holddown.effects), once each."""
    return path_effects(_judge(diff, mgmt), _place)


def neighbor_touches(diff, find):
    """(neighbour, sign, kind, group) for the lines of a change list under a BGP neighbour:
    the neighbour as fx.peer_key names it, and whether it is a peer group. `find` takes a
    line's steps and returns what stands between `router bgp` and the neighbour (a VRF, an
    address family), its address, and the steps below it; None for a line that is not
    under a neighbour. In a VRF the neighbour is the session itself; in an address family
    of the default VRF a line is one family of the session."""
    touches = []
    for line in diff.splitlines():
        parsed = parse_line(line)
        found = find(parsed[1]) if parsed else None
        if not found:
            continue
        between, peer, below = found
        vrf = vrf_in(between)
        what = below[0][0] if below else ""
        group = not ADDRESS.match(peer)
        if group or (between and not vrf):
            kind = "any"                # one address family, or a peer group
        else:
            kind = ("shutdown" if what.startswith("shutdown") else
                    "self" if what.startswith("remote-as") or what in ("id", "") else
                    "other")
        touches.append((fx.peer_key(peer, vrf), parsed[0], kind, group))
    return touches


def _neighbor(steps):
    names = [name for name, _ in steps]
    if names[:2] != ["router", "bgp"] or steps[1][1] is None:
        return None
    for at in range(2, len(steps)):
        if steps[at][0] == "neighbor" and steps[at][1] is not None:
            return steps[2:at], steps[at][1], steps[at + 1:]
    return None


def bgp_expect(diff):
    touches = neighbor_touches(diff, _neighbor)
    # A peer group's lines take down sessions the change list does not name.
    wide = any(group for *_, group in touches)
    return expectations(t[:3] for t in touches if not t[3]), wide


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


SECTION = re.compile(r"^=== (.+) ===\n", re.M)


def batch_results(text):
    """What execute_command_batch returned, per router: each router's output follows a
    line `=== name ===`. A router's output can hold such a line itself (an interface
    description may say anything), so a name that heads two sections has no answer."""
    parts = SECTION.split(text)[1:]
    found = {}
    for name, output in zip(parts[::2], parts[1::2], strict=True):
        found[name] = None if name in found else output
    return found


SERVER = Server(
    name="netconf_mcp",
    router="router_name",
    routers="router_names",
    command="command",
    config="config_text",
    format=None,
    dry_run="dry_run",
    timer="confirm_timeout_secs",
    timer_seconds=1,
    timer_example=120,
    commit_ok="Configuration committed on",
    confirm_ok="Commit confirmed on",
    rollback_ok="Rolled back on",
    failure_prefixes=("Error",),
    diff_of=diff_of,
    filters=("include", "exclude", "head", "tail", "count"),
    batch_results=batch_results,
    tools={
        "hidden": [],
        "read": ["get_router_list", "get_config", "get_facts", "get_state"],
        "command": ["execute_command", "execute_command_batch"],
        "commit": "load_and_commit_config",
        "confirm": "confirm_commit",
        # In multivendor-netconf-mcp since 0.5.0; the proxy uses it where the upstream lists it.
        "rollback": "rollback_commit",
    },
    upstream=("uvx", "--from", NETCONF_MCP, "multivendor-netconf-mcp", "-f",
              "~/.config/holddown/devices.json"),
    upstream_hint="",
    platforms={"iosxe": "iosxe", "iosxr": "iosxr", "junos": "junos_netconf", "eos": "eos"},
)

PLATFORM = Platform(
    name="iosxe",
    dry_run_ok="Dry run: validated by",
    findings=findings,
    effects=effects,
    bgp_command="show ip bgp summary",
    bgp_vrf_command=lambda vrf: f"show ip bgp vpnv4 vrf {vrf} summary",
    baseline=BASELINE,
    igp=IGP,
    lldp=facts.CISCO,
    bgp_received=BGP_RECEIVED,
    bgp_advertised=ios.BGP_ADVERTISED,
    bgp_sent=ios.BGP_SENT,
    policy_graph=ios.PLATFORM.policy_graph,
    running="show running-config",
    bgp_group=(lambda group, vrf: f"show ip bgp peer-group {group}", group_members),
    ping=ping,
    route=ROUTE,
    ospf_full=ios.OSPF_FULL,
    counters=ios.COUNTERS,
    bgp_states=bgp_states,
    bgp_counts=ios.PLATFORM.bgp_counts,
    bgp_expect=bgp_expect,
    command_banned=("|",),
    command_keywords=KEYWORDS,
    command_refusal=("Only 'show' commands may be run, without a pipe ('| redirect', "
                     "'| tee' and '| append' write files): to filter the output use the tool's "
                     "include, exclude, head, tail and count arguments. Commands that change state "
                     "(clear, configure, reload, copy, ...) are not allowed, and neither "
                     "is a show command with one of the words tech-support, to-file, "
                     "extract-pcap, clear or leaks, in full or cut short: those write a "
                     "file, reset counters or disturb the router."),
    example_check="show ip bgp summary",
    config_problem=config_problem,
    allow_prefixes=("show",),
)
