"""Junos over NETCONF, through multivendor-netconf-mcp
(https://github.com/Jitter00/multivendor-netconf-mcp).

The `junos` adapter reads the text of `show | compare` from Juniper's junos-mcp-server.
This one reads the lab server's change list, which compares the candidate and the
committed configuration as XML and prints one line per leaf, as its path:
    + interfaces interface[ge-0/0/0] description = to vsrx1
    + protocols bgp group[EBGP] neighbor[10.0.1.1] shutdown
    + system services ssh inactive
The last is a statement that was switched off (`deactivate`).
"""
import dataclasses

from .. import effects as fx
from . import carries, expectations, iosxe, junos
from .iosxe import END, matches, parse_line

# The management port and the loopback, whose filter guards the routing engine.
DEFAULT_MGMT = ("fxp0", "lo0", "em0", "me0", "vme")

# Paths of element names, as for IOS XE; first match wins. Lockout is everything that
# decides who can reach and log in to the router, as for the junos adapter: every firewall
# filter, security zones, authentication, the management servers, and what runs commands
# later (event policies, scripts). The management routing instance and the management
# interfaces are told by their names, in findings().
_IF = ("interfaces", "interface")
_INSTANCE = ("routing-instances", "instance")
FINDING_RULES = [
    ("lockout.mgmt", (
        ("interfaces", "interface-range"),
        ("system", frozenset(("management-instance", "backup-router", "inet6-backup-router"))),
    )),
    ("lockout.aaa", (
        ("access",),
        ("system", frozenset((
            "login", "root-authentication", "authentication-order", "radius-server",
            "tacplus-server", "radius-options", "tacplus-options", "accounting",
            "password"))),
    )),
    ("lockout.access", (("system", frozenset(("services", "ports"))), ("snmp",))),
    # A filter on a switched interface or a VLAN is applied there as a firewall filter is on
    # a routed one.
    ("lockout.filter", (("firewall",), ("security", "zones"),
                        (*_IF, "unit", "family", "ethernet-switching", "filter"),
                        ("vlans", "vlan", "filter"),
                        ("vlans", "vlan", "forwarding-options", "filter"))),
    ("lockout.automation", (("event-options",), ("system", "scripts"))),
    ("description", ((*_IF, "description", END), (*_IF, "unit", "description", END))),
    ("interface.admin", ((*_IF, "disable", END), (*_IF, "unit", "disable", END))),
    ("interface.address", ((*_IF, "unit", "family", frozenset(("inet", "inet6")),
                            "address"),)),
    ("interface.l2", (
        ("vlans",),
        (*_IF, frozenset(("vlan-tagging", "native-vlan-id", "aggregated-ether-options"))),
        (*_IF, "ether-options", "ieee-802.3ad"),
        (*_IF, "unit", "vlan-id"),
        (*_IF, "unit", "family", "ethernet-switching"),
    )),
    ("interface.physical", (
        (*_IF, frozenset(("mtu", "speed", "link-mode", "gigether-options", "ether-options"))),
    )),
    ("bgp", (("protocols", "bgp"), (*_INSTANCE, "protocols", "bgp"))),
    ("routing.static", (("routing-options", "static"), ("routing-options", "rib", "static"),
                        ("protocols", "static"))),
    ("routing.igp", (("protocols", frozenset(("ospf", "ospf3", "isis", "rip", "ripng"))),)),
    ("routing.policy", (("policy-options",),)),
    ("routing.mpls", (("protocols", frozenset(("mpls", "ldp", "rsvp"))),)),
    ("routing.instance", (("routing-instances",),)),
    ("routing", (("routing-options",),)),
    ("system.time", (("system", frozenset(("ntp", "time-zone"))),)),
    ("system.logging", (("system", "syslog"),)),
    ("system.name", (("system", frozenset((
        "host-name", "domain-name", "domain-search", "name-server"))),)),
    ("system.discovery", (("protocols", "lldp"),)),
]
# SNMP that only reads: what it says about the router, where it sends traps, and a
# community that is read-only (which a community is unless it says otherwise). Its clients
# (the addresses allowed to ask), views, v3 users and a read-write community stay lockout.
VALUE_RULES = [
    ("system.snmp", ("snmp", frozenset(("location", "contact", "description", "name",
                                        "trap-group", "trap-options"))), None),
    ("system.snmp", ("snmp", "community", "name", END), None),
    ("system.snmp", ("snmp", "community", "authorization", END), frozenset(("read-only",))),
]
_INTERFACE = ("interfaces", "interface")


def _in_place(steps):
    """A statement inside a configuration group is judged as the statement it becomes
    where the group is applied."""
    return steps[1:] if steps and steps[0][0] == "groups" else steps


def findings(diff, mgmt=None):
    """Classify every line of the upstream's change list. `mgmt` names further management
    interfaces, besides fxp0 and the loopback."""
    names = {*DEFAULT_MGMT, *(mgmt or ())}

    def management(steps):
        steps = _in_place(steps)
        if len(steps) < 2 or steps[1][1] is None:
            return False
        place, key = (steps[0][0], steps[1][0]), steps[1][1]
        if place == _INSTANCE:
            return key == "mgmt_junos"
        # A name in angle brackets is a wildcard in a group, which can take in the
        # management port.
        if place != _INTERFACE:
            return False
        if key.startswith("<"):
            return True
        unit = steps[2][1] if len(steps) > 2 and steps[2][0] == "unit" else None
        return carries(names, key if unit is None else f"{key}.{unit}")

    found = set()
    for line in diff.splitlines():
        if not line.strip():
            continue
        parsed = parse_line(line)
        if parsed is None:
            found.add("other")          # a line this parser does not know is never ignored
            continue
        steps = _in_place(parsed[1])
        if management(parsed[1]):
            found.add("lockout.mgmt")
            continue
        path = tuple(name for name, _ in steps)
        special = iosxe.by_value(path, parsed[2], VALUE_RULES)
        if special:
            found.add(special)
            continue
        found.add(next((finding for finding, rules in FINDING_RULES
                        if any(matches(path, rule) for rule in rules)), "other"))
    return tuple(sorted(found))


def _statement(sign, steps):
    """A change-list line as the junos adapter reads one: (sign, statement, block). A
    keyed element's `name` leaf is the element itself; its `inactive` leaf switches it
    off (-) or on (+). `interfaces interface[ge-0/0/0]` reads `interfaces ge-0/0/0`.
    Values are left out."""
    block = False
    names = [name for name, _ in steps]
    if names[-1:] == ["inactive"]:
        sign, steps, block = ("-" if sign == "+" else "+"), steps[:-1], True
    elif names[-1:] == ["name"] and len(steps) > 1 and steps[-2][1] is not None:
        steps, block = steps[:-1], True
    words = []
    for at, (name, key) in enumerate(steps):
        if not (at == 1 and steps[0][0] == "interfaces" and name == "interface"):
            words.append(name)
        if key is not None:
            words.append(key)
    # Only a keyed element, or BGP as a whole, stands for what is inside it: a container
    # switched off is judged as the statement it names.
    block = block and (steps[-1][1] is not None or names[:len(steps)] in (
        ["protocols"], ["protocols", "bgp"]))
    return sign, " ".join(words), block


def effects(diff, mgmt=None):
    """What each line of the upstream's change list does to the network
    (holddown.effects), once each, read as the junos adapter reads a statement."""
    found = []
    for line in diff.splitlines():
        if not line.strip():
            continue
        parsed = parse_line(line)
        if parsed is None:
            found.append(fx.Effect(fx.UNKNOWN, "unparsed line"))
            continue
        sign, statement, block = _statement(parsed[0], _in_place(parsed[1]))
        finding = findings(line, mgmt)[0]
        # Nothing follows a block here: one that is not a session, group or interface as a
        # whole is judged as a statement.
        found += (junos.statement_effects(sign, statement, block, finding)
                  or junos.statement_effects(sign, statement, False, finding))
    return fx.settle(found)


def bgp_expect(diff):
    """What a change does to each BGP neighbour it touches, and whether it takes down
    sessions it does not name: BGP as a whole or a group, removed, shut down or switched
    off."""
    touches, wide = [], False
    for line in diff.splitlines():
        parsed = parse_line(line)
        if parsed is None:
            continue
        sign, steps, _ = parsed
        names, vrf = [name for name, _ in steps], ""
        if tuple(names[:2]) == _INSTANCE and steps[1][1] is not None:
            vrf, steps, names = steps[1][1], steps[2:], names[2:]
        if names[:1] != ["protocols"]:
            continue
        if names in (["protocols", "inactive"], ["protocols", "bgp", "inactive"],
                     ["protocols", "bgp", "shutdown"],
                     ["protocols", "bgp", "group", "inactive"],
                     ["protocols", "bgp", "group", "shutdown"]):
            wide = wide or sign == "+"
            continue
        if names == ["protocols", "bgp", "group", "name"]:
            wide = wide or sign == "-"          # the group as a whole is removed
            continue
        if names[:2] != ["protocols", "bgp"]:
            continue
        at = 3 if names[2:3] == ["group"] else 2
        if names[at:at + 1] != ["neighbor"] or steps[at][1] is None:
            continue
        what = names[at + 1] if len(names) > at + 1 else ""
        # A neighbour that is switched off is gone, as one that is shut down.
        kind = ("self" if what in ("", "name") else
                "shutdown" if what in ("shutdown", "inactive") and len(names) == at + 2
                else "other")
        touches.append((fx.peer_key(steps[at][1], vrf), sign, kind))
    return expectations(touches), wide


PLATFORM = dataclasses.replace(
    iosxe.PLATFORM,
    name="junos",
    comment="comment",
    findings=findings,
    effects=effects,
    # A 1-minute confirmed commit rolled back 64 seconds after the commit on a lab vSRX;
    # the junos adapter saw up to 109.
    rollback_grace=75,
    bgp_command="show bgp summary",
    bgp_vrf_command=lambda vrf: f"show bgp summary instance {vrf}",
    bgp_states=junos.bgp_states,
    bgp_counts=junos.PLATFORM.bgp_counts,
    bgp_expect=bgp_expect,
    baseline=junos.BASELINE,
    igp=junos.IGP,
    bgp_received=junos.BGP_RECEIVED,
    bgp_advertised=junos.BGP_ADVERTISED,
    bgp_sent=junos.BGP_SENT,
    policy_graph=junos.PLATFORM.policy_graph,
    running="show configuration | display set",
    bgp_group=junos.BGP_GROUP,
    ping=junos.ping,
    route=junos.ROUTE,
    ospf_full=junos.OSPF_FULL,
    counters=junos.COUNTERS,
    # Over NETCONF the router drops most pipe stages without a word, so the server takes
    # no pipe at all and filters the output itself.
    command_banned=("|",),
    command_keywords=(),
    command_refusal=("Only 'show' commands may be run, without a pipe. To filter the output "
                     "use the tool's include, exclude, head, tail and count arguments; for "
                     "the configuration use get_config (format, compare_rollback). "
                     "Operational commands that change state (request, clear, restart, "
                     "start shell) are not available through Holddown."),
    example_check="show bgp summary",
    # The change list is worked out from the configuration itself, so a change reads the
    # same whether it was written as XML or as set commands.
    config_problem=lambda text: "",
    # get_state is for the Cisco platforms: on Junos every show command has XML output.
    tools={**iosxe.SERVER.tools, "read": ["get_router_list", "get_config", "get_facts"]},
    # The router's text diff is another form than the server's change list, so the two
    # are compared by their findings; the text is read as the junos adapter reads it.
    witness_command=junos.WITNESS,
    witness_findings=junos.findings,
)
