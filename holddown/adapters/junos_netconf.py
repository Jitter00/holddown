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
import re

from .. import effects as fx
from . import carries, expectations, iosxe, junos
from .iosxe import ANY, END, matches, parse_line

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
    # Where a filter is applied counts as the filter does: on an interface of any family,
    # on a VLAN, or on the forwarding table, in a routing instance too. A security policy
    # for traffic to the router itself is told by its key, in _judge().
    ("lockout.filter", (("firewall",), ("security", "zones"),
                        (*_IF, "unit", "family", ANY, "filter"),
                        ("forwarding-options", "family", ANY, "filter"),
                        (*_INSTANCE, "forwarding-options", "family", ANY, "filter"),
                        ("bridge-domains", "domain", "filter"),
                        ("bridge-domains", "domain", "forwarding-options", "filter"),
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
PORTS = ("fxp0", "em0", "me0", "vme")


def changed_lists(diff):
    """The names of the prefix lists a change list changes."""
    names = set()
    for line in diff.splitlines():
        parsed = parse_line(line) if line.strip() else None
        steps = _in_place(parsed[1]) if parsed else ()
        if (len(steps) > 1 and steps[0][0] == "policy-options"
                and steps[1][0] == "prefix-list" and steps[1][1]):
            names.add(steps[1][1])
    return names


def _in_place(steps):
    """A statement inside a configuration group is judged as the statement it becomes
    where the group is applied."""
    return steps[1:] if steps and steps[0][0] == "groups" else steps


def _vlan_statement(sign, steps, value):
    """A line as junos.Vlans reads one: as _statement() gives it, with the value."""
    inactive = steps[-1][0] == "inactive"
    sign, text, block = _statement(sign, _in_place(steps))
    return sign, text if block or value is None else f"{text} {value}", block and not inactive


def _judge(diff, mgmt):
    """(line, parsed, finding) for each line, as iosxe.judge()."""
    names = {*DEFAULT_MGMT, *(mgmt or ())}

    def management(steps):
        steps = _in_place(steps)
        if len(steps) < 2 or steps[1][1] is None:
            return False
        place, key = (steps[0][0], steps[1][0]), steps[1][1]
        if place == _INSTANCE:
            # The management instance, and any instance that takes in the management
            # port or the loopback's first unit. A loopback unit of its own is a VRF's.
            taken = steps[2][1] if len(steps) > 2 and steps[2][0] == "interface" else None
            return key == "mgmt_junos" or bool(taken) and (
                taken == "lo0.0" or taken.partition(".")[0] in PORTS
                or carries(set(mgmt or ()), taken))
        # A name in angle brackets is a wildcard in a group, which can take in the
        # management port.
        if place != _INTERFACE:
            return False
        if key.startswith("<"):
            return True
        unit = steps[2][1] if len(steps) > 2 and steps[2][0] == "unit" else None
        return carries(names, key if unit is None else f"{key}.{unit}")

    def to_router(steps):
        """A security policy for traffic to the router itself: its key is the two zones."""
        steps = _in_place(steps)
        return (len(steps) > 2 and [name for name, _ in steps[:3]] ==
                ["security", "policies", "policy"]
                and (steps[2][1] or "").rpartition(",")[2].strip() == "junos-host")

    lines = [(line, parse_line(line)) for line in diff.splitlines() if line.strip()]
    read = [_vlan_statement(*parsed) for _, parsed in lines if parsed]
    vlans = junos.Vlans(read, mgmt, groups=any(
        parsed and parsed[1][0][0] == "groups" for _, parsed in lines))
    for line, parsed in lines:
        if parsed is None:
            yield line, None, "other"   # a line this parser does not know is never ignored
            continue
        if PROTECTED.search(parsed[2] or "") or (
                parsed[2] is None and parsed[1][-1][0] == "protect"):
            yield line, parsed, "lockout.protect"
            continue
        if management(parsed[1]):
            yield line, parsed, "lockout.mgmt"
            continue
        if to_router(parsed[1]):
            yield line, parsed, "lockout.filter"
            continue
        path = tuple(name for name, _ in _in_place(parsed[1]))
        finding = iosxe.by_value(path, parsed[2], VALUE_RULES) or next(
            (finding for finding, rules in FINDING_RULES
             if any(matches(path, rule) for rule in rules)), "other")
        sign, text, _ = _vlan_statement(*parsed)
        if path[-1] == "inactive" and vlans.about(sign, text):
            # Switched off or on: what is in it is not shown.
            finding = fx.VLAN_CHANGE
        yield line, parsed, vlans.judge(sign, text, finding)


def findings(diff, mgmt=None):
    """Classify every line of the upstream's change list. `mgmt` names further management
    interfaces, besides fxp0 and the loopback."""
    return iosxe.found_in(_judge(diff, mgmt))


# The list entries a Junos statement does not name: `vlans USERS`, not `vlans vlan USERS`.
_ENTRIES = (("interfaces", "interface"), ("vlans", "vlan"), ("bridge-domains", "domain"))


# A statement that a person protected (`protect`) takes no change until the protection is
# taken off, which is therefore not for an agent to do. Nor is putting one on: the
# rollback of a confirmed commit does not undo a statement that the commit protected
# (vSRX, Junos 20.4R3.8). The mark is an element of its own, or on a leaf the end of its
# value, before or after the one for switched off.
PROTECTED = re.compile(r" \(protect\)(?: \(inactive\))?$")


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
        if not (at == 1 and (steps[0][0], name) in _ENTRIES):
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
    for _, parsed, finding in _judge(diff, mgmt):
        if parsed is None:
            found.append(fx.Effect(fx.UNKNOWN, "unparsed line"))
            continue
        sign, statement, block = _statement(parsed[0], _in_place(parsed[1]))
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
    # A statement that is switched off or on comes without what is in it: the proxy
    # reads that from the configuration, and junos_xml judges it with the list.
    findings=lambda diff, mgmt=None: junos._xml().findings(diff, mgmt, True),
    effects=lambda diff, mgmt=None: junos._xml().effects(diff, mgmt, True),
    diff_fill=lambda: junos._xml().FILL_NETCONF,
    # A 1-minute confirmed commit rolled back 64 seconds after the commit on a lab vSRX;
    # the junos adapter saw up to 109.
    rollback_grace=75,
    bgp_command="show bgp summary",
    bgp_vrf_command=lambda vrf: f"show bgp summary instance {vrf}",
    bgp_states=junos.bgp_states,
    bgp_counts=junos.PLATFORM.bgp_counts,
    bgp_expect=lambda diff: junos._xml().bgp_expect(diff, True),
    baseline=junos.BASELINE,
    igp=junos.IGP,
    lldp=junos.PLATFORM.lldp,
    bgp_received=junos.BGP_RECEIVED,
    bgp_advertised=junos.BGP_ADVERTISED,
    bgp_sent=junos.BGP_SENT,
    policy_graph=junos.PLATFORM.policy_graph,
    running="show configuration | display set",
    filter_lists=(lambda diff: junos._xml().changed_lists(diff), junos.guarding_lists,
                  junos.INHERITED),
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
    config_problem=junos.config_problem,
    # get_state is for the Cisco platforms: on Junos every show command has XML output.
    tools={**iosxe.SERVER.tools, "read": ["get_router_list", "get_config", "get_facts"]},
    # The router's text diff is another form than the server's change list, so the two
    # are compared by their findings; the text is read as the junos adapter reads it.
    witness_command=junos.WITNESS,
    witness_findings=junos.findings,
)
