"""Cisco IOS XR over NETCONF, through multivendor-netconf-mcp
(https://github.com/Jitter00/multivendor-netconf-mcp)."""
import dataclasses
import re

from .. import effects as fx
from .. import policy_use
from . import (
    carries,
    cisco_route,
    expectations,
    ios,
    iosxe,
    isis_adjacencies,
    ospf_adjacencies,
    ospf_full,
    ospf_neighbors,
    received_prefixes,
    vlan,
)

UM = "{http://cisco.com/ns/yang/Cisco-IOS-XR-um-"

# The upstream's change list, as for IOS XE, but in the Cisco-IOS-XR-um-* models, which have
# no common top element, so every line starts with the name of its own:
#   + interfaces interface[GigabitEthernet0/0/0/0] description = to xr2
#   + router bgp as[65001] neighbors neighbor[10.0.3.2] shutdown
# Rules as for IOS XE: paths of element names, first match wins.
_ACL = frozenset(("ipv4", "ipv6"))
_IF = ("interfaces", "interface")
FINDING_RULES = [
    # Who can reach and log in to the router: the management servers, users and their task
    # groups, every access list and where one is applied, the packets the router accepts
    # for itself (lpts, control-plane), VRFs, the Linux side (tpa, linux), and what runs
    # commands later (event manager).
    ("lockout.mgmt", ((frozenset(("vrf", "vrfs")),), (*_IF, "vrf"))),
    ("lockout.aaa", ((frozenset("aaa tacacs tacacs-server radius radius-server username "
                                "usergroup taskgroup".split()),),)),
    ("lockout.access", ((frozenset("ssh netconf-yang netconf grpc telnet line vty-pool http "
                                   "xml crypto snmp-server".split()),),)),
    ("lockout.filter", (
        (frozenset(("control-plane", "lpts", "class-map", "policy-map")),),
        (_ACL, "access-list"),
        (*_IF, _ACL, "access-group"),
    )),
    ("lockout.automation", ((frozenset(("event", "tpa", "linux", "alias")),),)),
    ("description", ((*_IF, "description", iosxe.END),)),
    ("interface.admin", ((*_IF, "shutdown", iosxe.END),)),
    ("interface.address", ((*_IF, _ACL, "addresses"),)),
    ("interface.l2", ((*_IF, frozenset(("encapsulation", "bundle", "l2transport"))),)),
    ("interface.physical", ((*_IF, frozenset(("mtu", "speed", "duplex", "negotiation"))),)),
    ("bgp", (("router", "bgp"),)),
    ("routing.static", (("router", "static"),)),
    ("routing.igp", (("router", frozenset(("ospf", "ospfv3", "isis", "rip", "eigrp"))),)),
    ("routing.policy", ((frozenset(("routing-policy", "route-policy", "prefix-set",
                                    "as-path-set", "community-set")),),)),
    ("routing.mpls", ((frozenset(("mpls", "rsvp")),),)),
    ("system.time", ((frozenset(("ntp", "clock")),),)),
    ("system.logging", (("logging",),)),
    ("system.name", ((frozenset(("hostname", "domain")),),)),
    ("system.discovery", ((frozenset(("lldp", "cdp")),),)),
]


_SNMP = "snmp-server"
VALUE_RULES = [
    # As for IOS XE: SNMP that only reads.
    ("system.snmp", (_SNMP, frozenset(("location", "contact", "traps", "trap-source", "host",
                                       "hosts"))), None),
    ("system.snmp", (_SNMP, "communities", "community",
                     frozenset(("community-name", "RO")), iosxe.END), None),
    ("system.snmp", (_SNMP, "community", frozenset(("name", "RO")), iosxe.END), None),
]


def _mgmt(names):
    """Tells whether a path is on a management interface or a subinterface of one. Without
    names from an inventory: every MgmtEth port."""
    def management(steps):
        if len(steps) < 2 or (steps[0][0], steps[1][0]) != ("interfaces", "interface"):
            return False
        key = steps[1][1]
        if key is None:
            return False
        return carries(names, key) if names else key.startswith("MgmtEth")
    return management


def _vlans(sign, steps, value, changes):
    names = [name for name, _ in steps]
    added = sign == "+"
    if names[:2] == ["l2vpn", "bridge"]:
        # A bridge domain or its group made; what is put in one (ports, a BVI) is a change.
        return added and names[-1] in ("bridge-domain-name", "group-name"), set()
    if names[:2] != list(_IF) or len(steps) < 3 or steps[1][1] is None:
        return None
    key, below = steps[1][1], names[2:]
    svi = vlan.SVI.match(key)
    if below == ["interface-name"]:
        return (added and changes.new(steps[:2], "interface-name"),
                {int(svi[1])} if svi else set()) if svi or "." in key else None
    if below[0] in ("l2transport-encapsulation", "rewrite") or (
            below[0] == "encapsulation" and {"dot1q", "dot1ad", "ambiguous"} & set(below)):
        return (added and changes.new(steps[:2], "interface-name"),
                vlan.members(value) if "vlan-id" in below[-1] else set())
    return None


def _judge(diff, mgmt):
    return iosxe.judge(diff, FINDING_RULES, _mgmt(tuple(mgmt or ())), VALUE_RULES, _vlans,
                       mgmt)


def findings(diff, mgmt=None):
    """Classify every line of the upstream's change list. `mgmt` names the router's
    management interfaces; without it, every MgmtEth port."""
    return iosxe.found_in(_judge(diff, mgmt))


def _neighbor(steps):
    names = [name for name, _ in steps]
    if names[:3] != ["router", "bgp", "as"] or steps[2][1] is None:
        return None
    for at in range(4, len(steps)):
        if names[at - 1] == "neighbors" and names[at] == "neighbor" and steps[at][1] is not None:
            return steps[3:at - 1], steps[at][1], steps[at + 1:]
    return None


def bgp_expect(diff):
    """A neighbour in a VRF is named with its VRF (fx.peer_key), as `show bgp vrf all
    summary` is read."""
    touches = iosxe.neighbor_touches(diff, _neighbor)
    # A neighbor-group's lines take down sessions the list does not name.
    wide = any(" neighbor-groups neighbor-group[" in line for line in diff.splitlines())
    return expectations(t[:3] for t in touches), wide


def _place(sign, steps, value, finding):
    names = [name for name, _ in steps]
    area = iosxe._area(steps)
    if (names[:2] == list(_IF) and len(steps) > 2 and steps[1][1] is not None
            and not finding.startswith("lockout")):
        below = names[2:]
        role = (fx.WHOLE if below == ["interface-name"] else
                fx.SHUT if below == ["shutdown"] else
                fx.ADDRESS if finding == "interface.address" else fx.SETTING)
        return fx.of_finding(sign, finding, role=role, interface=steps[1][1],
                             keyword=below[0])
    if finding == "bgp":
        found = _neighbor(steps)
        if found:
            between, peer, below = found
            # The address families of a neighbour sit under it on IOS XR.
            family = bool(below) and below[0][0] == "address-families"
            if family:
                below = below[2:] if len(below) > 2 else below
            return iosxe.bgp_place(sign, finding, ("af",) if family else (), peer, below,
                                   area, vrf=iosxe.vrf_in(between))
        vrf, rest = "", names[3:]
        if rest[:2] == ["vrfs", "vrf"] and steps[4][1] is not None:
            vrf, rest = steps[4][1], rest[2:]
        if rest[:2] == ["neighbor-groups", "neighbor-group"] and len(rest) > 2 \
                and steps[len(names) - len(rest) + 1][1] is not None:
            group, below = steps[len(names) - len(rest) + 1][1], rest[2:]
            role = (fx.WHOLE if below == ["neighbor-group-name"] else
                    fx.SHUT if below == ["shutdown"] else
                    fx.QUIET_SETTING if below == ["description"] else
                    fx.POLICY if "route-policy" in below else fx.SETTING)
            return fx.of_finding(sign, finding, role=role, group=group,
                                 keyword=below[-1], vrf=vrf)
        if rest in ([], ["as"], ["as-number"]):
            return fx.of_finding(sign, finding, role=fx.WHOLE, group="", vrf=vrf)
        return fx.of_finding(sign, finding, group="", keyword=rest[0] if rest else "", vrf=vrf)
    return fx.of_finding(sign, finding, area=area,
                         keyword=names[1] if len(names) > 1 else "")


def effects(diff, mgmt=None):
    """What each line of the upstream's change list does to the network
    (holddown.effects), once each."""
    return iosxe.path_effects(_judge(diff, mgmt), _place)


def config_problem(text):
    """IOS XR shows every setting in two model families. The dry run compares the unified
    (um) one, so a change has to be written in it."""
    return iosxe.xml_problem(text, lambda tag: tag.startswith(UM),
                             "an element of a Cisco-IOS-XR-um-* model")


def interfaces(text):
    """{interface: up} from `show ipv4 interface brief`: status and protocol both Up."""
    if not re.search(r"^Interface\s+IP-Address\s+Status\s+Protocol", text, re.M):
        return None
    states = {}
    for line in text.splitlines():
        fields = [field.lower() for field in line.split()]
        if len(fields) >= 4 and fields[3] in ("up", "down"):
            states[line.split()[0]] = fields[2] == fields[3] == "up"
    return states


def routes(text):
    """{routing table: routes} from `show route summary`: its Total line."""
    for line in text.splitlines():
        fields = line.split()
        if fields[:1] == ["Total"] and len(fields) >= 2 and fields[1].isdigit():
            return {"default": int(fields[1])}
    return None


def ping(address, source=""):
    return f"ping {address} count 5 timeout 1" + (f" source {source}" if source else "")


def group_members(text, group, vrf=""):
    """The neighbours that use a neighbor-group, from `show running-config router bgp`:
    [address] in this VRF, or None when the output is not a BGP configuration."""
    if not re.search(r"^router bgp\b", text, re.M):
        return None
    found, here, neighbour = [], "", None
    for line in text.splitlines():
        indent, words = len(line) - len(line.lstrip()), line.split()
        if not words:
            continue
        if indent == 1 and words[0] == "vrf" and len(words) == 2:
            here, neighbour = words[1], None
        elif indent == 1:
            here = ""
            neighbour = words[1] if words[0] == "neighbor" and len(words) == 2 else None
        elif words[0] == "neighbor" and len(words) == 2:
            neighbour = words[1]
        elif words[:2] == ["use", "neighbor-group"] and words[2:] == [group] and neighbour:
            if here == (vrf or ""):
                found.append(neighbour)
    return list(dict.fromkeys(found))


IGP = (("show ospf neighbor", ospf_adjacencies), ("show isis adjacency", isis_adjacencies))

BASELINE = {"interfaces": ("show ipv4 interface brief", interfaces),
            "ospf": ("show ospf neighbor", ospf_neighbors),
            "routes": ("show route summary", routes)}

def received(address, vrf=""):
    return (f"show bgp vrf {vrf} neighbor {address} routes" if vrf
            else f"show bgp neighbor {address} routes")


BGP_RECEIVED = (received, received_prefixes)


def advertised(address, vrf=""):
    return (f"show bgp vrf {vrf} neighbor {address} advertised-routes" if vrf
            else f"show bgp neighbor {address} advertised-routes")


def sent_count(text):
    """How many prefixes a neighbour is sent, from `show bgp neighbor ADDR`: "Prefix
    advertised N" (the sum over its address families); None without it."""
    found = re.findall(r"^\s*Prefix advertised (\d+)", text, re.M)
    return sum(map(int, found)) if found else None


BGP_ADVERTISED = (advertised, received_prefixes)
BGP_SENT = (lambda address, vrf="": (f"show bgp vrf {vrf} neighbor {address}" if vrf
                                     else f"show bgp neighbor {address}"), sent_count)

PLATFORM = dataclasses.replace(
    iosxe.PLATFORM,
    name="iosxr",
    bgp_counts=(lambda vrf: f"show bgp vrf {vrf} summary" if vrf else "show bgp summary",
                ios.bgp_counts),
    findings=findings,
    effects=effects,
    bgp_command="show bgp summary",
    bgp_vrf_command=lambda vrf: f"show bgp vrf {vrf} summary",
    baseline=BASELINE,
    igp=IGP,
    bgp_received=BGP_RECEIVED,
    bgp_advertised=BGP_ADVERTISED,
    bgp_sent=BGP_SENT,
    policy_graph=policy_use.iosxr_graph,
    running="show running-config",
    bgp_group=(lambda group, vrf: "show running-config router bgp", group_members),
    ping=ping,
    route=(lambda prefix: f"show route {prefix}", cisco_route),
    ospf_full=("show ospf neighbor", ospf_full),
    bgp_expect=bgp_expect,
    command_banned=("|",),
    command_refusal=("Only 'show' commands may be run, without a pipe ('| file' writes a "
                     "file on the router): to filter the output use the tool's include, "
                     "exclude, head, tail and count arguments. Commands that change state "
                     "(clear, configure, "
                     "reload, copy, ...) are not allowed, and neither is a show command "
                     "with one of the words tech-support, to-file, extract-pcap, clear or "
                     "leaks, in full or cut short: 'show tech-support' writes an archive to "
                     "the router's disk every time it runs."),
    example_check="show bgp summary",
    config_problem=config_problem,
)
