"""Arista EOS over NETCONF, through multivendor-netconf-mcp
(https://github.com/Jitter00/multivendor-netconf-mcp)."""
import dataclasses
import re

from .. import effects as fx
from .. import facts, policy_use
from . import (
    ADDRESS,
    carries,
    expectations,
    group_members,
    iosxe,
    isis_adjacencies,
    ospf_adjacencies,
    ospf_neighbors,
    received_prefixes,
    vlan,
)
from .ios import KEYWORDS

OPENCONFIG = "{http://openconfig.net/yang/"

# The upstream's change list, as for IOS XE, but in the OpenConfig models, where a setting
# sits in a `config` container and a list entry repeats its key as a leaf:
#   + interfaces interface[Ethernet1] config description = to eos2
#   + network-instances network-instance[default] protocols protocol[oc-pol-types:BGP,BGP]
#       bgp neighbors neighbor[10.0.4.2] config enabled = false      (one line)
# Rules as for IOS XE: paths of element names, first match wins.
_INSTANCE = ("network-instances", "network-instance")
_IF = ("interfaces", "interface")
_PROTOCOL = (*_INSTANCE, "protocols", "protocol")
FINDING_RULES = [
    # Who can reach and log in to the switch: users and AAA, the SSH server and the other
    # management servers, control-plane traffic, every access list and where one is applied
    # (the whole acl tree), and VRFs: one that is made or removed, the interfaces put in
    # one, and policy-based forwarding.
    ("lockout.mgmt", ((*_INSTANCE, frozenset(("name", "config", "interfaces",
                                              "policy-forwarding"))),)),
    ("lockout.aaa", (("system", "aaa"),)),
    ("lockout.access", (("system", frozenset("ssh-server telnet-server grpc-servers "
                                             "grpc-server openflow session "
                                             "mac-address".split())),)),
    ("lockout.filter", (("acl",), ("system", "control-plane-traffic"))),
    ("description", ((*_IF, "config", "description", iosxe.END),)),
    ("interface.admin", ((*_IF, "config", "enabled", iosxe.END),
                         (*_IF, "subinterfaces", "subinterface", "config", "enabled",
                          iosxe.END))),
    ("interface.address", ((*_IF, "subinterfaces", "subinterface",
                            frozenset(("ipv4", "ipv6")), "addresses"),
                           (*_IF, "routed-vlan", frozenset(("ipv4", "ipv6")), "addresses"))),
    ("interface.l2", (
        (*_IF, "aggregation"),
        (*_IF, "ethernet", "switched-vlan"),
        (*_IF, "ethernet", "config", "aggregate-id"),
        (*_INSTANCE, "vlans"),
    )),
    ("interface.physical", ((*_IF, "config", "mtu", iosxe.END), (*_IF, "ethernet", "config"))),
    ("bgp", ((*_PROTOCOL, "bgp"),)),
    ("routing.static", ((*_PROTOCOL, "static-routes"),)),
    ("routing.igp", ((*_PROTOCOL, frozenset(("ospfv2", "ospfv3", "isis"))),)),
    ("routing.policy", (("routing-policy",),
                        (*_INSTANCE, frozenset(("inter-instance-policies",
                                                "table-connections"))))),
    ("routing.mpls", ((*_INSTANCE, frozenset(("mpls", "segment-routing"))),)),
    ("routing", ((*_INSTANCE, frozenset(("protocols", "tables"))),)),
    ("system.time", (("system", frozenset(("clock", "ntp"))),)),
    ("system.logging", (("system", "logging"),)),
    ("system.name", (("system", "config", frozenset(("hostname", "domain-name"))),
                     ("system", "dns"))),
    ("system.discovery", (("lldp",),)),
]


def _mgmt(names):
    """Tells whether a path is on a management interface or a subinterface of one, in
    whichever tree (interfaces, lldp, qos, ...). Without names from an inventory: every
    Management port (Management0 on cEOS, Management1 on most switches)."""
    def management(steps):
        for at, (name, key) in enumerate(steps):
            if name != "interface" or key is None:
                continue
            below = steps[at + 1:at + 3]
            if [n for n, _ in below] == ["subinterfaces", "subinterface"] and below[1][1]:
                key = f"{key}.{below[1][1]}"
            if carries(names, key) if names else key.startswith("Management"):
                return True
        return False
    return management


def _vlans(sign, steps, value, changes):
    names = [name for name, _ in steps]
    added = sign == "+"
    if names[:3] == [*_INSTANCE, "vlans"]:
        at, below = steps[:4], names[4:]
        return (added and changes.new(at, "vlan-id") and below in (
                    ["vlan-id"], ["config", "vlan-id"], ["config", "name"]),
                vlan.members((at[3][1] if len(at) > 3 else None)
                             or (value if below[-1:] == ["vlan-id"] else "")))
    if names[:2] != list(_IF) or len(steps) < 3 or steps[1][1] is None:
        return None
    svi, below = vlan.SVI.match(steps[1][1]), names[2:]
    if svi and below in (["name"], ["config", "name"], ["config", "type"]):
        return added and changes.new(steps[:2], "name"), {int(svi[1])}
    if below == ["routed-vlan", "config", "vlan"]:
        return added and changes.new(steps[:2], "name"), vlan.members(value)
    if below[:2] == ["subinterfaces", "subinterface"]:
        if steps[3][1] == "0":          # the port itself
            return None
        if below[2:] in (["index"], ["config", "index"]) or below[2:3] == ["vlan"]:
            return (added and changes.new(steps[:4], "index"),
                    vlan.members(value) if below[-1] == "vlan-id" else set())
    if below[:2] == ["ethernet", "switched-vlan"] and below[-1] != "interface-mode":
        return (below[-1] == "trunk-vlans" and changes.grown(steps),
                vlan.members(value))
    return None


def _judge(diff, mgmt):
    return iosxe.judge(diff, FINDING_RULES, _mgmt(tuple(mgmt or ())), (), _vlans, mgmt)


def findings(diff, mgmt=None):
    """Classify every line of the upstream's change list. `mgmt` names the switch's
    management interfaces; without it, every Management port."""
    return iosxe.found_in(_judge(diff, mgmt))


_BGP = (*_INSTANCE, "protocols", "protocol", "bgp")


def bgp_expect(diff):
    """A neighbour is shut down with `config enabled = false`, and it is one by its
    address and its AS. A neighbour in a VRF is named with its VRF (fx.peer_key), as
    `show ip bgp summary vrf <name>` is read. A peer group's lines take down sessions the
    list does not name."""
    touches, wide = [], False
    for line in diff.splitlines():
        parsed = iosxe.parse_line(line)
        if parsed is None:
            continue
        sign, steps, value = parsed
        names = tuple(name for name, _ in steps)
        if names[:5] != _BGP:
            continue
        if names[5:6] == ("peer-groups",):
            wide = True
        if names[5:7] != ("neighbors", "neighbor") or steps[6][1] is None:
            continue
        peer, below = steps[6][1], names[7:]
        if not ADDRESS.match(peer):
            kind = "any"
        elif below == ("config", "enabled"):
            # Taking `enabled = false` away switches the neighbour on again.
            kind = "shutdown" if value == "false" else "other"
        elif below in (("neighbor-address",), ("config", "neighbor-address"),
                       ("config", "peer-as")):
            kind = "self"
        else:
            kind = "any" if below == ("config", "description") else "other"
        touches.append((fx.peer_key(peer, steps[1][1]), sign, kind))
    return expectations(touches), wide


# A neighbour's settings that change nothing that runs, or only routes.
BGP_QUIET = (("config", "description"),)
# The key of a neighbour: a new one comes with it, a removed one goes with it. A peer-as
# changed on its own starts the session again.
BGP_KEY = (("neighbor-address",), ("config", "neighbor-address"))


def _shut_sign(sign, value):
    """`enabled = false` set is a shutdown ("+"); taken away, or `true`, is a start ("-")."""
    return "+" if sign == "+" and (value or "").lower() == "false" else "-"


def _place(sign, steps, value, finding):
    names = tuple(name for name, _ in steps)
    area = iosxe._area(steps)
    if (names[:2] == _IF and len(steps) > 2 and steps[1][1] is not None
            and not finding.startswith("lockout")):
        name, below = steps[1][1], names[2:]
        if below[:2] == ("subinterfaces", "subinterface") and len(steps) > 3 \
                and steps[3][1] is not None:
            name, below = f"{name}.{steps[3][1]}", below[2:]
        if below in (("name",), ("config", "name"), ("index",), ("config", "index")):
            return fx.of_finding(sign, finding, role=fx.WHOLE, interface=name)
        if below == ("config", "enabled"):
            return fx.of_finding(_shut_sign(sign, value), finding, role=fx.SHUT,
                                 interface=name)
        role = fx.ADDRESS if finding == "interface.address" else fx.SETTING
        return fx.of_finding(sign, finding, role=role, interface=name,
                             keyword=below[-1] if below else "")
    if finding == "bgp":
        vrf = steps[1][1] or ""          # the network instance: a VRF, or "default"
        below = names[5:]
        if below[:2] == ("neighbors", "neighbor") and steps[6][1] is not None:
            peer, rest = steps[6][1], below[2:]
            if not ADDRESS.match(peer):
                return [fx.Effect(fx.UNKNOWN, "bgp neighbor")]
            if rest == ("config", "enabled"):
                return fx.of_finding(_shut_sign(sign, value), finding, role=fx.SHUT,
                                     neighbor=peer, vrf=vrf)
            role = (fx.WHOLE if rest in BGP_KEY else
                    fx.QUIET_SETTING if rest in BGP_QUIET else
                    fx.POLICY if "apply-policy" in rest or "afi-safis" in rest else
                    fx.SETTING)
            return fx.of_finding(sign, finding, role=role, neighbor=peer,
                                 keyword=rest[-1] if rest else "", vrf=vrf)
        if below[:2] == ("peer-groups", "peer-group") and steps[6][1] is not None:
            rest = below[2:]
            role = (fx.QUIET_SETTING if rest in BGP_QUIET else
                    fx.POLICY if "apply-policy" in rest or "afi-safis" in rest else
                    fx.SETTING)
            return fx.of_finding(sign, finding, role=role, group=steps[6][1],
                                 keyword=rest[-1] if rest else "", vrf=vrf)
        return fx.of_finding(sign, finding, group="", keyword=below[-1] if below else "",
                             vrf=vrf)
    return fx.of_finding(sign, finding, area=area,
                         keyword=names[1] if len(names) > 1 else "")


def effects(diff, mgmt=None):
    """What each line of the upstream's change list does to the network
    (holddown.effects), once each."""
    return iosxe.path_effects(_judge(diff, mgmt), _place)


def bgp_states(text):
    """{neighbour: Established} from `show ip bgp summary`:
        Neighbor V AS           MsgRcvd   MsgSent  InQ OutQ  Up/Down State   PfxRcd PfxAcc PfxAdv
        10.0.4.2 4 65002              7         7    0    0 00:02:08 Estab   1      1      1
        10.0.4.1 4 65001              9        10    0    0 00:00:09 Idle(Admin)
    EOS puts a neighbour's description in front of its line, and a description may say
    anything, so the line is read from its end: the last place where an address, the
    version and an AS number stand together is the neighbour."""
    states = {}
    for line in text.splitlines():
        fields = line.split()
        for at in range(len(fields) - 9, -1, -1):
            if (ADDRESS.match(fields[at]) and fields[at + 1] == "4"
                    and re.fullmatch(r"\d+(\.\d+)?", fields[at + 2])):
                states[fields[at]] = fields[at + 8] == "Estab"
                break
    return states


def bgp_counts(text):
    """{neighbour: prefixes received} from `show ip bgp summary`: PfxRcd, after Estab."""
    counts = {}
    for line in text.splitlines():
        fields = line.split()
        for at in range(len(fields) - 10, -1, -1):
            if (ADDRESS.match(fields[at]) and fields[at + 1] == "4"
                    and re.fullmatch(r"\d+(\.\d+)?", fields[at + 2])):
                if fields[at + 8] == "Estab" and fields[at + 9].isdigit():
                    counts[fields[at]] = int(fields[at + 9])
                break
    return counts


def interfaces(text):
    """{interface: up} from `show interfaces description`: status and protocol both up.
    The names are the short ones (Et1, Ma0)."""
    lines = text.splitlines()
    head = next((at for at, line in enumerate(lines)
                 if re.match(r"\s*Interface\s+Status\s+Protocol", line)), None)
    if head is None:
        return None
    states = {}
    for line in lines[head + 1:]:
        fields = line.split()
        if len(fields) >= 3:
            states[fields[0]] = fields[1:3] == ["up", "up"]
    return states


def routes(text):
    """{VRF: routes} from `show ip route summary`: its Total Routes line."""
    tables, name = {}, "default"
    for line in text.splitlines():
        named = re.match(r"\s*VRF: (\S+)", line)
        if named:
            name = named.group(1)
        total = re.match(r"\s*Total Routes\s+(\d+)\s*$", line)
        if total:
            tables[name] = int(total.group(1))
    return tables or None


def route(text, prefix):
    """The next hops of a prefix from `show ip route <prefix>`: the line that holds the
    prefix, and the `via` lines of a route with more than one path under it."""
    if "Codes:" not in text and "VRF:" not in text:
        return None
    lines = text.splitlines()
    at = next((n for n, line in enumerate(lines) if prefix in line.split()), None)
    if at is None:
        return False
    own = [lines[at]]
    for line in lines[at + 1:]:
        if not line.strip().startswith("via "):
            break
        own.append(line)
    return list(dict.fromkeys(re.findall(r"via (\d{1,3}(?:\.\d{1,3}){3})", "\n".join(own))))


IGP = (("show ip ospf neighbor", ospf_adjacencies), ("show isis neighbors", isis_adjacencies))

BASELINE = {"interfaces": ("show interfaces description", interfaces),
            "ospf": ("show ip ospf neighbor", ospf_neighbors),
            "routes": ("show ip route summary", routes)}


def config_problem(text):
    """The dry run compares the OpenConfig models, so a change has to be written in them."""
    return iosxe.xml_problem(text, lambda tag: tag.startswith(OPENCONFIG),
                             "an element of an OpenConfig model")


def received(address, vrf=""):
    return f"show ip bgp neighbors {address} routes" + (f" vrf {vrf}" if vrf else "")


BGP_RECEIVED = (received, received_prefixes)


def advertised(address, vrf=""):
    return (f"show ip bgp neighbors {address} advertised-routes"
            + (f" vrf {vrf}" if vrf else ""))


def sent_count(text):
    """How many IPv4 prefixes a neighbour is sent, from `show ip bgp neighbors ADDR`:
    the first number of "IPv4 Unicast" under "Prefix Statistics"; None without it."""
    stats = text.split("Prefix Statistics:", 1)
    found = re.search(r"^\s*IPv4 Unicast:\s+(\d+)\s+\d+", stats[1], re.M) \
        if len(stats) > 1 else None
    return int(found.group(1)) if found else None


BGP_ADVERTISED = (advertised, received_prefixes)
BGP_SENT = (lambda address, vrf="": f"show ip bgp neighbors {address}"
            + (f" vrf {vrf}" if vrf else ""), sent_count)

PLATFORM = dataclasses.replace(
    iosxe.PLATFORM,
    name="eos",
    dry_run_ok="Dry run: accepted by",
    findings=findings,
    effects=effects,
    # EOS has no confirmed commit over NETCONF: the upstream sets a job in the switch's own
    # scheduler that puts the configuration back, and does it itself where the switch did
    # not. On cEOS-lab 4.35.0F the switch was back 21 seconds after a 20-second timer, and
    # the upstream's own restore came 40 seconds after a 15-second one.
    rollback_grace=45,
    bgp_command="show ip bgp summary",
    bgp_vrf_command=lambda vrf: f"show ip bgp summary vrf {vrf}",
    baseline=BASELINE,
    igp=IGP,
    lldp=(("LLDP", "show lldp neighbors", facts.eos_lldp),),
    bgp_received=BGP_RECEIVED,
    bgp_advertised=BGP_ADVERTISED,
    bgp_sent=BGP_SENT,
    policy_graph=policy_use.cisco_graph,
    running="show running-config",
    bgp_group=(lambda group, vrf: f"show ip bgp peer-group {group}", group_members),
    # multivendor-netconf-mcp runs a command without privileged mode, where EOS has no
    # ping (cEOS 4.35: "privileged mode required").
    ping=None,
    route=(lambda prefix: f"show ip route {prefix}", route),
    bgp_states=bgp_states,
    bgp_counts=(lambda vrf: "show ip bgp summary" + (f" vrf {vrf}" if vrf else ""),
                bgp_counts),
    bgp_expect=bgp_expect,
    # In privileged mode `show ... > flash:file` writes a file, as a pipe to redirect does.
    command_banned=("|", ">"),
    command_keywords=KEYWORDS,
    command_refusal=("Only 'show' commands may be run, without a pipe or a '>' ('| redirect', "
                     "'| tee', '| append' and '> file' write files): to filter the output "
                     "use the tool's include, exclude, head, tail and count arguments. "
                     "Commands that change state (clear, configure, reload, copy, bash, "
                     "...) are not allowed, and neither is a show command with one of the "
                     "words tech-support, to-file, extract-pcap, clear or leaks, in full or "
                     "cut short."),
    example_check="show ip bgp summary",
    config_problem=config_problem,
)
