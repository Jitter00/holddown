"""Cisco IOS and IOS XE over SSH, through the MCP server that comes with Holddown
(holddown/servers/ios.py)."""
import ipaddress
import re

from .. import effects as fx
from .. import facts, policy_use
from . import (
    ADDRESS,
    CISCO_COUNTERS,
    Platform,
    Server,
    cisco_route,
    expectations,
    group_members,
    isis_adjacencies,
    ospf_adjacencies,
    ospf_full,
    ospf_neighbors,
    received_prefixes,
    vlan,
)


def kw(word, least):
    """A keyword as IOS accepts it: any abbreviation of at least `least` letters."""
    rest = word[least:]
    return word[:least] + "".join(f"(?:{c}" for c in rest) + ")?" * len(rest)


# The upstream's dry run prints one change per line, with the lines it sits under:
#   + interface Ethernet0/1 / description to ios2
#   - router bgp 65001 / neighbor 10.0.1.2 shutdown
# Patterns are matched against that text without the sign and without a leading `no` or
# `default` on any part. First match wins.
# The management interface, where no inventory names it: the lab's.
DEFAULT_MGMT = ("Ethernet0/0",)
# Words that turn a show command into something else, on IOS, IOS XE or IOS XR.
# 'show tech-support' writes an archive to the disk on IOS XR and runs for minutes anywhere;
# 'to-file' and 'extract-pcap' write what 'show logging process' found to a file; a
# trailing 'clear' resets the counters just shown ('show platform hardware qfp active
# statistics drop clear'); 'show memory debug leaks' runs the leak detector.
KEYWORDS = ("tech-support", "to-file", "extract-pcap", "clear", "leaks")
# Lockout is everything that decides who can reach and log in to the router: lines, users,
# AAA, keys, the management servers, every access list and where one is applied (the change
# list does not say which interface carries the management traffic), control-plane policing
# and its class and policy maps, VRFs (the management interface may sit in one), and what
# runs commands later or changes what a command means (event manager, kron, alias).
def _words(text):
    return re.compile(rf"^(?:{text})(?: |$)", re.I)


LOCKOUT_AAA = _words(
    rf"{kw('username', 2)}|{kw('aaa', 2)}|{kw('enable', 3)}|{kw('login', 3)}"
    rf"|{kw('privilege', 2)}|{kw('tacacs', 2)}\S*|{kw('radius', 2)}\S*"
    rf"|ip (?:{kw('tacacs', 2)}|{kw('radius', 2)})")
LOCKOUT_ACCESS = _words(
    rf"{kw('line', 2)}|{kw('crypto', 2)}|{kw('netconf-yang', 4)}\S*|{kw('restconf', 4)}"
    rf"|{kw('snmp-server', 2)}|{kw('access-class', 8)}"
    rf"|ip (?:{kw('ssh', 2)}|{kw('scp', 2)}|{kw('http', 2)}|{kw('telnet', 3)}"
    rf"|{kw('tftp', 3)}|{kw('ftp', 2)})")
LOCKOUT_FILTER = _words(
    rf"{kw('access-list', 2)}|{kw('control-plane', 4)}|{kw('class-map', 2)}"
    rf"|{kw('policy-map', 3)}|ip (?:{kw('access-list', 2)}|{kw('access-group', 8)})"
    rf"|ipv6 (?:{kw('access-list', 2)}|{kw('traffic-filter', 2)})"
    rf"|vlan (?:{kw('access-map', 2)}|{kw('filter', 2)})")
LOCKOUT_AUTOMATION = _words(
    rf"{kw('archive', 2)}|{kw('event', 2)}|{kw('kron', 2)}|{kw('alias', 2)}"
    rf"|{kw('parser', 3)}|{kw('scripting', 3)}|{kw('guestshell', 2)}|{kw('iox', 3)}")
# The management interface may sit in a VRF.
LOCKOUT_MGMT = _words(rf"{kw('vrf', 2)}|ip {kw('vrf', 2)}")
# A setting of the interface itself, and nothing under it.
_IF = r"^interface \S+ / "
_ONLY = r"(?:(?! / ).)*$"
# SNMP that only reads: traps, what it says about the router, and a community that is
# read-only (which it is unless it says RW), with or without an access list. A view, a
# user, a group or RW is a way in. Written out in full: an abbreviation is lockout.
SNMP_READ = re.compile(
    r"^snmp-server (?:(?:location|contact|chassis-id|host|trap-source|enable traps)\b"
    r"|community \S+(?: RO)?(?: (?!(?:RW|RO|view|ipv6)$)\S+)?$)", re.I)
# A community line with an access list. Taken away, the community may answer anyone.
SNMP_ACL = re.compile(r"^snmp-server community \S+ (?:RO )?(?!RO$)\S+$", re.I)
FINDING_PATTERNS = [
    ("lockout.mgmt", LOCKOUT_MGMT),
    ("system.snmp", SNMP_READ),
    ("lockout.aaa", LOCKOUT_AAA),
    ("lockout.access", LOCKOUT_ACCESS),
    ("lockout.filter", LOCKOUT_FILTER),
    ("lockout.automation", LOCKOUT_AUTOMATION),
    # A description and nothing under it: a deeper line would run in interface mode.
    ("description", re.compile(rf"{_IF}description {_ONLY}", re.I)),
    ("interface.admin", re.compile(rf"{_IF}{kw('shutdown', 2)}$", re.I)),
    ("interface.address", re.compile(rf"{_IF}ipv?6? address\b{_ONLY}", re.I)),
    ("interface.l2", re.compile(
        rf"^vlan \d|{_IF}(?:switchport|channel-group|encapsulation dot1q)\b{_ONLY}", re.I)),
    ("interface.physical", re.compile(
        rf"{_IF}(?:mtu|speed|duplex|negotiation)\b{_ONLY}", re.I)),
    ("bgp", re.compile(r"^router bgp\b", re.I)),
    ("routing.static", re.compile(r"^ipv?6? route\b", re.I)),
    ("routing.igp", re.compile(r"^router (?:ospf|ospfv3|eigrp|isis|rip)\b", re.I)),
    # The IGP on one interface: `ip router isis 1`, `ip ospf 1 area 0`, `ip ospf cost 10`,
    # `isis network point-to-point` under it.
    ("routing.igp", re.compile(rf"{_IF}(?:ipv6 |ip )?(?:router )?(?:ospf|ospfv3|isis|eigrp|rip)\b",
                               re.I)),
    ("routing.policy", re.compile(
        r"^(?:ipv?6? prefix-list|ip as-path|ip community-list|route-map)\b", re.I)),
    ("routing.mpls", re.compile(r"^mpls\b", re.I)),
    ("system.time", re.compile(r"^(?:ntp|clock)\b", re.I)),
    ("system.logging", re.compile(r"^logging\b", re.I)),
    ("system.name", re.compile(r"^(?:hostname|ip domain|ip name-server)\b", re.I)),
    ("system.discovery", re.compile(r"^(?:lldp|cdp)\b", re.I)),
]
NEGATION = re.compile(rf"^(?:no|{kw('default', 3)}) ", re.I)

# Lines that are not configuration. `do` runs an exec command from configuration mode, and
# after `end` or `exit` the following lines run somewhere other than where they are written;
# either way the router would do something the diff does not show. A banner spans lines.
NOT_CONFIG = re.compile(
    rf"^(?:do(?:-\S*)?|en|end|{kw('exit', 2)}|{kw('configure', 4)}|{kw('banner', 2)})(?: |$)",
    re.I)


def diff_of(dry_run_text):
    """The change list inside a successful dry-run reply."""
    return dry_run_text.split("Changes:", 1)[1].strip() if "Changes:" in dry_run_text else ""


def _mgmt(names):
    """Matches an `interface ...` line that names one of these interfaces, however IOS lets
    it be written: abbreviated (`int e0/0`), with a space, as a sub-interface, in a range."""
    spellings = []
    for name in names:
        kind, number = re.match(r"([A-Za-z-]*) ?(.*)", name).groups()
        spellings.append(rf"{re.escape(kind[:1])}[a-z-]* ?{re.escape(number)}")
        parent, dot, _ = number.rpartition(".")
        if dot:                         # the port a management subinterface sits on
            spellings.append(rf"{re.escape(kind[:1])}[a-z-]* ?{re.escape(parent)}(?!\.)")
    return re.compile(rf"^{kw('interface', 3)} (?:.*[ ,-])?(?:{'|'.join(spellings)})(?![\d/])",
                      re.I)


def _classify(statement):
    for name, pattern in FINDING_PATTERNS:
        if pattern.search(statement):
            return name
    return None


VLAN = re.compile(r"^vlan (\d[\d,-]*)$", re.I)
# A tagged subinterface, or the SVI of a VLAN.
VLAN_INTERFACE = re.compile(r"^interface (?:(?:Vlan|BDI) ?(\d+)|[A-Za-z-]+ ?[\d/]+\.\d+)$", re.I)
SWITCHPORT_VLAN = re.compile(r"^switchport (.*\b)?vlan\b ?(add|remove|except)? ?(.*)$", re.I)


def _signed(sign, rest):
    """(sign, parts) of a line, the parts without `no` or `default`: a leading `no` on the
    last part is that line taken away."""
    parts = [" ".join(part.split()) for part in rest.split(" / ")]
    if NEGATION.match(parts[-1]):
        sign = "-" if sign == "+" else "+"
    return sign, [NEGATION.sub("", part) for part in parts]


def _made(diff):
    """The VLANs and interfaces the change list makes, as their lines: shown as added
    themselves, with nothing in them taken away."""
    made, kept = set(), set()
    for line in diff.splitlines():
        sign, _, rest = line.strip().partition(" ")
        if sign in ("+", "-") and rest:
            sign, parts = _signed(sign, rest)
            if sign == "-":
                kept.add(parts[0])
            elif len(parts) == 1:
                made.add(parts[0])
    return made - kept


def _vlan(sign, parts, made, finding, mgmt):
    """The finding of a line, where it is about a VLAN whether it adds one
    (holddown.adapters.vlan); any other line keeps the one it has."""
    if finding not in ("interface.l2", None):
        return finding
    top, under = parts[0], " / ".join(parts[1:])
    added, new = sign == "+", top in made
    vlans, tagged = VLAN.match(top), VLAN_INTERFACE.match(top)
    if vlans:
        about = (added and new and (not under or bool(re.match(rf"name {_ONLY}", under, re.I))),
                 vlan.members(vlans[1]))
    elif tagged and not under:
        about = added and new, {int(tagged[1])} if tagged[1] else set()
    elif tag := re.match(r"encapsulation dot1q (\d+)(.*)$", under, re.I):
        about = added and new and "native" not in tag[2].lower(), {int(tag[1])}
    elif port := SWITCHPORT_VLAN.match(under):
        trunk = (port[1] or "").lower() == "trunk allowed "
        about = added and trunk and (port[2] or "").lower() == "add", vlan.members(port[3])
    else:
        return finding
    return "lockout.mgmt" if vlan.on_management(about[1], mgmt) else vlan.judged(about[0])


def findings(diff, mgmt=None):
    """Classify every line of the upstream's change list. `mgmt` names the router's
    management interfaces; without it, the lab's.

    IOS runs a line in global mode when the mode it is written under does not know it, so
    an indented line is judged twice: under its parents and as if it stood on its own.
    """
    management, made = _mgmt(mgmt or DEFAULT_MGMT), _made(diff)
    found = set()
    for line in diff.splitlines():
        sign, _, rest = line.strip().partition(" ")
        if not line.strip():
            continue
        if sign not in ("+", "-") or not rest:
            found.add("other")          # a line this parser does not know is never ignored
            continue
        signed, parts = _signed(sign, rest)
        if sign == "-" and SNMP_ACL.search(parts[-1]):
            found.add("lockout.access")
        elif any(management.search(part) for part in parts):
            found.add("lockout.mgmt")
        else:
            found.add(_vlan(signed, parts, made, _classify(" / ".join(parts)), mgmt) or "other")
        for start in range(1, len(parts)):
            alone = _classify(" / ".join(parts[start:]))
            if alone:
                found.add(alone)
    return tuple(sorted(found))


NEIGHBOR = re.compile(rf"^{kw('neighbor', 2)} (\S+)(?: (.*))?$", re.I)
SHUTDOWN = re.compile(rf"^{kw('shutdown', 2)}(?: |$)", re.I)
REMOTE_AS = re.compile(rf"^{kw('remote-as', 2)}(?: |$)", re.I)
ACTIVATE = re.compile(rf"^{kw('activate', 2)}(?: |$)", re.I)
BGP = re.compile(rf"^{kw('router', 3)} {kw('bgp', 2)}(?: |$)", re.I)
# A VRF's address family under `router bgp`: its neighbours are the VRF's sessions.
VRF_FAMILY = re.compile(rf"^{kw('address-family', 3)} ipv[46](?: \S+)? {kw('vrf', 2)} (\S+)$",
                        re.I)


def _vrf(parts):
    """The VRF a BGP line is in, from its address family; "" for the default."""
    found = VRF_FAMILY.match(parts[1]) if len(parts) > 2 else None
    return found.group(1) if found else ""


def bgp_expect(diff):
    """`remote-as` is what makes a neighbour one; a peer group's lines, or `router bgp`
    removed as a whole, take down sessions the change list does not name."""
    touches, wide = [], False
    for line in diff.splitlines():
        sign, _, rest = line.strip().partition(" ")
        parts = [" ".join(part.split()) for part in rest.split(" / ")]
        if sign not in ("+", "-") or not BGP.match(NEGATION.sub("", parts[0])):
            continue
        if NEGATION.match(parts[-1]):           # "+ no neighbor ..." is that line removed
            sign, parts[-1] = "-", NEGATION.sub("", parts[-1])
        neighbor = NEIGHBOR.match(parts[-1])
        if not neighbor:
            wide = wide or (len(parts) == 1 and sign == "-")
            continue
        peer, what = neighbor.group(1), neighbor.group(2) or ""
        vrf = _vrf(parts)
        if not ADDRESS.match(peer):
            wide = True
        elif (len(parts) > 2 and not vrf) or ACTIVATE.match(what):
            touches.append((peer, sign, "any"))     # one address family of the session
        else:
            # In a VRF's address family the neighbour is the session itself.
            kind = ("shutdown" if SHUTDOWN.match(what) else
                    "self" if REMOTE_AS.match(what) or not what else "other")
            touches.append((fx.peer_key(peer, vrf), sign, kind))
    return expectations(touches), wide


# What a BGP neighbour keyword does on IOS, IOS XE and IOS XR: its description changes
# nothing that runs; a route map, prefix list or route policy changes routes, not the
# session; any other setting of the session (password, update-source, ebgp-multihop,
# timers, activate) starts it again.
BGP_POLICY = ("route-map", "prefix-list", "filter-list", "distribute-list", "route-policy",
              "unsuppress-map")


def neighbor_role(keyword, in_family=False):
    """How a changed neighbour keyword stands to the session (holddown.effects roles):
    `remote-as` is what makes a neighbour one. Under an address family only `activate`
    starts the session again; the rest is routing."""
    word = keyword.lower()
    if word.startswith("remote-as") or word in ("", "id", "neighbor-address"):
        return fx.WHOLE
    if word.startswith("shutdown"):
        return fx.SHUT
    if word == "description":
        return fx.QUIET_SETTING
    if word in BGP_POLICY or (in_family and word != "activate"):
        return fx.POLICY
    return fx.SETTING


IF_NAME = re.compile(rf"^{kw('interface', 3)} (\S+(?: ?\d\S*)?)$", re.I)


IGP_ON_INTERFACE = re.compile(r"^(?:ipv6 |ip )?(?:router )?(ospf|ospfv3|isis|eigrp|rip)\b(.*)$",
                              re.I)


def _line_effects(sign, parts, named, made=frozenset(), mgmt=()):
    """The effects of one line of the change list, its parts without `no` or `default`."""
    statement = " / ".join(parts)
    finding = ("lockout.mgmt" if any(named.search(part) for part in parts)
               else _vlan(sign, parts, made, _classify(statement), mgmt) or "other")
    area = " ".join(parts[0].split()[:2])
    top = IF_NAME.match(parts[0])
    igp = IGP_ON_INTERFACE.match(parts[1]) if top and len(parts) == 2 else None
    if igp and finding != "lockout.mgmt":
        name = top.group(1).replace(" ", "")
        protocol, rest = igp.group(1).lower(), igp.group(2).split()
        # A process number or tag, with an area after it or nothing: the interface joins
        # or leaves the IGP. Anything else is a setting of it there.
        joins = not rest or (len(rest) <= 1 and rest[0].isdigit()) or (
            len(rest) >= 2 and rest[1].lower() == "area")
        return [fx.routing_effect(sign, "routing.igp", f"{protocol} {name}" + (
            "" if joins else " " + " ".join(rest)))]
    if top and len(parts) <= 2 and finding != "lockout.mgmt":
        name = top.group(1).replace(" ", "")
        if len(parts) == 1:
            return fx.of_finding(sign, "interface", role=fx.WHOLE, interface=name)
        word = parts[1].split()[0].lower()
        role = (fx.SHUT if re.match(rf"^{kw('shutdown', 2)}$", parts[1], re.I) else
                fx.ADDRESS if finding == "interface.address" else fx.SETTING)
        return fx.of_finding(sign, finding, role=role, interface=name, keyword=word)
    if BGP.match(parts[0]) and finding == "bgp":
        if len(parts) == 1:
            return fx.of_finding(sign, "bgp", role=fx.WHOLE, group="")
        neighbor = NEIGHBOR.match(parts[-1])
        if not neighbor:
            word = parts[-1].split()[0].lower() if parts[-1].split() else ""
            family = VRF_FAMILY.match(parts[1]) if len(parts) == 2 else None
            if family:                  # a VRF's BGP as a whole
                return fx.of_finding(sign, "bgp", role=fx.WHOLE, group="",
                                     vrf=family.group(1))
            if len(parts) == 2 and word == "address-family":
                return fx.of_finding(sign, "routing.policy", keyword="address-family")
            return fx.of_finding(sign, "bgp", group="", keyword=word, vrf=_vrf(parts))
        peer, what = neighbor.group(1), (neighbor.group(2) or "").split()
        vrf = _vrf(parts)
        role = neighbor_role(what[0] if what else "", in_family=len(parts) > 2 and not vrf)
        keyword = what[0].lower() if what else ""
        if role == fx.WHOLE and sign == "+":
            # The change list shows the remote-as added, not the one it replaces: a
            # neighbour that is new reads the same as one whose AS changed, so it is
            # read as a session that starts again. A removed remote-as is the neighbour gone.
            role, keyword = fx.SETTING, "remote-as"
        if not ADDRESS.match(peer):
            return fx.of_finding(sign, "bgp", role=role if role != fx.WHOLE else fx.SETTING,
                                 group=peer, keyword=keyword, vrf=vrf)
        return fx.of_finding(sign, "bgp", role=role, neighbor=peer, keyword=keyword, vrf=vrf)
    return fx.of_finding(sign, finding, area=area,
                         keyword=parts[0].split()[1] if len(parts[0].split()) > 1 else "")


def effects(diff, mgmt=None):
    """What each line of the upstream's change list does to the network
    (holddown.effects), once each. A leading `no` on the last part is that line taken
    away."""
    named, made = _mgmt(mgmt or DEFAULT_MGMT), _made(diff)
    found = []
    for line in diff.splitlines():
        if not line.strip():
            continue
        sign, _, rest = line.strip().partition(" ")
        if sign not in ("+", "-") or not rest:
            found.append(fx.Effect(fx.UNKNOWN, "unparsed line"))
            continue
        sign, parts = _signed(sign, rest)
        line_found = _line_effects(sign, parts, named, made, mgmt)
        statement = " / ".join(parts)
        finding = _classify(statement) or ""
        found += fx.placed(line_found, sign, finding, statement)
    return fx.settle(found)


def bgp_states(text):
    """{neighbour: Established} from `show ip bgp summary`, or `show bgp summary` on
    IOS XR: the last column holds a prefix count once the session is up, else a state."""
    states = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) > 8 and ADDRESS.match(fields[0]):
            states[fields[0]] = bool(re.fullmatch(r"\d+[!*]?", fields[-1]))
    return states


def bgp_counts(text):
    """{neighbour: prefixes received} from the same summary as bgp_states: the last
    column, for the sessions that are up."""
    counts = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) > 8 and ADDRESS.match(fields[0]) and (
                m := re.fullmatch(r"(\d+)[!*]?", fields[-1])):
            counts[fields[0]] = int(m.group(1))
    return counts


def interfaces(text):
    """{interface: up} from `show ip interface brief`: status and protocol both up."""
    if not re.search(r"^Interface\s+IP-Address\s.*Protocol", text, re.M):
        return None
    states = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 6 and fields[2] in ("YES", "NO"):
            states[fields[0]] = fields[-2:] == ["up", "up"]
    return states


def routes(text):
    """{routing table: routes} from `show ip route summary`: the networks and subnets of
    the Total line, less the `internal` line, which counts the router's own bookkeeping."""
    tables, name, internal = {}, "default", 0
    for line in text.splitlines():
        named = re.match(r"\s*IP routing table name is (\S+)", line)
        if named:
            name, internal = named.group(1), 0
        fields = line.split()
        if fields[:1] == ["internal"] and len(fields) >= 2 and fields[1].isdigit():
            internal = int(fields[1])
        if fields[:1] == ["Total"] and len(fields) >= 3 and fields[1].isdigit() \
                and fields[2].isdigit():
            tables[name] = max(0, int(fields[1]) + int(fields[2]) - internal)
    return tables or None


def ping(address, source=""):
    return f"ping {address} repeat 5 timeout 1" + (f" source {source}" if source else "")


def route_command(prefix):
    """IOS takes a prefix as an address and a mask."""
    net = ipaddress.ip_network(prefix, strict=False)
    return f"show ip route {net.network_address} {net.netmask}"


ROUTE = (route_command, cisco_route)

IGP = (("show ip ospf neighbor", ospf_adjacencies), ("show isis neighbors", isis_adjacencies))

BASELINE = {"interfaces": ("show ip interface brief", interfaces),
            "ospf": ("show ip ospf neighbor", ospf_neighbors),
            "routes": ("show ip route summary", routes)}
OSPF_FULL = ("show ip ospf neighbor", ospf_full)
COUNTERS = CISCO_COUNTERS


def config_problem(text):
    for line in text.splitlines():
        words = line.strip()
        if any(ord(char) < 32 and char != "\t" for char in line) or NOT_CONFIG.match(words):
            return ("The config must hold configuration lines only, laid out as in 'show "
                    "running-config' (sub-mode lines indented under their parent). 'do', "
                    "'end', 'exit', 'configure' and 'banner' are not accepted. This line is "
                    f"not: {words[:80]!r}")
    return ""


SERVER = Server(
    name="holddown_ios_mcp",
    router="router_name",
    routers=None,
    command="command",
    config="config_text",
    format=None,
    dry_run="dry_run",
    timer="confirm_timeout_mins",
    timer_seconds=60,
    timer_example=2,
    commit_ok="Configuration committed on",
    confirm_ok="Commit confirmed on",
    rollback_ok="Rolled back on",
    failure_prefixes=("Error",),
    diff_of=diff_of,
    filters=("include", "exclude", "head", "tail", "count"),
    predicted_diff=True,
    tools={
        "hidden": [],
        "read": ["get_router_list", "get_config"],
        "command": ["execute_command"],
        "commit": "load_and_commit_config",
        "confirm": "confirm_commit",
        "rollback": "rollback_commit",
    },
    upstream=("holddown-ios-mcp", "-f", "~/.config/holddown/devices.json"),
    upstream_hint="",
    platforms={"ios": "ios"},
)

def received(address, vrf=""):
    return (f"show ip bgp vpnv4 vrf {vrf} neighbors {address} routes" if vrf
            else f"show ip bgp neighbors {address} routes")


BGP_RECEIVED = (received, received_prefixes)


def advertised(address, vrf=""):
    return (f"show ip bgp vpnv4 vrf {vrf} neighbors {address} advertised-routes" if vrf
            else f"show ip bgp neighbors {address} advertised-routes")


def sent_count(text):
    """How many prefixes a neighbour is sent, from `show ip bgp neighbors ADDR`: the
    first number of "Prefixes Current" (sent, then received); None without it."""
    found = re.search(r"^\s*Prefixes Current:\s+(\d+)", text, re.M)
    return int(found.group(1)) if found else None


BGP_ADVERTISED = (advertised, received_prefixes)
BGP_SENT = (lambda address, vrf="": (f"show ip bgp vpnv4 vrf {vrf} neighbors {address}"
                                     if vrf else f"show ip bgp neighbors {address}"),
            sent_count)

PLATFORM = Platform(
    name="ios",
    dry_run_ok="Dry run: changes worked out",
    bgp_command="show ip bgp summary",
    bgp_vrf_command=lambda vrf: f"show ip bgp vpnv4 vrf {vrf} summary",
    baseline=BASELINE,
    igp=IGP,
    lldp=facts.CISCO,
    bgp_received=BGP_RECEIVED,
    bgp_advertised=BGP_ADVERTISED,
    bgp_sent=BGP_SENT,
    policy_graph=policy_use.cisco_graph,
    running="show running-config",
    bgp_group=(lambda group, vrf: f"show ip bgp peer-group {group}", group_members),
    ping=ping,
    route=ROUTE,
    ospf_full=OSPF_FULL,
    counters=COUNTERS,
    bgp_states=bgp_states,
    bgp_counts=(lambda vrf: (f"show ip bgp vpnv4 vrf {vrf} summary" if vrf
                             else "show ip bgp summary"), bgp_counts),
    bgp_expect=bgp_expect,
    findings=findings,
    effects=effects,
    command_banned=("|",),
    command_keywords=KEYWORDS,
    command_refusal=("Only 'show' commands may be run, without a pipe ('| redirect', "
                     "'| tee' and '| append' write files): to filter the output use the "
                     "tool's include, exclude, head, tail and count arguments. Commands "
                     "that change state "
                     "(clear, configure, reload, copy, ...) are not allowed, and neither "
                     "is a show command with one of the words tech-support, to-file, "
                     "extract-pcap, clear or leaks, in full or cut short: those write a "
                     "file, reset counters or disturb the router."),
    example_check="show ip bgp summary",
    config_problem=config_problem,
    allow_prefixes=("show",),
)
