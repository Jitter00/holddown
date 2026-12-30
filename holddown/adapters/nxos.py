"""Cisco NX-OS over SSH, through the MCP server that comes with Holddown
(holddown/servers/nxos.py)."""
import re
from dataclasses import replace

from .. import effects as fx
from .. import facts
from . import (
    ADDRESS,
    CISCO_RATE,
    RATE_UNITS,
    Platform,
    expectations,
    ios,
    ospf_adjacencies,
    ospf_full,
    ospf_neighbors,
)
from .ios import NEGATION, _made, _mgmt, _signed, _vlan, _words, kw

# The upstream's change list has the form of the `ios` adapter's, one change per line with
# the lines it sits under:
#   + interface Ethernet1/1 / description to nx2
#   - router bgp 65051 / neighbor 10.0.1.2 / shutdown
# The management interface, where no inventory names it.
DEFAULT_MGMT = ("mgmt0",)
# Words that turn a show command into something else. 'show tech-support' runs for minutes
# and can write an archive; 'show system internal ...' reaches into the processes.
KEYWORDS = ("tech-support", "internal")

# On NX-OS a service is switched on and off with `feature`, so that line is judged by what
# it switches.
_FEATURE = rf"{kw('feature', 4)}"
LOCKOUT_MGMT = _words(rf"{kw('vrf', 2)}")
LOCKOUT_AAA = _words(
    rf"{kw('username', 5)}|{kw('aaa', 2)}|{kw('role', 3)}|{kw('rbac', 2)}"
    rf"|{kw('userpassphrase', 5)}|{kw('password', 2)}|{kw('login', 3)}|{kw('user', 4)}"
    rf"|{kw('tacacs-server', 2)}|{kw('radius-server', 2)}|ldap\S*"
    rf"|ip (?:{kw('tacacs', 2)}|{kw('radius', 2)})"
    rf"|{_FEATURE} (?:tacacs\+?|ldap|privilege)")
LOCKOUT_ACCESS = _words(
    rf"{kw('line', 2)}|{kw('crypto', 2)}|{kw('ssh', 2)}|{kw('telnet', 3)}|{kw('nxapi', 2)}"
    rf"|{kw('netconf', 3)}|{kw('restconf', 4)}|{kw('grpc', 2)}|{kw('snmp-server', 2)}"
    rf"|{kw('snmp', 4)}|{kw('access-class', 8)}|{kw('xml', 2)}"
    rf"|{_FEATURE} (?:ssh|telnet|nxapi|netconf|restconf|grpc|openconfig|bash-shell"
    rf"|scp-server|sftp-server|container-tracker|nxsdk)")
LOCKOUT_FILTER = _words(
    rf"{kw('control-plane', 4)}|{kw('copp', 3)}|{kw('class-map', 2)}|{kw('policy-map', 3)}"
    rf"|{kw('object-group', 2)}|{kw('time-range', 2)}|{kw('acllog', 2)}"
    rf"|(?:ip|ipv6|mac) (?:{kw('access-list', 2)}|{kw('access-group', 8)}"
    rf"|port {kw('access-group', 8)}|{kw('traffic-filter', 2)}|port {kw('traffic-filter', 2)})"
    rf"|vlan (?:{kw('access-map', 2)}|{kw('filter', 2)})")
# What runs commands later or changes what a command means. The scheduler is also what
# holds the rollback of a timed commit (see the server).
LOCKOUT_AUTOMATION = _words(
    rf"{kw('scheduler', 2)}|{kw('event', 2)}|{kw('cli', 3)}|{kw('guestshell', 2)}"
    rf"|{kw('virtual-service', 2)}|{kw('boot', 2)}|{kw('install', 3)}|{kw('vdc', 3)}"
    rf"|{kw('archive', 2)}|{_FEATURE} (?:scheduler|evmed)")
# SNMP that only says something about the switch or where its traps go.
SNMP_READ = re.compile(
    r"^snmp-server (?:location|contact|host|source-interface|enable traps)\b", re.I)
_IF = r"^interface \S+ / "
_ONLY = r"(?:(?! / ).)*$"
_IGPS = r"ospf|ospfv3|eigrp|isis|rip"
FINDING_PATTERNS = [
    ("lockout.mgmt", LOCKOUT_MGMT),
    ("system.snmp", SNMP_READ),
    ("lockout.aaa", LOCKOUT_AAA),
    ("lockout.access", LOCKOUT_ACCESS),
    ("lockout.filter", LOCKOUT_FILTER),
    ("lockout.automation", LOCKOUT_AUTOMATION),
    ("description", re.compile(rf"{_IF}description {_ONLY}", re.I)),
    ("interface.admin", re.compile(rf"{_IF}{kw('shutdown', 4)}$", re.I)),
    ("interface.address", re.compile(rf"{_IF}ipv?6? address\b{_ONLY}", re.I)),
    ("interface.l2", re.compile(
        rf"^vlan \d|{_IF}(?:switchport|channel-group|encapsulation dot1q)\b{_ONLY}", re.I)),
    ("interface.physical", re.compile(
        rf"{_IF}(?:mtu|speed|duplex|negotiate|fec)\b{_ONLY}", re.I)),
    ("bgp", re.compile(rf"^(?:router bgp\b|{_FEATURE} bgp$)", re.I)),
    ("routing.static", re.compile(r"^ipv?6? route\b", re.I)),
    ("routing.igp", re.compile(
        rf"^(?:router (?:{_IGPS})\b|{_FEATURE} (?:{_IGPS})$)", re.I)),
    ("routing.igp", re.compile(rf"{_IF}(?:ipv6 |ip )?(?:router )?(?:{_IGPS})\b", re.I)),
    ("routing.policy", re.compile(
        r"^(?:ipv?6? prefix-list|ip as-path|ip community-list|ip extcommunity-list"
        r"|ip large-community-list|route-map|mac-list)\b", re.I)),
    ("routing.mpls", re.compile(rf"^(?:mpls\b|segment-routing\b|{_FEATURE} mpls\b)", re.I)),
    ("system.time", re.compile(r"^(?:ntp|clock)\b", re.I)),
    ("system.logging", re.compile(r"^logging\b", re.I)),
    ("system.name", re.compile(r"^(?:hostname|switchname|ip domain\S*|ip name-server)\b",
                               re.I)),
    ("system.discovery", re.compile(rf"^(?:lldp|cdp|{_FEATURE} lldp)\b", re.I)),
]


def _classify(statement):
    for name, pattern in FINDING_PATTERNS:
        if pattern.search(statement):
            return name
    return None


def findings(diff, mgmt=None):
    """Classify every line of the upstream's change list. `mgmt` names the switch's
    management interfaces; without it, `mgmt0`.

    NX-OS, like IOS, runs a line in the mode above when the mode it is written under does
    not know it, so an indented line is judged twice: under its parents and as if it stood
    on its own.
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
        if any(management.search(part) for part in parts):
            found.add("lockout.mgmt")
        else:
            found.add(_vlan(signed, parts, made, _classify(" / ".join(parts)), mgmt)
                      or "other")
        for start in range(1, len(parts)):
            alone = _classify(" / ".join(parts[start:]))
            if alone:
                found.add(alone)
    return tuple(sorted(found))


# BGP on NX-OS: a neighbour is a mode of its own, with its settings under it and its
# address families under those; a VRF's neighbours sit under `vrf NAME`.
#   router bgp 65051 / neighbor 10.0.1.2 / remote-as 65052
#   router bgp 65051 / vrf RED / neighbor 10.9.9.2 / address-family ipv4 unicast / route-map X in
BGP = re.compile(rf"^{kw('router', 3)} {kw('bgp', 2)}(?: |$)", re.I)
BGP_VRF = re.compile(rf"^{kw('vrf', 2)} (\S+)$", re.I)
NEIGHBOR = re.compile(rf"^{kw('neighbor', 2)} (\S+)(?: (.*))?$", re.I)
SHUTDOWN = re.compile(rf"^{kw('shutdown', 4)}(?: |$)", re.I)
REMOTE_AS = re.compile(rf"^{kw('remote-as', 2)}(?: |$)", re.I)
FAMILY = re.compile(rf"^{kw('address-family', 3)}(?: |$)", re.I)
# A template's lines reach every neighbour that inherits it.
TEMPLATE = re.compile(rf"^{kw('template', 3)}(?: |$)", re.I)


def bgp_expect(diff):
    """What the change list means for each BGP neighbour it touches, and whether it takes
    down sessions it does not name: `router bgp` or a VRF of it removed as a whole, a
    template, or a neighbour written as a prefix."""
    touches, wide = [], False
    for line in diff.splitlines():
        sign, _, rest = line.strip().partition(" ")
        parts = [" ".join(part.split()) for part in rest.split(" / ")]
        if sign not in ("+", "-") or not BGP.match(NEGATION.sub("", parts[0])):
            continue
        if NEGATION.match(parts[-1]):           # "+ no neighbor ..." is that line removed
            sign, parts[-1] = "-", NEGATION.sub("", parts[-1])
        under, vrf = parts[1:], ""
        if under and BGP_VRF.match(under[0]):
            vrf, under = BGP_VRF.match(under[0]).group(1), under[1:]
        if not under:
            wide = wide or sign == "-"
            continue
        neighbor = NEIGHBOR.match(under[0])
        if not neighbor:
            wide = wide or bool(TEMPLATE.match(under[0]))
            continue
        peer, inline = neighbor.group(1), neighbor.group(2) or ""
        if not ADDRESS.match(peer):
            wide = True
            continue
        settings = under[1:]
        what = settings[0] if settings else inline
        if settings and FAMILY.match(settings[0]):
            touches.append((fx.peer_key(peer, vrf), sign, "any"))
        else:
            kind = ("shutdown" if SHUTDOWN.match(what) else
                    "self" if REMOTE_AS.match(what) or not what else "other")
            touches.append((fx.peer_key(peer, vrf), sign, kind))
    return expectations(touches), wide


# NX-OS runs an exec command from configuration mode as it stands, with no `do`: a line
# of a change that starts with one of these would reload the switch, copy a file or roll
# the configuration back, and no diff would show it. The words are the exec commands of
# NX-OS 10.4(2) that configuration mode does not have as configuration, and the ones it
# has that act at once (`show`, `clear`, `install`, ...).
EXEC_WORDS = (
    "abort attach bcm-shell blink cd change-password checkpoint clear commit configure "
    "copy dchal debug debug-filter delete diff-clean dir dos2nxos echo eemtest encryption "
    "end ethanalyzer exit factory-reset find format ftrace generate guestshell gunzip gzip "
    "innoshell install kill kvfib l3vm load locator-led mkdir mount move mtrace ping ping6 "
    "pktmgr pop push pwd python python3 reload restart rmdir rollback routing-context run "
    "run-script save scripting sds send session set setup show sleep slot snapshot source "
    "ssh6 switchback switchto tac-pac tahoe-python tail tar tclsh telnet6 terminal test "
    "traceroute traceroute6 trap trigger undebug unmount update vdc-all watch where write "
    "xmlin").split()
# Under a mode these are configuration: `set` in a route map, `source` in a monitor
# session, `session` and `trap` in a few others.
MODE_WORDS = ("set", "source", "session", "trap", "test", "update")
# `ssh` and `telnet` are configuration only with one of these after them; alone, or with
# a host, they open a connection from the switch.
CLIENTS = re.compile(r"^(ssh|telnet)(?: (?!key\b|login-attempts\b|idle-timeout\b|rekey\b"
                     r"|port\b|cipher-mode\b|ciphers\b|macs\b|kexalgos\b|keytypes\b"
                     r"|version\b|name\b)|$)", re.I)
SHORTEST = 2            # letters of an abbreviation worth refusing


def _exec_word(line, indented):
    """The exec command a configuration line would run, if it is one."""
    words = line.lower().split()
    if not words or NEGATION.match(line.lower() + " "):
        return ""
    first = words[0]
    if CLIENTS.match(line):
        return first
    if indented and first in MODE_WORDS:
        return ""
    for word in EXEC_WORDS:
        if word == first or (len(first) >= SHORTEST and word.startswith(first)
                             and not _config_word(first)):
            return word
    return ""


# Configuration keywords that an abbreviation of an exec word could also be: the switch
# takes the configuration one.
_CONFIG_WORDS = ("class-map clock cli crypto copp default evpn feature feature-set fips "
                 "interface ip ipv4 ipv6 key key-chain mac monitor mpls ntp nv nxapi "
                 "port port-channel route route-map router rmon role snmp snmp-server "
                 "spanning-tree ssh system switchname telnet track username user vlan vrf "
                 "xml description shutdown switchport speed service").split()


def _config_word(first):
    return any(word.startswith(first) for word in _CONFIG_WORDS)


def config_problem(text):
    """Why this change cannot be judged by its diff alone."""
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if any(ord(char) < 32 and char != "\t" for char in raw):
            return f"The config holds a control character in this line: {line[:80]!r}"
        if "?" in line:
            return f"A '?' asks the switch for help and is not accepted: {line[:80]!r}"
        if ";" in line:
            return ("NX-OS runs what follows a ';' as a second command, so a configuration "
                    f"line with one is not accepted: {line[:80]!r}")
        if re.match(rf"^{kw('banner', 2)}(?: |$)", line, re.I):
            return f"A banner spans lines and is not accepted: {line[:80]!r}"
        word = _exec_word(line, indented=raw[:1] in (" ", "\t"))
        if word:
            return ("The config must hold configuration lines only, laid out as in 'show "
                    "running-config' (sub-mode lines indented under their parent). NX-OS "
                    f"runs exec commands from configuration mode, and this line reads as "
                    f"'{word}': {line[:80]!r}. Write configuration keywords in full.")
    return ""


def bgp_states(text):
    """{neighbour: Established} from `show ip bgp summary`: the last column holds a prefix
    count once the session is up, else a state. None when it is not that table."""
    if "BGP summary information" not in text and "Neighbor" not in text:
        return None
    return ios.bgp_states(text)


# NX-OS shortens interface names in its tables.
SHORT = {"Eth": "Ethernet", "Lo": "loopback", "Po": "port-channel"}
PORT = re.compile(r"^(Eth|Lo|Po)(\d\S*)$")


def _long(name):
    found = PORT.match(name)
    return SHORT[found.group(1)] + found.group(2) if found else name


def interfaces(text):
    """{interface: up} from `show interface brief`: the first `up` or `down` of a row is
    its status, whichever table the row is in. None when it is not that output."""
    if not re.search(r"^(?:Port|Ethernet|Interface)\s.*Status", text, re.M):
        return None
    states = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 2 or not re.match(r"^(?:Eth|Lo|Po|Vlan|mgmt|Tunnel|nve)\d", fields[0]):
            continue
        status = next((field for field in fields[1:] if field in ("up", "down")), None)
        if status:
            states[_long(fields[0])] = status == "up"
    return states


# Routes the switch makes for itself: one per ARP entry (`am`) and the broadcast
# addresses of its own subnets. They come and go without a change.
OWN_ROUTES = ("am", "broadcast")


def routes(text):
    """{VRF: paths} from `show ip route summary vrf all`: the best paths of every
    protocol but the switch's own bookkeeping."""
    tables, name = {}, None
    for line in text.splitlines():
        named = re.match(r'IP Route Table for VRF "([^"]+)"', line.strip())
        if named:
            name = named.group(1)
            tables[name] = 0
        counted = re.match(r"\s+([\w-]+)\s*:\s*(\d+)\b", line)
        if counted and name is not None and counted.group(1) not in OWN_ROUTES:
            tables[name] += int(counted.group(2))
    return tables or None


def route(text, prefix):
    """The next hops of a prefix from `show ip route PREFIX`: False when the switch has
    no such route, None when the output is not a route table's."""
    if "IP Route Table for VRF" not in text:
        return None
    entry = re.search(rf"^{re.escape(prefix)}, ubest/mbest.*\n((?:\s+\*+via .*\n?)*)", text,
                      re.M)
    if not entry:
        return False
    return list(dict.fromkeys(re.findall(r"\*via (\d{1,3}(?:\.\d{1,3}){3})", entry.group(1))))


def ping(address, source=""):
    return f"ping {address} count 5 timeout 1" + (f" source {source}" if source else "")


ERRORS = re.compile(r"\b(\d+) (input|output) error\b")


def counters(text, name):
    """{"errors", "in_bps", "out_bps"} of an interface from `show interface NAME`, as
    holddown.adapters.cisco_counters gives them for IOS. None when the output is not
    that interface's, named in full."""
    if not re.search(rf"^{re.escape(name)} is ", text, re.M | re.I):
        return None
    rates = {way: float(value) * RATE_UNITS[unit]
             for way, value, unit in CISCO_RATE.findall(text)}
    errors = {way: int(count) for count, way in ERRORS.findall(text)}
    if set(rates) != {"input", "output"} or set(errors) != {"input", "output"}:
        return None
    return {"errors": errors["input"] + errors["output"],
            "in_bps": round(rates["input"]), "out_bps": round(rates["output"])}


OSPF = "show ip ospf neighbors"
BASELINE = {"interfaces": ("show interface brief", interfaces),
            "ospf": (OSPF, ospf_neighbors),
            "routes": ("show ip route summary vrf all", routes)}

SERVER = replace(
    ios.SERVER,
    name="holddown_nxos_mcp",
    upstream=("holddown-nxos-mcp", "-f", "~/.config/holddown/devices.json"),
    platforms={"nxos": "nxos"},
)

PLATFORM = Platform(
    name="nxos",
    dry_run_ok="Dry run: changes worked out",
    # The scheduler starts a job at a full minute, so the rollback comes up to a minute
    # after the timer, and takes some seconds.
    rollback_grace=90,
    bgp_command="show ip bgp summary",
    bgp_vrf_command=lambda vrf: f"show ip bgp vrf {vrf} summary",
    bgp_states=bgp_states,
    bgp_counts=(lambda vrf: (f"show ip bgp vrf {vrf} summary" if vrf
                             else "show ip bgp summary"), ios.bgp_counts),
    bgp_expect=bgp_expect,
    running="show running-config",
    baseline=BASELINE,
    igp=((OSPF, ospf_adjacencies),),
    lldp=facts.NXOS,
    ospf_full=(OSPF, ospf_full),
    ping=ping,
    route=(lambda prefix: f"show ip route {prefix}", route),
    counters=(lambda name: f"show interface {name}", counters),
    findings=findings,
    command_banned=("|", ";", ">", "?"),
    command_keywords=KEYWORDS,
    command_refusal=("Only 'show' commands may be run, without a pipe, a ';' (NX-OS runs "
                     "what follows it as a second command) or a '>' (it writes the output "
                     "to a file): to filter the output use the tool's include, exclude, "
                     "head, tail and count arguments. Commands that change state (clear, "
                     "configure, reload, copy, rollback, ...) are not allowed, and neither "
                     "is a show command with one of the words tech-support or internal, "
                     "in full or cut short."),
    example_check="show ip bgp summary",
    config_problem=config_problem,
    allow_prefixes=("show",),
)
