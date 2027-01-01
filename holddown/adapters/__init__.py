"""Adapters: everything Holddown has to know about one upstream MCP server and the routers
behind it.

The rules in holddown.policy are the same for every vendor. What differs comes in two parts.
A Server is the dialect of one MCP server: the names of its arguments and how its replies
read. A Platform is one kind of router as that server shows it: how a device diff is
classified, which commands are refused, how its BGP sessions read. A server can have several
platforms (multivendor-netconf-mcp serves IOS XE, IOS XR, Junos and EOS), and the policy
names one per router. The same router software behind another server is another Platform:
the classifier reads the diff as the server prints it.

An Adapter is the two together, for one router: what the rules are given. The names in
ADAPTERS are the older way to choose one, `upstream.adapter` in a policy that has one
platform for all its routers.
"""
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from importlib import import_module

from ..topology import VRF_NAME

# The older adapter names: (server, platform).
ADAPTERS = {
    "junos": ("junos_mcp_server", "junos"),
    "srlinux": ("holddown_srlinux_mcp", "srlinux"),
    "ios": ("holddown_ios_mcp", "ios"),
    "nxos": ("holddown_nxos_mcp", "nxos"),
    "iosxe": ("netconf_mcp", "iosxe"),
    "iosxr": ("netconf_mcp", "iosxr"),
    "junos_netconf": ("netconf_mcp", "junos"),
    "eos": ("netconf_mcp", "eos"),
    "pyats": ("pyats_mcp", "ios"),
}
NAMES = tuple(ADAPTERS)
# Every finding a platform may give, as family or family.kind. A policy names a family to
# take in all its kinds: `lockout` covers `lockout.aaa`, and `interface.l2` its VLANs. `other` is
# a line no rule knows.
FINDINGS = (
    "lockout", "lockout.mgmt", "lockout.aaa", "lockout.access", "lockout.filter",
    "lockout.automation", "lockout.protect",
    "description",
    "interface", "interface.admin", "interface.address", "interface.l2", "interface.l2.vlan",
    "interface.l2.vlan.add", "interface.l2.vlan.change", "interface.physical",
    "bgp",
    "routing", "routing.static", "routing.igp", "routing.policy", "routing.mpls",
    "routing.instance",
    "system", "system.time", "system.logging", "system.name", "system.discovery", "system.snmp",
    "other",
)


def covers(entries, finding):
    """Whether a policy list names this finding or its family."""
    return any(finding == e or finding.startswith(e + ".") for e in entries)


def carries(names, interface):
    """Whether one of these management interfaces is this interface, sits on it or under
    it: with management on Gi3.100, a change to Gi3 cuts it, and one to Gi3.200 does not;
    with management on Gi3, one to any subinterface of it counts."""
    return any(interface == name or interface.startswith(name + ".")
               or name.startswith(interface + ".") for name in names)


# The module that holds each server.
SERVERS = {
    "netconf_mcp": "iosxe",
    "junos_mcp_server": "junos",
    "holddown_ios_mcp": "ios",
    "holddown_nxos_mcp": "nxos",
    "holddown_srlinux_mcp": "srlinux",
    "pyats_mcp": "pyats",
}


@dataclass(frozen=True)
class Platform:
    name: str
    # How the text of a successful dry-run reply starts.
    dry_run_ok: str
    # The findings in a device diff. findings() takes the diff and, optionally, the names
    # of the router's management interfaces as an inventory gives them; without them the
    # platform falls back on its own idea of which interface that is.
    findings: Callable[..., tuple]
    # Commands: text that is never allowed, and what to tell the agent on a refusal.
    command_banned: tuple
    command_refusal: str
    example_check: str
    # Why this config text cannot be judged by its diff alone ("" when it can).
    config_problem: Callable[[str], str]
    # The default for `commands.allow_prefixes`, which `holddown init` writes.
    allow_prefixes: tuple
    # The argument that takes a commit comment, where the upstream has one. Holddown adds
    # its own tag there, so the router's commit log points back to the audit log.
    comment: str | None = None
    # Seconds after a timer ran out before the router is asked whether it rolled back.
    rollback_grace: int = 30
    # The BGP sessions of a router, read by the proxy before a commit and before a confirm.
    # bgp_command is the show command, bgp_states turns its output into {neighbour: True
    # when Established} (None when it cannot be read), and bgp_expect turns a diff into
    # what the change does to each neighbour it touches (see expectations()) and whether
    # it takes down sessions it does not name. No command: no such check.
    bgp_command: str = ""
    bgp_states: Callable[[str], dict | None] | None = None
    # The show command for the BGP sessions of one VRF, read with bgp_states for each VRF
    # the topology gives the router; its neighbours are named address@VRF
    # (effects.peer_key). None where bgp_command shows every VRF already.
    bgp_vrf_command: Callable[[str], str] | None = None
    bgp_expect: Callable[[str], tuple] | None = None
    # Keywords that make a show command write, clear or disturb something. Refused in full
    # and cut short.
    command_keywords: tuple = ()
    # The server's tools as `holddown init` lists them for a policy with this platform
    # alone, where that is not all of the server's.
    tools: dict | None = None
    # What the proxy reads before a commit and again before a confirm, so that nothing
    # that was up before a change is down after it: {kind: (show command, parser)}. The
    # kinds are policy.BASELINE. A parser turns the command's output into {interface: up},
    # {OSPF neighbour: adjacent} or {routing table: active routes}, or None when the
    # output is not what it knows.
    baseline: dict = field(default_factory=dict)
    # The IGP adjacencies the impact analysis walks, read at the dry run and again before
    # the commit: (show command, parser) pairs, one per protocol (OSPF, IS-IS), each
    # parser giving {"interface neighbour": adjacent} (igp_key) or None when it cannot
    # read the output. Their results are merged.
    igp: tuple = ()
    # The LLDP and CDP neighbours, for the report of what differs from the source of truth:
    # (protocol, show command, parser giving {port: [(system name, its port)]}, None when
    # it cannot read the output or the protocol is off), the one that counts more first.
    # Empty: not read on this platform.
    lldp: tuple = ()
    # The members of a BGP group, read at the dry run for a group the change touches as a
    # whole: (command(group, vrf), parser(text, group, vrf)), the parser giving the
    # neighbours' addresses, or None when it cannot read the output. None: not read.
    bgp_group: tuple | None = None
    # The show command for the running configuration, in a form with one statement a
    # line where the platform has one, read at the dry run to see where a routing
    # policy the change touches is used (policy_uses). Only what uses it is kept.
    running: str = ""
    # Prefix lists that decide who reaches the router: (the names a diff changes, the
    # names that a filter on the loopback or a management port matches on, from the
    # configuration and the management interfaces, the show command for that
    # configuration). A change to one of those is a lockout. Empty: not looked at.
    filter_lists: tuple = ()
    # The prefixes a router has received from one BGP neighbour: (command(address, vrf),
    # parser), the parser giving [prefix] or None when it cannot read the output. Read at
    # the dry run for the sessions a change takes down or resets, and for the router's
    # other Established ones, to see which routes have another path.
    bgp_received: tuple | None = None
    # Where the routing policies are used, from the running configuration: a parser
    # giving a policy_use.Graph. None: a policy in use is judged as before, by kind only.
    policy_graph: Callable[[str], object] | None = None
    # The prefixes a router advertises to one BGP neighbour: (command(address, vrf),
    # parser) as for bgp_received; and how many it sends, read first so that a full table
    # is never fetched: (command(address, vrf), parser giving a number or None).
    bgp_advertised: tuple | None = None
    bgp_sent: tuple | None = None
    # How many prefixes each neighbour has sent, read before bgp_received so that a full
    # table is never fetched: (command(vrf), parser), vrf "" for the default, the parser
    # giving {neighbour: prefixes received} for the sessions that are up, or None.
    bgp_counts: tuple | None = None
    # Two checks the proxy can run from a router. `ping` gives the command that pings an
    # address, from a source address where one is given; its output is read by
    # ping_answered(). `route` is (the command that shows one IPv4 prefix, a parser of its
    # output and the prefix): the next hops of the prefix as a list of addresses (empty
    # for a connected one), False when the prefix is not in the table, None when the
    # output is not what the parser knows. `route_hops` is False where the command does
    # not show next hops.
    ping: Callable[[str, str], str] | None = None
    route: tuple | None = None
    route_hops: bool = True
    # Two more things a change file can hold a change to. `ospf_full` is (the command
    # that lists the OSPF neighbours, a parser giving {neighbour's address or router ID:
    # Full}). `counters` is (the command that shows one physical interface by name, a
    # parser of its output and the name giving {"errors", "in_bps", "out_bps"}: the
    # errors counted so far, in and out together, and the traffic each way), the parser
    # giving None when the output is not that interface's.
    ospf_full: tuple | None = None
    counters: tuple | None = None
    # The witness (holddown/witness.py): the show command that gives the router's own
    # account of its last commit, and the classifier of what it prints. witness_exact
    # says that this is the form the upstream's diff has, so that the two can be held
    # against each other line by line; where the upstream's diff has one of two forms,
    # it is a function of the dry run's diff. No command: no witness for this platform
    # yet.
    witness_command: str = ""
    witness_findings: Callable[..., tuple] | None = None
    witness_exact: bool | Callable[[str], bool] = False
    # For a change list that names a statement without what it holds (one removed, or
    # switched off or on): a function that gives (the server's tool that shows the
    # configuration, its arguments besides the router, the lines of a reply that name
    # such a statement, {line: the lines for what it holds} from those lines and the
    # tool's output, the reply with those under each line). The proxy reads the
    # configuration at a dry run; a commit is filled with what its router's dry runs
    # read, the statement being gone by then.
    diff_fill: Callable[[], tuple] | None = None
    # What a diff does to the network, for the impact analysis: effects(diff, mgmt) gives
    # holddown.effects.Effect values. None: every change of this platform is of unknown
    # impact.
    effects: Callable[..., tuple] | None = None


@dataclass(frozen=True)
class Template:
    """A tool of the upstream that renders a template and can commit the result itself, on
    one router or several. Holddown has the upstream render it and nothing more: the
    result goes the way of any change, as a dry run on one router or as a change set."""
    content: str                  # argument names: the template,
    variables: str                # its variables,
    apply: str                    # and the one that makes the upstream commit
    # The configuration inside the reply to a render, or None when it has none.
    rendered: Callable[[str], str | None]
    # The format of a rendered configuration, where the commit tool has to be told.
    format_of: Callable[[str], str] | None = None
    # Arguments the tool takes that mean nothing through Holddown (the commit comment,
    # the timer): an agent that gives them is not refused for it.
    ignored: tuple = ()


@dataclass(frozen=True)
class Server:
    name: str
    # Argument names of the upstream's tools.
    router: str
    routers: str | None           # a list of routers, where a tool takes one
    command: str
    config: str
    format: str | None            # config format argument, if the upstream has one
    dry_run: str
    timer: str                    # rollback timer of a confirmed commit
    timer_seconds: int            # seconds in one unit of `timer`
    timer_example: int
    # How the text of a successful reply starts, and how a failed one does.
    commit_ok: str
    confirm_ok: str
    failure_prefixes: tuple
    # The device diff inside a dry-run reply.
    diff_of: Callable[[str], str]
    # Defaults for `holddown init`.
    tools: dict
    upstream: tuple
    upstream_hint: str
    # Its platforms: the name a policy uses, and the module that holds each.
    platforms: dict
    # The words that may follow a | in a command, written in full. None: the upstream's
    # commands have no pipe that Holddown lets through (see Platform.command_banned). A
    # dict gives, for each of those words, the options (words starting with a dash) it may
    # take.
    pipes: tuple | dict | None = None
    # The change list inside the reply to a commit, or None when the reply has none. The
    # proxy compares it with the diff of the dry run.
    committed_diff: Callable[[str], str | None] = lambda text: (
        text.split("Changes:", 1)[1].strip() if "Changes:" in text else None)
    # True where the dry run's diff is worked out by the upstream and not by the router, so
    # the two lists can differ line by line for one and the same change. They are then
    # compared by their findings.
    predicted_diff: bool = False
    # How a dry-run reply starts when the upstream found nothing to change, where that is
    # not a reply of the dry_run_ok kind with an empty diff.
    no_change: tuple = ()
    # For a command tool that takes a list of routers: its reply as {router: that router's
    # output, or None where the reply does not say}. Without it the reply is one answer
    # for every router named.
    batch_results: Callable[[str], dict] | None = None
    # How the reply of the server's rollback tool starts when the router took its
    # unconfirmed change back; the tool is named under `rollback` in `tools`. Empty: the
    # server cannot roll a change back before its timer, and the timer is all there is.
    rollback_ok: str = ""
    # True for a server that has no dry run and no commit a router takes back by itself:
    # nothing a change is held to. Holddown passes its read and command tools and has no
    # commit or confirm tool for it. `writes` are its tools that change a router or run a
    # program, which a policy cannot list as tools an agent may call.
    read_only: bool = False
    writes: tuple = ()
    # The arguments of the command tools that filter the output (holddown.filters.NAMES),
    # where the server has them. The proxy does not pass them on: it asks for the whole
    # output, redacts it and filters it itself, so that no pattern is tried on a secret.
    filters: tuple = ()
    # Its own names for the common tools (COMMON), where they are others.
    common: dict = field(default_factory=dict)
    # The server's template tool, named under `template` in `tools`. None: it has none.
    template: Template | None = None
    # Arguments the proxy adds to every call of the commit tool, where the server's tool
    # declares them, to have the change list in another form than the server's default;
    # and what then turns a reply into the text the rest of the adapter reads. An agent
    # is not shown these arguments. A server that does not declare them is asked as
    # before, and its replies are read as they come.
    diff_args: dict = field(default_factory=dict)
    diff_reply: Callable[[str], str] | None = None

    def platform(self, name):
        """One of this server's platforms, or None when it has none of that name."""
        module = self.platforms.get(name)
        return import_module(f"{__name__}.{module}").PLATFORM if module else None


# What a server says of a commit that failed and left the router as it was. A failed commit
# whose reply says none of this may be on the router all the same: the connection can drop
# after the router took it.
UNTOUCHED = re.compile(
    r"nothing was (?:changed|(?:loaded or )?committed)|nothing to commit"
    r"|the whole change was taken back|no configuration changes detected", re.I)


@dataclass(frozen=True)
class Adapter:
    """A platform and its server, for one router. A field of either reads as its own:
    `a.findings`, `a.timer`."""
    name: str                     # the older adapter name where the policy gave one, else
    server: Server                # the platform's
    platform: Platform

    @property
    def tools(self):
        return self.platform.tools or self.server.tools

    def __getattr__(self, field):
        if field in ("server", "platform") or field.startswith("__"):
            raise AttributeError(field)
        try:
            return getattr(self.platform, field)
        except AttributeError:
            return getattr(self.server, field)


ADDRESS = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:.]*)$")


def is_peer(text):
    """Whether this names a BGP neighbour: an address, or address@VRF (effects.peer_key)."""
    address, at, vrf = str(text).partition("@")
    return bool(ADDRESS.match(address)) and (not at or bool(VRF_NAME.match(vrf)))


V4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def ospf_neighbors(text):
    """{neighbour's address: adjacent} from the OSPF neighbour table of Junos, IOS, IOS XE,
    IOS XR or EOS. A line starts with an address: the neighbour's own on Junos, its router
    ID on the others, which have its address last but one. Full is adjacent, and so is
    2-Way, where a LAN's other routers stay. A router that does not run OSPF has no such
    lines."""
    states = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5 or not V4.match(fields[0]):
            continue
        peer = fields[-2] if V4.match(fields[-2]) else fields[0]
        states[peer] = any(f.upper().startswith(("FULL", "2WAY", "2-WAY")) for f in fields[1:])
    return states


def ospf_full(text):
    """{neighbour: Full} from the OSPF neighbour table of Junos, IOS, IOS XE, IOS XR or
    EOS, each neighbour under its address and under its router ID. 2-Way is not Full
    here. A router ID met over several links is Full when it is on every one of them."""
    states = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5 or not V4.match(fields[0]):
            continue
        full = any(f.upper().startswith("FULL") for f in fields[1:])
        for name in {f for f in fields if V4.match(f)}:
            states[name] = states.get(name, True) and full
    return states


CISCO_RATE = re.compile(r"^\s*\d+ (?:minute|second)s? (input|output) rate ([\d.]+) ?"
                        r"(bits/sec|[kMG]?bps)", re.M)
CISCO_ERRORS = re.compile(r"^\s*(\d+) (input|output) errors\b", re.M)
RATE_UNITS = {"bits/sec": 1, "bps": 1, "kbps": 10**3, "Mbps": 10**6, "Gbps": 10**9}


def cisco_counters(text, name):
    """{"errors", "in_bps", "out_bps"} of an interface from `show interfaces NAME` on IOS,
    IOS XE, IOS XR or EOS: its input and output errors together, and its traffic each
    way as the router averages it (EOS gives it in bps, kbps, Mbps or Gbps). None when
    the output is not that interface's, named in full as the router prints it."""
    if not re.search(rf"^{re.escape(name)} is ", text, re.M):
        return None
    rates = {way: float(value) * RATE_UNITS[unit]
             for way, value, unit in CISCO_RATE.findall(text)}
    errors = {way: int(count) for count, way in CISCO_ERRORS.findall(text)}
    if set(rates) != {"input", "output"} or set(errors) != {"input", "output"}:
        return None
    return {"errors": errors["input"] + errors["output"],
            "in_bps": round(rates["input"]), "out_bps": round(rates["output"])}


CISCO_COUNTERS = (lambda name: f"show interfaces {name}", cisco_counters)


def igp_key(interface, neighbour):
    """How one IGP adjacency is named in what a router shows: its interface and the
    neighbour's router ID or system ID, one word each."""
    return f"{interface} {neighbour}"


def ospf_adjacencies(text):
    """{"interface neighbour": adjacent} from the OSPF neighbour table of Junos, IOS,
    IOS XE, IOS XR or EOS, the neighbour named by its router ID. Junos gives address,
    interface, state, ID; the others ID first and the interface last."""
    states = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5 or not V4.match(fields[0]):
            continue
        if V4.match(fields[3]) and not V4.match(fields[1]):      # Junos
            interface, neighbour = fields[1], fields[3]
        else:
            interface, neighbour = fields[-1], fields[0]
        states[igp_key(interface, neighbour)] = any(
            f.upper().startswith(("FULL", "2WAY", "2-WAY")) for f in fields[1:])
    return states


ISIS_STATE = {"up": True, "init": False, "initializing": False, "down": False,
              "failed": False}
# An interface's name in a neighbour table, told apart from a host name (`xr2`) by how
# the vendors name their ports, long or short.
INTERFACE_NAME = re.compile(
    r"^(?:(?:ge|xe|et|mge|fe)-\d|ae\d|ethernet-\d|(?:Ethernet|Et|GigabitEthernet|Gi|"
    r"TenGigE?|TenGigabitEthernet|Te|FastEthernet|Fa|HundredGigE?|Hu|FortyGigE?|Fo|"
    r"TwentyFiveGigE?|Twe|Port-[Cc]hannel|Po|Bundle-Ether|BE|Vlan|Tunnel|Tu|Serial|Se|"
    r"irb|reth)\d)[\w/.:-]*$")
ISIS_LEVEL = re.compile(r"^L(?:1|2|1L2)$", re.I)


def isis_adjacencies(text):
    """{"interface neighbour": adjacent} from `show isis adjacency` (Junos, IOS XR) or
    `show isis neighbors` (IOS, IOS XE, EOS), the neighbour named by its system ID (its
    host name where the router knows it). A line has a state (Up, Init, Down) and an
    interface; the system ID is the word just before the interface, or after it where
    the interface comes first (Junos). A router without IS-IS has no such lines."""
    states = {}
    for line in text.splitlines():
        fields = line.split()
        state = next((ISIS_STATE[f.lower()] for f in fields if f.lower() in ISIS_STATE), None)
        if state is None or len(fields) < 4:
            continue
        at = next((i for i, f in enumerate(fields)
                   if INTERFACE_NAME.match(f) and not ISIS_LEVEL.match(f)), None)
        if at is None:
            continue
        if at == 0:
            neighbour = fields[1]
        else:
            before = [f for f in fields[:at] if not ISIS_LEVEL.match(f)]
            if not before:
                continue
            neighbour = before[-1]
        states[igp_key(fields[at], neighbour)] = state
    return states


# A BGP group's name goes into a show command: one word of these characters.
GROUP_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")


def _addresses(words):
    return [w.strip(",;") for w in words if ADDRESS.match(w.strip(",;")) and
            any(c.isdigit() for c in w)]


def group_members(text, group, vrf=""):
    """The neighbours a router lists under "members" for a peer group (IOS, IOS XE,
    `show ip bgp peer-group NAME`; EOS, the same, with a line per VRF): [address], or
    None when the output is not a peer group's. On EOS only the members in this VRF."""
    if "peer-group is" not in text:
        return None
    found, inside, here = [], False, "default"
    for line in text.splitlines():
        if "members" in line.lower():
            inside = True
            continue
        if not inside:
            continue
        stripped = line.strip()
        if stripped.upper().startswith("VRF ") and stripped.endswith(":"):
            here = stripped[4:-1].strip()
            continue
        words = _addresses(stripped.split())
        if not words:
            if stripped:
                inside = False
            continue
        if here == (vrf or "default"):
            found += words
    return list(dict.fromkeys(found))


# Where a policy, prefix list or route map is made: the line names it after one of these.
_DEFINES = (r"(?:set\s+)?(?:/\s+)?(?:policy-options\s+|routing-policy\s+(?:policy-definitions\s+)?|"
            r"ip\s+|ipv6\s+)?(?:policy-statement|prefix-list|community|as-path|route-map|"
            r"route-policy|prefix-set|community-set|as-path-set|policy|policy-definition|"
            r"community-list)(?:\s+(?:standard|expanded))?")


def policy_uses(text, name):
    """What uses a routing policy, from the running configuration: a sorted list of
    "BGP", "IGP", "a routing instance", "routes" and "other", one each; empty when only
    its own definition names it. Indented lines under a definition (a route map's
    body) count as part of it on IOS, IOS XE and EOS, but not on IOS XR, where a
    route-policy names others inside it."""
    word = re.compile(rf"(?<![\w.:-]){re.escape(name)}(?![\w.:-])")
    # A definition starts a line; an indented `route-policy X out` (IOS XR, under a
    # neighbour) is a use.
    defines = re.compile(rf"^{_DEFINES}\s+{re.escape(name)}(?![\w.:-])")
    uses, inside = set(), False
    for line in text.splitlines():
        if not line.strip() or line.strip() in ("!", "exit", "end-policy", "end-set"):
            inside = False if not line.startswith((" ", "\t")) else inside
            continue
        top = not line.startswith((" ", "\t"))
        if defines.match(line):
            inside = top and line.lstrip().startswith(("route-map", "ip ", "ipv6 "))
            continue
        if top:
            inside = False
        elif inside:
            continue
        if not word.search(line):
            continue
        # What the line is, without the policy's own name in it (STATIC-OUT is not a
        # static route).
        low = word.sub("", line).lower()
        # The protocols as words, so that another policy's name (IBGP-OUT) is not BGP.
        words = re.split(r"[\s\[\]{}]+", low)
        uses.add("BGP" if any(w == "bgp" or w.startswith("neighbor") for w in words) else
                 "IGP" if any(w.startswith(("ospf", "isis", "rip", "eigrp")) for w in words)
                 else
                 "a routing instance" if "routing-instance" in low or "vrf" in low else
                 "routes" if any(p in low for p in ("static", "route", "policy", "redistribute",
                                                    "import", "export")) else "other")
    return sorted(uses)


RECEIVED = re.compile(r"^[\s|*>ibdhrsSuwx=?]*?(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\s")
MOST_RECEIVED = 2000
# IOS and IOS XE leave the length out where it is the address's class (198.51.100.0 for
# 198.51.100.0/24): a row with status codes, a bare network and its next hop.
CLASSFUL = re.compile(r"^\s*[*sdhrSmbfxactiLV>=]+\s+(\d{1,3}(?:\.\d{1,3}){3})\s+"
                      r"\d{1,3}(?:\.\d{1,3}){3}\s")


def _classful(address):
    first = int(address.split(".")[0])
    return f"{address}/{8 if first < 128 else 16 if first < 192 else 24}"


def received_prefixes(text):
    """[prefix] from a table of the routes a neighbour sent (`show route receive-protocol
    bgp` on Junos, `show ip bgp neighbors ADDR routes` on IOS, IOS XE and EOS, `show bgp
    neighbor ADDR routes` on IOS XR, `received-routes` on SR Linux): every line that
    starts, after its status codes, with a prefix. None when the output is not a table
    (an error, or more than MOST_RECEIVED prefixes, which are not compared one by one)."""
    first = next((line.strip() for line in text.splitlines() if line.strip()), "")
    if first.startswith(("%", "error", "Error")):
        return None
    found = list(dict.fromkeys(
        m.group(1) if (m := RECEIVED.match(line)) else _classful(k.group(1))
        for line in text.splitlines()
        if RECEIVED.match(line) or (k := CLASSFUL.match(line))))
    if not found and not re.search(r"Network|Prefix|prefix|inet\.0|Total", text):
        return None
    return found if len(found) <= MOST_RECEIVED else None


PREFIX = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$")
PINGS = 5
PINGED = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received"
                    r"|Success rate is \d+ percent \((\d+)/(\d+)\)")
HOP = re.compile(r"^\s+\*?\s*(\d{1,3}(?:\.\d{1,3}){3})(?:,|\s|$)", re.M)


def ping_answered(text):
    """Whether a ping from a router was answered: all of its packets, or all but one (the
    first is often lost to ARP). None when the output is not a ping's."""
    found = PINGED.search(text)
    if not found:
        return None
    sent, back = ((int(found.group(1)), int(found.group(2))) if found.group(1) else
                  (int(found.group(4)), int(found.group(3))))
    return sent > 1 and back >= sent - 1


def cisco_route(text, prefix):
    """The next hops of a prefix from `show ip route` on IOS and IOS XE, or `show route`
    on IOS XR: a `Routing entry for` the prefix itself, then one line per next hop."""
    if not re.search(rf"Routing entry for {re.escape(prefix)}(?!\d)", text):
        return False if text.strip() else None
    return list(dict.fromkeys(HOP.findall(text)))


def expectations(touches):
    """What a change means for each BGP neighbour it touches: "down", "up" or "any".

    `touches` holds (neighbour, sign, kind) for every changed line under a neighbour: the
    sign is + or -, and the kind is "self" (the neighbour as a whole, or what makes it one),
    "shutdown", "any" (a line that says nothing about the session) or "other". A neighbour
    that is removed or shut down is meant to go down. Any other change to it, taking a
    shutdown away included, is meant to leave it Established.
    """
    seen = {}
    for peer, sign, kind in touches:
        seen.setdefault(peer, set()).add((sign, kind))
    expect = {}
    for peer, lines in seen.items():
        gone = ("-", "self") in lines and ("+", "self") not in lines
        if gone or ("+", "shutdown") in lines:
            expect[peer] = "down"
        else:
            expect[peer] = "up" if any(kind != "any" for _, kind in lines) else "any"
    return expect


# The tools an agent has for the routers of any server, and the rollback timer it gives, where
# one proxy has several servers behind it (holddown/upstreams.py).
COMMON = ("get_router_list", "get_config", "execute_command", "execute_command_batch",
          "load_and_commit_config")
TIMER = "confirm_timeout_mins"


def _in_minutes(server):
    return replace(server, timer=TIMER, timer_seconds=60,
                   timer_example=max(2, server.timer_example * server.timer_seconds // 60))


def behind(servers):
    """{server name: {platform name: adapter}} for servers behind one proxy: each platform
    with its own server's replies, and the arguments that are the same for all of them."""
    return {one.name: {name: Adapter(name, _in_minutes(one), one.platform(name))
                       for name in one.platforms} for one in servers}


def together(servers):
    """What the rules take for the one server when there are several: the names of the
    common tools and arguments. What a router's own server says is with its adapter."""
    netconf = server("netconf_mcp")
    common = {*COMMON, *(theirs for one in servers for theirs in one.common.values())}
    return replace(
        _in_minutes(netconf), name="network",
        format=next((one.format for one in servers if one.format), None),
        failure_prefixes=tuple(dict.fromkeys(
            prefix for one in servers for prefix in one.failure_prefixes)),
        platforms={name: module for one in servers for name, module in one.platforms.items()},
        upstream=(), upstream_hint="", rollback_ok="", tools={
            "hidden": sorted({tool for one in servers for tool in one.tools["hidden"]}),
            "read": ["get_router_list", "get_config", *dict.fromkeys(
                tool for one in servers for tool in one.tools["read"] if tool not in common)],
            "command": ["execute_command", "execute_command_batch"],
            "commit": "load_and_commit_config", "confirm": "confirm_commit",
            "rollback": "rollback_commit"})


def server(name):
    if name not in SERVERS:
        raise SystemExit(f"holddown: unknown server '{name}' (known: {', '.join(SERVERS)})")
    return import_module(f"{__name__}.{SERVERS[name]}").SERVER


def get(name):
    """The adapter of an older adapter name."""
    if name not in ADAPTERS:
        raise SystemExit(f"holddown: unknown adapter '{name}' (known: {', '.join(NAMES)})")
    which, platform = ADAPTERS[name]
    return Adapter(name, server(which), server(which).platform(platform))
