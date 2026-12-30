"""Nokia SR Linux, through the MCP server that comes with Holddown (holddown/servers/srlinux.py)."""
import json
import re

from .. import effects as fx
from .. import facts, policy_use
from . import Platform, Server, carries, expectations, igp_key, received_prefixes, vlan

# First match wins. Matched against the path of one `diff flat` line, without its leading
# "/ ". A delete can name a whole container, so the containers that hold management access
# count as lockout when they are named on their own.
_SYS = r"^system "
_NI = r"^network-instance \S+ "
FINDING_PATTERNS = [
    # Every ACL counts: the diff does not say which filter guards the control plane. So do
    # the event handler, which runs scripts later, and the roles that say what a login may do.
    ("lockout.mgmt", re.compile(
        r"^(system|interface|network-instance)$"
        r"|^interface mgmt0\b|^network-instance mgmt\b|^system (management|boot)\b")),
    ("lockout.aaa", re.compile(rf"{_SYS}aaa\b")),
    ("lockout.access", re.compile(
        rf"{_SYS}(ssh-server|json-rpc-server|grpc-server|gnmi-server|netconf-server"
        rf"|tls)\b")),
    ("lockout.filter", re.compile(rf"^acl$|^acl\b|{_SYS}control-plane-traffic\b")),
    ("lockout.automation", re.compile(rf"{_SYS}(event-handler|configuration|ndk-server)\b")),
    ("description", re.compile(r"^interface \S+( subinterface \d+)? description ")),
    ("interface.admin", re.compile(r"^interface \S+( subinterface \d+)? admin-state ")),
    ("interface.address", re.compile(r"^interface \S+ subinterface \d+ ipv[46] address\b")),
    # `diff flat` shows a new value the same as a replaced one, so that a VLAN is new cannot
    # be told: every line about one is a change.
    (fx.VLAN_CHANGE, re.compile(
        r"^interface \S+ (vlan-tagging\b|subinterface \d+ (vlan\b|type (bridged|routed)$))"
        r"|^network-instance \S+ (type mac-vrf$|interface irb\d+\.\d+$)")),
    ("interface.l2", re.compile(r"^interface \S+ (lag|ethernet aggregate-id)\b")),
    ("interface.physical", re.compile(r"^interface \S+ (mtu|ethernet)\b")),
    ("bgp", re.compile(rf"{_NI}protocols bgp\b")),
    ("routing.static", re.compile(rf"{_NI}(static-routes|next-hop-groups)\b")),
    ("routing.igp", re.compile(rf"{_NI}protocols (ospf|isis)\b")),
    ("routing.policy", re.compile(rf"^routing-policy\b|{_NI}inter-instance-policies\b")),
    ("routing.mpls", re.compile(rf"{_NI}(protocols (ldp|mpls|rsvp)|mpls|segment-routing)\b")),
    ("routing", re.compile(rf"{_NI}(protocols|aggregate-routes|route-table)\b")),
    ("system.time", re.compile(rf"{_SYS}(ntp|clock)\b")),
    ("system.logging", re.compile(rf"{_SYS}logging\b")),
    # SR Linux's SNMP agent answers reads only: no community or user can change anything.
    ("system.snmp", re.compile(rf"{_SYS}snmp\b")),
    ("system.name", re.compile(rf"{_SYS}(name|dns)\b")),
    ("system.discovery", re.compile(rf"{_SYS}lldp\b")),
]

# One change per line: `set / ...` or `delete / ...`. The upstream runs these lines in a CLI
# session, so anything else (a `tools` command, a pipe, a redirect to a file) would act on
# the device without appearing in the diff that the rules judge.
CONFIG_LINE = re.compile(r"^(set|delete) / [^|>]+$")


def diff_of(dry_run_text):
    """The device diff inside a successful dry-run reply."""
    return dry_run_text.split("Changes:", 1)[1].strip() if "Changes:" in dry_run_text else ""


# An interface where it is configured, or where a network instance is given it.
NAMED_AT = re.compile(r"^(?:network-instance \S+ )?interface (\S+)(?: subinterface (\d+))?")


def _managed(path, mgmt):
    at = NAMED_AT.match(path) if mgmt else None
    return bool(at) and carries(mgmt, f"{at[1]}.{at[2]}" if at[2] else at[1])


VLAN_ID = re.compile(r" vlan-id ([\d.]+)")
MAC_VRF = re.compile(r" / network-instance (\S+) type mac-vrf$")


def findings(diff, mgmt=None):
    """Classify every line of an SR Linux `diff flat`: `insert / <path>` or `delete / <path>`.
    `mgmt` names further management interfaces, besides mgmt0."""
    found = set()
    bridged = {at[1] for line in diff.splitlines() if (at := MAC_VRF.search(line.strip()))}
    for line in diff.splitlines():
        verb, _, path = line.strip().partition(" / ")
        if not path:
            if line.strip():
                found.add("other")      # a line this parser does not know is never ignored
            continue
        if _managed(path, mgmt):
            found.add("lockout.mgmt")
            continue
        name = next((name for name, pattern in FINDING_PATTERNS if pattern.search(path)), "other")
        words = path.split()
        if name == "other" and words[0] == "network-instance" and words[2:3] == ["interface"] \
                and words[1] in bridged:
            name = fx.VLAN_CHANGE       # a port put in a VLAN this change makes
        tag = VLAN_ID.search(path) if name == fx.VLAN_CHANGE else None
        found.add("lockout.mgmt" if tag and vlan.on_management(vlan.members(tag[1]), mgmt)
                  else name)
    return tuple(sorted(found))


NEIGHBOR = re.compile(r"^network-instance (\S+) protocols bgp neighbor (\S+)(?: (.*))?$")
# A network instance, BGP as a whole or a group, removed or disabled: sessions go down that
# the diff does not name.
WIDE = re.compile(r"^network-instance(?: \S+(?: protocols(?: bgp(?: group \S+)?)?)?)?"
                  r"(?P<off> admin-state disable)?$")


def bgp_expect(diff):
    touches, wide = [], False
    for line in diff.splitlines():
        verb, _, path = line.strip().partition(" / ")
        sign = "-" if verb == "delete" else "+"
        neighbor = NEIGHBOR.match(path)
        if neighbor:
            instance, peer, rest = neighbor.groups()
            peer, rest = fx.peer_key(peer, instance), rest or ""
            if rest.startswith("admin-state"):
                # Enabled is the default: only an inserted "disable" shuts the session.
                shut = sign == "+" and rest.endswith("disable")
                touches.append((peer, "+" if shut else "-", "shutdown"))
            else:
                touches.append((peer, sign, "other" if rest else "self"))
            continue
        whole = WIDE.match(path)
        if whole and (sign == "-") != bool(whole.group("off")):
            wide = True
    return expectations(touches), wide


IF_AT = re.compile(r"^interface (\S+)(?: subinterface (\d+))?(?: (\S+))?(?: (.*))?$")
BGP_AT = re.compile(r"^network-instance (\S+) protocols bgp"
                    r"(?: (neighbor|group) (\S+))?(?: (\S+))?(?: (.*))?$")
BGP_QUIET = ("description",)
BGP_POLICY = ("import-policy", "export-policy", "ipv4-unicast", "ipv6-unicast", "afi-safi")


def _shut_sign(sign, value):
    """`admin-state disable` inserted is a shutdown ("+"); enable, or disable deleted, is
    a start ("-")."""
    return "+" if sign == "+" and value.startswith("disable") else "-"


def _place(sign, path, finding):
    area = " ".join(path.split()[:2])
    interface = IF_AT.match(path)
    if interface and not finding.startswith("lockout"):
        port, sub, keyword, value = interface.groups()
        name = f"{port}.{sub}" if sub is not None and keyword is not None else port
        if keyword is None:
            return fx.of_finding(sign, finding, role=fx.WHOLE,
                                 interface=f"{port}.{sub}" if sub is not None else port)
        if keyword == "admin-state":
            return fx.of_finding(_shut_sign(sign, value or ""), finding, role=fx.SHUT,
                                 interface=name)
        role = fx.ADDRESS if finding == "interface.address" else fx.SETTING
        return fx.of_finding(sign, finding, role=role, interface=name, keyword=keyword)
    bgp = BGP_AT.match(path) if finding == "bgp" else None
    if bgp:
        instance, what, name, keyword, value = bgp.groups()
        place = ({"neighbor": name} if what == "neighbor" else
                 {"group": name or ""})
        place["vrf"] = instance         # "default", or a VRF
        if what is None and keyword is None:
            return fx.of_finding(sign, finding, role=fx.WHOLE, group="", vrf=instance)
        if keyword is None:
            return fx.of_finding(sign, finding, role=fx.WHOLE, **place)
        if keyword == "admin-state":
            return fx.of_finding(_shut_sign(sign, value or ""), finding, role=fx.SHUT,
                                 **place)
        # `diff flat` shows a new neighbour as its leaves only (`peer-group EBGP`), the same
        # as a changed one: a peer-as or peer-group is read as a reset, never as "new".
        role = (fx.QUIET_SETTING if keyword in BGP_QUIET else
                fx.POLICY if keyword in BGP_POLICY else fx.SETTING)
        return fx.of_finding(sign, finding, role=role, keyword=keyword, **place)
    return fx.of_finding(sign, finding, area=area,
                         keyword=path.split()[1] if len(path.split()) > 1 else "")


def effects(diff, mgmt=None):
    """What each line of an SR Linux `diff flat` does to the network (holddown.effects),
    once each."""
    found = []
    for line in diff.splitlines():
        if not line.strip():
            continue
        verb, _, path = line.strip().partition(" / ")
        if not path or verb not in ("insert", "delete", "set"):
            found.append(fx.Effect(fx.UNKNOWN, "unparsed line"))
            continue
        sign, finding = "-" if verb == "delete" else "+", findings(line, mgmt)[0]
        found += fx.placed(_place(sign, path, finding), sign, finding, path)
    return fx.settle(found)


def bgp_states(text):
    """{neighbour: Established} from the state tree, as JSON, in every network instance:
    a neighbour outside the default one is named with it (fx.peer_key)."""
    try:
        instances = json.loads(text).get("network-instance") or []
    except (ValueError, AttributeError):
        return {} if not text.strip() else None
    states = {}
    for instance in instances:
        for neighbor in ((instance.get("protocols") or {}).get("bgp") or {}).get("neighbor", []):
            key = fx.peer_key(neighbor["peer-address"], instance.get("name") or "")
            states[key] = neighbor.get("session-state") == "established"
    return states


def bgp_counts(text):
    """{neighbour: prefixes received} from the state tree, every address family added
    up; a neighbour outside the default instance is named with it."""
    instances = _state(text, "network-instance")
    if instances is None:
        return None
    counts = {}
    for instance in instances:
        for neighbor in ((instance.get("protocols") or {}).get("bgp") or {}).get(
                "neighbor") or ():
            key = fx.peer_key(neighbor.get("peer-address", ""), instance.get("name") or "")
            counts[key] = sum(int(family.get("received-routes") or 0)
                              for family in neighbor.get("afi-safi") or ())
    return counts


def _state(text, top):
    """The list under `top` in a reply from the state tree, as JSON; None when the reply
    is not that."""
    try:
        found = json.loads(text)
    except ValueError:
        return None
    return (found.get(top) or []) if isinstance(found, dict) else None


def interfaces(text):
    """{interface: up} from the state tree."""
    found = _state(text, "interface")
    if not found:
        return None                     # a router has interfaces
    return {one["name"]: one.get("oper-state") == "up" for one in found}


def routes(text):
    """{network instance: active IPv4 routes} from the state tree."""
    found = _state(text, "network-instance")
    if not found:
        return None
    tables = {}
    for instance in found:
        count = (((instance.get("route-table") or {}).get("ipv4-unicast") or {})
                 .get("statistics") or {}).get("active-routes")
        if isinstance(count, int):
            tables[instance["name"]] = count
    return tables or None


def ospf(text):
    """{neighbour's router ID: adjacent} from the state tree. A router that does not run
    OSPF answers with an empty tree."""
    if _state(text, "network-instance") is None:
        return None
    states = {}

    def walk(node):
        if isinstance(node, dict):
            if "adjacency-state" in node and "router-id" in node:
                states[str(node["router-id"])] = str(node["adjacency-state"]).lower() in (
                    "full", "two-way", "2-way")
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)
    walk(json.loads(text))
    return states


def ospf_full(text):
    """{neighbour's router ID: Full} from the state tree. A router ID met over several
    links is Full when it is on every one of them."""
    if _state(text, "network-instance") is None:
        return None
    states = {}

    def walk(node):
        if isinstance(node, dict):
            if "adjacency-state" in node and "router-id" in node:
                name = str(node["router-id"])
                states[name] = (states.get(name, True)
                                and str(node["adjacency-state"]).lower() == "full")
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)
    walk(json.loads(text))
    return states


def counters(text, name):
    """{"errors", "in_bps", "out_bps"} of an interface from its state tree: the packets in
    error it has counted, in and out together, and its traffic each way. None when the
    reply is not that interface's (one the router does not have gives an empty tree)."""
    try:
        found = json.loads(text)
        if isinstance(found, dict) and "interface" in found:
            found = found["interface"][0]
        if found.get("name") != name:
            return None
        counted, rate = found["statistics"], found["traffic-rate"]
        return {"errors": int(counted["in-error-packets"]) + int(counted["out-error-packets"]),
                "in_bps": int(rate["in-bps"]), "out_bps": int(rate["out-bps"])}
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        return None


def igp(text):
    """{"interface neighbour": adjacent} from the OSPF or IS-IS state tree: an OSPF
    neighbour by its router ID, an IS-IS adjacency by its neighbour's system ID (as SR
    Linux 26.7 shows it in the IS-IS lab of 2026-12-13), each
    under the interface it was found on. A router without the protocol answers with an
    empty tree."""
    if _state(text, "network-instance") is None:
        return None
    states = {}

    def walk(node, interface=""):
        if isinstance(node, dict):
            interface = str(node.get("interface-name") or interface)
            # OSPF names it adjacency-state; an IS-IS adjacency (26.7) only state.
            up = node.get("adjacency-state") or (
                node.get("state") if "neighbor-system-id" in node else None)
            if up is not None:
                neighbour = node.get("router-id") or node.get("neighbor-system-id")
                if neighbour and interface:
                    states[igp_key(interface, neighbour)] = str(up).lower() in (
                        "full", "two-way", "2-way", "up")
            for child in node.values():
                walk(child, interface)
        elif isinstance(node, list):
            for child in node:
                walk(child, interface)
    walk(json.loads(text))
    return states


def group_members(text, group, vrf=""):
    """The neighbours of a group in one network instance, from the state tree."""
    instances = _state(text, "network-instance")
    if instances is None:
        return None
    found = []
    for instance in instances:
        if instance.get("name") != (vrf or "default"):
            continue
        for neighbour in ((instance.get("protocols") or {}).get("bgp") or {}).get(
                "neighbor") or ():
            if neighbour.get("peer-group") == group and neighbour.get("peer-address"):
                found.append(str(neighbour["peer-address"]))
    return found


BGP_GROUP = (lambda group, vrf: "info from state / network-instance * protocols bgp "
             "neighbor * peer-group | as json", group_members)

IGP = (("info from state / network-instance * protocols ospf instance * area * "
        "interface * neighbor * adjacency-state | as json", igp),
       # The adjacency list's keys take no wildcard: the whole IS-IS tree is read.
       ("info from state / network-instance * protocols isis | as json", igp))


def ping(address, source=""):
    return (f"ping {address} network-instance default -c 5"
            + (f" -I {source}" if source else ""))


def route(text, prefix):
    """Whether a prefix is an active route of the default network instance, from the
    state tree. The next hops are behind two more lookups there, so they are not read."""
    try:
        found = json.loads(text)
    except ValueError:
        return None
    if not isinstance(found, dict):
        return None
    return [] if any(one.get("ipv4-prefix") == prefix and one.get("active") is True
                     for one in found.get("route") or []) else False


ROUTE = (lambda prefix: (f"info from state / network-instance default route-table "
                         f"ipv4-unicast route {prefix} id * route-type * route-owner * "
                         f"origin-network-instance * active | as json"), route)

BASELINE = {
    "interfaces": ("info from state / interface * oper-state | as json", interfaces),
    "ospf": ("info from state / network-instance * protocols ospf instance * area * "
             "interface * neighbor * adjacency-state | as json", ospf),
    "routes": ("info from state / network-instance * route-table ipv4-unicast statistics "
               "active-routes | as json", routes)}


OSPF_FULL = (BASELINE["ospf"][0], ospf_full)
COUNTERS = (lambda name: f"info from state / interface {name} | as json", counters)


def config_problem(text):
    for line in text.splitlines():
        if line.strip() and not CONFIG_LINE.match(line.strip()):
            return ("Every line of the config must be one change starting with 'set / ' or "
                    "'delete / ', with no '|' or '>' in it. This line is not: "
                    f"{line.strip()[:80]!r}")
    return ""


SERVER = Server(
    name="holddown_srlinux_mcp",
    router="router_name",
    routers=None,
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
    # Not jq or yq: both read any file the login can (jq --rawfile, yq 'load(...)'), and
    # yq -s writes files. Not grep: it runs on the router, on output that still holds the
    # secrets, and a pattern that matches or not reads one out a character at a time. The
    # command tool's include and exclude do its work, on the redacted output.
    pipes={
        "head": ("--lines", "--bytes"),
        "tail": ("--lines", "--bytes"),
        "wc": ("--lines", "--words", "--chars", "--bytes", "--max-line-length"),
        "as": (), "filter": (), "more": (), "no-more": (),
    },
    tools={
        "hidden": [],
        "read": ["get_router_list", "get_config"],
        "command": ["execute_command"],
        "commit": "load_and_commit_config",
        "confirm": "confirm_commit",
        "rollback": "rollback_commit",
    },
    upstream=("holddown-srlinux-mcp", "-f", "~/.config/holddown/devices.json"),
    upstream_hint="",
    platforms={"srlinux": "srlinux"},
)

def received(address, vrf=""):
    return (f"show network-instance {vrf or 'default'} protocols bgp neighbor {address} "
            f"received-routes ipv4")


BGP_RECEIVED = (received, received_prefixes)


def advertised(address, vrf=""):
    return (f"show network-instance {vrf or 'default'} protocols bgp neighbor {address} "
            f"advertised-routes ipv4")


def sent_count(text):
    """How many IPv4 prefixes a neighbour is sent, from its sent-routes in the state
    tree; None without it."""
    found = re.search(r"^\s*sent-routes (\d+)", text, re.M)
    return int(found.group(1)) if found else None


BGP_ADVERTISED = (advertised, received_prefixes)
BGP_SENT = (lambda address, vrf="": (f"info from state / network-instance {vrf or 'default'} "
                                     f"protocols bgp neighbor {address} afi-safi "
                                     f"ipv4-unicast sent-routes"), sent_count)

PLATFORM = Platform(
    name="srlinux",
    dry_run_ok="Dry run: commit validate passed",
    findings=findings,
    effects=effects,
    # > and >> write the output to a file on the router. A single quote is refused because
    # the router reads it as a quote and Holddown's reading of a command knows only ".
    bgp_command=("info from state / network-instance * protocols bgp neighbor * "
                 "session-state | as json"),
    bgp_states=bgp_states,
    bgp_counts=(lambda vrf: "info from state / network-instance * protocols bgp neighbor * "
                            "afi-safi * received-routes | as json", bgp_counts),
    baseline=BASELINE,
    igp=IGP,
    lldp=(("LLDP", "info from state / system lldp interface * neighbor * | as json",
           facts.srlinux_lldp),),
    bgp_received=BGP_RECEIVED,
    bgp_advertised=BGP_ADVERTISED,
    bgp_sent=BGP_SENT,
    policy_graph=policy_use.srlinux_graph,
    running="info flat from running /",
    bgp_group=BGP_GROUP,
    ping=ping,
    route=ROUTE,
    ospf_full=OSPF_FULL,
    counters=COUNTERS,
    route_hops=False,
    bgp_expect=bgp_expect,
    command_banned=(">", "'"),
    command_refusal=("Only 'show' and 'info' commands may be run, and their output may not "
                     "be redirected to a file. Commands that change state (tools, enter "
                     "candidate, ...) are not allowed. After a | only head, tail, wc, as, "
                     "filter, more and no-more may follow, with their plainest options; "
                     "jq and yq are refused because they read and write files on the "
                     "router, and grep because it would search the router's secrets: to "
                     "search the output use the tool's include and exclude arguments. "
                     "Quote with \", not with '."),
    example_check="show network-instance default protocols bgp neighbor",
    config_problem=config_problem,
    allow_prefixes=("show", "info"),
)
