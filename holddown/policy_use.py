"""Where a routing policy is used, and which prefixes a change to it can touch.

A router's running configuration gives a graph: which policies, prefix lists and sets
each policy refers to (a route map matching a prefix list, a Junos term `from policy`,
an IOS XR `apply`), and where each is applied: on import from or export to a BGP
neighbour or group, on redistribution, in the IGP, or somewhere else. A change to a
prefix list reaches a neighbour through every policy that refers to it.

The prefixes that pass through a policy are those the router has received from the
neighbour (import) or advertises to it (export), read at the dry run. Prefixes the policy
refuses or holds back now are not in either list, so what a change starts to let through
is not seen.

For a prefix list or prefix set the change is exact: an entry only ever matches its own
prefix and longer ones, so the prefixes a change can move are those inside the entries
it adds, removes or changes. For a policy's own statements that is not so (a condition
taken away widens a term to every route), so every prefix that passes through it counts.
"""
import ipaddress
import re
from dataclasses import dataclass, field

IMPORT, EXPORT = "import", "export"
BGP, REDISTRIBUTE, IGP, OTHER = "bgp", "redistribute", "igp", "other"
# The kinds of definition whose entries are prefixes, judged exactly.
PREFIX_KINDS = ("prefix-list", "prefix-set", "route-filter-list")

_ADDRESS = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:.]*$")
_PREFIX = re.compile(r"(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2})|,(\d{1,2})\b)")
_SPLIT = re.compile(r"[\s\[\](){},;\"'!&|]+")


@dataclass
class Graph:
    """What a running configuration says about its routing policies."""
    kinds: dict = field(default_factory=dict)       # name: kind of definition
    entries: dict = field(default_factory=dict)     # prefix list/set: [prefix] it holds
    refs: dict = field(default_factory=dict)        # name: {names that refer to it}
    uses: dict = field(default_factory=dict)        # name: [use]
    members: dict = field(default_factory=dict)     # (group, vrf): [address]

    def define(self, name, kind):
        self.kinds.setdefault(name, kind)

    def refer(self, name, by):
        if name != by:
            self.refs.setdefault(name, set()).add(by)

    def use(self, name, kind, peer="", group="", direction="", vrf=""):
        one = {"kind": kind, "peer": peer, "group": group, "direction": direction,
               "vrf": "" if vrf == "default" else vrf}
        if one not in self.uses.setdefault(name, []):
            self.uses[name].append(one)

    def member(self, group, vrf, address):
        found = self.members.setdefault((group, "" if vrf == "default" else vrf), [])
        if address not in found:
            found.append(address)

    def names_in(self, words):
        return [w for w in words if w in self.kinds]


def _words(line):
    return [w for w in _SPLIT.split(line) if w]


def _target(graph, who, name, direction, vrf):
    if _ADDRESS.match(who):
        graph.use(name, BGP, peer=who, direction=direction, vrf=vrf)
    else:
        graph.use(name, BGP, group=who, direction=direction, vrf=vrf)


def resolve(graph, name):
    """Every use of a policy, through the policies that refer to it: [use] with "via",
    the policies between, and a group's use given once for each of its members.
    Nothing uses it: []."""
    found, seen, todo = [], {name}, [(name, [])]
    while todo:
        current, via = todo.pop(0)
        for use in graph.uses.get(current, ()):
            group = use["group"]
            members = graph.members.get((group, use["vrf"])) if group else None
            for peer in (members or [use["peer"]]):
                one = {**use, "peer": peer, "via": via}
                if one not in found:
                    found.append(one)
        for by in sorted(graph.refs.get(current, ())):
            if by not in seen:
                seen.add(by)
                todo.append((by, via + [by]))
    return found


def _prefixes(text):
    found = []
    for address, length, comma in _PREFIX.findall(text):
        try:
            found.append(str(ipaddress.ip_network(f"{address}/{length or comma}", strict=False)))
        except ValueError:
            continue
    return found


# Cisco command line (IOS, IOS XE, EOS), from `show running-config`.

_CLI_DEFINES = re.compile(
    r"^(?:ip |ipv6 )?(prefix-list|community-list|as-path access-list|extcommunity-list|"
    r"route-map)(?: standard| expanded)? (\S+)")
_CLI_FILTER = re.compile(
    r"^neighbor (\S+) (route-map|prefix-list|filter-list|distribute-list) (\S+) (in|out)\b")
_CLI_MEMBER = re.compile(r"^neighbor (\S+) peer[ -]group (\S+)$")


def cisco_graph(text):
    graph, lines = Graph(), text.splitlines()
    for line in lines:
        found = _CLI_DEFINES.match(line)
        if found:
            kind, name = found.groups()
            graph.define(name, "prefix-list" if kind == "prefix-list" else
                         "route-map" if kind == "route-map" else kind.split()[0])
            if kind == "prefix-list":
                graph.entries.setdefault(name, []).extend(_prefixes(line))
    top, vrf, vrf_indent = "", "", -1
    for line in lines:
        if not line.strip() or line.strip() == "!":
            continue
        indent = len(line) - len(line.lstrip())
        body = line.strip()
        if indent == 0:
            top, vrf, vrf_indent = body, "", -1
            if _CLI_DEFINES.match(body):
                continue
            names = graph.names_in(_words(body))
            for name in names:
                graph.use(name, OTHER)
            continue
        if indent <= vrf_indent:
            vrf, vrf_indent = "", -1
        words = _words(body)
        if top.startswith("route-map "):
            owner = top.split()[1]
            for name in graph.names_in(words):
                graph.refer(name, owner)
            continue
        if top.startswith("router bgp"):
            af_vrf = re.match(r"^(?:address-family \S+ vrf|vrf) (\S+)", body)
            if af_vrf:
                vrf, vrf_indent = af_vrf.group(1), indent
                continue
            member = _CLI_MEMBER.match(body)
            if member and _ADDRESS.match(member.group(1)):
                graph.member(member.group(2), vrf, member.group(1))
                continue
            filt = _CLI_FILTER.match(body)
            if filt and filt.group(3) in graph.kinds:
                who, _, name, way = filt.groups()
                _target(graph, who, name, IMPORT if way == "in" else EXPORT, vrf)
                continue
            for name in graph.names_in(words):
                graph.use(name, REDISTRIBUTE if words[0] in ("redistribute", "network",
                                                             "aggregate-address") else OTHER,
                          vrf=vrf)
            continue
        kind = IGP if re.match(r"^router (ospf|ospfv3|isis|eigrp|rip)\b", top) else OTHER
        for name in graph.names_in(words):
            graph.use(name, kind)
    return graph


# IOS XR, from `show running-config`.

_XR_DEFINES = re.compile(
    r"^(route-policy|prefix-set|community-set|as-path-set|extcommunity-set \S+|"
    r"large-community-set|rd-set) ([^\s(]+)")


def iosxr_graph(text):
    graph, lines = Graph(), text.splitlines()
    for line in lines:
        found = _XR_DEFINES.match(line)
        if found:
            kind = found.group(1).split()[0]
            graph.define(found.group(2), "policy" if kind == "route-policy" else kind)
    inside, stack = None, []           # the policy or set whose body this is
    for line in lines:
        body = line.strip()
        if not body or body == "!":
            continue
        indent = len(line) - len(line.lstrip())
        if inside:
            if body in ("end-policy", "end-set"):
                inside = None
            elif graph.kinds.get(inside) == "prefix-set":
                graph.entries.setdefault(inside, []).extend(_prefixes(body))
            else:
                for name in graph.names_in(_words(body)):
                    graph.refer(name, inside)
            continue
        found = _XR_DEFINES.match(line)
        if found:
            inside = found.group(2)
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        words = _words(body)
        stack.append((indent, words))
        context = [w for _, w in stack]
        if context[0][:2] == ["router", "bgp"]:
            vrf = next((w[1] for w in context if w[:1] == ["vrf"] and len(w) > 1), "")
            who = next((w[1] for w in reversed(context)
                        if w[:1] in (["neighbor"], ["neighbor-group"]) and len(w) > 1), "")
            if words[:1] == ["use"] and words[1:2] == ["neighbor-group"] and len(words) > 2:
                if _ADDRESS.match(who):
                    graph.member(words[2], vrf, who)
                continue
            if words[:1] == ["route-policy"] and len(words) > 2 and who:
                name = words[1].split("(")[0]
                _target(graph, who, name, IMPORT if words[2] == "in" else EXPORT, vrf)
                continue
            for name in graph.names_in(words):
                graph.use(name, REDISTRIBUTE if words[0] in ("redistribute", "network",
                                                             "aggregate-address") else OTHER,
                          vrf=vrf)
            continue
        kind = IGP if context[0][:2] in (["router", "ospf"], ["router", "isis"],
                                         ["router", "ospfv3"]) else OTHER
        for name in graph.names_in(words):
            graph.use(name, kind)
    return graph


# Junos, from `show configuration | display set`.

_JUNOS_DEFINES = re.compile(
    r"^set policy-options (policy-statement|prefix-list|route-filter-list|community|"
    r"as-path|as-path-group) (\S+)")
_JUNOS_BGP = re.compile(
    r"^set (?:routing-instances (\S+) )?protocols bgp group (\S+)(?: neighbor (\S+))?(.*)$")


def junos_graph(text):
    graph, lines = Graph(), text.splitlines()
    for line in lines:
        found = _JUNOS_DEFINES.match(line)
        if found:
            kind, name = found.groups()
            graph.define(name, "policy" if kind == "policy-statement" else kind)
            if kind in ("prefix-list", "route-filter-list"):
                graph.entries.setdefault(name, []).extend(_prefixes(line))
    for line in lines:
        found = _JUNOS_DEFINES.match(line)
        if found:
            if found.group(1) == "policy-statement":
                for name in graph.names_in(_words(line)[4:]):
                    graph.refer(name, found.group(2))
            continue
        bgp = _JUNOS_BGP.match(line)
        if bgp:
            vrf, group, peer, rest = bgp.groups()
            if peer:
                graph.member(group, vrf or "", peer)
            words = _words(rest)
            if words[:1] in (["import"], ["export"]):
                for name in graph.names_in(words[1:]):
                    _target(graph, peer or group, name,
                            IMPORT if words[0] == "import" else EXPORT, vrf or "")
                continue
            for name in graph.names_in(words):
                graph.use(name, OTHER, vrf=vrf or "")
            continue
        words = _words(line)
        names = graph.names_in(words)
        if not names:
            continue
        kind = IGP if re.search(r" protocols (ospf|ospf3|isis|rip)\b", line) else OTHER
        for name in names:
            graph.use(name, kind)
    return graph


# SR Linux, from `info flat from running /`.

_SRL_DEFINES = re.compile(
    r"^set / routing-policy (prefix-set|policy|community-set|as-path-set) (\S+)")
_SRL_BGP = re.compile(
    r"^set / network-instance (\S+) protocols bgp (group|neighbor) (\S+) (.*)$")


def srlinux_graph(text):
    graph, lines = Graph(), text.splitlines()
    for line in lines:
        found = _SRL_DEFINES.match(line)
        if found:
            graph.define(found.group(2), found.group(1))
            if found.group(1) == "prefix-set":
                graph.entries.setdefault(found.group(2), []).extend(_prefixes(line))
    for line in lines:
        found = _SRL_DEFINES.match(line)
        if found:
            if found.group(1) == "policy":
                for name in graph.names_in(_words(line)[5:]):
                    graph.refer(name, found.group(2))
            continue
        bgp = _SRL_BGP.match(line)
        if bgp:
            vrf, what, who, rest = bgp.groups()
            words = _words(rest)
            if what == "neighbor" and words[:1] == ["peer-group"] and len(words) > 1:
                graph.member(words[1], vrf, who)
                continue
            way = next((w for w in words if w in ("import-policy", "export-policy")), None)
            if way:
                for name in graph.names_in(words):
                    _target(graph, who, name, IMPORT if way == "import-policy" else EXPORT,
                            vrf)
                continue
            for name in graph.names_in(words):
                graph.use(name, OTHER, vrf=vrf)
            continue
        names = graph.names_in(_words(line))
        if not names:
            continue
        kind = IGP if re.search(r" protocols (ospf|isis)\b", line) else OTHER
        for name in names:
            graph.use(name, kind)
    return graph


def summary(graph, name, text=""):
    """What the state at the dry run keeps for one policy the change touches: its kind,
    the prefixes it holds (a prefix list or set) and every use. A name the running
    configuration (`text`) does not mention at all is new: kind "new", nothing uses it
    but the change itself, whose other lines are judged on their own. One it mentions but
    does not define (a route map naming a prefix list that is not there): None."""
    if name not in graph.kinds:
        if text and not re.search(rf"(?<![\w.:-]){re.escape(name)}(?![\w.:-])", text):
            return {"kind": "new", "entries": [], "uses": []}
        return None
    return {"kind": graph.kinds[name], "entries": sorted(set(graph.entries.get(name, []))),
            "uses": resolve(graph, name)}


# The entries a change touches.

def _group_key(line):
    """The entry a changed line belongs to: a path up to its last key ([...]) for the
    NETCONF platforms, `... term NAME` for a Junos term, the line itself otherwise."""
    head = line[1:].split(" = ", 1)[0].strip()
    if "]" in head:
        return head[:head.rindex("]") + 1]
    term = re.match(r"^(.* term \S+)", head)
    return term.group(1) if term else line[1:].strip()


def _entries(line):
    """The entries a changed line gives: one, or each of a set written out whole (IOS XR
    `rpl-prefix-set = prefix-set X\\n  a,\\n  b\\nend-set`)."""
    value = line[1:].split(" = ", 1)[1] if " = " in line else line[1:]
    parts = re.split(r"\\u000a|\n|,", value)
    return {p.strip() for p in parts
            if p.strip() and not re.match(r"^(prefix-set \S+|end-set)$", p.strip())}


def changed_ranges(lines, kind, entries_now=()):
    """The prefixes within which a change to one prefix list or set can change what
    matches: [prefix], from the changed lines that belong to it. None where that cannot
    be said: a policy's own statements, an entry with no prefix in it, or every entry the
    list has taken away (a route map that names a prefix list that is gone may match
    everything)."""
    if kind not in PREFIX_KINDS:
        return None
    groups = {}
    for line in lines:
        # SR Linux writes `insert /...`, `set /...` and `delete /...` for + and -.
        verb = re.match(r"^\s*(insert|set|delete) (/.*)$", line)
        if verb:
            line = ("-" if verb.group(1) == "delete" else "+") + " " + verb.group(2)
        if line[:1] not in "+-":
            continue
        groups.setdefault(_group_key(line), {"+": set(), "-": set()})[line[0]] |= _entries(line)
    ranges, added = set(), False
    for group in groups.values():
        changed = group["+"] ^ group["-"] if group["+"] and group["-"] else group["+"] | group["-"]
        found = {prefix for entry in changed for prefix in _prefixes(entry)}
        if not found:
            return None
        ranges |= found
        added = added or bool(group["+"])
    if not ranges:
        return None
    if entries_now and not added and set(entries_now) <= ranges:
        return None
    return sorted(ranges)


def within(prefix, ranges):
    """Whether a prefix is one of these, or longer and inside one of them."""
    try:
        net = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return True
    for one in ranges:
        other = ipaddress.ip_network(one, strict=False)
        if net.version == other.version and net.subnet_of(other):
            return True
    return False
