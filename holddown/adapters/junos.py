"""Junos, through Juniper's junos-mcp-server.

The server returns a change as the text of `show | compare`, which is read here, or, where
it has `diff_format` and Holddown asks for it, as XML, which junos_xml reads."""
import re

from .. import effects as fx
from .. import facts, policy_use
from . import (
    ADDRESS,
    Platform,
    Server,
    Template,
    carries,
    expectations,
    isis_adjacencies,
    ospf_adjacencies,
    ospf_full,
    ospf_neighbors,
    received_prefixes,
    vlan,
)

# First match wins. Matched against "<edit path> <nested blocks> <statement>".
# Lockout is everything that decides who can reach and log in to the router: the management
# port and the loopback (whose filter guards the routing engine), every firewall filter
# (the diff does not say where a filter is applied), security zones (host-inbound-traffic
# and which interface is in which zone), the management routing instance, authentication,
# and what runs commands later (event policies, scripts). An interface name in angle
# brackets is a wildcard in a group, which can take in the management port.
FINDING_PATTERNS = [
    # A protection put on a statement or taken off it: _statements() says so in a
    # statement of its own.
    ("lockout.protect", re.compile(r"^protect ")),
    ("lockout.mgmt", re.compile(
        r"^(interfaces (fxp0|lo0|em0|me0|vme|interface-range)\b|interfaces <"
        r"|routing-instances mgmt_junos\b"
        # The management port, or the loopback's first unit, taken into a routing instance.
        r"|routing-instances \S+ interface (fxp0|em0|me0|vme|lo0\.0)(\.\d+)?$"
        r"|system (management-instance|backup-router|inet6-backup-router)\b)")),
    ("lockout.aaa", re.compile(
        r"^(access\b|system (login|root-authentication|authentication-order|radius-server"
        r"|tacplus-server|radius-options|tacplus-options|accounting|password)\b)")),
    # SNMP that only reads (see junos_netconf); anything else under snmp is a way in.
    ("system.snmp", re.compile(
        r"^snmp ((location|contact|description|name|trap-group|trap-options)\b"
        r"|community \S+( authorization read-only)?$)")),
    ("lockout.access", re.compile(r"^(system (services|ports)\b|snmp\b)")),
    # Where a filter is applied counts as the filter does: on an interface of any family,
    # on a VLAN, or on the forwarding table, in a routing instance too. So does a security
    # policy for traffic to the router itself.
    ("lockout.filter", re.compile(
        r"^(firewall\b|security zones\b|vlans \S+ (forwarding-options )?filter\b"
        r"|bridge-domains \S+ (forwarding-options )?filter\b"
        r"|interfaces \S+ unit \d+ family \S+ filter\b"
        r"|(routing-instances \S+ )?forwarding-options family \S+ filter\b"
        r"|security policies from-zone \S+ to-zone junos-host\b)")),
    ("lockout.automation", re.compile(r"^(event-options\b|system scripts\b)")),
    ("description", re.compile(r"^interfaces \S+( unit \d+)? description ")),
    ("interface.admin", re.compile(r"^interfaces \S+( unit \d+)? disable$")),
    ("interface.address", re.compile(r"^interfaces \S+ unit \d+ family inet6? address\b")),
    ("interface.l2", re.compile(
        r"^(vlans\b|interfaces \S+ (vlan-tagging|native-vlan-id|aggregated-ether-options"
        r"|ether-options 802\.3ad|unit \d+ (vlan-id|family ethernet-switching))\b)")),
    ("interface.physical", re.compile(
        r"^interfaces \S+ (mtu|speed|link-mode|gigether-options|ether-options)\b")),
    # BGP in a routing instance is BGP in a VRF; anything else there stays routing.instance.
    ("bgp", re.compile(r"^(routing-instances \S+ )?protocols bgp\b")),
    ("routing.static", re.compile(r"^(routing-options (rib \S+ )?static|protocols static)\b")),
    ("routing.igp", re.compile(r"^protocols (ospf3?|isis|rip|ripng)\b")),
    ("routing.policy", re.compile(r"^policy-options\b")),
    ("routing.mpls", re.compile(r"^protocols (mpls|ldp|rsvp)\b")),
    ("routing.instance", re.compile(r"^routing-instances\b")),
    ("routing", re.compile(r"^routing-options\b")),
    ("system.time", re.compile(r"^system (ntp|time-zone)\b")),
    ("system.logging", re.compile(r"^system syslog\b")),
    ("system.name", re.compile(r"^system (host-name|domain-name|domain-search|name-server)\b")),
    ("system.discovery", re.compile(r"^protocols lldp\b")),
]


def diff_of(dry_run_text):
    """The device diff inside a successful dry-run reply."""
    return dry_run_text.split("Changes:", 1)[1].strip() if "Changes:" in dry_run_text else ""


def committed_diff(commit_text):
    """The diff inside the reply to a commit, without the reminder that follows it when
    the commit has to be confirmed."""
    if "Changes:" not in commit_text:
        return None
    return commit_text.split("Changes:", 1)[1].split("\n\n\u23f3", 1)[0].strip()


# What `show | compare` writes in front of a statement that was switched off or on, or
# protected, without its text changing.
MARKER = re.compile(r"^(?:(?:inactive|active|protect|unprotect): )+")
# A configuration group holds statements for any part of the configuration. Its name may be
# quoted and hold spaces, and so read like the start of another statement.
GROUP = re.compile(r'^groups (?:"[^"]*"|\S+) ')
QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
GROUP_SET = re.compile(r'^(set|deactivate) groups (?:"[^"]*"|\S+) ')


def _statements(diff):
    """Every changed line of a `show | compare` diff as (sign, statement, block): the sign
    is + or - (a statement switched off counts as removed, one switched on as added),
    the statement is "<edit path> <nested blocks> <statement>", and block says that the
    line opens a block. A line this parser does not know comes as (None, line, False)."""
    path, stack = "", []
    for line in diff.splitlines():
        text = line.strip()
        if not text:
            continue
        if text.startswith("[edit"):
            path, stack = text[5:].rstrip("]").strip(), []
            continue
        if text[0] not in "+-!":
            # Unchanged context: a block shown folded (`{ ... }`) or a statement beside a
            # change (`;`) says nothing; a block opened or closed around a change is part
            # of the path of what follows. Anything else is not known.
            body = MARKER.sub("", text)
            if body.endswith(("{ ... }", ";")):
                continue
            if body == "}":
                if stack:
                    stack.pop()
                continue
            if body.endswith("{") and not body.startswith(("inactive:", "protect:")):
                stack.append(body[:-1].strip())
                continue
            yield None, text, False
            continue
        raw = text[1:].strip()
        body = MARKER.sub("", raw)
        if ";" in QUOTED.sub("", body.split(" ## ", 1)[0]).rstrip().rstrip(";"):
            # Two statements on one line: `show | compare` prints one, so this is not it.
            yield None, text, False
            continue
        if body.startswith("}"):
            if stack:
                stack.pop()
            continue
        sign = text[0]
        if sign == "!":
            sign = "-" if raw.startswith(("inactive:", "protect: inactive:")) else "+"
        block = body.endswith("{")
        # A block switched off or on is shown folded (`inactive: neighbor 10.0.2.2 { ... }`):
        # the change is to the block as a whole, and no lines of it follow.
        name = body[:-1].strip() if block else body.removesuffix("{ ... }").strip().rstrip(";")
        # A statement inside a group is judged as the statement it becomes where the group
        # is applied.
        yield sign, GROUP.sub("", " ".join([path, *stack, name]).strip()), block
        if "protect:" in raw[:len(raw) - len(body)]:
            # `protect:` or `unprotect:` before it, on a line that changes.
            yield sign, f"protect {' '.join([path, *stack, name]).strip()}", False
        if block:
            stack.append(name)


# A VLAN is a `vlans` entry on a switch or an SRX and a bridge domain on an MX.
VLAN_AT = re.compile(r"^(?:vlans|bridge-domains) (\S+)(?: (\S+)(?: (.*))?)?$")
IRB = re.compile(r"^interfaces irb(?: unit (\d+))?$")
UNIT = re.compile(r"^(interfaces \S+ unit \d+)\b")
PORT_TAG = re.compile(r"^(interfaces \S+) ((?:flexible-|stacked-)?vlan-tagging|native-vlan-id"
                      r"|encapsulation (?:flexible-ethernet-services|\S*vlan\S*))\b")
UNIT_TAG = re.compile(
    r"^interfaces \S+ unit \d+ (?:(?:native-)?(?:vlan-id|vlan-tags|vlan-id-list|vlan-id-range)"
    r"|(?:input|output)-vlan-map|encapsulation \S*vlan\S*"
    r"|family (?:bridge|ethernet-switching) (?:vlan|vlan-id|vlan-id-list|inner-vlan-id-list"
    r"|native-vlan-id))\b ?(.*)$")
MEMBERS = re.compile(r"^(.* (?:vlan-id-list|vlan members)) (.*)$")


class Vlans:
    """What a change shows of VLANs (holddown.adapters.vlan), from its (sign, statement,
    block). A configuration group is merged into what is there, so nothing in one is taken
    for new."""

    def __init__(self, statements, mgmt=(), groups=False):
        self.mgmt = mgmt or ()
        known = [(sign, text, block) for sign, text, block in statements if sign]
        gone = [text + " " for sign, text, _ in known if sign == "-"]
        self.made = set() if groups else {
            text for sign, text, block in known if sign == "+" and block
            and not any(old.startswith(text + " ") for old in gone)}
        self.lists, self.tagged = {}, set()
        for sign, text, _ in known:
            if at := MEMBERS.match(text):
                self.lists.setdefault(at[1], ({}, {}))[sign == "+"].update(
                    dict.fromkeys(vlan.members(at[2])))
            if PORT_TAG.match(text) or UNIT_TAG.match(text):
                self.tagged.add(" ".join(text.split()[:2]))
                if unit := UNIT.match(text):
                    self.tagged.add(unit[1])

    def about(self, sign, text):
        """(added, VLANs, SVI) of a statement about a VLAN, or None."""
        added = sign == "+"
        if at := VLAN_AT.match(text):
            name, keyword, value = at.groups()
            new = " ".join(text.split()[:2]) in self.made
            if keyword in ("l3-interface", "routing-interface"):
                port, _, unit = (value or "").partition(".")
                return (added and new and f"interfaces {port} unit {unit}" in self.made,
                        set(), value)
            return (added and new and "<" not in name
                    and keyword in (None, "vlan-id", "vlan-id-list", "description"),
                    vlan.members(value) if (keyword or "").startswith("vlan-id") else set(), None)
        if IRB.match(text) or text in self.tagged:
            return added and text in self.made, set(), None     # made, or taken away
        if port := PORT_TAG.match(text):
            return added and port[1] in self.made and "native" not in port[2], set(), None
        if tag := UNIT_TAG.match(text):
            listed = MEMBERS.match(text)
            old, new = self.lists[listed[1]] if listed else ((), ())
            return ("native" not in text and (
                        added and UNIT.match(text)[1] in self.made
                        or bool(old) and set(old) <= set(new)),
                    vlan.members(tag[1]), None)
        return None

    def judge(self, sign, text, finding):
        about = self.about(sign, text) if finding in ("interface.l2", "other") else None
        if not about:
            return finding
        added, vlans, svi = about
        if vlan.on_management(vlans, self.mgmt) or svi and carries(self.mgmt, svi):
            return "lockout.mgmt"
        return vlan.judged(added)


def _finding(statement, named):
    """The finding of one statement."""
    if any(pattern.search(statement) for pattern in named):
        return "lockout.mgmt"
    return next((name for name, pattern in FINDING_PATTERNS if pattern.search(statement)),
                "other")


def _vlans(diff, mgmt):
    return Vlans(_statements(diff), mgmt, groups=bool(re.search(r"\bgroups\b", diff)))


def _named(mgmt):
    """Matches a statement under one of these interfaces, or one that takes it into a
    routing instance. A name with a unit (irb.10) is that unit, and the interface as a
    whole, which takes the unit with it."""
    found = []
    for name in mgmt or ():
        port, dot, unit = name.rpartition(".")
        if dot and unit.isdigit():
            found.append(re.compile(
                rf"^interfaces {re.escape(port)}(?: unit {unit}(?!\S)|(?! unit \d)(?!\S))"))
            found.append(re.compile(
                rf"^routing-instances \S+ interface {re.escape(name)}$"))
        else:
            found.append(re.compile(rf"^interfaces {re.escape(name)}\b"))
            found.append(re.compile(
                rf"^routing-instances \S+ interface {re.escape(name)}(\.\d+)?$"))
    return found


# A prefix list says who may reach the router when a filter on the loopback or on a
# management port matches on it. The diff of a change to the list does not say so; the
# running configuration does.
LIST_AT = re.compile(r'^policy-options prefix-list ("[^"]*"|\S+)')
_NAME = r'("[^"]*"|\S+)'
_APPLIED = re.compile(
    rf"^set interfaces (\S+) unit (\d+) family \S+ filter "
    rf"(?:input|output|input-list|output-list) {_NAME}$")
_FILTER = re.compile(rf"^set firewall (?:family \S+ )?filter {_NAME} (.*)$")
_USES_LIST = re.compile(
    rf"^term {_NAME} from (?:source-|destination-)?prefix-list {_NAME}(?: except)?$")
_USES_FILTER = re.compile(rf"^term {_NAME} filter {_NAME}$")
# The configuration as it is in force: what the groups bring in is in its place, a
# wildcard is the interfaces it matches, and what is switched off is left out (seen on a
# vSRX, Junos 20.4). Without `display inheritance` a filter that a group puts on the
# loopback is not there to be found.
INHERITED = "show configuration | display inheritance | display set"
GUARDS = ("fxp0", "em0", "me0", "vme", "lo0")


def changed_lists(diff):
    """The names of the prefix lists a diff changes."""
    names = set()
    for sign, statement, _ in _statements(diff):
        found = LIST_AT.match(statement) if sign else None
        if found:
            names.add(found.group(1).strip('"'))
    return names


def guarding_lists(running, mgmt=None):
    """The prefix lists that a filter matches on which is applied, and not switched off,
    on the loopback or on a management port: from INHERITED. The plain `display set`
    form is read as well: there a `deactivate` line switches off what is under it, and
    a statement in a group counts as if the group were applied everywhere."""
    lines = [GROUP_SET.sub(r"\1 ", line.strip()) for line in running.splitlines()]
    if not any(line.startswith("set ") for line in lines):
        raise ValueError("not a configuration in set form")
    off = [line[len("deactivate "):] for line in lines if line.startswith("deactivate ")]

    def active(line):
        path = line[len("set "):]
        return not any(path == one or path.startswith(one + " ") for one in off)

    ports = set(GUARDS)
    units = set()
    for name in mgmt or ():
        port, dot, unit = name.rpartition(".")
        if dot and unit.isdigit():
            units.add((port, unit))
        else:
            ports.add(name)
    filters, lists, inner = set(), {}, {}
    for line in lines:
        if not line.startswith("set ") or not active(line):
            continue
        applied = _APPLIED.match(line)
        if applied and (applied.group(1) in ports
                        or (applied.group(1), applied.group(2)) in units):
            filters.add(applied.group(3).strip('"'))
            continue
        defined = _FILTER.match(line)
        if not defined:
            continue
        name, rest = defined.group(1).strip('"'), defined.group(2)
        uses = _USES_LIST.match(rest)
        if uses:
            lists.setdefault(name, set()).add(uses.group(2).strip('"'))
        nested = _USES_FILTER.match(rest)
        if nested:
            inner.setdefault(name, set()).add(nested.group(2).strip('"'))
    seen, todo = set(), list(filters)
    while todo:                         # a term can hand over to another filter
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            todo.extend(inner.get(name, ()))
    return set().union(*(lists.get(name, set()) for name in seen)) if seen else set()


def findings(diff, mgmt=None):
    """Classify every changed statement of a Junos `show | compare` diff. `mgmt` names
    further management interfaces, besides fxp0."""
    named, vlans = _named(mgmt), _vlans(diff, mgmt)
    found = set()
    for sign, statement, block in _statements(diff):
        if sign is None:
            found.add("other")          # a line this parser does not know is never ignored
            continue
        if block:
            continue                    # judged by the statements inside it
        found.add(vlans.judge(sign, statement, _finding(statement, named)))
    return tuple(sorted(found))


# Under a BGP neighbour, group or BGP itself: what Junos applies without starting the
# session again. Anything else there (authentication-key, peer-as, type, local-address,
# family, hold-time, multihop...) resets it.
BGP_POLICY = ("import", "export")
BGP_QUIET = ("description", "traceoptions")
BGP_AT = re.compile(r"^protocols bgp(?: group (\S+))?(?: neighbor (\S+))?(?: (\S+))?")
IF_WHOLE = re.compile(r"^interfaces \S+(?: unit \d+)?$")
INTERFACE_AT = re.compile(r"^interfaces (\S+)(?: unit (\d+))?(?: (\S+))?")


# A statement in a routing instance: `routing-instances CUST protocols bgp ...`, or
# `routing-instances instance CUST ...` as junos_netconf writes one.
INSTANCE_AT = re.compile(r"^routing-instances (?:instance )?(\S+) (protocols\b.*)$")


def in_instance(statement):
    """(routing instance, the statement as it would be outside it): "" for none."""
    found = INSTANCE_AT.match(statement)
    return found.groups() if found else ("", statement)


def _bgp_effect(sign, statement, block):
    vrf, statement = in_instance(statement)
    group, neighbor, keyword = BGP_AT.match(statement).groups()
    if neighbor:
        if keyword is None:
            return fx.Effect(fx.SESSION_DOWN if sign == "-" else fx.SESSION_UP, neighbor,
                             vrf=vrf)
        target, down, up, reset = neighbor, fx.SESSION_DOWN, fx.SESSION_UP, fx.SESSION_RESET
    else:
        if keyword is None:             # a group, or BGP as a whole
            return fx.Effect(fx.GROUP_DOWN, group or "", vrf=vrf) if sign == "-" else None
        target, down, up, reset = group or "", fx.GROUP_DOWN, fx.GROUP_UP, fx.GROUP_RESET
    if block:
        return None                     # judged by the statements inside it
    if keyword == "shutdown":
        return (fx.Effect(down, target, vrf=vrf) if sign == "+"
                else fx.Effect(up, target, "shutdown", vrf))
    if keyword in BGP_QUIET:
        return fx.Effect(fx.NONE, "bgp", keyword)
    if keyword in BGP_POLICY:
        where = f"bgp {target}".strip() + (f" vrf {vrf}" if vrf else "")
        return fx.Effect(fx.ROUTING, where, keyword)
    return fx.Effect(reset, target, keyword, vrf)


def _interface_effect(sign, statement, block, finding):
    port, unit, keyword = INTERFACE_AT.match(statement).groups()
    target = f"{port}.{unit}" if unit is not None and keyword != "unit" else port
    if keyword is None or (keyword == "unit" and block):
        if keyword == "unit":
            target = f"{port}.{statement.split()[3]}"
        return fx.Effect(fx.LINK_DOWN if sign == "-" else fx.LINK_UP, target)
    if block:
        return None
    if finding == "description":
        return fx.Effect(fx.NONE, "interface", "description")
    if keyword == "disable":
        return fx.Effect(fx.LINK_DOWN if sign == "+" else fx.LINK_UP, target)
    if finding == "interface.address":
        return fx.Effect(fx.LINK_DISRUPTED, target,
                         fx.ADDRESS_ADDED if sign == "+" else fx.ADDRESS_REMOVED)
    return fx.Effect(fx.LINK_DISRUPTED, target, keyword)


def statement_effects(sign, statement, block, finding):
    """What one changed statement does, given its finding: a list of Effects. A block is
    judged by the statements inside it, except where it is a session, group or interface
    as a whole. Also used by junos_netconf, whose change list is turned into statements."""
    if finding == fx.VLAN_ADD and not IF_WHOLE.match(statement):
        return [fx.Effect(fx.NONE, "vlan")]
    if statement == "protocols" and block:
        return [fx.Effect(fx.GROUP_DOWN if sign == "-" else fx.ROUTING, "")]
    if finding.startswith("routing"):
        placed = fx.routing_effect(sign, finding, statement)
        if block:
            # A block is judged by what is inside it, except an interface of the IGP or
            # the IGP itself, added or removed as a whole.
            return ([placed] if placed and placed.kind == fx.IGP_LINK
                    and placed.what in (fx.IGP_ADDED, fx.IGP_REMOVED) else [])
        if placed:
            return [placed]
    if finding == "bgp":
        effect = _bgp_effect(sign, statement, block)
    elif block:
        effect = (_interface_effect(sign, statement, block, finding)
                  if finding != "lockout.mgmt" and INTERFACE_AT.match(statement) else None)
    elif finding.startswith("lockout"):
        area = " ".join(statement.split()[:2])
        if finding == "lockout.filter":         # a filter can also stop transit traffic
            return [fx.Effect(fx.MANAGEMENT, area, finding), fx.Effect(fx.UNKNOWN, area)]
        effect = fx.Effect(fx.MANAGEMENT, area, finding)
    elif INTERFACE_AT.match(statement) and (
            finding == "description" or finding.startswith("interface")):
        effect = _interface_effect(sign, statement, block, finding)
    elif finding.startswith("routing"):
        effect = fx.Effect(fx.ROUTING, finding.partition(".")[2] or "routing-options",
                           statement.split()[1] if " " in statement else "")
    elif finding in fx.QUIET:
        effect = fx.Effect(fx.NONE, finding.partition(".")[2] or finding)
    else:
        effect = fx.Effect(fx.UNKNOWN, " ".join(statement.split()[:2]))
    return [effect] if effect else []


def effects(diff, mgmt=None):
    """What each changed statement of a Junos `show | compare` diff does to the network
    (holddown.effects), once each."""
    named, vlans, found = _named(mgmt), _vlans(diff, mgmt), []
    for sign, statement, block in _statements(diff):
        if sign is None:
            found.append(fx.Effect(fx.UNKNOWN, "unparsed line"))
        else:
            finding = _finding(statement, named)
            if not block:
                finding = vlans.judge(sign, statement, finding)
            found += statement_effects(sign, statement, block, finding)
    return fx.settle(found)


NEIGHBOR = re.compile(r"^protocols bgp (?:group \S+ )?neighbor (\S+)(?: (.*))?$")
# BGP as a whole or a group, removed or shut down: sessions go down that the diff does
# not name.
WIDE = re.compile(r"^protocols(?: bgp(?: group \S+)?(?: shutdown)?)?$")
DOWN = ("Active", "Connect", "Idle", "OpenSent", "OpenConfirm")


def bgp_expect(diff):
    touches, wide = [], False
    for sign, statement, _ in _statements(diff):
        if sign is None:
            continue
        vrf, statement = in_instance(statement)
        neighbor = NEIGHBOR.match(statement)
        if neighbor:
            rest = neighbor.group(2) or ""
            kind = "self" if not rest else "shutdown" if rest == "shutdown" else "other"
            touches.append((fx.peer_key(neighbor.group(1), vrf), sign, kind))
        elif WIDE.match(statement) and (sign == "-") != statement.endswith(" shutdown"):
            wide = True
    return expectations(touches), wide


def bgp_states(text):
    """{neighbour: Established} from `show bgp summary`. The state column holds a state,
    or route counts once the session is up."""
    states = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) > 6 and ADDRESS.match(fields[0]):
            states[fields[0]] = not any(field in DOWN for field in fields[1:])
    return states


COUNTS = re.compile(r"^\d+/(\d+)/\d+/\d+$")


def bgp_counts(text):
    """{neighbour: prefixes received} from `show bgp summary`: a session that is up gives
    active/received/accepted/damped per table, on its own line or on lines below it
    (`inet.0: 1/1/1/0`); the tables are added up."""
    counts, peer = {}, None
    for line in text.splitlines():
        fields = line.split()
        if len(fields) > 6 and ADDRESS.match(fields[0]):
            peer = fields[0]
            if any(field in DOWN for field in fields[1:]):
                peer = None
                continue
            counts[peer] = sum(int(m.group(1)) for f in fields if (m := COUNTS.match(f)))
        elif peer and len(fields) == 2 and fields[0].endswith(":") and (
                m := COUNTS.match(fields[1])):
            counts[peer] += int(m.group(1))
    return counts


def interfaces(text):
    """{interface: up} from `show interfaces terse`: admin and link both up. Units are
    listed under their own names (ge-0/0/0.0)."""
    if not re.search(r"^Interface\s+Admin\s+Link", text, re.M):
        return None
    states = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 3 and {fields[1], fields[2]} <= {"up", "down"}:
            states[fields[0]] = fields[1] == fields[2] == "up"
    return states


ROUTES = re.compile(r"^(\S+): \d+ destinations, \d+ routes \((\d+) active", re.M)


def routes(text):
    """{routing table: active routes} from `show route summary`."""
    return {table: int(active) for table, active in ROUTES.findall(text)} or None


def route(text, prefix):
    """The next hops of a prefix from `show route <prefix> exact active-path`. A prefix
    that is not in a table gives no output."""
    if not re.search(rf"^{re.escape(prefix)}\s", text, re.M):
        return False
    return list(dict.fromkeys(re.findall(r"\bto (\d{1,3}(?:\.\d{1,3}){3}) via", text)))


def ping(address, source=""):
    return f"ping {address} count 5 rapid" + (f" source {source}" if source else "")


ROUTE = (lambda prefix: f"show route {prefix} exact active-path", route)

RATE = re.compile(r"^\s*(Input|Output)\s+bytes\s*:\s*\d+\s+(\d+) bps", re.M)
ERRORS = re.compile(r"^\s*(Input|Output) errors:\s*\n[^\n]*?\bErrors: (\d+)", re.M)


def counters(text, name):
    """{"errors", "in_bps", "out_bps"} of a physical interface from `show interfaces NAME
    extensive`: its input and output errors together, and its traffic each way. None
    when the output is not that interface's (a unit has no error counters)."""
    if not re.search(rf"^Physical interface: {re.escape(name)}\b", text, re.M):
        return None
    rates, errors = dict(RATE.findall(text)), dict(ERRORS.findall(text))
    if set(rates) != {"Input", "Output"} or set(errors) != {"Input", "Output"}:
        return None
    return {"errors": int(errors["Input"]) + int(errors["Output"]),
            "in_bps": int(rates["Input"]), "out_bps": int(rates["Output"])}


COUNTERS = (lambda name: f"show interfaces {name} extensive", counters)
OSPF_FULL = ("show ospf neighbor", ospf_full)

def group_members(text, group, vrf=""):
    """The neighbours of a group from `show bgp group NAME`: the lines that hold an
    address alone, with its port where the session is up; None when the output is not a
    group's."""
    if "Group Type" not in text:
        return None
    return list(dict.fromkeys(
        found.group(1) for found in re.finditer(r"^\s*([0-9A-Fa-f.:]+?)(?:\+\d+)?\s*$",
                                                text, re.M)
        if ADDRESS.match(found.group(1)) and any(c.isdigit() for c in found.group(1))))


BGP_GROUP = (lambda group, vrf: f"show bgp group {group}"
             + (f" instance {vrf}" if vrf else ""), group_members)

IGP = (("show ospf neighbor", ospf_adjacencies), ("show isis adjacency", isis_adjacencies))

BASELINE = {"interfaces": ("show interfaces terse", interfaces),
            "ospf": ("show ospf neighbor", ospf_neighbors),
            "routes": ("show route summary", routes)}

PROTECTS = re.compile(r"^\s*(?:un)?protect\s|(?:^|[\s{;])(?:un)?protect:\s", re.M)
PROTECTS_XML = re.compile(r"\s(?:un)?protect\s*=")


def config_problem(text):
    """A change may not protect a statement or take a protection off. That is a guard a
    person puts on, and on Junos it outlasts what Holddown relies on: the rollback of a
    confirmed commit leaves a statement that the commit protected, and a dry run leaves
    the mark in the candidate configuration (vSRX, Junos 20.4R3.8)."""
    found = (PROTECTS_XML.search(text) if text.lstrip().startswith("<")
             else PROTECTS.search(QUOTED.sub('""', text)))
    if not found:
        return ""
    return ("A change through Holddown may not protect a statement or take its protection "
            "off (`protect`, `unprotect`). A protected statement is a person's guard "
            "against changes, and the router's rollback of a timed commit does not undo "
            "one. A person has to do this on the router: tell the human what you wanted "
            "to change and why.")


def rendered(text):
    """The configuration in junos-mcp-server's reply to a render without apply_config."""
    found = re.search(r"\*\*Rendered Configuration:\*\*\n```\n(.*)\n```\n\nTo apply", text,
                      re.S)
    return found.group(1) if found else None


def format_of(config):
    """`set`, `xml` or `text`, by junos-mcp-server's own rule for a rendered template: XML
    starts with <, and only set, delete, activate and deactivate lines make it `set`."""
    if config.lstrip().startswith("<"):
        return "xml"
    lines = [line.strip() for line in config.strip().splitlines()]
    if all(re.match(r"(set|delete|deactivate|activate)\s", line)
           for line in lines if line and not line.startswith("#")):
        return "set"
    return "text"


def _xml():
    """The change list made from the router's XML comparison (junos_xml), which reads a
    statement with this module: imported when it is needed."""
    from . import junos_xml
    return junos_xml


def _either(text_form):
    """A reader of the dry run's diff in either of its forms: the text of `show |
    compare`, read here, or the change list junos_xml makes where the server can give
    the comparison as XML."""
    def read(diff, *more):
        if _xml().is_one(diff):
            return getattr(_xml(), text_form.__name__)(diff, *more)
        return text_form(diff, *more)
    return read


SERVER = Server(
    name="junos_mcp_server",
    router="router_name",
    routers="router_names",
    command="command",
    config="config_text",
    format="config_format",
    dry_run="dry_run",
    timer="confirm_timeout_mins",
    timer_seconds=60,
    timer_example=5,
    commit_ok="Configuration successfully loaded and committed",
    confirm_ok="Pending commit on",
    rollback_ok="Rolled back the pending commit on",
    failure_prefixes=("Error", "Failed", "Connection error", "An error occurred", "Router "),
    diff_of=diff_of,
    committed_diff=committed_diff,
    no_change=("No configuration changes detected",),
    common={"get_config": "get_junos_config", "execute_command": "execute_junos_command",
            "execute_command_batch": "execute_junos_command_batch"},
    # junos-mcp-server runs a command through PyEZ's cli(), a NETCONF call. The router
    # honours `display` and `compare` there and drops every other pipe stage, with what
    # follows it, without a word: `show bgp summary | match Establ` returned all of it on
    # a vSRX. So only those two are let through, written in full (Junos takes
    # abbreviations: "| s" is save).
    pipes=("display", "compare"),
    tools={
        "hidden": ["execute_junos_pfe_command"],
        "read": ["get_router_list", "get_junos_config", "junos_config_diff",
                 "gather_device_facts"],
        "command": ["execute_junos_command", "execute_junos_command_batch"],
        "commit": "load_and_commit_config",
        "confirm": "confirm_commit",
        # Not in Juniper's junos-mcp-server; the proxy uses it where the upstream lists it.
        "rollback": "rollback_commit",
        # Rendered by the upstream, never applied by it: see Template.
        "template": "render_and_apply_j2_template",
    },
    template=Template(
        content="template_content", variables="vars_content", apply="apply_config",
        rendered=rendered, format_of=format_of,
        ignored=("dry_run", "commit_comment", "confirm_timeout_mins", "timeout")),
    # Since PR #38 (commit 40b3c3a) the server gives the comparison as XML when asked.
    diff_args={"diff_format": "xml"},
    diff_reply=lambda text: _xml().reply(text),
    upstream=("junos-mcp-server", "-f", "~/.config/holddown/devices.json", "-t", "stdio"),
    upstream_hint="  # cwd: /path/to/junos-mcp-server\n",
    platforms={"junos": "junos"},
)

# What the last commit changed: the configuration before it against the one it made.
WITNESS = "show system rollback compare 1 0"

def received(address, vrf=""):
    return (f"show route receive-protocol bgp {address}"
            + (f" table {vrf}.inet.0" if vrf else ""))


BGP_RECEIVED = (received, received_prefixes)


def advertised(address, vrf=""):
    return (f"show route advertising-protocol bgp {address}"
            + (f" table {vrf}.inet.0" if vrf else ""))


def sent_count(text):
    """How many prefixes a neighbour is sent, from `show bgp neighbor ADDR`: the sum of
    its tables' "Advertised prefixes"; None when there is no such line."""
    found = re.findall(r"^\s*Advertised prefixes:\s+(\d+)", text, re.M)
    return sum(map(int, found)) if found else None


BGP_ADVERTISED = (advertised, received_prefixes)
BGP_SENT = (lambda address, vrf="": f"show bgp neighbor {address}"
            + (f" instance {vrf}" if vrf else ""), sent_count)

PLATFORM = Platform(
    effects=_either(effects),
    diff_fill=lambda: _xml().FILL,
    name="junos",
    comment="commit_comment",
    dry_run_ok="Dry run: commit check passed",
    # A 1-minute `commit confirmed` rolled back up to 109 seconds after the commit on a
    # lab vSRX.
    rollback_grace=75,
    bgp_command="show bgp summary",
    bgp_vrf_command=lambda vrf: f"show bgp summary instance {vrf}",
    bgp_states=bgp_states,
    bgp_counts=(lambda vrf: "show bgp summary" + (f" instance {vrf}" if vrf else ""),
                bgp_counts),
    bgp_expect=_either(bgp_expect),
    baseline=BASELINE,
    igp=IGP,
    lldp=(("LLDP", "show lldp neighbors detail", facts.junos_lldp),),
    bgp_received=BGP_RECEIVED,
    bgp_advertised=BGP_ADVERTISED,
    bgp_sent=BGP_SENT,
    policy_graph=policy_use.junos_graph,
    running="show configuration | display set",
    filter_lists=(_either(changed_lists), guarding_lists, INHERITED),
    bgp_group=BGP_GROUP,
    ping=ping,
    route=ROUTE,
    ospf_full=OSPF_FULL,
    counters=COUNTERS,
    findings=_either(findings),
    command_banned=(),
    command_refusal=("Only 'show' commands may be run. Operational commands that change "
                     "state (clear, request, restart, ...) are not allowed. After a | only "
                     "display and compare may follow, written in full and without a "
                     "backslash: the router ignores any other pipe (match, except, count, "
                     "...) on this path, so filter the output yourself."),
    example_check="show bgp summary",
    config_problem=config_problem,
    allow_prefixes=("show",),
    # The router's own diff of its last commit, in the form of `show | compare`. Where
    # junos-mcp-server returned that text, the two are held against each other line by
    # line; where it returned XML, which Holddown reads as a change list, by their
    # findings.
    witness_command=WITNESS,
    witness_findings=findings,
    witness_exact=lambda diff: not _xml().is_one(diff),
)
