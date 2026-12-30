"""Effects: what a change does to the network, read from its diff, for every vendor.

Findings (holddown.adapters.FINDINGS) say which part of a configuration a change touches,
for the rules. Effects say what that does, for the impact analysis: a BGP session resets,
a link goes down, routing changes, or nothing that forwards traffic changes. A platform's
`effects(diff)` returns them; the impact analysis places them on the topology.

Everything a platform cannot place is UNKNOWN, which the analysis reports as an impact it
could not determine, never as no impact. A target is a name from the configuration (a
neighbour address, an interface, a group); `what` is the keyword that changed, never a
value, so that no secret is carried.
"""
import ipaddress
import re
from dataclasses import dataclass

SESSION_DOWN = "session.down"        # a BGP session is removed or shut down
SESSION_UP = "session.up"            # one is added or its shutdown taken away
SESSION_RESET = "session.reset"      # a change that makes the session start again
GROUP_DOWN = "group.down"            # every session of a group (target) or of BGP ("")
GROUP_RESET = "group.reset"
GROUP_UP = "group.up"                # a group's or BGP's shutdown taken away
LINK_DOWN = "link.down"              # an interface disabled or removed
LINK_UP = "link.up"
LINK_DISRUPTED = "link.disrupted"    # addressing, MTU, VLANs: traffic over it may stop
ROUTING = "routing"                  # routing that cannot be placed: paths may change
IGP_LINK = "igp.link"                # the IGP on one interface (target), or a router's all ("")
STATIC = "static"                    # a static route: target "prefix" or "prefix next-hop"
POLICY = "policy"                    # a routing policy, prefix list or route map, by name
MANAGEMENT = "management"            # who can reach and log in to the router
NONE = "none"                        # nothing that forwards traffic (NTP, SNMP, names)
UNKNOWN = "unknown"

KINDS = (SESSION_DOWN, SESSION_UP, SESSION_RESET, GROUP_DOWN, GROUP_RESET, GROUP_UP,
         LINK_DOWN, LINK_UP, LINK_DISRUPTED, ROUTING, IGP_LINK, STATIC, POLICY, MANAGEMENT,
         NONE, UNKNOWN)

# The `what` of an IGP_LINK: the interface added to or removed from the IGP, made passive
# or active again, or a setting changed that drops the adjacency until both ends agree
# (authentication, area, network type), that moves traffic (metric), or that can make it
# flap (timers).
IGP_ADDED, IGP_REMOVED, IGP_PASSIVE, IGP_ACTIVE = "added", "removed", "passive", "active"
IGP_ADJACENCY, IGP_METRIC, IGP_TIMERS = "adjacency", "metric", "timers"
# The `what` of an IGP_LINK with no target for a router drained in the IGP, or put back:
# OSPF's maximum metric (Junos and SR Linux `overload`, `max-metric router-lsa`) and the
# IS-IS overload bit. The adjacencies stay up; other routers route round it.
IGP_OVERLOAD, IGP_OVERLOAD_OFF = "overload", "overload removed"
_OVERLOAD_WORDS = ("overload", "set-overload-bit", "overload-bit", "max-metric")

# The `what` of a LINK_DISRUPTED for an interface address: one added alongside the
# others changes nothing that runs; one removed stops what used it.
ADDRESS_ADDED, ADDRESS_REMOVED = "address added", "address removed"

# A VLAN, or a tagged interface, that the change makes; and any other change to one
# (holddown.adapters.vlan).
VLAN_ADD, VLAN_CHANGE = "interface.l2.vlan.add", "interface.l2.vlan.change"

# Findings whose statements change nothing that forwards traffic.
QUIET = ("description", "system.time", "system.logging", "system.name", "system.snmp",
         "system.discovery")


@dataclass(frozen=True, order=True)
class Effect:
    kind: str
    target: str = ""      # neighbour address, interface, group, area of the configuration
    what: str = ""        # the keyword that changed
    vrf: str = ""         # a session's or group's VRF; "" for the default

    def __post_init__(self):
        if self.kind not in KINDS:
            raise ValueError(f"unknown effect kind '{self.kind}'")


# An interface's name in configuration or a neighbour table, told apart from a host name
# (`xr2`) by how the vendors name their ports, long or short.
INTERFACE_NAME = re.compile(
    r"^(?:(?:ge|xe|et|mge|fe)-\d|ae\d|ethernet-\d|(?:Ethernet|Eth?|GigabitEthernet|Gi|"
    r"TenGigE?|TenGigabitEthernet|Te|FastEthernet|Fa|HundredGigE?|Hu|FortyGigE?|Fo|"
    r"TwentyFiveGigE?|Twe|Port-[Cc]hannel|Po|Bundle-Ether|BE|Vlan|Tunnel|Tu|Serial|Se|"
    r"irb|reth)\d)[\w/.:-]*$")
_V4 = r"\d{1,3}(?:\.\d{1,3}){3}"
_PREFIX = re.compile(rf"\b({_V4})(?:/(\d{{1,2}})|[ ,]+({_V4}))?\b")
IGP_WORDS = {"metric": IGP_METRIC, "cost": IGP_METRIC, "passive": IGP_PASSIVE,
             "passive-interface": IGP_PASSIVE, "hello-interval": IGP_TIMERS,
             "dead-interval": IGP_TIMERS, "hello": IGP_TIMERS, "dead": IGP_TIMERS,
             "timers": IGP_TIMERS, "hold-time": IGP_TIMERS, "interface-type": IGP_ADJACENCY,
             "network-type": IGP_ADJACENCY, "network": IGP_ADJACENCY, "area": IGP_ADJACENCY,
             "level": IGP_ADJACENCY, "circuit-type": IGP_ADJACENCY, "mtu": IGP_ADJACENCY}
POLICY_WORDS = ("policy-statement", "route-map", "route-policy", "prefix-list", "prefix-set",
                "community-set", "as-path-set", "policy-definition", "community",
                "as-path", "community-list", "policy", "prefix")
_IGP_PROTOCOLS = ("ospf", "ospf3", "ospfv2", "ospfv3", "isis", "rip", "ripng", "eigrp")


def _words(text):
    """The words of a changed line in any vendor's form: `a[b]`, `a b`, `x = y`, `/`."""
    return [w for w in re.split(r"[\s\[\]=/;{}]+|(?<=\S) / ", text) if w] if text else []


def _static(sign, text):
    """A static route from a changed line: its prefix, with the next hop where the line
    gives one. A mask after the address (IOS) is turned into a length."""
    flat = text.replace("[", " ").replace("]", " ")
    # IOS XR keys a prefix by address and length: prefix[198.51.100.0,24].
    flat = re.sub(rf"\b({_V4}),(\d{{1,2}})\b", r"\1/\2", flat)
    found = _PREFIX.search(flat)
    if not found:
        return None
    address, length, mask = found.groups()
    try:
        if length is None and mask is not None:
            net = ipaddress.ip_network(f"{address}/{mask}", strict=False)
            rest = flat[found.end():]
        elif length is not None:
            net = ipaddress.ip_network(f"{address}/{length}", strict=False)
            rest = flat[found.end():]
        else:
            return None
    except ValueError:
        return None
    hop = re.search(rf"\b({_V4})\b", rest)
    if hop and hop.group(1) in (str(net.network_address), str(net.netmask)):
        hop = None                      # the route's own address or mask (IOS XR, IOS XE keys)
    target = f"{net} {hop.group(1)}" if hop else str(net)
    return Effect(STATIC, target, "added" if sign == "+" else "removed")


def _igp(sign, text):
    """The IGP on an interface, or the whole of it on the router, from a changed line."""
    words = [w for w in re.split(r"[\s\[\]=;{}]+", text) if w]
    at = next((i for i, w in enumerate(words) if w.lower() in _IGP_PROTOCOLS), None)
    after = words[at + 1:] if at is not None else words
    interface = next((w for w in after if INTERFACE_NAME.match(w)), None)
    if interface is None:
        if at is not None and any(w.lower() in _OVERLOAD_WORDS for w in after):
            # `overload active false` (SR Linux) and a timeout that has run out are off.
            off = (sign == "-") != ("false" in (w.lower() for w in after))
            return Effect(IGP_LINK, "", IGP_OVERLOAD_OFF if off else IGP_OVERLOAD)
        # `router ospf 1`, `protocols ospf`, `... protocols ospf instance main`: the IGP.
        rest = [w for w in after if w not in ("instance", "name", "process-id", "id",
                                              "router-id") and not w.isdigit()]
        if at is not None and len(rest) <= 1:
            return Effect(IGP_LINK, "", IGP_ADDED if sign == "+" else IGP_REMOVED)
        return None
    below = [w.lower() for w in after[after.index(interface) + 1:]]
    passive = "passive" in below or any(w.lower().startswith("passive") for w in after)
    if passive:
        return Effect(IGP_LINK, interface, IGP_PASSIVE if sign == "+" else IGP_ACTIVE)
    if any("auth" in w or "key" in w for w in below):
        return Effect(IGP_LINK, interface, IGP_ADJACENCY)
    for word in below:
        if word in IGP_WORDS:
            return Effect(IGP_LINK, interface, IGP_WORDS[word])
    if below and below[0] not in ("name", "interface-name"):
        return Effect(IGP_LINK, interface, below[0] if below[0] in (
            IGP_METRIC, IGP_TIMERS) else IGP_ADJACENCY)
    return Effect(IGP_LINK, interface, IGP_ADDED if sign == "+" else IGP_REMOVED)


def _policy(text):
    words = [w for w in re.split(r"[\s\[\]=;{}]+", text) if w]
    for i, word in enumerate(words[:-1]):
        if word in POLICY_WORDS and not words[i + 1].startswith(("+", "-")):
            name = words[i + 1]
            if name in ("prefixes", "seq") and i + 2 < len(words):
                name = words[i + 2]     # IOS XE native: prefix-list prefixes[NAME]
            if name in POLICY_WORDS or name in ("standard", "expanded", "ip", "ipv6"):
                continue
            if re.match(r"^[A-Za-z0-9_.:-]{1,64}$", name) and name not in (
                    "policy-definitions", "prefix-sets", "community-sets", "defined-sets",
                    "as-path-sets", "policy-definition"):
                return Effect(POLICY, name)
    return None


def placed(found, sign, finding, text):
    """A line's effects with a routing change placed where the line allows it (see
    routing_effect): what each platform's reader calls on every changed line."""
    if not finding.startswith("routing") or not any(e.kind == ROUTING for e in found):
        return found
    better = routing_effect(sign, finding, text)
    if better is None:
        return found
    return [better if e.kind == ROUTING else e for e in found]


def routing_effect(sign, finding, text):
    """A routing change placed where its line allows: a static route by its prefix, the
    IGP by its interface, a policy by its name; None where it cannot be placed."""
    if not text:
        return None
    if finding == "routing.static":
        return _static(sign, text)
    if finding == "routing.igp":
        return _igp(sign, text)
    if finding == "routing.policy":
        return _policy(text)
    return None


# Settings whose value says what a change is, and what a value may look like: a number,
# an address or prefix, or one of a few fixed words. Nothing else is taken as a value, so
# free text an agent writes (a description, a name) never is one.
VALUE_WORDS = {
    "metric": "metric", "cost": "metric", "local-preference": "local-preference",
    "local-pref": "local-preference", "med": "med", "preference": "preference",
    "weight": "weight", "priority": "priority", "prepend": "as-path prepend",
    "repeat-n": "as-path prepend count", "hello-interval": "hello-interval",
    "dead-interval": "dead-interval", "hold-time": "hold-time", "keepalive": "keepalive",
    "mtu": "mtu", "admin-state": "admin-state", "peer-as": "peer-as", "remote-as": "peer-as",
    "local-as": "local-as", "maximum-paths": "maximum-paths", "max-prefix": "maximum-prefix",
    "maximum-prefix": "maximum-prefix", "interface-type": "network-type",
    "network-type": "network-type", "cluster-id": "cluster-id", "router-id": "router-id",
    "next-hop": "next-hop", "area": "area", "level": "level"}
_VALUE = re.compile(rf"\d{{1,10}}|{_V4}(?:/\d{{1,2}})?|enable|disable|enabled|disabled|true|"
                    rf"false|up|down|point-to-point|broadcast|level-[12]|level-1-2")
_FILLER = ("value", "set", "operation", "as-number")
_FREE_TEXT = ("description", "comment", "annotate", "remark", "banner", "contact", "location",
              "authentication-key", "password", "secret", "key")
_PROTOCOLS = {"ospf": "ospf", "ospfv2": "ospf", "ospf3": "ospf", "ospfv3": "ospf",
              "isis": "isis", "bgp": "bgp"}


def values(diff, most=40):
    """The typed values in a diff, for telling a person what a change sets: [{change,
    setting, value, on, protocol}], each key only where it was found. `change` is "set"
    or "removed"; `on` is the interface or neighbour address the line is under; a value
    is a number, an address or one of a few fixed words (see _VALUE). A line whose form
    is not known gives nothing: this describes a change and judges nothing."""
    found, context = [], ""
    for line in diff.splitlines():
        bare = line.strip()
        if bare.startswith("[edit") and bare.endswith("]"):
            context = bare[5:-1]
            continue
        sign, _, rest = bare.partition(" ")
        change = {"+": "set", "insert": "set", "replace": "set", "-": "removed",
                  "delete": "removed"}.get(sign)
        if change is None or not rest:
            continue
        words = [w for w in re.split(r"[\s\[\]=;{}]+", f"{context} {rest}") if w and w != "/"]
        # What follows a word that takes free text is that text, whatever it looks like.
        free = next((i for i, w in enumerate(words) if w.lower() in _FREE_TEXT), len(words))
        words = words[:free]
        at = next((i for i in reversed(range(len(words)))
                   if words[i].lower() in VALUE_WORDS), None)
        if at is None:
            continue
        after = [w.strip('"\',') for w in words[at + 1:at + 4]]
        while after and after[0] in _FILLER:
            after = after[1:]
        value = after[0] if after and _VALUE.fullmatch(after[0]) else ""
        if change == "set" and not value:
            continue                    # set to something that is not a typed value
        before = words[:at]
        on = next((w for w in reversed(before) if INTERFACE_NAME.match(w)), "") or next(
            (w for w in reversed(before) if re.fullmatch(_V4, w)), "")
        protocol = next((_PROTOCOLS[w.lower()] for w in before
                         if w.lower() in _PROTOCOLS), "")
        one = {key: text for key, text in (
            ("change", change), ("setting", VALUE_WORDS[words[at].lower()]),
            ("value", value), ("on", on), ("protocol", protocol)) if text}
        if one not in found:
            found.append(one)
    return found[:most]


def peer_key(address, vrf=""):
    """How a BGP neighbour is named in what a router shows (its state), in what a change
    expects of it and in what an agent or a change file names: its address, and
    `@VRF` after it where the VRF is not the default (10.9.9.2@CUST). One word, so that
    `expected_down` can name it."""
    return f"{address}@{vrf}" if vrf and vrf != "default" else str(address)


def settle(effects):
    """The effects of one diff, once each, sorted. Where a session or link both goes down
    and is changed, going down is what counts; where one comes up, its settings reset
    nothing; an UNKNOWN or MANAGEMENT effect is kept
    whatever else is found."""
    found = set(effects)
    # The same session removed and made again (a remote-as replaced) starts again.
    for kind_down, kind_up, kind_reset in ((SESSION_DOWN, SESSION_UP, SESSION_RESET),
                                           (GROUP_DOWN, GROUP_UP, GROUP_RESET)):
        for e in [e for e in found if e.kind == kind_down and not e.what]:
            again = Effect(kind_up, e.target, vrf=e.vrf)
            if again in found:
                found -= {e, again}
                found.add(Effect(kind_reset, e.target, vrf=e.vrf))

    def key(e):
        return (e.kind.split(".")[0], e.target, e.vrf)

    down = {key(e) for e in found if e.kind in (SESSION_DOWN, LINK_DOWN, GROUP_DOWN)}
    gone = {e for e in found
            if e.kind in (SESSION_RESET, SESSION_UP, LINK_DISRUPTED, LINK_UP, GROUP_RESET,
                          GROUP_UP)
            and key(e) in down}
    # An interface added to or removed from the IGP: its settings there say nothing more.
    whole_igp = {e.target for e in found
                 if e.kind == IGP_LINK and e.what in (IGP_ADDED, IGP_REMOVED)}
    gone |= {e for e in found if e.kind == IGP_LINK and e.target in whole_igp
             and e.what not in (IGP_ADDED, IGP_REMOVED)}
    # The IGP added or removed as a whole: so is every interface in it.
    if "" in whole_igp:
        gone |= {e for e in found if e.kind == IGP_LINK and e.target}
    # A session or group that comes up is new: what is set inside it resets nothing.
    up = {key(e) for e in found if e.kind in (SESSION_UP, GROUP_UP)}
    gone |= {e for e in found if e.kind in (SESSION_RESET, GROUP_RESET) and key(e) in up}
    return tuple(sorted(found - gone))


# How a changed line stands to the thing it is under, for of_finding(): the thing as a
# whole (a neighbour, a group, an interface), its shutdown (a "+" shuts it down), a
# keyword that changes nothing that runs, an import or export policy, an address on an
# interface, or any other setting.
WHOLE, SHUT, QUIET_SETTING, POLICY, ADDRESS, SETTING = (
    "whole", "shut", "quiet", "policy", "address", "setting")


def of_finding(sign, finding, *, role=SETTING, interface=None, neighbor=None, group=None,
               keyword="", area="", vrf="", text=""):
    """The effects of one changed line, for a platform that has found its finding and
    what it is under: an interface name, a BGP neighbour address, or a BGP group ("" for
    BGP as a whole), and the VRF a neighbour or group is in ("" or "default" for the
    default). The vendor-neutral part of reading a diff; `area` names what an UNKNOWN or
    MANAGEMENT effect is about; `text` is the changed line, for a routing change to be
    placed (routing_effect)."""
    vrf = "" if vrf == "default" else vrf or ""
    if finding.startswith("lockout"):
        if finding == "lockout.filter":         # a filter can also stop transit traffic
            return [Effect(MANAGEMENT, area, finding), Effect(UNKNOWN, area)]
        return [Effect(MANAGEMENT, area, finding)]
    if finding == VLAN_ADD and not (interface is not None and role == WHOLE):
        return [Effect(NONE, "vlan")]
    if finding == "bgp" and (neighbor is not None or group is not None):
        if neighbor is not None:
            target, down, up, reset = neighbor, SESSION_DOWN, SESSION_UP, SESSION_RESET
        else:
            target, down, up, reset = group, GROUP_DOWN, GROUP_UP, GROUP_RESET
        if role == WHOLE:
            if neighbor is None and sign == "+":
                return []                       # a new group: its neighbours say what starts
            return [Effect(down if sign == "-" else up, target, vrf=vrf)]
        if role == SHUT:
            return [Effect(down if sign == "+" else up, target, "" if sign == "+" else
                           "shutdown", vrf)]
        if role == QUIET_SETTING:
            return [Effect(NONE, "bgp", keyword)]
        if role == POLICY:
            where = f"bgp {target}".strip() + (f" vrf {vrf}" if vrf else "")
            return [Effect(ROUTING, where, keyword)]
        return [Effect(reset, target, keyword, vrf)]
    if interface is not None:
        if finding == "description":
            return [Effect(NONE, "interface", "description")]
        if role == WHOLE or role == SHUT:
            down = (sign == "-") if role == WHOLE else (sign == "+")
            return [Effect(LINK_DOWN if down else LINK_UP, interface)]
        if role == ADDRESS:
            return [Effect(LINK_DISRUPTED, interface,
                           ADDRESS_ADDED if sign == "+" else ADDRESS_REMOVED)]
        return [Effect(LINK_DISRUPTED, interface, keyword)]
    if finding.startswith("routing"):
        placed = routing_effect(sign, finding, text)
        if placed:
            return [placed]
        return [Effect(ROUTING, finding.partition(".")[2] or "routing", keyword)]
    if finding in QUIET:
        return [Effect(NONE, finding.partition(".")[2] or finding)]
    if finding == "description":
        return [Effect(NONE, area or "description")]
    return [Effect(UNKNOWN, area)]
