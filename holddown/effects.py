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
ROUTING = "routing"                  # static routes, IGP, policy: paths may change
MANAGEMENT = "management"            # who can reach and log in to the router
NONE = "none"                        # nothing that forwards traffic (NTP, SNMP, names)
UNKNOWN = "unknown"

KINDS = (SESSION_DOWN, SESSION_UP, SESSION_RESET, GROUP_DOWN, GROUP_RESET, GROUP_UP,
         LINK_DOWN, LINK_UP, LINK_DISRUPTED, ROUTING, MANAGEMENT, NONE, UNKNOWN)

# The `what` of a LINK_DISRUPTED for an interface address: one added alongside the
# others changes nothing that runs; one removed stops what used it.
ADDRESS_ADDED, ADDRESS_REMOVED = "address added", "address removed"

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
               keyword="", area="", vrf=""):
    """The effects of one changed line, for a platform that has found its finding and
    what it is under: an interface name, a BGP neighbour address, or a BGP group ("" for
    BGP as a whole), and the VRF a neighbour or group is in ("" or "default" for the
    default). The vendor-neutral part of reading a diff; `area` names what an UNKNOWN or
    MANAGEMENT effect is about."""
    vrf = "" if vrf == "default" else vrf or ""
    if finding.startswith("lockout"):
        if finding == "lockout.filter":         # a filter can also stop transit traffic
            return [Effect(MANAGEMENT, area, finding), Effect(UNKNOWN, area)]
        return [Effect(MANAGEMENT, area, finding)]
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
        return [Effect(ROUTING, finding.partition(".")[2] or "routing", keyword)]
    if finding in QUIET:
        return [Effect(NONE, finding.partition(".")[2] or finding)]
    if finding == "description":
        return [Effect(NONE, area or "description")]
    return [Effect(UNKNOWN, area)]
