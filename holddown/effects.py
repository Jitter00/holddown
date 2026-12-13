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

    def __post_init__(self):
        if self.kind not in KINDS:
            raise ValueError(f"unknown effect kind '{self.kind}'")


def settle(effects):
    """The effects of one diff, once each, sorted. Where a session or link both goes down
    and is changed, going down is what counts; where one comes up, its settings reset
    nothing; an UNKNOWN or MANAGEMENT effect is kept
    whatever else is found."""
    found = set(effects)
    down = {(e.kind.split(".")[0], e.target) for e in found
            if e.kind in (SESSION_DOWN, LINK_DOWN, GROUP_DOWN)}
    gone = {e for e in found
            if e.kind in (SESSION_RESET, SESSION_UP, LINK_DISRUPTED, LINK_UP, GROUP_RESET,
                          GROUP_UP)
            and (e.kind.split(".")[0], e.target) in down}
    # A session or group that comes up is new: what is set inside it resets nothing.
    up = {(e.kind.split(".")[0], e.target) for e in found if e.kind in (SESSION_UP, GROUP_UP)}
    gone |= {e for e in found if e.kind in (SESSION_RESET, GROUP_RESET)
             and (e.kind.split(".")[0], e.target) in up}
    return tuple(sorted(found - gone))
