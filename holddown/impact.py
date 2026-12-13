"""Impact analysis: what a change does to the network, said in a few lines for an approver.

The effects each platform reads from a diff (holddown.effects) are placed on the topology
(holddown.topology): a BGP session on the link it runs over or the router it reaches by
loopback, a link by its ends. What is lost is then judged by what still connects with it
gone. Everything here is deterministic: the same diffs and topology give the same words,
which are computed once in the proxy from the router's own diff, stored with the request
and signed by the approver.

The verdict is the worst of:
    NONE        nothing that forwards traffic changes
    REDUNDANT   something goes down or flaps, and there is another path round it
    UNKNOWN     Holddown cannot tell (not in the topology, an unknown statement, routing policy)
    SERVICE     something goes down or flaps with no other path: sites or routers are cut off
What is up now, read from the routers at the dry run, is taken into account: a session
that is already down does not "go down", and a link that is already down is no path
round anything. Where it could not be read, everything counts as up.
A session in a VRF is placed on that VRF's interfaces and loopbacks in the topology.
Approximations, said here so that nobody reads more into the words: "another path" means
another link in the topology, whatever VRF it is in, not that the IGP uses it, nor that
routes for the same destinations come in over it.
"""
import re
from dataclasses import dataclass

from . import effects as fx
from .topology import _port

NONE, REDUNDANT, UNKNOWN, SERVICE = "none", "redundant", "unknown", "service"
RANK = (NONE, REDUNDANT, UNKNOWN, SERVICE)
HEADLINE = {
    NONE: "No forwarding path impact.",
    REDUNDANT: "Disruptive, with a redundant path.",
    UNKNOWN: "Impact not determined.",
    SERVICE: "Service impacting: no redundant path.",
}
QUIET_NAMES = {"time": "NTP", "snmp": "SNMP", "logging": "syslog",
               "name": "host and domain names", "discovery": "LLDP"}


@dataclass(frozen=True)
class Impact:
    verdict: str
    lines: tuple

    @property
    def headline(self):
        return HEADLINE[self.verdict]

    def record(self):
        """The form kept in an approval record and signed."""
        return {"verdict": self.verdict, "lines": list(self.lines)}


def _quiet_name(effect):
    if effect.target in ("interface", "bgp"):
        return f"{'BGP' if effect.target == 'bgp' else 'interface'} {effect.what}"
    return QUIET_NAMES.get(effect.target, effect.target)


def _pair(one, two):
    return f"{one}–{two}"


def _link_text(topo, link):
    a, b = topo.site(link.a.device), topo.site(link.b.device)
    ends = f"{link.a}–{link.b}"
    return f"{link.circuit} ({ends})" if link.circuit else ends + (
        f" ({_pair(a, b)})" if a != b else "")


def _lost(topo, links, already=()):
    """Who loses whom with these links gone, besides the links already down: site pairs,
    else the routers at the ends of a link that no longer reach each other."""
    pairs = [_pair(*pair) for pair in topo.cut_off(links, base=already)]
    if not pairs:
        gone = [*already, *links]
        for link in links:
            if (not topo.reaches(link.a.device, link.b.device, gone)
                    and topo.reaches(link.a.device, link.b.device, already)):
                pairs.append(_pair(link.a.device, link.b.device))
    return sorted(set(pairs))


# What a router showed at the dry run: {router: {"bgp": {neighbour: Established},
# "interfaces": {name: up}, "ospf": {neighbour: adjacent}}}, a kind None where it could
# not be read.
STATE_KINDS = {"bgp": "BGP sessions", "interfaces": "interfaces", "ospf": "OSPF neighbours"}


def _short(name):
    """EOS shows interfaces by their short names: Ethernet1 is Et1."""
    return re.sub(r"^([A-Za-z]{2})[A-Za-z-]*(?=\d)", r"\1", name)


def interface_up(state, device, interface):
    """Whether an interface was up, from what its router showed; None when not known.
    Its own name first, then its port, then the short form of either."""
    shown = ((state or {}).get(device) or {}).get("interfaces") or {}
    for name in (interface, _port(interface), _short(interface), _short(_port(interface))):
        if name in shown:
            return shown[name]
    return None


def session_up(state, device, address, vrf=""):
    """Whether a BGP session was Established; None when not known."""
    return (((state or {}).get(device) or {}).get("bgp") or {}).get(fx.peer_key(address, vrf))


def _in_vrf(e):
    return f" in vrf {e.vrf}" if e.vrf else ""


def down_links(topo, state):
    """The links of the topology that are down now: one end's interface is down."""
    if not (topo and state):
        return []
    return [link for link in topo.links
            if any(interface_up(state, end.device, end.interface) is False
                   for end in link.ends())]


class _Analysis:
    def __init__(self, topo, state=None):
        self.topo, self.lines, self.verdict = topo, [], NONE
        self.state = state or {}
        self.already = down_links(topo, state)

    def say(self, level, line):
        if line not in self.lines:      # two effects can read the same
            self.lines.append(line)
        if RANK.index(level) > RANK.index(self.verdict):
            self.verdict = level

    def judge(self, links, what):
        """Say what happens to traffic when these links stop or flap."""
        if links and all(link in self.already for link in links):
            self.say(NONE, f"{what} It is already down: nothing more is lost.")
            return
        lost = _lost(self.topo, links, self.already)
        if lost:
            self.say(SERVICE, f"{what} No redundant path: {', '.join(lost)} lose "
                              f"connectivity while it is down.")
        else:
            self.say(REDUNDANT, f"{what} Traffic has another path.")


def analyse(topo, changes, state=None):
    """The Impact of a change: `changes` is [(router, effects)], one per router in commit
    order, with effects None where the platform cannot read them. `state` is what the
    routers showed at the dry run (see STATE_KINDS); without it everything counts as up."""
    an = _Analysis(topo, state)
    quiet, management, sessions, disrupted, removed = {}, {}, [], {}, []
    for router, found in changes:
        if found is None:
            an.say(UNKNOWN, f"{router}: Holddown cannot read what this platform's changes "
                            f"do: impact not determined.")
            continue
        for e in found:
            if e.kind == fx.NONE:
                quiet.setdefault(_quiet_name(e), []).append(router)
            elif e.kind == fx.MANAGEMENT:
                management.setdefault(router, []).append(e.target)
            elif e.kind == fx.UNKNOWN:
                an.say(UNKNOWN, f"{router}: change under `{e.target}`: impact not "
                                f"determined.")
            elif e.kind == fx.ROUTING:
                an.say(UNKNOWN, f"{router}: routing change ({e.target}): forwarding paths "
                                f"may change; impact not determined.")
            elif e.kind in (fx.GROUP_DOWN, fx.GROUP_RESET):
                whose = (f"in group {e.target}" if e.target else "of BGP") + _in_vrf(e)
                verb = "go down" if e.kind == fx.GROUP_DOWN else "flap"
                because = f" ({e.what} changed)" if e.what else ""
                an.say(UNKNOWN, f"{router}: every BGP session {whose} will {verb}{because}; "
                                f"which sessions those are is not in the topology, so the "
                                f"impact is not determined.")
            elif e.kind == fx.GROUP_UP:
                whose = (f"in group {e.target}" if e.target else "of BGP") + _in_vrf(e)
                an.say(NONE, f"{router}: BGP sessions {whose} are started again "
                             f"(shutdown removed).")
            elif e.kind == fx.SESSION_UP and e.what == "shutdown":
                an.say(NONE, f"{router}: BGP session with {e.target}{_in_vrf(e)} is started "
                             f"again (shutdown removed).")
            elif e.kind == fx.SESSION_UP:
                an.say(NONE, f"{router}: new BGP session with {e.target}{_in_vrf(e)}.")
            elif e.kind == fx.LINK_UP:
                an.say(NONE, f"{router}: {e.target} is enabled.")
            elif e.kind in (fx.SESSION_DOWN, fx.SESSION_RESET):
                sessions.append((router, e))
            elif e.kind == fx.LINK_DOWN:
                links = topo.links_on(router, e.target) if topo else []
                if links:
                    removed += [link for link in links if link not in removed]
                else:
                    an.say(UNKNOWN, f"{router}: {e.target} goes down; it is "
                                    f"{_missing(topo)}, so the impact is not determined.")
            elif e.kind == fx.LINK_DISRUPTED:
                disrupted.setdefault((router, e.target), set()).add(e.what)

    for (router, interface), whats in sorted(disrupted.items()):
        _disrupted(an, router, interface, whats, disrupted, removed)
    if removed:
        names = ", ".join(_link_text(topo, link) for link in removed)
        an.judge(removed, f"{names} will go down.")
    said = set()
    for router, e in sessions:
        session = topo.session_for(router, e.target, e.vrf) if topo else None
        # Both ends of one session changed in one change set: said once.
        key = session and (frozenset((router, session.peer)), session.link, session.vrf)
        if key and key in said:
            continue
        both = bool(key) and any(
            r == session.peer and (other := topo.session_for(r, o.target, o.vrf)) is not None
            and other.peer == router and other.link == session.link and other.vrf == e.vrf
            for r, o in sessions)
        said.add(key)
        _session(an, router, e, removed, session, both)
    for router, areas in management.items():
        an.say(NONE, f"{router}: management access ({', '.join(sorted(set(areas)))}) "
                     f"changes; no forwarding impact. The lockout rules apply.")
    if quiet:
        said = "; ".join(f"{name} on {', '.join(dict.fromkeys(routers))}"
                         for name, routers in sorted(quiet.items()))
        an.lines.append(f"{said}: no forwarding impact.")
    if not an.lines:
        an.lines.append("No change found.")
    if state:
        an.lines += state_lines(state, topo)
    return Impact(an.verdict, tuple(an.lines))


def state_lines(state, topo=None):
    """What the routers showed at the dry run, for the approver: every BGP session and
    OSPF neighbour, up or down, and which of the router's interfaces in the topology are
    down (a router has many ports that carry nothing)."""
    lines = []
    for router, shown in state.items():
        said, unread = [], []
        for kind in ("bgp", "ospf"):
            if kind not in shown:
                continue
            if shown[kind] is None:
                unread.append(STATE_KINDS[kind])
                continue
            up = sorted(name for name, ok in shown[kind].items() if ok)
            down = sorted(name for name, ok in shown[kind].items() if not ok)
            name = "BGP" if kind == "bgp" else "OSPF"
            if up:
                said.append(f"{name} up: {', '.join(up)}")
            if down:
                said.append(f"{name} already down: {', '.join(down)}")
        if "interfaces" in shown:
            if shown["interfaces"] is None:
                unread.append(STATE_KINDS["interfaces"])
            elif topo is not None:
                listed = sorted({end.interface for link in topo.links for end in link.ends()
                                 if end.device == router})
                down = [name for name in listed
                        if interface_up(state, router, name) is False]
                if down:
                    said.append(f"interfaces down: {', '.join(down)}")
                elif listed:
                    said.append(f"interfaces up: {', '.join(listed)}")
        if unread:
            said.append(f"not read: {', '.join(unread)}")
        if said:
            lines.append(f"Now on {router}: {'; '.join(said)}.")
    return lines


def state_changes(before, now):
    """What was up at the dry run and is not now, for one router: [text]. A kind that
    cannot be read now is not compared here; what something that came up does is not a
    reason to ask again."""
    changed = []
    for kind, what in (("bgp", "BGP session"), ("ospf", "OSPF neighbour"),
                       ("interfaces", "interface")):
        was, is_now = (before or {}).get(kind), (now or {}).get(kind)
        if not was or is_now is None:
            continue
        for name, up in sorted(was.items()):
            if up and not is_now.get(name, False):
                changed.append(f"{what} {name} was up and is "
                               f"{'down' if name in is_now else 'gone'} now")
    return changed


def _missing(topo):
    return "not in the topology" if topo else "not known: no topology is configured"


def _disrupted(an, router, interface, whats, disrupted, removed):
    topo = an.topo
    links = topo.links_on(router, interface) if topo else []
    changed = ", ".join(sorted(whats))
    if not links:
        if whats == {fx.ADDRESS_ADDED}:
            an.say(NONE, f"{router}: {interface}: address added alongside the others.")
        else:
            an.say(UNKNOWN, f"{router}: {interface}: {changed}; the interface is "
                            f"{_missing(topo)}, so the impact is not determined.")
        return
    link = links[0]
    if whats == {fx.ADDRESS_ADDED}:
        an.say(NONE, f"{router}: address added on {_link_text(topo, link)} alongside the "
                     f"others; no impact expected.")
        return
    far = link.other(router)
    far_whats = set().union(*(w for (r, i), w in disrupted.items()
                              if r == far.device and _port(i) == _port(far.interface)))
    if fx.ADDRESS_REMOVED in whats:
        if far_whats & {fx.ADDRESS_ADDED, fx.ADDRESS_REMOVED}:
            an.judge([link], f"Both ends of {_link_text(topo, link)} are readdressed in this "
                             f"change: it stops until both are committed.")
        elif link not in removed:
            an.say(NONE, f"{_link_text(topo, link)} is readdressed on {router} only: it "
                         f"stops carrying traffic.")
            removed.append(link)
        return
    an.judge([link], f"{router}: {changed} changed on {_link_text(topo, link)}: may "
                     f"disrupt it.")


def _session(an, router, e, removed, session, both=False):
    topo = an.topo
    verb = "go down" if e.kind == fx.SESSION_DOWN else "flap"
    because = (f" ({e.what} changed{' on both ends' if both else ''})" if e.what
               else " (changed on both ends)" if both else "")
    vrf = f" (vrf {e.vrf})" if e.vrf else ""
    if session_up(an.state, router, e.target, e.vrf) is False:
        peer = session.peer if session else e.target
        an.say(NONE, f"BGP session {router}–{peer}{vrf} is already down (not Established): "
                     f"this change{because} does not take it down.")
        return
    if session is None:
        where = f"{_missing(topo)} in vrf {e.vrf}" if e.vrf and topo else _missing(topo)
        an.say(UNKNOWN, f"{router}: BGP session with {e.target}{_in_vrf(e)} will "
                        f"{verb}{because}; the peer is {where}, so the impact is not "
                        f"determined.")
        return
    name = f"BGP session {router}–{session.peer}{vrf}"
    if not session.multihop:
        if session.link in removed:
            an.say(NONE, f"{name} goes down with its link.")
            return
        an.judge([session.link], f"{name} over {_link_text(topo, session.link)} will "
                                 f"{verb}{because}.")
        return
    if not topo.session_survives(session, [*removed, *an.already]):
        an.say(SERVICE, f"Multihop {name} ({e.target}) will {verb}{because}, and with the "
                        f"links above gone the two routers no longer reach each other.")
        return
    an.say(UNKNOWN, f"Multihop {name} ({e.target}) will {verb}{because}: routes learned "
                    f"over it are withdrawn until it is up again. Whether traffic has "
                    f"another way depends on other sessions: impact not determined.")
