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
Approximations, said here so that nobody reads more into the words: "another path" means
another link in the topology, not that the IGP uses it, nor that routes for the same
destinations come in over it.
"""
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


def _lost(topo, links):
    """Who loses whom with these links gone: site pairs, else the routers at the ends of
    a link that no longer reach each other."""
    pairs = [_pair(*pair) for pair in topo.cut_off(links)]
    if not pairs:
        for link in links:
            if not topo.reaches(link.a.device, link.b.device, links):
                pairs.append(_pair(link.a.device, link.b.device))
    return sorted(set(pairs))


class _Analysis:
    def __init__(self, topo):
        self.topo, self.lines, self.verdict = topo, [], NONE

    def say(self, level, line):
        if line not in self.lines:      # two effects can read the same
            self.lines.append(line)
        if RANK.index(level) > RANK.index(self.verdict):
            self.verdict = level

    def judge(self, links, what):
        """Say what happens to traffic when these links stop or flap."""
        lost = _lost(self.topo, links)
        if lost:
            self.say(SERVICE, f"{what} No redundant path: {', '.join(lost)} lose "
                              f"connectivity while it is down.")
        else:
            self.say(REDUNDANT, f"{what} Traffic has another path.")


def analyse(topo, changes):
    """The Impact of a change: `changes` is [(router, effects)], one per router in commit
    order, with effects None where the platform cannot read them."""
    an = _Analysis(topo)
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
                whose = f"in group {e.target}" if e.target else "of BGP"
                verb = "go down" if e.kind == fx.GROUP_DOWN else "flap"
                because = f" ({e.what} changed)" if e.what else ""
                an.say(UNKNOWN, f"{router}: every BGP session {whose} will {verb}{because}; "
                                f"which sessions those are is not in the topology, so the "
                                f"impact is not determined.")
            elif e.kind == fx.GROUP_UP:
                whose = f"in group {e.target}" if e.target else "of BGP"
                an.say(NONE, f"{router}: BGP sessions {whose} are started again "
                             f"(shutdown removed).")
            elif e.kind == fx.SESSION_UP and e.what == "shutdown":
                an.say(NONE, f"{router}: BGP session with {e.target} is started again "
                             f"(shutdown removed).")
            elif e.kind == fx.SESSION_UP:
                an.say(NONE, f"{router}: new BGP session with {e.target}.")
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
        session = topo.session_for(router, e.target) if topo else None
        # Both ends of one session changed in one change set: said once.
        key = session and (frozenset((router, session.peer)), session.link)
        if key and key in said:
            continue
        both = bool(key) and any(
            r == session.peer and (other := topo.session_for(r, o.target)) is not None
            and other.peer == router and other.link == session.link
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
    return Impact(an.verdict, tuple(an.lines))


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
    if session is None:
        an.say(UNKNOWN, f"{router}: BGP session with {e.target} will {verb}{because}; the "
                        f"peer is {_missing(topo)}, so the impact is not determined.")
        return
    name = f"BGP session {router}–{session.peer}"
    if not session.multihop:
        if session.link in removed:
            an.say(NONE, f"{name} goes down with its link.")
            return
        an.judge([session.link], f"{name} over {_link_text(topo, session.link)} will "
                                 f"{verb}{because}.")
        return
    if not topo.session_survives(session, removed):
        an.say(SERVICE, f"Multihop {name} ({e.target}) will {verb}{because}, and with the "
                        f"links above gone the two routers no longer reach each other.")
        return
    an.say(UNKNOWN, f"Multihop {name} ({e.target}) will {verb}{because}: routes learned "
                    f"over it are withdrawn until it is up again. Whether traffic has "
                    f"another way depends on other sessions: impact not determined.")
