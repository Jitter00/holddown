"""Impact analysis: what a change does to the network, said in a few lines for an approver.

The effects each platform reads from a diff (holddown.effects) are placed on the topology
(holddown.topology): a BGP session on the link it runs over or the router it reaches by
loopback, a link by its ends. What is lost is then judged by what still connects with it
gone. Everything here is deterministic: the same diffs and topology give the same words,
which are computed once in the proxy from the router's own diff, stored with the request
and signed by the approver.

The verdict is the worst of:
    NONE        nothing that forwards traffic changes
    SHIFT       traffic may move to other paths and nothing goes down (an IGP metric)
    REDUNDANT   something goes down or flaps, and there is another path round it
    UNKNOWN     Holddown cannot tell (not in the topology, an unknown statement, routing policy)
    SERVICE     something goes down or flaps with no other path: sites or routers are cut off
What is up now, read from the routers at the dry run, is taken into account: a session
that is already down does not "go down", and a link that is already down is no path
round anything. Where it could not be read, everything counts as up.
A session in a VRF is placed on that VRF's interfaces and loopbacks in the topology.
"Another path" means a link the routers' IGP has an adjacency over (OSPF or IS-IS, read
at the dry run), or one that carries an Established BGP session of its own; a link of
the topology with neither carries nothing round anything else. Links the IGP has an
adjacency over that the topology file does not list are added to it, named as seen by
the IGP. On a router whose adjacencies could not be read, or that runs no IGP, every link
in the topology counts, as it did before. Approximation, said here so that nobody reads
more into the words: a path is a path whatever VRF it is in, and that routes for the
same destinations come in over it is not checked.
"""
import dataclasses
import re
from dataclasses import dataclass

from . import effects as fx
from . import policy_use
from .adapters import MOST_RECEIVED
from .topology import End, Link, _port, _short

NONE, SHIFT, REDUNDANT, UNKNOWN, SERVICE = "none", "shift", "redundant", "unknown", "service"
RANK = (NONE, SHIFT, REDUNDANT, UNKNOWN, SERVICE)
HEADLINE = {
    NONE: "No forwarding path impact.",
    SHIFT: "Traffic may shift; nothing is cut.",
    REDUNDANT: "Disruptive, with a redundant path.",
    UNKNOWN: "Impact not determined.",
    SERVICE: "Service impacting: no redundant path.",
}
QUIET_NAMES = {"vlan": "a new VLAN or tag", "time": "NTP", "snmp": "SNMP", "logging": "syslog",
               "name": "host and domain names", "discovery": "LLDP"}


@dataclass(frozen=True)
class Impact:
    verdict: str
    lines: tuple
    # For each line that says something is lost or cannot be told: the routers, addresses
    # and circuits it names, one tuple a line. An agent that names none of one line's in
    # what it says a change could affect has left that out (policy: impact_undeclared).
    touches: tuple = ()

    @property
    def headline(self):
        return HEADLINE[self.verdict]

    def record(self):
        """The form kept in an approval record and signed."""
        return {"verdict": self.verdict, "lines": list(self.lines),
                "touches": [list(names) for names in self.touches]}


ADDRESS_IN = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?![\d.])")


def names_in(line, topo):
    """The routers, circuits and addresses a line of the analysis names, in the order of
    the topology and then of the line."""
    known = [*(topo.sites if topo else ()),
             *(link.circuit for link in (topo.links if topo else ()) if link.circuit)]
    found = [name for name in known if re.search(
        rf"(?<![\w.-]){re.escape(name)}(?![\w-])", line)]
    return tuple(dict.fromkeys([*found, *ADDRESS_IN.findall(line)]))


def undeclared(impact_record, affected):
    """The lines of an analysis (its record) that name something lost or not determined,
    none of whose routers, circuits or addresses the agent's `affected` mentions."""
    said = " ".join(affected or ()).lower()
    lines = (impact_record or {}).get("lines") or []
    return [line for line, names in zip(lines, (impact_record or {}).get("touches") or [],
                                        strict=False)
            if names and not any(name.lower() in said for name in names)]


def _quiet_name(effect):
    if effect.target in ("interface", "bgp"):
        return f"{'BGP' if effect.target == 'bgp' else 'interface'} {effect.what}"
    return QUIET_NAMES.get(effect.target, effect.target)


def _pair(one, two):
    return f"{one}–{two}"


def _link_text(topo, link):
    a, b = topo.site(link.a.device), topo.site(link.b.device)
    ends = f"{link.a}–{link.b}"
    text = f"{link.circuit} ({ends})" if link.circuit else ends + (
        f" ({_pair(a, b)})" if a != b else "")
    return text + (" (seen by the IGP, not in the topology file)" if link.seen else "")


def _lost(topo, links, already=()):
    """Who loses whom with these links gone, besides the links already down (or that
    carry nothing): site pairs, else the routers at the ends of a link that no longer
    reach each other."""
    already = [link for link in already if link not in links]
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
# "igp" is {"interface neighbour": adjacent} (adapters.igp_key), OSPF and IS-IS together.
STATE_KINDS = {"bgp": "BGP sessions", "interfaces": "interfaces", "ospf": "OSPF neighbours",
               "igp": "IGP adjacencies"}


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


def _same_port(one, two):
    return _short(_port(one)) == _short(_port(two))


def igp_adjacencies(state, device):
    """[(interface, neighbour, adjacent)] a router showed at the dry run; None when its
    IGP adjacencies were not read."""
    shown = ((state or {}).get(device) or {}).get("igp")
    if shown is None:
        return None
    return [(*key.split(" ", 1), up) for key, up in sorted(shown.items()) if " " in key]


def _device_of(topo, neighbour):
    """The router an IGP neighbour is, by its system ID (a host name) or its router ID
    (a loopback in the topology); None when it is not in the topology."""
    if neighbour in topo.sites:
        return neighbour
    return topo.loopbacks.get(("", neighbour))


# An IS-IS system ID as a router shows it where it does not know the neighbour's name.
SYSTEM_ID = re.compile(r"[0-9A-Fa-f]{4}(\.[0-9A-Fa-f]{4}){2}")


def _igp_names(topo, state, device):
    """{adjacency key: text} for the approver: a neighbour shown by its bare IS-IS system ID
    also gets the name of the router the topology has at the other end of that interface.
    The ID stays, since it is what the router said and the name is what was recorded. No
    name where the topology or the router has more than one neighbour there."""
    shown = igp_adjacencies(state, device) or ()
    names = {}
    for interface, neighbour, _ in shown:
        if topo is None or not SYSTEM_ID.fullmatch(neighbour):
            continue
        far = {link.other(device).device for link in topo.links_on(device, interface)}
        here = {other for port, other, _ in shown if _same_port(port, interface)}
        if len(far) == 1 and len(here) == 1:
            names[f"{interface} {neighbour}"] = f"{interface} {far.pop()} ({neighbour})"
    return names


def igp_seen(topo, state):
    """Links the routers' IGP has an adjacency over that the topology does not list:
    (Link, ...) with seen=True. The far end's interface is the one its own router shows
    the adjacency on, or "?" where that router's adjacencies were not read."""
    found = {}
    for device in topo.sites:
        for interface, neighbour, up in igp_adjacencies(state, device) or ():
            far = _device_of(topo, neighbour)
            if not up or far is None or far == device or topo.links_on(device, interface):
                continue
            back = next((i for i, n, ok in igp_adjacencies(state, far) or ()
                         if _device_of(topo, n) == device), "?")
            key = frozenset(((device, _short(_port(interface))), (far, _short(_port(back)))))
            found.setdefault(key, Link(End(device, interface), End(far, back), seen=True))
    return tuple(found[key] for key in sorted(found, key=sorted))


def strangers(topo, state):
    """IGP neighbours that are not the router the topology has at the other end of the
    link: [text]. Only where the far port has an address, so that it is a router's end of
    the link: behind a switch the neighbour is another router, and rightly so. A neighbour
    the topology does not know is not told apart from one shown by another name."""
    found = []
    for device in state or {}:
        for interface, neighbour, up in igp_adjacencies(state, device) or ():
            here = _device_of(topo, neighbour)
            ends = [link.other(device) for link in topo.links_on(device, interface)
                    if not link.seen]
            routed = [end for end in ends if any(
                _same_port(port, end.interface) and held
                for port, held in (topo.addresses.get(end.device) or {}).items())]
            if up and here and here != device and ends and routed == ends \
                    and here not in {end.device for end in ends}:
                found.append(f"{device}: the IGP neighbour on {interface} is {here}, and the "
                             f"topology has {' and '.join(map(str, ends))} there")
    return found


def idle_links(topo, state, losing=()):
    """The links of the topology that carry nothing round anything else: on a router
    that runs an IGP neither end has an adjacency over it, and no Established BGP session
    runs over it but those in `losing` ((link, vrf) of the direct sessions the change
    takes down or resets, seen from either end). A dry run reads only the router it
    changes: a far end that was not read runs the IGP when a router that was read has an
    adjacency up to it, and an adjacency needs both ends, so the end that was read is
    enough. A link with an end on a router that runs no IGP, or that was not read and
    is not seen in the IGP, carries what it always did."""
    seen_in_igp = set()
    for device in topo.sites:
        for interface, neighbour, up in igp_adjacencies(state, device) or ():
            if up:                      # by its name, or by the link it is seen over
                seen_in_igp.add(_device_of(topo, neighbour))
                seen_in_igp.update(end.device for link in topo.links_on(device, interface)
                                   for end in link.ends())
    idle = []
    for link in topo.links:
        shown = [(end, igp_adjacencies(state, end.device)) for end in link.ends()]
        if any(seen == [] or (seen is None and end.device not in seen_in_igp)
               for end, seen in shown):
            continue                    # no IGP on that router, or not known to run one
        if all(seen is None for _, seen in shown):
            continue
        if any(up and _same_port(interface, end.interface)
               for end, seen in shown for interface, _, up in seen or ()):
            continue
        if any(up and (session := topo.session_for(end.device, *address_vrf(peer)))
               and session.link == link and (link, session.vrf) not in losing
               for end in link.ends()
               for peer, up in ((((state or {}).get(end.device) or {}).get("bgp") or {})
                                .items())):
            continue
        idle.append(link)
    return idle


def address_vrf(peer):
    address, _, vrf = str(peer).partition("@")
    return address, vrf


def group_members(state, router, e):
    """The neighbours a group effect takes with it, as the router showed them at the dry
    run: [address]; None when not known. BGP as a whole is every session the router
    showed in that VRF."""
    shown = (state or {}).get(router) or {}
    if not e.target:
        if shown.get("bgp") is None:
            return None
        return sorted(address for address, vrf in map(address_vrf, shown["bgp"])
                      if vrf == e.vrf)
    return ((shown.get("groups") or {}).get(fx.peer_key(e.target, e.vrf)))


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
        self.topo, self.lines, self.verdict, self.touches = topo, [], NONE, []
        self.state = state or {}
        self.losing_peers = {}          # router -> neighbour keys the change takes down
        if topo and state:
            seen = igp_seen(topo, state)
            if seen:
                self.topo = topo = dataclasses.replace(topo, links=topo.links + seen)
        self.already = down_links(topo, state)
        # Links that are up but carry nothing round anything else count as gone, except
        # where they are the links judged.
        self.idle = ([link for link in idle_links(topo, state) if link not in self.already]
                     if topo else [])

    def say(self, level, line):
        if line not in self.lines:      # two effects can read the same
            self.lines.append(line)
            self.touches.append(names_in(line, self.topo) if level != NONE else ())
        if RANK.index(level) > RANK.index(self.verdict):
            self.verdict = level

    def judge(self, links, what):
        """Say what happens to traffic when these links stop or flap."""
        if links and all(link in self.already for link in links):
            self.say(NONE, f"{what} It is already down: nothing more is lost.")
            return
        lost = _lost(self.topo, links, [*self.already, *self.idle])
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
    topo = an.topo                      # with the links the IGP shows that it does not list
    quiet, management, sessions, disrupted, removed, routing = {}, {}, [], {}, [], []
    started = []                        # sessions the change adds or starts again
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
            elif e.kind in (fx.IGP_LINK, fx.STATIC, fx.POLICY):
                routing.append((router, e))
            elif e.kind == fx.ROUTING:
                an.say(UNKNOWN, f"{router}: routing change ({e.target}): forwarding paths "
                                f"may change; impact not determined.")
            elif e.kind in (fx.GROUP_DOWN, fx.GROUP_RESET):
                whose = (f"in group {e.target}" if e.target else "of BGP") + _in_vrf(e)
                verb = "go down" if e.kind == fx.GROUP_DOWN else "flap"
                because = f" ({e.what} changed)" if e.what else ""
                members = group_members(an.state, router, e)
                if members is None:
                    an.say(UNKNOWN, f"{router}: every BGP session {whose} will {verb}"
                                    f"{because}; which sessions those are could not be "
                                    f"read, so the impact is not determined.")
                elif not members:
                    an.say(NONE, f"{router}: every BGP session {whose} will {verb}"
                                 f"{because}; it has none.")
                else:
                    an.say(NONE, f"{router}: every BGP session {whose} will {verb}"
                                 f"{because}: {', '.join(members)}.")
                    kind = fx.SESSION_DOWN if e.kind == fx.GROUP_DOWN else fx.SESSION_RESET
                    sessions += [(router, fx.Effect(kind, peer, e.what, e.vrf))
                                 for peer in members]
            elif e.kind == fx.GROUP_UP:
                whose = (f"in group {e.target}" if e.target else "of BGP") + _in_vrf(e)
                an.say(NONE, f"{router}: BGP sessions {whose} are started again "
                             f"(shutdown removed).")
            elif e.kind == fx.SESSION_UP and e.what == "shutdown":
                started.append((router, e))
                an.say(NONE, f"{router}: BGP session with {e.target}{_in_vrf(e)} is started "
                             f"again (shutdown removed).")
            elif e.kind == fx.SESSION_UP:
                started.append((router, e))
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
                    _unlisted(an, router, e.target, "goes down")
            elif e.kind == fx.LINK_DISRUPTED:
                disrupted.setdefault((router, e.target), set()).add(e.what)

    for (router, interface), whats in sorted(disrupted.items()):
        _disrupted(an, router, interface, whats, disrupted, removed)
    if removed:
        names = ", ".join(_link_text(topo, link) for link in removed)
        an.judge(removed, f"{names} will go down.")
    for router, e in routing:
        {fx.IGP_LINK: _igp, fx.STATIC: _static, fx.POLICY: _policy}[e.kind](
            an, router, e, removed)
    if sessions and topo and state:
        # Sessions that go down together: a link that is a path only by one of them is no
        # path round another.
        losing = {(session.link, session.vrf) for router, e in sessions
                  if (session := topo.session_for(router, e.target, e.vrf))
                  and session.link is not None}
        an.idle = [link for link in idle_links(topo, state, losing)
                   if link not in an.already and link not in removed]
    an.losing_peers = {}
    for router, e in sessions:
        an.losing_peers.setdefault(router, set()).add(fx.peer_key(e.target, e.vrf))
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
    an.lines, an.touches = _merged(an.lines, an.touches, {router for router, _ in changes})
    if state:
        an.lines += igp_lines(an, state)
        an.lines += state_lines(state, topo, _bearing(topo, sessions, started, removed,
                                                      disrupted))
    wrong = strangers(topo, state) if topo and state else []
    if wrong:
        an.lines += [f"{line}." for line in wrong]
        if an.verdict in (SHIFT, REDUNDANT):
            # The other path was found in a topology that is wrong here.
            an.verdict = UNKNOWN
            an.lines.append("The topology is not what the routers show, so whether there is "
                            "another path is not determined.")
    touches = an.touches + [()] * (len(an.lines) - len(an.touches))
    return Impact(an.verdict, tuple(an.lines), tuple(touches))


STATE = "Now on "       # how a line of state_lines starts


def _merged(lines, touches, routers):
    """Lines that say the same of several routers of the change, as one line each: a
    link's metric changed on both of its ends reads `a and b: ...` once. The names a
    line touches are those of the lines it stands for."""
    touches = [*touches, *[()] * (len(lines) - len(touches))]
    at, out, names, who = {}, [], [], []
    for line, touched in zip(lines, touches, strict=True):
        router, colon, rest = line.partition(": ")
        if not colon or router not in routers:
            out.append(line), names.append(touched), who.append(None)
        elif rest in at:
            who[at[rest]].append(router)
            names[at[rest]] = tuple(dict.fromkeys([*names[at[rest]], *touched]))
        else:
            at[rest] = len(out)
            out.append(rest), names.append(touched), who.append([router])
    for index, routers_of in enumerate(who):
        if routers_of:
            first = ", ".join(routers_of[:-1])
            out[index] = (f"{first} and {routers_of[-1]}" if first else routers_of[0]
                          ) + f": {out[index]}"
    return out, names


def effects_and_state(lines):
    """The lines of an analysis in two: what the change does, and what the routers showed
    at the dry run (without the words every such line starts with)."""
    return ([line for line in lines if not line.startswith(STATE)],
            [line[len(STATE):] for line in lines if line.startswith(STATE)])


def igp_lines(an, state):
    """What the analysis took from the IGP, for the approver: links it does not count as
    a path, links it found, and routers where it could not tell."""
    lines = []
    if an.idle:
        lines.append(f"Not a path round anything (no IGP adjacency or BGP session over "
                     f"it): {', '.join(_link_text(an.topo, link) for link in an.idle)}.")
    seen = [link for link in an.topo.links if link.seen] if an.topo else []
    if seen:
        lines.append(f"Counted as links: {', '.join(_link_text(an.topo, one) for one in seen)}.")
    unread = [router for router, shown in state.items()
              if "igp" in (shown or {}) and shown["igp"] is None]
    if unread:
        lines.append(f"IGP adjacencies not read on {', '.join(unread)}: every link of "
                     f"{'that router' if len(unread) == 1 else 'those routers'} in the "
                     f"topology counts as a path.")
    return lines


def _bearing(topo, sessions, started, removed, disrupted):
    """Whether a BGP session's state bears on this change, as a test of (router, neighbour
    key): the sessions it changes, and the others between the same two routers or over
    the links it changes (the paths it may leave or take away)."""
    changed = [*sessions, *started]
    keys = {(router, fx.peer_key(e.target, e.vrf)) for router, e in changed}
    pairs = set()
    if topo is not None:
        pairs = {frozenset((router, found.peer)) for router, e in changed
                 if (found := topo.session_for(router, e.target, e.vrf)) and found.peer}
        links = [*removed, *(link for router, interface in disrupted
                             for link in topo.links_on(router, interface))]
        pairs |= {frozenset(end.device for end in link.ends()) for link in links}

    def bears(router, key):
        if (router, key) in keys:
            return True
        address, _, vrf = key.partition("@")
        found = topo.session_for(router, address, vrf) if pairs else None
        return bool(found and found.peer and frozenset((router, found.peer)) in pairs)
    return bears


def state_lines(state, topo=None, bearing=None):
    """What the routers showed at the dry run that bears on the change, for the approver:
    its BGP sessions (`bearing`, see _bearing; every one when it is None), up or down,
    every IGP neighbour, and which of the router's interfaces in the topology are down (a
    router has many ports that carry nothing)."""
    lines = []
    for router, shown in state.items():
        said, unread = [], []
        for kind in ("bgp", "ospf", "igp"):
            if kind not in shown or (kind == "ospf" and shown.get("igp") is not None):
                continue
            if shown[kind] is None:
                unread.append(STATE_KINDS[kind])
                continue
            listed = {name: ok for name, ok in shown[kind].items()
                      if kind != "bgp" or bearing is None or bearing(router, name)}
            named = _igp_names(topo, state, router) if kind == "igp" else {}
            up = [named.get(name, name) for name, ok in sorted(listed.items()) if ok]
            down = [named.get(name, name) for name, ok in sorted(listed.items()) if not ok]
            name = {"bgp": "BGP", "ospf": "OSPF", "igp": "IGP"}[kind]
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
                if down:                # up is what they are expected to be
                    said.append(f"interfaces down: {', '.join(down)}")
        if unread:
            said.append(f"not read: {', '.join(unread)}")
        if said:
            lines.append(f"{STATE}{router}: {'; '.join(said)}.")
    return lines


def state_changes(before, now):
    """What was up at the dry run and is not now, for one router: [text]. A kind that
    cannot be read now is not compared here; what something that came up does is not a
    reason to ask again."""
    changed = []
    for kind, what in (("bgp", "BGP session"), ("ospf", "OSPF neighbour"),
                       ("igp", "IGP adjacency"), ("interfaces", "interface")):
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


def _unlisted(an, router, interface, what):
    """A change to an interface that is on no link the topology lists or the IGP shows:
    nothing where it is down now; where it is up and the router's IGP has no adjacency
    over it, an edge port, whose hosts or customers are not in the topology."""
    if interface_up(an.state, router, interface) is False:
        an.say(NONE, f"{router}: {interface} {what}; it is already down: nothing more is "
                     f"lost.")
        return
    shown = igp_adjacencies(an.state, router)
    if shown and an.topo and not any(_same_port(name, interface) for name, _, _ in shown):
        an.say(UNKNOWN, f"{router}: {interface} {what}; it is {_missing(an.topo)} and has "
                        f"no IGP adjacency: an edge port. What is behind it (hosts, a "
                        f"customer) is not in the topology, so the impact is not determined.")
        return
    an.say(UNKNOWN, f"{router}: {interface} {what}; it is {_missing(an.topo)}, so the "
                    f"impact is not determined.")


def _disrupted(an, router, interface, whats, disrupted, removed):
    topo = an.topo
    links = topo.links_on(router, interface) if topo else []
    changed = ", ".join(sorted(whats))
    if not links:
        if whats == {fx.ADDRESS_ADDED}:
            an.say(NONE, f"{router}: {interface}: address added alongside the others.")
        else:
            _unlisted(an, router, interface, f"{changed} changed")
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


def _igp(an, router, e, removed):
    """The IGP on an interface, or all of it on a router, added, removed or changed."""
    topo, what = an.topo, e.what
    if what in (fx.IGP_ADDED, fx.IGP_ACTIVE):
        where = f"on {e.target}" if e.target else ""
        an.say(NONE, f"{router}: the IGP is {'started' if what == fx.IGP_ADDED else 'made active'}"
                     f" {where}".rstrip() + ": adjacencies can come up; nothing is cut.")
        return
    if not e.target and what in (fx.IGP_OVERLOAD, fx.IGP_OVERLOAD_OFF):
        links = _igp_links_of(an, router) or []
        over = (f" over {', '.join(_link_text(topo, link) for link in links)}"
                if links else "")
        if what == fx.IGP_OVERLOAD:
            an.say(SHIFT, f"{router}: the IGP overload is set (the router is drained): other "
                          f"routers stop sending traffic through {router} where they have "
                          f"another path; its adjacencies{over} stay up; nothing is cut.")
        else:
            an.say(SHIFT, f"{router}: the IGP overload is removed (the router is put back): "
                          f"traffic may move back onto its links{over} while the IGP "
                          f"converges; nothing is cut.")
        return
    if not e.target:
        links = _igp_links_of(an, router)
        if links is None:
            an.say(UNKNOWN, f"{router}: the IGP is removed; its adjacencies could not be "
                            f"read, so the impact is not determined.")
        elif not links:
            an.say(NONE, f"{router}: the IGP is removed; it had no adjacency over a link.")
        else:
            names = ", ".join(_link_text(topo, link) for link in links)
            an.judge(links, f"{router}: the IGP is removed: its adjacencies over {names} "
                            f"go down.")
        return
    links = topo.links_on(router, e.target) if topo else []
    if not links:
        an.say(UNKNOWN, f"{router}: IGP on {e.target} ({what}); the interface is "
                        f"{_missing(topo)}, so the impact is not determined.")
        return
    link = links[0]
    if link in removed:
        return
    text = _link_text(topo, link)
    if what == fx.IGP_METRIC:
        an.say(SHIFT, f"{router}: IGP metric on {text} changes: traffic may move to "
                      f"other paths while the IGP converges; nothing is cut.")
    elif what == fx.IGP_TIMERS:
        an.judge([link], f"{router}: IGP timers on {text} change: the adjacency may flap.")
    elif what == fx.IGP_PASSIVE:
        an.judge([link], f"{router}: {e.target} is made passive: the IGP adjacency over "
                         f"{text} goes down.")
    elif what == fx.IGP_REMOVED:
        an.judge([link], f"{router}: {e.target} is taken out of the IGP: the adjacency "
                         f"over {text} goes down.")
    else:
        an.judge([link], f"{router}: IGP {what} on {text} changes: the adjacency stops "
                         f"until both ends agree.")


def _igp_links_of(an, router):
    """The links a router has an IGP adjacency over, as it showed them; None when not
    read."""
    shown = igp_adjacencies(an.state, router)
    if shown is None or not an.topo:
        return None
    links = []
    for interface, _, up in shown:
        for link in an.topo.links_on(router, interface):
            if up and link not in links:
                links.append(link)
    return links


def _static(an, router, e, removed):
    """A static route added or removed, with its next hop where the change gives one."""
    prefix, _, hop = e.target.partition(" ")
    via = f" via {hop}" if hop else ""
    if e.what == "added":
        link = an.topo.link_to_neighbor(router, hop) if an.topo and hop else None
        if link and link not in an.already and link not in removed:
            an.say(NONE, f"{router}: static route {prefix}{via} added: traffic for it goes "
                         f"over {_link_text(an.topo, link)}.")
        else:
            an.say(UNKNOWN, f"{router}: static route {prefix}{via} added: traffic for it "
                            f"moves to a next hop not on a link in the topology, so the "
                            f"impact is not determined.")
        return
    active = (((an.state.get(router) or {}).get("routes_for") or {}).get(prefix))
    if active is False:
        an.say(NONE, f"{router}: static route {prefix}{via} removed: the router had no "
                     f"route for it.")
    elif active and hop and hop not in active:
        an.say(NONE, f"{router}: static route {prefix}{via} removed: it was not the route "
                     f"in use (traffic goes via {', '.join(active)}).")
    else:
        an.say(UNKNOWN, f"{router}: static route {prefix}{via} removed: traffic for it "
                        f"stops unless another route covers it, so the impact is not "
                        f"determined.")


_KIND_WORDS = {"prefix-list": "prefix list", "prefix-set": "prefix set",
               "route-filter-list": "route filter list", "route-map": "route map"}
_USED_BY = {"redistribute": "redistribution", "igp": "the IGP",
            "other": "other parts of the configuration"}


def _listed(prefixes):
    return ", ".join(prefixes[:5]) + (f" and {len(prefixes) - 5} more"
                                     if len(prefixes) > 5 else "")


def _through(use):
    said = [f"group {use['group']}"] if use.get("group") else []
    if use.get("via"):
        said.append(f"through {', '.join(use['via'])}")
    if use.get("vrf"):
        said.append(f"vrf {use['vrf']}")
    return f" ({'; '.join(said)})" if said else ""


def _policy_use_line(routes, use, ranges):
    """What one BGP use of a changed policy carries, and how much of it the change can
    touch."""
    importing = use["direction"] == "import"
    where = (f"import from {use['peer']}" if importing else f"export to {use['peer']}")
    where += _through(use)
    key = fx.peer_key(use["peer"], use.get("vrf", ""))
    shown = ((routes or {}).get(use["direction"]) or {}).get(key)
    verb = "received there" if importing else "sent there"
    if isinstance(shown, int) and not isinstance(shown, bool):
        return f"{where}: {shown} prefixes {verb}, too many to read"
    if shown is None:
        return f"{where}: the prefixes {verb} were not read"
    if not shown:
        return f"{where}: no prefixes {verb}"
    if ranges is None:
        return (f"{where}: the {'prefix' if len(shown) == 1 else f'{len(shown)} prefixes'} "
                f"{verb} {'passes' if len(shown) == 1 else 'pass'} through it "
                f"({_listed(shown)})")
    hit = [prefix for prefix in shown if policy_use.within(prefix, ranges)]
    if not hit:
        return (f"{where}: none of the {len(shown)} prefixes {verb} falls within the "
                f"changed entries" if len(shown) > 1 else
                f"{where}: the prefix {verb} ({shown[0]}) is not within the changed entries")
    return (f"{where}: {len(hit)} of the {len(shown)} prefixes {verb} "
            f"{'falls' if len(hit) == 1 else 'fall'} within the changed entries "
            f"({_listed(hit)})")


def _policy(an, router, e, removed):
    """A routing policy, prefix list or route map changed: no impact where nothing uses
    it. Where something does: each BGP neighbour it is applied to, in which direction,
    and which of the prefixes received from or sent to that neighbour it can touch (for
    a prefix list or set, those within the entries the change touches; for a policy's
    own statements, every prefix that passes through it). What it will do to them is
    not worked out, nor what it starts to let through, so the impact stays undetermined."""
    shown = (an.state.get(router) or {})
    read = (shown.get("policies") or {}).get(e.target)
    if read is None:
        an.say(UNKNOWN, f"{router}: routing policy {e.target} changes; where it is used "
                        f"could not be read, so the impact is not determined.")
        return
    if isinstance(read, list):          # what a dry run kept before 2026-12-13
        uses = read
        if not uses:
            an.say(NONE, f"{router}: routing policy {e.target} changes; nothing uses it.")
        else:
            an.say(UNKNOWN, f"{router}: routing policy {e.target} changes; it is used by "
                            f"{', '.join(uses)}: the routes it matches may be accepted, "
                            f"refused or changed, so the impact is not determined.")
        return
    name = f"{_KIND_WORDS.get(read.get('kind'), 'routing policy')} {e.target}"
    uses, ranges = read.get("uses") or [], read.get("ranges")
    if read.get("kind") == "new":
        an.say(NONE, f"{router}: routing policy {e.target} is new; nothing uses it but "
                     f"this change.")
        return
    if not uses:
        an.say(NONE, f"{router}: {name} changes; nothing uses it.")
        return
    within = (f" (entries within {_listed(ranges)})" if ranges else
              " (not placed on its entries: every prefix that passes through it counts)"
              if read.get("kind") in policy_use.PREFIX_KINDS else "")
    parts = [_policy_use_line(shown.get("policy_routes"), use, ranges)
             for use in uses if use["kind"] == "bgp" and use["peer"]]
    others = sorted({_USED_BY.get(use["kind"], _USED_BY["other"]) for use in uses
                     if not (use["kind"] == "bgp" and use["peer"])})
    if others:
        parts.append(f"also used by {', '.join(others)}, which is not worked out")
    an.say(UNKNOWN, f"{router}: {name} changes{within}. " + ". ".join(
        part[0].upper() + part[1:] for part in parts) + ". The routes it matches may be "
        "accepted, refused or changed, and what it refuses or holds back now is not read, "
        "so the impact is not determined.")


def _too_many(an, router, e, what, sizes):
    """A session whose routes were not compared: too many, or not counted."""
    key = fx.peer_key(e.target, e.vrf)

    def said(size):
        return "an unknown number of" if size is None else f"{size:,}"
    others = [f"{peer} {said(size)}" for peer, size in sorted(sizes.items()) if peer != key]
    an.say(UNKNOWN, f"{what}: {said(sizes.get(key))} routes come in over it"
                    + (f"; the other Established sessions send {', '.join(others)}"
                       if others else "")
                    + f". More than {MOST_RECEIVED:,} routes from one session are not "
                      f"compared one by one, so the impact is not determined.")


def _routes(an, router, e, what, own, received):
    """Judge a session that goes down while its routers still reach each other by the
    routes it brings: each needs another Established session that sends it too."""
    losing = an.losing_peers.get(router, set())
    others = [prefixes for key, prefixes in received.items()
              if key not in losing and prefixes is not None
              and address_vrf(key)[1] == e.vrf]
    elsewhere = set().union(*others) if others else set()
    alone = [prefix for prefix in own if prefix not in elsewhere]
    if not own:
        an.say(NONE, f"{what}: {router} learns no routes over it.")
    elif not alone:
        routes = "route" if len(own) == 1 else f"{len(own)} routes"
        verb = "comes" if len(own) == 1 else "come"
        an.say(REDUNDANT, f"{what}: the {routes} {router} learns over it {verb} in over "
                          f"other sessions too.")
    else:
        shown = ", ".join(alone[:5]) + (f" and {len(alone) - 5} more" if len(alone) > 5
                                        else "")
        one = len(alone) == 1
        of = ("the route" if len(own) == 1 else f"1 of the {len(own)} routes") if one else \
            f"{len(alone)} of the {len(own)} routes"
        an.say(SERVICE, f"{what}: {of} {router} learns over it "
                        f"{'comes' if one else 'come'} in over no other session ({shown}); "
                        f"{'it is' if one else 'they are'} withdrawn while it is down, unless "
                        f"a less specific route covers {'it' if one else 'them'}.")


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
    if not topo.session_survives(session, [*removed, *an.already, *an.idle]):
        an.say(SERVICE, f"Multihop {name} ({e.target}) will {verb}{because}, and with the "
                        f"links above gone the two routers no longer reach each other.")
        return
    received = (an.state.get(router) or {}).get("received") or {}
    own = received.get(fx.peer_key(e.target, e.vrf))
    sizes = (an.state.get(router) or {}).get("received_counts")
    if own is None and sizes:
        _too_many(an, router, e, f"Multihop {name} ({e.target}) will {verb}{because}", sizes)
        return
    if own is not None:
        _routes(an, router, e, f"Multihop {name} ({e.target}) will {verb}{because}", own,
                received)
        return
    an.say(UNKNOWN, f"Multihop {name} ({e.target}) will {verb}{because}: routes learned "
                    f"over it are withdrawn until it is up again. Whether traffic has "
                    f"another way depends on other sessions: impact not determined.")
