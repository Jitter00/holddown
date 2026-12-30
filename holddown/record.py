"""Holddown's own tools for the source of truth: free prefixes and VLANs, a reservation, what
a change set takes out of service, and a record that is wrong.

The agent asks for things by the names the policy and the routers give them. Which object is
written, and with what value, is worked out here and in holddown/writes.py. The proxy makes
one Record (holddown/proxy.py) and gives it what it reads routers and refuses calls with.
"""
import asyncio
import hashlib
import ipaddress
import json
import re
import time
from dataclasses import dataclass

from mcp import types

from . import facts, impact, ledger
from . import policy as pol
from . import state as st
from . import writes as wr
from .effects import INTERFACE_NAME
from .notify import _plain

FREE, RESERVE = "holddown_free", "holddown_reserve"
COMPARE, CHANGE = "holddown_compare_record", "holddown_change_record"
NAMES = (FREE, RESERVE, COMPARE, CHANGE)
FINDING = "record"      # what an approval request for the record alone is of
ROUTERS = 10            # routers one comparison reads
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.:/-]{0,59}")


@dataclass
class Difference:
    router: str
    text: str
    kind: str = ""          # "cable", "address", "gone", "description"; "": told only
    port: str = ""
    value: tuple = ()

    @property
    def id(self):
        """The name of this very difference: another one gets another, so what is corrected
        is what was reported."""
        said = json.dumps([self.router, self.text, self.kind, self.port, self.value])
        return f"{self.router}/{hashlib.sha256(said.encode()).hexdigest()[:8]}"


def pairs(ends, routers=None):
    """[(router, interface)] from ["router:interface"], or None where that is not what it
    is, or a router is not one of `routers`."""
    found = [tuple(end.split(":", 1)) if isinstance(end, str) else ()
             for end in (ends if isinstance(ends, list) else [None])]
    if not 0 < len(found) <= wr.MOST or not all(
            len(pair) == 2 and all(pair) and (routers is None or pair[0] in routers)
            for pair in found):
        return None
    return found


def split_vlans(names):
    """(link ends, [(group, VLAN id)]) from names of which some are vlan:GROUP:ID."""
    ends, vlans = [], []
    for name in names if isinstance(names, list) else [None]:
        found = re.fullmatch(r"vlan:([^:]+):(\d{1,4})", name) if isinstance(name, str) else None
        if found:
            vlans.append((found[1], int(found[2])))
        else:
            ends.append(name)
    return ends, vlans


def mentions(text, address):
    """Whether a configuration has this address in it, whatever for."""
    if ":" in address:
        return re.search(rf"(?<![\w:]){re.escape(address.lower())}(?![\w:])",
                         text.lower()) is not None
    return re.search(rf"(?<![\d.]){re.escape(address)}(?!\d|\.\d)", text) is not None


def has_vlan(text, vid):
    """Whether a line about VLANs has this id."""
    return any("vlan" in line.lower() and re.search(rf"(?<![\d.]){vid}(?![\d.])", line)
               for line in text.splitlines())


def added(diff):
    """The lines of a diff that add something."""
    return [line for line in map(str.strip, diff.splitlines())
            if line and not line.startswith(("-", "delete "))]


def differs(items, members, pools):
    """How the diffs of a set differ from what was reserved for it: [text]. `items` are the
    reservation's, `members` [(router, diff)], `pools` the networks of the policy's pools.
    Told to the approver and the agent; nothing is refused for it."""
    addresses = {item["ends"][0]: item["on"]["name"] for item in items
                 if item["type"] == wr.ADDRESS}
    networks = [ipaddress.ip_network(item["ends"][0]) for item in items
                if item["type"] == wr.PREFIX]
    vlans = [item["name"].split()[1] for item in items if item["type"] == wr.VLAN]
    ours = {str(ipaddress.ip_interface(one).ip): one for one in addresses}
    watched = [*networks, *map(ipaddress.ip_network, pools)]
    said, diffs = [], dict(members)
    for address, end in addresses.items():
        router = end.split(":", 1)[0]
        if router in diffs and not mentions("\n".join(added(diffs[router])),
                                            address.split("/")[0]):
            said.append(f"{router}: its diff does not have {address}, which is reserved for "
                        f"{end}")
    for router, diff in members:
        lines = added(diff)
        for word in dict.fromkeys(re.split(r"[\s\[\]=;,{}()\"']+", " ".join(lines))):
            try:
                one = ipaddress.ip_interface(word)
            except ValueError:
                continue
            if "." not in word and ":" not in word:
                continue                        # a bare number reads as an address too
            held = ours.get(str(one.ip))
            if held:
                if "/" in word and str(one) != held and one.network.prefixlen != \
                        one.network.max_prefixlen:
                    said.append(f"{router}: its diff has {one}, and {held} is reserved")
            elif not any(one.version == net.version and one.network.subnet_of(net)
                         for net in networks) and any(
                    one.ip in net for net in watched if net.version == one.version):
                said.append(f"{router}: its diff has {word}, which is in a pool and is not "
                            f"reserved for this set")
        said += [f"{router}: its diff does not have VLAN {vid}, which is reserved"
                 for vid in vlans if not has_vlan("\n".join(lines), vid)]
    return said


class Record:
    """The tools, for one proxy. `refuse` ends a call with a refusal, `shown` gives the
    output of a show command, `igp_now` a router's IGP adjacencies, and `gate` turns a
    verdict and a plan into an approval request or its answer."""

    def __init__(self, policy, session, refuse, shown, igp_now, gate):
        self.policy, self.session, self.refuse = policy, session, refuse
        self.shown, self.igp_now, self.gate = shown, igp_now, gate

    @property
    def writes(self):
        return self.policy.writes

    # -- what the agent is offered -----------------------------------------------------

    def tools(self):
        if self.writes is None:
            return []
        word = {"type": "string"}
        ends = {"type": "array", "maxItems": 2, "items": word}
        where = self.writes.source
        listed = []
        if self.writes.reserves:
            pools = {**({"pool": {"type": "string", "enum": sorted(self.writes.prefixes)}}
                        if self.writes.prefixes else {}),
                     **({"vlans": {"type": "string", "enum": sorted(self.writes.vlans)}}
                        if self.writes.vlans else {})}
            listed += [
                types.Tool(
                    name=FREE,
                    description=(
                        f"What is free in a pool of {where}: the next prefixes of a prefix "
                        f"pool, or the next VLAN ids. Only a look: nothing is held for you. "
                        f"{RESERVE} takes the next free one, which may be another by then."),
                    inputSchema={"type": "object", "required": ["pool"], "properties": {
                        "pool": {"type": "string", "enum": sorted(
                            [*self.writes.prefixes, *self.writes.vlans])}}}),
                types.Tool(
                    name=RESERVE,
                    description=(
                        f"Reserve in {where} what a new link, BGP peer, VLAN or customer "
                        f"needs, before you write its configuration. {where} picks the next "
                        f"free prefix and VLAN id. Then use exactly what the reply says in "
                        f"the configuration, and give the reservation's id as `reservation` "
                        f"to {pol.SET_TOOL}: a human approves it together with the set, and "
                        f"it becomes active once the set is confirmed. It is given back when "
                        f"the set is denied or rolled back, and after "
                        f"{self.writes.hold // 3600} hours. Give it back yourself with "
                        f"`give_back` when you no longer need it."),
                    inputSchema={"type": "object", "properties": {
                        **pools,
                        "ends": {**ends, "description":
                                 f"One or two interfaces, each router:interface as {where} "
                                 f"names them. Each gets an address out of the prefix."},
                        "cable": {"type": "boolean", "description":
                                  "Also record a planned cable between the two ends."},
                        "name": {"type": "string", "description":
                                 "What it is for, such as a customer or a VLAN's name. "
                                 "Needed without `ends`."},
                        **({"vrf": {"type": "string", "description":
                                    "The name of a new VRF, recorded with the rest."}}),
                        "give_back": {"type": "string", "description":
                                      "The id of a reservation of yours to give back, and "
                                      "nothing else."}}})]
        listed += [
            types.Tool(
                name=COMPARE,
                description=(
                    f"Compare routers with what {where} has of them: cables against the LLDP "
                    f"and CDP neighbours, interface addresses and descriptions against the running "
                    f"configuration, and the topology against the IGP neighbours. It writes "
                    f"nothing. Each difference that can be corrected has an id for "
                    f"{CHANGE}."),
                inputSchema={"type": "object", "required": ["routers"], "properties": {
                    "routers": {"type": "array", "minItems": 1, "maxItems": ROUTERS,
                                "items": word}}}),
            types.Tool(
                name=CHANGE,
                description=(
                    f"Change {where} alone, with no change on a router. A human approves it. "
                    f"Give one of `correct`: ids of differences that {COMPARE} reported, "
                    f"where the router is right; Holddown reads the routers again first. "
                    f"`retire`: links that no router uses any more, to be marked as out of "
                    f"service. `remove`: links that have been out of service for "
                    f"{self.writes.remove_after} days, to be deleted and their addresses "
                    f"freed. A link is one end of it, router:interface; a VLAN is "
                    f"vlan:GROUP:ID."),
                inputSchema={"type": "object", "required": [pol.REASON], "properties": {
                    **{name: {"type": "array", "minItems": 1, "maxItems": wr.MOST,
                              "items": word} for name in ("correct", "retire", "remove")},
                    pol.REASON: {"type": "string", "description": pol.REASON_HELP}}})]
        return listed

    def set_properties(self):
        """What the change set tool takes besides, for the source of truth."""
        if self.writes is None:
            return {}
        where = self.writes.source
        return {
            **({"reservation": {
                "type": "string",
                "description": f"The id of a reservation made with {RESERVE} that this set "
                               f"uses. It becomes active in {where} once the set is "
                               f"confirmed. A human always approves such a set."}}
               if self.writes.reserves else {}),
            "retires": {
                "type": "array", "maxItems": wr.MOST, "items": {"type": "string"},
                "description": f"Links that this set takes out of service, each by one end on "
                               f"a router of the set (router:interface), or VLANs "
                               f"(vlan:GROUP:ID). Before the confirm Holddown checks that "
                               f"no router uses their addresses or has an IGP neighbour "
                               f"there; after it, it marks them as out of service in "
                               f"{where}. A human always approves such a set."}}

    def handlers(self):
        return {FREE: self.free, RESERVE: self.reserve, COMPARE: self.compare,
                CHANGE: self.change}

    # -- help ----------------------------------------------------------------------------

    def _needs(self, name, reserves=False):
        if self.writes is None or reserves and not self.writes.reserves:
            self.refuse(name, "bad-argument",
                        "This policy has no `writes` section for that, so Holddown changes "
                        "nothing in a source of truth. Tell the human that the record is "
                        "theirs to update.")

    async def _source(self, name, routers, call, *args):
        """Ask the source, and refuse the call when it cannot be asked or says no."""
        try:
            return await asyncio.to_thread(call, *args)
        except wr.NotPlanned as problem:
            self.refuse(name, "not-planned", f"That cannot be done: {problem}. Nothing was "
                                             f"committed. Tell the human.", routers)
        except Exception as error:      # noqa: BLE001  it is down, or answers badly
            self.refuse(name, "source-unavailable",
                        f"Holddown could not ask {self.writes.source} "
                        f"({type(error).__name__}: {error}). Nothing was committed. Tell the "
                        f"human.", routers)

    def _known(self, router):
        """Whether this is a router Holddown reads: one the inventory or the policy has."""
        listed = (self.policy.inventory.facts if self.policy.inventory is not None
                  else {**self.policy.devices, **self.policy.platforms})
        return router in listed and self.policy.adapter_for(router) is not None

    @staticmethod
    def _reply(text):
        return [types.TextContent(type="text", text=text)]

    # -- free and reserve ----------------------------------------------------------------

    async def free(self, name, args):
        self._needs(name, True)
        pool = args.get("pool")
        if set(args) != {"pool"} or not isinstance(pool, str) or pool not in {
                **self.writes.prefixes, **self.writes.vlans}:
            self.refuse(name, "bad-argument", f"{name} takes `pool`, one of "
                        f"{', '.join([*self.writes.prefixes, *self.writes.vlans])}.")
        found = await self._source(name, [], self.writes.available, pool)
        what = "VLAN ids" if pool in self.writes.vlans else "prefixes"
        return self._reply(
            f"Free {what} in {pool}, the next ones first: {', '.join(found)}. None is held "
            f"for you: {RESERVE} reserves the next one." if found else
            f"Holddown found no free {what} in {pool}. Tell the human.")

    def _wanted(self, name, args):
        """What a reservation is asked for, checked."""
        def bad(why):
            self.refuse(name, "bad-argument", why)
        if not set(args) <= {"pool", "vlans", "ends", "cable", "name", "vrf"}:
            bad(f"{name} takes `pool`, `vlans`, `ends`, `cable`, `name` and `vrf`, or "
                f"`give_back` alone.")
        pool, vlans = args.get("pool") or "", args.get("vlans") or ""
        if (pool and pool not in self.writes.prefixes) or (
                vlans and vlans not in self.writes.vlans):
            bad("The policy has no such pool. Prefixes: "
                f"{', '.join(self.writes.prefixes) or 'none'}; VLANs: "
                f"{', '.join(self.writes.vlans) or 'none'}.")
        ends = pairs(args["ends"]) if args.get("ends") else []
        if ends is None or len(ends) > 2 or len(set(ends)) != len(ends):
            bad("`ends` is one or two interfaces, each as router:interface.")
        strangers = [router for router, _ in ends if self.policy.adapter_for(router) is None]
        if len(strangers) == len(ends) and ends:
            bad(f"Holddown guards none of {', '.join(strangers)}.")
        for key in ("name", "vrf"):
            if args.get(key) and not (isinstance(args[key], str) and NAME.fullmatch(args[key])):
                bad(f"`{key}` is 60 characters at most: letters, digits, spaces and _ . : / -")
        cable = args.get("cable") or False
        if not isinstance(cable, bool) or cable and len(ends) != 2:
            bad("`cable` is true or false, and goes with two `ends`.")
        if not (pool or vlans or cable):
            bad("Say what to reserve: a `pool`, `vlans`, or a `cable`.")
        if ends and not (pool or cable) or not (ends or args.get("name")):
            bad("`ends` go with a `pool` or a `cable`; without them, `name` says what the "
                "reservation is for.")
        return {"pool": pool, "vlans": vlans, "ends": ends, "cable": cable,
                "name": args.get("name") or "", "vrf": args.get("vrf") or ""}

    def _mine(self, name, key):
        """A reservation of this person's agent that no commit has used."""
        entry = ledger.read(key)
        if (entry is None or not entry.until or entry.user != self.session.user
                or entry.scope != self.policy.scope or entry.source != self.writes.source):
            self.refuse(name, "no-such-reservation",
                        f"Holddown has no reservation '{_plain(key, 20)}' of this agent. It "
                        f"was used or given back, or its time ran out. Make a new one with "
                        f"{RESERVE}.")
        if entry.began:
            self.refuse(name, "reservation-used",
                        f"Reservation {entry.id} belongs to change set {entry.change_set}, "
                        f"which is being committed or was.")
        return entry

    async def reserve(self, name, args):
        self._needs(name, True)
        if "give_back" in args:
            if set(args) != {"give_back"}:
                self.refuse(name, "bad-argument", "`give_back` stands alone.")
            entry = self._mine(name, args["give_back"])
            why = "the agent gave it back"
            done = await ledger.give_back(self.session, self.writes, entry, why)
            return self._reply(
                f"Reservation {entry.id} is given back." if done else
                f"Holddown could not delete all of reservation {entry.id} in "
                f"{self.writes.source}. It lapses by itself later. Tell the human.")
        wanted = self._wanted(name, args)
        held = [one for one in ledger.entries(self.policy.scope)
                if one.until and one.user == self.session.user and not one.began]
        if len(held) >= self.writes.most:
            self.refuse(name, "too-many-reservations",
                        f"This agent holds {len(held)} reservations already "
                        f"({', '.join(one.id for one in held)}). Use them or give them back.")
        entry = ledger.Entry(self.policy.scope, self.writes.source, self.session.user)
        entry.until = entry.at + self.writes.hold
        ledger.add(entry)

        def make():
            # Each object is on record before the next is asked for: what a proxy that is
            # stopped here has made is given back when its time runs out.
            for item in self.writes.reserve(wanted, entry.id):
                if ledger.change(entry.id,
                                 lambda one, item=item: one.made.append(item)) is None:
                    self.writes.give_back(item, entry.id)   # the call was cancelled
                    return
        routers = [router for router, _ in wanted["ends"]]
        try:
            await self._source(name, routers, make)
        except BaseException:
            await asyncio.shield(ledger.give_back(
                self.session, self.writes, ledger.read(entry.id), "it could not be completed"))
            raise
        entry = ledger.read(entry.id)
        st.audit("reserved", reservation=entry.id, source=entry.source,
                 routers=routers, items=[item["name"] for item in entry.made])
        lines = [f"- {item['name']}" + (f" for {item['on']['name']}" if item.get("on") else "")
                 + (" (recorded after the confirm)" if not item["old"] else "")
                 for item in entry.made]
        return self._reply(
            f"Reservation {entry.id} in {entry.source}:\n" + "\n".join(lines)
            + f"\nUse exactly these in the configuration and make the set with {pol.SET_TOOL}, "
              f"`reservation`: \"{entry.id}\". It is held for {self.writes.hold // 3600} "
              f"hours.")

    # -- a change set ----------------------------------------------------------------------

    async def for_set(self, name, reservation, retires, routers):
        """What a set does to the record besides the links it brings up, as fields of the
        ChangeSet: the items, what nothing may use any more, and notes for the approver."""
        items, notes, clears = [], [], {}
        if reservation is not None or retires is not None:
            self._needs(name, reservation is not None)
        if reservation is not None:
            entry = self._mine(name, reservation)
            items += entry.made
            ends = [item["on"]["name"] for item in items if item.get("on")]
            if ends and not {end.split(":", 1)[0] for end in ends} & set(routers):
                self.refuse(name, "bad-argument",
                            f"Reservation {entry.id} is for {', '.join(ends)}, and none of "
                            f"those routers is in the set.", routers)
        if retires is not None:
            ends, vlans = split_vlans(retires)
            ends = pairs(ends, routers) if ends or not vlans else []
            if ends is None or len(ends) + len(vlans) > wr.MOST:
                self.refuse(name, "bad-argument",
                            f"`retires` is a list of 1 to {wr.MOST} links, each as "
                            f"router:interface on a router of the set, or vlan:GROUP:ID.",
                            routers)
            found, left, clears = await self._source(
                name, routers, self.writes.out_of_service, ends, vlans)
            items += found
            clears, unread = self._cleared(clears, vlans, routers)
            notes += [f"left as it is: {one}" for one in left] + unread
        return {key: value for key, value in (
            ("reservation", reservation or ""), ("record", items), ("notes", notes),
            ("clears", clears)) if value}

    def _cleared(self, uses, vlans, routers):
        """(what to look for on each router Holddown can read, notes on the others)."""
        clears = {router: dict(use) for router, use in uses.items()
                  if router in routers or self._known(router)}
        for router in routers if vlans else ():
            clears.setdefault(router, {"ports": [], "addresses": [], "vlans": []})[
                "vlans"] = [vid for _, vid in vlans]
        return clears, [f"not checked on {router}, which Holddown does not read"
                        for router in uses if router not in clears]

    def compared(self, about, members):
        """The notes on how the members' diffs differ from the reservation."""
        made = ledger.read(about["reservation"])
        return differs(made.made if made else (), members,
                       [pool["from"] for pool in self.writes.prefixes.values()])

    async def still_used(self, clears):
        """{router: why what is taken out of service is still in use there: [text]}. What
        cannot be read counts as in use."""
        found = {}
        for router, use in clears.items():
            problems, a = [], self.policy.adapter_for(router)
            if use["ports"]:
                seen = await self.igp_now(router, a) if a.igp else {}
                if seen is None:
                    problems.append("its IGP neighbours could not be read")
                problems += [f"it has an IGP neighbour on {port} still ({key.split(' ', 1)[1]})"
                             for key, up in sorted((seen or {}).items()) for port in use["ports"]
                             if up and facts.same_port(key.split(" ", 1)[0], port)]
            text = await self.shown(router, a.running) if a.running else None
            if text is None:
                problems.append("its running configuration could not be read")
            else:
                problems += [f"its configuration still has {address}"
                             for address in dict.fromkeys(use["addresses"])
                             if mentions(text, address)]
                problems += [f"its configuration still has VLAN {vid}"
                             for vid in use["vlans"] if has_vlan(text, vid)]
            if problems:
                found[router] = problems
        if clears:
            st.audit("record-use-checked", routers=list(clears), in_use=found)
        return found

    def booked(self, change_set, verdict):
        """Put on record that a set is about to be committed, for what follows it."""
        def begin(entry):
            entry.change_set, entry.routers = change_set.id, change_set.routers
            entry.after, entry.began = change_set.after, time.time()
            entry.about = {key: value for key, value in (
                ("request", verdict.request), ("approver", verdict.approver)) if value}
        if not change_set.reservation:
            entry = ledger.Entry(self.policy.scope, self.writes.source, self.session.user)
            begin(entry)
            ledger.add(entry)
        else:
            ledger.change(change_set.reservation, begin)

    async def confirmed(self, change_set):
        """Every router of a set is confirmed: write what is due now. Returns what the agent
        is told."""
        for entry in ledger.entries(self.policy.scope):
            if entry.change_set == change_set.id and entry.began:
                return await ledger.settle(self.policy, self.session, entry.id)
        return []

    def held(self, change_set):
        """Whether the reservation of a set is still this set's."""
        entry = ledger.read(change_set.reservation)
        return (entry is not None and not entry.began and entry.change_set == change_set.id)

    def bound(self, change_set):
        """A reservation belongs to the last set that was made with it, and is held at least
        until that set lapses."""
        def bind(entry):
            entry.change_set, entry.request = change_set.id, ""
            entry.until = max(entry.until, time.time() + self.policy.plan_ttl)
        ledger.change(change_set.reservation, bind)

    # -- the record alone --------------------------------------------------------------------

    async def seen(self, router):
        """What a router shows now: its interfaces, LLDP or CDP and IGP neighbours; None for
        what cannot be read."""
        a = self.policy.adapter_for(router)

        async def read(command, parse):
            text = await self.shown(router, command)
            try:
                return None if text is None else parse(text)
            except Exception:       # noqa: BLE001  output the parser does not know
                return None
        return {"interfaces": await read(a.running, facts.interfaces) if a.running else None,
                "lldp": facts.neighbours([(protocol, await read(command, parse))
                                          for protocol, command, parse in a.lldp]),
                "igp": await self.igp_now(router, a) if a.igp else None}

    def _device(self, name):
        """The device an LLDP system name is: without its domain where only that is known."""
        known = {*(self.policy.inventory.facts if self.policy.inventory else ()),
                 *self.policy.devices, *self.policy.platforms,
                 *(self.policy.topology.sites if self.policy.topology else ())}
        short = name.split(".")[0]
        return short if name not in known and short in known else name

    def _neighbours(self, seen):
        """{port: (device, its port, protocol)} for the ports with one neighbour."""
        return {port: (self._device(near[0][0]), *near[0][1:])
                for port, near in (seen["lldp"] or {}).items() if len(near) == 1 and near[0][0]}

    async def differences(self, router):
        """([Difference], [what could not be compared]) for one router."""
        have = await asyncio.to_thread(self.writes.record, router)
        seen, found, unread = await self.seen(router), [], []
        where = self.writes.source
        mgmt = [*(self.policy.mgmt(router) or ()),
                *(name for name, one in have.items() if one["mgmt"])]

        def skip(port):
            return any(facts.same_port(port, one) for one in mgmt)

        def named(port):
            return next((name for name in sorted(have, key=len)
                         if facts.same_port(name, port)), None)
        for what, key in (("its interfaces", "interfaces"), ("its LLDP or CDP neighbours", "lldp"),
                          ("its IGP neighbours", "igp")):
            if seen[key] is None:
                unread.append(what)
        for port, (device, far, how) in sorted(self._neighbours(seen).items()):
            name = None if skip(port) else named(port)
            if skip(port):
                continue
            shows = f"{router} sees {device}{f' port {far}' if far else ''} on {port} ({how})"
            if name is None:
                found.append(Difference(router, f"{shows}, and {where} has no such interface"))
                continue
            there, _, there_port = have[name]["far"].partition(":")
            if there == device and (not far or not INTERFACE_NAME.match(far)
                                    or facts.same_port(there_port, far)):
                continue
            if not there and have[name]["cable"]:
                found.append(Difference(router, f"{shows}, and the cable at {name} in {where} "
                                                f"leads to no interface"))
                continue
            has = f"has {there}:{there_port} there" if there else "has no cable there"
            found.append(Difference(router, f"{shows}, and {where} {has}", "cable", name,
                                    (device, far)))
        for name, one in sorted(have.items()):
            if seen["lldp"] and one["far"] and not skip(name) and not any(
                    facts.same_port(name, port) for port in seen["lldp"]):
                found.append(Difference(router, f"{where} has a cable from {name} to "
                                                f"{one['far']}, and {router} sees no "
                                                f"neighbour there"))
        if seen["interfaces"] is not None:
            found += self._configured(router, have, seen["interfaces"], skip, named)
        if self.policy.topology is not None:
            found += [Difference(router, line) for line in impact.strangers(
                self.policy.topology, {router: {"igp": seen["igp"]}})]
        return found, unread

    def _configured(self, router, have, shown, skip, named):
        """The differences in addresses and descriptions."""
        found, where = [], self.writes.source
        recorded = {one["address"]: (name, one) for name, entry in have.items()
                    for one in entry["addresses"]}
        here = {}
        for port, one in sorted(shown.items()):
            if skip(port):
                continue
            for address in one["addresses"]:
                here[address] = port
                name = port if port in have else named(port)
                if address in recorded:
                    name, held = recorded[address]
                    if held["status"] != "active":
                        found.append(Difference(router, f"{router} has {address} on {port}, "
                                                        f"and it is {held['status']} in "
                                                        f"{where}"))
                elif name is None:
                    found.append(Difference(router, f"{router} has {address} on {port}, and "
                                                    f"{where} has no such interface"))
                else:
                    found.append(Difference(router, f"{router} has {address} on {port}, and "
                                                    f"{where} does not have it",
                                            "address", name, (address,)))
            said = _plain(self.policy.redact.text(one["description"]))
            if port in have and said != have[port]["description"]:
                old = have[port]["description"]
                found.append(Difference(
                    router, f"{port} is described as \"{said}\" on {router}, and as "
                            f"\"{_plain(old)}\" in {where}",
                    "description" if said else "", port, (old, said)))
        for address, (name, held) in sorted(recorded.items()):
            if address not in here and held["status"] == "active" and not skip(name):
                found.append(Difference(router, f"{where} has {address} on {router}:{name}, "
                                                f"and {router} does not", "gone", name,
                                        (address,)))
        return found

    async def _compared(self, name, routers):
        """{router: (differences, what was not read)}, or a refusal."""
        for router in routers:
            if not self._known(router):
                self.refuse(name, "bad-argument", f"Holddown does not know {_plain(router)}.",
                            routers)
        found = {}
        for router in routers:
            try:
                found[router] = await self.differences(router)
            except wr.NotPlanned as problem:
                found[router] = [Difference(router, f"{problem}")], []
            except Exception as error:      # noqa: BLE001  the source is down
                self.refuse(name, "source-unavailable",
                            f"Holddown could not read {router} in {self.writes.source} "
                            f"({type(error).__name__}: {error}).", routers)
        return found

    async def compare(self, name, args):
        self._needs(name)
        routers = args.get("routers")
        if (set(args) != {"routers"} or not isinstance(routers, list)
                or not 0 < len(routers) <= ROUTERS
                or not all(isinstance(router, str) for router in routers)):
            self.refuse(name, "bad-argument",
                        f"{name} takes `routers`, a list of 1 to {ROUTERS} names.")
        lines, count = [], 0
        for router, (found, unread) in (await self._compared(
                name, list(dict.fromkeys(routers)))).items():
            count += len(found)
            lines.append(f"{router}: " + (f"{len(found)} difference"
                                          f"{'' if len(found) == 1 else 's'}" if found else
                                          "no difference found")
                         + (f" (not read: {', '.join(unread)})" if unread else ""))
            lines += [f"- [{one.id}] {one.text}" if one.kind else f"- {one.text}"
                      for one in found]
        st.audit("record-compared", routers=routers, source=self.writes.source,
                 differences=count)
        if count:
            lines.append(f"The ones with an id can be corrected with {CHANGE}, `correct`, "
                         f"where the router is right. Where the record is right, the router "
                         f"is what has to change. Tell the human either way.")
        return self._reply("\n".join(lines))

    async def _fix(self, name, one):
        """The items that correct a difference."""
        def cannot(why):
            self.refuse(name, "cannot-correct", f"{one.text}. Holddown cannot correct that: "
                                                f"{why}. Tell the human.", [one.router])
        have = await self._source(name, [one.router], self.writes.record, one.router)
        here = have[one.port]
        if one.kind == "description":
            return [{"type": wr.INTERFACE, "id": here["id"], "ends": [one.port],
                     "name": f"{one.router}:{one.port}", "field": "description",
                     "old": one.value[0], "new": one.value[1]}]
        if one.kind == "gone":
            held = next(a for a in here["addresses"] if a["address"] == one.value[0])
            item = await self._source(name, [one.router], self.writes.retired, held)
            return [item] if item else cannot("the address is not active any more")
        if one.kind == "address":
            spaces = {a["space"] for entry in have.values() if not entry["mgmt"]
                      for a in entry["addresses"]}
            if len(spaces) > 1:
                cannot("the router's other addresses are in more than one VRF or namespace")
            return [{"type": wr.ADDRESS, "id": "", "name": f"address {one.value[0]}",
                     "ends": [one.value[0]], "old": "", "new": "active",
                     "on": {"id": here["id"], "name": f"{one.router}:{one.port}"},
                     **({"space": spaces.pop()} if spaces else {})}]
        device, far = one.value
        if not self._known(device):
            cannot(f"it does not read {_plain(device)}, so only one end says so")
        back = self._neighbours(await self.seen(device))
        port = next((port for port, (near, its, _) in back.items() if near == one.router
                     and (not INTERFACE_NAME.match(its) or facts.same_port(its, one.port))
                     and (not INTERFACE_NAME.match(far) or facts.same_port(port, far))), None)
        if port is None:
            cannot(f"{device} does not see {one.router} at the other end")
        theirs = await self._source(name, [device], self.writes.record, device)
        end = next((key for key in sorted(theirs, key=len) if facts.same_port(key, port)), None)
        if end is None:
            cannot(f"{self.writes.source} has no interface {device}:{port}")
        items = []
        for cable in dict.fromkeys(filter(None, (here["cable"], theirs[end]["cable"]))):
            old = await self._source(name, [one.router], self.writes.direct, cable)
            if old is None:
                cannot("the cable it has there is not one between two interfaces that is "
                       "connected")
            items.append(old)
        ends = [f"{one.router}:{one.port}", f"{device}:{end}"]
        return [*items, {"type": wr.CABLE, "id": "", "name": f"cable ({' - '.join(ends)})",
                         "ends": ends, "ports": [here["id"], theirs[end]["id"]],
                         "instead": [item["id"] for item in items],
                         "old": "", "new": "connected"}]

    async def change(self, name, args):
        """Change the record with no change on a router: what differs is read again, or that
        nothing uses a link, at the request and at the retry alike."""
        self._needs(name)
        why = args.get(pol.REASON)
        problem = pol.reason_problem(why)
        asked = {key: args[key] for key in ("correct", "retire", "remove") if key in args}
        if not problem and (len(asked) != 1 or set(args) != {pol.REASON, *asked}):
            problem = f"{name} takes `{pol.REASON}` and one of `correct`, `retire`, `remove`."
        if problem:
            self.refuse(name, "bad-argument", problem)
        [(what, listed)] = asked.items()
        if what == "correct":
            items, lines, routers = await self._corrections(name, listed)
        else:
            items, lines, routers = await self._out(name, listed, what == "remove")
        text = "\n".join([*(wr.text(item) for item in items), *lines])
        digest = hashlib.sha256(json.dumps(
            ["record", self.writes.source, items, text, why.strip()],
            sort_keys=True).encode()).hexdigest()
        verdict = pol.Verdict(
            "ask", "approval-required",
            f"This changes what {self.writes.source} says, which Holddown judges changes by, "
            f"so it needs a human approval:\n{text}\n", "production", digest, (FINDING,))
        if what == "correct" and all(item.get("field") in self.writes.free for item in items):
            verdict = pol.Verdict("allow", "record-description", "", "production", digest,
                                  (FINDING,))
        else:
            verdict = self.gate(verdict, st.Plan(
                self.writes.source, text, (FINDING,), "", reason=why.strip()))
        st.audit("decision", tool=name, routers=routers, label=verdict.label,
                 verdict=verdict.decision, rule=verdict.rule, reason=verdict.reason,
                 hash=digest[:8], findings=[FINDING], command=None, dry_run=False)
        if verdict.decision != "allow":
            self.refuse(name, verdict.rule, verdict.reason, logged=True)
        entry = ledger.add(ledger.Entry(
            self.policy.scope, self.writes.source, self.session.user, after=items, ready=True,
            about={key: value for key, value in (
                ("hash", digest[:8]), ("request", verdict.request),
                ("approver", verdict.approver), ("reason", why.strip())) if value}))
        # A task of its own: an agent that goes away now does not stop it.
        said = await asyncio.shield(asyncio.ensure_future(
            ledger.settle(self.policy, self.session, entry.id)))
        return self._reply("\n".join(f"Holddown: {line}" for line in said))

    async def _corrections(self, name, listed):
        wanted = list(dict.fromkeys(one for one in listed if isinstance(one, str))) \
            if isinstance(listed, list) else []
        if not 0 < len(wanted) <= wr.MOST or not all("/" in one for one in wanted):
            self.refuse(name, "bad-argument",
                        f"`correct` is a list of 1 to {wr.MOST} ids that {COMPARE} gave.")
        routers = list(dict.fromkeys(one.rpartition("/")[0] for one in wanted))
        found = {one.id: one for some, _ in (await self._compared(name, routers)).values()
                 for one in some if one.kind}
        gone = [_plain(one, 60) for one in wanted if one not in found]
        if gone:
            self.refuse(name, "no-such-difference",
                        f"Holddown read the routers again and does not find "
                        f"{', '.join(gone)} any more. Compare again with {COMPARE}.", routers)
        items = []
        for one in wanted:
            for item in await self._fix(name, found[one]):
                if item not in items:           # both ends of one cable were named
                    items.append(item)
        added_ = [frozenset(item["ports"]) for item in items if item.get("ports")]
        if len(set(added_)) != len(added_):
            self.refuse(name, "bad-argument", "Two of these are the two ends of one cable: "
                                              "name one of them.", routers)
        return items, ["", "What Holddown read:",
                       *(f"- {found[one].text}" for one in wanted)], routers

    async def _out(self, name, listed, removal):
        ends, vlans = split_vlans(listed)
        ends = pairs(ends) if ends or not vlans else []
        if ends is None or len(ends) + len(vlans) > wr.MOST:
            self.refuse(name, "bad-argument",
                        f"Name 1 to {wr.MOST} links, each as router:interface, or VLANs as "
                        f"vlan:GROUP:ID.")
        routers = list(dict.fromkeys(router for router, _ in ends))
        items, left, uses = await self._source(
            name, routers, self.writes.out_of_service, ends, vlans, removal)
        clears, notes = self._cleared(uses, vlans, [r for r in routers if self._known(r)])
        used = await self.still_used(clears)
        if used:
            self.refuse(name, "still-in-use",
                        "A router still uses it: " + "; ".join(
                            f"{router}: {', '.join(problems)}"
                            for router, problems in used.items())
                        + f". Take it off the routers first, with {pol.SET_TOOL} and its "
                          f"`retires`.", routers)
        if vlans:
            notes.append("VLANs were looked for on "
                         + (", ".join(clears) or "no router: tell the human to check them"))
        return items, [*(f"left as it is: {one}" for one in left), *notes], routers
