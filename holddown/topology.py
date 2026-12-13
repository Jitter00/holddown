"""Topology: the links between routers, so that Holddown can say what a change does to the
network and not only which parts of a configuration it touches.

A topology is read from a file every policy names (`topology: {file: topology.yaml}`); NetBox
and Nautobot come later and fill in the same model.

    devices:
      vsrx1:
        site: ams
        loopbacks: [192.0.2.1]     # addresses multihop and iBGP peers use
        interfaces:
          ge-0/0/0: [10.0.2.1/30]
      vsrx2:
        site: lon
        interfaces:
          ge-0/0/0: [10.0.2.2/30]
    links:
      - a: vsrx1:ge-0/0/0
        b: vsrx2:ge-0/0/0
        circuit: AMS-LON-01        # optional: a provider's circuit id

The graph is small enough to hold in memory: no graph database. Everything here is
deterministic, so what an approver is shown can be tested and signed.
"""
import ipaddress
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

import yaml


def _port(interface):
    """The physical port of an interface name: `ge-0/0/0.0` -> `ge-0/0/0`."""
    return interface.split(".", 1)[0]


@dataclass(frozen=True)
class End:
    device: str
    interface: str

    def __str__(self):
        return f"{self.device}:{self.interface}"


@dataclass(frozen=True)
class Link:
    a: End
    b: End
    circuit: str = ""

    def ends(self):
        return (self.a, self.b)

    def other(self, device):
        return self.b if self.a.device == device else self.a

    @property
    def name(self):
        return self.circuit or f"{self.a}–{self.b}"


@dataclass(frozen=True)
class Session:
    device: str
    address: str
    peer: str                     # the router at the other end
    link: Link = None             # the one link a direct session runs over; None: multihop

    @property
    def multihop(self):
        return self.link is None


@dataclass
class Topology:
    sites: dict = field(default_factory=dict)        # device -> site ("" when unknown)
    addresses: dict = field(default_factory=dict)    # device -> {interface: [ip_interface]}
    links: tuple = ()
    loopbacks: dict = field(default_factory=dict)    # address -> device

    def site(self, device):
        return self.sites.get(device) or device

    def links_on(self, device, interface):
        """The links that leave this port of a device; a unit counts as its port."""
        port = _port(interface)
        return [link for link in self.links
                for end in link.ends() if end.device == device and _port(end.interface) == port]

    def interface_for(self, device, address):
        """The interface of a device on whose subnet an address lies, or None."""
        try:
            ip = ipaddress.ip_address(str(address).split("/")[0])
        except ValueError:
            return None
        for interface, nets in (self.addresses.get(device) or {}).items():
            if any(ip in net.network for net in nets):
                return interface
        return None

    def link_to_neighbor(self, device, address):
        """The link a BGP or other neighbor at this address is reached over, or None."""
        interface = self.interface_for(device, address)
        links = self.links_on(device, interface) if interface else []
        return links[0] if links else None

    def session_for(self, device, address):
        """How a BGP session from a device to a peer address runs: a Session over one link
        (direct), to a router by its loopback (multihop), or None when the peer is not in
        the topology."""
        link = self.link_to_neighbor(device, address)
        if link:
            return Session(device, str(address), link.other(device).device, link)
        peer = self.loopbacks.get(str(address).split("/")[0])
        return Session(device, str(address), peer) if peer else None

    def reaches(self, one, two, without=()):
        """Whether router one can reach router two with these links gone."""
        return two in self._components(set(without), by=str).get(one, ())

    def session_survives(self, session, without):
        """Whether a session keeps a path with these links gone: a direct one needs its
        link, a multihop one any path between the two routers."""
        if session.link is not None:
            return session.link not in set(without)
        return self.reaches(session.device, session.peer, without)

    def _components(self, without=(), by=None):
        """Sites (or, with by=str, routers) grouped by what can still reach what with
        these links gone."""
        name = by or self.site
        adjacent = {name(d): set() for d in self.sites}
        for link in self.links:
            if link in without:
                continue
            one, two = name(link.a.device), name(link.b.device)
            adjacent.setdefault(one, set()).add(two)
            adjacent.setdefault(two, set()).add(one)
        group, seen = {}, set()
        for start in sorted(adjacent):
            if start in seen:
                continue
            members, queue = set(), deque([start])
            while queue:
                here = queue.popleft()
                if here in seen:
                    continue
                seen.add(here)
                members.add(here)
                queue.extend(adjacent[here] - seen)
            for member in members:
                group[member] = frozenset(members)
        return group

    def cut_off(self, without, base=()):
        """Pairs of sites that reach each other now and would not with these links gone,
        sorted; empty when every lost link has another path round it. `base` are links
        that are down already: what they cut off is not counted."""
        before = self._components(set(base))
        after = self._components(set(base) | set(without))
        lost = set()
        for one, members in before.items():
            for two in members:
                if one < two and two not in after.get(one, ()):
                    lost.add((one, two))
        return sorted(lost)


def parse(raw):
    """A Topology from the YAML structure above; ValueError says what is wrong."""
    if not isinstance(raw, dict):
        raise ValueError("topology: a mapping with `devices` and `links`")
    sites, addresses, loopbacks = {}, {}, {}
    for name, said in (raw.get("devices") or {}).items():
        said = said or {}
        if not isinstance(said, dict):
            raise ValueError(f"topology: devices: {name}: a mapping")
        sites[str(name)] = str(said.get("site") or "")
        nets = {}
        for interface, listed in (said.get("interfaces") or {}).items():
            try:
                nets[str(interface)] = [ipaddress.ip_interface(str(a)) for a in listed or ()]
            except ValueError as error:
                raise ValueError(f"topology: devices: {name}: {interface}: {error}") from None
        addresses[str(name)] = nets
        for listed in said.get("loopbacks") or ():
            try:
                address = str(ipaddress.ip_interface(str(listed)).ip)
            except ValueError as error:
                raise ValueError(f"topology: devices: {name}: loopbacks: {error}") from None
            if loopbacks.get(address, name) != name:
                raise ValueError(f"topology: loopback {address} on both "
                                 f"{loopbacks[address]} and {name}")
            loopbacks[address] = str(name)
    links = []
    for at, said in enumerate(raw.get("links") or ()):
        ends = []
        for key in ("a", "b"):
            text = str((said or {}).get(key) or "")
            device, _, interface = text.partition(":")
            if not device or not interface:
                raise ValueError(f"topology: links[{at}].{key}: `device:interface`")
            if device not in sites:
                raise ValueError(f"topology: links[{at}].{key}: unknown device '{device}'")
            ends.append(End(device, interface))
        links.append(Link(*ends, circuit=str(said.get("circuit") or "")))
    return Topology(sites, addresses, tuple(links), loopbacks)


def load(settings, base=None):
    """The topology a policy's `topology` section names. Every policy names one: without it
    no change's impact on the network can be judged."""
    if not settings:
        raise SystemExit("holddown: the policy names no topology. Add `topology: {file: "
                         "topology.yaml}` and list the routers and links there: without one "
                         "Holddown cannot say what a change does to the network")
    if not isinstance(settings, dict) or not settings.get("file"):
        raise SystemExit("holddown: topology: `file:` names a topology YAML file")
    path = Path(settings["file"]).expanduser()
    if not path.is_absolute() and base is not None:
        path = Path(base) / path
    try:
        return parse(yaml.safe_load(path.read_text()))
    except (OSError, yaml.YAMLError, ValueError) as error:
        raise SystemExit(f"holddown: {path}: {error}") from None
