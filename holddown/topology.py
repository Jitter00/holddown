"""Topology: the links between routers, so that Holddown can say what a change does to the
network and not only which parts of a configuration it touches.

A topology is read from a file every policy names (`topology: {file: topology.yaml}`), or
from NetBox or Nautobot with the inventory (`source: inventory`, see from_source).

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

A device's VRFs (network instances, routing instances) say which of its interfaces and
loopbacks are not in the default one; an interface not listed is in the default:

      vsrx1:
        interfaces:
          ge-0/0/1: [10.0.9.1/30]
        vrfs:
          CUST: {interfaces: [ge-0/0/1], loopbacks: [10.255.9.1]}

A BGP neighbour in a VRF is looked for on that VRF's interfaces and loopbacks only, so the
same addresses may be used in two VRFs. A link is physical and carries every VRF: "another
path" means another link, whatever VRF it is in.

The graph is small enough to hold in memory: no graph database. Everything here is
deterministic, so what an approver is shown can be tested and signed.
"""
import ipaddress
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

import yaml

# A VRF's name: it goes into the show command that reads the VRF's BGP sessions, so it is
# one word of these characters.
VRF_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")


def _port(interface):
    """The physical port of an interface name: `ge-0/0/0.0` -> `ge-0/0/0`."""
    return interface.split(".", 1)[0]


def _short(name):
    """EOS and IOS XR show some interfaces by their short names: Ethernet1 is Et1,
    GigabitEthernet0/0/0/0 is Gi0/0/0/0 (IS-IS on IOS XR)."""
    return re.sub(r"^([A-Za-z]{2})[A-Za-z-]*(?=\d)", r"\1", name)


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
    seen: bool = False            # found from the routers' IGP, not listed in the file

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
    vrf: str = ""                 # "" for the default

    @property
    def multihop(self):
        return self.link is None


@dataclass
class Topology:
    sites: dict = field(default_factory=dict)        # device -> site ("" when unknown)
    addresses: dict = field(default_factory=dict)    # device -> {interface: [ip_interface]}
    links: tuple = ()
    loopbacks: dict = field(default_factory=dict)    # (vrf, address) -> device
    vrf_of: dict = field(default_factory=dict)       # (device, port) -> vrf, default absent

    def site(self, device):
        return self.sites.get(device) or device

    def links_on(self, device, interface):
        """The links that leave this port of a device; a unit counts as its port."""
        port = _short(_port(interface))
        return [link for link in self.links for end in link.ends()
                if end.device == device and _short(_port(end.interface)) == port]

    def vrfs(self, device):
        """The VRFs a device has in the topology besides the default, sorted."""
        return sorted({vrf for (name, _), vrf in self.vrf_of.items() if name == device}
                      | {vrf for (vrf, _), name in self.loopbacks.items()
                         if name == device and vrf})

    def vrf(self, device, interface):
        """The VRF an interface is in: "" for the default. A unit is in its own VRF when it
        is listed, else in its port's."""
        return self.vrf_of.get((device, interface), self.vrf_of.get((device, _port(interface)),
                                                                    ""))

    def interface_for(self, device, address, vrf=""):
        """The interface of a device in this VRF on whose subnet an address lies, or None."""
        try:
            ip = ipaddress.ip_address(str(address).split("/")[0])
        except ValueError:
            return None
        for interface, nets in (self.addresses.get(device) or {}).items():
            if self.vrf(device, interface) == vrf and any(ip in net.network for net in nets):
                return interface
        return None

    def link_to_neighbor(self, device, address, vrf=""):
        """The link a BGP or other neighbor at this address in this VRF is reached over,
        or None."""
        interface = self.interface_for(device, address, vrf)
        links = self.links_on(device, interface) if interface else []
        return links[0] if links else None

    def session_for(self, device, address, vrf=""):
        """How a BGP session from a device to a peer address in a VRF runs: a Session over
        one link (direct), to a router by its loopback in the same VRF (multihop), or None
        when the peer is not in the topology."""
        link = self.link_to_neighbor(device, address, vrf)
        if link:
            return Session(device, str(address), link.other(device).device, link, vrf)
        peer = self.loopbacks.get((vrf, str(address).split("/")[0]))
        return Session(device, str(address), peer, None, vrf) if peer else None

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
    sites, addresses, loopbacks, vrf_of = {}, {}, {}, {}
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
        _loopbacks(loopbacks, str(name), "", said.get("loopbacks"))
        vrfs = said.get("vrfs") or {}
        if not isinstance(vrfs, dict):
            raise ValueError(f"topology: devices: {name}: vrfs: a mapping of VRF names")
        for vrf, inside in vrfs.items():
            vrf, inside = str(vrf), inside or {}
            where = f"topology: devices: {name}: vrfs: {vrf}"
            if not isinstance(inside, dict):
                raise ValueError(f"{where}: a mapping with `interfaces` and `loopbacks`")
            if vrf == "default":
                raise ValueError(f"{where}: the default VRF holds what no VRF lists")
            if not VRF_NAME.match(vrf):
                raise ValueError(f"{where}: a VRF's name is one word of letters, digits, "
                                 f"and _ . : -")
            for interface in inside.get("interfaces") or ():
                interface = str(interface)
                if interface not in {*nets, *map(_port, nets)} and _port(interface) not in nets:
                    raise ValueError(f"{where}: interface {interface} is not one of the "
                                     f"device's interfaces")
                if vrf_of.get((str(name), interface), vrf) != vrf:
                    raise ValueError(f"{where}: interface {interface} is also in "
                                     f"{vrf_of[(str(name), interface)]}")
                vrf_of[(str(name), interface)] = vrf
            _loopbacks(loopbacks, str(name), vrf, inside.get("loopbacks"))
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
    return Topology(sites, addresses, tuple(links), loopbacks, vrf_of)


def _loopbacks(loopbacks, name, vrf, listed):
    """Add a device's loopbacks in one VRF; one address on two devices in a VRF is refused."""
    for one in listed or ():
        try:
            address = str(ipaddress.ip_interface(str(one)).ip)
        except ValueError as error:
            raise ValueError(f"topology: devices: {name}: loopbacks: {error}") from None
        key = (vrf, address)
        if loopbacks.get(key, name) != name:
            raise ValueError(f"topology: loopback {address}{f' in vrf {vrf}' if vrf else ''} "
                             f"on both {loopbacks[key]} and {name}")
        loopbacks[key] = name


LOOPBACK_NAME = re.compile(r"^(?:lo\d*|Loopback\d+|loopback\d*|system\d*)(?:\.\d+)?$", re.I)


@dataclass(frozen=True)
class Port:
    """An interface as a source of truth holds it, for from_source(). Management
    interfaces are left out by the reader."""
    device: str
    name: str
    addresses: tuple = ()          # (address with length, role): role "loopback" or ""
    vrf: str = ""                  # the VRF the interface itself is in, where it has one


def from_source(sites, ports, links, inactive=()):
    """The YAML structure of a topology (see parse) from a source of truth: `sites` is
    {device: site}, `ports` [Port], `links` [(device, interface, device, interface,
    circuit)]. An address with the loopback role, or on an interface named like a
    loopback, is a loopback, in the VRF of its interface. Only an interface's own VRF
    places it: a VRF on an address in IPAM is often an address space kept for
    bookkeeping, not one on the router. A loopback that two devices share in one VRF
    (lab pairs that reuse addresses) cannot tell them apart, so it is left out for
    both. Links whose ends are not among the devices are left out, and each pair is
    listed once. `inactive` is [(device, interface, device, interface, why)]: links that
    are recorded but not in service, or not known to be. One end saying so is enough. They
    are not links, and `left_out` names them with the reason."""
    devices = {name: {"site": site or "", "interfaces": {}, "loopbacks": [], "vrfs": {}}
               for name, site in sites.items()}
    owners = {}
    for port in ports:
        if port.device not in devices:
            continue
        vrf = "" if port.vrf in (None, "", "default", "Global") else str(port.vrf)
        if vrf and not VRF_NAME.match(vrf):
            continue                    # a name the parser refuses: not placed at all
        for address, role in port.addresses:
            if role == "loopback" or LOOPBACK_NAME.match(port.name):
                ip = str(address).split("/")[0]
                owners.setdefault((vrf, ip), set()).add(port.device)
    shared = {key for key, names in owners.items() if len(names) > 1}
    for port in ports:
        device = devices.get(port.device)
        vrf = "" if port.vrf in (None, "", "default", "Global") else str(port.vrf)
        if device is None or (vrf and not VRF_NAME.match(vrf)):
            continue
        inside = device["vrfs"].setdefault(vrf, {"interfaces": [], "loopbacks": []}) \
            if vrf else None
        for address, role in port.addresses:
            if role == "loopback" or LOOPBACK_NAME.match(port.name):
                if (vrf, str(address).split("/")[0]) not in shared:
                    (inside or device)["loopbacks"].append(str(address))
                continue
            device["interfaces"].setdefault(port.name, []).append(str(address))
            if inside is not None and port.name not in inside["interfaces"]:
                inside["interfaces"].append(port.name)
    for device in devices.values():
        device["vrfs"] = {vrf: inside for vrf, inside in device["vrfs"].items()
                          if inside["interfaces"] or inside["loopbacks"]}
    idle = {}
    for one, here, two, there, why in inactive:
        if one in devices and two in devices:
            idle.setdefault(frozenset(((one, here), (two, there))), why)
    seen, listed = set(idle), []
    for one, here, two, there, circuit in links:
        if one not in devices or two not in devices or one == two:
            continue
        key = frozenset(((one, here), (two, there)))
        if key in seen:
            continue
        seen.add(key)
        listed.append({"a": f"{one}:{here}", "b": f"{two}:{there}",
                       **({"circuit": circuit} if circuit else {})})
    left_out = sorted(" - ".join(f"{device}:{port}" for device, port in sorted(ends))
                      + f" ({why})" for ends, why in idle.items())
    return {"devices": devices, "links": sorted(listed, key=lambda link: (link["a"], link["b"])),
            "left_out": left_out}


def merge(primary, extra):
    """A topology structure with what a file adds to a source of truth: a device the
    source does not have, and links between devices it does not link."""
    if not extra:
        return primary
    devices = dict(primary.get("devices") or {})
    for name, said in (extra.get("devices") or {}).items():
        devices.setdefault(str(name), said)
    have = {frozenset((str(link["a"]), str(link["b"]))) for link in primary.get("links") or ()}
    links = list(primary.get("links") or ())
    links += [link for link in extra.get("links") or ()
              if frozenset((str(link.get("a")), str(link.get("b")))) not in have]
    return {"devices": devices, "links": links}


def read_file(settings, base=None):
    """The YAML structure of the file a topology section names, or {} without one."""
    if not settings.get("file"):
        return {}
    path = Path(settings["file"]).expanduser()
    if not path.is_absolute() and base is not None:
        path = Path(base) / path
    try:
        raw = yaml.safe_load(path.read_text()) or {}
        parse(raw)
        return raw
    except (OSError, yaml.YAMLError, ValueError) as error:
        raise SystemExit(f"holddown: {path}: {error}") from None


def load(settings, base=None):
    """The topology a policy's `topology` section names. Every policy names one: without it
    no change's impact on the network can be judged."""
    if not settings:
        raise SystemExit("holddown: the policy names no topology. Add `topology: {file: "
                         "topology.yaml}` and list the routers and links there: without one "
                         "Holddown cannot say what a change does to the network")
    if isinstance(settings, dict) and settings.get("source") == "inventory":
        # Filled in from the source of truth when the inventory is read (see
        # policy.load): until then, what the file holds, or nothing.
        return parse(read_file(settings, base))
    if not isinstance(settings, dict) or not settings.get("file"):
        raise SystemExit("holddown: topology: `file:` names a topology YAML file, or "
                         "`source: inventory` reads it from the policy's inventory")
    path = Path(settings["file"]).expanduser()
    if not path.is_absolute() and base is not None:
        path = Path(base) / path
    try:
        return parse(yaml.safe_load(path.read_text()))
    except (OSError, yaml.YAMLError, ValueError) as error:
        raise SystemExit(f"holddown: {path}: {error}") from None
