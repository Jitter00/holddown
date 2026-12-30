"""What Holddown changes in NetBox or Nautobot itself.

    writes:
      source: netbox                           # default: the inventory's source
      env_file: ~/.config/holddown/writes.env  # NETBOX_URL=... and NETBOX_TOKEN=...
      reserve:                                 # optional: what an agent may reserve from
        prefixes: {p2p: {from: 10.20.0.0/16, length: 31}}
        vlans: {access: {group: access}}
        hold_hours: 24
      remove_after_days: 30                    # optional: out of service this long first
      without_approval: [description]          # optional

Holddown judges changes by this data (a connected link is a path another one can fail over
to), so the rules are narrow, and they are here and not in the policy:

- MOVES is every status Holddown writes: from one value to one other, by type of object. An
  agent names a link, a pool or a difference, and never an object, a field or a value.
- What an agent gets without a person is a reservation: a new object that is reserved or
  planned, out of a pool the policy names, which no judgement counts. It becomes active, and
  gets its interface, with the approval of the change set that uses it.
- Each write is an item: a dict with the type, id and name of an object, which one it is
  (`ends`), and its old and new value. The items are in the text that is shown and signed.
- The object is read again before the commit and just before the write. One that is no
  longer as the approver saw it is not written.
- Only an object that Holddown made for a reservation, and that nobody touched since, is
  deleted without a person (give_back).

The token is one of its own; docs/inventory.md has the rights it needs.
"""
import datetime
import ipaddress
import urllib.parse
from dataclasses import dataclass, field

from .inventory import NAMES, rest
from .notify import _plain

CABLE, CIRCUIT = "dcim.cable", "circuits.circuit"
PREFIX, ADDRESS, VLAN, VRF = "ipam.prefix", "ipam.ipaddress", "ipam.vlan", "ipam.vrf"
INTERFACE = "dcim.interface"
# Where the API keeps each type of object, the same in both tools.
PLACES = {CABLE: "dcim/cables", CIRCUIT: "circuits/circuits", PREFIX: "ipam/prefixes",
          ADDRESS: "ipam/ip-addresses", VLAN: "ipam/vlans", VRF: "ipam/vrfs",
          INTERFACE: "dcim/interfaces"}
# Where the ports of a patch panel are: Nautobot's trace names them without their device.
PANEL = {"dcim.frontport": "front-ports", "dcim.rearport": "rear-ports"}
# Every change of status: what goes live, what is taken out of service, and what is
# removed once it has been out of service for a time ("" is deleted).
LIVE = {CABLE: ("planned", "connected"), CIRCUIT: ("planned", "active"),
        PREFIX: ("reserved", "active"), ADDRESS: ("reserved", "active"),
        VLAN: ("reserved", "active")}
RETIRE = {CABLE: ("connected", "decommissioning"), CIRCUIT: ("active", "deprovisioning"),
          PREFIX: ("active", "deprecated"), ADDRESS: ("active", "deprecated"),
          VLAN: ("active", "deprecated")}
REMOVE = {CABLE: ("decommissioning", ""), CIRCUIT: ("deprovisioning", "decommissioned"),
          PREFIX: ("deprecated", ""), ADDRESS: ("deprecated", ""), VLAN: ("deprecated", "")}
MOVES = {(kind, *pair) for table in (LIVE, RETIRE, REMOVE) for kind, pair in table.items()}
# And the correction of a record that is wrong (holddown/record.py): a cable that leads
# elsewhere is deleted, and what is missing is added. A new VRF is added too.
MOVES |= {(CABLE, "connected", ""), (CABLE, "", "connected"), (ADDRESS, "", "active"),
          (VRF, "", "recorded")}
MOST = 10           # link ends one call can name
ROWS = 1000         # rows of one list that are read
ASIDE = 10          # prefixes that hold addresses already, before Holddown gives up


class NotPlanned(ValueError):
    """What the agent named is not there, or not in a state to be written."""


def text(item):
    """One write, as the approver, the agent and the log are told of it."""
    if item.get("field"):
        return f"{item['name']}: {item['field']} \"{item['old']}\" -> \"{item['new']}\""
    on = f", on {item['on']['name']}" if item.get("on") else ""
    if not item["old"]:
        return f"{item['name']}: added" + ("" if item["type"] == VRF else
                                           f", status {item['new']}") + on
    if not item["new"]:
        return f"{item['name']}: deleted (status {item['old']})"
    return f"{item['name']}: status {item['old']} -> {item['new']}{on}"


def allowed(item):
    """Whether this is a write Holddown makes at all."""
    if item.get("field"):
        return item["type"] == INTERFACE and item["field"] == "description"
    return ((item["type"], item["old"], item["new"]) in MOVES
            and set(item.get("set") or ()) <= {"description", "label"})


def _nodes(side):
    """One side of a step of a trace: a list on NetBox, one object or null on Nautobot."""
    return [node for node in (side if isinstance(side, list) else [side]) if node]


def _rear(node):
    return "/rear-ports/" in str(node.get("url")) or node.get("object_type") == "dcim.rearport"


def _id(value):
    return value.get("id") if isinstance(value, dict) else value


def _status(found):
    status = found.get("status") or {}
    if isinstance(status, str):
        return status.lower()
    return str(status.get("value") or status.get("name") or "").lower()


@dataclass
class Writes:
    source: str
    settings: dict
    prefixes: dict = field(default_factory=dict)    # pool -> {"from", "length", "space"}
    vlans: dict = field(default_factory=dict)       # pool -> {"group"}
    hold: int = 24 * 3600                           # seconds a reservation is held
    most: int = 10                                  # open reservations of one person's agent
    remove_after: int = 30                          # days out of service before a removal
    free: tuple = ()                                # corrections that need no approval

    @property
    def netbox(self):
        return self.source == "netbox"

    @property
    def reserves(self):
        return bool(self.prefixes or self.vlans)

    # -- one object ------------------------------------------------------------------

    def _call(self, path, body=None, method=None):
        return rest.call(self.source, self.settings, path, body, method)

    def _at(self, kind, key):
        return f"/api/{PLACES[kind]}/{urllib.parse.quote(str(key))}/"

    def _rows(self, place, **asked):
        """Every row of a list. More than ROWS is an error, and never a part of it."""
        asked = {**asked, "limit": ROWS, **({} if self.netbox else {"depth": 1})}
        found = self._call(f"/api/{place}/?{urllib.parse.urlencode(asked)}")
        if found.get("next"):
            raise RuntimeError(f"{self.source} has more than {ROWS} {place} for this")
        return found.get("results") or []

    def _read(self, kind, key):
        """(status, ends, the object) as it is now. `ends` says which one it is: a cable
        that was moved to other ports since is another link."""
        found = self._call(self._at(kind, key) + ("" if self.netbox else "?depth=1"))
        return _status(found), self._which(kind, found), found

    def _which(self, kind, found):
        if kind == CIRCUIT:
            ends = [found.get("cid")]
        elif kind == PREFIX:
            ends = [found.get("prefix")]
        elif kind == VLAN:
            ends = [found.get("vid"), found.get("name")]
        elif kind == ADDRESS:
            ends = [found.get("address"), *(f"on {one}" for one in self._holders(found))]
        elif kind == INTERFACE:
            ends = [found.get("name")]
        elif self.netbox:
            ends = [f"{end.get('object_type')} {end.get('object_id')}"
                    for side in "ab" for end in found.get(f"{side}_terminations") or ()]
        else:
            ends = [f"{found.get(f'termination_{side}_type')} "
                    f"{found.get(f'termination_{side}_id')}" for side in "ab"]
        return sorted(map(str, ends))

    def _holders(self, address):
        """The ids of the interfaces an IP address is on."""
        if self.netbox:
            return [address["assigned_object_id"]] if address.get("assigned_object_id") else []
        return [_id(one) for one in address.get("interfaces") or ()]

    def _said(self, status):
        return status if self.netbox else {"name": status.capitalize()}

    def _end(self, node):
        """What an approver knows the end of a cable by. NetBox's trace has the names;
        Nautobot's has ids, which are looked up."""
        def named(place, key):
            return self._call(f"/api/{place}/{urllib.parse.quote(str(key))}/")
        circuit = node.get("circuit")
        if circuit:
            cid = circuit.get("cid") or named("circuits/circuits", circuit["id"]).get("cid")
            return f"circuit {cid}"
        device = node.get("device") or {}
        if not device and node.get("object_type") in PANEL:
            device = named(f"dcim/{PANEL[node['object_type']]}", node["id"]).get("device") or {}
        if device.get("id") and not device.get("name"):
            device = named("dcim/devices", device["id"])
        return ":".join(str(one) for one in (
            device.get("name"), node.get("name") or node.get("display")) if one)

    def _name(self, kind, key, near, far, found):
        if kind == CIRCUIT:
            return _plain(f"circuit {found.get('cid')}")
        near, far = (" + ".join(map(self._end, side)) or "nothing" for side in (near, far))
        return _plain(f"cable {found.get('label') or '#' + str(key)[:8]} ({near} - {far})")

    def interface(self, router, port):
        """The interface object with this name, exactly one."""
        asked = urllib.parse.urlencode({"device": router, "name": port})
        rows = [row for row in self._call(f"/api/dcim/interfaces/?{asked}").get("results") or ()
                if row.get("name") == port]
        if len(rows) != 1:
            raise NotPlanned(f"{self.source} has {len(rows) or 'no'} "
                             f"interface{'s' if len(rows) > 1 else ''} {router}:{port}")
        return rows[0]

    def _path(self, router, port):
        """What the link at an interface runs through, in order: [(type, id, near end,
        far end)] of its cables and circuits, each once."""
        found = {}
        key = urllib.parse.quote(str(self.interface(router, port)["id"]))
        for near, cable, far in self._call(f"/api/dcim/interfaces/{key}/trace/"):
            near, far = _nodes(near), _nodes(far)
            if cable:
                found[CABLE, cable["id"]] = near, far
            for node in (*near, *far):
                if node.get("circuit"):
                    found[CIRCUIT, node["circuit"]["id"]] = near, far
        if not found:
            raise NotPlanned(f"{self.source} has no cable at {router}:{port}")
        return [(*which, *sides) for which, sides in found.items()]

    # -- a planned link that goes live -------------------------------------------------

    def planned(self, ends):
        """What is planned on the links at `ends`, [(router, interface)]: a list of items.
        NotPlanned says why there is none."""
        items = {}
        for router, port in ends:
            any_here = False
            for kind, key, near, far in self._path(router, port):
                if (kind, key) not in items:        # else the link's other end was named too
                    old, which, found = self._read(kind, key)
                    was, new = LIVE[kind]
                    if old == new:
                        continue
                    name = self._name(kind, key, near, far, found)
                    if old != was:
                        raise NotPlanned(
                            f"{name} is {old or 'of unknown status'} in {self.source}, and "
                            f"only what is planned is brought up")
                    items[kind, key] = {"type": kind, "id": key, "name": name, "ends": which,
                                        "old": old, "new": new}
                any_here = True
            if not any_here:
                raise NotPlanned(f"{self.source} has everything on the link at "
                                 f"{router}:{port} as live already")
        return list(items.values())

    # -- taking a link or a VLAN out of service, and removing it later -----------------

    def _ports(self, device, port):
        """The ids of a port and of the subinterfaces the source has for it."""
        return [row["id"] for row in self._rows("dcim/interfaces", device=device,
                                                name__isw=port)
                if row.get("name") == port or str(row.get("name")).startswith(port + ".")]

    def _on(self, interface):
        """The IP addresses on an interface."""
        by = "interface_id" if self.netbox else "interfaces"
        return self._rows("ipam/ip-addresses", **{by: interface})

    def _network(self, address):
        """(the prefix object an address is in, the ids of all addresses in it), or None
        where the source has no prefix of exactly its network, or one with prefixes in it."""
        network = str(ipaddress.ip_interface(address["address"]).network)
        if self.netbox:
            vrf = _id(address.get("vrf"))
            found = [row for row in self._rows("ipam/prefixes", prefix=network)
                     if row.get("prefix") == network and _id(row.get("vrf")) == vrf]
            if len(found) != 1 or any(_id(row.get("vrf")) == vrf for row in self._rows(
                    "ipam/prefixes", within=network)):
                return None
            return found[0], [row["id"] for row in self._rows(
                "ipam/ip-addresses", parent=network) if _id(row.get("vrf")) == vrf]
        key = _id(address.get("parent"))
        if not key:
            return None
        found = self._read(PREFIX, key)[2]
        if found.get("prefix") != network or self._rows("ipam/prefixes", parent=key):
            return None
        return found, [row["id"] for row in self._rows("ipam/ip-addresses", parent=key)]

    def out_of_service(self, ends, vlans=(), removal=False):
        """(items, left, uses) for the links at `ends` [(router, interface)] and the VLANs
        [(pool or group, id)]: what is written, what is left as it is and why [text], and
        what no router may use any more when it is, {router: {"ports", "addresses",
        "vlans"}}. The cables of the link, its circuits, the addresses on its two ports and
        their prefix where nothing else is in it. A cable between patch panels can carry
        other links, so it is left, and so is a circuit behind one."""
        table = REMOVE if removal else RETIRE
        items, left, uses, times = {}, [], {}, []

        def take(kind, key, name, seen=None):
            old, which, found = seen or self._read(kind, key)
            was, new = table[kind]
            if not removal and old == new:
                return
            if old != was:
                raise NotPlanned(f"{name} is {old or 'of unknown status'} in {self.source}, "
                                 f"and only what is {was} is "
                                 f"{'removed' if removal else 'taken out of service'}")
            items[kind, key] = {"type": kind, "id": key, "name": name, "ends": which,
                                "old": old, "new": new}
            times.append(str(found.get("last_updated") or ""))

        for router, port in ends:
            path = self._path(router, port)
            panels = any(_rear(node) for _, _, near, far in path for node in (*near, *far))
            held, devices = [], set()
            for node in (*path[0][2], *path[-1][3]):
                if node.get("circuit") or _rear(node):
                    continue
                device, _, name = self._end(node).partition(":")
                use = uses.setdefault(device, {"ports": [], "addresses": [], "vlans": []})
                if not name or name in use["ports"]:
                    continue                # the link's other end was named too
                use["ports"].append(name)
                devices.add(device)
                held += [one for key in self._ports(device, name) for one in self._on(key)]
            for device in devices:          # neither its own address nor its neighbour's
                uses[device]["addresses"] += [str(one["address"]).split("/")[0] for one in held]
            for one in held:
                if len(self._holders(one)) > 1:
                    left.append(f"address {one['address']}: it is on other interfaces too")
                    continue
                take(ADDRESS, one["id"], f"address {one['address']}")
            for one in held:
                network = self._network(one)
                if network and (PREFIX, network[0]["id"]) not in items and all(
                        (ADDRESS, key) in items for key in network[1]):
                    take(PREFIX, network[0]["id"], f"prefix {network[0]['prefix']}")
            for kind, key, near, far in path:
                if (kind, key) in items:
                    continue
                seen = self._read(kind, key)
                name = self._name(kind, key, near, far, seen[2])
                if any(map(_rear, (*near, *far))) or (kind == CIRCUIT and panels):
                    left.append(f"{name}: it is behind a patch panel and may carry another "
                                f"link")
                    continue
                take(kind, key, name, seen)
        for group, vid in vlans:
            row = self._vlan(group, vid)
            take(VLAN, row["id"], f"VLAN {vid} ({_plain(row.get('name'))})")
        if not items:
            raise NotPlanned(f"{self.source} has nothing there that is to be "
                             f"{'removed' if removal else 'taken out of service'}")
        if removal:
            self._rested(times)
        return list(items.values()), left, uses

    def _rested(self, times):
        """Refuse a removal before its time: the objects have been as they are for as long
        as the policy says. Any change to one of them starts that anew."""
        try:
            last = max(datetime.datetime.fromisoformat(one.replace("Z", "+00:00"))
                       for one in times)
        except ValueError:
            raise NotPlanned(f"{self.source} does not say when these were last "
                             f"changed") from None
        due = last + datetime.timedelta(days=self.remove_after)
        if datetime.datetime.now(datetime.UTC) < due:
            raise NotPlanned(f"they were changed last on {last:%Y-%m-%d}, and the policy lets "
                             f"them be removed {self.remove_after} days later, from "
                             f"{due:%Y-%m-%d %H:%M} UTC")

    def _vlan(self, group, vid):
        group = (self.vlans.get(group) or {}).get("group", group)
        rows = [row for row in self._rows("ipam/vlans", vid=vid, **{
            "group" if self.netbox else "vlan_group": group}) if row.get("vid") == vid]
        if len(rows) != 1:
            raise NotPlanned(f"{self.source} has {len(rows) or 'no'} VLAN {vid} in {group}")
        return rows[0]

    # -- reservations ------------------------------------------------------------------

    def _pool(self, name):
        """The prefix object a pool is."""
        pool, key = self.prefixes[name], "vrf" if self.netbox else "namespace"
        rows = [row for row in self._rows("ipam/prefixes", prefix=pool["from"])
                if row.get("prefix") == pool["from"] and (
                    not pool["space"] or (row.get(key) or {}).get("name") == pool["space"])]
        if len(rows) != 1:
            raise NotPlanned(f"{self.source} has {len(rows) or 'no'} prefix {pool['from']} "
                             f"for the pool {name}"
                             + (f": the policy has to say which `{key}`" if rows else ""))
        return rows[0]

    def _group(self, name):
        group = self.vlans[name]["group"]
        rows = [row for row in self._rows("ipam/vlan-groups", **{
            "slug" if self.netbox else "name": group})
            if group in (row.get("slug"), row.get("name"))]
        if len(rows) != 1:
            raise NotPlanned(f"{self.source} has {len(rows) or 'no'} VLAN group {group}")
        return rows[0]["id"]

    def available(self, name, most=5):
        """What is free in a pool now, [text]. It is not held for whoever asks."""
        if name not in self.prefixes:
            rows = self._call(f"/api/ipam/vlan-groups/{self._group(name)}/available-vlans/")
            rows = rows.get("results") or [] if isinstance(rows, dict) else rows
            return [str(row["vid"] if isinstance(row, dict) else row) for row in rows[:most]]
        length, pool, found, looked = self.prefixes[name]["length"], self._pool(name), [], 0
        for row in self._call(f"/api/ipam/prefixes/{pool['id']}/available-prefixes/") or ():
            network = ipaddress.ip_network(row["prefix"])
            for one in (network.subnets(new_prefix=length) if network.prefixlen <= length
                        else ()):
                looked += 1
                if not self._inside(pool["id"], str(one)):
                    found.append(str(one))
                if len(found) >= most or looked >= most + ASIDE:
                    return found
        return found

    def _inside(self, pool, network, made=None):
        """The addresses the source has in a network already: in the pool's namespace on
        Nautobot, in any VRF on NetBox. NetBox does not look at them when it hands out a
        prefix (seen on 4.7.6). `made` is the prefix object of the network, once there is
        one: Nautobot has the address under that from then on."""
        if self.netbox:
            return self._rows("ipam/ip-addresses", parent=network)
        net = ipaddress.ip_network(network)
        return [row for parent in filter(None, (pool, made))
                for row in self._rows("ipam/ip-addresses", parent=parent)
                if ipaddress.ip_interface(row["address"]).ip in net]

    def _one(self, path, body):
        """Have the source allocate one object: it holds a lock while it does, so that two
        that ask at once get two (seen on NetBox 4.7.6 and Nautobot 2.4.47)."""
        made = self._call(path, body)
        made = made["results"] if "results" in made else made       # Nautobot's VLANs
        return made[0] if isinstance(made, list) else made

    def _prefix(self, name, body):
        """Allocate a prefix that no address of the source is in."""
        pool, aside = self._pool(name), []
        body = {"prefix_length": self.prefixes[name]["length"], **body,
                **({} if self.netbox else {"type": "network"})}
        try:
            while len(aside) < ASIDE:
                aside.append(self._one(
                    f"/api/ipam/prefixes/{pool['id']}/available-prefixes/", body))
                if not self._inside(pool["id"], aside[-1]["prefix"], aside[-1]["id"]):
                    return aside.pop()
        finally:                    # held while the next was asked for
            for one in aside:
                self._call(self._at(PREFIX, one["id"]), method="DELETE")
        raise NotPlanned(f"the first {ASIDE} free prefixes of {name} have addresses in them "
                         f"that {self.source} has already")

    def reserve(self, wanted, mark):
        """Allocate what is wanted and yield each object as an item once it is made, for
        the caller to put on record: {"pool", "ends": [(router, interface)], "cable",
        "vlans", "name", "vrf"}. `mark` is in the description of each."""
        ends = [(f"{router}:{port}", self.interface(router, port))
                for router, port in wanted["ends"]]
        for name, port in ends:
            if port.get("mgmt_only"):
                raise NotPlanned(f"{name} is a management interface")
            if wanted["cable"] and port.get("cable"):
                raise NotPlanned(f"{self.source} has a cable at {name} already")
        what = _plain(wanted["name"] or " - ".join(name for name, _ in ends), 60)
        note = _plain(f"Reserved by Holddown for {what} ({mark})")
        held, live = {"status": self._said("reserved"), "description": note}, \
            {"description": what}
        vrf = self._vrf(wanted["vrf"], wanted["pool"]) if wanted["vrf"] else None

        def item(kind, made, name, **more):
            return {"type": kind, "id": made["id"], "name": name,
                    "ends": self._which(kind, made), "old": LIVE[kind][0],
                    "new": LIVE[kind][1], **more}
        if wanted["pool"]:
            prefix = self._prefix(wanted["pool"], held)
            yield item(PREFIX, prefix, f"prefix {prefix['prefix']}", set=live)
            for name, port in ends:
                made = self._one(f"/api/ipam/prefixes/{prefix['id']}/available-ips/", held)
                yield item(ADDRESS, made, f"address {made['address']}",
                           on={"id": port["id"], "name": name}, set={"description": name})
            if vrf:
                vrf["prefix"] = prefix["id"]
        if wanted["vlans"]:
            made = self._one(f"/api/ipam/vlan-groups/{self._group(wanted['vlans'])}"
                             f"/available-vlans/", {"name": what, **held})
            yield item(VLAN, made, f"VLAN {made['vid']} ({what})", set=live)
        if vrf:
            yield vrf
        if wanted["cable"]:
            made = self._cable([port["id"] for _, port in ends], "planned", note)
            yield item(CABLE, made, f"cable ({' - '.join(name for name, _ in ends)})",
                       set={"description" if self.netbox else "label": ""})

    def _vrf(self, name, pool):
        """The item that records a VRF, which has no status to reserve it by: it is made
        after the confirm."""
        if self._rows("ipam/vrfs", name=name):
            raise NotPlanned(f"{self.source} has a VRF {name} already")
        return {"type": VRF, "id": "", "name": f"VRF {name}", "ends": [name], "old": "",
                "new": "recorded",
                **({"space": _id(self._pool(pool).get("namespace"))}
                   if pool and not self.netbox else {})}

    def _cable(self, ports, status, note=""):
        """Add a cable between two interfaces."""
        if self.netbox:
            body = {f"{side}_terminations": [{"object_type": INTERFACE, "object_id": port}]
                    for side, port in zip("ab", ports, strict=True)}
        else:
            body = {key: value for side, port in zip("ab", ports, strict=True)
                    for key, value in ((f"termination_{side}_type", INTERFACE),
                                       (f"termination_{side}_id", port))}
        if note:
            body["description" if self.netbox else "label"] = note
        return self._call("/api/dcim/cables/", {**body, "status": self._said(status)})

    def give_back(self, item, mark):
        """Delete an object that was made for a reservation. One that is no longer as it was
        made is somebody's by now, and is left: NotPlanned says so."""
        if not item["id"]:
            return
        try:
            status, which, found = self._read(item["type"], item["id"])
        except rest.Answered as error:
            if error.code == 404:
                return                      # gone already
            raise
        noted = f"{found.get('description') or ''} {found.get('label') or ''}"
        if status != item["old"] or which != item["ends"] or mark not in noted:
            raise NotPlanned(f"{item['name']} was changed since it was reserved, and is left")
        self._call(self._at(item["type"], item["id"]), method="DELETE")

    # -- a write -----------------------------------------------------------------------

    def moved(self, items):
        """What is no longer as it was when the set was made: [text]."""
        found = []
        for item in items:
            if not item["old"] and not item.get("field"):
                found += self._taken(item)
                continue
            try:
                status, ends, now = self._read(item["type"], item["id"])
            except rest.Answered as error:
                if error.code != 404:
                    raise
                found.append(f"{item['name']} is gone")
                continue
            if item.get("field"):
                if str(now.get(item["field"]) or "") != item["old"]:
                    found.append(f"{item['name']} has another {item['field']} now")
            elif status != item["old"]:
                found.append(f"{item['name']} is {status or 'of unknown status'} now, and "
                             f"was {item['old']}")
            elif ends != item["ends"]:
                found.append(f"{item['name']} has other ends now")
        return found

    def _taken(self, item):
        """Why what is to be added cannot be: [text]."""
        if item["type"] == VRF:
            taken = self._rows("ipam/vrfs", name=item["ends"][0])
        elif item["type"] == ADDRESS:
            taken = self._rows("ipam/ip-addresses", address=item["ends"][0].split("/")[0])
            taken = [row for row in taken if (
                _id(row.get("vrf")) if self.netbox else
                _id((row.get("parent") or {}).get("namespace"))) == item.get("space")]
        else:                       # `instead` is the cable that is deleted for this one
            taken = [cable for port in item["ports"]
                     if (cable := _id(self._read(INTERFACE, port)[2].get("cable")))
                     and cable not in item["instead"]]
        return [f"{self.source} has something else for {item['name']} now"] if taken else []

    def done(self, item):
        """Whether a write was made already, by a Holddown that was stopped after it."""
        if not item["id"]:
            return False
        try:
            status, _, now = self._read(item["type"], item["id"])
        except rest.Answered as error:
            if error.code != 404:
                raise
            return not item["new"]
        return (str(now.get(item["field"]) or "") if item.get("field") else status
                ) == item["new"]

    def write(self, item):
        """Make one write. RuntimeError when it is not made, or not known to be."""
        if not allowed(item):
            raise RuntimeError("this is not a write Holddown makes")
        moved = self.moved([item])
        if moved:
            raise RuntimeError(moved[0])
        if not item["old"] and not item.get("field"):
            self._add(item)
            return
        path = self._at(item["type"], item["id"])
        if not item["new"] and not item.get("field"):
            self._call(path, method="DELETE")
            return
        if item.get("field"):
            body = {item["field"]: item["new"]}
        else:
            body = {"status": self._said(item["new"]), **(item.get("set") or {})}
            if item.get("on") and self.netbox:
                body.update(assigned_object_type=INTERFACE,
                            assigned_object_id=item["on"]["id"])
            elif item.get("on"):
                self._place(item["id"], item["on"]["id"])
        self._call(path, body, "PATCH")
        status, _, now = self._read(item["type"], item["id"])
        status = str(now.get(item["field"]) or "") if item.get("field") else status
        if status != item["new"]:
            raise RuntimeError(f"{self.source} took the write, and the "
                               f"{item.get('field') or 'status'} is {status or 'unknown'}")

    def _place(self, address, interface):
        self._call("/api/ipam/ip-address-to-interface/",
                   {"ip_address": address, "interface": interface})

    def _add(self, item):
        space = {("vrf" if self.netbox else "namespace"): item["space"]} \
            if item.get("space") else {}
        if item["type"] == CABLE:
            self._cable(item["ports"], item["new"])
        elif item["type"] == VRF:
            made = self._call("/api/ipam/vrfs/", {"name": item["ends"][0], **space})
            # NetBox has a prefix in one VRF, and a prefix that leaves its pool's is handed
            # out again (seen on 4.7.6): there it stays where it is.
            if not self.netbox and item.get("prefix"):
                self._call("/api/ipam/vrf-prefix-assignments/",
                           {"vrf": made["id"], "prefix": item["prefix"]})
        else:
            made = self._call("/api/ipam/ip-addresses/", {
                "address": item["ends"][0], "status": self._said(item["new"]), **space,
                **({"assigned_object_type": INTERFACE, "assigned_object_id": item["on"]["id"]}
                   if self.netbox else {})})
            if not self.netbox:
                self._place(made["id"], item["on"]["id"])

    # -- what the source says of a router ----------------------------------------------

    def record(self, router):
        """What the source has of a router: {interface: {"id", "description", "mgmt",
        "cable", "far": "router:interface" or "", "addresses": [{"id", "address",
        "status", "space"}]}}."""
        if self.netbox:
            rows, addresses = self._rows("dcim/interfaces", device=router), {}
            for one in self._rows("ipam/ip-addresses", device=router):
                addresses.setdefault(one.get("assigned_object_id"), []).append(one)
        else:
            query = ("query ($name: [String]) { devices(name: $name) { interfaces { id name "
                     "description mgmt_only connected_interface { name device { name } } "
                     "cable { id } ip_addresses { id address status { name } "
                     "parent { namespace { id } } } } } }")
            answer = self._call("/api/graphql/", {"query": query,
                                                  "variables": {"name": [router]}})
            if answer.get("errors"):
                raise RuntimeError(f"nautobot GraphQL: {str(answer['errors'])[:200]}")
            rows = [row for one in answer["data"]["devices"] for row in one["interfaces"]]
            addresses = {row["id"]: row.get("ip_addresses") or () for row in rows}
        found = {}
        for row in rows:
            far = (next(iter(row.get("connected_endpoints") or ()), None) if self.netbox
                   else row.get("connected_interface")) or {}
            there = (far.get("device") or {}).get("name")
            found[row["name"]] = {
                "id": row["id"], "description": str(row.get("description") or ""),
                "mgmt": bool(row.get("mgmt_only")), "cable": _id(row.get("cable")),
                "far": f"{there}:{far.get('name')}" if there else "",
                "addresses": [{
                    "id": one["id"], "address": str(one["address"]), "status": _status(one),
                    "space": _id(one.get("vrf")) if self.netbox else _id(
                        (one.get("parent") or {}).get("namespace"))}
                    for one in addresses.get(row["id"], ())]}
        if not found:
            raise NotPlanned(f"{self.source} has no interfaces for {router}")
        return found

    def direct(self, cable):
        """The item that deletes a connected cable between two interfaces, or None where the
        cable is another kind (it ends on a patch panel or a circuit)."""
        status, which, found = self._read(CABLE, cable)
        if status != "connected" or len(which) != 2 or not all(
                one.startswith(INTERFACE + " ") for one in which):
            return None
        return {"type": CABLE, "id": cable, "name": _plain(
            f"cable {found.get('label') or '#' + str(cable)[:8]}"), "ends": which,
            "old": status, "new": ""}

    def retired(self, address):
        """The item that takes an address off a router that no longer has it."""
        status, which, _ = self._read(ADDRESS, address["id"])
        if status != RETIRE[ADDRESS][0]:
            return None
        return {"type": ADDRESS, "id": address["id"], "name": f"address {address['address']}",
                "ends": which, "old": status, "new": RETIRE[ADDRESS][1]}


def _number(raw, name, default, least, most):
    value = raw.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int) or not least <= value <= most:
        raise SystemExit(f"holddown: writes: {name} is a whole number from {least} to {most}")
    return value


def _pools(raw, source):
    """(prefix pools, VLAN pools, hold in seconds, most open) of the `reserve` section."""
    raw = raw or {}
    if not isinstance(raw, dict) or not set(raw) <= {"prefixes", "vlans", "hold_hours", "most"}:
        raise SystemExit("holddown: writes: reserve takes `prefixes`, `vlans`, `hold_hours` "
                         "and `most`")
    prefixes, vlans = {}, {}
    space = "vrf" if source == "netbox" else "namespace"
    try:
        for name, pool in (raw.get("prefixes") or {}).items():
            if not {"from", "length"} <= set(pool) <= {"from", "length", space}:
                raise ValueError(f"{name} takes `from`, `length` and `{space}`")
            network = ipaddress.ip_network(pool["from"])
            if not network.prefixlen <= int(pool["length"]) <= network.max_prefixlen:
                raise ValueError(f"the `length` of {name} does not fit in its `from`")
            prefixes[str(name)] = {"from": str(network), "length": int(pool["length"]),
                                   "space": str(pool.get(space) or "")}
        for name, pool in (raw.get("vlans") or {}).items():
            if set(pool) != {"group"}:
                raise ValueError(f"{name} takes `group`")
            if name in prefixes:
                raise ValueError(f"two pools are named {name}")
            vlans[str(name)] = {"group": str(pool["group"])}
    except (AttributeError, TypeError, ValueError) as error:
        raise SystemExit(f"holddown: writes: reserve: {error}") from None
    return (prefixes, vlans, 3600 * _number(raw, "hold_hours", 24, 1, 720),
            _number(raw, "most", 10, 1, 100))


SETTINGS = {"source", "env_file", "env", "reserve", "remove_after_days", "without_approval"}


def load(raw, inventory=None):
    """The Writes a policy's `writes` section asks for, or None without one."""
    if not raw:
        return None
    if not isinstance(raw, dict) or not (raw.get("env_file") or raw.get("env")):
        raise SystemExit("holddown: writes: a mapping with `source` and `env_file`, the file "
                         "with its address and a token that may change cables and circuits")
    if not set(raw) <= SETTINGS:
        raise SystemExit(f"holddown: writes: unknown setting "
                         f"{', '.join(sorted(map(str, set(raw) - SETTINGS)))}")
    source = raw.get("source") or (inventory or {}).get("source")
    if source not in NAMES:
        raise SystemExit(f"holddown: writes: unknown source '{source}' "
                         f"(known: {', '.join(NAMES)})")
    free = raw.get("without_approval") or []
    if not isinstance(free, list) or not set(free) <= {"description"}:
        raise SystemExit("holddown: writes: without_approval can list `description` and "
                         "nothing else")
    prefixes, vlans, hold, most = _pools(raw.get("reserve"), source)
    return Writes(source, dict(raw), prefixes, vlans, hold, most,
                  _number(raw, "remove_after_days", 30, 0, 3650), tuple(free))
