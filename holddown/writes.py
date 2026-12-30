"""What Holddown changes in NetBox or Nautobot itself: a planned link that goes live.

    writes:
      source: netbox                           # default: the inventory's source
      env_file: ~/.config/holddown/writes.env  # NETBOX_URL=... and NETBOX_TOKEN=...

An agent names, with a change set, the end of a link that the set brings up
(`brings_up: ["r1:ethernet-1/1"]`). Holddown follows the cable from there and finds what is
`planned` on the way: cables, and the circuits they run through. After every router of the
set is confirmed, it sets those to connected and active. Until then nothing is written, so
a change that is rolled back leaves the record as it was.

Holddown judges changes by this data (a connected link is a path another one can fail over
to), so the rules are narrow, and they are here and not in the policy:

- LIVE is all that is ever written: one field, of two types of object, from one value to
  one other. The agent names a link and never an object, a field or a value.
- A person approves every such set, also one of lab routers. The old and new values are in
  the text that is shown and signed.
- The object is read again before the commit and just before the write. One that is no
  longer as the approver saw it is not written.

The token is one of its own, that may change cables and circuits and nothing else.
"""
import urllib.parse
from dataclasses import dataclass

from .inventory import NAMES, rest
from .notify import _plain

PLANNED = "planned"
# Where the ports of a patch panel are: Nautobot's trace names them without their device.
PANEL = {"dcim.frontport": "front-ports", "dcim.rearport": "rear-ports"}
# type -> (its place in the API, the status it gets)
LIVE = {"dcim.cable": ("dcim/cables", "connected"),
        "circuits.circuit": ("circuits/circuits", "active")}
MOST = 10           # link ends one change set can name


class NotPlanned(ValueError):
    """There is nothing to bring up where the agent said, or not in a state to."""


def text(item):
    """One write, as the approver, the agent and the log are told of it."""
    return f"{item['name']}: status {item['old']} -> {item['new']}"


def _nodes(side):
    """One side of a step of a trace: a list on NetBox, one object or null on Nautobot."""
    return [node for node in (side if isinstance(side, list) else [side]) if node]


@dataclass
class Writes:
    source: str
    settings: dict

    def _call(self, path, body=None, method=None):
        return rest.call(self.source, self.settings, path, body, method)

    def _read(self, kind, key):
        """(status, ends, the object) as it is now. `ends` says which one it is: a cable
        that was moved to other ports since is another link."""
        depth = "?depth=1" if self.source == "nautobot" else ""
        found = self._call(f"/api/{LIVE[kind][0]}/{urllib.parse.quote(str(key))}/{depth}")
        status = found.get("status") or {}
        status = str(status.get("value") or status.get("name") or "").lower()
        if kind == "circuits.circuit":
            ends = [str(found.get("cid"))]
        elif self.source == "netbox":
            ends = [f"{end.get('object_type')} {end.get('object_id')}"
                    for side in "ab" for end in found.get(f"{side}_terminations") or ()]
        else:
            ends = [f"{found.get(f'termination_{side}_type')} "
                    f"{found.get(f'termination_{side}_id')}" for side in "ab"]
        return status, sorted(ends), found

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
        if kind == "circuits.circuit":
            return _plain(f"circuit {found.get('cid')}")
        near, far = (" + ".join(map(self._end, side)) or "nothing" for side in (near, far))
        return _plain(f"cable {found.get('label') or '#' + str(key)[:8]} ({near} - {far})")

    def _path(self, router, port):
        """What the link at an interface runs through, in order: [(type, id, near end,
        far end)] of its cables and circuits, each once."""
        asked = urllib.parse.urlencode({"device": router, "name": port})
        rows = [row for row in self._call(f"/api/dcim/interfaces/?{asked}").get("results") or ()
                if row.get("name") == port]
        if len(rows) != 1:
            raise NotPlanned(f"{self.source} has {len(rows) or 'no'} "
                             f"interface{'s' if len(rows) > 1 else ''} {router}:{port}")
        found = {}
        for near, cable, far in self._call(
                f"/api/dcim/interfaces/{urllib.parse.quote(str(rows[0]['id']))}/trace/"):
            near, far = _nodes(near), _nodes(far)
            if cable:
                found["dcim.cable", cable["id"]] = near, far
            for node in (*near, *far):
                if node.get("circuit"):
                    found["circuits.circuit", node["circuit"]["id"]] = near, far
        if not found:
            raise NotPlanned(f"{self.source} has no cable at {router}:{port}")
        return [(*which, *sides) for which, sides in found.items()]

    def planned(self, ends):
        """What is planned on the links at `ends`, [(router, interface)]: a list of
        {"type", "id", "name", "ends", "old", "new"}. NotPlanned says why there is none."""
        items = {}
        for router, port in ends:
            any_here = False
            for kind, key, near, far in self._path(router, port):
                if (kind, key) not in items:        # else the link's other end was named too
                    old, which, found = self._read(kind, key)
                    new = LIVE[kind][1]
                    if old == new:
                        continue
                    name = self._name(kind, key, near, far, found)
                    if old != PLANNED:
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

    def moved(self, items):
        """What is no longer as it was when the set was made: [text]."""
        found = []
        for item in items:
            status, ends, _ = self._read(item["type"], item["id"])
            if status != item["old"]:
                found.append(f"{item['name']} is {status or 'of unknown status'} now, and "
                             f"was {item['old']}")
            elif ends != item["ends"]:
                found.append(f"{item['name']} has other ends now")
        return found

    def write(self, item):
        """Set one object live. RuntimeError when it is not written, or not known to be."""
        place, new = LIVE[item["type"]]
        if (item["old"], item["new"]) != (PLANNED, new):
            raise RuntimeError("this is not a write Holddown makes")
        moved = self.moved([item])
        if moved:
            raise RuntimeError(moved[0])
        self._call(f"/api/{place}/{urllib.parse.quote(str(item['id']))}/",
                   {"status": new if self.source == "netbox" else {"name": new.capitalize()}},
                   "PATCH")
        status, _, _ = self._read(item["type"], item["id"])
        if status != new:
            raise RuntimeError(f"{self.source} took the write, and the status is "
                               f"{status or 'unknown'}")


def load(raw, inventory=None):
    """The Writes a policy's `writes` section asks for, or None without one."""
    if not raw:
        return None
    if not isinstance(raw, dict) or not (raw.get("env_file") or raw.get("env")):
        raise SystemExit("holddown: writes: a mapping with `source` and `env_file`, the file "
                         "with its address and a token that may change cables and circuits")
    source = raw.get("source") or (inventory or {}).get("source")
    if source not in NAMES:
        raise SystemExit(f"holddown: writes: unknown source '{source}' "
                         f"(known: {', '.join(NAMES)})")
    return Writes(source, dict(raw))
