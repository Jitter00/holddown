"""VLAN changes: whether one only adds, or changes something that is there.

`interface.l2.vlan.add` is a change that cannot take traffic from what runs: a new VLAN, a
new tagged subinterface or SVI, a VLAN added to a trunk. Everything else about a VLAN is
`interface.l2.vlan.change`. A line alone does not say which it is: a new subinterface's tag
reads the same as a tag put on one that is there. So this reads the whole change list, and
only what the list shows to be new counts as added. What it does not show is a change.

Each platform says which of its lines are about VLANs; what they share is here.
"""
import re

from ..effects import VLAN_ADD, VLAN_CHANGE

# The SVI of a VLAN (Vlan10, BVI10, BDI10, irb.10, irb0.10): its number is the VLAN's, by
# definition or by custom.
SVI = re.compile(r"^(?:Vlan|BVI|BDI|irb\d*\.) ?(\d+)$", re.I)
_RANGE = re.compile(r"^(\d{1,4})(?:-|\.\.)(\d{1,4})$")


def members(text):
    """The VLANs in a value as a router writes a list of them (`1,10-20`, `120..130`,
    `[ 110 USERS ]`): numbers, and names as they are."""
    found = set()
    for word in re.split(r"[\s,\[\];\"]+", text or ""):
        span = _RANGE.match(word)
        if span:
            found.update(range(int(span[1]), int(span[2]) + 1))
        elif word:
            found.add(int(word) if word.isdigit() else word)
    return found


def judged(added):
    return VLAN_ADD if added else VLAN_CHANGE


def on_management(vlans, mgmt):
    """Whether one of these VLANs is the one a management SVI is in."""
    numbers = {int(found[1]) for name in mgmt or () if (found := SVI.match(name))}
    return bool(numbers & vlans)


class Changes:
    """What a whole change list shows: `lines` are (sign, steps, value) as iosxe.parse_line
    gives them."""

    def __init__(self, lines):
        self.lines = list(lines)
        self.added = {steps for sign, steps, _ in self.lines if sign == "+"}
        self.gone = {steps[:n] for sign, steps, _ in self.lines if sign == "-"
                     for n in range(1, len(steps) + 1)}

    def new(self, at, key):
        """Whether this list entry is made by the change: `key`, the leaf that makes it
        one, is added, and nothing in it is taken away."""
        return (*at, (key, None)) in self.added and at not in self.gone

    def grown(self, steps):
        """Whether a list of VLANs only gets longer: both the old and the new one are
        shown, and the new one has all of the old. A list that is only added may replace
        `all`, which is not shown."""
        old, new = set(), set()
        for sign, at, value in self.lines:
            if at == steps:
                (old if sign == "-" else new).update(members(value))
        return bool(old) and old <= new
