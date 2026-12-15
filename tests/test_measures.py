"""Three more things a change file can hold its change to: OSPF neighbours that are Full,
interfaces that count no more than so many new errors after the commit, and interfaces
that carry no more than so much traffic."""
import pytest
from test_baseline import Lab
from test_change_set import (  # noqa: F401  (state is a fixture)
    COMMIT,
    CONFIRM,
    POLICY,
    events,
    state,
)
from test_probes import ASKED, run_set

from holddown import adapters
from holddown import policy as pol
from holddown import state as st
from holddown.adapters import eos, ios, iosxe, iosxr, junos, srlinux

# What a lab vSRX (Junos 20.4) prints, cut to the lines that matter.
EXTENSIVE = """\
Physical interface: {name}, Enabled, Physical link is Up
  Interface index: 136, SNMP ifIndex: 517, Generation: 139
  Statistics last cleared: Never
  Traffic statistics:
   Input  bytes  :                81508                  {rate_in} bps
   Output bytes  :                52874                    {rate_out} bps
   Input  packets:                 1394                    0 pps
   Output packets:                  409                    0 pps
  Input errors:
    Errors: {errors_in}, Drops: 0, Framing errors: 0, Runts: 0, Policed discards: 0
  Output errors:
    Carrier transitions: 2, Errors: {errors_out}, Drops: 0, Collisions: 0, Aged packets: 0
  Egress queues: 8 supported, 4 in use
"""
NEIGHBOURS = """\
Address          Interface              State           ID               Pri  Dead
10.1.0.0         ge-0/0/0.0             Full            10.0.0.1         128    36
10.1.0.4         ge-0/0/1.0             {state}         10.0.0.2         128    33
"""
FILE = """\
ospf_full: {vsrx1: [10.0.0.1, 10.0.0.2]}
interface_errors: {vsrx1: [{interface: ge-0/0/0, max: 2}, ge-0/0/1]}
traffic: {vsrx1: [{interface: ge-0/0/0, max_bps: 1000}]}
"""


def load(tmp_path, file=FILE):
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY)
    (tmp_path / "changes").mkdir(exist_ok=True)
    (tmp_path / "changes" / "CR-7.yaml").write_text(file)
    return pol.load(path)


class Spine(Lab):
    """The two routers of a set and vsrx1, which the change file names: `full` is whether
    its second OSPF neighbour is Full, `errors` and `bps` are by interface."""

    def __init__(self, **more):
        super().__init__(routers=("xe1", "xe2", "vsrx1"), **more)
        self.now["vsrx1"].update(full=True, errors={"ge-0/0/0": 7, "ge-0/0/1": 0},
                                 bps={"ge-0/0/0": 208, "ge-0/0/1": 0})

    def show(self, router, command):
        box, words = self.now[router], command.split()
        if router == "vsrx1" and command == "show ospf neighbor":
            return NEIGHBOURS.format(state="Full" if box["full"] else "ExStart")
        if router == "vsrx1" and words[:2] == ["show", "interfaces"] and words[-1] == "extensive":
            name = words[2]
            if name not in box["errors"] or command in self.mute:
                return "error: device " + name + " not found"
            return EXTENSIVE.format(name=name, errors_in=box["errors"][name], errors_out=0,
                                    rate_in=box["bps"][name], rate_out=0)
        return super().show(router, command)


def run(policy, lab):
    return run_set(policy, lab, {"changes": ASKED["changes"], "change": "CR-7"})


def test_the_parsers_read_what_a_vsrx_prints():
    text = EXTENSIVE.format(name="ge-0/0/0", errors_in=3, errors_out=4, rate_in=208,
                            rate_out=1500)
    assert junos.counters(text, "ge-0/0/0") == {"errors": 7, "in_bps": 208, "out_bps": 1500}
    assert junos.counters(text, "ge-0/0/1") is None
    assert junos.counters(text, "ge-0/0/0.0") is None
    assert junos.counters("error: device ge-9/9/9 not found", "ge-9/9/9") is None
    assert junos.counters("  Logical interface ge-0/0/0.0 (Index 72)\n", "ge-0/0/0") is None
    full = adapters.ospf_full(NEIGHBOURS.format(state="Full"))
    assert full == {"10.1.0.0": True, "10.0.0.1": True, "10.1.0.4": True, "10.0.0.2": True}
    waiting = adapters.ospf_full(NEIGHBOURS.format(state="2Way"))
    assert waiting["10.0.0.1"] and not waiting["10.0.0.2"] and not waiting["10.1.0.4"]
    assert adapters.ospf_full("OSPF instance is not running\n") == {}


# cEOS 4.35, SR Linux 26.7, IOL 17.12, Catalyst 8000V 17.13 and IOS XRv 9000 7.11 as the
# lab routers print them through their servers, cut to the lines and keys that matter.
# IOSXE and IOSXR are as the documentation prints them: no lab interface had errors both
# ways, and no lab neighbour was in 2-Way.
IOSXE = """\
GigabitEthernet2 is up, line protocol is up
  Hardware is CSR vNIC, address is 5254.0012.3456 (bia 5254.0012.3456)
  5 minute input rate 2000 bits/sec, 3 packets/sec
  5 minute output rate 1000 bits/sec, 2 packets/sec
     1040 packets input, 97044 bytes, 0 no buffer
     3 input errors, 1 CRC, 0 frame, 0 overrun, 0 ignored
     1 output errors, 0 collisions, 1 interface resets
"""
IOSXR = """\
GigabitEthernet0/0/0/0 is up, line protocol is up
  Interface state transitions: 1
  30 second input rate 4000 bits/sec, 5 packets/sec
  30 second output rate 0 bits/sec, 0 packets/sec
     2 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored, 0 abort
     0 output errors, 0 underruns, 0 applique, 0 resets
"""
IOL = """\
Ethernet0/2 is up, line protocol is up
  Hardware is AmdP2, address is aabb.cc00.0120 (bia aabb.cc00.0120)
  Description: second link to ios2
  5 minute input rate 115000 bits/sec, 10 packets/sec
  5 minute output rate 114000 bits/sec, 10 packets/sec
     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored
     0 input packets with dribble condition detected
     1 output errors, 1 collisions, 2 interface resets
"""
C8000V = """\
GigabitEthernet2 is up, line protocol is up
  Hardware is vNIC, address is 5254.0021.90a7 (bia 5254.0021.90a7)
  5 minute input rate 1000 bits/sec, 1 packets/sec
  5 minute output rate 1000 bits/sec, 1 packets/sec
     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored
     0 watchdog, 0 multicast, 0 pause input
     0 output errors, 0 collisions, 0 interface resets
"""
XRV = """\

Tue Dec 15 11:26:30.322 UTC
GigabitEthernet0/0/0/0 is up, line protocol is up
  Interface state transitions: 1
  5 minute input rate 2000 bits/sec, 1 packets/sec
  5 minute output rate 2000 bits/sec, 1 packets/sec
     38 packets input, 17812 bytes, 0 total input drops
     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored, 0 abort
     78 packets output, 25633 bytes, 0 total output drops
     0 output errors, 0 underruns, 0 applique, 0 resets
"""
XRV_LOOPBACK = """\

Tue Dec 15 11:26:32.761 UTC
Loopback0 is up, line protocol is up
  Hardware is Loopback interface(s)
  Last clearing of "show interface" counters Unknown
  Input/output data rate is disabled.
"""
XRV_NEIGHBOURS = """\

Tue Dec 15 11:26:29.747 UTC

* Indicates MADJ interface
# Indicates Neighbor awaiting BFD session up

Neighbors for OSPF 1

Neighbor ID     Pri   State           Dead Time   Address         Interface
10.255.0.32     1     FULL/  -        00:00:37    10.0.3.2        GigabitEthernet0/0/0/0
    Neighbor is up for 00:01:01
10.255.0.32     1     FULL/  -        00:00:35    10.0.3.6        GigabitEthernet0/0/0/1
    Neighbor is up for 00:01:10

Total neighbor count: 2
"""
EOS = """\
Ethernet1 is up, line protocol is up (connected)
  Hardware is Ethernet, address is aac1.ab9a.fa85 (bia aac1.ab9a.fa85)
  5 minutes input rate 38 bps (0.0% with framing overhead), 0 packets/sec
  5 minutes output rate 1.25 Mbps (0.1% with framing overhead), 104 packets/sec
     0 runts, 0 giants
     0 input errors, 0 CRC, 0 alignment, 0 symbol, 0 input discards
     4 output errors, 0 collisions
"""
EOS_NEIGHBOURS = """\
Neighbor ID     Instance VRF      Pri State                  Dead Time   Address         Interface
10.255.0.43     1        default  0   FULL                   00:00:36    10.0.5.2        Ethernet2
10.255.0.43     1        default  0   {state}                00:00:34    10.0.5.6        Ethernet3
"""
IOS_NEIGHBOURS = """\
Neighbor ID     Pri   State           Dead Time   Address         Interface
10.255.0.2        1   FULL/DR         00:00:33    10.0.12.2       GigabitEthernet2
10.255.0.3        0   2WAY/DROTHER    00:00:31    10.0.13.3       GigabitEthernet3
10.255.0.4        0   FULL/  -        00:00:39    10.0.14.4       GigabitEthernet4
"""
SRL = ('{"name": "ethernet-1/1", "oper-state": "up", "statistics": {"in-error-packets": "2", '
       '"out-error-packets": "1"}, "traffic-rate": {"in-bps": "580", "out-bps": "0"}}')
SRL_NEIGHBOURS = ('{"network-instance": [{"name": "default", "protocols": {"ospf": {"instance": '
                  '[{"name": "main", "area": [{"area-id": "0.0.0.0", "interface": ['
                  '{"interface-name": "ethernet-1/1.0", "neighbor": [{"router-id": '
                  '"10.0.0.3", "adjacency-state": "full"}]}, {"interface-name": '
                  '"ethernet-1/2.0", "neighbor": [{"router-id": "10.0.0.4", '
                  '"adjacency-state": "%s"}]}]}]}]}}}]}')


@pytest.mark.parametrize("platform, text, name, found", [
    (iosxe, IOSXE, "GigabitEthernet2", {"errors": 4, "in_bps": 2000, "out_bps": 1000}),
    (ios, IOSXE, "GigabitEthernet2", {"errors": 4, "in_bps": 2000, "out_bps": 1000}),
    (iosxe, IOSXE, "Gi2", None),                    # named in full, as the router prints it
    (iosxe, "% Invalid input detected at '^' marker.", "GigabitEthernet9", None),
    (iosxr, IOSXR, "GigabitEthernet0/0/0/0", {"errors": 2, "in_bps": 4000, "out_bps": 0}),
    (ios, IOL, "Ethernet0/2", {"errors": 1, "in_bps": 115000, "out_bps": 114000}),
    (ios, IOL, "Et0/2", None),
    (ios, "                               ^\n% Invalid input detected at '^' marker.\n",
     "Ethernet0/9", None),
    (iosxe, C8000V, "GigabitEthernet2", {"errors": 0, "in_bps": 1000, "out_bps": 1000}),
    (iosxe, "Error on xe1: ^ % Invalid input detected at '^' marker.", "GigabitEthernet9",
     None),
    (iosxr, XRV, "GigabitEthernet0/0/0/0", {"errors": 0, "in_bps": 2000, "out_bps": 2000}),
    (iosxr, XRV_LOOPBACK, "Loopback0", None),       # IOS XR keeps no counters for one
    (iosxr, "\nTue Dec 15 11:26:30.959 UTC\nInterface not found (GigabitEthernet0/0/0/9)\n",
     "GigabitEthernet0/0/0/9", None),
    (eos, EOS, "Ethernet1", {"errors": 4, "in_bps": 38, "out_bps": 1250000}),
    (eos, "% Invalid input at line 1", "Ethernet77", None),
    (srlinux, SRL, "ethernet-1/1", {"errors": 3, "in_bps": 580, "out_bps": 0}),
    (srlinux, f'{{"interface": [{SRL}]}}', "ethernet-1/1", {"errors": 3, "in_bps": 580,
                                                            "out_bps": 0}),
    (srlinux, SRL, "ethernet-1/2", None),
    (srlinux, "{\n}\n", "ethernet-1/55", None),     # one the router does not have
    (srlinux, "Error: Failed to parse value", "ethernet-1/1", None),
])
def test_every_platform_reads_an_interfaces_counters(platform, text, name, found):
    command, parse = platform.PLATFORM.counters
    assert name in command(name) and parse(text, name) == found


def test_every_platform_reads_which_neighbours_are_full():
    for platform in (ios, iosxe, eos):
        assert platform.PLATFORM.ospf_full[0] == "show ip ospf neighbor"
    assert iosxr.PLATFORM.ospf_full[0] == junos.PLATFORM.ospf_full[0] == "show ospf neighbor"
    found = ios.PLATFORM.ospf_full[1](IOS_NEIGHBOURS)
    assert found["10.255.0.2"] and found["10.0.12.2"] and found["10.255.0.4"]
    assert not found["10.255.0.3"] and not found["10.0.13.3"]        # 2-Way is not Full
    assert iosxr.PLATFORM.ospf_full[1](XRV_NEIGHBOURS) == {
        "10.255.0.32": True, "10.0.3.2": True, "10.0.3.6": True}
    # One router ID over two links: Full when it is on both.
    assert eos.PLATFORM.ospf_full[1](EOS_NEIGHBOURS.format(state="FULL"))["10.255.0.43"]
    half = eos.PLATFORM.ospf_full[1](EOS_NEIGHBOURS.format(state="INIT"))
    assert not half["10.255.0.43"] and half["10.0.5.2"] and not half["10.0.5.6"]
    command, parse = srlinux.PLATFORM.ospf_full
    assert command == srlinux.BASELINE["ospf"][0]
    assert parse(SRL_NEIGHBOURS % "full") == {"10.0.0.3": True, "10.0.0.4": True}
    assert parse(SRL_NEIGHBOURS % "two-way") == {"10.0.0.3": True, "10.0.0.4": False}
    assert parse("{\n}\n") == {} and parse("Parsing error") is None


def test_a_change_file_can_ask_for_them(tmp_path):
    found, problem = pol.read_change(load(tmp_path), "CR-7")
    assert not problem
    assert found["ospf_full"] == {"vsrx1": ["10.0.0.1", "10.0.0.2"]}
    assert found["interface_errors"] == {"vsrx1": [["ge-0/0/0", 2], ["ge-0/0/1", 0]]}
    assert found["traffic"] == {"vsrx1": [["ge-0/0/0", 1000]]}


@pytest.mark.parametrize("file, said", [
    ("ospf_full: {xe9: [10.0.0.1]}\n", "cannot read the OSPF neighbours of xe9"),
    ("traffic: {xe9: [{interface: Gi2, max_bps: 5}]}\n", "cannot read the interface counters"),
    ("ospf_full: {vsrx1: [leaf1]}\n", "not a neighbour's IPv4 address"),
    ("interface_errors: {vsrx1: [ge-0/0/0.0]}\n", "a unit"),
    ("interface_errors: {vsrx1: ['ge-0/0/0 | request system halt']}\n", "not the name"),
    ("interface_errors: {vsrx1: [{interface: ge-0/0/0, max: -1}]}\n", "whole number"),
    ("interface_errors: {vsrx1: [ge-0/0/0, {interface: ge-0/0/0, max: 4}]}\n", "twice"),
    ("traffic: {vsrx1: [ge-0/0/0]}\n", "an entry is interface and max_bps"),
    ("traffic: {vsrx1: [{interface: ge-0/0/0, max_bps: 1.5}]}\n", "whole number"),
    ("traffic: [ge-0/0/0]\n", "a list per router"),
])
def test_a_change_file_that_cannot_be_meant_is_not_used(tmp_path, file, said):
    found, problem = pol.read_change(load(tmp_path, file), "CR-7")
    assert found is None and said in problem and "do not retry" in problem


def test_a_set_that_keeps_to_them_is_confirmed(tmp_path):
    lab = Spine(then={"xe1": {"vsrx1": {"errors": {"ge-0/0/0": 9}}}})   # two more: allowed
    _, results = run(load(tmp_path), lab)
    assert [refused for refused, _ in results] == [False] * 5
    assert lab.sent(CONFIRM) == ["xe1", "xe2"]
    assert events("counters-read")[0]["counted"] == {"vsrx1": {"ge-0/0/0": 7, "ge-0/0/1": 0}}
    assert not events("measures-checked")[-1]["problems"]
    assert events("change-set-recorded")[0]["traffic"] == {"vsrx1": [["ge-0/0/0", 1000]]}
    # The counters are read before the first commit.
    names = [name if name != "execute_command" else args["command"]
             for name, args in lab.calls if not args.get("dry_run")]
    assert names.index("show interfaces ge-0/0/1 extensive") < names.index(COMMIT)


@pytest.mark.parametrize("then, said", [
    ({"full": False}, "vsrx1: the OSPF neighbour 10.0.0.2 is not Full"),
    ({"errors": {"ge-0/0/0": 10}},
     "ge-0/0/0 has counted 3 new errors since the commit, and 2 are allowed"),
    ({"errors": {"ge-0/0/1": 1}},
     "ge-0/0/1 has counted 1 new error since the commit, and none are allowed"),
    ({"bps": {"ge-0/0/0": 1001}},
     "the traffic on ge-0/0/0 is 1001 bps in and 0 bps out, above 1000 bps"),
])
def test_a_set_that_does_not_is_not_confirmed(tmp_path, then, said):
    lab = Spine(then={"xe2": {"vsrx1": then}})
    _, results = run(load(tmp_path), lab)
    assert not results[1][0]
    assert results[4][0] and "(state-not-reached)" in results[4][1] and said in results[4][1]
    assert not lab.sent(CONFIRM)


def test_counters_that_cannot_be_read_stop_the_commit(tmp_path):
    lab = Spine(mute=["show interfaces ge-0/0/1 extensive"])
    _, results = run(load(tmp_path), lab)
    assert results[1][0] and "(baseline-unread)" in results[1][1]
    assert "ge-0/0/1 on vsrx1" in results[1][1]
    assert not lab.sent(COMMIT)


def test_they_are_part_of_what_is_approved():
    one = st.set_hash(["a", "b"])
    hashes = {st.set_hash(["a", "b"], **{kind: {"vsrx1": [entry]}})
              for kind, entry in (("ospf_full", "10.0.0.1"),
                                  ("interface_errors", ["ge-0/0/0", 0]),
                                  ("traffic", ["ge-0/0/0", 1000]),
                                  ("traffic", ["ge-0/0/0", 2000]))}
    assert len(hashes) == 4 and one not in hashes
    shown = st.ChangeSet(
        "h", [{"router": "xe1", "diff": "+ x"}], "", ospf_full={"vsrx1": ["10.0.0.1"]},
        interface_errors={"vsrx1": [["ge-0/0/0", 2], ["ge-0/0/1", 0]]},
        traffic={"vsrx1": [["ge-0/0/0", 1000]]}).text("diff")
    assert "on vsrx1, the OSPF neighbour 10.0.0.1 has to be Full" in shown
    assert "on vsrx1, ge-0/0/0 may count at most 2 new errors after the commit" in shown
    assert "on vsrx1, ge-0/0/1 may count no new errors after the commit" in shown
    assert "on vsrx1, the traffic on ge-0/0/0 may not be above 1000 bps, in or out" in shown
