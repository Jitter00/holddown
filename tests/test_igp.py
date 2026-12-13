"""IGP adjacencies: read from each platform, and the graph the impact analysis walks."""
import json

import pytest
from test_impact import DEVICES, MD5, SINGLE, TRIANGLE

from holddown import adapters
from holddown import effects as fx
from holddown import impact as im
from holddown import topology as tp
from holddown.adapters import srlinux

E = fx.Effect

JUNOS_OSPF = """Address          Interface              State           ID               Pri  Dead
10.0.1.2         ge-0/0/0.0             Full            10.255.0.2       128    36
10.0.2.2         ge-0/0/1.0             Init            10.255.0.3       128    33
"""
IOS_OSPF = """Neighbor ID     Pri   State           Dead Time   Address         Interface
10.255.0.2        1   FULL/DR         00:00:38    10.0.12.2       GigabitEthernet2
"""
EOS_OSPF = """Neighbor ID     Instance VRF      Pri State        Dead Time   Address     Interface
10.255.0.2      1        default  1   FULL/DR      00:00:35    10.0.12.2   Ethernet1
"""
JUNOS_ISIS = """Interface             System         L State        Hold (secs) SNPA
ge-0/0/0.0            vsrx2          2  Up                   23  0:5:86:71:2a:c1
ge-0/0/1.0            vsrx3          2  Initializing         20  0:5:86:71:2a:c2
"""
XR_ISIS = """IS-IS 1 Level-2 adjacencies:
System Id      Interface                SNPA           State Hold Changed  NSF IPv4 BFD
xr2            Gi0/0/0/0                *PtoP*         Up    27   00:10:12 Yes None
Total adjacency count: 1
"""
IOS_ISIS = """Tag 1:
System Id       Type Interface     IP Address      State Holdtime Circuit Id
r2              L2   Gi2           10.0.12.2       UP    25       01
"""
EOS_ISIS = """Instance  VRF      System Id   Type Interface    SNPA     State Hold time   Circuit Id
1         default  eos2        L2   Ethernet1    P2P      UP    28          0F
"""
SRL_ISIS = json.dumps({"network-instance": [{"name": "default", "protocols": {"isis": {
    "instance": [{"name": "i1", "interface": [{"interface-name": "ethernet-1/1.0",
                                              "adjacency": [{"neighbor-system-id": "srl2",
                                                             "adjacency-state": "up"}]}]}]}}}]})
SRL_OSPF = json.dumps({"network-instance": [{"name": "default", "protocols": {"ospf": {
    "instance": [{"name": "main", "area": [{"area-id": "0.0.0.0", "interface": [
        {"interface-name": "ethernet-1/1.0", "neighbor": [
            {"router-id": "10.255.0.2", "adjacency-state": "full"}]}]}]}]}}}]})


@pytest.mark.parametrize("parse, text, found", [
    (adapters.ospf_adjacencies, JUNOS_OSPF, {"ge-0/0/0.0 10.255.0.2": True,
                                             "ge-0/0/1.0 10.255.0.3": False}),
    (adapters.ospf_adjacencies, IOS_OSPF, {"GigabitEthernet2 10.255.0.2": True}),
    (adapters.ospf_adjacencies, EOS_OSPF, {"Ethernet1 10.255.0.2": True}),
    (adapters.ospf_adjacencies, "\nOSPF instance is not running\n", {}),
    (adapters.isis_adjacencies, JUNOS_ISIS, {"ge-0/0/0.0 vsrx2": True,
                                             "ge-0/0/1.0 vsrx3": False}),
    (adapters.isis_adjacencies, XR_ISIS, {"Gi0/0/0/0 xr2": True}),
    (adapters.isis_adjacencies, IOS_ISIS, {"Gi2 r2": True}),
    (adapters.isis_adjacencies, EOS_ISIS, {"Ethernet1 eos2": True}),
    (adapters.isis_adjacencies, "% IS-IS not running\n", {}),
    (srlinux.igp, SRL_ISIS, {"ethernet-1/1.0 srl2": True}),
    (srlinux.igp, SRL_OSPF, {"ethernet-1/1.0 10.255.0.2": True}),
    (srlinux.igp, "{\n}\n", {}),
    (srlinux.igp, "not json", None),
])
def test_adjacencies_by_interface(parse, text, found):
    assert parse(text) == found


def test_every_platform_reads_its_igp():
    from holddown.adapters import eos, ios, iosxe, iosxr, junos, junos_netconf
    for module in (eos, ios, iosxe, iosxr, junos, junos_netconf, srlinux):
        assert len(module.PLATFORM.igp) == 2, module.__name__


# On the triangle, OSPF runs over AMS-LON only: par1 runs it, but on another port.
OSPF_AMS_LON = {
    "ams1": {"igp": {"ge-0/0/0.0 192.0.2.2": True}},
    "lon1": {"igp": {"ge-0/0/0.0 192.0.2.1": True}},
    "par1": {"igp": {"ge-0/0/5.0 192.0.2.9": True}},
}


def test_a_link_without_an_adjacency_is_no_path_round():
    assert im.analyse(TRIANGLE, [("ams1", MD5)]).verdict == im.REDUNDANT
    impact = im.analyse(TRIANGLE, [("ams1", MD5)], OSPF_AMS_LON)
    assert impact.verdict == im.SERVICE
    assert any(line.startswith("Not a path round anything") and "par1" in line
               for line in impact.lines)


def test_a_link_with_an_established_bgp_session_is_a_path():
    state = {**OSPF_AMS_LON,
             "lon1": {**OSPF_AMS_LON["lon1"], "bgp": {"10.0.2.2": True}},
             "ams1": {**OSPF_AMS_LON["ams1"], "bgp": {"10.0.3.1": True}}}
    assert im.analyse(TRIANGLE, [("ams1", MD5)], state).verdict == im.REDUNDANT
    state["ams1"]["bgp"] = {"10.0.3.1": False}
    assert im.analyse(TRIANGLE, [("ams1", MD5)], state).verdict == im.SERVICE


def test_a_router_that_runs_no_igp_keeps_every_link():
    state = {**OSPF_AMS_LON, "par1": {"igp": {}}}
    assert im.analyse(TRIANGLE, [("ams1", MD5)], state).verdict == im.REDUNDANT


# The file lists AMS-LON only; the IGP shows the two links through Paris as well.
IGP_TRIANGLE = {
    "ams1": {"igp": {"ge-0/0/0.0 192.0.2.2": True, "ge-0/0/1.0 192.0.2.3": True}},
    "lon1": {"igp": {"ge-0/0/0.0 192.0.2.1": True, "ge-0/0/1.0 192.0.2.3": True}},
    "par1": {"igp": {"ge-0/0/0.0 192.0.2.2": True, "ge-0/0/1.0 192.0.2.1": True}},
}


def test_links_the_igp_shows_are_counted():
    impact = im.analyse(SINGLE, [("ams1", MD5)], IGP_TRIANGLE)
    assert impact.verdict == im.REDUNDANT
    counted = next(line for line in impact.lines if line.startswith("Counted as links"))
    assert "ams1:ge-0/0/1.0–par1:ge-0/0/1.0" in counted
    assert "seen by the IGP, not in the topology file" in counted


def test_an_interface_missing_from_the_file_is_judged_by_its_adjacency():
    down = (E(fx.LINK_DOWN, "ge-0/0/1"),)
    assert im.analyse(SINGLE, [("ams1", down)]).verdict == im.UNKNOWN
    assert im.analyse(SINGLE, [("ams1", down)], IGP_TRIANGLE).verdict == im.REDUNDANT
    only_paris = {"ams1": {"igp": {"ge-0/0/1.0 192.0.2.3": True}},
                  "par1": {"igp": {"ge-0/0/1.0 192.0.2.1": True}}}
    impact = im.analyse(SINGLE, [("ams1", down)], only_paris)
    assert impact.verdict == im.SERVICE and "ams–par" in impact.lines[0]


def test_an_igp_neighbour_by_host_name():
    topo = tp.parse({"devices": DEVICES, "links": []})
    state = {"ams1": {"igp": {"ge-0/0/0.0 lon1": True}},
             "lon1": {"igp": {"ge-0/0/0.0 ams1": True}}}
    assert [(str(link.a), str(link.b)) for link in im.igp_seen(topo, state)] == [
        ("ams1:ge-0/0/0.0", "lon1:ge-0/0/0.0")]


def test_adjacencies_not_read_are_said():
    state = {**OSPF_AMS_LON, "par1": {"igp": None}}
    impact = im.analyse(TRIANGLE, [("ams1", MD5)], state)
    assert impact.verdict == im.REDUNDANT
    assert "IGP adjacencies not read on par1: every link of that router in the topology " \
           "counts as a path." in impact.lines


def test_an_adjacency_lost_before_the_commit_is_a_change():
    assert im.state_changes({"igp": {"ge-0/0/0.0 192.0.2.2": True}},
                            {"igp": {"ge-0/0/0.0 192.0.2.2": False}}) == [
        "IGP adjacency ge-0/0/0.0 192.0.2.2 was up and is down now"]


def test_the_approver_sees_the_igp_and_not_ospf_twice():
    state = {"ams1": {"ospf": {"10.0.1.2": True}, "igp": {"ge-0/0/0.0 192.0.2.2": True}}}
    lines = im.state_lines(state)
    assert lines == ["Now on ams1: IGP up: ge-0/0/0.0 192.0.2.2."]
