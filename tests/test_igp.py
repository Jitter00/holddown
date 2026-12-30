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
                                              "adjacency": [{"neighbor-system-id": "0000.0000.0003",
                                                             "adjacency-level": "L2",
                                                             "neighbor-hostname": "srl3",
                                                             "state": "up"}]}]}]}}}]})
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
    (srlinux.igp, SRL_ISIS, {"ethernet-1/1.0 0000.0000.0003": True}),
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


def test_a_far_end_not_read_but_seen_in_the_igp_runs_it():
    """The SR Linux lab of 2026-12-13: a dry run reads srl1 only, and IS-IS names srl3
    by its system ID. srl3 is a neighbour over one of the two links, so the other link,
    with no adjacency, carries nothing."""
    topo = tp.parse({
        "devices": {"srl1": {"site": "a", "interfaces": {"ethernet-1/2": ["10.0.2.1/30"],
                                                         "ethernet-1/3": ["10.0.2.5/30"]}},
                    "srl3": {"site": "a", "interfaces": {"ethernet-1/1": ["10.0.2.2/30"],
                                                         "ethernet-1/2": ["10.0.2.6/30"]}}},
        "links": [{"a": "srl1:ethernet-1/2", "b": "srl3:ethernet-1/1"},
                  {"a": "srl1:ethernet-1/3", "b": "srl3:ethernet-1/2"}]})
    down = (E(fx.LINK_DOWN, "ethernet-1/2"),)
    one = {"srl1": {"igp": {"ethernet-1/2.0 0000.0000.0003": True}}}
    assert im.analyse(topo, [("srl1", down)], one).verdict == im.SERVICE
    both = {"srl1": {"igp": {"ethernet-1/2.0 0000.0000.0003": True,
                             "ethernet-1/3.0 0000.0000.0003": True}}}
    assert im.analyse(topo, [("srl1", down)], both).verdict == im.REDUNDANT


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


# BGP groups: their members, read at the dry run, are judged one session at a time.

JUNOS_GROUP = """Group Type: External                               Local AS: 65001
  Name: EBGP            Index: 0                   Flags: <Export Eval>
  Holdtime: 0
  Total peers: 2        Established: 1
  10.0.1.2+179
  10.0.3.1
  inet.0: 0/0/0/0
"""
IOS_GROUP = """BGP peer-group is CORE,  remote AS 65000
  BGP version 4
  Peer-group members:
    10.0.12.2  10.0.13.2
"""
EOS_GROUP = """BGP peer-group is CORE
  BGP version 4
  Static peer-group members:
    VRF default:
      10.0.12.2, state: Established
    VRF CUST:
      10.9.9.2, state: Idle
"""
XR_BGP = """router bgp 65000
 neighbor-group CORE
  remote-as 65000
 !
 neighbor 10.0.12.2
  use neighbor-group CORE
 !
 neighbor 10.0.12.9
  use neighbor-group OTHER
 !
 vrf CUST
  neighbor 10.9.9.2
   use neighbor-group CORE
  !
 !
!
"""
SRL_GROUPS = json.dumps({"network-instance": [
    {"name": "default", "protocols": {"bgp": {"neighbor": [
        {"peer-address": "10.0.1.2", "peer-group": "ebgp"},
        {"peer-address": "10.0.1.6", "peer-group": "other"}]}}},
    {"name": "CUST", "protocols": {"bgp": {"neighbor": [
        {"peer-address": "10.9.9.2", "peer-group": "ebgp"}]}}}]})


def test_group_members_from_each_platform():
    from holddown.adapters import iosxr, junos
    assert junos.group_members(JUNOS_GROUP, "EBGP") == ["10.0.1.2", "10.0.3.1"]
    assert junos.group_members("error: group not found", "EBGP") is None
    assert junos.BGP_GROUP[0]("EBGP", "CUST") == "show bgp group EBGP instance CUST"
    assert adapters.group_members(IOS_GROUP, "CORE") == ["10.0.12.2", "10.0.13.2"]
    assert adapters.group_members(EOS_GROUP, "CORE") == ["10.0.12.2"]
    assert adapters.group_members(EOS_GROUP, "CORE", "CUST") == ["10.9.9.2"]
    assert adapters.group_members("% No such peer-group", "CORE") is None
    assert iosxr.group_members(XR_BGP, "CORE") == ["10.0.12.2"]
    assert iosxr.group_members(XR_BGP, "CORE", "CUST") == ["10.9.9.2"]
    assert srlinux.group_members(SRL_GROUPS, "ebgp") == ["10.0.1.2"]
    assert srlinux.group_members(SRL_GROUPS, "ebgp", "CUST") == ["10.9.9.2"]


def test_a_group_is_judged_by_its_members():
    down = (E(fx.GROUP_DOWN, "EBGP"),)
    assert im.analyse(TRIANGLE, [("ams1", down)]).verdict == im.UNKNOWN
    state = {"ams1": {"groups": {"EBGP": ["10.0.1.2"]}}}
    impact = im.analyse(TRIANGLE, [("ams1", down)], state)
    assert impact.verdict == im.REDUNDANT
    assert impact.lines[0] == "ams1: every BGP session in group EBGP will go down: 10.0.1.2."
    # Without the IGP every link is a path: each session has the other round it.
    state = {"ams1": {"groups": {"EBGP": ["10.0.1.2", "10.0.3.1"]}}}
    assert im.analyse(TRIANGLE, [("ams1", down)], state).verdict == im.REDUNDANT
    # With it, the two links are paths by these sessions alone, and both go.
    state = {**BGP_ONLY, "ams1": {**BGP_ONLY["ams1"], **state["ams1"]}}
    impact = im.analyse(TRIANGLE, [("ams1", down)], state)
    assert impact.verdict == im.SERVICE


# Every router runs an IGP, on ports outside the triangle: its links are paths by their
# BGP sessions alone.
BGP_ONLY = {
    "ams1": {"igp": {"ge-0/0/5.0 x": True}, "bgp": {"10.0.1.2": True, "10.0.3.1": True}},
    "lon1": {"igp": {"ge-0/0/5.0 x": True}, "bgp": {"10.0.1.1": True, "10.0.2.2": True}},
    "par1": {"igp": {"ge-0/0/5.0 x": True}, "bgp": {"10.0.2.1": True, "10.0.3.2": True}},
}


def test_an_empty_group_takes_nothing_down():
    state = {"ams1": {"groups": {"EBGP": []}}}
    assert im.analyse(TRIANGLE, [("ams1", (E(fx.GROUP_DOWN, "EBGP"),))],
                      state).verdict == im.NONE


def test_bgp_as_a_whole_is_every_session_the_router_showed():
    state = {**BGP_ONLY, "ams1": {**BGP_ONLY["ams1"], "bgp": {
        "10.0.1.2": True, "10.0.3.1": True, "10.9.9.2@CUST": True}}}
    impact = im.analyse(TRIANGLE, [("ams1", (E(fx.GROUP_RESET, "", "local-as"),))], state)
    assert impact.verdict == im.SERVICE
    assert impact.lines[0] == ("ams1: every BGP session of BGP will flap (local-as changed): "
                               "10.0.1.2, 10.0.3.1.")


def test_an_unlisted_interface_already_down():
    down = (E(fx.LINK_DOWN, "ge-0/0/7"),)
    state = {"ams1": {"interfaces": {"ge-0/0/7": False}}}
    assert im.analyse(SINGLE, [("ams1", down)], state).verdict == im.NONE
    mtu = (E(fx.LINK_DISRUPTED, "ge-0/0/7", "mtu"),)
    assert im.analyse(SINGLE, [("ams1", mtu)], state).verdict == im.NONE


def test_an_unlisted_interface_without_an_adjacency_is_an_edge_port():
    state = {"ams1": {"interfaces": {"ge-0/0/7": True},
                      "igp": {"ge-0/0/0.0 192.0.2.2": True}}}
    impact = im.analyse(SINGLE, [("ams1", (E(fx.LINK_DOWN, "ge-0/0/7"),))], state)
    assert impact.verdict == im.UNKNOWN and "an edge port" in impact.lines[0]


def test_a_neighbour_known_by_its_system_id_is_named_from_the_topology():
    """What srl1 of lab/srlinux showed on SR Linux 26.7.2. The ID stays: it is what the
    router said, and the name is what the topology has."""
    topo = tp.parse({
        "devices": {"srl1": {}, "srl2": {}, "srl3": {}, "srl4": {}},
        "links": [{"a": "srl1:ethernet-1/2", "b": "srl3:ethernet-1/1"},
                  {"a": "srl1:ethernet-1/3", "b": "srl3:ethernet-1/2"},
                  {"a": "srl1:ethernet-1/5", "b": "srl3:ethernet-1/5"},
                  {"a": "srl1:ethernet-1/5", "b": "srl4:ethernet-1/5"},
                  {"a": "srl1:ethernet-1/6", "b": "srl4:ethernet-1/6"}]})

    def said(shown):
        [line] = im.state_lines({"srl1": {"igp": shown}}, topo)
        return line.removeprefix("Now on srl1: ").removesuffix(".")

    assert said({"ethernet-1/2.0 0000.0000.0003": True,
                 "ethernet-1/3.0 0000.0000.0003": False}) == (
        "IGP up: ethernet-1/2.0 srl3 (0000.0000.0003); "
        "IGP already down: ethernet-1/3.0 srl3 (0000.0000.0003)")
    for unsure in ("ethernet-1/4.0 0000.0000.0009",         # on no link of the topology
                   "ethernet-1/5.0 0000.0000.0003",         # two routers it could be
                   "ethernet-1/2.0 10.255.0.9",             # a router ID, not a system ID
                   "ethernet-1/2.0 core7"):                 # a name, and not srl3's
        assert said({unsure: True}) == f"IGP up: {unsure}"
    assert "srl4" not in said({"ethernet-1/6.0 0000.0000.0004": True,      # a shared segment
                               "ethernet-1/6.0 0000.0000.0005": True})
