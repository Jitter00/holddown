"""BGP neighbours in a VRF: placed on the VRF's interfaces and loopbacks in the topology,
read from every platform's diff with their VRF, and named address@VRF in what a router
shows and in what a change is held to."""
import json

import pytest

from holddown import adapters
from holddown import effects as fx
from holddown import impact as im
from holddown import policy as pol
from holddown import topology as tp
from holddown.adapters import eos, ios, iosxe, iosxr, junos, junos_netconf, srlinux

E = fx.Effect

# Two routers with two links: ge-0/0/0 in the default VRF, ge-0/0/1 in CUST. The CUST
# link reuses the default link's addresses, as two VRFs may.
DEVICES = {
    "r1": {"site": "ams", "loopbacks": ["192.0.2.1"],
           "interfaces": {"ge-0/0/0": ["10.0.1.1/30"], "ge-0/0/1": ["10.0.1.1/30"]},
           "vrfs": {"CUST": {"interfaces": ["ge-0/0/1"], "loopbacks": ["192.0.2.1"]}}},
    "r2": {"site": "lon", "loopbacks": ["192.0.2.2"],
           "interfaces": {"ge-0/0/0": ["10.0.1.2/30"], "ge-0/0/1": ["10.0.1.2/30"]},
           "vrfs": {"CUST": {"interfaces": ["ge-0/0/1"], "loopbacks": ["192.0.2.22"]}}},
}
DEFAULT_LINK = {"a": "r1:ge-0/0/0", "b": "r2:ge-0/0/0", "circuit": "DEFAULT-01"}
CUST_LINK = {"a": "r1:ge-0/0/1", "b": "r2:ge-0/0/1", "circuit": "CUST-01"}
TWO = tp.parse({"devices": DEVICES, "links": [DEFAULT_LINK, CUST_LINK]})
ONE = tp.parse({"devices": DEVICES, "links": [CUST_LINK]})


def test_the_same_address_resolves_to_its_vrfs_link():
    assert TWO.link_to_neighbor("r1", "10.0.1.2").name == "DEFAULT-01"
    assert TWO.link_to_neighbor("r1", "10.0.1.2", "CUST").name == "CUST-01"
    assert TWO.link_to_neighbor("r1", "10.0.1.2", "OTHER") is None
    session = TWO.session_for("r1", "10.0.1.2", "CUST")
    assert (session.peer, session.vrf, session.link.name) == ("r2", "CUST", "CUST-01")


def test_a_loopback_is_found_in_its_vrf_only():
    assert TWO.session_for("r1", "192.0.2.22", "CUST").peer == "r2"
    assert TWO.session_for("r1", "192.0.2.22") is None
    assert TWO.session_for("r1", "192.0.2.2", "CUST") is None
    # 192.0.2.1 is r1's loopback in both VRFs: not a clash.
    assert TWO.loopbacks[("", "192.0.2.1")] == TWO.loopbacks[("CUST", "192.0.2.1")] == "r1"


def test_a_unit_is_in_its_ports_vrf():
    topo = tp.parse({"devices": {
        "r1": {"interfaces": {"ge-0/0/1.0": ["10.0.9.1/30"]},
               "vrfs": {"CUST": {"interfaces": ["ge-0/0/1"]}}},
        "r2": {"interfaces": {"ge-0/0/1.0": ["10.0.9.2/30"]}}},
        "links": [{"a": "r1:ge-0/0/1", "b": "r2:ge-0/0/1"}]})
    assert topo.vrf("r1", "ge-0/0/1.0") == "CUST"
    assert topo.interface_for("r1", "10.0.9.2", "CUST") == "ge-0/0/1.0"
    assert topo.vrfs("r1") == ["CUST"] and topo.vrfs("r2") == []


@pytest.mark.parametrize("vrfs,message", [
    ({"CUST": {"interfaces": ["ge-9/9/9"]}}, "not one of the device's interfaces"),
    ({"A": {"interfaces": ["ge-0/0/0"]}, "B": {"interfaces": ["ge-0/0/0"]}}, "also in A"),
    ({"default": {"interfaces": ["ge-0/0/0"]}}, "the default VRF"),
    ({"CUST; reload": {}}, "one word"),
    (["CUST"], "a mapping"),
])
def test_a_bad_vrf_is_refused(vrfs, message):
    with pytest.raises(ValueError, match=message):
        tp.parse({"devices": {"r1": {"interfaces": {"ge-0/0/0": []}, "vrfs": vrfs}}})


def test_one_loopback_on_two_devices_in_one_vrf_is_refused():
    with pytest.raises(ValueError, match="in vrf CUST on both"):
        tp.parse({"devices": {"a": {"vrfs": {"CUST": {"loopbacks": ["192.0.2.9"]}}},
                              "b": {"vrfs": {"CUST": {"loopbacks": ["192.0.2.9"]}}}}})


# One change on every platform: the CUST neighbour 10.0.1.2 shut down.
SHUT = [
    (junos, "[edit routing-instances CUST protocols bgp group EXT neighbor 10.0.1.2]\n"
            "+      shutdown;"),
    (junos_netconf, "+ routing-instances instance[CUST] protocols bgp group[EXT] "
                    "neighbor[10.0.1.2] shutdown"),
    (ios, "+ router bgp 65001 / address-family ipv4 vrf CUST / neighbor 10.0.1.2 shutdown"),
    (iosxe, "+ router bgp[65001] address-family with-vrf ipv4[unicast] vrf[CUST] "
            "ipv4-unicast neighbor[10.0.1.2] shutdown"),
    (iosxr, "+ router bgp as[65001] vrfs vrf[CUST] neighbors neighbor[10.0.1.2] shutdown"),
    (eos, "+ network-instances network-instance[CUST] protocols protocol[BGP,BGP] bgp "
          "neighbors neighbor[10.0.1.2] config enabled = false"),
    (srlinux, "insert / network-instance CUST protocols bgp neighbor 10.0.1.2 admin-state "
              "disable"),
]


@pytest.mark.parametrize("module,diff", SHUT, ids=[m.__name__.rsplit(".", 1)[1] for m, _ in SHUT])
def test_every_platform_reads_a_vrf_neighbour_with_its_vrf(module, diff):
    assert module.effects(diff) == (E(fx.SESSION_DOWN, "10.0.1.2", vrf="CUST"),)
    assert module.PLATFORM.bgp_expect(diff)[0] == {"10.0.1.2@CUST": "down"}


@pytest.mark.parametrize("module,diff", SHUT, ids=[m.__name__.rsplit(".", 1)[1] for m, _ in SHUT])
def test_every_platform_places_a_vrf_neighbour_on_its_link(module, diff):
    impact = im.analyse(ONE, [("r1", module.effects(diff))])
    assert impact.verdict == im.SERVICE
    assert impact.lines[0].startswith("BGP session r1–r2 (vrf CUST) over CUST-01")
    assert im.analyse(TWO, [("r1", module.effects(diff))]).verdict == im.REDUNDANT


def test_the_default_neighbour_is_not_the_vrfs():
    found = ios.effects("+ router bgp 65001 / neighbor 10.0.1.2 shutdown")
    assert found == (E(fx.SESSION_DOWN, "10.0.1.2"),)
    assert ios.bgp_expect("+ router bgp 65001 / neighbor 10.0.1.2 shutdown")[0] == {
        "10.0.1.2": "down"}


@pytest.mark.parametrize("module,diff", [
    (ios, "- router bgp 65001 / address-family ipv4 vrf CUST"),
    (iosxr, "- router bgp as[65001] vrfs vrf[CUST]"),
    (junos, "[edit routing-instances CUST protocols]\n-   bgp {\n-       group EXT;\n-   }"),
])
def test_a_vrfs_bgp_removed_is_its_sessions_going_down(module, diff):
    assert E(fx.GROUP_DOWN, "", vrf="CUST") in module.effects(diff)
    impact = im.analyse(ONE, [("r1", module.effects(diff))])
    assert "every BGP session of BGP in vrf CUST will go down" in impact.lines[0]


def test_other_routing_instance_statements_stay_routing():
    assert junos.findings("[edit routing-instances CUST]\n+   route-distinguisher 1:1;") == (
        "routing.instance",)
    assert junos_netconf.findings(
        "+ routing-instances instance[CUST] instance-type = vrf") == ("routing.instance",)


def test_a_neighbour_in_a_vrf_the_topology_lacks_is_not_determined():
    found = (E(fx.SESSION_DOWN, "10.0.1.2", vrf="OTHER"),)
    impact = im.analyse(ONE, [("r1", found)])
    assert impact.verdict == im.UNKNOWN
    assert impact.lines == ("r1: BGP session with 10.0.1.2 in vrf OTHER will go down; the "
                            "peer is not in the topology in vrf OTHER, so the impact is not "
                            "determined.",)


def test_a_vrf_session_already_down_is_no_impact():
    found = (E(fx.SESSION_DOWN, "10.0.1.2", vrf="CUST"),)
    state = {"r1": {"bgp": {"10.0.1.2": True, "10.0.1.2@CUST": False}}}
    impact = im.analyse(ONE, [("r1", found)], state)
    assert impact.verdict == im.NONE
    assert impact.lines[0].startswith("BGP session r1–r2 (vrf CUST) is already down")
    assert "BGP up: 10.0.1.2; BGP already down: 10.0.1.2@CUST" in impact.lines[-1]


def test_both_ends_of_a_vrf_session_are_said_once():
    found = {"r1": (E(fx.SESSION_RESET, "10.0.1.2", "authentication-key", "CUST"),),
             "r2": (E(fx.SESSION_RESET, "10.0.1.1", "authentication-key", "CUST"),)}
    impact = im.analyse(ONE, list(found.items()))
    assert len(impact.lines) == 1 and "changed on both ends" in impact.lines[0]


def test_settle_keeps_the_same_address_in_two_vrfs_apart():
    found = fx.settle([E(fx.SESSION_DOWN, "10.0.1.2"), E(fx.SESSION_UP, "10.0.1.2", vrf="CUST")])
    assert found == (E(fx.SESSION_DOWN, "10.0.1.2"), E(fx.SESSION_UP, "10.0.1.2", vrf="CUST"))


def test_srlinux_names_a_neighbour_with_its_network_instance():
    text = json.dumps({"network-instance": [
        {"name": "default", "protocols": {"bgp": {"neighbor": [
            {"peer-address": "10.0.1.2", "session-state": "established"}]}}},
        {"name": "CUST", "protocols": {"bgp": {"neighbor": [
            {"peer-address": "10.0.1.2", "session-state": "active"}]}}}]})
    assert srlinux.bgp_states(text) == {"10.0.1.2": True, "10.0.1.2@CUST": False}


@pytest.mark.parametrize("module,command", [
    (junos, "show bgp summary instance CUST"), (junos_netconf, "show bgp summary instance CUST"),
    (ios, "show ip bgp vpnv4 vrf CUST summary"), (iosxe, "show ip bgp vpnv4 vrf CUST summary"),
    (iosxr, "show bgp vrf CUST summary"), (eos, "show ip bgp summary vrf CUST"),
])
def test_each_platform_reads_one_vrfs_sessions(module, command):
    assert module.PLATFORM.bgp_vrf_command("CUST") == command
    assert module.PLATFORM.bgp_vrf_command("CUST").startswith(module.PLATFORM.bgp_command[:7])


def test_srlinux_reads_every_network_instance_at_once():
    assert srlinux.PLATFORM.bgp_vrf_command is None


@pytest.mark.parametrize("text,ok", [
    ("10.0.1.2", True), ("10.0.1.2@CUST", True), ("2001:db8::1@CUST", True),
    ("10.0.1.2@", False), ("10.0.1.2@CU ST", False), ("CUST", False),
])
def test_a_neighbour_in_a_vrf_is_named_address_at_vrf(text, ok):
    assert adapters.is_peer(text) is ok


def test_a_change_file_may_name_a_vrf_neighbour():
    assert pol.sessions({"r1": ["10.0.1.2@CUST"]}, "down") == {"r1": ["10.0.1.2@CUST"]}
    with pytest.raises(ValueError, match="address@VRF"):
        pol.sessions({"r1": ["10.0.1.2 CUST"]}, "down")
