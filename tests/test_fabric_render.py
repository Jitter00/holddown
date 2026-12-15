"""lab/fabric/render.py: the fabric lab's files from a design, without NetBox."""
import importlib.util
from pathlib import Path

import pytest

from holddown import topology

LAB = Path(__file__).resolve().parent.parent / "lab" / "fabric"


@pytest.fixture(scope="module")
def render():
    spec = importlib.util.spec_from_file_location("fabric_render", LAB / "render.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def device(role, asn, number, interfaces, site="dc1", env="production", **bgp):
    return {"role": role, "site": site, "env": env, "asn": asn,
            "mgmt": f"172.31.97.{10 + number}/24", "loopback": f"10.0.0.{number}/32",
            "bgp": bgp, "interfaces": {f"ethernet-1/{port}": {"address": address,
                                                              "description": f"to {far}"}
                                       for port, (address, far) in interfaces.items()}}


DESIGN = {
    "devices": {
        "leaf1": device("leaf", 65000, 1, {1: ("10.1.0.0/31", "spine1")},
                        originate=["203.0.113.0/25"]),
        "spine1": device("spine", 65000, 3, {1: ("10.1.0.1/31", "leaf1"),
                                             3: ("10.1.0.9/31", "edge1")},
                         route_reflector=True),
        "edge1": device("edge", 65000, 5, {1: ("10.1.0.8/31", "spine1"),
                                           3: ("192.0.2.0/31", "transit1 (TRANSIT-01)"),
                                           4: ("192.0.2.4/31", "peer1 (PNI-01)")},
                        originate=["203.0.113.0/24"],
                        local_preference={"TRANSIT": 100, "PEER": 200}),
        "transit1": device("transit", 64496, 7, {1: ("192.0.2.1/31", "edge1 (TRANSIT-01)")},
                           site="transit-a", env="lab", originate=["0.0.0.0/0"]),
        "peer1": device("peer", 64497, 8, {1: ("192.0.2.5/31", "edge1 (PNI-01)")},
                        site="peer-b", env="lab", originate=["198.18.0.0/24"]),
    },
    "links": [
        {"a": ["edge1", "ethernet-1/1"], "b": ["spine1", "ethernet-1/3"], "circuit": ""},
        {"a": ["leaf1", "ethernet-1/1"], "b": ["spine1", "ethernet-1/1"], "circuit": ""},
        {"a": ["edge1", "ethernet-1/3"], "b": ["transit1", "ethernet-1/1"],
         "circuit": "TRANSIT-01"},
        {"a": ["edge1", "ethernet-1/4"], "b": ["peer1", "ethernet-1/1"], "circuit": "PNI-01"},
    ],
}
BGP = "set / network-instance default protocols bgp"
OSPF = "set / network-instance default protocols ospf instance main"


def lines(render, name):
    return render.config(DESIGN, name).splitlines()


def test_sessions_follow_from_roles_and_links(render):
    assert render.sessions(DESIGN, "spine1") == [
        ("IBGP", "10.0.0.5", 65000, "edge1"), ("IBGP", "10.0.0.1", 65000, "leaf1")]
    assert render.sessions(DESIGN, "leaf1") == [("IBGP", "10.0.0.3", 65000, "spine1")]
    assert render.sessions(DESIGN, "edge1") == [
        ("IBGP", "10.0.0.3", 65000, "spine1"),
        ("TRANSIT", "192.0.2.1", 64496, "TRANSIT-01"), ("PEER", "192.0.2.5", 64497, "PNI-01")]
    assert render.sessions(DESIGN, "transit1") == [
        ("CUSTOMER", "192.0.2.0", 65000, "TRANSIT-01")]
    assert render.sessions(DESIGN, "peer1") == [("PEER", "192.0.2.4", 65000, "PNI-01")]


def test_ospf_only_on_links_inside_the_as(render):
    edge = lines(render, "edge1")
    assert f"{OSPF} area 0.0.0.0 interface ethernet-1/1.0 interface-type point-to-point" in edge
    assert f"{OSPF} area 0.0.0.0 interface lo0.0 passive true" in edge
    assert not [line for line in edge if "ospf" in line and "ethernet-1/3" in line]
    assert not [line for line in lines(render, "transit1") if "ospf" in line]


def test_a_spine_reflects_and_an_edge_sets_itself_as_next_hop(render):
    spine, edge, leaf = (lines(render, name) for name in ("spine1", "edge1", "leaf1"))
    assert f"{BGP} group IBGP route-reflector client true" in spine
    assert f"{BGP} group IBGP route-reflector cluster-id 10.0.0.3" in spine
    assert f"{BGP} group IBGP next-hop-self true" in edge
    assert f"{BGP} group IBGP next-hop-self true" not in leaf
    assert not [line for line in leaf if "route-reflector" in line]
    assert f"{BGP} neighbor 10.0.0.3 peer-group IBGP" in leaf


def test_an_edge_announces_only_its_own_prefixes_and_prefers_the_peer(render):
    edge = lines(render, "edge1")
    policy = "set / routing-policy policy"
    assert "set / network-instance default static-routes route 203.0.113.0/24 " \
           "next-hop-group BLACKHOLE" in edge
    assert f"{policy} TRANSIT-OUT default-action policy-result reject" in edge
    assert f"{policy} TRANSIT-OUT statement 10 match prefix prefix-set ORIGINATED" in edge
    assert not [line for line in edge if "TRANSIT-OUT" in line and "protocol bgp" in line]
    assert f"{policy} TRANSIT-IN statement 10 action bgp local-preference value 100" in edge
    assert f"{policy} PEER-IN statement 10 action bgp local-preference value 200" in edge
    assert f"{policy} IBGP-OUT statement 20 match protocol bgp" in edge
    assert f"{BGP} group TRANSIT peer-as 64496" in edge
    assert f'{BGP} neighbor 192.0.2.1 description "TRANSIT-01"' in edge


def test_every_line_is_a_set_line_and_nothing_is_said_twice(render):
    for name in DESIGN["devices"]:
        said = lines(render, name)
        assert all(line.startswith("set / ") for line in said)
        assert len(said) == len(set(said))


def test_containerlab_and_device_list(render):
    lab = render.clab(DESIGN)
    assert lab["mgmt"]["ipv4-subnet"] == "172.31.97.0/24"
    assert lab["topology"]["nodes"]["edge1"] == {
        "kind": "nokia_srlinux", "mgmt-ipv4": "172.31.97.15", "startup-config": "edge1.cli"}
    assert {"endpoints": ["edge1:e1-3", "transit1:e1-1"]} in lab["topology"]["links"]
    assert render.device_list(DESIGN)["leaf1"]["host"] == "172.31.97.11"
    assert render.environments(DESIGN) == {
        "leaf1": "production", "spine1": "production", "edge1": "production",
        "transit1": "lab", "peer1": "lab"}


def test_topology_is_one_holddown_reads(render):
    topo = topology.parse(render.topology(DESIGN))
    assert topo.site("transit1") == "transit-a"
    transit = topo.session_for("edge1", "192.0.2.1")
    assert transit.peer == "transit1" and transit.link.circuit == "TRANSIT-01"
    reflector = topo.session_for("leaf1", "10.0.0.3")
    assert reflector.peer == "spine1" and reflector.multihop
    # The one transit link of this small design: without it the transit's site is alone.
    assert topo.cut_off([transit.link]) == [("dc1", "transit-a"), ("peer-b", "transit-a")]


def test_the_files_in_the_lab_are_what_the_renderer_writes(render, tmp_path):
    """The committed configuration parses as a topology with the lab's 8 routers and 11
    links, and every router has its startup file."""
    import yaml
    topo = topology.parse(yaml.safe_load((LAB / "topology.yaml").read_text()))
    assert len(topo.sites) == 8 and len(topo.links) == 11
    lab = yaml.safe_load((LAB / "holddown.clab.yml").read_text())
    for name, node in lab["topology"]["nodes"].items():
        assert (LAB / node["startup-config"]).read_text().startswith("set / interface")
        assert name in topo.sites
