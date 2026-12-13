import pytest

from holddown import topology as tp

TRIANGLE = {
    "devices": {
        "ams1": {"site": "ams", "interfaces": {"ge-0/0/0": ["10.0.1.1/30"],
                                               "ge-0/0/1": ["10.0.3.2/30"]}},
        "lon1": {"site": "lon", "interfaces": {"ge-0/0/0": ["10.0.1.2/30"],
                                               "ge-0/0/1": ["10.0.2.1/30"]}},
        "par1": {"site": "par", "interfaces": {"ge-0/0/0": ["10.0.2.2/30"],
                                               "ge-0/0/1": ["10.0.3.1/30"]}},
    },
    "links": [
        {"a": "ams1:ge-0/0/0", "b": "lon1:ge-0/0/0", "circuit": "AMS-LON-01"},
        {"a": "lon1:ge-0/0/1", "b": "par1:ge-0/0/0"},
        {"a": "par1:ge-0/0/1", "b": "ams1:ge-0/0/1"},
    ],
}


def test_neighbor_resolves_to_its_link():
    topo = tp.parse(TRIANGLE)
    link = topo.link_to_neighbor("ams1", "10.0.1.2")
    assert link.name == "AMS-LON-01"
    assert link.other("ams1").device == "lon1"
    assert topo.links_on("ams1", "ge-0/0/0.0") == [link]
    assert topo.link_to_neighbor("ams1", "192.0.2.1") is None


def test_redundant_path_loses_nothing():
    topo = tp.parse(TRIANGLE)
    assert topo.cut_off([topo.link_to_neighbor("ams1", "10.0.1.2")]) == []


def test_single_link_is_cut_off():
    raw = {**TRIANGLE, "links": TRIANGLE["links"][:1]}
    topo = tp.parse(raw)
    assert topo.cut_off([topo.links[0]]) == [("ams", "lon")]


def test_bad_link_end_is_refused():
    with pytest.raises(ValueError, match="unknown device"):
        tp.parse({"devices": {"a": {}}, "links": [{"a": "a:x", "b": "b:y"}]})


def _with_loopbacks(raw):
    devices = {name: {**said, "loopbacks": [f"192.0.2.{n}"]}
               for n, (name, said) in enumerate(raw["devices"].items(), 1)}
    return tp.parse({**raw, "devices": devices})


def test_direct_and_multihop_sessions():
    topo = _with_loopbacks(TRIANGLE)
    direct = topo.session_for("ams1", "10.0.1.2")
    assert not direct.multihop and direct.peer == "lon1"
    ibgp = topo.session_for("ams1", "192.0.2.2")
    assert ibgp.multihop and ibgp.peer == "lon1"
    assert topo.session_for("ams1", "198.51.100.1") is None


def test_multihop_survives_when_the_igp_routes_round():
    topo = _with_loopbacks(TRIANGLE)
    ibgp, direct = topo.session_for("ams1", "192.0.2.2"), topo.session_for("ams1", "10.0.1.2")
    gone = [direct.link]
    assert topo.session_survives(ibgp, gone)
    assert not topo.session_survives(direct, gone)
    assert not topo.session_survives(ibgp, topo.links_on("ams1", "ge-0/0/0")
                                     + topo.links_on("ams1", "ge-0/0/1"))


def test_router_paths_within_one_site():
    topo = tp.parse({"devices": {"r1": {"site": "ams"}, "r2": {"site": "ams"}},
                     "links": [{"a": "r1:x", "b": "r2:x"}]})
    assert topo.cut_off(topo.links) == []          # same site: nothing for sites to lose
    assert not topo.reaches("r1", "r2", topo.links)


def test_duplicate_loopback_is_refused():
    with pytest.raises(ValueError, match="on both"):
        tp.parse({"devices": {"a": {"loopbacks": ["192.0.2.1"]},
                              "b": {"loopbacks": ["192.0.2.1/32"]}}})
