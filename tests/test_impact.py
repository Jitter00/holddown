import pytest

from holddown import effects as fx
from holddown import impact as im
from holddown import topology as tp
from holddown.adapters import junos

E = fx.Effect
DEVICES = {
    "ams1": {"site": "ams", "loopbacks": ["192.0.2.1"],
             "interfaces": {"ge-0/0/0": ["10.0.1.1/30"], "ge-0/0/1": ["10.0.3.2/30"]}},
    "lon1": {"site": "lon", "loopbacks": ["192.0.2.2"],
             "interfaces": {"ge-0/0/0": ["10.0.1.2/30"], "ge-0/0/1": ["10.0.2.1/30"]}},
    "par1": {"site": "par", "loopbacks": ["192.0.2.3"],
             "interfaces": {"ge-0/0/0": ["10.0.2.2/30"], "ge-0/0/1": ["10.0.3.1/30"]}},
}
AMS_LON = {"a": "ams1:ge-0/0/0", "b": "lon1:ge-0/0/0", "circuit": "AMS-LON-01"}
TRIANGLE = tp.parse({"devices": DEVICES, "links": [
    AMS_LON, {"a": "lon1:ge-0/0/1", "b": "par1:ge-0/0/0"},
    {"a": "par1:ge-0/0/1", "b": "ams1:ge-0/0/1"}]})
SINGLE = tp.parse({"devices": DEVICES, "links": [AMS_LON]})
MD5 = (E(fx.SESSION_RESET, "10.0.1.2", "authentication-key"),)


def test_ntp_and_snmp_on_two_routers():
    quiet = (E(fx.NONE, "snmp"), E(fx.NONE, "time"))
    impact = im.analyse(SINGLE, [("lon1", quiet), ("ams1", quiet)])
    assert impact.verdict == im.NONE
    assert impact.lines == ("NTP on lon1, ams1; SNMP on lon1, ams1: no forwarding impact.",)


def test_md5_on_a_single_circuit_is_service_impacting():
    impact = im.analyse(SINGLE, [("ams1", MD5)])
    assert impact.verdict == im.SERVICE
    assert impact.lines == (
        "BGP session ams1–lon1 over AMS-LON-01 (ams1:ge-0/0/0–lon1:ge-0/0/0) will flap "
        "(authentication-key changed). No redundant path: ams–lon lose connectivity while "
        "it is down.",)


def test_md5_with_a_redundant_path():
    impact = im.analyse(TRIANGLE, [("ams1", MD5)])
    assert impact.verdict == im.REDUNDANT
    assert impact.lines[0].endswith("Traffic has another path.")


def test_works_from_a_diff():
    diff = ('[edit protocols bgp group EBGP neighbor 10.0.1.2]\n'
            '+      authentication-key "$9$abc"; ## SECRET-DATA\n')
    impact = im.analyse(SINGLE, [("ams1", junos.effects(diff))])
    assert impact.verdict == im.SERVICE and "$9$" not in " ".join(impact.lines)


def test_link_down():
    down = (E(fx.LINK_DOWN, "ge-0/0/0.0"),)
    assert im.analyse(TRIANGLE, [("ams1", down)]).verdict == im.REDUNDANT
    impact = im.analyse(SINGLE, [("ams1", down)])
    assert impact.verdict == im.SERVICE and "AMS-LON-01" in impact.lines[0]


def test_ibgp_over_loopbacks():
    reset = (E(fx.SESSION_RESET, "192.0.2.2", "authentication-key"),)
    assert im.analyse(TRIANGLE, [("ams1", reset)]).verdict == im.UNKNOWN
    both = reset + (E(fx.LINK_DOWN, "ge-0/0/0"), E(fx.LINK_DOWN, "ge-0/0/1"))
    impact = im.analyse(TRIANGLE, [("ams1", both)])
    assert impact.verdict == im.SERVICE
    assert any("no longer reach each other" in line for line in impact.lines)


def test_readdressing():
    removed = (E(fx.LINK_DISRUPTED, "ge-0/0/0.0", fx.ADDRESS_REMOVED),
               E(fx.LINK_DISRUPTED, "ge-0/0/0.0", fx.ADDRESS_ADDED))
    one_end = im.analyse(SINGLE, [("ams1", removed)])
    assert one_end.verdict == im.SERVICE
    assert "readdressed on ams1 only" in one_end.lines[0]
    both = im.analyse(TRIANGLE, [("ams1", removed), ("lon1", removed)])
    assert both.verdict == im.REDUNDANT
    assert "Both ends" in both.lines[0]
    added = (E(fx.LINK_DISRUPTED, "ge-0/0/0.0", fx.ADDRESS_ADDED),)
    assert im.analyse(SINGLE, [("ams1", added)]).verdict == im.NONE


def test_mtu_may_disrupt():
    impact = im.analyse(SINGLE, [("ams1", (E(fx.LINK_DISRUPTED, "ge-0/0/0", "mtu"),))])
    assert impact.verdict == im.SERVICE and "may disrupt" in impact.lines[0]


def test_what_cannot_be_placed_is_unknown():
    assert im.analyse(None, [("ams1", MD5)]).verdict == im.UNKNOWN
    assert im.analyse(SINGLE, [("ams1", None)]).verdict == im.UNKNOWN
    assert im.analyse(SINGLE, [("ams1", (E(fx.UNKNOWN, "chassis"),))]).verdict == im.UNKNOWN
    assert im.analyse(SINGLE, [("ams1", (E(fx.ROUTING, "static"),))]).verdict == im.UNKNOWN
    # Service impact outranks what is unknown.
    mixed = im.analyse(SINGLE, [("ams1", MD5 + (E(fx.UNKNOWN, "chassis"),))])
    assert mixed.verdict == im.SERVICE


def test_a_policy_loads_its_topology_and_the_proxy_uses_it(tmp_path):
    from pathlib import Path

    import yaml

    from holddown import policy as pol
    from holddown import proxy

    raw = yaml.safe_load(Path(__file__).with_name("policy.yaml").read_text())
    (tmp_path / "topology.yaml").write_text(yaml.safe_dump({
        "devices": {"vsrx1": {"site": "ams", "interfaces": {"ge-0/0/0": ["10.0.1.1/30"]}},
                    "vsrx2": {"site": "lon", "interfaces": {"ge-0/0/0": ["10.0.1.2/30"]}}},
        "links": [{"a": "vsrx1:ge-0/0/0", "b": "vsrx2:ge-0/0/0", "circuit": "AMS-LON-01"}]}))
    raw["topology"] = {"file": "topology.yaml"}
    (tmp_path / "policy.yaml").write_text(yaml.safe_dump(raw))
    policy = pol.load(tmp_path / "policy.yaml")
    diff = ('[edit protocols bgp group EBGP neighbor 10.0.1.2]\n'
            '+      authentication-key "$9$abc"; ## SECRET-DATA\n')
    found = proxy.impact_of(policy, [("vsrx1", diff)])
    assert found["verdict"] == im.SERVICE and "AMS-LON-01" in found["lines"][0]
    # Without a topology a session or a link change could not be judged: no policy loads.
    del raw["topology"]
    (tmp_path / "policy.yaml").write_text(yaml.safe_dump(raw))
    with pytest.raises(SystemExit, match="names no topology"):
        pol.load(tmp_path / "policy.yaml")


def test_the_approver_signs_the_analysis_and_sees_it():
    from holddown import cli, signing

    analysis = im.analyse(SINGLE, [("ams1", MD5)]).record()
    base = ("h", "n", "approved", "ams1", "diff")
    assert signing.message(*base, impact=analysis) != signing.message(*base)
    other = {**analysis, "verdict": im.REDUNDANT}
    assert signing.message(*base, impact=analysis) != signing.message(*base, impact=other)
    record = {"id": "r1", "hash": "h" * 64, "status": "pending", "router": "ams1",
              "label": "production", "findings": ["bgp"], "impact": analysis,
              "diff": "[edit protocols bgp group EBGP neighbor 10.0.1.2]\n"
                      "+      authentication-key \"REDACTED\";"}
    labels = {label: (value, more) for label, value, more in cli.fields(record)[0]}
    assert labels["Holddown impact analysis"] == (im.HEADLINE[im.SERVICE],
                                                 analysis["lines"])
    assert "Configuration touched" in labels


def test_both_ends_of_one_session_are_said_once():
    other_end = (E(fx.SESSION_RESET, "10.0.1.1", "authentication-key"),)
    impact = im.analyse(SINGLE, [("ams1", MD5), ("lon1", other_end)])
    assert len(impact.lines) == 1
    assert "(authentication-key changed on both ends)" in impact.lines[0]


def test_a_removed_shutdown_is_not_a_new_session():
    diff = "[edit protocols bgp group EBGP neighbor 10.0.1.2]\n-      shutdown;\n"
    impact = im.analyse(SINGLE, [("ams1", junos.effects(diff))])
    assert impact.lines == ("ams1: BGP session with 10.0.1.2 is started again "
                            "(shutdown removed).",)


@pytest.mark.parametrize("lab, router, diff", [
    ("cml", "ios1", "+ router bgp 65001 / neighbor 10.0.1.2 shutdown"),
    ("cml-iosxe", "xe1", "+ router bgp[65001] neighbor[10.0.2.2] shutdown"),
    # Two links between the two routers of each CML lab since 2026-12-13: the other one
    # is a path.
    ("cml-iosxr", "xr1", "+ router bgp as[65001] neighbors neighbor[10.0.3.2] shutdown"),
    ("ceos", "eos1", "+ network-instances network-instance[default] protocols "
                     "protocol[oc-pol-types:BGP,BGP] bgp neighbors neighbor[10.0.4.2] "
                     "config enabled = false"),
    ("srlinux", "srl1", "insert / network-instance default protocols bgp neighbor 10.0.1.2 "
                        "admin-state disable"),
])
def test_every_lab_platform_is_judged(lab, router, diff):
    """A neighbour shut on each lab's link: judged, not undetermined; service impacting
    where the lab has one link between the two routers."""
    from pathlib import Path

    from holddown import policy as pol
    from holddown import proxy

    policy = pol.load(Path(__file__).parents[1] / "lab" / lab / "policy.yaml")
    found = proxy.impact_of(policy, [(router, diff)])
    if lab.startswith("cml"):
        assert found["verdict"] == im.REDUNDANT, found
        return
    assert found["verdict"] == im.SERVICE, found
    assert "No redundant path" in found["lines"][0]


# What is up now, read at the dry run.

def test_a_session_that_is_already_down_does_not_go_down():
    state = {"ams1": {"bgp": {"10.0.1.2": False}, "interfaces": {"ge-0/0/0": True}}}
    impact = im.analyse(SINGLE, [("ams1", (E(fx.SESSION_DOWN, "10.0.1.2"),))], state)
    assert impact.verdict == im.NONE
    assert impact.lines[0] == ("BGP session ams1–lon1 is already down (not Established): "
                               "this change does not take it down.")
    assert impact.lines[1] == "Now on ams1: BGP already down: 10.0.1.2."


def test_the_state_shown_is_only_what_bears_on_the_change():
    # Kept: the session the change takes down and another between the same two routers
    # (lon1's loopback). Left out: the session to par1, which the change has nothing to do with.
    state = {"ams1": {"bgp": {"10.0.1.2": True, "192.0.2.2": False, "10.0.3.1": True},
                      "interfaces": {"ge-0/0/0": True, "ge-0/0/1": True}}}
    impact = im.analyse(TRIANGLE, [("ams1", (E(fx.SESSION_DOWN, "10.0.1.2"),))], state)
    assert impact.lines[-1] == "Now on ams1: BGP up: 10.0.1.2; BGP already down: 192.0.2.2."
    impact = im.analyse(TRIANGLE, [("ams1", (E(fx.NONE, "snmp"),))], state)
    assert not any(line.startswith("Now on") for line in impact.lines)


def test_a_redundant_path_that_is_down_is_no_path():
    # The other way round, through par1, has its link from ams1 down.
    state = {"ams1": {"interfaces": {"ge-0/0/0": True, "ge-0/0/1": False}}}
    assert im.analyse(TRIANGLE, [("ams1", MD5)]).verdict == im.REDUNDANT
    impact = im.analyse(TRIANGLE, [("ams1", MD5)], state)
    assert impact.verdict == im.SERVICE and "No redundant path" in impact.lines[0]


def test_a_link_that_is_already_down_loses_nothing_more():
    state = {"ams1": {"interfaces": {"ge-0/0/0": False}}}
    impact = im.analyse(SINGLE, [("ams1", (E(fx.LINK_DOWN, "ge-0/0/0"),))], state)
    assert impact.verdict == im.NONE and "already down" in impact.lines[0]


def test_eos_short_interface_names_are_found():
    state = {"eos1": {"interfaces": {"Et1": False}}}
    assert im.interface_up(state, "eos1", "Ethernet1") is False
    assert im.interface_up(state, "eos1", "Ethernet2") is None


def test_state_lines_say_what_could_not_be_read():
    shown = {"ams1": {"bgp": None, "interfaces": {"ge-0/0/0": False, "ge-0/0/9": False}}}
    # Only the router's ports in the topology are said: a router has many that carry nothing.
    assert im.state_lines(shown, SINGLE) == [
        "Now on ams1: interfaces down: ge-0/0/0; not read: BGP sessions."]


def test_what_went_down_since_the_dry_run():
    before = {"bgp": {"10.0.1.2": True, "10.0.9.9": False}, "interfaces": {"e1": True}}
    assert im.state_changes(before, {"bgp": {"10.0.1.2": False, "10.0.9.9": True},
                                     "interfaces": {"e1": True}}) == [
        "BGP session 10.0.1.2 was up and is down now"]
    assert im.state_changes(before, {"bgp": {}, "interfaces": None}) == [
        "BGP session 10.0.1.2 was up and is gone now"]
    assert im.state_changes(before, before) == []


def test_what_is_said_of_several_routers_is_said_once():
    lines = ["leaf1: ethernet-1/1 is enabled.",
             "spine1: IGP metric on leaf1:e1–spine1:e1 changes; nothing is cut.",
             "A link will go down.",
             "leaf1: IGP metric on leaf1:e1–spine1:e1 changes; nothing is cut.",
             "edge1: IGP metric on leaf1:e1–spine1:e1 changes; nothing is cut.",
             "other: ethernet-1/1 is enabled."]          # not a router of this change
    touches = [(), ("spine1",), ("x",), ("leaf1", "spine1"), ("edge1",)]
    merged, names = im._merged(lines, touches, {"leaf1", "spine1", "edge1"})
    assert merged == [
        "leaf1: ethernet-1/1 is enabled.",
        "spine1, leaf1 and edge1: IGP metric on leaf1:e1–spine1:e1 changes; nothing is cut.",
        "A link will go down.",
        "other: ethernet-1/1 is enabled."]
    assert names == [(), ("spine1", "leaf1", "edge1"), ("x",), ()]


def test_an_analysis_keeps_one_set_of_names_for_each_line():
    impact = im.analyse(None, [("r1", None), ("r2", None)])
    assert impact.lines == ("r1 and r2: Holddown cannot read what this platform's changes "
                            "do: impact not determined.",)
    assert len(impact.touches) == len(impact.lines) and impact.verdict == im.UNKNOWN


def test_the_state_at_the_dry_run_is_shown_apart_from_what_the_change_does():
    from holddown import cli

    record = {"id": "r1", "hash": "h" * 64, "status": "pending", "router": "leaf1",
              "label": "production", "findings": ["igp"], "diff": "+ x",
              "impact": {"verdict": im.REDUNDANT, "touches": [], "lines": [
                  "leaf1 and spine1: IGP metric changes.",
                  "Now on spine1: IGP up: ethernet-1/2.0 10.0.0.2.",
                  "Now on leaf1: interfaces down: ethernet-1/1."]}}
    found = cli.fields(record)[0]
    labels = [label for label, _, _ in found]
    at = labels.index("Holddown impact analysis")
    assert found[at][2] == ["leaf1 and spine1: IGP metric changes."]
    assert found[at + 1] == ("The network at the dry run", "", [
        "spine1: IGP up: ethernet-1/2.0 10.0.0.2.", "leaf1: interfaces down: ethernet-1/1."])
    record["impact"]["lines"] = record["impact"]["lines"][:1]
    assert "The network at the dry run" not in [label for label, _, _ in cli.fields(record)[0]]
