"""Static routes, the IGP and routing policy: placed from each platform's diff, and
judged by the impact analysis."""
import pytest
from test_impact import SINGLE, TRIANGLE

from holddown import adapters
from holddown import effects as fx
from holddown import impact as im
from holddown.adapters import eos, ios, iosxe, iosxr, junos, srlinux

E = fx.Effect


@pytest.mark.parametrize("platform, diff, expected", [
    (junos, "[edit protocols ospf area 0.0.0.0]\n-    interface ge-0/0/0.0 {\n"
            "-        metric 10;\n-    }\n", (E(fx.IGP_LINK, "ge-0/0/0.0", "removed"),)),
    (junos, "[edit protocols ospf area 0.0.0.0 interface ge-0/0/0.0]\n+      metric 20;\n",
     (E(fx.IGP_LINK, "ge-0/0/0.0", "metric"),)),
    (junos, "[edit protocols ospf area 0.0.0.0 interface ge-0/0/0.0]\n+      passive;\n",
     (E(fx.IGP_LINK, "ge-0/0/0.0", "passive"),)),
    (junos, "[edit protocols]\n-   ospf {\n-       area 0.0.0.0 {\n"
            "-           interface ge-0/0/0.0;\n-       }\n-   }\n",
     (E(fx.IGP_LINK, "", "removed"),)),
    (junos, "[edit routing-options static]\n-    route 10.9.0.0/16 next-hop 10.0.1.2;\n",
     (E(fx.STATIC, "10.9.0.0/16 10.0.1.2", "removed"),)),
    (junos, "[edit policy-options policy-statement EXPORT term 1 then]\n+      reject;\n",
     (E(fx.POLICY, "EXPORT"),)),
    (ios, "+ router ospf 1 / passive-interface GigabitEthernet2",
     (E(fx.IGP_LINK, "GigabitEthernet2", "passive"),)),
    (ios, "- ip route 10.9.0.0 255.255.0.0 10.0.1.2",
     (E(fx.STATIC, "10.9.0.0/16 10.0.1.2", "removed"),)),
    (ios, "+ route-map RM permit 10 / set local-preference 200", (E(fx.POLICY, "RM"),)),
    (iosxe, "+ router ospf[1] passive-interface interface = GigabitEthernet2",
     (E(fx.IGP_LINK, "GigabitEthernet2", "passive"),)),
    (iosxe, "+ route-map[RM] route-map-without-order-seq[10] set local-preference = 200",
     (E(fx.POLICY, "RM"),)),
    (iosxr, "+ router ospf[1] areas area[0] interfaces interface[GigabitEthernet0/0/0/0] "
            "cost = 20", (E(fx.IGP_LINK, "GigabitEthernet0/0/0/0", "metric"),)),
    (eos, "+ network-instances network-instance[default] protocols protocol[OSPF ospfv2] "
          "ospfv2 areas area[0.0.0.0] interfaces interface[Ethernet1] config metric = 20",
     (E(fx.IGP_LINK, "Ethernet1", "metric"),)),
    (srlinux, "delete / network-instance default protocols ospf instance main area 0.0.0.0 "
              "interface ethernet-1/1.0", (E(fx.IGP_LINK, "ethernet-1/1.0", "removed"),)),
    (srlinux, "insert / network-instance default static-routes route 10.9.0.0/16 "
              "next-hop-group NH", (E(fx.STATIC, "10.9.0.0/16", "added"),)),
    (srlinux, "insert / routing-policy policy EXPORT default-action policy-result reject",
     (E(fx.POLICY, "EXPORT"),)),
])
def test_routing_placed(platform, diff, expected):
    assert platform.effects(diff) == expected


def test_what_cannot_be_placed_stays_routing():
    assert junos.effects("[edit protocols ospf]\n+   reference-bandwidth 100g;\n") == (
        E(fx.ROUTING, "igp", "ospf"),)


JUNOS_SET = """set protocols bgp group EBGP export EXPORT
set policy-options policy-statement EXPORT term 1 from prefix-list PL
set policy-options policy-statement EXPORT term 1 then accept
set policy-options policy-statement UNUSED then reject
set policy-options prefix-list PL 10.0.0.0/8
"""
IOS_RUNNING = """route-map RM permit 10
 match ip address prefix-list PL
 set local-preference 200
!
route-map IDLE permit 10
!
router bgp 65001
 neighbor 10.0.1.2 route-map RM in
!
"""


def test_where_a_policy_is_used():
    assert adapters.policy_uses(JUNOS_SET, "EXPORT") == ["BGP"]
    assert adapters.policy_uses(JUNOS_SET, "UNUSED") == []
    assert adapters.policy_uses(JUNOS_SET, "PL") == ["routes"]
    assert adapters.policy_uses(IOS_RUNNING, "RM") == ["BGP"]
    assert adapters.policy_uses(IOS_RUNNING, "IDLE") == []
    assert adapters.policy_uses(IOS_RUNNING, "PL") == ["other"]


def test_a_policy_nothing_uses_has_no_impact():
    change = [("ams1", (E(fx.POLICY, "UNUSED"),))]
    assert im.analyse(SINGLE, change).verdict == im.UNKNOWN
    state = {"ams1": {"policies": {"UNUSED": []}}}
    assert im.analyse(SINGLE, change, state).verdict == im.NONE
    state = {"ams1": {"policies": {"UNUSED": ["BGP"]}}}
    impact = im.analyse(SINGLE, change, state)
    assert impact.verdict == im.UNKNOWN and "used by BGP" in impact.lines[0]


def test_an_interface_taken_out_of_the_igp():
    out = (E(fx.IGP_LINK, "ge-0/0/0.0", fx.IGP_REMOVED),)
    assert im.analyse(SINGLE, [("ams1", out)]).verdict == im.SERVICE
    assert im.analyse(TRIANGLE, [("ams1", out)]).verdict == im.REDUNDANT
    passive = (E(fx.IGP_LINK, "ge-0/0/0.0", fx.IGP_PASSIVE),)
    assert im.analyse(SINGLE, [("ams1", passive)]).verdict == im.SERVICE
    active = (E(fx.IGP_LINK, "ge-0/0/0.0", fx.IGP_ACTIVE),)
    assert im.analyse(SINGLE, [("ams1", active)]).verdict == im.NONE


def test_a_metric_moves_traffic_and_cuts_nothing():
    impact = im.analyse(SINGLE, [("ams1", (E(fx.IGP_LINK, "ge-0/0/0", fx.IGP_METRIC),))])
    assert impact.verdict == im.REDUNDANT and "nothing is cut" in impact.lines[0]


def test_the_igp_removed_takes_its_adjacencies():
    gone = (E(fx.IGP_LINK, "", fx.IGP_REMOVED),)
    assert im.analyse(TRIANGLE, [("ams1", gone)]).verdict == im.UNKNOWN
    state = {"ams1": {"igp": {"ge-0/0/0.0 192.0.2.2": True, "ge-0/0/1.0 192.0.2.3": True}}}
    impact = im.analyse(TRIANGLE, [("ams1", gone)], state)
    assert impact.verdict == im.SERVICE and "ams–lon" in impact.lines[0]
    state = {"ams1": {"igp": {}}}
    assert im.analyse(TRIANGLE, [("ams1", gone)], state).verdict == im.NONE


def test_a_static_route_removed():
    gone = (E(fx.STATIC, "10.9.0.0/16 10.0.1.2", "removed"),)
    assert im.analyse(SINGLE, [("ams1", gone)]).verdict == im.UNKNOWN
    unused = {"ams1": {"routes_for": {"10.9.0.0/16": ["10.0.3.1"]}}}
    impact = im.analyse(SINGLE, [("ams1", gone)], unused)
    assert impact.verdict == im.NONE and "not the route in use" in impact.lines[0]
    assert im.analyse(SINGLE, [("ams1", gone)],
                      {"ams1": {"routes_for": {"10.9.0.0/16": ["10.0.1.2"]}}}
                      ).verdict == im.UNKNOWN


def test_a_static_route_added():
    over_a_link = (E(fx.STATIC, "10.9.0.0/16 10.0.1.2", "added"),)
    impact = im.analyse(SINGLE, [("ams1", over_a_link)])
    assert impact.verdict == im.NONE and "AMS-LON-01" in impact.lines[0]
    elsewhere = (E(fx.STATIC, "10.9.0.0/16 172.16.0.1", "added"),)
    assert im.analyse(SINGLE, [("ams1", elsewhere)]).verdict == im.UNKNOWN
