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
    # The name is not read as what uses it (seen on the cEOS lab, 2026-12-13).
    eos = ("ip prefix-list STATIC-OUT seq 10 permit 198.51.100.0/24\n"
           "route-map IBGP-OUT permit 10\n"
           "   match ip address prefix-list STATIC-OUT\n")
    assert adapters.policy_uses(eos, "STATIC-OUT") == ["other"]
    srl = ("set / routing-policy prefix-set STATIC prefix 198.51.100.0/24 mask-length-range exact\n"
           "set / routing-policy policy IBGP-OUT statement 20 match prefix prefix-set STATIC\n")
    assert adapters.policy_uses(srl, "STATIC") == ["routes"]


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
    assert impact.verdict == im.SHIFT and "nothing is cut" in impact.lines[0]
    assert impact.headline == "Traffic may shift; nothing is cut."
    assert impact.touches[0]                 # still something `affected` has to name
    # Worse than a description, better than a link that goes down with another path.
    quiet = E(fx.NONE, "interface", "description")
    down = E(fx.LINK_DOWN, "ge-0/0/0")
    metric = E(fx.IGP_LINK, "ge-0/0/0", fx.IGP_METRIC)
    assert im.analyse(SINGLE, [("ams1", (quiet, metric))]).verdict == im.SHIFT
    assert im.RANK.index(im.analyse(TRIANGLE, [("ams1", (down, metric))]).verdict) > (
        im.RANK.index(im.SHIFT))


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


# iBGP between ams1 and par1 by loopback: it stays up while a path between them does.
IBGP = (E(fx.SESSION_RESET, "192.0.2.3", "authentication-key"),)
JUNOS_RECEIVED = """
inet.0: 12 destinations, 14 routes (12 active, 0 holddown, 0 hidden)
  Prefix                  Nexthop              MED     Lclpref    AS path
* 10.9.0.0/16             192.0.2.3                    100        I
  10.10.0.0/16            192.0.2.3                    100        I
"""
IOS_RECEIVED = """BGP table version is 5, local router ID is 192.0.2.1
     Network          Next Hop            Metric LocPrf Weight Path
 *>i  10.9.0.0/16      192.0.2.3                0    100      0 i
 *>i 10.10.0.0/16     192.0.2.3                0    100      0 i

Total number of prefixes 2
"""


def test_received_prefixes():
    assert adapters.received_prefixes(JUNOS_RECEIVED) == ["10.9.0.0/16", "10.10.0.0/16"]
    assert adapters.received_prefixes(IOS_RECEIVED) == ["10.9.0.0/16", "10.10.0.0/16"]
    assert adapters.received_prefixes("% No such neighbor") is None
    assert adapters.received_prefixes("Total number of prefixes 0\n") == []
    assert junos.received("192.0.2.3", "CUST") == (
        "show route receive-protocol bgp 192.0.2.3 table CUST.inet.0")


def _received(own, other):
    return {"ams1": {"received": {"192.0.2.3": own, "192.0.2.2": other}}}


def test_a_multihop_flap_whose_routes_come_in_elsewhere():
    assert im.analyse(TRIANGLE, [("ams1", IBGP)]).verdict == im.UNKNOWN
    state = _received(["10.9.0.0/16"], ["10.9.0.0/16", "10.8.0.0/16"])
    impact = im.analyse(TRIANGLE, [("ams1", IBGP)], state)
    assert impact.verdict == im.REDUNDANT
    assert "the route ams1 learns over it comes in over other sessions" in impact.lines[0]
    two = im.analyse(TRIANGLE, [("ams1", IBGP)], _received(
        ["10.9.0.0/16", "10.8.0.0/16"], ["10.9.0.0/16", "10.8.0.0/16"]))
    assert "the 2 routes ams1 learns over it come in over other sessions" in two.lines[0]


def test_one_route_is_said_in_the_singular():
    one = im.analyse(TRIANGLE, [("ams1", IBGP)], _received(["10.9.0.0/16"], []))
    assert ("the route ams1 learns over it comes in over no other session (10.9.0.0/16); "
            "it is withdrawn while it is down, unless a less specific route covers it."
            in one.lines[0])
    some = im.analyse(TRIANGLE, [("ams1", IBGP)], _received(
        ["10.9.0.0/16", "10.8.0.0/16"], ["10.8.0.0/16"]))
    assert "1 of the 2 routes ams1 learns over it comes in over no other session" \
        in some.lines[0]


def test_a_multihop_flap_whose_routes_come_in_over_it_alone():
    state = _received(["10.9.0.0/16", "10.10.0.0/16"], ["10.9.0.0/16"])
    impact = im.analyse(TRIANGLE, [("ams1", IBGP)], state)
    assert impact.verdict == im.SERVICE and "1 of the 2 routes" in impact.lines[0]
    assert "10.10.0.0/16" in impact.lines[0]


def test_the_other_session_going_too_is_no_other_path():
    both = (*IBGP, E(fx.SESSION_DOWN, "192.0.2.2"))
    state = _received(["10.9.0.0/16"], ["10.9.0.0/16"])
    assert im.analyse(TRIANGLE, [("ams1", both)], state).verdict == im.SERVICE


def test_a_multihop_session_that_brings_nothing():
    impact = im.analyse(TRIANGLE, [("ams1", IBGP)], _received([], ["10.9.0.0/16"]))
    assert impact.verdict == im.NONE


# Found on the labs on 2026-12-13.
EOS_RECEIVED = """BGP routing table information for VRF default
Route status codes: s - suppressed contributor, * - valid, > - active, E - ECMP head
                    % - Pending best path selection
          Network                Next Hop              Metric  AIGP       LocPref Weight  Path
 * >      10.255.0.42/32         10.0.4.2              0       -          100     0       65002 i
"""
SRL_RECEIVED = """Status codes: u=used, *=valid, >=best, x=stale, b=backup, w=unused-weight-only
|  Status             Network                     Path-id                Next Hop    |
|   u*>      10.255.0.2/32               0                           10.0.1.2        |
1 received BGP routes : 1 used 1 valid
"""
SRL_RUNNING = """set / routing-policy prefix-set LO0 prefix 10.255.0.1/32 mask-length-range exact
set / routing-policy policy EXPORT-LO0 default-action policy-result reject
set / routing-policy policy EXPORT-LO0 statement 10 match prefix prefix-set LO0
set / network-instance default protocols bgp group EBGP export-policy [ EXPORT-LO0 ]
"""


def test_what_the_labs_print():
    assert adapters.received_prefixes(EOS_RECEIVED) == ["10.255.0.42/32"]
    assert adapters.received_prefixes(SRL_RECEIVED) == ["10.255.0.2/32"]
    assert adapters.policy_uses(SRL_RUNNING, "EXPORT-LO0") == ["BGP"]
    assert adapters.policy_uses(SRL_RUNNING, "LO0") == ["routes"]


# Received counts, read before any routes so that a full table is never fetched.
JUNOS_SUMMARY = """Peer   AS InPkt OutPkt OutQ Flaps Last Up/Dwn State|#Active/Received/Accepted
10.0.1.2              65002        691        692       0       0     5:10:00 Establ
  inet.0: 1/1/1/0
10.0.2.2              65002        637        638       0       1     4:45:45 Establ
  inet.0: 0/1/1/0
  inet6.0: 0/2/2/0
10.0.3.2         65003  637    638     0    1     4:45:45 0/912345/912345/0 0/0/0/0
192.168.15.21         65001          0          0       0       1     2:23:42 Active
"""
IOS_SUMMARY = """Neighbor     V    AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down  State/PfxRcd
10.0.12.2       4        65002      12      12        5    0    0 00:08:11        3
10.0.13.2       4        65003       0       0        1    0    0 never    Idle
"""
EOS_SUMMARY = """  Neighbor V AS    MsgRcvd MsgSent InQ OutQ Up/Down State PfxRcd PfxAcc PfxAdv
  10.0.4.2 4 65002            146       146    0    0 02:00:11 Estab   1012345 1012345 1
  10.0.4.6 4 65003              9        10    0    0 00:00:09 Idle(Admin)
"""


def test_received_counts():
    from holddown.adapters import eos as eos_
    assert junos.bgp_counts(JUNOS_SUMMARY) == {"10.0.1.2": 1, "10.0.2.2": 3, "10.0.3.2": 912345}
    assert ios.bgp_counts(IOS_SUMMARY) == {"10.0.12.2": 3}
    assert eos_.bgp_counts(EOS_SUMMARY) == {"10.0.4.2": 1012345}


def test_a_full_table_is_not_compared():
    sizes = {"192.0.2.3": 1012345, "192.0.2.2": 1009877}
    impact = im.analyse(TRIANGLE, [("ams1", IBGP)], {"ams1": {"received_counts": sizes}})
    assert impact.verdict == im.UNKNOWN
    assert ("1,012,345 routes come in over it; the other Established sessions send "
            "192.0.2.2 1,009,877. More than 2,000 routes") in impact.lines[0]


def test_ios_networks_without_a_length_are_read_by_their_class():
    """IOS on the lab, 2026-12-13: 198.51.100.0 is 198.51.100.0/24; a second path to the
    same network has no network column."""
    table = ("     Network          Next Hop            Metric LocPrf Weight Path\n"
             " *>   10.255.0.1/32    0.0.0.0                  0         32768 i\n"
             " *>   198.51.100.0     0.0.0.0                  0         32768 ?\n"
             " *>   10.0.0.0         10.0.1.2                 0             0 65002 ?\n"
             " *                     10.0.1.6                 0             0 65002 ?\n"
             " *>   172.16.0.0       10.0.1.2                 0             0 65002 i\n"
             "\nTotal number of prefixes 4 \n")
    assert adapters.received_prefixes(table) == [
        "10.255.0.1/32", "198.51.100.0/24", "10.0.0.0/8", "172.16.0.0/16"]


@pytest.mark.parametrize("sign, text, what", [
    ("+", "protocols ospf overload", fx.IGP_OVERLOAD),                     # Junos
    ("+", "protocols ospf overload timeout 300", fx.IGP_OVERLOAD),
    ("-", "protocols ospf overload", fx.IGP_OVERLOAD_OFF),
    ("+", "protocols isis overload", fx.IGP_OVERLOAD),
    ("+", "network-instance default protocols ospf instance main overload active true",
     fx.IGP_OVERLOAD),                                                      # SR Linux
    ("+", "network-instance default protocols ospf instance main overload active false",
     fx.IGP_OVERLOAD_OFF),
    ("-", "network-instance default protocols ospf instance main overload",
     fx.IGP_OVERLOAD_OFF),
    ("+", "router ospf 1 max-metric router-lsa", fx.IGP_OVERLOAD),          # IOS, EOS
    ("+", "router isis CORE set-overload-bit", fx.IGP_OVERLOAD),
    ("+", "protocols ospf", fx.IGP_ADDED),                                  # still the IGP itself
])
def test_a_router_drained_in_the_igp_is_not_the_igp_started(sign, text, what):
    assert fx.routing_effect(sign, "routing.igp", text) == E(fx.IGP_LINK, "", what)


def test_a_drain_moves_traffic_and_cuts_nothing():
    from holddown.adapters import junos
    drained = junos.effects("[edit protocols ospf]\n+    overload;\n")
    assert drained == (E(fx.IGP_LINK, "", fx.IGP_OVERLOAD),)
    state = {"ams1": {"igp": {"ge-0/0/0.0 192.0.2.2": True, "ge-0/0/1.0 192.0.2.3": True}}}
    impact = im.analyse(TRIANGLE, [("ams1", drained)], state)
    assert impact.verdict == im.SHIFT
    assert "is drained" in impact.lines[0] and "stay up; nothing is cut" in impact.lines[0]
    assert "started" not in impact.lines[0] and impact.touches[0]
    back = im.analyse(TRIANGLE, [("ams1", (E(fx.IGP_LINK, "", fx.IGP_OVERLOAD_OFF),))], state)
    assert back.verdict == im.SHIFT and "put back" in back.lines[0]
    # Without the adjacencies read it is still a drain, with no links to name.
    bare = im.analyse(TRIANGLE, [("ams1", drained)])
    assert bare.verdict == im.SHIFT and " over " not in bare.lines[0]
