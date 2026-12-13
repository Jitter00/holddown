"""Where a routing policy is used, and which prefixes a change to it can touch. The
configurations and outputs are trimmed from the labs (2026-12-13)."""
import pytest

from holddown import effects as fx
from holddown import impact as im
from holddown import policy_use as pu
from holddown.adapters import eos, ios, iosxr, junos, srlinux

E = fx.Effect

EOS_RUNNING = """\
ip prefix-list STATIC-OUT seq 10 permit 198.51.100.0/24
!
route-map IBGP-OUT permit 10
   match ip address prefix-list STATIC-OUT
   set local-preference 200
!
route-map IBGP-OUT permit 20
!
router bgp 65001
   router-id 10.255.0.41
   neighbor IBGP peer group
   neighbor IBGP remote-as 65001
   neighbor IBGP update-source Loopback0
   neighbor IBGP route-map IBGP-OUT out
   neighbor 10.0.4.2 remote-as 65002
   neighbor 10.255.0.43 peer group IBGP
   network 10.255.0.41/32
   redistribute static
!
"""

IOS_RUNNING = """\
ip prefix-list STATIC-OUT seq 10 permit 198.51.100.0/24
!
route-map LOOP-OUT permit 10
 match ip address prefix-list STATIC-OUT
 set metric 50
route-map LOOP-OUT permit 20
!
route-map REDIST permit 10
!
router bgp 65001
 neighbor LOOP peer-group
 neighbor LOOP remote-as 65002
 neighbor LOOP route-map LOOP-OUT out
 neighbor 10.0.1.2 remote-as 65002
 neighbor 10.0.1.2 prefix-list STATIC-OUT in
 neighbor 10.255.0.2 peer-group LOOP
 redistribute static route-map REDIST
 !
 address-family ipv4 vrf CUST
  neighbor 10.9.9.2 remote-as 65009
  neighbor 10.9.9.2 route-map LOOP-OUT in
 exit-address-family
!
"""

XR_RUNNING = """\
prefix-set STATIC-OUT
  198.51.100.0/24
end-set
!
route-policy LOOP-OUT
  if destination in STATIC-OUT then
    set med 50
    pass
  else
    pass
  endif
end-policy
!
route-policy PASS
  pass
end-policy
!
router bgp 65001
 neighbor-group LOOP
  remote-as 65002
  address-family ipv4 unicast
   route-policy PASS in
   route-policy LOOP-OUT out
  !
 !
 neighbor 10.255.0.32
  use neighbor-group LOOP
 !
 neighbor 10.0.3.2
  remote-as 65002
  address-family ipv4 unicast
   route-policy PASS in
   route-policy PASS out
  !
 !
!
"""

JUNOS_SET = """\
set policy-options prefix-list PL-LO 10.255.0.1/32
set policy-options policy-statement EXPORT-LO0 term lo0 from protocol direct
set policy-options policy-statement EXPORT-LO0 term lo0 from prefix-list PL-LO
set policy-options policy-statement EXPORT-LO0 term lo0 then accept
set policy-options policy-statement OUTER term a from policy EXPORT-LO0
set protocols bgp group EBGP export EXPORT-LO0
set protocols bgp group EBGP neighbor 10.0.1.2 description "vsrx2 over ge-0/0/0"
set protocols bgp group EBGP neighbor 10.0.2.2 import [ OUTER ]
set routing-instances CUST protocols bgp group C neighbor 10.9.9.2 export EXPORT-LO0
set protocols ospf export EXPORT-LO0
"""

SRL_FLAT = """\
set / routing-policy prefix-set LO0 prefix 10.255.0.1/32 mask-length-range exact
set / routing-policy prefix-set STATIC prefix 198.51.100.0/24 mask-length-range exact
set / routing-policy policy EXPORT-LO0 default-action policy-result reject
set / routing-policy policy EXPORT-LO0 statement 10 match prefix prefix-set LO0
set / routing-policy policy IBGP-OUT statement 10 match prefix prefix-set LO0
set / routing-policy policy IBGP-OUT statement 20 match prefix prefix-set STATIC
set / routing-policy policy IMPORT-ALL default-action policy-result accept
set / network-instance default protocols bgp group EBGP export-policy [ EXPORT-LO0 ]
set / network-instance default protocols bgp group EBGP import-policy [ IMPORT-ALL ]
set / network-instance default protocols bgp group IBGP export-policy [ IBGP-OUT ]
set / network-instance default protocols bgp group IBGP import-policy [ IMPORT-ALL ]
set / network-instance default protocols bgp neighbor 10.0.1.2 peer-group EBGP
set / network-instance default protocols bgp neighbor 10.255.0.3 peer-group IBGP
"""


def uses(graph, name):
    return [(u["kind"], u["peer"], u["direction"], u["vrf"], tuple(u["via"]))
            for u in pu.resolve(graph, name)]


def test_eos_a_prefix_list_reaches_the_peer_group_through_its_route_map():
    graph = pu.cisco_graph(EOS_RUNNING)
    assert uses(graph, "STATIC-OUT") == [("bgp", "10.255.0.43", "export", "", ("IBGP-OUT",))]
    assert pu.summary(graph, "STATIC-OUT")["entries"] == ["198.51.100.0/24"]
    assert pu.summary(graph, "STATIC-OUT")["kind"] == "prefix-list"


def test_ios_direct_filters_groups_vrfs_and_redistribution():
    graph = pu.cisco_graph(IOS_RUNNING)
    assert uses(graph, "STATIC-OUT") == [
        ("bgp", "10.0.1.2", "import", "", ()),
        ("bgp", "10.255.0.2", "export", "", ("LOOP-OUT",)),
        ("bgp", "10.9.9.2", "import", "CUST", ("LOOP-OUT",))]
    assert uses(graph, "REDIST") == [("redistribute", "", "", "", ())]


def test_iosxr_a_neighbour_group_and_a_policy_on_both_sides():
    graph = pu.iosxr_graph(XR_RUNNING)
    assert uses(graph, "STATIC-OUT") == [("bgp", "10.255.0.32", "export", "", ("LOOP-OUT",))]
    assert uses(graph, "PASS") == [("bgp", "10.255.0.32", "import", "", ()),
                                   ("bgp", "10.0.3.2", "import", "", ()),
                                   ("bgp", "10.0.3.2", "export", "", ())]
    assert pu.summary(graph, "STATIC-OUT")["entries"] == ["198.51.100.0/24"]


def test_junos_groups_neighbours_instances_chains_and_the_igp():
    graph = pu.junos_graph(JUNOS_SET)
    found = uses(graph, "PL-LO")
    assert ("bgp", "10.0.1.2", "export", "", ("EXPORT-LO0",)) in found
    assert ("bgp", "10.0.2.2", "export", "", ("EXPORT-LO0",)) in found
    assert ("bgp", "10.9.9.2", "export", "CUST", ("EXPORT-LO0",)) in found
    assert ("igp", "", "", "", ("EXPORT-LO0",)) in found
    # OUTER calls EXPORT-LO0 and is the import policy of one neighbour.
    assert ("bgp", "10.0.2.2", "import", "", ("EXPORT-LO0", "OUTER")) in found


def test_srlinux_prefix_sets_reach_the_groups_members():
    graph = pu.srlinux_graph(SRL_FLAT)
    assert uses(graph, "STATIC") == [("bgp", "10.255.0.3", "export", "", ("IBGP-OUT",))]
    assert uses(graph, "LO0") == [("bgp", "10.0.1.2", "export", "", ("EXPORT-LO0",)),
                                  ("bgp", "10.255.0.3", "export", "", ("IBGP-OUT",))]
    assert uses(graph, "IMPORT-ALL") == [("bgp", "10.0.1.2", "import", "", ()),
                                         ("bgp", "10.255.0.3", "import", "", ())]


def test_a_name_never_mentioned_is_new_and_one_mentioned_but_not_defined_is_unknown():
    graph = pu.cisco_graph(EOS_RUNNING)
    assert pu.summary(graph, "BRAND-NEW", EOS_RUNNING)["kind"] == "new"
    running = EOS_RUNNING + "route-map X permit 10\n   match ip address prefix-list GONE\n"
    assert pu.summary(pu.cisco_graph(running), "GONE", running) is None


@pytest.mark.parametrize("lines, kind, now, ranges", [
    # IOS: one entry added.
    (["+ ip prefix-list STATIC-OUT seq 20 permit 192.0.2.0/24 le 32"], "prefix-list", (),
     ["192.0.2.0/24"]),
    # IOS XE: an entry's lines, one of which carries the prefix.
    (["+ ip prefix-list prefixes[STATIC-OUT] seq[20] no = 20",
      "+ ip prefix-list prefixes[STATIC-OUT] seq[20] action = permit",
      "+ ip prefix-list prefixes[STATIC-OUT] seq[20] ip = 192.0.2.0/24"], "prefix-list", (),
     ["192.0.2.0/24"]),
    # IOS XE: only the action of an entry changes, the prefix is not in the change.
    (["- ip prefix-list prefixes[STATIC-OUT] seq[10] action = permit",
      "+ ip prefix-list prefixes[STATIC-OUT] seq[10] action = deny"], "prefix-list", (), None),
    # IOS XR: the set written out whole; only what differs counts.
    (["- routing-policy sets prefix-sets prefix-set[STATIC-OUT] rpl-prefix-set = prefix-set "
      "STATIC-OUT\\u000a  198.51.100.0/24\\u000aend-set",
      "+ routing-policy sets prefix-sets prefix-set[STATIC-OUT] rpl-prefix-set = prefix-set "
      "STATIC-OUT\\u000a  198.51.100.0/24,\\u000a  192.0.2.0/24\\u000aend-set"],
     "prefix-set", (), ["192.0.2.0/24"]),
    # SR Linux verbs.
    (["insert / routing-policy prefix-set STATIC prefix 192.0.2.0/24 mask-length-range exact"],
     "prefix-set", (), ["192.0.2.0/24"]),
    # Junos.
    (["+ policy-options prefix-list PL 10.9.0.0/16"], "prefix-list", (), ["10.9.0.0/16"]),
    # A policy's own statements: not placed (a condition taken away widens a term).
    (["- policy-options policy-statement P term t from route-filter 10.0.0.0/8 orlonger"],
     "policy", (), None),
    # Every entry taken away and none added: a route map may then match everything.
    (["delete / routing-policy prefix-set STATIC prefix 198.51.100.0/24 mask-length-range exact"],
     "prefix-set", ["198.51.100.0/24"], None),
])
def test_changed_ranges(lines, kind, now, ranges):
    assert pu.changed_ranges(lines, kind, now) == ranges


def test_within():
    assert pu.within("192.0.2.128/25", ["192.0.2.0/24"])
    assert pu.within("192.0.2.0/24", ["192.0.2.0/24"])
    assert not pu.within("192.0.0.0/16", ["192.0.2.0/24"])
    assert not pu.within("198.51.100.0/24", ["192.0.2.0/24"])


@pytest.mark.parametrize("parse, text, count", [
    (eos.sent_count, "  Prefix Statistics:\n                     Sent      Rcvd     Best Paths\n"
                     "    IPv4 Unicast:                     3         2              2\n", 3),
    (iosxr.sent_count, "  2 accepted prefixes, 0 are bestpaths\n"
                       "  Prefix advertised 2, suppressed 0, withdrawn 0\n", 2),
    (junos.sent_count, "  Table inet.0 Bit: 20000\n    Advertised prefixes:          1\n", 1),
    (ios.sent_count, "                                 Sent       Rcvd\n"
                     "  Prefix activity:               ----       ----\n"
                     "    Prefixes Current:               4          2 (Consumes 160 bytes)\n",
     4),
    (srlinux.sent_count, "    sent-routes 2\n", 2),
    (eos.sent_count, "% Neighbor not found\n", None),
])
def test_sent_counts(parse, text, count):
    assert parse(text) == count


# The analysis.

TOPO = None


def judged(read, routes=None):
    state = {"r1": {"policies": {"STATIC-OUT": read},
                    **({"policy_routes": routes} if routes is not None else {})}}
    return im.analyse(TOPO, [("r1", (E(fx.POLICY, "STATIC-OUT"),))], state)


EXPORT_USE = {"kind": "bgp", "peer": "10.255.0.32", "group": "LOOP", "direction": "export",
              "vrf": "", "via": ["LOOP-OUT"]}
SENT = {"export": {"10.255.0.32": ["10.255.0.31/32", "198.51.100.0/24"]}}


def test_a_prefix_list_change_that_touches_a_prefix_sent():
    impact = judged({"kind": "prefix-set", "entries": [], "uses": [EXPORT_USE],
                     "ranges": ["198.51.100.0/24", "192.0.2.0/24"]}, SENT)
    assert impact.verdict == im.UNKNOWN
    assert ("Export to 10.255.0.32 (group LOOP; through LOOP-OUT): 1 of the 2 prefixes "
            "sent there falls within the changed entries (198.51.100.0/24)") in impact.lines[0]


def test_a_prefix_list_change_that_touches_nothing_sent_still_says_what_it_cannot_see():
    impact = judged({"kind": "prefix-set", "entries": [], "uses": [EXPORT_USE],
                     "ranges": ["192.0.2.0/24"]}, SENT)
    assert impact.verdict == im.UNKNOWN
    assert "none of the 2 prefixes sent there falls within the changed entries" in impact.lines[0]
    assert "what it refuses or holds back now is not read" in impact.lines[0]


def test_a_policy_body_change_counts_every_prefix_through_it():
    impact = judged({"kind": "policy", "entries": [], "uses": [EXPORT_USE], "ranges": None},
                    SENT)
    assert ("the 2 prefixes sent there pass through it (10.255.0.31/32, 198.51.100.0/24)"
            in impact.lines[0])


def test_unread_too_many_and_other_uses_are_said():
    other = {"kind": "redistribute", "peer": "", "group": "", "direction": "", "vrf": "",
             "via": []}
    impact = judged({"kind": "prefix-list", "entries": [], "uses": [EXPORT_USE, other],
                     "ranges": None}, {"export": {"10.255.0.32": 900000}})
    assert "900000 prefixes sent there, too many to read" in impact.lines[0]
    assert "Also used by redistribution, which is not worked out" in impact.lines[0]
    assert "not placed on its entries" in impact.lines[0]
    impact = judged({"kind": "prefix-list", "entries": [], "uses": [EXPORT_USE]}, {})
    assert "the prefixes sent there were not read" in impact.lines[0]


def test_new_and_unused_policies_have_no_impact():
    assert judged({"kind": "new", "entries": [], "uses": []}).verdict == im.NONE
    assert judged({"kind": "route-map", "entries": [], "uses": []}).verdict == im.NONE


def test_a_junos_context_line_is_not_an_unknown_change():
    diff = ("[edit policy-options policy-statement EXPORT-LO0 term lo0 from]\n"
            "       route-filter 10.255.0.1/32 exact { ... }\n"
            "+      route-filter 10.255.0.9/32 exact;\n")
    assert junos.effects(diff) == (E(fx.POLICY, "EXPORT-LO0"),)
    nested = ("[edit policy-options policy-statement P]\n"
              "     term a { ... }\n"
              "     term b {\n"
              "+        then reject;\n"
              "     }\n")
    assert junos.effects(nested) == (E(fx.POLICY, "P"),)
