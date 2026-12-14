"""Two checks the proxy tries from a router before a confirm: an address that answers a
ping, and a prefix in the routing table with its next hop."""
import pytest
from test_baseline import Lab, commit, confirm, dry
from test_change_set import (  # noqa: F401  (state is a fixture)
    COMMIT_SET,
    CONFIRM,
    CONFIRM_SET,
    MAKE,
    POLICY,
    change,
    events,
    look,
    play,
    set_id,
    state,
    steps,
)

from holddown import adapters
from holddown import policy as pol
from holddown import state as st
from holddown.adapters import eos, junos, srlinux

CHECKS = """\
checks:
  reachable:
    xe1: [{address: 10.255.0.2, source: 10.255.0.1}]
  prefixes:
    xe1: [{prefix: 10.255.0.2/32, next_hop: 10.0.12.2}, 0.0.0.0/0]
"""


def load(tmp_path, more=CHECKS):
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY + more)
    (tmp_path / "changes").mkdir(exist_ok=True)
    return pol.load(path)


class Net(Lab):
    """Routers that answer a ping to the addresses in `alive`, and have the routes in
    `table` ({prefix: next hop, or "" for a connected one}). `then` works as in Lab, with
    the kinds "alive" and "table"."""

    def __init__(self, **more):
        super().__init__(**more)
        for box in self.now.values():
            box["alive"] = {"10.255.0.2": True}
            box["table"] = {"10.255.0.2/32": "10.0.12.2", "0.0.0.0/0": "192.168.15.1"}

    def show(self, router, command):
        box, words = self.now[router], command.split()
        if command in self.mute or words[0] in self.mute:
            return f"Error: {router} did not answer."
        if words[0] == "ping":
            back = 5 if box["alive"].get(words[1]) else 0
            return (f"Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to "
                    f"{words[1]}, timeout is 1 seconds:\n{'!' * back}{'.' * (5 - back)}\n"
                    f"Success rate is {back * 20} percent ({back}/5)")
        if words[:3] == ["show", "ip", "route"] and len(words) == 5:
            prefix = f"{words[3]}/{sum(bin(int(part)).count('1') for part in words[4].split('.'))}"
            hop = box["table"].get(prefix)
            if hop is None:
                return "% Network not in table"
            return (f"Routing entry for {prefix}\n  Known via \"bgp 65001\", distance 20\n"
                    f"  Last update from {hop} 00:01:00 ago\n  Routing Descriptor Blocks:\n"
                    + (f"  * {hop}, from {hop}, 00:01:00 ago\n" if hop else
                       "  * directly connected, via GigabitEthernet2\n")
                    + "      Route metric is 0, traffic share count is 1\n")
        return super().show(router, command)


# The parsers, on what the routers print.

JUNOS_ROUTE = """
inet.0: 15 destinations, 16 routes (15 active, 0 holddown, 0 hidden)
+ = Active Route, - = Last Active, * = Both

10.255.0.2/32      *[BGP/170] 00:05:05, localpref 100
                      AS path: 65002 I, validation-state: unverified
                    >  to 10.0.1.2 via ge-0/0/0.0
"""
JUNOS_DIRECT = """
inet.0: 15 destinations, 16 routes (15 active, 0 holddown, 0 hidden)
+ = Active Route, - = Last Active, * = Both

10.0.1.0/30        *[Direct/0] 00:05:07
                    >  via ge-0/0/0.0
"""
JUNOS_ECMP = JUNOS_ROUTE + "                       to 10.0.2.2 via ge-0/0/2.0\n"
SRL_ROUTE = ('{"route": [{"ipv4-prefix": "10.255.0.2/32", "id": 0, "route-type": "bgp", '
             '"route-owner": "bgp_mgr", "origin-network-instance": "default", '
             '"active": true}]}')


@pytest.mark.parametrize("parse, text, prefix, found", [
    (junos.route, JUNOS_ROUTE, "10.255.0.2/32", ["10.0.1.2"]),
    (junos.route, JUNOS_ECMP, "10.255.0.2/32", ["10.0.1.2", "10.0.2.2"]),
    (junos.route, JUNOS_DIRECT, "10.0.1.0/30", []),
    (junos.route, "\n", "10.77.0.0/16", False),
    (junos.route, JUNOS_ROUTE, "10.255.0.2/3", False),
    (srlinux.route, SRL_ROUTE, "10.255.0.2/32", []),
    (srlinux.route, SRL_ROUTE.replace("true", "false"), "10.255.0.2/32", False),
    (srlinux.route, "{\n}\n", "10.255.0.2/32", False),
    (srlinux.route, "Parsing error", "10.255.0.2/32", None),
    (adapters.cisco_route, "% Network not in table", "10.9.0.0/16", False),
    (adapters.cisco_route, "% Subnet not in table", "10.9.0.0/16", False),
    (adapters.cisco_route, "", "10.9.0.0/16", None),
    (eos.route, "% Invalid input", "10.9.0.0/16", None),
])
def test_what_a_platform_reads_of_one_prefix(parse, text, prefix, found):
    assert parse(text, prefix) == found


@pytest.mark.parametrize("text, answered", [
    ("5 packets transmitted, 5 packets received, 0% packet loss", True),       # Junos
    ("5 packets transmitted, 4 packets received, 20% packet loss", True),      # ARP
    ("5 packets transmitted, 3 packets received, 40% packet loss", False),
    ("5 packets transmitted, 0 packets received, 100% packet loss", False),
    ("5 packets transmitted, 5 received, 0% packet loss, time 4004ms", True),  # SR Linux, EOS
    ("Success rate is 100 percent (5/5), round-trip min/avg/max = 1/1/2 ms", True),
    ("Success rate is 80 percent (4/5)", True),
    ("Success rate is 0 percent (0/5)", False),
    ("1 packets transmitted, 1 packets received", False),      # one packet proves little
    ("ping: unknown host", None),
    ("", None),
])
def test_whether_a_ping_was_answered(text, answered):
    assert adapters.ping_answered(text) is answered


def test_every_platform_can_ping_and_read_a_route():
    for name in adapters.NAMES:
        a = adapters.get(name)
        if a.read_only:                 # no confirm to hold a check before
            continue
        assert a.route, name
        if name == "eos":               # no ping without privileged mode there
            assert a.ping is None
            continue
        assert "10.0.0.1" in a.ping("10.0.0.1", "") and a.route, name
        assert "10.0.0.9" in a.ping("10.0.0.1", "10.0.0.9"), name
    assert adapters.get("ios").route[0]("10.255.0.0/24") == \
        "show ip route 10.255.0.0 255.255.255.0"


# The policy and the change file.

def test_a_policy_lists_what_to_ping_and_what_to_find(tmp_path):
    policy = load(tmp_path)
    assert policy.reachable == {"xe1": [["10.255.0.2", "10.255.0.1"]]}
    assert policy.routed == {"xe1": [["10.255.0.2/32", "10.0.12.2"], ["0.0.0.0/0", ""]]}
    assert pol.probed(policy, ["xe1", "xe2"]) == {
        "xe1": ([["10.255.0.2", "10.255.0.1"]],
                [["10.255.0.2/32", "10.0.12.2"], ["0.0.0.0/0", ""]])}
    assert pol.probed(policy, ["xe2"]) == {}


@pytest.mark.parametrize("checks, said", [
    ("checks: {reachable: [10.0.0.1]}\n", "lists addresses that answer a ping per router"),
    ("checks: {reachable: {xe1: [core1]}}\n", "'core1' is not an IPv4 address"),
    ("checks: {reachable: {xe1: [{address: 10.0.0.1, via: 10.0.0.2}]}}\n", "an entry is"),
    ("checks: {reachable: {xe1: [{address: 10.0.0.1, source: lo0}]}}\n", "'lo0' is not"),
    ("checks: {reachable: {xe1: []}}\n", "takes 1 to 20 entries"),
    ("checks: {prefixes: {xe1: [10.0.0.1]}}\n", "is not an IPv4 prefix"),
    ("checks: {prefixes: {xe1: [10.0.0.1/24]}}\n", "host bits set"),
    ("checks: {prefixes: {xe1: [{prefix: 10.0.0.0/24, next_hop: ge-0/0/0}]}}\n",
     "is not an IPv4 address"),
])
def test_a_policy_with_checks_it_cannot_mean_is_not_loaded(tmp_path, checks, said):
    with pytest.raises(SystemExit, match=said):
        load(tmp_path, checks)


def test_a_policy_is_not_loaded_with_a_check_its_platform_cannot_run(tmp_path):
    arista = POLICY.replace("xe4: {platform: iosxe}", "xe4: {platform: eos}")
    path = tmp_path / "policy.yaml"
    path.write_text(arista + "checks: {reachable: {xe4: [10.0.0.1]}}\n")
    with pytest.raises(SystemExit, match="cannot ping from xe4"):
        pol.load(path)
    # A router the policy does not know yet is judged when the check is run.
    path.write_text(POLICY + "checks: {reachable: {later1: [10.0.0.1]}}\n")
    assert pol.load(path).reachable == {"later1": [["10.0.0.1", ""]]}


def test_a_change_file_can_hold_a_change_to_both(tmp_path):
    policy = load(tmp_path, "")
    (tmp_path / "changes" / "CR-7.yaml").write_text(
        "reachable: {xe1: [10.255.0.2]}\nprefixes: {xe2: [{prefix: 10.255.0.1/32, "
        "next_hop: 10.0.12.1}]}\n")
    found, problem = pol.read_change(policy, "CR-7")
    assert not problem and found["reachable"] == {"xe1": [["10.255.0.2", ""]]}
    assert found["prefixes"] == {"xe2": [["10.255.0.1/32", "10.0.12.1"]]}
    (tmp_path / "changes" / "CR-8.yaml").write_text("reachable: {xe9: [10.255.0.2]}\n")
    assert "cannot ping from xe9" in pol.read_change(policy, "CR-8")[1]
    (tmp_path / "changes" / "CR-9.yaml").write_text("prefixes: {xe1: [10.0.0.300/32]}\n")
    assert "not one Holddown can use" in pol.read_change(policy, "CR-9")[1]


# Standing checks, on one change.

def test_a_change_that_keeps_both_is_confirmed(tmp_path):
    lab = Net()
    _, results = steps(load(tmp_path), lab, [dry("xe1"), commit("xe1"), look("xe1"),
                                             confirm("xe1")])
    assert [refused for refused, _ in results] == [False] * 4
    assert "ping 10.255.0.2 repeat 5 timeout 1 source 10.255.0.1" in lab.commands("xe1")
    assert "show ip route 10.255.0.2 255.255.255.255" in lab.commands("xe1")
    assert "show ip route 0.0.0.0 0.0.0.0" in lab.commands("xe1")
    (record,) = events("probes-checked")
    assert record["router"] == "xe1" and record["problems"] == []


@pytest.mark.parametrize("cost, said", [
    ({"alive": {"10.255.0.2": False}}, "10.255.0.2 does not answer a ping from 10.255.0.1"),
    ({"table": {"10.255.0.2/32": None}}, "10.255.0.2/32 is not in the routing table"),
    ({"table": {"10.255.0.2/32": "10.0.99.9"}},
     "10.255.0.2/32 is in the routing table with next hop 10.0.99.9, not 10.0.12.2"),
    ({"table": {"10.255.0.2/32": ""}},
     "10.255.0.2/32 is in the routing table with next hop none (connected), not 10.0.12.2"),
])
def test_a_change_that_breaks_one_is_not_confirmed(tmp_path, cost, said):
    lab = Net(then={"xe1": {"xe1": cost}})
    _, results = steps(load(tmp_path), lab, [dry("xe1"), commit("xe1"), look("xe1"),
                                             confirm("xe1")])
    assert results[3][0] and "(state-not-reached)" in results[3][1] and said in results[3][1]
    assert not lab.sent(CONFIRM)


def test_a_check_that_cannot_be_run_counts_against_the_change(tmp_path):
    lab = Net(mute=["ping"])
    _, results = steps(load(tmp_path), lab, [dry("xe1"), commit("xe1"), look("xe1"),
                                             confirm("xe1")])
    assert results[3][0] and "the ping to 10.255.0.2 from 10.255.0.1 could not be run" in \
        results[3][1]
    lab = Net(mute=["show ip route 0.0.0.0 0.0.0.0"])
    _, results = steps(load(tmp_path), lab, [dry("xe1"), commit("xe1"), look("xe1"),
                                             confirm("xe1")])
    assert results[3][0] and "the route to 0.0.0.0/0 could not be read" in results[3][1]


def test_a_router_the_policy_lists_nothing_for_is_not_pinged(tmp_path):
    lab = Net()
    _, results = steps(load(tmp_path), lab, [dry("xe2"), commit("xe2"), look("xe2"),
                                             confirm("xe2")])
    assert not results[3][0] and not events("probes-checked")
    assert not any(command.startswith("ping") for command in lab.commands("xe2"))


# Between the members of a set.

ASKED = {"changes": [change("xe1"), change("xe2")],
         "reachable": {"xe1": [{"address": "10.255.0.2", "source": "10.255.0.1"}],
                       "xe2": ["10.255.0.2"]},
         "prefixes": {"xe2": [{"prefix": "10.255.0.2/32", "next_hop": "10.0.12.2"}]}}


def run_set(policy, lab, asked=ASKED):
    async def script(call):
        made = await call(MAKE, asked)
        if made[0]:
            return [made]
        name = {"change_set": set_id([made])}
        return [made, await call(COMMIT_SET, name), await call(*look("xe1")),
                await call(*look("xe2")), await call(CONFIRM_SET, name)]
    return play(policy, lab, script)


def test_a_set_is_held_to_what_its_members_reach(tmp_path):
    lab = Net()
    session, results = run_set(load(tmp_path, ""), lab)
    assert [refused for refused, _ in results] == [False] * 5
    assert lab.sent(CONFIRM) == ["xe1", "xe2"]
    assert "ping 10.255.0.2 repeat 5 timeout 1 source 10.255.0.1" in lab.commands("xe1")
    assert "ping 10.255.0.2 repeat 5 timeout 1" in lab.commands("xe2")
    assert [r["router"] for r in events("probes-checked")] == ["xe1", "xe2"]
    recorded = events("change-set-recorded")[0]
    assert recorded["reachable"]["xe2"] == [["10.255.0.2", ""]]


def test_a_set_that_cuts_the_path_between_its_members_is_not_confirmed(tmp_path):
    """Every session and interface can be up while a loopback no longer answers: the
    change on xe2 costs xe1 its route."""
    lab = Net(then={"xe2": {"xe1": {"alive": {"10.255.0.2": False}},
                            "xe2": {"table": {"10.255.0.2/32": None}}}})
    _, results = run_set(load(tmp_path, ""), lab)
    assert not results[1][0]
    assert results[4][0] and "(state-not-reached)" in results[4][1]
    assert "xe1: 10.255.0.2 does not answer a ping from 10.255.0.1" in results[4][1]
    assert "xe2: 10.255.0.2/32 is not in the routing table" in results[4][1]
    assert not lab.sent(CONFIRM)


def test_the_policys_standing_checks_hold_for_a_set_too(tmp_path):
    lab = Net(then={"xe1": {"xe1": {"table": {"0.0.0.0/0": None}}}})
    _, results = run_set(load(tmp_path), lab, {"changes": ASKED["changes"]})
    assert results[4][0] and "xe1: 0.0.0.0/0 is not in the routing table" in results[4][1]


def test_what_a_set_is_held_to_is_part_of_what_is_approved(tmp_path):
    one = st.set_hash(["a", "b"])
    assert st.set_hash(["a", "b"], reachable={"xe1": [["10.255.0.2", ""]]}) != one
    assert st.set_hash(["a", "b"], prefixes={"xe1": [["10.0.0.0/8", ""]]}) != one
    session, _ = run_set(load(tmp_path, ""), Net())
    shown = st.ChangeSet("h", [{"router": "xe1", "diff": "+ x"}], "", **{
        kind: pol.probes(ASKED[kind], kind, kind) for kind in ("reachable", "prefixes")}
    ).text("diff")
    assert "10.255.0.2 has to answer a ping from xe1 (source 10.255.0.1)" in shown
    assert "10.255.0.2/32 has to be in the routing table of xe2 with next hop 10.0.12.2" in shown


def test_a_change_file_adds_to_what_a_set_is_held_to(tmp_path):
    policy = load(tmp_path, "")
    (tmp_path / "changes" / "CR-7.yaml").write_text("reachable: {xe2: [10.255.0.9]}\n")
    lab = Net()
    _, results = run_set(policy, lab, {**ASKED, "change": "CR-7"})
    assert results[4][0] and "xe2: 10.255.0.9 does not answer a ping" in results[4][1]
    assert "ping 10.255.0.2 repeat 5 timeout 1" in lab.commands("xe2")      # the agent's too


@pytest.mark.parametrize("more, said", [
    ({"reachable": {"xe9": ["10.0.0.1"]}}, "xe9 is not one"),
    ({"reachable": {"xe1": ["core1"]}}, "is not an IPv4 address"),
    ({"reachable": [{"router_name": "xe1", "address": "10.0.0.1"}]}, "per router"),
    ({"prefixes": {"xe1": ["10.0.0.1/24"]}}, "host bits set"),
    ({"prefixes": {"xe1": [{"prefix": "10.0.0.0/24", "gateway": "10.0.0.1"}]}}, "an entry is"),
])
def test_a_set_with_checks_it_cannot_mean_is_not_made(tmp_path, more, said):
    lab = Net()
    _, results = run_set(load(tmp_path, ""), lab, {"changes": ASKED["changes"], **more})
    assert results[0][0] and "(bad-argument)" in results[0][1] and said in results[0][1]
    assert not lab.sent("load_and_commit_config", dry_run=True)
