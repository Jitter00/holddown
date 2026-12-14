"""The baseline: what was up on a router before a change has to be up after it, but for
what the change said it takes down before it was approved."""
import dataclasses
import json

import pytest
from mcp import types
from mcp.server.lowlevel import Server
from test_change_set import (  # noqa: F401  (signed and state are fixtures)
    COMMIT,
    COMMIT_SET,
    CONFIRM,
    CONFIRM_SET,
    MAKE,
    POLICY,
    TIMER,
    UNDO,
    approve,
    change,
    events,
    keypair,
    look,
    play,
    set_id,
    signed,
    state,
    steps,
)

from holddown import adapters, signing
from holddown import policy as pol
from holddown import state as st
from holddown.adapters import eos, ios, iosxr, junos, srlinux
from holddown.state import Session

BASELINE = "checks:\n  baseline: [interfaces, ospf, routes]\n"


@pytest.fixture
def policy(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY + BASELINE)
    return pol.load(path)


class Lab:
    """A stand-in for the server whose routers have state that a commit changes. `now`
    is {router: {"interfaces": {name: up}, "ospf": {address: adjacent}, "routes": n}};
    `then` is what a commit on a router turns into what, on that router or another:
    {router committed on: {router: {kind: ...}}}. `mute` holds the commands no router
    answers."""

    def __init__(self, routers=("xe1", "xe2"), then=None, mute=(), undo=False):
        self.now = {router: {"interfaces": {"GigabitEthernet1": True, "GigabitEthernet2": True,
                                            "GigabitEthernet3": False},
                             "ospf": {"10.0.12.2": True}, "routes": 20}
                    for router in routers}
        self.then, self.mute, self.undo, self.calls = then or {}, set(mute), undo, []
        self.saved = {}

    def sent(self, tool, dry_run=False):
        return [args["router_name"] for name, args in self.calls
                if name == tool and bool(args.get("dry_run")) == dry_run]

    def commands(self, router):
        return [args["command"] for name, args in self.calls
                if name == "execute_command" and args["router_name"] == router]

    def show(self, router, command):
        box = self.now[router]
        if command in self.mute:
            return f"Error: {router} did not answer."
        if command == "show ip interface brief":
            return ("Interface              IP-Address      OK? Method Status"
                    "                Protocol\n" + "\n".join(
                        f"{name:<22} 10.0.0.1        YES NVRAM  "
                        + ("up                    up" if up else
                           "administratively down down")
                        for name, up in box["interfaces"].items()))
        if command == "show ip ospf neighbor":
            return ("Neighbor ID     Pri   State           Dead Time   Address"
                    "         Interface\n" + "\n".join(
                        f"10.255.0.2        1   {'FULL/DR' if up else 'INIT/DROTHER'}"
                        f"         00:00:33    {peer}       GigabitEthernet2"
                        for peer, up in box["ospf"].items()))
        if command == "show ip route summary":
            return ("IP routing table name is default (0x0)\n"
                    "Route Source    Networks    Subnets     Replicates  Overhead    Memory\n"
                    f"Total           1           {box['routes'] - 1}          0           "
                    f"1056        3344\n")
        return "some output"

    def server(self):
        server = Server("fake-upstream")
        props = {name: {} for name in ("router_name", "command", "config_text", "dry_run",
                                       "confirm_timeout_secs")}

        @server.list_tools()
        async def list_tools():
            return [types.Tool(name=name, inputSchema={"type": "object", "properties": props})
                    for name in ("get_router_list", "execute_command", COMMIT, CONFIRM,
                                 *([UNDO] if self.undo else []))]

        @server.call_tool(validate_input=False)
        async def call_tool(name, args):
            self.calls.append((name, dict(args)))
            router = args.get("router_name")
            diff = "+ interface GigabitEthernet[2] description = a link"
            if name == COMMIT and args.get("dry_run"):
                text = f"Dry run: validated by {router}.\nChanges:\n{diff}"
            elif name == COMMIT:
                self.saved = json.loads(json.dumps(self.now))
                for where, kinds in self.then.get(router, {}).items():
                    for kind, value in kinds.items():
                        if isinstance(value, dict):
                            self.now[where][kind].update(value)
                        else:
                            self.now[where][kind] = value
                text = f"Configuration committed on {router}.\nChanges:\n{diff}"
            elif name == UNDO:
                self.now = self.saved
                text = f"Rolled back on {router}: the configuration is restored."
            elif name == CONFIRM:
                text = f"Commit confirmed on {router}."
            else:
                text = self.show(router, args.get("command"))
            return [types.TextContent(type="text", text=text)]

        return server


def dry(router, **more):
    return COMMIT, {**change(router), "dry_run": True, **more}


def commit(router):
    return COMMIT, {**change(router), **TIMER}


def confirm(router):
    return CONFIRM, {"router_name": router}


# What each platform's parsers make of its own output.

JUNOS_TERSE = """
Interface               Admin Link Proto    Local                 Remote
ge-0/0/0                up    up
ge-0/0/0.0              up    up   inet     10.0.1.1/30
ge-0/0/2                up    down
lo0.16384               up    up   inet     127.0.0.1           --> 0/0
fxp0                    down  up
"""
JUNOS_ROUTES = """
Autonomous system number: 65001
Router ID: 10.255.0.1

inet.0: 15 destinations, 16 routes (15 active, 0 holddown, 0 hidden)
              Direct:      5 routes,      5 active

inet6.0: 1 destinations, 1 routes (1 active, 0 holddown, 0 hidden)
"""
JUNOS_OSPF = """
Address          Interface              State           ID               Pri  Dead
10.0.1.2         ge-0/0/0.0             Full            10.255.0.2       128    36
10.0.2.2         ge-0/0/2.0             Init            10.255.0.3       128    31
"""
XR_BRIEF = """
Fri Dec 11 10:00:00.000 UTC

Interface                      IP-Address      Status          Protocol Vrf-Name
Loopback0                      10.255.0.1      Up              Up       default
GigabitEthernet0/0/0/0         10.0.0.1        Up              Up       default
GigabitEthernet0/0/0/1         unassigned      Shutdown        Down     default
"""
XR_ROUTES = """
Route Source                     Routes     Backup     Deleted     Memory(bytes)
connected                        2          1          0           480
Total                            6          1          0           1120
"""
EOS_DESCRIPTION = """Interface                      Status         Protocol           Description
Et1                            up             up                 to the core
Et2                            admin down     down
Lo0                            up             up
"""
EOS_ROUTES = """
VRF: default
   Route Source                                Number Of Routes
------------------------------------- -------------------------
   connected                                                  2
   Total Routes                                               5
"""
EOS_OSPF = """Neighbor ID     Instance VRF      Pri State        Dead Time   Address     Interface
10.255.0.2      1        default  1   FULL/DR      00:00:35    10.0.12.2   Ethernet1
"""
SRL_INTERFACES = json.dumps({"interface": [{"name": "ethernet-1/1", "oper-state": "up"},
                                           {"name": "mgmt0", "oper-state": "down"}]})
SRL_ROUTES = json.dumps({"network-instance": [
    {"name": "default", "route-table": {"ipv4-unicast": {"statistics": {
        "active-routes": 7, "total-routes": "8"}}}}]})
SRL_OSPF = json.dumps({"network-instance": [{"name": "default", "protocols": {"ospf": {
    "instance": [{"name": "main", "area": [{"area-id": "0.0.0.0", "interface": [
        {"interface-name": "ethernet-1/1.0", "neighbor": [
            {"router-id": "10.255.0.2", "adjacency-state": "full"},
            {"router-id": "10.255.0.3", "adjacency-state": "init"}]}]}]}]}}}]})


@pytest.mark.parametrize("parse, text, found", [
    (junos.interfaces, JUNOS_TERSE, {"ge-0/0/0": True, "ge-0/0/0.0": True, "ge-0/0/2": False,
                                     "lo0.16384": True, "fxp0": False}),
    (junos.routes, JUNOS_ROUTES, {"inet.0": 15, "inet6.0": 1}),
    (adapters.ospf_neighbors, JUNOS_OSPF, {"10.0.1.2": True, "10.0.2.2": False}),
    (adapters.ospf_neighbors, "\nOSPF instance is not running\n", {}),
    (iosxr.interfaces, XR_BRIEF, {"Loopback0": True, "GigabitEthernet0/0/0/0": True,
                                  "GigabitEthernet0/0/0/1": False}),
    (iosxr.routes, XR_ROUTES, {"default": 6}),
    (eos.interfaces, EOS_DESCRIPTION, {"Et1": True, "Et2": False, "Lo0": True}),
    (eos.routes, EOS_ROUTES, {"default": 5}),
    (adapters.ospf_neighbors, EOS_OSPF, {"10.0.12.2": True}),
    (srlinux.interfaces, SRL_INTERFACES, {"ethernet-1/1": True, "mgmt0": False}),
    (srlinux.routes, SRL_ROUTES, {"default": 7}),
    (srlinux.ospf, SRL_OSPF, {"10.255.0.2": True, "10.255.0.3": False}),
    (srlinux.ospf, "{\n}\n", {}),
    # Output a parser does not know is not an empty router.
    (junos.interfaces, "error: syntax error", None),
    (junos.routes, "", None),
    (ios.interfaces, "% Invalid input detected", None),
    (ios.routes, "% Invalid input detected", None),
    (iosxr.interfaces, "", None),
    (iosxr.routes, "", None),
    (eos.interfaces, "% Invalid input", None),
    (eos.routes, "", None),
    (srlinux.interfaces, "not json", None),
    (srlinux.routes, "{}", None),
    (srlinux.ospf, "not json", None),
])
def test_what_a_platform_reads_from_its_own_output(parse, text, found):
    assert parse(text) == found


def test_the_ios_parsers_read_what_the_stand_in_prints():
    lab = Lab()
    assert ios.interfaces(lab.show("xe1", "show ip interface brief")) == \
        lab.now["xe1"]["interfaces"]
    assert adapters.ospf_neighbors(lab.show("xe1", "show ip ospf neighbor")) == \
        {"10.0.12.2": True}
    assert ios.routes(lab.show("xe1", "show ip route summary")) == {"default": 20}


def test_ios_does_not_count_its_own_bookkeeping_as_routes():
    """As IOL 17.12 printed it."""
    text = ("IP routing table name is default (0x0)\n"
            "Route Source    Networks    Subnets     Replicates  Overhead    Memory (bytes)\n"
            "connected       0           5           0           560         1560\n"
            "bgp 65001       0           0           0           0           0\n"
            "  External: 0 Internal: 0 Local: 0\n"
            "internal        2                                               1304\n"
            "Total           2           5           0           560         2864\n")
    assert ios.routes(text) == {"default": 5}


def test_every_platform_can_be_read_for_every_kind():
    for name in adapters.NAMES:
        if adapters.get(name).read_only:      # nothing is committed, so nothing is held
            continue
        assert set(adapters.get(name).baseline) == set(pol.BASELINE), name


# The comparison.

BEFORE = {"interfaces": {"ge-0/0/0": True, "ge-0/0/0.0": True, "ge-0/0/2": True,
                         "ge-0/0/3": False},
          "ospf": {"10.0.1.2": True}, "routes": {"inet.0": 100, "inet6.0": 0}}


def after(**changed):
    now = json.loads(json.dumps(BEFORE))
    for kind, value in changed.items():
        if value is None:
            now[kind] = None
        else:
            now[kind].update(value)
    return now


@pytest.mark.parametrize("now, expected, problems", [
    (after(), {}, []),
    (after(interfaces={"ge-0/0/3": True, "ge-0/0/9": True}), {}, []),      # more is fine
    (after(interfaces={"ge-0/0/2": False}), {},
     ["interface ge-0/0/2 was up before the change and is not now"]),
    (after(interfaces={"ge-0/0/2": False}), {"interfaces": ["ge-0/0/2"]}, []),
    # A name covers its units, and no other interface.
    (after(interfaces={"ge-0/0/0": False, "ge-0/0/0.0": False}), {"interfaces": ["ge-0/0/0"]},
     []),
    (after(interfaces={"ge-0/0/2": False}), {"interfaces": ["ge-0/0"]},
     ["interface ge-0/0/2 was up before the change and is not now"]),
    (after(ospf={"10.0.1.2": False}), {"interfaces": ["ge-0/0/0"]},
     ["OSPF neighbour 10.0.1.2 was up before the change and is not now"]),
    (after(ospf={"10.0.1.2": False}), {"ospf": ["10.0.1.2"]}, []),
    (after(routes={"inet.0": 90}), {}, []),                                 # 10% is allowed
    (after(routes={"inet.0": 89}), {},
     ["routing table inet.0 had 100 routes before the change and has 89 now, which is "
      "more than 10% fewer"]),
    (after(routes={"inet.0": 3}), {"routes": ["inet.0"]}, []),
    (after(interfaces=None), {}, ["the interfaces could not be read"]),
    (after(routes=None), {"routes": ["inet.0"]}, ["the routing tables could not be read"]),
])
def test_what_is_held_against_a_change(now, expected, problems):
    assert pol.baseline_problems(BEFORE, now, expected) == problems


def test_a_router_that_lost_everything_is_said_in_a_few_lines():
    before = {"interfaces": {f"et-{n}": True for n in range(30)}}
    problems = pol.baseline_problems(before, {"interfaces": {}})
    assert len(problems) == pol.PROBLEMS_SHOWN + 1 and problems[-1] == "and 22 more of the kind"


def test_a_gone_routing_table_counts_as_empty():
    assert pol.baseline_problems({"routes": {"inet.0": 5}}, {"routes": {}})


@pytest.mark.parametrize("checks, said", [
    ("checks: {baseline: [interfaces, alarms]}\n", "baseline is a list of any of"),
    ("checks: {baseline: interfaces}\n", "baseline is a list of any of"),
    ("checks: {routes_drop_percent: 0}\n", "routes_drop_percent is a whole number"),
    ("checks: {routes_drop_percent: many}\n", "routes_drop_percent is a whole number"),
])
def test_a_policy_with_a_baseline_it_cannot_mean_is_not_loaded(tmp_path, checks, said):
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY + checks)
    with pytest.raises(SystemExit, match=said):
        pol.load(path)


def test_a_policy_says_what_its_baseline_is(tmp_path, policy):
    assert policy.baseline == ("interfaces", "ospf", "routes") and policy.routes_drop == 10
    path = tmp_path / "other.yaml"
    path.write_text(POLICY + "checks: {baseline: [routes], routes_drop_percent: 50}\n")
    assert (pol.load(path).baseline, pol.load(path).routes_drop) == (("routes",), 50)
    path.write_text(POLICY)
    assert pol.load(path).baseline == ()


@pytest.mark.parametrize("expected", [
    [], {}, "ge-0/0/2", {"alarms": ["x"]}, {"interfaces": []}, {"interfaces": "ge-0/0/2"},
    {"interfaces": ["two words"]}, {"interfaces": [""]}, {"interfaces": [7]},
    {"interfaces": ["x" * 81]}, {"interfaces": [f"et-{n}" for n in range(21)]},
])
def test_what_a_change_cannot_say_it_takes_down(expected):
    assert pol.expected_problem(expected)


# Through the proxy.

def test_a_change_that_costs_nothing_is_confirmed(policy):
    lab = Lab()
    _, results = steps(policy, lab, [dry("xe1"), commit("xe1"), look("xe1"), confirm("xe1")])
    assert [refused for refused, _ in results] == [False] * 4
    assert "dry-run it again with `expected_down`" in results[0][1]
    # The router was read before the commit was sent, and again before the confirm.
    order = [(name, args.get("command")) for name, args in lab.calls
             if name == COMMIT and not args.get("dry_run") or name == "execute_command"]
    kinds = ["show ip interface brief", "show ip ospf neighbor", "show ip route summary"]
    at = next(at for at, (name, _) in enumerate(order) if name == COMMIT)
    assert [command for _, command in order[:at] if command in kinds][-3:] == kinds
    assert [command for command in lab.commands("xe1") if command in kinds][-4:] == \
        [kinds[0], *kinds]             # the agent's own look, then Holddown's
    assert events("baseline-read")[0]["kinds"] == {"interfaces": 3, "ospf": 1, "routes": 1}
    assert events("baseline-checked")[0]["problems"] == []


@pytest.mark.parametrize("cost, said", [
    ({"interfaces": {"GigabitEthernet2": False}},
     "interface GigabitEthernet2 was up before the change and is not now"),
    ({"ospf": {"10.0.12.2": False}},
     "OSPF neighbour 10.0.12.2 was up before the change and is not now"),
    ({"routes": 10}, "routing table default had 20 routes before the change and has 10 now"),
])
def test_a_change_that_took_something_down_is_not_confirmed(policy, cost, said):
    lab = Lab(then={"xe1": {"xe1": cost}})
    _, results = steps(policy, lab, [dry("xe1"), commit("xe1"), look("xe1"), confirm("xe1")])
    assert not results[1][0]
    assert results[3][0] and "(state-not-reached)" in results[3][1] and said in results[3][1]
    assert not lab.sent(CONFIRM)
    assert events("baseline-checked")[0]["problems"]


def test_it_is_rolled_back_when_its_checks_are_due(policy):
    policy = dataclasses.replace(policy, check_seconds=60, rollback=UNDO)
    lab = Lab(then={"xe1": {"xe1": {"interfaces": {"GigabitEthernet2": False}}}}, undo=True)
    session = Session()

    async def script(call):
        made = [await call(*dry("xe1")), await call(*commit("xe1")), await call(*look("xe1"))]
        early = await call(*confirm("xe1"))
        held = session.pending["xe1"]
        session.pending["xe1"] = dataclasses.replace(held, check_by=1)
        return made, early, await call(*confirm("xe1"))

    _, (made, early, late) = play(policy, lab, script, session)
    assert early[0] and "(state-not-reached)" in early[1] and "The checks are due in" in early[1]
    assert late[0] and "(checks-failed)" in late[1] and "rolled it back on xe1 now" in late[1]
    assert lab.sent(UNDO) == ["xe1"] and not lab.sent(CONFIRM) and not session.pending
    assert lab.now["xe1"]["interfaces"]["GigabitEthernet2"] is True


def test_a_router_that_cannot_be_read_is_not_committed_to(policy):
    lab = Lab(mute=["show ip ospf neighbor"])
    _, results = steps(policy, lab, [dry("xe1"), commit("xe1")])
    assert results[1][0] and "(baseline-unread)" in results[1][1]
    assert "OSPF neighbours of xe1" in results[1][1] and "Nothing was sent" in results[1][1]
    assert not lab.sent(COMMIT)
    assert [r["rule"] for r in events("decision")][-1] == "baseline-unread"


def test_a_router_that_cannot_be_read_afterwards_is_not_confirmed(policy):
    lab = Lab()

    async def script(call):
        made = [await call(*dry("xe1")), await call(*commit("xe1")), await call(*look("xe1"))]
        lab.mute.add("show ip route summary")
        return made, await call(*confirm("xe1"))

    _, (made, last) = play(policy, lab, script)
    assert last[0] and "the routing tables could not be read" in last[1]


def test_a_lab_router_and_a_policy_without_a_baseline_are_not_read(policy, tmp_path):
    lab = Lab(routers=("xe3",))
    _, results = steps(policy, lab, [commit("xe3")])
    assert not results[0][0] and not lab.commands("xe3")
    path = tmp_path / "plain.yaml"
    path.write_text(POLICY)
    lab = Lab()
    _, results = steps(pol.load(path), lab, [dry("xe1"), commit("xe1")])
    # What is up is read at the dry run for the approver; no baseline is read to hold
    # the change to.
    assert not results[1][0] and not events("baseline-read")


# What a change says it takes down.

DOWN = {"interfaces": ["GigabitEthernet2"], "ospf": ["10.0.12.2"]}


def test_a_change_that_says_what_it_takes_down_always_needs_an_approval(
        signed, monkeypatch, capsys, tmp_path):
    policy = dataclasses.replace(signed[0], baseline=pol.BASELINE)
    alice = signed[1]
    lab = Lab(then={"xe1": {"xe1": {"interfaces": {"GigabitEthernet2": False},
                                    "ospf": {"10.0.12.2": False}}}})
    # A description is on the policy's allowlist: without the list it needs nobody.
    session, results = steps(policy, lab, [dry("xe1", expected_down=DOWN), commit("xe1")])
    assert not results[0][0] and "will need a human approval" in results[0][1]
    assert "it says it takes something down" in results[0][1]
    assert results[1][0] and "(approval-required)" in results[1][1]
    assert "interface GigabitEthernet2 may go down" in results[1][1]
    assert "always needs a human approval" in results[1][1] and not lab.sent(COMMIT)
    (record,) = st.list_approvals()
    assert record["expected_down"] == DOWN and record["findings"] == ["description"]
    approve(monkeypatch, policy, alice, record["id"])
    shown = capsys.readouterr().out
    assert "Takes down:" in shown and "- interface GigabitEthernet2 may go down" in shown
    assert "- OSPF neighbour 10.0.12.2 may go down" in shown

    session, results = steps(policy, lab, [commit("xe1"), look("xe1"), confirm("xe1")],
                             session)
    assert [refused for refused, _ in results] == [False, False, False]
    assert session.pending == {} and lab.sent(CONFIRM) == ["xe1"]
    assert events("baseline-checked")[0]["expected"] == DOWN


def test_what_it_did_not_name_is_still_held_against_it(signed, monkeypatch):
    policy = dataclasses.replace(signed[0], baseline=pol.BASELINE)
    lab = Lab(then={"xe1": {"xe1": {"interfaces": {"GigabitEthernet2": False,
                                                   "GigabitEthernet1": False}}}})
    session, _ = steps(policy, lab, [
        dry("xe1", expected_down={"interfaces": ["GigabitEthernet2"]}), commit("xe1")])
    approve(monkeypatch, policy, signed[1], st.list_approvals()[0]["id"])
    _, results = steps(policy, lab, [commit("xe1"), look("xe1"), confirm("xe1")], session)
    assert results[2][0] and "interface GigabitEthernet1 was up" in results[2][1]
    assert "GigabitEthernet2 was up" not in results[2][1]


def test_an_approval_is_for_the_list_it_was_shown(signed, monkeypatch):
    policy = dataclasses.replace(signed[0], baseline=pol.BASELINE)
    lab = Lab()
    session, _ = steps(policy, lab, [dry("xe1", expected_down=DOWN), commit("xe1")])
    (record,) = st.list_approvals()
    approve(monkeypatch, policy, signed[1], record["id"])
    # The same change, dry-run again with a longer list: the answer on file is not for it.
    wider = {**DOWN, "interfaces": ["GigabitEthernet1", "GigabitEthernet2"]}
    session, results = steps(policy, lab, [dry("xe1", expected_down=wider), commit("xe1")],
                             session)
    assert results[1][0] and "(approval-required)" in results[1][1]
    assert not lab.sent(COMMIT) and len(st.list_approvals()) == 2
    # And the list is in what is signed.
    one = signing.message("h", "n", "approved", "xe1", "diff", expected=DOWN)
    assert one != signing.message("h", "n", "approved", "xe1", "diff", expected=wider)
    assert one != signing.message("h", "n", "approved", "xe1", "diff")


def test_a_list_goes_with_the_dry_run_and_names_what_is_read(policy, tmp_path):
    lab = Lab(routers=("xe1", "xe3"))
    _, results = steps(policy, lab, [
        dry("xe1", expected_down={"interfaces": []}),                   # 0 not a list of names
        dry("xe3", expected_down=DOWN),                                 # 1 a lab router
        dry("xe1"),
        (COMMIT, {**change("xe1"), **TIMER, "expected_down": DOWN}),    # 3 with the commit
    ])
    assert [refused for refused, _ in results] == [True, True, False, True]
    assert all("(bad-argument)" in results[at][1] for at in (0, 1, 3))
    assert "reads nothing of the kind there" in results[1][1]
    assert not lab.sent(COMMIT)
    # A policy that reads interfaces only does not take a list of OSPF neighbours.
    narrow = dataclasses.replace(policy, baseline=("interfaces",), bgp_check=False)
    _, results = steps(narrow, lab, [dry("xe1", expected_down=DOWN)])
    assert results[0][0] and "names ospf" in results[0][1]
    assert "it reads interfaces there" in results[0][1]


def test_a_standing_check_cannot_be_set_aside_by_a_change(policy):
    policy = dataclasses.replace(policy, established={"xe1": ["10.0.1.2"]})
    _, results = steps(policy, Lab(), [
        dry("xe1", expected_down={"bgp": ["10.0.1.2"]}),
        dry("xe1", expected_down={"bgp": ["10.0.9.9"]})])
    assert results[0][0] and "(contradicts-check)" in results[0][1]
    assert not results[1][0]


def test_a_session_a_change_names_may_go_down_with_it(signed, monkeypatch):
    """An interface that is shut takes its BGP session with it, and the diff does not say
    so: the session before the change is otherwise held against it."""
    policy = dataclasses.replace(signed[0], baseline=("interfaces",))
    up = ("Neighbor        V    AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
          "10.0.2.2        4 65002      10      10        1    0    0 00:05:00        3\n")
    down = up.replace("       3\n", " Idle\n")

    class WithBgp(Lab):
        def show(self, router, command):
            if command == "show ip bgp summary":
                return down if self.now[router]["interfaces"]["GigabitEthernet2"] is False \
                    else up
            return super().show(router, command)

    def run(expected):
        lab = WithBgp(then={"xe1": {"xe1": {"interfaces": {"GigabitEthernet2": False}}}})
        session, _ = steps(policy, lab, [dry("xe1", expected_down=expected), commit("xe1")])
        waiting = next(r for r in st.list_approvals() if r["status"] == "pending")
        approve(monkeypatch, policy, signed[1], waiting["id"])
        return steps(policy, lab, [commit("xe1"), look("xe1"), confirm("xe1")], session)[1]

    results = run({"interfaces": ["GigabitEthernet2"]})
    assert results[2][0] and "10.0.2.2 was Established before the change" in results[2][1]
    results = run({"interfaces": ["GigabitEthernet2"], "bgp": ["10.0.2.2"]})
    assert not results[2][0]


# Change sets.

def test_every_router_of_a_set_is_read_before_its_first_commit(policy):
    # The change on xe1 takes down the far end of its link, on xe2.
    lab = Lab(then={"xe1": {"xe2": {"interfaces": {"GigabitEthernet2": False}}}})

    async def script(call):
        made = await call(MAKE, {"changes": [change("xe1"), change("xe2")]})
        name = {"change_set": set_id([made])}
        return [made, await call(COMMIT_SET, name), await call(*look("xe1")),
                await call(*look("xe2")), await call(CONFIRM_SET, name)]

    _, results = play(policy, lab, script)
    assert not results[1][0]
    first = next(at for at, (name, args) in enumerate(lab.calls)
                 if name == COMMIT and not args.get("dry_run"))
    read = [args["router_name"] for name, args in lab.calls[:first]
            if name == "execute_command" and args["command"] == "show ip interface brief"]
    assert read[-2:] == ["xe1", "xe2"]
    assert results[4][0] and "(state-not-reached)" in results[4][1]
    assert "xe2: interface GigabitEthernet2 was up before the change" in results[4][1]
    assert not lab.sent(CONFIRM)


def test_a_set_says_by_router_what_it_takes_down(signed, monkeypatch, capsys):
    policy = dataclasses.replace(signed[0], baseline=pol.BASELINE)
    lab = Lab(then={"xe1": {"xe2": {"interfaces": {"GigabitEthernet2": False}}}})
    asked = {"changes": [change("xe1"), change("xe2")],
             "expected_down": {"xe2": {"interfaces": ["GigabitEthernet2"]}}}

    async def first(call):
        made = await call(MAKE, asked)
        return made, await call(COMMIT_SET, {"change_set": set_id([made])})

    session, (made, refused) = play(policy, lab, first)
    # Two descriptions need nobody; the list does.
    assert refused[0] and "(approval-required)" in refused[1]
    (record,) = st.list_approvals()
    assert record["expected_down"] == asked["expected_down"]
    # Said once, as its own field, and not again under the diff.
    assert "GigabitEthernet2 may go down" not in record["diff"]
    approve(monkeypatch, policy, signed[1], record["id"])
    assert "- on xe2, interface GigabitEthernet2 may go down" in capsys.readouterr().out
    name = {"change_set": next(iter(session.sets.values())).id}
    _, results = steps(policy, lab, [(COMMIT_SET, name), look("xe1"), look("xe2"),
                                     (CONFIRM_SET, name)], session)
    assert [refused for refused, _ in results] == [False] * 4
    assert lab.sent(CONFIRM) == ["xe1", "xe2"]


@pytest.mark.parametrize("expected", [
    {"xe9": {"interfaces": ["GigabitEthernet2"]}},          # not a router of the set
    {"xe1": {"alarms": ["x"]}},
    ["GigabitEthernet2"],
])
def test_a_set_with_a_list_it_cannot_mean_is_not_made(policy, expected):
    lab = Lab()
    _, results = steps(policy, lab, [
        (MAKE, {"changes": [change("xe1"), change("xe2")], "expected_down": expected})])
    assert results[0][0] and "(bad-argument)" in results[0][1]
    assert not lab.sent(COMMIT, dry_run=True)


def test_the_list_of_a_set_is_part_of_what_it_is():
    one = st.set_hash(["a", "b"])
    assert st.set_hash(["a", "b"], expected={"xe1": {"interfaces": ["Gi2"]}}) != one
    assert st.set_hash(["a", "b"], expected={}) == one


def test_a_set_whose_router_cannot_be_read_commits_nothing(policy):
    lab = Lab(mute=["show ip route summary"])

    async def script(call):
        made = await call(MAKE, {"changes": [change("xe1"), change("xe2")]})
        return await call(COMMIT_SET, {"change_set": set_id([made])})

    _, result = play(policy, lab, script)
    assert result[0] and "(baseline-unread)" in result[1] and not lab.sent(COMMIT)
