"""Change sets: changes on two or more routers, approved as one and confirmed as one."""
import argparse
import asyncio
import dataclasses
import json
import subprocess
import time
from pathlib import Path

import pytest
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session as connect

from holddown import cli, notify, proxy, signing
from holddown import policy as pol
from holddown import state as st
from holddown.state import Session, state_dir

POLICY = """\
upstream:
  server: netconf_mcp
  command: uvx
  args: [multivendor-netconf-mcp, -f, devices.json]
devices:
  xe1: {platform: iosxe}
  xe2: {platform: iosxe}
  xe3: {platform: iosxe, env: lab}
  xe4: {platform: iosxe}
  vsrx1: {platform: junos}
tools:
  hidden: []
  read: [get_router_list]
  command: [execute_command]
  commit: load_and_commit_config
  confirm: confirm_commit
commands:
  allow_prefixes: [show]
topology:
  file: topology.yaml
production:
  deny_findings: [lockout]
  allow_findings: [description]
"""
COMMIT, CONFIRM, UNDO = "load_and_commit_config", "confirm_commit", "rollback_commit"
MAKE, COMMIT_SET, CONFIRM_SET = pol.SET_TOOL, pol.SET_COMMIT, pol.SET_CONFIRM
DESCRIPTION = "+ interface GigabitEthernet[2] description = a link"
ADDRESS = "+ interface GigabitEthernet[2] ip address primary address = 10.0.0.1"
LOCKOUT = "+ interface GigabitEthernet[1] shutdown"
TIMER = {"confirm_timeout_secs": 120}


def change(router, note="a link"):
    return {"router_name": router, "config_text": (
        '<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><interface>'
        f"<GigabitEthernet><name>2</name><description>{note}</description>"
        "</GigabitEthernet></interface></native>")}


def look(router):
    return "execute_command", {"router_name": router, "command": "show ip interface brief"}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path / "state"))
    monkeypatch.setattr(proxy, "PROBE_AGAIN", 0)


@pytest.fixture
def policy(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY)
    return pol.load(path)


class Routers:
    """A stand-in for the server. `diffs` is what each router's dry run and commit show
    (a description where nothing is said; None for a router that refuses the change),
    `committed` what a commit shows where that is something else, `broken` the routers
    whose confirm fails, `silent` those that answer no command, and `bgp` the output of
    a router's BGP summary."""

    def __init__(self, diffs=None, committed=None, broken=(), silent=(), bgp=None,
                 undo=False, stuck=(), refuse=()):
        self.diffs, self.committed = diffs or {}, committed or {}
        # The routers whose commit fails where their dry run does not.
        self.refuse = set(refuse)
        self.broken, self.silent, self.calls = set(broken), set(silent), []
        self.bgp = bgp or {}
        # Whether the server has a tool that rolls a change back now, and the routers on
        # which it fails.
        self.undo, self.stuck = undo, set(stuck)

    def sent(self, tool, dry_run=False):
        """The routers a tool was called for, in order."""
        return [args["router_name"] for name, args in self.calls
                if name == tool and bool(args.get("dry_run")) == dry_run]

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
            self.calls.append((name, args))
            router = args.get("router_name")
            diff = self.diffs.get(router, DESCRIPTION)
            if name == COMMIT and (diff is None or router in self.refuse
                                   and not args.get("dry_run")):
                text = f"Error: {router} did not take the change."
            elif name == COMMIT and args.get("dry_run"):
                text = f"Dry run: validated by {router}.\nChanges:\n{diff}"
            elif name == COMMIT:
                text = (f"Configuration committed on {router}.\nChanges:\n"
                        f"{self.committed.get(router, diff)}")
            elif name == UNDO:
                text = (f"Error: {router} cannot be reached." if router in self.stuck
                        else f"Rolled back on {router}: the configuration is restored.")
            elif name == CONFIRM and router in self.broken:
                text = f"Error: {router} cannot be reached."
            elif name == CONFIRM:
                text = f"Commit confirmed on {router}."
            elif router in self.silent:
                text = f"Error: {router} cannot be reached."
            else:
                text = self.bgp.get(router, "some output")
            return [types.TextContent(type="text", text=text)]

        return server


def play(policy, routers, script, session=None):
    """Run `script`, a coroutine function that is given a function to call tools with,
    through the proxy. Each call gives (refused, the last text of the reply)."""
    session = session or Session()

    async def main():
        async with connect(routers.server()) as upstream:
            async with connect(proxy.build(upstream, policy, session)) as agent:
                async def call(name, args):
                    result = await agent.call_tool(name, args)
                    return result.isError, result.content[-1].text
                call.tools = [t.name for t in (await agent.list_tools()).tools]
                return await script(call)

    return session, asyncio.run(main())


def steps(policy, routers, calls, session=None):
    async def script(call):
        return [await call(name, args) for name, args in calls]
    return play(policy, routers, script, session)


def set_id(results, at=0):
    return results[at][1].split("change set ")[1].split()[0]


def events(event):
    lines = (state_dir() / "audit.jsonl").read_text().splitlines()
    return [r for r in map(json.loads, lines) if r["event"] == event]


def test_a_set_that_needs_no_approval_from_dry_runs_to_one_confirm(policy):
    routers, pair = Routers(), [change("xe1"), change("xe2")]

    async def script(call):
        assert {MAKE, COMMIT_SET, CONFIRM_SET} <= set(call.tools)
        made = await call(MAKE, {"changes": pair})
        name = {"change_set": set_id([made])}
        return name["change_set"], [
            made,
            await call(COMMIT, {**pair[0], **TIMER}),           # 1 a member by itself
            await call(CONFIRM_SET, name),                      # 2 not committed
            await call(COMMIT_SET, name),                       # 3
            await call(COMMIT_SET, name),                       # 4 a second time
            await call(CONFIRM, {"router_name": "xe1"}),        # 5 one member alone
            await call(CONFIRM_SET, name),                      # 6 not looked at
            await call(*look("xe1")),
            await call(*look("xe2")),
            await call(CONFIRM_SET, name),                      # 9
            await call(CONFIRM_SET, name),                      # 10 nothing left
        ]

    session, (name, results) = play(policy, routers, script)
    assert [refused for refused, _ in results] == [
        False, True, True, False, True, True, True, False, False, False, True]
    for index, rule in ((1, "change-set-member"), (2, "change-set-incomplete"),
                        (4, "change-set-used"), (5, "change-set-member"),
                        (6, "check-before-confirm"), (10, "no-such-change-set")):
        assert f"({rule})" in results[index][1]
    assert "needs no approval" in results[0][1] and "xe1, xe2" in results[0][1]
    assert "committed on every router" in results[3][1]
    assert "confirmed on every router" in results[9][1]
    # Each router was dry-run once, committed once in the set's order with the timer
    # Holddown worked out, and confirmed once.
    # The dry runs again just before the first commit are Holddown's own.
    assert routers.sent(COMMIT, dry_run=True) == ["xe1", "xe2", "xe1", "xe2"]
    assert routers.sent(COMMIT) == ["xe1", "xe2"] and routers.sent(CONFIRM) == ["xe1", "xe2"]
    assert [args["confirm_timeout_secs"] for tool, args in routers.calls
            if tool == COMMIT and not args.get("dry_run")] == [240, 240]
    assert not session.pending and not session.sets
    # The audit log ties every step to the set.
    assert [r["router"] for r in events("committed") if r["change_set"] == name] == \
        ["xe1", "xe2"]
    assert [r["change_set"] for r in events("confirmed")] == [name, name]
    assert events("change-set-recorded")[0]["routers"] == ["xe1", "xe2"]
    assert events("change-set-committed")[0]["timer_seconds"] == 240
    assert events("change-set-probed")[0]["unreachable"] == []
    assert events("change-set-confirmed")[0]["change_set"] == name


@pytest.mark.parametrize("extra, rule", [
    ({"changes": [change("xe1")]}, "bad-argument"),                         # one router
    ({"changes": [change("xe1"), change("xe1", "again")]}, "bad-argument"),
    ({"changes": [change("xe1"), {**change("xe2"), "dry_run": False}]}, "bad-argument"),
    ({"changes": [change("xe1"), change("xe9")]}, "unknown-platform"),
    ({"established": [{"router_name": "xe4", "neighbor": "10.0.0.2"}]}, "bad-argument"),
    ({"established": [{"router_name": "xe1", "neighbor": "xe2"}]}, "bad-argument"),
])
def test_a_set_that_cannot_be_judged_as_one_is_not_made(policy, extra, rule):
    routers = Routers()
    session, results = steps(policy, routers, [
        (MAKE, {"changes": [change("xe1"), change("xe2")], **extra})])
    assert results[0][0] and f"({rule})" in results[0][1]
    assert not routers.calls and not session.sets


def test_a_dry_run_that_fails_on_one_router_makes_no_set(policy):
    routers = Routers(diffs={"xe2": None})
    session, results = steps(policy, routers, [
        (MAKE, {"changes": [change("xe1"), change("xe2")]}),
        (COMMIT, {**change("xe1"), **TIMER})])
    assert results[0][0] and "(change-set-dry-run-failed)" in results[0][1]
    assert "xe2 did not take the change" in results[0][1]
    assert not session.sets
    # The dry run of xe1 stands by itself: its change is one change again.
    assert not results[1][0] and not session.pending["xe1"].change_set


def test_a_member_dry_run_by_itself_is_one_change_again(policy):
    pair = [change("xe1"), change("xe2")]

    async def script(call):
        name = set_id([await call(MAKE, {"changes": pair})])
        return [await call(COMMIT, {**pair[0], "dry_run": True}),
                await call(COMMIT_SET, {"change_set": name}),
                await call(COMMIT, {**pair[0], **TIMER})]

    session, results = play(policy, Routers(), script)
    assert not results[0][0]
    assert results[1][0] and "(no-such-change-set)" in results[1][1]
    assert not results[2][0] and not session.pending["xe1"].change_set
    assert events("change-set-dropped")[0]["router"] == "xe1"


def test_a_change_that_is_never_allowed_refuses_the_whole_set(policy):
    routers = Routers(diffs={"xe2": LOCKOUT})

    async def script(call):
        made = await call(MAKE, {"changes": [change("xe1"), change("xe2")]})
        return made, await call(COMMIT_SET, {"change_set": set_id([made])})

    session, (made, commit) = play(policy, routers, script)
    assert "will be refused" in made[1] and "xe2: lockout" in made[1]
    assert commit[0] and "(deny-finding)" in commit[1]
    assert not routers.sent(COMMIT) and not session.pending


def test_the_timers_are_sized_from_the_set_and_kept_under_the_policys_limit(policy):
    def a_set(*routers):
        return st.ChangeSet("0" * 64, [{"router": router} for router in routers])

    # Two commits, the checks and two confirms, in whole minutes; each router is given
    # the time in its own unit.
    seconds, timers, rule, _ = pol.set_timers(policy, a_set("xe1", "xe2"))
    assert (seconds, timers, rule) == (240, {"xe1": 240, "xe2": 240}, "")
    ios = dataclasses.replace(policy, platforms={
        "r1": pol.adapters.get("ios"), "r2": pol.adapters.get("ios")})
    assert pol.set_timers(ios, a_set("r1", "r2"))[1] == {"r1": 4, "r2": 4}
    # The agent may ask for longer, in whole minutes, and not for shorter.
    assert pol.set_timers(policy, a_set("xe1", "xe2"), 600)[:2] == (
        600, {"xe1": 600, "xe2": 600})
    for asked in (120, 250, "600", True, 0):
        assert pol.set_timers(policy, a_set("xe1", "xe2"), asked)[2] == "bad-argument"
    assert pol.set_timers(policy, a_set("xe1", "xe2"), 960)[2] == "timer-too-long"
    # A set too large for the longest timer the policy allows is refused, not squeezed.
    short = dataclasses.replace(policy, max_timer=180)
    seconds, _, rule, reason = pol.set_timers(short, a_set("xe1", "xe2"))
    assert rule == "timer-too-long" and "needs 240 seconds" in reason
    assert pol.set_timers(short, a_set("xe3", "xe3"))[2] == ""          # lab routers only


def test_a_set_too_large_for_the_policys_timer_is_refused_before_any_commit(policy):
    routers, short = Routers(), dataclasses.replace(policy, max_timer=180)

    async def script(call):
        made = await call(MAKE, {"changes": [change("xe1"), change("xe2")]})
        return made, await call(COMMIT_SET, {"change_set": set_id([made])})

    session, (made, commit) = play(short, routers, script)
    assert "will be refused" in made[1]
    assert commit[0] and "(timer-too-long)" in commit[1]
    assert not routers.sent(COMMIT)


def keypair(folder, name):
    path = folder / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(path)],
                   check=True)
    return path


class Terminal:
    def isatty(self):
        return True


def approve(monkeypatch, policy, key, request):
    """Run `holddown approve` as a person at a terminal who types yes."""
    monkeypatch.setattr(cli.pol, "load", lambda: policy)
    monkeypatch.setattr(cli.sys, "stdin", Terminal())
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    cli._resolve(argparse.Namespace(hash=request, key=str(key), alone=None), "approved")


@pytest.fixture
def signed(policy, tmp_path):
    """The policy with alice as an allowed signer, and her key."""
    alice = keypair(tmp_path, "alice")
    signers = tmp_path / "allowed_signers"
    signers.write_text(signing.signer_line("alice", Path(f"{alice}.pub").read_text()))
    return dataclasses.replace(policy, allowed_signers=signers), alice


def test_one_signed_approval_is_for_every_router_of_the_set(signed, monkeypatch, capsys):
    policy, alice = signed
    routers = Routers(diffs={"xe2": ADDRESS})
    asked = {"changes": [change("xe1"), change("xe2", "readdressed")],
             "established": [{"router_name": "xe1", "neighbor": "10.0.2.2"}]}

    async def first(call):
        made = await call(MAKE, asked)
        return made, await call(COMMIT_SET, {"change_set": set_id([made])})

    session, (made, commit) = play(policy, routers, first)
    assert "approval request for the whole set" in made[1]
    assert commit[0] and "(approval-required)" in commit[1]
    assert not routers.sent(COMMIT)

    # One request, for the set: the approver is shown every router, every diff, the timer
    # and the sessions the set is held to.
    (record,) = st.list_approvals()
    change_set = next(iter(session.sets.values()))
    assert record["hash"] == change_set.hash and record["router"] == "xe1, xe2"
    assert [m["findings"] for m in record["change_set"]] == [["description"], ["interface.address"]]
    assert DESCRIPTION in record["diff"] and ADDRESS in record["diff"]
    assert record["diff"].index("== 1. xe1 ==") < record["diff"].index("== 2. xe2 ==")
    assert "on xe1, the BGP session with 10.0.2.2 has to be Established" in record["diff"]
    assert record["timer_seconds"] == 240
    approve(monkeypatch, policy, alice, record["id"])
    shown = capsys.readouterr().out
    assert "2 routers" in shown and ADDRESS in shown
    assert "2. xe2: interface.address" in shown
    assert "Dry-run diffs on xe1, xe2 (one approval covers every router):" in shown
    assert "240 seconds" in shown and "10.0.2.2 has to be Established" in shown

    # A retry with a longer timer than the approver was shown is not what was approved.
    name = {"change_set": change_set.id}
    session, results = steps(policy, routers, [
        (COMMIT_SET, {**name, "timer_seconds": 600}), (COMMIT_SET, name)], session)
    assert results[0][0] and "(timer-differs)" in results[0][1]
    assert not results[1][0]
    assert st.list_approvals()[0]["status"] == "used"
    assert [(r["router"], r["request"], r["approver"]) for r in events("committed")] == [
        ("xe1", record["id"], "alice"), ("xe2", record["id"], "alice")]


def test_a_signature_for_other_diffs_does_not_approve_the_set(signed):
    policy, alice = signed
    routers, pair = Routers(diffs={"xe2": ADDRESS}), [change("xe1"), change("xe2", "new")]

    async def first(call):
        made = await call(MAKE, {"changes": pair})
        name = {"change_set": set_id([made])}
        return name, await call(COMMIT_SET, name)

    session, (name, _) = play(policy, routers, first)
    # Signed over the diff of one member only, as if the approver was shown half the set.
    (record,) = st.list_approvals()
    half = record["diff"].split("\n\n== 2.")[0]
    msg = signing.message(record["hash"], record["nonce"], "approved", record["router"], half)
    record.update(status="approved", signature=signing.sign(alice, msg))
    st.write_approval(record["id"], record)
    session, results = steps(policy, routers, [(COMMIT_SET, name)], session)
    assert results[0][0] and "not signed by an allowed signer" in results[0][1]
    assert not routers.sent(COMMIT)


def test_the_sessions_a_set_is_held_to_are_part_of_what_it_is():
    one = st.set_hash(["a", "b"], {"xe1": ["10.0.2.2"]})
    assert one != st.set_hash(["a", "b"]) and one != st.set_hash(["a", "b"], {"xe2": ["10.0.2.2"]})


@pytest.mark.parametrize("refuse, committed, stopped", [
    ({"xe2"}, {}, "the commit failed"),
    ((), {"xe2": LOCKOUT}, "not what its dry run showed"),
])
def test_the_commit_of_a_set_stops_at_the_first_member_that_fails(policy, refuse, committed,
                                                                  stopped):
    routers = Routers(committed=committed)
    trio = [change("xe1"), change("xe2"), change("xe4")]

    async def script(call):
        name = {"change_set": set_id([await call(MAKE, {"changes": trio})])}
        routers.refuse = set(refuse)        # after the dry runs
        return [await call(COMMIT_SET, name), await call(*look("xe1")),
                await call(CONFIRM_SET, name), await call(COMMIT_SET, name),
                await call(CONFIRM, {"router_name": "xe1"})]

    session, results = play(policy, routers, script)
    assert results[0][0] and "stopped at xe2" in results[0][1] and stopped in results[0][1]
    assert "Committed before it: xe1" in results[0][1]
    # The third router was never touched, and nothing of the set can be confirmed or
    # committed again: xe1 is left to its timer.
    assert "xe4" not in routers.sent(COMMIT)
    assert results[2][0] and results[3][0] and "(change-set-used)" in results[3][1]
    assert results[4][0] and not routers.sent(CONFIRM)
    assert session.pending["xe1"].change_set
    (record,) = events("change-set-stopped")
    assert record["router"] == "xe2" and record["committed"] == ["xe1"]


def test_a_set_is_committed_all_at_once_where_the_policy_says_so(policy):
    # Out-of-band management: no member can cut the path to another, so a failure does not
    # stop the members after it. Nothing of the set is confirmed, and what was committed
    # is left to its timer.
    policy = dataclasses.replace(policy, set_commit="together")
    routers, trio = Routers(), [change("xe1"), change("xe2"), change("xe4")]

    async def script(call):
        made = await call(MAKE, {"changes": trio})
        routers.refuse = {"xe2"}            # after the dry runs
        return made, await call(COMMIT_SET, {"change_set": set_id([made])})

    session, (made, result) = play(policy, routers, script)
    assert "all at once: xe1, xe2, xe4" in made[1]
    assert result[0]
    assert "failed on xe2 (the commit failed, and the change may be on it)" in result[1]
    assert "Committed: xe1, xe4" in result[1]
    assert sorted(routers.sent(COMMIT)) == ["xe1", "xe2", "xe4"]
    (record,) = events("change-set-stopped")
    assert record["router"] == "xe2" and record["committed"] == ["xe1", "xe4"]


def test_a_set_committed_all_at_once_is_confirmed_as_one(policy):
    policy = dataclasses.replace(policy, set_commit="together")
    routers, pair = Routers(), [change("xe1"), change("xe2")]

    async def script(call):
        name = {"change_set": set_id([await call(MAKE, {"changes": pair})])}
        return [await call(COMMIT_SET, name), await call(*look("xe1")),
                await call(*look("xe2")), await call(CONFIRM_SET, name)]

    _, results = play(policy, routers, script)
    assert not results[0][0] and "committed on every router" in results[0][1]
    assert not results[3][0] and "confirmed on every router" in results[3][1]


@pytest.mark.parametrize("said, problem", [("together", None), ("in-order", None),
                                          ("parallel", "set_commit is one of")])
def test_how_a_set_is_committed_is_one_of_two(tmp_path, said, problem):
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY + f"changes:\n  set_commit: {said}\n")
    if problem:
        with pytest.raises(SystemExit, match=problem):
            pol.load(path)
    else:
        assert pol.load(path).set_commit == said


def test_a_router_with_an_unconfirmed_change_keeps_the_whole_set_off(policy):
    routers, pair = Routers(), [change("xe1"), change("xe2")]

    async def script(call):
        name = {"change_set": set_id([await call(MAKE, {"changes": pair})])}
        other = change("xe2", "something else")
        # A dry run of another change on xe2 by itself drops the set; that change is
        # then committed and left unconfirmed.
        await call(COMMIT, {**other, "dry_run": True})
        return name, await call(COMMIT, {**other, **TIMER})

    session = Session()
    _, (name, alone) = play(policy, routers, script, session)
    assert not alone[0] and not session.sets
    # A set made now cannot even be dry-run on xe2, so it is not made.
    _, results = steps(policy, routers, [(MAKE, {"changes": pair})], session)
    assert results[0][0] and "(change-set-dry-run-failed)" in results[0][1]
    assert routers.sent(COMMIT) == ["xe2"]


def committed_pair(policy, routers, then, session=None, established=()):
    """Make a set of xe1 and xe2, commit it, look at both, then call `then`."""
    pair = [change("xe1"), change("xe2")]

    async def script(call):
        made = await call(MAKE, {"changes": pair, "established": list(established)})
        name = set_id([made])
        assert not (await call(COMMIT_SET, {"change_set": name}))[0]
        for member in pair:
            assert not (await call(*look(member["router_name"])))[0]
        return name, await then(call, name)

    return play(policy, routers, script, session)


async def confirm(call, name):
    return await call(CONFIRM_SET, {"change_set": name})


def test_a_member_that_rolled_back_keeps_the_others_unconfirmed(policy):
    routers, session = Routers(), Session()

    async def then(call, name):
        del session.pending["xe1"]          # its timer ran out, and it was looked at
        return await confirm(call, name)

    _, (name, result) = committed_pair(policy, routers, then, session)
    assert result[0] and "(change-set-broken)" in result[1]
    assert not routers.sent(CONFIRM) and set(session.pending) == {"xe2"}


def test_no_confirm_is_started_that_the_timers_do_not_leave_time_for(policy):
    routers, session = Routers(), Session()

    async def then(call, name):
        session.pending["xe2"].deadline = time.time() + pol.CONFIRM_MARGIN
        return await confirm(call, name)

    _, (name, result) = committed_pair(policy, routers, then, session)
    assert result[0] and "(timer-ran-out)" in result[1] and "xe2" in result[1]
    assert not routers.sent(CONFIRM)


def test_every_member_has_to_be_reached_before_the_first_confirm(policy):
    routers, session = Routers(), Session()

    async def then(call, name):
        routers.silent.add("xe2")           # the change on xe1 cut the path to it
        lost = await confirm(call, name)
        asked = len(routers.calls)
        routers.silent.clear()
        return lost, asked, await confirm(call, name)

    _, (name, (lost, asked, again)) = committed_pair(policy, routers, then, session)
    assert lost[0] and "(member-unreachable)" in lost[1] and "xe2" in lost[1]
    assert not any(tool == CONFIRM for tool, _ in routers.calls[:asked])
    assert events("change-set-probed")[0]["unreachable"] == ["xe2"]
    # It was asked more than once, and once it answers the set is confirmed.
    probes = [args for tool, args in routers.calls[:asked]
              if tool == "execute_command" and args["router_name"] == "xe2"
              and args["command"] == "show ip bgp summary"]
    # And once at its dry run, once to compare with what the approver was shown, and
    # once before its commit.
    assert len(probes) == 3 + proxy.PROBES
    assert not again[0] and routers.sent(CONFIRM) == ["xe1", "xe2"]


def test_the_bgp_sessions_of_every_member_are_read_before_the_first_confirm(policy):
    routers, session = Routers(), Session()

    async def then(call, name):
        session.pending["xe2"].expect = {"10.0.0.2": "up"}
        return await confirm(call, name)

    _, (name, result) = committed_pair(policy, routers, then, session)
    assert result[0] and "(state-not-reached)" in result[1] and "10.0.0.2" in result[1]
    assert not routers.sent(CONFIRM) and set(session.pending) == {"xe1", "xe2"}


def summary(peer, up):
    return ("Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd\n"
            f"{peer}          0 65002     499     499        7    0    0 08:15:05 "
            f"{'1' if up else 'Idle'}\n")


def test_a_session_between_two_members_has_to_be_established_at_both_ends(policy):
    # Neither diff names a BGP neighbour: it is the set that is held to the session.
    link = [{"router_name": "xe1", "neighbor": "10.0.2.2"},
            {"router_name": "xe2", "neighbor": "10.0.2.1"}]
    routers = Routers(bgp={"xe1": summary("10.0.2.2", True), "xe2": summary("10.0.2.1", False)})

    async def then(call, name):
        down = await confirm(call, name)
        sent = list(routers.sent(CONFIRM))
        routers.bgp["xe2"] = summary("10.0.2.1", True)
        return down, sent, await confirm(call, name)

    session, (name, (down, sent, up)) = committed_pair(policy, routers, then,
                                                       established=link)
    assert down[0] and "(state-not-reached)" in down[1]
    assert "xe2: 10.0.2.1 is not Established" in down[1] and "xe1:" not in down[1]
    assert not sent
    checked = events("sessions-checked")
    assert [(r["router"], r["established"], bool(r["problems"])) for r in checked[:2]] == [
        ("xe1", ["10.0.2.2"], False), ("xe2", ["10.0.2.1"], True)]
    assert not up[0] and routers.sent(CONFIRM) == ["xe1", "xe2"]


def test_a_confirm_that_fails_on_one_router_is_reported_as_a_split(policy):
    routers, session = Routers(broken={"xe2"}), Session()

    async def then(call, name):
        split = await confirm(call, name)
        routers.broken.clear()
        return split, await confirm(call, name)

    _, (name, (split, again)) = committed_pair(policy, routers, then, session)
    assert split[0] and "SPLIT" in split[1] and "staying: xe1" in split[1]
    (record,) = events("change-set-split")
    assert record["confirmed"] == ["xe1"] and list(record["failed"]) == ["xe2"]
    # A person is told, unless the policy leaves the event out.
    assert "change-set-split" in notify.DEFAULT
    told, text = notify.notice(record)
    assert told == "change-set-split" and "staying: xe1" in text and "xe2" in text
    # A second call confirms what the first could not, and only that.
    assert not again[0] and routers.sent(CONFIRM) == ["xe1", "xe2", "xe2"]
    assert not session.pending and not session.sets


def test_a_set_and_its_commits_outlive_the_connection(policy):
    def connection():
        mine = (policy.scope, "alice")
        return Session(user="alice", pending=st.DiskPending(policy.scope),
                       plans=st.DiskRecords("plans", mine, st.Plan, policy.plan_ttl),
                       sets=st.DiskRecords("sets", mine, st.ChangeSet, policy.plan_ttl))

    routers, pair = Routers(), [change("xe1"), change("xe2")]
    _, made = steps(policy, routers, [(MAKE, {"changes": pair})], connection())
    name = {"change_set": set_id(made)}
    _, results = steps(policy, routers, [(COMMIT_SET, name)], connection())
    session, more = steps(policy, routers, [look("xe1"), look("xe2"), (CONFIRM_SET, name)],
                          connection())
    assert [refused for refused, _ in results + more] == [False] * 4
    assert not session.pending and not list(session.sets)


# Standing checks in the policy file, and change files: what a person holds a change to.

STANDING = """
checks:
  established:
    xe1: [10.0.2.2]
"""


def with_changes(tmp_path, extra="", **files):
    """The policy with `extra` added and a change file per keyword (CR_1 is CR-1)."""
    (tmp_path / "policy.yaml").write_text(POLICY + extra)
    (tmp_path / "changes").mkdir(exist_ok=True)
    for name, text in files.items():
        (tmp_path / "changes" / f"{name.replace('_', '-')}.yaml").write_text(text)
    return pol.load(tmp_path / "policy.yaml")


def test_a_standing_check_holds_for_every_change_on_the_router(tmp_path):
    policy = with_changes(tmp_path, STANDING)
    routers = Routers(bgp={"xe1": summary("10.0.2.2", False)})

    async def script(call):
        one = change("xe1")
        await call(COMMIT, {**one, "dry_run": True})
        await call(COMMIT, {**one, **TIMER})
        await call(*look("xe1"))
        down = await call(CONFIRM, {"router_name": "xe1"})
        routers.bgp["xe1"] = summary("10.0.2.2", True)
        return down, await call(CONFIRM, {"router_name": "xe1"})

    session, (down, up) = play(policy, routers, script)
    assert down[0] and "(state-not-reached)" in down[1]
    assert "10.0.2.2 is not Established, and has to be" in down[1]
    assert not up[0] and routers.sent(CONFIRM) == ["xe1"]


@pytest.mark.parametrize("text", [
    "checks: {established: [10.0.2.2]}", "checks: {established: {xe1: [not-an-address]}}"])
def test_a_standing_check_that_cannot_be_read_stops_the_policy_from_loading(tmp_path, text):
    with pytest.raises(SystemExit, match="checks: established"):
        with_changes(tmp_path, text)


CR = """\
summary: readdress the link between xe1 and xe2
routers: [xe1, xe2]
timer_minutes: 6
established:
  xe2: [10.0.2.1]
down:
  xe1: [10.0.2.2]
"""


def test_a_change_file_says_what_its_change_is_held_to(tmp_path, signed, monkeypatch, capsys):
    _, alice = signed
    policy = dataclasses.replace(with_changes(tmp_path, STANDING, CR_7=CR),
                                 allowed_signers=tmp_path / "allowed_signers")
    routers = Routers(diffs={"xe2": ADDRESS}, bgp={
        "xe1": summary("10.0.2.2", True), "xe2": summary("10.0.2.1", True)})
    pair = [change("xe1"), change("xe2", "readdressed")]

    async def first(call):
        made = await call(MAKE, {"changes": pair, "change": "CR-7"})
        name = {"change_set": set_id([made])}
        return name, [made, await call(COMMIT_SET, {**name, "timer_seconds": 240}),
                      await call(COMMIT_SET, name)]

    session, (name, results) = play(policy, routers, first)
    assert "timer of 360 seconds" in results[0][1]
    assert results[1][0] and "CR-7 sets the rollback timer" in results[1][1]
    assert results[2][0] and "(approval-required)" in results[2][1]
    # The approver is shown the change request and what it holds the set to, and signs it.
    (record,) = st.list_approvals()
    assert record["timer_seconds"] == 360
    for line in ("for change request CR-7",
                 "on xe2, the BGP session with 10.0.2.1 has to be Established",
                 "on xe1, the BGP session with 10.0.2.2 is meant to be down"):
        assert line in record["diff"]
    approve(monkeypatch, policy, alice, record["id"])
    assert "for change request CR-7" in capsys.readouterr().out

    async def second(call):
        assert not (await call(COMMIT_SET, name))[0]
        await call(*look("xe1"))
        await call(*look("xe2"))
        up, sent = await call(CONFIRM_SET, name), list(routers.sent(CONFIRM))
        routers.bgp["xe1"] = summary("10.0.2.2", False)
        return up, sent, await call(CONFIRM_SET, name)

    session, (up, sent, down) = play(policy, routers, second, session)
    # The policy wants 10.0.2.2 up on xe1 for every change; this change means it to be
    # down, and is not confirmed until it is.
    assert up[0] and "xe1: 10.0.2.2 is not down" in up[1] and not sent
    assert not down[0] and routers.sent(CONFIRM) == ["xe1", "xe2"]
    assert [args["confirm_timeout_secs"] for tool, args in routers.calls
            if tool == COMMIT and not args.get("dry_run")] == [360, 360]
    assert events("change-set-recorded")[0]["change"] == "CR-7"


@pytest.mark.parametrize("asked, rule", [
    ({"change": "CR-8"}, "no-such-change"),                 # no such file
    ({"change": "../policy"}, "no-such-change"),            # not a name
    ({"change": "CR-9"}, "no-such-change"),                 # a file that cannot be used
    ({"change": "CR-7", "changes": [change("xe1"), change("xe4")]}, "outside-the-change"),
    ({}, "change-required"),
])
def test_a_set_that_its_change_file_does_not_cover_is_not_made(tmp_path, asked, rule):
    policy = with_changes(tmp_path, "changes: {required: true}\n", CR_7=CR,
                          CR_9="established: {xe9: [10.0.0.1]}\n")
    routers = Routers()
    session, results = steps(policy, routers, [
        (MAKE, {"changes": [change("xe1"), change("xe2")], **asked})])
    assert results[0][0] and f"({rule})" in results[0][1]
    assert not routers.calls and not session.sets


def test_with_a_change_file_one_router_is_a_set(tmp_path):
    policy = with_changes(tmp_path, CR_3="timer_minutes: 4\n")
    routers = Routers()

    async def script(call):
        alone = await call(MAKE, {"changes": [change("xe1")]})
        made = await call(MAKE, {"changes": [change("xe1")], "change": "CR-3"})
        name = {"change_set": set_id([made])}
        return alone, [await call(COMMIT_SET, name), await call(*look("xe1")),
                       await call(CONFIRM_SET, name)]

    session, (alone, results) = play(policy, routers, script)
    assert alone[0] and "(bad-argument)" in alone[1]
    assert [refused for refused, _ in results] == [False] * 3
    assert routers.sent(CONFIRM) == ["xe1"] and not session.pending


# Two timers: the router's own, the last resort, and the time the checks get to pass.
# When that is over and a change is not in the state it is held to, Holddown has the
# router take it back at once.

WINDOW = STANDING + "  seconds: 60\n"
SHUT = "+ router bgp[65001] neighbor[10.0.2.2] shutdown"


def overdue(session, *routers):
    for router in routers:
        session.pending[router].check_by = time.time() - 1


def test_a_change_whose_checks_do_not_pass_in_time_is_rolled_back_at_once(tmp_path):
    policy = with_changes(tmp_path, WINDOW)
    routers, session = Routers(bgp={"xe1": summary("10.0.2.2", False)}, undo=True), Session()

    async def script(call):
        one = change("xe1")
        await call(COMMIT, {**one, "dry_run": True})
        made = await call(COMMIT, {**one, **TIMER})
        await call(*look("xe1"))
        early, sent = await call(CONFIRM, {"router_name": "xe1"}), list(routers.sent(UNDO))
        overdue(session, "xe1")
        return made, early, sent, await call(CONFIRM, {"router_name": "xe1"})

    _, (made, early, sent, late) = play(policy, routers, script, session)
    assert "looks at xe1 itself in 60 seconds" in made[1]
    # While the checks have time, a confirm is refused and nothing is rolled back.
    assert early[0] and "(state-not-reached)" in early[1] and "The checks are due in" in early[1]
    assert not sent
    assert late[0] and "(checks-failed)" in late[1] and "rolled it back on xe1 now" in late[1]
    assert routers.sent(UNDO) == ["xe1"] and not routers.sent(CONFIRM)
    assert not session.pending
    (record,) = events("rolled-back-now")
    assert record["router"] == "xe1" and "10.0.2.2 is not Established" in record["why"]
    assert notify.notice(record)[0] == "rolled-back-early"
    assert UNDO not in play(policy, routers, lambda call: asyncio.sleep(0, call.tools))[1]


def test_the_proxy_looks_when_the_checks_are_due_without_being_asked(tmp_path):
    policy = dataclasses.replace(with_changes(tmp_path, STANDING), check_seconds=1)
    routers, session = Routers(bgp={"xe1": summary("10.0.2.2", False)}, undo=True), Session()

    async def script(call):
        one = change("xe1")
        await call(COMMIT, {**one, "dry_run": True})
        await call(COMMIT, {**one, **TIMER})
        await asyncio.sleep(1.3)        # the agent says nothing, and does not confirm
        return list(routers.sent(UNDO)), await call(*look("xe1"))

    _, (sent, told) = play(policy, routers, script, session)
    assert sent == ["xe1"] and not session.pending
    assert "Holddown rolled it back on xe1 now" in told[1]
    assert events("checks-failed")[0]["router"] == "xe1"


def test_a_change_that_is_in_its_state_when_the_checks_are_due_is_left_alone(tmp_path):
    policy = dataclasses.replace(with_changes(tmp_path, STANDING), check_seconds=1)
    routers, session = Routers(bgp={"xe1": summary("10.0.2.2", True)}, undo=True), Session()

    async def script(call):
        one = change("xe1")
        await call(COMMIT, {**one, "dry_run": True})
        await call(COMMIT, {**one, **TIMER})
        await asyncio.sleep(1.3)
        await call(*look("xe1"))
        return await call(CONFIRM, {"router_name": "xe1"})

    _, done = play(policy, routers, script, session)
    assert not done[0] and not routers.sent(UNDO) and routers.sent(CONFIRM) == ["xe1"]


def test_without_a_rollback_tool_the_change_is_left_to_the_routers_timer(tmp_path):
    policy = with_changes(tmp_path, WINDOW)
    routers, session = Routers(bgp={"xe1": summary("10.0.2.2", False)}), Session()

    async def script(call):
        one = change("xe1")
        await call(COMMIT, {**one, "dry_run": True})
        await call(COMMIT, {**one, **TIMER})
        await call(*look("xe1"))
        overdue(session, "xe1")
        return await call(CONFIRM, {"router_name": "xe1"})

    _, late = play(policy, routers, script, session)
    assert late[0] and "(checks-failed)" in late[1]
    assert "could not roll it back early" in late[1] and "rolls back by itself in" in late[1]
    assert set(session.pending) == {"xe1"} and events("rollback-failed")


def test_a_set_whose_checks_do_not_pass_in_time_is_rolled_back_as_one(tmp_path):
    policy = with_changes(tmp_path, CR_5="routers: [xe1, xe2]\ntimer_minutes: 5\n"
                                         "check_seconds: 60\nestablished: {xe2: [10.0.2.1]}\n")
    routers = Routers(bgp={"xe2": summary("10.0.2.1", False)}, undo=True)
    session = Session()

    async def script(call):
        made = await call(MAKE, {"changes": [change("xe1"), change("xe2")], "change": "CR-5"})
        name = {"change_set": set_id([made])}
        done = await call(COMMIT_SET, name)
        await call(*look("xe1"))
        await call(*look("xe2"))
        early, sent = await call(CONFIRM_SET, name), list(routers.sent(UNDO))
        overdue(session, "xe1", "xe2")
        return made, done, early, sent, await call(CONFIRM_SET, name)

    _, (made, done, early, sent, late) = play(policy, routers, script, session)
    assert "have not passed 60 seconds after the commit" in made[1]
    assert not done[0] and "looks at the set itself" in done[1]
    assert early[0] and "(state-not-reached)" in early[1] and not sent
    assert late[0] and "(checks-failed)" in late[1]
    assert routers.sent(UNDO) == ["xe2", "xe1"]         # the last one committed first
    assert not routers.sent(CONFIRM) and not session.pending and not list(session.sets)
    (record,) = events("change-set-rolled-back")
    assert record["rolled_back"] == ["xe2", "xe1"] and not record["failed"]
    name, text = notify.notice(record)
    assert name == "rolled-back-early" and "xe2, xe1" in text
    assert not events("rolled-back-now")[0].get("notified")
    # The approver would have been shown the window: it is part of what the set is.
    assert "within 60 seconds" in st.ChangeSet("h", [], check=60).text("diff")


def test_a_member_that_cannot_be_rolled_back_early_is_left_to_its_timer(tmp_path):
    policy = with_changes(tmp_path, "checks: {seconds: 60}\n")
    routers = Routers(bgp={"xe2": summary("10.0.2.1", False)}, undo=True, stuck={"xe1"})
    session = Session()
    link = [{"router_name": "xe2", "neighbor": "10.0.2.1"}]

    async def then(call, name):
        overdue(session, "xe1", "xe2")
        return await confirm(call, name)

    _, (name, late) = committed_pair(policy, routers, then, session, established=link)
    assert late[0] and "(checks-failed)" in late[1] and "could not roll back xe1" in late[1]
    assert set(session.pending) == {"xe1"} and list(session.sets)
    assert events("change-set-rolled-back")[0]["failed"].keys() == {"xe1"}


def test_a_change_that_takes_down_a_session_it_is_held_to_is_not_committed(tmp_path):
    policy = with_changes(tmp_path, STANDING, CR_6="down: {xe1: [10.0.2.2]}\n")
    routers = Routers(diffs={"xe1": SHUT}, bgp={"xe1": summary("10.0.2.2", True)})

    async def script(call):
        one = change("xe1")
        await call(COMMIT, {**one, "dry_run": True})
        alone = await call(COMMIT, {**one, **TIMER})
        made = await call(MAKE, {"changes": [one, change("xe2")]})
        as_set = await call(COMMIT_SET, {"change_set": set_id([made])})
        # A change file that means the session to be down lets it through to the approval.
        meant = await call(MAKE, {"changes": [one, change("xe2")], "change": "CR-6"})
        return alone, made, as_set, meant, await call(
            COMMIT_SET, {"change_set": set_id([meant])})

    session, (alone, made, as_set, meant, filed) = play(policy, routers, script)
    for refused in (alone, as_set):
        assert refused[0] and "(contradicts-check)" in refused[1] and "10.0.2.2" in refused[1]
    assert "never be confirmed" in made[1] and "never be confirmed" not in meant[1]
    assert filed[0] and "(approval-required)" in filed[1]
    assert not routers.sent(COMMIT) and not session.pending


@pytest.mark.parametrize("text, problem", [
    ("check_seconds: soon\n", "check_seconds is a whole number"),
    ("timer_minutes: 1\ncheck_seconds: 60\n", "shorter than the timer"),
])
def test_a_check_window_that_cannot_be_used_stops_the_change(tmp_path, text, problem):
    policy = with_changes(tmp_path, CR_4=text)
    assert problem in pol.read_change(policy, "CR-4")[1]
    with pytest.raises(SystemExit, match="checks: seconds"):
        with_changes(tmp_path, "checks: {seconds: soon}\n")


def test_a_set_is_refused_when_a_members_configuration_moved_since_its_dry_run(policy):
    routers, pair = Routers(), [change("xe1"), change("xe2")]

    async def script(call):
        made = await call(MAKE, {"changes": pair})
        routers.diffs = {"xe2": DESCRIPTION + "\n+ interface GigabitEthernet3 / shutdown"}
        return await call(COMMIT_SET, {"change_set": set_id([made])})

    session, result = play(policy, routers, script)
    assert result[0] and "(config-changed)" in result[1] and "xe2:" in result[1]
    assert "xe1:" not in result[1]
    # Nothing of the set was committed, and the set is gone.
    assert not routers.sent(COMMIT) and not session.sets and not session.pending
