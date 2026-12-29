"""The proxy end to end, against a stand-in upstream that replays each adapter's replies."""
import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session as connect

from holddown import notify, proxy, redact
from holddown import policy as pol
from holddown.state import (
    DiskPending,
    DiskRecords,
    Pending,
    Plan,
    Request,
    Session,
    list_pending,
    state_dir,
)

HERE = Path(__file__).parent
CASES = {
    "junos": dict(
        policy=HERE / "policy.yaml", prod="vsrx1", command_tool="execute_junos_command",
        show="show bgp summary", timer={"confirm_timeout_mins": 1}, seconds=60,
        config="set interfaces ge-0/0/0 description to-vsrx2",
        dry_run_reply="Dry run: commit check passed on vsrx1.\nChanges:\n"
                      "[edit interfaces ge-0/0/0]\n+   description to-vsrx2;",
        commit_reply="Configuration successfully loaded and committed on vsrx1. Changes:\n"
                     "[edit interfaces ge-0/0/0]\n+   description to-vsrx2;\n\n\u23f3 Commit "
                     "is pending confirmation: vsrx1 will automatically roll back in 1 "
                     "minute(s) unless confirm_commit is called for it.",
        confirm_reply="Pending commit on vsrx1 confirmed"),
    "srlinux": dict(
        policy=HERE.parent / "lab" / "srlinux" / "policy.yaml", prod="srl1",
        command_tool="execute_command", show="show version",
        timer={"confirm_timeout_secs": 90}, seconds=90,
        config='set / interface ethernet-1/1 description "to srl2"',
        dry_run_reply="Dry run: commit validate passed on srl1.\nChanges:\n"
                      'insert / interface ethernet-1/1 description "to srl2"',
        commit_reply="Configuration committed on srl1. It rolls back by itself in 90 seconds "
                     "unless confirm_commit is called.\nChanges:\n"
                     'insert / interface ethernet-1/1 description "to srl2"',
        confirm_reply="Commit confirmed on srl1."),
    "ios": dict(
        policy=HERE.parent / "lab" / "cml" / "policy.yaml", prod="ios1",
        command_tool="execute_command", show="show ip bgp summary",
        timer={"confirm_timeout_mins": 2}, seconds=120,
        config="interface Ethernet0/1\n description to ios2",
        dry_run_reply="Dry run: changes worked out on ios1; the router has not checked the "
                      "syntax.\nChanges:\n+ interface Ethernet0/1 / description to ios2",
        commit_reply="Configuration committed on ios1. The router restores the previous "
                     "configuration by itself in 2 minutes unless confirm_commit is called.\n"
                     "Changes:\n- interface Ethernet0/1 / description old\n"
                     "+ interface Ethernet0/1 / description to ios2",
        confirm_reply="Commit confirmed on ios1."),
    "iosxe": dict(
        policy=HERE.parent / "lab" / "cml-iosxe" / "policy.yaml", prod="xe1",
        command_tool="execute_command", show="show ip bgp summary",
        timer={"confirm_timeout_secs": 120}, seconds=120,
        config='<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><interface>'
               "<GigabitEthernet><name>2</name><description>to xe2</description>"
               "</GigabitEthernet></interface></native>",
        dry_run_reply="Dry run: validated by xe1.\nChanges:\n"
                      "+ interface GigabitEthernet[2] description = to xe2",
        commit_reply="Configuration committed on xe1. The router restores the previous "
                     "configuration by itself in 120 seconds unless confirm_commit is called.\n"
                     "Changes:\n+ interface GigabitEthernet[2] description = to xe2",
        confirm_reply="Commit confirmed on xe1."),
    "iosxr": dict(
        policy=HERE.parent / "lab" / "cml-iosxr" / "policy.yaml", prod="xr1",
        command_tool="execute_command", show="show bgp summary",
        timer={"confirm_timeout_secs": 120}, seconds=120,
        config='<interfaces xmlns="http://cisco.com/ns/yang/Cisco-IOS-XR-um-interface-cfg">'
               "<interface><interface-name>GigabitEthernet0/0/0/0</interface-name>"
               "<description>to xr2</description></interface></interfaces>",
        dry_run_reply="Dry run: validated by xr1.\nChanges:\n"
                      "+ interfaces interface[GigabitEthernet0/0/0/0] description = to xr2",
        commit_reply="Configuration committed on xr1. The router restores the previous "
                     "configuration by itself in 120 seconds unless confirm_commit is called.\n"
                     "Changes:\n"
                     "+ interfaces interface[GigabitEthernet0/0/0/0] description = to xr2",
        confirm_reply="Commit confirmed on xr1."),
    "eos": dict(
        policy=HERE.parent / "lab" / "ceos" / "policy.yaml", prod="eos1",
        command_tool="execute_command", show="show ip bgp summary",
        timer={"confirm_timeout_secs": 120}, seconds=120,
        config='<interfaces xmlns="http://openconfig.net/yang/interfaces"><interface>'
               "<name>Ethernet1</name><config><description>to eos2</description></config>"
               "</interface></interfaces>",
        dry_run_reply="Dry run: accepted by eos1. The switch checks the rest when it "
                      "commits.\nChanges:\n"
                      "+ interfaces interface[Ethernet1] config description = to eos2",
        commit_reply="Configuration committed on eos1. The router restores the previous "
                     "configuration by itself in 120 seconds unless confirm_commit is called.\n"
                     "Changes:\n"
                     "+ interfaces interface[Ethernet1] config description = to eos2",
        confirm_reply="Commit confirmed on eos1."),
}


def upstream_for(case, policy, calls):
    """A server with the adapter's tool names that answers as the real upstream would."""
    a, server = policy.adapter, Server("fake-upstream")
    names = [*policy.read, *policy.command, policy.commit, policy.confirm]
    props = {name: {} for name in (a.router, a.command, a.config, a.dry_run, a.timer,
                                   a.comment) if name}

    @server.list_tools()
    async def list_tools():
        return [types.Tool(name=n, inputSchema={"type": "object", "properties": props})
                for n in names]

    @server.call_tool(validate_input=False)
    async def call_tool(name, args):
        calls.append((name, args))
        if name == policy.commit and case.get("delay"):
            await asyncio.sleep(case["delay"])      # a router takes its time over a commit
        if name == policy.commit and args.get(a.dry_run):
            committed = any(n == policy.commit and not c.get(a.dry_run) for n, c in calls[:-1])
            text = case.get("later_dry_run_reply") if committed else None
            # `dry_run_replies`: what each dry run before a commit shows, the last repeated.
            if not committed and case.get("dry_run_replies"):
                made = sum(1 for n, c in calls if n == policy.commit and c.get(a.dry_run))
                replies = case["dry_run_replies"]
                text = replies[min(made, len(replies)) - 1]
            text = text or case["dry_run_reply"]
        elif name == policy.commit:
            text = case["commit_reply"]
        elif name == policy.confirm:
            text = case["confirm_reply"]
        elif args.get(a.command) == a.bgp_command and case.get("bgp"):
            # The proxy's own look at the BGP sessions: one reply per look, the last repeated.
            looks = sum(1 for _, sent in calls if sent.get(a.command) == a.bgp_command)
            text = case["bgp"][min(looks, len(case["bgp"])) - 1]
        elif (a.bgp_vrf_command and case.get("bgp_vrf")
              and args.get(a.command) == a.bgp_vrf_command(case["vrf"])):
            looks = sum(1 for _, sent in calls
                        if sent.get(a.command) == a.bgp_vrf_command(case["vrf"]))
            text = case["bgp_vrf"][min(looks, len(case["bgp_vrf"])) - 1]
        elif args.get(a.command) in case.get("replies", {}):
            text = case["replies"][args[a.command]]
        else:
            text = "some output"
        return [types.TextContent(type="text", text=text)]

    return server


def run(case, steps, user="", disk=False):
    """Send `steps` through the proxy; return the session, upstream calls and results.
    With `disk`, unconfirmed commits are kept in the state directory, as `holddown proxy`
    keeps them, so that a second run() is a second agent connection."""
    policy, calls = pol.load(case["policy"]), []
    session = Session(user=user)
    if disk:
        mine = (policy.adapter.name, user)
        session.pending = DiskPending(policy.adapter.name)
        session.plans = DiskRecords("plans", mine, Plan, policy.plan_ttl)
        session.requests = DiskRecords("requests", mine, Request, policy.approval_ttl)

    async def main():
        async with connect(upstream_for(case, policy, calls)) as upstream:
            async with connect(proxy.build(upstream, policy, session)) as agent:
                listed = [t.name for t in (await agent.list_tools()).tools]
                results = [await agent.call_tool(name, args) for name, args in steps(policy)]
                return listed, results

    listed, results = asyncio.run(main())
    return policy, session, calls, listed, results


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path))


@pytest.mark.parametrize("name", CASES)
def test_an_allowlisted_change_from_dry_run_to_confirm(name):
    case = CASES[name]

    def steps(policy):
        a = policy.adapter
        change = {a.router: case["prod"], a.config: case["config"]}
        look = (case["command_tool"], {a.router: case["prod"], a.command: case["show"]})
        return [
            (policy.commit, {**change, **case["timer"]}),               # 0 no dry run yet
            (policy.commit, {**change, a.dry_run: True}),               # 1
            (policy.commit, change),                                    # 2 no timer
            (policy.commit, {**change, **case["timer"]}),               # 3
            (policy.confirm, {a.router: case["prod"]}),                 # 4 not checked yet
            look,                                                       # 5
            (policy.confirm, {a.router: case["prod"]}),                 # 6
            (policy.confirm, {a.router: case["prod"]}),                 # 7 nothing left
            (policy.commit, {**change, **case["timer"]}),               # 8 the dry run is spent
        ]

    policy, session, calls, listed, results = run(case, steps)
    assert [r.isError for r in results] == [True, False, True, False, True, False,
                                             False, True, True]
    for index, rule in ((0, "plan-first"), (2, "rollback-not-armed"),
                        (4, "check-before-confirm"), (7, "nothing-to-confirm")):
        assert f"({rule})" in results[index].content[0].text
    assert "used up" not in results[0].content[0].text
    assert "(plan-first)" in results[8].content[0].text and "used up" in results[8].content[0].text
    # The dry run comes back as the upstream gave it, followed by what the commit will meet.
    assert results[1].content[0].text == case["dry_run_reply"]
    assert "without an approval" in results[1].content[-1].text
    # Only the allowed calls reached the upstream, and the proxy's own looks: at the dry
    # run what is up now, before the commit that again and the BGP sessions.
    assert [c[0] for c in calls if c[0] != case["command_tool"]] == [
        policy.commit, policy.commit, policy.commit, policy.confirm]
    a = policy.adapter
    # The second dry run is Holddown's own, just before the commit.
    assert [bool(c[1].get(a.dry_run)) for c in calls if c[0] == policy.commit] == [
        True, True, False]
    own = {a.bgp_command, "show version", *(command for command, _ in a.baseline.values()),
           *(command for command, _ in a.igp)}
    assert {c[1][a.command] for c in calls if c[0] == case["command_tool"]} <= own
    assert calls[1][1][a.command] == a.bgp_command
    assert not session.pending and not session.plans
    assert set(listed) == policy.read | policy.command | {
        policy.commit, policy.confirm, pol.SET_TOOL, pol.SET_COMMIT, pol.SET_CONFIRM,
            pol.WAIT}


@pytest.mark.parametrize("name", CASES)
def test_the_rollback_deadline_uses_the_adapters_timer_unit(name, monkeypatch):
    case = CASES[name]
    monkeypatch.setattr(proxy.time, "time", lambda: 1000.0)

    def steps(policy):
        a = policy.adapter
        change = {a.router: case["prod"], a.config: case["config"]}
        return [(policy.commit, {**change, a.dry_run: True}),
                (policy.commit, {**change, **case["timer"]})]

    _, session, _, _, _ = run(case, steps)
    assert session.pending[case["prod"]].deadline == 1000.0 + case["seconds"]


@pytest.mark.parametrize("name", CASES)
def test_a_refused_command_and_an_undeclared_argument_never_reach_the_upstream(name):
    case = CASES[name]

    def steps(policy):
        a = policy.adapter
        return [(case["command_tool"], {a.router: case["prod"], a.command: "request reboot"}),
                (policy.commit, {a.router: case["prod"], a.config: case["config"],
                                 a.dry_run: True, "config": "something else"})]

    _, _, calls, _, results = run(case, steps)
    assert all(r.isError for r in results) and calls == []
    assert "(unknown-argument)" in results[1].content[0].text


@pytest.mark.parametrize("name", CASES)
def test_a_commit_carries_holddowns_tag_where_the_upstream_takes_a_comment(name):
    case = CASES[name]

    def steps(policy):
        a = policy.adapter
        change = {a.router: case["prod"], a.config: case["config"]}
        return [(policy.commit, {**change, a.dry_run: True}),
                (policy.commit, {**change, **case["timer"]})]

    policy, _, calls, _, results = run(case, steps, user="alice")
    a = policy.adapter
    assert not any(r.isError for r in results)
    # The dry run, the same dry run again just before the commit, and the commit.
    dry, again, real = (sent for name, sent in calls if name == policy.commit)
    assert again == dry
    digest = pol.change_hash(a, case["prod"], real)
    if a.comment:
        assert a.comment not in dry
        assert real[a.comment] == f"[holddown change={digest[:8]} by=alice]"
    else:
        assert set(real) == {a.router, a.config, a.timer}


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_agent_is_told_the_command_rules_with_the_tool(name):
    """The upstream's description of its command tool knows nothing of what Holddown, or
    the router on this path, will not take. The agent should not have to learn it from a
    refusal."""
    from mcp.server.fastmcp import FastMCP

    policy, session = pol.load(CASES[name]["policy"]), Session()
    a, upstream_server = policy.adapter, FastMCP("fake")
    for tool in [*policy.read, *policy.command, policy.commit, policy.confirm]:
        upstream_server.add_tool(lambda: "", name=tool, description=f"What {tool} does.")

    async def main():
        async with connect(upstream_server) as upstream:
            async with connect(proxy.build(upstream, policy, session)) as agent:
                return {t.name: t.description for t in (await agent.list_tools()).tools}

    told = asyncio.run(main())
    for tool, description in told.items():
        if tool in policy.command:
            assert description == (f"What {tool} does.\n\nThrough Holddown: "
                                   f"{a.command_refusal} {redact.TOLD}")
        elif tool in policy.read:
            assert description == f"What {tool} does.\n\nThrough Holddown: {redact.TOLD}"
        elif not tool.startswith("holddown_"):     # Holddown's own tools
            assert description == f"What {tool} does."


def test_structured_output_is_passed_through():
    """An upstream that declares an output schema: the agent's client checks replies
    against it, so the proxy has to hand the structured part on."""
    from mcp.server.fastmcp import FastMCP

    upstream_server = FastMCP("fake")

    @upstream_server.tool()
    def get_router_list() -> str:
        return "srl1, srl2"

    policy, session = pol.load(CASES["srlinux"]["policy"]), Session()

    async def main():
        async with connect(upstream_server) as upstream:
            async with connect(proxy.build(upstream, policy, session)) as agent:
                await agent.list_tools()
                return await agent.call_tool("get_router_list", {})

    result = asyncio.run(main())
    assert not result.isError and result.structuredContent == {"result": "srl1, srl2"}


def commit_then_confirm(name, commit_reply):
    """Dry-run the case's change, commit it with the upstream answering `commit_reply`, look,
    and try to confirm."""
    case = {**CASES[name], "commit_reply": commit_reply}

    def steps(policy):
        a = policy.adapter
        change = {a.router: case["prod"], a.config: case["config"]}
        return [(policy.commit, {**change, a.dry_run: True}),
                (policy.commit, {**change, **case["timer"]}),
                (case["command_tool"], {a.router: case["prod"], a.command: case["show"]}),
                (policy.confirm, {a.router: case["prod"]})]

    _, session, calls, _, results = run(case, steps)
    return case, session, calls, results


@pytest.mark.parametrize("name", CASES)
def test_a_commit_that_changed_something_else_is_not_confirmed(name):
    reply = CASES[name]["commit_reply"]
    # The same reply, with a second change in its list that the dry run did not show.
    extra = {"junos": "\n[edit system services]\n-    ssh;",
             "srlinux": "\ndelete / system ssh-server mgmt",
             "ios": "\n- ip ssh version 2",
             "iosxe": "\n- ip ssh version = 2",
             "iosxr": "\n- ssh server v2",
             "eos": "\n+ system ssh-server config enable = false"}[name]
    head, mark, tail = reply.partition("\n\n\u23f3")
    case, session, calls, results = commit_then_confirm(name, head + extra + mark + tail)
    assert [r.isError for r in results] == [False, False, False, True]
    assert "not what the dry run showed" in results[1].content[-1].text
    assert "(commit-differs)" in results[3].content[0].text
    # The confirm never reached the upstream, and the change stays pending until its timer.
    assert [c[0] for c in calls][-1] == case["command_tool"]
    assert session.pending[case["prod"]].differs
    log = (state_dir() / "audit.jsonl").read_text()
    assert '"event": "commit-differs"' in log


@pytest.mark.parametrize("name", CASES)
def test_a_commit_reply_without_a_change_list_is_not_confirmed(name):
    reply = CASES[name]["commit_reply"].split("Changes:")[0]
    _, session, _, results = commit_then_confirm(name, reply)
    assert "(commit-differs)" in results[3].content[0].text
    assert "does not say what changed" in results[3].content[0].text


def test_on_ios_the_lists_may_differ_in_lines_but_not_in_findings():
    # The dry run's list is the server's forecast; the commit's is read back from the router.
    reply = CASES["ios"]["commit_reply"].split("Changes:")[0]
    _, _, _, same = commit_then_confirm(
        "ios", reply + "Changes:\n- interface Ethernet0/1 / description another\n"
                       "+ interface Ethernet0/1 / description to ios2")
    assert not same[3].isError
    _, _, _, more = commit_then_confirm(
        "ios", reply + "Changes:\n+ interface Ethernet0/1 / description to ios2\n"
                       "+ interface Ethernet0/1 / shutdown")
    assert "(commit-differs)" in more[3].content[0].text


def test_a_lab_router_is_told_but_nothing_is_held_back():
    case = CASES["srlinux"]

    def steps(policy):
        a = policy.adapter
        change = {a.router: "srl2", a.config: case["config"]}
        return [(policy.commit, {**change, a.dry_run: True}), (policy.commit, change)]

    _, session, _, _, results = run(
        {**case, "commit_reply": "Configuration committed on srl2.\nChanges:\n"
                                 "delete / system ssh-server mgmt"}, steps)
    assert not results[1].isError and not session.pending
    assert "committed without a timer" in results[1].content[-1].text


def script(case, play, user=""):
    """Like run(), for a test that has to do something between two calls: `play` is a
    coroutine function that is given the agent's session and the policy."""
    policy, session, calls = pol.load(case["policy"]), Session(user=user), []

    async def main():
        async with connect(upstream_for(case, policy, calls)) as upstream:
            async with connect(proxy.build(upstream, policy, session)) as agent:
                return await play(agent, policy)

    return policy, session, calls, asyncio.run(main())


def audit_events(event):
    lines = (state_dir() / "audit.jsonl").read_text().splitlines()
    return [record for record in map(json.loads, lines) if record["event"] == event]


def until_the_timer_is_out(name, monkeypatch, later_dry_run_reply=None, wait=None):
    """Dry-run and commit the case's change, let the timer run out, then run a show
    command. Returns the session, the upstream calls and the results of the three calls."""
    case = {**CASES[name], "later_dry_run_reply": later_dry_run_reply}
    clock = [1000.0]
    monkeypatch.setattr(proxy.time, "time", lambda: clock[0])

    async def play(agent, policy):
        a = policy.adapter
        change = {a.router: case["prod"], a.config: case["config"]}
        results = [await agent.call_tool(policy.commit, {**change, a.dry_run: True}),
                   await agent.call_tool(policy.commit, {**change, **case["timer"]})]
        clock[0] += case["seconds"] + (a.rollback_grace if wait is None else wait)
        results.append(await agent.call_tool(
            case["command_tool"], {a.router: case["prod"], a.command: case["show"]}))
        results.append(await agent.call_tool(policy.confirm, {a.router: case["prod"]}))
        return results

    policy, session, calls, results = script(case, play)
    return policy, session, calls, results


@pytest.mark.parametrize("name", CASES)
def test_when_a_timer_runs_out_the_router_is_asked_whether_it_rolled_back(name, monkeypatch):
    policy, session, calls, results = until_the_timer_is_out(name, monkeypatch)
    a = policy.adapter
    # The proxy made a second dry run of the change by itself; its diff was the first one's.
    dry_runs = [bool(c[1].get(a.dry_run)) for c in calls if c[0] == policy.commit]
    assert dry_runs == [True, True, False, True]
    assert [e["state"] for e in audit_events("timer-expired")] == ["rolled-back"]
    assert not results[2].isError and len(results[2].content) == 1 and not session.pending
    assert "(nothing-to-confirm)" in results[3].content[0].text


@pytest.mark.parametrize("name", CASES)
def test_a_change_that_outlived_its_timer_is_reported(name, monkeypatch):
    # A dry run of the change now finds nothing to change: the router still holds it.
    nothing = ("No configuration changes detected" if name == "junos" else
               CASES[name]["dry_run_reply"].split("Changes:")[0] + "Changes:\n")
    _, session, _, results = until_the_timer_is_out(name, monkeypatch, nothing)
    assert [e["state"] for e in audit_events("timer-expired")] == ["still-in-place"]
    assert "was not rolled back" in results[2].content[-1].text
    assert not results[2].isError and not session.pending and not session.alerts


def test_a_rollback_that_cannot_be_seen_is_reported_as_unclear(monkeypatch):
    other = CASES["srlinux"]["dry_run_reply"] + "\ninsert / interface ethernet-1/2 description x"
    _, _, _, results = until_the_timer_is_out("srlinux", monkeypatch, other)
    assert [e["state"] for e in audit_events("timer-expired")] == ["unclear"]
    assert "could not tell" in results[2].content[-1].text


@pytest.mark.parametrize("name", CASES)
def test_between_the_timer_and_the_look_nothing_is_confirmed_or_committed(name, monkeypatch):
    # One second after the timer: the router may not have rolled back yet.
    policy, session, calls, results = until_the_timer_is_out(name, monkeypatch, wait=1)
    assert "(timer-ran-out)" in results[3].content[0].text
    assert CASES[name]["prod"] in session.pending and not audit_events("timer-expired")
    assert [c[0] for c in calls].count(policy.confirm) == 0


@pytest.mark.parametrize("name", CASES)
def test_a_timer_longer_than_the_policy_allows_is_refused(name):
    case = CASES[name]

    def steps(policy):
        a = policy.adapter
        change = {a.router: case["prod"], a.config: case["config"]}
        long = {a.timer: policy.max_timer // a.timer_seconds + 1}
        return [(policy.commit, {**change, a.dry_run: True}), (policy.commit, {**change, **long})]

    policy, session, calls, _, results = run(case, steps)
    assert "(timer-too-long)" in results[1].content[0].text
    assert [c[0] for c in calls if c[0] != case["command_tool"]] == [policy.commit]
    assert not session.pending


def test_the_approver_is_shown_the_timer_and_a_retry_cannot_lengthen_it():
    bgp = "set protocols bgp group EBGP neighbor 10.0.1.2 shutdown"
    case = {**CASES["junos"], "config": bgp,
            "dry_run_reply": "Dry run: commit check passed on vsrx1.\nChanges:\n"
                             "[edit protocols bgp group EBGP neighbor 10.0.1.2]\n+      shutdown;"}

    def steps(policy):
        change = {"router_name": "vsrx1", "config_text": bgp}
        return [(policy.commit, {**change, "dry_run": True}),
                (policy.commit, {**change, "confirm_timeout_mins": 2}),
                (policy.commit, {**change, "confirm_timeout_mins": 10}),
                (policy.commit, {**change, "confirm_timeout_mins": 1})]

    _, session, _, _, results = run(case, steps)
    assert "(approval-required)" in results[1].content[0].text
    assert "(timer-differs)" in results[2].content[0].text
    assert "(approval-required)" in results[3].content[0].text
    (request,) = session.requests.values()
    record = json.loads((state_dir() / "approvals" / f"{request.id}.json").read_text())
    assert record["timer_seconds"] == request.timer == 120


# What each adapter's BGP command prints for one neighbour, Established or not.
def bgp_output(name, peer, up):
    if name == "junos":
        return (f"Peer                     AS      InPkt     OutPkt    OutQ   Flaps Last Up/Dwn "
                f"State|#Active/Received/Accepted/Damped...\n"
                f"{peer}              65002       2696       2696       0      10    20:11:28 "
                f"{'Establ' if up else 'Active'}\n  inet.0: 1/1/1/0\n")
    if name == "srlinux":
        return json.dumps({"network-instance": [{"name": "default", "protocols": {"bgp": {
            "neighbor": [{"peer-address": peer,
                          "session-state": "established" if up else "active"}]}}}]})
    if name == "eos":
        return (f"  Neighbor V AS           MsgRcvd   MsgSent  InQ OutQ  Up/Down State   "
                f"PfxRcd PfxAcc PfxAdv\n  {peer} 4 65002              7         7    0    0 "
                f"00:02:08 {'Estab   1      1      1' if up else 'Idle(Admin)'}\n")
    return (f"Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd\n"
            f"{peer}          0 65002     499     499        7    0    0 08:15:05 "
            f"{'1' if up else 'Idle (Admin)' if name != 'iosxr' else 'Active'}\n")


PEER = {"junos": "10.0.1.2", "srlinux": "10.0.1.2", "ios": "10.0.1.2", "iosxe": "10.0.2.2",
        "iosxr": "10.0.3.2", "eos": "10.0.4.2"}
# A change that takes a shutdown off the neighbour: its config and the diff of its dry run.
RESTORE = {
    "junos": ("delete protocols bgp group EBGP neighbor 10.0.1.2 shutdown",
              "[edit protocols bgp group EBGP neighbor 10.0.1.2]\n-      shutdown;"),
    "srlinux": (
        "set / network-instance default protocols bgp neighbor 10.0.1.2 admin-state enable",
        "insert / network-instance default protocols bgp neighbor 10.0.1.2 admin-state enable"),
    "ios": ("router bgp 65001\n no neighbor 10.0.1.2 shutdown",
            "- router bgp 65001 / neighbor 10.0.1.2 shutdown"),         # noqa: E131
    "iosxe": (None, "- router bgp[65001] neighbor[10.0.2.2] shutdown"),
    "iosxr": (None, "- router bgp as[65001] neighbors neighbor[10.0.3.2] shutdown"),
    "eos": (None, "- network-instances network-instance[default] protocols "
                  "protocol[oc-pol-types:BGP,BGP] bgp neighbors neighbor[10.0.4.2] "
                  "config enabled = false"),
}


def confirm_with_sessions(name, monkeypatch, diff, looks, config=None, vrf=None):
    """Commit a change whose dry run shows `diff` on a router where commits need no
    approval for it, then look and try to confirm twice. `looks` is what the proxy's BGP
    reads return, in order, from the one just before the commit: the dry run and the
    commit's look at what the approver was shown read the first of them too. `vrf` is
    (topology, VRF name, looks) for the reads of one VRF's sessions."""
    case = CASES[name]
    head = case["dry_run_reply"].split("Changes:")[0]
    looks = [looks[0], looks[0], *looks]
    case = {**case, "config": config or case["config"], "bgp": looks,
            "dry_run_reply": head + "Changes:\n" + diff,
            "commit_reply": case["commit_reply"].split("Changes:")[0] + "Changes:\n" + diff}
    if vrf:
        topology, case["vrf"], vrf_looks = vrf
        case["bgp_vrf"] = [vrf_looks[0], vrf_looks[0], *vrf_looks]
    real = pol.load

    def load(path=None):
        policy = real(path)
        policy.allow_findings = {"description", "bgp", "other"}
        if vrf:
            policy.topology = topology
        return policy
    monkeypatch.setattr(pol, "load", load)

    def steps(policy):
        a = policy.adapter
        change = {a.router: case["prod"], a.config: case["config"]}
        return [(policy.commit, {**change, a.dry_run: True}),
                (policy.commit, {**change, **case["timer"]}),
                # The agent's own look is at something else, so that `looks` are the proxy's.
                (case["command_tool"], {a.router: case["prod"], a.command: "show version"}),
                (policy.confirm, {a.router: case["prod"]}),
                (policy.confirm, {a.router: case["prod"]})]

    _, session, calls, _, results = run(case, steps)
    return session, calls, results


@pytest.mark.parametrize("name", CASES)
def test_a_restored_neighbour_has_to_be_established_before_the_confirm(name, monkeypatch):
    peer, (config, diff) = PEER[name], RESTORE[name]
    down, up = bgp_output(name, peer, False), bgp_output(name, peer, True)
    # Down before the commit, still down at the first confirm, up at the second.
    session, calls, results = confirm_with_sessions(name, monkeypatch, diff, [down, down, up],
                                                    config)
    assert [r.isError for r in results] == [False, False, False, True, False]
    assert "(state-not-reached)" in results[3].content[0].text
    assert f"{peer} is not Established" in results[3].content[0].text
    assert [e["problems"] != [] for e in audit_events("state-checked")] == [True, False]
    assert not session.pending


@pytest.mark.parametrize("name", CASES)
def test_a_session_the_change_did_not_touch_may_not_be_lost(name, monkeypatch):
    peer = PEER[name]
    lost = [bgp_output(name, peer, True), bgp_output(name, peer, False)]
    # The case's own change, a description: the neighbour was up before it and is not after.
    diff = CASES[name]["dry_run_reply"].split("Changes:\n")[1]
    session, _, results = confirm_with_sessions(name, monkeypatch, diff, lost)
    assert "(state-not-reached)" in results[3].content[0].text
    assert f"{peer} was Established before the change" in results[3].content[0].text
    assert CASES[name]["prod"] in session.pending


def test_a_neighbour_the_change_shuts_down_has_to_be_down(monkeypatch):
    up, down = bgp_output("junos", "10.0.1.2", True), bgp_output("junos", "10.0.1.2", False)
    diff = "[edit protocols bgp group EBGP neighbor 10.0.1.2]\n+      shutdown;"
    _, _, results = confirm_with_sessions("junos", monkeypatch, diff, [up, up, down])
    assert "10.0.1.2 is still Established" in results[3].content[0].text
    assert not results[4].isError


def _vrf_topology():
    from holddown import topology as tp
    return tp.parse({"devices": {
        "vsrx1": {"interfaces": {"ge-0/0/0": ["10.0.1.1/30"], "ge-0/0/1": ["10.9.9.1/30"]},
                  "vrfs": {"CUST": {"interfaces": ["ge-0/0/1"]}}},
        "vsrx2": {"interfaces": {"ge-0/0/0": ["10.0.1.2/30"], "ge-0/0/1": ["10.9.9.2/30"]},
                  "vrfs": {"CUST": {"interfaces": ["ge-0/0/1"]}}}},
        "links": [{"a": "vsrx1:ge-0/0/0", "b": "vsrx2:ge-0/0/0"},
                  {"a": "vsrx1:ge-0/0/1", "b": "vsrx2:ge-0/0/1"}]})


VRF_SHUT = ("[edit routing-instances CUST protocols bgp group EXT neighbor 10.9.9.2]\n"
            "+      shutdown;")


def test_a_neighbour_in_a_vrf_is_read_in_its_vrf_and_held_to_the_change(monkeypatch):
    default = bgp_output("junos", "10.0.1.2", True)
    up, down = bgp_output("junos", "10.9.9.2", True), bgp_output("junos", "10.9.9.2", False)
    _, calls, results = confirm_with_sessions(
        "junos", monkeypatch, VRF_SHUT, [default, default, default],
        vrf=(_vrf_topology(), "CUST", [up, up, down]))
    assert "10.9.9.2@CUST is still Established" in results[3].content[0].text
    assert not results[4].isError
    assert any(sent.get("command") == "show bgp summary instance CUST" for _, sent in calls)


def test_a_vrf_session_the_change_did_not_touch_may_not_be_lost(monkeypatch):
    default = bgp_output("junos", "10.0.1.2", True)
    up, down = bgp_output("junos", "10.9.9.2", True), bgp_output("junos", "10.9.9.2", False)
    diff = CASES["junos"]["dry_run_reply"].split("Changes:\n")[1]
    _, _, results = confirm_with_sessions("junos", monkeypatch, diff, [default, default],
                                          vrf=(_vrf_topology(), "CUST", [up, down]))
    assert "10.9.9.2@CUST was Established before the change" in results[3].content[0].text


def test_a_vrf_that_cannot_be_read_leaves_the_sessions_unread(monkeypatch):
    default = bgp_output("junos", "10.0.1.2", True)
    up = bgp_output("junos", "10.9.9.2", True)
    diff = CASES["junos"]["dry_run_reply"].split("Changes:\n")[1]
    _, _, results = confirm_with_sessions("junos", monkeypatch, diff, [default, default],
                                          vrf=(_vrf_topology(), "CUST", [up, "Error: no route"]))
    assert "could not be read" in results[3].content[0].text


def test_sessions_that_cannot_be_read_are_not_taken_for_good(monkeypatch):
    up = bgp_output("junos", "10.0.1.2", True)
    diff = CASES["junos"]["dry_run_reply"].split("Changes:\n")[1]
    monkeypatch.setattr(proxy, "PROBE_AGAIN", 0)
    _, _, results = confirm_with_sessions("junos", monkeypatch, diff, [up, "Error: no route"])
    assert "(router-unreachable)" in results[3].content[0].text
    assert "could not be read" in audit_events("state-checked")[-1]["problems"][0]


def test_a_commit_that_differs_is_told_to_a_person(tmp_path, monkeypatch):
    out = tmp_path / "told.jsonl"
    keep = f"import sys; open({str(out)!r}, 'a').write(sys.stdin.read() + chr(10))"
    real = pol.load

    def load(path=None):
        policy = real(path)
        policy.notify = notify.Notifier(command=(sys.executable, "-c", keep))
        return policy
    monkeypatch.setattr(pol, "load", load)
    reply = CASES["srlinux"]["commit_reply"] + "\ndelete / system ssh-server mgmt"
    commit_then_confirm("srlinux", reply)
    (told,) = [json.loads(line) for line in out.read_text().splitlines()]
    assert told["event"] == "commit-differs" and told["router"] == "srl1"
    assert [e["notice"] for e in audit_events("notified")] == ["commit-differs"]
    assert not audit_events("notify-failed")


def connection(name, user, *calls_, timer=True):
    """One agent connection of `user` that makes these calls on the case's production
    router: "dry", "commit", "look" or "confirm"."""
    case = CASES[name]

    def steps(policy):
        a = policy.adapter
        change = {a.router: case["prod"], a.config: case["config"]}
        return [{"dry": (policy.commit, {**change, a.dry_run: True}),
                 "commit": (policy.commit, {**change, **case["timer"]}),
                 "look": (case["command_tool"], {a.router: case["prod"], a.command: case["show"]}),
                 "confirm": (policy.confirm, {a.router: case["prod"]})}[call] for call in calls_]

    _, session, calls, _, results = run(case, steps, user=user, disk=True)
    return session, calls, results


@pytest.mark.parametrize("name", CASES)
def test_an_unconfirmed_commit_outlives_the_connection_that_made_it(name):
    connection(name, "alice", "dry", "commit")
    ((router, kept),) = list_pending()
    assert router == CASES[name]["prod"] and kept.user == "alice" and not kept.checked
    # A new connection of the same person: the look is still owed, then the confirm goes.
    _, calls, results = connection(name, "alice", "confirm", "look", "confirm")
    assert "(check-before-confirm)" in results[0].content[0].text
    assert not results[2].isError and list_pending() == []
    assert [c[0] for c in calls][-1] == pol.load(CASES[name]["policy"]).confirm


@pytest.mark.parametrize("name", CASES)
def test_another_persons_agent_can_neither_commit_on_top_nor_confirm(name):
    connection(name, "alice", "dry", "commit")
    _, calls, results = connection(name, "bob", "dry", "commit", "look", "confirm")
    assert all("(unconfirmed-change-pending)" in r.content[0].text for r in results[:2])
    assert "alice's agent" in results[0].content[0].text
    assert "(not-yours)" in results[3].content[0].text
    # Bob's look reached the router; nothing else of his did. And his look is not Alice's.
    assert [c[0] for c in calls] == [CASES[name]["command_tool"]]
    assert not list_pending()[0][1].checked


def test_whichever_connection_is_there_looks_at_the_router_after_the_timer(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(proxy.time, "time", lambda: clock[0])
    connection("junos", "alice", "dry", "commit")
    clock[0] += 60 + 75
    _, calls, results = connection("junos", "bob", "look")
    assert [e["state"] for e in audit_events("timer-expired")] == ["rolled-back"]
    assert list_pending() == [] and not results[0].isError
    # Bob's proxy made the dry run that asks the router.
    assert calls[0][0] == "load_and_commit_config" and calls[0][1]["dry_run"] is True


def test_the_commits_on_disk_are_kept_per_adapter_and_per_router():
    junos, srl = DiskPending("junos"), DiskPending("srlinux")
    junos["r1"] = Pending("abc", 2000.0, user="alice", expect={"10.0.1.2": "up"})
    junos["../../etc/passwd"] = Pending("def", 2000.0)
    assert sorted(junos) == ["../../etc/passwd", "r1"] and len(srl) == 0 and "r1" not in srl
    assert junos["r1"].expect == {"10.0.1.2": "up"} and junos["r1"].user == "alice"
    assert all(path.parent.name == "pending" for path in (state_dir() / "pending").iterdir())
    # Taken once: of two proxies that go for it, one gets it.
    assert junos.pop("r1").change_hash == "abc" and junos.pop("r1", None) is None
    assert DiskPending("junos").pop("../../etc/passwd").change_hash == "def"


def test_a_record_that_cannot_be_read_still_holds_the_router():
    store = DiskPending("junos")
    store["vsrx1"] = Pending("abc", 2000.0)
    store._path("vsrx1").write_text("{ not json")
    assert "cannot be read" in store["vsrx1"].differs and len(list_pending()) == 1
    verdict = pol.decide(pol.load(CASES["junos"]["policy"]), Session(pending=store),
                         "load_and_commit_config",
                         {"router_name": "vsrx1", "config_text": "x", "dry_run": True})
    assert verdict.rule == "unconfirmed-change-pending" and list(store) == []
    # Not for ever: after half an hour it is dropped, and the audit log says so.
    os.utime(store._path("vsrx1"), (0, 0))
    assert "vsrx1" not in store and audit_events("pending-unreadable")


@pytest.mark.parametrize("name", CASES)
def test_a_dry_run_serves_a_commit_from_a_later_connection_of_the_same_person(name):
    _, _, first = connection(name, "alice", "dry")
    assert not first[0].isError
    _, _, other = connection(name, "bob", "commit")
    assert "(plan-first)" in other[0].content[0].text
    _, calls, later = connection(name, "alice", "commit", "look", "confirm")
    assert [r.isError for r in later] == [False, False, False]
    # And it served one commit: a third connection has to dry-run again.
    _, _, third = connection(name, "alice", "commit")
    assert "(plan-first)" in third[0].content[0].text


def two_agents_commit_at_once(name, delay):
    """Alice's and Bob's agents, each through a proxy of its own, dry-run the case's change
    and then commit it in the same instant. Returns the upstream calls and both results."""
    case = {**CASES[name], "delay": delay}
    policy, calls = pol.load(case["policy"]), []
    a = policy.adapter
    change = {a.router: case["prod"], a.config: case["config"]}

    def session(user):
        mine = (a.name, user)
        return Session(user=user, pending=DiskPending(a.name),
                       plans=DiskRecords("plans", mine, Plan, policy.plan_ttl),
                       requests=DiskRecords("requests", mine, Request, policy.approval_ttl))

    async def main():
        async with (connect(upstream_for(case, policy, calls)) as first,
                    connect(upstream_for(case, policy, calls)) as second,
                    connect(proxy.build(first, policy, session("alice"))) as alice,
                    connect(proxy.build(second, policy, session("bob"))) as bob):
            for agent in (alice, bob):
                await agent.call_tool(policy.commit, {**change, a.dry_run: True})
            return await asyncio.gather(*(
                agent.call_tool(policy.commit, {**change, **case["timer"]})
                for agent in (alice, bob)))

    return policy, calls, asyncio.run(main())


@pytest.mark.parametrize("name", CASES)
def test_of_two_commits_in_the_same_instant_one_reaches_the_router(name):
    policy, calls, results = two_agents_commit_at_once(name, delay=0.1)
    a = policy.adapter
    assert sorted(r.isError for r in results) == [False, True]
    (refused,) = [r for r in results if r.isError]
    assert "(unconfirmed-change-pending)" in refused.content[0].text
    commits = [sent for tool, sent in calls if tool == policy.commit and not sent.get(a.dry_run)]
    assert len(commits) == 1 and len(list_pending()) == 1


def test_a_router_that_stays_reserved_is_reported_as_busy(monkeypatch):
    monkeypatch.setattr(proxy.st, "RESERVE_WAIT", 0.2)
    policy, calls, results = two_agents_commit_at_once("srlinux", delay=0.8)
    (refused,) = [r for r in results if r.isError]
    text = refused.content[0].text
    assert "(router-busy)" in text and "Nothing was sent" in text
    assert len([sent for tool, sent in calls
                if tool == policy.commit and not sent.get("dry_run")]) == 1
    denied = [e["rule"] for e in audit_events("decision") if e["verdict"] == "deny"]
    assert denied == ["router-busy"]


def test_a_proxy_looks_after_the_commits_it_finds_on_disk_when_it_starts(monkeypatch):
    """An agent that reconnects gets a new proxy; the old one was watching the timer of its
    unconfirmed commit. The new one looks at the router when that timer and the grace have
    run out, without waiting for a tool call."""
    policy = pol.load(Path(__file__).with_name("policy.yaml"))
    session = Session(pending={"vsrx1": Pending("abc", 1000.0),
                               "vsrx2": Pending("def", 1000.0)})
    clock = [1000.0]
    looked, slept = [], []

    async def look(upstream, policy, session):
        looked.append(sorted(session.pending))
        session.pending.pop("vsrx1", None)          # the router was looked at

    async def sleep(seconds):
        slept.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(proxy, "look_after_timers", look)
    monkeypatch.setattr(proxy.asyncio, "sleep", sleep)
    asyncio.run(proxy.watch_inherited(None, policy, session, now=lambda: clock[0]))
    grace = policy.grace("vsrx1")
    # Each waits until its timer and the grace are over; the clock is shared, so the
    # second has only the last second left.
    assert slept == [grace + 1, 1]
    # One look took in vsrx1; vsrx2's commit was still there, so it was looked at too.
    assert looked == [["vsrx1", "vsrx2"], ["vsrx2"]]


def test_a_commit_already_settled_is_not_looked_at_again(monkeypatch):
    policy = pol.load(Path(__file__).with_name("policy.yaml"))
    pending = Pending("abc", 1000.0)
    session = Session(pending={"vsrx1": pending})
    looked = []

    async def look(upstream, policy, session):
        looked.append(True)

    async def sleep(seconds):
        session.pending.pop("vsrx1")                # settled by a tool call meanwhile

    monkeypatch.setattr(proxy, "look_after_timers", look)
    monkeypatch.setattr(proxy.asyncio, "sleep", sleep)
    asyncio.run(proxy.watch_inherited(None, policy, session, now=lambda: 2000.0))
    assert looked == []


def commit_after_state(name, monkeypatch, looks):
    """Dry-run and commit a description where commits need no approval; `looks` is what
    the proxy's BGP reads return, the first at the dry run."""
    case = CASES[name]
    case = {**case, "bgp": looks}
    real = pol.load

    def load(path=None):
        policy = real(path)
        policy.allow_findings = {"description", "bgp", "other"}
        return policy
    monkeypatch.setattr(pol, "load", load)

    def steps(policy):
        a = policy.adapter
        change = {a.router: case["prod"], a.config: case["config"]}
        return [(policy.commit, {**change, a.dry_run: True}),
                (policy.commit, {**change, **case["timer"]})]

    _, session, calls, _, results = run(case, steps)
    return session, calls, results


@pytest.mark.parametrize("name", CASES)
def test_the_dry_run_reads_what_is_up_and_the_approver_is_shown_it(name, monkeypatch):
    peer = PEER[name]
    up = bgp_output(name, peer, True)
    session, _, results = commit_after_state(name, monkeypatch, [up, up, up, up])
    assert not results[1].isError
    (event,) = audit_events("state-read")
    assert event["kinds"]["bgp"] == 1


@pytest.mark.parametrize("name", CASES)
def test_a_session_lost_since_the_dry_run_refuses_the_commit(name, monkeypatch):
    peer = PEER[name]
    up, down = bgp_output(name, peer, True), bgp_output(name, peer, False)
    session, calls, results = commit_after_state(name, monkeypatch, [up, down, down])
    assert results[1].isError and "(state-changed)" in results[1].content[0].text
    assert f"BGP session {peer} was up and is down now" in results[1].content[0].text
    # The dry run was the one call of the commit tool: nothing was committed.
    assert [tool for tool, _ in calls].count(calls[0][0]) == 1
    assert not session.pending and not session.plans
    assert audit_events("decision")[-1]["rule"] == "state-changed"


@pytest.mark.parametrize("name", CASES)
def test_a_session_that_came_up_since_the_dry_run_does_not_stop_the_commit(name, monkeypatch):
    peer = PEER[name]
    up, down = bgp_output(name, peer, True), bgp_output(name, peer, False)
    session, _, results = commit_after_state(name, monkeypatch, [down, up, up, up])
    assert not results[1].isError and CASES[name]["prod"] in session.pending


def test_a_dry_run_says_which_prefixes_a_changed_prefix_set_can_touch():
    """The running configuration, the count and the routes sent are read at the dry run;
    a neighbour is never read past its count."""
    from test_policy_use import SRL_FLAT
    added = "insert / routing-policy prefix-set STATIC prefix 192.0.2.0/24 mask-length-range exact"
    peer = "10.255.0.3"
    case = dict(CASES["srlinux"], dry_run_reply=f"Dry run: commit validate passed on srl1.\n"
                                                f"Changes:\n{added}",
                replies={
                    "info flat from running /": SRL_FLAT,
                    f"info from state / network-instance default protocols bgp neighbor "
                    f"{peer} afi-safi ipv4-unicast sent-routes": "    sent-routes 2\n",
                    f"show network-instance default protocols bgp neighbor {peer} "
                    f"advertised-routes ipv4": "| 10.255.0.1/32   0  10.255.0.1  -  100  i |\n"
                                               "| 198.51.100.0/24 0  10.255.0.1  -  100  ? |\n"})
    _, _, calls, _, results = run(case, lambda p: [(p.commit, {
        "router_name": "srl1", "config_text": added.replace("insert", "set"), "dry_run": True})])
    text = "\n".join(part.text for part in results[0].content)
    assert "prefix set STATIC changes (entries within 192.0.2.0/24)" in text
    assert ("Export to 10.255.0.3 (group IBGP; through IBGP-OUT): none of the 2 prefixes sent "
            "there falls within the changed entries") in text
    # The other neighbour does not use STATIC: nothing is read for it.
    assert not any("10.0.1.2" in str(args) for _, args in calls)


def moved_reply(name):
    """The case's dry-run reply with one more line of change: what the router would show
    after another change moved its configuration."""
    case = CASES[name]
    first = case["dry_run_reply"].split("Changes:\n", 1)[1].splitlines()[0]
    return case["dry_run_reply"] + "\n" + first.replace("to", "other", 1) + "-moved"


def commit_after_moving(name, replies, recheck=True, router=None):
    case = {**CASES[name], "dry_run_replies": replies}
    real = pol.load

    def load(path=None):
        policy = real(path)
        policy.allow_findings = {"description", "bgp", "other"}
        policy.recheck_diff = recheck
        return policy

    def steps(policy):
        a = policy.adapter
        change = {a.router: router or case["prod"], a.config: case["config"]}
        return [(policy.commit, {**change, a.dry_run: True}),
                (policy.commit, {**change, **case["timer"]})]

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pol, "load", load)
        policy, session, calls, _, results = run(case, steps)
    return policy, session, calls, results


@pytest.mark.parametrize("name", CASES)
def test_a_commit_is_refused_when_the_configuration_moved_since_its_dry_run(name):
    case = CASES[name]
    policy, session, calls, results = commit_after_moving(
        name, [case["dry_run_reply"], moved_reply(name)])
    a = policy.adapter
    assert results[1].isError and "(config-changed)" in results[1].content[0].text
    assert "not the one that was judged" in results[1].content[0].text
    # Two dry runs and no commit: nothing reached the router.
    assert [bool(c[1].get(a.dry_run)) for c in calls if c[0] == policy.commit] == [True, True]
    assert not session.pending and not session.plans
    assert audit_events("decision")[-1]["rule"] == "config-changed"
    (event,) = audit_events("diff-rechecked")
    assert event["moved"] is True


@pytest.mark.parametrize("name", CASES)
def test_a_commit_is_refused_when_the_router_already_holds_the_change(name):
    case = CASES[name]
    empty = case["dry_run_reply"].split("Changes:\n", 1)[0] + "Changes:\n"
    policy, _, calls, results = commit_after_moving(name, [case["dry_run_reply"], empty])
    assert results[1].isError and "(config-changed)" in results[1].content[0].text
    assert "already holds this change" in results[1].content[0].text \
        or "could not be read again" in results[1].content[0].text
    assert not [c for c in calls if c[0] == policy.commit
                and not c[1].get(policy.adapter.dry_run)]


@pytest.mark.parametrize("name", CASES)
def test_the_dry_run_before_a_commit_can_be_turned_off(name):
    case = CASES[name]
    policy, _, calls, results = commit_after_moving(
        name, [case["dry_run_reply"], moved_reply(name)], recheck=False)
    a = policy.adapter
    assert not results[1].isError
    assert [bool(c[1].get(a.dry_run)) for c in calls if c[0] == policy.commit] == [True, False]
    assert not audit_events("diff-rechecked")


def test_a_lab_router_is_not_dry_run_again_before_its_commit():
    case = CASES["junos"]
    lab = next(r for r, label in pol.load(case["policy"]).devices.items() if label == "lab")
    policy, _, calls, results = commit_after_moving(
        "junos", [case["dry_run_reply"], moved_reply("junos")], router=lab)
    assert not results[1].isError
    assert [bool(c[1].get(policy.adapter.dry_run)) for c in calls
            if c[0] == policy.commit] == [True, False]


def test_a_diff_moved_is_judged_by_its_lines():
    assert pol.diff_moved("+ a\n+ b", "  + b\n+   a\n") == ""
    assert "not the one" in pol.diff_moved("+ a", "+ a\n+ b")
    assert "already holds" in pol.diff_moved("+ a", "")
    assert "could not be read" in pol.diff_moved("+ a", None)
