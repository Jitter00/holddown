"""A policy with a platform per router: one server, routers of more than one kind."""
import asyncio
import time

import pytest
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session as connect

from holddown import adapters, proxy, redact
from holddown import policy as pol
from holddown.state import DiskPending, Pending, Session

POLICY = """\
upstream:
  server: netconf_mcp
  command: uvx
  args: [multivendor-netconf-mcp, -f, devices.json]
devices:
  xe1: {platform: iosxe, env: production}
  vsrx1: {platform: junos}
  eos9: {platform: eos, env: lab}
tools:
  hidden: []
  read: [get_router_list, get_config]
  command: [execute_command, execute_command_batch]
  commit: load_and_commit_config
  confirm: confirm_commit
commands:
  allow_prefixes: [show]
  platforms:
    junos: {allow_prefixes: [show, ping]}
topology:
  file: topology.yaml
production:
  deny_findings: [lockout]
  allow_findings: [description]
"""
XE_DIFF = "+ interface GigabitEthernet[2] description = to vsrx1"
JUNOS_DIFF = "+ system services telnet"
XE_CONFIG = ('<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><interface>'
             "<GigabitEthernet><name>2</name><description>to vsrx1</description>"
             "</GigabitEthernet></interface></native>")


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path / "state"))


def load(tmp_path, text=POLICY, name="policy.yaml"):
    path = tmp_path / name
    path.write_text(text)
    return pol.load(path)


def test_each_router_has_the_adapter_of_its_platform(tmp_path):
    policy = load(tmp_path)
    xe, junos = policy.adapter_for("xe1"), policy.adapter_for("vsrx1")
    assert xe.platform is adapters.get("iosxe").platform
    assert junos.platform is adapters.get("junos_netconf").platform
    assert xe.server is junos.server is policy.server
    # The same text is a different change on each: every classifier reads its own paths.
    assert xe.findings(JUNOS_DIFF) == ("other",)
    assert junos.findings(JUNOS_DIFF) == ("lockout.access",)
    assert policy.label("xe1") == policy.label("vsrx1") == "production"
    assert policy.label("eos9") == "lab"
    assert policy.scope == "netconf_mcp"
    with pytest.raises(AttributeError):
        policy.adapter      # noqa: B018  there is no one adapter to ask for


def test_the_lab_policy_loads():
    policy = pol.load(pol.Path(__file__).parents[1] / "lab" / "mixed" / "policy.yaml")
    assert {r: a.platform.name for r, a in policy.platforms.items()} == {
        "vsrx1": "junos", "xe1": "iosxe"}
    assert policy.default is None and policy.scope == "netconf_mcp"


def test_a_policy_with_an_adapter_reads_as_before():
    policy = pol.load(pol.Path(__file__).parents[1] / "lab" / "ceos" / "policy.yaml")
    assert policy.adapter is policy.adapter_for("eos1") is policy.adapter_for("not-listed")
    assert policy.scope == policy.adapter.name == "eos"
    assert policy.server.name == "netconf_mcp"


@pytest.mark.parametrize("old,new,said", [
    ("xe1: {platform: iosxe, env: production}", "xe1: {platform: ios}", "no platform 'ios'"),
    ("xe1: {platform: iosxe, env: production}", "xe1: production", "xe1 has no platform"),
    ("xe1: {platform: iosxe, env: production}", "xe1: {env: lab}", "xe1 has no platform"),
    ("xe1: {platform: iosxe, env: production}", "xe1: {platform: iosxe, lab: true}",
     "xe1 has lab"),
    ("server: netconf_mcp", "server: netconf_mcp\n  adapter: eos", "both `server` and"),
    ("server: netconf_mcp", "server: netconf", "unknown server 'netconf'"),
    ("junos: {allow_prefixes", "srlinux: {allow_prefixes", "no platform 'srlinux'"),
])
def test_a_policy_that_does_not_say_what_a_router_is_does_not_load(tmp_path, old, new, said):
    assert old in POLICY
    with pytest.raises(SystemExit, match=said):
        load(tmp_path, POLICY.replace(old, new))


def test_an_adapter_policy_can_give_one_router_another_platform(tmp_path):
    policy = load(tmp_path, POLICY.replace("server: netconf_mcp", "adapter: iosxe").replace(
        "xe1: {platform: iosxe, env: production}", "xe1: production\n  xe2: lab"))
    assert policy.adapter_for("xe1") is policy.adapter_for("xe2") is policy.adapter
    assert policy.adapter_for("anything").platform.name == "iosxe"
    assert policy.adapter_for("vsrx1").platform.name == "junos"
    assert policy.scope == "iosxe"


@pytest.mark.parametrize("tool,args", [
    ("load_and_commit_config", {"router_name": "xe7", "config_text": "x", "dry_run": True}),
    ("load_and_commit_config", {"config_text": "x", "dry_run": True}),
    ("confirm_commit", {"router_name": "xe7"}),
    ("execute_command", {"router_name": "xe7", "command": "show version"}),
    ("execute_command", {"command": "show version"}),
    ("execute_command_batch", {"router_names": ["xe1", "xe7"], "command": "show version"}),
    ("load_and_commit_config", {"router_name": ["xe1"], "config_text": "x", "dry_run": True}),
])
def test_a_router_the_policy_does_not_list_is_refused(tmp_path, tool, args):
    verdict = pol.decide(load(tmp_path), Session(), tool, args)
    assert (verdict.decision, verdict.rule) == ("deny", "unknown-platform")
    assert "eos9, vsrx1, xe1" in verdict.reason


def test_a_read_needs_no_platform(tmp_path):
    verdict = pol.decide(load(tmp_path), Session(), "get_config", {"router_name": "xe7"})
    assert (verdict.decision, verdict.rule) == ("allow", "read")


@pytest.mark.parametrize("routers,command,allowed", [
    (["xe1"], "show ip bgp summary", True),
    (["vsrx1"], "show bgp summary", True),
    # `clear` is a word IOS XE refuses in a show command; Junos has no such list.
    (["vsrx1"], "show log clear", True),
    (["xe1"], "show log clear", False),
    (["vsrx1", "xe1"], "show log clear", False),
    (["xe1", "vsrx1"], "show log clear", False),
    # EOS alone refuses a `>`.
    (["xe1", "vsrx1"], "show version > x", True),
    (["xe1", "eos9", "vsrx1"], "show version > x", False),
    # What the policy lets one platform run, it lets only that platform run.
    (["vsrx1"], "ping 10.0.0.1", True),
    (["xe1"], "ping 10.0.0.1", False),
    (["vsrx1", "xe1"], "ping 10.0.0.1", False),
])
def test_a_command_passes_the_rules_of_every_router_it_is_for(tmp_path, routers, command,
                                                              allowed):
    policy = load(tmp_path)
    verdict = pol.decide(policy, Session(), "execute_command_batch",
                         {"router_names": routers, "command": command})
    assert verdict.decision == ("allow" if allowed else "deny")
    if len(routers) == 1:
        single = pol.decide(policy, Session(), "execute_command",
                            {"router_name": routers[0], "command": command})
        assert single.decision == verdict.decision
    if not allowed:
        assert verdict.rule == "command-not-allowed"
        refused = next(r for r in routers if not pol.command_allowed(
            policy, command, policy.adapter_for(r)))
        assert verdict.reason.startswith(
            f"{refused} is {policy.adapter_for(refused).platform.name}. ")


def upstream(calls):
    """A stand-in for the server: the dry run of any change on xe1 is a description, and
    on vsrx1 it opens telnet."""
    server = Server("fake-upstream")
    props = {name: {} for name in ("router_name", "router_names", "command", "config_text",
                                   "dry_run", "confirm_timeout_secs", "comment")}

    @server.list_tools()
    async def list_tools():
        return [types.Tool(name=name, description=f"What {name} does.",
                           inputSchema={"type": "object", "properties": props})
                for name in ("get_router_list", "get_config", "execute_command",
                             "execute_command_batch", "load_and_commit_config",
                             "confirm_commit")]

    @server.call_tool(validate_input=False)
    async def call_tool(name, args):
        calls.append((name, args))
        router = args.get("router_name")
        diff = XE_DIFF if router == "xe1" else JUNOS_DIFF
        if name == "load_and_commit_config" and args.get("dry_run"):
            text = f"Dry run: validated by {router}.\nChanges:\n{diff}"
        elif name == "load_and_commit_config":
            text = f"Configuration committed on {router}.\nChanges:\n{diff}"
        elif name == "confirm_commit":
            text = f"Commit confirmed on {router}."
        else:
            text = "some output"
        return [types.TextContent(type="text", text=text)]

    return server


def through(policy, steps, session=None):
    calls, session = [], session or Session()

    async def main():
        async with connect(upstream(calls)) as server:
            async with connect(proxy.build(server, policy, session)) as agent:
                tools = {t.name: t.description for t in (await agent.list_tools()).tools}
                return tools, [await agent.call_tool(name, args) for name, args in steps]

    tools, results = asyncio.run(main())
    return session, calls, tools, [(r.isError, r.content[-1].text) for r in results]


def test_the_proxy_judges_each_router_by_its_own_platform(tmp_path):
    # Each router takes a change as its platform writes one: XML of the native model on
    # IOS XE, set commands on Junos.
    xe = {"router_name": "xe1", "config_text": XE_CONFIG}
    junos = {"router_name": "vsrx1", "config_text": "set system services telnet"}
    session, calls, _, results = through(load(tmp_path), [
        ("load_and_commit_config", {**xe, "dry_run": True}),
        ("load_and_commit_config", {**junos, "dry_run": True}),
        ("load_and_commit_config", {**junos, "confirm_timeout_secs": 120}),
        ("load_and_commit_config", {**xe, "confirm_timeout_secs": 120}),
        ("execute_command", {"router_name": "xe1", "command": "show ip bgp summary"}),
        ("confirm_commit", {"router_name": "xe1"}),
        ("load_and_commit_config", {**xe, "router_name": "xe7", "dry_run": True}),
    ])
    assert [plan.findings for plan in session.plans.values()] == [("lockout.access",)]
    # The Junos change, sent to the IOS XE router, is not a change IOS XE can be given.
    wrong = pol.decide(load(tmp_path), Session(), "load_and_commit_config",
                       {**junos, "router_name": "xe1", "dry_run": True})
    assert (wrong.decision, wrong.rule) == ("deny", "bad-argument")
    assert "can be committed on xe1 without an approval" in results[0][1]
    assert "a commit of this change will be refused" in results[1][1]
    assert results[2][0] and "(deny-finding)" in results[2][1]
    assert not results[3][0] and not results[5][0]
    assert results[6][0] and "(unknown-platform)" in results[6][1]
    assert not session.pending
    # Junos takes a commit comment through this server and IOS XE does not: the tag goes
    # where the platform has a place for it.
    commit = next(args for name, args in calls
                  if name == "load_and_commit_config" and not args.get("dry_run"))
    assert commit["router_name"] == "xe1" and "comment" not in commit
    assert all(args.get("router_name") != "xe7" for _, args in calls)


def test_the_command_tools_say_the_rules_of_each_platform(tmp_path):
    policy = load(tmp_path)
    _, _, tools, _ = through(policy, [])
    told = tools["execute_command"]
    assert told.startswith("What execute_command does.\n\nThrough Holddown, by the kind of "
                           "router:\n- eos (eos9): ")
    for name, routers in (("iosxe", "xe1"), ("junos", "vsrx1")):
        assert f"\n- {name} ({routers}): {policy.adapters()[name].command_refusal}" in told
    assert told.endswith(redact.TOLD)
    assert tools["get_config"] == f"What get_config does.\n\nThrough Holddown: {redact.TOLD}"


def test_a_proxy_looks_only_at_the_routers_of_its_own_policy(tmp_path):
    """Two policies for one server share their records, so that neither commits on a
    router the other has an unconfirmed change on. Each looks after its own routers."""
    ours = load(tmp_path)
    theirs = load(tmp_path, POLICY.replace("xe1:", "xr1:").replace("vsrx1:", "vsrx7:"),
                  "other.yaml")
    assert ours.scope == theirs.scope
    store = DiskPending(ours.scope)
    long_ago = time.time() - 3600
    store["xe1"], store["vsrx7"] = Pending("abc", long_ago), Pending("def", long_ago)
    assert Session(pending=store).due(ours.grace) == ["xe1"]
    assert Session(pending=store).due(theirs.grace) == ["vsrx7"]
    assert list(Session(pending=store).expire(ours.grace)) == ["xe1"]
    assert list(store) == ["vsrx7"]
    # Junos is given longer than IOS XE before it is asked whether it rolled back.
    assert ours.grace("vsrx1") > ours.grace("xe1")
    store["vsrx1"] = store["xe1"] = Pending("abc", time.time() - ours.grace("xe1") - 1)
    assert Session(pending=store).due(ours.grace) == ["xe1"]


def test_a_change_set_can_hold_routers_of_more_than_one_kind(tmp_path, monkeypatch):
    """Each member is read as its own platform reads a diff, and the set is one set: one
    commit in order, one timer in the server's unit, one confirm."""
    from test_change_set import (
        COMMIT,
        COMMIT_SET,
        CONFIRM,
        CONFIRM_SET,
        MAKE,
        POLICY,
        Routers,
        change,
        look,
        play,
        set_id,
    )

    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path / "state"))
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY)
    policy = pol.load(path)
    junos = "+ interfaces interface[ge-0/0/2] description = a link"
    routers = Routers(diffs={"vsrx1": junos})
    pair = [change("xe1"), {"router_name": "vsrx1",
                            "config_text": 'set interfaces ge-0/0/2 description "a link"'}]

    async def script(call):
        made = await call(MAKE, {"changes": pair})
        name = {"change_set": set_id([made])}
        return [made, await call(COMMIT_SET, name), await call(*look("xe1")),
                await call(*look("vsrx1")), await call(CONFIRM_SET, name)]

    session, results = play(policy, routers, script)
    assert [refused for refused, _ in results] == [False] * 5
    assert routers.sent(COMMIT) == ["xe1", "vsrx1"] == routers.sent(CONFIRM)
    assert not session.pending and not session.sets
    # Each member was judged by its own platform's reading of its diff.
    assert "needs no approval" in results[0][1]
