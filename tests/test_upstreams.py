"""Several servers behind one proxy: each call reaches the server of its router, under that
server's names and with its timer, and a change set can span them."""
import asyncio
import dataclasses

import pytest
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session as connect
from test_change_set import events, set_id

from holddown import adapters, proxy
from holddown import policy as pol
from holddown import upstreams as ups
from holddown.state import Session

POLICY = """\
upstreams:
  netconf_mcp: {command: uvx, args: [multivendor-netconf-mcp, -f, devices.json]}
  holddown_ios_mcp: {command: holddown-ios-mcp, args: [-f, devices.json]}
devices:
  xe1: iosxe
  xe2: iosxe
  ios1: ios
  ios2: ios
commands:
  allow_prefixes: [show]
topology:
  file: topology.yaml
commits:
  deny_findings: [lockout]
  allow_findings: [description]
"""
LIST, CONFIG, COMMAND, BATCH, COMMIT = adapters.COMMON
CONFIRM, UNDO = "confirm_commit", "rollback_commit"
XE = {"router_name": "xe1", "config_text": (
    '<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><interface>'
    "<GigabitEthernet><name>2</name><description>a link</description>"
    "</GigabitEthernet></interface></native>")}
IOS = {"router_name": "ios1", "config_text": "interface Ethernet0/1\n description a link"}
DRY, TIMED = {"dry_run": True}, {"confirm_timeout_mins": 3}
DIFF = {"xe1": "+ interface GigabitEthernet[2] description = a link",
        "ios1": "+ interface Ethernet0/1 / description a link"}


class Fake:
    """A stand-in for one MCP server, with the tools and arguments of the real one."""

    def __init__(self, timer, config, routers, batch=False, own=(), names=None, broken=()):
        self.timer, self.config, self.routers = timer, config, routers
        self.batch, self.own, self.names, self.broken = batch, own, names or {}, set(broken)
        self.calls = []

    def sent(self, tool, dry_run=False):
        return [args for name, args in self.calls
                if name == tool and bool(args.get("dry_run")) == dry_run]

    def server(self):
        server, say = Server("fake"), lambda name: self.names.get(name, name)
        tools = {LIST: (), CONFIG: ("router_name", self.config),
                 COMMAND: ("router_name", "command", *(("include",) if self.batch else ())),
                 CONFIRM: ("router_name",),
                 UNDO: ("router_name",),
                 COMMIT: ("router_name", "config_text", "dry_run", self.timer),
                 **({BATCH: ("router_names", "command")} if self.batch else {}),
                 **{name: ("router_name",) for name in self.own}}

        @server.list_tools()
        async def list_tools():
            return [types.Tool(name=say(name), description=f"{name}, as this server says it",
                               inputSchema={"type": "object", "required": list(args[:1]),
                                            "properties": {arg: {} for arg in args}})
                    for name, args in tools.items()]

        @server.call_tool(validate_input=False)
        async def call_tool(name, args):
            self.calls.append((name, args))
            router = args.get("router_name")
            if name == LIST:
                text = ", ".join(self.routers)
            elif name == say(BATCH):
                text = "\n\n".join(f"=== {one} ===\noutput of {one}"
                                   for one in args["router_names"])
            elif name == COMMIT and args.get("dry_run"):
                start = ("Dry run: validated by" if self.timer.endswith("secs")
                         else "Dry run: changes worked out for")
                text = f"{start} {router}.\nChanges:\n{DIFF[router]}"
            elif name == COMMIT and router in self.broken:
                text = f"Error: {router} did not take it. Nothing was changed."
            elif name == COMMIT:
                text = f"Configuration committed on {router}.\nChanges:\n{DIFF[router]}"
            elif name == CONFIRM:
                text = f"Commit confirmed on {router}."
            elif name == UNDO:
                text = f"Rolled back on {router}."
            else:
                text = f"output of {router}"
            return [types.TextContent(type="text", text=text)]

        return server


def netconf(**said):
    return Fake("confirm_timeout_secs", "filter_xml", ["xe1", "xe2"], batch=True,
                own=("get_facts",), **said)


def cli(**said):
    return Fake("confirm_timeout_mins", "section", ["ios1"], **said)


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path / "state"))
    monkeypatch.setattr(proxy, "PROBE_AGAIN", 0)


def load(tmp_path, text=POLICY):
    path = tmp_path / "policy.yaml"
    path.write_text(text)
    return pol.load(path)


@pytest.fixture
def policy(tmp_path):
    return dataclasses.replace(load(tmp_path), bgp_check=False)


def play(policy, script, fakes, down=None, session=None):
    session = session or Session()

    async def main():
        import contextlib
        async with contextlib.AsyncExitStack() as stack:
            sessions = {name: await stack.enter_async_context(connect(fake.server()))
                        for name, fake in fakes.items()}
            upstream = ups.Upstreams(policy, sessions, down)
            async with connect(proxy.build(upstream, policy, session)) as agent:
                async def call(name, args):
                    result = await agent.call_tool(name, args)
                    return result.isError, result.content[-1].text
                call.tools = {t.name: t for t in (await agent.list_tools()).tools}
                return await script(call)
    return asyncio.run(main())


def steps(policy, calls, fakes, **said):
    async def script(call):
        return [await call(name, args) for name, args in calls]
    return play(policy, script, fakes, **said)


def both(**said):
    return {"netconf_mcp": netconf(**said), "holddown_ios_mcp": cli()}


# --- the policy

def test_a_platform_decides_the_server(tmp_path):
    policy = load(tmp_path)
    xe, ios = policy.adapter_for("xe1"), policy.adapter_for("ios1")
    assert (xe.server.name, ios.server.name) == ("netconf_mcp", "holddown_ios_mcp")
    assert xe.timer == ios.timer == policy.server.timer == adapters.TIMER
    assert xe.timer_seconds == ios.timer_seconds == policy.server.timer_seconds == 60
    assert policy.scope == "network" and policy.adapter_for("other") is None
    assert "get_facts" in policy.read and policy.commit == COMMIT
    assert dataclasses.replace(policy, network="ams").scope == "ams.network"
    assert policy.scope not in {*adapters.NAMES, *adapters.SERVERS}


@pytest.mark.parametrize("old, new, says", [
    ("ios1: ios", "ios1: eox", "no server of this policy has a platform 'eox'"),
    ("ios1: ios", "ios1: production", "no server of this policy has a platform"),
    ("ios1: ios", "ios1: {platform: ios, server: nxos}", "has no server 'nxos'"),
    ("ios1: ios", "ios1: {platform: ios, colour: red}", "ios1 has colour"),
    ("  holddown_ios_mcp:", "  pyats_mcp:", "read-only"),
    ("  holddown_ios_mcp:", "  ios_mcp:", "unknown server"),
    ("upstreams:", "upstream: {adapter: ios}\nupstreams:", "both `upstream` and `upstreams`"),
    ("commands:", "tools: {commit: x}\ncommands:", "only `hidden` can be given"),
    ("{command: uvx, args: [multivendor-netconf-mcp, -f, devices.json]}", "uvx", "`command`"),
])
def test_a_policy_that_cannot_work_does_not_load(tmp_path, old, new, says):
    assert old in POLICY
    with pytest.raises(SystemExit) as stopped:
        load(tmp_path, POLICY.replace(old, new, 1))
    assert says in str(stopped.value)


def test_a_platform_of_two_servers_needs_the_server(tmp_path):
    text = POLICY.replace("  holddown_ios_mcp: {command: holddown-ios-mcp,",
                          "  junos_mcp_server: {command: junos-mcp-server,")
    text = text.replace("  ios1: ios\n  ios2: ios\n", "  r1: {platform: junos, server: %s}\n")
    with pytest.raises(SystemExit, match="Say which one"):
        load(tmp_path, text.replace(", server: %s", ""))
    for server, dry in (("junos_mcp_server", "Dry run: commit check passed"),
                        ("netconf_mcp", "Dry run: validated")):
        assert load(tmp_path, text % server).adapter_for("r1").dry_run_ok.startswith(dry)
    text = text % "junos_mcp_server"
    both_ = load(tmp_path, text.replace("  xe2: iosxe", "  r2: {platform: junos, server: "
                                                        "netconf_mcp}"))
    assert len(both_.adapters()) == 3


def test_every_server_has_the_arguments_that_are_not_translated():
    for name in adapters.SERVERS:
        one = adapters.server(name)
        if not one.read_only:
            assert (one.router, one.command, one.config, one.dry_run) == (
                "router_name", "command", "config_text", "dry_run")
            assert 60 % one.timer_seconds == 0


# --- what the agent sees

def test_one_list_of_tools(policy):
    async def script(call):
        return call.tools
    tools = play(policy, script, both())
    assert {LIST, CONFIG, COMMAND, BATCH, COMMIT, CONFIRM, "get_facts"} <= set(tools)
    assert UNDO not in tools
    commit = tools[COMMIT]
    assert adapters.TIMER in commit.inputSchema["properties"]
    assert "confirm_timeout_secs" not in commit.inputSchema["properties"]
    assert "For xe1, xe2 (netconf_mcp):" in commit.description
    assert "For ios1, ios2 (holddown_ios_mcp):" in commit.description
    assert "give it where the text above says `confirm_timeout_secs`" in commit.description
    config = tools[CONFIG].inputSchema["properties"]
    assert "Only for xe1, xe2." in config["filter_xml"]["description"]
    assert "Only for ios1, ios2." in config["section"]["description"]
    assert tools[CONFIG].inputSchema["required"] == ["router_name"]


def test_the_list_of_routers_is_the_policys(policy):
    fakes = both()
    fakes["netconf_mcp"].routers.append("not-in-the-policy")
    [(failed, text)] = steps(policy, [(LIST, {})], fakes)
    assert not failed and text.splitlines() == [
        "ios1 (ios)", "ios2 (ios): not in the device list of holddown_ios_mcp",
        "xe1 (iosxe)", "xe2 (iosxe)"]


# --- where a call goes

def test_a_change_reaches_its_server_with_its_timer(policy):
    fakes = both()
    results = steps(policy, [
        (COMMIT, {**XE, **DRY}), (COMMIT, {**XE, **TIMED}),
        (COMMAND, {"router_name": "xe1", "command": "show version"}),
        (CONFIRM, {"router_name": "xe1"}),
        (COMMIT, {**IOS, **DRY}), (COMMIT, {**IOS, **TIMED}),
        (COMMAND, {"router_name": "ios1", "command": "show version"}),
        (CONFIRM, {"router_name": "ios1"})], fakes)
    assert [failed for failed, _ in results] == [False] * 8, results
    xe, ios = fakes.values()
    assert [args["confirm_timeout_secs"] for args in xe.sent(COMMIT)] == [180]
    assert [args["confirm_timeout_mins"] for args in ios.sent(COMMIT)] == [3]
    assert "confirm_timeout_mins" not in xe.sent(COMMIT)[0]
    assert {a["router_name"] for _, a in xe.calls if a} == {"xe1"}
    assert {a["router_name"] for _, a in ios.calls if a} == {"ios1"}
    assert len(xe.sent(CONFIRM)) == len(ios.sent(CONFIRM)) == 1


def test_a_batch_asks_routers_of_every_server(policy):
    fakes = both()
    names = ["ios1", "xe1", "ios2", "xe2"]
    [(failed, text)] = steps(
        policy, [(BATCH, {"router_names": names, "command": "show version"})], fakes)
    assert not failed
    assert text == "\n\n".join(f"=== {one} ===\noutput of {one}" for one in names)
    assert fakes["netconf_mcp"].sent(BATCH) == [
        {"router_names": ["xe1", "xe2"], "command": "show version"}]
    assert len(fakes["holddown_ios_mcp"].sent(COMMAND)) == 2


def test_a_batch_counts_as_the_look_before_a_confirm(policy):
    results = steps(policy, [
        (COMMIT, {**XE, **DRY}), (COMMIT, {**XE, **TIMED}),
        (CONFIRM, {"router_name": "xe1"}),
        (BATCH, {"router_names": ["xe1", "ios1"], "command": "show version"}),
        (CONFIRM, {"router_name": "xe1"})], both())
    assert "(check-before-confirm)" in results[2][1] and not results[4][0]


@pytest.mark.parametrize("tool, args, rule, says", [
    (CONFIG, {"router_name": "ios1", "filter_xml": "<x/>"}, "not-on-this-router", "section"),
    (CONFIG, {"router_name": "xe1", "section": "bgp"}, "not-on-this-router", "filter_xml"),
    ("get_facts", {"router_name": "ios1"}, "not-on-this-router", "holddown_ios_mcp"),
    (CONFIG, {"router_name": "other"}, "unknown-platform", "does not list other"),
    (CONFIG, {}, "bad-argument", "router_name"),
    (COMMAND, {"router_name": "other", "command": "show version"}, "unknown-platform", "other"),
    (COMMIT, {**IOS, "router_name": "other", **DRY}, "unknown-platform", "other"),
    (COMMIT, {**XE, "confirm_timeout_secs": 60, **DRY}, "unknown-argument",
     "confirm_timeout_secs"),
])
def test_what_a_router_has_not_is_refused_before_anything_is_sent(policy, tool, args, rule,
                                                                 says):
    fakes = both()
    [(failed, text)] = steps(policy, [(tool, args)], fakes)
    assert failed and f"({rule})" in text and says in text
    assert not [one for fake in fakes.values() for one in fake.calls]


def test_a_command_is_filtered_by_the_proxy_whatever_the_server_has(policy):
    fakes = both()
    [(failed, text)] = steps(policy, [(COMMAND, {
        "router_name": "ios1", "command": "show version", "include": "nothing-like-it"})], fakes)
    assert not failed and "output of ios1" not in text
    assert fakes["holddown_ios_mcp"].sent(COMMAND) == [
        {"router_name": "ios1", "command": "show version"}]


def test_a_failure_in_a_batch_reads_the_same_from_every_server(tmp_path):
    """junos-mcp-server says it in words of its own, and does not flag it."""
    text = POLICY.replace("holddown_ios_mcp: {command: holddown-ios-mcp",
                          "junos_mcp_server: {command: junos-mcp-server")
    text = text.replace("  ios1: ios\n  ios2: ios\n",
                        "  r1: {platform: junos, server: junos_mcp_server}\n")

    class Says:
        async def call_tool(self, name, args):
            return types.CallToolResult(content=[types.TextContent(
                type="text", text="Connection error to r1: timed out")])
    upstream = ups.Upstreams(load(tmp_path, text), {"junos_mcp_server": Says()})
    reply = asyncio.run(upstream.call_tool(BATCH, {"router_names": ["r1"], "command": "x"}))
    assert reply.content[0].text == \
        "=== r1 ===\nError on r1: Connection error to r1: timed out"


def test_a_servers_own_names_stay_behind_it(tmp_path):
    """junos-mcp-server calls the common tools by names of its own."""
    text = POLICY.replace("holddown_ios_mcp: {command: holddown-ios-mcp",
                          "junos_mcp_server: {command: junos-mcp-server")
    text = text.replace("  ios1: ios\n  ios2: ios\n",
                        "  r1: {platform: junos, server: junos_mcp_server}\n")
    policy, names = load(tmp_path, text), adapters.server("junos_mcp_server").common
    junos = Fake("confirm_timeout_mins", "x", ["r1"], names=names,
                 own=("junos_config_diff",))
    fakes = {"netconf_mcp": netconf(), "junos_mcp_server": junos}

    async def script(call):
        assert not set(names.values()) & set(call.tools)
        assert "junos_config_diff" in call.tools
        return [await call(COMMAND, {"router_name": "r1", "command": "show version"}),
                await call(CONFIG, {"router_name": "r1"}),
                await call("execute_junos_command",
                           {"router_name": "r1", "command": "show version"})]
    results = play(policy, script, fakes)
    assert [failed for failed, _ in results] == [False, False, True]
    assert [name for name, _ in junos.calls] == ["execute_junos_command", "get_junos_config"]


# --- change sets, and a server that is gone

def test_a_change_set_spans_the_servers(policy):
    fakes, session = both(), Session()

    async def script(call):
        made = await call(pol.SET_TOOL, {"changes": [XE, IOS]})
        name = {"change_set": set_id([made])}
        return [made, await call(pol.SET_COMMIT, name),
                await call(BATCH, {"router_names": ["xe1", "ios1"], "command": "show version"}),
                await call(pol.SET_CONFIRM, name)]
    results = play(policy, script, fakes, session=session)
    assert [failed for failed, _ in results] == [False] * 4, results
    xe, ios = fakes.values()
    assert xe.sent(COMMIT)[0]["confirm_timeout_secs"] == \
        60 * ios.sent(COMMIT)[0]["confirm_timeout_mins"]
    assert len(xe.sent(CONFIRM)) == len(ios.sent(CONFIRM)) == 1 and not session.pending


def test_a_set_whose_second_server_fails_confirms_nothing(policy):
    fakes, session = both(), Session()
    fakes["holddown_ios_mcp"].broken.add("ios1")

    async def script(call):
        made = await call(pol.SET_TOOL, {"changes": [XE, IOS]})
        name = {"change_set": set_id([made])}
        return [await call(pol.SET_COMMIT, name),
                await call(COMMAND, {"router_name": "xe1", "command": "show version"}),
                await call(pol.SET_CONFIRM, name)]
    committed, _, confirmed = play(policy, script, fakes, session=session)
    assert "stopped" in committed[1] and confirmed[0]
    assert not fakes["netconf_mcp"].sent(CONFIRM) and events("change-set-stopped")


def test_a_server_that_is_down_takes_only_its_routers_out(policy):
    fakes = {"netconf_mcp": netconf()}
    listed, there, gone, batch = steps(policy, [
        (LIST, {}), (COMMAND, {"router_name": "xe1", "command": "show version"}),
        (COMMIT, {**IOS, **DRY}),
        (BATCH, {"router_names": ["xe1", "ios1"], "command": "show version"})],
        fakes, down={"holddown_ios_mcp": "no such program"})
    assert "ios1 (ios): cannot be reached, holddown_ios_mcp is not running" in listed[1]
    assert not there[0] and gone[0] and "(upstream-unavailable)" in gone[1]
    assert "no such program" in gone[1] and batch[0]


def test_a_server_that_stops_in_the_session_is_named(policy):
    import anyio

    class Stopped:
        def __init__(self, session):
            self.list_tools = session.list_tools

        async def call_tool(self, name, args):
            raise anyio.ClosedResourceError

    async def main():
        async with connect(netconf().server()) as xe, connect(cli().server()) as ios:
            both_ = ups.Upstreams(policy, {"netconf_mcp": xe, "holddown_ios_mcp": Stopped(ios)})
            async with connect(proxy.build(both_, policy, Session())) as agent:
                return [(await agent.call_tool(COMMAND, {
                    "router_name": one, "command": "show version"})).content[-1].text
                    for one in ("ios1", "ios1", "xe1")]
    first, second, other = asyncio.run(main())
    assert "holddown_ios_mcp stopped while it was asked" in first
    assert "(upstream-unavailable)" in second and other == "output of xe1"


def test_a_server_that_cannot_be_started_does_not_stop_the_others(policy, tmp_path):
    import contextlib
    import sys
    good = tmp_path / "good.py"
    good.write_text("from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n"
                    "@mcp.tool()\ndef get_router_list() -> str:\n    return 'xe1'\nmcp.run()\n")
    policy = dataclasses.replace(policy, upstreams={
        "netconf_mcp": {"command": sys.executable, "args": [str(good)]},
        "holddown_ios_mcp": {"command": "/no/such/program"}})

    async def main(settings, only=None):
        with open(tmp_path / "log", "a") as log:
            async with contextlib.AsyncExitStack() as stack:
                made = await proxy.start_upstream(
                    dataclasses.replace(policy, upstreams=settings), stack, log, only)
                tools = (await made.list_tools()).tools
                return made.down, {tool.name for tool in tools}
    down, tools = asyncio.run(main(policy.upstreams))
    assert list(down) == ["holddown_ios_mcp"] and LIST in tools
    # One that ends at once is the same, and the sweep starts only the servers it needs.
    ends = {**policy.upstreams, "holddown_ios_mcp": {
        "command": sys.executable, "args": ["-c", "raise SystemExit(1)"]}}
    assert "did not start" in asyncio.run(main(ends))[0]["holddown_ios_mcp"]
    assert len(events("upstream-unavailable")) == 2
    assert "not needed" in asyncio.run(main(ends, ["xe1"]))[0]["holddown_ios_mcp"]


@pytest.mark.parametrize("router, change", [("xe1", XE), ("ios1", IOS)])
@pytest.mark.parametrize("says, as_error", [
    ("Error executing tool execute_command: TCP connection to device failed.", True),
    ("the session was closed", True)])
def test_a_router_that_fails_in_a_batch_was_not_looked_at(policy, router, change, says,
                                                          as_error):
    """Its confirm waits for output of the router itself, and another router's is not that."""
    fakes = both()
    for fake in fakes.values():
        fake.batch, real = False, fake.server

        def server(real=real, fake=fake):
            made = real()
            answer = made.request_handlers[types.CallToolRequest]

            async def call(request):
                args = request.params.arguments
                if request.params.name == COMMAND and args["router_name"] == router:
                    return types.ServerResult(types.CallToolResult(isError=as_error, content=[
                        types.TextContent(type="text", text=says.format(router))]))
                return await answer(request)
            made.request_handlers[types.CallToolRequest] = call
            return made
        fake.server = server
    results = steps(policy, [
        (COMMIT, {**change, **DRY}), (COMMIT, {**change, **TIMED}),
        (BATCH, {"router_names": ["xe1", "ios1"], "command": "show version"}),
        (CONFIRM, {"router_name": router})], fakes)
    assert not results[1][0] and says.format(router) in results[2][1]
    assert results[3][0] and "(check-before-confirm)" in results[3][1], results[3]
