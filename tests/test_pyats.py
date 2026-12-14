"""pyATS_MCP through the proxy: read-only. Show commands and reads pass, under the command
rules and the redaction; nothing that changes a router is listed or can be called."""
import asyncio
import json
from argparse import Namespace

import pytest
import yaml
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session as connect

from holddown import adapters, cli, proxy
from holddown import policy as pol
from holddown import state as st
from holddown.adapters import pyats
from holddown.redact import MARK
from holddown.state import Session

CONFIG = ("hostname iol1\nenable secret 9 $9$abcdefghij$KLMNOPQRSTUV\n"
          "router bgp 65001\n neighbor 10.0.1.2 password 7 0822455D0A16\n"
          "snmp-server community s3cr3tRO RO\nend")
SECRETS = ("$9$abcdefghij$KLMNOPQRSTUV", "0822455D0A16", "s3cr3tRO")
# What the server has that no policy of Holddown's names: a tool of a later revision.
LATER = "pyats_push_golden_config"
UPSTREAM = [*pyats.SERVER.tools["read"], *pyats.SERVER.tools["command"], *pyats.WRITES,
            "pyats_ping_from_network_device", "pyats_testbed_list", LATER]


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path / "state"))
    monkeypatch.setenv("HOLDDOWN_POLICY", str(tmp_path / "policy.yaml"))


def written(tmp_path, **tools):
    """The policy `holddown init --adapter pyats` writes, with these tools changed."""
    cli.cmd_init(Namespace(adapter="pyats", upstream=None, lab=["iol2"], force=True))
    path = tmp_path / "policy.yaml"
    if tools:
        raw = yaml.safe_load(path.read_text())
        raw["tools"].update(tools)
        path.write_text(yaml.safe_dump(raw))
    return path


class Upstream:
    """A stand-in for pyATS_MCP: every tool answers as the server does, in JSON."""

    def __init__(self):
        self.calls = []

    def server(self):
        server = Server("fake-pyats")

        @server.list_tools()
        async def list_tools():
            return [types.Tool(name=name, description=f"{name} of pyATS.",
                               inputSchema={"type": "object", "properties": {
                                   "device_name": {}, "device_names": {}, "command": {},
                                   "config_commands": {}}}) for name in UPSTREAM]

        @server.call_tool(validate_input=False)
        async def call_tool(name, args):
            self.calls.append((name, args))
            return [types.TextContent(type="text", text=json.dumps(
                {"status": "completed", "device": args.get("device_name"),
                 "command": args.get("command"), "output": CONFIG}, indent=2))]

        return server


def through(policy, steps):
    """(the upstream, the tools an agent is shown, [(refused, text) of each reply])."""
    upstream = Upstream()

    async def main():
        async with connect(upstream.server()) as up:
            async with connect(proxy.build(up, policy, Session())) as agent:
                listed = (await agent.list_tools()).tools
                results = []
                for name, args in steps:
                    result = await agent.call_tool(name, args)
                    results.append((result.isError, "\n".join(
                        block.text for block in result.content)))
                return listed, results

    listed, results = asyncio.run(main())
    return upstream, listed, results


def decisions():
    path = st.state_dir() / "audit.jsonl"
    return [record for record in map(json.loads, path.read_text().splitlines())
            if record["event"] == "decision"]


def test_the_adapter_is_read_only_and_names_no_tool_of_a_change():
    a = adapters.get("pyats")
    assert a.read_only and a.server.name == "pyats_mcp" and a.platform.name == "ios"
    assert "commit" not in a.tools and "confirm" not in a.tools
    listed = set(a.tools["read"]) | set(a.tools["command"])
    assert not listed & set(pyats.WRITES)
    assert set(a.tools["hidden"]) == set(pyats.WRITES)


def test_init_writes_a_policy_that_loads_without_a_commit_tool(tmp_path):
    path = written(tmp_path)
    assert "read-only through Holddown" in path.read_text()
    policy = pol.load(path)
    assert policy.commit == "" and policy.confirm == ""
    assert policy.server.read_only and policy.label("iol2") == "lab"
    assert policy.command == set(pyats.SERVER.tools["command"])


def test_an_agent_is_shown_the_read_tools_only(tmp_path):
    _, listed, _ = through(pol.load(written(tmp_path)), [])
    names = {tool.name for tool in listed}
    assert names == set(pyats.SERVER.tools["read"]) | set(pyats.SERVER.tools["command"])
    # Not a write tool, not one of a later revision, and none of Holddown's change tools.
    assert not names & {*pyats.WRITES, LATER, pol.SET_TOOL, pol.SET_COMMIT, pol.SET_CONFIRM,
                        pol.WAIT}
    by_name = {tool.name: tool for tool in listed}
    assert "Only 'show' commands" in by_name["pyats_run_show_command"].description
    assert MARK in by_name["pyats_show_running_config"].description


def test_a_show_command_passes_and_is_on_the_record(tmp_path):
    upstream, _, [(refused, text)] = through(pol.load(written(tmp_path)), [
        ("pyats_run_show_command", {"device_name": "iol1", "command": "show ip bgp summary"})])
    assert not refused and json.loads(text)["status"] == "completed"
    assert upstream.calls == [("pyats_run_show_command",
                               {"device_name": "iol1", "command": "show ip bgp summary"})]
    [decision] = decisions()
    assert (decision["verdict"], decision["rule"]) == ("allow", "show-command")
    assert decision["routers"] == ["iol1"]


def test_a_show_command_for_several_routers_passes(tmp_path):
    upstream, _, [(refused, _)] = through(pol.load(written(tmp_path)), [
        ("pyats_run_show_command_multi",
         {"device_names": ["iol1", "iol2"], "command": "show version"})])
    assert not refused and len(upstream.calls) == 1
    assert decisions()[0]["routers"] == ["iol1", "iol2"]


@pytest.mark.parametrize("command", [
    "clear ip bgp *", "configure terminal", "reload", "copy running-config startup-config",
    "write memory", "show tech-support", "show tech", "show running-config | redirect flash:x",
    "show version\rreload", "show version ; reload", "ping 10.0.0.1", "",
])
@pytest.mark.parametrize("tool", pyats.SERVER.tools["command"])
def test_a_command_that_is_not_a_plain_show_is_refused(tmp_path, tool, command):
    args = ({"device_names": ["iol2"], "command": command} if tool != "pyats_run_show_command"
            else {"device_name": "iol2", "command": command})
    upstream, _, [(refused, text)] = through(pol.load(written(tmp_path)), [(tool, args)])
    assert refused and "command-not-allowed" in text       # on a lab router as well
    assert upstream.calls == []


def test_what_a_router_shows_reaches_the_agent_without_its_secrets(tmp_path):
    _, _, results = through(pol.load(written(tmp_path)), [
        ("pyats_show_running_config", {"device_name": "iol1"}),
        ("pyats_run_show_command", {"device_name": "iol1", "command": "show running-config"})])
    for refused, text in results:
        assert not refused and not any(secret in text for secret in SECRETS)
        reply = json.loads(text)                     # still the server's JSON
        assert reply["output"].count(MARK) == 3 and "hostname iol1" in reply["output"]


@pytest.mark.parametrize("tool", [*pyats.WRITES, LATER, "pyats_ping_from_network_device",
                                  "pyats_testbed_list", pol.SET_TOOL, pol.SET_COMMIT,
                                  pol.SET_CONFIRM, pol.WAIT, "load_and_commit_config"])
def test_no_tool_that_changes_a_router_can_be_called(tmp_path, tool):
    upstream, _, [(refused, text)] = through(pol.load(written(tmp_path)), [
        (tool, {"device_name": "iol2", "config_commands": ["interface Loopback9"],
                "changes": [{"device_name": "iol2"}], "command": "show version"})])
    assert refused and "(read-only)" in text and "nothing can be configured" in text
    assert upstream.calls == []
    [decision] = decisions()
    assert (decision["verdict"], decision["rule"]) == ("deny", "read-only")


@pytest.mark.parametrize("where", ["read", "command"])
@pytest.mark.parametrize("tool", pyats.WRITES)
def test_a_policy_cannot_list_a_write_tool(tmp_path, where, tool):
    listed = [*pyats.SERVER.tools[where], tool]
    with pytest.raises(SystemExit, match=f"{tool} cannot be listed"):
        pol.load(written(tmp_path, **{where: listed}))


@pytest.mark.parametrize("key", ["commit", "confirm"])
def test_a_policy_cannot_name_a_commit_tool_for_it(tmp_path, key):
    with pytest.raises(SystemExit, match="read-only through Holddown"):
        pol.load(written(tmp_path, **{key: "pyats_configure_device"}))


def test_a_write_tool_taken_out_of_hidden_is_still_not_listed_or_called(tmp_path):
    policy = pol.load(written(tmp_path, hidden=[]))
    upstream, listed, [(refused, text)] = through(policy, [
        ("pyats_configure_device", {"device_name": "iol2", "config_commands": ["hostname x"]})])
    assert "pyats_configure_device" not in {tool.name for tool in listed}
    assert refused and "(read-only)" in text and upstream.calls == []


def test_a_policy_can_hide_a_read_tool(tmp_path):
    policy = pol.load(written(tmp_path, hidden=[*pyats.WRITES, "pyats_show_running_config"]))
    upstream, listed, [(refused, _)] = through(policy, [
        ("pyats_show_running_config", {"device_name": "iol1"})])
    assert "pyats_show_running_config" not in {tool.name for tool in listed}
    assert refused and upstream.calls == []


def test_a_server_that_changes_routers_still_needs_its_commit_tools(tmp_path, monkeypatch):
    cli.cmd_init(Namespace(adapter="ios", upstream=None, lab=[], force=True))
    path = tmp_path / "policy.yaml"
    raw = yaml.safe_load(path.read_text())
    del raw["tools"]["confirm"]
    path.write_text(yaml.safe_dump(raw))
    with pytest.raises(SystemExit, match="confirm must name the upstream's tool"):
        pol.load(path)
