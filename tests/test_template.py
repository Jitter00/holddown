"""The upstream's template tool: the upstream renders, and what it rendered goes the way of
any change, as a dry run on one router or as a change set."""
import asyncio

import pytest
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session as connect

from holddown import policy as pol
from holddown import proxy
from holddown.adapters import junos
from holddown.state import Session

POLICY = """\
upstream:
  adapter: junos
  command: junos-mcp-server
devices:
  vsrx3: production
tools:
  hidden: [{hidden}]
  read: [get_router_list]
  command: [execute_junos_command]
  commit: load_and_commit_config
  confirm: confirm_commit
commands:
  allow_prefixes: [show]
topology:
  file: topology.yaml
commits:
  deny_findings: [lockout]
  allow_findings: [description]
"""
TEMPLATE, COMMIT, CONFIRM = "render_and_apply_j2_template", "load_and_commit_config", \
    "confirm_commit"
DESCRIPTION = "set interfaces ge-0/0/0 description uplink"
DESCRIPTION_DIFF = "[edit interfaces ge-0/0/0]\n+   description uplink;"
BGP = "set protocols bgp group EBGP neighbor 10.0.1.2 shutdown"
BGP_DIFF = "[edit protocols bgp group EBGP neighbor 10.0.1.2]\n+      shutdown;"
ASK = {"template_content": "set interfaces {{ port }} description {{ text }}",
       "vars_content": "port: ge-0/0/0\ntext: uplink"}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path / "state"))


def policy_of(tmp_path, hidden=""):
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY.format(hidden=hidden))
    return pol.load(path)


class Upstream:
    """A stand-in for junos-mcp-server. `config` is what its template tool renders (None:
    the render fails) and `diff` what a dry run and a commit of it show."""

    def __init__(self, config=DESCRIPTION, diff=DESCRIPTION_DIFF):
        self.config, self.diff, self.calls = config, diff, []

    def sent(self, tool):
        return [args for name, args in self.calls if name == tool]

    def server(self):
        server = Server("fake-junos")
        names = ("router_name", "router_names", "command", "config_text", "config_format",
                 "dry_run", "confirm_timeout_mins", "template_content", "vars_content",
                 "apply_config", "commit_comment")
        props = {name: {"type": "string", "description": f"the server's {name}"}
                 for name in names}

        @server.list_tools()
        async def list_tools():
            return [types.Tool(name=name, description="As the server says it.",
                               inputSchema={"type": "object", "properties": props})
                    for name in ("get_router_list", "execute_junos_command", COMMIT,
                                 CONFIRM, TEMPLATE)]

        @server.call_tool(validate_input=False)
        async def call_tool(name, args):
            self.calls.append((name, args))
            router = args.get("router_name")
            if name == TEMPLATE and self.config is None:
                text = "❌ Error rendering template: 'port' is undefined"
            elif name == TEMPLATE:
                text = ("✅ Template rendered successfully!\n\n**Rendered Configuration:**\n"
                        f"```\n{self.config}\n```\n\nTo apply this configuration to "
                        "devices, set apply_config=true and provide router_name or "
                        "router_names.\n")
            elif name == COMMIT and args.get("dry_run"):
                text = f"Dry run: commit check passed on {router}.\nChanges:\n{self.diff}"
            elif name == COMMIT:
                text = (f"Configuration successfully loaded and committed on {router}. "
                        f"Changes:\n{self.diff}")
            elif name == CONFIRM:
                text = f"Pending commit on {router} confirmed."
            else:
                text = "some output"
            return [types.TextContent(type="text", text=text)]

        return server


def play(policy, upstream, calls):
    """Each call through the proxy: (refused, the whole text of the reply), and the tools
    the agent is shown."""
    async def main():
        async with connect(upstream.server()) as server:
            async with connect(proxy.build(server, policy, Session())) as agent:
                tools = {t.name: t for t in (await agent.list_tools()).tools}
                results = []
                for name, args in calls:
                    result = await agent.call_tool(name, args)
                    results.append((result.isError,
                                    "\n".join(block.text for block in result.content)))
                return tools, results

    return asyncio.run(main())


def test_the_agent_is_told_the_tool_commits_nothing(tmp_path):
    tools, _ = play(policy_of(tmp_path), Upstream(), [])
    tool = tools[TEMPLATE]
    assert "commits nothing" in tool.description and pol.SET_COMMIT in tool.description
    # Only what Holddown uses is offered, with the server's own words for it.
    assert set(tool.inputSchema["properties"]) == {
        "template_content", "vars_content", "router_name", "router_names", "config_format"}
    assert tool.inputSchema["properties"]["router_name"]["description"] == \
        "the server's router_name"


def test_one_router_is_a_dry_run_of_the_commit_tool(tmp_path):
    upstream = Upstream()
    change = {"router_name": "vsrx1", "config_text": DESCRIPTION, "config_format": "set"}
    _, results = play(policy_of(tmp_path), upstream, [
        (TEMPLATE, {**ASK, "router_name": "vsrx1", "apply_config": True,
                    "commit_comment": "CR-1"}),
        (COMMIT, {**change, "confirm_timeout_mins": 5}),
    ])
    (refused, text), (commit_refused, _) = results
    assert not refused and DESCRIPTION in text and "commits nothing" in text
    assert "dry-run on vsrx1" in text and DESCRIPTION_DIFF in text
    # The server rendered, and was not told to apply or where.
    assert upstream.sent(TEMPLATE) == [ASK]
    # The dry run was the commit tool's, of what was rendered, and its commit goes through
    # as the commit of any dry-run change does.
    assert {**change, "dry_run": True} in upstream.sent(COMMIT)
    assert not commit_refused
    last = upstream.sent(COMMIT)[-1]
    assert {**change, "confirm_timeout_mins": 5}.items() <= last.items()
    assert "dry_run" not in last


def test_a_change_that_needs_approval_still_needs_it(tmp_path):
    upstream = Upstream(BGP, BGP_DIFF)
    _, results = play(policy_of(tmp_path), upstream, [
        (TEMPLATE, {**ASK, "router_name": "vsrx1"}),
        (COMMIT, {"router_name": "vsrx1", "config_text": BGP, "config_format": "set",
                  "confirm_timeout_mins": 5}),
    ])
    assert not results[0][0] and "will need a human approval" in results[0][1]
    assert results[1][0] and "(approval-required)" in results[1][1]
    assert all(args.get("dry_run") for args in upstream.sent(COMMIT))


def test_two_routers_are_a_change_set(tmp_path):
    upstream = Upstream()
    _, [(refused, text)] = play(policy_of(tmp_path), upstream, [
        (TEMPLATE, {**ASK, "router_name": "vsrx1", "router_names": ["vsrx2", "vsrx1"],
                    "apply_config": True}),
    ])
    assert not refused and "change set" in text and pol.SET_COMMIT in text
    assert "== 1. vsrx1 ==" in text and "== 2. vsrx2 ==" in text
    assert upstream.sent(TEMPLATE) == [ASK]
    # One dry run per router, in the order given, and no commit.
    assert [(args["router_name"], args["dry_run"]) for args in upstream.sent(COMMIT)] == \
        [("vsrx1", True), ("vsrx2", True)]


def test_a_set_is_committed_and_confirmed_as_any_set(tmp_path):
    upstream = Upstream()

    async def main():
        policy = policy_of(tmp_path)
        async with connect(upstream.server()) as server:
            async with connect(proxy.build(server, policy, Session())) as agent:
                made = await agent.call_tool(
                    TEMPLATE, {**ASK, "router_names": ["vsrx1", "vsrx2"]})
                name = made.content[-1].text.split("change set ")[1].split()[0]
                committed = await agent.call_tool(pol.SET_COMMIT, {"change_set": name})
                for router in ("vsrx1", "vsrx2"):
                    await agent.call_tool("execute_junos_command", {
                        "router_name": router, "command": "show interfaces terse"})
                confirmed = await agent.call_tool(pol.SET_CONFIRM, {"change_set": name})
                return committed, confirmed

    committed, confirmed = asyncio.run(main())
    assert not committed.isError and not confirmed.isError
    assert [args["router_name"] for args in upstream.sent(COMMIT)
            if not args.get("dry_run")] == ["vsrx1", "vsrx2"]
    assert [args["router_name"] for args in upstream.sent(CONFIRM)] == ["vsrx1", "vsrx2"]
    assert all("apply_config" not in args for args in upstream.sent(TEMPLATE))


def test_without_a_router_it_only_renders(tmp_path):
    upstream = Upstream()
    _, [(refused, text)] = play(policy_of(tmp_path), upstream, [(TEMPLATE, ASK)])
    assert not refused and DESCRIPTION in text and "nothing was dry-run" in text
    assert not upstream.sent(COMMIT)


def test_a_template_that_does_not_render_is_refused(tmp_path):
    upstream = Upstream(config=None)
    _, [(refused, text)] = play(policy_of(tmp_path), upstream, [
        (TEMPLATE, {**ASK, "router_names": ["vsrx1", "vsrx2"]})])
    assert refused and "(template-not-rendered)" in text and "'port' is undefined" in text
    assert not upstream.sent(COMMIT)


@pytest.mark.parametrize("extra", [
    {"force": True},                                   # not an argument Holddown knows
    {"router_name": "vsrx1", "established": []},       # a set's, with one router
    {"reason": "a link flaps"},                        # a change's, with no router
    {"router_names": "vsrx1"},
])
def test_arguments_it_cannot_use_are_refused(tmp_path, extra):
    upstream = Upstream()
    _, [(refused, text)] = play(policy_of(tmp_path), upstream, [(TEMPLATE, {**ASK, **extra})])
    assert refused and "(bad-argument)" in text
    assert not upstream.sent(COMMIT)


def test_a_policy_can_still_hide_it(tmp_path):
    upstream = Upstream()
    tools, [(refused, text)] = play(policy_of(tmp_path, hidden=TEMPLATE), upstream, [
        (TEMPLATE, {**ASK, "router_name": "vsrx1", "apply_config": True})])
    assert TEMPLATE not in tools
    assert refused and "(hidden-tool)" in text and not upstream.calls


def test_the_rendered_configuration_is_read_from_the_reply():
    reply = ("✅ Template rendered successfully!\n\n**Rendered Configuration:**\n```\n"
             "set a\n```\nset b\n```\n\nTo apply this configuration to devices, set "
             "apply_config=true and provide router_name or router_names.\n")
    assert junos.rendered(reply) == "set a\n```\nset b"
    assert junos.rendered("❌ Error rendering template: 'x' is undefined") is None


@pytest.mark.parametrize("config, kind", [
    ("set system host-name a\n# a note\n\ndelete system services telnet", "set"),
    ("deactivate protocols bgp\nactivate protocols ospf", "set"),
    ("system {\n    host-name a;\n}", "text"),
    ("set system host-name a\nsystem { }", "text"),
    ("  <configuration><system/></configuration>", "xml"),
])
def test_the_format_of_a_rendered_configuration(config, kind):
    assert junos.format_of(config) == kind
