"""The Cisco IOS XE (NETCONF) adapter: its change classifier and the rules applied through it."""
import importlib.util
from pathlib import Path

import pytest

from holddown import policy as pol
from holddown.state import Plan, Session

LAB = Path(__file__).parents[1] / "lab"
# The lab's own policy, so the shipped example is the one that is tested.
POLICY = pol.load(LAB / "cml-iosxe" / "policy.yaml")
XE = POLICY.adapter
TOOL = "load_and_commit_config"
NATIVE = '<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">%s</native>'
BGP = NATIVE % ('<router><bgp xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-bgp"><id>65001</id>'
                "<neighbor><id>10.0.2.2</id><shutdown/></neighbor></bgp></router>")
DESC = NATIVE % ("<interface><GigabitEthernet><name>2</name><description>to xe2</description>"
                 "</GigabitEthernet></interface>")
USER = NATIVE % "<username><name>other</name><privilege>15</privilege></username>"
# Change lists as the lab server printed them on a Catalyst 8000V, IOS XE 17.13.
BGP_DIFF = "+ router bgp[65001] neighbor[10.0.2.2] shutdown"
DESC_DIFF = "+ interface GigabitEthernet[2] description = to xe2"
USER_DIFF = "+ username[other] name = other\n+ username[other] privilege = 15"


def commit(router, text, **extra):
    return {"router_name": router, "config_text": text, **extra}


def planned(router, text, diff):
    session = Session()
    digest = pol.change_hash(XE, router, commit(router, text))
    session.plans[digest] = Plan(router, diff, XE.findings(diff), text)
    return session


@pytest.mark.parametrize("diff,expected", [
    (BGP_DIFF, ("bgp",)),
    (DESC_DIFF, ("description",)),
    ("- interface GigabitEthernet[2] description = to xe2", ("description",)),
    ("+ interface Loopback[0] description = a = b", ("description",)),
    (USER_DIFF, ("lockout",)),
    ("- username[holddown] secret secret = $9$abc", ("lockout",)),
    # The management interface of the lab.
    ("+ interface GigabitEthernet[1] shutdown", ("lockout",)),
    ("+ interface GigabitEthernet[1] description = x", ("lockout",)),
    ("+ interface GigabitEthernet[10] shutdown", ("other",)),
    ("+ interface GigabitEthernet[2] shutdown", ("other",)),
    ("- line vty[0] transport input ssh = true", ("lockout",)),
    ("+ aaa new-model", ("lockout",)),
    ("+ enable secret secret = x", ("lockout",)),
    ("- ip ssh version = 2", ("lockout",)),
    ("+ ip access-list extended[MGMT] access-list-seq-rule[10] sequence = 10", ("lockout",)),
    ("+ event manager applet[X] name = X", ("lockout",)),
    ("+ ip route ip-route-interface-forwarding-list prefix = 10.9.0.0", ("routing",)),
    ("+ route-map[EXPORT] name = EXPORT", ("routing",)),
    ("+ router ospf[1] id = 1", ("routing",)),
    ("- hostname = xe2\n+ hostname = other", ("other",)),
    ("+ interface Loopback[5] name = 5", ("other",)),
    # Names that only start like a lockout path.
    ("+ ip sshx = 1", ("other",)),
    ("+ lineage = 1", ("other",)),
    (BGP_DIFF + "\n" + DESC_DIFF, ("bgp", "description")),
    ("a line in a format this parser has never seen", ("other",)),
    ("", ()),
])
def test_findings(diff, expected):
    assert XE.findings(diff) == expected


@pytest.mark.parametrize("tool,args,session,decision,rule", [
    ("get_config", {"router_name": "xe1"}, Session(), "allow", "read"),
    ("execute_command", {"router_name": "xe1", "command": "show ip bgp summary"}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "xe1", "command": "clear ip bgp *"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "xe1", "command": "show version | redirect flash:x"}, Session(), "deny", "command-not-allowed"),
    ("made_up_tool", {}, Session(), "deny", "unknown-tool"),
    # lab
    (TOOL, commit("xe2", BGP), Session(), "allow", "lab"),
    # production
    (TOOL, commit("xe1", BGP, dry_run=True), Session(), "allow", "dry-run"),
    (TOOL, commit("xe1", BGP), Session(), "deny", "plan-first"),
    (TOOL, commit("xe1", BGP, confirm_timeout_secs=120), planned("xe1", BGP, BGP_DIFF), "ask", "approval-required"),
    (TOOL, commit("xe1", DESC), planned("xe1", DESC, DESC_DIFF), "deny", "rollback-not-armed"),
    (TOOL, commit("xe1", DESC, confirm_timeout_secs=120), planned("xe1", DESC, DESC_DIFF), "allow", "allowlisted-change"),
    (TOOL, commit("xe1", USER, confirm_timeout_secs=120), planned("xe1", USER, USER_DIFF), "deny", "deny-finding"),
    # The dry run compares the native model only: a change through another model, which the
    # router would apply to the same configuration, is refused before it is sent.
    (TOOL, commit("xe1", '<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><interface><name>GigabitEthernet1</name><enabled>false</enabled></interface></interfaces>', dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("xe1", "<config>" + DESC + '<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm"/></config>', dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("xe1", "<config>" + DESC + "</config>", dry_run=True), Session(), "allow", "dry-run"),
    (TOOL, commit("xe1", "interface GigabitEthernet2\n description x", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("xe1", "<config/>", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("xe1", '<!DOCTYPE x [<!ENTITY a "b">]>' + DESC, dry_run=True), Session(), "deny", "bad-argument"),
    # Values that Holddown and the upstream could read differently.
    (TOOL, commit("xe1", DESC, dry_run="false"), Session(), "deny", "bad-argument"),
    (TOOL, commit("xe1", DESC, confirm_timeout_secs="0"), planned("xe1", DESC, DESC_DIFF), "deny", "bad-argument"),
])
def test_decide(tool, args, session, decision, rule):
    verdict = pol.decide(POLICY, session, tool, args)
    assert (verdict.decision, verdict.rule) == (decision, rule)


def test_the_same_text_is_a_different_change_per_adapter():
    ios = pol.load(LAB / "cml" / "policy.yaml").adapter
    assert pol.change_hash(XE, "r1", commit("r1", DESC)) != pol.change_hash(ios, "r1", commit("r1", DESC))


@pytest.fixture(scope="module")
def server():
    """The lab server's change list, the text the classifier is given on a real dry run."""
    pytest.importorskip("ncclient")
    pytest.importorskip("netmiko")
    spec = importlib.util.spec_from_file_location("netconf_mcp", LAB / "netconf_mcp.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reply(body):
    return ('<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">' + NATIVE % body + "</data>")


RUNNING = reply(
    "<hostname>xe1</hostname>"
    "<username><name>holddown</name><privilege>15</privilege></username>"
    "<interface>"
    "<GigabitEthernet><name>1</name><description>management</description></GigabitEthernet>"
    "<GigabitEthernet><name>2</name></GigabitEthernet>"
    "<Loopback><name>0</name></Loopback>"
    "</interface>"
    '<router><bgp xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-bgp"><id>65001</id>'
    "<neighbor><id>10.0.2.2</id><remote-as>65002</remote-as></neighbor></bgp></router>")


@pytest.mark.parametrize("old,new,expected", [
    ("<GigabitEthernet><name>2</name></GigabitEthernet>",
     "<GigabitEthernet><name>2</name><description>to xe2</description></GigabitEthernet>",
     [DESC_DIFF]),
    ("<remote-as>65002</remote-as></neighbor>", "<remote-as>65002</remote-as><shutdown/></neighbor>",
     [BGP_DIFF]),
    ("<hostname>xe1</hostname>", "<hostname>other</hostname>", ["- hostname = xe1", "+ hostname = other"]),
    # An entry of a list with one entry is still named by its key.
    ("<username><name>holddown</name><privilege>15</privilege></username>", "",
     ["- username[holddown] name = holddown", "- username[holddown] privilege = 15"]),
    ("<Loopback><name>0</name></Loopback>",
     "<Loopback><name>0</name></Loopback><Loopback><name>5</name><shutdown/></Loopback>",
     ["+ interface Loopback[5] name = 5", "+ interface Loopback[5] shutdown"]),
    ("<description>management</description>", "<description>management</description>", []),
])
def test_the_servers_change_list(server, old, new, expected):
    assert old in RUNNING
    platform = server.PLATFORMS["iosxe"]
    assert server.changes(RUNNING, RUNNING.replace(old, new), platform) == expected


def test_the_server_refuses_what_the_adapter_refuses(server):
    platform = server.PLATFORMS["iosxe"]
    for text in ('<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"/>', "not xml",
                 "<config/>", '<!DOCTYPE x [<!ENTITY a "b">]>' + DESC):
        assert XE.config_problem(text), text
        with pytest.raises(ValueError):
            server.config_element(text, platform)
    assert XE.config_problem(DESC) == ""
    assert len(server.config_element(DESC, platform)) == 1
