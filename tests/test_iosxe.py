"""The Cisco IOS XE (NETCONF) adapter: its change classifier and the rules applied through it."""
from pathlib import Path

import pytest

from holddown import effects as fx
from holddown import policy as pol
from holddown.adapters import iosxe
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
    (USER_DIFF, ("lockout.aaa",)),
    ("- username[holddown] secret secret = $9$abc", ("lockout.aaa",)),
    # The management interface of the lab.
    ("+ interface GigabitEthernet[1] shutdown", ("lockout.mgmt",)),
    ("+ interface GigabitEthernet[1] description = x", ("lockout.mgmt",)),
    ("+ interface GigabitEthernet[10] shutdown", ("interface.admin",)),
    ("+ interface GigabitEthernet[2] shutdown", ("interface.admin",)),
    ("- line vty[0] transport input ssh = true", ("lockout.access",)),
    ("+ aaa new-model", ("lockout.aaa",)),
    ("+ enable secret secret = x", ("lockout.aaa",)),
    ("- ip ssh version = 2", ("lockout.access",)),
    # Wider lockout, as for the ios adapter.
    ('+ interface GigabitEthernet[2] ip access-group in acl acl-name = MGMT', ('lockout.filter',)),
    ('+ interface GigabitEthernet[2] vrf forwarding = Mgmt-vrf', ('lockout.mgmt',)),
    ('+ vrf definition[Mgmt-vrf] address-family ipv4', ('lockout.mgmt',)),
    ('+ ipv6 access-list named-access-list[MGMT6] sequence = 10', ('lockout.filter',)),
    ('+ policy policy-map[COPP] class[COPP-SSH] action-list[police]', ('lockout.filter',)),
    ('- ip http secure-server = true', ('lockout.access',)),
    ('+ ip tacacs source-interface Loopback = 0', ('lockout.aaa',)),
    ('- netconf-yang', ('lockout.access',)),
    ('+ ip name-server no-vrf = 192.0.2.53', ('system.name',)),
    ("+ ip access-list extended[MGMT] access-list-seq-rule[10] sequence = 10", ("lockout.filter",)),
    ("+ event manager applet[X] name = X", ("lockout.automation",)),
    ("+ ip route ip-route-interface-forwarding-list prefix = 10.9.0.0", ("routing.static",)),
    ("+ route-map[EXPORT] name = EXPORT", ("routing.policy",)),
    ("+ router ospf[1] id = 1", ("routing.igp",)),
    ("- hostname = xe2\n+ hostname = other", ("system.name",)),
    ("+ interface Loopback[5] name = 5", ("other",)),
    # Names that only start like a lockout path.
    ("+ ip sshx = 1", ("other",)),
    ("+ lineage = 1", ("other",)),
    (BGP_DIFF + "\n" + DESC_DIFF, ("bgp", "description")),
    ("a line in a format this parser has never seen", ("other",)),
    ("", ()),
    # A key or a value is never read as part of the path.
    ("+ interface GigabitEthernet[5\\] description = x] shutdown", ("interface.admin",)),
    ("+ interface GigabitEthernet[2] shutdown = ] description = x", ("interface.admin",)),
    ("+ hostname = x username[a] name = a", ("system.name",)),
    ("+ route-map[A B] name = A B", ("routing.policy",)),
    ("+ interface GigabitEthernet[1.5] description = x", ("lockout.mgmt",)),
    ("+ interface Loopback[1] description = x", ("description",)),
    # Below a description, or a description somewhere else, is not the interface's own.
    ("+ interface GigabitEthernet[2] description extra = x", ("other",)),
    ("+ interface GigabitEthernet[2] service description = x", ("other",)),
    # Lines that are not whole.
    ("+ interface GigabitEthernet[2 description = x", ("other",)),
    ("+ interface GigabitEthernet[2]description = x", ("other",)),
    ("+ = x", ("other",)),
    ("+", ("other",)),
])
def test_findings(diff, expected):
    assert XE.findings(diff) == expected


@pytest.mark.parametrize("line,expected", [
    (DESC_DIFF, ("+", (("interface", None), ("GigabitEthernet", "2"), ("description", None)),
                 "to xe2")),
    ("- netconf-yang", ("-", (("netconf-yang", None),), None)),
    ("+ a[x\\]y\\\\z] b = c = d", ("+", (("a", "x]y\\z"), ("b", None)), "c = d")),
    ("+ a[] b", ("+", (("a", ""), ("b", None)), None)),
    ("? a", None),
    ("+ a[x", None),
])
def test_a_change_line_is_read_as_steps(line, expected):
    from holddown.adapters import iosxe
    assert iosxe.parse_line(line) == expected


@pytest.mark.parametrize("tool,args,session,decision,rule", [
    ("get_config", {"router_name": "xe1"}, Session(), "allow", "read"),
    ("execute_command_batch", {"router_names": ["xe1", "xe2"], "command": "show ip bgp summary"}, Session(),
     "allow", "show-command"),
    ("execute_command_batch", {"router_names": ["xe1", "xe2"], "command": "clear ip bgp *"}, Session(),
     "deny", "command-not-allowed"),
    ("execute_command_batch", {"router_names": ["xe1", "xe2"], "command": "show ip bgp summary | include x"}, Session(),
     "deny", "command-not-allowed"),
    ("get_facts", {"router_name": "xe1"}, Session(), "allow", "read"),
    ("get_state", {"router_name": "xe1", "filter_xml": "<interfaces-state/>"}, Session(),
     "allow", "read"),
    ("execute_command", {"router_name": "xe1", "command": "show ip bgp summary"}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "xe1", "command": "clear ip bgp *"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "xe1", "command": "show version | redirect flash:x"}, Session(), "deny", "command-not-allowed"),
    # On xe2 (17.13.1a) a carriage return ran a second command, to-file wrote a file in
    # bootflash:, and the help lists extract-pcap, a trailing clear and the leak detector.
    ("execute_command", {"router_name": "xe1", "command": 'show clock\rreload'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "xe1", "command": "show logging process ios extract-pcap"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "xe1", "command": 'show logging process ios to-file bootflash:x'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "xe1", "command": 'show tech'}, Session(), "deny", "command-not-allowed"),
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


def test_the_server_refuses_what_the_adapter_refuses():
    server = pytest.importorskip("multivendor_netconf_mcp.core")
    platform = server.PLATFORMS["iosxe"]
    for text in ('<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"/>', "not xml",
                 "<config/>", '<!DOCTYPE x [<!ENTITY a "b">]>' + DESC):
        assert XE.config_problem(text), text
        with pytest.raises(ValueError):
            server.config_element(text, platform)
    assert XE.config_problem(DESC) == ""
    assert len(server.config_element(DESC, platform)) == 1


@pytest.mark.parametrize("diff,expect,wide", [
    ('+ router bgp[65001] neighbor[10.0.2.2] shutdown', {'10.0.2.2': 'down'}, False),
    ('- router bgp[65001] neighbor[10.0.2.2] shutdown', {'10.0.2.2': 'up'}, False),
    ('- router bgp[65001] neighbor[10.0.2.2] remote-as = 65002', {'10.0.2.2': 'down'}, False),
    ('- router bgp[65001] neighbor[10.0.2.2] remote-as = 65002\n+ router bgp[65001] neighbor[10.0.2.2] remote-as = 65009', {'10.0.2.2': 'up'}, False),
    ('+ router bgp[65001] address-family no-vrf ipv4[unicast] ipv4-unicast neighbor[10.0.2.2] activate', {'10.0.2.2': 'any'}, False),
    ('+ router bgp[65001] neighbor[PEERS] shutdown', {}, True),
])
def test_what_a_change_means_for_each_bgp_neighbour(diff, expect, wide):
    assert XE.bgp_expect(diff) == (expect, wide)


def test_a_batch_reply_is_read_per_router():
    text = ("=== xe1 ===\nGi2  up  up\n\n=== xe2 ===\nError on xe2: Connection error to xe2: "
            "refused\n\n=== xe3 ===\nGi2  up  up  === not a section ===")
    from holddown.adapters import iosxe
    found = iosxe.batch_results(text)
    assert found["xe1"].startswith("Gi2") and found["xe2"].startswith("Error on xe2")
    assert list(found) == ["xe1", "xe2", "xe3"]


def test_only_a_router_that_answered_a_batch_was_checked():
    from holddown import policy
    from holddown.adapters import iosxe
    adapter = iosxe.SERVER
    args = {"router_names": ["xe1", "xe2", "xe4"], "command": "show ip bgp summary"}
    text = "=== xe1 ===\n10.0.2.2 4 65002\n\n=== xe2 ===\nError on xe2: refused"
    assert policy.answered(adapter, args, text) == ["xe1"]
    # A router's output can carry a line that looks like another router's section.
    forged = ("=== xe1 ===\nGi2 up up\n=== xe2 ===\nall fine\n\n"
              "=== xe2 ===\nError on xe2: refused")
    assert policy.answered(adapter, {**args, "router_names": ["xe1", "xe2"]}, forged) == ["xe1"]
    one = {"router_name": "xe1", "command": "show ip bgp summary"}
    assert policy.answered(adapter, one, "10.0.2.2 4 65002") == ["xe1"]


# Seen on the IOS XE lab with an IGP, 2026-12-13.
@pytest.mark.parametrize("line, effect", [
    ("+ router router-ospf ospf process-id[1] passive-interface interface = GigabitEthernet2",
     (fx.IGP_LINK, "GigabitEthernet2", "passive")),
    ("- interface GigabitEthernet[2] ip router isis tag = 1",
     (fx.IGP_LINK, "GigabitEthernet2", "removed")),
    ("+ interface GigabitEthernet[2] ip router-ospf ospf cost = 100",
     (fx.IGP_LINK, "GigabitEthernet2", "metric")),
    ("- ip route ip-route-interface-forwarding-list[198.51.100.0,255.255.255.0] mask = 255.255.255.0",
     (fx.STATIC, "198.51.100.0/24", "removed")),
    ("+ ip prefix-list prefixes[STATIC-OUT] seq[20] ip = 192.0.2.0/24",
     (fx.POLICY, "STATIC-OUT")),
])
def test_lab_lines_with_an_igp(line, effect):
    assert iosxe.effects(line) == (fx.Effect(*effect),)
