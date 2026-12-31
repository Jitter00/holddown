"""The Cisco IOS XR (NETCONF) adapter: its change classifier and the rules applied through it."""
from pathlib import Path

import pytest

from holddown import adapters
from holddown import effects as fx
from holddown import policy as pol
from holddown.adapters import iosxr
from holddown.state import Plan, Session

LAB = Path(__file__).parents[1] / "lab"
# The lab's own policy, so the shipped example is the one that is tested.
POLICY = pol.load(LAB / "cml-iosxr" / "policy.yaml")
XR = POLICY.adapter
TOOL = "load_and_commit_config"
IFACES = '<interfaces xmlns="http://cisco.com/ns/yang/Cisco-IOS-XR-um-interface-cfg">%s</interfaces>'
BGP = ('<router xmlns="http://cisco.com/ns/yang/Cisco-IOS-XR-um-router-bgp-cfg"><bgp><as>'
       "<as-number>65001</as-number><neighbors><neighbor><neighbor-address>10.0.3.2"
       "</neighbor-address><shutdown/></neighbor></neighbors></as></bgp></router>")
DESC = IFACES % ("<interface><interface-name>GigabitEthernet0/0/0/0</interface-name>"
                 "<description>to xr2</description></interface>")
SSH = '<ssh xmlns="http://cisco.com/ns/yang/Cisco-IOS-XR-um-ssh-cfg"><server/></ssh>'
# Change lists as the lab server printed them on IOS XRv 9000, IOS XR 7.11.1.
BGP_DIFF = "+ router bgp as[65001] neighbors neighbor[10.0.3.2] shutdown"
DESC_DIFF = "+ interfaces interface[GigabitEthernet0/0/0/0] description = to xr2"
SSH_DIFF = ("- ssh server v2\n- ssh server vrfs vrf[default] vrf-name = default\n"
            "- ssh server netconf vrfs vrf[default] vrf-name = default")


def commit(router, text, **extra):
    return {"router_name": router, "config_text": text, **extra}


def planned(router, text, diff):
    session = Session()
    digest = pol.change_hash(XR, router, commit(router, text))
    session.plans[digest] = Plan(router, diff, XR.findings(diff), text)
    return session


@pytest.mark.parametrize("diff,expected", [
    (BGP_DIFF, ("bgp",)),
    ("- router bgp as[65002] neighbors neighbor[10.0.3.1] address-families address-family[ipv4-unicast] route-policy in = PASS", ("bgp",)),
    (DESC_DIFF, ("description",)),
    ("- interfaces interface[Loopback0] description = x", ("description",)),
    (SSH_DIFF, ("lockout.access",)),
    ("+ ssh server rate-limit = 600", ("lockout.access",)),
    ("+ interfaces interface[MgmtEth0/RP0/CPU0/0] shutdown", ("lockout.mgmt",)),
    ("+ interfaces interface[MgmtEth0/RP0/CPU0/0] description = x", ("lockout.mgmt",)),
    ("+ interfaces interface[GigabitEthernet0/0/0/0] shutdown", ("interface.admin",)),
    ("- aaa usernames username[0] name = holddown", ("lockout.aaa",)),
    ("- netconf-yang agent ssh", ("lockout.access",)),
    ("+ ipv4 access-lists access-list[MGMT] access-list-name = MGMT", ("other",)),
    ("+ ipv4 access-list[MGMT] sequence = 10", ("lockout.filter",)),
    # Wider lockout: where an access list is applied, VRFs, LPTS, the event manager, the Linux side.
    ('+ interfaces interface[GigabitEthernet0/0/0/0] ipv4 access-group ingress access-list-name-1 name = MGMT', ('lockout.filter',)),
    ('+ interfaces interface[GigabitEthernet0/0/0/0] vrf = MGMT', ('lockout.mgmt',)),
    ('+ vrfs vrf[MGMT] address-family ipv4 unicast', ('lockout.mgmt',)),
    ('+ lpts pifib hardware police flow ssh known rate = 0', ('lockout.filter',)),
    ('+ event manager policy[x.tcl] username = holddown', ('lockout.automation',)),
    ('+ tpa vrfs vrf[default] address-family ipv4 default-route mgmt', ('lockout.automation',)),
    ('+ router static address-family ipv4 unicast prefixes prefix[10.9.0.0,16]', ('routing.static',)),
    ('+ hostname system-network-name = x', ('system.name',)),
    ("+ routing-policy route-policies route-policy[X] route-policy-name = X", ("routing.policy",)),
    ("+ router static address-family ipv4 unicast prefixes prefix[10.9.0.0] prefix-length = 16", ("routing.static",)),
    ("+ router ospf processes process[1] process-name = 1", ("routing.igp",)),
    ("- hostname system-network-name = xr2\n+ hostname system-network-name = other", ("system.name",)),
    ("+ interfaces interface[Loopback5] interface-name = Loopback5", ("other",)),
    ("+ sshx = 1", ("other",)),
    (BGP_DIFF + "\n" + DESC_DIFF, ("bgp", "description")),
    ("a line in a format this parser has never seen", ("other",)),
    ("", ()),
    # A key or a value is never read as part of the path.
    ("+ interfaces interface[x\\] description = y] shutdown", ("interface.admin",)),
    ("+ interfaces interface[MgmtEth0/RP0/CPU0/0.5] description = x", ("lockout.mgmt",)),
    ("+ interfaces interface[GigabitEthernet0/0/0/0] description extra = x", ("other",)),
    ("+ hostname system-network-name = x ssh server", ("system.name",)),
])
def test_findings(diff, expected):
    assert XR.findings(diff) == expected


def test_management_interfaces_from_an_inventory():
    mgmt = ("GigabitEthernet0/0/0/1",)
    for line, expected in (
            ("+ interfaces interface[GigabitEthernet0/0/0/1] description = x", ("lockout.mgmt",)),
            ("+ interfaces interface[GigabitEthernet0/0/0/1.7] description = x", ("lockout.mgmt",)),
            ("+ interfaces interface[GigabitEthernet0/0/0/10] description = x", ("description",)),
            ("+ interfaces interface[MgmtEth0/RP0/CPU0/0] description = x", ("description",))):
        assert XR.findings(line, mgmt) == expected


@pytest.mark.parametrize("tool,args,session,decision,rule", [
    ("get_config", {"router_name": "xr1"}, Session(), "allow", "read"),
    ("execute_command_batch", {"router_names": ["xr1", "xr2"], "command": "show bgp summary"}, Session(),
     "allow", "show-command"),
    ("execute_command_batch", {"router_names": ["xr1", "xr2"], "command": "clear bgp *"}, Session(),
     "deny", "command-not-allowed"),
    ("execute_command_batch", {"router_names": ["xr1", "xr2"], "command": "show bgp summary | include x"}, Session(),
     "deny", "command-not-allowed"),
    ("get_facts", {"router_name": "xr1"}, Session(), "allow", "read"),
    ("get_state", {"router_name": "xr1", "filter_xml": "<interfaces-state/>"}, Session(),
     "allow", "read"),
    ("execute_command", {"router_name": "xr1", "command": "show bgp summary"}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "xr1", "command": "clear bgp *"}, Session(), "deny", "command-not-allowed"),
    # IOS XR writes a command's output to a file with | file.
    ("execute_command", {"router_name": "xr1", "command": "show clock | file harddisk:/x.txt"}, Session(), "deny", "command-not-allowed"),
    # On xr2 (7.11.1) a carriage return ran a second command, and every show tech-support
    # left an archive in harddisk:/showtech.
    ("execute_command", {"router_name": "xr1", "command": 'show clock\rshow version'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "xr1", "command": 'show tech-support eem'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "xr1", "command": 'show tech eem file harddisk:x'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "xr1", "command": 'show bgp neighbors 10.0.1.2'}, Session(), "allow", "show-command"),
    (TOOL, commit("xr2", BGP), Session(), "deny", "plan-first"),
    (TOOL, commit("xr1", BGP, dry_run=True), Session(), "allow", "dry-run"),
    (TOOL, commit("xr1", BGP), Session(), "deny", "plan-first"),
    (TOOL, commit("xr1", BGP, confirm_timeout_secs=120), planned("xr1", BGP, BGP_DIFF), "ask", "approval-required"),
    (TOOL, commit("xr1", DESC), planned("xr1", DESC, DESC_DIFF), "deny", "rollback-not-armed"),
    (TOOL, commit("xr1", DESC, confirm_timeout_secs=120), planned("xr1", DESC, DESC_DIFF), "allow", "allowlisted-change"),
    (TOOL, commit("xr1", SSH, confirm_timeout_secs=120), planned("xr1", SSH, SSH_DIFF), "deny", "deny-finding"),
    # IOS XR shows every setting in two model families and the dry run compares one: a
    # change through the older one, or through any other model, is refused before it is sent.
    (TOOL, commit("xr1", '<interface-configurations xmlns="http://cisco.com/ns/yang/Cisco-IOS-XR-ifmgr-cfg"><interface-configuration><active>act</active><interface-name>MgmtEth0/RP0/CPU0/0</interface-name><shutdown/></interface-configuration></interface-configurations>', dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("xr1", '<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"/>', dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("xr1", "<config>" + DESC + "</config>", dry_run=True), Session(), "allow", "dry-run"),
    (TOOL, commit("xr1", "interface GigabitEthernet0/0/0/0\n description x", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("xr1", DESC, dry_run="false"), Session(), "deny", "bad-argument"),
])
def test_decide(tool, args, session, decision, rule):
    verdict = pol.decide(POLICY, session, tool, args)
    assert (verdict.decision, verdict.rule) == (decision, rule)


def test_the_same_text_is_a_different_change_per_adapter():
    xe = pol.load(LAB / "cml-iosxe" / "policy.yaml").adapter
    assert pol.change_hash(XR, "r1", commit("r1", DESC)) != pol.change_hash(xe, "r1", commit("r1", DESC))


# The same interface in both model families, as the router returns it.
LEGACY = ('<interface-configurations xmlns="http://cisco.com/ns/yang/Cisco-IOS-XR-ifmgr-cfg">'
          "<interface-configuration><active>act</active><interface-name>GigabitEthernet0/0/0/0"
          "</interface-name>%s</interface-configuration></interface-configurations>")


def test_the_server_refuses_what_the_adapter_refuses():
    server = pytest.importorskip("multivendor_netconf_mcp.core")
    platform = server.PLATFORMS["iosxr"]
    for text in (LEGACY % "<shutdown/>", "not xml", "<config/>"):
        assert XR.config_problem(text), text
        with pytest.raises(ValueError):
            server.config_element(text, platform)
    assert XR.config_problem(DESC) == ""
    assert len(server.config_element(DESC, platform)) == 1


@pytest.mark.parametrize("diff,expect,wide", [
    ('+ router bgp as[65001] neighbors neighbor[10.0.3.2] shutdown', {'10.0.3.2': 'down'}, False),
    ('- router bgp as[65001] neighbors neighbor[10.0.3.2] shutdown', {'10.0.3.2': 'up'}, False),
    ('- router bgp as[65001] neighbors neighbor[10.0.3.2] remote-as = 65002', {'10.0.3.2': 'down'}, False),
    ('+ router bgp as[65001] neighbors neighbor[10.0.3.2] address-families address-family[ipv4-unicast] route-policy in = X', {'10.0.3.2': 'up'}, False),
    ('+ router bgp as[65001] vrfs vrf[A] neighbors neighbor[10.9.9.9] shutdown', {'10.9.9.9@A': 'down'}, False),
])
def test_what_a_change_means_for_each_bgp_neighbour(diff, expect, wide):
    assert XR.bgp_expect(diff) == (expect, wide)


# Seen on the IOS XR lab with an IGP, 2026-12-13.

def test_a_neighbor_group_is_a_group():
    shut = "+ router bgp as[65001] neighbor-groups neighbor-group[LOOP] shutdown"
    assert iosxr.effects(shut) == (fx.Effect(fx.GROUP_DOWN, "LOOP"),)
    source = "+ router bgp as[65001] neighbor-groups neighbor-group[LOOP] update-source = Gi0/0/0/1"
    assert iosxr.effects(source) == (fx.Effect(fx.GROUP_RESET, "LOOP", "update-source"),)
    assert iosxr.bgp_expect(shut)[1] is True


def test_a_static_route_by_its_key():
    diff = ("- router static address-family ipv4 unicast prefixes prefix[198.51.100.0,24] "
            "prefix-address = 198.51.100.0\n"
            "- router static address-family ipv4 unicast prefixes prefix[198.51.100.0,24] "
            "nexthop-interfaces nexthop-interface[Null0] interface-name = Null0\n")
    assert iosxr.effects(diff) == (fx.Effect(fx.STATIC, "198.51.100.0/24", "removed"),)


def test_a_route_policy_under_a_neighbour_is_a_use():
    running = ("route-policy LOOP-OUT\n  pass\nend-policy\n!\nrouter bgp 65001\n"
               " neighbor-group LOOP\n  address-family ipv4 unicast\n"
               "   route-policy LOOP-OUT out\n")
    assert adapters.policy_uses(running, "LOOP-OUT") != []
