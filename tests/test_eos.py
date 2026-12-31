"""The Arista EOS (NETCONF) adapter: its change classifier and the rules applied through it."""
from pathlib import Path

import pytest

from holddown import policy as pol
from holddown.state import Plan, Session

LAB = Path(__file__).parents[1] / "lab"
# The lab's own policy, so the shipped example is the one that is tested.
POLICY = pol.load(LAB / "ceos" / "policy.yaml")
EOS = POLICY.adapter
TOOL = "load_and_commit_config"
NEIGHBOR = ('<network-instances xmlns="http://openconfig.net/yang/network-instance">'
            "<network-instance><name>default</name><protocols><protocol>"
            '<identifier xmlns:oc-pol-types="http://openconfig.net/yang/policy-types">'
            "oc-pol-types:BGP</identifier><name>BGP</name><bgp><neighbors><neighbor>"
            "<neighbor-address>10.0.4.2</neighbor-address>%s</neighbor></neighbors></bgp>"
            "</protocol></protocols></network-instance></network-instances>")
BGP = NEIGHBOR % "<config><enabled>false</enabled></config>"
DESC = ('<interfaces xmlns="http://openconfig.net/yang/interfaces"><interface>'
        "<name>Ethernet1</name><config><description>uplink to eos2</description></config>"
        "</interface></interfaces>")
SSH = ('<system xmlns="http://openconfig.net/yang/system"><ssh-server><config>'
       "<enable>false</enable></config></ssh-server></system>")
# Change lists as the server printed them on cEOS-lab 4.35.0F.
PEER = "network-instances network-instance[default] protocols protocol[oc-pol-types:BGP,BGP] bgp neighbors neighbor[10.0.4.2]"
BGP_DIFF = f"+ {PEER} config enabled = false"
DESC_DIFF = ("- interfaces interface[Ethernet1] config description = to eos2\n"
             "+ interfaces interface[Ethernet1] config description = uplink to eos2")
SSH_DIFF = "+ system ssh-server config enable = false"
REMOVED = "\n".join(f"- {PEER} {rest}" for rest in (
    "neighbor-address = 10.0.4.2",
    "afi-safis afi-safi[oc-bgp-types:IPV4_UNICAST] afi-safi-name = oc-bgp-types:IPV4_UNICAST",
    "afi-safis afi-safi[oc-bgp-types:IPV4_UNICAST] ipv4-unicast prefix-limit",
    "config neighbor-address = 10.0.4.2", "config peer-as = 65002",
    "ebgp-multihop config multihop-ttl = 0", "graceful-restart", "timers", "transport"))
GROUP = ("+ network-instances network-instance[default] protocols protocol[oc-pol-types:BGP,BGP] "
         "bgp peer-groups peer-group[PG] config peer-as = 65009")
SUMMARY = """BGP summary information for VRF default
Router identifier 10.255.0.41, local AS number 65001
Neighbor Status Codes: m - Under maintenance
  Neighbor V AS           MsgRcvd   MsgSent  InQ OutQ  Up/Down State   PfxRcd PfxAcc PfxAdv
  10.0.4.2 4 65002              7         7    0    0 00:02:08 Estab   1      1      1
  10.0.4.6 4 65003              9        10    0    0 00:00:09 Idle(Admin)
  10.0.4.10 4 65004            10         9    0    0 00:00:09 Active
"""


def commit(router, text, **extra):
    return {"router_name": router, "config_text": text, **extra}


def planned(router, text, diff):
    session = Session()
    digest = pol.change_hash(EOS, router, commit(router, text))
    session.plans[digest] = Plan(router, diff, EOS.findings(diff), text)
    return session


@pytest.mark.parametrize("diff,expected", [
    (BGP_DIFF, ("bgp",)),
    (REMOVED, ("bgp",)),
    (GROUP, ("bgp",)),
    (f"+ {PEER} config description = x", ("bgp",)),
    (DESC_DIFF, ("description",)),
    ("+ interfaces interface[Loopback5] config description = x", ("description",)),
    (SSH_DIFF, ("lockout.access",)),
    ("+ interfaces interface[Management0] config enabled = false", ("lockout.mgmt",)),
    ("+ interfaces interface[Management0] config description = x", ("lockout.mgmt",)),
    ("+ interfaces interface[Management1] config description = x", ("lockout.mgmt",)),
    ("+ lldp interfaces interface[Management0] config enabled = false", ("lockout.mgmt",)),
    ("+ interfaces interface[Ethernet1] config enabled = false", ("interface.admin",)),
    ("+ system aaa authentication users user[x] username = x\n"
     "+ system aaa authentication users user[x] config role = network-admin", ("lockout.aaa",)),
    ("- system aaa authentication users user[holddown] config password-hashed = $6$fpjr3ZIWAauJRf/d$q..In01", ("lockout.aaa",)),
    ("+ system control-plane-traffic ingress acl acl-set[MGMT,ACL_IPV4] set-name = MGMT", ("lockout.filter",)),
    # Every access list and where one is applied, and VRFs.
    ("+ acl acl-sets acl-set[MGMT,ACL_IPV4] config name = MGMT", ("lockout.filter",)),
    ("+ acl interfaces interface[Ethernet1] ingress-acl-sets ingress-acl-set[MGMT,ACL_IPV4] set-name = MGMT", ("lockout.filter",)),
    ("+ network-instances network-instance[MGMT] name = MGMT\n"
     "+ network-instances network-instance[MGMT] config type = oc-ni-types:L3VRF", ("lockout.mgmt",)),
    ("+ network-instances network-instance[MGMT] interfaces interface[Ethernet1] id = Ethernet1", ("lockout.mgmt",)),
    ("- system config hostname = eos1\n+ system config hostname = other", ("system.name",)),
    ("+ system ntp servers server[10.9.9.9] address = 10.9.9.9", ("system.time",)),
    ("+ routing-policy defined-sets prefix-sets prefix-set[PS] name = PS", ("routing.policy",)),
    ("+ network-instances network-instance[default] protocols protocol[oc-pol-types:STATIC,STATIC] static-routes static[10.9.0.0/16] prefix = 10.9.0.0/16", ("routing.static",)),
    ("+ network-instances network-instance[default] protocols protocol[oc-pol-types:OSPF,1] name = 1", ("routing",)),
    ("+ network-instances network-instance[default] vlans vlan[10] vlan-id = 10", ("interface.l2.vlan.add",)),
    ("+ interfaces interface[Loopback5] name = Loopback5", ("other",)),
    ("+ systemx = 1", ("other",)),
    (BGP_DIFF + "\n" + DESC_DIFF, ("bgp", "description")),
    ("Not applied, although the switch answered ok:", ("other",)),
    ("a line in a format this parser has never seen", ("other",)),
    ("", ()),
    # A key or a value is never read as part of the path.
    ("+ interfaces interface[x\\] config description = y] config enabled = false", ("interface.admin",)),
    ("+ interfaces interface[Management0.5] config description = x", ("lockout.mgmt",)),
    ("+ interfaces interface[Ethernet1] config description extra = x", ("other",)),
    ("+ interfaces interface[Ethernet1] subinterfaces subinterface[0] config description = x", ("other",)),
    ("+ system config hostname = x system ssh-server", ("system.name",)),
    ("+ system config login-banner = acl acl-sets", ("other",)),
])
def test_findings(diff, expected):
    assert EOS.findings(diff) == expected


def test_management_interfaces_from_an_inventory():
    mgmt = ("Ethernet2",)
    for line, expected in (
            ("+ interfaces interface[Ethernet2] config description = x", ("lockout.mgmt",)),
            ("+ interfaces interface[Ethernet2.7] config description = x", ("lockout.mgmt",)),
            ("+ interfaces interface[Ethernet20] config description = x", ("description",)),
            ("+ interfaces interface[Management0] config description = x", ("description",))):
        assert EOS.findings(line, mgmt) == expected


@pytest.mark.parametrize("diff,expect,wide", [
    (BGP_DIFF, {"10.0.4.2": "down"}, False),
    (f"- {PEER} config enabled = false", {"10.0.4.2": "up"}, False),
    (f"+ {PEER} config enabled = true", {"10.0.4.2": "up"}, False),
    (REMOVED, {"10.0.4.2": "down"}, False),
    (f"- {PEER} config peer-as = 65002\n+ {PEER} config peer-as = 65009", {"10.0.4.2": "up"}, False),
    (f"+ {PEER} config description = x", {"10.0.4.2": "any"}, False),
    (f"+ {PEER} timers config hold-time = 9", {"10.0.4.2": "up"}, False),
    # A neighbour in a VRF is named with it; a peer group reaches sessions not named.
    (BGP_DIFF.replace("[default]", "[RED]"), {"10.0.4.2@RED": "down"}, False),
    (GROUP, {}, True),
    (DESC_DIFF, {}, False),
    # A value that reads like a neighbour's path is a value.
    (f"+ system config login-banner = {PEER} config enabled = false", {}, False),
])
def test_bgp_expect(diff, expect, wide):
    assert EOS.bgp_expect(diff) == (expect, wide)


def test_bgp_states():
    assert EOS.bgp_states(SUMMARY) == {"10.0.4.2": True, "10.0.4.6": False, "10.0.4.10": False}
    assert EOS.bgp_states("% BGP inactive") == {}


def test_a_description_cannot_pass_for_a_session():
    """EOS prints a neighbour's description in front of its line."""
    line = ("  10.9.9.9 4 65009 1 1 0 0 1d Estab 1 1 1 10.0.4.6 4 65003              9        "
            "10    0    0 00:00:09 Idle(Admin)")
    assert EOS.bgp_states(line) == {"10.0.4.6": False}


@pytest.mark.parametrize("tool,args,session,decision,rule", [
    ("get_config", {"router_name": "eos1"}, Session(), "allow", "read"),
    ("get_facts", {"router_name": "eos1"}, Session(), "allow", "read"),
    ("execute_command", {"router_name": "eos1", "command": "show ip bgp summary"}, Session(), "allow", "show-command"),
    ("execute_command_batch", {"router_names": ["eos1", "eos2"], "command": "show ip bgp summary"}, Session(),
     "allow", "show-command"),
    ("execute_command", {"router_name": "eos1", "command": "clear ip bgp *"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "eos1", "command": "bash sudo reboot"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "eos1", "command": "show clock | redirect flash:x"}, Session(), "deny", "command-not-allowed"),
    # In privileged mode EOS writes a command's output to a file with > as well.
    ("execute_command", {"router_name": "eos1", "command": "show clock > flash:x.txt"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "eos1", "command": "show clock >> flash:x.txt"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "eos1", "command": "show clock\rshow version"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "eos1", "command": "show tech-support"}, Session(), "deny", "command-not-allowed"),
    (TOOL, commit("eos2", BGP), Session(), "deny", "plan-first"),
    (TOOL, commit("eos1", BGP, dry_run=True), Session(), "allow", "dry-run"),
    (TOOL, commit("eos1", BGP), Session(), "deny", "plan-first"),
    (TOOL, commit("eos1", BGP, confirm_timeout_secs=120), planned("eos1", BGP, BGP_DIFF), "ask", "approval-required"),
    (TOOL, commit("eos1", DESC), planned("eos1", DESC, DESC_DIFF), "deny", "rollback-not-armed"),
    (TOOL, commit("eos1", DESC, confirm_timeout_secs=120), planned("eos1", DESC, DESC_DIFF), "allow", "allowlisted-change"),
    (TOOL, commit("eos1", SSH, confirm_timeout_secs=120), planned("eos1", SSH, SSH_DIFF), "deny", "deny-finding"),
    # The dry run compares the OpenConfig models: a change in Arista's own tree, CLI lines
    # in Arista's <commands>, or another vendor's model is refused before it is sent.
    (TOOL, commit("eos1", '<arista xmlns="http://arista.com/yang/experimental/eos"/>', dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("eos1", '<commands xmlns="http://arista.com/yang/rpc/netconf"><command>no management ssh</command></commands>', dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("eos1", "<config>" + DESC + '<commands xmlns="http://arista.com/yang/rpc/netconf"><command>no management ssh</command></commands></config>', dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("eos1", '<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"/>', dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("eos1", "<config>" + DESC + "</config>", dry_run=True), Session(), "allow", "dry-run"),
    (TOOL, commit("eos1", "interface Ethernet1\n   description x", dry_run=True), Session(), "deny", "bad-argument"),
])
def test_decide(tool, args, session, decision, rule):
    verdict = pol.decide(POLICY, session, tool, args)
    assert (verdict.decision, verdict.rule) == (decision, rule)


def test_a_commit_that_applied_less_than_its_dry_run_differs():
    """EOS can answer ok to a commit and apply less. The server says so under the change
    list, which then no longer reads as the dry run's."""
    plan = Plan("eos1", BGP_DIFF + "\n" + DESC_DIFF, ("bgp", "description"), "")
    reply = ("Configuration committed on eos1.\nChanges:\n%s\n"
             "Not applied, although the switch answered ok:\n%s")
    assert pol.commit_differs(EOS, plan, EOS.committed_diff(reply % (DESC_DIFF, BGP_DIFF)))
    whole = f"Configuration committed on eos1.\nChanges:\n{DESC_DIFF}\n{BGP_DIFF}"
    assert pol.commit_differs(EOS, plan, EOS.committed_diff(whole)) == ""


def test_the_server_refuses_what_the_adapter_refuses():
    server = pytest.importorskip("multivendor_netconf_mcp.core")
    platform = server.PLATFORMS["eos"]
    for text in ('<arista xmlns="http://arista.com/yang/experimental/eos"/>',
                 '<commands xmlns="http://arista.com/yang/rpc/netconf"><command>x</command>'
                 "</commands>", "not xml", "<config/>"):
        assert EOS.config_problem(text), text
        with pytest.raises(ValueError):
            server.config_element(text, platform)
    assert EOS.config_problem(DESC) == ""
    server.config_element(DESC, platform)
