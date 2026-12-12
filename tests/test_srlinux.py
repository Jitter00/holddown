"""The SR Linux adapter: its diff classifier and the rules applied through it."""
from pathlib import Path

import pytest

from holddown import policy as pol
from holddown.state import Plan, Session

# The lab's own policy, so the shipped example is the one that is tested.
POLICY = pol.load(Path(__file__).parents[1] / "lab" / "srlinux" / "policy.yaml")
SRL = POLICY.adapter
TOOL = "load_and_commit_config"
BGP = "set / network-instance default protocols bgp neighbor 10.0.1.2 admin-state disable"
DESC = 'set / interface ethernet-1/1 description "to srl2"'
SSH = "set / system ssh-server mgmt admin-state disable"
# `diff flat` output captured from SR Linux 26.7.2.
BGP_DIFF = "insert / network-instance default protocols bgp neighbor 10.0.1.2 admin-state disable"
DESC_DIFF = 'insert / interface ethernet-1/1 description "to srl2"'
SSH_DIFF = "insert / system ssh-server mgmt admin-state disable"


def commit(router, text, **extra):
    return {"router_name": router, "config_text": text, **extra}


def planned(router, text, diff):
    session = Session()
    digest = pol.change_hash(SRL, router, commit(router, text))
    session.plans[digest] = Plan(router, diff, SRL.findings(diff), text)
    return session


@pytest.mark.parametrize("diff,expected", [
    (BGP_DIFF, ("bgp",)),
    (DESC_DIFF, ("description",)),
    ("insert / interface ethernet-1/1 subinterface 0 description sub", ("description",)),
    (SSH_DIFF, ("lockout.access",)),
    ("insert / interface mgmt0 description x", ("lockout.mgmt",)),
    ("delete / network-instance mgmt interface mgmt0.0", ("lockout.mgmt",)),
    ("insert / acl acl-filter cpm type ipv4 entry 5 action drop", ("lockout.filter",)),
    # Every ACL, the event handler and the roles are lockout.
    ('insert / acl acl-filter edge type ipv4 entry 10 action drop', ('lockout.filter',)),
    ('insert / acl interface mgmt0.0 input acl-filter edge type ipv4', ('lockout.filter',)),
    ('delete / acl', ('lockout.filter',)),
    ('insert / system event-handler instance x admin-state enable', ('lockout.automation',)),
    ('insert / system configuration role viewer rule / action read', ('lockout.automation',)),
    ('insert / system snmp access-group x', ('system.snmp',)),
    ("delete / system control-plane-traffic input acl acl-filter cpm type ipv4", ("lockout.filter",)),
    # A delete that names a whole container takes the management settings inside it too.
    ("delete / system", ("lockout.mgmt",)),
    ("delete / interface", ("lockout.mgmt",)),
    ("delete / network-instance default protocols bgp", ("bgp",)),
    ("delete / network-instance default", ("other",)),
    ("insert / routing-policy policy EXPORT-LO0 default-action policy-result accept", ("routing.policy",)),
    ("insert / network-instance default static-routes route 0.0.0.0/0 admin-state enable", ("routing.static",)),
    ("delete / interface ethernet-1/1 subinterface 0 ipv4 address 10.0.1.1/30", ("interface.address",)),
    ("insert / system name host-name x", ("system.name",)),
    (BGP_DIFF + "\n" + DESC_DIFF, ("bgp", "description")),
    ("a line in a format this parser has never seen", ("other",)),
    ("", ()),
])
def test_findings(diff, expected):
    assert SRL.findings(diff) == expected


@pytest.mark.parametrize("tool,args,session,decision,rule", [
    ("get_config", {"router_name": "srl1"}, Session(), "allow", "read"),
    ("execute_command", {"router_name": "srl1", "command": "show version"}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "srl1", "command": "info from state / interface ethernet-1/1"}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "srl1", "command": "show version | grep Hostname"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": "tools system reboot"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": "enter candidate private"}, Session(), "deny", "command-not-allowed"),
    # SR Linux writes a command's output to a file on the router with > and >>.
    ("execute_command", {"router_name": "srl1", "command": "show version > /tmp/x"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": "info >> /etc/opt/srlinux/config.json"}, Session(), "deny", "command-not-allowed"),
    # Found on srl2 (26.7.2): a carriage return ran bash, yq -s wrote a file, and jq and yq
    # read files; grep takes any option of the real grep.
    ("execute_command", {"router_name": "srl1", "command": 'show version\rbash touch /tmp/x'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": 'show version | as yaml | yq -s \'"/tmp/x"\''}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": 'show version | as yaml | yq .'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": 'show version | as json | jq --rawfile x /etc/shadow "$x"'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": 'show version | grep --file=/etc/hostname'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": 'show version | grep "--file=/etc/hostname"'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": 'show version | grep --recursive srl'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": 'show version | grep -ri srl'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": 'show version | tee /tmp/x'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": 'show version |'}, Session(), "deny", "command-not-allowed"),
    # The router reads ' as a quote, which would hide the pipe from Holddown.
    ("execute_command", {"router_name": "srl1", "command": 'show version | grep \'"\' | yq . | grep \'"\''}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": 'show version | grep -i -E "host|chassis" | head --lines 2'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "srl1", "command": "show version | head --lines 2"}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "srl1", "command": 'show version | as json'}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "srl1", "command": 'info from state / system name | wc --lines'}, Session(), "allow", "show-command"),
    ("made_up_tool", {}, Session(), "deny", "unknown-tool"),
    # lab
    (TOOL, commit("srl2", BGP), Session(), "allow", "lab"),
    # production
    (TOOL, commit("srl1", BGP, dry_run=True), Session(), "allow", "dry-run"),
    (TOOL, commit("srl1", BGP), Session(), "deny", "plan-first"),
    (TOOL, commit("srl1", BGP, confirm_timeout_secs=120), planned("srl1", BGP, BGP_DIFF), "ask", "approval-required"),
    (TOOL, commit("srl1", BGP), planned("srl1", BGP, BGP_DIFF), "deny", "rollback-not-armed"),
    (TOOL, commit("srl1", DESC, confirm_timeout_secs=0), planned("srl1", DESC, DESC_DIFF), "deny", "rollback-not-armed"),
    (TOOL, commit("srl1", DESC, confirm_timeout_secs=120), planned("srl1", DESC, DESC_DIFF), "allow", "allowlisted-change"),
    (TOOL, commit("srl1", SSH, confirm_timeout_secs=120), planned("srl1", SSH, SSH_DIFF), "deny", "deny-finding"),
    # The upstream runs config lines in a CLI session: a line that is not a change would act
    # on the router without showing in the diff.
    (TOOL, commit("srl1", DESC + "\ntools system reboot", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("srl2", "commit now"), Session(), "deny", "bad-argument"),
    (TOOL, commit("srl1", DESC + " > /tmp/x", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("srl1", DESC + " | grep x", dry_run=True), Session(), "deny", "bad-argument"),
    # Values that Holddown and the upstream could read differently.
    (TOOL, commit("srl1", DESC, dry_run="false"), Session(), "deny", "bad-argument"),
    (TOOL, commit("srl1", DESC, dry_run=0), Session(), "deny", "bad-argument"),
    (TOOL, commit("srl1", DESC, confirm_timeout_secs="0"), planned("srl1", DESC, DESC_DIFF), "deny", "bad-argument"),
    (TOOL, commit("srl1", DESC, confirm_timeout_secs=True), planned("srl1", DESC, DESC_DIFF), "deny", "bad-argument"),
    (TOOL, commit("srl1", DESC, confirm_timeout_secs=1.5), planned("srl1", DESC, DESC_DIFF), "deny", "bad-argument"),
])
def test_decide(tool, args, session, decision, rule):
    verdict = pol.decide(POLICY, session, tool, args)
    assert (verdict.decision, verdict.rule) == (decision, rule)


def test_refusals_name_this_upstreams_arguments():
    reason = pol.decide(POLICY, planned("srl1", DESC, DESC_DIFF), TOOL, commit("srl1", DESC)).reason
    assert "confirm_timeout_secs" in reason and "confirm_timeout_mins" not in reason


def test_the_same_text_is_a_different_change_per_adapter():
    junos = pol.load(Path(__file__).with_name("policy.yaml")).adapter
    args = commit("r1", "set / interface ethernet-1/1 description x")
    assert pol.change_hash(SRL, "r1", args) != pol.change_hash(junos, "r1", args)


@pytest.mark.parametrize("diff,expect,wide", [
    ('insert / network-instance default protocols bgp neighbor 10.0.1.2 admin-state disable', {'10.0.1.2': 'down'}, False),
    ('insert / network-instance default protocols bgp neighbor 10.0.1.2 admin-state enable', {'10.0.1.2': 'up'}, False),
    ('delete / network-instance default protocols bgp neighbor 10.0.1.2 admin-state', {'10.0.1.2': 'up'}, False),
    ('delete / network-instance default protocols bgp neighbor 10.0.1.2', {'10.0.1.2': 'down'}, False),
    ('insert / network-instance default protocols bgp neighbor 10.0.1.6 peer-as 65003', {'10.0.1.6': 'up'}, False),
    ('insert / network-instance default protocols bgp group EBGP admin-state disable', {}, True),
    ('delete / network-instance default protocols bgp', {}, True),
    ('insert / network-instance default protocols bgp group EBGP export-policy [ X ]', {}, False),
])
def test_what_a_change_means_for_each_bgp_neighbour(diff, expect, wide):
    assert SRL.bgp_expect(diff) == (expect, wide)
