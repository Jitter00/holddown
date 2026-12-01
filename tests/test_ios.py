"""The Cisco IOS adapter: its change classifier and the rules applied through it."""
import importlib.util
from pathlib import Path

import pytest

from holddown import policy as pol
from holddown.state import Plan, Session

LAB = Path(__file__).parents[1] / "lab" / "cml"
# The lab's own policy, so the shipped example is the one that is tested.
POLICY = pol.load(LAB / "policy.yaml")
IOS = POLICY.adapter
TOOL = "load_and_commit_config"
BGP = "router bgp 65001\n neighbor 10.0.1.2 shutdown"
DESC = "interface Ethernet0/1\n description to ios2"
SSH = "line vty 0 4\n transport input none"
BGP_DIFF = "+ router bgp 65001 / neighbor 10.0.1.2 shutdown"
DESC_DIFF = "+ interface Ethernet0/1 / description to ios2"
SSH_DIFF = "- line vty 0 4 / transport input ssh\n+ line vty 0 4 / transport input none"


def commit(router, text, **extra):
    return {"router_name": router, "config_text": text, **extra}


def planned(router, text, diff):
    session = Session()
    digest = pol.change_hash(IOS, router, commit(router, text))
    session.plans[digest] = Plan(router, diff, IOS.findings(diff), text)
    return session


@pytest.mark.parametrize("diff,expected", [
    (BGP_DIFF, ("bgp",)),
    ("- router bgp 65001", ("bgp",)),
    (DESC_DIFF, ("description",)),
    ("- interface Ethernet0/1 / description to ios2", ("description",)),
    (SSH_DIFF, ("lockout",)),
    # The management interface, however it is spelled, and inside a range.
    ("+ interface Ethernet0/0 / description x", ("lockout",)),
    ("+ interface Ethernet0/0 / shutdown", ("lockout",)),
    ("+ int e0/0 / shutdown", ("lockout",)),
    ("+ interface Ethernet 0/0 / shutdown", ("lockout",)),
    ("+ interface range Ethernet0/0 - 1 / shutdown", ("lockout",)),
    ("+ interface Ethernet0/1 / shutdown", ("other",)),
    ("+ interface Ethernet0/10 / shutdown", ("other",)),
    # Login and management settings, also abbreviated as IOS accepts them.
    ("- username holddown privilege 15 secret 9 $9$abc", ("lockout",)),
    ("+ no usern holddown", ("lockout",)),
    ("+ aaa new-model", ("lockout",)),
    ("+ enable secret x", ("lockout",)),
    ("- ip ssh version 2", ("lockout",)),
    ("+ ip access-list extended MGMT / deny ip any any", ("lockout",)),
    ("+ access-list 10 deny any", ("lockout",)),
    ("+ lin vty 0 4 / no login", ("lockout",)),
    ("- archive / path unix:rollback", ("lockout",)),
    ("+ crypto key zeroize rsa", ("lockout",)),
    # Commands run later by the router itself are outside any diff.
    ("+ event manager applet X / action 1 cli command \"reload\"", ("lockout",)),
    ("+ kron occurrence X in 1 oneshot", ("lockout",)),
    # Wider lockout: where an access list is applied, VRFs, control-plane class and policy maps, management servers, aliases.
    ('+ interface Ethernet0/1 / ip access-group MGMT in', ('lockout', 'other')),
    ('+ interface Ethernet0/1 / ipv6 traffic-filter MGMT6 in', ('lockout', 'other')),
    ('+ interface Ethernet0/1 / vrf forwarding Mgmt-vrf', ('lockout', 'other')),
    ('+ vrf definition Mgmt-vrf / address-family ipv4', ('lockout',)),
    ('- ip vrf MGMT', ('lockout',)),
    ('+ ipv6 access-list MGMT6 / deny ipv6 any any', ('lockout',)),
    ('+ class-map match-all COPP-SSH / match access-group name MGMT', ('lockout',)),
    ('+ policy-map COPP / class COPP-SSH / police 8000 conform-action drop', ('lockout',)),
    ('- ip http secure-server', ('lockout',)),
    ('+ ip tacacs source-interface Loopback0', ('lockout',)),
    ('+ alias exec s show', ('lockout',)),
    ('- netconf-yang', ('lockout',)),
    ('- restconf', ('lockout',)),
    ('+ ip route 10.9.0.0 255.255.0.0 10.0.1.2', ('routing',)),
    ('+ ip name-server 192.0.2.53', ('other',)),
    # IOS runs a line in global mode when the mode above it does not know it.
    ("+ interface Ethernet0/1 / no username holddown", ("lockout", "other")),
    ("+ interface Ethernet0/1 / no router bgp 65001", ("bgp", "other")),
    ("+ router bgp 65001 / line vty 0 4", ("bgp", "lockout")),
    # A line under a description would run in interface mode.
    ("+ interface Ethernet0/1 / description x / shutdown", ("other",)),
    ("+ ip route 10.9.0.0 255.255.0.0 10.0.1.2", ("routing",)),
    ("+ route-map EXPORT permit 10 / match ip address prefix-list LO0", ("routing",)),
    ("+ router ospf 1 / network 10.0.0.0 0.255.255.255 area 0", ("routing",)),
    ("+ hostname x", ("other",)),
    ("+ interface Loopback5", ("other",)),
    (BGP_DIFF + "\n" + DESC_DIFF, ("bgp", "description")),
    ("a line in a format this parser has never seen", ("other",)),
    ("", ()),
])
def test_findings(diff, expected):
    assert IOS.findings(diff) == expected


@pytest.mark.parametrize("tool,args,session,decision,rule", [
    ("get_config", {"router_name": "ios1"}, Session(), "allow", "read"),
    ("execute_command", {"router_name": "ios1", "command": "show version"}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "ios1", "command": "show ip bgp summary"}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "ios1", "command": "clear ip bgp *"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "ios1", "command": "reload"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "ios1", "command": "configure terminal"}, Session(), "deny", "command-not-allowed"),
    # IOS writes a command's output to a file with | redirect, | tee and | append.
    ("execute_command", {"router_name": "ios1", "command": "show version | redirect flash:x"}, Session(), "deny", "command-not-allowed"),
    # A carriage return ends the command and starts another; a tab completes a word.
    ("execute_command", {"router_name": "ios1", "command": 'show clock\rreload'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "ios1", "command": 'show clock\treload'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "ios1", "command": 'show clock\x1areload'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "ios1", "command": 'show clock\u2028reload'}, Session(), "deny", "command-not-allowed"),
    # Show commands that write a file, reset counters or stall the router, also cut short.
    ("execute_command", {"router_name": "ios1", "command": 'show tech-support'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "ios1", "command": 'show tech'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "ios1", "command": 'show logging process ios to-file bootflash:x'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "ios1", "command": 'show platform hardware qfp active statistics drop clear'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "ios1", "command": 'show platform hardware qfp active statistics drop c'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "ios1", "command": 'show memory debug leaks'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "ios1", "command": 'show ip route 10.0.1.0 255.255.255.0 longer-prefixes'}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "ios1", "command": 'show interfaces Ethernet0/1'}, Session(), "allow", "show-command"),
    ("made_up_tool", {}, Session(), "deny", "unknown-tool"),
    # lab
    (TOOL, commit("ios2", BGP), Session(), "allow", "lab"),
    # production
    (TOOL, commit("ios1", BGP, dry_run=True), Session(), "allow", "dry-run"),
    (TOOL, commit("ios1", BGP), Session(), "deny", "plan-first"),
    (TOOL, commit("ios1", BGP, confirm_timeout_mins=2), planned("ios1", BGP, BGP_DIFF), "ask", "approval-required"),
    (TOOL, commit("ios1", BGP), planned("ios1", BGP, BGP_DIFF), "deny", "rollback-not-armed"),
    (TOOL, commit("ios1", DESC, confirm_timeout_mins=0), planned("ios1", DESC, DESC_DIFF), "deny", "rollback-not-armed"),
    (TOOL, commit("ios1", DESC, confirm_timeout_mins=2), planned("ios1", DESC, DESC_DIFF), "allow", "allowlisted-change"),
    (TOOL, commit("ios1", SSH, confirm_timeout_mins=2), planned("ios1", SSH, SSH_DIFF), "deny", "deny-finding"),
    # The upstream types config lines into a CLI session: a line that leaves configuration
    # mode, or runs an exec command from it, would act without showing in the change list.
    (TOOL, commit("ios1", DESC + "\ndo reload", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("ios1", DESC + "\nend\nreload", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("ios1", DESC + "\n exit\nno username holddown", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("ios2", "configure replace flash:x force"), Session(), "deny", "bad-argument"),
    (TOOL, commit("ios2", "banner motd ^\nreload\n^"), Session(), "deny", "bad-argument"),
    (TOOL, commit("ios1", DESC + "\x1a", dry_run=True), Session(), "deny", "bad-argument"),
    # Values that Holddown and the upstream could read differently.
    (TOOL, commit("ios1", DESC, dry_run="false"), Session(), "deny", "bad-argument"),
    (TOOL, commit("ios1", DESC, confirm_timeout_mins="0"), planned("ios1", DESC, DESC_DIFF), "deny", "bad-argument"),
])
def test_decide(tool, args, session, decision, rule):
    verdict = pol.decide(POLICY, session, tool, args)
    assert (verdict.decision, verdict.rule) == (decision, rule)


def test_words_that_only_start_like_a_refused_line_are_configuration():
    for line in ("domain default", "enable secret x", "exception crashinfo file x"):
        assert IOS.config_problem(line) == "", line


def test_the_same_text_is_a_different_change_per_adapter():
    srl = pol.load(LAB.parent / "srlinux" / "policy.yaml").adapter
    args = commit("r1", DESC)
    assert pol.change_hash(IOS, "r1", args) != pol.change_hash(srl, "r1", args)


RUNNING = """\
hostname ios1
!
interface Ethernet0/1
 description to ios2
 ip address 10.0.1.1 255.255.255.252
!
router bgp 65001
 bgp log-neighbor-changes
 neighbor 10.0.1.2 remote-as 65002
!
line vty 0 4
 transport input ssh
"""


@pytest.fixture(scope="module")
def server():
    """The lab server's change list, the text the classifier is given on a real dry run."""
    pytest.importorskip("netmiko")
    spec = importlib.util.spec_from_file_location("ios_mcp", LAB / "ios_mcp.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("config,expected", [
    (BGP, ["+ router bgp 65001 / neighbor 10.0.1.2 shutdown"]),
    (DESC, []),                                        # already there
    ("interface Ethernet0/1\n description new", ["+ interface Ethernet0/1 / description new"]),
    ("interface Ethernet0/1\n no description", ["- interface Ethernet0/1 / description"]),
    ("no router bgp 65001", ["- router bgp 65001"]),
    # Not provably a no-op, so it is shown.
    ("no router bgp 65009", ["+ no router bgp 65009"]),
    ("interface Loopback5\n ip address 10.9.9.9 255.255.255.255",
     ["+ interface Loopback5", "+ interface Loopback5 / ip address 10.9.9.9 255.255.255.255"]),
    ("router bgp 65001\n address-family ipv4\n  neighbor 10.0.1.2 activate",
     ["+ router bgp 65001 / address-family ipv4",
      "+ router bgp 65001 / address-family ipv4 / neighbor 10.0.1.2 activate"]),
])
def test_the_servers_change_list(server, config, expected):
    assert server.changes(config, RUNNING) == expected


def test_the_server_refuses_what_the_adapter_refuses(server):
    for text in ("do reload", "end", " exit", "conf t", "banner motd ^", "en"):
        assert IOS.config_problem(text)
        with pytest.raises(ValueError):
            server.changes(text, RUNNING)


def test_the_server_reads_back_what_a_commit_changed(server):
    after = RUNNING.replace(" description to ios2", " description new").replace(
        " neighbor 10.0.1.2 remote-as 65002\n", "")
    after = "Building configuration...\n\nCurrent configuration : 999 bytes\n" + after
    assert server.changed(RUNNING, after) == [
        "- interface Ethernet0/1 / description to ios2",
        "- router bgp 65001 / neighbor 10.0.1.2 remote-as 65002",
        "+ interface Ethernet0/1 / description new"]
    assert server.changed(RUNNING, RUNNING) == []


@pytest.mark.parametrize("diff,expect,wide", [
    ('+ router bgp 65001 / neighbor 10.0.1.2 shutdown', {'10.0.1.2': 'down'}, False),
    ('+ router bgp 65001 / nei 10.0.1.2 shut', {'10.0.1.2': 'down'}, False),
    ('- router bgp 65001 / neighbor 10.0.1.2 shutdown', {'10.0.1.2': 'up'}, False),
    ('+ router bgp 65001 / no neighbor 10.0.1.2 shutdown', {'10.0.1.2': 'up'}, False),
    ('- router bgp 65001 / neighbor 10.0.1.2 remote-as 65002', {'10.0.1.2': 'down'}, False),
    ('+ router bgp 65001 / neighbor 10.0.1.6 remote-as 65003', {'10.0.1.6': 'up'}, False),
    ('+ router bgp 65001 / neighbor 10.0.1.2 password x', {'10.0.1.2': 'up'}, False),
    ('- router bgp 65001 / address-family ipv4 / neighbor 10.0.1.2 activate', {'10.0.1.2': 'any'}, False),
    ('+ router bgp 65001 / neighbor PEERS shutdown', {}, True),
    ('- router bgp 65001', {}, True),
    ('+ interface Ethernet0/1 / description x', {}, False),
])
def test_what_a_change_means_for_each_bgp_neighbour(diff, expect, wide):
    assert IOS.bgp_expect(diff) == (expect, wide)
