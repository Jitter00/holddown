"""The Cisco NX-OS adapter: its change classifier and the rules applied through it."""
import importlib
from pathlib import Path

import pytest

from holddown import policy as pol
from holddown.state import Plan, Session

LAB = Path(__file__).parents[1] / "lab" / "cml-nxos"
# The lab's own policy, so the shipped example is the one that is tested.
POLICY = pol.load(LAB / "policy.yaml")
NXOS = POLICY.adapter
TOOL = "load_and_commit_config"
BGP = "router bgp 65051\n  neighbor 10.0.1.2\n    shutdown"
DESC = "interface Ethernet1/1\n  description to nx2"
SSH = "no feature ssh"
BGP_DIFF = "+ router bgp 65051 / neighbor 10.0.1.2 / shutdown"
DESC_DIFF = "- interface Ethernet1/1 / description old\n+ interface Ethernet1/1 / description to nx2"
SSH_DIFF = "- feature ssh"


def commit(router, text, **extra):
    return {"router_name": router, "config_text": text, **extra}


def planned(router, text, diff):
    session = Session()
    digest = pol.change_hash(NXOS, router, commit(router, text))
    session.plans[digest] = Plan(router, diff, NXOS.findings(diff), text)
    return session


@pytest.mark.parametrize("diff,expected", [
    (BGP_DIFF, ("bgp",)),
    ("- router bgp 65051", ("bgp",)),
    ("- feature bgp", ("bgp",)),
    (DESC_DIFF, ("description",)),
    (SSH_DIFF, ("lockout.access",)),
    # The management interface and its VRF.
    ("+ interface mgmt0 / description x", ("lockout.mgmt",)),
    ("+ interface mgmt0 / shutdown", ("lockout.mgmt",)),
    ("+ int mgmt 0 / shutdown", ("lockout.mgmt",)),
    ("- vrf context management", ("lockout.mgmt",)),
    ("+ vrf context management / ip route 0.0.0.0/0 192.168.15.1", ("lockout.mgmt", "routing.static")),
    ("+ interface Ethernet1/1 / vrf member RED", ("lockout.mgmt", "other")),
    ("+ interface Ethernet1/1 / shutdown", ("interface.admin",)),
    ("+ interface Ethernet1/10 / shutdown", ("interface.admin",)),
    ("+ interface Ethernet1/1 / ip address 10.0.1.1/30", ("interface.address",)),
    ("+ interface Ethernet1/1 / no switchport", ("interface.l2",)),
    # Logins, and what a feature switches on or off.
    ("- username holddown password 5 $5$abc role network-admin", ("lockout.aaa",)),
    ("+ no username holddown", ("lockout.aaa",)),
    ("+ role name ops / rule 1 permit read", ("lockout.aaa",)),
    ("+ feature tacacs+", ("lockout.aaa",)),
    ("+ aaa authentication login default group tacacs+", ("lockout.aaa",)),
    ("+ line vty / access-class MGMT in", ("lockout.access",)),
    ("+ feature nxapi", ("lockout.access",)),
    ("- feature netconf", ("lockout.access",)),
    ("+ feature bash-shell", ("lockout.access",)),
    ("+ ssh login-attempts 1", ("lockout.access",)),
    ("+ snmp-server community public group network-admin", ("lockout.access",)),
    ("+ snmp-server location rack 4", ("system.snmp",)),
    ("+ ip access-list MGMT / 10 deny ip any any", ("lockout.filter",)),
    ("+ interface Ethernet1/1 / ip access-group MGMT in", ("lockout.filter", "other")),
    ("+ control-plane / service-policy input copp-strict", ("lockout.filter",)),
    ("+ copp profile strict", ("lockout.filter",)),
    # What runs later by itself. The scheduler is also what holds a timed commit's rollback.
    ("- feature scheduler", ("lockout.automation",)),
    ("- scheduler schedule name holddown", ("lockout.automation",)),
    ("+ scheduler job name x / reload", ("lockout.automation",)),
    ("+ event manager applet X / action 1 cli reload", ("lockout.automation",)),
    ("+ cli alias name wr copy running-config startup-config", ("lockout.automation",)),
    ("+ boot nxos bootflash:/other.bin", ("lockout.automation",)),
    # Routing.
    ("+ ip route 10.9.0.0/16 10.0.1.2", ("routing.static",)),
    ("+ feature ospf", ("routing.igp",)),
    ("+ router ospf 1 / router-id 10.255.0.51", ("routing.igp",)),
    ("+ interface Ethernet1/1 / ip router ospf 1 area 0.0.0.0", ("routing.igp",)),
    ("+ route-map EXPORT permit 10 / set metric 5", ("routing.policy",)),
    ("+ ip prefix-list LO0 seq 5 permit 10.255.0.51/32", ("routing.policy",)),
    ("+ hostname x", ("system.name",)),
    ("+ ntp server 192.0.2.123", ("system.time",)),
    ("+ logging server 192.0.2.124", ("system.logging",)),
    # A line in the mode above, when the mode it is written under does not know it.
    ("+ interface Ethernet1/1 / no username holddown", ("lockout.aaa", "other")),
    ("+ router bgp 65051 / no feature ssh", ("bgp", "lockout.access")),
    ("+ interface Ethernet1/1 / description x / shutdown", ("other",)),
    # What the rules do not know needs an approval.
    ("+ feature interface-vlan", ("other",)),
    ("+ system jumbomtu 9000", ("other",)),
    ("+ interface loopback5", ("other",)),
    (BGP_DIFF + "\n" + DESC_DIFF, ("bgp", "description")),
    ("a line in a format this parser has never seen", ("other",)),
    ("", ()),
])
def test_findings(diff, expected):
    assert NXOS.findings(diff) == expected


def test_an_inventory_names_the_management_interface():
    diff = "+ interface Ethernet1/1 / description x"
    assert NXOS.findings(diff, mgmt=("Ethernet1/1",)) == ("lockout.mgmt",)
    assert NXOS.findings("+ interface mgmt0 / description x", mgmt=("Ethernet1/1",)) == (
        "description",)


@pytest.mark.parametrize("tool,args,session,decision,rule", [
    ("get_config", {"router_name": "nx1"}, Session(), "allow", "read"),
    ("execute_command", {"router_name": "nx1", "command": "show version"}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "nx1", "command": "show ip bgp summary"}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "nx1", "command": "clear ip bgp *"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "nx1", "command": "reload"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "nx1", "command": "rollback running-config checkpoint x"}, Session(), "deny", "command-not-allowed"),
    # NX-OS runs what follows a ';' as a second command (seen on 10.4(2): `show clock ;
    # show hostname` printed both), and writes a command's output to a file with '>'.
    ("execute_command", {"router_name": "nx1", "command": "show clock ; reload"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "nx1", "command": "show version > bootflash:x"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "nx1", "command": "show version | vsh"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "nx1", "command": "show ?"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "nx1", "command": "show clock\rreload"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "nx1", "command": "show tech-support"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "nx1", "command": "show tech"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "nx1", "command": "show system internal sysmgr state"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "nx1", "command": "show interface Ethernet1/1"}, Session(), "allow", "show-command"),
    ("made_up_tool", {}, Session(), "deny", "unknown-tool"),
    # lab
    (TOOL, commit("nx2", BGP), Session(), "allow", "lab"),
    # production
    (TOOL, commit("nx1", BGP, dry_run=True), Session(), "allow", "dry-run"),
    (TOOL, commit("nx1", BGP), Session(), "deny", "plan-first"),
    (TOOL, commit("nx1", BGP, confirm_timeout_mins=2), planned("nx1", BGP, BGP_DIFF), "ask", "approval-required"),
    (TOOL, commit("nx1", BGP), planned("nx1", BGP, BGP_DIFF), "deny", "rollback-not-armed"),
    (TOOL, commit("nx1", DESC, confirm_timeout_mins=2), planned("nx1", DESC, DESC_DIFF), "allow", "allowlisted-change"),
    (TOOL, commit("nx1", SSH, confirm_timeout_mins=2), planned("nx1", SSH, SSH_DIFF), "deny", "deny-finding"),
    # NX-OS runs an exec command from configuration mode as it stands, with no `do` (seen
    # on 10.4(2): `echo` and `show clock` ran from `configure terminal`, and `checkpoint`
    # from a scheduler mode). Such a line would act without showing in the change list.
    (TOOL, commit("nx1", DESC + "\nreload", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx1", DESC + "\n  copy running-config startup-config", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx1", DESC + "\nrollback running-config checkpoint x", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx1", DESC + "\nroll running-config checkpoint x", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx1", DESC + "\nwr erase", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx1", DESC + "\nend\nreload", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx1", DESC + "\ncommit", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx1", DESC + "\nrun bash", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx1", DESC + "\nssh 192.0.2.1", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx1", DESC + " ; reload", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx1", "interface Ethernet1/1\n  description ?", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx2", "banner motd ^\nreload\n^"), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx1", DESC + "\x1a", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("nx1", DESC, dry_run="false"), Session(), "deny", "bad-argument"),
])
def test_decide(tool, args, session, decision, rule):
    verdict = pol.decide(POLICY, session, tool, args)
    assert (verdict.decision, verdict.rule) == (decision, rule)


def test_configuration_that_only_looks_like_an_exec_command_is_accepted():
    for text in ("route-map EXPORT permit 10\n  set metric 5",
                 "monitor session 1\n  source interface Ethernet1/1",
                 "router bgp 65051\n  neighbor 10.0.1.2\n    update-source loopback0",
                 "interface Ethernet1/1\n  no shutdown\n  load-interval 30",
                 "ssh login-attempts 5", "no ssh key rsa", "clock timezone UTC 0 0",
                 "copp profile strict", "interface Ethernet1/1\n  shutdown",
                 "snmp-server enable traps bgp", "system jumbomtu 9000"):
        assert NXOS.config_problem(text) == "", text


RUNNING = """\
!Command: show running-config
!Running configuration last done at: Mon Dec 28 20:03:03 2026
!Time: Mon Dec 28 20:10:11 2026

version 10.4(2) Bios:version
hostname nx1
feature scheduler
feature bgp

interface Ethernet1/1
  no switchport
  description to nx2
  ip address 10.0.1.1/30
  no shutdown

router bgp 65051
  router-id 10.255.0.51
  neighbor 10.0.1.2
    remote-as 65052
    address-family ipv4 unicast
"""


@pytest.fixture(scope="module")
def server():
    """The lab server's change list, the text the classifier is given on a real dry run."""
    pytest.importorskip("netmiko")
    return importlib.import_module("holddown.servers.nxos")


@pytest.mark.parametrize("config,expected", [
    (BGP, ["+ router bgp 65051 / neighbor 10.0.1.2 / shutdown"]),
    (DESC, []),                                        # already there
    ("interface Ethernet1/1\n  description new", ["+ interface Ethernet1/1 / description new"]),
    ("interface Ethernet1/1\n  no description", ["- interface Ethernet1/1 / description"]),
    ("no router bgp 65051", ["- router bgp 65051"]),
    ("no feature bgp", ["- feature bgp"]),
    ("router bgp 65051\n  neighbor 10.0.1.6\n    remote-as 65053",
     ["+ router bgp 65051 / neighbor 10.0.1.6",
      "+ router bgp 65051 / neighbor 10.0.1.6 / remote-as 65053"]),
])
def test_the_servers_change_list(server, config, expected):
    assert server.changes(config, RUNNING) == expected


def test_the_server_refuses_what_the_adapter_refuses(server):
    for text in ("reload", "end", "copy running-config startup-config", "show clock ; reload"):
        assert NXOS.config_problem(text)
        with pytest.raises(ValueError):
            server._config_paths(text)


def test_the_server_reads_back_what_a_commit_changed(server):
    after = RUNNING.replace("description to nx2", "description new").replace(
        "!Time: Mon Dec 28 20:10:11 2026", "!Time: Mon Dec 28 20:12:40 2026")
    assert server.changed(RUNNING, after) == [
        "- interface Ethernet1/1 / description to nx2",
        "+ interface Ethernet1/1 / description new"]


# The VLANs of nx1 as NX-OS 10.6(4) printed them before and after `vlan 300` with a name.
VLANS_BEFORE = "vlan 1\n\nvrf context management\n"
VLANS_AFTER = "vlan 1,300\nvlan 300\n  name CUST-HDTEST\n\nvrf context management\n"


def test_the_list_of_vlans_is_read_as_its_vlans(server):
    # The commit of a new VLAN shows what its dry run showed, and nothing about VLAN 1.
    named = "vlan 300\n  name CUST-HDTEST"
    diff = ["+ vlan 300", "+ vlan 300 / name CUST-HDTEST"]
    assert server.changes(named, VLANS_BEFORE) == diff
    assert server.changed(VLANS_BEFORE, VLANS_AFTER) == diff
    assert server.changes(named, VLANS_AFTER) == []
    assert server.changed(VLANS_AFTER, VLANS_BEFORE) == ["- vlan 300",
                                                         "- vlan 300 / name CUST-HDTEST"]
    assert "interface.l2.vlan.change" not in NXOS.findings("\n".join(diff))


def test_vlans_without_a_name_are_only_in_the_list(server):
    after = VLANS_BEFORE.replace("vlan 1\n", "vlan 1,300-302\n")
    added = ["+ vlan 300", "+ vlan 301", "+ vlan 302"]
    assert server.changes("vlan 300-302", VLANS_BEFORE) == added
    assert server.changed(VLANS_BEFORE, after) == added
    assert server.changes("vlan 301", after) == []
    assert server.changes("no vlan 300-301", after) == ["- vlan 300", "- vlan 301"]


class FakeSwitch:
    """A switch that answers the scheduler commands as NX-OS 10.4(2) did, and records what
    it was sent."""
    schedule = ""
    sent = []

    def __init__(self, name):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def run(self, command, wait=60):
        self.sent.append(command)
        if command == "show scheduler schedule":
            return self.schedule
        return RUNNING if command == "show running-config" else ""


PENDING = """\
Schedule Name       : holddown
--------------------------
User Name           : holddown
Schedule Type       : Run once on Mon Dec 28 19:52:00 2026
Last Execution Time : Yet to be executed
-----------------------------------------------
     Job Name            Last Execution Status
-----------------------------------------------
holddown                              -NA-
==============================================================================
"""


@pytest.fixture
def switch(server, monkeypatch):
    fake = type("Switch", (FakeSwitch, server.Switch), {"sent": [], "schedule": ""})
    monkeypatch.setattr(server, "Switch", fake)
    return fake


def test_a_second_commit_waits_for_the_pending_one(server, switch):
    switch.schedule = PENDING
    reply = server.load_and_commit_config("nx1", DESC, confirm_timeout_mins=2)
    assert reply.startswith("Error on nx1: a timed commit is pending")
    assert not any(line.startswith(("configure", "checkpoint")) for line in switch.sent)


def test_a_confirm_without_a_pending_commit_is_an_error(server, switch, tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDDOWN_NXOS_STATE", str(tmp_path))
    assert server.confirm_commit("nx1") == (
        "Error on nx1: nothing to confirm. No timed commit is pending.")
    assert "copy running-config startup-config" not in switch.sent


def test_a_rollback_that_has_run_is_told_apart(server, switch, tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDDOWN_NXOS_STATE", str(tmp_path))
    switch.schedule = PENDING.replace("Yet to be executed", "Mon Dec 28 19:52:00 2026")
    reply = server.confirm_commit("nx1")
    assert "The timer ran out" in reply
    assert "no scheduler schedule name holddown" in switch.sent
    assert "copy running-config startup-config" not in switch.sent


# `show ip bgp summary` as nx1 (NX-OS 10.4(2)) printed it, with a second neighbour that
# was not reachable.
SUMMARY = """\
BGP summary information for VRF default, address family IPv4 Unicast
BGP router identifier 10.255.0.51, local AS number 65051
BGP table version is 4, IPv4 Unicast config peers 2, capable peers 1
2 network entries and 2 paths using 584 bytes of memory
BGP attribute entries [2/736], BGP AS path entries [1/6]
BGP community entries [0/0], BGP clusterlist entries [0/0]

Neighbor        V    AS    MsgRcvd    MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
10.0.1.2        4 65052          7          6        4    0    0 00:00:18 1
192.0.2.99      4 65099          0          0        0    0    0 00:00:08 Idle
"""


def test_bgp_states():
    assert NXOS.bgp_states(SUMMARY) == {"10.0.1.2": True, "192.0.2.99": False}
    assert NXOS.bgp_states("% Invalid command") is None


@pytest.mark.parametrize("diff,expect,wide", [
    ("+ router bgp 65051 / neighbor 10.0.1.2 / shutdown", {"10.0.1.2": "down"}, False),
    ("- router bgp 65051 / neighbor 10.0.1.2 / shutdown", {"10.0.1.2": "up"}, False),
    ("+ router bgp 65051 / neighbor 10.0.1.2 / no shutdown", {"10.0.1.2": "up"}, False),
    ("- router bgp 65051 / neighbor 10.0.1.2", {"10.0.1.2": "down"}, False),
    ("- router bgp 65051 / neighbor 10.0.1.2 / remote-as 65052", {"10.0.1.2": "down"}, False),
    ("+ router bgp 65051 / neighbor 10.0.1.6\n+ router bgp 65051 / neighbor 10.0.1.6 / remote-as 65053",
     {"10.0.1.6": "up"}, False),
    ("+ router bgp 65051 / neighbor 10.0.1.6 remote-as 65053", {"10.0.1.6": "up"}, False),
    ("+ router bgp 65051 / neighbor 10.0.1.2 / password 3 x", {"10.0.1.2": "up"}, False),
    ("+ router bgp 65051 / neighbor 10.0.1.2 / address-family ipv4 unicast / route-map X in",
     {"10.0.1.2": "any"}, False),
    ("+ router bgp 65051 / vrf RED / neighbor 10.9.9.2 / shutdown", {"10.9.9.2@RED": "down"}, False),
    ("- router bgp 65051 / vrf RED", {}, True),
    ("+ router bgp 65051 / template peer SPINES / shutdown", {}, True),
    ("+ router bgp 65051 / neighbor 10.0.0.0/24 / remote-as 65053", {}, True),
    ("- router bgp 65051", {}, True),
    ("+ router bgp 65051 / router-id 10.255.0.51", {}, False),
    ("+ interface Ethernet1/1 / description x", {}, False),
])
def test_bgp_expect(diff, expect, wide):
    assert NXOS.bgp_expect(diff) == (expect, wide)


# The outputs below are nx1's, NX-OS 10.4(2), with the 61 unused ports cut from the first.
BRIEF = """\

--------------------------------------------------------------------------------
Port   VRF          Status IP Address                              Speed    MTU
--------------------------------------------------------------------------------
mgmt0  --           up     192.168.15.51                           1000    1500    
--------------------------------------------------------------------------------
Ethernet        VLAN    Type Mode   Status  Reason                 Speed     Port
Interface                                                                    Ch #
--------------------------------------------------------------------------------
Eth1/1          --      eth  routed up      none                     1000(D) --
Eth1/2          1       eth  access down    Link not connected       auto(D) --

--------------------------------------------------------------------------------
Interface     Status     Description
--------------------------------------------------------------------------------
Lo0           up         --
"""
ROUTES = """\
IP Route Table for VRF "default"
Total number of routes: 10
Total number of paths:  12

Unicast paths:
Best paths per protocol:      Backup paths per protocol:
  am             : 1            ospf-1         : 1
  local          : 2     
  direct         : 2     
  broadcast      : 5     
  bgp-65051      : 1     

Number of routes per mask-length:
  /8 : 1       /30: 1       /32: 8       


IP Route Table for VRF "management"
Total number of routes: 8
Total number of paths:  8

Unicast paths:
Best paths per protocol:      Backup paths per protocol:
  am             : 1            None
  local          : 1     
  direct         : 1     
  broadcast      : 5     
"""
ROUTE = """\
IP Route Table for VRF "default"
'*' denotes best ucast next-hop
'**' denotes best mcast next-hop
'[x/y]' denotes [preference/metric]
'%<string>' in via output denotes VRF <string>

10.255.0.52/32, ubest/mbest: 1/0
    *via 10.0.1.2, [20/0], 00:03:23, bgp-65051, external, tag 65052
"""
OSPF = """\
 OSPF Process ID 1 VRF default
 Total number of neighbors: 1
 Neighbor ID     Pri State            Up Time  Address         Interface
 10.255.0.52       1 FULL/ -          00:00:49 10.0.1.2        Eth1/1 
"""
PING = """\
PING 10.0.1.2 (10.0.1.2): 56 data bytes
64 bytes from 10.0.1.2: icmp_seq=0 ttl=254 time=1.35 ms

--- 10.0.1.2 ping statistics ---
5 packets transmitted, 5 packets received, 0.00% packet loss
round-trip min/avg/max = 0.807/0.945/1.35 ms
"""
NO_PING = """\
PING 192.0.2.77 (192.0.2.77): 56 data bytes
ping: sendto 192.0.2.77 64 chars, No route to host
Request 0 timed out

--- 192.0.2.77 ping statistics ---
2 packets transmitted, 0 packets received, 100.00% packet loss
"""
INTERFACE = """\
Ethernet1/1 is up
admin state is up, Dedicated Interface
  Description: to nx2
  Load-Interval #1: 30 seconds
    30 seconds input rate 280 bits/sec, 0 packets/sec
    30 seconds output rate 208 bits/sec, 0 packets/sec
    input rate 280 bps, 0 pps; output rate 208 bps, 0 pps
  Load-Interval #2: 5 minute (300 seconds)
    300 seconds input rate 136 bits/sec, 0 packets/sec
    300 seconds output rate 144 bits/sec, 0 packets/sec
    input rate 136 bps, 0 pps; output rate 144 bps, 0 pps
  RX
    44 input packets  5071 bytes
    0 runts  0 giants  0 CRC  0 no buffer
    2 input error  0 short frame  0 overrun   0 underrun  0 ignored
  TX
    45 output packets  5107 bytes
    1 output error  0 collision  0 deferred  0 late collision
"""


def test_the_baseline_reads_what_the_switch_prints():
    kinds = NXOS.baseline
    assert kinds["interfaces"][1](BRIEF) == {
        "mgmt0": True, "Ethernet1/1": True, "Ethernet1/2": False, "loopback0": True}
    assert kinds["interfaces"][1]("% Invalid command") is None
    # Without the routes per ARP entry and the subnets' broadcast addresses.
    assert kinds["routes"][1](ROUTES) == {"default": 5, "management": 2}
    assert kinds["routes"][1]("% Invalid command") is None
    assert kinds["ospf"][1](OSPF) == {"10.0.1.2": True}
    # A switch without `feature ospf` does not know the command: no neighbours.
    assert kinds["ospf"][1]("           ^\n% Invalid command at '^' marker.") == {}
    assert NXOS.ospf_full[1](OSPF) == {"10.255.0.52": True, "10.0.1.2": True}


def test_a_route_and_a_ping():
    from holddown import adapters
    command, parse = NXOS.route
    assert command("10.255.0.52/32") == "show ip route 10.255.0.52/32"
    assert parse(ROUTE, "10.255.0.52/32") == ["10.0.1.2"]
    assert parse(ROUTE.split("\n10.255")[0] + "\nRoute not found\n", "10.99.0.0/16") is False
    assert parse("% Invalid command", "10.99.0.0/16") is None
    assert NXOS.ping("10.0.1.2", "") == "ping 10.0.1.2 count 5 timeout 1"
    assert NXOS.ping("10.0.1.2", "10.255.0.51").endswith("source 10.255.0.51")
    assert adapters.ping_answered(PING) is True
    assert adapters.ping_answered(NO_PING) is False


def test_an_interfaces_counters():
    command, parse = NXOS.counters
    assert command("Ethernet1/1") == "show interface Ethernet1/1"
    assert parse(INTERFACE, "Ethernet1/1") == {"errors": 3, "in_bps": 136, "out_bps": 144}
    assert parse(INTERFACE, "Ethernet1/2") is None
