"""The adapter for Junos through the lab's NETCONF server: its change classifier and the
rules applied through it."""
from pathlib import Path

import pytest

from holddown import policy as pol
from holddown.state import Plan, Session

LAB = Path(__file__).parents[1] / "lab"
POLICY = pol.load(LAB / "junos-netconf" / "policy.yaml")
JN = POLICY.adapter
TOOL = "load_and_commit_config"
DESC = 'set interfaces ge-0/0/0 description "to vsrx1"'
DESC_DIFF = "+ interfaces interface[ge-0/0/0] description = to vsrx1"
SHUT = "set protocols bgp group EBGP neighbor 10.0.1.1 shutdown"
SHUT_DIFF = "+ protocols bgp group[EBGP] neighbor[10.0.1.1] shutdown"
TELNET = "set system services telnet"
TELNET_DIFF = "+ system services telnet"


@pytest.mark.parametrize("diff,expected", [
    (DESC_DIFF, ("description",)),
    ("+ interfaces interface[ge-0/0/0] unit[0] description = x", ("description",)),
    ("+ interfaces interface[ge-0/0/0] description = x (inactive)", ("description",)),
    (SHUT_DIFF, ("bgp",)),
    (TELNET_DIFF, ("lockout.access",)),
    ("+ system services ssh inactive", ("lockout.access",)),
    ("- system login user[alice] name = alice", ("lockout.aaa",)),
    ("+ system root-authentication encrypted-password = x", ("lockout.aaa",)),
    ("+ system host-name = other", ("system.name",)),
    ("+ system servicesx = 1", ("other",)),
    # The management port and the loopback, whatever is changed on them.
    ("+ interfaces interface[fxp0] description = x", ("lockout.mgmt",)),
    ("+ interfaces interface[lo0] unit[0] family inet filter input filter-name = F",
     ("lockout.mgmt",)),
    ("+ interfaces interface[fxp00] description = x", ("description",)),
    ("+ interfaces interface-range[R] member[ge-0/0/*] name = ge-0/0/*",
     ("lockout.mgmt",)),
    # Switched off, and what is in it was not read: all an interface can hold.
    ("+ interfaces interface[ge-0/0/0] inactive",
     ("description", "interface.address", "interface.admin", "interface.l2",
      "interface.physical", "other")),
    ("+ interfaces interface[ge-0/0/0] unit[0] family inet address[10.0.9.1/30] name = 10.0.9.1/30",
     ("interface.address",)),
    ("+ firewall family inet filter[F] term[a] then accept", ("lockout.filter",)),
    ("+ firewall inactive", ("lockout.filter",)),
    ("+ security zones security-zone[trust] host-inbound-traffic system-services[ssh] name = ssh",
     ("lockout.filter",)),
    ("+ security policies policy[trust,untrust] policy[p] name = p", ("other",)),
    # A security policy for traffic to the router itself, a filter where it is applied on
    # any family or on the forwarding table, and the management port or the loopback's
    # first unit taken into a routing instance.
    ("+ security policies policy[trust,junos-host] policy[p] name = p", ("lockout.filter",)),
    ("- security policies policy[trust,junos-host] policy[p] then permit", ("lockout.filter",)),
    ("+ groups[G] security policies policy[untrust,junos-host] policy[p] name = p",
     ("lockout.filter",)),
    ("+ interfaces interface[ge-0/0/1] unit[0] family inet filter input filter-name = X",
     ("lockout.filter",)),
    ("- interfaces interface[ge-0/0/1] unit[0] family inet6 filter input-list = X",
     ("lockout.filter",)),
    ("+ forwarding-options family inet filter input = X", ("lockout.filter",)),
    ("+ routing-instances instance[CUST] forwarding-options family inet filter input = X",
     ("lockout.filter",)),
    ("+ routing-instances instance[CUST] interface[fxp0.0] name = fxp0.0", ("lockout.mgmt",)),
    ("+ routing-instances instance[CUST] interface[lo0.0] name = lo0.0", ("lockout.mgmt",)),
    ("+ routing-instances instance[CUST] interface[lo0.1] name = lo0.1", ("routing.instance",)),
    ("+ routing-instances instance[CUST] interface[ge-0/0/1.0] name = ge-0/0/1.0",
     ("routing.instance",)),
    ("+ event-options policy[p] name = p", ("lockout.automation",)),
    ("+ access profile[p] name = p", ("lockout.aaa",)),
    ("+ routing-instances instance[mgmt_junos] description = x", ("lockout.mgmt",)),
    ("+ routing-instances instance[CUST] instance-type = vrf", ("routing.instance",)),
    ("+ routing-options static route[10.77.0.0/16] discard", ("routing.static",)),
    ("+ policy-options policy-statement[P] name = P", ("routing.policy",)),
    ("+ protocols ospf area[0.0.0.0] interface[ge-0/0/0.0] name = ge-0/0/0.0", ("routing.igp",)),
    ("+ protocols lldp interface[all] name = all", ("system.discovery",)),
    # A group's statements are judged as what they become where the group is applied.
    ("+ groups[G] name = G", ("other",)),
    ("+ groups[G] system services telnet", ("lockout.access",)),
    ("+ groups[a b] system services telnet", ("lockout.access",)),
    ("+ groups[G] interfaces interface[<*>] description = x", ("lockout.mgmt",)),
    ("+ groups[G] interfaces interface[<ge-*>] description = x", ("lockout.mgmt",)),
    ("+ groups[G] interfaces interface[ge-0/0/0] description = x", ("description",)),
    ("+ groups[G] routing-instances instance[mgmt_junos] description = x", ("lockout.mgmt",)),
    ("+ apply-groups = G", ("other",)),
    # A key or a value is never read as part of the path.
    ("+ interfaces interface[x\\] description = y] mtu = 9000", ("interface.physical",)),
    ("+ system host-name = x system services telnet", ("system.name",)),
    ("+ logical-systems[L] system services telnet", ("other",)),
    (SHUT_DIFF + "\n" + DESC_DIFF, ("bgp", "description")),
    ("a line in a format this parser has never seen", ("other",)),
    ("", ()),
])
def test_findings(diff, expected):
    assert JN.findings(diff) == expected


def test_management_interfaces_from_an_inventory():
    line = "+ interfaces interface[ge-0/0/1] description = x"
    assert JN.findings(line) == ("description",)
    assert JN.findings(line, ("ge-0/0/1",)) == ("lockout.mgmt",)
    assert JN.findings(line.replace("ge-0/0/1", "fxp0"), ("ge-0/0/1",)) == ("lockout.mgmt",)


def commit(router, text, **extra):
    return {"router_name": router, "config_text": text, **extra}


def planned(router, text, diff):
    session = Session()
    digest = pol.change_hash(JN, router, commit(router, text))
    session.plans[digest] = Plan(router, diff, JN.findings(diff), text)
    return session


BOTH = ["vsrx1", "vsrx2"]


@pytest.mark.parametrize("tool,args,session,decision,rule", [
    ("get_config", {"router_name": "vsrx1"}, None, "allow", "read"),
    ("execute_command_batch", {"router_names": BOTH, "command": "show bgp summary"}, None,
     "allow", "show-command"),
    ("execute_command_batch", {"router_names": BOTH, "command": "request system reboot"}, None,
     "deny", "command-not-allowed"),
    ("execute_command_batch", {"router_names": BOTH, "command": "show bgp summary | match x"}, None,
     "deny", "command-not-allowed"),
    ("get_facts", {"router_name": "vsrx1"}, None, "allow", "read"),
    ("get_state", {"router_name": "vsrx1", "filter_xml": "<x/>"}, None, "deny", "unknown-tool"),
    ("execute_command", {"router_name": "vsrx1", "command": "show bgp summary"}, None,
     "allow", "show-command"),
    # The server takes no pipe: it filters the output itself, with arguments of the tool.
    ("execute_command", {"router_name": "vsrx1", "command": "show bgp summary | match Establ"},
     None, "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "vsrx1",
                         "command": "show configuration interfaces | display set"},
     None, "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "vsrx1", "command": "show bgp summary",
                         "include": "establ", "count": True},
     None, "allow", "show-command"),
    ("execute_command", {"router_name": "vsrx1", "command": "show version | save /var/tmp/x"},
     None, "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "vsrx1", "command": "clear bgp neighbor all"}, None,
     "deny", "command-not-allowed"),
    # Plan first, on every router.
    (TOOL, commit("vsrx2", SHUT), None, "deny", "plan-first"),
    (TOOL, commit("vsrx1", DESC), None, "deny", "plan-first"),
    (TOOL, commit("vsrx1", DESC, dry_run=True), None, "allow", "dry-run"),
    (TOOL, commit("vsrx1", DESC), planned("vsrx1", DESC, DESC_DIFF), "deny",
     "rollback-not-armed"),
    (TOOL, commit("vsrx1", DESC, confirm_timeout_secs=120), planned("vsrx1", DESC, DESC_DIFF),
     "allow", "allowlisted-change"),
    (TOOL, commit("vsrx1", SHUT, confirm_timeout_secs=120), planned("vsrx1", SHUT, SHUT_DIFF),
     "ask", "approval-required"),
    (TOOL, commit("vsrx1", TELNET, confirm_timeout_secs=120),
     planned("vsrx1", TELNET, TELNET_DIFF), "deny", "deny-finding"),
])
def test_decide(tool, args, session, decision, rule):
    verdict = pol.decide(POLICY, session or Session(), tool, args)
    assert (verdict.decision, verdict.rule) == (decision, rule)


NB = "protocols bgp group[EBGP] neighbor[10.0.1.1]"


@pytest.mark.parametrize("diff,expect,wide", [
    (f"+ {NB} shutdown", {"10.0.1.1": "down"}, False),
    (f"- {NB} shutdown", {"10.0.1.1": "up"}, False),
    (f"+ {NB} inactive", {"10.0.1.1": "down"}, False),
    (f"- {NB} inactive", {"10.0.1.1": "up"}, False),
    (f"- {NB} name = 10.0.1.1\n- {NB} description = to-peer", {"10.0.1.1": "down"}, False),
    (f"+ {NB} name = 10.0.1.1", {"10.0.1.1": "up"}, False),
    (f"- {NB} description = a\n+ {NB} description = b", {"10.0.1.1": "up"}, False),
    (f"+ {NB} family inet unicast inactive", {"10.0.1.1": "up"}, False),
    # BGP as a whole or a group: sessions go down that the change list does not name.
    ("+ protocols bgp group[EBGP] shutdown", {}, True),
    ("+ protocols bgp group[EBGP] inactive", {}, True),
    ("- protocols bgp group[EBGP] shutdown", {}, False),
    ("+ protocols bgp shutdown", {}, True),
    ("+ protocols inactive", {}, True),
    (f"- protocols bgp group[EBGP] name = EBGP\n- {NB} name = 10.0.1.1",
     {"10.0.1.1": "down"}, True),
    ("+ protocols bgp group[EBGP] peer-as = 65009", {}, False),
    (DESC_DIFF, {}, False),
])
def test_what_a_change_means_for_each_bgp_neighbour(diff, expect, wide):
    assert JN.bgp_expect(diff) == (expect, wide)


def test_the_server_takes_the_arguments_the_adapter_names():
    import inspect
    server = pytest.importorskip("multivendor_netconf_mcp.server")
    wanted = {JN.router, JN.config, JN.dry_run, JN.timer, JN.comment}
    assert wanted <= set(inspect.signature(server.load_and_commit_config).parameters)
    assert {JN.router, JN.command} <= set(inspect.signature(server.execute_command).parameters)


def test_the_server_refuses_the_pipes_the_adapter_refuses():
    filters = pytest.importorskip("multivendor_netconf_mcp.filters")
    for command in ("show bgp summary | match Establ", "show configuration | display set"):
        assert filters.piped(command) and not pol.command_allowed(POLICY, command)
    assert not filters.piped("show bgp summary") and pol.command_allowed(POLICY, "show bgp summary")


def test_the_prefix_lists_a_change_list_changes_and_the_instance_of_a_named_port():
    from holddown.adapters import junos
    diff = ("- policy-options prefix-list[MGMT] prefix-list-item[10.0.0.0/8] name = 10.0.0.0/8\n"
            "+ groups[G] policy-options prefix-list[IN-GROUP] name = IN-GROUP\n"
            "+ policy-options policy-statement[P] term[a] from prefix-list[USED] name = USED\n"
            "+ interfaces interface[ge-0/0/0] description = prefix-list[X]")
    changed, guarding, command = JN.filter_lists
    assert changed(diff) == {"MGMT", "IN-GROUP"}
    assert guarding is junos.guarding_lists and command == junos.INHERITED
    taken = "+ routing-instances instance[CUST] interface[irb.10] name = irb.10"
    assert JN.findings(taken, ["irb.10"]) == ("lockout.mgmt",)
    assert JN.findings(taken, ["irb.100"]) == ("routing.instance",)
