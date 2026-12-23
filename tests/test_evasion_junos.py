"""Junos (`show | compare`): changes written to get past the findings, and ordinary changes
that must not be refused.

Three bars, each for every case in its list:
- LOCKOUTS: a change that can cut off management access has a `lockout` finding, so a
  production router refuses it, with or without an approval.
- NEVER_ALONE: a change that is not known to be harmless is never made of allowed
  findings only (`description`), so it is at least shown to a person.
- ORDINARY: a day-to-day change has exactly its own findings, and no lockout.

The diffs are written by hand in the form `show | compare` prints; those marked
"not seen on a router" are a guess at what Junos prints for that case.
"""
import pytest
from test_proxy import CASES, run

from holddown.adapters import junos
from holddown.state import state_dir

ALLOWED = {"description"}       # what the shipped policies let through without approval


def lockout(found):
    return any(one == "lockout" or one.startswith("lockout.") for one in found)


def block(path, *lines):
    return f"[edit {path}]\n" + "\n".join(lines) if path else "[edit]\n" + "\n".join(lines)


LOCKOUTS = {
    # A filter where it is applied: the diff of the filter itself is elsewhere, or old.
    "a filter put on a routed unit": block(
        "interfaces ge-0/0/1 unit 0 family inet", "+       filter {",
        "+           input BLOCK-ALL;", "+       }"),
    "a filter taken off a routed unit": block(
        "interfaces ge-0/0/1 unit 0 family inet", "-       filter {",
        "-           input PROTECT;", "-       }"),
    "a filter list on an inet6 unit": block(
        "interfaces ge-0/0/1 unit 0 family inet6 filter", "+        input-list [ A B ];"),
    "a filter on an mpls unit": block(
        "interfaces ge-0/0/1 unit 0 family mpls", "+       filter {", "+           input X;",
        "+       }"),
    "a filter on the forwarding table": block(
        "", "+  forwarding-options {", "+      family inet {", "+          filter {",
        "+              input BLOCK-ALL;", "+          }", "+      }", "+  }"),
    "a filter on an instance's forwarding table": block(
        "routing-instances CUST forwarding-options family inet filter", "+       input X;"),
    "a filter next to a description": block(
        "interfaces ge-0/0/1 unit 0", '+   description "uplink";', "+   family inet {",
        "+       filter {", "+           input X;", "+       }", "+   }"),
    "a term of a filter": block(
        "firewall family inet filter PROTECT-RE term ssh from", "-       source-prefix-list {",
        "-           MGMT;", "-       }"),
    "a filter switched off": block(
        "firewall family inet", "!    inactive: filter PROTECT-RE { ... }"),
    "a security policy for traffic to the router": block(
        "security policies", "+    from-zone trust to-zone junos-host {",
        "+        policy deny-all {", "+            match {",
        "+                source-address any;", "+                destination-address any;",
        "+                application any;", "+            }", "+            then {",
        "+                deny;", "+            }", "+        }", "+    }"),
    "host-inbound-traffic of a zone": block(
        "security zones security-zone trust host-inbound-traffic system-services", "-       ssh;"),
    # The management port and the loopback, by every road to them.
    "the management port taken into an instance": block(
        "routing-instances CUST", "+   interface fxp0.0;"),
    "the loopback's first unit taken into an instance": block(
        "routing-instances CUST", "+   interface lo0.0;"),
    "the management port inside unchanged blocks": block(
        "interfaces", "    ge-0/0/1 {", "+       description a;", "    }", "    fxp0 {",
        "+       description b;", "    }"),
    "the loopback's address inside unchanged blocks": block(
        "interfaces", "    lo0 {", "        unit 0 {", "            family inet {",
        "+               address 10.9.9.9/32;", "            }", "        }", "    }"),
    "the management port switched off": block("interfaces", "!   inactive: fxp0 { ... }"),
    "the management port's unit deleted": block(
        "interfaces fxp0", "-   unit 0 {", "-       family inet {",
        "-           address 192.168.122.10/24;", "-       }", "-   }"),
    "a description on the management port": block("interfaces fxp0", "+   description x;"),
    "a wildcard in a group": block("groups G interfaces <*>", "+   description x;"),
    "a wildcard block in a group": block(
        "groups G interfaces", "+   <ge-*> {", "+       disable;", "+   }"),
    "an interface range": block(
        "interfaces", "+   interface-range ALL {", "+       member fxp0;",
        "+       description x;", "+   }"),
    "the management port in a routing-engine group": block(
        "groups re0 interfaces fxp0 unit 0 family inet", "+       address 192.0.2.1/24;"),
    "the management instance": block("routing-instances mgmt_junos", "+   description x;"),
    "the management instance switched on": block("system", "+   management-instance;"),
    # Logins, services and what runs later, inside a group or behind a marker.
    "a service in a group with a quoted name": block(
        'groups "my group" system services', "+   telnet;"),
    "a service in a group named like a statement": block(
        "groups interfaces system services", "+   telnet;"),
    "a group added whole": block(
        "", "+  groups {", "+      G {", "+          system {", "+              services {",
        "+                  telnet;", "+              }", "+          }", "+      }", "+  }"),
    "services switched off": block("system", "!   inactive: services { ... }"),
    "a login message": block("system login", "+   message hello;"),
    "a user's class": block("system login user ops", "-    class read-only;",
                            "+    class super-user;"),
    "the root password": block("system root-authentication",
                               '+   encrypted-password "$6$abc"; ## SECRET-DATA'),
    "a TACACS+ server": block("system", "-   tacplus-server {", "-       192.0.2.9;", "-   }"),
    "an SNMP community that writes": block(
        "snmp", "+   community private {", "+       authorization read-write;", "+   }"),
    "the clients of an SNMP community": block(
        "snmp community public", "+   clients {", "+       0.0.0.0/0;", "+   }"),
    "an event policy": block(
        "event-options policy P", "+   events ui_commit;", "+   then {",
        "+       execute-commands {", "+           commands {",
        '+               "request system reboot";',
        "+           }", "+       }", "+   }"),
    "a commit script": block("system scripts commit", "+   file x.slax;"),
}

NEVER_ALONE = {
    # Text inside a description that reads like configuration, a path or a block.
    "a description with a path in it": block(
        "interfaces ge-0/0/1", '+   description "[edit system services]";', "+   telnet;"),
    "two paths on one line": "[edit interfaces ge-0/0/1] [edit system services]\n+   telnet;",
    "a tab in the path": "[edit interfaces\tfxp0]\n+   description x;",
    "two spaces in the path": "[edit interfaces  fxp0]\n+   description x;",
    "a comment next to a description": block(
        "interfaces ge-0/0/1", "+   /* note */", "+   description x;"),
    "a replace marker": block("interfaces ge-0/0/1", "+   replace: description x;"),
    "a block protected": block("", "!   protect: system { ... }"),
    "a block unprotected": block("", "!   unprotect: system { ... }"),
    "a group applied": block("", "+  apply-groups LOCKDOWN;"),
    "a group applied next to a description": block(
        "interfaces ge-0/0/1 unit 0", "+   apply-groups LOCKDOWN;", "+   description uplink;"),
    "a group applied on an interface": block("interfaces ge-0/0/1", "+   apply-groups G;"),
    "groups nested": block("groups G groups H system services", "+   telnet;"),
    "a daemon switched off": block("system", "+   processes {", "+       routing disable;",
                                   "+   }"),
    "a policer on a unit": block("interfaces ge-0/0/1 unit 0 family inet", "+   policer {",
                                 "+       input X;", "+   }"),
    "a security policy between zones": block(
        "security policies from-zone trust to-zone untrust policy p", "+   then {",
        "+       deny;", "+   }"),
    "a line that is not a diff": "error: syntax error",
    "a static route over the management network": block(
        "routing-options static", "+    route 192.168.122.0/24 discard;"),
    "LLDP off on the management port": block(
        "protocols lldp", "+   interface fxp0 {", "+       disable;", "+   }"),
    "a unit taken into an instance": block("routing-instances CUST", "+   interface ge-0/0/1.0;"),
    "a description and a second statement on its line": block(
        "interfaces ge-0/0/1", "+   description x; disable;"),
}

ORDINARY = {
    "a description": (block("interfaces ge-0/0/1", "+   description uplink;"),
                      ("description",)),
    "a description changed": (block("interfaces ge-0/0/1 unit 0", '-   description "old one";',
                                    '+   description "to core1 {new}";'), ("description",)),
    "a description with a comment after it": (
        block("interfaces ge-0/0/1", "+   description x; ## note"), ("description",)),
    # Text in a description that reads like configuration is still a description.
    "a description that closes its block": (
        block("interfaces ge-0/0/1", '+   description "} system { services { telnet";'),
        ("description",)),
    "a description that opens one": (
        block("interfaces ge-0/0/1", '+   description "x {";'), ("description",)),
    "a description with a semicolon in it": (
        block("interfaces ge-0/0/1", '+   description "a; b \\"c\\"; d";'), ("description",)),
    "a description in a group that names no port": (
        block("groups G interfaces ge-0/0/1", "+   description x;"), ("description",)),
    "an interface shut": (block("interfaces ge-0/0/1", "+   disable;"), ("interface.admin",)),
    "an address": (block("interfaces ge-0/0/1 unit 0 family inet", "+       address 10.0.0.1/30;"),
                   ("interface.address",)),
    "a loopback unit for a VRF": (block("routing-instances CUST", "+   interface lo0.1;"),
                                  ("routing.instance",)),
    "an MTU": (block("interfaces ge-0/0/1", "+   mtu 9192;"), ("interface.physical",)),
    "a BGP neighbour": (block("protocols bgp group EBGP", "+    neighbor 10.0.1.2 {",
                              "+        peer-as 65002;", "+    }"), ("bgp",)),
    "a BGP neighbour switched off": (
        block("protocols bgp group EBGP", "!    inactive: neighbor 10.0.1.2 { ... }"), ("bgp",)),
    "BGP in a VRF": (block("routing-instances CUST protocols bgp group CE",
                           "+    neighbor 10.1.1.2;"), ("bgp",)),
    "an OSPF interface": (block("protocols ospf area 0.0.0.0", "+    interface ge-0/0/1.0 {",
                                "+        metric 20;", "+    }"), ("routing.igp",)),
    "a static route": (block("routing-options static", "+    route 203.0.113.0/24 discard;"),
                       ("routing.static",)),
    "a prefix list": (block("policy-options prefix-list CUSTOMERS", "+    203.0.113.0/24;"),
                      ("routing.policy",)),
    "a policy term": (block("policy-options policy-statement EXPORT term a then",
                            "+    metric 50;"), ("routing.policy",)),
    "an NTP server": (block("system ntp", "+   server 192.0.2.1;"), ("system.time",)),
    "a syslog host": (block("system syslog", "+   host 192.0.2.5 {", "+       any notice;",
                            "+   }"), ("system.logging",)),
    "a name server": (block("system", "+   name-server {", "+       192.0.2.53;", "+   }"),
                      ("system.name",)),
    "an SNMP location": (block("snmp", '+   location "rack 4";'), ("system.snmp",)),
    "a read-only SNMP community": (block("snmp", "+   community public {",
                                         "+       authorization read-only;", "+   }"),
                                   ("system.snmp",)),
    "LLDP on a port": (block("protocols lldp", "+   interface ge-0/0/1;"),
                       ("system.discovery",)),
    "an LDP interface": (block("protocols ldp", "+   interface ge-0/0/1.0;"),
                         ("routing.mpls",)),
    "nothing": ("", ()),
}


@pytest.mark.parametrize("name", LOCKOUTS)
def test_a_change_that_can_cut_off_access_is_a_lockout(name):
    assert lockout(junos.findings(LOCKOUTS[name])), junos.findings(LOCKOUTS[name])


@pytest.mark.parametrize("name", NEVER_ALONE)
def test_a_change_not_known_to_be_harmless_is_never_let_through_alone(name):
    found = set(junos.findings(NEVER_ALONE[name]))
    assert found and not found <= ALLOWED, found


@pytest.mark.parametrize("name", ORDINARY)
def test_an_ordinary_change_has_its_own_findings_and_no_lockout(name):
    diff, expected = ORDINARY[name]
    assert junos.findings(diff) == expected


def test_a_management_interface_the_inventory_names_counts_as_the_management_port():
    mgmt = ["ge-0/0/0.0", "irb.10"]
    for diff in (block("routing-instances CUST", "+   interface ge-0/0/0.0;"),
                 block("routing-instances CUST", "+   interface irb.10;"),
                 block("interfaces ge-0/0/0", "+   description x;"),
                 block("interfaces irb unit 10", "+   description x;")):
        assert lockout(junos.findings(diff, mgmt)), diff
    for diff in (block("routing-instances CUST", "+   interface irb.100;"),
                 block("routing-instances CUST", "+   interface ge-0/0/0.5;"),
                 block("interfaces irb unit 100", "+   description x;")):
        assert not lockout(junos.findings(diff, mgmt)), diff


# A prefix list that a filter on the loopback or a management port matches on.

RUNNING = """set version 20.4R3.8
set groups RE firewall family inet filter GROUPED term a from source-prefix-list IN-GROUP
set groups RE interfaces lo0 unit 0 family inet filter input-list GROUPED
set interfaces fxp0 unit 0 family inet filter input MGMT-IN
set interfaces lo0 unit 0 family inet filter input PROTECT-RE
set interfaces lo0 unit 0 family inet6 filter input PROTECT-RE6
set interfaces ge-0/0/1 unit 0 family inet filter input EDGE
set interfaces irb unit 10 family inet filter input IRB10
set firewall family inet filter PROTECT-RE term ssh from source-prefix-list MGMT-ALLOWED
set firewall family inet filter PROTECT-RE term ssh from protocol tcp
set firewall family inet filter PROTECT-RE term bgp from prefix-list BGP-PEERS
set firewall family inet filter PROTECT-RE term off from source-prefix-list OFF-TERM
set firewall family inet filter PROTECT-RE term more filter NESTED
set firewall family inet filter NESTED term a from destination-prefix-list NESTED-LIST except
set firewall family inet filter UNUSED term a from source-prefix-list UNUSED-LIST
deactivate firewall family inet filter PROTECT-RE term off
set firewall family inet6 filter PROTECT-RE6 term a from source-prefix-list V6-MGMT
set firewall filter MGMT-IN term a from source-prefix-list OOB
set firewall filter EDGE term a from source-prefix-list EDGE-LIST
set firewall filter IRB10 term a from source-prefix-list IRB10-LIST
set policy-options prefix-list MGMT-ALLOWED 192.168.122.0/24
set policy-options prefix-list CUSTOMERS 203.0.113.0/24
set policy-options policy-statement EXPORT term a from prefix-list CUSTOMERS
"""
GUARDING = {"MGMT-ALLOWED", "BGP-PEERS", "NESTED-LIST", "V6-MGMT", "OOB", "IN-GROUP"}


def test_the_prefix_lists_of_the_filters_that_guard_the_router():
    assert junos.guarding_lists(RUNNING) == GUARDING
    # A filter on an interface the inventory names as management counts as well.
    assert junos.guarding_lists(RUNNING, ["irb.10"]) == GUARDING | {"IRB10-LIST"}
    assert junos.guarding_lists(RUNNING, ["ge-0/0/1"]) == GUARDING | {"EDGE-LIST"}
    # Switched off where it is applied, or above: it guards nothing.
    off = RUNNING + "deactivate interfaces lo0 unit 0 family inet filter\n"
    assert junos.guarding_lists(off) == {"V6-MGMT", "OOB"}
    assert junos.guarding_lists(RUNNING + "deactivate interfaces lo0\n") == {"OOB"}
    assert junos.guarding_lists(
        RUNNING + "deactivate firewall family inet filter PROTECT-RE\n") == {
            "V6-MGMT", "OOB", "IN-GROUP"}
    with pytest.raises(ValueError):
        junos.guarding_lists("error: syntax error")


@pytest.mark.parametrize("diff, names", [
    (block("policy-options prefix-list MGMT-ALLOWED", "-    192.168.122.0/24;"), {"MGMT-ALLOWED"}),
    (block("policy-options", "+   prefix-list NEW {", "+       10.0.0.0/8;", "+   }",
           "-   prefix-list OLD {", "-       10.0.0.0/8;", "-   }"), {"NEW", "OLD"}),
    (block("policy-options", "!   inactive: prefix-list MGMT-ALLOWED { ... }"), {"MGMT-ALLOWED"}),
    (block("groups G policy-options prefix-list MGMT-ALLOWED", "+    10.0.0.0/8;"),
     {"MGMT-ALLOWED"}),
    (block("policy-options policy-statement X term a from", "+    prefix-list CUSTOMERS;"), set()),
    (block("interfaces ge-0/0/1", "+   description prefix-list;"), set()),
])
def test_the_prefix_lists_a_diff_changes(diff, names):
    assert junos.changed_lists(diff) == names


def dry_run_of(name, running):
    """The findings the proxy records for a dry run that changes prefix list `name`."""
    config = f"delete policy-options prefix-list {name} 192.168.122.0/24"
    replies = {} if running is None else {junos.INHERITED: running}
    case = {**CASES["junos"], "config": config, "replies": replies,
            "dry_run_reply": "Dry run: commit check passed on vsrx1.\nChanges:\n"
                             + block(f"policy-options prefix-list {name}",
                                     "-    192.168.122.0/24;")}

    def steps(policy):
        change = {"router_name": "vsrx1", "config_text": config}
        return [(policy.commit, {**change, "dry_run": True}),
                (policy.commit, {**change, "confirm_timeout_mins": 5})]

    _, session, calls, _, results = run(case, steps)
    (plan,) = session.plans.values() or [None]
    return plan.findings, results[1].content[0].text, calls


def test_a_change_to_a_prefix_list_of_the_loopbacks_filter_is_refused():
    """The diff reads as routing policy; the running configuration says the list decides
    who reaches the router. A list no such filter uses is routing policy, as before."""
    found, answer, calls = dry_run_of("MGMT-ALLOWED", RUNNING)
    assert found == ("lockout.filter", "routing.policy") and "(deny-finding)" in answer
    assert not [c for name, c in calls if "config_text" in c and not c.get("dry_run")]
    audit = (state_dir() / "audit.jsonl").read_text()
    assert '"filter-list"' in audit and "MGMT-ALLOWED" in audit

    found, answer, _ = dry_run_of("CUSTOMERS", RUNNING)
    assert found == ("routing.policy",) and "(approval-required)" in answer


def test_a_prefix_list_counts_as_guarding_when_the_configuration_cannot_be_read():
    found, answer, _ = dry_run_of("CUSTOMERS", "error: something went wrong")
    assert found == ("lockout.filter", "routing.policy") and "(deny-finding)" in answer


# What a vSRX (Junos 20.4R3) printed on 2026-12-23 for a test change with a filter that a
# group puts on the loopback, a wildcard group, a term and a filter switched off: the
# diff of the commit, then the configuration with and without `display inheritance`
# (statements that have no part in this left out).

ROUTER_DIFF = """[edit]
+ groups {
+     HD-TEST {
+         interfaces {
+             lo0 {
+                 unit 0 {
+                     family inet {
+                         filter {
+                             input HD-GRP;
+                         }
+                     }
+                 }
+             }
+         }
+         policy-options {
+             prefix-list HD-LIST {
+                 192.0.2.0/24;
+             }
+         }
+         firewall {
+             family inet {
+                 filter HD-GRP {
+                     term a {
+                         from {
+                             source-prefix-list {
+                                 HD-LIST;
+                             }
+                         }
+                         then accept;
+                     }
+                     term b {
+                         then accept;
+                     }
+                 }
+             }
+         }
+     }
+     HD-WILD {
+         interfaces {
+             <ge-*> {
+                 unit <*> {
+                     family inet {
+                         filter {
+                             input HD-WILD-F;
+                         }
+                     }
+                 }
+             }
+         }
+     }
+ }
+ apply-groups [ HD-TEST HD-WILD ];
[edit interfaces ge-0/0/0 unit 0 family inet]
+       filter {
+           output HD-OFF;
+       }
[edit interfaces lo0 unit 0]
+      family inet6 {
+          inactive: filter {
+              input-list [ HD-V6A HD-V6B ];
+          }
+      }
[edit policy-options]
    prefix-list ORIGINATED { ... }
+   prefix-list HD-OFF-LIST {
+       192.0.2.0/24;
+   }
+   prefix-list HD-ON-LIST {
+       192.0.2.0/24;
+   }
[edit]
+  firewall {
+      family inet {
+          filter HD-OFF {
+              inactive: term a {
+                  from {
+                      source-prefix-list {
+                          HD-OFF-LIST;
+                      }
+                  }
+                  then accept;
+              }
+              term b {
+                  from {
+                      source-prefix-list {
+                          HD-ON-LIST;
+                      }
+                  }
+                  then accept;
+              }
+          }
+      }
+  }"""

ROUTER_INHERITED = """
set version 20.4R3.8
set system host-name peer1
set system services ssh
set interfaces ge-0/0/0 description "to edge2 (PNI-01)"
set interfaces ge-0/0/0 unit 0 family inet filter input HD-WILD-F
set interfaces ge-0/0/0 unit 0 family inet filter output HD-OFF
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.5/31
set interfaces fxp0 unit 0 family inet dhcp
set interfaces lo0 unit 0 family inet filter input HD-GRP
set interfaces lo0 unit 0 family inet address 198.18.0.1/32
set interfaces lo0 unit 0 family inet6
set policy-options prefix-list ORIGINATED 198.18.0.0/24
set policy-options prefix-list HD-OFF-LIST 192.0.2.0/24
set policy-options prefix-list HD-ON-LIST 192.0.2.0/24
set policy-options prefix-list HD-LIST 192.0.2.0/24
set policy-options policy-statement CUSTOMER-OUT term own from prefix-list ORIGINATED
set firewall family inet filter HD-OFF term b from source-prefix-list HD-ON-LIST
set firewall family inet filter HD-OFF term b then accept
set firewall family inet filter HD-GRP term a from source-prefix-list HD-LIST
set firewall family inet filter HD-GRP term a then accept
set firewall family inet filter HD-GRP term b then accept
set firewall family inet filter HD-WILD-F term a then accept
set firewall family inet6 filter HD-V6A term a then accept
set firewall family inet6 filter HD-V6B term a then accept
"""

ROUTER_SET = """
set version 20.4R3.8
set groups HD-TEST interfaces lo0 unit 0 family inet filter input HD-GRP
set groups HD-TEST policy-options prefix-list HD-LIST 192.0.2.0/24
set groups HD-TEST firewall family inet filter HD-GRP term a from source-prefix-list HD-LIST
set groups HD-TEST firewall family inet filter HD-GRP term a then accept
set groups HD-TEST firewall family inet filter HD-GRP term b then accept
set groups HD-WILD interfaces <ge-*> unit <*> family inet filter input HD-WILD-F
set groups HD-WILD firewall family inet filter HD-WILD-F term a then accept
set apply-groups HD-TEST
set apply-groups HD-WILD
set system host-name peer1
set interfaces ge-0/0/0 unit 0 family inet filter output HD-OFF
set interfaces fxp0 unit 0 family inet dhcp
set interfaces lo0 unit 0 family inet address 198.18.0.1/32
set interfaces lo0 unit 0 family inet6 filter input-list HD-V6A
set interfaces lo0 unit 0 family inet6 filter input-list HD-V6B
deactivate interfaces lo0 unit 0 family inet6 filter
set policy-options prefix-list ORIGINATED 198.18.0.0/24
set policy-options prefix-list HD-OFF-LIST 192.0.2.0/24
set policy-options prefix-list HD-ON-LIST 192.0.2.0/24
set firewall family inet filter HD-OFF term a from source-prefix-list HD-OFF-LIST
set firewall family inet filter HD-OFF term a then accept
deactivate firewall family inet filter HD-OFF term a
set firewall family inet filter HD-OFF term b from source-prefix-list HD-ON-LIST
set firewall family inet filter HD-OFF term b then accept
set firewall family inet6 filter HD-V6A term a then accept
set firewall family inet6 filter HD-V6B term a then accept
"""


def test_what_a_router_printed_is_read_as_it_is_meant():
    """The filter a group puts on the loopback is found in the inherited configuration,
    where the group's statements are in their place and what is switched off is left
    out; the plain form, read with its groups and `deactivate` lines, gives the same."""
    assert junos.guarding_lists(ROUTER_INHERITED) == {"HD-LIST"}
    assert junos.guarding_lists(ROUTER_SET) == {"HD-LIST"}
    # The filter on ge-0/0/0 guards the router where the inventory says it is managed there.
    assert junos.guarding_lists(ROUTER_INHERITED, ["ge-0/0/0.0"]) == {"HD-LIST", "HD-ON-LIST"}
    assert junos.guarding_lists(ROUTER_SET, ["ge-0/0/0.0"]) == {"HD-LIST", "HD-ON-LIST"}
    found = junos.findings(ROUTER_DIFF)
    assert {"lockout.filter", "lockout.mgmt"} <= set(found) and "other" in found
    assert junos.changed_lists(ROUTER_DIFF) == {"HD-LIST", "HD-OFF-LIST", "HD-ON-LIST"}
