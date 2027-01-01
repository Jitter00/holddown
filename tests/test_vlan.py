"""VLAN changes on every platform: what only adds and what changes something that is there
(holddown.adapters.vlan). The change lists marked with a version are what it printed for a
dry run on 2026-12-16; the others are written in the same form."""
import dataclasses
from pathlib import Path

import pytest

from holddown import adapters
from holddown import effects as fx
from holddown import policy as pol
from holddown.state import Plan, Session

LAB = Path(__file__).parents[1] / "lab" / "cml"

ADD, CHANGE = ("interface.l2.vlan.add",), ("interface.l2.vlan.change",)
ADD_IP = ("interface.address", "interface.l2.vlan.add")
CHANGE_IP = ("interface.address", "interface.l2.vlan.change")
MGMT = ("lockout.mgmt",)

V = "network-instances network-instance[default] vlans"
IF = "interfaces interface"
# vMX, Junos 24.4R1, `show | compare`
MX_NEW = ("[edit interfaces]\n+   irb {\n+       unit 110 {\n+           family inet {\n"
          "+               address 10.110.0.1/24;\n+           }\n+       }\n+   }\n"
          "[edit]\n+  bridge-domains {\n+      V110 {\n+          vlan-id 110;\n"
          "+          routing-interface irb.110;\n+      }\n+  }\n")
MX_TAGGED = ("[edit interfaces]\n+   ge-0/0/1 {\n+       flexible-vlan-tagging;\n"
             "+       encapsulation flexible-ethernet-services;\n+       unit 110 {\n"
             "+           vlan-id 110;\n+           family inet {\n"
             "+               address 10.111.0.1/24;\n+           }\n+       }\n"
             "+       unit 200 {\n+           vlan-tags outer 100 inner 200;\n+       }\n+   }\n")
MX_UNIT = ("[edit interfaces ge-0/0/4]\n+    unit 20 {\n+        vlan-id 20;\n"
           "+        family inet {\n+            address 10.30.0.1/24;\n+        }\n+    }\n")
MX_RETAG = ("[edit interfaces ge-0/0/4 unit 10]\n-    vlan-id 10;\n-    family inet {\n"
            "-        address 10.20.0.1/24;\n-    }\n+    vlan-id 20;\n+    family inet {\n"
            "+        address 10.20.0.1/24;\n+    }\n")
TRUNK = "[edit interfaces ge-0/0/2 unit 0 family bridge]\n"
# vSRX, Junos 20.4R3
SRX_PORT = ("[edit interfaces]\n+   ge-0/0/5 {\n+       unit 0 {\n"
            "+           family ethernet-switching {\n+               interface-mode trunk;\n"
            "+               vlan {\n+                   members USERS;\n+               }\n"
            "+           }\n+       }\n+   }\n[edit]\n+  vlans {\n+      USERS {\n"
            "+          vlan-id 110;\n+      }\n+  }\n")

CASES = [
    # IOS (IOL 17.12.1, through holddown-ios-mcp)
    ("ios", "+ vlan 110\n+ vlan 110 / name USERS", ADD),
    ("ios", "+ interface Vlan110\n+ interface Vlan110 / ip address 10.110.0.1 255.255.255.0", ADD_IP),
    ("ios", "+ interface Ethernet0/3.110\n+ interface Ethernet0/3.110 / encapsulation dot1Q 110\n"
            "+ interface Ethernet0/3.110 / ip address 10.111.0.1 255.255.255.0", ADD_IP),
    ("ios", "+ interface Ethernet0/3 / switchport trunk allowed vlan add 110", ADD),
    ("ios", "+ interface Ethernet0/3.110\n"
            "+ interface Ethernet0/3.110 / encapsulation dot1Q 110 native", (*ADD, *CHANGE)),
    # in the same form
    ("ios", "+ vlan 110 / name USERS", CHANGE),
    ("ios", "+ vlan 110\n+ vlan 110 / shutdown", (*ADD, *CHANGE)),
    ("ios", "- vlan 110", CHANGE),
    ("ios", "+ no vlan 110", CHANGE),
    ("ios", "- interface Vlan110", CHANGE),
    ("ios", "+ interface Ethernet0/3.110 / encapsulation dot1Q 110", CHANGE),
    ("ios", "- interface Ethernet0/3.110 / encapsulation dot1Q 10\n"
            "+ interface Ethernet0/3.110 / encapsulation dot1Q 110", CHANGE),
    ("ios", "+ interface Ethernet0/3 / switchport trunk allowed vlan 110", CHANGE),
    ("ios", "+ interface Ethernet0/3 / switchport trunk allowed vlan remove 110", CHANGE),
    ("ios", "+ interface Ethernet0/3 / no switchport trunk allowed vlan add 110", CHANGE),
    ("ios", "+ interface Ethernet0/3 / switchport access vlan 110", CHANGE),
    ("ios", "+ interface Ethernet0/3 / switchport trunk native vlan 110", CHANGE),
    ("ios", "+ interface Ethernet0/3 / switchport mode trunk", ("interface.l2",)),
    ("ios", "+ interface Ethernet0/3 / channel-group 1 mode active", ("interface.l2",)),
    ("ios", "+ vlan filter MAP vlan-list 110", ("lockout.filter",)),
    ("ios", "+ vlan configuration 110", ("other",)),
    # IOS XE 17.13.1
    ("iosxe", "+ vlan vlan-list[110] id = 110\n+ vlan vlan-list[110] name = USERS", ADD),
    ("iosxe", "+ interface GigabitEthernet[3.110] name = 3.110\n"
              "+ interface GigabitEthernet[3.110] encapsulation dot1Q vlan-id = 110\n"
              "+ interface GigabitEthernet[3.110] ip address primary address = 10.111.0.1\n"
              "+ interface GigabitEthernet[3.110] ip address primary mask = 255.255.255.0", ADD_IP),
    ("iosxe", "+ interface Vlan[110] name = 110\n"
              "+ interface Vlan[110] ip address primary address = 10.110.0.1", ADD_IP),
    ("iosxe", "+ interface BDI[110] name = 110", ADD),
    # in the same form
    ("iosxe", "+ vlan vlan-list[110] name = USERS", CHANGE),
    ("iosxe", "- vlan vlan-list[110] id = 110", CHANGE),
    ("iosxe", "+ interface GigabitEthernet[3.110] encapsulation dot1Q vlan-id = 110", CHANGE),
    ("iosxe", "- interface GigabitEthernet[3.110] name = 3.110", CHANGE),
    ("iosxe", "+ interface GigabitEthernet[3] name = 3", ("other",)),
    ("iosxe", "- interface GigabitEthernet[3] switchport-config switchport trunk allowed vlan vlans = 10\n"
              "+ interface GigabitEthernet[3] switchport-config switchport trunk allowed vlan vlans = 10,110", ADD),
    ("iosxe", "- interface GigabitEthernet[3] switchport-config switchport trunk allowed vlan vlans = 10-12\n"
              "+ interface GigabitEthernet[3] switchport-config switchport trunk allowed vlan vlans = 10,110", CHANGE),
    ("iosxe", "+ interface GigabitEthernet[3] switchport-config switchport trunk allowed vlan vlans = 110", CHANGE),
    ("iosxe", "+ interface GigabitEthernet[3] switchport access vlan vlan = 110", CHANGE),
    ("iosxe", "+ vlan filter word[MAP] vlan-lists = 110", ("lockout.filter",)),
    # IOS XR 7.11.1
    ("iosxr", "+ l2vpn bridge groups group[LAN] group-name = LAN\n"
              "+ l2vpn bridge groups group[LAN] bridge-domains bridge-domain[V110] bridge-domain-name = V110", ADD),
    ("iosxr", f"+ {IF}[BVI110] interface-name = BVI110", ADD),
    ("iosxr", f"+ {IF}[GigabitEthernet0/0/0/1.110] interface-name = GigabitEthernet0/0/0/1.110\n"
              f"+ {IF}[GigabitEthernet0/0/0/1.110] encapsulation dot1q vlan-id = 110", ADD),
    ("iosxr", f"+ {IF}[GigabitEthernet0/0/0/1.120] interface-name = GigabitEthernet0/0/0/1.120\n"
              f"+ {IF}[GigabitEthernet0/0/0/1.120] l2transport-encapsulation dot1q vlan-id = 120", ADD),
    # in the same form
    ("iosxr", f"+ {IF}[GigabitEthernet0/0/0/1.110] encapsulation dot1q vlan-id = 110", CHANGE),
    ("iosxr", f"+ {IF}[GigabitEthernet0/0/0/1] interface-name = GigabitEthernet0/0/0/1", ("other",)),
    ("iosxr", "+ l2vpn bridge groups group[LAN] bridge-domains bridge-domain[V110] routed interface = BVI110", CHANGE),
    # EOS 4.35.0F
    ("eos", f"+ {V} vlan[110] vlan-id = 110\n+ {V} vlan[110] config name = USERS\n"
            f"+ {V} vlan[110] config vlan-id = 110", ADD),
    ("eos", f"- {V} vlan config name = default\n+ {V} vlan config name = OTHER", CHANGE),
    ("eos", f"- {V} vlan vlan-id = 1\n- {V} vlan config name = default\n- {V} vlan config vlan-id = 1", CHANGE),
    ("eos", f"+ {IF}[Vlan110] name = Vlan110\n+ {IF}[Vlan110] config name = Vlan110\n"
            f"+ {IF}[Vlan110] config type = ianaift:l3ipvlan\n+ {IF}[Vlan110] routed-vlan config vlan = 110\n"
            f"+ {IF}[Vlan110] routed-vlan ipv4 addresses address ip = 10.110.0.1", ADD_IP),
    ("eos", f"+ {IF}[Ethernet1] subinterfaces subinterface[110] index = 110\n"
            f"+ {IF}[Ethernet1] subinterfaces subinterface[110] config index = 110\n"
            f"+ {IF}[Ethernet1] subinterfaces subinterface[110] vlan match single-tagged config vlan-id = 110", ADD),
    ("eos", f"+ {IF}[Ethernet1] ethernet switched-vlan config interface-mode = TRUNK\n"
            f"+ {IF}[Ethernet1] ethernet switched-vlan config native-vlan = 110\n"
            f"+ {IF}[Ethernet1] ethernet switched-vlan config trunk-vlans = 110", ("interface.l2", *CHANGE)),
    # in the same form
    ("eos", f"+ {IF}[Ethernet1] subinterfaces subinterface[110] vlan match single-tagged config vlan-id = 110", CHANGE),
    ("eos", f"+ {IF}[Ethernet1] subinterfaces subinterface[0] index = 0", ("other",)),
    ("eos", f"+ {IF}[Ethernet1] ethernet switched-vlan config access-vlan = 110", CHANGE),
    # SR Linux 26.7.2: what is new cannot be told there
    ("srlinux", "insert / interface ethernet-1/5 vlan-tagging true\n"
                "insert / interface ethernet-1/5 subinterface 110 type bridged\n"
                "insert / interface ethernet-1/5 subinterface 110 vlan encap single-tagged vlan-id 110\n"
                "insert / interface irb0 subinterface 110 ipv4 address 10.110.0.1/24\n"
                "insert / network-instance V110 type mac-vrf\n"
                "insert / network-instance V110 interface ethernet-1/5.110\n"
                "insert / network-instance V110 interface irb0.110\n"
                "insert / network-instance default interface irb0.110", CHANGE_IP),
    ("srlinux", "insert / network-instance default interface ethernet-1/6.10", ("other",)),
    # Junos, `show | compare`
    ("junos", MX_NEW, ADD_IP),
    ("junos", MX_TAGGED, ADD_IP),
    ("junos", MX_UNIT, ADD_IP),
    ("junos", MX_RETAG, CHANGE_IP),
    ("junos", SRX_PORT, ("interface.l2", *ADD)),
    ("junos", TRUNK + "-      vlan-id-list 10;\n+      vlan-id-list [ 10 20 ];\n", ADD),
    ("junos", TRUNK + "-      vlan-id-list 10;\n+      vlan-id-list 20;\n", CHANGE),
    ("junos", "[edit]\n-  bridge-domains {\n-      V10 {\n-          vlan-id 10;\n"
              "-          routing-interface irb.10;\n-      }\n-  }\n", CHANGE),
    ("junos", "[edit bridge-domains]\n!    inactive: V10 { ... }\n", CHANGE),
    ("junos", "[edit bridge-domains V10]\n-   vlan-id 10;\n-   routing-interface irb.10;\n"
              "+   vlan-id 20;\n+   routing-interface irb.10;\n", CHANGE),
    # in the same form
    ("junos", "[edit vlans USERS]\n+   vlan-id 110;\n", CHANGE),
    ("junos", "[edit vlans USERS]\n+   l3-interface irb.110;\n", CHANGE),
    ("junos", "[edit bridge-domains]\n!    active: V10 { ... }\n", CHANGE),
    ("junos", "[edit interfaces ge-0/0/1]\n+   vlan-tagging;\n", CHANGE),
    ("junos", TRUNK + "+      vlan-id-list 20;\n", CHANGE),
    ("junos", "[edit groups G]\n+  vlans {\n+      <*> {\n+          vlan-id 110;\n+      }\n+  }\n", CHANGE),
    ("junos", "[edit groups G]\n+  vlans {\n+      USERS {\n+          vlan-id 110;\n+      }\n+  }\n", CHANGE),
    ("junos", "[edit vlans USERS forwarding-options]\n+   filter {\n+       input F;\n+   }\n", ("lockout.filter",)),
    # Junos over NETCONF, the same changes
    ("junos_netconf", f"+ {IF}[irb] name = irb\n+ {IF}[irb] unit[110] name = 110\n"
                      f"+ {IF}[irb] unit[110] family inet address[10.110.0.1/24] name = 10.110.0.1/24\n"
                      "+ bridge-domains domain[V110] name = V110\n+ bridge-domains domain[V110] vlan-id = 110\n"
                      "+ bridge-domains domain[V110] routing-interface = irb.110", ADD_IP),
    ("junos_netconf", f"+ {IF}[ge-0/0/1] name = ge-0/0/1\n+ {IF}[ge-0/0/1] flexible-vlan-tagging\n"
                      f"+ {IF}[ge-0/0/1] encapsulation = flexible-ethernet-services\n"
                      f"+ {IF}[ge-0/0/1] unit[110] name = 110\n+ {IF}[ge-0/0/1] unit[110] vlan-id = 110\n"
                      f"+ {IF}[ge-0/0/1] unit[200] name = 200\n"
                      f"+ {IF}[ge-0/0/1] unit[200] vlan-tags outer = 100", ADD),
    ("junos_netconf", "+ vlans vlan[USERS] name = USERS\n+ vlans vlan[USERS] vlan-id = 110", ADD),
    ("junos_netconf", f"+ {IF}[ge-0/0/2] unit[0] family bridge vlan-id-list = 20", CHANGE),
    ("junos_netconf", f"- {IF}[ge-0/0/4] unit[10] vlan-id = 10\n+ {IF}[ge-0/0/4] unit[10] vlan-id = 20", CHANGE),
    ("junos_netconf", f"- {IF}[ge-0/0/4] unit[10] name = 10\n- {IF}[ge-0/0/4] unit[10] vlan-id = 10", CHANGE),
    ("junos_netconf", "+ bridge-domains domain[V10] inactive", CHANGE),
    # in the same form
    # Switched on, and what is in it was not read: a filter could be.
    ("junos_netconf", "- bridge-domains domain[V10] inactive",
     (*CHANGE, "lockout.filter")),
    ("junos_netconf", "+ groups[G] vlans vlan[USERS] name = USERS\n"
                      "+ groups[G] vlans vlan[USERS] vlan-id = 110", CHANGE),
    ("junos_netconf", f"+ {IF}[ge-0/0/1] unit[0] name = 0", ("other",)),
    ("junos_netconf", "+ vlansx vlan[USERS] vlan-id = 110", ("other",)),
]


@pytest.mark.parametrize("adapter, diff, expected", CASES)
def test_findings(adapter, diff, expected):
    assert adapters.get(adapter).findings(diff) == expected


@pytest.mark.parametrize("adapter, mgmt, diff, expected", [
    ("ios", "Vlan110", "- vlan 110", MGMT),
    ("ios", "Vlan110", "- vlan 100-120", MGMT),
    ("ios", "Vlan110", "+ interface Ethernet0/3 / switchport trunk allowed vlan remove 110", MGMT),
    ("ios", "Vlan110", "- vlan 11", CHANGE),
    ("iosxe", "Vlan110", "- vlan vlan-list[110] id = 110", MGMT),
    ("iosxe", "Vlan110", "- vlan vlan-list[11] id = 11", CHANGE),
    ("iosxr", "BVI110", f"+ {IF}[GigabitEthernet0/0/0/1.110] encapsulation dot1q vlan-id = 110", MGMT),
    ("eos", "Vlan110", f"- {V} vlan[110] vlan-id = 110", MGMT),
    ("eos", "Vlan110", f"- {V} vlan vlan-id = 110", MGMT),
    ("eos", "Vlan110", f"- {IF}[Ethernet1] ethernet switched-vlan config trunk-vlans = 100..120", MGMT),
    ("junos", "irb.110", "[edit vlans USERS]\n-   l3-interface irb.110;\n", MGMT),
    ("junos", "irb.110", "[edit vlans USERS]\n-   vlan-id 110;\n", MGMT),
    ("junos", "irb.110", "[edit vlans USERS]\n-   l3-interface irb.11;\n", CHANGE),
    ("junos_netconf", "irb.110", "- vlans vlan[USERS] l3-interface = irb.110", MGMT),
    ("srlinux", "irb0.110",
     "delete / interface ethernet-1/5 subinterface 110 vlan encap single-tagged vlan-id 110", MGMT),
])
def test_the_vlan_of_a_management_svi_is_a_lockout(adapter, mgmt, diff, expected):
    assert adapters.get(adapter).findings(diff, (mgmt,)) == expected


@pytest.mark.parametrize("adapter, diff", [
    (adapter, diff) for adapter, diff, expected in CASES if expected == ADD])
def test_what_only_adds_takes_nothing_down(adapter, diff):
    assert {e.kind for e in adapters.get(adapter).effects(diff)} <= {fx.NONE, fx.LINK_UP}


@pytest.mark.parametrize("adapter, diff", [
    (adapter, diff) for adapter, diff, expected in CASES if expected == CHANGE])
def test_a_change_is_never_without_impact(adapter, diff):
    found = {e.kind for e in adapters.get(adapter).effects(diff)}
    assert found & {fx.UNKNOWN, fx.LINK_DISRUPTED, fx.LINK_DOWN}


def test_the_impact_names_the_interface_or_is_not_determined():
    ios = adapters.get("ios")
    assert ios.effects("+ interface Ethernet0/3 / switchport access vlan 110") == (
        fx.Effect(fx.LINK_DISRUPTED, "Ethernet0/3", "switchport"),)
    assert ios.effects("- interface Vlan110") == (fx.Effect(fx.LINK_DOWN, "Vlan110"),)
    assert ios.effects("- vlan 110") == (fx.Effect(fx.UNKNOWN, "vlan 110"),)


@pytest.mark.parametrize("entry, add, change", [
    ("interface.l2.vlan.add", True, False),
    ("interface.l2.vlan", True, True),
    ("interface.l2", True, True),       # what a policy written before these names says
    ("interface", True, True),
    ("interface.l2.vlan.change", False, True),
])
def test_a_policy_names_them_by_family(entry, add, change):
    assert pol._findings({"allow_findings": [entry]}, "allow_findings") == {entry}
    assert adapters.covers([entry], *ADD) is add
    assert adapters.covers([entry], *CHANGE) is change


IP = "+ interface Vlan110\n+ interface Vlan110 / ip address 10.110.0.1 255.255.255.0"


@pytest.mark.parametrize("diff, decision, rule", [
    ("+ vlan 110\n+ vlan 110 / name USERS", "allow", "allowlisted-change"),
    (IP, "ask", "approval-required"),
    ("- vlan 110", "ask", "approval-required"),
    ("+ vlan 110\n+ ip access-list extended X", "deny", "deny-finding"),
])
def test_an_allowlisted_addition_needs_no_approval(diff, decision, rule):
    lab = pol.load(LAB / "policy.yaml")
    policy = dataclasses.replace(
        lab, allow_findings=lab.allow_findings | {"interface.l2.vlan.add"})
    ios, session = policy.adapter, Session()
    call = {"router_name": "ios1", "config_text": "x", "confirm_timeout_mins": 2}
    digest = pol.change_hash(ios, "ios1", call)
    session.plans[digest] = Plan("ios1", diff, ios.findings(diff), "x")
    verdict = pol.decide(policy, session, "load_and_commit_config", call)
    assert (verdict.decision, verdict.rule) == (decision, rule)
