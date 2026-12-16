import pytest

from holddown import effects as fx
from holddown.adapters import junos

E = fx.Effect

NTP_SNMP = """
[edit system ntp]
+    server 192.0.2.10;
[edit]
+  snmp {
+      location "AMS DC1";
+  }
"""

MD5 = """
[edit protocols bgp group EBGP neighbor 10.0.2.2]
+      authentication-key "$9$abc"; ## SECRET-DATA
"""


def test_ntp_and_snmp_touch_no_forwarding():
    assert junos.effects(NTP_SNMP) == (E(fx.NONE, "snmp"), E(fx.NONE, "time"))


def test_md5_on_a_neighbor_resets_it_and_keeps_no_value():
    assert junos.effects(MD5) == (E(fx.SESSION_RESET, "10.0.2.2", "authentication-key"),)


@pytest.mark.parametrize("diff, expected", [
    ("[edit protocols bgp group EBGP]\n-    neighbor 10.0.2.2 {\n-        peer-as 65002;\n"
     "-    }\n", (E(fx.SESSION_DOWN, "10.0.2.2"),)),
    ("[edit protocols bgp group EBGP]\n+    neighbor 10.0.2.9 {\n+        peer-as 65009;\n"
     "+    }\n", (E(fx.SESSION_UP, "10.0.2.9"),)),
    ("[edit protocols bgp group EBGP neighbor 10.0.2.2]\n+      shutdown;\n",
     (E(fx.SESSION_DOWN, "10.0.2.2"),)),
    # Switched off or on as a whole, as Junos shows it: folded.
    ("[edit protocols bgp group EBGP]\n!      inactive: neighbor 10.0.2.2 { ... }\n",
     (E(fx.SESSION_DOWN, "10.0.2.2"),)),
    ("[edit protocols bgp group EBGP]\n!      active: neighbor 10.0.2.2 { ... }\n",
     (E(fx.SESSION_UP, "10.0.2.2"),)),
    ("[edit protocols bgp]\n!    inactive: group EBGP { ... }\n",
     (E(fx.GROUP_DOWN, "EBGP"),)),
    ("[edit protocols bgp group EBGP]\n+    authentication-key \"$9$x\";\n",
     (E(fx.GROUP_RESET, "EBGP", "authentication-key"),)),
    ("[edit protocols bgp group EBGP]\n+    export NEXT;\n-    export OLD;\n",
     (E(fx.ROUTING, "bgp EBGP", "export"),)),
    ("[edit protocols bgp]\n-   group EBGP {\n-       neighbor 10.0.2.2;\n-   }\n",
     (E(fx.GROUP_DOWN, "EBGP"), E(fx.SESSION_DOWN, "10.0.2.2"))),
    ("[edit protocols bgp group EBGP neighbor 10.0.2.2]\n+      description \"to lon\";\n",
     (E(fx.NONE, "bgp", "description"),)),
])
def test_bgp(diff, expected):
    assert junos.effects(diff) == expected


@pytest.mark.parametrize("diff, expected", [
    ("[edit interfaces ge-0/0/0]\n+   disable;\n", (E(fx.LINK_DOWN, "ge-0/0/0"),)),
    ("[edit interfaces ge-0/0/0 unit 0]\n+     disable;\n", (E(fx.LINK_DOWN, "ge-0/0/0.0"),)),
    ("[edit interfaces]\n-   ge-0/0/0 {\n-       unit 0 {\n-           family inet {\n"
     "-               address 10.0.2.1/30;\n-           }\n-       }\n-   }\n",
     (E(fx.LINK_DOWN, "ge-0/0/0"), E(fx.LINK_DOWN, "ge-0/0/0.0"))),
    ("[edit interfaces ge-0/0/0 unit 0 family inet]\n+       address 10.0.9.1/30;\n"
     "-       address 10.0.2.1/30;\n", (E(fx.LINK_DISRUPTED, "ge-0/0/0.0", fx.ADDRESS_ADDED),
                                         E(fx.LINK_DISRUPTED, "ge-0/0/0.0",
                                           fx.ADDRESS_REMOVED))),
    ("[edit interfaces ge-0/0/0]\n+   mtu 9000;\n", (E(fx.LINK_DISRUPTED, "ge-0/0/0", "mtu"),)),
    ("[edit interfaces ge-0/0/0]\n+   description \"to lon\";\n",
     (E(fx.NONE, "interface", "description"),)),
])
def test_interfaces(diff, expected):
    assert junos.effects(diff) == expected


def test_management_unknown_and_routing():
    assert junos.effects("[edit interfaces fxp0 unit 0]\n+   disable;\n") == (
        E(fx.MANAGEMENT, "interfaces fxp0", "lockout.mgmt"),)
    assert junos.effects("[edit firewall]\n+  filter F { }\n") == (
        E(fx.MANAGEMENT, "firewall filter", "lockout.filter"), E(fx.UNKNOWN, "firewall filter"))
    assert junos.effects("[edit routing-options static]\n+    route 0.0.0.0/0 next-hop 10.0.2.2;\n"
                         ) == (E(fx.STATIC, "0.0.0.0/0 10.0.2.2", "added"),)
    assert junos.effects("[edit chassis]\n+   aggregated-devices;\n") == (
        E(fx.UNKNOWN, "chassis aggregated-devices"),)
    assert junos.effects("garbage\n") == (E(fx.UNKNOWN, "unparsed line"),)


from holddown.adapters import junos_netconf as JN  # noqa: E402

NB = "protocols bgp group[EBGP] neighbor[10.0.2.2]"


@pytest.mark.parametrize("diff, expected", [
    ("+ system ntp server[192.0.2.10] name = 192.0.2.10\n+ snmp location = AMS DC1",
     (E(fx.NONE, "snmp"), E(fx.NONE, "time"))),
    (f"+ {NB} authentication-key = $9$abc", (E(fx.SESSION_RESET, "10.0.2.2",
                                               "authentication-key"),)),
    (f"- {NB} name = 10.0.2.2\n- {NB} peer-as = 65002", (E(fx.SESSION_DOWN, "10.0.2.2"),)),
    (f"+ {NB} name = 10.0.2.2\n+ {NB} peer-as = 65002", (E(fx.SESSION_UP, "10.0.2.2"),)),
    (f"+ {NB} inactive", (E(fx.SESSION_DOWN, "10.0.2.2"),)),
    (f"+ {NB} shutdown", (E(fx.SESSION_DOWN, "10.0.2.2"),)),
    (f"+ {NB} family inet unicast inactive", (E(fx.SESSION_RESET, "10.0.2.2", "family"),)),
    ("+ protocols bgp group[EBGP] inactive", (E(fx.GROUP_DOWN, "EBGP"),)),
    ("+ protocols inactive", (E(fx.GROUP_DOWN, ""),)),
    ("+ interfaces interface[ge-0/0/0] disable", (E(fx.LINK_DOWN, "ge-0/0/0"),)),
    ("+ interfaces interface[ge-0/0/0] inactive", (E(fx.LINK_DOWN, "ge-0/0/0"),)),
    ("+ interfaces interface[ge-0/0/0] unit[0] family inet address[10.0.9.1/30] "
     "name = 10.0.9.1/30", (E(fx.LINK_DISRUPTED, "ge-0/0/0.0", fx.ADDRESS_ADDED),)),
    ("+ interfaces interface[ge-0/0/0] description = to lon",
     (E(fx.NONE, "interface", "description"),)),
    ("+ interfaces interface[fxp0] disable",
     (E(fx.MANAGEMENT, "interfaces fxp0", "lockout.mgmt"),)),
    ("+ system ntp inactive", (E(fx.NONE, "time"),)),
    ("not a line", (E(fx.UNKNOWN, "unparsed line"),)),
])
def test_netconf_reads_as_junos(diff, expected):
    assert JN.effects(diff) == expected


# The other platforms, read from their own change lists: the same effects as Junos.
from holddown.adapters import eos, ios, iosxe, iosxr, srlinux  # noqa: E402

_BGP = ("network-instances network-instance[default] protocols "
        "protocol[oc-pol-types:BGP,BGP] bgp neighbors neighbor[10.0.4.2] ")
PLATFORM_CASES = [
    # IOS: text lines, a `no` on the last part is that line taken away.
    (ios, "+ router bgp 65001 / neighbor 10.0.1.2 shutdown", E(fx.SESSION_DOWN, "10.0.1.2")),
    (ios, "+ router bgp 65001 / no neighbor 10.0.1.2 shutdown",
     E(fx.SESSION_UP, "10.0.1.2", "shutdown")),
    (ios, "+ router bgp 65001 / neighbor 10.0.1.2 password 7 x",
     E(fx.SESSION_RESET, "10.0.1.2", "password")),
    (ios, "+ router bgp 65001 / neighbor 10.0.1.2 description to ios2",
     E(fx.NONE, "bgp", "description")),
    (ios, "+ router bgp 65001 / address-family ipv4 / neighbor 10.0.1.2 route-map X in",
     E(fx.ROUTING, "bgp 10.0.1.2", "route-map")),
    (ios, "+ router bgp 65001 / neighbor 10.0.1.2 remote-as 65009",
     E(fx.SESSION_RESET, "10.0.1.2", "remote-as")),
    (ios, "- router bgp 65001 / neighbor 10.0.1.2 remote-as 65002",
     E(fx.SESSION_DOWN, "10.0.1.2")),
    (ios, "+ interface Ethernet0/1 / shutdown", E(fx.LINK_DOWN, "Ethernet0/1")),
    (ios, "+ interface Ethernet0/1 / no shutdown", E(fx.LINK_UP, "Ethernet0/1")),
    (ios, "+ interface Ethernet0/1 / description x", E(fx.NONE, "interface", "description")),
    (ios, "- interface Ethernet0/1 / ip address 10.0.1.1 255.255.255.252",
     E(fx.LINK_DISRUPTED, "Ethernet0/1", fx.ADDRESS_REMOVED)),
    (ios, "+ ntp server 192.0.2.10", E(fx.NONE, "time")),
    (ios, "+ ip route 10.9.0.0 255.255.0.0 10.0.1.2",
     E(fx.STATIC, "10.9.0.0/16 10.0.1.2", "added")),
    (ios, "- router bgp 65001", E(fx.GROUP_DOWN, "")),
    # IOS XE: paths in the native model.
    (iosxe, "+ router bgp[65001] neighbor[10.0.2.2] shutdown", E(fx.SESSION_DOWN, "10.0.2.2")),
    (iosxe, "- router bgp[65001] neighbor[10.0.2.2] id = 10.0.2.2",
     E(fx.SESSION_DOWN, "10.0.2.2")),
    (iosxe, "+ router bgp[65001] neighbor[10.0.2.2] password enctype = 0",
     E(fx.SESSION_RESET, "10.0.2.2", "password")),
    (iosxe, "+ router bgp[65001] neighbor[10.0.2.2] description = x",
     E(fx.NONE, "bgp", "description")),
    (iosxe, "+ interface GigabitEthernet[2] shutdown", E(fx.LINK_DOWN, "GigabitEthernet2")),
    (iosxe, "- interface GigabitEthernet[2] shutdown", E(fx.LINK_UP, "GigabitEthernet2")),
    (iosxe, "+ interface GigabitEthernet[2] description = to xe2",
     E(fx.NONE, "interface", "description")),
    # IOS XR: the unified models.
    (iosxr, "+ router bgp as[65001] neighbors neighbor[10.0.3.2] shutdown",
     E(fx.SESSION_DOWN, "10.0.3.2")),
    (iosxr, "- router bgp as[65002] neighbors neighbor[10.0.3.1] address-families "
            "address-family[ipv4-unicast] route-policy in = PASS",
     E(fx.ROUTING, "bgp 10.0.3.1", "route-policy")),
    (iosxr, "+ router bgp as[65001] neighbors neighbor[10.0.3.2] password encrypted = x",
     E(fx.SESSION_RESET, "10.0.3.2", "password")),
    (iosxr, "+ interfaces interface[GigabitEthernet0/0/0/0] shutdown",
     E(fx.LINK_DOWN, "GigabitEthernet0/0/0/0")),
    # EOS: OpenConfig, where a shutdown is `enabled = false`.
    (eos, "+ " + _BGP + "config enabled = false", E(fx.SESSION_DOWN, "10.0.4.2")),
    (eos, "- " + _BGP + "config enabled = false", E(fx.SESSION_UP, "10.0.4.2", "shutdown")),
    (eos, "+ " + _BGP + "config auth-password = x",
     E(fx.SESSION_RESET, "10.0.4.2", "auth-password")),
    (eos, "+ " + _BGP + "config description = x", E(fx.NONE, "bgp", "description")),
    (eos, "+ " + _BGP + "apply-policy config import-policy = X",
     E(fx.ROUTING, "bgp 10.0.4.2", "import-policy")),
    (eos, "+ " + _BGP + "config peer-as = 65009", E(fx.SESSION_RESET, "10.0.4.2", "peer-as")),
    (eos, "+ " + _BGP + "neighbor-address = 10.0.4.2", E(fx.SESSION_UP, "10.0.4.2")),
    (eos, "+ interfaces interface[Ethernet1] config enabled = false",
     E(fx.LINK_DOWN, "Ethernet1")),
    (eos, "- interfaces interface[Ethernet1] subinterfaces subinterface[0] ipv4 addresses "
          "address[10.0.4.1] ip = 10.0.4.1",
     E(fx.LINK_DISRUPTED, "Ethernet1.0", fx.ADDRESS_REMOVED)),
    # SR Linux: `diff flat`.
    (srlinux, "insert / network-instance default protocols bgp neighbor 10.0.1.2 "
              "admin-state disable", E(fx.SESSION_DOWN, "10.0.1.2")),
    (srlinux, "delete / network-instance default protocols bgp neighbor 10.0.1.2",
     E(fx.SESSION_DOWN, "10.0.1.2")),
    (srlinux, "insert / network-instance default protocols bgp neighbor 10.0.1.2 "
              "description x", E(fx.NONE, "bgp", "description")),
    (srlinux, "insert / network-instance default protocols bgp group EBGP export-policy X",
     E(fx.ROUTING, "bgp EBGP", "export-policy")),
    (srlinux, "insert / interface ethernet-1/1 admin-state disable",
     E(fx.LINK_DOWN, "ethernet-1/1")),
    (srlinux, "delete / interface ethernet-1/1 subinterface 0 ipv4 address 10.0.1.1/30",
     E(fx.LINK_DISRUPTED, "ethernet-1/1.0", fx.ADDRESS_REMOVED)),
    (srlinux, "insert / network-instance default protocols bgp neighbor 10.0.1.2 peer-as 65009",
     E(fx.SESSION_RESET, "10.0.1.2", "peer-as")),
    (srlinux, "insert / system ntp server 192.0.2.10", E(fx.NONE, "time")),
]


@pytest.mark.parametrize("platform, diff, expected", PLATFORM_CASES)
def test_other_platforms(platform, diff, expected):
    assert platform.effects(diff) == (expected,)
    assert platform.PLATFORM.effects is platform.effects


@pytest.mark.parametrize("platform, line, mgmt", [
    (ios, "+ interface Ethernet0/0 / shutdown", "interface Ethernet0/0"),
    (iosxe, "+ interface GigabitEthernet[1] shutdown", "interface GigabitEthernet"),
    (iosxr, "+ interfaces interface[MgmtEth0/RP0/CPU0/0] shutdown", "interfaces interface"),
    (eos, "+ interfaces interface[Management0] config enabled = false",
     "interfaces interface"),
    (srlinux, "insert / interface mgmt0 description x", "interface mgmt0"),
])
def test_other_platforms_management_and_unparsed(platform, line, mgmt):
    assert platform.effects(line) == (E(fx.MANAGEMENT, mgmt, "lockout.mgmt"),)
    assert platform.effects("what is this") == (E(fx.UNKNOWN, "unparsed line"),)


def test_a_session_removed_and_made_again_flaps():
    diff = ("- router bgp[65001] neighbor[10.0.2.2] id = 10.0.2.2\n"
            "+ router bgp[65001] neighbor[10.0.2.2] id = 10.0.2.2")
    assert iosxe.effects(diff) == (E(fx.SESSION_RESET, "10.0.2.2"),)


def test_an_iosxe_remote_as_changed_flaps():
    diff = ("- router bgp[65001] neighbor[10.0.2.2] remote-as = 65002\n"
            "+ router bgp[65001] neighbor[10.0.2.2] remote-as = 65009")
    assert iosxe.effects(diff) == (E(fx.SESSION_RESET, "10.0.2.2", "remote-as"),)


def test_a_new_iosxe_neighbour_is_new():
    diff = ("+ router bgp[65001] neighbor[10.0.2.9] id = 10.0.2.9\n"
            "+ router bgp[65001] neighbor[10.0.2.9] remote-as = 65009")
    assert iosxe.effects(diff) == (E(fx.SESSION_UP, "10.0.2.9"),)


@pytest.mark.parametrize("adapter, diff", [
    ("junos", "[edit]\n+  vlans {\n+      USERS {\n+          vlan-id 10;\n+      }\n+  }\n"),
    ("junos", "[edit vlans USERS]\n-   vlan-id 10;\n+   vlan-id 20;\n"),
    ("junos_netconf", "+ vlans vlan[USERS] vlan-id = 10"),
    ("junos_netconf", "- vlans vlan[USERS] l3-interface = irb.10"),
])
def test_a_vlan_is_read_and_not_taken_for_an_interface(adapter, diff):
    """It is under `vlans`, not `interfaces`: reading its effects raised an error."""
    from holddown import adapters
    a = adapters.get(adapter)
    assert a.findings(diff) == ("interface.l2",)
    assert {e.kind for e in a.effects(diff)} == {fx.UNKNOWN}


@pytest.mark.parametrize("adapter, diff", [
    ("junos", "[edit interfaces ge-0/0/0 unit 0 family ethernet-switching]\n"
              "+   filter {\n+       input F;\n+   }\n"),
    ("junos", "[edit vlans USERS]\n+   forwarding-options {\n+       filter {\n"
              "+           input F;\n+       }\n+   }\n"),
    ("junos_netconf", "+ interfaces interface[ge-0/0/0] unit[0] family ethernet-switching "
                      "filter input = F"),
    ("junos_netconf", "+ vlans vlan[USERS] forwarding-options filter input = F"),
])
def test_a_filter_on_a_vlan_is_a_lockout(adapter, diff):
    from holddown import adapters
    assert adapters.get(adapter).findings(diff) == ("lockout.filter",)
