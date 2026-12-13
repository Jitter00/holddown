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
                         ) == (E(fx.ROUTING, "static", "static"),)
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
