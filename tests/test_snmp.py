"""SNMP that only reads is system.snmp; SNMP that can write, or answer anyone, is a way in."""
import pytest

from holddown.adapters import eos, ios, iosxe, iosxr, junos, junos_netconf, srlinux

READ, WAY_IN = ("system.snmp",), ("lockout.access",)


@pytest.mark.parametrize("module,diff,expected", [
    # Junos, as junos-mcp-server shows it.
    (junos, "[edit snmp]\n+   location lab;", READ),
    (junos, "[edit snmp]\n+   community public {\n+       authorization read-only;\n+   }", READ),
    (junos, "[edit snmp]\n+   community public;", READ),
    (junos, "[edit snmp]\n+   community private {\n+       authorization read-write;\n+   }",
     WAY_IN),
    (junos, "[edit snmp community public]\n-    clients {\n-        10.0.0.0/8;\n-    }", WAY_IN),
    (junos, "[edit snmp]\n+   v3 {\n+       usm {\n+           local-engine;\n+       }\n+   }",
     WAY_IN),
    (junos, "[edit snmp]\n+   view ALL {\n+       oid .1 include;\n+   }", WAY_IN),
    # Junos over NETCONF: the access is in the value.
    (junos_netconf, "+ snmp location = lab", READ),
    (junos_netconf, "+ snmp community[public] name = public\n"
                    "+ snmp community[public] authorization = read-only", READ),
    (junos_netconf, "+ snmp community[private] name = private\n"
                    "+ snmp community[private] authorization = read-write",
     ("lockout.access", "system.snmp")),
    (junos_netconf, "- snmp community[public] clients[10.0.0.0/8] name = 10.0.0.0/8", WAY_IN),
    (junos_netconf, "+ snmp view[ALL] name = ALL", WAY_IN),
    # IOS, as the change list shows it.
    (ios, "+ snmp-server community public RO", READ),
    (ios, "+ snmp-server community public RO 10", READ),
    (ios, "+ snmp-server community public", READ),
    (ios, "+ snmp-server location lab", READ),
    (ios, "+ snmp-server host 192.0.2.9 public", READ),
    (ios, "+ snmp-server community private RW", WAY_IN),
    (ios, "+ snmp-server community private rw 10", WAY_IN),
    (ios, "+ snmp-server community public view ALL RO", WAY_IN),
    (ios, "+ snmp-server user ops GROUP v3", WAY_IN),
    (ios, "+ snmp-s comm public RO", WAY_IN),           # abbreviated: not read here
    (ios, "- snmp-server community public RO 10", WAY_IN),   # its access list taken away
    (ios, "- snmp-server community public RO", READ),
    # IOS XE, in the native model.
    (iosxe, "+ snmp-server location = lab", READ),
    (iosxe, "+ snmp-server community-config[public] name = public\n"
            "+ snmp-server community-config[public] permission = ro", READ),
    (iosxe, "+ snmp-server community-config[private] permission = rw", WAY_IN),
    (iosxe, "- snmp-server community-config[public] access-list-name = 10", WAY_IN),
    (iosxe, "+ snmp-server community[public] RO", READ),
    (iosxe, "+ snmp-server community[private] RW", WAY_IN),
    (iosxe, "+ snmp-server user[ops] name = ops", WAY_IN),
    # IOS XR, in the um models.
    (iosxr, "+ snmp-server location = lab", READ),
    (iosxr, "+ snmp-server communities community[public] RO", READ),
    (iosxr, "+ snmp-server communities community[private] RW", WAY_IN),
    (iosxr, "+ snmp-server communities community[public] IPv4 = 10", WAY_IN),
    # SR Linux answers reads only.
    (srlinux, "insert / system snmp access-group x community-entry y community z", READ),
    # EOS: SNMP is not in the OpenConfig models it is configured through.
    (eos, "+ snmp-server community = public", ("other",)),
])
def test_snmp(module, diff, expected):
    assert module.findings(diff) == expected
