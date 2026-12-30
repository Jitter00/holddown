"""What a router says of itself, from what routers printed on 2026-12-30: SR Linux 26.7.2
(lab/srlinux), cEOS 4.35.0F (lab/ceos) and vSRX 20.4R3.8. The listings in tests/neighbours
are whole: IOS 17.12.1 (ios), IOS XE 17.13.1a (xe), IOS XR 7.11.1 (xr), NX-OS 10.6(4) (nx),
and vSRX 20.4R3.8 with a vMX 24.4R1.9 as its neighbour (junos)."""
from pathlib import Path

import pytest

from holddown import facts
from holddown.adapters import ios, iosxe, iosxr, nxos

# srl1, the fields after port-id-type left out.
SRL_LLDP = """{
  "interface": [
    {
      "name": "ethernet-1/1",
      "neighbor": [
        {
          "id": "1A:D2:01:FF:00:00",
          "first-message": "2026-12-30T19:26:42.313Z (41 seconds ago)",
          "last-update": "2026-12-30T19:27:10.795Z (12 seconds ago)",
          "system-name": "srl2",
          "chassis-id": "1A:D2:01:FF:00:00",
          "chassis-id-type": "MAC_ADDRESS",
          "port-id": "ethernet-1/1",
          "port-id-type": "INTERFACE_NAME"
        }
      ]
    }
  ]
}
"""
SRL_RUNNING = """set / interface ethernet-1/2 description "to srl3 (a)"
set / interface ethernet-1/2 admin-state enable
set / interface ethernet-1/2 subinterface 0 ipv4 admin-state enable
set / interface ethernet-1/2 subinterface 0 ipv4 address 10.0.2.1/30
set / interface mgmt0 subinterface 0 ipv4 dhcp-client
set / network-instance default interface ethernet-1/2.0
"""
EOS_LLDP = """Last table change time   : 0:00:30 ago
Number of table inserts  : 5
Number of table deletes  : 0
Number of table drops    : 0
Number of table age-outs : 0

Port Neighbor Device ID Neighbor Port ID TTL
---- ------------------ ---------------- ---
Et1  eos2               Ethernet1        120
Et2  eos3               Ethernet1        120
Et3  eos3               Ethernet2        120
Ma0  eos2               Management0      120
Ma0  eos3               Management0      120

"""
EOS_RUNNING = """interface Ethernet2
   description to eos3 (a)
   no switchport
   ip address 10.0.5.1/30
   ip ospf network point-to-point
!
interface Loopback0
   ip address 10.255.0.41/32
!
"""
JUNOS_RUNNING = """\
set security zones security-zone lab interfaces ge-0/0/0.0 host-inbound-traffic protocols bgp
set interfaces ge-0/0/0 description "to vsrx2 ge-0/0/0"
set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30
set interfaces fxp0 unit 0 family inet dhcp
set interfaces lo0 unit 0 family inet filter input PROTECT-MGMT
set interfaces lo0 unit 0 family inet address 10.255.0.1/32
"""


def test_srlinux_neighbours():
    assert facts.srlinux_lldp(SRL_LLDP) == {"ethernet-1/1": [("srl2", "ethernet-1/1")]}
    assert facts.srlinux_lldp("{}") == {} and facts.srlinux_lldp("Error: x") is None


def test_eos_neighbours():
    assert facts.eos_lldp(EOS_LLDP) == {
        "Et1": [("eos2", "Ethernet1")], "Et2": [("eos3", "Ethernet1")],
        "Et3": [("eos3", "Ethernet2")],
        "Ma0": [("eos2", "Management0"), ("eos3", "Management0")]}
    assert facts.eos_lldp("% LLDP is not enabled") is None


def printed(name):
    return (Path(__file__).parent / "neighbours" / f"{name}.txt").read_text()


def test_junos_neighbours():
    # The neighbour had just been set to send its port's name: the older entry, with a number
    # for the port, is still there until it ages out.
    text = printed("junos_lldp")
    by_name, by_number = facts.junos_lldp(text)["ge-0/0/0"]
    assert by_name == ("hd-vmx1", "ge-0/0/0")
    assert by_number == ("hd-vmx1", "a very long description: to hd-srx1 port ge-0/0/0, "
                                    "circuit LAB-0001, floor 2")


def test_junos_with_no_neighbour():
    assert facts.junos_lldp("\n") == {} and facts.junos_lldp("error: x") is None


@pytest.mark.parametrize("name, read, found", [
    ("ios_lldp", facts.cisco_lldp, {p: [("ios2.holddown.lab", p)]
                                    for p in ("Et0/0", "Et0/1", "Et0/2")}),
    ("ios_cdp", facts.cisco_cdp, {p: [("ios2.holddown.lab", p)] for p in
                                  ("Ethernet0/0", "Ethernet0/1", "Ethernet0/2")}),
    ("xe_lldp", facts.cisco_lldp, {p: [("xe2.holddown.lab", p)]
                                   for p in ("Gi1", "Gi2", "Gi3")}),
    ("xe_cdp", facts.cisco_cdp, {p: [("xe2.holddown.lab", p)] for p in
                                 ("GigabitEthernet2", "GigabitEthernet3")}),
    ("xr_lldp", facts.cisco_lldp, {p: [("xr1", p)] for p in
                                   ("GigabitEthernet0/0/0/0", "GigabitEthernet0/0/0/1")}),
    ("xr_cdp", facts.cisco_cdp, {p: [("xr1", p)] for p in
                                 ("GigabitEthernet0/0/0/0", "GigabitEthernet0/0/0/1")}),
    ("nx_lldp", facts.nxos_lldp, {"mgmt0": [("nx2", "mgmt0")],
                                  "Eth1/1": [("nx2", "Ethernet1/1")]}),
    # nx2 was still called "switch" when it started: that entry is there until it ages out.
    ("nx_cdp", facts.cisco_cdp, {"mgmt0": [("switch", "mgmt0"), ("nx2", "mgmt0")],
                                 "Ethernet1/1": [("nx2", "Ethernet1/1")]}),
])
def test_cisco_neighbours(name, read, found):
    assert read(printed(name)) == found


def test_cisco_with_the_protocol_off_was_not_read():
    for text in ("% LLDP is not enabled", "% CDP is not enabled", ""):
        assert facts.cisco_lldp(text) is facts.cisco_cdp(text) is facts.nxos_lldp(text) is None
    nothing = "Total entries displayed: 0\n"
    assert facts.cisco_lldp(nothing) == facts.nxos_lldp(nothing) == {}


@pytest.mark.parametrize("platform", [ios, iosxe, iosxr, nxos])
def test_every_cisco_platform_reads_both(platform):
    assert [how for how, _, _ in platform.PLATFORM.lldp] == ["LLDP", "CDP"]


@pytest.mark.parametrize("text, found", [
    (SRL_RUNNING, {"ethernet-1/2": ("to srl3 (a)", []), "ethernet-1/2.0": ("", ["10.0.2.1/30"]),
                   "mgmt0.0": ("", [])}),
    (EOS_RUNNING, {"Ethernet2": ("to eos3 (a)", ["10.0.5.1/30"]),
                   "Loopback0": ("", ["10.255.0.41/32"])}),
    (JUNOS_RUNNING, {"ge-0/0/0": ("to vsrx2 ge-0/0/0", []), "ge-0/0/0.0": ("", ["10.0.1.1/30"]),
                     "fxp0.0": ("", []), "lo0.0": ("", ["10.255.0.1/32"])})])
def test_interfaces_of_a_running_configuration(text, found):
    assert {name: (one["description"], one["addresses"])
            for name, one in facts.interfaces(text).items()} == found


def test_a_configuration_without_interfaces_was_not_read():
    assert facts.interfaces("hostname r1\n") is None
