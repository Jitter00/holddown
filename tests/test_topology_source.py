"""The topology from a source of truth: NetBox through its MCP server, Nautobot through
GraphQL, read with the inventory and merged with what a file adds."""
import asyncio
from pathlib import Path

import pytest
from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session as connect

from holddown import inventory as inv
from holddown import topology as tp
from holddown.inventory import nautobot
from holddown.topology import Port


def test_from_source():
    raw = tp.from_source(
        {"ams1": "ams", "lon1": "lon"},
        [Port("ams1", "ge-0/0/0", (("10.0.1.1/30", ""),)),
         Port("ams1", "lo0", (("192.0.2.1/32", ""),)),
         Port("ams1", "ge-0/0/1", (("10.9.9.1/30", ""),), "CUST"),
         Port("lon1", "ge-0/0/0", (("10.0.1.2/30", ""),)),
         Port("lon1", "Loopback7", (("192.0.2.2/32", "loopback"),)),
         Port("stranger", "ge-0/0/0", (("10.7.7.1/30", ""),))],
        [("ams1", "ge-0/0/0", "lon1", "ge-0/0/0", "AMS-LON-01"),
         ("lon1", "ge-0/0/0", "ams1", "ge-0/0/0", "AMS-LON-01"),     # the same, seen back
         ("ams1", "ge-0/0/5", "stranger", "ge-0/0/0", "")])
    topo = tp.parse(raw)
    assert [(str(link.a), str(link.b), link.circuit) for link in topo.links] == [
        ("ams1:ge-0/0/0", "lon1:ge-0/0/0", "AMS-LON-01")]
    assert topo.loopbacks == {("", "192.0.2.1"): "ams1", ("", "192.0.2.2"): "lon1"}
    assert topo.vrf("ams1", "ge-0/0/1") == "CUST" and topo.site("lon1") == "lon"
    assert topo.session_for("ams1", "10.0.1.2").peer == "lon1"


def test_a_loopback_two_devices_share_is_left_out():
    raw = tp.from_source({"a": "", "b": ""},
                         [Port("a", "lo0", (("10.255.0.1/32", ""),)),
                          Port("b", "lo0", (("10.255.0.1/32", ""),))], [])
    assert tp.parse(raw).loopbacks == {}


def test_a_file_adds_what_the_source_lacks():
    source = tp.from_source({"ams1": "ams", "lon1": "lon"}, [], [])
    extra = {"devices": {"par1": {"site": "par"}, "ams1": {"site": "elsewhere"}},
             "links": [{"a": "ams1:ge-0/0/1", "b": "par1:ge-0/0/0"}]}
    topo = tp.parse(tp.merge(source, extra))
    assert topo.site("ams1") == "ams" and topo.site("par1") == "par"
    assert len(topo.links) == 1


def netbox_server(broken=False):
    server = FastMCP("fake-netbox")
    rows = {
        "dcim.device": [{"name": "ams1", "site": {"name": "ams"}},
                        {"name": "lon1", "site": {"name": "lon"}}],
        "dcim.interface": [
            {"id": 1, "name": "ge-0/0/0", "device": {"name": "ams1"}, "vrf": None,
             "connected_endpoints_type": "dcim.interface",
             "connected_endpoints": [{"name": "ge-0/0/0", "device": {"name": "lon1"}}],
             "link_peers_type": "circuits.circuittermination",
             "link_peers": [{"circuit": {"cid": "AMS-LON-01"}}]},
            {"id": 2, "name": "ge-0/0/0", "device": {"name": "lon1"}, "vrf": None,
             "connected_endpoints_type": "dcim.interface",
             "connected_endpoints": [{"name": "ge-0/0/0", "device": {"name": "ams1"}}],
             "link_peers_type": "circuits.circuittermination",
             "link_peers": [{"circuit": {"cid": "AMS-LON-01"}}]},
            {"id": 3, "name": "lo0", "device": {"name": "ams1"}, "vrf": None}],
        "ipam.ipaddress": [
            {"address": "10.0.1.1/30", "role": None, "assigned_object_id": 1},
            {"address": "10.0.1.2/30", "role": None, "assigned_object_id": 2},
            {"address": "192.0.2.1/32", "role": {"value": "loopback"},
             "assigned_object_id": 3}],
    }

    @server.tool()
    def netbox_get_objects(object_type: str, filters: dict, fields: list[str] | None = None,
                           limit: int = 5, offset: int = 0) -> dict:
        if broken and object_type == "ipam.ipaddress":
            raise RuntimeError("NetBox is not answering")
        found = [{"tags": [], **row} for row in rows[object_type]]
        page = found[offset:offset + limit]
        return {"count": len(found), "next": None, "previous": None, "results": page}

    return server


def refresh(server, extra=None):
    inventory = inv.load({"source": "netbox"})
    inventory.wants_topology = True
    inventory.topology_extra = extra or {}

    async def main():
        async with connect(server) as client:
            return await inventory.refresh(client)

    return asyncio.run(main()), inventory


def test_netbox_topology():
    ok, inventory = refresh(netbox_server())
    assert ok and inventory.topology_error == ""
    topo = inventory.topology
    assert [link.circuit for link in topo.links] == ["AMS-LON-01"]
    assert topo.loopbacks == {("", "192.0.2.1"): "ams1"}


def test_a_failed_read_keeps_the_last_topology():
    ok, inventory = refresh(netbox_server())
    before = inventory.topology

    async def again():
        async with connect(netbox_server(broken=True)) as client:
            await inventory.refresh_topology(client)
    asyncio.run(again())
    assert "not answering" in inventory.topology_error and inventory.topology is before


def test_nautobot_topology(monkeypatch):
    devices = [
        {"name": "ams1", "location": {"name": "ams"}, "interfaces": [
            {"name": "fxp0", "mgmt_only": True, "vrf": None,
             "ip_addresses": [{"address": "192.168.1.5/24", "role": None}]},
            {"name": "ge-0/0/0", "mgmt_only": False, "vrf": None,
             "ip_addresses": [{"address": "10.0.1.1/30", "role": None}],
             "connected_interface": {"name": "ge-0/0/0", "device": {"name": "lon1"}},
             "cable_peer_circuit_termination": {"circuit": {"cid": "AMS-LON-01"}}},
            {"name": "ge-0/0/1", "mgmt_only": False, "vrf": {"name": "CUST"},
             "ip_addresses": [{"address": "10.9.9.1/30", "role": None}]},
            {"name": "lo0", "mgmt_only": False, "vrf": None,
             "ip_addresses": [{"address": "192.0.2.1/32", "role": {"name": "Loopback"}}]}]},
        {"name": "lon1", "location": {"name": "lon"}, "interfaces": [
            {"name": "ge-0/0/0", "mgmt_only": False, "vrf": None,
             "ip_addresses": [{"address": "10.0.1.2/30", "role": None}],
             "connected_interface": {"name": "ge-0/0/0", "device": {"name": "ams1"}}}]}]
    monkeypatch.setattr(nautobot, "_post", lambda *args: devices)
    topo = tp.parse(asyncio.run(nautobot.topology(
        None, {}, {"NAUTOBOT_URL": "http://x", "NAUTOBOT_TOKEN": "t"})))
    assert [(str(link.a), str(link.b), link.circuit) for link in topo.links] == [
        ("ams1:ge-0/0/0", "lon1:ge-0/0/0", "AMS-LON-01")]
    assert "fxp0" not in topo.addresses["ams1"]
    assert topo.vrf("ams1", "ge-0/0/1") == "CUST"


def test_a_policy_that_reads_its_topology_from_the_inventory(tmp_path):
    from holddown import policy as pol
    base = tmp_path / "policy.yaml"
    text = (Path(__file__).with_name("policy.yaml").read_text()
            .replace("topology:\n  file: topology.yaml", "topology:\n  source: inventory"))
    base.write_text(text)
    with pytest.raises(SystemExit, match="needs the policy's `inventory`"):
        pol.load(base)
    base.write_text(text + "\ninventory:\n  source: nautobot\n")
    policy = pol.load(base)
    assert policy.inventory.wants_topology and policy.topology.links == ()


def test_netbox_read_directly(monkeypatch):
    from holddown.inventory import netbox
    rows = {"dcim/devices": [{"name": "ams1", "site": {"name": "ams"},
                              "tags": [{"name": "env:lab"}]}],
            "dcim/interfaces": [], "ipam/ip-addresses": []}
    asked = []

    def get(url, token, verify):
        asked.append((url, token, verify))
        path = url.split("/api/")[1].split("/?")[0]
        return {"count": len(rows[path]), "next": None, "results": rows[path]}
    monkeypatch.setattr(netbox, "_get", get)
    inventory = inv.load({"source": "netbox", "env": {
        "NETBOX_URL": "https://nb.example/", "NETBOX_TOKEN": "nbt_abc.def",
        "NETBOX_VERIFY_SSL": "false"}})
    inventory.wants_topology = True
    assert inventory.direct
    assert asyncio.run(inventory.refresh(None)) and inventory.topology_error == ""
    assert inventory.label("ams1") == "lab" and inventory.topology.site("ams1") == "ams"
    url, token, verify = asked[0]
    assert url.startswith("https://nb.example/api/dcim/devices/?") and "fields=name%2Ctags" \
        in url and token == "nbt_abc.def" and verify is False
    assert "mgmt_only=true" in asked[1][0]


def test_netbox_through_its_mcp_server_when_the_policy_names_one():
    assert not inv.load({"source": "netbox", "command": "uvx"}).direct
    assert inv.load({"source": "netbox"}).direct


def test_netbox_direct_without_its_url_is_production():
    inventory = inv.load({"source": "netbox"})
    inventory.facts = {"xe1": inv.Facts("lab")}
    assert not asyncio.run(inventory.refresh(None))
    assert "NETBOX_URL" in inventory.error and inventory.label("xe1") == "production"
