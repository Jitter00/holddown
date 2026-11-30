"""Inventory: device facts from a source of truth, and what the rules do with them."""
import asyncio
from pathlib import Path

import pytest
from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session as connect
from test_proxy import CASES, upstream_for

from holddown import inventory as inv
from holddown import policy as pol
from holddown import proxy
from holddown.state import Session

LAB = Path(__file__).parents[1] / "lab"
XE = '<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><interface>%s</interface></native>'


def netbox(devices, interfaces, calls=None, broken=False):
    """A stand-in for netbox-mcp-server holding these devices and management interfaces."""
    server = FastMCP("fake-netbox")

    @server.tool()
    def netbox_get_objects(object_type: str, filters: dict, fields: list[str] | None = None,
                           limit: int = 5, offset: int = 0) -> dict:
        if calls is not None:
            calls.append((object_type, filters, limit, offset))
        if broken:
            raise RuntimeError("NetBox is not answering")
        rows = devices if object_type == "dcim.device" else interfaces
        page = rows[offset:offset + limit]
        more = offset + limit < len(rows)
        return {"count": len(rows), "next": "more" if more else None, "previous": None,
                "results": page}

    return server


def device(name, *tags):
    return {"name": name, "tags": [{"name": tag} for tag in tags]}


def port(device_name, name):
    return {"name": name, "device": {"name": device_name}}


DEVICES = [device("xe1", "env:production"), device("xe2", "env:lab"), device("xe3"),
           device("xe4", "env:lab", "env:production"), device("xe5", "env:staging", "blue")]
PORTS = [port("xe1", "GigabitEthernet3"), port("xe2", "GigabitEthernet1"),
         port("xe2", "GigabitEthernet4")]


def fetch(server, settings=None):
    inventory = inv.load({"source": "netbox", **(settings or {})})

    async def main():
        async with connect(server) as client:
            return await inventory.refresh(client)

    return asyncio.run(main()), inventory


def test_netbox_facts():
    ok, inventory = fetch(netbox(DEVICES, PORTS))
    assert ok and inventory.error == ""
    assert inventory.facts["xe1"] == inv.Facts("production", ("GigabitEthernet3",))
    assert inventory.facts["xe2"] == inv.Facts("lab", ("GigabitEthernet1", "GigabitEthernet4"))
    assert inventory.label("xe5") == "staging"
    # No environment tag, two that disagree, or a router NetBox does not know: production.
    assert [inventory.label(name) for name in ("xe3", "xe4", "unknown")] == ["production"] * 3
    assert inventory.mgmt("xe3") is None and inventory.mgmt("unknown") is None


def test_netbox_pages_are_followed():
    calls = []
    many = [device(f"r{n}", "env:lab") for n in range(250)]
    ok, inventory = fetch(netbox(many, [], calls))
    assert ok and len(inventory.facts) == 250
    assert [c[3] for c in calls if c[0] == "dcim.device"] == [0, 100, 200]


def test_another_tag_prefix():
    ok, inventory = fetch(netbox([device("xe1", "tier:lab")], []), {"environment_tag_prefix": "tier:"})
    assert ok and inventory.label("xe1") == "lab"


def test_when_the_source_fails_every_router_is_production():
    ok, inventory = fetch(netbox(DEVICES, PORTS))
    assert inventory.label("xe2") == "lab"

    async def again():
        async with connect(netbox(DEVICES, PORTS, broken=True)) as client:
            return await inventory.refresh(client)

    assert asyncio.run(again()) is False
    assert "not answering" in inventory.error
    assert inventory.label("xe2") == "production" and inventory.facts == {}


def test_staleness():
    inventory = inv.load({"source": "netbox", "refresh_minutes": 2})
    assert inventory.stale(now=1000.0)
    inventory.fetched_at = 1000.0
    assert not inventory.stale(now=1100.0) and inventory.stale(now=1120.0)


def test_an_unknown_source_is_refused():
    with pytest.raises(SystemExit):
        inv.load({"source": "spreadsheet"}).source  # noqa: B018


def test_the_env_file_holds_the_token(tmp_path):
    secrets = tmp_path / "inventory-settings"
    secrets.write_text("# for the inventory's MCP server\nNETBOX_TOKEN='nbt_abc.def'\nNETBOX_URL=http://sot:8000\n")
    inventory = inv.load({"source": "netbox", "env": {"LOG_LEVEL": "WARNING"}, "env_file": str(secrets)})
    environment = inventory.environment()
    assert environment["NETBOX_TOKEN"] == "nbt_abc.def" and environment["NETBOX_URL"] == "http://sot:8000"
    assert environment["LOG_LEVEL"] == "WARNING"


def test_the_policy_takes_labels_from_the_inventory_alone(tmp_path):
    text = (LAB / "cml-iosxe" / "policy.yaml").read_text() + "\ninventory:\n  source: netbox\n  command: uvx\n  args: [netbox-mcp-server]\n"
    path = tmp_path / "policy.yaml"
    path.write_text(text)
    policy = pol.load(path)
    # The policy file says xe2 is lab; with an inventory configured and nothing read from it
    # yet, nothing is.
    assert policy.devices["xe2"] == "lab" and policy.label("xe2") == "production"
    policy.inventory.facts = {"xe2": inv.Facts("lab"), "xe1": inv.Facts("production", ("GigabitEthernet3",))}
    assert policy.label("xe2") == "lab" and policy.label("xe1") == "production"
    assert policy.mgmt("xe1") == ("GigabitEthernet3",) and policy.mgmt("xe2") is None


@pytest.mark.parametrize("adapter,mgmt,diff,expected", [
    # Without an inventory the lab's interface is assumed; with one, the named ones are.
    ("iosxe", None, "+ interface GigabitEthernet[1] shutdown", ("lockout",)),
    ("iosxe", ("GigabitEthernet3",), "+ interface GigabitEthernet[1] shutdown", ("other",)),
    ("iosxe", ("GigabitEthernet3",), "+ interface GigabitEthernet[3] description = x", ("lockout",)),
    ("iosxe", ("GigabitEthernet3",), "+ interface GigabitEthernet[3.10] description = x", ("lockout",)),
    ("iosxe", ("GigabitEthernet3",), "+ interface GigabitEthernet[30] description = x", ("description",)),
    ("iosxe", ("GigabitEthernet3", "Loopback9"), "+ interface Loopback[9] shutdown", ("lockout",)),
    ("iosxr", ("GigabitEthernet0/0/0/1",), "+ interfaces interface[GigabitEthernet0/0/0/1] shutdown", ("lockout",)),
    ("iosxr", ("GigabitEthernet0/0/0/1",), "+ interfaces interface[MgmtEth0/RP0/CPU0/0] shutdown", ("other",)),
    ("iosxr", None, "+ interfaces interface[MgmtEth0/RP0/CPU0/0] shutdown", ("lockout",)),
    ("ios", ("GigabitEthernet0/3",), "+ interface GigabitEthernet0/3 / shutdown", ("lockout",)),
    ("ios", ("GigabitEthernet0/3",), "+ int gi0/3 / shutdown", ("lockout",)),
    ("ios", ("GigabitEthernet0/3",), "+ interface range GigabitEthernet0/1 , GigabitEthernet0/3 / shutdown", ("lockout",)),
    ("ios", ("GigabitEthernet0/3",), "+ interface GigabitEthernet0/30 / shutdown", ("other",)),
    ("ios", ("GigabitEthernet0/3",), "+ interface Ethernet0/0 / description x", ("description",)),
    ("ios", ("GigabitEthernet0/3",), "+ interface Ethernet0/1 / interface GigabitEthernet0/3", ("lockout",)),
    ("ios", None, "+ interface Ethernet0/0 / description x", ("lockout",)),
    # Junos and SR Linux keep their own management interface and add the named ones.
    ("junos", ("ge-0/0/5",), "[edit interfaces ge-0/0/5]\n+   description x;", ("lockout",)),
    ("junos", ("ge-0/0/5",), "[edit interfaces fxp0]\n+   description x;", ("lockout",)),
    ("junos", ("ge-0/0/5",), "[edit interfaces ge-0/0/50]\n+   description x;", ("description",)),
    ("srlinux", ("ethernet-1/9",), "insert / interface ethernet-1/9 description x", ("lockout",)),
    ("srlinux", ("ethernet-1/9",), "insert / interface ethernet-1/90 description x", ("description",)),
])
def test_management_interfaces_named_by_the_inventory(adapter, mgmt, diff, expected):
    from holddown import adapters
    assert adapters.get(adapter).findings(diff, mgmt) == expected


def test_the_proxy_reads_the_inventory_and_judges_by_it(tmp_path, monkeypatch):
    """xe1 is production in the policy file and its management interface is assumed to be
    GigabitEthernet1. The inventory says it is a lab router managed over GigabitEthernet2."""
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path))
    case = CASES["iosxe"]
    path = tmp_path / "policy.yaml"
    path.write_text(case["policy"].read_text() + "\ninventory:\n  source: netbox\n  command: x\n")
    policy, session, calls = pol.load(path), Session(), []
    a = policy.adapter
    change = {a.router: "xe1", a.config: case["config"]}
    source_calls = []
    source = netbox([device("xe1", "env:lab"), device("xe2", "env:production")],
                    [port("xe1", "GigabitEthernet2")], source_calls)

    async def main():
        async with connect(upstream_for(case, policy, calls)) as upstream, connect(source) as sot:
            async with connect(proxy.build(upstream, policy, session, sot)) as agent:
                first = await agent.call_tool(policy.commit, {**change, a.dry_run: True})
                again = await agent.call_tool(policy.commit, {**change, a.router: "xe2"})
                return first, again

    first, again = asyncio.run(main())
    # The dry-run reply (a description on GigabitEthernet2) is now a change to the management
    # interface.
    assert not first.isError and next(iter(session.plans.values())).findings == ("lockout",)
    # xe2 is lab in the policy file; the inventory makes it production.
    assert again.isError and "(plan-first)" in again.content[0].text
    # One read of the inventory served both calls.
    assert len([c for c in source_calls if c[0] == "dcim.device"]) == 1
