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


def device(name):
    return {"name": name}


def port(device_name, name):
    return {"name": name, "device": {"name": device_name}}


DEVICES = [device("xe1"), device("xe2"), device("xe3")]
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
    assert inventory.facts["xe1"] == inv.Facts(("GigabitEthernet3",))
    assert inventory.facts["xe2"] == inv.Facts(("GigabitEthernet1", "GigabitEthernet4"))
    assert inventory.mgmt("xe3") is None and inventory.mgmt("unknown") is None


def test_netbox_says_what_platform_a_device_is():
    def of(name, slug=None, vendor=None):
        return {"name": name, "platform": slug and {"slug": slug, "name": f"x {slug}"},
                "device_type": vendor and {"manufacturer": {"name": vendor}}}
    devices = [of("xe1", "cisco_xe"), of("vsrx1", vendor="Juniper"), of("cat1", "cat9k"),
               of("old1", vendor="Cisco"), device("bare"),
               # Devices of one name say something only when they say the same.
               of("twin", "ios"), of("twin", "nxos"), of("pair", "eos"), of("pair", "arista_eos")]
    _, inventory = fetch(netbox(devices, PORTS))
    assert inventory.facts["xe1"] == inv.Facts(("GigabitEthernet3",), "iosxe",
                                               "platform cisco_xe")
    assert inventory.platform("vsrx1") == ("junos", "vendor Juniper")
    assert inventory.platform("pair") == ("eos", "platform eos")
    for name in ("cat1", "old1", "bare", "twin", "not there"):
        assert inventory.platform(name) is None, name
    # With the policy's own words for a platform, as `holddown init --platform` leaves them.
    _, inventory = fetch(netbox(devices, PORTS), {"platforms": {"cat9k": "iosxe"}})
    assert inventory.platform("cat1") == ("iosxe", "platform cat9k, as given")


@pytest.mark.parametrize("words", [["cat9k=iosxe"], {"cat9k": "catos"}, "iosxe"])
def test_platforms_that_cannot_be_read_stop_the_policy_from_loading(words):
    with pytest.raises(SystemExit, match="platform"):
        inv.load({"source": "netbox", "platforms": words})


def test_netbox_pages_are_followed():
    calls = []
    many = [device(f"r{n}") for n in range(250)]
    ok, inventory = fetch(netbox(many, [], calls))
    assert ok and len(inventory.facts) == 250
    assert [c[3] for c in calls if c[0] == "dcim.device"] == [0, 100, 200]


def test_when_the_source_fails_the_management_interfaces_stay():
    _, inventory = fetch(netbox(DEVICES, PORTS))

    async def again():
        async with connect(netbox(DEVICES, PORTS, broken=True)) as client:
            return await inventory.refresh(client)

    assert asyncio.run(again()) is False
    assert "not answering" in inventory.error
    # The management interfaces last read still count: forgetting them would lift a protection.
    assert inventory.mgmt("xe2") == ("GigabitEthernet1", "GigabitEthernet4")
    assert inventory.mgmt("never-seen") is None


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


def test_the_policy_takes_management_interfaces_from_the_inventory(tmp_path):
    text = (LAB / "cml-iosxe" / "policy.yaml").read_text() + "\ninventory:\n  source: netbox\n  command: uvx\n  args: [netbox-mcp-server]\n"
    path = tmp_path / "policy.yaml"
    path.write_text(text)
    policy = pol.load(path)
    policy.inventory.facts = {"xe2": inv.Facts(), "xe1": inv.Facts(("GigabitEthernet3",))}
    assert policy.mgmt("xe1") == ("GigabitEthernet3",) and policy.mgmt("xe2") is None


@pytest.mark.parametrize("adapter,mgmt,diff,expected", [
    # Without an inventory the lab's interface is assumed; with one, the named ones are.
    ("iosxe", None, "+ interface GigabitEthernet[1] shutdown", ("lockout.mgmt",)),
    ("iosxe", ("GigabitEthernet3",), "+ interface GigabitEthernet[1] shutdown", ("interface.admin",)),
    ("iosxe", ("GigabitEthernet3",), "+ interface GigabitEthernet[3] description = x", ("lockout.mgmt",)),
    ("iosxe", ("GigabitEthernet3",), "+ interface GigabitEthernet[3.10] description = x", ("lockout.mgmt",)),
    ("iosxe", ("GigabitEthernet3",), "+ interface GigabitEthernet[30] description = x", ("description",)),
    ("iosxe", ("GigabitEthernet3", "Loopback9"), "+ interface Loopback[9] shutdown", ("lockout.mgmt",)),
    ("iosxr", ("GigabitEthernet0/0/0/1",), "+ interfaces interface[GigabitEthernet0/0/0/1] shutdown", ("lockout.mgmt",)),
    ("iosxr", ("GigabitEthernet0/0/0/1",), "+ interfaces interface[MgmtEth0/RP0/CPU0/0] shutdown", ("interface.admin",)),
    ("iosxr", None, "+ interfaces interface[MgmtEth0/RP0/CPU0/0] shutdown", ("lockout.mgmt",)),
    ("ios", ("GigabitEthernet0/3",), "+ interface GigabitEthernet0/3 / shutdown", ("lockout.mgmt",)),
    ("ios", ("GigabitEthernet0/3",), "+ int gi0/3 / shutdown", ("lockout.mgmt",)),
    ("ios", ("GigabitEthernet0/3",), "+ interface range GigabitEthernet0/1 , GigabitEthernet0/3 / shutdown", ("lockout.mgmt",)),
    ("ios", ("GigabitEthernet0/3",), "+ interface GigabitEthernet0/30 / shutdown", ("interface.admin",)),
    ("ios", ("GigabitEthernet0/3",), "+ interface Ethernet0/0 / description x", ("description",)),
    ("ios", ("GigabitEthernet0/3",), "+ interface Ethernet0/1 / interface GigabitEthernet0/3", ("lockout.mgmt",)),
    ("ios", None, "+ interface Ethernet0/0 / description x", ("lockout.mgmt",)),
    # Junos and SR Linux keep their own management interface and add the named ones.
    ("junos", ("ge-0/0/5",), "[edit interfaces ge-0/0/5]\n+   description x;", ("lockout.mgmt",)),
    ("junos", ("ge-0/0/5",), "[edit interfaces fxp0]\n+   description x;", ("lockout.mgmt",)),
    ("junos", ("ge-0/0/5",), "[edit interfaces ge-0/0/50]\n+   description x;", ("description",)),
    ("srlinux", ("ethernet-1/9",), "insert / interface ethernet-1/9 description x", ("lockout.mgmt",)),
    ("srlinux", ("ethernet-1/9",), "insert / interface ethernet-1/90 description x", ("description",)),
    # Management on a subinterface, a unit or an SVI: it, and what it sits on, not the one
    # beside it.
    ("iosxe", ("GigabitEthernet3.100",), "+ interface GigabitEthernet[3.100] shutdown", ("lockout.mgmt",)),
    ("iosxe", ("GigabitEthernet3.100",), "+ interface GigabitEthernet[3] shutdown", ("lockout.mgmt",)),
    ("iosxe", ("GigabitEthernet3.100",), "+ interface GigabitEthernet[3.200] shutdown", ("interface.admin",)),
    ("iosxe", ("Vlan10",), "+ interface Vlan[10] shutdown", ("lockout.mgmt",)),
    ("iosxe", ("Vlan10",), "+ interface Vlan[100] shutdown", ("interface.admin",)),
    ("ios", ("GigabitEthernet0/3.100",), "+ interface GigabitEthernet0/3 / shutdown", ("lockout.mgmt",)),
    ("ios", ("GigabitEthernet0/3.100",), "+ interface GigabitEthernet0/3.200 / shutdown", ("interface.admin",)),
    ("iosxr", ("GigabitEthernet0/0/0/1.100",), "+ interfaces interface[GigabitEthernet0/0/0/1.100] shutdown", ("lockout.mgmt",)),
    ("iosxr", ("GigabitEthernet0/0/0/1.100",), "+ interfaces interface[GigabitEthernet0/0/0/1.200] shutdown", ("interface.admin",)),
    ("eos", ("Ethernet3.100",), "+ interfaces interface[Ethernet3] subinterfaces subinterface[100] config enabled = false", ("lockout.mgmt",)),
    ("eos", ("Ethernet3.100",), "+ interfaces interface[Ethernet3] subinterfaces subinterface[200] config enabled = false", ("interface.admin",)),
    ("eos", ("Ethernet3.100",), "+ interfaces interface[Ethernet3] config enabled = false", ("lockout.mgmt",)),
    ("junos", ("irb.10",), "[edit interfaces irb unit 10 family inet]\n+   address 10.0.0.1/24;", ("lockout.mgmt",)),
    ("junos", ("irb.10",), "[edit interfaces irb]\n+   disable;", ("lockout.mgmt",)),
    ("junos", ("irb.10",), "[edit interfaces irb unit 100 family inet]\n+   address 10.0.0.1/24;", ("interface.address",)),
    ("junos_netconf", ("irb.10",), "+ interfaces interface[irb] unit[10] family inet address[10.0.0.1/24] name = 10.0.0.1/24", ("lockout.mgmt",)),
    ("junos_netconf", ("irb.10",), "+ interfaces interface[irb] unit[100] disable", ("interface.admin",)),
    ("srlinux", ("irb0.10",), "insert / interface irb0 subinterface 10 admin-state disable", ("lockout.mgmt",)),
    ("srlinux", ("irb0.10",), "insert / interface irb0 subinterface 100 admin-state disable", ("interface.admin",)),
    ("srlinux", ("irb0.10",), "delete / network-instance default interface irb0.10", ("lockout.mgmt",)),
])
def test_management_interfaces_named_by_the_inventory(adapter, mgmt, diff, expected):
    from holddown import adapters
    assert adapters.get(adapter).findings(diff, mgmt) == expected


def test_the_proxy_reads_the_inventory_and_judges_by_it(tmp_path, monkeypatch):
    """The management interface of xe1 is assumed to be GigabitEthernet1. The inventory says
    it is managed over GigabitEthernet2."""
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path))
    case = CASES["iosxe"]
    path = tmp_path / "policy.yaml"
    path.write_text(case["policy"].read_text() + "\ninventory:\n  source: netbox\n  command: x\n")
    policy, session, calls = pol.load(path), Session(), []
    a = policy.adapter
    change = {a.router: "xe1", a.config: case["config"]}
    source_calls = []
    source = netbox([device("xe1"), device("xe2")],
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
    assert not first.isError and next(iter(session.plans.values())).findings == ("lockout.mgmt",)
    assert again.isError and "(plan-first)" in again.content[0].text
    # The dry run and the commit were each judged on a read of their own.
    assert len([c for c in source_calls if c[0] == "dcim.device"]) == 2


def nautobot_reply(body):
    """What Nautobot's GraphQL API returns for the device query, a page at a time."""
    rows = [
        {"name": "xr1", "platform": {"name": "IOS XR", "network_driver": "cisco_xr"},
         "interfaces": [{"name": "MgmtEth0/RP0/CPU0/0", "mgmt_only": True},
                        {"name": "GigabitEthernet0/0/0/0", "mgmt_only": False}]},
        {"name": "xr2", "interfaces": [], "platform": None,
         "device_type": {"manufacturer": {"name": "Juniper Networks"}}},
        {"name": "xr3", "interfaces": []},
    ]
    offset, limit = body["variables"]["offset"], body["variables"]["limit"]
    return rows[offset:offset + limit]


def test_nautobot_facts(monkeypatch, tmp_path):
    from holddown.inventory import nautobot
    seen = []

    def post(url, token, verify, body):
        seen.append((url, token, verify))
        return nautobot_reply(body)

    monkeypatch.setattr(nautobot, "_post", post)
    settings = tmp_path / "settings"
    settings.write_text("NAUTOBOT_URL=http://sot:8080\nNAUTOBOT_TOKEN=abc\nNAUTOBOT_VERIFY_SSL=false\n")
    inventory = inv.load({"source": "nautobot", "env_file": str(settings)})
    assert inventory.direct
    assert asyncio.run(inventory.refresh(None)) and seen == [("http://sot:8080", "abc", False)]
    assert inventory.facts["xr1"] == inv.Facts(("MgmtEth0/RP0/CPU0/0",), "iosxr",
                                               "platform IOS XR")
    assert inventory.platform("xr2") == ("junos", "vendor Juniper Networks")
    assert inventory.facts["xr3"] == inv.Facts()

    monkeypatch.setattr(nautobot, "PAGE", 2)
    assert asyncio.run(inventory.refresh(None)) and len(inventory.facts) == 3


def test_nautobot_without_a_token_or_an_answer_says_so(monkeypatch):
    from holddown.inventory import nautobot
    monkeypatch.delenv("NAUTOBOT_URL", raising=False)
    monkeypatch.delenv("NAUTOBOT_TOKEN", raising=False)
    inventory = inv.load({"source": "nautobot"})
    assert asyncio.run(inventory.refresh(None)) is False and "NAUTOBOT_URL" in inventory.error

    def post(*_):
        raise RuntimeError("Nautobot answered 403 Forbidden")

    monkeypatch.setattr(nautobot, "_post", post)
    inventory = inv.load({"source": "nautobot", "env": {"NAUTOBOT_URL": "http://sot", "NAUTOBOT_TOKEN": "x"}})
    assert asyncio.run(inventory.refresh(None)) is False and "403" in inventory.error


def test_the_proxy_asks_a_direct_source_without_an_mcp_session(tmp_path, monkeypatch):
    from holddown.inventory import nautobot
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path))
    monkeypatch.setattr(nautobot, "_post", lambda url, token, verify, body: nautobot_reply(body))
    path = tmp_path / "policy.yaml"
    path.write_text(CASES["iosxr"]["policy"].read_text()
                    + "\ninventory:\n  source: nautobot\n  env: {NAUTOBOT_URL: http://sot, NAUTOBOT_TOKEN: x}\n")
    policy = pol.load(path)
    asyncio.run(proxy.refresh_inventory(policy, None))
    assert policy.mgmt("xr1") == ("MgmtEth0/RP0/CPU0/0",)
