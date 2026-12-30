"""The source of truth is read again when a change is judged and when it is committed, and a
change it would now have judged otherwise is not committed."""
import asyncio
import copy
from urllib.parse import parse_qs, urlsplit

import pytest
from test_change_set import (  # noqa: F401  (policy, state and signed are fixtures)
    ADDRESS,
    COMMIT,
    COMMIT_SET,
    MAKE,
    TIMER,
    Routers,
    approve,
    change,
    events,
    look,
    play,
    policy,
    set_id,
    signed,
    state,
)

from holddown import inventory as inv
from holddown import policy as pol
from holddown import proxy
from holddown.inventory import nautobot, netbox
from holddown.state import DiskRecords, Plan, Session


def port(name, there=None, active=True, mgmt=False, path=("2:c1",)):
    return {"name": name, "mgmt_only": mgmt, "vrf": None, "ip_addresses": [],
            "connected_interface": there and {"name": name, "device": {"name": there}},
            "_path": {"is_active": active, "path": list(path)} if there else None}


def device(name, tag, *ports):
    return {"name": name, "tags": [{"name": tag}], "location": {"name": "lab"},
            "interfaces": list(ports)}


class Source:
    """A Nautobot that a test can change while an agent works."""

    def __init__(self):
        self.reads, self.broken = 0, False
        self.devices = {
            one: device(one, "env:production", port("GigabitEthernet1", mgmt=True),
                        port("GigabitEthernet2", other), port("GigabitEthernet3", other))
            for one, other in (("xe1", "xe2"), ("xe2", "xe1"))}

    def port(self, router, at):
        return self.devices[router]["interfaces"][at - 1]

    def post(self, url, token, verify, body):
        if self.broken:
            raise RuntimeError("Nautobot is not answering")
        self.reads += body["query"] == nautobot.QUERY
        return copy.deepcopy(list(self.devices.values()))


@pytest.fixture
def source(policy, monkeypatch):  # noqa: F811
    found = Source()
    monkeypatch.setattr(nautobot, "_post", found.post)
    policy.inventory = inv.load({"source": "nautobot", "env": {
        "NAUTOBOT_URL": "http://sot", "NAUTOBOT_TOKEN": "x"}})
    policy.inventory.wants_topology = True
    return found


SHUT = "+ interface GigabitEthernet[2] shutdown"
GI2 = {"xe1": SHUT, "xe2": SHUT}


def test_only_a_change_has_the_source_read_again(policy, source):  # noqa: F811
    async def script(call):
        await call(*look("xe1"))
        seen = [source.reads]
        await call(*look("xe1"))
        seen.append(source.reads)
        await call(COMMIT, {**change("xe1"), "dry_run": True})
        seen.append(source.reads)
        await call(COMMIT, {**change("xe1"), **TIMER})
        return [*seen, source.reads]

    assert play(policy, Routers(), script)[1] == [1, 1, 2, 3]
    assert events("confirmed") == [] and events("committed")


def test_calls_that_wait_together_share_one_read(policy, source):  # noqa: F811
    """The first read began before the others came in, so it is not theirs: they share the
    next one."""
    async def main():
        await asyncio.gather(*(proxy.refresh_inventory(policy, None, fresh=True)
                               for _ in range(5)))
    asyncio.run(main())
    assert source.reads == 2


def lose_the_second_link(source):
    source.port("xe1", 3)["_path"]["is_active"] = False


def relabel(source):
    source.port("xe1", 2)["mgmt_only"] = True


@pytest.mark.parametrize("move, says", [
    (lose_the_second_link, "no redundant path"),
    (relabel, "management interfaces of xe1 are now GigabitEthernet1, GigabitEthernet2")])
def test_a_commit_is_refused_when_the_source_says_otherwise(
        policy, source, move, says):  # noqa: F811
    session, routers = Session(), Routers(GI2)

    async def script(call):
        await call(COMMIT, {**change("xe1"), "dry_run": True})
        _, asked = await call(COMMIT, {**change("xe1"), **TIMER})
        move(source)
        return asked, await call(COMMIT, {**change("xe1"), **TIMER})

    asked, (refused, text) = play(policy, routers, script, session)[1]
    assert "(approval-required)" in asked
    assert refused and "(inventory-changed)" in text and says in text
    assert routers.sent(COMMIT) == [] and not session.plans and not session.requests
    assert events("decision")[-1]["rule"] == "inventory-changed"


def test_a_change_elsewhere_in_the_source_changes_nothing(policy, source):  # noqa: F811
    async def script(call):
        await call(COMMIT, {**change("xe1"), "dry_run": True})
        source.devices["new"] = device("new", "env:lab", port("GigabitEthernet9"))
        return await call(COMMIT, {**change("xe1"), **TIMER})

    refused, _ = play(policy, Routers(), script)[1]
    assert not refused and events("committed")


def test_a_lab_router_made_production_needs_what_production_needs(policy, source):  # noqa: F811
    source.devices["xe1"]["tags"] = [{"name": "env:lab"}]
    routers = Routers(GI2)

    async def script(call):
        await call(COMMIT, {**change("xe1"), "dry_run": True})
        source.devices["xe1"]["tags"] = [{"name": "env:production"}]
        return await call(COMMIT, {**change("xe1"), **TIMER})

    refused, text = play(policy, routers, script)[1]
    assert refused and "(approval-required)" in text and routers.sent(COMMIT) == []


def test_a_source_that_is_down_at_the_commit_makes_every_router_production(
        policy, source):  # noqa: F811
    source.devices["xe1"]["tags"] = [{"name": "env:lab"}]
    routers = Routers(GI2)

    async def script(call):
        source.broken = True
        return await call(COMMIT, {**change("xe1"), **TIMER})

    refused, text = play(policy, routers, script)[1]
    assert refused and "(plan-first)" in text and routers.sent(COMMIT) == []


def test_an_approved_set_is_refused_when_the_source_says_otherwise(
        source, signed, monkeypatch, capsys):  # noqa: F811
    """The approval was for the analysis as it was: the answer says what changed, and not
    that the signature is wrong."""
    policy, alice = signed  # noqa: F811
    assert policy.inventory
    routers, session = Routers(GI2), Session()

    async def script(call):
        made = await call(MAKE, {"changes": [change("xe1"), change("xe2")]})
        name = {"change_set": set_id([made])}
        await call(COMMIT_SET, name)
        [request] = events("approval-requested")
        approve(monkeypatch, policy, alice, request["request"])
        lose_the_second_link(source)
        return await call(COMMIT_SET, name)

    refused, text = play(policy, routers, script, session)[1]
    assert refused and "(inventory-changed)" in text and "make the set again" in text
    assert routers.sent(COMMIT) == [] and not session.sets
    assert not events("approval-rejected")


def test_an_approved_set_is_committed_when_nothing_moved(
        source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    assert policy.inventory
    routers = Routers(GI2)

    async def script(call):
        made = await call(MAKE, {"changes": [change("xe1"), change("xe2")]})
        name = {"change_set": set_id([made])}
        await call(COMMIT_SET, name)
        approve(monkeypatch, policy, alice, events("approval-requested")[0]["request"])
        return await call(COMMIT_SET, name)

    refused, text = play(policy, routers, script)[1]
    assert not refused, text
    assert routers.sent(COMMIT) == ["xe1", "xe2"]


def test_a_plan_read_back_from_disk_compares_the_same(policy, source, tmp_path):  # noqa: F811
    asyncio.run(proxy.refresh_inventory(policy, None))
    shown = {"xe1": {"bgp": {"10.0.0.2": True}, "interfaces": {"GigabitEthernet2": True}}}
    record = pol.impact_record(policy, [("xe1", ADDRESS)], shown)
    plans = DiskRecords("plans", ("test", "alice"), Plan, 3600)
    plans["a" * 64] = Plan("xe1", ADDRESS, ("interface.ip",), "", impact=record, state=shown,
                           mgmt=list(policy.mgmt("xe1")))
    back = plans["a" * 64]
    again = pol.impact_record(policy, [("xe1", back.diff)], back.state)
    assert pol.inventory_moved(policy, back.impact, again,
                               [("xe1", "production", back.mgmt)]) == []


# --- what is read

@pytest.mark.parametrize("raw", [
    {"only": {"sites": "ams"}}, {"only": {"site": []}}, {"only": {}}, {"only": "ams"},
    {"max_objects": 0}, {"max_objects": "many"}, {"max_objects": True}])
def test_a_limit_that_cannot_work_stops_the_proxy(raw):
    with pytest.raises(SystemExit, match="inventory"):
        inv.load({"source": "netbox", **raw})


CABLED = {"connected_endpoints_type": "dcim.interface", "connected_endpoints_reachable": True}


def netbox_get(asked, circuit="active", refused=()):
    """NetBox 4.7.6 with two routers whose link runs through a patch panel and a circuit."""
    ports = [{"id": number, "name": "e1", "device": {"name": name}, "vrf": None, **CABLED,
              "connected_endpoints": [{"name": "e1", "device": {"name": other}}],
              "link_peers_type": "dcim.frontport", "link_peers": [{"id": 50}]}
             for number, name, other in ((1, "a", "b"), (2, "b", "a"))]
    node = "http://nb/api/dcim/interfaces/{}/"
    rows = {"dcim/devices": [{"id": 11, "name": "a", "site": {"name": "s"}, "tags": []},
                             {"id": 12, "name": "b", "site": {"name": "s"}, "tags": []}],
            "dcim/interfaces": ports, "ipam/ip-addresses": [],
            "circuits/circuits": [{"id": 7, "status": {"value": circuit}}],
            "circuits/circuit-terminations": [{"id": 70, "circuit": {"id": 7}}]}

    def get(url, token, verify):
        path = urlsplit(url).path.removeprefix("/api/").strip("/")
        asked.append((path, parse_qs(urlsplit(url).query)))
        if path in refused:
            raise RuntimeError("NetBox answered 403 Forbidden")
        if path.endswith("/paths"):
            return [{"path": [[{"id": 1, "url": node.format(1)}],
                              [{"id": 5, "url": "http://nb/api/dcim/cables/5/"}],
                              [{"id": 2, "url": node.format(2)}]]}]
        found = rows[path]
        return {"count": len(found), "next": None, "results": found}
    return get


def read_netbox(monkeypatch, settings=None, **said):
    asked = []
    monkeypatch.setattr(netbox, "_get", netbox_get(asked, **said))
    inventory = inv.load({"source": "netbox", "env": {
        "NETBOX_URL": "http://nb", "NETBOX_TOKEN": "x"}, **(settings or {})})
    inventory.wants_topology = True
    asyncio.run(inventory.refresh(None))
    return inventory, asked


def test_netbox_reads_the_devices_the_policy_names(monkeypatch):
    inventory, asked = read_netbox(monkeypatch, {"only": {"site": ["ams", "lon"], "tag": "x"}})
    assert inventory.error == "" and inventory.topology_error == ""
    for path, query in asked:
        if path == "dcim/devices":
            assert query["site"] == ["ams", "lon"] and query["tag"] == ["x"]
        if path in ("dcim/interfaces", "ipam/ip-addresses"):
            assert query["device_id"] == ["11", "12"] and "site" not in query
    assert all("device_id" not in query for _, query in read_netbox(monkeypatch)[1])


def test_more_objects_than_the_policy_allows_is_an_error(monkeypatch):
    assert read_netbox(monkeypatch, {"max_objects": 2})[0].error == ""      # it has two devices
    inventory, _ = read_netbox(monkeypatch, {"max_objects": 1})             # in one page
    assert "more than 1 objects (max_objects)" in inventory.error
    assert inventory.label("a") == "production"

    def endless(url, token, verify):
        return {"count": 900, "next": "more", "results": [{"id": 1, "name": "a"}] * 100}
    monkeypatch.setattr(netbox, "_get", endless)
    inventory = inv.load({"source": "netbox", "max_objects": 300, "env": {
        "NETBOX_URL": "http://nb", "NETBOX_TOKEN": "x"}})
    assert not asyncio.run(inventory.refresh(None)) and "more than 300" in inventory.error


def test_more_devices_than_the_policy_allows_in_nautobot(monkeypatch):
    monkeypatch.setattr(nautobot, "_post", lambda *args: [device("a", "env:lab"),
                                                          device("b", "env:lab")])
    env = {"NAUTOBOT_URL": "http://x", "NAUTOBOT_TOKEN": "t"}
    for limit, fine in ((2, True), (1, False)):
        inventory = inv.load({"source": "nautobot", "max_objects": limit, "env": env})
        assert asyncio.run(inventory.refresh(None)) is fine
        assert inventory.label("a") == ("lab" if fine else "production")


@pytest.mark.parametrize("said, why", [
    ({}, ""),
    ({"circuit": "offline"}, "its circuit is offline"),
    ({"circuit": "offline", "refused": ("circuits/circuit-terminations",)},
     "circuits behind its patch panel cannot be checked"),
    ({"refused": ("circuits/circuits",)}, "circuits behind its patch panel cannot be checked")])
def test_a_circuit_behind_a_patch_panel_in_netbox(monkeypatch, said, why):
    inventory, asked = read_netbox(monkeypatch, **said)
    assert inventory.topology_error == ""
    assert inventory.left_out == ((f"a:e1 - b:e1 ({why})",) if why else ())
    if not said:                            # nothing is asked where every circuit is active
        assert not [path for path, _ in asked if "terminations" in path]


@pytest.mark.parametrize("status, why", [("Active", ""), ("Offline", "its circuit is offline")])
def test_a_circuit_behind_a_patch_panel_in_nautobot(monkeypatch, status, why):
    devices = [device(one, "env:lab", port("e1", other, path=("2:c1", "9:panel", "53:end")))
               for one, other in (("a", "b"), ("b", "a"))]
    queries = []

    def post(url, token, verify, body):
        queries.append(body["query"])
        if body["query"] == nautobot.ENDS_QUERY:
            return [{"id": "end", "circuit": {"status": {"name": status}}}]
        return devices
    monkeypatch.setattr(nautobot, "_post", post)
    raw = asyncio.run(nautobot.topology(
        None, {"only": {"site": "ams", "tag": ["x", "y"]}},
        {"NAUTOBOT_URL": "http://x", "NAUTOBOT_TOKEN": "t"}))
    assert raw["left_out"] == ([f"a:e1 - b:e1 ({why})"] if why else [])
    assert '(limit: $limit, offset: $offset, location: ["ams"], tags: ["x", "y"])' in queries[0]


