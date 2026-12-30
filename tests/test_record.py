"""Reservations, links taken out of service, and records that are wrong: what an agent can
have written to the source of truth, when, and what is given back."""
import asyncio
import json
import re
import time

import pytest
from sot import NOW, OLD, Source
from test_change_set import (  # noqa: F401  (policy, state and signed are fixtures)
    COMMIT,
    COMMIT_SET,
    CONFIRM,
    CONFIRM_SET,
    MAKE,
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

from holddown import cli, ledger, notify, proxy
from holddown import impact as im
from holddown import record as rec
from holddown import state as st
from holddown import topology as tp
from holddown import writes as wr
from holddown.adapters import iosxe
from holddown.inventory import rest

RESERVE = {"prefixes": {"p2p": {"from": "10.0.0.0/16", "length": 31}},
           "vlans": {"access": {"group": "access"}}}
LINK = {"pool": "p2p", "ends": ["xe1:Et5", "xe2:Et5"], "cable": True}
SET = {"changes": [change("xe1"), change("xe2")]}
DIFFS = {router: f"+ interface GigabitEthernet[5] ip address primary address = {address}"
         for router, address in (("xe1", "10.0.0.2"), ("xe2", "10.0.0.3"))}
RUNNING, OSPF = "show running-config", iosxe.PLATFORM.igp[0][0]


class Shows(dict):
    """What routers answer by command, for the stand-in's `bgp`, which has it by router."""
    calls = ()

    def __bool__(self):
        return True

    def get(self, router, default=None):
        return dict.get(self, (router, self.calls[-1][1].get("command")), default)


def routers(shows=(), **given):
    made = Routers(bgp=Shows(shows), **given)
    made.bgp.calls = made.calls
    return made


@pytest.fixture(params=["netbox", "nautobot"])
def source(request, policy, monkeypatch):  # noqa: F811
    found = Source(request.param)
    monkeypatch.setattr(rest, "call", found)
    policy.writes = wr.load({"source": request.param, "env": {"X": "y"}, "reserve": RESERVE})
    return found


def reserved(call_result):
    refused, text = call_result
    assert not refused, text
    return text.split()[1]


def made_by_us(source):
    """How many objects there are besides those the source began with."""
    return sum(int(key) > 100 for kind in source.kinds.values() for key in kind)


def committed(call, policy, alice, monkeypatch, about):  # noqa: F811
    """Reserve, make the set, have it approved and commit it: the set's name."""
    async def run():
        key = reserved(await call(rec.RESERVE, about))
        made = await call(MAKE, {**SET, "reservation": key})
        assert not made[0], made
        name = {"change_set": set_id([made])}
        asked = await call(COMMIT_SET, name)
        assert "(approval-required)" in asked[1]
        approve(monkeypatch, policy, alice, events("approval-requested")[-1]["request"])
        done = await call(COMMIT_SET, name)
        assert not done[0], done
        for router in ("xe1", "xe2"):
            await call(*look(router))
        return name
    return run()


# -- a new link --------------------------------------------------------------------------


def test_a_new_link_is_reserved_then_active(source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    seen = []

    async def script(call):
        name = await committed(call, policy, alice, monkeypatch, LINK)
        seen.append((source.statuses("cables"), source.statuses("ip-addresses")))
        return await call(CONFIRM_SET, name)
    refused, _ = play(policy, routers(diffs=DIFFS), script)[1]
    assert not refused
    [(cables, addresses)] = seen
    assert sorted(cables.values()) == ["connected", "planned"]
    assert sorted(addresses.values()) == ["active", "active", "reserved", "reserved"]
    assert set(source.statuses("cables").values()) == {"connected"}
    held = {one["address"]: one for one in source.kinds["ip-addresses"].values()}
    assert held["10.0.0.2/31"]["on"] == ["5"] and held["10.0.0.3/31"]["on"] == ["6"]
    assert held["10.0.0.2/31"]["status"] == "active"
    assert [one["description"] for one in source.kinds["prefixes"].values()
            if one["prefix"] == "10.0.0.2/31"] == ["xe1:Et5 - xe2:Et5"]
    # The approver was shown each write, and nothing is left to do.
    shown = st.read_approval(events("approval-requested")[0]["request"])["diff"]
    assert "address 10.0.0.2/31: status reserved -> active, on xe1:Et5" in shown
    assert "NOTE" not in shown and not ledger.entries(policy.scope)
    assert {one["approver"] for one in events("source-written")} == {"alice"}


def test_a_reserved_address_is_on_no_interface_before_the_confirm(source, policy):  # noqa: F811
    """The topology reads the addresses of interfaces: one an agent reserved is none."""
    async def script(call):
        return await call(rec.RESERVE, LINK)
    play(policy, routers(), script)
    assert [one["on"] for one in source.kinds["ip-addresses"].values()
            if one["status"] == "reserved"] == [[], []]


def test_two_reservations_get_two_prefixes(source, policy):  # noqa: F811
    async def script(call):
        return (await call(rec.RESERVE, {"pool": "p2p", "name": "a"}),
                await call(rec.RESERVE, {"pool": "p2p", "name": "b"}))
    one, two = play(policy, routers(), script)[1]
    assert "prefix 10.0.0.2/31" in one[1] and "prefix 10.0.0.4/31" in two[1]


def test_a_prefix_with_addresses_in_it_is_passed_over(source, policy):  # noqa: F811
    source.kinds["ip-addresses"]["32"] = {"address": "10.0.0.3/32", "status": "active",
                                          "on": []}

    async def script(call):
        return await call(rec.FREE, {"pool": "p2p"}), await call(
            rec.RESERVE, {"pool": "p2p", "name": "a"})
    free, got = play(policy, routers(), script)[1]
    assert "10.0.0.2/31" not in free[1] and "10.0.0.4/31" in free[1]
    assert "prefix 10.0.0.4/31" in got[1]
    assert "10.0.0.2/31" not in {one["prefix"] for one in source.kinds["prefixes"].values()}


def test_a_denied_set_gives_its_reservation_back(source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811

    async def script(call):
        key = reserved(await call(rec.RESERVE, LINK))
        name = {"change_set": set_id([await call(MAKE, {**SET, "reservation": key})])}
        await call(COMMIT_SET, name)
        rid = events("approval-requested")[-1]["request"]
        st.write_approval(rid, {**st.read_approval(rid), "status": "denied"})
        return await call("get_router_list", {})
    play(policy, routers(diffs=DIFFS), script)
    assert made_by_us(source) == 0 and not ledger.entries(policy.scope)
    assert "was denied" in events("reservation-given-back")[0]["why"]


def test_a_rolled_back_set_gives_its_reservation_back(
        source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    session = st.Session()

    async def script(call):
        await committed(call, policy, alice, monkeypatch, LINK)
        assert made_by_us(source) == 4
        for pending in session.pending.values():
            pending.deadline = time.time() - 1000
        return await call("get_router_list", {})
    play(policy, routers(diffs=DIFFS), script, session)
    assert {one["state"] for one in events("timer-expired")} == {"rolled-back"}
    assert made_by_us(source) == 0 and not ledger.entries(policy.scope)


def test_a_split_set_is_left_to_a_person(source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    session = st.Session()

    async def script(call):
        name = await committed(call, policy, alice, monkeypatch, LINK)
        await call(CONFIRM_SET, name)
        for pending in session.pending.values():
            pending.deadline = time.time() - 1000
        return await call("get_router_list", {})
    play(policy, routers(diffs=DIFFS, broken={"xe2"}), script, session)
    assert made_by_us(source) == 4 and "reserved" in source.statuses("ip-addresses").values()
    [kept] = events("reservation-kept")
    assert "stays on xe1 (confirmed) and is not on xe2" in kept["note"]
    name, text = notify.notice(kept)
    assert name in notify.ALWAYS and "by hand" in text and "10.0.0.2/31" in text


def test_the_sweep_gives_back_what_lapsed(source, policy, monkeypatch):  # noqa: F811
    async def script(call):
        return reserved(await call(rec.RESERVE, LINK))
    _, key = play(policy, routers(), script)
    monkeypatch.setattr(proxy.pol, "load", lambda: policy)
    asyncio.run(proxy.sweep())
    assert made_by_us(source) == 4                      # not yet
    ledger.change(key, lambda one: setattr(one, "until", time.time() - 1))
    source.down = True
    asyncio.run(proxy.sweep())
    assert ledger.read(key) and len(events("give-back-failed")) == 1
    source.down = False
    ledger.change(key, lambda one: setattr(one, "tried", 0))
    asyncio.run(proxy.sweep())
    assert made_by_us(source) == 0 and ledger.read(key) is None


def test_the_sweep_finishes_what_a_stopped_proxy_began(
        source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811

    async def gone(*_):
        return []

    async def script(call):
        name = await committed(call, policy, alice, monkeypatch, LINK)
        with monkeypatch.context() as patch:
            patch.setattr(ledger, "settle", gone)       # it stops after the last confirm
            await call(CONFIRM_SET, name)
        [entry] = ledger.entries(policy.scope)
        # ... and had made the first write by then.
        await asyncio.to_thread(policy.writes.write, entry.after[0])
        ledger.change(entry.id, lambda one: setattr(one, "tried", 1))
    play(policy, routers(diffs=DIFFS), script)
    assert "reserved" in source.statuses("ip-addresses").values()
    monkeypatch.setattr(proxy.pol, "load", lambda: policy)
    asyncio.run(proxy.sweep())
    assert "reserved" not in source.statuses("ip-addresses").values()
    assert set(source.statuses("cables").values()) == {"connected"}
    assert not events("source-write-failed") and not ledger.entries(policy.scope)


def test_what_somebody_changed_is_not_deleted(source, policy):  # noqa: F811
    async def script(call):
        key = reserved(await call(rec.RESERVE, {"pool": "p2p", "name": "a"}))
        [one] = [one for one in source.kinds["prefixes"].values()
                 if one["status"] == "reserved"]
        one["status"] = "active"
        return await call(rec.RESERVE, {"give_back": key})
    play(policy, routers(), script)
    assert made_by_us(source) == 1
    assert "changed since it was reserved" in events("reservation-kept")[0]["items"][0]


def test_a_reservation_that_fails_half_way_leaves_nothing(source, policy, monkeypatch):  # noqa: F811
    monkeypatch.setattr(wr.Writes, "_cable", lambda *_: 1 / 0)

    async def script(call):
        return await call(rec.RESERVE, LINK)
    refused, text = play(policy, routers(), script)[1]
    assert refused and "source-unavailable" in text
    assert made_by_us(source) == 0 and not ledger.entries(policy.scope)


@pytest.mark.parametrize("args, says", [
    ({}, "what to reserve"), ({"pool": "other", "name": "a"}, "no such pool"),
    ({"pool": "p2p"}, "`name`"), ({"pool": "p2p", "ends": ["xe1"]}, "router:interface"),
    ({"pool": "p2p", "ends": ["r9:Et1"]}, "guards none"),
    ({"pool": "p2p", "ends": ["xe1:Et7"]}, "no interface"),
    ({"pool": "p2p", "ends": ["xe1:mgmt"]}, "management interface"),
    ({"cable": True, "ends": ["xe1:Et1", "xe2:Et5"]}, "has a cable at xe1:Et1"),
    ({"cable": True, "ends": ["xe1:Et5"]}, "two `ends`"),
    ({"pool": "p2p", "name": "a\nb"}, "letters, digits"),
    ({"pool": "p2p", "name": "a", "status": "active"}, "takes"),
    ({"give_back": "../../x"}, "no reservation"), ({"give_back": "00000000"}, "no reservation")])
def test_what_cannot_be_reserved(source, policy, args, says):  # noqa: F811
    async def script(call):
        return await call(rec.RESERVE, args)
    refused, text = play(policy, routers(), script)[1]
    assert refused and says in text and made_by_us(source) == 0


def test_an_agent_cannot_empty_a_pool(source, policy):  # noqa: F811
    policy.writes.most = 1

    async def script(call):
        await call(rec.RESERVE, {"pool": "p2p", "name": "a"})
        return await call(rec.RESERVE, {"pool": "p2p", "name": "b"})
    refused, text = play(policy, routers(), script)[1]
    assert refused and "too-many-reservations" in text


def test_a_reservation_is_used_by_the_last_set_made_with_it(
        source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    upstream = routers(diffs=DIFFS)

    async def script(call):
        key = reserved(await call(rec.RESERVE, LINK))
        made = await call(MAKE, {**SET, "reservation": key})
        name = {"change_set": set_id([made])}
        await call(COMMIT_SET, name)
        approve(monkeypatch, policy, alice, events("approval-requested")[-1]["request"])
        ledger.change(key, lambda one: setattr(one, "change_set", "another1"))
        return await call(COMMIT_SET, name)
    refused, text = play(policy, upstream, script)[1]
    assert refused and "inventory-changed" in text and "another set uses it" in text
    assert upstream.sent(COMMIT) == []


@pytest.mark.parametrize("diff, says", [
    ("+ interface GigabitEthernet[5] ip address 10.0.0.9", "10.0.0.9, which is in a pool"),
    ("+ interface GigabitEthernet[5] ip address 10.0.0.9", "does not have 10.0.0.2/31"),
    ("+ interface ge-0/0/5 address 10.0.0.2/30", "has 10.0.0.2/30, and 10.0.0.2/31 is"),
    ("- interface GigabitEthernet[5] ip address 10.0.0.2", "does not have 10.0.0.2/31")])
def test_a_diff_that_differs_from_the_reservation_is_said(
        source, policy, diff, says):  # noqa: F811
    async def script(call):
        key = reserved(await call(rec.RESERVE, LINK))
        return await call(MAKE, {**SET, "reservation": key})
    session, (refused, text) = play(policy, routers(diffs={**DIFFS, "xe1": diff}), script)
    [change_set] = session.sets.values()
    assert not refused and says in text and says in change_set.text("diff")


@pytest.mark.parametrize("address, told", [
    ("198.18.64.1/29", False), ("198.18.64.1/32", False),       # a loopback from inside it
    ("198.18.64.1/24", True), ("198.18.64.9/32", True)])
def test_an_address_belongs_to_a_reserved_prefix_with_its_whole_network(address, told):
    items = [{"type": rec.wr.PREFIX, "ends": ["198.18.64.0/29"], "name": "prefix"}]
    said = rec.differs(items, [("nx1", f"+ interface loopback300 / ip address {address}")],
                       ["198.18.64.0/24"])
    assert any("in a pool and is not reserved" in one for one in said) is told


# -- a VLAN and a customer -----------------------------------------------------------------


def test_a_customer_gets_a_vlan_a_prefix_and_a_vrf(source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    diffs = dict.fromkeys(("xe1", "xe2"), "+ vlan 300 name CUST-A")

    async def script(call):
        name = await committed(call, policy, alice, monkeypatch, {
            "pool": "p2p", "vlans": "access", "name": "CUST-A", "vrf": "CUST-A"})
        assert not source.kinds["vrfs"]                 # it has no status to reserve it by
        return await call(CONFIRM_SET, name)
    refused, _ = play(policy, routers(diffs=diffs), script)[1]
    assert not refused
    [vlan] = source.kinds["vlans"].values()
    assert (vlan["vid"], vlan["name"], vlan["status"]) == (300, "CUST-A", "active")
    [vrf] = source.kinds["vrfs"].values()
    assert vrf["name"] == "CUST-A" and ("prefix" in vrf) is not source.netbox
    assert "NOTE" not in st.read_approval(events("approval-requested")[0]["request"])["diff"]


def test_a_switch_without_the_vlan_is_said(source, policy):  # noqa: F811
    async def script(call):
        key = reserved(await call(rec.RESERVE, {"vlans": "access", "name": "v"}))
        return await call(MAKE, {**SET, "reservation": key})
    refused, text = play(policy, routers(diffs={"xe1": "+ vlan 300"}), script)[1]
    assert not refused and "xe2: its diff does not have VLAN 300" in text
    assert "xe1: its diff" not in text


# -- out of service --------------------------------------------------------------------------


GONE = {"cables": {"10": "decommissioning"}, "prefixes": {"20": "active", "21": "deprecated"},
        "ip-addresses": {"30": "deprecated", "31": "deprecated"}}


def test_a_link_is_out_of_service_once_no_router_uses_it(
        source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    used = {("xe1", RUNNING): "interface Et1\n ip address 10.0.0.0 255.255.255.254\n",
            ("xe2", OSPF): "Neighbor ID Pri State Dead Address Interface\n"
                           "10.255.0.1 1 FULL/DR 00:00:38 10.0.0.0 Et1\n"}
    upstream = routers(used)

    async def script(call):
        name = {"change_set": set_id([await call(MAKE, {**SET, "retires": ["xe1:Et1"]})])}
        await call(COMMIT_SET, name)
        approve(monkeypatch, policy, alice, events("approval-requested")[-1]["request"])
        assert not (await call(COMMIT_SET, name))[0]
        for router in ("xe1", "xe2"):
            await call(*look(router))
        first = await call(CONFIRM_SET, name)
        assert set(source.statuses("cables").values()) == {"connected"}
        upstream.bgp.clear()
        return first, await call(CONFIRM_SET, name)
    (refused, text), (again, _) = play(policy, upstream, script)[1]
    assert refused and "state-not-reached" in text and not upstream.broken
    assert "xe1: its configuration still has 10.0.0.0" in text
    assert "xe2: it has an IGP neighbour on Et1 still" in text
    assert not again and {kind: source.statuses(kind) for kind in GONE} == GONE


def test_what_cannot_be_read_counts_as_in_use(source, policy):  # noqa: F811
    found = {}

    async def none(*_):
        return None
    policy.writes, record = policy.writes, None
    record = rec.Record(policy, st.Session(), None, none, none, None)
    found = asyncio.run(record.still_used({"xe1": {"ports": ["Et1"], "addresses": ["10.0.0.0"],
                                                   "vlans": []}}))
    assert len(found["xe1"]) == 2 and all("could not be read" in one for one in found["xe1"])


@pytest.mark.parametrize("status, says", [("planned", "only what is connected"),
                                          ("decommissioning", None)])
def test_only_what_is_live_is_taken_out(source, policy, status, says):  # noqa: F811
    source.kinds["cables"]["10"]["status"] = status
    if says:
        with pytest.raises(wr.NotPlanned, match=says):
            policy.writes.out_of_service([("xe1", "Et1")])
    else:                                               # what is out already is left out
        items, _, _ = policy.writes.out_of_service([("xe1", "Et1")])
        assert "dcim.cable" not in {item["type"] for item in items}


def test_a_prefix_with_something_else_in_it_stays(source, policy):  # noqa: F811
    source.kinds["prefixes"]["21"]["prefix"] = "10.0.0.0/29"
    for one in ("30", "31"):
        source.kinds["ip-addresses"][one]["address"] = f"10.0.0.{int(one) - 29}/29"
    source.kinds["ip-addresses"]["32"] = {"address": "10.0.0.3/29", "status": "active",
                                          "on": ["5"]}
    items, _, uses = policy.writes.out_of_service([("xe1", "Et1")])
    assert sorted(item["id"] for item in items) == ["10", "30", "31"]
    assert uses["xe2"]["addresses"] == ["10.0.0.1", "10.0.0.2"]


def out(source, when=OLD):
    """The link as it is once it has been taken out of service."""
    for kind, statuses in GONE.items():
        for key, status in statuses.items():
            source.kinds[kind][key].update(status=status, changed=when)


def ask(policy, alice, monkeypatch, args, upstream=None, between=None):  # noqa: F811
    """A change of the record: the request, its approval, and the identical call again."""
    async def script(call):
        first = await call(rec.CHANGE, args)
        asked = events("approval-requested")
        if not asked:
            return first, None
        approve(monkeypatch, policy, alice, asked[-1]["request"])
        if between:
            between()
        return first, await call(rec.CHANGE, args)
    return play(policy, upstream or routers(), script)[1]


def test_a_link_is_removed_with_an_approval_of_its_own(
        source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    out(source)
    first, second = ask(policy, alice, monkeypatch, {"remove": ["xe1:Et1"], "reason": "gone"})
    assert "(approval-required)" in first[1] and "deleted (status deprecated)" in first[1]
    assert not second[0], second
    assert not source.kinds["cables"] and not source.kinds["ip-addresses"]
    assert list(source.kinds["prefixes"]) == ["20"]
    request = events("approval-requested")[0]["request"]
    assert {one["request"] for one in events("source-written")} == {request}
    shown = cli.described(st.read_approval(request))
    assert "the record alone, no change on a router" in shown
    assert re.search(rf"^\s*System:?\s+{policy.writes.source}\b", shown, re.M)
    assert "Router" not in shown


@pytest.mark.parametrize("make, shows, says", [
    (lambda source: out(source, NOW), {}, "30 days later"),
    (lambda source: None, {}, "only what is deprecated is removed"),
    (out, {("xe2", RUNNING): "router bgp 1\n neighbor 10.0.0.0 remote-as 2\n"},
     "still-in-use")])
def test_nothing_is_removed_too_early(source, signed, monkeypatch, make, shows, says):  # noqa: F811
    policy, alice = signed  # noqa: F811
    make(source)
    (refused, text), _ = ask(policy, alice, monkeypatch, {
        "remove": ["xe1:Et1"], "reason": "gone"}, routers(shows))
    assert refused and says in text and not events("approval-requested")
    assert len(source.kinds["ip-addresses"]) == 2


def test_an_approval_is_for_what_was_shown(source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    out(source)

    def move():
        source.kinds["ip-addresses"]["31"]["on"] = []
    _, second = ask(policy, alice, monkeypatch, {"remove": ["xe1:Et1"], "reason": "gone"},
                    between=move)
    assert second[0] and "(approval-required)" in second[1]     # another change, asked anew
    assert source.kinds["cables"]


# -- the record is wrong -------------------------------------------------------------------


def running(description="to xe2", address="10.0.0.0 255.255.255.254"):
    return f"interface Et1\n description {description}\n ip address {address}\n!\nend\n"


def compare(policy, upstream, names=("xe1",)):  # noqa: F811
    async def script(call):
        return await call(rec.COMPARE, {"routers": list(names)})
    refused, text = play(policy, upstream, script)[1]
    assert not refused, text
    return text


def ids(text):
    return [line.split("]")[0][3:] for line in text.splitlines() if line.startswith("- [")]


def test_a_router_is_compared_and_nothing_is_written(source, policy):  # noqa: F811
    text = compare(policy, routers({("xe1", RUNNING): running(address="10.0.0.8 255.255.255.254")
                                    }))
    where = policy.writes.source
    assert f"xe1 has 10.0.0.8/31 on Et1, and {where} does not have it" in text
    assert f"{where} has 10.0.0.0/31 on xe1:Et1, and xe1 does not" in text
    assert f'Et1 is described as "to xe2" on xe1, and as "" in {where}' in text
    assert "not read: its LLDP or CDP neighbours" in text and len(ids(text)) == 3
    assert all(method == "POST" and "graphql" in path for method, path, _ in source.log)


@pytest.mark.parametrize("free", [(), ("description",)])
def test_a_description_is_corrected(source, signed, monkeypatch, capsys, free):  # noqa: F811
    policy, alice = signed  # noqa: F811
    policy.writes.free = free
    upstream = routers({("xe1", RUNNING): running()})
    args = {"correct": ids(compare(policy, upstream)), "reason": "the router is right"}
    first, second = ask(policy, alice, monkeypatch, args, upstream)
    assert first[0] is not bool(free) and (second is None) is bool(free)
    assert source.kinds["interfaces"]["1"]["description"] == "to xe2"
    assert source.statuses("ip-addresses") == {"30": "active", "31": "active"}


def test_an_address_is_corrected_with_an_approval(source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    policy.writes.free = ("description",)
    upstream = routers({("xe1", RUNNING): running("", "10.0.0.8 255.255.255.254")})
    args = {"correct": ids(compare(policy, upstream)), "reason": "the router is right"}
    first, second = ask(policy, alice, monkeypatch, args, upstream)
    assert first[0] and not second[0]
    held = {one["address"]: (one["status"], one["on"])
            for one in source.kinds["ip-addresses"].values()}
    assert held["10.0.0.0/31"][0] == "deprecated" and held["10.0.0.8/31"] == ("active", ["1"])
    # What the router showed is in what the approver signed.
    assert "What Holddown read:" in st.read_approval(
        events("approval-requested")[0]["request"])["diff"]


def sees(monkeypatch, table):
    """Have the platform read LLDP, as {router: "port system port"}."""
    def parse(text):
        port, system, far = text.split()
        return {port: [(system, far)]}
    monkeypatch.setitem(iosxe.PLATFORM.__dict__, "lldp", (("LLDP", "show lldp", parse),))
    return {(router, "show lldp"): line for router, line in table.items()}


def test_a_cable_that_leads_elsewhere_is_corrected(source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    upstream = routers(sees(monkeypatch, {"xe1": "Et1 xe2.lab Et5", "xe2": "Et5 xe1 Et1"}))
    text = compare(policy, upstream)
    assert "xe1 sees xe2 port Et5 on Et1 (LLDP)" in text and "has xe2:Et1 there" in text
    first, second = ask(policy, alice, monkeypatch, {
        "correct": ids(text), "reason": "it was moved"}, upstream)
    assert "deleted (status connected)" in first[1] and not second[0], second
    [cable] = source.kinds["cables"].values()
    assert cable["ends"] == ["1", "6"] and cable["status"] == "connected"


@pytest.mark.parametrize("other", ["Et5 xe4 Et1", "Et5 xe1 Et5"])
def test_both_ends_have_to_say_so(source, policy, monkeypatch, other):  # noqa: F811
    upstream = routers(sees(monkeypatch, {"xe1": "Et1 xe2 Et5", "xe2": other}))
    found = ids(compare(policy, upstream))

    async def script(call):
        return await call(rec.CHANGE, {"correct": found, "reason": "x"})
    refused, text = play(policy, upstream, script)[1]
    assert refused and "cannot-correct" in text and "does not see xe1" in text


def test_a_difference_that_is_gone_is_not_corrected(source, policy):  # noqa: F811
    async def script(call):
        return await call(rec.CHANGE, {"correct": ["xe1/00000000"], "reason": "x"})
    refused, text = play(policy, routers(), script)[1]
    assert refused and "no-such-difference" in text


def test_without_a_section_the_tools_are_not_offered(policy):  # noqa: F811
    async def script(call):
        return [await call(name, {}) for name in rec.NAMES]
    assert all(refused and "no `writes` section" in text
               for refused, text in play(policy, routers(), script)[1])
    assert rec.Record(policy, None, None, None, None, None).tools() == []


@pytest.mark.parametrize("item", [
    {"type": "dcim.device", "old": "active", "new": ""},
    {"type": "ipam.prefix", "old": "active", "new": ""},
    {"type": "ipam.ipaddress", "old": "active", "new": ""},
    {"type": "circuits.circuit", "old": "deprovisioning", "new": ""},
    {"type": "ipam.vlan", "old": "", "new": "active"},
    {"type": "ipam.vlan", "old": "reserved", "new": "active", "set": {"vid": 4}},
    {"type": "dcim.interface", "field": "mgmt_only", "old": "", "new": "x"}])
def test_nothing_else_is_ever_written(source, policy, item):  # noqa: F811
    with pytest.raises(RuntimeError, match="not a write"):
        policy.writes.write({"id": "20", "name": "x", "ends": [], **item})
    assert not source.log


@pytest.mark.parametrize("section", [
    {"reserve": {"prefixes": {"a": {"from": "10.0.0.0/24"}}}},
    {"reserve": {"prefixes": {"a": {"from": "10.0.0.1/24", "length": 31}}}},
    {"reserve": {"prefixes": {"a": {"from": "10.0.0.0/24", "length": 16}}}},
    {"reserve": {"vlans": {"a": {}}}}, {"reserve": {"hold_hours": 0}},
    {"remove_after_days": -1}, {"without_approval": ["cable"]}, {"tokens": 1}])
def test_a_section_that_cannot_work_stops_the_proxy(section):
    with pytest.raises(SystemExit, match="writes"):
        wr.load({"source": "netbox", "env": {"X": "y"}, **section})


def test_everything_in_the_record_is_part_of_what_a_set_is():
    item = {"type": "ipam.vlan", "id": 4, "old": "reserved", "new": "active"}
    kinds = [{}, {"record": [item]}, {"record": [item], "notes": ["x"]},
             {"record": [item], "reservation": "ab"},
             {"record": [item], "clears": {"r1": {"ports": ["Et1"]}}}]
    assert len({st.set_hash(["a"], **one) for one in kinds}) == len(kinds) and CONFIRM


# -- an IGP neighbour that is not who the topology has there ---------------------------------


def triangle(address=True):
    port = {"Et1": ["10.0.0.1/31"]} if address else {}
    return tp.parse({
        "devices": {"r1": {"site": "a", "interfaces": {"Et1": ["10.0.0.0/31"]}},
                    "r2": {"site": "b", "interfaces": port},
                    "r3": {"site": "c", "loopbacks": ["10.255.0.3"]}},
        "links": [{"a": "r1:Et1", "b": "r2:Et1"}]})


@pytest.mark.parametrize("address, neighbour, up, wrong", [
    (True, "10.255.0.3", True, True), (True, "r2", True, False),
    (True, "10.9.9.9", True, False), (True, "10.255.0.3", False, False),
    (False, "10.255.0.3", True, False)])        # behind a switch it is another, rightly
def test_an_igp_neighbour_the_topology_does_not_have(address, neighbour, up, wrong):
    found = im.strangers(triangle(address), {"r1": {"igp": {f"Et1.0 {neighbour}": up}}})
    assert bool(found) is wrong
    assert not wrong or "is r3, and the topology has r2:Et1 there" in found[0]


def test_another_path_in_a_wrong_topology_does_not_count():
    from holddown import effects as fx
    topo = tp.parse({
        "devices": {name: {"site": name, "interfaces": {
            "Et1": [f"10.0.{i}.1/24"], "Et2": [f"10.1.{i}.1/24"]}}
            for i, name in enumerate(("r1", "r2"))} | {"r3": {"loopbacks": ["10.255.0.3"]}},
        "links": [{"a": "r1:Et1", "b": "r2:Et1"}, {"a": "r1:Et2", "b": "r2:Et2"}]})
    cut = [("r1", (fx.Effect(fx.LINK_DOWN, "Et1"),))]
    right = im.analyse(topo, cut, {"r1": {"igp": {"Et1 r2": True, "Et2 r2": True}}})
    wrong = im.analyse(topo, cut, {"r1": {"igp": {"Et1 r2": True, "Et2 r3": True}}})
    assert (right.verdict, wrong.verdict) == (im.REDUNDANT, im.UNKNOWN)
    assert "not what the routers show" in json.dumps(wrong.lines)
