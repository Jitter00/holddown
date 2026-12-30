"""A planned link that a change set brings up is set live in the source of truth: after the
confirm, with a person's approval, and never anything else."""
import re

import pytest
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

from holddown import notify
from holddown import policy as pol
from holddown import writes as wr
from holddown.inventory import rest
from holddown.state import Session, read_approval, set_hash


class Source:
    """The REST API of either tool with two routers, a link of two cables through a circuit
    between them (e1), and an interface with no cable (e9)."""

    def __init__(self, source):
        self.netbox = source == "netbox"
        self.status = {"c1": "planned", "c2": "planned", "k1": "planned"}
        self.ends = {"c1": ["i1", "t1"], "c2": ["t2", "i2"]}
        self.patches, self.down, self.deaf = [], False, False

    def __call__(self, source, settings, path, body=None, method=None):
        if self.down:
            raise RuntimeError(f"{source} answered 503 Service Unavailable")
        if method == "PATCH":
            self.patches.append((path, body))
            said = body["status"] if self.netbox else body["status"]["name"].lower()
            if not self.deaf:
                self.status[path.strip("/").split("/")[-1]] = said
            return {}
        assert body is None and method is None
        if path.startswith("/api/dcim/interfaces/?"):
            router, port = re.search(r"device=(\w+)&name=(\w+)", path).groups()
            key = {"xe1": "i1", "xe2": "i2"}.get(router) if port == "e1" else "i9"
            return {"results": [{"id": key, "name": port}] if port in ("e1", "e9") else []}
        if path.endswith("/trace/"):
            side = (lambda node: [node]) if self.netbox else (lambda node: node)
            port = {key: {"id": key, "name": "e1", "device": {"id": key, **(
                {"name": name} if self.netbox else {})}} for key, name in
                (("i1", "xe1"), ("i2", "xe2"))}
            term = {"id": "t", "circuit": {"id": "k1", **({"cid": "CID-7"} if self.netbox
                                                          else {})}}
            path_ = [[side(port["i1"]), {"id": "c1"}, side(term)],
                     [side(term), {"id": "c2"}, side(port["i2"])]]
            return [] if "/i9/" in path else path_ if "/i1/" in path else path_[::-1]
        key = path.split("?")[0].strip("/").split("/")[-1]
        if "/devices/" in path:
            return {"name": {"i1": "xe1", "i2": "xe2"}[key]}
        status = self.status[key]
        found = {"status": {"value": status} if self.netbox else {"name": status.capitalize()}}
        if key == "k1":
            return {**found, "cid": "CID-7"}
        a, b = self.ends[key]
        return {**found, "label": "", **(
            {"a_terminations": [{"object_type": "x", "object_id": a}],
             "b_terminations": [{"object_type": "x", "object_id": b}]} if self.netbox else
            {"termination_a_type": "x", "termination_a_id": a,
             "termination_b_type": "x", "termination_b_id": b})}


@pytest.fixture(params=["netbox", "nautobot"])
def source(request, policy, monkeypatch):  # noqa: F811
    found = Source(request.param)
    monkeypatch.setattr(rest, "call", found)
    policy.writes = wr.load({"source": request.param, "env": {"X": "y"}})
    return found


ITEMS = ["cable #c1 (xe1:e1 - circuit CID-7): status planned -> connected",
         "circuit CID-7: status planned -> active",
         "cable #c2 (circuit CID-7 - xe2:e1): status planned -> connected"]
BOTH = {"changes": [change("xe1"), change("xe2")], "brings_up": ["xe1:e1"]}
LIVE = {"c1": "connected", "c2": "connected", "k1": "active"}
PLANNED = dict.fromkeys(LIVE, "planned")


def bring_up(policy, alice, monkeypatch, routers, before_confirm=None, sets=BOTH,  # noqa: F811
             before_commit=None, session=None):
    """Make the set, have it approved, commit it, look at the routers and confirm it."""
    async def script(call):
        made = await call(MAKE, sets)
        assert not made[0], made
        name = {"change_set": set_id([made])}
        asked = await call(COMMIT_SET, name)
        approve(monkeypatch, policy, alice, events("approval-requested")[-1]["request"])
        if before_commit:
            before_commit()
        commit = await call(COMMIT_SET, name)
        if commit[0]:
            return asked, commit, None
        for entry in sets["changes"]:
            await call(*look(entry["router_name"]))
        if before_confirm:
            before_confirm()
        return asked, commit, await call(CONFIRM_SET, name)
    return play(policy, routers, script, session)[1]


def test_a_planned_link_goes_live_after_the_confirm(source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    seen = []
    asked, commit, confirm = bring_up(policy, alice, monkeypatch, Routers(),
                                      lambda: seen.append(dict(source.status)))
    assert "always needs a human approval" in asked[1]
    assert not commit[0] and seen == [PLANNED]          # nothing at the commit
    assert not confirm[0] and source.status == LIVE and len(source.patches) == 3
    assert all(set(body) == {"status"} for _, body in source.patches)
    written = events("source-written")
    assert sorted(one["item"] for one in written) == sorted(ITEMS)
    request = events("approval-requested")[0]["request"]
    assert all(one["request"] == request and one["approver"] == "alice" for one in written)
    # The approver was shown each write, in the text the signature is over.
    diff = read_approval(request)["diff"]
    assert "== after the confirm, in the source of truth ==" in diff
    assert all(item in diff for item in ITEMS)


def test_lab_routers_need_the_approval_too(source, signed, monkeypatch):  # noqa: F811
    """The record counts for every router's changes, whatever the ones of the set are."""
    policy, _ = signed  # noqa: F811
    monkeypatch.setattr(pol.Policy, "label", lambda self, router: "lab")

    async def script(call):
        made = await call(MAKE, BOTH)
        plain = await call(COMMIT_SET, {"change_set": set_id([made])})
        without = await call(MAKE, {"changes": BOTH["changes"]})
        return plain, await call(COMMIT_SET, {"change_set": set_id([without])})
    (refused, text), (free, _) = play(policy, Routers(), script)[1]
    assert refused and "(approval-required)" in text and not free


def test_a_set_that_is_not_confirmed_writes_nothing(source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    _, commit, confirm = bring_up(policy, alice, monkeypatch, Routers(broken={"xe2"}))
    assert not commit[0] and confirm[0] and "SPLIT" in confirm[1]
    assert source.status == PLANNED and not source.patches


def test_a_split_set_writes_once_its_second_confirm_went_through(
        source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    routers, session = Routers(broken={"xe2"}), Session()

    async def script(call):
        name = {"change_set": set_id([await call(MAKE, BOTH)])}
        await call(COMMIT_SET, name)
        approve(monkeypatch, policy, alice, events("approval-requested")[-1]["request"])
        await call(COMMIT_SET, name)
        for router in ("xe1", "xe2"):
            await call(*look(router))
        first = await call(CONFIRM_SET, name)
        assert not source.patches
        routers.broken.clear()
        return first, await call(CONFIRM_SET, name)
    first, second = play(policy, routers, script, session)[1]
    assert first[0] and not second[0] and source.status == LIVE
    assert {one["approver"] for one in events("source-written")} == {"alice"}


def replug(source):
    source.ends["c1"] = ["i1", "t9"]


def go_live_elsewhere(source):
    source.status["c1"] = "connected"


@pytest.mark.parametrize("move, says", [(replug, "has other ends now"),
                                        (go_live_elsewhere, "is connected now")])
def test_what_moved_since_the_approval_is_not_committed(
        source, signed, monkeypatch, capsys, move, says):  # noqa: F811
    policy, alice = signed  # noqa: F811
    routers = Routers()
    _, commit, _ = bring_up(policy, alice, monkeypatch, routers,
                            before_commit=lambda: move(source))
    assert commit[0] and "(inventory-changed)" in commit[1] and says in commit[1]
    assert routers.sent(COMMIT) == [] and not source.patches


def test_what_moved_since_the_commit_is_told_and_not_written(
        source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    _, _, confirm = bring_up(policy, alice, monkeypatch, Routers(), lambda: replug(source))
    assert not confirm[0]                               # the change itself is confirmed
    assert source.status == {**LIVE, "c1": "planned"}   # the others are written
    [failed] = events("source-write-failed")
    assert "other ends" in failed["note"] and failed["approver"] == "alice"
    name, text = notify.notice(failed)
    assert name == "source-write-failed" and "cable #c1" in text and "by hand" in text


@pytest.mark.parametrize("how", ["down", "deaf"])
def test_a_write_that_fails_leaves_the_change_confirmed(
        source, signed, monkeypatch, capsys, how):  # noqa: F811
    """`deaf` answers that all is well and changes nothing."""
    policy, alice = signed  # noqa: F811
    _, _, (refused, text) = bring_up(policy, alice, monkeypatch, Routers(),
                                     lambda: setattr(source, how, True))
    assert not refused and "was NOT updated" in text and len(events("confirmed")) == 2
    assert len(events("source-write-failed")) == 3 and not events("source-written")


def test_a_source_that_is_down_stops_the_commit_and_keeps_the_approval(
        source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    routers, session = Routers(), Session()
    _, commit, _ = bring_up(policy, alice, monkeypatch, routers, session=session,
                            before_commit=lambda: setattr(source, "down", True))
    assert commit[0] and "(source-unavailable)" in commit[1] and not routers.sent(COMMIT)
    assert session.sets and session.requests            # it can be tried again


@pytest.mark.parametrize("ends, status, rule, says", [
    (["xe1:e1"], LIVE, "not-planned", "live already"),
    (["xe1:e1"], {"k1": "offline"}, "not-planned", "circuit CID-7 is offline"),
    (["xe1:e1"], {"c2": "decommissioning"}, "not-planned", "is decommissioning"),
    (["xe1:e9"], {}, "not-planned", "no cable"),
    (["xe1:e5"], {}, "not-planned", "no interface xe1:e5"),
    (["r9:e1"], {}, "bad-argument", "router of the set"),
    (["xe1"], {}, "bad-argument", "router:interface"),
    ([], {}, "bad-argument", "1 to 10"), ("xe1:e1", {}, "bad-argument", "a list"),
    ([{"id": 4, "status": "connected"}], {}, "bad-argument", "router:interface")])
def test_what_cannot_be_brought_up_makes_no_set(
        source, policy, ends, status, rule, says):  # noqa: F811
    source.status.update(status)
    routers = Routers()

    async def script(call):
        return await call(MAKE, {**BOTH, "brings_up": ends})
    refused, text = play(policy, routers, script)[1]
    assert refused and rule in text and says in text
    assert routers.sent(COMMIT, dry_run=True) == [] and not source.patches


def test_naming_both_ends_writes_each_object_once(source, policy):  # noqa: F811
    items = policy.writes.planned([("xe1", "e1"), ("xe2", "e1")])
    assert sorted(item["id"] for item in items) == ["c1", "c2", "k1"]


def test_one_router_is_enough_where_the_other_end_is_not_ours(
        source, signed, monkeypatch, capsys):  # noqa: F811
    policy, alice = signed  # noqa: F811
    _, _, confirm = bring_up(policy, alice, monkeypatch, Routers(),
                             sets={"changes": [change("xe1")], "brings_up": ["xe1:e1"]})
    assert not confirm[0] and source.status == LIVE


@pytest.mark.parametrize("item", [
    {"type": "dcim.device", "old": "planned", "new": "active"},
    {"type": "dcim.cable", "old": "connected", "new": "planned"},
    {"type": "dcim.cable", "old": "planned", "new": "decommissioning"}])
def test_nothing_but_planned_to_live_is_written(source, policy, item):  # noqa: F811
    with pytest.raises((RuntimeError, KeyError)):
        policy.writes.write({"id": "c1", "name": "x", "ends": [], **item})
    assert not source.patches


def test_what_a_set_brings_up_is_part_of_what_it_is():
    item = {"type": "dcim.cable", "id": 4, "old": "planned", "new": "connected"}
    assert len({set_hash(["a"]), set_hash(["a"], brings_up=[item]),
                set_hash(["a"], brings_up=[{**item, "id": 5}])}) == 3


def test_without_a_writes_section_the_agent_is_offered_nothing(policy):  # noqa: F811
    async def script(call):
        return await call(MAKE, BOTH)
    refused, text = play(policy, Routers(), script)[1]
    assert refused and "no `writes` section" in text


@pytest.mark.parametrize("raw", [{"source": "netbox"}, {"source": "ipam", "env_file": "x"},
                                 {"env_file": "x"}, "netbox"])
def test_a_section_that_cannot_work_stops_the_proxy(raw):
    with pytest.raises(SystemExit, match="writes"):
        wr.load(raw)


def test_the_source_is_the_inventorys_by_default():
    assert wr.load({"env_file": "x"}, {"source": "nautobot"}).source == "nautobot"
    assert wr.load(None) is None and CONFIRM


def test_what_the_source_says_is_wrong_is_passed_on(monkeypatch, tmp_path):
    # Seen on 2026-12-30: a VLAN name that was taken in its group gave a bare "400 Bad
    # Request". The text here is made up; only its place in the answer matters.
    import io
    import urllib.error
    import urllib.request

    from holddown.inventory import rest
    said = b'{"__all__": ["Constraint \\u201cunique_group_name\\u201d is violated."]}'

    def answer(code):
        def urlopen(request, **_):
            raise urllib.error.HTTPError(request.full_url, code, "Bad", {}, io.BytesIO(said))
        return urlopen
    monkeypatch.setattr(rest.Inventory, "environment", lambda self: {
        "NETBOX_URL": "http://netbox.example", "NETBOX_TOKEN": "x"})
    for code, told in ((400, True), (403, False)):
        monkeypatch.setattr(urllib.request, "urlopen", answer(code))
        with pytest.raises(rest.Answered) as problem:
            rest.call("netbox", {"source": "netbox"}, "/api/ipam/vlans/", {})
        assert ("unique_group_name" in str(problem.value)) is told
        assert problem.value.code == code
