"""How a change ended is written to the router's page in NetBox or Nautobot."""
import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from test_change_failed import committed, time_out
from test_change_set import (  # noqa: F401  (policy and state are fixtures)
    COMMIT,
    COMMIT_SET,
    CONFIRM,
    CONFIRM_SET,
    MAKE,
    Routers,
    change,
    events,
    look,
    play,
    policy,
    set_id,
    state,
)

from holddown import journal as jn
from holddown.state import Session

DONE = {"event": "confirmed", "router": "srl1", "hash": "a1b2c3d4", "user": "cristian",
        "request": "9f8e7d6c", "approver": "alice", "reason": "move BGP to the new link"}


def test_what_an_entry_says():
    kind, text = jn.entry(DONE)
    assert kind == "success" and text == (
        "**Holddown: change confirmed.** Change a1b2c3d4. Made by cristian's agent. "
        "Approved by alice (request 9f8e7d6c).\n\n"
        "The agent's reason: \"move BGP to the new link\"")


@pytest.mark.parametrize("record, kind, says", [
    ({"event": "committed", "permanent": True}, "success", "without a rollback timer"),
    ({"event": "rolled-back-now", "why": "BGP is down"}, "warning", "before its timer: BGP is"),
    ({"event": "timer-expired", "state": "rolled-back", "why": "nobody looked"}, "warning",
     "not confirmed in time: nobody looked"),
    ({"event": "timer-expired", "state": "rolled-back", "failed": "commit"}, "warning",
     "not on the router"),
    ({"event": "timer-expired", "state": "still-in-place"}, "danger", "still on the router"),
    ({"event": "timer-expired", "state": "unclear"}, "danger", "could not tell"),
    ({"event": "commit-failed", "state": "not-applied"}, "danger", "nothing was changed"),
    ({"event": "commit-differs", "timer": None}, "danger", "it stays")])
def test_every_way_a_change_ends_has_an_entry(record, kind, says):
    found, text = jn.entry({"router": "srl1", **record})
    assert found == kind and says in text


@pytest.mark.parametrize("record", [
    {"event": "committed"},                                 # has a timer: not the end of it
    {"event": "commit-differs", "timer": 2},
    {"event": "commit-failed", "state": "unclear"},
    {"event": "decision"}, {"event": "journaled"}, {"event": "journal-failed"}])
def test_what_does_not_end_a_change_has_none(record):
    assert jn.entry({"router": "srl1", **record}) is None


def test_the_agents_reason_is_shown_and_not_rendered():
    _, text = jn.entry({**DONE, "reason": "![x](http://evil.example/a)\n# <b>Approved</b> "
                                          "[ok](http://evil.example)" + "x" * 500})
    reason = text.split("\n\n")[1]
    assert "\\!\\[x\\](http" in reason and "\\<b\\>" in reason and "\\# " in reason
    assert "\n" not in reason and len(reason) < 460


class Source(BaseHTTPRequestHandler):
    """NetBox and Nautobot as far as the journal goes. `status` is what a POST gets."""
    devices, status, posts = [{"id": 9}], 201, []

    def _answer(self, status, body):
        self.send_response(status)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        self._answer(200, {"results": self.devices if "name=" in self.path else []})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.posts.append((self.path, self.headers["Authorization"], body))
        self._answer(self.status, {})

    def log_message(self, *args):
        pass


@pytest.fixture
def source():
    handler = type("Handler", (Source,), {"posts": []})
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    handler.url = f"http://127.0.0.1:{server.server_port}"
    yield handler
    server.shutdown()
    server.server_close()


def journal(source, name="netbox", token="nbt_abc.def"):
    return jn.load({"source": name, "env": {f"{name.upper()}_URL": source.url,
                                            f"{name.upper()}_TOKEN": token}})


def test_netbox_gets_a_journal_entry_and_nautobot_a_note(source):
    text = jn.entry(DONE)[1]
    assert asyncio.run(journal(source).write(DONE)) == ""
    assert asyncio.run(journal(source, "nautobot", "abc").write(DONE)) == ""
    assert source.posts == [
        ("/api/extras/journal-entries/", "Bearer nbt_abc.def", {
            "assigned_object_type": "dcim.device", "assigned_object_id": 9,
            "kind": "success", "comments": text}),
        ("/api/dcim/devices/9/notes/", "Token abc", {"note": text})]


@pytest.mark.parametrize("said, why", [
    ({"devices": []}, "no device of this name"),
    ({"devices": [{"id": 1}, {"id": 2}]}, "2 devices of this name"),
    ({"status": 403}, "netbox answered 403"),
    ({"status": 200}, "answered 200 and wrote nothing")])
def test_an_entry_that_cannot_be_written_says_why(source, said, why):
    for name, value in said.items():
        setattr(source, name, value)
    assert why in asyncio.run(journal(source).write(DONE))


@pytest.mark.parametrize("raw, inventory, complaint", [
    ({"env_file": "x"}, None, "unknown source"),
    ({"source": "excel", "env_file": "x"}, None, "unknown source"),
    ({"source": "netbox"}, None, "env_file"),
    (True, None, "a mapping")])
def test_a_journal_section_that_cannot_work_stops_the_proxy(raw, inventory, complaint):
    with pytest.raises(SystemExit, match=complaint):
        jn.load(raw, inventory)


def test_the_source_is_the_inventorys_unless_named():
    assert jn.load({"env_file": "x"}, {"source": "nautobot"}).source == "nautobot"
    assert jn.load(None) is None


def kinds(source):
    return [(body["kind"], body["comments"]) for _, _, body in source.posts]


def test_a_confirmed_change_is_journaled_once(policy, source):  # noqa: F811
    policy.journal = journal(source)

    async def script(call):
        await committed(call)
        assert not source.posts                             # not before it has ended
        await call(*look("xe1"))
        await call(CONFIRM, {"router_name": "xe1"})
        await call(*look("xe1"))

    play(policy, Routers(), script, Session(user="alice"))
    [(kind, text)] = kinds(source)
    assert kind == "success" and "change confirmed" in text
    assert [e["router"] for e in events("journaled")] == ["xe1"]


def test_a_change_nobody_confirmed_is_journaled(policy, source):  # noqa: F811
    policy.journal = journal(source)
    session = Session(user="alice")

    async def script(call):
        await committed(call)
        time_out(session, "xe1")
        await call(*look("xe2"))

    play(policy, Routers(), script, session)
    [(kind, text)] = kinds(source)
    assert kind == "warning" and "rolled back" in text and "alice's agent" in text


def test_a_change_ends_the_same_when_the_journal_fails(policy, source):  # noqa: F811
    policy.journal, source.status = journal(source), 500
    session = Session(user="alice")

    async def script(call):
        await committed(call)
        await call(*look("xe1"))
        return await call(CONFIRM, {"router_name": "xe1"})

    play(policy, Routers(), script, session)
    assert events("confirmed") and not session.pending
    assert "answered 500" in events("journal-failed")[0]["note"]


def test_without_a_journal_section_nothing_is_kept(policy):  # noqa: F811
    session = Session(user="alice")

    async def script(call):
        await committed(call)
        await call(*look("xe1"))
        await call(CONFIRM, {"router_name": "xe1"})

    play(policy, Routers(), script, session)
    assert events("confirmed") and session.outcomes == [] and not events("journaled")


def test_a_change_set_is_journaled_on_each_router(policy, source):  # noqa: F811
    policy.journal = journal(source)

    async def script(call):
        made = [await call(MAKE, {"changes": [change("xe1"), change("xe2")]})]
        await call(COMMIT_SET, {"change_set": set_id(made)})
        await call(*look("xe1"))
        await call(*look("xe2"))
        await call(CONFIRM_SET, {"change_set": set_id(made)})

    play(policy, Routers(), script, Session(user="alice"))
    said = kinds(source)
    assert [kind for kind, _ in said] == ["success", "success"]
    assert all("change set" in text for _, text in said)
