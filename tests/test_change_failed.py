"""A change that was sent to a router ends confirmed, or a person is told."""
import asyncio
import dataclasses
import json
import time

import pytest
from mcp.shared.memory import create_connected_server_and_client_session as connect
from test_change_set import (  # noqa: F401  (policy and state are fixtures)
    ADDRESS,
    COMMIT,
    COMMIT_SET,
    CONFIRM,
    CONFIRM_SET,
    MAKE,
    TIMER,
    Routers,
    change,
    events,
    look,
    play,
    policy,
    set_id,
    state,
    summary,
)

from holddown import notify, proxy
from holddown.state import Pending, Session


class Told(notify.Notifier):
    """A notifier that keeps what it is asked to send."""

    def __init__(self, events=("break-glass",)):
        super().__init__(command=("none",), events=events)
        self.sent = []

    async def _run(self, payload):
        self.sent.append(json.loads(payload))

    def names(self):
        return [message["event"] for message in self.sent]


@pytest.fixture
def told(policy):  # noqa: F811
    # The policy lists none of these events: a failed change is told of all the same.
    policy.notify = Told()
    return policy.notify


def time_out(session, *routers):
    for router in routers:
        session.pending[router].deadline = time.time() - 1000


async def committed(call, timer=TIMER):
    await call(COMMIT, {**change("xe1"), "dry_run": True})
    return await call(COMMIT, {**change("xe1"), **timer})


def test_a_change_nobody_confirmed_is_told_with_the_reason(policy, told):  # noqa: F811
    session = Session(user="alice")

    async def script(call):
        await committed(call)
        time_out(session, "xe1")
        await call(*look("xe2"))
        await call(*look("xe2"))

    play(policy, Routers(), script, session)
    assert told.names() == ["change-failed"] and not session.pending     # once
    text = told.sent[0]["text"]
    assert "xe1: change failed and was rolled back" in text and "by alice's agent" in text
    assert "did not look at the router" in text


def test_a_confirmed_change_is_not_told(policy, told):  # noqa: F811
    async def script(call):
        await committed(call)
        await call(*look("xe1"))
        return await call(CONFIRM, {"router_name": "xe1"})

    _, done = play(policy, Routers(), script)
    assert not done[0] and not told.sent


def test_a_refused_dry_run_is_not_told(policy, told):  # noqa: F811
    async def script(call):
        return await call(COMMIT, {**change("xe1"), "dry_run": True})

    play(policy, Routers(diffs={"xe1": None}), script)
    assert not told.sent


def test_a_confirm_that_fails_is_told_when_the_change_has_ended(policy, told):  # noqa: F811
    routers, session = Routers(broken=["xe1"]), Session()

    async def script(call):
        await committed(call)
        await call(*look("xe1"))
        await call(CONFIRM, {"router_name": "xe1"})
        first = list(told.sent)
        time_out(session, "xe1")
        await call(*look("xe2"))
        return first

    _, first = play(policy, routers, script, session)
    # The router answers a command, so there is nothing to tell before the timer.
    assert not first and told.names() == ["change-failed"]
    assert "its confirm ended in an error" in told.sent[0]["text"]
    assert events("confirm-failed")[0]["router"] == "xe1"


def test_a_confirm_that_works_at_the_second_try_is_not_told(policy, told):  # noqa: F811
    routers = Routers(broken=["xe1"])

    async def script(call):
        await committed(call)
        await call(*look("xe1"))
        await call(CONFIRM, {"router_name": "xe1"})
        routers.broken.clear()
        return await call(CONFIRM, {"router_name": "xe1"})

    session, done = play(policy, routers, script)
    assert not done[0] and not told.sent and not session.pending


def test_a_half_finished_confirm_is_named_as_the_cause(policy, told):  # noqa: F811
    routers, session = Routers(broken=["xe1"]), Session()

    async def script(call):
        await committed(call)
        await call(*look("xe1"))
        await call(CONFIRM, {"router_name": "xe1"})
        routers.diffs["xe1"] = ""           # nothing left to change: it is on the router
        time_out(session, "xe1")
        return await call(*look("xe2"))

    _, alert = play(policy, routers, script, session)
    assert told.names() == ["not-rolled-back"]
    assert "confirm ended in an error" in told.sent[0]["text"]
    assert "Something else" not in told.sent[0]["text"] + alert[1]


def test_a_router_lost_before_the_confirm_is_told_at_once_and_once(policy, told):  # noqa: F811
    routers, session = Routers(bgp={"xe1": summary("10.0.2.2", True)}), Session()

    async def script(call):
        await committed(call)
        await call(*look("xe1"))
        routers.silent.add("xe1")
        routers.bgp.clear()
        refused = [await call(CONFIRM, {"router_name": "xe1"}) for _ in range(2)]
        early = told.names()
        time_out(session, "xe1")
        await call(*look("xe2"))
        return refused, early

    _, (refused, early) = play(policy, routers, script, session)
    assert all("(router-unreachable)" in text for _, text in refused)
    assert not routers.sent(CONFIRM) and early == ["router-unreachable"]
    assert "rolls the change back by itself in" in told.sent[0]["text"]
    assert told.names() == ["router-unreachable", "change-failed"]


def test_a_router_lost_during_the_confirm_is_told_at_once(policy, told):  # noqa: F811
    routers, session = Routers(broken=["xe1"]), Session()

    async def script(call):
        await committed(call)
        await call(*look("xe1"))
        routers.silent.add("xe1")           # nothing to read on it, so the confirm is sent
        return await call(CONFIRM, {"router_name": "xe1"})

    play(policy, routers, script, session)
    assert routers.sent(CONFIRM) == ["xe1"] and "xe1" in session.pending
    assert told.names() == ["router-unreachable"]
    assert "after the confirm" in told.sent[0]["text"]


def test_a_commit_that_changed_nothing_is_told_and_holds_nothing(policy, told):  # noqa: F811
    session = Session()
    reply = "Error on xe1: the switch did not accept 'x secret'. Nothing was changed."
    upstream_says(policy, session, reply)
    assert told.names() == ["change-failed"] and not session.pending
    assert "nothing was changed on the router" in told.sent[0]["text"]
    assert "secret" not in told.sent[0]["text"]     # what a router said stays in the log


def upstream_says(policy, session, reply, timer=TIMER, then=None):  # noqa: F811
    """Dry-run and commit on xe1 through an upstream whose commit gives `reply`, or
    raises it. `then` goes on from there."""
    routers = Routers()

    async def main():
        async with connect(routers.server()) as real:
            class Upstream:
                def __getattr__(self, name):
                    return getattr(real, name)

                async def call_tool(self, name, args):
                    if name == COMMIT and not args.get("dry_run"):
                        if isinstance(reply, BaseException):
                            raise reply
                        result = await real.call_tool(name, args)
                        result.content[0].text = reply
                        return result
                    return await real.call_tool(name, args)

            async with connect(proxy.build(Upstream(), policy, session)) as agent:
                async def call(name, args):
                    result = await agent.call_tool(name, args)
                    return result.isError, result.content[-1].text
                answer = await committed(call, timer)
                return answer, await then(call, routers) if then else None

    return asyncio.run(main())


@pytest.mark.parametrize("reply", [ConnectionError("gone"), "Error: the session was closed"])
@pytest.mark.parametrize("on_router", [False, True])
def test_a_commit_that_may_have_gone_in_is_looked_at_after_its_timer(
        policy, told, reply, on_router):  # noqa: F811
    session = Session()

    async def then(call, routers):
        dry_runs = len(routers.sent(COMMIT, dry_run=True))
        again = await call(COMMIT, {**change("xe1", "other"), "dry_run": True})
        confirm = await call(CONFIRM, {"router_name": "xe1"})
        # Not before the timer: a dry run can confirm what is on the router.
        assert len(routers.sent(COMMIT, dry_run=True)) == dry_runs
        if on_router:
            routers.diffs["xe1"] = ""
        time_out(session, "xe1")
        await call(*look("xe2"))
        return again, confirm

    answer, (again, confirm) = upstream_says(policy, session, reply, then=then)
    assert "does not say whether the change is on xe1" in answer[1]
    assert "(unconfirmed-change-pending)" in again[1] and "(commit-failed)" in confirm[1]
    assert told.names() == ["not-rolled-back" if on_router else "change-failed"]
    assert ("is on the router and stays" if on_router else "is not on it") \
        in told.sent[0]["text"]
    assert not session.pending


def test_a_commit_whose_caller_went_away_stays_on_record(policy, told):  # noqa: F811
    session = Session()

    async def main():
        routers = Routers()
        started = asyncio.Event()
        async with connect(routers.server()) as real:
            class Upstream:
                def __getattr__(self, name):
                    return getattr(real, name)

                async def call_tool(self, name, args):
                    if name == COMMIT and not args.get("dry_run"):
                        started.set()
                        await asyncio.sleep(60)
                    return await real.call_tool(name, args)

            async with connect(proxy.build(Upstream(), policy, session)) as agent:
                await agent.call_tool(COMMIT, {**change("xe1"), "dry_run": True})
                call = asyncio.create_task(
                    agent.call_tool(COMMIT, {**change("xe1"), **TIMER}))
                await started.wait()
            call.cancel()

    asyncio.run(main())
    assert session.pending["xe1"].failed == "commit"


async def a_set(call):
    made = await call(MAKE, {"changes": [change("xe1"), change("xe2")]})
    name = {"change_set": set_id([made])}
    return name, await call(COMMIT_SET, name)


def test_a_set_that_was_not_confirmed_is_told_once(policy, told):  # noqa: F811
    session = Session()

    async def script(call):
        await a_set(call)
        time_out(session, "xe1")            # the timers do not run out together
        await call(*look("xe4"))
        early = list(told.sent)
        time_out(session, "xe2")
        await call(*look("xe4"))
        return early

    _, early = play(policy, Routers(), script, session)
    assert not early and told.names() == ["change-failed"]
    assert "change set" in told.sent[0]["text"] and "xe1, xe2" in told.sent[0]["text"]


def test_a_set_that_stopped_or_split_is_not_told_twice(policy, told):  # noqa: F811
    session, routers = Session(), Routers(broken=["xe2"])

    async def script(call):
        name, _ = await a_set(call)
        await call(*look("xe1"))
        await call(*look("xe2"))
        await call(CONFIRM_SET, name)
        time_out(session, "xe2")
        await call(*look("xe4"))

    play(policy, routers, script, session)
    assert told.names() == ["change-set-split"] and not session.pending


def test_a_lost_member_of_a_set_is_told_at_once(policy, told):  # noqa: F811
    session, routers = Session(), Routers()

    async def script(call):
        name, _ = await a_set(call)
        await call(*look("xe1"))
        await call(*look("xe2"))
        routers.silent.add("xe2")
        await call(CONFIRM_SET, name)
        early = told.names()
        time_out(session, "xe1", "xe2")
        await call(*look("xe4"))
        return early

    _, early = play(policy, routers, script, session)
    assert early == ["router-unreachable"]
    assert told.names() == ["router-unreachable", "change-failed"]


APPROVED = {"request": "8ebc0d28", "approver": "cristian", "reason": "move the\n@peering"}


@pytest.mark.parametrize("record", [
    {"event": "timer-expired", "state": "rolled-back"},
    {"event": "timer-expired", "state": "still-in-place"},
    {"event": "timer-expired", "state": "unclear", "failed": "commit"},
    {"event": "commit-failed", "state": "not-applied"},
    {"event": "router-unreachable", "when": "at the confirm"},
    {"event": "change-set-failed"}, {"event": "change-set-split"},
    {"event": "change-set-stopped"}, {"event": "change-set-rolled-back"},
    {"event": "rolled-back-now"}, {"event": "commit-differs"},
])
def test_every_message_of_a_failed_change_goes_back_to_its_request(record):
    _, text = notify.notice({**record, "router": "xe1", **APPROVED})
    assert text.endswith("\nRequest 8ebc0d28, approved by cristian. "
                         'The agent\'s reason: "move the @peering"')
    _, bare = notify.notice({**record, "router": "xe1"})
    assert "Request" not in bare and "reason" not in bare


@pytest.mark.parametrize("as_set", [False, True])
def test_the_request_of_an_approved_change_is_in_the_message(
        policy, told, monkeypatch, as_set):  # noqa: F811
    """The approval itself is tested elsewhere: here the gate says yes to a request."""
    def gate(verdict, *_):
        return dataclasses.replace(verdict, decision="allow", request="8ebc0d28",
                                   approver="cristian")
    monkeypatch.setattr(proxy, "_approval_gate", gate)
    monkeypatch.setattr(proxy, "_set_gate", gate)
    session, routers = Session(), Routers(diffs={"xe1": ADDRESS, "xe2": ADDRESS})

    async def script(call):
        if as_set:
            made = await call(MAKE, {"changes": [change("xe1"), change("xe2")],
                                     "reason": "the reason"})
            await call(COMMIT_SET, {"change_set": set_id([made])})
        else:
            await call(COMMIT, {**change("xe1"), "dry_run": True, "reason": "the reason"})
            await call(COMMIT, {**change("xe1"), **TIMER})
        time_out(session, *session.pending)
        await call(*look("xe4"))

    play(policy, routers, script, session)
    assert told.names() == ["change-failed"]
    assert told.sent[0]["text"].endswith(
        'Request 8ebc0d28, approved by cristian. The agent\'s reason: "the reason"')


def test_a_record_of_an_earlier_version_is_still_read():
    assert Pending("abc", 1.0).failed == "" and not Pending("abc", 1.0).told
