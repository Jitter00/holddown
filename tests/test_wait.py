"""The answer to an approval request reaches the agent: a tool that waits for it, and
notices a program can be started by."""
import argparse
import asyncio
import dataclasses
import json
import sys
import time

import pytest
from test_change_set import (  # noqa: F401  (policy, signed and state are fixtures)
    ADDRESS,
    COMMIT,
    TIMER,
    Routers,
    Terminal,
    approve,
    change,
    events,
    play,
    policy,
    signed,
    state,
    steps,
)

from holddown import cli, notify, proxy
from holddown import policy as pol
from holddown import state as st

DRY = {"dry_run": True}


def request_of(text):
    return text.split("holddown approve ")[1].split("`")[0]


def test_the_refusal_names_the_tool_and_the_tool_is_listed(signed):
    policy, _ = signed
    one = change("xe1")

    async def script(call):
        await call(COMMIT, {**one, **DRY})
        return call.tools, await call(COMMIT, {**one, **TIMER})

    _, (tools, (refused, text)) = play(policy, Routers(diffs={"xe1": ADDRESS}), script)
    assert pol.WAIT in tools and refused
    assert f"{pol.WAIT} tells you when request {request_of(text)} is answered" in text
    hidden = dataclasses.replace(policy, hidden=policy.hidden | {pol.WAIT})
    _, (tools, (_, text)) = play(hidden, Routers(diffs={"xe1": ADDRESS}), script)
    assert pol.WAIT not in tools and pol.WAIT not in text


def test_the_agent_hears_of_an_approval_while_it_waits_and_then_commits(signed, monkeypatch):
    policy, alice = signed
    monkeypatch.setattr(proxy, "WAIT_STEP", 0.02)
    one = change("xe1")

    async def script(call):
        await call(COMMIT, {**one, **DRY})
        _, text = await call(COMMIT, {**one, **TIMER})
        request = request_of(text)
        # Nobody has answered within the time one call waits.
        still = await call(pol.WAIT, {"request": request})
        asyncio.get_running_loop().call_later(
            0.1, lambda: approve(monkeypatch, policy, alice, request))
        heard = await call(pol.WAIT, {"request": request})
        done = await call(COMMIT, {**one, **TIMER})
        after = await call(pol.WAIT, {"request": request})
        return request, still, heard, done, after

    quick = dataclasses.replace(policy, approval_wait=0)
    _, (request, still, _, _, _) = play(quick, Routers(diffs={"xe1": ADDRESS}), script)
    assert still == (False, f"Request {request} is still waiting for an answer. Call "
                            f"{pol.WAIT} again to go on waiting.")

    for record in st.list_approvals():
        st.write_approval(record["id"], {**record, "requested_at": 0})    # start afresh
    _, (request, _, heard, done, after) = play(
        dataclasses.replace(policy, approval_wait=2), Routers(diffs={"xe1": ADDRESS}), script)
    assert not heard[0] and "has an approval on file, by alice" in heard[1]
    assert "Retry the identical commit call now" in heard[1]
    assert not done[0] and events("committed")[-1]["request"] == request
    # Once used, there is nothing left to wait for.
    assert "not one this connection is waiting on" in after[1]
    waited = events("approval-waited")
    assert [w["state"] for w in waited[-3:]] == ["pending", "approved", "unknown"]


def test_a_denial_and_a_lapse_are_told_as_such(signed, monkeypatch):
    policy, alice = signed
    one = change("xe1")

    async def script(call):
        await call(COMMIT, {**one, **DRY})
        _, text = await call(COMMIT, {**one, **TIMER})
        request = request_of(text)
        monkeypatch.setattr(cli.pol, "load", lambda: policy)
        monkeypatch.setattr(cli.sys, "stdin", Terminal())
        monkeypatch.setattr("builtins.input", lambda _: "yes")
        cli._resolve(argparse.Namespace(hash=request, key=str(alice), alone=None), "denied")
        return await call(pol.WAIT, {"request": request}), await call(pol.WAIT, {"request": ""})

    session, (denied, nothing) = play(policy, Routers(diffs={"xe1": ADDRESS}), script)
    assert "was denied by alice. Do not retry" in denied[1]
    assert "not one this connection is waiting on" in nothing[1]

    other = change("xe1", "readdressed")

    async def later(call):
        await call(COMMIT, {**other, **DRY})
        _, text = await call(COMMIT, {**other, **TIMER})
        request = request_of(text)
        key = next(k for k, r in session.requests.items() if r.id == request)
        session.requests[key] = dataclasses.replace(
            session.requests[key], requested_at=time.time() - policy.approval_ttl - 1)
        return await call(pol.WAIT, {"request": request})

    _, lapsed = play(policy, Routers(diffs={"xe1": ADDRESS}), later, session)
    assert "lapsed without an answer" in lapsed[1]


@pytest.mark.parametrize("seconds", [-1, 601, "long", True])
def test_a_wait_that_is_not_a_number_of_seconds_stops_the_policy(seconds):
    with pytest.raises(SystemExit, match="wait_seconds"):
        pol._wait(seconds)


GIVEN = {"event": "approval", "request": "ab12cd34", "router": "vsrx1", "status": "approved",
         "approver": "bob", "requester": "alice", "via": "slack"}


def test_an_answer_is_a_notice_for_whoever_asks_for_it():
    name, text = notify.notice(GIVEN)
    assert name == "approval-given" and "approved by bob in Slack" in text
    assert "alice's agent" in text and "ab12cd34" in text and "commit it now" in text
    name, text = notify.notice({**GIVEN, "status": "denied", "via": ""})
    assert name == "approval-denied" and "denied by bob." in text and "Slack" not in text
    assert notify.notice({**GIVEN, "status": "pending"}) is None
    # Not sent unless listed.
    assert not {"approval-given", "approval-denied"} & set(notify.DEFAULT)


def test_holddown_approve_tells_the_program_the_policy_names(signed, monkeypatch, tmp_path):
    policy, alice = signed
    out = tmp_path / "got.json"
    keep = f"import sys; open({str(out)!r}, 'w').write(sys.stdin.read())"
    policy = dataclasses.replace(policy, notify=notify.Notifier(
        command=(sys.executable, "-c", keep), events=("approval-given",)))
    one = change("xe1")
    _, results = steps(policy, Routers(diffs={"xe1": ADDRESS}), [
        (COMMIT, {**one, **DRY}), (COMMIT, {**one, **TIMER})])
    request = request_of(results[1][1])
    approve(monkeypatch, policy, alice, request)
    got = json.loads(out.read_text())
    assert (got["event"], got["request"], got["approver"]) == ("approval-given", request, "alice")
    assert events("notified")[-1]["notice"] == "approval-given"
