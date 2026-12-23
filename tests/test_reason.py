"""Why a change is made: the change request a person put on file, or the reason an agent
gives for a change it decided on itself, shown to whoever approves it."""
import asyncio
import dataclasses

import pytest
from mcp.shared.memory import create_connected_server_and_client_session as connect
from test_change_set import (  # noqa: F401  (policy, signed and state are fixtures)
    ADDRESS,
    COMMIT,
    COMMIT_SET,
    CR,
    MAKE,
    TIMER,
    Routers,
    approve,
    change,
    events,
    play,
    policy,
    set_id,
    signed,
    state,
    steps,
    with_changes,
)

from holddown import notify, proxy, signing
from holddown import policy as pol
from holddown import state as st
from holddown.state import Session

WHY = "xe1 drops packets on Gi2 since 09:10: readdressing it to the spare /30"
REQUIRED = "  reason: required\n"         # goes on under the policy's `production`
DRY = {"dry_run": True}


def test_the_agent_is_offered_a_reason_and_the_router_never_sees_it(policy):
    routers = Routers()

    async def main():
        async with connect(routers.server()) as upstream:
            async with connect(proxy.build(upstream, policy, Session())) as agent:
                listed = {t.name: t.inputSchema for t in (await agent.list_tools()).tools}
                await agent.call_tool(COMMIT, {**change("xe1"), **DRY, "reason": WHY})
                return listed

    listed = asyncio.run(main())
    assert "what you saw" in listed[COMMIT]["properties"]["reason"]["description"]
    assert "reason" in listed[MAKE]["properties"]
    assert "reason" not in listed["confirm_commit"]["properties"]
    assert all("reason" not in args for _, args in routers.calls)
    assert events("plan-recorded")[0]["reason"] == WHY


def test_the_approver_is_shown_the_agents_reason_next_to_the_diff(signed, monkeypatch,
                                                                  capsys):
    policy, alice = signed
    routers = Routers(diffs={"xe1": ADDRESS})
    one = change("xe1")
    session, results = steps(policy, routers, [
        (COMMIT, {**one, **DRY, "reason": WHY}), (COMMIT, {**one, **TIMER})])
    assert results[1][0] and "(approval-required)" in results[1][1]
    (record,) = st.list_approvals()
    assert record["reason"] == WHY and "change" not in record
    assert events("approval-requested")[0]["reason"] == WHY
    approve(monkeypatch, policy, alice, record["id"])
    shown = capsys.readouterr().out
    assert "Agent reason:\n  │ " in shown
    assert shown.index(WHY) < shown.index(ADDRESS)
    session, results = steps(policy, routers, [(COMMIT, {**one, **TIMER})], session)
    assert not results[0][0]
    assert events("committed")[0]["reason"] == WHY
    assert all("reason" not in args for _, args in routers.calls)


def test_an_approval_is_for_the_reason_its_signer_was_shown(signed):
    policy, alice = signed
    routers = Routers(diffs={"xe1": ADDRESS})
    one = change("xe1")
    session, _ = steps(policy, routers, [
        (COMMIT, {**one, **DRY, "reason": WHY}), (COMMIT, {**one, **TIMER})])
    (record,) = st.list_approvals()
    # Signed as if the approver had been shown the diff with another reason, or none.
    for other in ("", "routine clean-up"):
        msg = signing.message(record["hash"], record["nonce"], "approved", record["router"],
                              record["diff"], reason=other)
        record.update(status="approved", signature=signing.sign(alice, msg))
        st.write_approval(record["id"], record)
        session, results = steps(policy, routers, [(COMMIT, {**one, **TIMER})], session)
        assert results[0][0] and "was not signed by an allowed signer" in results[0][1]
        record = next(r for r in st.list_approvals() if r["status"] == "pending")
    assert not routers.sent(COMMIT)


def test_a_dry_run_with_another_reason_needs_its_own_approval(signed):
    policy, _ = signed
    routers = Routers(diffs={"xe1": ADDRESS})
    one = change("xe1")
    session, results = steps(policy, routers, [
        (COMMIT, {**one, **DRY, "reason": WHY}), (COMMIT, {**one, **TIMER}),
        (COMMIT, {**one, **TIMER, "reason": "something else"}),
        (COMMIT, {**one, **DRY, "reason": "something else"}), (COMMIT, {**one, **TIMER})])
    assert results[2][0] and "(reason-differs)" in results[2][1]
    assert results[4][0] and "(approval-required)" in results[4][1]
    assert sorted(r["reason"] for r in st.list_approvals()) == sorted([WHY, "something else"])


@pytest.mark.parametrize("reason", ["", "   ", "two\nlines", "bell\x07", "x" * 401, 7])
def test_a_reason_is_one_paragraph_of_plain_text(policy, reason):
    routers = Routers()
    _, results = steps(policy, routers, [
        (COMMIT, {**change("xe1"), **DRY, "reason": reason}),
        (MAKE, {"changes": [change("xe1"), change("xe2")], "reason": reason})])
    assert all(refused and "(bad-argument)" in text for refused, text in results)
    assert not routers.calls


def test_a_policy_can_want_a_change_request_or_a_reason(tmp_path):
    policy = with_changes(tmp_path, REQUIRED, CR_7=CR)
    assert policy.reason_required
    routers = Routers()
    pair = [change("xe1"), change("xe2")]
    session, results = steps(policy, routers, [
        (COMMIT, {**change("xe1"), **DRY}),
        (MAKE, {"changes": pair})])
    assert [text.split(")")[0] for _, text in results] == [
        "Holddown refused this call (reason-required"] * 2
    assert "`change`" in results[0][1] and "`reason`" in results[0][1]
    assert not routers.calls
    session, results = steps(policy, routers, [
        (COMMIT, {**change("xe3"), **DRY}),                 # a lab router
        (COMMIT, {**change("xe4"), **DRY, "reason": WHY}),
        (MAKE, {"changes": pair, "change": "CR-7"}),        # a person's change request
        (MAKE, {"changes": pair, "reason": WHY})])
    assert not any(refused for refused, _ in results)
    assert events("change-set-recorded")[-1]["reason"] == WHY


def test_a_reason_is_part_of_what_a_set_is_and_of_its_approval(tmp_path, signed,
                                                               monkeypatch, capsys):
    _, alice = signed
    policy = dataclasses.replace(with_changes(tmp_path, CR_7=CR),
                                 allowed_signers=tmp_path / "allowed_signers")
    routers = Routers(diffs={"xe2": ADDRESS})
    pair = [change("xe1"), change("xe2", "readdressed")]
    assert st.set_hash(["a", "b"]) != st.set_hash(["a", "b"], reason=WHY)

    async def script(call):
        ids = []
        for about in ({"reason": WHY}, {"change": "CR-7"}, {}):
            made = await call(MAKE, {"changes": pair, **about})
            ids.append(set_id([made]))
            assert (await call(COMMIT_SET, {"change_set": ids[-1]}))[0]
        return ids

    play(policy, routers, script)
    records = {r["hash"][:8]: r for r in st.list_approvals()}
    said = []
    for record in records.values():
        approve(monkeypatch, policy, alice, record["id"])
        said.append(capsys.readouterr().out)
    by_reason, by_request, bare = (
        next(text for text in said if mark in text)
        for mark in (WHY, "change request CR-7, on file", "none given"))
    assert "Agent reason:\n" in by_reason and "CR-7, on file" not in by_reason
    assert "on file: readdress the link between xe1 and xe2" in by_request
    assert "Agent reason" not in by_request and "none given" not in by_request
    assert "Agent reason: none given, and no change request" in bare


def test_a_notice_of_a_request_carries_the_reason():
    kind, text = notify.notice({"event": "approval-requested", "router": "xe1",
                                "request": "ab12", "reason": WHY + "\x1b[2J"})
    assert WHY in text and "\x1b" not in text and "holddown show ab12" in text


def test_a_policy_with_another_word_for_the_rule_does_not_load(tmp_path):
    with pytest.raises(SystemExit, match="required"):
        with_changes(tmp_path, "  reason: sometimes\n")
    assert not with_changes(tmp_path, "  reason: optional\n").reason_required
    assert pol.reason_problem(WHY) == ""


# Evidence: what the reason rests on, read by Holddown itself. And a validator: a program
# of the policy's owner that judges the reason.

OUTPUT = "GigabitEthernet2 is up, line protocol is up\n     1234 input errors, 1200 CRC\n"
SEEN = [{"router_name": "xe1", "command": "show interfaces GigabitEthernet2",
         "shows": "input errors"}]


def test_evidence_is_read_by_holddown_and_shown_to_the_approver(signed, monkeypatch, capsys):
    policy, alice = signed
    routers = Routers(diffs={"xe1": ADDRESS}, bgp={"xe1": OUTPUT})
    one = change("xe1")
    session, results = steps(policy, routers, [
        (COMMIT, {**one, **DRY, "reason": WHY, "evidence": SEEN}),
        (COMMIT, {**one, **TIMER, "evidence": SEEN}), (COMMIT, {**one, **TIMER})])
    assert not results[0][0]
    assert results[1][0] and "(bad-argument)" in results[1][1]     # it is the dry run's
    assert results[2][0] and "(approval-required)" in results[2][1]
    # Holddown ran the command itself, before the dry run, and kept the line it found.
    assert routers.calls[0] == ("execute_command", {
        "router_name": "xe1", "command": "show interfaces GigabitEthernet2"})
    assert all("evidence" not in args for _, args in routers.calls)
    (record,) = st.list_approvals()
    (piece,) = record["evidence"]
    assert piece["lines"] == ["1234 input errors, 1200 CRC"] and piece["shows"] == "input errors"
    assert events("evidence-checked")[0]["found"] is True
    approve(monkeypatch, policy, alice, record["id"])
    shown = capsys.readouterr().out
    # Read, checked and kept on record; the approval message does not repeat it.
    assert "Evidence" not in shown and "1234 input errors" not in shown
    # The signature is over the evidence the signer saw: other lines, and it does not count.
    record = st.list_approvals()[0]
    record["evidence"][0]["lines"] = ["0 input errors"]
    msg = signing.message(record["hash"], record["nonce"], "approved", record["router"],
                          record["diff"], reason=WHY, evidence=record["evidence"])
    record.update(status="approved", signature=signing.sign(alice, msg))
    st.write_approval(record["id"], record)
    session, results = steps(policy, routers, [(COMMIT, {**one, **TIMER})], session)
    assert results[0][0] and "was not signed by an allowed signer" in results[0][1]


@pytest.mark.parametrize("evidence, output, rule", [
    (SEEN, "GigabitEthernet2 is up\n     0 output drops\n", "evidence-not-found"),
    (SEEN, "Error: xe1 cannot be reached.", "evidence-not-read"),
    ([{**SEEN[0], "command": "clear counters"}], OUTPUT, "bad-argument"),
    ([{**SEEN[0], "router_name": "xe9"}], OUTPUT, "bad-argument"),
    ([{**SEEN[0], "shows": "e"}], OUTPUT, "bad-argument"),
    ([{**SEEN[0], "extra": "x"}], OUTPUT, "bad-argument"),
    ([], OUTPUT, "bad-argument"),
    (SEEN * 6, OUTPUT, "bad-argument"),
])
def test_evidence_that_is_not_on_the_router_stops_the_dry_run(policy, evidence, output, rule):
    for tool, asked in ((COMMIT, {**change("xe1"), **DRY}),
                        (MAKE, {"changes": [change("xe1"), change("xe2")]})):
        routers = Routers(bgp={"xe1": output})
        session, results = steps(policy, routers, [
            (tool, {**asked, "reason": WHY, "evidence": evidence})])
        assert results[0][0] and f"({rule})" in results[0][1]
        assert not routers.sent(COMMIT, dry_run=True) and not session.plans
    # And evidence is for a reason: by itself it is not taken.
    _, results = steps(policy, Routers(bgp={"xe1": OUTPUT}), [
        (COMMIT, {**change("xe1"), **DRY, "evidence": SEEN})])
    assert results[0][0] and "(bad-argument)" in results[0][1]


def test_a_policy_can_take_a_reason_only_with_evidence(tmp_path):
    policy = with_changes(tmp_path, REQUIRED + "  evidence: required\n", CR_7=CR)
    routers = Routers(bgp={"xe1": OUTPUT})
    pair = [change("xe1"), change("xe2")]
    _, results = steps(policy, routers, [
        (COMMIT, {**change("xe1"), **DRY, "reason": WHY}),
        (MAKE, {"changes": pair, "reason": WHY}),
        (COMMIT, {**change("xe1"), **DRY, "reason": WHY, "evidence": SEEN}),
        (MAKE, {"changes": pair, "change": "CR-7"}),
        (MAKE, {"changes": pair, "reason": WHY, "evidence": SEEN})])
    assert [refused and text.split("(")[1].split(")")[0] for refused, text in results] == [
        "evidence-required", "evidence-required", False, False, False]
    assert events("change-set-recorded")[-1]["evidence"][0]["lines"]


def judge(tmp_path, body):
    """A validator: a program that reads the change as JSON and answers with its status."""
    path = tmp_path / "judge"
    path.write_text("#!/usr/bin/env python3\nimport json, sys\nasked = json.load(sys.stdin)\n"
                    + body)
    path.chmod(0o755)
    return f"  reason_validator: [{path}]\n"


def test_the_policys_validator_judges_the_reason_and_can_refuse_it(tmp_path, signed,
                                                                    monkeypatch, capsys):
    _, alice = signed
    rule = judge(tmp_path, (
        "ok = 'drops packets' in asked['reason'] and asked['evidence'] and asked['diff']\n"
        "print('matches open alert 4711' if ok else 'no open alert for these routers')\n"
        "sys.exit(0 if ok else 3)\n"))
    policy = dataclasses.replace(with_changes(tmp_path, rule),
                                 allowed_signers=tmp_path / "allowed_signers")
    routers = Routers(diffs={"xe1": ADDRESS}, bgp={"xe1": OUTPUT})
    one, pair = change("xe1"), [change("xe1"), change("xe2")]
    session, results = steps(policy, routers, [
        (COMMIT, {**one, **DRY, "reason": "tidying up"}),
        (COMMIT, {**one, **TIMER}),
        (MAKE, {"changes": pair, "reason": "tidying up"}),
        (COMMIT, {**change("xe2"), **TIMER}),
        (COMMIT, {**one, **DRY}),                                   # no reason: not judged
        (COMMIT, {**change("xe3"), **DRY, "reason": "tidying up"}),  # a lab router
        (COMMIT, {**one, **DRY, "reason": WHY, "evidence": SEEN}),
        (COMMIT, {**one, **TIMER})])
    assert results[0][0] and "(reason-rejected)" in results[0][1]
    assert "no open alert for these routers" in results[0][1]
    assert results[1][0] and "(plan-first)" in results[1][1]        # no dry run on record
    assert results[2][0] and "(reason-rejected)" in results[2][1]
    assert results[3][0] and "(plan-first)" in results[3][1]        # nor of a set's member
    assert not results[4][0] and not results[5][0] and not results[6][0]
    assert results[7][0] and "(approval-required)" in results[7][1]
    assert [r["accepted"] for r in events("reason-validated")] == [False, False, True]
    (record,) = st.list_approvals()
    assert record["validator"] == "matches open alert 4711"
    approve(monkeypatch, policy, alice, record["id"])
    assert "accepted the reason, and said:\n  │ matches open alert 4711" in (
        capsys.readouterr().out)
    session, results = steps(policy, routers, [(COMMIT, {**one, **TIMER})], session)
    assert not results[0][0]


@pytest.mark.parametrize("rule", ["  reason_validator: [/no/such/program]\n", None])
def test_a_validator_that_cannot_judge_refuses(tmp_path, monkeypatch, rule):
    if rule is None:
        rule = judge(tmp_path, "import time\ntime.sleep(30)\n")
        monkeypatch.setattr(pol, "VALIDATOR_SECONDS", 0.2)
    policy = with_changes(tmp_path, rule)
    session, results = steps(policy, Routers(), [
        (COMMIT, {**change("xe1"), **DRY, "reason": WHY})])
    assert results[0][0] and "(validator-failed)" in results[0][1] and not session.plans


@pytest.mark.parametrize("text", ["  reason_validator: judge\n", "  reason_validator: []\n",
                                  "  evidence: always\n"])
def test_a_rule_for_reasons_that_cannot_be_read_stops_the_policy(tmp_path, text):
    with pytest.raises(SystemExit):
        with_changes(tmp_path, text)


# Evidence that is not on a router: an alert, a metric or a log line. The agent names a
# query on one of the policy's `events` sources, and Holddown runs it there itself.

FIRING = {"status": "success", "data": {"resultType": "vector", "result": [
    {"metric": {"__name__": "ALERTS", "alertname": "InputErrors", "alertstate": "firing",
                "instance": "xe1"}, "value": [1765357200, "1"]}]}}
NOTHING = {"status": "success", "data": {"resultType": "vector", "result": []}}
LOGGED = {"status": "success", "data": {"resultType": "streams", "result": [
    {"stream": {"host": "xe1"}, "values": [
        ["1765357200000000000", "%LINK-3-UPDOWN: Interface Gi2, changed state to down"],
        ["1765357260000000000", "%LINK-3-UPDOWN: Interface Gi2, changed state to up"]]}]}}
ALERT = 'ALERTS{alertname="InputErrors", alertstate="firing", instance="xe1"}'
FLAPS = '{host="xe1"} |= "UPDOWN"'


@pytest.fixture
def monitoring(tmp_path):
    """A stand-in for Prometheus and Loki on one port, and the policy that names it:
    `answers` is what each query returns, `asked` the requests that came in."""
    import http.server
    import json
    import threading
    import urllib.parse

    answers, asked = {}, []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            query = dict(urllib.parse.parse_qsl(url.query))
            asked.append((url.path, query, self.headers.get("Authorization")))
            answer = answers.get(query.get("query"))
            body = json.dumps(answer or {"status": "error", "error": "parse error"})
            self.send_response(200 if answer else 400)
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    policy = with_changes(tmp_path, (
        f"events:\n  prometheus:\n    url: {url}\n    token_env: HOLDDOWN_TEST_TOKEN\n"
        f"  logs:\n    kind: loki\n    url: {url}/\n    minutes: 30\n"))
    yield policy, answers, asked
    server.shutdown()


def test_an_alert_and_a_log_line_are_read_from_their_source_by_holddown(
        monitoring, tmp_path, monkeypatch, capsys):
    policy, answers, asked = monitoring
    alice = signed.__wrapped__(policy, tmp_path)[1]
    policy = dataclasses.replace(policy, allowed_signers=tmp_path / "allowed_signers")
    monkeypatch.setenv("HOLDDOWN_TEST_TOKEN", "s3cret")
    answers.update({ALERT: FIRING, FLAPS: LOGGED})
    routers = Routers(diffs={"xe1": ADDRESS})
    one = change("xe1")
    cited = [{"source": "prometheus", "query": ALERT}, {"source": "logs", "query": FLAPS}]
    session, results = steps(policy, routers, [
        (COMMIT, {**one, **DRY, "reason": WHY, "evidence": cited}),
        (COMMIT, {**one, **TIMER})])
    assert not results[0][0]
    assert results[1][0] and "(approval-required)" in results[1][1]
    # The address and the token are the policy's; the agent gave the query alone.
    (path, query, token), (logs, window, none) = asked
    assert (path, query["query"], token) == ("/api/v1/query", ALERT, "Bearer s3cret")
    assert logs == "/loki/api/v1/query_range" and none is None
    assert int(window["end"]) - int(window["start"]) == (30 * 60 + 1) * 10**9
    assert all("evidence" not in args for _, args in routers.calls)
    (record,) = st.list_approvals()
    alert, flaps = record["evidence"]
    assert alert["lines"] == [
        'ALERTS{alertname="InputErrors", alertstate="firing", instance="xe1"} = 1']
    assert flaps["lines"][0].endswith("changed state to up") and flaps["total"] == 2
    assert [e["found"] for e in events("evidence-checked")] == [True, True]
    approve(monkeypatch, policy, alice, record["id"])
    shown = capsys.readouterr().out
    assert "Evidence" not in shown and "changed state to down" not in shown
    session, results = steps(policy, routers, [(COMMIT, {**one, **TIMER})], session)
    assert not results[0][0]


@pytest.mark.parametrize("cited, rule", [
    ({"source": "prometheus", "query": ALERT}, "evidence-not-found"),   # not firing now
    ({"source": "logs", "query": "{host="}, "evidence-not-read"),       # no such query
    ({"source": "prometheus", "query": "vector(1) > bool 0"}, "evidence-not-found"),
    ({"source": "grafana", "query": ALERT}, "bad-argument"),
    ({"source": "logs", "query": FLAPS, "shows": "down"}, "bad-argument"),
    ({"source": "logs", "query": "x" * 501}, "bad-argument"),
])
def test_a_query_that_returns_nothing_is_not_evidence(monitoring, cited, rule):
    policy, answers, asked = monitoring
    answers.update({ALERT: NOTHING, "vector(1) > bool 0": NOTHING})
    routers = Routers(diffs={"xe1": ADDRESS})
    session, results = steps(policy, routers, [
        (COMMIT, {**change("xe1"), **DRY, "reason": WHY, "evidence": [cited]}),
        (MAKE, {"changes": [change("xe1"), change("xe2")], "reason": WHY,
                "evidence": [cited]})])
    assert all(failed and f"({rule})" in text for failed, text in results)
    assert not routers.calls                       # nothing was dry-run
    assert len(asked) == (0 if rule == "bad-argument" else 2)


def test_a_single_value_is_not_evidence_and_a_source_that_is_down_refuses(monitoring):
    policy, answers, asked = monitoring
    answers["time()"] = {"status": "success",
                    "data": {"resultType": "scalar", "result": [1765357200, "1"]}}
    gone = dataclasses.replace(policy.events["logs"], url="http://127.0.0.1:1")
    policy = dataclasses.replace(policy, events={**policy.events, "logs": gone})
    session, results = steps(policy, Routers(), [
        (COMMIT, {**change("xe1"), **DRY, "reason": WHY,
                  "evidence": [{"source": "prometheus", "query": "time()"}]}),
        (COMMIT, {**change("xe1"), **DRY, "reason": WHY,
                  "evidence": [{"source": "logs", "query": FLAPS}]})])
    assert all(failed and "(evidence-not-read)" in text for failed, text in results)
    assert "single value" in results[0][1]


def test_a_policy_without_events_takes_no_query_and_says_what_is_wrong_with_one(
        policy, tmp_path):
    session, results = steps(policy, Routers(), [
        (COMMIT, {**change("xe1"), **DRY, "reason": WHY,
                  "evidence": [{"source": "prometheus", "query": ALERT}]})])
    assert results[0][0] and "no source of events" in results[0][1]
    for wrong in ("events: [prometheus]\n", "events:\n  splunk:\n    url: http://x\n",
                  "events:\n  loki:\n    url: ftp://x\n",
                  "events:\n  loki:\n    url: http://x\n    minutes: 0\n"):
        with pytest.raises(SystemExit, match="events"):
            with_changes(tmp_path, wrong)


def test_the_agent_is_told_of_the_sources_it_can_cite(monitoring):
    policy, _, _ = monitoring

    async def offered():
        async with connect(Routers().server()) as upstream:
            async with connect(proxy.build(upstream, policy, Session())) as agent:
                return {tool.name: tool for tool in (await agent.list_tools()).tools}
    tools = asyncio.run(offered())
    entry = tools[COMMIT].inputSchema["properties"]["evidence"]
    assert "prometheus, a prometheus query" in entry["description"]
    assert "logs, a loki query" in entry["description"]
    assert {"source", "query"} <= set(entry["items"]["properties"])


# A summary of the change and what it could affect: the agent's account, for an approval
# that is more than a line of diff.

SUMMARY = "Takes the eBGP session to 10.0.2.2 out of service; routes stay on the first link."
AFFECTED = ["xe2: its session to xe1 goes down", "traffic to 10.255.0.2: moves to Gi1"]


def test_the_approver_reads_a_summary_and_what_is_affected_above_the_diff(
        signed, monkeypatch, capsys):
    policy, alice = signed
    routers = Routers(diffs={"xe1": ADDRESS})
    one = change("xe1")
    said = {"reason": WHY, "summary": SUMMARY, "affected": AFFECTED}
    session, results = steps(policy, routers, [
        (COMMIT, {**one, **DRY, **said}),
        (COMMIT, {**one, **TIMER, "summary": SUMMARY}),      # it is the dry run's
        (COMMIT, {**one, **TIMER})])
    assert not results[0][0]
    assert results[1][0] and "(bad-argument)" in results[1][1]
    assert results[2][0] and "(approval-required)" in results[2][1]
    assert all(not {"summary", "affected"} & set(args) for _, args in routers.calls)
    (record,) = st.list_approvals()
    assert record["summary"] == SUMMARY and record["affected"] == AFFECTED
    approve(monkeypatch, policy, alice, record["id"])
    shown = capsys.readouterr().out
    assert shown.index("Agent reason:") < shown.index("Agent summary:") < shown.index(ADDRESS)
    assert "- xe2: its session to xe1 goes down" in shown
    assert "Could be affected: the agent's list:" in shown and "Dry-run diff on xe1:" in shown
    # What was signed is the change with that summary: another one, and it does not count.
    record = st.list_approvals()[0]
    msg = signing.message(record["hash"], record["nonce"], "approved", record["router"],
                          record["diff"], reason=WHY, summary="a small tidy-up",
                          affected=AFFECTED)
    record.update(summary="a small tidy-up", signature=signing.sign(alice, msg))
    st.write_approval(record["id"], record)
    session, results = steps(policy, routers, [(COMMIT, {**one, **TIMER})], session)
    assert results[0][0] and "was not signed by an allowed signer" in results[0][1]


def test_a_dry_run_with_another_summary_asks_for_approval_again(signed, monkeypatch):
    policy, alice = signed
    routers = Routers(diffs={"xe1": ADDRESS})
    one = change("xe1")
    session, results = steps(policy, routers, [
        (COMMIT, {**one, **DRY, "reason": WHY, "summary": SUMMARY}),
        (COMMIT, {**one, **TIMER})])
    first = st.list_approvals()[0]["id"]
    approve(monkeypatch, policy, alice, first)
    session, results = steps(policy, routers, [
        (COMMIT, {**one, **DRY, "reason": WHY, "summary": "nothing much"}),
        (COMMIT, {**one, **TIMER})], session)
    assert results[1][0] and "(approval-required)" in results[1][1]
    assert first not in results[1][1]


@pytest.mark.parametrize("said", [
    {"summary": SUMMARY},                                   # without a reason
    {"reason": WHY, "summary": "x" * 801},
    {"reason": WHY, "summary": "two\nlines"},
    {"reason": WHY, "affected": []},
    {"reason": WHY, "affected": "everything"},
    {"reason": WHY, "affected": ["x"] * 13},
    {"reason": WHY, "affected": ["x" * 121]},
])
def test_a_summary_that_cannot_be_shown_is_refused(policy, said):
    session, results = steps(policy, Routers(), [
        (COMMIT, {**change("xe1"), **DRY, **said}),
        (MAKE, {"changes": [change("xe1"), change("xe2")], **said})])
    assert all(failed and "(bad-argument)" in text for failed, text in results)


def test_a_policy_can_take_a_reason_only_with_a_summary_and_a_set_carries_it(tmp_path):
    policy = with_changes(tmp_path, REQUIRED + "  summary: required\n")
    pair = [change("xe1"), change("xe2")]
    full = {"reason": WHY, "summary": SUMMARY, "affected": AFFECTED}
    session, results = steps(policy, Routers(), [
        (COMMIT, {**change("xe1"), **DRY, "reason": WHY}),
        (COMMIT, {**change("xe1"), **DRY, "reason": WHY, "summary": SUMMARY}),
        (MAKE, {"changes": pair, "reason": WHY, "affected": AFFECTED}),
        (COMMIT, {**change("xe1"), **DRY, **full}),
        (MAKE, {"changes": pair, **full})])
    assert [f"({rule})" in text if rule else not failed for (failed, text), rule in zip(
        results, ["summary-required"] * 3 + [None, None], strict=True)] == [True] * 5
    (made,) = session.sets.values()
    assert made.summary == SUMMARY and made.affected == AFFECTED
    other = st.set_hash([m["hash"] for m in made.members], made.established, reason=WHY)
    assert other != made.hash                       # the set is that summary's


def test_show_lays_a_request_out_as_the_slack_message_does(monkeypatch):
    """The title Slack shows, who asked, and a field's own lines behind a bar; labels are
    bold in a terminal only, so what is piped or sent in a notice stays plain text."""
    import io
    import sys

    from holddown import cli
    record = {"id": "ab12cd34", "hash": "ef" * 32, "status": "pending", "router": "r1",
              "label": "production", "findings": ["bgp"], "diff": "+ x", "requester": "alice",
              "reason": "the session flaps", "requested_at": 0, "proxy_pid": 0}
    shown = cli.described(record)
    assert shown.startswith(f"{notify.WAITING}\nasked by alice's agent\n\n"
                            "Request: ab12cd34\nRouter: r1\nCategory: bgp\n")
    assert "Agent reason:\n  │ the session flaps\n" in shown
    assert "\033[" not in shown and shown.endswith("Dry-run diff on r1:\n\n    + x\n\n")
    assert cli.described({**record, "status": "approved"}).startswith(
        "Holddown: request ab12cd34 is approved\n")

    class Terminal(io.StringIO):
        def isatty(self):
            return True
    out = Terminal()
    monkeypatch.setattr(sys, "stdout", out)
    cli._describe(record)
    assert out.getvalue().startswith(f"\033[1m{notify.WAITING}\033[0m\n")
    assert "\033[1mCategory:\033[0m bgp\n" in out.getvalue()


def test_show_says_when_a_request_lapses(signed, monkeypatch, capsys):
    import re
    import time
    from types import SimpleNamespace

    from holddown import cli
    policy, _ = signed
    monkeypatch.setattr(cli.pol, "load", lambda *_: policy)
    record = {"id": "ab12cd34", "hash": "ef" * 32, "status": "pending", "router": "r1",
              "label": "production", "findings": ["bgp"], "diff": "+ x",
              "requested_at": time.time()}

    def show(**changed):
        st.write_approval("ab12cd34", {**record, **changed})
        cli.cmd_show(SimpleNamespace(hash="ab12cd34"))
        return capsys.readouterr().out

    shown = show()
    assert shown.startswith(notify.WAITING) and re.search(r"\nLapses at .*\d\d:\d\d\.\n", shown)
    cli.cmd_pending(None)
    assert "Lapses at" in capsys.readouterr().out
    # Too old to approve: not said to be waiting, and the day is given.
    old = show(requested_at=time.time() - 3 * 86400)
    assert old.startswith("Holddown: request ab12cd34 has lapsed\n")
    assert re.search(r"\nLapsed at \d{4}-\d\d-\d\d \d\d:\d\d without an answer", old)
    assert "apse" not in show(status="approved")     # answered: nothing left to lapse


def test_show_sends_no_control_character_to_the_terminal():
    """A diff, or any other text of an agent or a router, can hold an escape sequence that
    hides a line or rewrites one on the approver's screen. Each such character is printed
    as its code, and the approver is told; what is signed is the record's own diff."""
    from holddown import cli
    diff = ("+ set system login user evil class super-user\x1b[1A\x1b[2K\r"
            "+ set interfaces ge-0/0/0 description uplink\n\t+ tabbed \u202eline\x07")
    record = {"id": "ab12cd34", "hash": "ef" * 32, "status": "pending", "router": "r1\x1b[2J",
              "label": "production", "findings": ["bgp"], "diff": diff,
              "requester": "alice\x08", "affected": ["one\x1b]0;title\x07"],
              "requested_at": 0, "proxy_pid": 0}
    shown = cli.described(record)
    assert all(c.isprintable() or c in "\n\t" for c in shown)
    assert "\r" not in shown
    assert ("    + set system login user evil class super-user\\x1b[1A\\x1b[2K\\r"
            "+ set interfaces ge-0/0/0 description uplink\n    \t+ tabbed \\u202eline\\x07\n"
            ) in shown
    assert "Router: r1\\x1b[2J" in shown
    assert "asked by alice\\x08's agent" in shown and "- one\\x1b]0;title\\x07" in shown
    assert "not printable" in shown
    assert record["diff"] == diff
    # An ordinary diff is printed as it is, with no notice.
    plain = cli.described({**record, "diff": "+ x\n- y é ✓"})
    assert "    + x\n    - y é ✓\n" in plain and "not printable" not in plain
