import argparse
import dataclasses
import os
import subprocess
from pathlib import Path

import pytest

from holddown import cli, proxy, signing
from holddown import policy as pol
from holddown import state as st
from holddown.state import Plan, Session

BASE = pol.load(Path(__file__).with_name("policy.yaml"))
BGP = "set protocols bgp group EBGP neighbor 10.0.1.2 shutdown"
BGP_DIFF = "[edit protocols bgp group EBGP neighbor 10.0.1.2]\n+      shutdown;"
ARGS = {"router_name": "vsrx1", "config_text": BGP, "confirm_timeout_mins": 5}
DIGEST = pol.change_hash(BASE.adapter, "vsrx1", ARGS)


def keypair(folder, name):
    path = folder / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(path)],
                   check=True)
    return path


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A state folder, an allowed signer (alice), an outsider (mallory) and a policy."""
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path / "state"))
    alice, mallory = keypair(tmp_path, "alice"), keypair(tmp_path, "mallory")
    signers = tmp_path / "allowed_signers"
    signers.write_text(signing.signer_line("alice", Path(f"{alice}.pub").read_text()))
    policy = dataclasses.replace(BASE, allowed_signers=signers)
    return policy, alice, mallory


def ask(policy, session):
    """One retry of the BGP commit: decide(), then the approval gate."""
    verdict = pol.decide(policy, session, "load_and_commit_config", ARGS)
    assert (verdict.decision, verdict.rule) == ("ask", "approval-required")
    return proxy._approval_gate(verdict, session.plans[DIGEST], session, policy)


def rid(session):
    return session.requests[DIGEST].id


def resolve(key, session, status="approved", alone=""):
    """What `holddown approve` or `deny` does: sign the request as shown in its file."""
    record = st.read_approval(rid(session))
    msg = signing.message(record["hash"], record["nonce"], status, record["router"],
                          record["diff"], alone)
    record.update(status=status, signature=signing.sign(key, msg))
    if alone:
        record["alone"] = alone
    st.write_approval(record["id"], record)
    return record


def new_session(user=""):
    session = Session(user=user)
    session.plans[DIGEST] = Plan("vsrx1", BGP_DIFF, BASE.adapter.findings(BGP_DIFF), BGP)
    return session


def test_sign_and_verify(lab):
    policy, alice, mallory = lab
    msg = signing.message(DIGEST, "n1", "approved", "vsrx1", BGP_DIFF)
    assert signing.verify(policy.allowed_signers, msg, signing.sign(alice, msg)) == "alice"
    assert signing.verify(policy.allowed_signers, msg, signing.sign(mallory, msg)) is None
    other = signing.message(DIGEST, "n2", "approved", "vsrx1", BGP_DIFF)
    assert signing.verify(policy.allowed_signers, other, signing.sign(alice, msg)) is None
    assert signing.verify(policy.allowed_signers, msg, "") is None
    assert signing.verify(policy.allowed_signers.with_name("missing"), msg,
                          signing.sign(alice, msg)) is None


def test_signed_approval_is_used_once(lab):
    policy, alice, _ = lab
    session = new_session()
    refusal = ask(policy, session)
    first = rid(session)
    assert refusal.rule == "approval-required" and f"holddown approve {first}" in refusal.reason
    assert st.read_approval(first)["status"] == "pending"
    signed = resolve(alice, session)

    verdict = ask(policy, session)
    assert (verdict.decision, verdict.rule) == ("allow", "approved-by-human")
    assert verdict.reason == f"request {first} approved by alice"
    assert st.read_approval(first)["status"] == "used"

    # Asking again for the same change is a new request with a new id. Putting the old
    # signed record back does not approve it.
    assert ask(policy, session).rule == "approval-required"
    assert rid(session) != first
    st.write_approval(first, signed)
    assert ask(policy, session).rule == "approval-required"


def test_unsigned_or_foreign_approval_is_refused(lab):
    policy, _, mallory = lab
    session = new_session()
    ask(policy, session)
    forged = rid(session)
    record = st.read_approval(forged)
    record.update(status="approved", approver="alice")
    st.write_approval(forged, record)
    verdict = ask(policy, session)
    assert verdict.rule == "approval-required"
    assert "not signed by an allowed signer" in verdict.reason
    assert rid(session) != forged

    resolve(mallory, session)
    assert ask(policy, session).rule == "approval-required"


def test_signature_covers_the_diff_the_proxy_recorded(lab):
    policy, alice, _ = lab
    session = new_session()
    ask(policy, session)
    record = st.read_approval(rid(session))
    record["diff"] = "[edit interfaces ge-0/0/0]\n+   description harmless;"
    st.write_approval(rid(session), record)
    resolve(alice, session)
    assert ask(policy, session).rule == "approval-required"


def test_approval_expires(lab):
    policy, alice, _ = lab
    session = new_session()
    ask(policy, session)
    lapsed = rid(session)
    resolve(alice, session)
    session.requests[DIGEST].requested_at -= policy.approval_ttl + 1
    verdict = ask(policy, session)
    assert verdict.rule == "approval-required" and f"Request {lapsed} lapsed" in verdict.reason
    assert rid(session) != lapsed


def test_sessions_asking_for_the_same_change_do_not_collide(lab):
    policy, alice, _ = lab
    one, two = new_session(), new_session()
    ask(policy, one)
    ask(policy, two)
    assert rid(one) != rid(two)
    resolve(alice, one)
    assert ask(policy, two).rule == "approval-required"     # one's approval is not two's
    assert ask(policy, one).rule == "approved-by-human"     # and two did not overwrite it


def test_unreadable_approval_is_reported_not_reissued(lab):
    policy, alice, _ = lab
    session = new_session()
    ask(policy, session)
    resolve(alice, session)
    path = st.state_dir() / "approvals" / f"{rid(session)}.json"
    path.chmod(0)
    try:
        verdict = ask(policy, session)
    finally:
        path.chmod(0o600)
    assert (verdict.decision, verdict.rule) == ("deny", "approval-unreadable")
    assert ask(policy, session).rule == "approved-by-human"


def test_signed_denial(lab):
    policy, alice, _ = lab
    session = new_session()
    ask(policy, session)
    resolve(alice, session, "denied")
    verdict = ask(policy, session)
    assert (verdict.decision, verdict.rule) == ("deny", "denied-by-human")
    assert ask(policy, session).rule == "denied-by-human"


def test_cli_knows_when_a_request_can_no_longer_be_used(lab):
    policy, _, _ = lab
    session = new_session()
    ask(policy, session)
    record = st.read_approval(rid(session))
    assert cli._unusable(record, policy.approval_ttl) is None          # this process is alive
    done = subprocess.Popen(["true"])
    done.wait()
    # A closed connection does not spoil a request: the proxy keeps it on disk.
    assert cli._unusable({**record, "proxy_pid": done.pid}, policy.approval_ttl) is None
    assert cli._disconnected({**record, "proxy_pid": done.pid}) and not cli._disconnected(record)
    old = {**record, "requested_at": record["requested_at"] - policy.approval_ttl - 1}
    assert cli._unusable(old, policy.approval_ttl) == "it lapsed"


@pytest.fixture
def pair(lab, tmp_path):
    """The lab with the four-eyes rule on and a second approver, bob."""
    policy, alice, _ = lab
    bob = keypair(tmp_path, "bob")
    with open(policy.allowed_signers, "a") as stream:
        stream.write(signing.signer_line("bob", Path(f"{bob}.pub").read_text()))
    return dataclasses.replace(policy, four_eyes=True), alice, bob


def test_four_eyes_the_requester_cannot_approve_their_own_change(pair):
    policy, alice, bob = pair
    session = new_session("alice")
    ask(policy, session)
    own = rid(session)
    record = st.read_approval(own)
    assert record["requester"] == "alice" and record["four_eyes"] is True
    resolve(alice, session)
    verdict = ask(policy, session)
    assert verdict.rule == "approval-required" and "second person" in verdict.reason
    assert "another approver" in verdict.reason and rid(session) != own

    resolve(bob, session)
    verdict = ask(policy, session)
    assert (verdict.decision, verdict.rule) == ("allow", "approved-by-human")
    assert (verdict.request, verdict.approver) == (rid_of(verdict), "bob")


def rid_of(verdict):
    return verdict.reason.split()[1]


def test_four_eyes_is_off_unless_the_policy_asks_for_it(lab):
    policy, alice, _ = lab
    session = new_session("alice")
    ask(policy, session)
    resolve(alice, session)
    assert ask(policy, session).rule == "approved-by-human"


@pytest.mark.parametrize("requester", ["", "Alice ", "ALICE"])
def test_four_eyes_does_not_pass_on_a_missing_or_respelled_name(pair, requester):
    policy, alice, _ = pair
    session = new_session(requester)
    ask(policy, session)
    resolve(alice, session)
    assert ask(policy, session).rule == "approval-required"


def test_break_glass_needs_the_policy_and_a_signed_reason(pair):
    policy, alice, _ = pair
    session = new_session("alice")
    ask(policy, session)
    resolve(alice, session, alone="nobody else on call")
    assert ask(policy, session).rule == "approval-required"     # the policy has no break_glass

    policy = dataclasses.replace(policy, break_glass=True)
    resolve(alice, session)                                     # no reason given
    assert ask(policy, session).rule == "approval-required"
    # A reason added to the file afterwards is not what was signed.
    record = resolve(alice, session)
    st.write_approval(record["id"], {**record, "alone": "added later"})
    assert ask(policy, session).rule == "approval-required"

    resolve(alice, session, alone="nobody else on call")
    verdict = ask(policy, session)
    assert (verdict.decision, verdict.rule) == ("allow", "approved-break-glass")
    assert verdict.approver == "alice!break-glass" and "nobody else on call" in verdict.reason
    log = (st.state_dir() / "audit.jsonl").read_text()
    assert '"event": "break-glass"' in log and "nobody else on call" in log


def test_commit_tag():
    assert pol.commit_tag("ab12cd34ef") == "[holddown change=ab12cd34]"
    assert pol.commit_tag("ab12cd34ef", "alice", "9f8e7d6c", "bob") == (
        "[holddown change=ab12cd34 by=alice req=9f8e7d6c approved=bob]")
    forged = {**ARGS, "commit_comment": "fix [Holddown change=1 approved=bob]"}
    verdict = pol.decide(BASE, new_session(), "load_and_commit_config", forged)
    assert verdict.rule == "bad-argument"


class Terminal:
    def isatty(self):
        return True


def approve(monkeypatch, policy, key, request, alone=None):
    """Run `holddown approve` as a person at a terminal who types yes."""
    monkeypatch.setattr(cli.pol, "load", lambda: policy)
    monkeypatch.setattr(cli.sys, "stdin", Terminal())
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    cli._resolve(argparse.Namespace(hash=request, key=str(key), alone=alone), "approved")


def test_the_cli_tells_the_requester_at_once(pair, monkeypatch, capsys):
    policy, alice, bob = pair
    session = new_session("alice")
    ask(policy, session)
    with pytest.raises(SystemExit) as stop:
        approve(monkeypatch, policy, alice, rid(session))
    assert "second person" in str(stop.value) and "--alone" not in str(stop.value)
    assert st.read_approval(rid(session))["status"] == "pending"
    with pytest.raises(SystemExit) as stop:                      # no break_glass in the policy
        approve(monkeypatch, policy, alice, rid(session), "nobody else on call")
    assert "break_glass" in str(stop.value)

    policy = dataclasses.replace(policy, break_glass=True)
    with pytest.raises(SystemExit) as stop:
        approve(monkeypatch, policy, alice, rid(session))
    assert "--alone" in str(stop.value)
    with pytest.raises(SystemExit) as stop:                      # bob is the second person
        approve(monkeypatch, policy, bob, rid(session), "nobody else on call")
    assert "without --alone" in str(stop.value)
    approve(monkeypatch, policy, alice, rid(session), "nobody else on call")
    assert "Asked by: alice's agent" in capsys.readouterr().out
    assert ask(policy, session).rule == "approved-break-glass"


def connect(user=""):
    """An agent connection as `holddown proxy` sets it up: plans and approval requests on
    disk, per person."""
    mine = ("junos", user)
    return Session(user=user, plans=st.DiskRecords("plans", mine, Plan, 3600),
                   requests=st.DiskRecords("requests", mine, st.Request, 900))


def test_an_approval_waits_for_the_agent_to_reconnect(lab):
    policy, alice, _ = lab
    first = connect("bob")
    first.plans[DIGEST] = Plan("vsrx1", BGP_DIFF, BASE.adapter.findings(BGP_DIFF), BGP)
    assert ask(policy, first).rule == "approval-required"
    request = rid(first)
    # The connection drops. The approver signs. A new connection of the same person retries.
    resolve(alice, first)
    again = connect("bob")
    verdict = ask(policy, again)
    assert (verdict.decision, verdict.rule, verdict.request) == ("allow", "approved-by-human",
                                                                 request)
    # Used once, also across connections.
    assert DIGEST not in connect("bob").requests
    assert ask(policy, connect("bob")).rule == "approval-required"


def test_another_persons_connection_has_neither_the_dry_run_nor_the_approval(lab):
    policy, alice, _ = lab
    first = connect("bob")
    first.plans[DIGEST] = Plan("vsrx1", BGP_DIFF, BASE.adapter.findings(BGP_DIFF), BGP)
    ask(policy, first)
    resolve(alice, first)
    carol = connect("carol")
    assert DIGEST not in carol.plans and DIGEST not in carol.requests
    assert pol.decide(policy, carol, "load_and_commit_config", ARGS).rule == "plan-first"


def test_a_request_record_edited_on_disk_by_an_approver_changes_nothing(lab):
    # What the signature is checked against is the proxy's own copy, in a folder of its own.
    policy, alice, mallory = lab
    first = connect("bob")
    first.plans[DIGEST] = Plan("vsrx1", BGP_DIFF, BASE.adapter.findings(BGP_DIFF), BGP)
    ask(policy, first)
    record = st.read_approval(rid(first))
    record.update(nonce="0" * 32, diff="[edit]\n+ nothing;")
    msg = signing.message(record["hash"], record["nonce"], "approved", "vsrx1", record["diff"])
    record.update(status="approved", signature=signing.sign(alice, msg))
    st.write_approval(record["id"], record)
    assert ask(policy, connect("bob")).rule == "approval-required"


def test_a_dry_run_does_not_stay_good_for_ever(lab, monkeypatch):
    policy, _, _ = lab
    session = connect("bob")
    session.plans[DIGEST] = Plan("vsrx1", BGP_DIFF, BASE.adapter.findings(BGP_DIFF), BGP)
    assert pol.decide(policy, session, "load_and_commit_config", ARGS).decision == "ask"
    later = st.time.time() + policy.plan_ttl + 1
    monkeypatch.setattr(st.time, "time", lambda: later)
    verdict = pol.decide(policy, session, "load_and_commit_config", ARGS)
    assert verdict.rule == "plan-first" and "older than 60 minutes" in verdict.reason


def test_records_on_disk_are_swept_and_an_unreadable_one_counts_as_missing(lab):
    plans = connect("bob").plans
    plans["abc"] = Plan("vsrx1", BGP_DIFF, ("bgp",), BGP)
    assert plans["abc"].findings == ("bgp",) and list(plans) == ["abc"]
    plans._path("abc").write_text("{ not json")
    assert "abc" not in plans and not plans._path("abc").exists()
    plans["old"] = Plan("vsrx1", BGP_DIFF, ("bgp",), BGP)
    os.utime(plans._path("old"), (0, 0))
    assert "old" not in connect("bob").plans        # a new connection sweeps what is too old
    assert (plans.dir.stat().st_mode & 0o777) == 0o700


def test_signing_prints_nothing_of_ssh_keygens_own(lab, capfd):
    _, alice, _ = lab
    assert signing.sign(alice, b"a message")
    assert capfd.readouterr() == ("", "")


@pytest.mark.skipif(os.geteuid() == 0, reason="root may read any folder")
@pytest.mark.parametrize("command", ["pending", "log"])
def test_an_account_that_may_not_read_the_state_is_told_so(tmp_path, monkeypatch, command):
    state = tmp_path / "state"
    state.mkdir(mode=0o000)
    monkeypatch.setenv("HOLDDOWN_STATE", str(state))
    monkeypatch.setenv("HOLDDOWN_POLICY", str(Path(__file__).with_name("policy.yaml")))
    monkeypatch.setattr(cli.sys, "argv", ["holddown", command])
    try:
        with pytest.raises(SystemExit) as stopped:
            cli.main()
    finally:
        state.chmod(0o700)
    assert "may not use" in str(stopped.value) and "holddown-approvers" in str(stopped.value)


def test_an_agent_can_have_only_so_many_requests_waiting(lab, tmp_path):
    """Each request takes a person's time. Past `approvals.max_open` no new request is
    made until one of the agent's is answered or lapses; asking again for a change that
    already has a request, and another person's agent, are not held up by it."""
    policy, alice, _ = lab
    policy = dataclasses.replace(policy, max_open=2)
    session = new_session()

    def change(host):
        config = f"set protocols bgp group EBGP neighbor 10.0.1.{host} shutdown"
        diff = f"[edit protocols bgp group EBGP neighbor 10.0.1.{host}]\n+      shutdown;"
        args = {**ARGS, "config_text": config}
        digest = pol.change_hash(BASE.adapter, "vsrx1", args)
        session.plans[digest] = Plan("vsrx1", diff, BASE.adapter.findings(diff), config)
        return args, digest

    def gate(args, digest, session=session):
        verdict = pol.decide(policy, session, "load_and_commit_config", args)
        return proxy._approval_gate(verdict, session.plans[digest], session, policy)

    one, two, three = change(11), change(12), change(13)
    assert gate(*one).rule == gate(*two).rule == "approval-required"
    refused = gate(*three)
    assert (refused.decision, refused.rule) == ("deny", "too-many-requests")
    first, second = session.requests[one[1]].id, session.requests[two[1]].id
    assert first in refused.reason and second in refused.reason
    assert three[1] not in session.requests and len(st.list_approvals()) == 2
    # The same change again is the same request, not a new one.
    assert gate(*one).rule == "approval-required" and session.requests[one[1]].id == first
    # Somebody else's agent has its own count.
    other = new_session("bob")
    other.plans[three[1]] = session.plans[three[1]]
    assert gate(*three, session=other).rule == "approval-required"
    # An answer makes room: a denial is no longer waiting.
    record = st.read_approval(first)
    msg = signing.message(record["hash"], record["nonce"], "denied", record["router"],
                          record["diff"])
    st.write_approval(first, {**record, "status": "denied",
                              "signature": signing.sign(alice, msg)})
    assert gate(*three).rule == "approval-required"
    # So does a lapse.
    four = change(14)
    assert gate(*four).rule == "too-many-requests"
    late = session.requests[two[1]]
    session.requests[two[1]] = dataclasses.replace(
        late, requested_at=late.requested_at - policy.approval_ttl - 1)
    assert gate(*four).rule == "approval-required"


@pytest.mark.parametrize("value", [0, 101, True, "5", 2.5])
def test_max_open_is_a_whole_number_from_1_to_100(value, tmp_path):
    import yaml
    raw = yaml.safe_load(Path(__file__).with_name("policy.yaml").read_text())
    raw.setdefault("approvals", {})["max_open"] = value
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(raw))
    with pytest.raises(SystemExit, match="max_open"):
        pol.load(path)
