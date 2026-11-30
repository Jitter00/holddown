import dataclasses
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


def resolve(key, session, status="approved"):
    """What `holddown approve` or `deny` does: sign the request as shown in its file."""
    record = st.read_approval(rid(session))
    msg = signing.message(record["hash"], record["nonce"], status, record["router"],
                          record["diff"])
    record.update(status=status, signature=signing.sign(key, msg))
    st.write_approval(record["id"], record)
    return record


def new_session():
    session = Session()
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
    assert "closed" in cli._unusable({**record, "proxy_pid": done.pid}, policy.approval_ttl)
    old = {**record, "requested_at": record["requested_at"] - policy.approval_ttl - 1}
    assert cli._unusable(old, policy.approval_ttl) == "it lapsed"
