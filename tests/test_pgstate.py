"""The state, where it is kept: in the files of one machine, and in PostgreSQL for two or
more bastions. What the proxy relies on is asked of both.

The PostgreSQL half runs where HOLDDOWN_TEST_STATE_URL names a database that may be
emptied, for example postgresql://holddown:secret@127.0.0.1/holddown_test.
"""
import asyncio
import json
import os
import time

import pytest

from holddown import ledger
from holddown import state as st

DATABASE = os.environ.get("HOLDDOWN_TEST_STATE_URL", "")


@pytest.fixture(params=["files", "postgres"])
def kept_in(request, monkeypatch):
    """Where the state is kept. In PostgreSQL, the tables are emptied first."""
    if request.param == "postgres":
        if not DATABASE:
            pytest.skip("HOLDDOWN_TEST_STATE_URL names no database")
        monkeypatch.setenv("HOLDDOWN_STATE_URL", DATABASE)
        from holddown import pgstate
        st.shared().run("select 1")             # which makes the tables
        st.shared().run("truncate " + ", ".join(pgstate.TABLES))
    monkeypatch.setattr(st, "context", {})
    monkeypatch.setattr(st, "listener", None)
    return request.param


@pytest.fixture
def database(kept_in):
    if kept_in != "postgres":
        pytest.skip("only where several bastions share the state")
    return st.shared()


def other_bastion(monkeypatch, tmp_path):
    """From here on, this is another machine: its own state folder, the same database."""
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path / "other-bastion"))
    monkeypatch.setattr(st, "_shared", None)    # and its own connection


def commit(minutes=1, **more):
    return st.Pending("abc12345", time.time() + 60 * minutes, user="alice", **more)


def test_an_unconfirmed_commit_is_on_record_for_every_proxy_of_its_scope(kept_in):
    mine, theirs, other = st.pending("ams.junos"), st.pending("ams.junos"), st.pending("lon.junos")
    mine["edge1"] = commit(diff="+ x", expect={"10.0.0.1": True})
    assert list(theirs) == ["edge1"] and len(theirs) == 1 and not list(other)
    assert theirs["edge1"] == mine["edge1"] and theirs["edge1"].expect == {"10.0.0.1": True}
    assert "edge2" not in theirs
    with pytest.raises(KeyError):
        theirs["edge2"]
    assert st.pending_by_network() == [("ams", "edge1", mine["edge1"])]
    assert st.list_pending() == [("edge1", mine["edge1"])]


def test_of_two_proxies_that_take_a_commit_off_the_list_one_gets_it(kept_in):
    mine, theirs = st.pending("junos"), st.pending("junos")
    mine["edge1"] = commit()
    assert mine.pop("edge1").change_hash == "abc12345"
    assert theirs.pop("edge1", None) is None
    with pytest.raises(KeyError):
        theirs.pop("edge1")
    with pytest.raises(KeyError):
        del theirs["edge1"]
    assert st.Session(pending=mine).expire() == {}


def test_a_router_is_held_for_one_call_at_a_time(kept_in, monkeypatch):
    monkeypatch.setattr(st, "RESERVE_WAIT", 0.5)
    mine, theirs = st.pending("junos"), st.pending("junos")

    async def both():
        async with st.reserved(mine, "edge1"):
            async with st.reserved(theirs, "edge2"):        # another router is free
                pass
            with pytest.raises(st.Busy):
                async with st.reserved(theirs, "edge1"):
                    pass
            with pytest.raises(st.Busy):                    # also for the same proxy
                async with st.reserved(mine, "edge1"):
                    pass
        async with st.reserved(theirs, "edge1"):            # let go of
            pass

    asyncio.run(both())


def test_dry_runs_and_requests_are_one_persons_and_last_as_long_as_they_are_good_for(kept_in):
    alice = st.records("plans", ("junos", "alice"), st.Plan, 3600)
    again = st.records("plans", ("junos", "alice"), st.Plan, 3600)
    bob = st.records("plans", ("junos", "bob"), st.Plan, 3600)
    alice["h1"] = st.Plan("edge1", "+ x", ("bgp",), "set x", state={"edge1": {"bgp": {}}})
    assert again["h1"] == alice["h1"] and again["h1"].findings == ("bgp",)
    assert list(again) == ["h1"] and len(again) == 1 and not list(bob) and "h1" not in bob
    requests = st.records("requests", ("junos", "alice"), st.Request, 900)
    requests["h1"] = st.Request("n" * 16, time.time(), timer=120)
    assert requests["h1"].id == "n" * 8 and list(again) == ["h1"]
    del again["h1"]
    with pytest.raises(KeyError):
        alice["h1"]
    with pytest.raises(KeyError):
        del alice["h1"]
    # Nothing is of use for longer than it is kept.
    alice["h2"] = st.Plan("edge1", "+ y", (), "set y")
    time.sleep(0.05)
    assert not list(st.records("plans", ("junos", "alice"), st.Plan, 0.01))


def test_an_answer_is_read_where_it_was_written(kept_in):
    assert st.read_approval("ab12cd34") is None and st.list_approvals() == []
    record = {"id": "ab12cd34", "status": "pending", "router": "edge1", "diff": "+ x"}
    st.write_approval("ab12cd34", record)
    st.write_approval("00aa11bb", {"id": "00aa11bb", "status": "pending"})
    st.write_approval("ab12cd34", {**record, "status": "approved", "approver": "bob"})
    assert st.read_approval("ab12cd34")["approver"] == "bob"
    assert [one["id"] for one in st.list_approvals()] == ["00aa11bb", "ab12cd34"]


def test_the_ledger_is_kept_with_the_rest(kept_in):
    entry = ledger.add(ledger.Entry("ams.junos", "netbox", user="alice", routers=["edge1"]))
    ledger.add(ledger.Entry("lon.junos", "netbox"))
    assert ledger.read(entry.id) == entry and ledger.entries("ams.junos") == [entry]
    assert ledger.change(entry.id, lambda one: one.committed.append("edge1")).committed == \
        ["edge1"]
    assert ledger.read(entry.id).committed == ["edge1"]
    with ledger._locked(entry.id, wait=False) as mine:
        with ledger._locked(entry.id, wait=False) as theirs:
            assert mine and not theirs
    ledger.drop(entry.id)
    assert ledger.read(entry.id) is None and not ledger.entries("ams.junos")
    assert ledger.change(entry.id, lambda one: None) is None


def test_the_log_and_what_a_service_keeps(kept_in):
    st.audit("decision", verdict="deny", routers=["edge1"])
    st.audit("confirmed", router="edge1")
    assert [record["event"] for record in st.audit_lines(40)] == ["decision", "confirmed"]
    assert [record["event"] for record in st.audit_lines(1)] == ["confirmed"]
    # This machine's file has its own lines either way.
    lines = (st.state_dir() / "audit.jsonl").read_text().splitlines()
    assert json.loads(lines[-1])["router"] == "edge1"
    assert st.kept("slack") is None
    st.keep("slack", {"ab12cd34": {"ts": "1.2", "buttons": True}})
    assert st.kept("slack") == {"ab12cd34": {"ts": "1.2", "buttons": True}}


# Two bastions.

def test_a_second_bastion_sees_what_the_first_has_on_record(database, monkeypatch, tmp_path):
    st.pending("ams.junos")["edge1"] = commit(diff="+ x")
    plans = st.records("plans", ("ams.junos", "alice"), st.Plan, 3600)
    plans["h1"] = st.Plan("edge1", "+ x", ("bgp",), "set x")
    st.write_approval("ab12cd34", {"id": "ab12cd34", "status": "approved"})
    st.audit("unconfirmed", router="edge1")
    entry = ledger.add(ledger.Entry("ams.junos", "netbox"))

    other_bastion(monkeypatch, tmp_path)
    assert st.shared() is not database
    assert st.pending("ams.junos")["edge1"].diff == "+ x"
    assert st.records("plans", ("ams.junos", "alice"), st.Plan, 3600)["h1"].router == "edge1"
    assert st.read_approval("ab12cd34")["status"] == "approved"
    assert ledger.read(entry.id) == entry
    [line] = st.audit_lines(40)
    assert line["event"] == "unconfirmed" and line["bastion"]
    assert not (st.state_dir() / "audit.jsonl").exists()        # the file is each one's own


def test_a_router_held_on_one_bastion_is_held_on_the_other(database, monkeypatch, tmp_path):
    monkeypatch.setattr(st, "RESERVE_WAIT", 0.5)
    mine = st.pending("ams.junos")
    other_bastion(monkeypatch, tmp_path)
    theirs = st.pending("ams.junos")
    assert theirs.store is not mine.store

    async def both():
        async with st.reserved(mine, "edge1"):
            with pytest.raises(st.Busy):
                async with st.reserved(theirs, "edge1"):
                    pass
        async with st.reserved(theirs, "edge1"):
            pass

    asyncio.run(both())


def test_nothing_is_reserved_when_the_database_is_gone(monkeypatch):
    pytest.importorskip("psycopg")
    from holddown import pgstate
    monkeypatch.setenv("HOLDDOWN_STATE_URL",
                       "postgresql://nobody:x@127.0.0.1:1/none?connect_timeout=1")
    pending = st.pending("junos")

    async def reserve():
        async with st.reserved(pending, "edge1"):
            raise AssertionError("held without a database")

    with pytest.raises(pgstate.Unreachable, match="nothing is committed") as error:
        asyncio.run(reserve())
    assert "nobody:x" not in str(error.value)
    with pytest.raises(pgstate.Unreachable):
        pending["edge1"]
    with pytest.raises(pgstate.Unreachable):
        st.audit("decision")


def test_a_record_of_another_version_still_holds_its_router(database, monkeypatch):
    from psycopg.types.json import Jsonb
    sql = "insert into hd_pending (scope, router, record, written) values (%s, %s, %s, %s)"
    database.run(sql, ("junos", "edge1", Jsonb({"not": "known"}), time.time()))
    database.run(sql, ("junos", "edge2", Jsonb({"not": "known"}), time.time() - 2 * 3600))
    pending = st.pending("junos")
    assert pending["edge1"].differs and pending["edge1"].deadline > time.time()
    assert [router for _, router, _ in st.pending_by_network()] == ["edge1", "edge2"]
    with pytest.raises(KeyError):               # two hours old: let go of, on the record
        pending["edge2"]
    assert list(pending) == ["edge1"]
    assert st.audit_lines(1)[0]["event"] == "pending-unreadable"


def test_one_service_works_and_the_other_stands_by(database, monkeypatch, tmp_path):
    first = database.hold("slack")
    other_bastion(monkeypatch, tmp_path)
    assert first is not None and st.shared().hold("slack") is None
    assert database.still(first)
    first.close()
    assert not database.still(first)
    second = st.shared().hold("slack")
    assert second is not None
    second.close()


def test_the_address_comes_from_a_file_too(monkeypatch, tmp_path):
    monkeypatch.delenv("HOLDDOWN_STATE_URL", raising=False)
    assert st.url() == "" and st.shared() is None
    proxy, approvers = tmp_path / "state_url", tmp_path / "state_url_approvers"
    monkeypatch.setenv("HOLDDOWN_STATE_URL_FILE", f"{proxy}:{approvers}")
    assert st.url() == ""                       # neither is there: this machine's files
    approvers.write_text("postgresql://approver@db/holddown\n")
    assert st.url() == "postgresql://approver@db/holddown"
    proxy.write_text("postgresql://holddown@db/holddown\n")
    assert st.url() == "postgresql://holddown@db/holddown"
    if os.geteuid():
        # The first one this account can read: an approver's, where the proxy's is not.
        proxy.chmod(0)
        assert st.url() == "postgresql://approver@db/holddown"
        # A database this account may not know of is not this machine's files instead.
        approvers.chmod(0)
        with pytest.raises(SystemExit, match="may not read its address"):
            st.url()
        approvers.unlink()
        with pytest.raises(SystemExit, match="may not read its address"):
            st.url()
        proxy.chmod(0o600)
    proxy.write_text("\n")
    with pytest.raises(SystemExit, match="is empty"):
        st.url()


def test_an_approval_asked_for_on_one_bastion_is_used_on_another(database, monkeypatch,
                                                                 tmp_path):
    """The dry run, the request and the signed answer: each through another bastion, and
    the answer good for one commit on all of them."""
    import dataclasses

    from test_signing import BASE, BGP, BGP_DIFF, DIGEST, ask, keypair, resolve, rid

    from holddown import signing
    alice = keypair(tmp_path, "alice")
    signers = tmp_path / "allowed_signers"
    signers.write_text(signing.signer_line("alice", (tmp_path / "alice.pub").read_text()))
    policy = dataclasses.replace(BASE, allowed_signers=signers)

    def connect():
        mine = (policy.scope, "bob")
        return st.Session(user="bob", pending=st.pending(policy.scope),
                          plans=st.records("plans", mine, st.Plan, 3600),
                          requests=st.records("requests", mine, st.Request, 900))

    first = connect()
    first.plans[DIGEST] = st.Plan("vsrx1", BGP_DIFF, BASE.adapter.findings(BGP_DIFF), BGP)
    assert ask(policy, first).rule == "approval-required"
    request = rid(first)

    other_bastion(monkeypatch, tmp_path)            # the approver's
    assert [one["id"] for one in st.list_approvals()] == [request]
    resolve(alice, first)

    other_bastion(monkeypatch, tmp_path / "third")  # the first is gone: the agent's next
    second = connect()
    verdict = ask(policy, second)
    assert (verdict.decision, verdict.rule, verdict.request) == \
        ("allow", "approved-by-human", request)
    # Used once, wherever it is tried again.
    other_bastion(monkeypatch, tmp_path / "fourth")
    assert ask(policy, connect()).rule == "approval-required"
    assert rid(connect()) != request


def test_the_database_tells_how_far_the_clocks_are_apart(database, monkeypatch):
    monkeypatch.setattr(st, "_clock", None)
    assert abs(database.clock()) < st.CLOCK and st.clock_off(fresh=True) == 0
    monkeypatch.setattr(time, "time", lambda now=time.time: now() + 60)
    assert 59 < database.clock() < 61 and 59 < st.clock_off(fresh=True) < 61
