"""What a commit changed is in its record in the audit log, and `holddown log` shows it."""
import argparse
import json

import pytest

from holddown import cli, proxy, redact
from holddown import state as st

DIFF = "[edit interfaces ge-0/0/0]\n-   description old;\n+   description new;"


@pytest.fixture(autouse=True)
def plain(monkeypatch):
    monkeypatch.setattr(st, "context", {})
    monkeypatch.setattr(st, "listener", None)
    monkeypatch.setattr(st, "scrubber", redact.load(None))


def log(**args):
    cli.cmd_log(argparse.Namespace(**{"n": 40, "diff": False, "change": None, **args}))


def test_the_record_holds_what_the_router_said_it_changed():
    assert proxy.logged_diff(DIFF, "+ the dry run's") == {"diff": DIFF, "diff_of": "commit"}
    # A server that gives no change list for a commit: the diff of the dry run, said so.
    assert proxy.logged_diff(None, DIFF) == {"diff": DIFF, "diff_of": "dry-run"}
    assert proxy.logged_diff("", None) == {} and proxy.logged_diff(None, "") == {}


def test_a_long_diff_is_cut_and_says_by_how_much():
    long = "\n".join(f"+ line {n}" for n in range(proxy.LOG_DIFF_LINES + 25))
    record = proxy.logged_diff(long, None)
    assert len(record["diff"].splitlines()) == proxy.LOG_DIFF_LINES and record["diff_cut"] == 25
    assert record["diff"].startswith("+ line 0\n")


def test_a_secret_in_the_diff_is_not_in_the_log():
    secret = '+   authentication-key "$9$Qz3nCtOcyKWxdBIEyleKM"; ## SECRET-DATA'
    st.audit("committed", router="vsrx1", hash="abc12345", **proxy.logged_diff(secret, None))
    [line] = (st.state_dir() / "audit.jsonl").read_text().splitlines()
    assert "$9$" not in line and "REDACTED" in json.loads(line)["diff"]


def test_the_log_names_the_diff_and_shows_it_when_asked(capsys):
    st.audit("decision", tool="load_and_commit_config", routers=["vsrx1"], verdict="allow",
             rule="allowlisted-change", hash="abc12345", dry_run=False)
    st.audit("committed", router="vsrx1", hash="abc12345", **proxy.logged_diff(DIFF, None))
    st.audit("confirmed", router="vsrx1", hash="abc12345")
    st.audit("committed", router="vsrx2", hash="ffff0000",
             **proxy.logged_diff("+ a\n" * 3, None), diff_cut=7)
    log()
    out = capsys.readouterr().out
    assert "description new" not in out
    assert '"diff": "3 lines: holddown log --change abc12345"' in out
    log(diff=True)
    out = capsys.readouterr().out
    assert "              +   description new;" in out and '"diff"' not in out
    assert "(7 more lines are not in the log" in out and "change=ffff0000" in out
    # One change, from the whole log, by its hash or the start of it, or by a longer one.
    for asked in ("abc12345", "abc1", "abc12345" + "9" * 56):
        log(change=asked, n=1)
        out = capsys.readouterr().out
        assert out.count("\n") == 6 and "description new" in out and "vsrx2" not in out
        assert "ALLOW" in out and "confirmed" in out
    with pytest.raises(SystemExit, match="nothing about a change"):
        log(change="0000")
    with pytest.raises(SystemExit):     # too short to name one
        log(change="ab")
