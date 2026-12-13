"""`holddown sweep`: the look at a router after a timer, with no agent connected."""
import asyncio
import json
import sys
import textwrap
import time

import pytest

from holddown import proxy
from holddown.state import DiskPending, Pending, list_pending, state_dir

# An upstream that answers a dry run as the SR Linux lab server does. What its diff is
# comes from a file, so that a test can say whether the router "rolled back".
UPSTREAM = textwrap.dedent('''
    import sys
    from mcp.server.fastmcp import FastMCP
    mcp = FastMCP("fake")

    @mcp.tool()
    def load_and_commit_config(router_name: str, config_text: str, dry_run: bool = False) -> str:
        open(sys.argv[1] + ".calls", "a").write(f"{router_name} {dry_run}\\n")
        return ("Dry run: commit validate passed on " + router_name + ".\\nChanges:\\n"
                + open(sys.argv[1]).read())

    mcp.run()
''')
DIFF = 'insert / interface ethernet-1/1 description "x"'


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A policy whose upstream is the script above; returns the file that holds its diff."""
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path / "state"))
    server, diff = tmp_path / "fake.py", tmp_path / "diff"
    server.write_text(UPSTREAM)
    policy = tmp_path / "policy.yaml"
    policy.write_text(json.dumps({
        "upstream": {"adapter": "srlinux", "command": sys.executable,
                     "args": [str(server), str(diff)]},
        "tools": {"read": [], "command": ["execute_command"],
                  "commit": "load_and_commit_config", "confirm": "confirm_commit"},
        "production": {"deny_findings": ["lockout"], "allow_findings": ["description"]},
        "topology": {"file": "topology.yaml"}}))
    monkeypatch.setenv("HOLDDOWN_POLICY", str(policy))
    return diff


def unconfirmed(router, ago):
    """Put on record a commit whose timer ran out `ago` seconds back."""
    DiskPending("srlinux")[router] = Pending(
        "abc12345", time.time() - ago, user="alice", diff=DIFF,
        args={"router_name": router, "config_text": "set / interface ethernet-1/1 description x"})


def events(name):
    lines = (state_dir() / "audit.jsonl").read_text().splitlines()
    return [record for record in map(json.loads, lines) if record["event"] == name]


def test_nothing_due_and_the_upstream_is_not_started(lab):
    unconfirmed("srl1", ago=-60)                 # a minute left
    unconfirmed("srl2", ago=5)                   # out, but inside the grace period
    assert asyncio.run(proxy.sweep()) == ({}, 2)
    assert not lab.with_name("diff.calls").exists() and len(list_pending()) == 2


def test_a_change_that_rolled_back_is_logged_as_such(lab):
    lab.write_text(DIFF)                         # the change would change the router again
    unconfirmed("srl1", ago=120)
    assert asyncio.run(proxy.sweep()) == ({"srl1": "rolled-back"}, 0)
    (record,) = events("timer-expired")
    assert record["state"] == "rolled-back" and record["owner"] == "alice"
    assert record["by"] == "sweep" and list_pending() == []
    assert lab.with_name("diff.calls").read_text() == "srl1 True\n"


def test_a_change_that_is_still_there_is_found_without_any_agent(lab):
    lab.write_text("")                           # nothing left to change: it is still there
    unconfirmed("srl1", ago=120)
    unconfirmed("srl2", ago=-60)
    assert asyncio.run(proxy.sweep()) == ({"srl1": "still-in-place"}, 1)
    assert [r["state"] for r in events("timer-expired")] == ["still-in-place"]
    assert [router for router, _ in list_pending()] == ["srl2"]


def test_the_command_fails_when_a_change_was_not_rolled_back(lab, capsys):
    from holddown import cli
    lab.write_text("")
    unconfirmed("srl1", ago=120)
    with pytest.raises(SystemExit) as stopped:
        cli.cmd_sweep(None)
    assert stopped.value.code == 1 and "srl1: still-in-place" in capsys.readouterr().out
    cli.cmd_sweep(None)                          # nothing left: quiet, and no failure
    assert capsys.readouterr().out == ""


def test_the_notice_names_whose_commit_it_was_not_who_looked():
    from holddown import notify
    _, text = notify.notice({"event": "timer-expired", "state": "still-in-place", "router": "r",
                             "hash": "abc", "user": "bob", "owner": "alice"})
    assert "alice's agent" in text and "bob" not in text


def test_a_router_that_cannot_be_asked_is_asked_again_before_it_is_called_unclear(lab, monkeypatch):
    lab.unlink(missing_ok=True)                  # the upstream fails every dry run
    unconfirmed("srl1", ago=120)
    clock = [time.time()]
    monkeypatch.setattr(proxy.time, "time", lambda: clock[0])
    for attempt in range(1, proxy.LOOKS):
        assert asyncio.run(proxy.sweep()) == ({"srl1": "unseen"}, 1)
        ((_, kept),) = list_pending()
        assert kept.looks == attempt
        # Not before a minute has passed, and the commit keeps its hold on the router.
        assert asyncio.run(proxy.sweep()) == ({}, 1)
        clock[0] += proxy.LOOK_AGAIN
    assert asyncio.run(proxy.sweep()) == ({"srl1": "unclear"}, 0)
    assert len(events("look-failed")) == proxy.LOOKS - 1
    assert [r["state"] for r in events("timer-expired")] == ["unclear"]


def test_a_look_that_works_at_the_second_try(lab, monkeypatch):
    lab.unlink(missing_ok=True)
    unconfirmed("srl1", ago=120)
    clock = [time.time()]
    monkeypatch.setattr(proxy.time, "time", lambda: clock[0])
    assert asyncio.run(proxy.sweep()) == ({"srl1": "unseen"}, 1)
    lab.write_text(DIFF)
    clock[0] += proxy.LOOK_AGAIN
    assert asyncio.run(proxy.sweep()) == ({"srl1": "rolled-back"}, 0)
