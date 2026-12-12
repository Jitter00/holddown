"""The witness: after a commit Holddown reads the router itself, with a program of the
policy's, and holds what it sees against the diff of the dry run."""
import asyncio
import json
import sys
from pathlib import Path

import pytest
from test_proxy import CASES, run, state  # noqa: F401  (state is a fixture)

from holddown import adapters, redact, witness
from holddown import policy as pol
from holddown.state import Plan, state_dir

LAB = Path(__file__).parents[1] / "lab"
SAME = "[edit interfaces ge-0/0/0]\n+   description to-vsrx2;\n"
OTHER = SAME + "[edit system services]\n-    ssh;\n"
CASES = {
    "junos": CASES["junos"],
    "junos_netconf": dict(
        policy=LAB / "junos-netconf" / "policy.yaml", prod="vsrx1",
        command_tool="execute_command", show="show bgp summary",
        timer={"confirm_timeout_secs": 120}, seconds=120,
        config="set interfaces ge-0/0/0 description to-vsrx2",
        dry_run_reply="Dry run: validated by vsrx1.\nChanges:\n"
                      "+ interfaces interface[ge-0/0/0] description = to-vsrx2",
        commit_reply="Configuration committed on vsrx1. The router restores the previous "
                     "configuration by itself in 120 seconds unless confirm_commit is "
                     "called.\nChanges:\n"
                     "+ interfaces interface[ge-0/0/0] description = to-vsrx2",
        confirm_reply="Commit confirmed on vsrx1."),
}


def stub(text=None, status=0, keep=None):
    """A witness program that prints `text` and, with `keep`, notes how it was called."""
    code = "import sys\n"
    if keep:
        code += f"open({str(keep)!r}, 'a').write(repr(sys.argv[1:]) + chr(10))\n"
    code += f"sys.stdout.write({text or ''!r})\nsys.exit({status})\n"
    return (sys.executable, "-c", code)


def through(name, monkeypatch, command, required=True, router=None):
    """Dry-run the case's change, commit it, look and try to confirm, with a witness."""
    case, real = CASES[name], pol.load

    def load(path=None):
        policy = real(path)
        policy.witness, policy.witness_required = command, required
        return policy
    monkeypatch.setattr(pol, "load", load)

    def steps(policy):
        a, on = policy.adapter, router or case["prod"]
        change = {a.router: on, a.config: case["config"]}
        return [(policy.commit, {**change, a.dry_run: True}),
                (policy.commit, {**change, **case["timer"]}),
                (case["command_tool"], {a.router: on, a.command: case["show"]}),
                (policy.confirm, {a.router: on})]

    _, session, calls, _, results = run(case, steps)
    return session, calls, results


def events(event):
    lines = (state_dir() / "audit.jsonl").read_text().splitlines()
    return [e for e in map(json.loads, lines) if e["event"] == event]


@pytest.mark.parametrize("name", CASES)
def test_a_commit_the_router_shows_as_its_dry_run_is_confirmed(name, monkeypatch, tmp_path):
    asked = tmp_path / "asked"
    session, calls, results = through(name, monkeypatch, stub(SAME, keep=asked))
    assert [r.isError for r in results] == [False, False, False, False]
    assert asked.read_text() == "['vsrx1', 'show system rollback compare 1 0']\n"
    (read,) = events("witness-read")
    assert read["same"] and read["read"] and "witness" not in read
    assert not events("commit-differs")


@pytest.mark.parametrize("name", CASES)
def test_an_upstream_that_reports_the_dry_run_twice_is_caught_by_the_router(name,
                                                                            monkeypatch):
    # The upstream's reply to the commit holds the diff of the dry run. The router's own
    # record of the commit holds more.
    session, calls, results = through(name, monkeypatch, stub(OTHER))
    assert [r.isError for r in results] == [False, False, False, True]
    assert "router's own record of the commit" in results[1].content[-1].text
    assert "(commit-differs)" in results[3].content[0].text
    assert [c[0] for c in calls][-1] == CASES[name]["command_tool"]     # no confirm sent
    assert session.pending["vsrx1"].differs
    (told,) = events("commit-differs")
    assert "router's own record" in told["note"]
    assert "ssh" in events("witness-read")[0]["witness"]


def test_where_the_forms_differ_the_router_may_not_show_another_kind_of_change(monkeypatch):
    # Another description is the same kind of change: the NETCONF server's list and the
    # router's text cannot be held against each other line by line.
    more = SAME + "[edit interfaces ge-0/0/1]\n+   description spare;\n"
    assert not through("junos_netconf", monkeypatch, stub(more))[2][3].isError
    results = through("junos", monkeypatch, stub(more))[2]
    assert "(commit-differs)" in results[3].content[0].text


@pytest.mark.parametrize("name", CASES)
def test_a_commit_the_router_has_no_record_of_is_not_confirmed(name, monkeypatch):
    results = through(name, monkeypatch, stub(""))[2]
    assert "shows no change" in results[3].content[0].text


@pytest.mark.parametrize("command", [stub(SAME, status=1), ("/nonexistent/witness",)])
def test_a_witness_that_cannot_read_holds_a_production_change_back(command, monkeypatch):
    results = through("junos", monkeypatch, command)[2]
    assert "(commit-differs)" in results[3].content[0].text
    assert "could not read the router" in results[3].content[0].text
    assert events("witness-read")[0]["read"] is False


def test_a_witness_that_need_not_answer_holds_nothing_back(monkeypatch):
    results = through("junos", monkeypatch, stub(SAME, status=1), required=False)[2]
    assert not results[3].isError
    assert events("witness-read")[0]["read"] is False and not events("commit-differs")


def test_a_lab_router_the_witness_cannot_read_is_left_alone(monkeypatch):
    results = through("junos", monkeypatch, stub(SAME, status=1), router="vsrx2")[2]
    assert not results[3].isError and not events("commit-differs")


def test_without_a_witness_nothing_is_run(monkeypatch):
    results = through("junos", monkeypatch, ())[2]
    assert not results[3].isError and not events("witness-read")


def test_a_router_name_that_reads_as_an_option_is_not_passed_on(tmp_path):
    asked = tmp_path / "asked"
    for name in ("-oProxyCommand=id", "a b", "", None, "x" * 300):
        assert asyncio.run(witness.read(stub(SAME, keep=asked), name, "show")) is None
    assert not asked.exists()
    assert asyncio.run(witness.read(stub(SAME, keep=asked), "vsrx1", "show")) == SAME


def test_a_witness_that_does_not_answer_in_time_is_unread(monkeypatch):
    monkeypatch.setattr(witness, "SECONDS", 0.2)
    slow = (sys.executable, "-c", "import time; time.sleep(5)")
    assert asyncio.run(witness.read(slow, "vsrx1", "show")) is None


def test_a_secret_one_login_sees_and_the_other_does_not_is_no_difference():
    a = adapters.get("junos")
    planned = ('[edit protocols bgp group EBGP neighbor 10.0.1.2]\n'
               '+   authentication-key "$9$abcdefghijklmnop"; ## SECRET-DATA')
    seen = ("[edit protocols bgp group EBGP neighbor 10.0.1.2]\n"
            "+   authentication-key /* SECRET-DATA */;")
    plan = Plan("vsrx1", planned, a.findings(planned), "")
    assert witness.differs(a, plan, seen, redact.Redactor()) == ""
    moved = seen.replace("10.0.1.2", "10.0.1.3")
    assert "not the diff of the dry run" in witness.differs(a, plan, moved, redact.Redactor())


@pytest.mark.parametrize("raw", [{"command": "ssh"}, {"command": []}, {"required": True},
                                 {"command": ["ssh"], "required": "yes"},
                                 {"command": ["ssh"], "user": "x"}, ["ssh"]])
def test_a_witness_section_that_cannot_be_read_stops_the_policy(raw, tmp_path):
    text = (Path(__file__).parent / "policy.yaml").read_text()
    path = tmp_path / "policy.yaml"
    path.write_text(text + "\nwitness: " + json.dumps(raw) + "\n")
    with pytest.raises(SystemExit, match="witness"):
        pol.load(path)


def test_the_witness_section_of_a_policy(tmp_path):
    text = (Path(__file__).parent / "policy.yaml").read_text()
    path = tmp_path / "policy.yaml"
    path.write_text(text + "\nwitness:\n  command: [ssh, -F, /etc/holddown/witness_ssh]\n")
    policy = pol.load(path)
    assert policy.witness == ("ssh", "-F", "/etc/holddown/witness_ssh")
    assert policy.witness_required is True
    assert pol.load(Path(__file__).parent / "policy.yaml").witness == ()
    path.write_text(text + "\nwitness:\n  command: [ssh, -F, ~/witness_ssh]\n")
    assert pol.load(path).witness == ("ssh", "-F", str(Path.home() / "witness_ssh"))
