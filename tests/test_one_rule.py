"""One rule for every router: no label turns a check off, on any platform, and the policies
and records of before, which had one, still load."""
import re
import time

import pytest
from test_proxy import CASES

from holddown import cli
from holddown import policy as pol
from holddown import state as st
from holddown.state import Session


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path / "state"))


def older(case, tmp_path):
    """The case's policy as it was written before: with `production:`, and its router lab."""
    text = re.sub(r"^commits:", "production:", case["policy"].read_text(), flags=re.M)
    folder = tmp_path / case["policy"].parent.name
    folder.mkdir()
    (folder / "topology.yaml").write_text(
        (case["policy"].parent / "topology.yaml").read_text())
    path = folder / "policy.yaml"
    path.write_text(re.sub(r"^devices:\n(?: .*\n)+", "", text, flags=re.M)
                    + f"\ndevices:\n  {case['prod']}: lab\n")
    return pol.load(path)


@pytest.mark.parametrize("name", list(CASES))
@pytest.mark.parametrize("old", [False, True])
def test_a_change_needs_a_dry_run_a_timer_and_an_approval(name, old, tmp_path):
    case = CASES[name]
    policy = older(case, tmp_path) if old else pol.load(case["policy"])
    policy.allow_findings.clear()
    assert policy.was_lab == ((case["prod"],) if old else ())
    a, session = policy.adapter, Session()
    one = {a.router: case["prod"], a.config: case["config"]}
    timed = {**one, **case["timer"]}
    assert pol.decide(policy, session, policy.commit, timed).rule == "plan-first"
    digest = pol.change_hash(a, case["prod"], one)
    session.plans[digest] = st.Plan(case["prod"], "a diff", ("bgp",), case["config"])
    assert pol.decide(policy, session, policy.commit, one).rule == "rollback-not-armed"
    assert pol.decide(policy, session, policy.commit, timed).decision == "ask"
    session.plans[digest] = st.Plan(case["prod"], "a diff", ("lockout.mgmt",), case["config"])
    assert pol.decide(policy, session, policy.commit, timed).rule == "deny-finding"
    session.pending[case["prod"]] = st.Pending(digest, time.time() + 300)
    assert pol.decide(policy, session, policy.confirm,
                      {a.router: case["prod"]}).rule == "check-before-confirm"


def test_both_names_of_the_section_are_refused(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(CASES["junos"]["policy"].read_text() + "\nproduction: {}\n")
    with pytest.raises(SystemExit, match="both `commits` and `production`"):
        pol.load(path)


def test_an_older_env_is_read_and_means_nothing():
    server = pol.adapters.get("iosxe").server
    platforms, lab = pol._devices({"a": {"platform": "iosxe", "env": "lab"},
                                   "b": {"platform": "iosxe", "env": "prodution"},
                                   "c": {"platform": "iosxe", "env": "production"},
                                   "d": {"platform": "iosxe"}}, server, None)
    assert sorted(platforms) == ["a", "b", "c", "d"] and lab == ["a", "b"]


def test_a_record_with_a_label_is_still_shown():
    record = {"id": "ab12cd34", "hash": "f" * 64, "status": "pending", "router": "xe1",
              "label": "lab", "requested_at": 1, "findings": ["bgp"], "diff": "+ x",
              "config_text": "x"}
    assert ("Router", "xe1", []) in cli.fields(record)[0]
    record["change_set"] = [{"router": "xe1", "label": "production", "findings": ["bgp"]}]
    fields = {name: more for name, _, more in cli.fields(record)[0]}
    assert fields["Change set"] == ["1. xe1: bgp"]
