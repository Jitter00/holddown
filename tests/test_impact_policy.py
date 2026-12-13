"""What the impact analysis makes a production change meet: no_redundant_path,
impact_unknown and impact_undeclared, each approved, approved by a second person, or
refused, as the policy says."""
import dataclasses
from pathlib import Path

import pytest
from test_impact import MD5, SINGLE, TRIANGLE

from holddown import impact as im
from holddown import policy as pol
from holddown.state import Plan, Session

POLICY = pol.load(Path(__file__).with_name("policy.yaml"))
JUNOS = POLICY.adapter
DESC = "set interfaces ge-0/0/0 description to-vsrx2"
DESC_DIFF = "[edit interfaces ge-0/0/0]\n+   description to-vsrx2;"
ARGS = {"router_name": "vsrx1", "config_text": DESC, "confirm_timeout_mins": 5}

SERVICE = im.analyse(SINGLE, [("ams1", MD5)]).record()
REDUNDANT = im.analyse(TRIANGLE, [("ams1", MD5)]).record()


def decide(rules, record, affected=()):
    policy = dataclasses.replace(POLICY, impact_rules=rules)
    session = Session()
    plan = Plan("vsrx1", DESC_DIFF, JUNOS.findings(DESC_DIFF), DESC,
                affected=list(affected), impact=record)
    session.plans[pol.change_hash(JUNOS, "vsrx1", ARGS)] = plan
    return pol.decide(policy, session, POLICY.commit, ARGS)


def test_the_analysis_names_what_it_touches():
    assert SERVICE["touches"] == [["ams1", "lon1", "AMS-LON-01"]]


@pytest.mark.parametrize("record, affected, found", [
    (SERVICE, ["lon1: session to ams1 flaps"], ["no_redundant_path"]),
    (SERVICE, [], ["no_redundant_path", "impact_undeclared"]),
    (REDUNDANT, ["AMS-LON-01 BGP flaps"], []),
    (REDUNDANT, ["something else"], ["impact_undeclared"]),
    ({"verdict": "unknown", "lines": ["x"], "touches": [[]]}, [], ["impact_unknown"]),
    ({"verdict": "none", "lines": ["No change found."], "touches": [[]]}, [], []),
    # A record from before touches were kept: nothing is undeclared.
    ({"verdict": "redundant", "lines": ["x"]}, [], []),
])
def test_impact_findings(record, affected, found):
    assert pol.impact_findings(record, affected) == found


def test_no_rules_change_nothing():
    assert decide({}, SERVICE).decision == "allow"


def test_an_allowlisted_change_with_no_redundant_path_needs_an_approval():
    verdict = decide({"no_redundant_path": "approve"}, SERVICE, ["lon1"])
    assert verdict.decision == "ask" and not verdict.four_eyes
    assert "no_redundant_path" in verdict.findings
    assert "Service impacting" in verdict.reason


def test_four_eyes_for_one_request():
    verdict = decide({"no_redundant_path": "four_eyes"}, SERVICE, ["lon1"])
    assert verdict.decision == "ask" and verdict.four_eyes
    assert "someone other than the person you work for" in verdict.reason


def test_refused():
    verdict = decide({"no_redundant_path": "deny"}, SERVICE, ["lon1"])
    assert verdict.decision == "deny" and verdict.rule == "impact-finding"


def test_undeclared_refused_says_how_to_put_it_right():
    verdict = decide({"impact_undeclared": "deny"}, REDUNDANT, ["something else"])
    assert verdict.decision == "deny" and "Dry-run it again with an `affected`" in \
        verdict.reason
    assert decide({"impact_undeclared": "deny"}, REDUNDANT,
                  ["ams1: session to lon1 flaps"]).decision == "allow"


def test_a_rule_for_another_finding_does_nothing():
    assert decide({"impact_unknown": "deny"}, SERVICE, ["lon1"]).decision == "allow"


def test_the_dry_run_says_what_the_commit_will_meet():
    policy = dataclasses.replace(POLICY, impact_rules={"no_redundant_path": "four_eyes"})
    said = pol.forecast(policy, "vsrx1", ("description",), None, SERVICE, ["lon1"])
    assert "will need a human approval" in said and "Someone other than" in said
    assert "Holddown's impact analysis: Service impacting" in said
    assert "Holddown's impact analysis" in pol.forecast(POLICY, "vsrx2", (), None, SERVICE)


@pytest.mark.parametrize("raw", [{"impact": {"no_redundant_path": "maybe"}},
                                 {"impact": {"bogus": "deny"}}, {"impact": ["deny"]}])
def test_bad_rules_are_refused(raw):
    with pytest.raises(SystemExit):
        pol._impact_rules(raw)
