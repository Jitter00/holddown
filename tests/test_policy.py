import time
from pathlib import Path

import pytest

from holddown import policy as pol
from holddown.state import Pending, Plan, Session

POLICY = pol.load(Path(__file__).with_name("policy.yaml"))
JUNOS = POLICY.adapter
BGP = "set protocols bgp group EBGP neighbor 10.0.1.2 shutdown"
DESC = "set interfaces ge-0/0/0 description to-vsrx2"
BGP_DIFF = "[edit protocols bgp group EBGP neighbor 10.0.1.2]\n+      shutdown;"
DESC_DIFF = "[edit interfaces ge-0/0/0]\n+   description to-vsrx2;"
SSH_DIFF = "[edit system services]\n-    ssh;\n-    netconf {\n-        ssh {\n-            port 830;\n-        }\n-    }"
NEW_BLOCK = "[edit]\n+  protocols {\n+      ospf {\n+          area 0.0.0.0 {\n+              interface ge-0/0/0.0;\n+          }\n+      }\n+  }"


def commit(router, text, **extra):
    return {"router_name": router, "config_text": text, **extra}


def planned(router, text, diff):
    session = Session()
    args = commit(router, text)
    session.plans[pol.change_hash(JUNOS, router, args)] = Plan(router, diff, JUNOS.findings(diff), text)
    return session


@pytest.mark.parametrize("diff,expected", [
    (BGP_DIFF, ("bgp",)),
    (DESC_DIFF, ("description",)),
    (SSH_DIFF, ("lockout",)),
    (NEW_BLOCK, ("routing",)),
    ("[edit interfaces]\n+   fxp0 {\n+       disable;\n+   }", ("lockout",)),
    ("[edit system]\n+  host-name x;", ("other",)),
    (BGP_DIFF + "\n" + DESC_DIFF, ("bgp", "description")),
    ("", ()),
])
def test_findings(diff, expected):
    assert JUNOS.findings(diff) == expected


@pytest.mark.parametrize("tool,args,session,decision,rule", [
    ("get_junos_config", {"router_name": "vsrx1"}, Session(), "allow", "read"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": "show bgp summary"}, Session(), "allow", "show-command"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": "clear bgp neighbor all"}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": "showx"}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": "show version | save /var/tmp/x"}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command_batch", {"router_names": ["vsrx1", "vsrx2"], "command": "request system reboot"}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_pfe_command", {"router_name": "vsrx1", "command": "show jnh 0 pool"}, Session(), "deny", "hidden-tool"),
    ("made_up_tool", {}, Session(), "deny", "unknown-tool"),
    # lab
    ("load_and_commit_config", commit("vsrx2", BGP), Session(), "allow", "lab"),
    # production
    ("load_and_commit_config", commit("vsrx1", BGP, dry_run=True), Session(), "allow", "dry-run"),
    ("load_and_commit_config", commit("vsrx1", BGP), Session(), "deny", "plan-first"),
    ("load_and_commit_config", commit("unknown-router", DESC), Session(), "deny", "plan-first"),
    ("load_and_commit_config", commit("vsrx1", BGP + " ", confirm_timeout_mins=5), planned("vsrx1", BGP, BGP_DIFF), "ask", "approval-required"),
    ("load_and_commit_config", commit("vsrx1", BGP + "\nset system host-name x", confirm_timeout_mins=5), planned("vsrx1", BGP, BGP_DIFF), "deny", "plan-first"),
    ("load_and_commit_config", commit("vsrx1", BGP), planned("vsrx1", BGP, BGP_DIFF), "deny", "rollback-not-armed"),
    ("load_and_commit_config", commit("vsrx1", DESC), planned("vsrx1", DESC, DESC_DIFF), "deny", "rollback-not-armed"),
    ("load_and_commit_config", commit("vsrx1", DESC, confirm_timeout_mins=5), planned("vsrx1", DESC, DESC_DIFF), "allow", "allowlisted-change"),
    ("load_and_commit_config", commit("vsrx1", "delete system services ssh", confirm_timeout_mins=5), planned("vsrx1", "delete system services ssh", SSH_DIFF), "deny", "deny-finding"),
    # Values that Holddown and the upstream could read differently are refused.
    ("load_and_commit_config", commit("vsrx1", BGP, dry_run="false"), Session(), "deny", "bad-argument"),
    ("load_and_commit_config", commit("vsrx1", DESC, confirm_timeout_mins="5"), planned("vsrx1", DESC, DESC_DIFF), "deny", "bad-argument"),
])
def test_decide(tool, args, session, decision, rule):
    verdict = pol.decide(POLICY, session, tool, args)
    assert (verdict.decision, verdict.rule) == (decision, rule)


def test_confirm_needs_a_look_first():
    session = Session(pending={"vsrx1": Pending("abc", time.time() + 300)})
    confirm = {"router_name": "vsrx1"}
    assert pol.decide(POLICY, session, "confirm_commit", confirm).rule == "check-before-confirm"
    assert pol.decide(POLICY, session, "load_and_commit_config", commit("vsrx1", DESC, dry_run=True)).rule == "unconfirmed-change-pending"
    session.pending["vsrx1"].checked = True
    assert pol.decide(POLICY, session, "confirm_commit", confirm).decision == "allow"


def test_timer_expiry_clears_pending_and_blocks_a_late_confirm():
    session = Session(pending={"vsrx1": Pending("abc", time.time() - 1, checked=True)})
    assert session.expire() == ["vsrx1"] and not session.pending
    assert pol.decide(POLICY, session, "confirm_commit", {"router_name": "vsrx1"}).rule == "nothing-to-confirm"
    assert pol.decide(POLICY, session, "confirm_commit", {"router_name": "vsrx2"}).decision == "allow"


COMMIT_SCHEMA = {"type": "object", "required": ["router_name", "config_text"],
                 "properties": {"router_name": {}, "config_text": {}, "config_format": {},
                                "commit_comment": {}, "dry_run": {}, "confirm_timeout_mins": {},
                                "timeout": {}}}


@pytest.mark.parametrize("schema,args,expected", [
    (COMMIT_SCHEMA, commit("vsrx1", BGP, dry_run=True), []),
    # junos-mcp-server reads `config` when `config_text` is absent; Holddown hashes only
    # `config_text`, so the alias must never reach the upstream.
    (COMMIT_SCHEMA, {"router_name": "vsrx1", "config": BGP, "dry_run": True}, ["config"]),
    (COMMIT_SCHEMA, commit("vsrx1", DESC, config=BGP, force=True), ["config", "force"]),
    ({"type": "object", "properties": {}}, {"anything": 1}, ["anything"]),
    ({"type": "object"}, {"anything": 1}, ["anything"]),
    ({"type": "object", "properties": {}}, {}, []),
    (None, {"anything": 1}, []),
])
def test_undeclared_arguments(schema, args, expected):
    assert pol.undeclared(schema, args) == expected


def test_signers_are_the_policys_own_or_else_the_common_ones(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    common = tmp_path / "config" / "holddown" / "allowed_signers"
    lab = tmp_path / "lab"
    lab.mkdir()
    # No file next to the policy: the common list, whether or not it exists yet.
    assert pol.signers_path(lab / "policy.yaml") == common
    (lab / "allowed_signers").write_text("")
    assert pol.signers_path(lab / "policy.yaml") == lab / "allowed_signers"
    assert pol.signers_path(lab / "policy.yaml", "~/elsewhere") == Path("~/elsewhere").expanduser()


def test_a_lab_policy_uses_the_common_signers(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    lab_policy = Path(__file__).parents[1] / "lab" / "cml" / "policy.yaml"
    if not lab_policy.with_name("allowed_signers").exists():
        assert pol.load(lab_policy).allowed_signers == tmp_path / "holddown" / "allowed_signers"
