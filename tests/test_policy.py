import time
from pathlib import Path

import pytest
import yaml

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
    (SSH_DIFF, ('lockout.access',)),
    (NEW_BLOCK, ('routing.igp',)),
    ("[edit interfaces]\n+   fxp0 {\n+       disable;\n+   }", ('lockout.mgmt',)),
    # Wider lockout: the loopback filter, firewall filters, zones, the management instance, event policies, groups, and statements switched off.
    ('[edit interfaces lo0 unit 0 family inet]\n+       filter {\n+           input PROTECT-RE;\n+       }', ('lockout.mgmt',)),
    ('[edit firewall family inet filter PROTECT-RE term ssh from]\n-        source-prefix-list {\n-            MGMT;\n-        }', ('lockout.filter',)),
    ('[edit security zones security-zone trust host-inbound-traffic system-services]\n-       ssh;', ('lockout.filter',)),
    ('[edit security zones security-zone trust]\n-      interfaces {\n-          ge-0/0/1.0;\n-      }', ('lockout.filter',)),
    ('[edit system]\n+  management-instance;', ('lockout.mgmt',)),
    ('[edit routing-instances mgmt_junos routing-options static]\n-    route 0.0.0.0/0 next-hop 192.168.122.1;', ('lockout.mgmt',)),
    ('[edit system]\n+  backup-router 192.168.122.1;', ('lockout.mgmt',)),
    ('[edit event-options policy X then]\n+     execute-commands {\n+         commands {\n+             "request system reboot";\n+         }\n+     }', ('lockout.automation',)),
    ('[edit groups BASE system services]\n-    ssh;', ('lockout.access',)),
    # A group whose quoted name reads like a description statement.
    ('[edit]\n+ groups {\n+     "x interfaces ge-0/0/0 description y" {\n+         system {\n+             services {\n+                 telnet;\n+             }\n+         }\n+     }\n+ }', ('lockout.access',)),
    ('[edit groups "x interfaces ge-0/0/0 description y" system services]\n+    telnet;', ('lockout.access',)),
    # A wildcard interface name in a group can take in the management port.
    ('[edit]\n+ groups {\n+     G {\n+         interfaces {\n+             <fxp*> {\n+                 disable;\n+             }\n+         }\n+     }\n+ }', ('lockout.mgmt',)),
    ('[edit groups G interfaces <*>]\n+    disable;', ('lockout.mgmt',)),
    ('[edit system]\n!  inactive: services {\n!      ssh;\n!  }', ('lockout.access',)),
    ('[edit interfaces]\n!   inactive: fxp0 {\n!       unit 0;\n!   }', ('lockout.mgmt',)),
    ('[edit protocols bgp]\n!    inactive: group EBGP {\n!        type external;\n!    }', ('bgp',)),
    ('[edit security policies from-zone trust to-zone untrust policy P then]\n+       deny;', ('other',)),
    ('[edit routing-options static]\n+    route 10.9.0.0/16 next-hop 10.0.1.2;', ('routing.static',)),
    ('some text that is not a diff line', ('other',)),
    ("[edit system]\n+  host-name x;", ('system.name',)),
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
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show version |save /var/tmp/x'}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show version|s /var/tmp/x'}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show version | append /var/tmp/x'}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show version | tee /var/tmp/x'}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show version | request message all'}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show version | match "a | save /var/tmp/x'}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show version | match a\\\\" | save /var/tmp/x'}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show version | match junos | save /var/tmp/x'}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show version |'}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show version\rrequest system reboot'}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show version\x00'}, Session(), "deny", "command-not-allowed"),
    # Through PyEZ the router honours display and compare and drops every other stage
    # without a word (vSRX, 20.4), so only those two are let through.
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show bgp summary | match "Establ|Active" | count'}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show configuration protocols bgp | display set | no-more'}, Session(), "deny", "command-not-allowed"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show configuration protocols bgp | display set'}, Session(), "allow", "show-command"),
    ("execute_junos_command", {"router_name": "vsrx1", "command": 'show configuration | compare rollback 1'}, Session(), "allow", "show-command"),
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
    assert session.expire(grace=30) == {} and "vsrx1" in session.pending
    late = pol.decide(POLICY, session, "confirm_commit", {"router_name": "vsrx1"})
    assert (late.decision, late.rule) == ("deny", "timer-ran-out")
    assert list(session.expire()) == ["vsrx1"] and not session.pending
    assert pol.decide(POLICY, session, "confirm_commit", {"router_name": "vsrx1"}).rule == "nothing-to-confirm"
    assert pol.decide(POLICY, session, "confirm_commit", {"router_name": "vsrx2"}).decision == "allow"


@pytest.mark.parametrize("router,findings,expected", [
    ("vsrx2", ("bgp",), "vsrx2 is lab, so this change can be committed as it is."),
    ("vsrx1", ("description",), "can be committed on vsrx1 without an approval"),
    ("vsrx1", (), "can be committed on vsrx1 without an approval"),
    ("vsrx1", ("bgp",), "will need a human approval"),
    ("vsrx1", ("bgp", "description"), "will need a human approval"),
    ("vsrx1", ("bgp", "lockout"), "will be refused"),
    ("unknown-router", ("lockout",), "a person has to make it"),
])
def test_the_dry_run_says_what_the_commit_will_meet(router, findings, expected):
    text = pol.forecast(POLICY, router, findings)
    assert text.startswith("Holddown: ") and expected in text


def test_the_forecast_agrees_with_the_verdict_at_the_commit():
    for text, diff, rule in ((DESC, DESC_DIFF, "allowlisted-change"),
                             (BGP, BGP_DIFF, "approval-required"),
                             ("delete system services ssh", SSH_DIFF, "deny-finding")):
        session = planned("vsrx1", text, diff)
        said = pol.forecast(POLICY, "vsrx1", JUNOS.findings(diff))
        verdict = pol.decide(POLICY, session, "load_and_commit_config",
                             commit("vsrx1", text, confirm_timeout_mins=5))
        assert verdict.rule == rule
        assert ("without an approval" in said) == (rule == "allowlisted-change")
        assert ("human approval" in said) == (rule == "approval-required")
        assert ("will be refused" in said) == (rule == "deny-finding")


def test_refusals_say_what_to_do_next():
    session = planned("vsrx1", "delete system services ssh", SSH_DIFF)
    denied = pol.decide(POLICY, session, "load_and_commit_config",
                        commit("vsrx1", "delete system services ssh", confirm_timeout_mins=5))
    assert "a person has to make it" in denied.reason and "tell the human" in denied.reason
    # A plan that a commit used up is told apart from one that was never made.
    args = commit("vsrx1", DESC, confirm_timeout_mins=5)
    never = pol.decide(POLICY, Session(), "load_and_commit_config", args)
    spent = pol.decide(POLICY, Session(used={pol.change_hash(JUNOS, "vsrx1", args)}),
                       "load_and_commit_config", args)
    assert never.rule == spent.rule == "plan-first"
    assert "used up" in spent.reason and "used up" not in never.reason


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


@pytest.mark.parametrize("diff,expect,wide", [
    ('[edit protocols bgp group EBGP neighbor 10.0.1.2]\n+      shutdown;', {'10.0.1.2': 'down'}, False),
    ('[edit protocols bgp group EBGP neighbor 10.0.1.2]\n-      shutdown;', {'10.0.1.2': 'up'}, False),
    ('[edit protocols bgp group EBGP]\n-     neighbor 10.0.1.2 {\n-         peer-as 65002;\n-     }', {'10.0.1.2': 'down'}, False),
    ('[edit protocols bgp group EBGP]\n+     neighbor 10.0.1.6 {\n+         peer-as 65003;\n+     }', {'10.0.1.6': 'up'}, False),
    ('[edit protocols bgp group EBGP neighbor 10.0.1.2]\n-      description a;\n+      description b;', {'10.0.1.2': 'up'}, False),
    ('[edit protocols bgp group EBGP]\n!     inactive: neighbor 10.0.1.2 {\n!         peer-as 65002;\n!     }', {'10.0.1.2': 'down'}, False),
    ('[edit protocols bgp group EBGP]\n+     shutdown;', {}, True),
    ('[edit protocols bgp]\n-    group EBGP {\n-        type external;\n-        neighbor 10.0.1.2;\n-    }', {'10.0.1.2': 'down'}, True),
    ('[edit protocols bgp group EBGP]\n+     import NEW;', {}, False),
    ('[edit interfaces ge-0/0/0]\n+   description x;', {}, False),
])
def test_what_a_change_means_for_each_bgp_neighbour(diff, expect, wide):
    assert JUNOS.bgp_expect(diff) == (expect, wide)


def test_redaction_is_on_unless_the_policy_turns_it_off(tmp_path):
    import yaml

    from holddown.redact import MARK
    raw = yaml.safe_load(Path(__file__).with_name("policy.yaml").read_text())

    def loaded(said):
        path = tmp_path / "policy.yaml"
        path.write_text(yaml.safe_dump({**raw, **({} if said is None else {"redact": said})}))
        return pol.load(path)

    assert loaded(None).redact.text("enable password plainvalue") == f"enable password {MARK}"
    assert loaded({"secrets": False}).redact.text("enable password x") == "enable password x"
    assert loaded({"also": [r"license (\S+)"]}).redact.text("license ABC") == f"license {MARK}"
    for bad in ({"secrets": "no"}, {"also": ["("]}, {"patterns": []}, "off"):
        with pytest.raises(SystemExit, match="redact"):
            loaded(bad)


NTP = "set system ntp server 192.0.2.1"
NTP_DIFF = "[edit system ntp]\n+    server 192.0.2.1;"
LOGIN = "set system login user ops class super-user"
LOGIN_DIFF = "[edit system login]\n+    user ops {\n+        class super-user;\n+    }"


def test_a_policy_names_a_family_or_one_kind_of_it():
    """`lockout` denies every kind of lockout; `system.time` allows that kind only."""
    import dataclasses
    narrow = dataclasses.replace(POLICY, allow_findings={"description", "system.time"})
    wide = dataclasses.replace(POLICY, allow_findings={"system"})
    login = planned("vsrx1", LOGIN, LOGIN_DIFF)
    assert JUNOS.findings(LOGIN_DIFF) == ("lockout.aaa",)
    assert pol.decide(narrow, login, "load_and_commit_config",
                      commit("vsrx1", LOGIN, confirm_timeout_mins=5)).rule == "deny-finding"
    for policy in (narrow, wide):
        ntp = planned("vsrx1", NTP, NTP_DIFF)
        verdict = pol.decide(policy, ntp, "load_and_commit_config",
                             commit("vsrx1", NTP, confirm_timeout_mins=5))
        assert (verdict.decision, verdict.rule) == ("allow", "allowlisted-change")
    both = NTP + "\nset routing-options static route 10.9.0.0/16 discard"
    diff = NTP_DIFF + "\n[edit routing-options static]\n+    route 10.9.0.0/16 discard;"
    assert pol.decide(wide, planned("vsrx1", both, diff), "load_and_commit_config",
                      commit("vsrx1", both, confirm_timeout_mins=5)).decision == "ask"


def test_an_unknown_finding_in_a_policy_is_refused(tmp_path):
    raw = yaml.safe_load(Path(__file__).with_name("policy.yaml").read_text())
    raw["production"]["allow_findings"] = ["description", "system.tme"]
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(raw))
    with pytest.raises(SystemExit, match="unknown finding"):
        pol.load(path)


def test_every_platform_gives_only_known_findings():
    from holddown import adapters
    from holddown.adapters import eos, ios, iosxe, iosxr, junos, junos_netconf, srlinux
    for module in (eos, ios, iosxe, iosxr, junos, junos_netconf, srlinux):
        rules = getattr(module, "FINDING_RULES", None) or module.FINDING_PATTERNS
        assert {name for name, _ in rules} <= set(adapters.FINDINGS), module.__name__


def test_init_writes_a_policy_and_a_topology_that_load(tmp_path, monkeypatch):
    from argparse import Namespace

    from holddown import cli
    monkeypatch.setenv("HOLDDOWN_POLICY", str(tmp_path / "holddown" / "policy.yaml"))
    for adapter in ("junos", "iosxe"):
        cli.cmd_init(Namespace(adapter=adapter, upstream=None, lab=["r2"], force=True))
        policy = pol.load(tmp_path / "holddown" / "policy.yaml")
        assert policy.topology.sites == {"r2": ""}


def test_a_policy_without_a_topology_does_not_load(tmp_path):
    raw = yaml.safe_load(Path(__file__).with_name("policy.yaml").read_text())
    del raw["topology"]
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(raw))
    with pytest.raises(SystemExit, match="names no topology"):
        pol.load(path)
