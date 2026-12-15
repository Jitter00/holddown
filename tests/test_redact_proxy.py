"""Through the proxy, on every platform: no secret a router shows reaches the agent, an
approver, the audit log or another program, and the rules still judge the router's own
text."""
import asyncio
import dataclasses
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session as connect
from test_proxy import CASES
from test_signing import keypair

from holddown import cli, proxy, signing
from holddown import policy as pol
from holddown import state as st
from holddown.redact import MARK
from holddown.state import Session

FILTERS = ("include", "exclude", "head", "tail", "count")

# Per platform: what its routers show (made-up values), the secrets in it, and the diff of
# a dry run that changes a BGP password, as that platform's server prints it.
SHOWN = {
    "junos": dict(
        secrets=["$9$oldOLDold123", "$9$newNEWnew456", "$6$aBcD$efghijklmnopqrst", "s3cr3tRO"],
        config='system {\n    host-name vsrx1;\n    root-authentication {\n'
               '        encrypted-password "$6$aBcD$efghijklmnopqrst"; ## SECRET-DATA\n    }\n}\n'
               'snmp {\n    community s3cr3tRO {\n        authorization read-only;\n    }\n}\n'
               'protocols {\n    bgp {\n        group EBGP {\n            neighbor 10.0.1.2 {\n'
               '                authentication-key "$9$oldOLDold123"; ## SECRET-DATA\n'
               '            }\n        }\n    }\n}',
        kept=["host-name vsrx1;", "neighbor 10.0.1.2 {", "authorization read-only;"],
        diff='[edit protocols bgp group EBGP neighbor 10.0.1.2]\n'
             '-      authentication-key "$9$oldOLDold123"; ## SECRET-DATA\n'
             '+      authentication-key "$9$newNEWnew456"; ## SECRET-DATA',
        lockout='[edit system login user ops authentication]\n'
                '-    encrypted-password "$6$aBcD$efghijklmnopqrst"; ## SECRET-DATA\n'
                '+    encrypted-password "$6$nEw0$zyxwvutsrqponmlk"; ## SECRET-DATA'),
    "srlinux": dict(
        secrets=["$aes1$OLDold12==$OLDold34=", "$aes1$NEWnew12==$NEWnew34=",
                 "$y$j9T$abcdefghij$KLMNOPQRSTU", "s3cr3tRO"],
        config='    system {\n        aaa {\n            authentication {\n'
               '                admin-user {\n'
               '                    password "$y$j9T$abcdefghij$KLMNOPQRSTU"\n'
               '                }\n            }\n        }\n'
               '        snmp {\n            community s3cr3tRO {\n            }\n        }\n'
               '        name {\n            host-name srl1\n        }\n    }\n'
               'set / network-instance default protocols bgp neighbor 10.0.1.2 '
               'authentication password $aes1$OLDold12==$OLDold34=',
        kept=["host-name srl1", "admin-user {"],
        diff='delete / network-instance default protocols bgp neighbor 10.0.1.2 '
             'authentication password $aes1$OLDold12==$OLDold34=\n'
             'insert / network-instance default protocols bgp neighbor 10.0.1.2 '
             'authentication password $aes1$NEWnew12==$NEWnew34=',
        lockout='insert / system aaa authentication admin-user password '
                '$y$j9T$abcdefghij$KLMNOPQRSTU'),
    "ios": dict(
        secrets=["0822455D0A16", "104D000A0618", "$9$abcdefghij$KLMNOPQRSTUV", "s3cr3tRO",
                 "plainkey"],
        config="hostname ios1\nenable secret 9 $9$abcdefghij$KLMNOPQRSTUV\n"
               "username holddown privilege 15 secret 9 $9$abcdefghij$KLMNOPQRSTUV\n"
               "router bgp 65001\n neighbor 10.0.1.2 remote-as 65002\n"
               " neighbor 10.0.1.2 password 7 0822455D0A16\n"
               "snmp-server community s3cr3tRO RO\ntacacs server T1\n key plainkey\n"
               "line vty 0 4\n password 7 0822455D0A16\nend",
        kept=["hostname ios1", " neighbor 10.0.1.2 remote-as 65002", "line vty 0 4"],
        diff="- router bgp 65001 / neighbor 10.0.1.2 password 7 0822455D0A16\n"
             "+ router bgp 65001 / neighbor 10.0.1.2 password 7 104D000A0618",
        lockout="- username holddown privilege 15 secret 9 $9$abcdefghij$KLMNOPQRSTUV"),
    "iosxe": dict(
        secrets=["0822455D0A16", "104D000A0618", "$9$abcdefghij$KLMNOPQRSTUV", "s3cr3tRO"],
        config='<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">'
               "<hostname>xe1</hostname><username><name>holddown</name><secret>"
               "<encryption>9</encryption><secret>$9$abcdefghij$KLMNOPQRSTUV</secret>"
               "</secret></username><snmp-server><community><name>s3cr3tRO</name><RO/>"
               "</community></snmp-server><router><bgp><id>65001</id><neighbor>"
               "<id>10.0.1.2</id><remote-as>65002</remote-as><password><enctype>7</enctype>"
               "<text>0822455D0A16</text></password></neighbor></bgp></router></native>",
        kept=["<hostname>xe1</hostname>", "<name>holddown</name>",
              "<remote-as>65002</remote-as>", "<enctype>7</enctype>"],
        diff="- router bgp[65001] neighbor[10.0.1.2] password text = 0822455D0A16\n"
             "+ router bgp[65001] neighbor[10.0.1.2] password text = 104D000A0618",
        lockout="- username[holddown] secret secret = $9$abcdefghij$KLMNOPQRSTUV"),
    "iosxr": dict(
        secrets=["0822455D0A16", "104D000A0618", "$6$abcdefgh$ijklmnopqrstuvwx", "s3cr3tRO"],
        config='<aaa xmlns="http://cisco.com/ns/yang/Cisco-IOS-XR-um-aaa-cfg"><usernames>'
               "<username><ordering-index>0</ordering-index><name>holddown</name><secret>"
               "<type>type10</type><secret10>$6$abcdefgh$ijklmnopqrstuvwx</secret10>"
               "</secret></username></usernames></aaa><snmp-server><communities><community>"
               "<community-name>s3cr3tRO</community-name><ro/></community></communities>"
               "</snmp-server><router><bgp><as><as-number>65001</as-number><neighbors>"
               "<neighbor><neighbor-address>10.0.1.2</neighbor-address><password>"
               "<encrypted>0822455D0A16</encrypted></password></neighbor></neighbors></as>"
               "</bgp></router>",
        kept=["<name>holddown</name>", "<as-number>65001</as-number>", "<type>type10</type>"],
        diff="- router bgp as[65001] neighbors neighbor[10.0.1.2] password encrypted = "
             "0822455D0A16\n"
             "+ router bgp as[65001] neighbors neighbor[10.0.1.2] password encrypted = "
             "104D000A0618",
        lockout="- aaa usernames username[0 holddown] secret secret10 = "
                "$6$abcdefgh$ijklmnopqrstuvwx"),
    "eos": dict(
        secrets=["aBcDeFgHiJkL", "mNoPqRsTuVwX", "$6$fpjr3ZIWAauJRf/d$q..In01", "s3cr3tRO"],
        config="hostname eos1\nusername holddown privilege 15 secret sha512 "
               "$6$fpjr3ZIWAauJRf/d$q..In01\nsnmp-server community s3cr3tRO ro\n"
               "router bgp 65001\n   neighbor 10.0.1.2 remote-as 65002\n"
               "   neighbor 10.0.1.2 password 7 aBcDeFgHiJkL\n"
               "<system><aaa><authentication><users><user><username>holddown</username>"
               "<config><password-hashed>$6$fpjr3ZIWAauJRf/d$q..In01</password-hashed>"
               "</config></user></users></authentication></aaa></system>",
        kept=["hostname eos1", "   neighbor 10.0.1.2 remote-as 65002",
              "<username>holddown</username>"],
        diff="- network-instances network-instance[default] protocols protocol[BGP BGP] bgp "
             "neighbors neighbor[10.0.1.2] config auth-password = aBcDeFgHiJkL\n"
             "+ network-instances network-instance[default] protocols protocol[BGP BGP] bgp "
             "neighbors neighbor[10.0.1.2] config auth-password = mNoPqRsTuVwX",
        lockout="- system aaa authentication users user[holddown] config password-hashed = "
                "$6$fpjr3ZIWAauJRf/d$q..In01"),
}
NAMES = sorted(SHOWN)


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path / "state"))


def load(name, **changes):
    return dataclasses.replace(pol.load(CASES[name]["policy"]), **changes)


def reply_of(case, kind, diff):
    """The dry-run or commit reply of this platform's server, with another change list."""
    return case[f"{kind}_reply"].split("Changes:", 1)[0] + "Changes:\n" + diff


class Router:
    """A stand-in upstream: every read and every command shows `output`, a dry run and a
    commit show `diff`."""

    def __init__(self, name, output=None, diff=None, error=False, extra=()):
        self.case, self.shown, self.calls = CASES[name], SHOWN[name], []
        self.output = self.shown["config"] if output is None else output
        self.diff = self.shown["diff"] if diff is None else diff
        self.error, self.extra = error, extra

    def server(self, policy):
        a, server = policy.adapter, Server("fake-upstream")
        names = [*policy.read, *policy.command, policy.commit, policy.confirm]
        props = {name: {} for name in (a.router, a.routers, a.command, a.config, a.dry_run,
                                       a.timer, a.comment, *self.extra) if name}

        @server.list_tools()
        async def list_tools():
            return [types.Tool(name=n, inputSchema={"type": "object", "properties": props})
                    for n in names]

        @server.call_tool(validate_input=False)
        async def call_tool(name, args):
            self.calls.append((name, args))
            if self.error:
                raise RuntimeError(f"the router said: {self.output}")
            if name == policy.commit and args.get(a.dry_run):
                text = reply_of(self.case, "dry_run", self.diff)
            elif name == policy.commit:
                text = reply_of(self.case, "commit", self.diff)
            elif name == policy.confirm:
                text = self.case["confirm_reply"]
            elif a.routers and a.routers in args:
                text = "\n\n".join(f"=== {router} ===\n{self.output}"
                                   for router in args[a.routers])
            else:
                text = self.output
            return [types.TextContent(type="text", text=text)]

        return server


def through(policy, router, steps, session=None):
    """Send `steps` through the proxy: (the session, [(refused, text) of each reply])."""
    session = session or Session()

    async def main():
        async with connect(router.server(policy)) as upstream:
            async with connect(proxy.build(upstream, policy, session)) as agent:
                await agent.list_tools()
                results = []
                for name, args in steps:
                    result = await agent.call_tool(name, args)
                    results.append((result.isError, "\n".join(
                        block.text for block in result.content)))
                return results

    return session, asyncio.run(main())


def audit():
    path = st.state_dir() / "audit.jsonl"
    return path.read_text() if path.exists() else ""


def audited(event):
    return [record for record in map(json.loads, audit().splitlines())
            if record["event"] == event]


def on_disk():
    """Everything Holddown wrote that a person or another program reads."""
    return audit() + "".join(path.read_text()
                             for path in (st.state_dir() / "approvals").glob("*.json"))


def clean(text, name):
    return not any(secret in text for secret in SHOWN[name]["secrets"])


def reads(policy, name):
    a, prod = policy.adapter, CASES[name]["prod"]
    read = sorted(policy.read - {"get_router_list", "get_facts", "gather_device_facts"})[0]
    return ((read, {a.router: prod}),
            (CASES[name]["command_tool"], {a.router: prod, a.command: CASES[name]["show"]}))


@pytest.mark.parametrize("name", NAMES)
def test_a_configuration_reaches_the_agent_without_its_secrets(name):
    policy, router = load(name), Router(name)
    _, results = through(policy, router, reads(policy, name))
    for refused, text in results:       # the read tool (an RPC) and the command tool alike
        assert not refused and clean(text, name) and MARK in text
        for line in SHOWN[name]["kept"]:
            assert line in text
    # The upstream was asked as the agent asked, and the record says how many, not what.
    assert [n for n, _ in router.calls] == [n for n, _ in reads(policy, name)]
    counts = [record["count"] for record in audited("redacted")]
    assert len(counts) == 2 and counts[0] == counts[1] >= 3
    assert audited("redacted")[0]["routers"] == [CASES[name]["prod"]]
    assert clean(audit(), name)


@pytest.mark.parametrize("name", NAMES)
def test_a_lab_router_is_redacted_as_well(name):
    policy = load(name)
    lab = next(router for router, label in policy.devices.items() if label == "lab")
    a, router = policy.adapter, Router(name)
    _, results = through(policy, router, [
        (CASES[name]["command_tool"], {a.router: lab, a.command: CASES[name]["show"]})])
    assert not results[0][0] and clean(results[0][1], name) and MARK in results[0][1]


@pytest.mark.parametrize("name", NAMES)
def test_an_error_of_the_upstream_is_redacted_too(name):
    policy, router = load(name), Router(name, error=True)
    _, results = through(policy, router, reads(policy, name)[:1])
    refused, text = results[0]
    assert refused and "the router said" in text and clean(text, name) and MARK in text


@pytest.mark.parametrize("name", NAMES)
def test_a_policy_can_turn_redaction_off(name):
    from holddown import redact
    policy, router = load(name, redact=redact.load({"secrets": False})), Router(name)
    _, results = through(policy, router, reads(policy, name))
    assert all(text == SHOWN[name]["config"] for _, text in results)
    assert not audited("redacted")


def change(policy, name, **more):
    a, case = policy.adapter, CASES[name]
    return {a.router: case["prod"], a.config: case["config"], **more}


@pytest.mark.parametrize("name", NAMES)
def test_a_change_of_a_secret_is_judged_as_it_is_and_shown_without_it(name, tmp_path):
    """The dry run's diff holds the old and the new value. The rules read it as the router
    gave it; the agent, the approver and the record get it without the values."""
    alice = keypair(tmp_path, "alice")
    signers = tmp_path / "allowed_signers"
    signers.write_text(signing.signer_line("alice", Path(f"{alice}.pub").read_text()))
    policy, router = load(name, allowed_signers=signers), Router(name)
    a, case, diff = policy.adapter, CASES[name], SHOWN[name]["diff"]
    dry, timed = change(policy, name, **{a.dry_run: True}), change(policy, name, **case["timer"])
    session, results = through(policy, router, [(policy.commit, dry), (policy.commit, timed)])

    refused, text = results[0]
    assert not refused and clean(text, name) and text.count(MARK) == 2
    (plan,) = session.plans.values()
    assert plan.diff == diff                                 # as the router gave it
    assert plan.findings == a.findings(diff) and "lockout" not in plan.findings
    assert set(plan.findings) - {"description"}             # not a change nobody looks at
    refused, text = results[1]
    assert refused and "(approval-required)" in text

    (record,) = st.list_approvals()
    assert clean(json.dumps(record), name) and record["diff"].count(MARK) == 2
    assert len(record["diff"].splitlines()) == len(diff.splitlines())
    assert clean(cli.described(record), name) and MARK in cli.described(record)
    # The approver signs what they were shown, and that is the approval the proxy takes.
    msg = signing.message(record["hash"], record["nonce"], "approved", record["router"],
                          record["diff"], impact=record["impact"])
    record.update(status="approved", signature=signing.sign(alice, msg))
    st.write_approval(record["id"], record)
    session, results = through(policy, router, [(policy.commit, timed)], session)
    refused, text = results[0]
    assert not refused and clean(text, name) and text.count(MARK) == 2
    assert audited("committed")[0]["approver"] == "alice"
    (pending,) = session.pending.values()
    assert pending.diff == diff and not pending.differs
    assert clean(on_disk(), name)


@pytest.mark.parametrize("name", NAMES)
def test_a_signature_over_the_unredacted_diff_does_not_count(name, tmp_path):
    alice = keypair(tmp_path, "alice")
    signers = tmp_path / "allowed_signers"
    signers.write_text(signing.signer_line("alice", Path(f"{alice}.pub").read_text()))
    policy, router = load(name, allowed_signers=signers), Router(name)
    a, case = policy.adapter, CASES[name]
    dry, timed = change(policy, name, **{a.dry_run: True}), change(policy, name, **case["timer"])
    session, _ = through(policy, router, [(policy.commit, dry), (policy.commit, timed)])
    (record,) = st.list_approvals()
    msg = signing.message(record["hash"], record["nonce"], "approved", record["router"],
                          SHOWN[name]["diff"])
    record.update(status="approved", signature=signing.sign(alice, msg))
    st.write_approval(record["id"], record)
    _, results = through(policy, router, [(policy.commit, timed)], session)
    assert results[0][0] and "was not signed by an allowed signer" in results[0][1]


@pytest.mark.parametrize("name", NAMES)
def test_a_change_of_a_login_is_still_a_lockout(name):
    policy, router = load(name), Router(name, diff=SHOWN[name]["lockout"])
    a, case = policy.adapter, CASES[name]
    dry, timed = change(policy, name, **{a.dry_run: True}), change(policy, name, **case["timer"])
    session, results = through(policy, router, [(policy.commit, dry), (policy.commit, timed)])
    refused, text = results[0]
    assert not refused and MARK in text
    assert "$6$" not in text and "$9$" not in text and "$y$" not in text
    (plan,) = session.plans.values()
    assert any(f.startswith("lockout") for f in plan.findings)
    assert results[1][0] and "lockout" in results[1][1]
    # Nothing but the dry run and the proxy's own reads of what is up reached the router.
    assert [n for n, c in router.calls if not c.get(a.dry_run) and a.command not in c] == []


@pytest.mark.parametrize("name", NAMES)
def test_what_was_redacted_cannot_be_sent_back_as_a_change(name):
    policy, router = load(name), Router(name)
    a, prod = policy.adapter, CASES[name]["prod"]
    copied = CASES[name]["config"].replace("to", MARK, 1)
    assert MARK in copied
    lab = next(router for router, label in policy.devices.items() if label == "lab")
    _, results = through(policy, router, [
        (policy.commit, {a.router: prod, a.config: copied, a.dry_run: True}),
        (policy.commit, {a.router: prod, a.config: copied, **CASES[name]["timer"]}),
        (policy.commit, {a.router: lab, a.config: copied})])
    for refused, text in results:       # a dry run, a commit, and on a lab router too
        assert refused and "(redacted-value)" in text and "not the value" in text
    assert router.calls == []
    assert {record["rule"] for record in audited("decision")} == {"redacted-value"}


@pytest.mark.parametrize("name", NAMES)
def test_a_commit_that_differs_is_recorded_without_the_secrets(name, monkeypatch):
    # The router's dry runs and its commit say different things here: an upstream that
    # does something else than it says. The dry run again before the commit would see
    # the router's new diff, so it is off to reach the commit.
    policy = dataclasses.replace(load(name), recheck_diff=False)
    router = Router(name, diff=CASES[name]["dry_run_reply"].split("Changes:\n", 1)[1])
    a, case = policy.adapter, CASES[name]
    session, _ = through(policy, router, [
        (policy.commit, change(policy, name, **{a.dry_run: True}))])
    router.diff = SHOWN[name]["lockout"]            # what the router then says it changed
    _, results = through(policy, router, [
        (policy.commit, change(policy, name, **case["timer"]))], session)
    refused, text = results[0]
    assert not refused and "is not what the dry run showed" in text and clean(text, name)
    (record,) = audited("commit-differs")
    assert MARK in record["committed"] and clean(on_disk(), name)


# The filters of a command tool: the proxy's own, on the redacted output.

OUTPUT = ("hostname xe1\nenable secret 9 $9$abcdefghij$KLMNOPQRSTUV\n"
          "username holddown privilege 15 secret 9 $9$abcdefghij$KLMNOPQRSTUV\n"
          "interface GigabitEthernet1\n description mgmt\ninterface GigabitEthernet2\n"
          " description to xe2\nsnmp-server community s3cr3tRO RO")
FILTERED = sorted(name for name in NAMES if pol.load(CASES[name]["policy"]).server.filters)


def filtered(name, output=OUTPUT, **asked):
    policy, router = load(name), Router(name, output=output, extra=FILTERS)
    a = policy.adapter
    _, results = through(policy, router, [(CASES[name]["command_tool"], {
        a.router: CASES[name]["prod"], a.command: "show running-config", **asked})])
    return router, results[0]


def test_the_servers_that_filter_are_the_ones_expected():
    assert FILTERED == ["eos", "ios", "iosxe", "iosxr", "srlinux"]
    assert not pol.load(CASES["junos"]["policy"]).server.filters


@pytest.mark.parametrize("name", FILTERED)
def test_a_filter_is_applied_by_the_proxy_after_the_redaction(name):
    router, (refused, text) = filtered(name, include="^interface|descr", exclude="mgmt")
    assert not refused
    assert text == "interface GigabitEthernet1\ninterface GigabitEthernet2\n description to xe2"
    # The upstream was asked for all of it: it never saw the pattern.
    ((_, sent),) = router.calls
    assert not set(sent) & set(FILTERS)
    for asked, left in (
            (dict(head=1), "hostname xe1"),
            (dict(tail=1), f"snmp-server community {MARK} RO"),
            (dict(include="secret", count=True), "Count: 2 lines"),
            (dict(include="secret", head=1), f"enable secret 9 {MARK}"),
            (dict(include="no such line"), "(no lines match)")):
        assert filtered(name, **asked)[1] == (False, left)


@pytest.mark.parametrize("name", FILTERED)
@pytest.mark.parametrize("guess, right", [
    (r"secret 9 \$9\$a", True), (r"secret 9 \$9\$b", False),
    (r"community s3", True), (r"community s4", False),
    (r"^enable secret 9 \$9\$abcdefghij\$KLMNOPQRSTUV$", True)])
def test_a_pattern_cannot_be_tried_on_a_secret(name, guess, right):
    """With the filter on the router or in the upstream, a guess that is right matches a
    line and one that is wrong does not: a secret is read out a character at a time. Here
    both guesses meet the redacted text, and get the same answer."""
    for asked in (dict(include=guess), dict(include=guess, count=True),
                  dict(exclude=guess, count=True)):
        _, answer = filtered(name, **asked)
        _, other = filtered(name, **{**asked, **{
            key: r"secret 9 \$9\$ZZZZ" for key in asked if key != "count"}})
        assert answer == other and clean(answer[1], "iosxe")
    assert right in (True, False)


@pytest.mark.parametrize("name", FILTERED)
@pytest.mark.parametrize("asked, problem", [
    (dict(include="("), "not a regular expression"), (dict(head=-1), "number of lines"),
    (dict(head=1, tail=1), "not both"), (dict(include="x" * 201), "longer than"),
    (dict(count="yes"), "true or false"), (dict(head="3"), "number of lines")])
def test_a_filter_that_cannot_be_read_is_refused_before_the_router_is_asked(name, asked,
                                                                           problem):
    router, (refused, text) = filtered(name, **asked)
    assert refused and "(bad-argument)" in text and problem in text
    assert router.calls == []


@pytest.mark.parametrize("name", ["iosxe", "iosxr", "eos"])
def test_a_batch_is_filtered_router_by_router(name):
    policy, router = load(name), Router(name, output=OUTPUT, extra=FILTERS)
    a = policy.adapter
    lab = next(router for router, label in policy.devices.items() if label == "lab")
    names = [CASES[name]["prod"], lab]
    _, results = through(policy, router, [("execute_command_batch", {
        a.routers: names, a.command: "show running-config", "include": "secret", "head": 1})])
    assert results[0] == (False, "\n\n".join(
        f"=== {one} ===\nenable secret 9 {MARK}" for one in names))
    assert not set(router.calls[0][1]) & set(FILTERS)


@pytest.mark.parametrize("name", FILTERED)
def test_an_error_of_the_router_is_not_filtered_away(name):
    _, (refused, text) = filtered(name, output="Error on xe1: timed out", include="bgp")
    assert not refused and text == "Error on xe1: timed out"


def test_structured_output_is_redacted_and_filtered_too():
    """An upstream with an output schema returns its text a second time, as structured
    content, and the agent's client reads that."""
    from mcp.server.fastmcp import FastMCP

    upstream_server = FastMCP("fake")
    seen = []

    @upstream_server.tool()
    def execute_command(router_name: str, command: str, include: str = "",
                        count: bool = False) -> str:
        seen.append(include)
        return OUTPUT

    @upstream_server.tool()
    def get_config(router_name: str) -> dict[str, Any]:
        return {"users": [{"name": "holddown", "secret": "$9$abcdefghij$KLMNOPQRSTUV"}],
                "snmp": {"community": [{"name": "s3cr3tRO"}]}, "text": OUTPUT}

    policy, session = load("iosxe"), Session()

    async def main():
        async with connect(upstream_server) as upstream:
            async with connect(proxy.build(upstream, policy, session)) as agent:
                await agent.list_tools()
                return [await agent.call_tool("execute_command", {
                            "router_name": "xe1", "command": "show running-config", **more})
                        for more in ({}, {"include": "community"})] + [
                            await agent.call_tool("get_config", {"router_name": "xe1"})]

    whole, cut, config = asyncio.run(main())
    assert seen == ["", ""]
    assert whole.structuredContent == {"result": whole.content[0].text}
    assert clean(whole.content[0].text, "iosxe") and whole.content[0].text.count(MARK) == 3
    assert cut.structuredContent == {"result": f"snmp-server community {MARK} RO"}
    assert cut.content[0].text == f"snmp-server community {MARK} RO"
    assert config.structuredContent["users"] == [{"name": "holddown", "secret": MARK}]
    assert config.structuredContent["snmp"] == {"community": [{"name": MARK}]}
    assert clean(json.dumps(config.structuredContent) + config.content[0].text, "iosxe")


def test_content_that_is_not_text_is_not_passed_on():
    policy, session = load("iosxe"), Session()
    server = Server("fake-upstream")

    @server.list_tools()
    async def list_tools():
        return [types.Tool(name="get_config", inputSchema={"type": "object", "properties": {
            "router_name": {}}})]

    @server.call_tool(validate_input=False)
    async def call_tool(name, args):
        return [types.TextContent(type="text", text="hostname xe1"),
                types.ImageContent(type="image", data="aGVsbG8=", mimeType="image/png")]

    async def main():
        async with connect(server) as upstream:
            async with connect(proxy.build(upstream, policy, session)) as agent:
                await agent.list_tools()
                return await agent.call_tool("get_config", {"router_name": "xe1"})

    result = asyncio.run(main())
    assert [block.type for block in result.content] == ["text"]


def test_whatever_is_written_to_the_audit_log_is_redacted():
    """A record can hold a router's own words: the note of a rollback that failed, say."""
    policy = load("iosxe")
    through(policy, Router("iosxe"), [])
    record = st.audit("rollback-failed", router="xe1",
                      note="Error on xe1: enable secret 9 $9$abcdefghij$KLMNOPQRSTUV rejected")
    assert record["note"] == f"Error on xe1: enable secret 9 {MARK} rejected"
    assert clean(audit(), "iosxe") and record["router"] == "xe1"


# Evidence and the validator: two more ways a router's text leaves Holddown.

def test_evidence_is_looked_for_in_the_redacted_output(tmp_path):
    policy = load("iosxe")
    router = Router("iosxe", output=OUTPUT)
    a = policy.adapter

    def cited(shows):
        return (policy.commit, {**change(policy, "iosxe", **{a.dry_run: True}),
                                "reason": "The login of the monitoring system fails on xe1, "
                                          "so its user is set again.",
                                "evidence": [{a.router: "xe1", "command": "show running-config",
                                              "shows": shows}]})
    session, results = through(policy, router, [
        cited("secret 9 $9$abcdefghij"), cited("username holddown")])
    # A guess at a secret is not found, right as it is; what is found is kept redacted.
    assert results[0][0] and "(evidence-not-found)" in results[0][1]
    assert not results[1][0]
    (plan,) = session.plans.values()
    assert plan.evidence[0]["lines"] == [f"username holddown privilege 15 secret 9 {MARK}"]
    assert clean(on_disk(), "iosxe")


def test_the_policys_validator_is_given_the_diff_without_the_secrets(tmp_path):
    out = tmp_path / "given.json"
    keep = f"import sys; open({str(out)!r}, 'w').write(sys.stdin.read())"
    policy = load("iosxe", reason_validator=(sys.executable, "-c", keep))
    a = policy.adapter
    _, results = through(policy, Router("iosxe"), [
        (policy.commit, {**change(policy, "iosxe", **{a.dry_run: True}),
                         "reason": "The BGP password to xe2 was changed on xe2 this morning, "
                                   "and the session is down until xe1 has the same one."})])
    assert not results[0][0]
    given = json.loads(out.read_text())
    assert given["diff"].count(MARK) == 2 and clean(out.read_text(), "iosxe")


def test_a_models_wording_of_the_impact_is_for_the_approver_only(tmp_path, monkeypatch):
    """With `impact_summary` in the policy the record of a new request holds the model's
    wording next to the analysis; the agent is told nothing of it, and a model that gives
    none leaves the request as it was."""
    import dataclasses

    from holddown import reword
    name, asked, words = NAMES[0], [], ["A MODEL'S WORDS."]
    sent = []
    monkeypatch.setattr(reword, "ask", lambda config, impact, more: (
        asked.append(impact) or sent.append(more)
        or ((words[0], "") if words[0] else ("", "no answer"))))
    policy = dataclasses.replace(load(name), reword=reword.Config(model="some-model"))
    a, case = policy.adapter, CASES[name]
    dry, timed = change(policy, name, **{a.dry_run: True}), change(policy, name, **case["timer"])
    session, results = through(policy, Router(name), [(policy.commit, dry), (policy.commit, timed)])
    assert results[1][0] and "(approval-required)" in results[1][1]
    assert not any(words[0] in text for _, text in results)
    (record,) = st.list_approvals()
    assert asked == [record["impact"]]                       # asked once
    # With the analysis goes what Holddown read from the diff, and not the diff.
    assert set(sent[0]) == {"findings", "effects", "topology"}
    assert sent[0]["findings"] == sorted(record["findings"])
    assert [one["router"] for one in sent[0]["effects"]] == [record["router"]]
    assert record["diff"] not in json.dumps(sent[0])
    assert record["impact_summary"] == {"model": "some-model", "text": words[0]}
    assert words[0] in cli.described(record)
    assert audited("impact-summary")[0]["characters"] == len(words[0])

    words[0] = ""
    session, results = through(policy, Router(name), [(policy.commit, dry), (policy.commit, timed)])
    assert results[1][0] and "(approval-required)" in results[1][1]
    assert sorted("impact_summary" in r for r in st.list_approvals()) == [False, True]
    assert audited("impact-summary")[-1].get("note") == "no answer"
