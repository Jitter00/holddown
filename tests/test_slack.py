"""Approvals in Slack: the service shows a request, a listed member presses a button, and
the proxy takes the answer as that approver's."""
import dataclasses
from pathlib import Path

import pytest
from test_signing import (  # noqa: F401  (lab is a fixture)
    BGP_DIFF,
    ask,
    keypair,
    lab,
    new_session,
    resolve,
    rid,
)

from holddown import cli, signing, slack
from holddown import policy as pol
from holddown import state as st

CHANNEL, ALICE, BOB, EVE = "C0HOLDDOWN", "U0ALICE", "U0BOB", "U0EVE"


class Web:
    """Slack's Web API as the service uses it: what was posted, changed, said and opened."""

    def __init__(self):
        self.posted, self.updated, self.told, self.opened = [], [], [], []

    def chat_postMessage(self, **message):
        self.posted.append(message)
        return {"ts": f"17000000.{len(self.posted):04d}"}

    def chat_update(self, **message):
        self.updated.append(message)

    def chat_postEphemeral(self, **message):
        self.told.append(message)

    def views_open(self, **form):
        self.opened.append(form)


@pytest.fixture
def desk(lab, tmp_path):
    """The lab with a Slack service: its key is the allowed signer `slack`, and alice and
    bob are listed as approvers. Returns (policy, desk, web)."""
    policy, _, mallory = lab
    key = keypair(tmp_path, "slack")
    with open(policy.allowed_signers, "a") as stream:
        stream.write(signing.signer_line("slack", Path(f"{key}.pub").read_text()))
    config = slack.Config(CHANNEL, {ALICE: "alice", BOB: "bob"}, "slack", key)
    policy = dataclasses.replace(policy, slack=config)
    web = Web()
    return policy, slack.Desk(policy, web, cli.fields, pol.same_person), web


def press(desk, web, request, member, action="holddown_approve", ts=None, channel=CHANNEL):
    desk.heard({"type": "block_actions", "user": {"id": member}, "channel": {"id": channel},
                "container": {"message_ts": ts or desk.shown.get(request, {}).get("ts")},
                "trigger_id": "T1", "actions": [{"action_id": action, "value": request}]})


def buttons(message):
    return [element["action_id"] for block in message["blocks"]
            if block["type"] == "actions" for element in block["elements"]]


def test_a_request_is_shown_once_with_what_holddown_show_prints(desk):
    policy, desk, web = desk
    session = new_session("carol")
    ask(policy, session)
    desk.scan()
    desk.scan()
    assert len(web.posted) == 1 and web.posted[0]["channel"] == CHANNEL
    shown = str(web.posted[0]["blocks"])
    assert rid(session) in shown and "neighbor 10.0.1.2" in shown and "carol" in shown
    assert "requested 0s ago" not in shown
    # The labels in bold; only the diff is code.
    text = web.posted[0]["blocks"][1]["text"]["text"]
    assert text.startswith(f"*Request:* {rid(session)}")
    head = web.posted[0]["blocks"][0]["text"]["text"]
    assert rid(session) not in head and "asked by carol's agent" in head
    # Production is the default and goes unsaid; the hash and the status are left out.
    assert text.startswith(f"*Request:* {rid(session)}\n*Router:* vsrx1\n")
    assert "*Change:*" not in text and "pending" not in text and "touched" not in text
    assert head.startswith("*Holddown: a change waits for approval*")
    assert "*Dry-run diff on vsrx1:*\n```[edit protocols bgp" in text
    assert buttons(web.posted[0]) == ["holddown_approve", "holddown_deny"]
    # A restart of the service does not show it again.
    again = slack.Desk(policy, web, cli.fields, pol.same_person)
    again.scan()
    assert len(web.posted) == 1


def test_a_listed_member_approves_and_the_proxy_takes_it_as_theirs(desk):
    policy, desk, web = desk
    session = new_session("carol")
    ask(policy, session)
    desk.scan()
    request = rid(session)
    press(desk, web, request, ALICE)
    record = st.read_approval(request)
    assert (record["status"], record["approver"], record["via"]) == ("approved", "alice", "slack")
    assert record["slack_user"] == ALICE and not web.told
    assert not buttons(web.updated[-1]) and "approved by alice in Slack" in str(web.updated[-1])
    verdict = ask(policy, session)
    assert (verdict.decision, verdict.rule, verdict.approver) == (
        "allow", "approved-by-human", "alice")
    # Used once: a second press finds nothing to answer.
    press(desk, web, request, BOB, ts="17000000.0001")
    assert st.read_approval(request)["status"] == "used"
    log = (st.state_dir() / "audit.jsonl").read_text()
    assert '"via": "slack"' in log and '"event": "slack-shown"' in log


def test_a_denial_in_slack_is_a_denial(desk):
    policy, desk, web = desk
    session = new_session("carol")
    ask(policy, session)
    desk.scan()
    press(desk, web, rid(session), BOB, "holddown_deny")
    verdict = ask(policy, session)
    assert (verdict.decision, verdict.rule) == ("deny", "denied-by-human")
    assert "bob denied" in verdict.reason and "denied by bob in Slack" in str(web.updated[-1])


def test_a_press_by_somebody_else_or_somewhere_else_does_not_count(desk):
    policy, desk, web = desk
    session = new_session("carol")
    ask(policy, session)
    desk.scan()
    request = rid(session)
    press(desk, web, request, EVE)
    assert "not listed" in web.told[-1]["text"] and web.told[-1]["user"] == EVE
    press(desk, web, request, ALICE, channel="C0OTHER")
    press(desk, web, request, ALICE, ts="17000000.9999")
    press(desk, web, "feedface", ALICE, ts="17000000.0001")
    press(desk, web, request, ALICE, "holddown_other")
    assert st.read_approval(request)["status"] == "pending" and not web.updated
    assert ask(policy, session).rule == "approval-required"
    assert '"event": "slack-refused"' in (st.state_dir() / "audit.jsonl").read_text()


def test_the_services_key_answers_only_in_a_listed_name(desk, lab):
    policy, desk, web = desk
    _, alice, _ = lab
    session = new_session("carol")
    ask(policy, session)
    request = rid(session)

    def forged(key, behalf):
        record = st.read_approval(rid(session))
        msg = signing.message(record["hash"], record["nonce"], "approved", record["router"],
                              record["diff"], behalf=behalf)
        record.update(status="approved", signature=signing.sign(key, msg))
        if behalf:
            record["on_behalf_of"] = behalf
        st.write_approval(record["id"], record)

    # The service's key as itself, for somebody the policy does not list, and a person's
    # key in another person's name: none is an answer.
    for key, behalf in ((desk.config.key, ""), (desk.config.key, "mallory"), (alice, "bob")):
        forged(key, behalf)
        assert ask(policy, session).rule == "approval-required"
    # A name put on the record after the signing is not what was signed.
    record = resolve(alice, session)
    st.write_approval(record["id"], {**record, "on_behalf_of": "bob"})
    assert ask(policy, session).rule == "approval-required"
    # Without the section in the policy, an answer from Slack is nobody's.
    forged(desk.config.key, "alice")
    assert ask(dataclasses.replace(policy, slack=None), session).rule == "approval-required"
    assert request != rid(session)


def test_four_eyes_holds_in_slack_and_break_glass_asks_for_a_reason(desk):
    policy, desk, web = desk
    policy = dataclasses.replace(policy, four_eyes=True)
    desk.policy = policy
    session = new_session("alice")
    ask(policy, session)
    desk.scan()
    request = rid(session)
    press(desk, web, request, ALICE)
    assert "second person" in web.told[-1]["text"] and not web.opened
    assert st.read_approval(request)["status"] == "pending"

    # With break_glass the requester is asked why, and the reason is signed.
    policy = dataclasses.replace(policy, break_glass=True)
    desk.policy = policy
    press(desk, web, request, ALICE)
    form = web.opened[-1]["view"]
    assert form["callback_id"] == slack.ALONE and form["private_metadata"] == request
    assert st.read_approval(request)["status"] == "pending"

    def submit(member, reason):
        desk.heard({"type": "view_submission", "user": {"id": member}, "view": {
            "callback_id": slack.ALONE, "private_metadata": request,
            "state": {"values": {"why": {"reason": {"value": reason}}}}}})

    submit(BOB, "nobody else on call")          # bob is the second person: not alone
    assert "your own agent" in web.told[-1]["text"]
    submit(ALICE, "nobody else on call")
    assert st.read_approval(request)["alone"] == "nobody else on call"
    verdict = ask(policy, session)
    assert (verdict.rule, verdict.approver) == ("approved-break-glass", "alice!break-glass")
    assert "alone, with the reason: nobody else on call" in str(web.updated[-1])


def test_the_second_person_just_approves_under_four_eyes(desk):
    policy, desk, web = desk
    policy = dataclasses.replace(policy, four_eyes=True, break_glass=True)
    desk.policy = policy
    session = new_session("alice")
    ask(policy, session)
    desk.scan()
    press(desk, web, rid(session), BOB)
    assert not web.opened and ask(policy, session).approver == "bob"


def test_a_request_answered_or_lapsed_elsewhere_loses_its_buttons(desk, lab):
    policy, desk, web = desk
    _, alice, _ = lab
    first, second = new_session("carol"), new_session("dave")
    ask(policy, first)
    desk.scan()
    resolve(alice, first)                       # with `holddown approve`
    desk.scan()
    assert "holddown approve" in str(web.updated[-1]) and not buttons(web.updated[-1])
    press(desk, web, rid(first), BOB, ts="17000000.0001")
    assert st.read_approval(rid(first))["status"] == "approved"

    ask(policy, second)
    desk.scan()
    desk.now = lambda: st.read_approval(rid(second))["requested_at"] + policy.approval_ttl + 1
    press(desk, web, rid(second), ALICE)
    assert "lapsed" in web.told[-1]["text"]
    desk.scan()
    assert "lapsed without an answer" in str(web.updated[-1]) and not desk.shown


def test_a_long_change_goes_on_in_replies_and_a_longer_one_has_no_buttons(desk):
    policy, desk, web = desk
    session = new_session("carol")
    ask(policy, session)
    record = st.read_approval(rid(session))
    lines = "\n".join(f"+   description <!channel> & line {n};" for n in range(150))
    st.write_approval(record["id"], {**record, "diff": lines})
    desk.scan()
    assert len(web.posted) > 1 and buttons(web.posted[0])
    assert all(message["thread_ts"] == "17000000.0001" for message in web.posted[1:])
    shown = "".join(str(message["blocks"]) for message in web.posted)
    assert "line 149;" in shown and "<!channel>" not in shown and "&lt;!channel&gt; &amp;" in shown
    assert all(len(block["text"]["text"]) <= 3000 for message in web.posted
               for block in message["blocks"] if block["type"] == "section")

    web.posted.clear()
    desk.shown.clear()
    st.write_approval(record["id"], {**record, "diff": lines * 20})
    desk.scan()
    assert not buttons(web.posted[0]) and "holddown approve" in str(web.posted[0]["blocks"])
    assert len(web.posted) == slack.CHUNKS
    press(desk, web, record["id"], ALICE)
    assert "holddown approve" in web.told[-1]["text"]
    assert st.read_approval(record["id"])["status"] == "pending"


def test_holddown_approve_does_not_take_the_services_key(desk, monkeypatch, capsys):
    import argparse
    policy, desk, web = desk
    session = new_session("carol")
    ask(policy, session)
    monkeypatch.setattr(pol, "load", lambda: policy)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    with pytest.raises(SystemExit, match="key of the Slack service"):
        cli.cmd_approve(argparse.Namespace(hash=rid(session), key=str(desk.config.key),
                                           alone=None))
    assert st.read_approval(rid(session))["status"] == "pending"


@pytest.mark.parametrize("raw,complaint", [
    ({"approvers": {ALICE: "alice"}}, "channel"),
    ({"channel": CHANNEL}, "lists who may answer"),
    ({"channel": CHANNEL, "approvers": {"alice": "alice"}}, "not a Slack member id"),
    ({"channel": CHANNEL, "approvers": {ALICE: ""}}, "has no name"),
    ({"channel": CHANNEL, "approvers": {ALICE: "Slack"}}, "name of its own"),
    ({"channel": CHANNEL, "approvers": {ALICE: "alice"}, "api": "http://proxy.example/api/"},
     "on this host"),
    ("C0HOLDDOWN", "is a section"),
])
def test_a_slack_section_that_cannot_work_stops_the_policy(raw, complaint, tmp_path):
    with pytest.raises(SystemExit, match=complaint):
        slack.load(raw, tmp_path)


def test_a_slack_section_names_its_files_beside_the_policy(tmp_path):
    assert slack.load(None, tmp_path) is None
    config = slack.load({"channel": CHANNEL, "approvers": {ALICE: "alice"},
                         "bot_token_file": "/run/holddown/bot"}, tmp_path)
    assert config.key == tmp_path / "slack_approver_key" and config.signer == "slack"
    assert config.bot_token_file == Path("/run/holddown/bot")
    assert BGP_DIFF and config.name(ALICE) == "alice" and config.name(EVE) == ""
    held = slack.load({"channel": CHANNEL, "approvers": {ALICE: "alice"},
                       "api": "http://127.0.0.1:8787/slack-bot/api/",
                       "app_api": "https://proxy.example/slack-app/api/"}, tmp_path)
    assert held.api.startswith("http://127.0.0.1") and held.app_api.startswith("https://")
    # A token a proxy puts in is not looked for here.
    missing = tmp_path / "none"
    assert slack._token(missing, "HOLDDOWN_NO_SUCH_TOKEN", held.api) == "held-by-the-proxy"
    with pytest.raises(SystemExit, match="no Slack token"):
        slack._token(tmp_path / "none", "HOLDDOWN_NO_SUCH_TOKEN")
    # The bastion's installer leaves an empty file in place for each token.
    empty = tmp_path / "empty"
    empty.write_text("\n")
    with pytest.raises(SystemExit, match="the file is empty"):
        slack._token(empty, "HOLDDOWN_NO_SUCH_TOKEN")


def test_the_labs_slack_policy_is_its_policy_with_a_slack_section():
    import yaml
    lab = Path(__file__).parent.parent / "lab" / "srlinux"
    plain = yaml.safe_load((lab / "policy.yaml").read_text())
    with_slack = yaml.safe_load((lab / "policy.slack.yaml").read_text())
    section = with_slack["approvals"].pop("slack")
    assert with_slack == plain
    assert slack.load(section, lab).channel


# holddown slack --check

class Refused(Exception):
    """A Slack API error as slack_sdk raises one: the code is in its response's data."""

    def __init__(self, code):
        super().__init__(f"The request to the Slack API failed. {code}")
        self.response = type("Response", (), {"data": {"error": code}})()


def checked(desk, monkeypatch, capsys, tmp_path, fails=None):
    """Run the check against a stand-in for Slack whose calls fail as `fails` says
    ({method: error code}). Returns (whether it passed, what it printed, what was posted)."""
    policy, _, _ = desk
    posted, fails = [], fails or {}

    class Client:
        def __init__(self, token=None, base_url=None):
            pass

        def _maybe(self, method):
            if method in fails:
                raise Refused(fails[method])

        def auth_test(self):
            self._maybe("auth_test")
            return {"user": "holddown", "team": "lab"}

        def apps_connections_open(self, app_token):
            self._maybe("apps_connections_open")

        def chat_postMessage(self, **message):
            self._maybe("chat_postMessage")
            posted.append(message)

    import slack_sdk.web
    monkeypatch.setattr(slack_sdk.web, "WebClient", Client)
    monkeypatch.setenv("HOLDDOWN_SLACK_BOT_TOKEN", "xoxb-test")
    monkeypatch.setenv("HOLDDOWN_SLACK_APP_TOKEN", "xapp-test")
    st.state_dir().mkdir(parents=True, exist_ok=True)
    ok = slack.check(policy)
    return ok, capsys.readouterr().out, posted


def test_a_setup_that_works_passes_every_step_and_posts_a_test(desk, monkeypatch, capsys,
                                                               tmp_path):
    pytest.importorskip("slack_sdk")
    ok, out, posted = checked(desk, monkeypatch, capsys, tmp_path)
    assert ok and "FAIL" not in out
    assert "lets it sign as 'slack'" in out and "bot holddown in lab" in out
    (message,) = posted
    assert message["channel"] == CHANNEL and f"<@{ALICE}>" in message["text"]


@pytest.mark.parametrize("fails, said", [
    ({"chat_postMessage": "not_in_channel"}, "/invite @Holddown"),
    ({"chat_postMessage": "channel_not_found"}, "check the id"),
    ({"apps_connections_open": "invalid_auth"}, "Socket Mode has to be on"),
    ({"auth_test": "not_allowed_token_type"}, "the bot token starts xoxb-"),
])
def test_a_failing_step_says_what_to_do(desk, monkeypatch, capsys, tmp_path, fails, said):
    pytest.importorskip("slack_sdk")
    ok, out, _ = checked(desk, monkeypatch, capsys, tmp_path, fails)
    assert not ok and "FAIL" in out and said in out


def test_a_signing_key_the_proxy_does_not_know_fails(desk, monkeypatch, capsys, tmp_path):
    pytest.importorskip("slack_sdk")
    policy, web_desk, web = desk
    other = keypair(tmp_path, "unlisted")
    policy = dataclasses.replace(policy, slack=dataclasses.replace(policy.slack, key=other))
    ok, out, _ = checked((policy, web_desk, web), monkeypatch, capsys, tmp_path)
    assert not ok and "run: holddown allow-signer slack" in out
