"""Approvals in Slack: `holddown slack` shows each request in a channel and takes the answer.

    approvals:
      slack:
        channel: C0123ABCD                       # where requests are shown
        approvers:                               # Slack member id: the approver's name
          U0123ABCD: alice
        signer: slack                            # the service's name in allowed_signers
        key: slack_approver_key                  # the SSH key it signs with
        app_token_file: slack_app_token          # xapp-…, opens the connection (Socket Mode)
        bot_token_file: slack_bot_token          # xoxb-…, posts and changes the messages
        # Or no token here at all: a proxy on this host that holds them and puts them in
        # (keyveil, for example), one address for each token.
        api: http://127.0.0.1:8787/slack-bot/api/
        app_api: http://127.0.0.1:8787/slack-app/api/

The service is one long-running program beside the proxies. It reads the approval requests
the proxies write, posts each with what `holddown show` prints and two buttons, and when a
listed person presses one it signs the answer with its own SSH key, in that person's name.
The proxy takes such an answer only from the key the policy names as the Slack signer and
only for a name the policy lists, so the rules for an answer (one use, four eyes, break
glass, the lapse) are the ones `holddown approve` is held to.

What changes is the proof. A signature made with `holddown approve` shows that the holder
of an approver's own key answered. One made here shows that Slack reported a press by
that member to this service. Whoever holds the service's key or its tokens can answer as
any listed approver.

It connects out to Slack (Socket Mode); nothing listens for connections.
"""
import os
import re
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import notify, signing
from . import state as st

MEMBER = re.compile(r"[UW][A-Z0-9]{4,}")
CHUNK = 2800        # characters of a description in one message: a block of text holds 3000
CHUNKS = 8          # messages a description may take; a longer one gets no buttons
ALONE = "holddown_alone"
SHORTEST = 10       # characters of a reason for approving alone


@dataclass
class Config:
    channel: str
    approvers: dict                 # Slack member id -> approver name
    signer: str = "slack"
    key: Path = Path("slack_approver_key")
    app_token_file: Path = Path("slack_app_token")
    bot_token_file: Path = Path("slack_bot_token")
    api: str = ""                   # where Slack's API is reached with the bot token
    app_api: str = ""               # ... and with the app token; empty is Slack itself

    def name(self, member):
        return self.approvers.get(member, "")

    def names(self):
        return set(self.approvers.values())


def load(raw, base):
    """The Config an `approvals: slack:` section asks for, or None without one. `base` is
    the folder of the policy file: paths that do not start at the root are under it."""
    if not raw:
        return None
    if not isinstance(raw, dict):
        raise SystemExit("holddown: approvals.slack is a section with a channel and approvers")
    channel, approvers = raw.get("channel"), raw.get("approvers")
    if not isinstance(channel, str) or not channel.strip():
        raise SystemExit("holddown: approvals.slack.channel is the id of the channel the "
                         "requests are shown in (for example C0123ABCD)")
    if not isinstance(approvers, dict) or not approvers:
        raise SystemExit("holddown: approvals.slack.approvers lists who may answer: "
                         "Slack member id, then the approver's name")
    people = {}
    for member, name in approvers.items():
        if not MEMBER.fullmatch(str(member)):
            raise SystemExit(f"holddown: approvals.slack.approvers: {member} is not a Slack "
                             f"member id (it looks like U0123ABCD; a display name can be "
                             f"changed by its owner)")
        if not isinstance(name, str) or not name.strip():
            raise SystemExit(f"holddown: approvals.slack.approvers: {member} has no name")
        people[str(member)] = name.strip()
    signer = raw.get("signer", "slack")
    if not isinstance(signer, str) or not signer.strip():
        raise SystemExit("holddown: approvals.slack.signer is the service's name in "
                         "allowed_signers")
    if signer.strip().lower() in {name.lower() for name in people.values()}:
        raise SystemExit(f"holddown: approvals.slack.signer ({signer}) is also the name of an "
                         f"approver. The service's key needs a name of its own.")

    def address(key):
        chosen = raw.get(key) or ""
        local = re.fullmatch(r"http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?/.*", str(chosen))
        if chosen and not (isinstance(chosen, str) and (chosen.startswith("https://") or local)):
            raise SystemExit(f"holddown: approvals.slack.{key} is an https address, or an "
                             f"http one on this host (a proxy that holds the token)")
        return chosen

    def path(key, default):
        chosen = Path(str(raw.get(key) or default)).expanduser()
        return chosen if chosen.is_absolute() else Path(base) / chosen
    return Config(channel.strip(), people, signer.strip(),
                  path("key", "slack_approver_key"),
                  path("app_token_file", "slack_app_token"),
                  path("bot_token_file", "slack_bot_token"),
                  address("api"), address("app_api"))


def answered_by(config, signer, behalf):
    """Whose answer a signature is, given who signed it and in whose name the record says:
    the name, or None if it does not count. The Slack service's key answers only in the
    name of a listed approver, and nobody else's key answers in another name."""
    slack = bool(config) and signer == config.signer
    if not behalf and not slack:
        return signer
    if slack and behalf in config.names():
        return behalf
    return None


def escape(text):
    """Text as Slack shows it literally: its three special characters, and nothing that
    ends a block of code."""
    text = "".join(c if c.isprintable() or c == "\n" else " " for c in str(text))
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace("```", "'''"))


def chunks(text, size=CHUNK):
    """`text` in pieces of whole lines, none longer than `size`."""
    out, piece = [], ""
    for line in text.splitlines():
        while len(line) > size:
            line, rest = line[:size], line[size:]
            out, piece = out + ([piece] if piece else []) + [line], ""
            line = rest
        if len(piece) + len(line) + 1 > size:
            out, piece = out + [piece], ""
        piece += ("\n" if piece else "") + line
    return out + ([piece] if piece else [])


def _text(words):
    return {"type": "mrkdwn", "text": words}


def _button(words, action, request, style, question):
    return {"type": "button", "text": {"type": "plain_text", "text": words},
            "action_id": action, "value": request, "style": style,
            "confirm": {"title": {"type": "plain_text", "text": f"{words}?"},
                        "text": {"type": "plain_text", "text": question},
                        "confirm": {"type": "plain_text", "text": words},
                        "deny": {"type": "plain_text", "text": "Back"}}}


class Desk:
    """The requests shown in the channel and the answers given there. `web` is Slack's Web
    API (a slack_sdk WebClient, or what stands in for one in a test), `describe`
    (cli.fields) turns an approval record into what `holddown show` prints, field by field."""

    def __init__(self, policy, web, describe, same_person, now=time.time):
        self.policy, self.config, self.web = policy, policy.slack, web
        self.describe, self.same_person, self.now = describe, same_person, now
        self.shown = self._read()           # request id -> {"ts": ..., "buttons": bool}
        self.failed = set()                 # request ids whose message could not be posted

    # What is in the channel is kept on disk: a restart does not post everything again.
    def _read(self):
        return st.kept("slack") or {}

    def _keep(self):
        st.keep("slack", self.shown)

    def _lapsed(self, record):
        return self.now() - record.get("requested_at", 0) > self.policy.approval_ttl

    def _blocks(self, record, piece, state=""):
        rid, lapse = record.get("id", ""), int(record.get("requested_at", 0)
                                               + self.policy.approval_ttl)
        asked = record.get("requester")
        # The request id is the first field below: not repeated here.
        head = (f"*{notify.WAITING}*"
                + (f"\nasked by {escape(asked)}'s agent" if asked else ""))
        blocks = [{"type": "section", "text": _text(head)},
                  {"type": "section", "text": _text(piece)}]
        if state:
            return blocks + [{"type": "context", "elements": [_text(state)]}]
        return blocks + [
            {"type": "actions", "elements": [
                _button("Approve", "holddown_approve", rid, "primary",
                        "The agent may then commit this change, once."),
                _button("Deny", "holddown_deny", rid, "danger",
                        "The agent is told not to try this change again.")]},
            {"type": "context", "elements": [_text(
                f"Your answer is for the change as shown here and in the replies to this "
                f"message. It lapses at <!date^{lapse}^{{time}}|{lapse}>.")]}]

    def _pieces(self, record):
        """The description in pieces that each fit one block: the fields as text with
        their labels in bold (what the agent wrote set off as a quote), then the diff as
        code."""
        found, heading, diff = self.describe(record)
        lines = []
        for label, value, more in found:
            lines.append(f"*{escape(label)}:*" + (f" {escape(value)}" if value else ""))
            lines += [f">{escape(line)}" for line in more]
        lines.append(f"*{escape(heading)}:*")
        pieces = chunks("\n".join(lines)) + [f"```{piece}```"
                                             for piece in chunks(escape(diff), CHUNK - 6)]
        merged = pieces[:1]
        for piece in pieces[1:]:                # as few messages as will hold it
            if len(merged[-1]) + 1 + len(piece) <= CHUNK:
                merged[-1] += "\n" + piece
            else:
                merged.append(piece)
        return merged

    def _show(self, record):
        rid = record["id"]
        pieces = self._pieces(record) or [""]
        buttons = len(pieces) <= CHUNKS
        note = "" if buttons else (
            f"Too long to show here in full: read it with `holddown show {escape(rid)}` and "
            f"answer with `holddown approve {escape(rid)}`.")
        words = notify.WAITING
        posted = self.web.chat_postMessage(
            channel=self.config.channel, text=words,
            blocks=self._blocks(record, pieces[0], note))
        for piece in pieces[1:CHUNKS]:
            self.web.chat_postMessage(
                channel=self.config.channel, thread_ts=posted["ts"], text="the rest",
                blocks=[{"type": "section", "text": _text(piece)}])
        self.shown[rid] = {"ts": posted["ts"], "buttons": buttons}
        self._keep()
        st.audit("slack-shown", request=rid, router=record.get("router"), buttons=buttons)

    def _settle(self, record, state):
        """Take the buttons off a request's message and say how it ended."""
        rid = record["id"]
        where = self.shown.pop(rid, None)
        self._keep()
        if where:
            piece = (self._pieces(record) or [""])[0]
            self.web.chat_update(channel=self.config.channel, ts=where["ts"],
                                 text=f"Holddown: request {rid}: {state}",
                                 blocks=self._blocks(record, piece, escape(state)))

    def scan(self):
        """Show the requests that are new, and close the messages of those that ended
        somewhere else: answered with `holddown approve`, used, or lapsed."""
        for record in st.list_approvals():
            rid = record.get("id")
            if not rid:
                continue
            status, lapsed = record.get("status"), self._lapsed(record)
            try:
                if status == "pending" and not lapsed and rid not in self.shown:
                    self._show(record)
                    self.failed.discard(rid)
                elif rid in self.shown and (status != "pending" or lapsed):
                    self._settle(record, _ending(record) if status != "pending"
                                 else "lapsed without an answer")
            except Exception as error:      # noqa: BLE001
                if rid not in self.failed:
                    self.failed.add(rid)
                    st.audit("slack-failed", request=rid, note=_plain(error))
                    print(f"holddown slack: request {rid}: {_plain(error)}", file=sys.stderr)

    def answer(self, rid, member, status, alone=""):
        """Record `member`'s answer to request `rid`. Returns (done, what to tell them)."""
        name = self.config.name(member)
        if not name:
            st.audit("slack-refused", request=rid, slack_user=member,
                     note="not a listed approver")
            return False, "You are not listed as an approver in Holddown's policy."
        where = self.shown.get(rid)
        record = st.read_approval(rid) if where else None
        if not record or record.get("status") != "pending":
            return False, f"Request {rid} is not waiting for an answer any more."
        if not where.get("buttons"):
            return False, f"Request {rid} is answered with `holddown approve {rid}`."
        if self._lapsed(record):
            return False, (f"Request {rid} lapsed. The agent gets a new request when it "
                           f"tries again.")
        policy, asked = self.policy, record.get("requester", "")
        own = self.same_person(asked, name)
        alone = " ".join(alone.split())
        if alone and not (policy.four_eyes and policy.break_glass and own):
            return False, ("Approving alone is for your own agent's request, where the "
                           "policy allows it.")
        if (status == "approved" and (policy.four_eyes or record.get("four_eyes")) and own
                and not alone):
            return False, (f"This request came from {asked or 'an unnamed'}'s agent and you "
                           f"are {name}. This policy wants a second person to approve.")
        msg = signing.message(
            record["hash"], record.get("nonce", ""), status, record["router"], record["diff"],
            alone, record.get("reason", ""), record.get("evidence") or (),
            record.get("validator", ""), record.get("summary", ""),
            record.get("affected") or (), record.get("expected_down") or None, name,
            impact=record.get("impact") or None)
        try:
            signature = signing.sign(self.config.key, msg)
        except SystemExit as error:
            st.audit("slack-failed", request=rid, note=_plain(error))
            return False, ("Holddown's Slack service could not sign the answer. Tell "
                           "its operator.")
        if signing.verify(policy.allowed_signers, msg, signature) != self.config.signer:
            st.audit("slack-failed", request=rid,
                     note=f"the service's key is not {self.config.signer} in allowed_signers")
            return False, ("Holddown's Slack service is not an allowed signer under its "
                           "name in the policy. Tell its operator.")
        record.update(status=status, approver=name, signature=signature,
                      resolved_at=self.now(), on_behalf_of=name, via="slack",
                      slack_user=member)
        if alone:
            record["alone"] = alone
        st.write_approval(rid, record)
        notify.announce(policy.notify, st.audit(
            "approval", request=rid, hash=record["hash"][:8], router=record["router"],
            status=status, approver=name, requester=asked, via="slack",
            **{key: record[key] for key in ("network", "policy") if record.get(key)},
            slack_user=member, **({"alone": alone} if alone else {})), st.audit)
        self._settle(record, _ending(record))
        return True, ""

    def _tell(self, member, words):
        self.web.chat_postEphemeral(channel=self.config.channel, user=member, text=words)

    def heard(self, payload):
        """One interaction from Slack: a button, or the reason for approving alone."""
        member = (payload.get("user") or {}).get("id", "")
        if payload.get("type") == "view_submission":
            view = payload.get("view") or {}
            if view.get("callback_id") != ALONE:
                return
            values = (view.get("state") or {}).get("values") or {}
            reason = ((values.get("why") or {}).get("reason") or {}).get("value") or ""
            done, words = self.answer(view.get("private_metadata", ""), member, "approved",
                                      reason)
            if not done:
                self._tell(member, words)
            return
        if payload.get("type") != "block_actions":
            return
        action = (payload.get("actions") or [{}])[0]
        status = {"holddown_approve": "approved", "holddown_deny": "denied"}.get(
            action.get("action_id"))
        rid = str(action.get("value") or "")
        # A press counts only on the message this service posted for that request.
        where = self.shown.get(rid) or {}
        ts = ((payload.get("container") or {}).get("message_ts")
              or (payload.get("message") or {}).get("ts"))
        if not status or (payload.get("channel") or {}).get("id") != self.config.channel \
                or not where or where.get("ts") != ts:
            return
        name, record = self.config.name(member), st.read_approval(rid) or {}
        policy = self.policy
        if (status == "approved" and name and policy.four_eyes and policy.break_glass
                and record.get("status") == "pending"
                and self.same_person(record.get("requester", ""), name)):
            self.web.views_open(trigger_id=payload.get("trigger_id"), view=_alone(rid))
            return
        done, words = self.answer(rid, member, status)
        if not done:
            self._tell(member, words)


def _alone(rid):
    """The form a requester gets who approves their own agent's change: break-glass."""
    plain = lambda words: {"type": "plain_text", "text": words}     # noqa: E731
    return {
        "type": "modal", "callback_id": ALONE, "private_metadata": rid,
        "title": plain("Approve alone"), "submit": plain("Approve alone"),
        "close": plain("Back"),
        "blocks": [
            {"type": "section", "text": _text(
                f"Request `{rid}` came from your own agent, and this policy wants a second "
                f"person. If nobody else can approve and it cannot wait, say why. Your "
                f"reason goes to the audit log, and the people the policy names are told.")},
            {"type": "input", "block_id": "why", "label": plain("Why it cannot wait"),
             "element": {"type": "plain_text_input", "action_id": "reason",
                         "multiline": True, "min_length": SHORTEST}}]}


def _ending(record):
    who, status = record.get("approver") or "somebody", record.get("status")
    how = " in Slack" if record.get("via") == "slack" else " with holddown approve"
    alone = (f", alone, with the reason: {record['alone']}" if record.get("alone") else "")
    if status == "denied":
        return f"denied by {who}{how}"
    if status in ("approved", "used"):
        return f"approved by {who}{how}{alone}"
    return str(status)


def _plain(value, limit=300):
    text = " ".join("".join(c if c.isprintable() else " " for c in str(value)).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _token(path, variable, proxy=""):
    """The token from the environment or its file. With a proxy that puts the token in,
    there is none here, and what is sent in its place is not a secret."""
    value = os.environ.get(variable, "").strip()
    if value:
        return value
    try:
        value, why = Path(path).read_text().strip(), "the file is empty"
    except OSError as error:
        value, why = "", error.strerror
    if value:
        return value
    if proxy:
        return "held-by-the-proxy"
    raise SystemExit(f"holddown: no Slack token: set {variable} or write it to {path} "
                     f"({why})")


# What Slack's error codes mean for this setup, and what to do about them.
HINTS = {
    "invalid_auth": "the token is not one Slack knows: copy it again from the app's page",
    "not_authed": "no token reached Slack: check the token file, the variable or the proxy",
    "account_inactive": "the app was uninstalled or its token revoked: reinstall it",
    "token_revoked": "the token was revoked: reinstall the app and copy the new one",
    "not_allowed_token_type": "this is the other token: the bot token starts xoxb-, the "
                              "app-level token xapp-",
    "missing_scope": "the token lacks a scope: the bot needs chat:write, the app-level "
                     "token connections:write",
    "channel_not_found": "no channel with that id is visible to the bot: check the id (in "
                         "the channel's details, starting C), and invite the bot",
    "not_in_channel": "the bot is not in the channel: /invite @Holddown there",
    "is_archived": "the channel is archived",
}


def _why(error):
    """A Slack error as one line, with a hint where its code is a known one."""
    data = getattr(getattr(error, "response", None), "data", None)
    code = data.get("error", "") if isinstance(data, dict) else ""
    return f"{code}: {HINTS[code]}" if code in HINTS else _plain(error)


def check(policy, post=True):
    """`holddown slack --check`: whether the setup works, one step at a time, without
    connecting for good. The last step posts a test message to the channel. True when
    every step passed."""
    config, passed = policy.slack, True

    def say(ok, what, detail=""):
        nonlocal passed
        passed = passed and ok
        print(f"{'ok  ' if ok else 'FAIL'}  {what}" + (f": {detail}" if detail else ""))
        return ok

    if not say(config is not None, "the policy has an approvals: slack: section",
               "" if config else "add one (docs/approvals.md, Approving in Slack)"):
        return False
    try:
        from slack_sdk.web import WebClient
    except ImportError:
        return say(False, "slack_sdk is installed", "install holddown[slack]")
    say(True, "slack_sdk is installed")
    say(True, f"{len(config.approvers)} approver(s)", ", ".join(
        f"{name} ({member})" for member, name in config.approvers.items()))

    # The signing key, and that the proxy would take what it signs as the service's.
    signer_file = config.key
    if say(signer_file.is_file(), "the service's signing key", str(signer_file)):
        loose = signer_file.stat().st_mode & 0o077
        say(not loose, "only its owner can read the signing key",
            f"chmod 600 {signer_file}" if loose else "")
        msg = b"holddown slack --check"
        try:
            principal, failed = signing.verify(policy.allowed_signers, msg,
                                               signing.sign(signer_file, msg)), ""
        except SystemExit as error:
            principal, failed = None, str(error)
        say(principal == config.signer,
            f"allowed_signers lets it sign as {config.signer!r}",
            "" if principal == config.signer else
            failed or (f"it signs as {principal!r}" if principal else
                       f"run: holddown allow-signer {config.signer} {signer_file}.pub "
                       f"(the file is {policy.allowed_signers})"))
    folder = st.state_dir()
    say(os.access(folder, os.W_OK), "the approvals and the audit log can be written",
        str(folder))

    # The bot token: whose it is.
    try:
        web = WebClient(token=_token(config.bot_token_file, "HOLDDOWN_SLACK_BOT_TOKEN",
                                     config.api),
                        **({"base_url": config.api} if config.api else {}))
        me = web.auth_test()
    except SystemExit as error:
        return say(False, "the bot token", str(error).removeprefix("holddown: "))
    except Exception as error:      # noqa: BLE001
        return say(False, "the bot token", _why(error))
    say(True, "the bot token", f"bot {me.get('user')} in {me.get('team')}")

    # The app-level token: that Socket Mode would open. The address it gives is not used.
    try:
        token = _token(config.app_token_file, "HOLDDOWN_SLACK_APP_TOKEN", config.app_api)
        opener = WebClient(base_url=config.app_api) if config.app_api else WebClient()
        opener.apps_connections_open(app_token=token)
        say(True, "the app-level token opens a Socket Mode connection")
    except SystemExit as error:
        say(False, "the app-level token", str(error).removeprefix("holddown: "))
    except Exception as error:      # noqa: BLE001
        say(False, "the app-level token opens a Socket Mode connection",
            _why(error) + "; Socket Mode has to be on in the app's settings")

    if not post:
        return passed
    # With chat:write alone, posting is the one way to know the bot may write there.
    names = ", ".join(f"<@{member}>" for member in config.approvers)
    try:
        web.chat_postMessage(channel=config.channel, text=(
            f"Holddown: a test from `holddown slack --check`. Approval requests will appear "
            f"in this channel, and these members may answer them: {names}. If a name here "
            f"is not who you meant, its member id in the policy is wrong."))
        say(True, f"a test message was posted to {config.channel}",
            "check the names it shows")
    except Exception as error:      # noqa: BLE001
        say(False, f"a message can be posted to {config.channel}", _why(error))
    return passed


def run(policy, once=False):
    """`holddown slack`: connect to Slack and stay."""
    config = policy.slack
    if config is None:
        raise SystemExit("holddown: the policy has no approvals: slack: section")
    try:
        from slack_sdk.socket_mode import SocketModeClient
        from slack_sdk.socket_mode.response import SocketModeResponse
        from slack_sdk.web import WebClient
    except ImportError:
        raise SystemExit("holddown: approvals in Slack need the slack_sdk package: install "
                         "holddown[slack]") from None
    from . import cli
    from . import policy as pol
    if not config.key.is_file():
        raise SystemExit(f"holddown: the Slack service's signing key is not at {config.key}")
    web = WebClient(token=_token(config.bot_token_file, "HOLDDOWN_SLACK_BOT_TOKEN", config.api),
                    **({"base_url": config.api} if config.api else {}))
    try:
        me = web.auth_test()
    except Exception as error:      # noqa: BLE001
        raise SystemExit(f"holddown: Slack does not take the bot token: {_plain(error)}") \
            from None
    # With the state shared by several bastions, each may run this service and one of
    # them works: two would post every request twice.
    store, mine = st.shared(), None
    while store and mine is None:
        mine = store.hold("slack")
        if mine is None:
            if once:
                return
            print("holddown slack: the service of another bastion is at work; standing by",
                  file=sys.stderr)
            while mine is None:
                time.sleep(5)
                mine = store.hold("slack")
    desk, lock = Desk(policy, web, cli.fields, pol.same_person), threading.Lock()

    def heard(client, request):
        client.send_socket_mode_response(SocketModeResponse(envelope_id=request.envelope_id))
        if request.type != "interactive":
            return
        with lock:
            try:
                desk.heard(request.payload)
            except Exception as error:      # noqa: BLE001
                st.audit("slack-failed", note=_plain(error))
                print(f"holddown slack: {_plain(error)}", file=sys.stderr)

    # The connection is opened with the app token, by a call of its own; the connection
    # itself carries no token.
    opener = WebClient(base_url=config.app_api) if config.app_api else WebClient()
    client = SocketModeClient(
        app_token=_token(config.app_token_file, "HOLDDOWN_SLACK_APP_TOKEN", config.app_api),
        web_client=opener)
    client.socket_mode_request_listeners.append(heard)
    client.connect()
    st.audit("slack-started", channel=config.channel, bot=me.get("user"),
             approvers=sorted(config.names()))
    print(f"holddown slack: connected as {me.get('user')}; requests go to {config.channel}; "
          f"{len(config.approvers)} approver(s)", file=sys.stderr)
    try:
        while True:
            with lock:
                desk.scan()
            if once:
                return
            if mine is not None and not store.still(mine):
                # Its lock went with the connection, and another bastion may be at work.
                raise SystemExit("holddown slack: the state database is gone; stopping")
            time.sleep(2)
    finally:
        client.close()
