"""Telling a person: a few events go to a chat webhook, a command, or both.

The audit log records everything, and nobody reads it while it happens. The events here are
the ones where a rule was set aside or the router did something else than was agreed, so
that a person hears of them without having to ask.

    notify:
      webhook: https://hooks.example.com/...        # gets {"text": "..."} as JSON
      command: [/usr/local/bin/holddown-notify]     # gets the event as JSON on stdin
      events: [break-glass, approval-requested]     # see ALWAYS
      approval_detail: true                         # see below

A message says what happened, where, and to which change. It carries no configuration and
no diff: those stay in the audit log and the approval record. The one exception is asked
for with `approval_detail`: an `approval-requested` message then ends with what
`holddown show` prints for the request, the diff included, so that the approver can read
the change where the message arrives. That sends router configuration to whoever runs the
chat service.
"""
import asyncio
import json
import urllib.request
from dataclasses import dataclass

# A change that was sent to a router and did not end confirmed. A person is always told of
# these where there is a `notify` section, whatever its `events` lists.
ALWAYS = ("change-failed", "router-unreachable", "commit-differs", "not-rolled-back",
          "change-set-split", "change-set-stopped", "rolled-back-early",
          "source-write-failed", "reservation-kept")
EVENTS = ("break-glass", *ALWAYS, "approval-requested", "approval-given", "approval-denied")
DEFAULT = ("break-glass", *ALWAYS)
TIMEOUT = 10        # seconds a webhook or a command gets
DETAIL = 3000       # characters of an approval request's description a message carries

# The first line of an approval request, in Slack and in `holddown show` alike.
WAITING = "Holddown: a change waits for approval"


def _plain(value, limit=200):
    """A value from an audit record as it can go into a message: one line of printable
    text. Router names, user names and reasons come from agents and people."""
    text = " ".join("".join(c if c.isprintable() else " " for c in str(value)).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _origin(record):
    """The approval and the reason a failed change goes back to, as the end of a message."""
    parts = []
    if record.get("request"):
        by = f", approved by {_plain(record['approver'])}" if record.get("approver") else ""
        parts.append(f"Request {_plain(record['request'])}{by}.")
    if record.get("reason"):
        parts.append(f'The agent\'s reason: "{_plain(record["reason"], 300)}"')
    return "\n" + " ".join(parts) if parts else ""


def notice(record):
    """(name, text) for an audit record that a person should hear of, else None."""
    found = _notice(record)
    if found and record.get("network"):
        found = found[0], found[1].replace(
            "Holddown: ", f"Holddown, network {_plain(record['network'])}: ", 1)
    if found and found[0] in ALWAYS:
        return found[0], found[1] + _origin(record)
    return found


def _notice(record):
    event, get = record.get("event"), lambda key: _plain(record.get(key, "?"))
    # The commit's owner where the record names one: after a timer, the proxy that looks
    # at the router is not always the one that made the commit.
    owner = record.get("owner", record.get("user"))
    whose = f" by {_plain(owner)}'s agent" if owner else ""
    if event == "break-glass":
        return "break-glass", (
            f"Holddown: break-glass on {get('router')}. {get('approver')} approved a change "
            f"of their own agent alone (request {get('request')}, change {get('hash')}). "
            f"Reason given: {get('reason')}")
    if event == "commit-differs":
        end = ("It is not confirmed and rolls back at its timer."
               if record.get("timer") else "It was committed without a timer and stays.")
        return "commit-differs", (
            f"Holddown: a commit on {get('router')}{whose} changed something else than its "
            f"dry run showed ({get('note')}; change {get('hash')}). {end}")
    if event == "commit-failed" and record.get("state") == "not-applied":
        if record.get("change_set"):        # change-set-stopped tells of it
            return None
        return "change-failed", (
            f"Holddown: {get('router')}: change failed at its commit, and nothing was changed "
            f"on the router (change {get('hash')}{whose}). `holddown log` has what the "
            f"router's server said.")
    if event == "router-unreachable":
        left = record.get("left") or 0
        end = (f"The router rolls the change back by itself in {_plain(left)} seconds if it "
               f"is not confirmed by then" if left else "Its timer has run out")
        if record.get("failed") == "commit":
            end = "The change may or may not be on the router"
        return "router-unreachable", (
            f"Holddown: {get('router')}: cannot be reached {get('when')} of a change that is "
            f"not confirmed (change {get('hash')}{whose}). {end}. Holddown looks at it "
            f"again after that and tells you how it ended.")
    if event == "change-set-failed":
        return None if record.get("told") else ("change-failed", (
            f"Holddown: {get('router')}: change set failed and is off the routers again "
            f"(change set {get('change_set')}{whose}). It was not confirmed. Why: "
            f"{_plain(record.get('why', '?'), 400)}."))
    if event == "timer-expired" and record.get("state") == "rolled-back":
        if record.get("told") or record.get("change_set"):      # a set is told of as one
            return None
        if record.get("failed") == "commit":
            return "change-failed", (
                f"Holddown: {get('router')}: change failed, its commit ended in an error "
                f"(change {get('hash')}{whose}). Holddown looked at the router since: the "
                f"change is not on it.")
        return "change-failed", (
            f"Holddown: {get('router')}: change failed and was rolled back (change "
            f"{get('hash')}{whose}). It was not confirmed before its timer ran out. Why: "
            f"{_plain(record.get('why', '?'), 400)}.")
    if event == "timer-expired" and record.get("state") == "still-in-place" \
            and record.get("failed"):
        if record["failed"] == "commit":
            return "not-rolled-back", (
                f"Holddown: the commit of a change on {get('router')}{whose} ended in an "
                f"error, but the change is on the router and stays (change {get('hash')}). "
                f"Nobody checked or confirmed it, and it may not be saved to the startup "
                f"configuration.")
        return "not-rolled-back", (
            f"Holddown: an unconfirmed change on {get('router')}{whose} outlived its timer "
            f"and was not rolled back (change {get('hash')}). Its confirm ended in an error "
            f"and may have gone through in part: the change stays, and may not be saved to "
            f"the startup configuration.")
    if event == "timer-expired" and record.get("state") == "still-in-place":
        return "not-rolled-back", (
            f"Holddown: an unconfirmed change on {get('router')}{whose} outlived its timer "
            f"and was not rolled back (change {get('hash')}). Something else made it "
            f"permanent, or the router's software release does not undo such a change. It "
            f"is there without the check and the confirm.")
    if (event == "timer-expired" and record.get("state") == "unclear"
            and record.get("failed") == "commit"):
        return "not-rolled-back", (
            f"Holddown: the commit of a change on {get('router')}{whose} ended in an error, "
            f"and Holddown could not tell whether the change is on the router "
            f"({get('note')}; change {get('hash')}).")
    if event == "timer-expired" and record.get("state") == "unclear":
        return "not-rolled-back", (
            f"Holddown: the timer of an unconfirmed change on {get('router')}{whose} ran "
            f"out, and Holddown could not tell whether it was rolled back ({get('note')}; "
            f"change {get('hash')}).")
    if event == "change-set-split":
        kept = ", ".join(_plain(router) for router in record.get("confirmed") or ()) or "none"
        return "change-set-split", (
            f"Holddown: change set {get('change_set')}{whose} is split. Confirmed and "
            f"staying: {kept}. Not confirmed, and rolling back at their timers unless a "
            f"second try confirms them: {get('router')}. The routers do not hold one "
            f"consistent change.")
    if event == "source-write-failed":
        what = (f"change set {get('change_set')}{whose} is confirmed on {get('router')}, and "
                if record.get("change_set") else f"an approved change of the record{whose} "
                                                 f"was not made: ")
        return "source-write-failed", (
            f"Holddown: {what}{get('source')} was not updated: {get('item')} "
            f"({_plain(record.get('note', '?'), 400)}). The network and the record differ: "
            f"look at it there and set it by hand.")
    if event == "reservation-kept":
        items = "; ".join(_plain(item) for item in record.get("items") or ())
        return "reservation-kept", (
            f"Holddown: reservation {get('reservation')} in {get('source')} was neither made "
            f"active nor given back in full ({_plain(record.get('note', '?'), 400)}): "
            f"{items}. Look at it there and set it by hand.")
    if event == "change-set-stopped":
        done = ", ".join(_plain(router) for router in record.get("committed") or ()) or "none"
        return "change-set-stopped", (
            f"Holddown: the commit of change set {get('change_set')}{whose} stopped at "
            f"{get('router')} ({get('note')}). Committed before it, not confirmed and "
            f"rolling back at their timers: {done}.")
    if event == "rolled-back-now":
        return "rolled-back-early", (
            f"Holddown: the unconfirmed change on {get('router')}{whose} was rolled back "
            f"before its timer (change {get('hash')}): the checks it is held to did not "
            f"pass in the time they had ({get('why')}).")
    if event == "change-set-rolled-back":
        done = ", ".join(_plain(router) for router in record.get("rolled_back") or ()) or "none"
        failed = ", ".join(_plain(router) for router in record.get("failed") or ())
        left = f" Not rolled back, and left to their timers: {failed}." if failed else ""
        return "rolled-back-early", (
            f"Holddown: change set {get('change_set')}{whose} was rolled back before its "
            f"timers: the checks it is held to did not pass in the time they had "
            f"({get('why')}). Rolled back: {done}.{left}")
    if event == "approval-requested":
        return "approval-requested", (
            f"Holddown: a change{whose} waits for approval. "
            + (f"For change request {get('change')}. " if record.get("change") else "")
            + (f"The agent's reason: {_plain(record['reason'], 400)} "
               if record.get("reason") else "")
            + (f"Its summary: {_plain(record['summary'], 400)} "
               if record.get("summary") else "")
            + f"See it with `holddown show {get('request')}`.")
    if event == "approval" and record.get("status") in ("approved", "denied"):
        given = record["status"] == "approved"
        asked = record.get("requester")
        return ("approval-given" if given else "approval-denied"), (
            f"Holddown: request {get('request')} for a change on {get('router')}"
            + (f" by {_plain(asked)}'s agent" if asked else "")
            + f" was {record['status']} by {get('approver')}"
            + (" in Slack" if record.get("via") == "slack" else "")
            + (f", alone: {get('alone')}" if record.get("alone") else "")
            + (". The agent can commit it now, once." if given else "."))
    return None


def announce(notifier, record, audit):
    """Send what `record` calls for from a program that is not the proxy (`holddown
    approve`, the Slack service), and write to the audit log how that went."""
    if notifier is None:
        return
    sent = asyncio.run(notifier.send(record))
    if sent:
        name, errors = sent
        audit("notify-failed" if errors else "notified", notice=name,
              router=record.get("router"), **({"note": "; ".join(errors)} if errors else {}))


def block(detail, request=""):
    """An approval request's description as the end of a message: a code block, cut to
    DETAIL characters. The text is the router's and the agent's, so nothing in it may end
    the block or be read by the chat service as a mention."""
    text = "".join(c if c.isprintable() or c == "\n" else " " for c in detail).strip()
    text = text.replace("```", "'''").replace("<!", "< !").replace("<@", "< @")
    if len(text) > DETAIL:
        text = (text[:DETAIL].rsplit("\n", 1)[0]
                + f"\n… cut here: `holddown show {request}` has all of it")
    return f"\n```\n{text}\n```"


@dataclass
class Notifier:
    webhook: str = ""
    command: tuple = ()
    events: tuple = DEFAULT
    detail: bool = False

    def _post(self, text):
        request = urllib.request.Request(
            self.webhook, json.dumps({"text": text}).encode(),
            {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=TIMEOUT) as reply:
            reply.read()

    async def _run(self, payload):
        process = await asyncio.create_subprocess_exec(
            *self.command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE)
        try:
            _, errors = await asyncio.wait_for(process.communicate(payload), TIMEOUT)
        except TimeoutError:
            process.kill()
            raise
        if process.returncode:
            raise RuntimeError(f"exit {process.returncode}: {_plain(errors.decode())}")

    async def send(self, record, detail=""):
        """Send what `record` calls for. Returns None when it calls for nothing, else
        (name, errors): one error per channel that failed. Never raises: a message that
        cannot be sent must not stop the proxy. `detail` is the description of an approval
        request, which the message ends with when the policy asks for it."""
        found = notice(record)
        if not found or found[0] not in (*self.events, *ALWAYS):
            return None
        name, text = found
        if detail and self.detail and name == "approval-requested":
            text += block(detail, _plain(record.get("request", "")))
        errors = []
        if self.webhook:
            try:
                await asyncio.wait_for(asyncio.to_thread(self._post, text), TIMEOUT + 1)
            except Exception as error:          # noqa: BLE001
                # The error's own text, not the address: that can be a secret.
                errors.append(f"webhook: {type(error).__name__}: {_plain(error)}")
        if self.command:
            payload = json.dumps({**record, "event": name, "text": text}).encode()
            try:
                await self._run(payload)
            except Exception as error:          # noqa: BLE001
                errors.append(f"command: {type(error).__name__}: {_plain(error)}")
        return name, errors


def load(raw):
    """The Notifier a policy's `notify` section asks for, or None without one."""
    if not raw:
        return None
    webhook, command = raw.get("webhook") or "", raw.get("command") or ()
    if isinstance(command, str):
        raise SystemExit("holddown: notify.command is a list: the program and its "
                         "arguments. It is not run by a shell.")
    if webhook and not webhook.startswith(("https://", "http://")):
        raise SystemExit("holddown: notify.webhook must be an http or https address")
    if not webhook and not command:
        raise SystemExit("holddown: notify needs a webhook, a command, or both")
    events = tuple(raw.get("events") or DEFAULT)
    unknown = sorted(set(events) - set(EVENTS))
    if unknown:
        raise SystemExit(f"holddown: unknown notify event(s) {', '.join(unknown)} "
                         f"(known: {', '.join(EVENTS)})")
    if raw.get("approval_detail") not in (None, True, False):
        raise SystemExit("holddown: notify.approval_detail is true or false")
    return Notifier(webhook, tuple(str(part) for part in command), events,
                    bool(raw.get("approval_detail")))
