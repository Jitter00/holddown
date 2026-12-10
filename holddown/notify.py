"""Telling a person: a few events go to a chat webhook, a command, or both.

The audit log records everything, and nobody reads it while it happens. The events here are
the ones where a rule was set aside or the router did something else than was agreed, so
that a person hears of them without having to ask.

    notify:
      webhook: https://hooks.example.com/...        # gets {"text": "..."} as JSON
      command: [/usr/local/bin/holddown-notify]     # gets the event as JSON on stdin
      events: [break-glass, commit-differs, not-rolled-back, change-set-split]

A message says what happened, where, and to which change. It carries no configuration and
no diff: those stay in the audit log and the approval record.
"""
import asyncio
import json
import urllib.request
from dataclasses import dataclass

EVENTS = ("break-glass", "commit-differs", "not-rolled-back", "change-set-split",
          "change-set-stopped", "rolled-back-early", "approval-requested")
DEFAULT = EVENTS[:6]
TIMEOUT = 10        # seconds a webhook or a command gets


def _plain(value, limit=200):
    """A value from an audit record as it can go into a message: one line of printable
    text. Router names, user names and reasons come from agents and people."""
    text = " ".join("".join(c if c.isprintable() else " " for c in str(value)).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def notice(record):
    """(name, text) for an audit record that a person should hear of, else None."""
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
    if event == "timer-expired" and record.get("state") == "still-in-place":
        return "not-rolled-back", (
            f"Holddown: an unconfirmed change on {get('router')}{whose} outlived its timer "
            f"and was not rolled back (change {get('hash')}). Something else made it "
            f"permanent, without the check and the confirm.")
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
            f"Holddown: a change on {get('router')}{whose} waits for an approval. "
            + (f"For change request {get('change')}. " if record.get("change") else "")
            + (f"The agent's reason: {_plain(record['reason'], 400)} "
               if record.get("reason") else "")
            + (f"Its summary: {_plain(record['summary'], 400)} "
               if record.get("summary") else "")
            + f"See it with `holddown show {get('request')}`.")
    return None


@dataclass
class Notifier:
    webhook: str = ""
    command: tuple = ()
    events: tuple = DEFAULT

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

    async def send(self, record):
        """Send what `record` calls for. Returns None when it calls for nothing, else
        (name, errors): one error per channel that failed. Never raises: a message that
        cannot be sent must not stop the proxy."""
        found = notice(record)
        if not found or found[0] not in self.events:
            return None
        name, text = found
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
    return Notifier(webhook, tuple(str(part) for part in command), events)
