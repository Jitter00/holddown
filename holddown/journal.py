"""The journal: how each change ended, written to the router's page in NetBox or Nautobot.

    journal:
      source: netbox                            # default: the inventory's source
      env_file: ~/.config/holddown/journal.env  # NETBOX_URL=... and NETBOX_TOKEN=...

NetBox gets a journal entry (the device's Journal tab), Nautobot, which has no journal, a
note (its Notes tab). Nothing of the device itself is changed. Holddown writes the entry
from its audit record: the agent has no say in when, and only its reason is in it, marked
as its words. An entry has no configuration and no diff.

Holddown never reads an entry back, so what is in the journal decides nothing. The token is
one of its own that may view devices and add entries, not the inventory's, which stays
read-only. An entry that cannot be written changes nothing about the change: the audit log
says `journal-failed`, and it is not tried again.
"""
import asyncio
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from .inventory import NAMES, Inventory

TIMEOUT = 10        # seconds one request to the source gets
# NetBox's kinds of entry, by how the change ended.
GOOD, ROLLED_BACK, BAD = "success", "warning", "danger"
# Both tools render an entry as Markdown, and the reason in it is an agent's: nothing of it
# may become a link, an image or a heading.
MARKUP = re.compile(r"([\\`*_\[\]<>!#|~])")


def _plain(value, limit=400):
    """A value from a record as one line of text that Markdown shows as it is."""
    text = " ".join("".join(c if c.isprintable() else " " for c in str(value)).split())
    text = text if len(text) <= limit else text[:limit - 1] + "…"
    return MARKUP.sub(r"\\\1", text)


def _ended(record):
    """(kind, what happened) for an audit record that ends a change, else None."""
    event, state = record.get("event"), record.get("state")
    why = f": {_plain(record['why'])}" if record.get("why") else ""
    if event == "confirmed":
        return GOOD, "change confirmed"
    if event == "committed" and record.get("permanent"):
        return GOOD, "change committed, without a rollback timer"
    if event == "commit-differs" and not record.get("timer"):
        return BAD, "the commit changed something else than its dry run showed, and it stays"
    if event == "commit-failed" and state == "not-applied":
        return BAD, "change failed at its commit, nothing was changed"
    if event == "rolled-back-now":
        return ROLLED_BACK, f"change rolled back before its timer{why}"
    if event == "timer-expired" and state == "rolled-back":
        if record.get("failed") == "commit":
            return ROLLED_BACK, ("change failed, its commit ended in an error and it is not "
                                 "on the router")
        return ROLLED_BACK, f"change rolled back, not confirmed in time{why}"
    if event == "timer-expired" and state == "still-in-place":
        return BAD, "change not confirmed, but still on the router after its timer"
    if event == "timer-expired":
        return BAD, ("change not confirmed, and Holddown could not tell whether it was "
                     "rolled back")
    return None


def entry(record):
    """(kind, text) of the journal entry an audit record calls for, else None."""
    found = _ended(record)
    if not found or not record.get("router"):
        return None
    kind, what = found
    parts = [f"**Holddown: {what}.**"]
    ids = [f"{name} {_plain(record[field])}" for name, field in
           (("change", "hash"), ("change set", "change_set")) if record.get(field)]
    if ids:
        parts.append(", ".join(ids).capitalize() + ".")
    owner = record.get("owner") or record.get("user")
    if owner:
        parts.append(f"Made by {_plain(owner)}'s agent.")
    if record.get("approver"):
        parts.append(f"Approved by {_plain(record['approver'])}"
                     + (f" (request {_plain(record['request'])})" if record.get("request")
                        else "") + ".")
    text = " ".join(parts)
    if record.get("reason"):
        text += f"\n\nThe agent's reason: \"{_plain(record['reason'])}\""
    return kind, text


@dataclass
class Journal:
    source: str
    settings: dict

    def _call(self, path, body=None):
        """One request to the source's REST API. An entry has to be answered with 201: a
        redirect turns a POST into a GET, which succeeds and writes nothing."""
        env = Inventory(self.settings).environment()
        name = self.source.upper()
        url, token = env.get(f"{name}_URL"), env.get(f"{name}_TOKEN")
        if not url or not token:
            raise RuntimeError(f"{name}_URL and {name}_TOKEN are not set (see env_file)")
        verify = str(env.get(f"{name}_VERIFY_SSL", "true")).lower() not in ("false", "0", "no")
        scheme = "Bearer" if token.startswith("nbt_") else "Token"
        request = urllib.request.Request(
            url.rstrip("/") + path, json.dumps(body).encode() if body is not None else None,
            {"Authorization": f"{scheme} {token}", "Accept": "application/json",
             "Content-Type": "application/json"})
        context = None if verify else ssl._create_unverified_context()
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT, context=context) as reply:
                if body is not None and reply.status != 201:
                    raise RuntimeError(f"{self.source} answered {reply.status} and wrote "
                                       f"nothing")
                return json.load(reply)
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"{self.source} answered {error.code} {error.reason}") from error

    def _write(self, router, kind, text):
        found = self._call(f"/api/dcim/devices/?{urllib.parse.urlencode({'name': router})}")
        rows = found.get("results") or []
        if len(rows) != 1:
            raise RuntimeError(f"{self.source} has {len(rows) or 'no'} "
                               f"device{'s' if len(rows) > 1 else ''} of this name")
        device = rows[0]["id"]
        if self.source == "netbox":
            self._call("/api/extras/journal-entries/", {
                "assigned_object_type": "dcim.device", "assigned_object_id": device,
                "kind": kind, "comments": text})
        else:
            self._call(f"/api/dcim/devices/{urllib.parse.quote(str(device))}/notes/",
                       {"note": text})

    async def write(self, record):
        """Write the entry a record calls for. Returns None when it calls for none, else
        the error, "" when it was written. Never raises: the change has ended already."""
        found = entry(record)
        if not found:
            return None
        try:
            await asyncio.to_thread(self._write, record["router"], *found)
        except Exception as error:      # noqa: BLE001
            return f"{type(error).__name__}: {error}"
        return ""


def load(raw, inventory=None):
    """The Journal a policy's `journal` section asks for, or None without one."""
    if not raw:
        return None
    if not isinstance(raw, dict):
        raise SystemExit("holddown: journal: a mapping with `source` and `env_file`")
    source = raw.get("source") or (inventory or {}).get("source")
    if source not in NAMES:
        raise SystemExit(f"holddown: journal: unknown source '{source}' "
                         f"(known: {', '.join(NAMES)})")
    if not raw.get("env_file") and not raw.get("env"):
        raise SystemExit("holddown: journal: `env_file` names the file with its address and "
                         "token: one that may add entries, not the inventory's")
    return Journal(source, dict(raw))
