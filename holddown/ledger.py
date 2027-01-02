"""What Holddown still has to do in the source of truth, on disk.

A reservation has to become active or be given back, and what a change set brings up has to
be written once every router is confirmed. Both can fall due when the proxy that began them
is gone, so each is an entry in a folder that every proxy and `holddown sweep` look
through (settle). An entry follows its change set by the audit records (heard): whichever
process confirms or rolls back a router says so there.

What becomes of an entry (state):
- every router confirmed: what is due is written, and the entry is done;
- every router rolled back, or nothing was committed, the approval was denied, or the time
  a reservation is held ran out: the reservation is given back;
- the change is on some routers and not on others, or Holddown cannot tell: nothing is
  written and nothing given back. A person is told, and the record is theirs.
"""
import asyncio
import contextlib
import json
import os
import re
import secrets
import time
from dataclasses import asdict, dataclass, field

from . import state as st
from . import writes as wr

AGAIN = 60          # seconds before something that failed is tried again
ABANDONED = 3600    # seconds after which a commit that never said it ended is over
NAME = re.compile(r"[0-9a-f]{8}")


@dataclass
class Entry:
    scope: str                      # whose policy: see Policy.scope
    source: str
    user: str = ""
    id: str = field(default_factory=lambda: secrets.token_hex(4))
    at: float = field(default_factory=time.time)
    until: float = 0                # a reservation is held until then; 0: it is none
    made: list = field(default_factory=list)        # the items Holddown made for it
    change_set: str = ""            # the id of the set that uses it
    request: str = ""               # the approval request of that set
    routers: list = field(default_factory=list)
    after: list = field(default_factory=list)       # the items to write after the confirm
    about: dict = field(default_factory=dict)       # request, approver: for the log
    began: float = 0                # when the commit of the set began
    over: bool = False              # that commit has ended, however it did
    committed: list = field(default_factory=list)
    ended: dict = field(default_factory=dict)       # router -> how its commit ended
    ready: bool = False             # to be written now: a change of the record alone
    tried: float = 0


def _folder():
    path = st.state_dir() / "source"
    path.mkdir(mode=0o700, exist_ok=True)
    return path


@contextlib.contextmanager
def _locked(name, wait=True):
    """Hold a lock file; gives whether it is held. It goes when its process does."""
    store = st.shared()
    if store:
        with store.locked(f"ledger/{name}", wait) as held:
            yield held
        return
    if st.fcntl is None:
        yield True
        return
    lock = os.open(_folder() / f"{name}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            st.fcntl.flock(lock, st.fcntl.LOCK_EX | (0 if wait else st.fcntl.LOCK_NB))
        except BlockingIOError:
            yield False
            return
        yield True
    finally:
        os.close(lock)


def read(key):
    """The entry with this id, or None."""
    if not NAME.fullmatch(str(key)):
        return None                 # it comes from an agent, and names a file
    store = st.shared()
    try:
        if store:
            found = store.ledger_read(str(key))
            return Entry(**found) if found is not None else None
        return Entry(**json.loads((_folder() / f"{key}.json").read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return None


def entries(scope):
    store = st.shared()
    if store:
        found = []
        for entry in store.ledger_all(scope):
            with contextlib.suppress(TypeError):
                found.append(Entry(**entry))
        return found
    found = [read(path.stem) for path in sorted(_folder().glob("*.json"))]
    return [entry for entry in found if entry is not None and entry.scope == scope]


def _save(entry):
    store = st.shared()
    if store:
        return store.ledger_save(entry.id, entry.scope, asdict(entry))
    path = _folder() / f"{entry.id}.json"
    temp = path.with_suffix(f".{os.getpid()}.tmp")
    with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w",
              encoding="utf-8") as stream:
        stream.write(json.dumps(asdict(entry)))
    os.replace(temp, path)


def add(entry):
    with _locked("all"):
        _save(entry)
    return entry


def change(key, do):
    """Change an entry as it is on disk now: `do(entry)`. None where it is gone."""
    with _locked("all"):
        entry = read(key)
        if entry is not None:
            do(entry)
            _save(entry)
        return entry


def drop(key):
    store = st.shared()
    if store:
        return store.ledger_drop(str(key))
    with _locked("all"):
        for end in ("json", "lock"):
            (_folder() / f"{key}.{end}").unlink(missing_ok=True)


# What an audit record says of a router of a change set: how its commit ended.
def _end(record):
    event = record.get("event")
    if event == "confirmed":
        return "confirmed"
    if event == "rolled-back-now":
        return "rolled-back"
    return record.get("state") if event == "timer-expired" else None


def heard(scope, record):
    """Take from an audit record what it says of an entry's change set."""
    event = record.get("event")
    key = record.get("hash") if event == "approval-requested" else record.get("change_set")
    if not key or event not in (
            "approval-requested", "committed", "commit-failed", "confirmed",
            "rolled-back-now", "timer-expired", "change-set-committed", "change-set-stopped"):
        return

    def note(entry):
        router, end = record.get("router"), _end(record)
        if event == "approval-requested":
            entry.request = record["request"]
        elif event in ("change-set-committed", "change-set-stopped"):
            entry.over = True
        elif end:
            entry.ended[router] = end
        elif event == "committed" or record.get("state") != "not-applied":
            entry.committed.append(router)
    for entry in entries(scope):
        if entry.change_set == key:
            change(entry.id, note)


def state(entry, now=None):
    """(what is to be done, why): "write", "give-back", "tell", or "wait"."""
    now = now or time.time()
    ended = entry.ended
    if entry.ready or entry.routers and all(
            ended.get(router) == "confirmed" for router in entry.routers):
        return "write", ""
    if entry.began:
        if not set(entry.committed) <= set(ended):
            return "wait", ""
        if not entry.over and now < entry.began + ABANDONED:
            return "wait", ""
        stays = [f"{router} ({how})" for router, how in sorted(ended.items())
                 if how != "rolled-back"]
        if stays:
            gone = sorted(set(entry.routers) - {r for r, how in ended.items()
                                                if how != "rolled-back"})
            return "tell", (f"the change stays on {', '.join(stays)}"
                            + (f" and is not on {', '.join(gone)}" if gone else ""))
        return "give-back", ("the change was rolled back" if entry.committed else
                             "nothing of the change was committed")
    if entry.request and (st.read_approval(entry.request) or {}).get("status") == "denied":
        return "give-back", f"request {entry.request} was denied"
    if now > entry.until:
        return "give-back", "it was not used in the time it is held"
    return "wait", ""


async def settle(policy, session, only=""):
    """Do what is due in the source of truth: for every entry of this policy, or for `only`
    this one now. Returns what an agent is told of it. An entry another process works on is
    left to that one."""
    said = []
    for entry in entries(policy.scope):
        if only and entry.id != only or state(entry)[0] == "wait":
            continue
        if not only and time.time() < entry.tried + AGAIN:
            continue
        with _locked(entry.id, wait=False) as mine:
            entry = read(entry.id) if mine else None
            what, why = state(entry) if entry is not None else ("wait", "")
            if what == "wait":
                continue
            again = bool(entry.tried)
            entry = change(entry.id, lambda one: setattr(one, "tried", time.time()))
            source = policy.writes
            if source is not None and source.source != entry.source:
                source = None
            if what == "write":
                said += await _write(session, source, entry, again)
            elif what == "tell":
                if entry.made:
                    _kept(session, entry, why, [wr.text(item) for item in entry.after])
                drop(entry.id)
            elif await give_back(session, source, entry, why, again) and entry.made:
                session.alerts.append(f"Holddown: reservation {entry.id} was given back: "
                                      f"{why}.")
    return said


def _about(entry):
    return {"router": ", ".join(entry.routers), "source": entry.source,
            "change_set": entry.change_set, **entry.about}


def _kept(session, entry, why, items):
    session.notices.append(st.audit("reservation-kept", reservation=entry.id, note=why,
                                    items=items, **_about(entry)))


async def _write(session, source, entry, again):
    """Write what is due. What cannot be written is told and not tried again: the network
    and the record then differ, and it changes nothing about the change. `again` is for
    an entry another process had begun with."""
    said, where = [], entry.source
    for item in list(entry.after):
        about = {**_about(entry), "item": wr.text(item), "type": item["type"],
                 "id": item["id"]}
        try:
            if source is None:
                raise RuntimeError("the policy has no `writes` section for it any more")
            if not (again and await asyncio.to_thread(source.done, item)):
                await asyncio.to_thread(source.write, item)
        except Exception as error:      # noqa: BLE001
            session.notices.append(st.audit(
                "source-write-failed", note=f"{type(error).__name__}: {error}", **about))
            said.append(f"{where} was NOT updated ({wr.text(item)}): {error}. "
                        + ("The change stays confirmed. " if entry.routers else "")
                        + "Tell the human to look at the record.")
        else:
            st.audit("source-written", **about)
            said.append(f"{where} is updated: {wr.text(item)}.")
        change(entry.id, lambda one: one.after.pop(0))
    drop(entry.id)
    return said


async def give_back(session, source, entry, why, again=False):
    """Delete what was made for a reservation. True when that is done, as far as it can be;
    the entry stays, to be tried again, when the source cannot be asked."""
    left = []
    for item in reversed(entry.made):
        try:
            if source is None:
                raise RuntimeError("the policy has no `writes` section for it any more")
            await asyncio.to_thread(source.give_back, item, entry.id)
        except wr.NotPlanned as problem:
            left.append(str(problem))
        except Exception as error:      # noqa: BLE001  the source is down, or refuses it
            if not again:
                st.audit("give-back-failed", reservation=entry.id, item=item["name"],
                         note=f"{type(error).__name__}: {error}", **_about(entry))
            return False
    if entry.made:
        st.audit("reservation-given-back", reservation=entry.id, why=why,
                 items=[item["name"] for item in entry.made], **_about(entry))
    if left:
        _kept(session, entry, why, left)
    drop(entry.id)
    return True
