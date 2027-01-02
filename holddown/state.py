"""Session state (in memory) and the approval and audit files (on disk)."""
import asyncio
import contextlib
import hashlib
import json
import os
import secrets
import time
from collections.abc import MutableMapping
from dataclasses import asdict, dataclass, field
from pathlib import Path

try:
    import fcntl
except ImportError:         # not on Windows: no lock between proxies there
    fcntl = None


def state_dir():
    path = Path(os.environ.get("HOLDDOWN_STATE", "~/.local/state/holddown")).expanduser()
    (path / "approvals").mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def url():
    """Where the state that several bastions share is kept, or "" where it is this
    machine's files: HOLDDOWN_STATE_URL, or the one line of a file that
    HOLDDOWN_STATE_URL_FILE names (a password does not belong in a wrapper everybody can
    read). Several files, with colons between them: the first this account can read, so
    that the proxy's user and the approvers each have a database role of their own."""
    direct = os.environ.get("HOLDDOWN_STATE_URL", "").strip()
    if direct:
        return direct
    refused = None
    for name in filter(None, os.environ.get("HOLDDOWN_STATE_URL_FILE", "").split(":")):
        try:
            found = Path(name).expanduser().read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            continue
        except OSError as error:
            refused = refused or error
            continue
        if not found:
            raise SystemExit(f"holddown: {name} is to hold the state database's address, "
                             f"and is empty")
        return found
    if refused is not None:
        # There is a database, and this account may not know where: not the files of this
        # machine instead, which the other bastions do not see.
        raise SystemExit(f"holddown: the state is kept in a database, and this account may "
                         f"not read its address: {refused}")
    return ""


_shared = None


def shared():
    """The database the state is kept in (holddown.pgstate.Store), or None: it is in the
    files of this machine."""
    global _shared
    where = url()
    if not where:
        return None
    if _shared is None or _shared.url != where:
        from . import pgstate
        _shared = pgstate.Store(where)
    return _shared


CLOCK = 5               # seconds this machine's clock and the database's may differ by
CLOCK_KEPT = 30         # seconds one reading of the two is used for
_clock = None           # (when it was read, the difference)


def clock_off(fresh=False):
    """How many seconds this machine's clock is ahead of the state database's (below zero:
    behind), where that is more than CLOCK; else 0, as with the state in files. The timer
    of an unconfirmed commit is kept as a time of the bastion that made it, and every
    bastion holds it against its own clock: one that is ahead looks at a router, and lets
    go of its commit, while the timer still runs. `fresh`: read the two now, not the
    reading of up to CLOCK_KEPT seconds ago."""
    global _clock
    store = shared()
    if store is None:
        return 0
    if fresh or _clock is None or not 0 <= time.monotonic() - _clock[0] < CLOCK_KEPT:
        _clock = (time.monotonic(), store.clock())
    return _clock[1] if abs(_clock[1]) > CLOCK else 0


def clock_differs(off):
    """clock_off() in words."""
    return (f"this machine's clock is {abs(off):.0f} seconds "
            f"{'ahead of' if off > 0 else 'behind'} the state database's. The timers of "
            f"unconfirmed commits are times of the bastion that made them, so the clocks "
            f"have to agree (NTP)")


def pending(scope):
    """The unconfirmed commits of one scope, where the state is kept."""
    store = shared()
    return store.pending(scope) if store else DiskPending(scope)


def records(folder, scope, kind, keep):
    """The dry runs, approval requests or change sets of one person's agent in one scope,
    where the state is kept."""
    store = shared()
    return store.records(folder, scope, kind, keep) if store else \
        DiskRecords(folder, scope, kind, keep)


@dataclass
class Plan:
    router: str
    diff: str
    findings: tuple
    config_text: str
    created_at: float = field(default_factory=time.time)
    reason: str = ""        # why, in the agent's words, where it gave a reason
    # What Holddown read from the routers for that reason, and what the policy's
    # validator said of it: see policy.evidence_problem and proxy.build.
    evidence: list = field(default_factory=list)
    note: str = ""
    # What the change does and what it could affect, in the agent's words.
    summary: str = ""
    affected: list = field(default_factory=list)
    # What the change is meant to take down, as its dry run said: {kind: names}. The
    # baseline lets these go, and nothing else. See policy.EXPECTED.
    expected: dict = field(default_factory=dict)
    # What the change does to the network, as Holddown worked it out from the router's
    # own diff and the topology: holddown.impact.Impact.record(). Shown and signed.
    impact: dict = field(default_factory=dict)
    # What the router showed at the dry run, {router: {kind: states}} (see
    # holddown.impact.STATE_KINDS): the approver is shown it, the impact analysis uses it,
    # and the commit is refused when what was up then is down at the commit.
    state: dict = field(default_factory=dict)
    # The router's management interfaces as the inventory named them at the dry run, which
    # the findings were made with.
    mgmt: list = field(default_factory=list)

    def __post_init__(self):
        self.findings = tuple(self.findings)        # a list, when read back from disk


@dataclass
class Pending:
    change_hash: str
    deadline: float
    checked: bool = False
    differs: str = ""       # why what the router changed is not what the dry run showed
    args: dict = field(default_factory=dict)    # the change, to dry-run it again later
    diff: str | None = None                     # the diff of its dry run, if there was one
    # BGP, for the look before a confirm: the sessions before the commit ({neighbour:
    # Established}, None when they could not be read), what the change means for the
    # neighbours it touches, and whether it takes down sessions it does not name.
    bgp_before: dict | None = None
    expect: dict = field(default_factory=dict)
    wide: bool = False
    user: str = ""          # whose agent made the commit; only that person's can confirm it
    looks: int = 0          # looks at the router after the timer that could not be made
    look_at: float = 0      # when the next one may be tried
    token: str = field(default_factory=lambda: secrets.token_hex(8))    # this commit, not
                                                                        # a later one
    change_set: str = ""    # the hash of the change set this commit is a member of, if any
    # The baseline: what the proxy read on the router just before the commit ({kind:
    # states}, see policy.BASELINE), and what the change was approved to take down.
    before: dict = field(default_factory=dict)
    expected: dict = field(default_factory=dict)
    # When the checks have to have passed: after it, a change that is not in the state it
    # is held to is rolled back at once. 0: it has until its timer.
    check_by: float = 0
    # For the person who is told when the change does not end confirmed. `failed` is the
    # call that ended in an error, "commit" or "confirm" (a commit on record for that may
    # or may not be on the router).
    failed: str = ""
    why: str = ""           # why it is not confirmed so far, in Holddown's own words
    told: bool = False      # a person was told already that it will roll back
    lost: bool = False      # a person was told that the router cannot be reached
    # The members of its change set whose timers ran out before this one's: {router:
    # [state, why, told]}. The last one's look tells of the whole set.
    ended: dict = field(default_factory=dict)
    # What it goes back to, for the same person: the approval it was committed with, where
    # it needed one, and the agent's reason.
    request: str = ""
    approver: str = ""
    reason: str = ""


@dataclass
class ChangeSet:
    """Changes on two or more routers that are approved as one and confirmed as one.

    Each member is {"router", "hash", "args", "diff", "findings", "config_text"}: one
    change as its dry run showed it, in the order the members are committed, with the
    arguments the commit tool is given for it. The set is the proxy's own record: an
    approval is signed over these diffs, and a member is committed only while its dry run
    still shows the diff recorded here.
    """
    hash: str
    members: list
    user: str = ""
    created_at: float = field(default_factory=time.time)
    # router -> the BGP neighbours that have to be Established on it before the set is
    # confirmed, as whoever made the set said. Part of what is approved.
    established: dict = field(default_factory=dict)
    # From the change file the set was made for, where there is one: its name, the
    # sessions it means to be down (which sets aside a standing check of the policy for
    # this change), and its rollback timer in seconds.
    change: str = ""
    down: dict = field(default_factory=dict)
    timer: int = 0
    # router -> what has to answer a ping from it, and what has to be in its routing
    # table, before the set is confirmed: from whoever made the set and from its change
    # file. See policy.probes().
    reachable: dict = field(default_factory=dict)
    prefixes: dict = field(default_factory=dict)
    # From the change file, by router: OSPF neighbours that have to be Full, interfaces
    # and the new errors each may count after the commit, interfaces and the traffic
    # each may carry (policy.MEASURES). `counted` is the proxy's own: the errors each of
    # those interfaces had counted just before the first commit.
    ospf_full: dict = field(default_factory=dict)
    interface_errors: dict = field(default_factory=dict)
    traffic: dict = field(default_factory=dict)
    counted: dict = field(default_factory=dict)
    check: int = 0          # seconds the checks get to pass, from the change file
    reason: str = ""        # why, in the agent's words, where it gave a reason
    evidence: list = field(default_factory=list)    # as in a Plan
    note: str = ""
    summary: str = ""
    affected: list = field(default_factory=list)
    # router -> what its member is meant to take down, as in a Plan. Part of what is
    # approved.
    expected: dict = field(default_factory=dict)
    # The impact analysis of the set when it was made: what its approver is shown.
    impact: dict = field(default_factory=dict)
    # What is planned in the source of truth and set live once every member is confirmed:
    # holddown.writes.Writes.planned(). Part of what is approved.
    brings_up: list = field(default_factory=list)
    # What else it changes in the source of truth then: a reservation that becomes active,
    # and what goes out of service. `reservation` is its id (holddown/ledger.py), `clears`
    # what no router may use any more before the confirm, {router: {"ports", "addresses",
    # "vlans"}}, and `notes` what the approver is told of it (holddown/record.py).
    record: list = field(default_factory=list)
    reservation: str = ""
    clears: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    committed: list = field(default_factory=list)   # member hashes committed, once each
    confirmed: list = field(default_factory=list)   # member hashes the router confirmed

    @property
    def id(self):
        """What the agent and the audit log call the set."""
        return self.hash[:8]

    @property
    def after(self):
        """Every write to the source of truth after the confirm."""
        return [*self.brings_up, *self.record]

    @property
    def routers(self):
        return [member["router"] for member in self.members]

    @property
    def findings(self):
        """The findings of every member, each once, in the order they come up."""
        return tuple(dict.fromkeys(f for member in self.members for f in member["findings"]))

    def text(self, part):
        """One part of every member under its router's name, in commit order: what an
        approver is shown and signs."""
        parts = [f"== {index}. {member['router']} ==\n{member[part]}"
                 for index, member in enumerate(self.members, 1)]
        from . import policy  # here: policy imports state, through slack

        def order(sessions):
            return [*(r for r in self.routers if r in sessions),
                    *sorted(set(sessions) - set(self.routers))]
        said = [f"for change request {self.change}"] if self.change else []
        said += [f"on {router}, the BGP session with {peer} has to be Established"
                 for router in order(self.established) for peer in self.established[router]]
        said += [f"on {router}, the BGP session with {peer} is meant to be down; a "
                 f"standing check of the policy for it is set aside"
                 for router in order(self.down) for peer in self.down[router]]
        said += [policy.probe_text(kind, router, entry)
                 for kind, listed in (("reachable", self.reachable),
                                      ("prefixes", self.prefixes))
                 for router in order(listed) for entry in listed[router]]
        said += [policy.measure_text(kind, router, entry)
                 for kind in policy.MEASURES
                 for router in order(getattr(self, kind))
                 for entry in getattr(self, kind)[router]]
        said += [f"on {router}, nothing may use "
                 + ", ".join([*use["ports"], *use["addresses"],
                              *(f"VLAN {vid}" for vid in use["vlans"])]) + " any more"
                 for router, use in self.clears.items()]
        # What the set is meant to take down is not repeated here: the approver is shown
        # it as its own field, and it is signed as its own part of the approval.
        if self.check:
            said.append(f"if the checks do not pass within {self.check} seconds of the "
                        f"commit, Holddown rolls the set back at once")
        if part == "diff" and said:
            parts.append("== before the confirm ==\n" + "\n".join(said))
        if part == "diff" and self.after:
            from . import writes
            parts.append("== after the confirm, in the source of truth ==\n"
                         + "\n".join([*(writes.text(item) for item in self.after),
                                      *(f"NOTE: {note}" for note in self.notes)]))
        return "\n\n".join(parts)


def claims(evidence):
    """What an agent claimed with its evidence, without what the routers, or the
    monitoring systems, answered."""
    return [["source", e["source"], e["query"]] if "source" in e else
            [e["router"], e["command"], e["shows"]] for e in evidence]


def set_hash(members, established=None, change="", down=None, timer=0, check=0, reason="",
             evidence=(), note="", summary="", affected=(), expected=None,
             reachable=None, prefixes=None, ospf_full=None, interface_errors=None,
             traffic=None, brings_up=(), record=(), reservation="",
             clears=None, notes=()):
    """Identity of a change set: its members' change hashes, in order, what it is held
    to (the sessions, the change request and its timer) and the reason given for it."""
    body = ["change-set", *members, sorted((established or {}).items())]
    if change:
        body += [change, sorted((down or {}).items()), timer]
    if check:
        body.append(check)
    if reason:
        body += ["reason", reason, claims(evidence)]
    if summary or affected:
        body += ["impact", summary, list(affected)]
    if reachable or prefixes:
        body += ["probes", sorted((reachable or {}).items()),
                 sorted((prefixes or {}).items())]
    if ospf_full or interface_errors or traffic:
        body += ["measures", *(sorted((listed or {}).items())
                               for listed in (ospf_full, interface_errors, traffic))]
    if brings_up:
        body += ["brings-up", json.dumps(brings_up, sort_keys=True)]
    if record:
        body += ["record", json.dumps([record, reservation, clears or {}, list(notes)],
                                      sort_keys=True)]
    if expected:
        body += ["expected-down", json.dumps(expected, sort_keys=True)]
    return hashlib.sha256(json.dumps(body).encode()).hexdigest()


class DiskPending(MutableMapping):
    """The unconfirmed commits on the routers of one scope (a policy's adapter, or its
    server where it has a platform per router: Policy.scope), kept on disk: one file per
    router in the state directory, read again at every use.

    In memory an unconfirmed commit is known to one agent connection. On disk it holds for
    all of them: a second engineer's agent cannot commit on top of it, a reconnect does not
    forget it, and when its timer runs out whichever proxy is running then looks at the
    router. Proxies of another scope share the directory and do not see these files.
    """

    def __init__(self, adapter):
        self.adapter = adapter
        self.dir = state_dir() / "pending"
        # Readable by the approvers' group where there is one (`holddown pending` lists
        # these), writable by the proxy's user alone.
        self.dir.mkdir(mode=0o750, exist_ok=True)

    def _path(self, router):
        # A router name comes from an agent, so it is not used as a file name.
        name = hashlib.sha256(str(router).encode()).hexdigest()[:32]
        return self.dir / f"{self.adapter}-{name}.json"

    def __getitem__(self, router):
        return _read_pending(self._path(router))[1]

    def __setitem__(self, router, pending):
        path = self._path(router)
        temp = path.with_suffix(f".{os.getpid()}.tmp")
        record = {"router": router, "adapter": self.adapter, **asdict(pending)}
        with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640), "w",
                  encoding="utf-8") as stream:
            stream.write(json.dumps(record))
        os.replace(temp, path)

    def __delitem__(self, router):
        try:
            self._path(router).unlink()
        except FileNotFoundError:
            raise KeyError(router) from None

    def pop(self, router, *default):
        """Take a commit off the list. Of two proxies that try, one gets it: the file can
        be removed once."""
        try:
            pending = self[router]
            del self[router]
        except KeyError:
            if default:
                return default[0]
            raise
        return pending

    def __iter__(self):
        for path in sorted(self.dir.glob(f"{self.adapter}-*.json")):
            try:
                router = _read_pending(path)[0]
            except KeyError:
                continue                # removed in the meantime
            if router is not None:      # unreadable: found by its router's name only
                yield router

    def __len__(self):
        return sum(1 for _ in self)


class DiskRecords(MutableMapping):
    """The dry-run plans or the approval requests of one person's agent in one scope,
    kept on disk so that a dropped connection does not cost a new dry run and a new
    approval. Keyed by change hash; one file each.

    The folder belongs to the proxy's user alone. An approval's signature is checked
    against the request as the proxy recorded it (nonce, router, diff), never against the
    approval file that approvers can write, and that record now lives here instead of in
    the proxy's memory. `scope` keeps one person's records from another's: an approval is
    for the requester it names.
    """

    def __init__(self, folder, scope, kind, keep):
        self.kind = kind
        self.dir = state_dir() / folder
        self.dir.mkdir(mode=0o700, exist_ok=True)
        self.prefix = hashlib.sha256("\0".join(scope).encode()).hexdigest()[:16]
        # Nothing here is of use for longer than `keep` seconds, whoever wrote it.
        for path in self.dir.glob("*.json"):
            with contextlib.suppress(OSError):
                if path.stat().st_mtime + keep < time.time():
                    path.unlink()

    def _path(self, key):
        name = hashlib.sha256(str(key).encode()).hexdigest()[:32]
        return self.dir / f"{self.prefix}-{name}.json"

    def __getitem__(self, key):
        path = self._path(key)
        try:
            return self.kind(**json.loads(path.read_text(encoding="utf-8"))["value"])
        except FileNotFoundError:
            raise KeyError(key) from None
        except (ValueError, TypeError, KeyError, OSError):
            # Unreadable: as if it was never made. The agent dry-runs or asks again.
            path.unlink(missing_ok=True)
            raise KeyError(key) from None

    def __setitem__(self, key, value):
        path = self._path(key)
        temp = path.with_suffix(f".{os.getpid()}.tmp")
        with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w",
                  encoding="utf-8") as stream:
            stream.write(json.dumps({"key": key, "value": asdict(value)}))
        os.replace(temp, path)

    def __delitem__(self, key):
        try:
            self._path(key).unlink()
        except FileNotFoundError:
            raise KeyError(key) from None

    def __iter__(self):
        for path in sorted(self.dir.glob(f"{self.prefix}-*.json")):
            with contextlib.suppress(ValueError, KeyError, OSError):
                yield json.loads(path.read_text(encoding="utf-8"))["key"]

    def __len__(self):
        return sum(1 for _ in self)


UNREADABLE = 1800   # seconds a record that cannot be read keeps its router held


def _read_pending(path):
    """(router, Pending) from a file of DiskPending. A file that cannot be read still
    stands for an unconfirmed commit, with no router name: nothing is committed on the
    router the file belongs to for half an hour."""
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        router = record.pop("router")
        record.pop("adapter", None)
        return router, Pending(**record)
    except FileNotFoundError:
        raise KeyError(path.name) from None
    except (ValueError, TypeError, KeyError, OSError):
        try:
            written = path.stat().st_mtime
        except FileNotFoundError:
            raise KeyError(path.name) from None
        if time.time() > written + UNREADABLE:
            # Its router is not known from the file, so nobody can look at it. Let go of
            # it, on the record.
            path.unlink(missing_ok=True)
            audit("pending-unreadable", file=path.name,
                  note="the record of an unconfirmed commit could not be read and was "
                       "dropped; its router was not looked at")
            raise KeyError(path.name) from None
        return None, Pending("", written + UNREADABLE,
                             differs="its record on disk cannot be read")


def list_pending():
    """Every unconfirmed commit on record, whichever scope's, as (router, Pending)."""
    return [(router, pending) for _, router, pending in pending_by_network()]


def pending_by_network():
    """Every unconfirmed commit on record as (network, router, Pending). A file is named
    after its scope, which starts with the network's name and a dot where there is one."""
    store = shared()
    if store:
        return [(scope.partition(".")[0] if "." in scope else "", router, commit)
                for scope, router, commit in store.pending_all()]
    found = []
    try:
        for path in sorted((state_dir() / "pending").glob("*.json")):
            try:
                router, pending = _read_pending(path)
            except KeyError:
                continue
            network, dot, _ = path.stem.partition(".")
            found.append((network if dot else "", router or f"a router ({path.name})", pending))
    except OSError:
        pass                            # no such directory, or not ours to read
    return found


@dataclass
class Request:
    """An approval request this proxy issued. Kept in memory so it cannot be edited on disk."""
    nonce: str
    requested_at: float
    timer: int = 0          # seconds of the rollback timer the approver was shown

    @property
    def id(self):
        """What the human types to approve it. Unique per request, not per change."""
        return self.nonce[:8]


@dataclass
class Session:
    plans: dict = field(default_factory=dict)      # change hash -> Plan
    pending: dict = field(default_factory=dict)    # router -> Pending
    requests: dict = field(default_factory=dict)   # change hash -> Request
    sets: dict = field(default_factory=dict)       # set hash -> ChangeSet
    used: set = field(default_factory=set)         # change hashes whose plan a commit used
    user: str = ""                                 # who the agent works for (proxy --user)
    alerts: list = field(default_factory=list)     # what to tell the agent at its next call
    notices: list = field(default_factory=list)    # audit records a person may have to hear of
    outcomes: list = field(default_factory=list)   # audit records for the journal

    def due(self, grace=0, now=None):
        """The routers whose confirm timer ran out `grace` seconds ago or longer. `grace`
        can be a function of the router; a router it gives None for is left alone, as one
        that is another policy's to look at."""
        if not now and clock_off() > 0:
            return []       # by the database's clock these timers may still run
        now = now or time.time()
        after = grace if callable(grace) else lambda router: grace
        return [r for r, p in list(self.pending.items())
                if after(r) is not None and p.deadline + after(r) <= now and p.look_at <= now]

    def expire(self, grace=0, now=None):
        """Drop commits whose confirm timer ran out `grace` seconds ago or longer (see
        due()); return them by router. Until then the commit stays pending: the router's
        rollback can come late, and nothing else should be committed on top of it."""
        due = self.due(grace, now)
        # pop() and not del: with the commits on disk, another proxy may take one first.
        taken = {router: self.pending.pop(router, None) for router in due}
        return {router: pending for router, pending in taken.items() if pending is not None}


context = {}        # fields for every audit line of this process, e.g. the proxy's user
# The policy's redaction (holddown.redact.Redactor), once a proxy has one. A record can
# hold what a router said (an error, a diff), and the log is read by other people and
# programs: every record goes through it, whatever wrote it.
scrubber = None
# Called with every record once it is written, where a proxy or a sweep keeps a journal.
listener = None


def audit(event, **fields):
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event, **context, **fields}
    if scrubber is not None:
        record = scrubber.value(record)[0]
    with open(state_dir() / "audit.jsonl", "a", encoding="utf-8") as stream:
        stream.write(json.dumps(record) + "\n")
    store = shared()
    if store:       # every bastion's lines in one place; the file is this one's copy
        store.audit(record)
    if listener is not None:
        listener(record)
    return record


class Busy(Exception):
    """Another commit or dry run is being made on the router right now."""


RESERVE_WAIT = 15   # seconds to wait for a router that another call has reserved


@contextlib.asynccontextmanager
async def reserved(pending, router):
    """Hold a router for one call of the commit tool, across every proxy of its scope.

    A commit is judged, forwarded and then put on record as unconfirmed. Without this, a
    second commit that arrives while the first is on its way to the router is judged
    before that record exists, and both go through; on Junos the second confirms the first.
    The lock is on a file next to the router's record, taken before the call is judged and
    let go after the record is written. It goes when its process does. With the commits in
    memory there is one connection and nothing to hold.
    """
    if hasattr(pending, "reserve"):     # in a database: holddown.pgstate.Pending
        async with pending.reserve(router):
            yield
        return
    if fcntl is None or not isinstance(pending, DiskPending):
        yield
        return
    lock = os.open(pending._path(router).with_suffix(".lock"), os.O_RDWR | os.O_CREAT, 0o640)
    try:
        give_up = time.monotonic() + RESERVE_WAIT
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= give_up:
                    raise Busy(router) from None
                await asyncio.sleep(0.2)
        yield
    finally:
        os.close(lock)                  # which lets go of the lock


def _approval_path(request_id):
    return state_dir() / "approvals" / f"{request_id}.json"


def read_approval(request_id):
    """The approval record, or None if there is none. An unreadable file is an error, not
    a missing approval: hiding it makes a signed approval look as if it was never given."""
    store = shared()
    if store:
        return store.read_approval(request_id)
    try:
        return json.loads(_approval_path(request_id).read_text())
    except (FileNotFoundError, ValueError):
        return None


def write_approval(request_id, record):
    store = shared()
    if store:
        return store.write_approval(request_id, record)
    path = _approval_path(request_id)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, indent=2))
    os.replace(tmp, path)


def list_approvals():
    store = shared()
    if store:
        return store.list_approvals()
    out = []
    for path in sorted((state_dir() / "approvals").glob("*.json")):
        try:
            out.append(json.loads(path.read_text()))
        except ValueError:
            continue
    return out


def audit_lines(last=None):
    """The last records of the audit log, or all of them: every bastion's where the state
    is shared."""
    store = shared()
    if store:
        return store.audit_lines(last)
    try:
        lines = (state_dir() / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    return [json.loads(line) for line in (lines[-last:] if last else lines)]


def kept(name):
    """What a service kept between its runs under `name`, or None."""
    store = shared()
    if store:
        return store.kept(name)
    try:
        return json.loads((state_dir() / f"{name}.json").read_text())
    except (FileNotFoundError, ValueError):
        return None


def keep(name, value):
    store = shared()
    if store:
        return store.keep(name, value)
    path = state_dir() / f"{name}.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(value))
    tmp.replace(path)
