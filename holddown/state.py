"""Session state (in memory) and the approval and audit files (on disk)."""
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path


def state_dir():
    path = Path(os.environ.get("HOLDDOWN_STATE", "~/.local/state/holddown")).expanduser()
    (path / "approvals").mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


@dataclass
class Plan:
    router: str
    diff: str
    findings: tuple
    config_text: str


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
    used: set = field(default_factory=set)         # change hashes whose plan a commit used
    user: str = ""                                 # who the agent works for (proxy --user)
    alerts: list = field(default_factory=list)     # what to tell the agent at its next call
    notices: list = field(default_factory=list)    # audit records a person may have to hear of

    def expire(self, grace=0, now=None):
        """Drop commits whose confirm timer ran out `grace` seconds ago or longer; return
        them by router. Until then the commit stays pending: the router's rollback can
        come late, and nothing else should be committed on top of it."""
        now = now or time.time()
        gone = {r: p for r, p in self.pending.items() if p.deadline + grace <= now}
        for router in gone:
            del self.pending[router]
        return gone


context = {}        # fields for every audit line of this process, e.g. the proxy's user


def audit(event, **fields):
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event, **context, **fields}
    with open(state_dir() / "audit.jsonl", "a", encoding="utf-8") as stream:
        stream.write(json.dumps(record) + "\n")
    return record


def _approval_path(request_id):
    return state_dir() / "approvals" / f"{request_id}.json"


def read_approval(request_id):
    """The approval record, or None if there is none. An unreadable file is an error, not
    a missing approval: hiding it makes a signed approval look as if it was never given."""
    try:
        return json.loads(_approval_path(request_id).read_text())
    except (FileNotFoundError, ValueError):
        return None


def write_approval(request_id, record):
    path = _approval_path(request_id)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, indent=2))
    os.replace(tmp, path)


def list_approvals():
    out = []
    for path in sorted((state_dir() / "approvals").glob("*.json")):
        try:
            out.append(json.loads(path.read_text()))
        except ValueError:
            continue
    return out
