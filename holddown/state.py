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


@dataclass
class Request:
    """An approval request this proxy issued. Kept in memory so it cannot be edited on disk."""
    nonce: str
    requested_at: float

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

    def expire(self, now=None):
        """Drop commits whose confirm timer has run out; return their routers."""
        now = now or time.time()
        gone = [r for r, p in self.pending.items() if p.deadline <= now]
        for router in gone:
            del self.pending[router]
        return gone


context = {}        # fields for every audit line of this process, e.g. the proxy's user


def audit(event, **fields):
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event, **context, **fields}
    with open(state_dir() / "audit.jsonl", "a", encoding="utf-8") as stream:
        stream.write(json.dumps(record) + "\n")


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
