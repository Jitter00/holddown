"""Policy: facts from policy.yaml, findings from a Junos diff, and decide().

decide() is a pure function of the call, the policy and the session state. It never
talks to a router or to a model.
"""
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DRY_RUN_OK = "Dry run: commit check passed"
COMMIT_OK = "Configuration successfully loaded and committed"
CONFIRM_OK = "Pending commit on"

# First match wins. Matched against "<edit path> <nested blocks> <statement>".
FINDING_PATTERNS = [
    ("lockout", re.compile(
        r"^(interfaces fxp0\b|system services\b|system login\b|system root-authentication\b"
        r"|system authentication-order\b|system radius-server\b|system tacplus-server\b)")),
    ("description", re.compile(r"^interfaces \S+( unit \d+)? description ")),
    ("bgp", re.compile(r"^protocols bgp\b")),
    ("routing", re.compile(
        r"^(routing-options|policy-options|routing-instances"
        r"|protocols (ospf3?|isis|mpls|ldp|rsvp|static))\b")),
]


@dataclass(frozen=True)
class Verdict:
    decision: str                 # allow | deny | ask
    rule: str
    reason: str = ""
    label: str = ""
    change_hash: str = ""
    findings: tuple = ()


@dataclass
class Policy:
    upstream: dict
    devices: dict
    hidden: set
    read: set
    command: set
    commit: str
    confirm: str
    allow_prefixes: tuple
    deny_findings: set
    allow_findings: set
    allowed_signers: Path = Path("allowed_signers")
    approval_ttl: int = 900       # seconds an approval request stays open
    raw: dict = field(default_factory=dict, repr=False)

    def label(self, router):
        return self.devices.get(router, "production")


def default_path():
    """$HOLDDOWN_POLICY, else ~/.config/holddown/policy.yaml (XDG_CONFIG_HOME respected)."""
    if os.environ.get("HOLDDOWN_POLICY"):
        return Path(os.environ["HOLDDOWN_POLICY"]).expanduser()
    base = Path(os.environ.get("XDG_CONFIG_HOME") or "~/.config").expanduser()
    return base / "holddown" / "policy.yaml"


def load(path=None):
    path = Path(path).expanduser() if path else default_path()
    if not path.exists():
        raise SystemExit(f"holddown: no policy at {path}. Run `holddown init` to create one.")
    raw = yaml.safe_load(path.read_text())
    tools, prod = raw["tools"], raw.get("production", {})
    approvals = raw.get("approvals") or {}
    signers = approvals.get("allowed_signers")
    return Policy(
        upstream=raw["upstream"],
        devices=dict(raw.get("devices") or {}),
        hidden=set(tools.get("hidden") or []),
        read=set(tools.get("read") or []),
        command=set(tools.get("command") or []),
        commit=tools["commit"],
        confirm=tools["confirm"],
        allow_prefixes=tuple(p.lower() for p in raw.get("commands", {}).get("allow_prefixes", [])),
        deny_findings=set(prod.get("deny_findings") or []),
        allow_findings=set(prod.get("allow_findings") or []),
        allowed_signers=(Path(signers).expanduser() if signers
                         else path.parent / "allowed_signers"),
        approval_ttl=60 * int(approvals.get("ttl_minutes", 15)),
        raw=raw,
    )


def change_hash(router, args):
    """Identity of a change: router, format and config text. Nothing else."""
    body = [router, args.get("config_format", "set"), (args.get("config_text") or "").strip()]
    return hashlib.sha256(json.dumps(body).encode()).hexdigest()


def diff_of(dry_run_text):
    """The device diff inside a successful dry-run reply."""
    return dry_run_text.split("Changes:", 1)[1].strip() if "Changes:" in dry_run_text else ""


def findings(diff):
    """Classify every changed statement of a Junos `show | compare` diff."""
    found, path, stack = set(), "", []
    for line in diff.splitlines():
        text = line.strip()
        if not text:
            continue
        if text.startswith("[edit"):
            path, stack = text[5:].rstrip("]").strip(), []
            continue
        if text[0] not in "+-":
            continue
        body = text[1:].strip()
        if body.endswith("{"):
            stack.append(body[:-1].strip())
            continue
        if body.startswith("}"):
            if stack:
                stack.pop()
            continue
        statement = " ".join([path, *stack, body.rstrip(";")]).strip()
        for name, pattern in FINDING_PATTERNS:
            if pattern.search(statement):
                found.add(name)
                break
        else:
            found.add("other")
    return tuple(sorted(found))


def command_allowed(policy, command):
    text = " ".join((command or "").split()).lower()
    if not text or "\n" in (command or "") or ";" in text or "| save" in text:
        return False
    return any(text == p or text.startswith(p + " ") for p in policy.allow_prefixes)


def routers_of(args):
    names = args.get("router_names")
    if isinstance(names, list):
        return [str(n) for n in names]
    return [str(args["router_name"])] if args.get("router_name") else []


def undeclared(schema, args):
    """Argument names that the upstream tool's own input schema does not declare.

    Holddown judges a call by the arguments it knows about. An upstream that also honours
    an undeclared one (junos-mcp-server reads `config` as an alias for `config_text`) would
    be acting on something the rules never saw, so such calls are refused. `schema` is None
    when the upstream does not list the tool; decide() deals with that case.
    """
    if schema is None:
        return []
    return sorted(set(args) - set(schema.get("properties") or {}))


def decide(policy, state, tool, args):
    """Verdict for one tool call. `state` is a holddown.state.Session."""
    if tool in policy.hidden:
        return Verdict("deny", "hidden-tool", f"{tool} is not available through Holddown.")
    if tool in policy.read:
        return Verdict("allow", "read")
    if tool in policy.command:
        if command_allowed(policy, args.get("command")):
            return Verdict("allow", "show-command")
        return Verdict("deny", "command-not-allowed",
                       "Only 'show' commands may be run. Operational commands that change "
                       "state (clear, request, restart, ...) are not allowed.")
    if tool == policy.confirm:
        return _confirm(policy, state, args)
    if tool == policy.commit:
        return _commit(policy, state, args)
    return Verdict("deny", "unknown-tool", f"{tool} is not in the Holddown catalogue.")


def _confirm(policy, state, args):
    router = args.get("router_name", "")
    label = policy.label(router)
    pending = state.pending.get(router)
    if label != "production":
        return Verdict("allow", "confirm", label=label)
    if pending is None:
        return Verdict("deny", "nothing-to-confirm",
                       f"Holddown has no change waiting to be confirmed on {router}. If a "
                       f"confirm timer ran out, the router has rolled the change back: check "
                       f"with a show command and start again with a dry run.", label)
    if not pending.checked:
        return Verdict("deny", "check-before-confirm",
                       f"Check the result first: run a show command on {router} (for example "
                       f"'show bgp summary'), then call confirm_commit again. If it is not "
                       f"confirmed, {router} rolls back by itself.",
                       label, pending.change_hash)
    return Verdict("allow", "confirm-after-check", label=label, change_hash=pending.change_hash)


def _commit(policy, state, args):
    router = args.get("router_name", "")
    label = policy.label(router)
    digest = change_hash(router, args)
    if router in state.pending:
        return Verdict("deny", "unconfirmed-change-pending",
                       f"{router} has an unconfirmed change. A new commit or dry run would "
                       f"confirm it. Check it and call confirm_commit, or wait for it to roll "
                       f"back.", label, digest)
    if args.get("dry_run"):
        return Verdict("allow", "dry-run", label=label, change_hash=digest)
    if label != "production":
        return Verdict("allow", "lab", label=label, change_hash=digest)

    plan = state.plans.get(digest)
    if plan is None:
        return Verdict("deny", "plan-first",
                       f"{router} is production. Dry-run this exact change first "
                       f"(same router_name and config_text with dry_run=true), then commit.",
                       label, digest)
    found = plan.findings
    denied = sorted(set(found) & policy.deny_findings)
    if denied:
        return Verdict("deny", "deny-finding",
                       f"This change could cut management access to {router} "
                       f"({', '.join(denied)}). It is not allowed through the agent.",
                       label, digest, found)
    if not args.get("confirm_timeout_mins"):
        return Verdict("deny", "rollback-not-armed",
                       f"{router} is production. Commit with confirm_timeout_mins (for example "
                       f"5) so the router rolls back by itself if the change is not confirmed.",
                       label, digest, found)
    if set(found) <= policy.allow_findings:
        return Verdict("allow", "allowlisted-change", label=label, change_hash=digest,
                       findings=found)
    return Verdict("ask", "approval-required",
                   f"{router} is production and this change ({', '.join(found)}) needs a human "
                   f"approval.", label, digest, found)
