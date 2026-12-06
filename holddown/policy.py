"""Policy: facts from policy.yaml, and decide().

decide() is a pure function of the call, the policy, the session state and the clock. It never
talks to a router or to a model. What differs per upstream server (argument names, reply
texts) comes from the policy's server, and what differs per kind of router (the diff
classifier, the command rules) from the platform the policy gives each router: see
holddown.adapters.

A policy says which platform a router is in one of two ways. `upstream.adapter` names one
adapter for every router. `upstream.server` names the server alone, and then each router
has its platform under `devices`; a router that is not listed there has none, and nothing
but a read is forwarded for it.
"""
import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import adapters
from . import inventory as inv
from . import notify as nt


@dataclass(frozen=True)
class Verdict:
    decision: str                 # allow | deny | ask
    rule: str
    reason: str = ""
    label: str = ""
    change_hash: str = ""
    findings: tuple = ()
    request: str = ""             # the approval request that let it through, and who
    approver: str = ""            # signed it


@dataclass
class Policy:
    upstream: dict
    server: adapters.Server
    devices: dict                 # router -> environment label, from the policy file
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
    four_eyes: bool = False       # the requester may not approve their own change
    break_glass: bool = False     # ... unless they say why, and that is logged
    max_timer: int = 900          # longest rollback timer on a production router, seconds
    plan_ttl: int = 3600          # seconds a dry run stays good for its commit
    bgp_check: bool = True        # no confirm before the BGP sessions are as the change means
    inventory: inv.Inventory | None = None     # facts from a source of truth, if configured
    notify: nt.Notifier | None = None          # where a person is told of a few events
    raw: dict = field(default_factory=dict, repr=False)
    # The adapter of every router that `devices` gives no platform: the one a policy names
    # with `upstream.adapter`. None in a policy with `upstream.server`.
    default: adapters.Adapter | None = None
    platforms: dict = field(default_factory=dict)      # router -> its adapter, from `devices`
    # platform name -> allow_prefixes, where `commands.platforms` gives it its own
    platform_prefixes: dict = field(default_factory=dict)

    @property
    def adapter(self):
        """The one adapter of a policy that has `upstream.adapter`."""
        if self.default is None:
            raise AttributeError("this policy has a platform per router: use adapter_for()")
        return self.default

    def adapter_for(self, router):
        """The adapter for a router, or None when the policy does not say what it is."""
        return self.platforms.get(router, self.default) if isinstance(router, str) \
            else self.default

    def adapters(self):
        """Every adapter this policy can give a router, by platform name."""
        found = {a.platform.name: a for a in self.platforms.values()}
        if self.default is not None:
            found.setdefault(self.default.platform.name, self.default)
        return found

    def prefixes(self, adapter):
        return self.platform_prefixes.get(adapter.platform.name, self.allow_prefixes)

    def grace(self, router):
        """Seconds after a timer before the router is looked at; None for a router that is
        not this policy's to look at."""
        adapter = self.adapter_for(router)
        return adapter.rollback_grace if adapter else None

    @property
    def scope(self):
        """What keeps this policy's records on disk apart from another's. Policies for one
        server with a platform per router share theirs."""
        return self.default.name if self.default else self.server.name

    def label(self, router):
        """production unless something says otherwise. With an inventory, only the
        inventory says: the `devices` list of the policy file is not consulted."""
        if self.inventory is not None:
            return self.inventory.label(router)
        return self.devices.get(router, "production")

    def mgmt(self, router):
        """The router's management interfaces by name, if an inventory gives them."""
        return self.inventory.mgmt(router) if self.inventory is not None else None


def config_dir():
    """~/.config/holddown (XDG_CONFIG_HOME respected)."""
    return Path(os.environ.get("XDG_CONFIG_HOME") or "~/.config").expanduser() / "holddown"


def default_path():
    """$HOLDDOWN_POLICY, else policy.yaml in the user's Holddown configuration folder."""
    if os.environ.get("HOLDDOWN_POLICY"):
        return Path(os.environ["HOLDDOWN_POLICY"]).expanduser()
    return config_dir() / "policy.yaml"


def signers_path(policy_path, configured=None):
    """The allowed_signers file for a policy.

    The one the policy names, else one next to the policy file, else the user's common one
    in their Holddown configuration folder: the same approvers for every policy that does
    not bring its own.
    """
    if configured:
        return Path(configured).expanduser()
    beside = Path(policy_path).parent / "allowed_signers"
    return beside if beside.exists() else config_dir() / "allowed_signers"


def _upstream(up):
    """(server, default adapter) of a policy's `upstream` section."""
    if "server" in up and "adapter" in up:
        raise SystemExit("holddown: the policy's upstream has both `server` and `adapter`. "
                         "Give `adapter` for one platform, or `server` and a platform for "
                         "each router under `devices`.")
    if "server" in up:
        return adapters.server(str(up["server"])), None
    default = adapters.get(str(up.get("adapter", "junos")))
    return default.server, default


def _platform(server, name, where):
    if server.platform(name) is None:
        raise SystemExit(f"holddown: {where}: the server {server.name} has no platform "
                         f"'{name}' (it has: {', '.join(server.platforms)}).")
    return server.platform(name)


def _devices(listed, server, default):
    """({router: label}, {router: adapter}) from the `devices` section. An entry is a label,
    or `{platform: ..., env: ...}`; `env` is production when it is left out."""
    labels, platforms = {}, {}
    made = {default.platform.name: default} if default else {}     # one adapter a platform
    for router, entry in listed.items():
        router = str(router)
        if not isinstance(entry, dict):
            if default is None:
                raise SystemExit(
                    f"holddown: devices: {router} has no platform. With `upstream.server` "
                    f"every router is listed as `{router}: {{platform: ..., env: ...}}` "
                    f"(platforms: {', '.join(server.platforms)}).")
            labels[router] = entry
            continue
        extra = sorted(set(entry) - {"platform", "env"})
        if extra:
            raise SystemExit(f"holddown: devices: {router} has {', '.join(extra)}; an entry "
                             f"takes `platform` and `env`.")
        labels[router] = entry.get("env", "production")
        if "platform" in entry:
            platform = _platform(server, str(entry["platform"]), f"devices: {router}")
            platforms[router] = made.setdefault(
                platform.name, adapters.Adapter(platform.name, server, platform))
        elif default is None:
            raise SystemExit(f"holddown: devices: {router} has no platform "
                             f"(platforms: {', '.join(server.platforms)}).")
    return labels, platforms


def load(path=None):
    path = Path(path).expanduser() if path else default_path()
    if not path.exists():
        raise SystemExit(f"holddown: no policy at {path}. Run `holddown init` to create one.")
    raw = yaml.safe_load(path.read_text())
    server, default = _upstream(raw["upstream"])
    labels, platforms = _devices(raw.get("devices") or {}, server, default)
    commands = raw.get("commands") or {}
    own = {_platform(server, str(name), "commands: platforms").name:
           tuple(p.lower() for p in (said or {}).get("allow_prefixes") or [])
           for name, said in (commands.get("platforms") or {}).items()}
    tools, prod = raw["tools"], raw.get("production", {})
    approvals = raw.get("approvals") or {}
    signers = approvals.get("allowed_signers")
    return Policy(
        upstream=raw["upstream"],
        server=server,
        devices=labels,
        hidden=set(tools.get("hidden") or []),
        read=set(tools.get("read") or []),
        command=set(tools.get("command") or []),
        commit=tools["commit"],
        confirm=tools["confirm"],
        allow_prefixes=tuple(p.lower() for p in commands.get("allow_prefixes") or []),
        deny_findings=set(prod.get("deny_findings") or []),
        allow_findings=set(prod.get("allow_findings") or []),
        allowed_signers=signers_path(path, signers),
        approval_ttl=60 * int(approvals.get("ttl_minutes", 15)),
        four_eyes=approvals.get("four_eyes") is True,
        break_glass=approvals.get("break_glass") is True,
        max_timer=60 * int(prod.get("max_timer_minutes", 15)),
        plan_ttl=60 * int(prod.get("plan_ttl_minutes", 60)),
        bgp_check=prod.get("bgp_check") is not False,
        inventory=inv.load(raw.get("inventory")),
        notify=nt.load(raw.get("notify")),
        raw=raw,
        default=default,
        platforms=platforms,
        platform_prefixes=own,
    )


def same_person(one, other):
    """Whether a requester name and a signer name are the same person. An unnamed
    requester counts as anybody, so that a missing name never passes the four-eyes rule."""
    return not one or not other or one.strip().lower() == other.strip().lower()


TAG = "[holddown"


def commit_tag(digest, user="", request="", approver=""):
    """What Holddown adds to a commit comment: enough to find the change in the audit log."""
    parts = [f"change={digest[:8]}"]
    parts += [f"by={user}"] if user else []
    parts += [f"req={request}", f"approved={approver}"] if request else []
    return f"{TAG} {' '.join(parts)}]"


def change_hash(adapter, router, args):
    """Identity of a change: router, format and config text. Nothing else."""
    fmt = args.get(adapter.format, "set") if adapter.format else adapter.name
    body = [router, fmt, (args.get(adapter.config) or "").strip()]
    return hashlib.sha256(json.dumps(body).encode()).hexdigest()


def pipe_stages(text):
    """What follows each | of a command that is outside double quotes, or None when the
    quoting cannot be read with certainty (an open quote, a backslash)."""
    if "\\" in text or text.count('"') % 2:
        return None
    stages, quoted, start = [], False, 0
    for at, char in enumerate(text):
        if char == '"':
            quoted = not quoted
        elif char == "|" and not quoted:
            stages.append(text[start:at])
            start = at + 1
    stages.append(text[start:])
    return [stage.strip() for stage in stages[1:]]


def command_allowed(policy, command, adapter=None):
    """Whether a command may be run on a router of this adapter's kind; without one, of
    the policy's one adapter."""
    adapter = adapter or policy.adapter
    command = command if isinstance(command, str) else ""
    # One line of plain characters. A carriage return ends the command on the router and
    # starts another one ("show version\rreload"), and a tab completes a word on its command line.
    if not (command.isascii() and command.isprintable()) or ";" in command:
        return False
    text = " ".join(command.split()).lower()
    if not text or any(banned in text for banned in adapter.command_banned):
        return False
    # Routers take a keyword cut short ("show tech" is show tech-support), so a word that
    # one of these keywords starts with is refused too.
    words = text.replace('"', " ").split()
    if any(keyword.startswith(word) for word in words[1:]
           for keyword in adapter.command_keywords):
        return False
    if adapter.pipes is not None and "|" in text:
        # A pipe can write a file on the router ("| save", or just "|s"), so each stage
        # has to start with a word the adapter lists. Where the adapter lists the options
        # of a stage as well, no other word of the stage may start with a dash: the router
        # hands those to a program that reads or writes files with them.
        stages = pipe_stages(text)
        for stage in stages or [""]:
            first, *rest = stage.split() or [""]
            if first not in adapter.pipes:
                return False
            if isinstance(adapter.pipes, dict) and any(
                    word.lstrip('"').startswith("-")
                    and word.strip('"') not in adapter.pipes[first] for word in rest):
                return False
    return any(text == p or text.startswith(p + " ") for p in policy.prefixes(adapter))


def commit_differs(adapter, plan, committed, mgmt=()):
    """Why the change a commit made is not the change its dry run showed, or "".

    The router is asked twice what a change does: at the dry run, which is what the rules
    and the approver judged, and at the commit. The configuration can move in between, and
    an upstream can do something else than it said.
    """
    if committed is None:
        return "the reply to the commit does not say what changed"
    if adapter.predicted_diff:
        extra = sorted(set(adapter.findings(committed, mgmt)) - set(plan.findings))
        return f"the router's change holds what the dry run did not: {', '.join(extra)}" \
            if extra else ""

    def lines(diff):
        return sorted(" ".join(line.split()) for line in diff.splitlines() if line.strip())
    if lines(committed) != lines(plan.diff):
        return "the change list of the commit is not the change list of the dry run"
    return ""


def state_problems(pending, now):
    """Why the BGP sessions are not what the change waiting to be confirmed means them to
    be; empty when they are. `now` is {neighbour: Established}, or None when the sessions
    could not be read."""
    if now is None:
        return ["the BGP sessions could not be read"]
    problems = []
    for peer, want in sorted(pending.expect.items()):
        up = now.get(peer, False)
        if want == "up" and not up:
            problems.append(f"{peer} is not Established, and the change means it to be")
        elif want == "down" and up:
            problems.append(f"{peer} is still Established, and the change takes it down")
    if not pending.wide:
        for peer, was in sorted((pending.bgp_before or {}).items()):
            if was and peer not in pending.expect and not now.get(peer, False):
                problems.append(f"{peer} was Established before the change and is not now")
    return problems


def rollback_state(adapter, pending, text):
    """What a new dry run of a change says about its rollback, after its timer ran out:
    "rolled-back", "still-in-place", "unclear" (the router answered, with something else)
    or "unseen" (the dry run failed, so the router was not looked at), and a note for the
    last two.

    A change that is still on the router has nothing left to change; one that was rolled
    back would change what it changed the first time.
    """
    def lines(diff):
        return sorted(" ".join(line.split()) for line in diff.splitlines() if line.strip())
    reply = text.lstrip()
    if adapter.no_change and reply.startswith(adapter.no_change):
        return "still-in-place", ""
    if not reply.startswith(adapter.dry_run_ok):
        return "unseen", f"the dry run failed: {reply[:200]}"
    again = lines(adapter.diff_of(text))
    if not again:
        return "still-in-place", ""
    if pending.diff is None or again == lines(pending.diff):
        return "rolled-back", ""
    return "unclear", "a dry run of the change now shows another diff than the first time"


def answered(adapter, args, text):
    """The routers a successful command call got an answer from. A command after a commit
    is the check a confirm waits for, and a router that only gave an error was not looked
    at."""
    routers = routers_of(adapter, args)
    if not adapter.batch_results or not isinstance(args.get(adapter.routers or ""), list):
        return routers
    results = adapter.batch_results(text)
    return [router for router in routers if results.get(router) is not None
            and not results[router].lstrip().startswith(adapter.failure_prefixes)]


def routers_of(adapter, args):
    names = args.get(adapter.routers) if adapter.routers else None
    if isinstance(names, list):
        return [str(n) for n in names]
    return [str(args[adapter.router])] if args.get(adapter.router) else []


def mistyped(adapter, args):
    """Why the dry-run flag or the timer cannot be taken at face value, or "".

    Holddown reads both to decide; the upstream reads them again to act. A value the two
    could read differently (the string "false", a timer of "0") is refused, so that a call
    judged as a dry run is never run as a commit, nor one judged as timed run without a timer.
    """
    flag, timer = args.get(adapter.dry_run), args.get(adapter.timer)
    if flag is not None and not isinstance(flag, bool):
        return f"{adapter.dry_run} must be true or false, not {flag!r}."
    if timer is not None and (isinstance(timer, bool) or not isinstance(timer, int)
                              or timer < 0):
        return f"{adapter.timer} must be a whole number, not {timer!r}."
    return ""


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


NEXT_DENIED = ("a person has to make it, on the router. Do not retry it, reword it or split "
               "it into smaller changes; tell the human what you wanted to change and why.")


def forecast(policy, router, findings):
    """What a commit of a change with these findings will meet, said at its dry run."""
    a, label = policy.adapter_for(router), policy.label(router)
    if label != "production":
        return f"Holddown: {router} is {label}, so this change can be committed as it is."
    what = ", ".join(findings) or "no change found"
    denied = sorted(set(findings) & policy.deny_findings)
    if denied:
        return (f"Holddown: a commit of this change will be refused. It could cut management "
                f"access to {router} ({', '.join(denied)}): {NEXT_DENIED}")
    steps = (f"commit the identical change with {a.timer} (for example {a.timer_example}), "
             f"check the result with a show command, then call {policy.confirm}")
    if set(findings) <= policy.allow_findings:
        return (f"Holddown: this change ({what}) can be committed on {router} without an "
                f"approval. Next: {steps}.")
    return (f"Holddown: a commit of this change ({what}) on {router} will need a human "
            f"approval. Next: commit the identical change with {a.timer} (for example "
            f"{a.timer_example}); the refusal will carry the request id to give the human.")


def decide(policy, state, tool, args):
    """Verdict for one tool call. `state` is a holddown.state.Session."""
    if tool in policy.hidden:
        return Verdict("deny", "hidden-tool", f"{tool} is not available through Holddown.")
    if tool in policy.read:
        return Verdict("allow", "read")
    if tool in policy.command:
        return _command(policy, args)
    if tool in (policy.confirm, policy.commit):
        router = args.get(policy.server.router, "")
        if policy.adapter_for(router) is None:
            return _unknown(policy, [str(router)] if router else [])
        return (_confirm if tool == policy.confirm else _commit)(policy, state, args)
    return Verdict("deny", "unknown-tool", f"{tool} is not in the Holddown catalogue.")


def _unknown(policy, routers):
    """The refusal for a router whose platform the policy does not give. Without it there
    is no telling which rules read its commands and its diffs, and a guess could be the
    wrong classifier."""
    what = (f"what kind of router {', '.join(routers)} is" if routers
            else "which router this call is for (it names none)")
    return Verdict("deny", "unknown-platform",
                   f"Holddown's policy does not say {what}, so the call cannot be judged. "
                   f"The routers it lists: {', '.join(sorted(policy.platforms)) or 'none'}. "
                   f"Do not retry it; a person has to add the router, with its platform, "
                   f"to the policy file.",
                   policy.label(routers[0]) if len(routers) == 1 else "")


def _command(policy, args):
    """A command is judged by the rules of each router it is for, and has to pass them all."""
    command, routers = args.get(policy.server.command), routers_of(policy.server, args)
    named = {router: policy.adapter_for(router) for router in routers} or {"": policy.default}
    strangers = [router for router, adapter in named.items() if adapter is None]
    if strangers:
        return _unknown(policy, [router for router in strangers if router])
    for router, adapter in named.items():
        if not command_allowed(policy, command, adapter):
            where = "" if policy.default is adapter else \
                f"{router} is {adapter.platform.name}. "
            return Verdict("deny", "command-not-allowed", where + adapter.command_refusal
                           + " A command is one line of plain ASCII text.")
    return Verdict("allow", "show-command")


def _whose(user):
    return f"{user}'s agent" if user else "another agent connection"


def _confirm(policy, state, args):
    router = args.get(policy.server.router, "")
    a = policy.adapter_for(router)
    label = policy.label(router)
    pending = state.pending.get(router)
    if label != "production":
        return Verdict("allow", "confirm", label=label)
    if pending is None:
        return Verdict("deny", "nothing-to-confirm",
                       f"Holddown has no change waiting to be confirmed on {router}. If a "
                       f"confirm timer ran out, the router should have rolled the change back: "
                       f"check with a show command and start again with a dry run.", label)
    if pending.user != state.user:
        left = max(0, int(pending.deadline - time.time()))
        return Verdict("deny", "not-yours",
                       f"The unconfirmed change on {router} was made by "
                       f"{_whose(pending.user)}, and only that agent can confirm it. "
                       f"{router} rolls it back by itself in {left} seconds if it does not.",
                       label, pending.change_hash)
    if time.time() >= pending.deadline:
        return Verdict("deny", "timer-ran-out",
                       f"The timer of the change on {router} has run out, so there is "
                       f"nothing to confirm: {router} should be rolling it back. Holddown "
                       f"will ask {router} whether it did and say so at a later call. To "
                       f"make the change again, start with a dry run once that is known.",
                       label, pending.change_hash)
    if pending.differs:
        return Verdict("deny", "commit-differs",
                       f"What {router} changed at the commit is not what the dry run showed "
                       f"({pending.differs}), so Holddown will not confirm it. {router} "
                       f"rolls back by itself when the timer runs out. Tell the human; do "
                       f"not commit again before they have looked.",
                       label, pending.change_hash)
    if not pending.checked:
        return Verdict("deny", "check-before-confirm",
                       f"Check the result first: run a show command on {router} (for example "
                       f"'{a.example_check}'), then call {policy.confirm} again. If it is not "
                       f"confirmed, {router} rolls back by itself.",
                       label, pending.change_hash)
    return Verdict("allow", "confirm-after-check", label=label, change_hash=pending.change_hash)


def _commit(policy, state, args):
    router = args.get(policy.server.router, "")
    a = policy.adapter_for(router)
    label = policy.label(router)
    digest = change_hash(a, router, args)
    problem = mistyped(a, args) or a.config_problem(args.get(a.config) or "")
    if not problem and a.comment and TAG in str(args.get(a.comment) or "").lower():
        problem = f"{a.comment} may not contain '{TAG}': Holddown writes that tag itself."
    if problem:
        return Verdict("deny", "bad-argument", problem, label, digest)
    held = state.pending.get(router)
    if held is not None and held.user != state.user:
        return Verdict("deny", "unconfirmed-change-pending",
                       f"{router} has an unconfirmed change, made by {_whose(held.user)}. "
                       f"Nothing else is committed or dry-run on {router} until that change "
                       f"is confirmed or rolled back and Holddown has looked at the router; "
                       f"try again in a few minutes.", label, digest)
    if held is not None:
        return Verdict("deny", "unconfirmed-change-pending",
                       f"{router} has an unconfirmed change. A new commit or dry run would "
                       f"confirm it. Check it and call {policy.confirm}, or wait for it to roll "
                       f"back.", label, digest)
    if args.get(a.dry_run):
        return Verdict("allow", "dry-run", label=label, change_hash=digest)
    if label != "production":
        return Verdict("allow", "lab", label=label, change_hash=digest)

    plan = state.plans.get(digest)
    if plan is None and digest in state.used:
        return Verdict("deny", "plan-first",
                       f"{router} is production, and the dry run of this change was used up "
                       f"by an earlier commit of it: a dry run serves one commit. Check with a "
                       f"show command whether that commit is still in place; to make the "
                       f"change again, dry-run it again (same {a.router} and {a.config} with "
                       f"{a.dry_run}=true), then commit.",
                       label, digest)
    if plan is not None and time.time() - plan.created_at > policy.plan_ttl:
        return Verdict("deny", "plan-first",
                       f"{router} is production, and the dry run of this change is older "
                       f"than {policy.plan_ttl // 60} minutes: the router may have changed "
                       f"since. Dry-run it again (same {a.router} and {a.config} with "
                       f"{a.dry_run}=true), then commit.", label, digest)
    if plan is None:
        return Verdict("deny", "plan-first",
                       f"{router} is production. Dry-run this exact change first "
                       f"(same {a.router} and {a.config} with {a.dry_run}=true), then commit.",
                       label, digest)
    found = plan.findings
    denied = sorted(set(found) & policy.deny_findings)
    if denied:
        return Verdict("deny", "deny-finding",
                       f"This change could cut management access to {router} "
                       f"({', '.join(denied)}). It is not allowed through the agent, with or "
                       f"without approval: {NEXT_DENIED}",
                       label, digest, found)
    if not args.get(a.timer):
        return Verdict("deny", "rollback-not-armed",
                       f"{router} is production. Commit with {a.timer} (for example "
                       f"{a.timer_example}) so the router rolls back by itself if the change is "
                       f"not confirmed.",
                       label, digest, found)
    if a.timer_seconds * args[a.timer] > policy.max_timer:
        longest = policy.max_timer // a.timer_seconds
        return Verdict("deny", "timer-too-long",
                       f"{router} is production, where a change may stay unconfirmed for "
                       f"{policy.max_timer // 60} minutes at most. Commit with {a.timer} of "
                       f"{longest} or less.", label, digest, found)
    if set(found) <= policy.allow_findings:
        return Verdict("allow", "allowlisted-change", label=label, change_hash=digest,
                       findings=found)
    return Verdict("ask", "approval-required",
                   f"{router} is production and this change ({', '.join(found)}) needs a human "
                   f"approval.", label, digest, found)
