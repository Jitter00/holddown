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
import ipaddress
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import adapters, topology
from . import events as ev
from . import inventory as inv
from . import journal as jn
from . import notify as nt
from . import redact as rd
from . import reword as rw
from . import slack as sl
from . import writes as wr
from .adapters import FINDINGS, covers


@dataclass(frozen=True)
class Verdict:
    decision: str                 # allow | deny | ask
    rule: str
    reason: str = ""
    change_hash: str = ""
    findings: tuple = ()
    request: str = ""             # the approval request that let it through, and who
    approver: str = ""            # signed it
    change_set: str = ""          # the hash of the change set the call is part of, if any
    four_eyes: bool = False       # this request needs an approver who is not the requester


MAIN = "policy"                   # the policy of a folder with one: policy.yaml


@dataclass
class Policy:
    upstream: dict                # how to start the one server; empty with `upstreams`
    server: adapters.Server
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
    approval_wait: int = 50       # seconds one call of the wait tool holds on
    max_open: int = 5             # approval requests one agent can have waiting
    four_eyes: bool = False       # the requester may not approve their own change
    # What the impact analysis makes a change meet: {finding: action}, the
    # findings of IMPACT_FINDINGS and the actions of IMPACT_ACTIONS. Absent: nothing.
    impact_rules: dict = field(default_factory=dict)
    break_glass: bool = False     # ... unless they say why, and that is logged
    max_timer: int = 900          # longest rollback timer, seconds
    plan_ttl: int = 3600          # seconds a dry run stays good for its commit
    # Whether a change has to say why: the change request a
    # person put on file, or a reason in the agent's own words.
    reason_required: bool = False
    # Whether a reason has to come with evidence Holddown can read from a router, and
    # the program that judges a reason, where the policy names one.
    evidence_required: bool = False
    summary_required: bool = False      # ... and with a summary and what it could affect
    reason_validator: tuple = ()
    # The witness: the program Holddown reads a router with itself after a commit
    # (holddown/witness.py), and whether a change that it could not read is
    # held back.
    witness: tuple = ()
    witness_required: bool = True
    # The monitoring systems an agent's evidence may name a query on: see events.py.
    events: dict = field(default_factory=dict)
    bgp_check: bool = True        # no confirm before the BGP sessions are as the change means
    # Dry-run a change again just before its commit, and refuse the commit when
    # the router's diff is no longer the one that was judged and approved.
    recheck_diff: bool = True
    inventory: inv.Inventory | None = None     # facts from a source of truth, if configured
    topology: object = None                    # holddown.topology.Topology
    writes: wr.Writes | None = None             # what is set live in the source of truth
    journal: jn.Journal | None = None          # where the end of a change is written down
    notify: nt.Notifier | None = None          # where a person is told of a few events
    slack: sl.Config | None = None             # approvals given in Slack (holddown/slack.py)
    # The impact analysis reworded by a model for the approver (holddown/reword.py).
    reword: rw.Config | None = None
    raw: dict = field(default_factory=dict, repr=False)
    # The adapter of every router that `devices` gives no platform: the one a policy names
    # with `upstream.adapter`. None in a policy with `upstream.server`.
    default: adapters.Adapter | None = None
    platforms: dict = field(default_factory=dict)      # router -> its adapter, from `devices`
    upstreams: dict = field(default_factory=dict)      # server -> how to start it
    routers: tuple = ()           # every router that `devices` names
    # The routers an older policy labels lab. They have the rules of every router now, and
    # the proxy says so when it starts.
    was_lab: tuple = ()
    # platform name -> allow_prefixes, where `commands.platforms` gives it its own
    platform_prefixes: dict = field(default_factory=dict)
    # Standing checks: router -> the BGP neighbours that have to be Established before
    # any change on it is confirmed.
    established: dict = field(default_factory=dict)
    # ... and what the proxy tries from a router before a confirm: router -> [address,
    # source] pairs that have to answer a ping from it, and router -> [prefix, next hop]
    # pairs that have to be in its routing table. See probes().
    reachable: dict = field(default_factory=dict)
    routed: dict = field(default_factory=dict)
    # The baseline: the kinds of state (BASELINE) a router is read for before
    # a commit and again before a confirm. What was up before the change has to be up
    # after it, and a routing table may not have lost more than routes_drop percent of
    # its routes, unless the change said so before it was approved (EXPECTED).
    baseline: tuple = ()
    routes_drop: int = 10
    # Change files: the folder a person keeps them in, and whether a change set needs one.
    changes_dir: Path = Path("changes")
    changes_required: bool = False
    # How the members of a change set are committed: "in-order", one after the other in
    # the set's order (the far router first, so that a change cannot cut the path to a
    # router not yet committed), or "together", all at once, where every router is
    # managed out of band and no change can cut the path to another.
    set_commit: str = "in-order"
    # The upstream's tool that takes an unconfirmed change back now, where it has one, and
    # the seconds a change gets for its checks to pass before Holddown uses it. 0: a change
    # has until its timer, and the router rolls it back.
    rollback: str = ""
    # The upstream's tool that renders a template and can commit the result itself, where
    # the server has one. Holddown has it render only; see adapters.Template.
    template: str = ""
    check_seconds: int = 0
    # Secrets in what the routers show are replaced before the text leaves Holddown: in
    # replies to the agent, and in the diffs an approver, Slack and the audit log get.
    redact: rd.Redactor = field(default_factory=rd.Redactor)
    # Which policy this is: its network ("" for one that is in no network's folder) and the
    # name of its file, "policy" but for a network's further servers. See place().
    network: str = ""
    name: str = MAIN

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
        found = {}
        for a in self.platforms.values():
            # Two servers can each have a platform of one name, with other rules.
            name = a.platform.name
            if name in found and found[name] is not a:
                name = f"{name}, {a.server.name}"
            found[name] = a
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
        server with a platform per router share theirs. Those of another network never do:
        its `edge1` is another router."""
        # With `upstreams` it is the network's, whatever its servers: two of them can never
        # hold a change on one router without knowing of each other.
        kind = self.default.name if self.default else self.server.name
        return f"{self.network}.{kind}" if self.network else kind

    @property
    def origin(self):
        """What a record says of the policy it comes from: nothing for the usual one."""
        return {**({"network": self.network} if self.network else {}),
                **({"policy": self.name} if self.name != MAIN else {})}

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


NETWORKS = "networks"             # the folder that holds a folder per network
BASTION = Path("/etc/holddown")   # where deploy/install-bastion.sh keeps the policies
NETWORK_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


def named(name):
    """A network's name, which becomes part of a path. SystemExit when it
    cannot be one: it can come from a file that approvers may write."""
    if not isinstance(name, str) or not NETWORK_NAME.fullmatch(name):
        raise SystemExit(f"holddown: network {str(name)[:80]!r}: a name has small letters, "
                         f"digits and -, and starts with a letter or digit")
    return name


def place(path):
    """(network, base folder) of a policy file. `BASE/networks/NAME/policy.yaml` is the policy
    of the network NAME; any other file is in no network, and its own folder is the base.

    The path decides, and not an option, so that the same file is always the same network,
    however it was chosen."""
    path = Path(os.path.abspath(Path(path).expanduser()))
    for one in (path, path.resolve()):
        if one.parent.parent.name == NETWORKS:
            return named(one.parent.name), one.parent.parent.parent
    return "", path.parent


def base_dir():
    """The folder that holds `networks/`: that of the policy in use, or above its network."""
    return place(default_path())[1]


def on_bastion():
    """Whether the policy in use is one of a bastion install. The agent is then on another
    machine, and its MCP client is not here to register a proxy with."""
    return base_dir() == BASTION


def network_path(network):
    """The file of a network's one policy."""
    return base_dir() / NETWORKS / named(network) / f"{MAIN}.yaml"


def path_of(record):
    """The policy file a record came from, or None for the policy in use: a record of
    before networks, or one of a policy file that is not in the usual place. A network's
    policy is never replaced by another."""
    network, name = record.get("network") or "", record.get("policy") or MAIN
    if network:
        return network_path(network)
    here = default_path()
    if (place(here)[0], here.stem) == ("", name):
        return None
    if not isinstance(name, str) or not NETWORK_NAME.fullmatch(name):
        return None
    beside = base_dir() / f"{name}.yaml"
    return beside if beside.exists() else None


def load_for(record):
    """The policy a request is judged by: the one it came from."""
    path = path_of(record)
    return load(path) if path else load()


def signers_path(policy_path, configured=None):
    """The allowed_signers file for a policy.

    The one the policy names, else one next to the policy file, else, for a network, the
    one in the folder above `networks/`, else the user's common one in their Holddown
    configuration folder: the same approvers for every policy that does not bring its own.
    """
    if configured:
        return Path(configured).expanduser()
    for folder in (Path(policy_path).parent, place(policy_path)[1]):
        if (folder / "allowed_signers").exists():
            return folder / "allowed_signers"
    return config_dir() / "allowed_signers"


# The reason an agent gives for a change it decided on itself: an argument Holddown adds
# to the commit tool and to its own change-set tool, and never passes on to the router.
REASON = "reason"
REASON_MAX = 400
REASON_HELP = ("Why this change is made, in a sentence or two, when no change request "
               "covers it: what you saw and what the change is meant to do. The human who "
               "reviews the change reads it next to the diff, and it goes to the audit "
               "log. Leave it out for a change a person asked for through a change "
               "request.")


def reason_problem(value):
    """Why a reason cannot be taken as it is; nothing when it can. It is shown in a
    person's terminal, so it is one paragraph of printable text."""
    if not isinstance(value, str) or not value.strip():
        return f"`{REASON}` is a sentence or two of text."
    if len(value) > REASON_MAX:
        return f"`{REASON}` is {REASON_MAX} characters at most; this one has {len(value)}."
    if not all(c.isprintable() for c in value):
        return f"`{REASON}` is one paragraph of plain text: no line breaks or control characters."
    return ""


# What the change does and what it could affect, in the agent's words: for a change that
# is more than a line or two, the approver reads this before the diff.
SUMMARY, AFFECTED = "summary", "affected"
# The kinds of state a baseline holds, and the argument a dry run names what its change
# is meant to take down with. BGP sessions are read as they always were (bgp_check).
BASELINE = ("interfaces", "ospf", "routes")
EXPECTED = "expected_down"
EXCUSABLE = ("bgp", *BASELINE)
EXPECTED_MAX, EXPECTED_NAME_MAX = 20, 80
THING = {"bgp": "BGP session", "interfaces": "interface", "ospf": "OSPF neighbour",
         "routes": "routing table"}
THINGS = {"bgp": "BGP sessions", "interfaces": "interfaces", "ospf": "OSPF neighbours",
          "routes": "routing tables"}
EXPECTED_HELP = (
    "What this change is meant to take down, where it is: Holddown reads the router "
    "before the commit and again before the confirm, and anything that was up before and "
    "is not after, and is not named here, undoes the change. An object with any of "
    "`interfaces` (names as the router lists them; a name covers its units), `bgp` "
    "(neighbour addresses), `ospf` (neighbour addresses) and `routes` (routing tables "
    "that may lose routes), each a list. A change that names anything here always needs "
    "a human approval, and the approver sees the list. Name only what the change needs.")


def expected_problem(expected):
    """Why what a change says it takes down cannot be taken as it is; "" when it can."""
    if (not isinstance(expected, dict) or not expected
            or not set(expected) <= set(EXCUSABLE)):
        return (f"`{EXPECTED}` is an object with any of {', '.join(EXCUSABLE)}, each a "
                f"list of names.")
    for kind, names in expected.items():
        if (not isinstance(names, list) or not 0 < len(names) <= EXPECTED_MAX
                or not all(isinstance(name, str) and name.strip() and name.isprintable()
                           and " " not in name.strip()
                           and len(name) <= EXPECTED_NAME_MAX for name in names)):
            return (f"`{EXPECTED}.{kind}` is a list of 1 to {EXPECTED_MAX} names, each "
                    f"one word of {EXPECTED_NAME_MAX} characters at most.")
    return ""


def expected_of(expected):
    """What a change says it takes down, tidied: {kind: names}, in a fixed order."""
    return {kind: list(dict.fromkeys(name.strip() for name in expected[kind]))
            for kind in EXCUSABLE if kind in expected}


def expected_text(expected, router=""):
    """The lines an approver is shown for what a change is meant to take down."""
    where = f"on {router}, " if router else ""
    return [f"{where}{THING[kind]} {name}" + (" may lose routes" if kind == "routes"
                                              else " may go down")
            for kind in EXCUSABLE for name in (expected or {}).get(kind, ())]


def _covers(names, name):
    """Whether one of the names a change gave covers this one: itself, or a unit of it."""
    return any(name == one or name.startswith(one + ".") for one in names)


PROBLEMS_SHOWN = 8


def baseline_problems(before, now, expected=None, drop=10):
    """Why a router is not in the state it was in before a change; empty when it is.
    `before` and `now` are {kind: what the platform's parser read}; a kind that cannot be
    read now counts against the change."""
    problems = []
    for kind in BASELINE:
        was = (before or {}).get(kind)
        if was is None:
            continue
        seen = (now or {}).get(kind)
        if seen is None:
            problems.append(f"the {THINGS[kind]} could not be read")
            continue
        allowed = (expected or {}).get(kind, ())
        for name, value in sorted(was.items()):
            if _covers(allowed, name):
                continue
            if kind == "routes":
                have = seen.get(name, 0)
                if value and have * 100 < value * (100 - drop):
                    problems.append(f"routing table {name} had {value} routes before the "
                                    f"change and has {have} now, which is more than "
                                    f"{drop}% fewer")
            elif value and not seen.get(name):
                problems.append(f"{THING[kind]} {name} was up before the change and is "
                                f"not now")
    if len(problems) > PROBLEMS_SHOWN:
        problems = [*problems[:PROBLEMS_SHOWN],
                    f"and {len(problems) - PROBLEMS_SHOWN} more of the kind"]
    return problems
SUMMARY_MAX = 800
AFFECTED_MAX = 12           # entries
AFFECTED_ITEM_MAX = 120     # characters of one
SUMMARY_HELP = ("With a `reason`: what the change does, in plain words, for the human who "
                "approves it: which parts of the configuration it touches and what will "
                "behave differently afterwards. A few sentences; it is shown above the "
                "diff, as your words.")
AFFECTED_HELP = ("With a `reason`: what could be affected if the change goes wrong or "
                 "while it takes effect, one entry each, up to {most}: a device, a link, "
                 "a BGP session, a customer or a service, with a word on how (for example "
                 "`vsrx2: its session to 10.0.2.1 goes down`). Name what you know, and do "
                 "not leave out what you are unsure of.")


def impact_problem(summary, affected):
    """Why a summary and a list of what a change could affect cannot be taken as they
    are; nothing when they can."""
    if summary is not None:
        if not isinstance(summary, str) or not summary.strip():
            return f"`{SUMMARY}` is a few sentences of text."
        if len(summary) > SUMMARY_MAX:
            return (f"`{SUMMARY}` is {SUMMARY_MAX} characters at most; this one has "
                    f"{len(summary)}.")
        if not summary.isprintable():
            return f"`{SUMMARY}` is one paragraph of plain text: no line breaks."
    if affected is not None:
        if (not isinstance(affected, list) or not 0 < len(affected) <= AFFECTED_MAX
                or not all(isinstance(one, str) and one.strip() and one.isprintable()
                           and len(one) <= AFFECTED_ITEM_MAX for one in affected)):
            return (f"`{AFFECTED}` is a list of 1 to {AFFECTED_MAX} entries, each a line "
                    f"of plain text of {AFFECTED_ITEM_MAX} characters at most.")
    return ""


# Findings from the impact analysis of a change, and what a policy can make of
# each: a human approval even where the findings of the diff are allowlisted, an approver
# who is not the person the agent works for, or a refusal.
NO_REDUNDANT_PATH, IMPACT_UNKNOWN, IMPACT_UNDECLARED = (
    "no_redundant_path", "impact_unknown", "impact_undeclared")
IMPACT_FINDINGS = (NO_REDUNDANT_PATH, IMPACT_UNKNOWN, IMPACT_UNDECLARED)
APPROVE, FOUR_EYES, DENY = "approve", "four_eyes", "deny"
IMPACT_ACTIONS = (APPROVE, FOUR_EYES, DENY)


def _impact_rules(prod):
    rules = prod.get("impact") or {}
    if not isinstance(rules, dict) or not all(
            str(name) in IMPACT_FINDINGS and action in IMPACT_ACTIONS
            for name, action in rules.items()):
        raise SystemExit(f"holddown: commits: impact maps any of "
                         f"{', '.join(IMPACT_FINDINGS)} to one of "
                         f"{', '.join(IMPACT_ACTIONS)}")
    return {str(name): action for name, action in rules.items()}


def impact_findings(record, affected):
    """The findings of an impact analysis (its record) for the policy, given what the
    agent said the change could affect."""
    if not record:
        return []
    from .impact import SERVICE, UNKNOWN, undeclared
    found = []
    if record.get("verdict") == SERVICE:
        found.append(NO_REDUNDANT_PATH)
    if record.get("verdict") == UNKNOWN:
        found.append(IMPACT_UNKNOWN)
    if undeclared(record, affected):
        found.append(IMPACT_UNDECLARED)
    return found


def impact_text(record, affected, found):
    """Why each impact finding is there, in a few words for the agent and the approver."""
    from .impact import HEADLINE, undeclared
    said = []
    for name in found:
        if name == IMPACT_UNDECLARED:
            missed = undeclared(record, affected)
            said.append(f"{name}: `affected` does not name what Holddown found: "
                        + "; ".join(missed[:3]) + (f" and {len(missed) - 3} more"
                                                   if len(missed) > 3 else ""))
        else:
            said.append(f"{name}: {HEADLINE[record['verdict']]}")
    return " ".join(said)


def impact_verdict(policy, record, affected):
    """(denied, escalated, four_eyes, found): the impact findings the policy refuses, those
    that need an approval, whether an approver other than the requester is needed, and
    every impact finding with a rule."""
    found = [f for f in impact_findings(record, affected) if f in policy.impact_rules]
    denied = [f for f in found if policy.impact_rules[f] == DENY]
    escalated = [f for f in found if policy.impact_rules[f] in (APPROVE, FOUR_EYES)]
    four = any(policy.impact_rules[f] == FOUR_EYES for f in found)
    return denied, escalated, four, found


def _findings(prod, key):
    """A list of finding names from the `commits` section; an unknown name is refused, so a
    misspelt one cannot leave a change allowed or a lockout undenied."""
    names = prod.get(key) or []
    unknown = sorted(set(names) - set(FINDINGS))
    if unknown:
        raise SystemExit(f"holddown: commits: {key}: unknown finding(s) "
                         f"{', '.join(unknown)}; known: {', '.join(FINDINGS)}")
    return set(names)


def _reason_rule(value, name="reason"):
    if value not in (None, "required", "optional"):
        raise SystemExit(f"holddown: the policy's `commits: {name}` is `required` or "
                         f"`optional`.")
    return value == "required"


def _validator(command):
    if command is None:
        return ()
    if (not isinstance(command, list) or not command
            or not all(isinstance(word, str) and word for word in command)):
        raise SystemExit("holddown: the policy's `commits: reason_validator` is a list: "
                         "the program and its arguments. It is not run by a shell.")
    return (str(Path(command[0]).expanduser()), *command[1:])


def _witness(raw):
    """(the witness's program and its arguments, whether it has to answer)."""
    if raw is None:
        return (), True
    command = raw.get("command") if isinstance(raw, dict) else None
    if (not isinstance(command, list) or not command
            or not all(isinstance(word, str) and word for word in command)
            or not set(raw) <= {"command", "required"}
            or not isinstance(raw.get("required", True), bool)):
        raise SystemExit("holddown: the policy's `witness` has `command`, a list: the "
                         "program and its arguments, run with the router's name and a show "
                         "command after them, and not by a shell. `required` is true or "
                         "false.")
    # No shell expands a ~ for it, so Holddown does, as for the upstream's command.
    return (tuple(str(Path(word).expanduser()) if word.startswith("~") else word
                  for word in command), raw.get("required", True))


EVIDENCE = "evidence"
EVIDENCE_MAX = 5            # pieces of evidence with one reason
SHOWS_MAX = 200             # characters of the text a command's output has to hold
LINES_KEPT = 3              # matching lines of the output shown to the approver
VALIDATOR_SECONDS = 30
EVIDENCE_HELP = ("What the reason rests on, as something Holddown can read for itself: "
                 "up to {most} entries. An entry is {router}, `command` (a show command "
                 "you have run there) and `shows` (a piece of text from its output that "
                 "proves your point, such as an error counter or a session's state). "
                 "Holddown runs each command again and refuses the dry run if the output "
                 "does not hold that text; the lines that do are kept on record with the "
                 "request.")
EVENTS_HELP = (" Or, for an alert, a metric or a log line you acted on, an entry is "
               "`source` (one of: {sources}) and `query`: Holddown runs the query there "
               "itself and refuses the dry run if it returns nothing right now, so put "
               "the condition in the query; what it returns is shown to the human.")


def evidence_help(policy):
    sources = ", ".join(f"{name}, a {source.kind} query"
                        for name, source in policy.events.items())
    return (EVIDENCE_HELP.format(most=EVIDENCE_MAX, router=policy.server.router)
            + (EVENTS_HELP.format(sources=sources) if sources else ""))


def evidence_problem(policy, claims):
    """Why the evidence given with a reason cannot be used as it is; nothing when it
    can. A piece is a show command on a router of this policy, held to the command
    rules like any other, and a text its output has to hold; or a query on one of the
    policy's `events` sources."""
    key = policy.server.router
    shape = (f"`{EVIDENCE}` is a list of 1 to {EVIDENCE_MAX} entries, each with {key}, "
             f"`command` and `shows`, and nothing else"
             + (", or with `source` and `query`." if policy.events else "."))
    if not isinstance(claims, list) or not 0 < len(claims) <= EVIDENCE_MAX:
        return shape
    for claim in claims:
        if not isinstance(claim, dict) or not all(
                isinstance(value, str) for value in claim.values()):
            return shape
        if set(claim) == {"source", "query"}:
            if claim["source"] not in policy.events:
                return ("This policy has no source of events to ask."
                        if not policy.events else
                        f"`source` is one of: {', '.join(policy.events)}.")
            query = claim["query"].strip()
            if not 3 <= len(query) <= ev.QUERY_MAX or not query.isprintable():
                return f"`query` is 3 to {ev.QUERY_MAX} characters on one line."
            continue
        if set(claim) != {key, "command", "shows"}:
            return shape
        shows = claim["shows"].strip()
        if not 3 <= len(shows) <= SHOWS_MAX or not shows.isprintable():
            return (f"`shows` is 3 to {SHOWS_MAX} characters of plain text from one line "
                    f"of the command's output.")
        adapter = policy.adapter_for(claim[key])
        if adapter is None:
            return f"{claim[key] or 'That router'} is not a router of this policy."
        if not command_allowed(policy, claim["command"], adapter):
            return (f"The command of a piece of evidence is held to the command rules. "
                    f"{adapter.command_refusal}")
    return ""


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
    """({router: adapter}, [router that an older policy labels lab]) from the `devices`
    section. An entry is `{platform: ...}`. The environment labels of before, `router: lab` and
    `env`, are read and mean nothing: every router has the same rules."""
    platforms, lab = {}, []
    made = {default.platform.name: default} if default else {}     # one adapter a platform
    for router, entry in listed.items():
        router = str(router)
        env = entry.get("env", "production") if isinstance(entry, dict) else entry
        if inv.is_lab(env):
            lab.append(router)
        if not isinstance(entry, dict):
            if default is None:
                raise SystemExit(
                    f"holddown: devices: {router} has no platform. With `upstream.server` "
                    f"every router is listed as `{router}: {{platform: ...}}` "
                    f"(platforms: {', '.join(server.platforms)}).")
            continue
        extra = sorted(set(entry) - {"platform", "env"})
        if extra:
            raise SystemExit(f"holddown: devices: {router} has {', '.join(extra)}; an entry "
                             f"takes `platform`.")
        if "platform" in entry:
            platform = _platform(server, str(entry["platform"]), f"devices: {router}")
            platforms[router] = made.setdefault(
                platform.name, adapters.Adapter(platform.name, server, platform))
        elif default is None:
            raise SystemExit(f"holddown: devices: {router} has no platform "
                             f"(platforms: {', '.join(server.platforms)}).")
    return platforms, lab


def _upstreams(raw):
    """The servers of a policy's `upstreams` section."""
    said = raw["upstreams"]
    if "upstream" in raw:
        raise SystemExit("holddown: the policy has both `upstream` and `upstreams`. Keep "
                         "`upstreams`, with an entry for each server.")
    if not isinstance(said, dict) or not said or not all(
            isinstance(one, dict) and one.get("command") for one in said.values()):
        raise SystemExit("holddown: upstreams: an entry for each server, by its name, with "
                         "its `command` and `args`")
    servers = [adapters.server(str(name)) for name in said]
    reads = [server.name for server in servers if server.read_only]
    if reads:
        raise SystemExit(f"holddown: upstreams: {reads[0]} is read-only through Holddown and "
                         f"cannot be combined with other servers. Give it a policy of its "
                         f"own, with `upstream`.")
    tools = raw.get("tools") or {}
    if set(tools) - {"hidden"}:
        raise SystemExit(f"holddown: tools: with `upstreams` the tools are Holddown's own, and "
                         f"only `hidden` can be given, not "
                         f"{', '.join(sorted(set(tools) - {'hidden'}))}.")
    return servers


def _platforms(listed, servers):
    """{router: adapter} from the `devices` section of a policy with `upstreams`. An entry is
    the router's platform, which decides its server; `{platform: ..., server: ...}` where two
    of the servers have that platform."""
    made, found = adapters.behind(servers), {}
    every = sorted({name for server in servers for name in server.platforms})
    for router, entry in listed.items():
        where = f"holddown: devices: {router}"
        said = entry if isinstance(entry, dict) else {"platform": entry}
        extra = sorted(set(said) - {"platform", "server", "env"})
        if extra:
            raise SystemExit(f"{where} has {', '.join(extra)}; an entry takes `platform` and "
                             f"`server`.")
        platform, named = str(said.get("platform") or ""), said.get("server")
        if named is not None and named not in made:
            raise SystemExit(f"{where}: `upstreams` has no server '{named}' (it has: "
                             f"{', '.join(made)}).")
        having = [name for name in made if platform in made[name]
                  and named in (None, name)]
        if not having:
            raise SystemExit(f"{where}: no server of this policy has a platform "
                             f"'{platform}' (platforms: {', '.join(every)}).")
        if len(having) > 1:
            raise SystemExit(f"{where}: {' and '.join(having)} both have the platform "
                             f"'{platform}'. Say which one the router is behind: "
                             f"`{router}: {{platform: {platform}, server: {having[0]}}}`.")
        found[str(router)] = made[having[0]][platform]
    return found


def _commits(raw):
    """The `commits` section, which an older policy calls `production`."""
    if "commits" in raw and "production" in raw:
        raise SystemExit("holddown: the policy has both `commits` and `production`, which is "
                         "the older name of the same section. Keep `commits`.")
    return raw.get("commits", raw.get("production")) or {}


def sessions(listed, where):
    """{router: [neighbour addresses]} from a `router: [addresses]` section of a policy
    or change file; ValueError when it is not one. A neighbour in a VRF is address@VRF."""
    if listed is None:
        return {}
    if not isinstance(listed, dict):
        raise ValueError(f"{where} lists BGP neighbour addresses per router")
    found = {}
    for router, peers in listed.items():
        peers = [peers] if isinstance(peers, str) else peers
        if not isinstance(peers, list) or not peers or not all(
                isinstance(peer, str) and adapters.is_peer(peer) for peer in peers):
            raise ValueError(f"{where}: {router} takes a list of BGP neighbour addresses "
                             f"(address@VRF in a VRF)")
        found[str(router)] = list(dict.fromkeys(peers))
    return found


PROBES = {"reachable": ("address", "source", "addresses that answer a ping"),
          "prefixes": ("prefix", "next_hop", "IPv4 prefixes in the routing table")}
PROBES_MAX = 20


def probe(entry, kind):
    """One entry of `reachable` or `prefixes` as [what, with]: an address and the source
    to ping it from, or a prefix and its next hop, the second "" where none is given.
    An entry is the address or prefix by itself, or a mapping with both. ValueError when
    it is neither."""
    what, more, _ = PROBES[kind]
    if isinstance(entry, str):
        entry = {what: entry}
    if not isinstance(entry, dict) or what not in entry or set(entry) - {what, more}:
        raise ValueError(f"an entry is {what}, or {what} and {more}")
    first, second = entry[what], entry.get(more) or ""
    main = adapters.V4 if kind == "reachable" else adapters.PREFIX
    if not isinstance(first, str) or not main.match(first):
        raise ValueError(f"{first!r} is not an IPv4 {what}")
    if not isinstance(second, str) or (second and not adapters.V4.match(second)):
        raise ValueError(f"{second!r} is not an IPv4 address")
    if kind == "prefixes":
        try:
            first = str(ipaddress.ip_network(first, strict=True))
        except ValueError:
            raise ValueError(f"{first} is not a prefix: it has host bits set") from None
    return [first, second]


def probes(listed, where, kind):
    """{router: [[what, with]]} from a `router: [entries]` section of a policy or change
    file; ValueError when it is not one."""
    if listed is None:
        return {}
    if not isinstance(listed, dict):
        raise ValueError(f"{where} lists {PROBES[kind][2]} per router")
    found = {}
    for router, entries in listed.items():
        entries = entries if isinstance(entries, list) else [entries]
        if not 0 < len(entries) <= PROBES_MAX:
            raise ValueError(f"{where}: {router} takes 1 to {PROBES_MAX} entries")
        try:
            found[str(router)] = merged([], [probe(entry, kind) for entry in entries])
        except ValueError as error:
            raise ValueError(f"{where}: {router}: {error}") from None
    return found


def merged(one, other):
    """Two lists of probes as one, each probe once."""
    seen = []
    for entry in [*one, *other]:
        if list(entry) not in seen:
            seen.append(list(entry))
    return seen


def probed(policy, routers, change_set=None):
    """{router: (pings, prefixes)} to try before a confirm: the policy's standing ones
    for the routers a change is on, and a change set's own, on any router."""
    found = {}
    for kind, standing, own in (
            (0, policy.reachable, change_set.reachable if change_set else {}),
            (1, policy.routed, change_set.prefixes if change_set else {})):
        for router in dict.fromkeys([*routers, *own]):
            entries = merged(standing.get(router, ()) if router in routers else (),
                             own.get(router, ()))
            if entries:
                found.setdefault(router, ([], []))[kind].extend(entries)
    return found


def probe_text(kind, router, entry):
    """One probe as an approver, or a refusal, says it."""
    what, more = entry
    if kind == "reachable":
        return (f"{what} has to answer a ping from {router}"
                + (f" (source {more})" if more else ""))
    return (f"{what} has to be in the routing table of {router}"
            + (f" with next hop {more}" if more else ""))


# Three more things a change file can hold its change to, by router: OSPF neighbours
# that have to be Full, interfaces that may not count more than so many new errors
# after the commit, and interfaces whose traffic may not be above so many bits a second.
MEASURES = ("ospf_full", "interface_errors", "traffic")
MEASURES_MAX = 20
# A physical interface as the router names it: the name goes into a show command.
INTERFACE = re.compile(r"[A-Za-z][A-Za-z0-9/:_-]{0,39}")


def _count(value, what):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{what} is a whole number, 0 or more")
    return value


def measure(entry, kind):
    """One entry of a MEASURES section: a neighbour's address or router ID, or
    [interface, the most it may show]. ValueError when it is not one."""
    if kind == "ospf_full":
        if not isinstance(entry, str) or not adapters.V4.match(entry):
            raise ValueError(f"{entry!r} is not a neighbour's IPv4 address or router ID")
        return entry
    most = "max" if kind == "interface_errors" else "max_bps"
    if isinstance(entry, str) and kind == "interface_errors":
        entry = {"interface": entry}
    if (not isinstance(entry, dict) or "interface" not in entry
            or set(entry) - {"interface", most}
            or (kind == "traffic" and most not in entry)):
        raise ValueError(f"an entry is interface and {most}")
    name = entry["interface"]
    if not isinstance(name, str) or not INTERFACE.fullmatch(name):
        raise ValueError(f"{name!r} is not the name of a physical interface (a unit, "
                         f"such as ge-0/0/0.0, has no counters of its own)")
    return [name, _count(entry.get(most, 0), most)]


def measures(listed, kind):
    """{router: [entries]} from a `router: [entries]` section of a change file;
    ValueError when it is not one."""
    if listed is None:
        return {}
    if not isinstance(listed, dict):
        raise ValueError(f"{kind} is a list per router")
    found = {}
    for router, entries in listed.items():
        entries = entries if isinstance(entries, list) else [entries]
        if not 0 < len(entries) <= MEASURES_MAX:
            raise ValueError(f"{kind}: {router} takes 1 to {MEASURES_MAX} entries")
        try:
            made = [measure(entry, kind) for entry in entries]
        except ValueError as error:
            raise ValueError(f"{kind}: {router}: {error}") from None
        found[str(router)] = (list(dict.fromkeys(made)) if kind == "ospf_full"
                              else merged([], made))
        if kind != "ospf_full" and len({name for name, _ in found[str(router)]}) != len(
                found[str(router)]):
            raise ValueError(f"{kind}: {router} names an interface twice")
    return found


def measure_text(kind, router, entry):
    """One of these checks as an approver is shown it."""
    if kind == "ospf_full":
        return f"on {router}, the OSPF neighbour {entry} has to be Full"
    name, most = entry
    if kind == "interface_errors":
        return (f"on {router}, {name} may count "
                + (f"at most {most} new errors" if most else "no new errors")
                + " after the commit")
    return f"on {router}, the traffic on {name} may not be above {most} bps, in or out"


def measures_problem(adapter_for, change):
    """Why the MEASURES of a change file cannot be read on the routers they name; ""
    when they can."""
    for kind in MEASURES:
        for router in change.get(kind) or {}:
            a = adapter_for(router)
            if a is None or not (a.ospf_full if kind == "ospf_full" else a.counters):
                return ("Holddown cannot read the "
                        + ("OSPF neighbours" if kind == "ospf_full" else
                           "interface counters") + f" of {router}")
    return ""


CHANGE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
CHANGE_FIELDS = {"summary", "routers", "established", "down", "timer_minutes",
                 "check_seconds", "reachable", "prefixes", *MEASURES}


def read_change(policy, name):
    """(change, problem) for the change file of this name in the policy's changes folder.

    A change file is written by a person, for one change request, where the agent cannot
    write. It says what that change is held to before it is confirmed:

        summary: move the peering with AS65002 to the new link
        routers: [vsrx1, vsrx2]         # the only routers the change may touch
        timer_minutes: 5                # the router's own rollback timer, the last resort
        check_seconds: 60               # the checks pass within this, or Holddown rolls
                                        # the change back at once
        established:                    # sessions that have to be Established
          vsrx1: [10.0.9.2]
        down:                           # sessions meant to be down, also where the
          vsrx1: [10.0.1.2]             # policy's standing checks want them up
        reachable:                      # addresses that answer a ping from a router
          vsrx1: [{address: 10.255.0.2, source: 10.255.0.1}]
        prefixes:                       # prefixes in a router's table, with a next hop
          vsrx1: [{prefix: 10.255.0.2/32, next_hop: 10.0.9.2}]
        ospf_full:                      # OSPF neighbours that have to be Full
          vsrx1: [10.255.0.2]
        interface_errors:               # new errors an interface may count after the
          vsrx1: [{interface: ge-0/0/1, max: 0}]            # commit
        traffic:                        # the most traffic an interface may carry
          vsrx1: [{interface: ge-0/0/1, max_bps: 100000}]
    """
    if not isinstance(name, str) or not CHANGE_NAME.fullmatch(name):
        return None, "`change` is the name of a change request, such as CR-1234."
    try:
        raw = yaml.safe_load((policy.changes_dir / f"{name}.yaml").read_text())
    except FileNotFoundError:
        return None, (f"Holddown has no change file for {name}. A person has to write one "
                      f"before an agent can work on that change; do not retry.")
    except (OSError, UnicodeError, yaml.YAMLError) as error:
        return None, f"The change file of {name} cannot be read ({type(error).__name__})."
    try:
        if not isinstance(raw, dict) or set(raw) - CHANGE_FIELDS:
            raise ValueError(f"it takes {', '.join(sorted(CHANGE_FIELDS))}")
        routers, minutes = raw.get("routers") or [], raw.get("timer_minutes") or 0
        if not isinstance(routers, list) or not all(isinstance(r, str) for r in routers):
            raise ValueError("routers is a list of router names")
        if isinstance(minutes, bool) or not isinstance(minutes, int) or minutes < 0:
            raise ValueError("timer_minutes is a whole number")
        check = raw.get("check_seconds") or 0
        if isinstance(check, bool) or not isinstance(check, int) or check < 0:
            raise ValueError("check_seconds is a whole number")
        if check and minutes and check >= 60 * minutes:
            raise ValueError("check_seconds is shorter than the timer of timer_minutes")
        change = {"name": name, "routers": routers, "timer": 60 * minutes, "check": check,
                  "summary": " ".join(str(raw.get("summary") or "").split()),
                  "established": sessions(raw.get("established"), "established"),
                  "down": sessions(raw.get("down"), "down"),
                  "reachable": probes(raw.get("reachable"), "reachable", "reachable"),
                  "prefixes": probes(raw.get("prefixes"), "prefixes", "prefixes"),
                  **{kind: measures(raw.get(kind), kind) for kind in MEASURES}}
    except ValueError as error:
        return None, (f"The change file of {name} is not one Holddown can use ({error}). "
                      f"A person has to correct it; do not retry.")
    for router in {*change["established"], *change["down"]}:
        a = policy.adapter_for(router)
        if a is None or not (a.bgp_command and a.bgp_states):
            return None, (f"The change file of {name} holds the change to BGP sessions of "
                          f"{router}, which Holddown cannot read. A person has to correct "
                          f"it; do not retry.")
    problem = (probes_problem(policy.adapter_for, change["reachable"], change["prefixes"])
               or measures_problem(policy.adapter_for, change))
    if problem:
        return None, (f"The change file of {name} is not one Holddown can use ({problem}). "
                      f"A person has to correct it; do not retry.")
    return change, ""


def probes_problem(adapter_for, reachable, prefixes, strangers=False):
    """Why these probes cannot be tried on the routers they name; "" when they can.
    `strangers` lets a router pass whose platform is not known."""
    for kind, listed in (("reachable", reachable), ("prefixes", prefixes)):
        for router, entries in listed.items():
            a = adapter_for(router)
            if a is None and strangers:
                continue
            if a is None or not (a.ping if kind == "reachable" else a.route):
                return ("Holddown cannot "
                        + ("ping from" if kind == "reachable" else "read the routes of")
                        + f" {router}")
            if kind == "prefixes" and not a.route_hops and any(hop for _, hop in entries):
                return (f"Holddown reads whether a prefix is in the routing table of "
                        f"{router}, and not its next hop: leave next_hop out")
    return ""


def held_to(policy, routers, change_set=None):
    """{router: (neighbours that have to be Established, neighbours meant to be down)}
    before a confirm. The policy's standing checks hold for the routers a change is on;
    a change set adds its own sessions, and what its change file means to be down is
    taken off the list and has to be down."""
    up = {router: list(policy.established.get(router, ())) for router in routers}
    down = dict(change_set.down) if change_set else {}
    for router, peers in (change_set.established if change_set else {}).items():
        up[router] = list(dict.fromkeys([*up.get(router, ()), *peers]))
    for router, peers in down.items():
        up[router] = [peer for peer in up.get(router, ()) if peer not in peers]
    return {router: (up.get(router, []), down.get(router, []))
            for router in dict.fromkeys([*up, *down]) if up.get(router) or down.get(router)}


def load(path=None, text=None):
    """The policy in a file, or in `text` as if it were in that file."""
    path = Path(path).expanduser() if path else default_path()
    network = place(path)[0]
    if text is None and not path.exists():
        option = f" --network {network}" if network else ""
        raise SystemExit(f"holddown: no policy at {path}. Run `holddown init{option}` to "
                         f"create one.")
    if network and path.stem != MAIN:
        raise SystemExit(f"holddown: {path}: a network has one policy, policy.yaml")
    raw = yaml.safe_load(path.read_text() if text is None else text)
    if "upstreams" in raw:
        servers, default, lab = _upstreams(raw), None, []
        server = adapters.together(servers)
        platforms = _platforms(raw.get("devices") or {}, servers)
        hidden = (raw.get("tools") or {}).get("hidden") or []
        raw["tools"] = {**server.tools, "hidden": [*server.tools["hidden"], *hidden]}
    else:
        server, default = _upstream(raw["upstream"])
        platforms, lab = _devices(raw.get("devices") or {}, server, default)
    commands = raw.get("commands") or {}
    own = {_platform(server, str(name), "commands: platforms").name:
           tuple(p.lower() for p in (said or {}).get("allow_prefixes") or [])
           for name, said in (commands.get("platforms") or {}).items()}
    tools, prod = raw["tools"], _commits(raw)
    approvals = raw.get("approvals") or {}
    changes = raw.get("changes") or {}
    try:
        standing = sessions((raw.get("checks") or {}).get("established"),
                            "checks: established")
    except ValueError as error:
        raise SystemExit(f"holddown: {error}") from None
    try:
        reachable = probes((raw.get("checks") or {}).get("reachable"), "checks: reachable",
                           "reachable")
        prefixes = probes((raw.get("checks") or {}).get("prefixes"), "checks: prefixes",
                          "prefixes")
    except ValueError as error:
        raise SystemExit(f"holddown: {error}") from None
    # A router an inventory names later is judged when its check is run.
    problem = probes_problem(lambda router: platforms.get(router, default), reachable,
                             prefixes, strangers=True)
    if problem:
        raise SystemExit(f"holddown: checks: {problem}")
    try:
        redaction = rd.load(raw.get("redact"))
    except ValueError as error:
        raise SystemExit(f"holddown: {error}") from None
    signers = approvals.get("allowed_signers")
    kinds = (raw.get("checks") or {}).get("baseline") or []
    if not isinstance(kinds, list) or not set(map(str, kinds)) <= set(BASELINE):
        raise SystemExit(f"holddown: checks: baseline is a list of any of "
                         f"{', '.join(BASELINE)}")
    drop = (raw.get("checks") or {}).get("routes_drop_percent", 10)
    if isinstance(drop, bool) or not isinstance(drop, int) or not 0 < drop <= 100:
        raise SystemExit("holddown: checks: routes_drop_percent is a whole number from 1 "
                         "to 100")
    witness, witness_required = _witness(raw.get("witness"))
    window = (raw.get("checks") or {}).get("seconds") or 0
    if isinstance(window, bool) or not isinstance(window, int) or window < 0:
        raise SystemExit("holddown: checks: seconds is a whole number of seconds")
    listed = _tools(tools, server)
    policy = Policy(
        upstream=raw.get("upstream") or {},
        upstreams=raw.get("upstreams") or {},
        server=server,
        hidden=set(tools.get("hidden") or []),
        read=set(tools.get("read") or []),
        command=set(tools.get("command") or []),
        commit=listed["commit"],
        confirm=listed["confirm"],
        allow_prefixes=tuple(p.lower() for p in commands.get("allow_prefixes") or []),
        deny_findings=_findings(prod, "deny_findings"),
        allow_findings=_findings(prod, "allow_findings"),
        reason_required=_reason_rule(prod.get("reason")),
        evidence_required=_reason_rule(prod.get("evidence"), "evidence"),
        summary_required=_reason_rule(prod.get("summary"), "summary"),
        reason_validator=_validator(prod.get("reason_validator")),
        witness=witness,
        witness_required=witness_required,
        allowed_signers=signers_path(path, signers),
        approval_ttl=60 * int(approvals.get("ttl_minutes", 15)),
        approval_wait=_wait(approvals.get("wait_seconds", 50)),
        max_open=_max_open(approvals.get("max_open", 5)),
        four_eyes=approvals.get("four_eyes") is True,
        impact_rules=_impact_rules(prod),
        break_glass=approvals.get("break_glass") is True,
        max_timer=60 * int(prod.get("max_timer_minutes", 15)),
        plan_ttl=60 * int(prod.get("plan_ttl_minutes", 60)),
        bgp_check=prod.get("bgp_check") is not False,
        recheck_diff=prod.get("recheck_diff") is not False,
        events=ev.load(raw.get("events")),
        inventory=inv.load(raw.get("inventory")),
        topology=_topology(raw, path),
        journal=jn.load(raw.get("journal"), raw.get("inventory")),
        writes=wr.load(raw.get("writes"), raw.get("inventory")),
        notify=nt.load(raw.get("notify")),
        slack=sl.load(approvals.get("slack"), Path(path).parent),
        reword=rw.load(raw.get("impact_summary"), Path(path).parent),
        raw=raw,
        default=default,
        platforms=platforms,
        routers=tuple(str(router) for router in raw.get("devices") or {}),
        was_lab=tuple(lab),
        platform_prefixes=own,
        established=standing,
        reachable=reachable,
        routed=prefixes,
        baseline=tuple(kind for kind in BASELINE if kind in kinds),
        routes_drop=drop,
        changes_dir=(Path(changes["dir"]).expanduser() if changes.get("dir")
                     else path.parent / "changes"),
        changes_required=changes.get("required") is True,
        set_commit=_set_commit(changes.get("set_commit", "in-order")),
        rollback=str(tools.get("rollback", server.tools.get("rollback")) or ""),
        template=(str(tools.get("template", server.tools.get("template")) or "")
                  if server.template else ""),
        check_seconds=window,
        redact=redaction,
        network=network,
        name=path.stem,
    )
    settings = raw.get("topology")
    if isinstance(settings, dict) and settings.get("source") == "inventory":
        policy.inventory.wants_topology = True
        policy.inventory.topology_extra = topology.read_file(settings, path.parent)
        policy.inventory.topology = policy.topology
    return policy


def _tools(tools, server):
    """The commit and the confirm tool a policy names. A read-only server has neither,
    and none of its tools that change a router can be listed for an agent to call."""
    named = {key: str(tools.get(key) or "") for key in ("commit", "confirm")}
    if not server.read_only:
        missing = [key for key, name in named.items() if not name]
        if missing:
            raise SystemExit(f"holddown: tools: {' and '.join(missing)} must name the "
                             f"upstream's tool{'s' if len(missing) > 1 else ''}.")
        return named
    if any(named.values()):
        raise SystemExit(
            f"holddown: tools: the server {server.name} is read-only through Holddown, so "
            f"`commit` and `confirm` cannot be named. It has no dry run and no commit "
            f"that a router takes back by itself, and the rules for a change need both.")
    asked = [str(name) for key in ("read", "command") for name in tools.get(key) or []]
    writes = sorted(set(asked) & set(server.writes))
    if writes:
        raise SystemExit(
            f"holddown: tools: {', '.join(writes)} cannot be listed under `read` or "
            f"`command`: on the server {server.name} "
            f"{'it changes' if len(writes) == 1 else 'they change'} a router or run a "
            f"program, with nothing Holddown can hold a change to.")
    return named


def _topology(raw, path):
    """The topology the policy names. With `source: inventory` it is read from the
    policy's inventory, with what the file adds, each time the inventory is read."""
    settings = raw.get("topology")
    found = topology.load(settings, path.parent)
    if isinstance(settings, dict) and settings.get("source") == "inventory":
        if not raw.get("inventory"):
            raise SystemExit("holddown: topology: `source: inventory` needs the policy's "
                             "`inventory` section")
    return found


def _wait(seconds):
    if isinstance(seconds, bool) or not isinstance(seconds, int) or not 0 <= seconds <= 600:
        raise SystemExit("holddown: approvals.wait_seconds is a whole number of seconds "
                         "from 0 to 600: how long one call of the wait tool holds on")
    return seconds


def _max_open(count):
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 100:
        raise SystemExit("holddown: approvals.max_open is a whole number from 1 to 100: "
                         "how many approval requests one agent can have waiting")
    return count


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


def diff_moved(judged, now):
    """Why the diff of a dry run made just before a commit is not the diff that was
    judged (and approved), or "". The configuration moved in between: another change was
    committed, or somebody configured the router."""
    def lines(diff):
        return sorted(" ".join(line.split()) for line in diff.splitlines() if line.strip())
    if now is None:
        return "the router's diff could not be read again"
    if lines(now) == lines(judged or ""):
        return ""
    if not lines(now):
        return "the router already holds this change: committing it changes nothing now"
    return "the router's diff is not the one that was judged"


def clashes(adapter, diff, up):
    """The BGP neighbours a change takes down that it is held to have Established: such a
    change can never be confirmed, which is known before it is committed."""
    if not (adapter and adapter.bgp_expect and diff and up):
        return []
    expect, _ = adapter.bgp_expect(diff)
    return [peer for peer in up if expect.get(peer) == "down"]


def set_clashes(policy, change_set):
    """{router: neighbours} for the members of a set whose change takes down a session
    the set is held to have Established."""
    held = held_to(policy, change_set.routers, change_set)
    found = {member["router"]: clashes(policy.adapter_for(member["router"]), member["diff"],
                                       held.get(member["router"], ((), ()))[0])
             for member in change_set.members}
    return {router: peers for router, peers in found.items() if peers}


CLASH = ("It could never be confirmed, so nothing was committed. Do not retry it or split "
         "it. If the session is meant to go down, a person has to say so in a change file "
         "(`down`); tell the human.")


def state_problems(pending, now, down=()):
    """Why the BGP sessions are not what the change waiting to be confirmed means them to
    be; empty when they are. `now` is {neighbour: Established}, or None when the sessions
    could not be read. `down` holds the neighbours a change file means to be down: what
    the diff or the sessions before the change say of those is left out, and the change
    file's own check stands in for it."""
    if now is None:
        return ["the BGP sessions could not be read"]
    problems = []
    for peer, want in sorted(pending.expect.items()):
        if peer in down:
            continue
        up = now.get(peer, False)
        if want == "up" and not up:
            problems.append(f"{peer} is not Established, and the change means it to be")
        elif want == "down" and up:
            problems.append(f"{peer} is still Established, and the change takes it down")
    if not pending.wide:
        for peer, was in sorted((pending.bgp_before or {}).items()):
            if (was and peer not in pending.expect and peer not in down
                    and not now.get(peer, False)):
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


IMPACT_UNDECLARED_NEXT = (
    "Dry-run it again with an `affected` that names what the impact analysis found (it is "
    "in the dry run's answer), if you agree it could be affected.")
def danger(denied, router=""):
    """What the findings a policy denies say of a change, in a few words."""
    if denied and all(finding == "lockout.protect" for finding in denied):
        # Not a way to lose the router: a guard that a person put on a statement.
        return "puts a protection against changes on a statement or takes one off" + (
            f" on {router}" if router else "")
    return "could cut management access" + (f" to {router}" if router else "")


NEXT_DENIED = ("a person has to make it, on the router. Do not retry it, reword it or split "
               "it into smaller changes; tell the human what you wanted to change and why.")


def analysis_text(record):
    """The impact analysis as the agent is shown it at the dry run."""
    if not record:
        return ""
    from .impact import HEADLINE
    return (f" Holddown's impact analysis: {HEADLINE[record['verdict']]} "
            + " ".join(record.get("lines") or []))


def impact_forecast(policy, record, affected):
    """What the impact findings will make a commit meet, said at the dry run; "" when
    nothing."""
    refused, escalated, four, _ = impact_verdict(policy, record, affected)
    if refused:
        return (f" The policy refuses a change whose impact is this: "
                f"{impact_text(record, affected, refused)}."
                + (f" {IMPACT_UNDECLARED_NEXT}" if refused == [IMPACT_UNDECLARED] else ""))
    if escalated:
        return (f" The impact analysis means it needs a human approval: "
                f"{impact_text(record, affected, escalated)}."
                + (" Someone other than the person you work for has to approve it."
                   if four else ""))
    return ""


def forecast(policy, router, findings, expected=None, record=None, affected=None):
    """What a commit of a change with these findings will meet, said at its dry run, with
    the impact analysis (its record) and what the policy makes of it."""
    return (forecast_rules(policy, router, findings, expected, record, affected)
            + analysis_text(record))


def forecast_rules(policy, router, findings, expected, record, affected):
    a = policy.adapter_for(router)
    what = ", ".join(findings) or "no change found"
    denied = sorted([f for f in findings if covers(policy.deny_findings, f)])
    if denied:
        return (f"Holddown: a commit of this change will be refused. It "
                f"{danger(denied, router)} ({', '.join(denied)}): {NEXT_DENIED}")
    refused, escalated, _, _ = impact_verdict(policy, record, affected)
    if refused:
        return (f"Holddown: a commit of this change will be refused."
                f"{impact_forecast(policy, record, affected)}")
    if escalated:
        return (f"Holddown: a commit of this change ({what}) on {router} will need a human "
                f"approval.{impact_forecast(policy, record, affected)} Next: commit the "
                f"identical change with {a.timer} (for example {a.timer_example}); the "
                f"refusal will carry the request id to give the human.")
    steps = (f"commit the identical change with {a.timer} (for example {a.timer_example}), "
             f"check the result with a show command, then call {policy.confirm}")
    if all(covers(policy.allow_findings, f) for f in findings) and not expected:
        held = [THINGS[kind] for kind in policy.baseline if kind in a.baseline]
        watch = (f" Holddown reads the {', '.join(held)} of {router} before the commit and "
                 f"before the confirm: what is up now has to be up then. If this change is "
                 f"meant to take something down, dry-run it again with `{EXPECTED}`."
                 if held else "")
        return (f"Holddown: this change ({what}) can be committed on {router} without an "
                f"approval. Next: {steps}.{watch}")
    if expected:
        what = f"{what}; it says it takes something down"
    return (f"Holddown: a commit of this change ({what}) on {router} will need a human "
            f"approval. Next: commit the identical change with {a.timer} (for example "
            f"{a.timer_example}); the refusal will carry the request id to give the human.")


def decide(policy, state, tool, args):
    """Verdict for one tool call. `state` is a holddown.state.Session."""
    if tool in policy.hidden:
        return Verdict("deny", "hidden-tool", f"{tool} is not available through Holddown.")
    if tool in (SET_COMMIT, SET_CONFIRM):
        return (_commit_set if tool == SET_COMMIT else _confirm_set)(policy, state, args)
    if tool in policy.read:
        return Verdict("allow", "read")
    if tool in policy.command:
        return _command(policy, args)
    if tool in (policy.confirm, policy.commit):
        router = args.get(policy.server.router, "")
        if policy.adapter_for(router) is None:
            return _unknown(policy, [str(router)] if router else [])
        # A confirm is let through: refusing it would only have the router roll back a
        # change that was judged while the two agreed.
        differs = platform_mismatch(policy, router) if tool == policy.commit else ""
        if differs:
            return Verdict("deny", "platform-mismatch", differs)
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
                   f"to the policy file.")


def platform_mismatch(policy, router):
    """Why a router is not changed although the policy gives it a platform: the source of
    truth names another one. "" where the two agree, and where the source names none that
    Holddown knows for certain or does not have the router.

    The policy's platform stays the one that reads a change. The source cannot replace it,
    since then whoever can write there would choose the rules; it can only stop a change
    until a person has made the two agree."""
    a = policy.adapter_for(router) if isinstance(router, str) else None
    said = policy.inventory.platform(router) if policy.inventory is not None and a else None
    if said is None or said[0] == a.platform.name:
        return ""
    source = policy.inventory.settings.get("source")
    fix = (f"run `holddown init --network {policy.network}` again, which shows the difference "
           f"and takes the source's platform into the policy"
           if policy.network and policy.upstreams else
           "change the router's platform in the policy file")
    return (f"The source of truth ({source}) says {router} is {said[0]} ({said[1]}), and "
            f"Holddown's policy says {a.platform.name}. The platform decides which rules "
            f"read a change, so nothing is dry-run or committed on {router} until the two "
            f"agree. Do not retry it; tell the human, who has to correct the record in "
            f"{source}, or {fix}.")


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
    pending = state.pending.get(router)
    if pending is not None and pending.change_set:
        return Verdict("deny", "change-set-member",
                       f"The unconfirmed change on {router} is part of change set "
                       f"{pending.change_set[:8]}, which is confirmed as a whole or not at "
                       f"all: call {SET_CONFIRM} with change_set={pending.change_set[:8]}.",
                       pending.change_hash, change_set=pending.change_set)
    if pending is None:
        return Verdict("deny", "nothing-to-confirm",
                       f"Holddown has no change waiting to be confirmed on {router}. If a "
                       f"confirm timer ran out, the router should have rolled the change back: "
                       f"check with a show command and start again with a dry run.")
    if pending.user != state.user:
        left = max(0, int(pending.deadline - time.time()))
        return Verdict("deny", "not-yours",
                       f"The unconfirmed change on {router} was made by "
                       f"{_whose(pending.user)}, and only that agent can confirm it. "
                       f"{router} rolls it back by itself in {left} seconds if it does not.",
                       pending.change_hash)
    if time.time() >= pending.deadline:
        return Verdict("deny", "timer-ran-out",
                       f"The timer of the change on {router} has run out, so there is "
                       f"nothing to confirm: {router} should be rolling it back. Holddown "
                       f"will ask {router} whether it did and say so at a later call. To "
                       f"make the change again, start with a dry run once that is known.",
                       pending.change_hash)
    if pending.failed == "commit":
        return Verdict("deny", "commit-failed",
                       f"The commit on {router} ended in an error, so Holddown does not know "
                       f"whether the change is on {router} and will not confirm it. It looks "
                       f"at {router} after the timer. Tell the human.",
                       pending.change_hash)
    if pending.differs:
        return Verdict("deny", "commit-differs",
                       f"What {router} changed at the commit is not what the dry run showed "
                       f"({pending.differs}), so Holddown will not confirm it. {router} "
                       f"rolls back by itself when the timer runs out. Tell the human; do "
                       f"not commit again before they have looked.",
                       pending.change_hash)
    if not pending.checked:
        return Verdict("deny", "check-before-confirm",
                       f"Check the result first: run a show command on {router} (for example "
                       f"'{a.example_check}'), then call {policy.confirm} again. If it is not "
                       f"confirmed, {router} rolls back by itself.",
                       pending.change_hash)
    return Verdict("allow", "confirm-after-check", change_hash=pending.change_hash)


def _commit(policy, state, args):
    router = args.get(policy.server.router, "")
    a = policy.adapter_for(router)
    digest = change_hash(a, router, args)
    problem = mistyped(a, args) or a.config_problem(args.get(a.config) or "")
    if not problem and rd.MARK in str(args.get(a.config) or ""):
        problem = (f"{a.config} contains {rd.MARK}. That is what Holddown puts in place of "
                   f"a secret in what a router shows; it is not the value. Committed, it "
                   f"would become the password or key itself. Leave out the statements "
                   f"that hold a secret you do not mean to change, and ask the human for "
                   f"the value of one you do.")
        return Verdict("deny", "redacted-value", problem, digest)
    if not problem and a.comment and TAG in str(args.get(a.comment) or "").lower():
        problem = f"{a.comment} may not contain '{TAG}': Holddown writes that tag itself."
    if problem:
        return Verdict("deny", "bad-argument", problem, digest)
    held = state.pending.get(router)
    if held is not None and held.user != state.user:
        return Verdict("deny", "unconfirmed-change-pending",
                       f"{router} has an unconfirmed change, made by {_whose(held.user)}. "
                       f"Nothing else is committed or dry-run on {router} until that change "
                       f"is confirmed or rolled back and Holddown has looked at the router; "
                       f"try again in a few minutes.", digest)
    if held is not None:
        return Verdict("deny", "unconfirmed-change-pending",
                       f"{router} has an unconfirmed change. A new commit or dry run would "
                       f"confirm it. Check it and call {policy.confirm}, or wait for it to roll "
                       f"back.", digest)
    if args.get(a.dry_run):
        return Verdict("allow", "dry-run", change_hash=digest)
    change_set = set_member(state, router, digest)
    if change_set is not None:
        return Verdict("deny", "change-set-member",
                       f"This change on {router} is a member of change set {change_set.id}, "
                       f"and Holddown commits a set as a whole: call {SET_COMMIT} with "
                       f"change_set={change_set.id}. To commit it as one change after all, "
                       f"dry-run it again by itself first.",
                       digest, change_set=change_set.hash)

    plan = state.plans.get(digest)
    if plan is None and digest in state.used:
        return Verdict("deny", "plan-first",
                       f"The dry run of this change on {router} was used up "
                       f"by an earlier commit of it: a dry run serves one commit. Check with a "
                       f"show command whether that commit is still in place; to make the "
                       f"change again, dry-run it again (same {a.router} and {a.config} with "
                       f"{a.dry_run}=true), then commit.",
                       digest)
    if plan is not None and time.time() - plan.created_at > policy.plan_ttl:
        return Verdict("deny", "plan-first",
                       f"The dry run of this change on {router} is older "
                       f"than {policy.plan_ttl // 60} minutes: the router may have changed "
                       f"since. Dry-run it again (same {a.router} and {a.config} with "
                       f"{a.dry_run}=true), then commit.", digest)
    if plan is None:
        return Verdict("deny", "plan-first",
                       f"Dry-run this exact change on {router} first "
                       f"(same {a.router} and {a.config} with {a.dry_run}=true), then commit.",
                       digest)
    found = plan.findings
    denied = sorted([f for f in found if covers(policy.deny_findings, f)])
    if denied:
        return Verdict("deny", "deny-finding",
                       f"This change {danger(denied, router)} "
                       f"({', '.join(denied)}). It is not allowed through the agent, with or "
                       f"without approval: {NEXT_DENIED}",
                       digest, found)
    refused, escalated, four, impacted = impact_verdict(policy, plan.impact,
                                                        plan.affected)
    if refused:
        return Verdict("deny", "impact-finding",
                       f"The policy does not let a change through the agent whose impact "
                       f"is this: {impact_text(plan.impact, plan.affected, refused)}. "
                       + (IMPACT_UNDECLARED_NEXT if refused == [IMPACT_UNDECLARED] else
                          "Do not retry it; tell the human what you wanted to change and "
                          "why."), digest, (*found, *impacted))
    clash = clashes(a, plan.diff, policy.established.get(router))
    if clash:
        return Verdict("deny", "contradicts-check",
                       f"This change takes down the BGP session with {', '.join(clash)} on "
                       f"{router}, and the policy's standing checks hold every change on "
                       f"{router} to that session being Established. {CLASH}",
                       digest, found)
    if not args.get(a.timer):
        return Verdict("deny", "rollback-not-armed",
                       f"Commit on {router} with {a.timer} (for example "
                       f"{a.timer_example}) so the router rolls back by itself if the change is "
                       f"not confirmed.",
                       digest, found)
    if a.timer_seconds * args[a.timer] > policy.max_timer:
        longest = policy.max_timer // a.timer_seconds
        return Verdict("deny", "timer-too-long",
                       f"A change may stay unconfirmed for "
                       f"{policy.max_timer // 60} minutes at most. Commit with {a.timer} of "
                       f"{longest} or less.", digest, found)
    allowed = all(covers(policy.allow_findings, f) for f in found)
    if allowed and not plan.expected and not escalated:
        return Verdict("allow", "allowlisted-change", change_hash=digest,
                       findings=found)
    why = (f" The impact analysis needs it too: "
           f"{impact_text(plan.impact, plan.affected, escalated)}." if escalated else "")
    if four:
        why += " It has to be approved by someone other than the person you work for."
    found = (*found, *impacted)
    if allowed and plan.expected:
        return Verdict("ask", "approval-required",
                       f"This change on {router} says it takes something "
                       f"down ({'; '.join(expected_text(plan.expected))}): that always "
                       f"needs a human approval.{why}", digest, found, four_eyes=four)
    if allowed:
        return Verdict("ask", "approval-required",
                       f"This change on {router} needs a human approval."
                       f"{why}", digest, found, four_eyes=four)
    return Verdict("ask", "approval-required",
                   f"This change on {router} "
                   f"({', '.join(f for f in found if f not in impacted)}) needs a human "
                   f"approval.{why}", digest, found, four_eyes=four)


# Change sets: changes on two or more routers, approved as one, committed by Holddown in
# one go and confirmed as one. The three tools are Holddown's own; the upstream has no
# such thing.
SET_TOOL = "holddown_change_set"
SET_COMMIT = "holddown_commit_change_set"
SET_CONFIRM = "holddown_confirm_change_set"
# Holddown's tool that tells an agent when its approval request is answered.
WAIT = "holddown_wait_for_approval"
# What a set's timers are sized from, in seconds: the time one commit may take, the time
# the agent gets to check the routers, and the timer each member must have left when the
# confirms start.
SET_COMMIT_SECONDS = 30
SET_CHECK_SECONDS = 120
CONFIRM_MARGIN = 5


def set_member(state, router, digest):
    """The open set that has this change on this router as a member, or None."""
    for key in list(state.sets):
        change_set = state.sets.get(key)
        for member in change_set.members if change_set else ():
            if member["router"] == router and member["hash"] == digest:
                return change_set
    return None


def impact_record(policy, changes, state=None):
    """Holddown's impact analysis of [(router, diff)], from the routers' own diffs and
    what they showed at the dry run, in the form an approval record keeps and an approver
    signs."""
    from . import impact
    found = []
    for router, diff in changes:
        a = policy.adapter_for(router)
        found.append((router, a.effects(diff, policy.mgmt(router)) if a.effects else None))
    return impact.analyse(policy.topology, found, policy_ranges(policy, changes, state)).record()


def policy_ranges(policy, changes, state):
    """The state, with the prefixes within which each changed prefix list or set can
    change what matches (policy_use.changed_ranges) added to what the dry run read about
    it, from the lines of the diff that touch it."""
    import copy

    from . import effects as fx
    from . import policy_use
    if not state:
        return state
    state = copy.deepcopy(state)
    for router, diff in changes:
        read = ((state.get(router) or {}).get("policies")) or {}
        a = policy.adapter_for(router)
        if not (a.effects and any(isinstance(one, dict) for one in read.values())):
            continue
        lines = [(line, a.effects(line, policy.mgmt(router)))
                 for line in diff.splitlines() if line.strip()]
        for name, one in read.items():
            if not isinstance(one, dict):
                continue
            mine = [line for line, found in lines
                    if any(e.kind == fx.POLICY and e.target == name for e in found)]
            one["ranges"] = policy_use.changed_ranges(mine, one.get("kind"),
                                                       one.get("entries") or ())
    return state


def set_impact(policy, change_set):
    """The impact analysis of a whole change set, from each member's diff and state."""
    return impact_record(policy, [(m["router"], m["diff"]) for m in change_set.members],
                         {m["router"]: m["state"][m["router"]]
                          for m in change_set.members
                          if (m.get("state") or {}).get(m["router"])})


def inventory_moved(policy, was, now, members):
    """What the source of truth says otherwise than when a change was judged: [text], empty
    when it makes no difference to the change. `was` and `now` are its impact analysis
    then and now, from the same diffs and the same state of the routers, so that they can
    only differ by the topology. `members` is [(router, management interfaces)] as they
    were."""
    from . import impact
    moved = []
    for router, mgmt in members:
        new = sorted(policy.mgmt(router) or ())
        if new != sorted(mgmt or ()):
            moved.append(f"the management interfaces of {router} are now "
                         f"{', '.join(new) or 'not named'}, and were "
                         f"{', '.join(sorted(mgmt or ())) or 'not named'}")
    if json.dumps(was, sort_keys=True) != json.dumps(now, sort_keys=True):
        one, two = (impact.HEADLINE.get((record or {}).get("verdict"), "not known").rstrip(".")
                    for record in (was, now))
        new = [line for line in (now or {}).get("lines") or ()
               if line not in ((was or {}).get("lines") or ())]
        moved.append(f"the impact analysis is now \"{two}\""
                     + (f", and was \"{one}\"" if one != two else "")
                     + (f" ({' '.join(new[:3])})" if new else ""))
    return moved


def set_denied(policy, change_set):
    """{router: findings} for the members whose change is never allowed."""
    found = {member["router"]: sorted(f for f in member["findings"]
                                      if covers(policy.deny_findings, f))
             for member in change_set.members}
    return {router: denied for router, denied in found.items() if denied}


def set_impact_verdict(policy, change_set):
    """impact_verdict for a set."""
    return impact_verdict(policy, set_impact(policy, change_set), change_set.affected)


def set_needs_approval(policy, change_set):
    # A set that says it takes something down is always for a person to approve, and so is
    # one after which Holddown writes to the source of truth, whatever its routers are.
    if change_set.expected or change_set.after:
        return True
    return bool(set_impact_verdict(policy, change_set)[1]) or any(
        not all(covers(policy.allow_findings, f) for f in member["findings"])
        for member in change_set.members)


def set_seconds(change_set):
    """The shortest timer a set can be committed with: time for every commit, for the
    checks and for every confirm, in whole minutes (a router that counts in minutes
    rounds up anyway)."""
    count = len(change_set.members)
    least = count * (SET_COMMIT_SECONDS + CONFIRM_MARGIN) + SET_CHECK_SECONDS
    return -(-least // 60) * 60


SET_COMMITS = ("in-order", "together")


def _set_commit(said):
    if said not in SET_COMMITS:
        raise SystemExit(f"holddown: changes: set_commit is one of {', '.join(SET_COMMITS)}, "
                         f"not {said!r}")
    return said


def set_timers(policy, change_set, asked=None):
    """(seconds, {router: the timer in its adapter's unit}, rule, reason) for the commit
    of a set. Every member gets the same time. `asked` is the timer the agent asked for,
    which may be longer than the shortest one; rule and reason say why the set cannot be
    committed with it, and are empty when it can."""
    least = set_seconds(change_set)
    fixed = change_set.timer        # from the set's change file, where it gives one
    if fixed and asked not in (None, fixed):
        return least, {}, "bad-argument", (
            f"Change request {change_set.change} sets the rollback timer of this set, to "
            f"{fixed} seconds. Leave timer_seconds out.")
    asked = fixed or asked
    if asked is not None and (isinstance(asked, bool) or not isinstance(asked, int)
                              or asked % 60 or asked < least):
        return least, {}, "bad-argument", (
            f"The rollback timer of this set is a whole number of minutes in seconds, "
            f"{least} or more (time for {len(change_set.members)} commits, the checks and "
            f"the confirms), not {asked!r}. " + (
                f"The change file of {change_set.change} gives it; a person has to "
                f"correct that." if fixed else f"Leave timer_seconds out for {least}."))
    seconds = asked or least
    timers = {router: seconds // policy.adapter_for(router).timer_seconds
              for router in change_set.routers}
    if seconds > policy.max_timer:
        why = (f"the timer may be {policy.max_timer} seconds at most" if seconds > least else
               f"a set of {len(change_set.members)} routers needs {least} seconds")
        return seconds, timers, "timer-too-long", (
            f"A change may stay unconfirmed for "
            f"{policy.max_timer // 60} minutes at most, and {why}. " + (
                "" if seconds > least else
                "Make smaller sets, or have a person raise commits.max_timer_minutes."))
    return seconds, timers, "", ""


def set_forecast(policy, change_set):
    """What the commit of a change set will meet, said when the set is made."""
    name = change_set.id
    denied = set_denied(policy, change_set)
    if denied:
        where = "; ".join(f"{router}: {', '.join(found)}" for router, found in denied.items())
        return (f"Holddown: the commit of change set {name} will be refused, all of it. "
                f"It {danger([f for found in denied.values() for f in found])} "
                f"({where}): {NEXT_DENIED}")
    clash = set_clashes(policy, change_set)
    if clash:
        where = "; ".join(f"{peer} on {r}" for r, peers in clash.items() for peer in peers)
        return (f"Holddown: the commit of change set {name} will be refused. It takes down "
                f"a BGP session it is held to have Established ({where}), so it could "
                f"never be confirmed. If the session is meant to go down, a person has to "
                f"say so in a change file (`down`); tell the human.")
    seconds, _, _, problem = set_timers(policy, change_set)
    if problem:
        return f"Holddown: the commit of change set {name} will be refused. {problem}"
    record = set_impact(policy, change_set)
    if set_impact_verdict(policy, change_set)[0]:
        return (f"Holddown: the commit of change set {name} will be refused."
                f"{impact_forecast(policy, record, change_set.affected)}"
                f"{analysis_text(record)}")
    window = change_set.check or policy.check_seconds
    soon = (f" If the checks Holddown makes have not passed {window} seconds after the "
            f"commit, it rolls the set back at once." if window else "")
    approval = (" The call will be refused with an approval request for the whole set; "
                "give its id to the human and retry when it is approved."
                if set_needs_approval(policy, change_set) else " It needs no approval.")
    return (f"Holddown: change set {name} is recorded. Next: call {SET_COMMIT} with "
            f"change_set={name}.{approval} Holddown then commits the members itself, "
            + (f"all at once: {', '.join(change_set.routers)}, "
               if policy.set_commit == "together" else
               f"in this order: {', '.join(change_set.routers)}, ")
            + f"each with a rollback timer of "
            f"{seconds} seconds. After that, check every router with a show command and "
            f"call {SET_CONFIRM} with change_set={name}. Holddown confirms all the members "
            f"or none; a member that is not confirmed rolls back by itself when its timer "
            f"runs out.{soon}"
            + (f" After the confirm Holddown writes to the source of truth: "
               f"{'; '.join(wr.text(item) for item in change_set.after)}."
               if change_set.after else "")
            + (f" Note: {'; '.join(change_set.notes)}." if change_set.notes else "")
            + impact_forecast(policy, record, change_set.affected)
            + analysis_text(record))


def _waiting(state, change_set, member):
    """The unconfirmed commit of a member of a set, or None when the router does not hold
    it (not committed yet, rolled back, or something else is on the router)."""
    held = state.pending.get(member["router"])
    if (held is None or held.change_set != change_set.hash
            or held.change_hash != member["hash"]):
        return None
    return held


def _commit_set(policy, state, args):
    """The commit of a whole change set. The set is judged as one: a member that is never
    allowed refuses them all, one approval is for them all, and nothing is committed
    unless every member can be."""
    change_set = find_set(state, args.get("change_set"))
    if change_set is None:
        return Verdict("deny", "no-such-change-set",
                       f"Holddown has no change set '{args.get('change_set')}' of this "
                       f"agent. Give the id that {SET_TOOL} returned.")
    name, found = change_set.id, change_set.findings
    again = f"Make the set again with {SET_TOOL}"

    def deny(rule, reason):
        return Verdict("deny", rule, reason, change_set.hash, found,
                       change_set=change_set.hash)

    if change_set.committed:
        return deny("change-set-used",
                    f"Change set {name} was committed already, in full or in part, and a "
                    f"set serves one commit. {again} once every router of it has rolled "
                    f"back.")
    for member in change_set.members:
        router = member["router"]
        differs = platform_mismatch(policy, router)
        if differs:
            return deny("platform-mismatch",
                        f"{differs} No member of change set {name} was committed.")
        if state.pending.get(router) is not None:
            return deny("unconfirmed-change-pending",
                        f"{router} has an unconfirmed change. Nothing of change set {name} "
                        f"is committed until that change is confirmed or rolled back and "
                        f"Holddown has looked at the router.")
        plan = state.plans.get(member["hash"])
        if (plan is None or time.time() - plan.created_at > policy.plan_ttl
                or plan.diff != member["diff"]):
            return deny("plan-first",
                        f"The dry run of {router}'s change in change set {name} is gone, "
                        f"older than {policy.plan_ttl // 60} minutes, or was made again and "
                        f"shows another change than the set holds. {again}.")
    denied = set_denied(policy, change_set)
    if denied:
        where = "; ".join(f"{r}: {', '.join(f)}" for r, f in denied.items())
        return deny("deny-finding",
                    f"Change set {name} "
                    f"{danger([f for found in denied.values() for f in found])} "
                    f"({where}). It is not "
                    f"allowed through the agent, with or without approval, and no member "
                    f"of it is committed: {NEXT_DENIED}")
    refused, _, four, impacted = set_impact_verdict(policy, change_set)
    if refused:
        record = set_impact(policy, change_set)
        return deny("impact-finding",
                    f"The policy does not let change set {name} through the agent: "
                    f"{impact_text(record, change_set.affected, refused)}. "
                    + ("Make the set again with an `affected` that names what the impact "
                       "analysis found, if you agree it could be affected."
                       if refused == [IMPACT_UNDECLARED] else
                       "Do not retry it; tell the human what you wanted to change and why."))
    clash = set_clashes(policy, change_set)
    if clash:
        where = "; ".join(f"{peer} on {r}" for r, peers in clash.items() for peer in peers)
        return deny("contradicts-check",
                    f"Change set {name} takes down a BGP session it is held to have "
                    f"Established ({where}), by the policy's standing checks or its own. "
                    f"{CLASH}")
    _, _, rule, problem = set_timers(policy, change_set, args.get("timer_seconds"))
    if problem:
        return deny(rule, problem)
    if not set_needs_approval(policy, change_set):
        return Verdict("allow", "change-set-commit", change_hash=change_set.hash, findings=found,
                       change_set=change_set.hash)
    escalated = set_impact_verdict(policy, change_set)[1]
    why = (f" The impact analysis needs it too: "
           f"{impact_text(set_impact(policy, change_set), change_set.affected, escalated)}."
           if escalated else "")
    if four:
        why += " It has to be approved by someone other than the person you work for."
    if change_set.after:
        why += (" After the confirm Holddown writes to the source of truth, which always "
                "needs a human approval.")
    return Verdict("ask", "approval-required",
                   f"Change set {name} ({', '.join(change_set.routers)}) has "
                   f"routers and changes ({', '.join(found)}) that need a human approval, "
                   f"one for the whole set.{why}", change_set.hash,
                   (*found, *impacted), change_set=change_set.hash, four_eyes=four)


def find_set(state, name):
    """The one open change set whose hash starts with `name`, or None."""
    name = name if isinstance(name, str) else ""
    keys = [key for key in list(state.sets) if len(name) >= 8 and key.startswith(name)]
    return state.sets.get(keys[0]) if len(keys) == 1 else None


def _confirm_set(policy, state, args):
    """The confirm of a whole change set. It is allowed only when every member that is
    still to be confirmed can be: committed, unchanged from its dry run, looked at, and
    with time left on its timer."""
    change_set = find_set(state, args.get("change_set"))
    if change_set is None:
        return Verdict("deny", "no-such-change-set",
                       f"Holddown has no change set '{args.get('change_set')}' of this "
                       f"agent. Give the id that {SET_TOOL} returned.")
    name = change_set.id

    def deny(rule, reason):
        return Verdict("deny", rule, reason, findings=change_set.findings,
                       change_set=change_set.hash)

    rolls = "What was committed rolls back by itself when its timer runs out."
    left = [m for m in change_set.members if m["hash"] not in change_set.confirmed]
    if not left:
        return deny("nothing-to-confirm", f"Every member of change set {name} is confirmed.")
    missing = [m["router"] for m in left if m["hash"] not in change_set.committed]
    if missing and not change_set.committed:
        return deny("change-set-incomplete",
                    f"Change set {name} is not committed yet: call {SET_COMMIT} first.")
    if missing:
        return deny("change-set-incomplete",
                    f"Change set {name} was not committed on {', '.join(missing)}: its "
                    f"commit stopped before. Holddown confirms nothing of the set. {rolls}")
    held = {m["router"]: _waiting(state, change_set, m) for m in left}
    gone = [router for router, pending in held.items() if pending is None]
    if gone:
        return deny("change-set-broken",
                    f"The change of change set {name} on {', '.join(gone)} is no longer "
                    f"waiting to be confirmed: its timer ran out or it was rolled back. "
                    f"Holddown confirms nothing of the set. {rolls} Tell the human.")
    if any(pending.user != state.user for pending in held.values()):
        return deny("not-yours", f"Change set {name} was committed by another agent "
                                 f"connection, and only that agent can confirm it.")
    need = CONFIRM_MARGIN * len(left)
    short = [router for router, pending in held.items()
             if pending.deadline - time.time() < need]
    if short:
        return deny("timer-ran-out",
                    f"The timer on {', '.join(short)} has less than {need} seconds left, "
                    f"which is not enough to confirm all {len(left)} members before it "
                    f"runs out. Holddown confirms nothing of change set {name}. {rolls}")
    differs = {router: pending.differs for router, pending in held.items() if pending.differs}
    if differs:
        what = "; ".join(f"{router}: {why}" for router, why in differs.items())
        return deny("commit-differs",
                    f"What a router changed at the commit is not what the dry run showed "
                    f"({what}), so Holddown confirms nothing of change set {name}. {rolls} "
                    f"Tell the human; do not commit again before they have looked.")
    unseen = [router for router, pending in held.items()
              if not pending.checked]
    if unseen:
        return deny("check-before-confirm",
                    f"Check the result first: run a show command on {', '.join(unseen)}, "
                    f"then call {SET_CONFIRM} again. If the set is not confirmed, every "
                    f"member rolls back by itself.")
    return Verdict("allow", "change-set-confirm", findings=change_set.findings,
                   change_set=change_set.hash)
