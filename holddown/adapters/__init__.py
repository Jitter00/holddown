"""Adapters: everything Holddown has to know about one upstream MCP server.

The rules in holddown.policy are the same for every vendor. An adapter supplies what differs:
the names of the upstream's arguments, how its replies read, how a device diff is classified,
and the defaults `holddown init` writes. The policy picks one with `upstream.adapter`.
"""
import re
from collections.abc import Callable
from dataclasses import dataclass
from importlib import import_module

NAMES = ("junos", "srlinux", "ios", "iosxe", "iosxr", "junos_netconf", "eos")


@dataclass(frozen=True)
class Adapter:
    name: str
    # Argument names of the upstream's tools.
    router: str
    routers: str | None           # a list of routers, where a tool takes one
    command: str
    config: str
    format: str | None            # config format argument, if the upstream has one
    dry_run: str
    timer: str                    # rollback timer of a confirmed commit
    timer_seconds: int            # seconds in one unit of `timer`
    timer_example: int
    # How the text of a successful reply starts, and how a failed one does.
    dry_run_ok: str
    commit_ok: str
    confirm_ok: str
    failure_prefixes: tuple
    # The device diff inside a dry-run reply, and the findings in that diff. findings() takes
    # the diff and, optionally, the names of the router's management interfaces as an
    # inventory gives them; without them the adapter falls back on its own idea of which
    # interface that is.
    diff_of: Callable[[str], str]
    findings: Callable[..., tuple]
    # Commands: text that is never allowed, and what to tell the agent on a refusal.
    command_banned: tuple
    command_refusal: str
    example_check: str
    # Why this config text cannot be judged by its diff alone ("" when it can).
    config_problem: Callable[[str], str]
    # Defaults for `holddown init`.
    tools: dict
    allow_prefixes: tuple
    upstream: tuple
    upstream_hint: str
    # The argument that takes a commit comment, where the upstream has one. Holddown adds
    # its own tag there, so the router's commit log points back to the audit log.
    comment: str | None = None
    # The words that may follow a | in a command, written in full. None: the upstream's
    # commands have no pipe that this adapter lets through (see command_banned). A dict
    # gives, for each of those words, the options (words starting with a dash) it may take.
    pipes: tuple | dict | None = None
    # The change list inside the reply to a commit, or None when the reply has none. The
    # proxy compares it with the diff of the dry run.
    committed_diff: Callable[[str], str | None] = lambda text: (
        text.split("Changes:", 1)[1].strip() if "Changes:" in text else None)
    # True where the dry run's diff is worked out by the upstream and not by the router, so
    # the two lists can differ line by line for one and the same change. They are then
    # compared by their findings.
    predicted_diff: bool = False
    # Seconds after a timer ran out before the router is asked whether it rolled back.
    rollback_grace: int = 30
    # How a dry-run reply starts when the upstream found nothing to change, where that is
    # not a reply of the dry_run_ok kind with an empty diff.
    no_change: tuple = ()
    # The BGP sessions of a router, read by the proxy before a commit and before a confirm.
    # bgp_command is the show command, bgp_states turns its output into {neighbour: True
    # when Established} (None when it cannot be read), and bgp_expect turns a diff into
    # what the change does to each neighbour it touches (see expectations()) and whether
    # it takes down sessions it does not name. No command: no such check.
    bgp_command: str = ""
    bgp_states: Callable[[str], dict | None] | None = None
    bgp_expect: Callable[[str], tuple] | None = None
    # Keywords that make a show command write, clear or disturb something. Refused in full
    # and cut short.
    command_keywords: tuple = ()
    # For a command tool that takes a list of routers: its reply as {router: that router's
    # output, or None where the reply does not say}. Without it the reply is one answer
    # for every router named.
    batch_results: Callable[[str], dict] | None = None


ADDRESS = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:.]*)$")


def expectations(touches):
    """What a change means for each BGP neighbour it touches: "down", "up" or "any".

    `touches` holds (neighbour, sign, kind) for every changed line under a neighbour: the
    sign is + or -, and the kind is "self" (the neighbour as a whole, or what makes it one),
    "shutdown", "any" (a line that says nothing about the session) or "other". A neighbour
    that is removed or shut down is meant to go down. Any other change to it, taking a
    shutdown away included, is meant to leave it Established.
    """
    seen = {}
    for peer, sign, kind in touches:
        seen.setdefault(peer, set()).add((sign, kind))
    expect = {}
    for peer, lines in seen.items():
        gone = ("-", "self") in lines and ("+", "self") not in lines
        if gone or ("+", "shutdown") in lines:
            expect[peer] = "down"
        else:
            expect[peer] = "up" if any(kind != "any" for _, kind in lines) else "any"
    return expect


def get(name):
    if name not in NAMES:
        raise SystemExit(f"holddown: unknown adapter '{name}' (known: {', '.join(NAMES)})")
    return import_module(f"{__name__}.{name}").ADAPTER
