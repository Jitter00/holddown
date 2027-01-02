"""holddown: a change firewall between AI agents and network devices.

For the MCP client:  holddown proxy
For the human:       holddown init | allow-signer | pending | show | approve | deny | log
"""
import argparse
import asyncio
import contextlib
import io
import json
import os
import re
import sys
import time
from pathlib import Path

import yaml

from . import adapters, signing
from . import impact as im
from . import policy as pol
from . import state as st

# The part of a policy's `tools` that names the tools of a change.
CHANGING = """\
  commit: {commit}
  confirm: {confirm}
  # rollback: rollback_commit     # the server's tool that takes an unconfirmed change back
                                  # now, where it is not the adapter's own name for it"""
READ_ONLY = """\
  # No commit and no confirm tool: this server is read-only through Holddown. It has no
  # dry run and no commit that a router takes back by itself, so its tools that change a
  # router are hidden and cannot be listed above. What follows about changes (commits,
  # approvals, checks) is not used."""

TEMPLATE = """\
# Holddown policy. Rules are fixed in the code; this file holds the facts they use.

{servers}
# CLI commands the agent may run. Everything else is denied.
commands:
  allow_prefixes: [{prefixes}]{prefixes_note}

# Passwords, keys and SNMP communities in what a router shows are replaced by
# REDACTED-BY-HOLDDOWN before the text reaches the agent, an approver, Slack or the audit
# log. The patterns are in holddown/redact.py; a site adds its own here.
# redact:
#   also: ['license key (\\S+)'] # regular expressions; the first group is replaced, or
#                                 # the whole match when there is none
#   secrets: false                # turn redaction off

# Every change needs a dry run, a rollback timer, and an approval unless each of its
# findings is in `allow_findings`. Reads need nothing.
commits:
  deny_findings: [lockout]        # never allowed
  allow_findings: [description]   # allowed without approval
  # What the impact analysis makes a change meet: approve (a human approval even for an
  # allowlisted change), four_eyes (an approver who is not the requester; needs
  # holddown proxy --user NAME) or deny.
  # impact:
  #   no_redundant_path: four_eyes  # service impacting
  #   impact_unknown: approve        # Holddown cannot tell
  #   impact_undeclared: deny        # `affected` leaves out what Holddown found
  # any other finding needs `holddown approve`
  # reason: required              # a change says why: a change request on file, or
  #                               # the agent's reason, shown to whoever approves it
  # evidence: required            # a reason comes with show commands whose output
  #                               # Holddown reads itself and finds the agent's text in,
  #                               # or with a query on one of the `events` below
  # summary: required             # a reason comes with a summary of the change and a
  #                               # list of what it could affect, in the agent's words
  # reason_validator: [/usr/local/bin/judge-reason]   # a program that is given the
  #                               # change and its reason as JSON, and refuses it by
  #                               # exiting with another status than 0
  # max_timer_minutes: 15         # longest rollback timer a commit may ask for
  # plan_ttl_minutes: 60          # how long a dry run stays good for its commit
  # bgp_check: false              # do not hold a confirm until the BGP sessions are right
  # recheck_diff: false           # do not dry-run again just before a commit

# The routers and links a change is placed on, to say what it does to the network (see
# docs/impact-analysis.md). Required: `holddown init` writes a topology.yaml next
# to this file with your routers and no links; put in their sites, addresses and links.
{topology}
{inventory}
# How each change ended, written to the router's Journal tab in NetBox or Notes tab in
# Nautobot (docs/inventory.md). The token is another one, that may only add entries.
# journal:
#   source: netbox                # or nautobot; default: the inventory's
#   env_file: ~/.config/holddown/journal.env     # NETBOX_URL=... and NETBOX_TOKEN=...

# A planned cable or circuit that a change set brings up, set live there once the set is
# confirmed (docs/inventory.md). A third token, with the rights listed there.
# writes:
#   source: netbox                # or nautobot; default: the inventory's
#   env_file: ~/.config/holddown/writes.env      # NETBOX_URL=... and NETBOX_TOKEN=...
#   reserve:                      # what an agent can reserve for a new link or customer
#     prefixes: {{p2p: {{from: 10.0.0.0/16, length: 31}}}}
#     vlans: {{access: {{group: access}}}}
#   remove_after_days: 30         # out of service this long before it can be deleted
#   without_approval: [description]              # the only thing that can be listed

# Standing checks: BGP sessions that have to be Established before any change on a router
# is confirmed (a change file can set one aside for its own change), and what Holddown
# tries from the router itself: a ping, and a prefix in the routing table.
# `seconds` is how long a change gets to pass its checks: after it, Holddown rolls a change
# back at once that is not in the state it is held to, where the server has a tool for that.
# Without it a change has until its rollback timer.
# `baseline` is for changes nobody wrote checks for, an agent's own above all: Holddown
# reads a router before a commit and again before the confirm, and what was up
# before the change has to be up after it (interfaces, OSPF neighbours), and no routing
# table may have lost more than `routes_drop_percent` of its routes. A change that means to
# take something down says so with its dry run (expected_down), and then always needs a
# human approval. A router that cannot be read is not committed to.
# checks:
#   established:
#     router-name: [192.0.2.1]
#   reachable:                           # addresses that answer a ping from the router
#     router-name: [192.0.2.1, {{address: 198.51.100.1, source: 203.0.113.1}}]
#   prefixes:                            # IPv4 prefixes in its routing table
#     router-name: [0.0.0.0/0, {{prefix: 198.51.100.0/24, next_hop: 192.0.2.1}}]
#   seconds: 60
#   baseline: [interfaces, ospf, routes]
#   routes_drop_percent: 10

# Change files: one per change request, written by a person in the `changes` folder next
# to this file (or `dir`). An agent names one when it makes a change set, and the set is
# held to its routers, its checks and its timer.
# changes:
#   required: true                # no change set without a change file

# Monitoring systems an agent's evidence may name a query on (PromQL, LogQL). Holddown
# runs the query itself and shows the approver what it returns.
# events:
#   prometheus:
#     url: http://prometheus.example.net:9090
#   logs:
#     kind: loki
#     url: https://loki.example.net
#     token_env: LOKI_TOKEN       # the environment variable that holds a bearer token
#     minutes: 60                 # how far back a log query looks

# The witness: after a commit Holddown reads the router itself, on a read-only login that
# is not the upstream's, and does not confirm a commit that is not the change of its dry
# run. The program is run with the router's name and a show command after it. Junos only
# so far (see docs/enforcement.md, "A second look at a commit").
# witness:
#   command: [ssh, -F, ~/.config/holddown/witness_ssh_config]
#   required: false               # confirm also when the witness could not read the router

# Tell a person when a change that was sent to a router does not end confirmed (always, with
# this section), and when break-glass is used. Try it: holddown notify-test
# notify:
#   webhook: https://hooks.example.com/...      # gets {{"text": "..."}} as JSON
#   command: [/usr/local/bin/holddown-notify]   # gets the event as JSON on stdin
#   events: [break-glass]       # also: approval-requested, approval-given, approval-denied
#   # approval_detail: true   # an approval-requested message then ends with what
#   #                         # `holddown show` prints, the diff included; that sends
#   #                         # configuration to the chat service

# Approvals are signed with the approver's SSH key and checked against allowed_signers.
# Add an approver with: holddown allow-signer NAME PUBLIC_KEY_FILE
approvals:
  # allowed_signers: /path/to/allowed_signers   # default: next to this file, else the
  #                                             # one in ~/.config/holddown
  ttl_minutes: 15
  # wait_seconds: 50    # how long one call of holddown_wait_for_approval holds on
  # max_open: 5         # approval requests one agent can have waiting at a time
  # four_eyes: true     # the person an agent works for (holddown proxy --user NAME) may
  #                     # not approve that agent's requests
  # break_glass: true   # ... except with `holddown approve ID --alone "reason"`, logged
  # Approvals can also be given in a Slack channel, by the members listed here. The
  # service that shows the requests and takes the answers is `holddown slack` (docs/approvals.md,
  # "Approving in Slack").
  # slack:
  #   channel: C0123ABCD
  #   approvers:
  #     U0123ABCD: alice
"""

# The servers of a policy, one way or the other: a single one, with the adapter that knows it
# and its own tools, or a network's, which `holddown init --network` fills.
ONE_SERVER = """\
# The MCP server Holddown runs and guards, and the adapter that knows its tools and replies
# (iosxe, iosxr, junos_netconf and eos: multivendor-netconf-mcp,
# https://github.com/Jitter00/multivendor-netconf-mcp; junos: Juniper's junos-mcp-server;
# srlinux: holddown-srlinux-mcp, ios: holddown-ios-mcp, both installed with Holddown;
# pyats: pyATS_MCP, which Holddown only reads through).
# For routers of more than one kind behind one server, give `server:` in place of
# `adapter:` and a platform for each router (see docs/platforms/README.md).
upstream:
  adapter: {adapter}
  command: {command}
  args: [{args}]
{hint}
tools:
  hidden: [{hidden}]
  read: [{read}]
  command: [{command_tools}]
{changing}
"""
SERVERS = """\
# The MCP servers Holddown runs and guards. The platform of a router under `devices` decides
# which one it is behind; the agent has one set of tools for all of them
# (docs/platforms/README.md, "Routers behind more than one server").
upstreams:
{upstreams}

# The platform of each router. A router not listed has none: nothing is let through for it.
devices:
{devices}

# The tools are Holddown's own. One can be kept from the agent:
# tools:
#   hidden: [get_state]
"""

# The parts of TEMPLATE that depend on whether the facts come from an inventory.
FILE_TOPOLOGY = """\
topology:
  file: topology.yaml
  # source: inventory   # read it from the inventory's NetBox or Nautobot instead, each
  #                     # time the inventory is read; the file then adds what it lacks
"""
READ_TOPOLOGY = """\
topology:
  source: inventory     # read from NetBox or Nautobot each time the inventory is read
  file: topology.yaml   # adds what the inventory lacks
"""
NO_INVENTORY = """\
# NetBox or Nautobot as the source of the management interfaces (docs/inventory.md).
# NETBOX_URL and NETBOX_TOKEN (NAUTOBOT_...) are read from the environment; the token is
# read-only.
# inventory:
#   source: netbox                # or nautobot
"""
INVENTORY = """\
# Management interfaces and the topology are read from here (docs/inventory.md).
# `holddown init --network NAME` reads the routers again, and adds what is new to `devices`
# above and to the device list. `platforms` is what --platform said. A router that the
# source gives another platform than `devices` does is not changed until the two agree.
"""

TOPOLOGY = """\
# The routers, their sites, loopbacks and interface addresses, and the links between them.
# Holddown places a change's effects here: which link a BGP session runs over, and what
# can still reach what with it gone. A router or link not listed is "impact not
# determined". See docs/impact-analysis.md.
#
# devices:
#   vsrx1:
#     site: ams
#     loopbacks: [192.0.2.1]
#     interfaces:
#       ge-0/0/0: [10.0.1.1/30]
#       ge-0/0/1: [10.0.9.1/30]
#     vrfs:                      # optional: what is not in the default VRF
#       CUST: {{interfaces: [ge-0/0/1], loopbacks: [10.255.9.1]}}
# links:
#   - a: vsrx1:ge-0/0/0
#     b: vsrx2:ge-0/0/0
#     circuit: AMS-LON-01        # optional
devices:
{devices}links: []
"""

# A dedicated approval key comes first: the private key if it is on this machine, else the
# public key, which signs through ssh-agent (for example a forwarded one).
KEY_NAMES = ("holddown_approver", "holddown_approver.pub",
             "id_ed25519", "id_ed25519_sk", "id_ecdsa", "id_ecdsa_sk", "id_rsa")


def _signing_key(args):
    """--key, else $HOLDDOWN_SIGNING_KEY, else ~/.ssh/holddown_approver[.pub], else a usual key."""
    chosen = args.key or os.environ.get("HOLDDOWN_SIGNING_KEY")
    if chosen:
        return Path(chosen).expanduser()
    for name in KEY_NAMES:
        path = Path.home() / ".ssh" / name
        if path.exists():
            return path
    sys.exit("no SSH key found: pass --key or set HOLDDOWN_SIGNING_KEY")


def _rid(record):
    """A request's own id. Records written before requests had ids fall back to the change."""
    return record.get("id") or record["hash"][:8]


def _find(prefix):
    matches = [a for a in st.list_approvals() if _rid(a).startswith(prefix)]
    if len(matches) != 1:
        sys.exit(f"{len(matches)} approval requests match '{prefix}'")
    return matches[0]


def _unusable(record, ttl):
    """Why a pending request can no longer be approved to any effect, or None."""
    if time.time() - record.get("requested_at", 0) > ttl:
        return "it lapsed"
    return None


def _disconnected(record):
    """Whether the agent connection that made a request has closed. The request stays
    good: the proxy keeps it on disk, and the agent can reconnect and retry."""
    try:
        os.kill(record.get("proxy_pid") or os.getpid(), 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        pass                        # running, as another user
    return False


def fields(record):
    """What `holddown show` says about an approval record: ([(label, first line, further
    lines)], the heading of the diff, the diff). The Slack message shows these same fields.
    The change's hash is left out, since the request id names it, and so is the status,
    which the title says."""
    fields = []

    def field(label, value="", more=()):
        fields.append((label, value, list(more)))

    field("Request", _rid(record))
    if record.get("network"):
        field("Network", record["network"])
    members = record.get("change_set")
    if members:
        field("Change set", f"{len(members)} routers, confirmed all or none",
              [f"{index}. {member['router']}: "
               f"{', '.join(member['findings']) or 'no change found'}"
               for index, member in enumerate(members, 1)])
    else:
        alone = record["findings"] == ["record"]        # no router: holddown/record.py
        field("System" if alone else "Router",
              record["router"])
        field("Category", "the record alone, no change on a router" if alone else
              ", ".join(record["findings"]))
    request = record.get("change") or {}
    if request:
        field("For", f"change request {request.get('name')}, on file"
              + (f": {request['summary']}" if request.get("summary") else ""))
    if record.get("reason"):
        field("Agent reason", "", [record["reason"]])
    elif not request:
        field("Agent reason", "none given, and no change request")
    if record.get("summary"):
        field("Agent summary", "", [record["summary"]])
    if record.get("affected"):
        field("Could be affected", "the agent's list:", [f"- {one}" for one in record["affected"]])
    down = record.get("expected_down") or {}
    if down:
        # A set has them by router; one change has them by kind.
        by_router = down if members else {"": down}
        field("Takes down", "the agent says this is meant to go down; anything else that "
              "goes down rolls the change back:",
              [f"- {line}" for router, its in by_router.items()
               for line in pol.expected_text(its, router)])
    analysis = record.get("impact")
    reworded = record.get("impact_summary") or {}
    if analysis and reworded.get("text"):
        # With a model's summary the approver reads that, under Holddown's own verdict
        # and the same label; the lines it was written from stay in the record and are
        # what is signed, and the record names the model.
        field("Holddown impact analysis", im.HEADLINE.get(analysis.get("verdict"), ""),
              [reworded["text"]])
    elif analysis:
        does, now = im.effects_and_state(analysis.get("lines") or ())
        field("Holddown impact analysis", im.HEADLINE.get(analysis.get("verdict"), ""), does)
        if now:
            field("The network at the dry run", "", now)
    # Evidence is not shown: Holddown has read it and refused the dry run if it was not
    # there, and it stays in the request's record and in what is signed.
    if record.get("validator"):
        field("Validator", "the policy's program accepted the reason, and said:",
              [record["validator"]])
    if record.get("requester"):
        field("Asked by", f"{record['requester']}'s agent"
              + ("   (needs another person to approve)" if record.get("four_eyes") else ""))
    if record["status"] == "pending" and _disconnected(record):
        field("Agent", "not connected right now; an approval waits for it to reconnect and "
              "retry, until the request lapses")
    if record.get("timer_seconds"):
        field("Timer", f"{'each router' if members else 'the router'} takes the change back "
              f"after {record['timer_seconds']} seconds unless the agent confirms it")
    heading = (f"Dry-run diffs on {', '.join(m['router'] for m in members)} (one approval "
               f"covers every router)" if members else
               f"What Holddown writes in {record['router']}" if alone else
               f"Dry-run diff on {record['router']}")
    return fields, heading, record["diff"]


def _shown(text, lines=False):
    """Text from an agent or a router as it can go to a person's terminal. A character
    that is not printable (an escape sequence that recolours or rewrites what is on the
    screen, a carriage return, a character that turns the reading direction) is shown as
    its code, `\\x1b`, so that it does nothing and the reader sees it was there. With
    `lines`, line breaks and tabs stay."""
    return "".join(c if c.isprintable() or (lines and c in "\n\t")
                   else c.encode("unicode_escape").decode("ascii") for c in str(text))


def _lapse(record, ttl):
    """When a pending request lapses, or lapsed, in local time; the date only if not today."""
    at = time.localtime(record.get("requested_at", 0) + ttl)
    today = at[:3] == time.localtime()[:3]
    when = time.strftime("%H:%M" if today else "%Y-%m-%d %H:%M", at)
    if _unusable(record, ttl):
        return f"Lapsed at {when} without an answer: the agent has to ask again."
    return f"Lapses at {when}."


def _describe(record, ttl=None):
    """Print an approval record the way the Slack message lays it out: the title and who
    asked, each field with its label in bold (in a terminal), what belongs to a field set
    off with a bar, then the diff and, given the policy's `ttl`, when a pending request
    lapses."""
    from . import notify
    found, heading, diff = fields(record)
    plain = not sys.stdout.isatty()
    try:
        "│".encode(sys.stdout.encoding or "utf-8")
        bar = "│"
    except (UnicodeError, LookupError):
        bar = "|"

    def bold(text):
        return text if plain else f"\033[1m{text}\033[0m"

    pending = record["status"] == "pending"
    if pending and ttl is not None and _unusable(record, ttl):
        title = f"Holddown: request {_rid(record)} has lapsed"
    elif pending:
        title = notify.WAITING
    else:
        title = f"Holddown: request {_rid(record)} is {record['status']}"
    print(bold(_shown(title)))
    if record.get("requester"):
        print(_shown(f"asked by {record['requester']}'s agent"))
    print()
    for label, value, more in found:
        print(bold(f"{label}:") + (f" {_shown(value)}" if value else ""))
        for line in more:
            print(f"  {bar} {_shown(line)}")
    print(bold(_shown(f"{heading}:")) + "\n")
    safe = _shown(diff, lines=True)
    print("    " + safe.replace("\n", "\n    ") + "\n")
    if safe != diff:
        print("This diff holds characters that are not printable. They are shown as "
              "their codes (such as \\x1b) and were not sent to your terminal.\n")
    if pending and ttl is not None:
        print(_lapse(record, ttl) + "\n")


def described(record):
    """What `holddown show` prints for an approval record, as text."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        _describe(record)
    return out.getvalue()


def _choose(args):
    """Have the rest of the command use the policy of the network that --network names."""
    if getattr(args, "network", None):
        os.environ["HOLDDOWN_POLICY"] = str(pol.network_path(args.network))


def cmd_proxy(args):
    from . import proxy
    _choose(args)
    proxy.main(args.user or "")


def _home(path):
    """A path as a policy names it: with ~ where it is under the home folder."""
    try:
        return f"~/{path.relative_to(Path.home())}"
    except ValueError:
        return str(path)


def _arg(word):
    """A word of the upstream's command as it goes into the policy's YAML list."""
    return word if re.fullmatch(r"[\w./~+-][\w./~=+@-]*", word) else json.dumps(word)


def _command(server, path):
    """The words that start a server, with the device list `path` for its own. On a bastion
    a server that `uvx` would fetch is started by its own name: there is no `uvx` there,
    and deploy/install-bastion.sh installs the server next to Holddown."""
    words = list(server.upstream)
    if pol.on_bastion() and words[:2] == ["uvx", "--from"]:
        words = words[3:]
    return [_home(path) if word.endswith("devices.json") else word for word in words]


def policy_text(adapter, own, upstream=None):
    """A starter policy for one server and one platform, with the device list `own`."""
    a = adapters.get(adapter)
    command = upstream or _command(a, own)
    return TEMPLATE.format(
        servers=ONE_SERVER.format(
            adapter=a.name, command=command[0], args=", ".join(map(_arg, command[1:])),
            hint=a.upstream_hint, hidden=", ".join(a.tools["hidden"]),
            read=", ".join(a.tools["read"]), command_tools=", ".join(a.tools["command"]),
            changing=READ_ONLY if a.read_only else CHANGING.format(
                commit=a.tools["commit"], confirm=a.tools["confirm"])),
        prefixes=", ".join(a.allow_prefixes), prefixes_note="",
        topology=FILE_TOPOLOGY, inventory=NO_INVENTORY)


def server_lines(name, own, indent="  "):
    """A server's entry in a policy's `upstreams`."""
    server = adapters.server(name)
    command = _command(server, own)
    hint = "".join(f"{indent}{line}\n" for line in server.upstream_hint.splitlines())
    return (f"{indent}{name}:\n{indent}  command: {command[0]}\n"
            f"{indent}  args: [{', '.join(map(_arg, command[1:]))}]\n{hint}").rstrip("\n")


def network_text(upstreams, devices, inventory=None):
    """The policy of a new network: the lines of its servers and routers, and the
    `inventory` section."""
    return TEMPLATE.format(
        servers=SERVERS.format(upstreams="\n".join(upstreams), devices="\n".join(devices)),
        prefixes="show, info", prefixes_note="    # info is SR Linux's",
        topology=READ_TOPOLOGY if inventory else FILE_TOPOLOGY,
        inventory=INVENTORY + yaml.safe_dump({"inventory": inventory}, sort_keys=False)
        if inventory else NO_INVENTORY)


def topology_text(names=()):
    """A starter topology.yaml with these routers and no links."""
    return TOPOLOGY.format(devices="".join(
        f"  {json.dumps(name)}:\n    site: \"\"\n    loopbacks: []\n    interfaces: {{}}\n"
        for name in names) or "  {}\n")


def register_line(network, adapter=""):
    """The command that registers a policy's proxy with an MCP client."""
    if not network:
        return f"claude mcp add {adapter} -- holddown proxy"
    return f"claude mcp add {network} -- holddown proxy --network {network}"


def bastion_steps(network=""):
    """What `init` says on a bastion in place of the command that registers the proxy: the
    agent is on another machine, and gets to one proxy with a key the bastion ties to it."""
    again = (f"it adds the proxy command holddown-{network}" if network
             else "it prints the proxy commands, each a holddown-<name>")
    here = "sudo deploy/install-bastion.sh"
    there = f"deploy/setup-agent.sh <bastion> {network or '<name>'}"
    return ("On a bastion the agent is on another machine, so no MCP client is registered "
            "here. Next:\n"
            f"  {here:<{len(there)}}   here, again: {again}\n"
            f"  {there}   on the agent's machine: it prints what to run here for its key\n"
            "Both are in docs/deployment.md.")


def _fill(args):
    """Fill a network from the source of truth that --sot or its policy names, or from its
    own device list. False where one policy is to be written by hand instead: with
    --upstream, or with --adapter where nothing says which routers there are."""
    from . import network as nw
    sot, adapter = getattr(args, "sot", None) or "", args.adapter
    path, listed = pol.network_path(args.network), nw.own_list(args.network).exists()
    if args.upstream or (adapter and not sot and not listed and (
            args.force or not path.exists())):
        if sot:
            sys.exit(f"holddown: --sot {sot} finds out what the routers are: leave out "
                     f"--upstream")
        return False
    if adapter not in (None, "junos", "junos_netconf"):
        sys.exit("holddown: `init` finds the adapters from the routers' platforms: leave out "
                 "--adapter. (`--adapter junos` alone is for Junos through junos-mcp-server.)")
    if args.force:
        sys.exit("holddown: --force is not needed: the files that exist are only added to")
    nw.fill(args.network, getattr(args, "only", None), getattr(args, "platform", None),
            adapters.ADAPTERS[adapter][0] if adapter else "",
            bool(getattr(args, "yes", False)), sot)
    return True


def cmd_init(args):
    if getattr(args, "network", None) and _fill(args):
        return
    if any(getattr(args, name, None) for name in ("sot", "only", "platform", "yes")):
        sys.exit("holddown: --sot, --only, --platform and --yes are for --network, with its "
                 "routers in NetBox, Nautobot or its devices.json (docs/inventory.md)")
    _choose(args)
    path = Path(os.path.abspath(pol.default_path()))
    if path.exists() and not args.force:
        sys.exit(f"{path} already exists (use --force to overwrite)")
    adapter, own = args.adapter or "junos_netconf", path.parent / "devices.json"
    text = policy_text(adapter, own, args.upstream)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    print(f"wrote {path}")
    topology = path.parent / "topology.yaml"
    if not topology.exists():
        topology.write_text(topology_text())
        print(f"wrote {topology}: list your routers, their addresses and the links between them")
    if _home(own) in text and not args.upstream:
        print(f"it starts the upstream server with the device list {_home(own)}: put your "
              f"routers there, or name another file in the policy")
    if pol.on_bastion():
        print(f"edit it. {bastion_steps(pol.place(path)[0])}")
        return
    print("edit it, then register the proxy with your MCP client, for example:")
    print(f"  {register_line(pol.place(path)[0], adapter)}")


def cmd_pending(_):
    pending = [a for a in st.list_approvals() if a["status"] == "pending"]
    ttls, waiting, unread = {}, [], []
    for record in pending:
        origin = (record.get("network"), record.get("policy"))
        if origin not in ttls:
            try:
                ttls[origin] = pol.load_for(record).approval_ttl
            except (SystemExit, OSError) as error:
                ttls[origin] = None
                unread.append(str(error))
        if ttls[origin] is None or not _unusable(record, ttls[origin]):
            waiting.append((record, ttls[origin]))
    if not waiting:
        print("nothing waiting for approval")
    for record, ttl in waiting:
        _describe(record, ttl)
    for error in unread:
        print(f"the policy of a request above cannot be read, so it cannot be answered "
              f"here: {error}")
    if len(pending) > len(waiting):
        print(f"({len(pending) - len(waiting)} older request(s) not shown: lapsed)")
    for network, router, commit in st.pending_by_network():
        router += f" (network {network})" if network else ""
        left = int(commit.deadline - time.time())
        when = (f"rolls back in {left}s unless confirmed" if left > 0 else
                f"timer ran out {-left}s ago; the router has not been looked at yet"
                + (f" ({commit.looks} tries failed)" if commit.looks else ""))
        who = f"{commit.user}'s agent" if commit.user else "an agent"
        flags = "".join(f"; {flag}" for flag in (
            f"part of change set {commit.change_set[:8]}" if commit.change_set else "",
            "" if commit.checked else "not looked at by the agent",
            f"will not be confirmed: {commit.differs}" if commit.differs else "") if flag)
        print(f"unconfirmed change on {router}: {commit.change_hash[:8]} by {who}, "
              f"{when}{flags}")


def cmd_show(args):
    record = _find(args.hash)
    _describe(record, pol.load_for(record).approval_ttl)


def _resolve(args, status):
    record = _find(args.hash)
    if record["status"] != "pending":
        sys.exit(f"request {_rid(record)} is {record['status']}, not pending")
    if not sys.stdin.isatty():
        sys.exit("approvals must be given by a person at a terminal")
    policy = pol.load_for(record)
    signers = policy.allowed_signers
    why = _unusable(record, policy.approval_ttl)
    if why:
        sys.exit(f"request {_rid(record)} can no longer be used: {why}.\n"
                 f"Ask the agent to retry the change; it will be given a new request id.")
    alone = " ".join((getattr(args, "alone", None) or "").split())
    if alone and not (policy.four_eyes and policy.break_glass):
        sys.exit("left pending: --alone is for a policy with four_eyes and break_glass; "
                 "this one does not have both.")
    _describe(record, policy.approval_ttl)
    if alone:
        print(f"You are approving this alone, with no second person. Your reason goes to "
              f"the audit log:\n\n    {alone}\n")
    if input(f"type 'yes' to mark this change {status}: ").strip().lower() != "yes":
        sys.exit("left pending")
    key = _signing_key(args)
    msg = signing.message(record["hash"], record.get("nonce", ""), status, record["router"],
                          record["diff"], alone, record.get("reason", ""),
                          record.get("evidence") or (), record.get("validator", ""),
                          record.get("summary", ""), record.get("affected") or (),
                          record.get("expected_down") or None,
                          impact=record.get("impact") or None)
    signature = signing.sign(key, msg)
    signer = signing.verify(signers, msg, signature)
    if signer is None:
        sys.exit(f"left pending: {key} is not an allowed signer in {signers}.\n"
                 f"Add it with: holddown allow-signer NAME <public key file>")
    if policy.slack and signer == policy.slack.signer:
        sys.exit(f"left pending: {key} is the key of the Slack service ({signer}). It "
                 f"answers for the approvers the policy lists, in Slack, and for nobody here.")
    if alone and not pol.same_person(record.get("requester", ""), signer):
        sys.exit(f"left pending: you sign as {signer} and the request came from "
                 f"{record['requester']}'s agent, so you are the second person. "
                 f"Approve it without --alone.")
    # Four eyes: said here so the approver knows at once; the proxy enforces it.
    if (status == "approved" and (policy.four_eyes or record.get("four_eyes")) and not alone
            and pol.same_person(record.get("requester", ""), signer)):
        sys.exit(f"left pending: this request came from {record.get('requester') or 'an unnamed'}"
                 f"{chr(39)}s agent and you sign as {signer}. This policy wants a second "
                 f"person to approve." + (
                     f"\nIf nobody else can, and it cannot wait: holddown approve "
                     f"{_rid(record)} --alone \"the reason\"" if policy.break_glass else ""))
    record.update(status=status, approver=signer, signature=signature, resolved_at=time.time())
    if alone:
        record["alone"] = alone
    st.write_approval(_rid(record), record)
    from . import notify
    notify.announce(policy.notify, st.audit(
        "approval", request=_rid(record), hash=record["hash"][:8],
        router=record["router"], status=status, approver=signer,
        requester=record.get("requester", ""), **({"alone": alone} if alone else {}),
        **{key: record[key] for key in ("network", "policy") if record.get(key)}),
        st.audit)
    print(f"{status}, signed by {signer}. The agent can retry the identical call once."
          if status == "approved" else f"denied, signed by {signer}.")


def cmd_allow_signer(args):
    _choose(args)
    policy = pol.load()
    signers = policy.allowed_signers
    line = signing.signer_line(args.name, Path(args.public_key).expanduser().read_text())
    signers.parent.mkdir(parents=True, exist_ok=True)
    with open(signers, "a", encoding="utf-8") as stream:
        stream.write(line)
    print(f"{args.name} can now sign approvals ({signers})")
    if policy.network and signers.parent != pol.default_path().parent:
        print(f"That file is shared: {args.name} can approve in every network that has no "
              f"allowed_signers of its own, not only in {policy.network}.")


def cmd_slack(args):
    from . import slack
    if args.check:
        sys.exit(0 if slack.check(pol.load()) else 1)
    slack.run(pol.load())


def cmd_approve(args):
    _resolve(args, "approved")


def cmd_deny(args):
    _resolve(args, "denied")


def cmd_log(args):
    change, every = (getattr(args, "change", "") or "").lower(), getattr(args, "diff", False)
    records = st.audit_lines(None if change else args.n)
    if change:
        # Everything on record about one change: its hash as the log shows it, or longer.
        records = [r for r in records if r.get("hash") and change.startswith(r["hash"])
                   or len(change) >= 4 and str(r.get("hash", "")).startswith(change)]
        if not records:
            raise SystemExit(f"holddown: the log has nothing about a change {args.change}")
    for r in records:
        when = r["ts"][11:19] if not change else r["ts"][:19].replace("T", " ")
        if r["event"] == "decision":
            what = r.get("command") or ("dry run" if r.get("dry_run") else "")
            where = f"{r['network']}/" if r.get("network") else ""
            routers = ",".join(where + router for router in r["routers"])
            print(f"{when}  {r['verdict'].upper():5}  {r['tool']:28} {routers:12} "
                  f"{r['rule']:26} {r.get('hash', ''):8}  {what}")
            continue
        rest = {k: v for k, v in r.items() if k not in ("ts", "event", "diff")}
        diff = r.get("diff")
        if diff and not (every or change):
            rest["diff"] = f"{len(diff.splitlines())} lines: holddown log --change {r['hash']}"
        print(f"{when}  ..     {r['event']:28} {json.dumps(rest)}")
        if diff and (every or change):
            # What the router changed, as it said at the commit.
            for line in diff.splitlines():
                print(f"              {line}")
            if r.get("diff_cut"):
                print(f"              ({r['diff_cut']} more lines are not in the log: on "
                      f"the router the commit is tagged change={r['hash']})")


def cmd_state(args):
    """Where the state is kept, and whether it can be used from here."""
    store = st.shared()
    if store is None:
        if args.grant:
            raise SystemExit("holddown: the state is in this machine's files "
                             "(HOLDDOWN_STATE_URL is not set): there is no role to grant")
        print(f"the state is in this machine's files: {st.state_dir()}\n"
              f"Other bastions do not see it. For two or more, set HOLDDOWN_STATE_URL "
              f"(see docs/deployment.md).")
        return
    from . import pgstate
    if args.grant:
        store.grant(args.grant)
        print(f"{args.grant} may now read and write approvals, see the unconfirmed commits "
              f"and add to the audit log, and nothing else")
        return
    commits = len(store.pending_all())      # which makes the tables, as their owner
    print(f"the state is in {pgstate._where(store.url)}: {commits} unconfirmed commit(s), "
          f"{len(store.list_approvals())} approval record(s)")
    off = st.clock_off(fresh=True)
    if off:
        print(st.clock_differs(off))
        raise SystemExit(1)


def cmd_sweep(args):
    from . import proxy
    _choose(args)
    off = st.clock_off(fresh=True)
    if off:
        # Said at every run, and the run fails: ahead, no router is looked at (see
        # Session.due); behind, they are looked at late.
        print(f"holddown: {st.clock_differs(off)}"
              + ("; no router is looked at until they do" if off > 0 else ""), file=sys.stderr)
    states, waiting = asyncio.run(proxy.sweep())
    for router, state in sorted(states.items()):
        print(f"{router}: {state}")
    if not states and sys.stdout.isatty():
        print(f"nothing to look at ({waiting} unconfirmed commit(s) with time left)")
    # A change that is still there, or that could not be seen, fails the run, so that cron
    # or systemd shows it. The audit log and the notifications have it either way.
    if off or any(state not in ("rolled-back", "unseen") for state in states.values()):
        raise SystemExit(1)


def cmd_notify_test(args):
    _choose(args)
    notifier = pol.load().notify
    if notifier is None:
        raise SystemExit("holddown: the policy has no notify section")
    record = {"event": "break-glass", "router": "test-router", "approver": "nobody",
              "request": "00000000", "hash": "00000000",
              "reason": "this is a test of Holddown's notifications, nothing happened"}
    notifier.events = ("break-glass",)
    _, errors = asyncio.run(notifier.send(record))
    for error in errors:
        print(f"failed: {error}")
    if errors:
        raise SystemExit(1)
    print("sent")


def main():
    parser = argparse.ArgumentParser(prog="holddown", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    def of_network(p):
        p.add_argument("--network", metavar="NAME",
                       help="use the network NAME: the folder networks/NAME next to the "
                            "policy, with a policy, topology and device list of its own")

    p = sub.add_parser("proxy", help="run the MCP proxy (stdio)")
    of_network(p)
    p.add_argument("--user", metavar="NAME",
                   help="who the agent works for: written to the audit log and to approval "
                        "requests, and the person the four-eyes rule keeps from approving")
    p.set_defaults(fn=cmd_proxy)
    p = sub.add_parser("init", help="write a starter policy file")
    of_network(p)
    p.add_argument("--upstream", nargs=argparse.REMAINDER,
                   help="command that starts the MCP server to guard (must come last)")
    p.add_argument("--adapter", choices=adapters.NAMES,
                   help="which upstream server and platform the policy is for (default: "
                        "junos_netconf, Junos through multivendor-netconf-mcp). Not needed "
                        "with --network, where the routers' platforms say it")
    p.add_argument("--sot", choices=("netbox", "nautobot"),
                   help="with --network: read the routers from this source of truth. Its address "
                        "and token are NETBOX_URL and NETBOX_TOKEN, or NAUTOBOT_URL and "
                        "NAUTOBOT_TOKEN, in the environment. Without it the routers are those "
                        "in the network's devices.json")
    p.add_argument("--only", action="append", metavar="site=NAME",
                   help="with --sot: read these devices only, by site, tag or tenant "
                        "(repeatable; several names with commas)")
    p.add_argument("--platform", action="append", metavar="NAME=PLATFORM",
                   help="with --network: what a platform there is, where Holddown does not "
                        "know its name, for example cat9k=iosxe (repeatable)")
    p.add_argument("--yes", action="store_true",
                   help="with --network: write the files without asking")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_init)
    sub.add_parser("pending", help="changes waiting for approval").set_defaults(fn=cmd_pending)
    for name, fn in (("show", cmd_show), ("approve", cmd_approve), ("deny", cmd_deny)):
        p = sub.add_parser(name)
        p.add_argument("hash", help="request id (prefix of the change hash)")
        if name != "show":
            p.add_argument("--key", help="SSH key to sign with (a .pub file uses ssh-agent)")
        if name == "approve":
            p.add_argument("--alone", metavar="REASON",
                           help="approve your own request, giving the reason (break-glass); "
                                "only where the policy has break_glass, and it is logged")
        p.set_defaults(fn=fn)
    p = sub.add_parser("allow-signer", help="let an SSH public key sign approvals")
    of_network(p)
    p.add_argument("name", help="approver name recorded in the audit log")
    p.add_argument("public_key", help="path to the approver's .pub file")
    p.set_defaults(fn=cmd_allow_signer)
    p = sub.add_parser("notify-test", help="send a test message to where the policy's notify "
                                           "section points")
    of_network(p)
    p.set_defaults(fn=cmd_notify_test)
    slack_cmd = sub.add_parser("slack", help="show approval requests in a Slack channel and "
                                             "take the answers given there (stays running; "
                                             "needs holddown[slack])")
    slack_cmd.add_argument("--check", action="store_true",
                           help="check the setup step by step, post a test message to the "
                                "channel, and exit")
    slack_cmd.set_defaults(fn=cmd_slack)
    p = sub.add_parser("sweep", help="look at the routers whose unconfirmed commits have "
                                     "outlived their timers (for cron or a systemd timer); "
                                     "with --network, every policy of that network")
    of_network(p)
    p.set_defaults(fn=cmd_sweep)
    p = sub.add_parser("state", help="where the state is kept (this machine's files, or "
                                     "a database that several bastions share) and "
                                     "whether it can be used")
    p.add_argument("--grant", metavar="ROLE",
                   help="let this database role do what an approver does, and nothing else")
    p.set_defaults(fn=cmd_state)
    p = sub.add_parser("log", help="decision trail")
    p.add_argument("-n", type=int, default=40)
    p.add_argument("--diff", action="store_true",
                   help="under each commit, what the router changed")
    p.add_argument("--change", metavar="HASH",
                   help="everything on record about one change, with what it changed")
    p.set_defaults(fn=cmd_log)
    args = parser.parse_args()
    try:
        args.fn(args)
    except PermissionError as error:
        # On a bastion the state folder belongs to the proxy's user and the approvers' group.
        sys.exit(f"holddown: this account may not use {error.filename}.\n"
                 f"On a bastion, `{args.cmd}` is for the members of the holddown-approvers "
                 f"group; a new member has to log in again first.")
    except Exception as error:
        if type(error).__name__ != "Unreachable":       # holddown.pgstate, where it is used
            raise
        sys.exit(f"holddown: {error}")


if __name__ == "__main__":
    main()
