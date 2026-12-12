"""Junos, through Juniper's junos-mcp-server."""
import re

from . import ADDRESS, Platform, Server, expectations, ospf_neighbors

# First match wins. Matched against "<edit path> <nested blocks> <statement>".
# Lockout is everything that decides who can reach and log in to the router: the management
# port and the loopback (whose filter guards the routing engine), every firewall filter
# (the diff does not say where a filter is applied), security zones (host-inbound-traffic
# and which interface is in which zone), the management routing instance, authentication,
# and what runs commands later (event policies, scripts). An interface name in angle
# brackets is a wildcard in a group, which can take in the management port.
FINDING_PATTERNS = [
    ("lockout.mgmt", re.compile(
        r"^(interfaces (fxp0|lo0|em0|me0|vme|interface-range)\b|interfaces <"
        r"|routing-instances mgmt_junos\b"
        r"|system (management-instance|backup-router|inet6-backup-router)\b)")),
    ("lockout.aaa", re.compile(
        r"^(access\b|system (login|root-authentication|authentication-order|radius-server"
        r"|tacplus-server|radius-options|tacplus-options|accounting|password)\b)")),
    # SNMP that only reads (see junos_netconf); anything else under snmp is a way in.
    ("system.snmp", re.compile(
        r"^snmp ((location|contact|description|name|trap-group|trap-options)\b"
        r"|community \S+( authorization read-only)?$)")),
    ("lockout.access", re.compile(r"^(system (services|ports)\b|snmp\b)")),
    ("lockout.filter", re.compile(r"^(firewall\b|security zones\b)")),
    ("lockout.automation", re.compile(r"^(event-options\b|system scripts\b)")),
    ("description", re.compile(r"^interfaces \S+( unit \d+)? description ")),
    ("interface.admin", re.compile(r"^interfaces \S+( unit \d+)? disable$")),
    ("interface.address", re.compile(r"^interfaces \S+ unit \d+ family inet6? address\b")),
    ("interface.l2", re.compile(
        r"^(vlans\b|interfaces \S+ (vlan-tagging|native-vlan-id|aggregated-ether-options"
        r"|ether-options 802\.3ad|unit \d+ (vlan-id|family ethernet-switching))\b)")),
    ("interface.physical", re.compile(
        r"^interfaces \S+ (mtu|speed|link-mode|gigether-options|ether-options)\b")),
    ("bgp", re.compile(r"^protocols bgp\b")),
    ("routing.static", re.compile(r"^(routing-options (rib \S+ )?static|protocols static)\b")),
    ("routing.igp", re.compile(r"^protocols (ospf3?|isis|rip|ripng)\b")),
    ("routing.policy", re.compile(r"^policy-options\b")),
    ("routing.mpls", re.compile(r"^protocols (mpls|ldp|rsvp)\b")),
    ("routing.instance", re.compile(r"^routing-instances\b")),
    ("routing", re.compile(r"^routing-options\b")),
    ("system.time", re.compile(r"^system (ntp|time-zone)\b")),
    ("system.logging", re.compile(r"^system syslog\b")),
    ("system.name", re.compile(r"^system (host-name|domain-name|domain-search|name-server)\b")),
    ("system.discovery", re.compile(r"^protocols lldp\b")),
]


def diff_of(dry_run_text):
    """The device diff inside a successful dry-run reply."""
    return dry_run_text.split("Changes:", 1)[1].strip() if "Changes:" in dry_run_text else ""


def committed_diff(commit_text):
    """The diff inside the reply to a commit, without the reminder that follows it when
    the commit has to be confirmed."""
    if "Changes:" not in commit_text:
        return None
    return commit_text.split("Changes:", 1)[1].split("\n\n\u23f3", 1)[0].strip()


# What `show | compare` writes in front of a statement that was switched off or on, or
# protected, without its text changing.
MARKER = re.compile(r"^(?:(?:inactive|active|protect|unprotect): )+")
# A configuration group holds statements for any part of the configuration. Its name may be
# quoted and hold spaces, and so read like the start of another statement.
GROUP = re.compile(r'^groups (?:"[^"]*"|\S+) ')


def _statements(diff):
    """Every changed line of a `show | compare` diff as (sign, statement, block): the sign
    is + or - (a statement switched off counts as removed, one switched on as added),
    the statement is "<edit path> <nested blocks> <statement>", and block says that the
    line opens a block. A line this parser does not know comes as (None, line, False)."""
    path, stack = "", []
    for line in diff.splitlines():
        text = line.strip()
        if not text:
            continue
        if text.startswith("[edit"):
            path, stack = text[5:].rstrip("]").strip(), []
            continue
        if text[0] not in "+-!":
            yield None, text, False
            continue
        raw = text[1:].strip()
        body = MARKER.sub("", raw)
        if body.startswith("}"):
            if stack:
                stack.pop()
            continue
        sign = text[0]
        if sign == "!":
            sign = "-" if raw.startswith(("inactive:", "protect: inactive:")) else "+"
        block = body.endswith("{")
        name = body[:-1].strip() if block else body.rstrip(";")
        # A statement inside a group is judged as the statement it becomes where the group
        # is applied.
        yield sign, GROUP.sub("", " ".join([path, *stack, name]).strip()), block
        if block:
            stack.append(name)


def findings(diff, mgmt=None):
    """Classify every changed statement of a Junos `show | compare` diff. `mgmt` names
    further management interfaces, besides fxp0."""
    named = [re.compile(rf"^interfaces {re.escape(name)}\b") for name in mgmt or ()]
    found = set()
    for sign, statement, block in _statements(diff):
        if sign is None:
            found.add("other")          # a line this parser does not know is never ignored
            continue
        if block:
            continue                    # judged by the statements inside it
        if any(pattern.search(statement) for pattern in named):
            found.add("lockout.mgmt")
            continue
        for name, pattern in FINDING_PATTERNS:
            if pattern.search(statement):
                found.add(name)
                break
        else:
            found.add("other")
    return tuple(sorted(found))


NEIGHBOR = re.compile(r"^protocols bgp (?:group \S+ )?neighbor (\S+)(?: (.*))?$")
# BGP as a whole or a group, removed or shut down: sessions go down that the diff does
# not name.
WIDE = re.compile(r"^protocols(?: bgp(?: group \S+)?(?: shutdown)?)?$")
DOWN = ("Active", "Connect", "Idle", "OpenSent", "OpenConfirm")


def bgp_expect(diff):
    touches, wide = [], False
    for sign, statement, _ in _statements(diff):
        if sign is None:
            continue
        neighbor = NEIGHBOR.match(statement)
        if neighbor:
            rest = neighbor.group(2) or ""
            kind = "self" if not rest else "shutdown" if rest == "shutdown" else "other"
            touches.append((neighbor.group(1), sign, kind))
        elif WIDE.match(statement) and (sign == "-") != statement.endswith(" shutdown"):
            wide = True
    return expectations(touches), wide


def bgp_states(text):
    """{neighbour: Established} from `show bgp summary`. The state column holds a state,
    or route counts once the session is up."""
    states = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) > 6 and ADDRESS.match(fields[0]):
            states[fields[0]] = not any(field in DOWN for field in fields[1:])
    return states


def interfaces(text):
    """{interface: up} from `show interfaces terse`: admin and link both up. Units are
    listed under their own names (ge-0/0/0.0)."""
    if not re.search(r"^Interface\s+Admin\s+Link", text, re.M):
        return None
    states = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 3 and {fields[1], fields[2]} <= {"up", "down"}:
            states[fields[0]] = fields[1] == fields[2] == "up"
    return states


ROUTES = re.compile(r"^(\S+): \d+ destinations, \d+ routes \((\d+) active", re.M)


def routes(text):
    """{routing table: active routes} from `show route summary`."""
    return {table: int(active) for table, active in ROUTES.findall(text)} or None


def route(text, prefix):
    """The next hops of a prefix from `show route <prefix> exact active-path`. A prefix
    that is not in a table gives no output."""
    if not re.search(rf"^{re.escape(prefix)}\s", text, re.M):
        return False
    return list(dict.fromkeys(re.findall(r"\bto (\d{1,3}(?:\.\d{1,3}){3}) via", text)))


def ping(address, source=""):
    return f"ping {address} count 5 rapid" + (f" source {source}" if source else "")


ROUTE = (lambda prefix: f"show route {prefix} exact active-path", route)

BASELINE = {"interfaces": ("show interfaces terse", interfaces),
            "ospf": ("show ospf neighbor", ospf_neighbors),
            "routes": ("show route summary", routes)}

SERVER = Server(
    name="junos_mcp_server",
    router="router_name",
    routers="router_names",
    command="command",
    config="config_text",
    format="config_format",
    dry_run="dry_run",
    timer="confirm_timeout_mins",
    timer_seconds=60,
    timer_example=5,
    commit_ok="Configuration successfully loaded and committed",
    confirm_ok="Pending commit on",
    rollback_ok="Rolled back the pending commit on",
    failure_prefixes=("Error", "Failed", "Connection error", "An error occurred", "Router "),
    diff_of=diff_of,
    committed_diff=committed_diff,
    no_change=("No configuration changes detected",),
    # junos-mcp-server runs a command through PyEZ's cli(), a NETCONF call. The router
    # honours `display` and `compare` there and drops every other pipe stage, with what
    # follows it, without a word: `show bgp summary | match Establ` returned all of it on
    # a vSRX. So only those two are let through, written in full (Junos takes
    # abbreviations: "| s" is save).
    pipes=("display", "compare"),
    tools={
        "hidden": ["execute_junos_pfe_command", "render_and_apply_j2_template"],
        "read": ["get_router_list", "get_junos_config", "junos_config_diff",
                 "gather_device_facts"],
        "command": ["execute_junos_command", "execute_junos_command_batch"],
        "commit": "load_and_commit_config",
        "confirm": "confirm_commit",
        # Not in Juniper's junos-mcp-server; the proxy uses it where the upstream lists it.
        "rollback": "rollback_commit",
    },
    upstream=("junos-mcp-server", "-f", "~/devices.json", "-t", "stdio"),
    upstream_hint=(
        "  # cwd: /path/to/junos-mcp-server\n"
        "  # env:\n"
        '  #   JUNOS_LEGACY_PENDING_DETECTION: "1"   # Junos 20.4 with a patched '
        "junos-mcp-server\n"),
    platforms={"junos": "junos"},
)

# What the last commit changed: the configuration before it against the one it made.
WITNESS = "show system rollback compare 1 0"

PLATFORM = Platform(
    name="junos",
    comment="commit_comment",
    dry_run_ok="Dry run: commit check passed",
    # A 1-minute `commit confirmed` rolled back up to 109 seconds after the commit on a
    # lab vSRX.
    rollback_grace=75,
    bgp_command="show bgp summary",
    bgp_states=bgp_states,
    bgp_expect=bgp_expect,
    baseline=BASELINE,
    ping=ping,
    route=ROUTE,
    findings=findings,
    command_banned=(),
    command_refusal=("Only 'show' commands may be run. Operational commands that change "
                     "state (clear, request, restart, ...) are not allowed. After a | only "
                     "display and compare may follow, written in full and without a "
                     "backslash: the router ignores any other pipe (match, except, count, "
                     "...) on this path, so filter the output yourself."),
    example_check="show bgp summary",
    config_problem=lambda text: "",
    allow_prefixes=("show",),
    # The router's own diff of its last commit, in the form of `show | compare`, which is
    # what junos-mcp-server returns.
    witness_command=WITNESS,
    witness_findings=findings,
    witness_exact=True,
)
