"""Junos, through Juniper's junos-mcp-server."""
import re

from . import Adapter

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


def diff_of(dry_run_text):
    """The device diff inside a successful dry-run reply."""
    return dry_run_text.split("Changes:", 1)[1].strip() if "Changes:" in dry_run_text else ""


def findings(diff, mgmt=None):
    """Classify every changed statement of a Junos `show | compare` diff. `mgmt` names
    further management interfaces, besides fxp0."""
    named = [re.compile(rf"^interfaces {re.escape(name)}\b") for name in mgmt or ()]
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
        if any(pattern.search(statement) for pattern in named):
            found.add("lockout")
            continue
        for name, pattern in FINDING_PATTERNS:
            if pattern.search(statement):
                found.add(name)
                break
        else:
            found.add("other")
    return tuple(sorted(found))


ADAPTER = Adapter(
    name="junos",
    router="router_name",
    routers="router_names",
    command="command",
    config="config_text",
    format="config_format",
    comment="commit_comment",
    dry_run="dry_run",
    timer="confirm_timeout_mins",
    timer_seconds=60,
    timer_example=5,
    dry_run_ok="Dry run: commit check passed",
    commit_ok="Configuration successfully loaded and committed",
    confirm_ok="Pending commit on",
    failure_prefixes=("Error", "Failed", "Connection error", "An error occurred", "Router "),
    diff_of=diff_of,
    findings=findings,
    command_banned=(),
    # Not save, append or tee, which write a file on the router, nor request, which sends
    # a message to its users. Junos takes abbreviations ("| s" is save), so a stage has to
    # be one of these words in full.
    pipes=("match", "except", "count", "display", "find", "last", "no-more", "trim",
           "resolve", "compare"),
    command_refusal=("Only 'show' commands may be run. Operational commands that change "
                     "state (clear, request, restart, ...) are not allowed. After a | only "
                     "match, except, count, display, find, last, no-more, trim, resolve and "
                     "compare may follow, written in full and without a backslash."),
    example_check="show bgp summary",
    config_problem=lambda text: "",
    tools={
        "hidden": ["execute_junos_pfe_command", "render_and_apply_j2_template"],
        "read": ["get_router_list", "get_junos_config", "junos_config_diff",
                 "gather_device_facts"],
        "command": ["execute_junos_command", "execute_junos_command_batch"],
        "commit": "load_and_commit_config",
        "confirm": "confirm_commit",
    },
    allow_prefixes=("show",),
    upstream=("junos-mcp-server", "-f", "~/devices.json", "-t", "stdio"),
    upstream_hint=(
        "  # cwd: /path/to/junos-mcp-server\n"
        "  # env:\n"
        '  #   JUNOS_LEGACY_PENDING_DETECTION: "1"   # Junos 20.4 with a patched '
        "junos-mcp-server\n"),
)
