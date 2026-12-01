"""Nokia SR Linux, through the small MCP server in lab/srlinux/srlinux_mcp.py."""
import re

from . import Adapter

# First match wins. Matched against the path of one `diff flat` line, without its leading
# "/ ". A delete can name a whole container, so the containers that hold management access
# count as lockout when they are named on their own.
FINDING_PATTERNS = [
    # Every ACL counts: the diff does not say which filter guards the control plane. So do
    # the event handler, which runs scripts later, and the roles that say what a login may do.
    ("lockout", re.compile(
        r"^(system|interface|network-instance|acl)$"
        r"|^interface mgmt0\b|^network-instance mgmt\b|^acl\b"
        r"|^system (aaa|ssh-server|json-rpc-server|grpc-server|gnmi-server|netconf-server"
        r"|tls|control-plane-traffic|management|event-handler|configuration|ndk-server"
        r"|boot)\b")),
    ("description", re.compile(r"^interface \S+( subinterface \d+)? description ")),
    ("bgp", re.compile(r"^network-instance \S+ protocols bgp\b")),
    ("routing", re.compile(
        r"^routing-policy\b"
        r"|^network-instance \S+ (protocols|static-routes|next-hop-groups|aggregate-routes"
        r"|inter-instance-policies|route-table)\b")),
]

# One change per line: `set / ...` or `delete / ...`. The upstream runs these lines in a CLI
# session, so anything else (a `tools` command, a pipe, a redirect to a file) would act on
# the device without appearing in the diff that the rules judge.
CONFIG_LINE = re.compile(r"^(set|delete) / [^|>]+$")


def diff_of(dry_run_text):
    """The device diff inside a successful dry-run reply."""
    return dry_run_text.split("Changes:", 1)[1].strip() if "Changes:" in dry_run_text else ""


def findings(diff, mgmt=None):
    """Classify every line of an SR Linux `diff flat`: `insert / <path>` or `delete / <path>`.
    `mgmt` names further management interfaces, besides mgmt0."""
    named = [re.compile(rf"^interface {re.escape(name)}\b") for name in mgmt or ()]
    found = set()
    for line in diff.splitlines():
        verb, _, path = line.strip().partition(" / ")
        if not path:
            if line.strip():
                found.add("other")      # a line this parser does not know is never ignored
            continue
        if any(pattern.search(path) for pattern in named):
            found.add("lockout")
            continue
        for name, pattern in FINDING_PATTERNS:
            if pattern.search(path):
                found.add(name)
                break
        else:
            found.add("other")
    return tuple(sorted(found))


def config_problem(text):
    for line in text.splitlines():
        if line.strip() and not CONFIG_LINE.match(line.strip()):
            return ("Every line of the config must be one change starting with 'set / ' or "
                    "'delete / ', with no '|' or '>' in it. This line is not: "
                    f"{line.strip()[:80]!r}")
    return ""


ADAPTER = Adapter(
    name="srlinux",
    router="router_name",
    routers=None,
    command="command",
    config="config_text",
    format=None,
    dry_run="dry_run",
    timer="confirm_timeout_secs",
    timer_seconds=1,
    timer_example=120,
    dry_run_ok="Dry run: commit validate passed",
    commit_ok="Configuration committed on",
    confirm_ok="Commit confirmed on",
    failure_prefixes=("Error",),
    diff_of=diff_of,
    findings=findings,
    # > and >> write the output to a file on the router. A single quote is refused because
    # the router reads it as a quote and Holddown's reading of a command knows only ".
    command_banned=(">", "'"),
    # The router hands grep its options as they are, so only ones that cannot name a file.
    # Not jq or yq: both read any file the login can (jq --rawfile, yq 'load(...)'), and
    # yq -s writes files.
    pipes={
        "grep": ("-i", "-v", "-e", "-c", "-n", "-w", "--ignore-case", "--invert-match",
                 "--extended-regexp", "--count", "--line-number", "--word-regexp"),
        "head": ("--lines", "--bytes"),
        "tail": ("--lines", "--bytes"),
        "wc": ("--lines", "--words", "--chars", "--bytes", "--max-line-length"),
        "as": (), "filter": (), "more": (), "no-more": (),
    },
    command_refusal=("Only 'show' and 'info' commands may be run, and their output may not "
                     "be redirected to a file. Commands that change state (tools, enter "
                     "candidate, ...) are not allowed. After a | only grep, head, tail, wc, "
                     "as, filter, more and no-more may follow, with their plainest options "
                     "(for grep: -i -v -E -c -n -w); jq and yq are refused because they "
                     "read and write files on the router. Quote with \", not with '."),
    example_check="show network-instance default protocols bgp neighbor",
    config_problem=config_problem,
    tools={
        "hidden": [],
        "read": ["get_router_list", "get_config"],
        "command": ["execute_command"],
        "commit": "load_and_commit_config",
        "confirm": "confirm_commit",
    },
    allow_prefixes=("show", "info"),
    upstream=("uv", "run", "lab/srlinux/srlinux_mcp.py", "-f", "lab/srlinux/devices.json"),
    upstream_hint="  # cwd: /path/to/holddown\n",
)
