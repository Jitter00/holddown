"""Adapter for pyATS_MCP (https://github.com/automateyournetwork/pyATS_MCP), the Cisco
pyATS and Genie MCP server, with IOS and IOS XE routers behind it. Read-only.

The server's configure tools send lines to a router as they are: it has no dry run, so
there is no diff from the router to judge, and no commit that the router takes back by
itself. Its rollback tool applies a copy of the running configuration that the server
keeps in memory, which leaves the lines a change added and is gone when the server stops.
Holddown's rules for a change need all three, so through Holddown this server reads and
does not write: an agent runs show commands and reads the configuration, under the command
rules and the redaction, and the tools that change a router or run a program are not
listed. A change goes through a server that can be held to the rules (`ios`, `iosxe`).

The tools are those of the revision 727ff7d. A tool a later revision adds is not listed
until a policy names it.
"""
from . import Platform, Server
from .ios import KEYWORDS

# What changes a router, runs a program or a request of the agent's own, or changes which
# routers the server talks to. A policy cannot list these as tools an agent may call.
WRITES = (
    "pyats_configure_device", "pyats_configure_with_diff", "pyats_rollback_config",
    "pyats_configure_devices_multi", "pyats_pcall_configure_devices",
    "pyats_rest_request", "pyats_clean_device", "pyats_run_linux_command",
    "pyats_run_dynamic_test", "pyats_run_blitz", "pyats_run_robot",
    "pyats_xpresso_request",
    "pyats_testbed_build", "pyats_testbed_activate", "pyats_testbed_delete",
)

SERVER = Server(
    name="pyats_mcp",
    router="device_name",
    routers="device_names",
    command="command",
    config="",
    format=None,
    dry_run="",
    timer="",
    timer_seconds=60,
    timer_example=0,
    commit_ok="",
    confirm_ok="",
    # A reply is JSON, printed with an indent; a failed one starts with its status.
    failure_prefixes=('{\n  "status": "error"',),
    diff_of=lambda text: "",
    read_only=True,
    writes=WRITES,
    tools={
        "hidden": list(WRITES),
        "read": ["pyats_list_devices", "pyats_search_devices", "pyats_show_running_config",
                 "pyats_show_logging", "pyats_device_health", "pyats_learn_feature",
                 "pyats_diff_learned_snapshots", "pyats_get_neighbors",
                 "pyats_find_interface_by_ip"],
        "command": ["pyats_run_show_command", "pyats_run_show_command_multi",
                    "pyats_pcall_show_command"],
    },
    upstream=("python3", "pyats_mcp_server.py"),
    upstream_hint="  # env:\n  #   PYATS_TESTBED_PATH: /path/to/testbed.yaml\n",
    platforms={"ios": "pyats"},
)

PLATFORM = Platform(
    name="ios",
    dry_run_ok="",
    findings=lambda diff, mgmt=None: (),
    command_banned=("|",),
    command_keywords=KEYWORDS,
    command_refusal=("Only 'show' commands may be run, without a pipe. Commands that "
                     "change state (clear, configure, reload, copy, ...) are not allowed, "
                     "and neither is a show command with one of the words tech-support, "
                     "to-file, extract-pcap, clear or leaks, in full or cut short: those "
                     "write a file, reset counters or disturb the router. Nothing can be "
                     "configured through this server."),
    example_check="show ip bgp summary",
    config_problem=lambda text: "",
    allow_prefixes=("show",),
)
