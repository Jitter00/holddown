"""A small MCP server for Nokia SR Linux, over the routers' JSON-RPC interface.

    holddown-srlinux-mcp -f devices.json

It exists so that Holddown has an SR Linux server to sit in front of: no published server
offers a dry run with the device's own diff and a confirmed commit. It applies no rules of
its own. Connected to an agent directly, it commits whatever it is given.

devices.json:  {"srl1": {"host": "172.31.99.11", "username": "admin",
                         "password_env": "SRL_PASSWORD"}}
JSON-RPC has no login by SSH key, so both are needed.
Optional per router: "scheme" ("http" by default, or "https") and "verify" (false to accept a
self-signed certificate).
"""
import argparse
import base64
import json
import re
import ssl
import urllib.error
import urllib.request

from mcp.server.fastmcp import FastMCP

from .. import filters
from .login import login

mcp = FastMCP("srlinux")
DEVICES = {}

# A config change is a list of lines, each one CLI change. Anything else is not config.
CONFIG_LINE = re.compile(r"^(set|delete) / [^|>]+$")
CONFIG_PATH = re.compile(r'^/[\w \-./:\[\]=*"]*$')
# A failed request can leave its private candidate open with the failed changes still in
# it, and the next request would pick them up. Every session starts by emptying it.
OPEN = ["enter candidate private", "discard stay"]


def cli(router, commands):
    """Run CLI commands in one session on a router; return the text each one printed."""
    if router not in DEVICES:
        raise ValueError(f"Router {router} is not in the device list.")
    device = DEVICES[router]
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "cli",
                       "params": {"commands": commands, "output-format": "text"}}).encode()
    username, password = login(router, device)
    if not password:
        raise ValueError(f"Router {router} needs a username and password_env: SR Linux's "
                         f"JSON-RPC has no login by SSH key.")
    basic = f"{username}:{password}".encode()
    request = urllib.request.Request(
        f"{device.get('scheme', 'http')}://{device['host']}/jsonrpc", body,
        {"Content-Type": "application/json",
         "Authorization": "Basic " + base64.b64encode(basic).decode()})
    context = None
    if device.get("scheme") == "https" and device.get("verify") is False:
        context = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(request, timeout=60, context=context) as reply:
            answer = json.load(reply)
    except (urllib.error.URLError, OSError) as error:
        raise RuntimeError(f"Connection error to {router}: {error}") from error
    if "error" in answer:
        raise RuntimeError(_device_error(answer["error"].get("message", "")))
    return [part if isinstance(part, str) else json.dumps(part) for part in answer["result"]]


def _device_error(message):
    """The router's own complaint, without the echo of every command that was sent."""
    return message.split("failed with error", 1)[-1].split(":", 1)[-1].strip() or message


def _config_lines(config_text):
    lines = [line.strip() for line in config_text.splitlines() if line.strip()]
    if not lines:
        raise ValueError("config_text is empty.")
    for line in lines:
        if not CONFIG_LINE.match(line):
            raise ValueError("Each line of config_text must start with 'set / ' or "
                             f"'delete / ' and hold no '|' or '>': {line[:80]!r}")
    return lines


def _diff(outputs):
    """The lines of a `diff flat` among what a session printed."""
    return "\n".join(line for line in "\n".join(outputs).splitlines()
                     if line.startswith(("insert / ", "delete / ")))


@mcp.tool()
def get_router_list() -> str:
    """List the names of the routers this server can reach."""
    return ", ".join(sorted(DEVICES))


@mcp.tool()
def get_config(router_name: str, path: str = "/") -> str:
    """Show the running configuration at a CLI path, for example '/ interface ethernet-1/1'
    or '/ network-instance default protocols bgp'. The default is the whole configuration."""
    if not CONFIG_PATH.match(path.strip()):
        raise ValueError(f"Not a configuration path: {path!r}")
    return "\n".join(cli(router_name, [f"info from running {path.strip()}"]))


@mcp.tool()
def execute_command(router_name: str, command: str, include: str = "", exclude: str = "",
                    head: int = 0, tail: int = 0, count: bool = False) -> str:
    """Run one CLI command on a router and return its output, for example 'show version' or
    'show network-instance default protocols bgp neighbor'.

    include / exclude keep the lines that match / do not match a regular expression (case
    ignored); head / tail keep the first / last that many lines of what is left;
    count=true gives only how many lines are left."""
    filters.one_command(command)
    filters.shape("", include, exclude, head, tail, count)      # refuse before running
    return filters.shape("\n".join(cli(router_name, [command])) or "(no output)", include,
                         exclude, head, tail, count)


@mcp.tool()
def load_and_commit_config(router_name: str, config_text: str, dry_run: bool = False,
                           confirm_timeout_secs: int = 0) -> str:
    """Change a router's configuration.

    config_text holds one change per line in SR Linux CLI form, each starting with
    'set / ' or 'delete / ', for example:
        set / interface ethernet-1/1 description "to srl2"
        delete / network-instance default protocols bgp group EBGP

    dry_run=true validates the change and returns the router's diff without committing.
    confirm_timeout_secs > 0 makes it a confirmed commit: the router rolls the change back
    by itself after that many seconds unless confirm_commit is called first."""
    lines = _config_lines(config_text)
    if dry_run:
        out = cli(router_name, [*OPEN, *lines, "commit validate", "diff flat", "discard now"])
        diff = _diff(out)
        note = "" if diff else " The configuration already holds this: nothing would change."
        return f"Dry run: commit validate passed on {router_name}.{note}\nChanges:\n{diff}"
    # The diff is asked for in the session that commits, right before the commit: it is
    # what this commit changes, which a caller can hold against the diff of its dry run.
    if confirm_timeout_secs > 0:
        out = cli(router_name, [*OPEN, *lines, "diff flat",
                                f"commit confirmed timeout {confirm_timeout_secs}"])
        if "Commit confirmed" not in "\n".join(out):
            return f"Nothing to commit on {router_name}: {' '.join(out).strip()}"
        return (f"Configuration committed on {router_name}. It rolls back by itself in "
                f"{confirm_timeout_secs} seconds unless confirm_commit is called.\n"
                f"Changes:\n{_diff(out)}")
    out = cli(router_name, [*OPEN, *lines, "diff flat", "commit now"])
    if "have been committed" not in out[-1]:
        return f"Nothing to commit on {router_name}: {' '.join(out).strip()}"
    return f"Configuration committed on {router_name}.\nChanges:\n{_diff(out)}"


@mcp.tool()
def confirm_commit(router_name: str) -> str:
    """Make a pending confirmed commit permanent, stopping its rollback timer."""
    cli(router_name, ["tools system configuration confirmed-accept"])
    return f"Commit confirmed on {router_name}."


@mcp.tool()
def rollback_commit(router_name: str) -> str:
    """Take a pending confirmed commit back now, without waiting for its timer."""
    out = " ".join(cli(router_name, ["tools system configuration confirmed-reject"])).strip()
    if "rror" in out:
        return f"Error on {router_name}: {out}"
    return f"Rolled back on {router_name}: the configuration before the commit is restored."


def main():
    parser = argparse.ArgumentParser(prog="holddown-srlinux-mcp",
                                     description=__doc__.split("\n\n")[0])
    parser.add_argument("-f", "--devices", required=True, help="JSON file listing the routers")
    with open(parser.parse_args().devices, encoding="utf-8") as stream:
        DEVICES.update(json.load(stream))
    mcp.run()


if __name__ == "__main__":
    main()
