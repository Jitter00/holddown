"""A small MCP server for Cisco IOS and IOS XE routers, over SSH.

    holddown-ios-mcp -f devices.json

It needs netmiko, which Holddown itself does not: install Holddown as `holddown[ios]`.

It exists so that Holddown has a Cisco server to sit in front of: one with a dry run and a
commit that the router undoes by itself. It applies no rules of its own. Connected to an
agent directly, it commits whatever it is given.

devices.json:  {"ios1": {"host": "192.168.15.11", "username": "", "password_env": ""}}
With both empty the login is by SSH key; see login.py.
Optional per router: "port" (22 by default) and "device_type" (netmiko's, "cisco_ios" by
default).

The routers need an `archive` with a `path` in their configuration: the rollback is IOS's
`configure terminal revert timer`, which restores an archived copy of the configuration.
"""
import argparse
import json
import os
import re
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from .. import filters, redact
from .login import ssh

try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import NetmikoBaseException
except ImportError:      # Holddown was installed without its `ios` extra
    raise SystemExit("holddown-ios-mcp needs netmiko: install Holddown as 'holddown[ios]', "
                     "for example  uv tool install 'holddown[ios]'") from None

mcp = FastMCP("ios")
DEVICES = {}

NOT_CONFIG = re.compile(r"^(do(-\S*)?|en|end|exi?t?|conf\S*|ba\S*)( |$)", re.I)
SECTION = re.compile(r"^[\w \-./:]*$")
CONFIG_PROMPT = r"\(config[^)]*\)#\s*$"
ANY_PROMPT = r"[>#]\s*$"
# With no timer asked for, a change still goes in under a short one, so that a line the
# router rejects takes the lines before it back out.
SAFETY_MINS = 5
# How IOS says somebody else holds the configuration lock.
LOCKED = re.compile(r"locked by process", re.I)


def _kept(router):
    """Where the running configuration right after a timed commit is kept, so that the
    confirm can tell whether anything else was configured during the timer: a file, since
    the server may be restarted in between."""
    folder = Path(os.environ.get("HOLDDOWN_IOS_STATE",
                                 "~/.local/state/holddown-ios-mcp")).expanduser()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    return folder / f"{router}.json"


class Router:
    """One SSH session on a router."""

    def __init__(self, name):
        if name not in DEVICES:
            raise ValueError(f"Router {name} is not in the device list.")
        device = DEVICES[name]
        try:
            self.ssh = ConnectHandler(
                device_type=device.get("device_type", "cisco_ios"), host=device["host"],
                port=device.get("port", 22), conn_timeout=20, **ssh(name, device))
        except (NetmikoBaseException, OSError) as error:
            raise RuntimeError(f"Connection error to {name}: {error}") from error

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.ssh.disconnect()

    def run(self, command, expect=ANY_PROMPT):
        return self.ssh.send_command(command, expect_string=expect, read_timeout=60,
                                     strip_prompt=True, strip_command=True)


def tree(text):
    """Configuration text as a list of paths: each line with the lines it sits under."""
    paths, stack = [], []
    for raw in text.splitlines():
        line = " ".join(raw.split())
        if not line or line.startswith("!"):
            continue
        indent = len(raw) - len(raw.lstrip())
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, line))
        paths.append(tuple(part for _, part in stack))
    return paths


def _config_paths(config_text):
    for raw in config_text.splitlines():
        if any(ord(char) < 32 and char != "\t" for char in raw) or NOT_CONFIG.match(raw.strip()):
            raise ValueError("config_text must hold configuration lines only; 'do', 'end', "
                             f"'exit', 'configure' and 'banner' are not accepted: "
                             f"{raw.strip()[:80]!r}")
    paths = tree(config_text.replace("\t", " "))
    if not paths:
        raise ValueError("config_text is empty.")
    return paths


def changes(config_text, running_text):
    """What config_text would change, worked out against the running configuration.

    A line is left out only when the running configuration shows it would do nothing.
    """
    running = set(tree(running_text))
    lines = []
    for path in _config_paths(config_text):
        *parents, line = path
        parents = tuple(parents)
        if line.lower().startswith("no "):
            target = line[3:]
            removed = any(have[:-1] == parents and (have[-1] + " ").startswith(target + " ")
                          for have in running)
            if removed:
                lines.append("- " + " / ".join([*parents, target]))
            elif path not in running:
                lines.append("+ " + " / ".join(path))
        elif path not in running:
            lines.append("+ " + " / ".join(path))
    return lines


def changed(before_text, after_text):
    """What differs between two copies of the running configuration, in the form of the
    dry run's change list. Unlike that list, this is what the router did."""
    before, after = tree(_settled(before_text)), tree(_settled(after_text))
    old, new = set(before), set(after)
    return (["- " + " / ".join(path) for path in before if path not in new]
            + ["+ " + " / ".join(path) for path in after if path not in old])


def _settled(running_text):
    """The running configuration without the lines that change by themselves."""
    return "\n".join(line for line in running_text.splitlines() if not line.startswith(
        ("Building configuration", "Current configuration", "ntp clock-period")))


@mcp.tool()
def get_router_list() -> str:
    """List the names of the routers this server can reach."""
    return ", ".join(sorted(DEVICES))


def sections(running_text, section):
    """The parts of the running configuration whose first line matches `section`: each
    line that starts at the margin, with the lines under it. The router's own `| section`
    is not used: it matches against the secrets in a line too, and so answers whether a
    guess at one is right. Here a line is matched as it reads without them."""
    if not section.strip():
        return running_text
    wanted = re.compile(section.strip(), re.I)
    kept, keep = [], False
    for line in running_text.splitlines():
        if line[:1] not in (" ", "\t", ""):
            keep = line != "!" and bool(wanted.search(redact.scrub(line)[0]))
        if keep:
            kept.append(line)
    return "\n".join(kept)


@mcp.tool()
def get_config(router_name: str, section: str = "") -> str:
    """Show the running configuration. `section` limits it to the parts whose first line
    matches, for example 'interface Ethernet0/1' or 'router bgp'."""
    if not SECTION.match(section):
        raise ValueError(f"Not a section name: {section!r}")
    with Router(router_name) as router:
        return sections(router.run("show running-config"), section)


@mcp.tool()
def execute_command(router_name: str, command: str, include: str = "", exclude: str = "",
                    head: int = 0, tail: int = 0, count: bool = False) -> str:
    """Run one exec command on a router and return its output, for example 'show version'
    or 'show ip bgp summary'.

    include / exclude keep the lines that match / do not match a regular expression (case
    ignored); head / tail keep the first / last that many lines of what is left;
    count=true gives only how many lines are left."""
    filters.one_command(command)
    filters.shape("", include, exclude, head, tail, count)      # refuse before running
    with Router(router_name) as router:
        return filters.shape(router.run(command) or "(no output)", include, exclude, head,
                             tail, count)


@mcp.tool()
def load_and_commit_config(router_name: str, config_text: str, dry_run: bool = False,
                           confirm_timeout_mins: int = 0) -> str:
    """Change a router's configuration.

    config_text holds configuration lines laid out as 'show running-config' prints them:
    a sub-mode line is indented under its parent. For example:
        interface Ethernet0/1
         description to ios2
        router bgp 65001
         neighbor 10.0.1.2 shutdown

    dry_run=true returns the lines that would change, worked out against the running
    configuration, without touching the router. The router does not check the syntax until
    the commit.
    confirm_timeout_mins > 0 makes it a timed commit: the router restores the previous
    configuration by itself after that many minutes unless confirm_commit is called first."""
    paths = _config_paths(config_text)
    with Router(router_name) as router:
        if dry_run:
            diff = "\n".join(changes(config_text, router.run("show running-config")))
            note = "" if diff else " The configuration already holds this: nothing would change."
            return (f"Dry run: changes worked out on {router_name}; the router has not "
                    f"checked the syntax.{note}\nChanges:\n{diff}")
        timed = confirm_timeout_mins > 0
        before = router.run("show running-config")
        # `lock`: nobody else can configure the router while the lines go in, and anyone
        # already in configuration mode is put back to exec mode. It ends at `end`.
        opened = router.run(
            f"configure terminal lock revert timer "
            f"{confirm_timeout_mins if timed else SAFETY_MINS}", expect=ANY_PROMPT)
        if "(config" not in router.ssh.find_prompt():
            if LOCKED.search(opened):
                return (f"Error on {router_name}: another session holds the configuration "
                        f"lock, so nothing was changed: {' '.join(opened.split())}")
            return f"Error on {router_name}: could not start a timed change: {opened.strip()}"
        for path in paths:
            out = router.run(path[-1], expect=ANY_PROMPT)
            still_config = "(config" in router.ssh.find_prompt()
            if "%" in out or not still_config:
                if still_config:
                    router.run("end")
                undo = router.run("configure revert now")
                return (f"Error on {router_name}: the router did not accept {path[-1]!r}: "
                        f"{out.strip() or 'it left configuration mode'}. The whole change was "
                        f"taken back. {undo.strip()}")
        router.run("end")
        # Read back, since IOS has no candidate to compare: what the router holds now
        # against what it held before the first line went in.
        after = router.run("show running-config")
        diff = "\n".join(changed(before, after))
        if timed:
            kept = _kept(router_name)
            kept.touch(mode=0o600)
            kept.write_text(json.dumps({"before": before, "after": after}))
            return (f"Configuration committed on {router_name}. The router restores the "
                    f"previous configuration by itself in {confirm_timeout_mins} minutes "
                    f"unless confirm_commit is called.\nChanges:\n{diff}")
        router.run("configure confirm")
        router.run("write memory")
        return f"Configuration committed on {router_name}.\nChanges:\n{diff}"


@mcp.tool()
def confirm_commit(router_name: str) -> str:
    """Make a pending timed commit permanent, stopping its rollback timer, and save it.
    Refused when somebody else configured the router after the commit: the timer puts back
    the whole configuration from before it, so a confirm would save their work with the
    change, and the timer would undo it. Which one is a person's call."""
    kept = _kept(router_name)
    with Router(router_name) as router:
        if kept.exists():
            was = json.loads(kept.read_text())
            now = router.run("show running-config")
            # Back as it was before the commit: the timer has run, which is not a change.
            other = changed(was["after"], now) if changed(was["before"], now) else []
            if other:
                return (f"Error on {router_name}: not confirmed. The configuration was "
                        f"changed after this commit, not by it:\n" + "\n".join(other)
                        + "\nIf the timer runs out, the router puts back the configuration "
                          "from before the commit, and these go with it. A person has to "
                          "decide: `configure confirm` on the router keeps both, or let the "
                          "timer run.")
        out = router.run("configure confirm")
        if "%" in out:
            return f"Error on {router_name}: {out.strip()}"
        router.run("write memory")
    kept.unlink(missing_ok=True)
    return f"Commit confirmed on {router_name}."


@mcp.tool()
def rollback_commit(router_name: str) -> str:
    """Take a pending timed commit back now, without waiting for its timer: the router
    restores the configuration it held before the commit."""
    with Router(router_name) as router:
        out = router.run("configure revert now")
        if "%" in out:
            return f"Error on {router_name}: {out.strip()}"
    _kept(router_name).unlink(missing_ok=True)
    return f"Rolled back on {router_name}: the configuration before the commit is restored."


def main():
    parser = argparse.ArgumentParser(prog="holddown-ios-mcp", description=__doc__.split("\n\n")[0])
    parser.add_argument("-f", "--devices", required=True, help="JSON file listing the routers")
    with open(parser.parse_args().devices, encoding="utf-8") as stream:
        DEVICES.update(json.load(stream))
    mcp.run()


if __name__ == "__main__":
    main()
