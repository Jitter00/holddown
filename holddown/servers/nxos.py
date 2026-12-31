"""A small MCP server for Cisco NX-OS switches, over SSH.

    holddown-nxos-mcp -f devices.json

It needs netmiko, which Holddown itself does not: install Holddown as `holddown[nxos]`.

It exists so that Holddown has an NX-OS server to sit in front of: one with a dry run and
a commit that the switch undoes by itself. It applies no rules of its own. Connected to an
agent directly, it commits whatever it is given.

devices.json:  {"nx1": {"host": "192.168.15.51", "username": "", "password_env": ""}}
With both empty the login is by SSH key; see login.py.
Optional per switch: "port" (22 by default).

The switches need `feature scheduler` in their configuration. NX-OS has a commit with a
timer (`configure dual-stage`, `commit confirmed`), but it rolls back only while the
session that made it stays connected, which is no use when the change is what cut the
session. So the rollback here is one the switch holds: a checkpoint, and a scheduler job
that rolls back to it.
"""
import argparse
import json
import os
import re
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from .. import filters
from ..adapters import vlan
from ..adapters.nxos import config_problem
from .login import ssh

try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import NetmikoBaseException
except ImportError:      # Holddown was installed without its `nxos` extra
    raise SystemExit("holddown-nxos-mcp needs netmiko: install Holddown as "
                     "'holddown[nxos]', for example  uv tool install 'holddown[nxos]'"
                     ) from None

from . import ios  # noqa: E402 - needs netmiko too
from .ios import SECTION, sections, tree  # noqa: E402

mcp = FastMCP("nxos")
DEVICES = {}

# The checkpoint, the scheduler job and its schedule all carry this name. One timed commit
# at a time per switch.
NAME = "holddown"
COMMITTED = re.compile(r"Configuration committed by user", re.I)
ROLLED_BACK = re.compile(r"Rollback completed successfully", re.I)
NOT_YET = re.compile(r"Yet to be executed", re.I)
VLANS = re.compile(r"((?:no )?vlan) (\d+(?:[,-]\d+)+)\s*$", re.I)


def _kept(switch):
    """Where the running configuration right after a timed commit is kept, so that the
    confirm can tell whether anything else was configured during the timer: a file, since
    the server may be restarted in between."""
    folder = Path(os.environ.get("HOLDDOWN_NXOS_STATE",
                                 "~/.local/state/holddown-nxos-mcp")).expanduser()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    return folder / f"{switch}.json"


class Switch:
    """One SSH session on a switch."""

    def __init__(self, name):
        if name not in DEVICES:
            raise ValueError(f"Router {name} is not in the device list.")
        device = DEVICES[name]
        try:
            self.ssh = ConnectHandler(
                device_type="cisco_nxos", host=device["host"], port=device.get("port", 22),
                conn_timeout=20, **ssh(name, device))
        except (NetmikoBaseException, OSError) as error:
            raise RuntimeError(f"Connection error to {name}: {error}") from error
        # The prompt in any mode. A bare '#' will not do: the progress bar of a copy is
        # made of them.
        self.prompt = re.escape(self.ssh.base_prompt) + r"(?:\([^)\n]*\))?#\s*$"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.ssh.disconnect()

    def run(self, command, wait=60):
        return self.ssh.send_command(command, expect_string=self.prompt, read_timeout=wait,
                                     strip_prompt=True, strip_command=True)

    def mode(self):
        return self.ssh.find_prompt()

    def configure(self, lines):
        """Lines that go in at once (`configure terminal`), each one's reply."""
        self.run("configure terminal")
        replies = [self.run(line) for line in lines]
        self.run("end")
        return replies

    def stage(self, paths):
        """The lines of a change typed into the two-stage mode, where the switch checks
        each one's syntax and applies nothing until `commit`. Returns the line it refused
        and what it said, or None; the mode is left open."""
        self.run("configure dual-stage")
        for path in paths:
            out = self.run(path[-1])
            if "%" in out or "(config" not in self.mode():
                return path[-1], " ".join(out.split()) or "it left configuration mode"
        return None

    def abort(self):
        if "(config" in self.mode():
            self.run("abort")
        if "(config" in self.mode():
            self.run("end")

    def rollback_state(self):
        """"pending" while the scheduled rollback has yet to run, "ran" once it has, ""
        when there is none."""
        out = self.run("show scheduler schedule")
        block = re.search(rf"Schedule Name\s*:\s*{NAME}\s*\n(.*?)(?:\n=====|\Z)", out, re.S)
        if not block:
            return ""
        return "pending" if NOT_YET.search(block.group(1)) else "ran"

    def clear_rollback(self):
        """Take the scheduled rollback and its checkpoint away. Returns what is left of
        it in the configuration, "" when nothing is."""
        gone = [f"no scheduler schedule name {NAME}", f"no scheduler job name {NAME}"]
        self.configure(gone)
        left = self._scheduled()
        if left:                        # a schedule that has just run takes a second try
            self.configure(gone)
            left = self._scheduled()
        self.run(f"no checkpoint {NAME}")
        return left

    def _scheduled(self):
        return "\n".join(line.strip() for line in self.run("show scheduler config").splitlines()
                         if re.search(rf"\bname {NAME}$", line.strip()))

    def arm(self, minutes):
        """A rollback the switch runs by itself: a checkpoint of the configuration as it
        is, and a scheduler job that rolls back to it. Returns an error text or ""."""
        if "enabled" not in self.run("show feature | include scheduler"):
            return ("the switch needs 'feature scheduler' in its configuration: the "
                    "rollback of a timed commit is a scheduler job")
        # A job line that names a checkpoint which does not exist is dropped without a
        # word, so the checkpoint comes first. It is taken again once the job and its
        # schedule are in the configuration: a rollback to a checkpoint without them
        # would delete the job that is running it, and fail.
        self.run(f"checkpoint {NAME}")
        # `time start +N` runs at the full minute N minutes from now, which is up to a
        # minute short of N: one more keeps the timer at least as long as was asked for.
        replies = self.configure([
            f"scheduler job name {NAME}", f"rollback running-config checkpoint {NAME}",
            "exit", f"scheduler schedule name {NAME}", f"job name {NAME}",
            f"time start +{minutes + 1}"])
        self.run(f"no checkpoint {NAME}")
        self.run(f"checkpoint {NAME}")
        problem = " ".join(" ".join(reply.split()) for reply in replies if "%" in reply
                           or "rror" in reply)
        job = self.run("show scheduler job")
        if problem or f"rollback running-config checkpoint {NAME}" not in job \
                or self.rollback_state() != "pending":
            self.clear_rollback()
            return f"the scheduled rollback could not be set up: {problem or job.strip()}"
        return ""

    def rollback(self):
        return self.run(f"rollback running-config checkpoint {NAME}", wait=180)

    def save(self):
        self.run("copy running-config startup-config", wait=180)


def _each_vlan(text):
    """Configuration text with a line per VLAN in place of a list of them. NX-OS prints
    every VLAN in one line (`vlan 1,300`), and one that has a name again under a line of its
    own: a VLAN more changes the list, which is no change to the VLANs already in it."""
    lines = text.splitlines()
    own, out = {" ".join(line.split()).lower() for line in lines}, []
    for number, line in enumerate(lines):
        found = VLANS.match(line)
        under = number + 1 < len(lines) and lines[number + 1][:1].isspace()
        if found and not under:
            each = [f"{found[1]} {vid}" for vid in sorted(vlan.members(found[2]))]
            out += [one for one in each if one.lower() not in own]
        else:
            out.append(line)
    return "\n".join(out)


def changes(config_text, running_text):
    return ios.changes(_each_vlan(config_text), _each_vlan(running_text))


def changed(before_text, after_text):
    return ios.changed(_each_vlan(before_text), _each_vlan(after_text))


def _config_paths(config_text):
    problem = config_problem(config_text)
    if problem:
        raise ValueError(problem)
    paths = tree(config_text.replace("\t", " "))
    if not paths:
        raise ValueError("config_text is empty.")
    return paths


@mcp.tool()
def get_router_list() -> str:
    """List the names of the switches this server can reach."""
    return ", ".join(sorted(DEVICES))


@mcp.tool()
def get_config(router_name: str, section: str = "") -> str:
    """Show the running configuration. `section` limits it to the parts whose first line
    matches, for example 'interface Ethernet1/1' or 'router bgp'."""
    if not SECTION.match(section):
        raise ValueError(f"Not a section name: {section!r}")
    with Switch(router_name) as switch:
        return sections(switch.run("show running-config"), section)


@mcp.tool()
def execute_command(router_name: str, command: str, include: str = "", exclude: str = "",
                    head: int = 0, tail: int = 0, count: bool = False) -> str:
    """Run one exec command on a switch and return its output, for example 'show version'
    or 'show ip bgp summary'.

    include / exclude keep the lines that match / do not match a regular expression (case
    ignored); head / tail keep the first / last that many lines of what is left;
    count=true gives only how many lines are left."""
    filters.one_command(command)
    if ";" in command or "?" in command:
        raise ValueError("command is one command line: NX-OS runs what follows a ';' as a "
                         "second command, and a '?' asks for help")
    filters.shape("", include, exclude, head, tail, count)      # refuse before running
    with Switch(router_name) as switch:
        return filters.shape(switch.run(command) or "(no output)", include, exclude, head,
                             tail, count)


@mcp.tool()
def load_and_commit_config(router_name: str, config_text: str, dry_run: bool = False,
                           confirm_timeout_mins: int = 0) -> str:
    """Change a switch's configuration.

    config_text holds configuration lines laid out as 'show running-config' prints them:
    a sub-mode line is indented under its parent. For example:
        interface Ethernet1/1
          description to nx2
        router bgp 65051
          neighbor 10.0.1.2
            shutdown

    dry_run=true returns the lines that would change, worked out against the running
    configuration. The switch checks the syntax of every line and applies nothing.
    confirm_timeout_mins > 0 makes it a timed commit: the switch restores the previous
    configuration by itself after that many minutes (up to one more) unless confirm_commit
    is called first."""
    paths = _config_paths(config_text)
    with Switch(router_name) as switch:
        if dry_run:
            refused = switch.stage(paths)
            switch.abort()
            if refused:
                return (f"Error on {router_name}: the switch did not accept "
                        f"{refused[0]!r}: {refused[1]}. Nothing was changed.")
            diff = "\n".join(changes(config_text, switch.run("show running-config")))
            note = "" if diff else " The configuration already holds this: nothing would change."
            return (f"Dry run: changes worked out on {router_name}; the switch checked the "
                    f"syntax of each line and applied nothing.{note}\nChanges:\n{diff}")
        state = switch.rollback_state()
        if state == "pending":
            return (f"Error on {router_name}: a timed commit is pending there. Confirm it "
                    f"or roll it back first; nothing was changed.")
        if state == "ran":
            switch.clear_rollback()         # left over from a timer that ran out
        timed = confirm_timeout_mins > 0
        if timed:
            problem = switch.arm(confirm_timeout_mins)
            if problem:
                return f"Error on {router_name}: {problem}. Nothing was changed."
        else:
            switch.run(f"no checkpoint {NAME}")
            switch.run(f"checkpoint {NAME}")
        before = switch.run("show running-config")
        refused = switch.stage(paths)
        if refused:
            switch.abort()
            switch.clear_rollback()
            return (f"Error on {router_name}: the switch did not accept {refused[0]!r}: "
                    f"{refused[1]}. Nothing was changed.")
        out = switch.run("commit", wait=300)
        switch.abort()
        after = switch.run("show running-config")
        if not COMMITTED.search(out):
            # The switch verifies the whole change before it applies it. Should it have
            # applied a part all the same, the checkpoint puts that back.
            undo = switch.rollback() if changed(before, after) else ""
            switch.clear_rollback()
            return (f"Error on {router_name}: the switch did not commit the change: "
                    f"{' '.join(out.split())[:600]}. "
                    + ("The configuration from before it was restored."
                       if ROLLED_BACK.search(undo) else "Nothing was changed."
                       if not undo else f"The rollback said: {' '.join(undo.split())[-300:]}"))
        diff = "\n".join(changed(before, after))
        if timed:
            kept = _kept(router_name)
            kept.touch(mode=0o600)
            kept.write_text(json.dumps({"before": before, "after": after}))
            return (f"Configuration committed on {router_name}. The switch restores the "
                    f"previous configuration by itself in {confirm_timeout_mins} to "
                    f"{confirm_timeout_mins + 1} minutes unless confirm_commit is called."
                    f"\nChanges:\n{diff}")
        switch.clear_rollback()
        switch.save()
        return f"Configuration committed on {router_name}.\nChanges:\n{diff}"


@mcp.tool()
def confirm_commit(router_name: str) -> str:
    """Make a pending timed commit permanent, taking its scheduled rollback away, and save
    it. Refused when somebody else configured the switch after the commit: the rollback
    puts back the whole configuration from before it, so a confirm would save their work
    with the change, and the timer would undo it. Which one is a person's call."""
    kept = _kept(router_name)
    with Switch(router_name) as switch:
        state = switch.rollback_state()
        if state != "pending":
            said = "No timed commit is pending."
            if state == "ran":
                switch.clear_rollback()
                was = json.loads(kept.read_text()) if kept.exists() else None
                left = changed(was["before"], switch.run("show running-config")) if was else []
                said = ("The timer ran out and the switch restored the configuration from "
                        "before the commit." if not left else
                        "The timer ran out, but the configuration is not as it was before "
                        "the commit:\n" + "\n".join(left))
            kept.unlink(missing_ok=True)
            return f"Error on {router_name}: nothing to confirm. {said}"
        if kept.exists():
            was = json.loads(kept.read_text())
            now = switch.run("show running-config")
            other = changed(was["after"], now) if changed(was["before"], now) else []
            if other:
                return (f"Error on {router_name}: not confirmed. The configuration was "
                        f"changed after this commit, not by it:\n" + "\n".join(other)
                        + "\nIf the timer runs out, the switch puts back the configuration "
                          "from before the commit, and these go with it. A person has to "
                          "decide: remove the schedule and the job named "
                          f"'{NAME}' on the switch to keep both, or let the timer run.")
        left = switch.clear_rollback()
        if left:
            return (f"Error on {router_name}: the scheduled rollback could not be taken "
                    f"away, so the change is not confirmed: {left}")
        switch.save()
    kept.unlink(missing_ok=True)
    return f"Commit confirmed on {router_name}."


@mcp.tool()
def rollback_commit(router_name: str) -> str:
    """Take a pending timed commit back now, without waiting for its timer: the switch
    restores the configuration it held before the commit."""
    with Switch(router_name) as switch:
        if switch.rollback_state() != "pending":
            return f"Error on {router_name}: no timed commit is pending."
        out = switch.rollback()
        if not ROLLED_BACK.search(out):
            return f"Error on {router_name}: {' '.join(out.split())[-600:]}"
        switch.clear_rollback()
    _kept(router_name).unlink(missing_ok=True)
    return f"Rolled back on {router_name}: the configuration before the commit is restored."


def main():
    parser = argparse.ArgumentParser(prog="holddown-nxos-mcp",
                                     description=__doc__.split("\n\n")[0])
    parser.add_argument("-f", "--devices", required=True, help="JSON file listing the switches")
    with open(parser.parse_args().devices, encoding="utf-8") as stream:
        DEVICES.update(json.load(stream))
    mcp.run()


if __name__ == "__main__":
    main()
