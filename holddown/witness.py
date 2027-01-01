"""The witness: Holddown's own look at what a commit changed.

Everything else Holddown knows of a router it is told by the upstream MCP server: the diff
of the dry run, the change list of the commit, the output of every show command. The
witness is a second way to the router that the upstream has no part in. A program the
policy names (`witness: command`, as a rule `ssh` with a configuration of its own) is run
with the router's name and one show command, on a login that can read and nothing else.
After a commit it is asked for the router's own account of that commit, and that is held
against the diff of the dry run, which is what the rules and the approver judged.

It reads after the commit, so it does not check the dry run before an approval, and it
does not stop an upstream from doing something nobody asked for. It makes a commit that
was not the approved one known while the router can still roll it back.
"""
import asyncio
import re

from . import redact

SECONDS = 15
# The name goes to a program as an argument: nothing that could be taken for an option.
ROUTER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}")
# What Junos prints in place of a secret for a login that may not see it.
HIDDEN = "/* SECRET-DATA */"
UNREAD = "the witness could not read the router"


async def read(command, router, show):
    """What `show` prints on `router`, asked through the witness's program; None when
    that cannot be done. The program is not run by a shell."""
    if not command or not ROUTER.fullmatch(router or ""):
        return None
    try:
        process = await asyncio.create_subprocess_exec(
            *command, router, show, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        try:
            said, _ = await asyncio.wait_for(process.communicate(), SECONDS)
        except TimeoutError:
            process.kill()
            await process.wait()
            raise
    except (OSError, TimeoutError):
        return None
    return said.decode(errors="replace") if process.returncode == 0 else None


def _lines(diff):
    """The lines of a diff for a comparison: without their spacing, and without what
    follows a secret, which one login sees and the other does not."""
    out = []
    for line in diff.splitlines():
        line = " ".join(line.split())
        for mark in (HIDDEN, redact.MARK):
            line = line.split(mark, 1)[0].rstrip(' "')
        if line:
            out.append(line)
    return sorted(out)


def differs(adapter, plan, seen, redactor, mgmt=()):
    """Why the commit the witness saw is not the change of the dry run, or "".

    Where the witness reads the form the upstream's diff has, the two are compared line
    by line. Elsewhere they are compared by what they hold: the router's account may not
    have a kind of change the approved diff did not have."""
    if seen is None:
        return UNREAD
    if plan.diff.strip() and not seen.strip():
        return "the router's own record of the commit shows no change"
    exact = adapter.witness_exact
    if exact(plan.diff) if callable(exact) else exact:
        if _lines(redactor.text(seen)) != _lines(redactor.text(plan.diff)):
            return "the router's own record of the commit is not the diff of the dry run"
        return ""
    extra = sorted(set(adapter.witness_findings(seen, mgmt)) - set(plan.findings))
    return (f"the router's own record of the commit holds what the dry run did not: "
            f"{', '.join(extra)}") if extra else ""
