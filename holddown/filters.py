"""Filtering a command's output: the lines that match, the first or last few, a count.

The proxy does this itself, after it has redacted the output (holddown.redact). A filter
that ran on the router or in the upstream server would see the secrets, and a pattern with
a yes-or-no answer reads a secret out one character at a time. Holddown's own servers use
the same code, for whoever runs them without the proxy.
"""
import re

NAMES = ("include", "exclude", "head", "tail", "count")
LONGEST = 200           # characters of a pattern
NONE = "(no lines match)"
HEADER = re.compile(r"(?m)^=== (.+) ===\n")


def _pattern(text, what):
    if not isinstance(text, str):
        raise ValueError(f"{what} is a regular expression")
    if len(text) > LONGEST:
        raise ValueError(f"{what} is longer than {LONGEST} characters")
    try:
        return re.compile(text, re.IGNORECASE)
    except re.error as error:
        raise ValueError(f"{what} is not a regular expression: {error}") from error


def _lines(value, what):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{what} is a number of lines, 0 for all")
    return value


def one_command(command):
    """A command as it can go to a router's command line: one line of printable ASCII. A
    carriage return or a line feed in it starts a second command there, and other control
    characters edit the line. Holddown refuses these before a server is asked; this is
    for a server that is run without Holddown in front."""
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command is one command line")
    if not (command.isascii() and command.isprintable()):
        raise ValueError("command is one line of printable ASCII: no line breaks, control "
                         "characters or characters outside ASCII")
    return command


def shape(text, include="", exclude="", head=0, tail=0, count=False):
    """The lines that match `include` and not `exclude`, then the first `head` or the last
    `tail` of them, or how many there are. Patterns ignore case, as the routers' do."""
    head, tail = _lines(head, "head"), _lines(tail, "tail")
    if not isinstance(count, bool):
        raise ValueError("count is true or false")
    if head and tail:
        raise ValueError("give head or tail, not both")
    wanted = _pattern(include, "include") if include else None
    unwanted = _pattern(exclude, "exclude") if exclude else None
    if not (wanted or unwanted or head or tail or count):
        return text
    lines = text.splitlines()
    if wanted:
        lines = [line for line in lines if wanted.search(line)]
    if unwanted:
        lines = [line for line in lines if not unwanted.search(line)]
    if count:
        return f"Count: {len(lines)} lines"
    if head:
        lines = lines[:head]
    if tail:
        lines = lines[-tail:]
    return "\n".join(lines) or NONE


def taken(args):
    """(the arguments without the filters, the filters) of a call."""
    asked = {name: args[name] for name in NAMES if name in args}
    return {key: value for key, value in args.items() if key not in asked}, asked


def shaped(text, asked, failures=(), batch=False):
    """A reply filtered as the call asked. One that says the command failed is left as it
    is; the reply of a batch tool is filtered router by router, under each `=== name ===`."""
    if not asked:
        return text
    if batch and HEADER.search(text):
        parts = HEADER.split(text)
        out = [parts[0]] if parts[0].strip() else []
        for name, output in zip(parts[1::2], parts[2::2], strict=True):
            out.append(f"=== {name} ===\n{shaped(output.rstrip(chr(10)), asked, failures)}")
        return "\n\n".join(out)
    if failures and text.lstrip().startswith(tuple(failures)):
        return text
    return shape(text, **asked)
