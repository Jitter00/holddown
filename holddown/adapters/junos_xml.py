"""The router's own comparison as XML, from Juniper's junos-mcp-server.

With `diff_format: xml` (junos-mcp-server PR #38, commit `40b3c3a`) the server returns what
`show | compare` shows as Junos XML: every changed element under its full hierarchy, with
an `operation` attribute. Holddown asks for that form where the server declares the
argument, and writes it as one line per changed element, in the form of
multivendor-netconf-mcp's change list, which junos_netconf classifies:
    + interfaces interface[ge-0/0/0] description = to vsrx1
    - protocols bgp group[EBGP] neighbor[10.0.1.2] name = 10.0.1.2
    + system services ssh inactive
So one set of path rules judges Junos behind either server, and no hierarchy is rebuilt
from the indentation and braces of a text patch. The lines are what the agent is shown,
what an approver reads and signs, and what the commit is held against.

What the XML does not say (seen on a vSRX, Junos 20.4R3.8): the content of what is removed.
A deleted statement is an empty element, whether it was a leaf or a block with all of the
router's BGP in it, and a block that is switched off or on comes without its content too.
So the proxy reads it from the router's configuration at the dry run (HELD, held()) and
writes it under the line, indented: each statement that goes out of force or comes into
it, as the router writes one with `display set`:
    - interfaces interface[ge-0/0/5] name = ge-0/0/5
        - interfaces ge-0/0/5 unit 0 family inet address 10.0.5.1/24
Those are statements as the text of `show | compare` gives them, and the junos adapter's
rules for that text judge them. junos_netconf uses the same for a statement that is
switched off or on, the one thing multivendor-netconf-mcp's list does not spell out
(`marks` below). Where the configuration cannot be read, the line is
judged as everything the rules know beneath its path (beneath()), but for a filter
applied in what goes, which filters nothing new.
"""
import re
import xml.etree.ElementTree as ET

from .. import effects as fx
from . import junos, junos_netconf
from .iosxe import END, parse_line
from .junos_netconf import _in_place

# What the proxy adds to a call of the commit tool, where the tool declares it.
ARGS = {"diff_format": "xml"}

# An attribute that switches a statement off or on, or protects it, and the line it
# makes: the sign, and the word that multivendor-netconf-mcp writes for the mark.
FLAGS = {"inactive": ("+", "inactive"), "active": ("-", "inactive"),
         "protect": ("+", "protect"), "unprotect": ("-", "protect")}
MARKS = ("inactive", "protect")
# Where an entry of an ordered list goes: `insert`, and `key` with the entry it follows.
ORDER = ("insert", "key")
SIGNS = {"create": "+", "delete": "-"}
# The keys of a security policy's zone pair; every other list entry is keyed by `name`.
ZONES = ["from-zone-name", "to-zone-name"]


def _written(text, also=""):
    """Text as one piece of a line, as multivendor-netconf-mcp writes it: a backslash,
    anything that is not printable (a line break among them) and the characters of `also`
    are escaped, so that a key or a value cannot read as a second line or as more of the
    path."""
    return "".join(
        "\\" + ch if ch == "\\" or ch in also
        else ch if ch.isprintable()
        else f"\\u{ord(ch):04x}" for ch in text)


def _local(name):
    return name.rsplit("}", 1)[-1]


def _text(element):
    return (element.text or "").strip()


def _key(element):
    """The key of a list entry, which Junos puts first: its `name`, or the two zones of a
    security policy's pair. None for what is not an entry."""
    leaves = [(_local(child.tag), _text(child)) for child in element[:2] if not len(child)]
    if leaves and leaves[0][0] == "name" and leaves[0][1]:
        return leaves[0][1]
    if [name for name, _ in leaves] == ZONES and all(value for _, value in leaves):
        return ",".join(value for _, value in leaves)
    return None


def _walk(element, path, sign, out):
    name = _local(element.tag)
    said = {_local(key): value for key, value in element.attrib.items()
            if not key.startswith("{")}
    operation = said.pop("operation", None)
    key = _key(element)
    here = " ".join([*path, f"{name}[{_written(key, ']')}]" if key else name])
    # Anything this does not know is written as a line that no rule reads, and so is
    # never ignored.
    unknown = sorted(set(said) - set(FLAGS) - set(ORDER))
    if operation not in (None, "merge", *SIGNS) or (sign and operation) or unknown:
        out.append(f"? {here} " + " ".join(
            f"{word}={_written(value)}" for word, value in
            [("operation", operation or ""), *((word, said[word]) for word in unknown)]))
    sign = sign or SIGNS.get(operation)
    flags = [FLAGS[word] for word in FLAGS if word in said]
    if not len(element):
        value = _text(element)
        if not flags:
            if sign:
                out.append(f"{sign} {here}" + (f" = {_written(value)}" if value else ""))
            elif operation:             # merged, with nothing said of it
                out.append(f"? {here} operation={operation}")
            return
        for mark, word in flags:
            if not value:               # a block, shown without what is in it
                if sign and not out[-1:] == [f"{sign} {here}"]:
                    out.append(f"{sign} {here}")
                out.append(f"{mark} {here} {word}")
                continue
            # A leaf: the mark is part of its value, as multivendor-netconf-mcp has it.
            marked = f"{here} = {_written(value)} ({word})"
            if mark == "+":
                out.extend([] if sign else [f"- {here} = {_written(value)}"])
                out.append(f"+ {marked}")
            else:
                out.extend([f"- {marked}", f"+ {here} = {_written(value)}"])
        return
    for mark, word in flags:
        out.append(f"{mark} {here} {word}")
    if "insert" in said and sign is None:
        # An entry that is there already, moved: the order of a filter's or a policy's
        # terms is part of what they do.
        where = " ".join(filter(None, [said["insert"], said.get("key", "")]))
        out.append(f"+ {here} insert = {_written(where)}")
    for child in element:
        _walk(child, [here], sign, out)


def lines(xml):
    """The change list of an XML comparison, one line per changed element. Raises
    ValueError for what is not a <configuration> document."""
    text = xml.strip()
    if "<!" in text:                    # a DTD, an entity: the server writes none
        raise ValueError("it holds a declaration")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as error:
        raise ValueError(f"it is not XML: {error}") from None
    if _local(root.tag) != "configuration":
        raise ValueError(f"it is a <{_local(root.tag)}> element, not <configuration>")
    out = []
    for child in root:
        _walk(child, [], None, out)
    return out


def reply(text):
    """A reply of the commit tool that was asked for XML, with the change list in place
    of the XML. One that cannot be read says so in a way the proxy takes for what it is:
    a dry run that failed, or a commit whose reply does not say what changed."""
    head, found, body = text.partition("Changes:")
    if not found:
        return text
    try:
        listed = lines(body)
    except ValueError as error:
        why = f"Holddown could not read the XML comparison in junos-mcp-server's reply: {error}."
        if head.lstrip().startswith(junos.SERVER.commit_ok):
            return f"{head.rstrip()}\n\n{why}"
        return f"Error: {why} This was a dry run: nothing was committed."
    return f"{head}Changes:\n" + "\n".join(listed)


# The configuration as the router holds it, one statement a line: what a statement holds
# that the comparison names without its content. What is switched off is in it, with a
# `deactivate` line. junos-mcp-server's command tool cannot return it as XML.
HELD = "show configuration | display set"
# Before a line that says what the line above it holds. No line made from the router's
# comparison starts with a space, so these are the proxy's own.
INDENT = "    "
WORD = re.compile(r'"(?:[^"\\]|\\.)*"|\S+')
# A list whose entries a statement names without the list's own word: `interfaces
# ge-0/0/0`, `routing-instances CUST`.
_BARE = (*junos_netconf._ENTRIES, junos_netconf._INSTANCE)


def _words(statement):
    """The words of a statement, each without the quotes the router puts round one."""
    return [re.sub(r"\\(.)", r"\1", word[1:-1]) if word.startswith('"') else word
            for word in WORD.findall(statement)]


def _starts(steps):
    """The words a statement starts with when it is at this path, or None where that is
    not known: the XML and the CLI name some statements differently."""
    words, top = [], 1 if steps[0][0] == "groups" else 0      # a group holds any of it
    for at, (name, key) in enumerate(steps):
        # The two zones of a security policy's pair, which the CLI names one by one.
        pair = [one[0] for one in steps[top:at + 1]] == ["security", "policies", "policy"]
        if not (pair or at == top + 1 and (steps[top][0], name) in _BARE):
            words.append(name)
        if key is None:
            continue
        zones = key.split(",")
        if pair and len(zones) != 2:
            return None
        words += ["from-zone", zones[0], "to-zone", zones[1]] if pair else [key]
    return words


def held(listed, configuration, marks=False):
    """{line: the statements it holds} for the lines of a change list that remove a
    statement, or switch one off or on, as a whole: each statement under it in the
    router's configuration (HELD), with the sign of what happens to it (`-` goes out of
    force, `+` comes into it). What is switched off inside it is left out: that is in
    force neither before nor after. A line whose statement is not found is not in the
    result."""
    sets, off = [], []
    for row in (configuration or "").splitlines():
        verb, _, statement = row.strip().partition(" ")
        if verb == "set" and statement:
            sets.append((statement, _words(statement)))
        elif verb == "deactivate" and statement:
            off.append(_words(statement))
    found = {}
    for line in listed if sets else ():
        parsed = None if line[:1].isspace() else parse_line(line)
        whole = _whole(parsed, marks) if parsed else None
        start = _starts(whole) if whole else None
        if not start:
            continue
        sign, size = "+" if _arrives(parsed) else "-", len(start)
        inner = [words for words in off if len(words) > size and words[:size] == start]
        rows = [f"{sign} {statement}" for statement, words in sets
                if words[:size] == start and len(words) > size
                and not any(words[:len(one)] == one for one in inner)]
        if rows:
            found[line] = rows
    return found


def whole_lines(text, marks=False):
    """The lines of a rewritten reply's change list that name a statement as a whole.
    One that the list gives a new value is a leaf, which holds nothing."""
    _, found, body = text.partition("Changes:")
    rows = body.splitlines() if found else []
    return [line for line in rows if not line[:1].isspace()
            and (parsed := parse_line(line)) and _whole(parsed, marks) is not None
            and not any(row.startswith(f"+ {line[2:]} = ") for row in rows)]


def filled(text, found):
    """A rewritten reply with, under each line of its change list that is in `found`,
    what that line holds."""
    head, mark, body = text.partition("Changes:")
    if not mark or not found:
        return text
    rows = []
    for line in body.split("\n"):
        rows.append(line)
        rows += [INDENT + row for row in found.get(line, ())]
    return head + mark + "\n".join(rows)


# What the proxy does with a reply of the commit tool (Platform.diff_fill): the tool
# that shows the configuration and its arguments, and the three functions above. From
# junos-mcp-server, and from multivendor-netconf-mcp, which gives set commands when asked.
FILL = ("execute_junos_command", {"command": HELD}, whole_lines, held, filled)
FILL_NETCONF = ("get_config", {"format": "set"},
                lambda text: whole_lines(text, True),
                lambda listed, configuration: held(listed, configuration, True), filled)


def _rows(diff, marks=False):
    """(line, what it names as a whole or None, whether what that holds follows it) for
    each line of a change list. An indented line is one the proxy added: a statement in
    what the line above names, complete as it is."""
    rows = [line for line in diff.splitlines() if line.strip()]
    for at, line in enumerate(rows):
        parsed = None if line[:1].isspace() else parse_line(line)
        whole = _whole(parsed, marks) if parsed else None
        yield line, whole, whole is not None and rows[at + 1:at + 2] != [] \
            and rows[at + 1][:1].isspace()


def _whole(parsed, marks=False):
    """The path of what a line removes, switches off or switches on as a whole, without
    saying what is in it; None for any other line. With `marks` the change list is
    multivendor-netconf-mcp's, which names every leaf of what is removed: only a
    statement that is switched off or on comes without what is in it."""
    sign, steps, value = parsed
    last = steps[-1][0]
    if last == "inactive" and value is None and len(steps) > 1:
        return steps[:-1]
    if marks or sign != "-" or last in MARKS or last == "insert":
        return None
    if value is None:
        return steps
    if last == "name" and len(steps) > 1 and steps[-2][1] is not None:
        return steps[:-1]               # a list entry: only its name is shown
    return None


def _under(names, rule):
    """Whether a rule's path lies beneath these names."""
    rule = rule[:-1] if rule[-1] is END else rule
    return len(names) < len(rule) and all(
        name in want if isinstance(want, frozenset) else want is junos_netconf.ANY
        or name == want for name, want in zip(names, rule, strict=False))


EVERY = tuple(sorted({"other", "lockout.mgmt", *(finding for finding, _ in
                                                  junos_netconf.FINDING_RULES)}))


def _arrives(parsed):
    """Whether a line switches a statement on: what is in it comes into force. Any other
    line read as a whole takes its statement out of force."""
    return parsed[0] == "-" and parsed[1][-1][0] == "inactive"


def beneath(steps, arrives=False):
    """The findings of every rule whose path lies beneath these steps: what a statement
    can hold that was removed, or switched off or on, without its content being shown.
    A filter applied in it counts only when the statement is switched on (arrives): one
    that goes with the statement it was applied on filters nothing new."""
    steps = _in_place(steps)
    if not steps:
        return set(EVERY)               # a configuration group, which can hold anything
    names = tuple(name for name, _ in steps)
    found = {finding for finding, rules in junos_netconf.FINDING_RULES
             for rule in rules if _under(names, rule)
             and (arrives or finding != "lockout.filter" or rule[-1] != "filter")}
    found |= {finding for finding, rule, _ in junos_netconf.VALUE_RULES if _under(names, rule)}
    # The management port is told by its name, and so is the instance it can be in.
    if names == ("interfaces",) or names[0] == "routing-instances" and len(names) <= 2:
        found.add("lockout.mgmt")
    if names == ("security",) or names == ("security", "policies"):
        found.add("lockout.filter")
    return found


# What the text of `show | compare` shows as a block of its own, which the junos
# adapter judges as one: an interface or a unit, and BGP, a group or a neighbour of it.
_BLOCK = re.compile(
    r"^(?:groups \S+ )?(?:interfaces \S+(?: unit \d+)?"
    r"|(?:routing-instances \S+ )?protocols(?: bgp(?: group \S+)?(?: neighbor \S+)?)?)$")


def _parts(diff, marks=False):
    """(the change list without what the proxy added, those statements as the text of
    `show | compare` gives them). In that text a block that goes or comes is a line of
    its own before the statements in it, so one is written for each that a statement
    is in."""
    rows = [line for line in diff.splitlines() if line.strip()]
    text, seen, least = [], set(), 0
    for line in rows:
        if not line[:1].isspace():
            # Only a block at or under the statement the line names goes or comes.
            parsed = parse_line(line)
            whole = _whole(parsed, marks) if parsed else None
            least = len(_starts(whole) or ()) if whole else 0
            continue
        row = line.strip()
        sign, words = row[0], WORD.findall(row[2:])
        for size in range(max(least, 1), len(words)):
            block = " ".join(words[:size])
            if least and _BLOCK.match(block) and (sign, block) not in seen:
                seen.add((sign, block))
                text += [f"{sign} {block} {{", f"{sign} }}"]
        text.append(f"{row};")
    return "\n".join(line for line in rows if not line[:1].isspace()), "\n".join(text)


def findings(diff, mgmt=None, marks=False):
    """Classify every line of the change list with junos_netconf's rules, and every
    statement the proxy added under one with the junos adapter's rules for text."""
    listed, statements = _parts(diff, marks)
    rows = [row for row in _rows(diff, marks) if not row[0][:1].isspace()]
    found = set(junos.findings(statements, mgmt)) if statements else set()
    for at, (_, parsed, finding) in enumerate(junos_netconf._judge(listed, mgmt)):
        _, whole, shown = rows[at]
        if whole is not None and not shown:     # what it holds was not read
            found |= beneath(whole, _arrives(parsed))
        # A line that no rule reads is judged by the statements under it, and a new
        # entry's name by the lines for what is put in it.
        if finding != "other" or not (shown or _opens(rows, at)):
            found.add(finding)
    return tuple(sorted(found))


def _opens(rows, at):
    """Whether a line is the name of a list entry that other lines of the change list
    put something in, or take out of with it: `+ groups[G] name = G` before
    `+ groups[G] system ...`. The text of `show | compare` shows such an entry as a
    block, which is judged by the statements inside it."""
    line = rows[at][0]
    parsed = parse_line(line)
    if not parsed or len(parsed[1]) < 2 or parsed[2] is None \
            or parsed[1][-1][0] != "name" or parsed[1][-2][1] is None:
        return False
    entry = line[:line.rindex(" name = ")] + " "
    return any(other.startswith(entry) and other != line for other, _, _ in rows)


def _ordered_bgp(steps):
    """A BGP group or neighbour moved among the others, which changes nothing."""
    names = [name for name, _ in _in_place(steps)]
    if names[:2] == list(junos_netconf._INSTANCE):
        names = names[2:]
    return names[-1] == "insert" and names[:2] == ["protocols", "bgp"]


def effects(diff, mgmt=None, marks=False):
    """What each line of the change list does to the network (holddown.effects), once
    each, read as the junos adapter reads a statement."""
    listed, statements = _parts(diff, marks)
    found = list(junos.effects(statements, mgmt)) if statements else []
    rows = [row for row in _rows(diff, marks) if not row[0][:1].isspace()]
    for at, (_, parsed, finding) in enumerate(junos_netconf._judge(listed, mgmt)):
        _, whole, shown = rows[at]
        if parsed is None:
            found.append(fx.Effect(fx.UNKNOWN, "unparsed line"))
            continue
        if _ordered_bgp(parsed[1]):
            found.append(fx.Effect(fx.NONE, "bgp", "order"))
            continue
        sign, statement, block = junos_netconf._statement(parsed[0], _in_place(parsed[1]))
        # What is removed as a whole stands for what was in it.
        block = block or whole is not None and parsed[0] == "-"
        does = (junos.statement_effects(sign, statement, block, finding)
                or junos.statement_effects(sign, statement, False, finding))
        # What a line does that is not known is told by the lines under it, where the
        # proxy read what it holds.
        found += [effect for effect in does
                  if not ((shown or _opens(rows, at)) and effect.kind == fx.UNKNOWN)]
        hidden = sorted(f for f in (beneath(whole, _arrives(parsed))
                                    if whole is not None and not shown else ())
                        if f.startswith("lockout") and f != finding)
        if hidden:
            found.append(fx.Effect(fx.MANAGEMENT, " ".join(statement.split()[:2]), hidden[0]))
    return fx.settle(found)


# What takes down BGP sessions it does not name, removed as a whole.
_WIDE = (["protocols"], ["protocols", "bgp"], ["routing-instances"],
         ["routing-instances", "instance"])


def bgp_expect(diff, marks=False):
    """As junos_netconf.bgp_expect(), and: BGP, all protocols or a routing instance
    removed as a whole takes down sessions the change list does not name. A neighbour
    in what a line holds is judged as the junos adapter judges one in text."""
    listed, statements = _parts(diff, marks)
    expect, wide = junos_netconf.bgp_expect(listed)
    if statements:
        under, more = junos.bgp_expect(statements)
        wide = wide or more
        expect = {**under, **expect, **{peer: "down" for peer in (*under, *expect)
                                        if "down" in (under.get(peer), expect.get(peer))}}
    for line, whole, _ in _rows(diff, marks):
        parsed = parse_line(line) if whole is not None else None
        if not parsed or parsed[0] != "-" or parsed[1][-1][0] == "inactive":
            continue                    # a mark is read by junos_netconf.bgp_expect()
        steps = _in_place(whole)
        names = [name for name, _ in steps]
        if tuple(names[:2]) == junos_netconf._INSTANCE and len(names) > 2:
            names = names[2:]
        wide = wide or not steps or names in _WIDE
    return expect, wide


def changed_lists(diff):
    """The names of the prefix lists a change list changes."""
    listed, statements = _parts(diff)
    return junos_netconf.changed_lists(listed) | junos.changed_lists(statements)


FORM = re.compile(r"^(    )?[+?-] \S")


def is_one(diff):
    """Whether a diff is this change list and not the text of `show | compare`, which
    the server returns where it has no `diff_format`. The text starts with an [edit]
    line; every line here starts with a sign and one space, after INDENT where it says
    what the line above holds."""
    rows = [row for row in diff.splitlines() if row.strip()]
    return bool(rows) and not any(row.lstrip().startswith("[edit") for row in rows) \
        and all(FORM.match(row) for row in rows)
