"""What a router says of itself that a source of truth records too: the descriptions and
addresses of its interfaces, from its running configuration, and the neighbours it sees over
LLDP. Read for the report of what differs (holddown/record.py), and for nothing that judges
a change."""
import ipaddress
import json
import re

from .topology import _port, _short

_WORDS = re.compile(r'"((?:[^"\\]|\\.)*)"|(\S+)')


def _split(line):
    """The words of a line, a quoted text as one."""
    return [quoted or bare for quoted, bare in _WORDS.findall(line)]


def _address(words):
    """The address with its length in the words after `address`: `a/len` or `a mask`."""
    try:
        if "/" in words[0]:
            return str(ipaddress.ip_interface(words[0]))
        return str(ipaddress.ip_interface(f"{words[0]}/{words[1]}"))
    except (IndexError, ValueError):
        return ""                   # `ip address dhcp`, say


def _flat(words):
    """(interface, what is left of the statement) of a line of `set` statements: Junos'
    `set interfaces ge-0/0/0 unit 0 ...` or SR Linux' `set / interface ethernet-1/1
    subinterface 0 ...`."""
    words = [word for word in words[1:] if word != "/"]
    if len(words) < 3 or words[0] not in ("interface", "interfaces"):
        return "", []
    name, rest = words[1], words[2:]
    if rest[0] in ("unit", "subinterface") and len(rest) > 2:
        name, rest = f"{name}.{rest[1]}", rest[2:]
    return name, rest


def interfaces(text):
    """{interface: {"description": text, "addresses": [address with length]}} from a
    running configuration: `set` statements (Junos, SR Linux) or blocks under `interface
    NAME` (IOS, IOS XE, IOS XR, NX-OS, EOS). None when it has no interface."""
    found, name = {}, ""
    for line in text.splitlines():
        words = _split(line)
        if not words:
            continue
        if words[0] == "set":
            name, rest = _flat(words)
        elif not line[0].isspace():
            name, rest = (words[1] if words[0] == "interface" and len(words) == 2 else ""), []
            if name:
                found.setdefault(name, {"description": "", "addresses": []})
            continue
        else:
            rest = words
        if not name or not rest:
            continue
        one = found.setdefault(name, {"description": "", "addresses": []})
        if rest[0] == "description":
            one["description"] = " ".join(rest[1:])
        elif "address" in rest[:3] and rest[0] in ("ip", "ipv4", "ipv6", "family"):
            address = _address(rest[rest.index("address") + 1:])
            if address and address not in one["addresses"]:
                one["addresses"].append(address)
    return found or None


def srlinux_lldp(text):
    """{port: [(system name, its port)]} from SR Linux' LLDP state as JSON."""
    try:
        data = json.loads(text)
        # The command names the path, so what it prints starts below it (seen on 26.7.2).
        listed = data["interface"] if data else []
    except (ValueError, KeyError, TypeError):
        return None
    return {port["name"]: [(str(one.get("system-name") or ""), str(one.get("port-id") or ""))
                           for one in port.get("neighbor") or ()]
            for port in listed if port.get("neighbor")}


def _table(text, first, columns):
    """The rows of a table as lists of words, those under the header line that has every one
    of `columns`; None without that line."""
    lines = text.splitlines()
    at = next((i for i, line in enumerate(lines) if all(one in line for one in columns)), None)
    if at is None:
        return None
    return [words for line in lines[at + 1:]
            if len(words := line.split()) >= first and not set(line) <= set("- ")]


def eos_lldp(text):
    """The same from `show lldp neighbors` of EOS: port, system, its port, TTL."""
    rows = _table(text, 4, ("Port", "Neighbor Device ID", "Neighbor Port ID"))
    if rows is None:
        return None
    found = {}
    for row in rows:
        found.setdefault(row[0], []).append((row[1], " ".join(row[2:-1])))
    return found


def junos_lldp(text):
    """The same from `show lldp neighbors` of Junos: port, parent, chassis, port info,
    system. The port info is the neighbour's port description where it has one."""
    rows = _table(text, 5, ("Local Interface", "Chassis Id", "Port info", "System Name"))
    if rows is None:
        return {} if not text.strip() else None
    found = {}
    for row in rows:
        found.setdefault(row[0], []).append((row[-1], " ".join(row[3:-1])))
    return found


def same_port(one, two):
    """Whether two names are one physical port: units and short names count as it."""
    return _short(_port(one)) == _short(_port(two))
