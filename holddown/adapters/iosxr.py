"""Cisco IOS XR over NETCONF, through the small MCP server in lab/netconf_mcp.py."""
import dataclasses
import re

from . import iosxe

UM = "{http://cisco.com/ns/yang/Cisco-IOS-XR-um-"

# The upstream's change list, as for IOS XE, but in the Cisco-IOS-XR-um-* models, which have
# no common top element, so every line starts with the name of its own:
#   + interfaces interface[GigabitEthernet0/0/0/0] description = to xr2
#   + router bgp as[65001] neighbors neighbor[10.0.3.2] shutdown
# First match wins.
FINDING_PATTERNS = [
    ("lockout", re.compile(
        r"^(?:interfaces interface\[MgmtEth[^\]]*\]"
        r"|ssh|aaa|netconf-yang|netconf|grpc|telnet|line|vty-pool|tacacs|tacacs-server"
        r"|radius|radius-server|control-plane|crypto|username|usergroup|taskgroup"
        r"|(?:ipv4|ipv6) access-list)(?:[ \[]|$)")),
    ("description", re.compile(r"^interfaces interface\[[^\]]+\] description(?: = .*)?$")),
    ("bgp", re.compile(r"^router bgp(?:[ \[]|$)")),
    ("routing", re.compile(
        r"^(?:routing-policy|route-policy|prefix-set|as-path-set|community-set"
        r"|router (?:static|ospf|ospfv3|isis|rip|eigrp))(?:[ \[]|$)")),
]


def findings(diff):
    """Classify every line of the upstream's change list."""
    return iosxe.classify(diff, FINDING_PATTERNS)


def config_problem(text):
    """IOS XR shows every setting in two model families. The dry run compares the unified
    (um) one, so a change has to be written in it."""
    return iosxe.xml_problem(text, lambda tag: tag.startswith(UM),
                             "an element of a Cisco-IOS-XR-um-* model")


ADAPTER = dataclasses.replace(
    iosxe.ADAPTER,
    name="iosxr",
    findings=findings,
    command_banned=("|",),
    command_refusal=("Only 'show' commands may be run, without a pipe ('| file' writes a "
                     "file on the router). Commands that change state (clear, configure, "
                     "reload, copy, ...) are not allowed."),
    example_check="show bgp summary",
    config_problem=config_problem,
    upstream=("uv", "run", "lab/netconf_mcp.py", "-f", "lab/cml-iosxr/devices.json"),
)
