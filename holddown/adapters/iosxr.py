"""Cisco IOS XR over NETCONF, through the small MCP server in lab/netconf_mcp.py."""
import dataclasses
import re

from . import expectations, iosxe

UM = "{http://cisco.com/ns/yang/Cisco-IOS-XR-um-"

# The upstream's change list, as for IOS XE, but in the Cisco-IOS-XR-um-* models, which have
# no common top element, so every line starts with the name of its own:
#   + interfaces interface[GigabitEthernet0/0/0/0] description = to xr2
#   + router bgp as[65001] neighbors neighbor[10.0.3.2] shutdown
# First match wins.
FINDING_PATTERNS = [
    # Who can reach and log in to the router: the management servers, users and their task
    # groups, every access list and where one is applied, the packets the router accepts
    # for itself (lpts, control-plane), VRFs, the Linux side (tpa, linux), and what runs
    # commands later (event manager).
    ("lockout", re.compile(
        r"^(?:ssh|aaa|netconf-yang|netconf|grpc|telnet|line|vty-pool|tacacs|tacacs-server"
        r"|radius|radius-server|control-plane|crypto|username|usergroup|taskgroup"
        r"|lpts|vrf|vrfs|event|http|xml|tpa|linux|class-map|policy-map|alias"
        r"|(?:ipv4|ipv6) access-list)(?:[ \[]|$)"
        r"|^interfaces interface\[[^\]]+\] (?:(?:ipv4|ipv6) access-group|vrf)(?:[ \[]|$)")),
    ("description", re.compile(r"^interfaces interface\[[^\]]+\] description(?: = .*)?$")),
    ("bgp", re.compile(r"^router bgp(?:[ \[]|$)")),
    ("routing", re.compile(
        r"^(?:routing-policy|route-policy|prefix-set|as-path-set|community-set"
        r"|router (?:static|ospf|ospfv3|isis|rip|eigrp))(?:[ \[]|$)")),
]


# The management interfaces, where no inventory names them: every MgmtEth port.
DEFAULT_MGMT = re.compile(r"^interfaces interface\[MgmtEth[^\]]*\](?: |$)")


def findings(diff, mgmt=None):
    """Classify every line of the upstream's change list. `mgmt` names the router's
    management interfaces; without it, every MgmtEth port."""
    management = DEFAULT_MGMT
    if mgmt:
        names = "|".join(re.escape(name) for name in mgmt)
        management = re.compile(rf"^interfaces interface\[(?:{names})(?:\.\d+)?\](?: |$)")
    return iosxe.classify(diff, FINDING_PATTERNS, management)


NEIGHBOR = re.compile(
    r"^router bgp as\[[^\]]*\] (.*?)neighbors neighbor\[([^\]]+)\](?: (.*))?$")


def bgp_expect(diff):
    """A neighbour in a VRF is not in `show bgp summary`, so nothing is expected of it."""
    touches = iosxe.neighbor_touches(diff, NEIGHBOR)
    return expectations(touches), False


def config_problem(text):
    """IOS XR shows every setting in two model families. The dry run compares the unified
    (um) one, so a change has to be written in it."""
    return iosxe.xml_problem(text, lambda tag: tag.startswith(UM),
                             "an element of a Cisco-IOS-XR-um-* model")


ADAPTER = dataclasses.replace(
    iosxe.ADAPTER,
    name="iosxr",
    findings=findings,
    bgp_command="show bgp summary",
    bgp_expect=bgp_expect,
    command_banned=("|",),
    command_refusal=("Only 'show' commands may be run, without a pipe ('| file' writes a "
                     "file on the router). Commands that change state (clear, configure, "
                     "reload, copy, ...) are not allowed, and neither is a show command "
                     "with one of the words tech-support, to-file, extract-pcap, clear or "
                     "leaks, in full or cut short: 'show tech-support' writes an archive to "
                     "the router's disk every time it runs."),
    example_check="show bgp summary",
    config_problem=config_problem,
    upstream=("uv", "run", "lab/netconf_mcp.py", "-f", "lab/cml-iosxr/devices.json"),
)
