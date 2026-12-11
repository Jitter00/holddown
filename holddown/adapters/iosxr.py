"""Cisco IOS XR over NETCONF, through multivendor-netconf-mcp
(https://github.com/Jitter00/multivendor-netconf-mcp)."""
import dataclasses
import re

from . import cisco_route, expectations, iosxe, ospf_neighbors

UM = "{http://cisco.com/ns/yang/Cisco-IOS-XR-um-"

# The upstream's change list, as for IOS XE, but in the Cisco-IOS-XR-um-* models, which have
# no common top element, so every line starts with the name of its own:
#   + interfaces interface[GigabitEthernet0/0/0/0] description = to xr2
#   + router bgp as[65001] neighbors neighbor[10.0.3.2] shutdown
# Rules as for IOS XE: paths of element names, first match wins.
_ACL = frozenset(("ipv4", "ipv6"))
FINDING_RULES = [
    # Who can reach and log in to the router: the management servers, users and their task
    # groups, every access list and where one is applied, the packets the router accepts
    # for itself (lpts, control-plane), VRFs, the Linux side (tpa, linux), and what runs
    # commands later (event manager).
    ("lockout", (
        (frozenset("ssh aaa netconf-yang netconf grpc telnet line vty-pool tacacs "
                   "tacacs-server radius radius-server control-plane crypto username "
                   "usergroup taskgroup lpts vrf vrfs event http xml tpa linux class-map "
                   "policy-map alias".split()),),
        (_ACL, "access-list"),
        ("interfaces", "interface", _ACL, "access-group"),
        ("interfaces", "interface", "vrf"),
    )),
    ("description", (("interfaces", "interface", "description", iosxe.END),)),
    ("bgp", (("router", "bgp"),)),
    ("routing", (
        (frozenset(("routing-policy", "route-policy", "prefix-set", "as-path-set",
                    "community-set")),),
        ("router", frozenset(("static", "ospf", "ospfv3", "isis", "rip", "eigrp"))),
    )),
]


def _mgmt(names):
    """Tells whether a path is on a management interface or a subinterface of one. Without
    names from an inventory: every MgmtEth port."""
    def management(steps):
        if len(steps) < 2 or (steps[0][0], steps[1][0]) != ("interfaces", "interface"):
            return False
        key = steps[1][1]
        if key is None:
            return False
        return re.sub(r"\.\d+$", "", key) in names if names else key.startswith("MgmtEth")
    return management


def findings(diff, mgmt=None):
    """Classify every line of the upstream's change list. `mgmt` names the router's
    management interfaces; without it, every MgmtEth port."""
    return iosxe.classify(diff, FINDING_RULES, _mgmt(tuple(mgmt or ())))


def _neighbor(steps):
    names = [name for name, _ in steps]
    if names[:3] != ["router", "bgp", "as"] or steps[2][1] is None:
        return None
    for at in range(4, len(steps)):
        if names[at - 1] == "neighbors" and names[at] == "neighbor" and steps[at][1] is not None:
            return steps[3:at - 1], steps[at][1], steps[at + 1:]
    return None


def bgp_expect(diff):
    """A neighbour in a VRF is not in `show bgp summary`, so nothing is expected of it."""
    touches = iosxe.neighbor_touches(diff, _neighbor)
    return expectations(touches), False


def config_problem(text):
    """IOS XR shows every setting in two model families. The dry run compares the unified
    (um) one, so a change has to be written in it."""
    return iosxe.xml_problem(text, lambda tag: tag.startswith(UM),
                             "an element of a Cisco-IOS-XR-um-* model")


def interfaces(text):
    """{interface: up} from `show ipv4 interface brief`: status and protocol both Up."""
    if not re.search(r"^Interface\s+IP-Address\s+Status\s+Protocol", text, re.M):
        return None
    states = {}
    for line in text.splitlines():
        fields = [field.lower() for field in line.split()]
        if len(fields) >= 4 and fields[3] in ("up", "down"):
            states[line.split()[0]] = fields[2] == fields[3] == "up"
    return states


def routes(text):
    """{routing table: routes} from `show route summary`: its Total line."""
    for line in text.splitlines():
        fields = line.split()
        if fields[:1] == ["Total"] and len(fields) >= 2 and fields[1].isdigit():
            return {"default": int(fields[1])}
    return None


def ping(address, source=""):
    return f"ping {address} count 5 timeout 1" + (f" source {source}" if source else "")


BASELINE = {"interfaces": ("show ipv4 interface brief", interfaces),
            "ospf": ("show ospf neighbor", ospf_neighbors),
            "routes": ("show route summary", routes)}

PLATFORM = dataclasses.replace(
    iosxe.PLATFORM,
    name="iosxr",
    findings=findings,
    bgp_command="show bgp summary",
    baseline=BASELINE,
    ping=ping,
    route=(lambda prefix: f"show route {prefix}", cisco_route),
    bgp_expect=bgp_expect,
    command_banned=("|",),
    command_refusal=("Only 'show' commands may be run, without a pipe ('| file' writes a "
                     "file on the router): to filter the output use the tool's include, "
                     "exclude, head, tail and count arguments. Commands that change state "
                     "(clear, configure, "
                     "reload, copy, ...) are not allowed, and neither is a show command "
                     "with one of the words tech-support, to-file, extract-pcap, clear or "
                     "leaks, in full or cut short: 'show tech-support' writes an archive to "
                     "the router's disk every time it runs."),
    example_check="show bgp summary",
    config_problem=config_problem,
)
