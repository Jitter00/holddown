"""Nautobot, through its GraphQL API.

Nautobot's own MCP server speaks HTTP only and is installed from a private package index, so
this source asks Nautobot directly instead of through an MCP server: no `command` is needed
in the policy's `inventory` section. NAUTOBOT_URL and NAUTOBOT_TOKEN come from `env_file`
(or `env`); NAUTOBOT_VERIFY_SSL=false accepts a self-signed certificate.

What is read, as for NetBox:
- a device's environment from a tag, `env:production` or `env:lab` by default
  (`environment_tag_prefix` changes the prefix);
- its management interfaces: those with `mgmt_only` set.

A device with no such tag, or with two that disagree, is production.
"""
import asyncio
import json
import ssl
import urllib.error
import urllib.request

from . import Facts, production

DIRECT = True                 # no MCP server to start
PAGE = 200
MAX_PAGES = 100
QUERY = ("query ($limit: Int, $offset: Int) { devices(limit: $limit, offset: $offset) "
         "{ name tags { name } interfaces { name mgmt_only } } }")


def _post(url, token, verify, body):
    request = urllib.request.Request(
        url.rstrip("/") + "/api/graphql/", json.dumps(body).encode(),
        {"Content-Type": "application/json", "Accept": "application/json",
         "Authorization": f"Token {token}"})
    context = None if verify else ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(request, timeout=30, context=context) as reply:
            answer = json.load(reply)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"Nautobot answered {error.code} {error.reason}") from error
    if answer.get("errors"):
        raise RuntimeError(f"Nautobot GraphQL: {str(answer['errors'])[:200]}")
    return answer["data"]["devices"]


async def fetch(client, settings, environment):
    url, token = environment.get("NAUTOBOT_URL"), environment.get("NAUTOBOT_TOKEN")
    if not url or not token:
        raise RuntimeError("NAUTOBOT_URL and NAUTOBOT_TOKEN are not set (see env_file)")
    verify = str(environment.get("NAUTOBOT_VERIFY_SSL", "true")).lower() not in ("false", "0", "no")
    prefix = settings.get("environment_tag_prefix", "env:")
    devices = []
    for page in range(MAX_PAGES):
        rows = await asyncio.to_thread(_post, url, token, verify, {
            "query": QUERY, "variables": {"limit": PAGE, "offset": page * PAGE}})
        devices += rows
        if len(rows) < PAGE:
            break
    else:
        raise RuntimeError(f"Nautobot: more than {MAX_PAGES * PAGE} devices")
    facts = {}
    for device in devices:
        name = device.get("name")
        if not name:
            continue
        said = {tag.get("name", "")[len(prefix):] for tag in device.get("tags") or ()
                if tag.get("name", "").startswith(prefix)}
        label = production(said.pop()) if len(said) == 1 else "production"
        mgmt = sorted(port["name"] for port in device.get("interfaces") or ()
                      if port.get("mgmt_only") and port.get("name"))
        facts[name] = Facts(label, tuple(mgmt))
    return facts


TOPOLOGY_QUERY = (
    "query ($limit: Int, $offset: Int) { devices(limit: $limit, offset: $offset) { name "
    "location { name } interfaces { name mgmt_only vrf { name } "
    "ip_addresses { address role { name } } "
    "connected_interface { name device { name } } "
    "_path { is_active } _cable_peer_type { model } "
    "cable_peer_circuit_termination { circuit { cid status { name } } } } } }")


def _idle(port):
    """Why the link on an interface is not one that carries traffic, or "". A path is
    active when every cable of it is connected; that says nothing about the status of a
    circuit on it. What the token may not view comes back as null, with no error (seen on
    Nautobot 2.4.47)."""
    path = port.get("_path")
    if not path:
        return "the token may not view cable paths"
    if path.get("is_active") is not True:
        return "a cable is not connected"
    if (port.get("_cable_peer_type") or {}).get("model") != "circuittermination":
        return ""
    circuit = (port.get("cable_peer_circuit_termination") or {}).get("circuit") or {}
    status = (circuit.get("status") or {}).get("name")
    if not status:
        return "the token may not view its circuit's status"
    return "" if status.lower() == "active" else f"its circuit is {status.lower()}"


async def topology(client, settings, environment):
    """The topology structure (holddown.topology.parse) from Nautobot: each device's
    location as its site, the addresses of its interfaces, an interface's VRF, and its
    links: the interface it is connected to, through a circuit where its cable ends on
    one, named by the circuit's ID. A link with a cable that is not connected, or a
    circuit that is not active, is left out: it is no path round anything. Management
    interfaces are left out."""
    from ..topology import Port, from_source
    url, token = environment.get("NAUTOBOT_URL"), environment.get("NAUTOBOT_TOKEN")
    if not url or not token:
        raise RuntimeError("NAUTOBOT_URL and NAUTOBOT_TOKEN are not set (see env_file)")
    verify = str(environment.get("NAUTOBOT_VERIFY_SSL", "true")).lower() not in (
        "false", "0", "no")
    devices = []
    for page in range(MAX_PAGES):
        rows = await asyncio.to_thread(_post, url, token, verify, {
            "query": TOPOLOGY_QUERY, "variables": {"limit": PAGE, "offset": page * PAGE}})
        devices += rows
        if len(rows) < PAGE:
            break
    else:
        raise RuntimeError(f"Nautobot: more than {MAX_PAGES * PAGE} devices")
    sites, ports, links, inactive = {}, [], [], []
    for device in devices:
        name = device.get("name")
        if not name:
            continue
        sites[name] = (device.get("location") or {}).get("name") or ""
        for port in device.get("interfaces") or ():
            if port.get("mgmt_only") or not port.get("name"):
                continue
            held = tuple((one["address"], "loopback" if str(
                (one.get("role") or {}).get("name") or "").lower() == "loopback" else "")
                for one in port.get("ip_addresses") or () if one.get("address"))
            ports.append(Port(name, port["name"], held, (port.get("vrf") or {}).get("name")
                              or ""))
            far = port.get("connected_interface") or {}
            there = (far.get("device") or {}).get("name")
            why = _idle(port)
            if there and far.get("name") and why:
                inactive.append((name, port["name"], there, far["name"], why))
            elif there and far.get("name"):
                circuit = ((port.get("cable_peer_circuit_termination") or {}).get("circuit")
                           or {}).get("cid") or ""
                links.append((name, port["name"], there, far["name"], str(circuit)))
    return from_source(sites, ports, links, inactive)
