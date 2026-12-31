"""Nautobot, through its GraphQL API.

Nautobot's own MCP server speaks HTTP only and is installed from a private package index, so
this source asks Nautobot directly instead of through an MCP server: no `command` is needed
in the policy's `inventory` section. NAUTOBOT_URL and NAUTOBOT_TOKEN come from the
environment or `env_file`
(or `env`); NAUTOBOT_VERIFY_SSL=false accepts a self-signed certificate.

What is read: a device's management interfaces, those with `mgmt_only` set, and its
platform. A device that the policy's `only` leaves out is not read.
"""
import asyncio
import json
import ssl
import urllib.error
import urllib.request

from . import Facts, most, platforms, scope

DIRECT = True                 # no MCP server to start
PAGE = 200
# What `only` names, as an argument of the devices query.
ARGUMENTS = {"site": "location", "tag": "tags", "tenant": "tenant"}
QUERY = ("query ($limit: Int, $offset: Int) { devices(limit: $limit, offset: $offset) "
         "{ name platform { name network_driver } device_type { manufacturer { name } } "
         "interfaces { name mgmt_only } } }")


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
    [rows] = answer["data"].values()        # every query here asks for one list
    return rows


async def _all(settings, environment, query):
    """Every row of a query's one list, a page at a time."""
    url, token = environment.get("NAUTOBOT_URL"), environment.get("NAUTOBOT_TOKEN")
    if not url or not token:
        raise RuntimeError("NAUTOBOT_URL and NAUTOBOT_TOKEN are not set in the environment")
    verify = str(environment.get("NAUTOBOT_VERIFY_SSL", "true")).lower() not in ("false", "0", "no")
    rows, limit = [], most(settings)
    for offset in range(0, limit, PAGE):
        page = await asyncio.to_thread(_post, url, token, verify, {
            "query": query, "variables": {"limit": PAGE, "offset": offset}})
        rows += page
        if len(rows) > limit:
            break
        if len(page) < PAGE:
            return rows
    raise RuntimeError(f"Nautobot: more than {limit} objects of a type (max_objects)")


def _scoped(query, settings):
    """A devices query for the devices the policy's `only` names."""
    only = "".join(f", {ARGUMENTS[name]}: {json.dumps(names)}"
                   for name, names in scope(settings).items())
    return query.replace("offset: $offset)", f"offset: $offset{only})", 1)


async def fetch(client, settings, environment):
    devices = await _all(settings, environment, _scoped(QUERY, settings))
    said = platforms(settings, [(device.get("name"), _platform(device), _vendor(device))
                                for device in devices])
    facts = {}
    for device in devices:
        name = device.get("name")
        if not name:
            continue
        mgmt = sorted(port["name"] for port in device.get("interfaces") or ()
                      if port.get("mgmt_only") and port.get("name"))
        facts[name] = Facts(tuple(mgmt), *said.get(name, ()))
    return facts


def _platform(row):
    """What Nautobot calls a device's platform: its network driver first, then its name."""
    value = row.get("platform") or {}
    return [one for one in (value.get("network_driver"), value.get("name")) if one]


def _vendor(row):
    return ((row.get("device_type") or {}).get("manufacturer") or {}).get("name") or ""


DEVICES_QUERY = (
    "query ($limit: Int, $offset: Int) { devices(limit: $limit, offset: $offset) { name "
    "status { name } platform { name network_driver } "
    "device_type { manufacturer { name } } "
    "primary_ip4 { address } primary_ip6 { address } } }")


async def devices(client, settings, environment):
    """Every device with its status, platform, vendor and primary address, for `holddown
    init` (holddown.discover.Device)."""
    from ..discover import Device
    found = []
    for row in await _all(settings, environment, _scoped(DEVICES_QUERY, settings)):
        address = row.get("primary_ip4") or row.get("primary_ip6") or {}
        found.append(Device(
            row.get("name") or "", str((row.get("status") or {}).get("name") or "").lower(),
            tuple(_platform(row)), _vendor(row), address.get("address") or ""))
    return found


TOPOLOGY_QUERY = (
    "query ($limit: Int, $offset: Int) { devices(limit: $limit, offset: $offset) { name "
    "location { name } interfaces { name mgmt_only vrf { name } "
    "ip_addresses { address role { name } } "
    "connected_interface { name device { name } } "
    "_path { is_active path } _cable_peer_type { model } "
    "cable_peer_circuit_termination { circuit { cid status { name } } } } } }")


# The circuits' ends: a path lists what it runs through by id, those among them.
ENDS_QUERY = ("query ($limit: Int, $offset: Int) { circuit_terminations(limit: $limit, "
              "offset: $offset) { id circuit { status { name } } } }")


def _idle(port, ends):
    """Why the link on an interface is not one that carries traffic, or "". A path is
    active when every cable of it is connected; that says nothing about the status of a
    circuit on it. What the token may not view comes back as null, with no error (seen on
    Nautobot 2.4.47)."""
    path = port.get("_path")
    if not path:
        return "the token may not view cable paths"
    if path.get("is_active") is not True:
        return "a cable is not connected"
    for node in path.get("path") or ():             # "<content type>:<id>"
        status = ends.get(str(node).partition(":")[2], "active")
        if status != "active":
            return f"its circuit is {status or 'of unknown status'}"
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
    devices = await _all(settings, environment, _scoped(TOPOLOGY_QUERY, settings))
    ends = {}
    if any(len((port.get("_path") or {}).get("path") or ()) > 1     # more than one cable
           for device in devices for port in device.get("interfaces") or ()):
        ends = {end.get("id"): str((((end.get("circuit") or {}).get("status") or {})
                                    .get("name")) or "").lower()
                for end in await _all(settings, environment, ENDS_QUERY)}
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
            why = _idle(port, ends)
            if there and far.get("name") and why:
                inactive.append((name, port["name"], there, far["name"], why))
            elif there and far.get("name"):
                circuit = ((port.get("cable_peer_circuit_termination") or {}).get("circuit")
                           or {}).get("cid") or ""
                links.append((name, port["name"], there, far["name"], str(circuit)))
    return from_source(sites, ports, links, inactive)
