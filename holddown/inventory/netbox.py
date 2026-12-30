"""NetBox, read directly through its REST API, or through NetBox Labs' netbox-mcp-server
(read-only; `uvx netbox-mcp-server`) where the policy's `inventory` section names a
`command` to start it. Read directly, NETBOX_URL and NETBOX_TOKEN come from `env_file`
(or `env`), the same names the MCP server takes; NETBOX_VERIFY_SSL=false (or
VERIFY_SSL=false) accepts a self-signed certificate. A token that starts with `nbt_` is
a v2 token, sent as `Bearer`; any other as `Token`.

What is read:
- a device's environment from a tag, `env:production` or `env:lab` by default
  (`environment_tag_prefix` in the policy's `inventory` section changes the prefix);
- its management interfaces: those with `mgmt_only` set.

A device with no such tag, or with two that disagree, is production.
"""
import asyncio
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

from . import Facts, production

TOOL = "netbox_get_objects"
PAGE = 100                    # the server's maximum
MAX_PAGES = 200


# Where the REST API keeps each kind of object.
PATHS = {"dcim.device": "dcim/devices", "dcim.interface": "dcim/interfaces",
         "ipam.ipaddress": "ipam/ip-addresses", "circuits.circuit": "circuits/circuits"}


def direct(settings):
    """Whether NetBox is asked directly: unless the policy names an MCP server to start."""
    return not settings.get("command")


def _get(url, token, verify):
    scheme = "Bearer" if token.startswith("nbt_") else "Token"
    request = urllib.request.Request(url, headers={"Authorization": f"{scheme} {token}",
                                                   "Accept": "application/json"})
    context = None if verify else ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(request, timeout=30, context=context) as reply:
            return json.load(reply)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"NetBox answered {error.code} {error.reason}") from error


async def _rest(environment, object_type, filters, fields):
    """Every object of a type from the REST API, a page at a time."""
    url, token = (environment or {}).get("NETBOX_URL"), (environment or {}).get("NETBOX_TOKEN")
    if not url or not token:
        raise RuntimeError("NETBOX_URL and NETBOX_TOKEN are not set (see env_file)")
    verify = all(str((environment or {}).get(name, "true")).lower() not in ("false", "0", "no")
                 for name in ("NETBOX_VERIFY_SSL", "VERIFY_SSL"))
    query = {key: str(value).lower() if isinstance(value, bool) else value
             for key, value in filters.items()}
    query.update(fields=",".join(fields), limit=PAGE)
    rows = []
    for page_number in range(MAX_PAGES):
        query["offset"] = page_number * PAGE
        page = await asyncio.to_thread(
            _get, f"{url.rstrip('/')}/api/{PATHS[object_type]}/?"
                  f"{urllib.parse.urlencode(query)}", token, verify)
        rows += page["results"]
        if not page.get("next") or len(rows) >= page.get("count", 0):
            return rows
    raise RuntimeError(f"NetBox {object_type}: more than {MAX_PAGES * PAGE} objects")


async def _all(client, object_type, filters, fields, environment=None):
    """Every object of a type: through the MCP server where there is one (`client`),
    else from the REST API."""
    if client is None:
        return await _rest(environment, object_type, filters, fields)
    rows = []
    for page_number in range(MAX_PAGES):
        result = await client.call_tool(TOOL, {
            "object_type": object_type, "filters": filters, "fields": fields,
            "limit": PAGE, "offset": page_number * PAGE})
        text = "\n".join(c.text for c in result.content if getattr(c, "text", None))
        if result.isError:
            raise RuntimeError(f"{TOOL} {object_type}: {text[:200]}")
        page = result.structuredContent or json.loads(text)
        if set(page) == {"result"}:             # how an MCP SDK wraps a plain return value
            page = page["result"]
        rows += page["results"]
        if not page.get("next") or len(rows) >= page.get("count", 0):
            return rows
    raise RuntimeError(f"{TOOL} {object_type}: more than {MAX_PAGES * PAGE} objects")


async def fetch(client, settings, environment=None):
    prefix = settings.get("environment_tag_prefix", "env:")
    devices = await _all(client, "dcim.device", {}, ["name", "tags"], environment)
    interfaces = await _all(client, "dcim.interface", {"mgmt_only": True}, ["name", "device"],
                             environment)
    mgmt = {}
    for interface in interfaces:
        device = (interface.get("device") or {}).get("name")
        if device and interface.get("name"):
            mgmt.setdefault(device, []).append(interface["name"])
    facts = {}
    for device in devices:
        name = device.get("name")
        if not name:
            continue
        said = {tag.get("name", "")[len(prefix):] for tag in device.get("tags") or ()
                if tag.get("name", "").startswith(prefix)}
        label = production(said.pop()) if len(said) == 1 else "production"
        facts[name] = Facts(label, tuple(sorted(mgmt.get(name, ()))))
    return facts


def _role(value):
    """An IP address's role from NetBox: a choice ({"value": "loopback"}) or a word."""
    if isinstance(value, dict):
        value = value.get("value") or value.get("label")
    return str(value or "").lower()


def _name(value):
    return (value or {}).get("name") if isinstance(value, dict) else None


async def _circuits(client, environment):
    """{circuit id: status}, or None where the token may not view circuits."""
    try:
        rows = await _all(client, "circuits.circuit", {}, ["id", "status"], environment)
    except RuntimeError as error:
        if "403" in str(error):
            return None
        raise
    return {row.get("id"): _role(row.get("status")) for row in rows}


def _idle(port, circuits):
    """Why the link on an interface is not one that carries traffic, or "". NetBox's
    `connected_endpoints_reachable` is true when every cable of the path is connected; it
    says nothing about the status of a circuit on the path (seen on NetBox 4.7.6)."""
    if port.get("connected_endpoints_reachable") is not True:
        return "a cable is not connected"
    if port.get("link_peers_type") != "circuits.circuittermination":
        return ""
    if circuits is None:
        return "the token may not view circuits"
    for peer in port.get("link_peers") or ():
        status = circuits.get((peer.get("circuit") or {}).get("id"))
        if status != "active":
            return f"its circuit is {status or 'of unknown status'}"
    return ""


async def topology(client, settings, environment=None):
    """The topology structure (holddown.topology.parse) from NetBox: each device's site,
    the addresses of its interfaces (IPAM), the VRF of an interface, and its links: a
    cable to another device's interface, or through a circuit, named by the circuit's
    ID. A link with a cable that is not connected, or a circuit that is not active, is
    left out: it is no path round anything. Management interfaces are left out."""
    from ..topology import Port, from_source
    devices = await _all(client, "dcim.device", {}, ["name", "site"], environment)
    interfaces = await _all(client, "dcim.interface", {"mgmt_only": False}, [
        "id", "name", "device", "vrf", "connected_endpoints", "connected_endpoints_type",
        "connected_endpoints_reachable", "link_peers", "link_peers_type"], environment)
    addresses = await _all(client, "ipam.ipaddress", {"assigned_object_type": "dcim.interface"},
                           ["address", "role", "assigned_object_id"], environment)
    sites = {d["name"]: _name(d.get("site")) or "" for d in devices if d.get("name")}
    held = {}
    for one in addresses:
        held.setdefault(one.get("assigned_object_id"), []).append(
            (one["address"], "loopback" if _role(one.get("role")) == "loopback" else ""))
    circuits = {}
    if any(port.get("link_peers_type") == "circuits.circuittermination" for port in interfaces):
        circuits = await _circuits(client, environment)
    ports, links, inactive = [], [], []
    for port in interfaces:
        device = _name(port.get("device"))
        if not device or not port.get("name"):
            continue
        ports.append(Port(device, port["name"], tuple(held.get(port.get("id"), ())),
                          _name(port.get("vrf")) or ""))
        if port.get("connected_endpoints_type") != "dcim.interface":
            continue
        circuit = ""
        if port.get("link_peers_type") == "circuits.circuittermination":
            circuit = next((str((peer.get("circuit") or {}).get("cid") or "")
                            for peer in port.get("link_peers") or ()), "")
        why = _idle(port, circuits)
        for far in port.get("connected_endpoints") or ():
            there = _name(far.get("device"))
            if there and far.get("name") and why:
                inactive.append((device, port["name"], there, far["name"], why))
            elif there and far.get("name"):
                links.append((device, port["name"], there, far["name"], circuit))
    return from_source(sites, ports, links, inactive)
