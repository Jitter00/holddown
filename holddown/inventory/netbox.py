"""NetBox, read directly through its REST API, or through NetBox Labs' netbox-mcp-server
(read-only; `uvx netbox-mcp-server`) where the policy's `inventory` section names a
`command` to start it. Read directly, NETBOX_URL and NETBOX_TOKEN come from the
environment or `env_file`
(or `env`), the same names the MCP server takes; NETBOX_VERIFY_SSL=false (or
VERIFY_SSL=false) accepts a self-signed certificate. A token that starts with `nbt_` is
a v2 token, sent as `Bearer`; any other as `Token`.

What is read: a device's management interfaces, those with `mgmt_only` set, and its
platform. A device that the policy's `only` leaves out is not read.
"""
import asyncio
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

from . import MAX_OBJECTS, Facts, most, platforms, scope

TOOL = "netbox_get_objects"
PAGE = 100                    # the server's maximum
DEVICES = 50                  # device ids in one request, where `only` limits what is read
AT_ONCE = 8                   # requests at a time for the paths through circuits


# Where the REST API keeps each kind of object.
PATHS = {"dcim.device": "dcim/devices", "dcim.interface": "dcim/interfaces",
         "ipam.ipaddress": "ipam/ip-addresses", "circuits.circuit": "circuits/circuits",
         "circuits.circuittermination": "circuits/circuit-terminations"}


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
        said = " ".join(error.read(300).decode(errors="replace").split())
        raise RuntimeError(f"NetBox answered {error.code} {error.reason}: {said}") from error


def _where(environment):
    """(address, token, whether to verify the certificate)"""
    url, token = (environment or {}).get("NETBOX_URL"), (environment or {}).get("NETBOX_TOKEN")
    if not url or not token:
        raise RuntimeError("NETBOX_URL and NETBOX_TOKEN are not set in the environment")
    verify = all(str((environment or {}).get(name, "true")).lower() not in ("false", "0", "no")
                 for name in ("NETBOX_VERIFY_SSL", "VERIFY_SSL"))
    return url.rstrip("/"), token, verify


async def _rest(environment, object_type, filters, fields, limit=MAX_OBJECTS):
    """Every object of a type from the REST API, a page at a time."""
    url, token, verify = _where(environment)
    query = {key: str(value).lower() if isinstance(value, bool) else value
             for key, value in filters.items()}
    query.update(fields=",".join(fields), limit=PAGE)
    rows = []
    for offset in range(0, limit, PAGE):
        query["offset"] = offset
        page = await asyncio.to_thread(
            _get, f"{url}/api/{PATHS[object_type]}/?"
                  f"{urllib.parse.urlencode(query, doseq=True)}", token, verify)
        rows += page["results"]
        if len(rows) > limit:
            break
        if not page.get("next") or len(rows) >= page.get("count", 0):
            return rows
    raise RuntimeError(f"NetBox {object_type}: more than {limit} objects (max_objects)")


async def _all(client, object_type, filters, fields, environment=None, limit=MAX_OBJECTS):
    """Every object of a type: through the MCP server where there is one (`client`),
    else from the REST API."""
    if client is None:
        return await _rest(environment, object_type, filters, fields, limit)
    rows = []
    for offset in range(0, limit, PAGE):
        result = await client.call_tool(TOOL, {
            "object_type": object_type, "filters": filters, "fields": fields,
            "limit": PAGE, "offset": offset})
        text = "\n".join(c.text for c in result.content if getattr(c, "text", None))
        if result.isError:
            raise RuntimeError(f"{TOOL} {object_type}: {text[:200]}")
        page = result.structuredContent or json.loads(text)
        if set(page) == {"result"}:             # how an MCP SDK wraps a plain return value
            page = page["result"]
        rows += page["results"]
        if len(rows) > limit:
            break
        if not page.get("next") or len(rows) >= page.get("count", 0):
            return rows
    raise RuntimeError(f"{TOOL} {object_type}: more than {limit} objects (max_objects)")


async def _of_devices(client, object_type, filters, fields, environment, settings, devices):
    """The objects of a type that belong to `devices`, where the policy's `only` limits
    what is read, else all of them: an interface or an address cannot be asked for by its
    device's tag or tenant."""
    limit = most(settings)
    if not scope(settings):
        return await _all(client, object_type, filters, fields, environment, limit)
    ids, rows = [device["id"] for device in devices if device.get("id")], []
    for at in range(0, len(ids), DEVICES):
        rows += await _all(client, object_type,
                           {**filters, "device_id": ids[at:at + DEVICES]}, fields,
                           environment, limit)
    return rows


async def fetch(client, settings, environment=None):
    devices = await _all(client, "dcim.device", scope(settings),
                         ["name", "id", "platform", "device_type"], environment,
                         most(settings))
    interfaces = await _of_devices(client, "dcim.interface", {"mgmt_only": True},
                                   ["name", "device"], environment, settings, devices)
    mgmt = {}
    for interface in interfaces:
        device = (interface.get("device") or {}).get("name")
        if device and interface.get("name"):
            mgmt.setdefault(device, []).append(interface["name"])
    said = platforms(settings, [(device.get("name"), _platform(device), _vendor(device))
                                for device in devices])
    facts = {}
    for device in devices:
        name = device.get("name")
        if not name:
            continue
        facts[name] = Facts(tuple(sorted(mgmt.get(name, ()))), *said.get(name, ()))
    return facts


def _platform(row):
    """What NetBox calls a device's platform: its slug and its name."""
    value = row.get("platform")
    value = value if isinstance(value, dict) else {}
    return [one for one in (value.get("slug"), value.get("name")) if one]


def _vendor(row):
    kind = row.get("device_type")
    return _name(kind.get("manufacturer")) or "" if isinstance(kind, dict) else ""


async def devices(client, settings, environment=None):
    """Every device with its status, platform, vendor and primary address, for `holddown
    init` (holddown.discover.Device)."""
    from ..discover import Device
    rows = await _all(client, "dcim.device", scope(settings),
                      ["name", "status", "platform", "device_type", "primary_ip"],
                      environment, most(settings))
    return [Device(row.get("name") or "", _role(row.get("status")),
                   tuple(_platform(row)), _vendor(row),
                   (row.get("primary_ip") or {}).get("address") or "") for row in rows]


def _role(value):
    """An IP address's role from NetBox: a choice ({"value": "loopback"}) or a word."""
    if isinstance(value, dict):
        value = value.get("value") or value.get("label")
    return str(value or "").lower()


def _name(value):
    return (value or {}).get("name") if isinstance(value, dict) else None


PANEL = ("dcim.frontport", "dcim.rearport")


async def _circuits(client, environment, limit):
    """{circuit id: status}, or None where the token may not view circuits."""
    try:
        rows = await _all(client, "circuits.circuit", {}, ["id", "status"], environment,
                          limit)
    except RuntimeError as error:
        if "403" in str(error):
            return None
        raise
    return {row.get("id"): _role(row.get("status")) for row in rows}


async def _through(client, environment, circuits, limit):
    """{interface id: why} for the interfaces whose path runs through a circuit that is not
    active, wherever on the path it is; None when that cannot be told. Only the paths of
    such circuits are read, so it costs nothing where every circuit is active."""
    inactive = {key: status for key, status in (circuits or {}).items() if status != "active"}
    if not inactive:
        return {} if circuits is not None else None
    if client is not None:              # the MCP server has no tool for a path
        return None
    try:
        ends = [(end["id"], inactive[(end.get("circuit") or {}).get("id")]) for end in await _all(
            client, "circuits.circuittermination", {"cabled": True}, ["id", "circuit"],
            environment, limit) if (end.get("circuit") or {}).get("id") in inactive]
    except RuntimeError as error:
        if "403" in str(error):
            return None
        raise
    url, token, verify = _where(environment)
    turn = asyncio.Semaphore(AT_ONCE)

    async def paths(end):
        async with turn:
            return await asyncio.to_thread(
                _get, f"{url}/api/circuits/circuit-terminations/{end}/paths/", token, verify)
    found = {}
    for (_, status), listed in zip(
            ends, await asyncio.gather(*(paths(end) for end, _ in ends)), strict=True):
        for one in listed:
            for node in (node for group in one.get("path") or () for node in group or ()):
                if "/dcim/interfaces/" in str(node.get("url")):
                    found[node.get("id")] = f"its circuit is {status or 'of unknown status'}"
    return found


def _idle(port, circuits, through):
    """Why the link on an interface is not one that carries traffic, or "". NetBox's
    `connected_endpoints_reachable` is true when every cable of the path is connected; it
    says nothing about the status of a circuit on the path (seen on NetBox 4.7.6)."""
    if port.get("connected_endpoints_reachable") is not True:
        return "a cable is not connected"
    if port.get("id") in (through or {}):
        return through[port["id"]]
    if through is None and port.get("link_peers_type") in PANEL:
        return "circuits behind its patch panel cannot be checked"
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
    limit = most(settings)
    devices = await _all(client, "dcim.device", scope(settings), ["name", "site", "id"],
                         environment, limit)
    interfaces = await _of_devices(client, "dcim.interface", {"mgmt_only": False}, [
        "id", "name", "device", "vrf", "connected_endpoints", "connected_endpoints_type",
        "connected_endpoints_reachable", "link_peers", "link_peers_type"],
        environment, settings, devices)
    addresses = await _of_devices(
        client, "ipam.ipaddress", {"assigned_object_type": "dcim.interface"},
        ["address", "role", "assigned_object_id"], environment, settings, devices)
    sites = {d["name"]: _name(d.get("site")) or "" for d in devices if d.get("name")}
    held = {}
    for one in addresses:
        held.setdefault(one.get("assigned_object_id"), []).append(
            (one["address"], "loopback" if _role(one.get("role")) == "loopback" else ""))
    circuits, through = {}, {}
    if any(port.get("link_peers_type") in ("circuits.circuittermination", *PANEL)
           for port in interfaces):
        circuits = await _circuits(client, environment, limit)
        through = await _through(client, environment, circuits, limit)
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
        why = _idle(port, circuits, through)
        for far in port.get("connected_endpoints") or ():
            there = _name(far.get("device"))
            if there and far.get("name") and why:
                inactive.append((device, port["name"], there, far["name"], why))
            elif there and far.get("name"):
                links.append((device, port["name"], there, far["name"], circuit))
    return from_source(sites, ports, links, inactive)
