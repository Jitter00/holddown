"""NetBox, through NetBox Labs' netbox-mcp-server (read-only; `uvx netbox-mcp-server`).

What is read:
- a device's environment from a tag, `env:production` or `env:lab` by default
  (`environment_tag_prefix` in the policy's `inventory` section changes the prefix);
- its management interfaces: those with `mgmt_only` set.

A device with no such tag, or with two that disagree, is production.
"""
import json

from . import Facts, production

TOOL = "netbox_get_objects"
PAGE = 100                    # the server's maximum
MAX_PAGES = 200


async def _all(client, object_type, filters, fields):
    """Every object of a type, following the server's pages."""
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
    devices = await _all(client, "dcim.device", {}, ["name", "tags"])
    interfaces = await _all(client, "dcim.interface", {"mgmt_only": True}, ["name", "device"])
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


async def topology(client, settings, environment=None):
    """The topology structure (holddown.topology.parse) from NetBox: each device's site,
    the addresses of its interfaces (IPAM), the VRF of an interface, and its links: a
    cable to another device's interface, or through a circuit, named by the circuit's
    ID. Management interfaces are left out."""
    from ..topology import Port, from_source
    devices = await _all(client, "dcim.device", {}, ["name", "site"])
    interfaces = await _all(client, "dcim.interface", {"mgmt_only": False}, [
        "id", "name", "device", "vrf", "connected_endpoints", "connected_endpoints_type",
        "link_peers", "link_peers_type"])
    addresses = await _all(client, "ipam.ipaddress", {"assigned_object_type": "dcim.interface"},
                           ["address", "role", "assigned_object_id"])
    sites = {d["name"]: _name(d.get("site")) or "" for d in devices if d.get("name")}
    held = {}
    for one in addresses:
        held.setdefault(one.get("assigned_object_id"), []).append(
            (one["address"], "loopback" if _role(one.get("role")) == "loopback" else ""))
    ports, links = [], []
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
        for far in port.get("connected_endpoints") or ():
            there = _name(far.get("device"))
            if there and far.get("name"):
                links.append((device, port["name"], there, far["name"], circuit))
    return from_source(sites, ports, links)
