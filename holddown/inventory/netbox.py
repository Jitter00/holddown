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
