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
