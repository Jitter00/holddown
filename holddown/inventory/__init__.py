"""Inventory: facts about routers from a source of truth.

The rules need a fact per router that is not in a change itself: which of its interfaces
carry management access. Without an inventory each adapter has its own assumption. With one,
Holddown asks the source of truth: NetBox through its REST API, or through its MCP server where the
policy names a `command` to start it next to the upstream, and Nautobot through its
GraphQL API.

It also reads what the source says each router's platform is. The policy says which rules
read a router's changes, and stays the one that does: where the source names another
platform, the router is not changed until a person has made the two agree
(policy.platform_mismatch).

    inventory:
      source: netbox               # NETBOX_URL and NETBOX_TOKEN come from the environment
      env_file: /path/to/file      # optional: KEY=VALUE lines that hold them instead
      refresh_minutes: 5
      only: {site: [ams, lon]}     # optional: read these devices only (site, tag, tenant)
      max_objects: 20000           # optional: the most objects of a type that are read

It is read again after `refresh_minutes`, and at every dry run and commit.

The agent never talks to the source. Give Holddown a read-only token: whoever can write to
the source of truth decides which interfaces Holddown protects.

A source module supplies `async fetch(client, settings, environment) -> {router: Facts}`,
where `client` is the MCP session to its server, or None for a source asked directly: one
with DIRECT set, or whose `direct(settings)` says so (NetBox without a `command`).
"""
import asyncio
import os
import time
from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path

NAMES = ("netbox", "nautobot")
# What `only` can name. NetBox ignores a filter it does not know, so a misspelt one would
# read everything: it is refused here.
SCOPES = ("site", "tag", "tenant")
MAX_OBJECTS = 20000


@dataclass(frozen=True)
class Facts:
    mgmt: tuple = ()              # names of the management interfaces
    # The router's platform as the source gives it, in Holddown's name for it, and what in
    # the source says so. Empty where it gives none that Holddown knows for certain.
    platform: str = ""
    said: str = ""


@dataclass
class Inventory:
    settings: dict
    facts: dict = field(default_factory=dict)      # router name -> Facts
    fetched_at: float = 0.0
    error: str = ""               # why the last fetch failed, or ""
    # The topology, where the policy's `topology` has `source: inventory`: read with the
    # facts, with what its file adds (`topology_extra`). A failed read keeps the last one.
    wants_topology: bool = False
    topology_extra: dict = field(default_factory=dict)
    topology: object = None
    topology_error: str = ""
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)    # one read at a time
    left_out: tuple = ()          # links the source records that are not in service, and why

    @property
    def source(self):
        name = self.settings.get("source")
        if name not in NAMES:
            raise SystemExit(f"holddown: unknown inventory source '{name}' "
                             f"(known: {', '.join(NAMES)})")
        return import_module(f"{__name__}.{name}")

    @property
    def ttl(self):
        return 60 * float(self.settings.get("refresh_minutes", 5))

    @property
    def direct(self):
        """Whether the source is asked directly, with no MCP server in between."""
        decides = getattr(self.source, "direct", None)
        if callable(decides):
            return bool(decides(self.settings))
        return bool(getattr(self.source, "DIRECT", False))

    def stale(self, now=None, since=None):
        """Whether it is due to be read again: after `refresh_minutes`, or where the last
        read began before `since`, when a call came in that is judged on what the source
        says now."""
        if since is not None and self.fetched_at < since:
            return True
        return (now or time.time()) - self.fetched_at >= self.ttl

    def mgmt(self, router):
        known = self.facts.get(router)
        return known.mgmt if known and known.mgmt else None

    def platform(self, router):
        """(platform, what in the source says so) of a router, or None where the source
        gives it none that Holddown knows for certain, or does not have the router."""
        known = self.facts.get(router)
        return (known.platform, known.said) if known and known.platform else None

    async def refresh(self, client, now=None):
        """Fetch the facts again. On failure the management interfaces last read are kept,
        since forgetting them would lift a protection."""
        self.fetched_at = now or time.time()
        try:
            self.facts = await self.source.fetch(client, self.settings, self.environment())
            self.error = ""
        except Exception as error:  # noqa: BLE001  whatever it was, the facts stay
            self.error = f"{type(error).__name__}: {error}"
        if self.wants_topology:
            await self.refresh_topology(client)
        return not self.error

    async def refresh_topology(self, client):
        """Read the links, sites and addresses again. On failure the topology last read
        stays: an older topology says "not determined" where it lacks something, it does
        not lift a rule."""
        from .. import topology
        try:
            raw = await self.source.topology(client, self.settings, self.environment())
            self.topology = topology.parse(topology.merge(raw, self.topology_extra))
            self.left_out = tuple(raw.get("left_out") or ())
            self.topology_error = ""
        except Exception as error:  # noqa: BLE001
            self.topology_error = f"{type(error).__name__}: {error}"

    def environment(self):
        """The environment for the source's MCP server: ours, the policy's `env`, and the
        lines of `env_file` (KEY=VALUE), which is where its token belongs."""
        extra = {k: str(v) for k, v in (self.settings.get("env") or {}).items()}
        path = self.settings.get("env_file")
        if path:
            extra.update(read_env(path))
        return {**os.environ, **extra}


def read_env(path):
    """The KEY=VALUE lines of a settings file."""
    found = {}
    for line in Path(path).expanduser().read_text().splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key and not key.startswith("#"):
            found[key.strip()] = value.strip().strip("'\"")
    return found


def scope(settings):
    """{what: [names]} of the policy's `only`: the devices that are read."""
    return {name: [str(one) for one in (value if isinstance(value, list) else [value])]
            for name, value in (settings.get("only") or {}).items()}


def most(settings):
    return settings.get("max_objects", MAX_OBJECTS)


def platforms(settings, rows):
    """{device: (platform, what in the source says so)} of [(device, the source's names for
    its platform, its vendor)], read as `holddown init` reads them, with the policy's own
    `platforms` words. A device whose platform is not known for certain is not in it, and
    neither is a name that devices of two platforms share."""
    from ..discover import Device, overrides, platform_of
    own, found = overrides(settings.get("platforms")), {}
    for name, names, vendor in rows:
        found.setdefault(name, []).append(
            platform_of(Device(name, "", tuple(names), vendor or ""), own))
    return {name: said[0] for name, said in found.items()
            if said[0][0] and len({platform for platform, _ in said}) == 1}


def load(settings):
    if not settings:
        return None
    only, limit = settings.get("only"), most(settings)
    if only is not None and (not isinstance(only, dict) or not only or any(
            name not in SCOPES or value in (None, "", []) for name, value in only.items())):
        raise SystemExit(f"holddown: inventory: only: a mapping with one or more of "
                         f"{', '.join(SCOPES)}, each with a name or a list of names")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise SystemExit("holddown: inventory: max_objects is a whole number above 0")
    words = settings.get("platforms")
    if words is not None:
        from ..discover import overrides
        if not isinstance(words, dict):
            raise SystemExit("holddown: inventory: platforms: a mapping from a platform's "
                             "name in the source to Holddown's, for example {cat9k: iosxe}")
        overrides(words)
    return Inventory(dict(settings))


def is_lab(value):
    """Whether a label of an older policy says that a router is not production."""
    text = str(value or "").strip().lower()
    return text not in ("", "production", "prod")
