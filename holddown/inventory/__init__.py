"""Inventory: facts about routers from a source of truth.

The rules need two facts per router that are not in a change itself: whether the router is
production, and which of its interfaces carry management access. Without an inventory both
come from the policy file and from each adapter's own assumption. With one, Holddown asks
the source of truth: NetBox through its REST API, or through its MCP server where the
policy names a `command` to start it next to the upstream, and Nautobot through its
GraphQL API.

    inventory:
      source: netbox
      env_file: ~/.config/holddown/inventory.env   # NETBOX_URL=..., NETBOX_TOKEN=...
      refresh_minutes: 5

The agent never talks to the source. Give Holddown a read-only token: whoever can write to
the source of truth decides what Holddown treats as production.

A source module supplies `async fetch(client, settings, environment) -> {router: Facts}`,
where `client` is the MCP session to its server, or None for a source asked directly: one
with DIRECT set, or whose `direct(settings)` says so (NetBox without a `command`).
"""
import os
import time
from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path

NAMES = ("netbox", "nautobot")


@dataclass(frozen=True)
class Facts:
    label: str                    # "production", or what the source calls the environment
    mgmt: tuple = ()              # names of the management interfaces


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

    def stale(self, now=None):
        return (now or time.time()) - self.fetched_at >= self.ttl

    def label(self, router):
        """A router the inventory does not know, or any router while the inventory cannot
        be read, is production: the stricter rules apply when in doubt."""
        known = self.facts.get(router)
        return known.label if known else "production"

    def mgmt(self, router):
        known = self.facts.get(router)
        return known.mgmt if known and known.mgmt else None

    async def refresh(self, client, now=None):
        """Fetch the facts again. On failure every router becomes production, whatever it
        was: one that was moved to production while the source was unreachable must not
        stay lab. The management interfaces last read are kept, since forgetting them
        would lift a protection."""
        self.fetched_at = now or time.time()
        try:
            self.facts = await self.source.fetch(client, self.settings, self.environment())
            self.error = ""
        except Exception as error:  # noqa: BLE001  any failure means "unknown", never "lab"
            self.facts = {name: Facts("production", known.mgmt)
                          for name, known in self.facts.items()}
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
            for line in Path(path).expanduser().read_text().splitlines():
                key, sep, value = line.strip().partition("=")
                if sep and key and not key.startswith("#"):
                    extra[key.strip()] = value.strip().strip("'\"")
        return {**os.environ, **extra}


def load(settings):
    return Inventory(dict(settings)) if settings else None


def production(value):
    """The label for an environment name from a source: "production" for anything that
    says so, else the name itself."""
    text = str(value or "").strip().lower()
    return "production" if text in ("", "production", "prod") else text
