"""Inventory: facts about routers from a source of truth, read through its MCP server.

The rules need two facts per router that are not in a change itself: whether the router is
production, and which of its interfaces carry management access. Without an inventory both
come from the policy file and from each adapter's own assumption. With one, Holddown starts
the source of truth's MCP server next to the upstream and asks it.

    inventory:
      source: netbox
      command: uvx
      args: [netbox-mcp-server]
      env_file: ~/.config/holddown/inventory.env   # NETBOX_URL=..., NETBOX_TOKEN=...
      refresh_minutes: 5

The agent never talks to this server. Give it a read-only token: whoever can write to the
source of truth decides what Holddown treats as production.

A source module supplies `async fetch(client, settings) -> {router name: Facts}`.
"""
import os
import time
from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path

NAMES = ("netbox",)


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
        """Fetch the facts again. On failure the old ones are dropped, not kept: a router
        that was moved to production while the source was unreachable must not stay lab."""
        self.fetched_at = now or time.time()
        try:
            self.facts = await self.source.fetch(client, self.settings)
            self.error = ""
        except Exception as error:  # noqa: BLE001  any failure means "unknown", never "lab"
            self.facts = {}
            self.error = f"{type(error).__name__}: {error}"
        return not self.error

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
