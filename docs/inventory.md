# Inventory: device facts from a source of truth

Two facts decide how a change is judged and are not in the change itself: whether the router
is production, and which of its interfaces carry management access. By default the first
comes from the `devices` list of the policy file and the second is each adapter's assumption
(`fxp0`, `mgmt0`, the lab's `Ethernet0/0` or `GigabitEthernet1`, any `MgmtEth` port).

With an `inventory` section in the policy, Holddown reads both from a source of truth instead.
NetBox is read directly, through its REST API:

    inventory:
      source: netbox
      env_file: ~/.config/holddown/inventory.env    # NETBOX_URL=... and NETBOX_TOKEN=...
      refresh_minutes: 5

A token that starts with `nbt_` (a v2 token) is sent as `Bearer`, any other as `Token`;
`NETBOX_VERIFY_SSL=false` accepts a self-signed certificate. To go through NetBox Labs'
MCP server instead, name the command that starts it: Holddown starts it next to the
upstream, and the same `env_file` serves it.

    inventory:
      source: netbox
      command: uvx
      args: [netbox-mcp-server]
      env_file: ~/.config/holddown/inventory.env

| Source | Read through | Environment | Management interfaces |
|---|---|---|---|
| `netbox` | its REST API, or [netbox-mcp-server](https://github.com/netboxlabs/netbox-mcp-server) (read-only) with a `command` | a tag on the device, `env:production` or `env:lab` (`environment_tag_prefix` changes the prefix) | interfaces with `mgmt_only` set |
| `nautobot` | its GraphQL API | the same tag | the same flag |

Nautobot's own MCP server speaks HTTP only and is installed from a private package index, so
that source needs no `command`; its `env_file` holds `NAUTOBOT_URL` and `NAUTOBOT_TOKEN`:

    inventory:
      source: nautobot
      env_file: ~/.config/holddown/inventory.env

- **It is read again at every dry run and commit**, and otherwise when `refresh_minutes` have
  passed. A change is judged on a read that began after the call came in, and the call
  waits for it.
- **A commit that would now be judged otherwise is refused** (`inventory-changed`): the
  impact analysis came out differently, the router's management interfaces are others, or
  a member of a change set became production. The answer says what changed. Nothing is
  committed, an approval already given is void, and the change starts again with its dry
  run. What moved in the source without touching the change makes no difference.
- **The inventory replaces the policy's `devices` list**; the two are not merged. A router the
  inventory does not know is production. So is one with no environment tag, or with two.
- **If the inventory cannot be read, every router is production** until a later read
  succeeds. Old labels are not kept: a router moved to production while the source was down
  must not stay lab. The management interfaces last read are kept, because forgetting them
  would lift a protection. The audit log records `inventory-loaded` and
  `inventory-unavailable`.
- **Named management interfaces replace the assumption** in the three Cisco adapters. On Junos
  and SR Linux they are added to `fxp0` and `mgmt0`.
- **The agent cannot reach the inventory's server.** The proxy lists and forwards the
  upstream's tools only.
- **Give it a read-only token, in a file only the proxy's user can read.** Whoever can write
  to the source of truth decides what Holddown treats as production, so the agent must not
  be able to.

## Reading a part of a large source

Holddown reads every device, interface, address and circuit, unless the policy says less:

    inventory:
      source: netbox
      env_file: ~/.config/holddown/inventory.env
      only: {site: [ams, lon], tag: holddown}
      max_objects: 50000

- **`only`** names the devices to read by `site` (the location on Nautobot), `tag` and
  `tenant`: NetBox's slugs, and on Nautobot what its filters take, a name or a slug.
  Several names under one of them mean any of them; two of them mean both. Of the rest,
  only what belongs to those devices is read. A name the source does not know is an error,
  and so is anything else under `only`.
- **A device left out is not known**: it is production, its management interfaces are the
  adapter's assumption, and links to it are not in the topology. Name everything Holddown
  guards, and the neighbours whose links matter.
- **`max_objects`** is the most objects of one type that are read, 20000 by default. More is
  an error, as for a source that cannot be read, and never a part of the data.

## The history of changes in the source of truth

With a `journal` section in the policy, Holddown writes how each change ended to the
router's page in NetBox or Nautobot:

    journal:
      source: netbox                            # default: the inventory's source
      env_file: ~/.config/holddown/journal.env  # NETBOX_URL=... and NETBOX_TOKEN=...

It works with or without an `inventory` section. `NETBOX_VERIFY_SSL=false` (or
`NAUTOBOT_VERIFY_SSL=false`) accepts a self-signed certificate.

| Source | Where it is seen | What is made | The token may |
|---|---|---|---|
| `netbox` | the device's **Journal** tab | a journal entry: the text in `comments`, and a `kind` of success, warning or danger | view `dcim.device`, add `extras.journalentry` |
| `nautobot` | the device's **Notes** tab | a note: the text in `note` | view `dcim.device`, add `extras.note` |

An entry is written when a change is confirmed, rolled back (at its timer or before it),
committed without a timer, refused by the router at its commit, or still on the router
when it should not be. A change set makes one entry on each of its routers. It says what
happened, the change's short hash as in `holddown log`, whose agent made it, who approved it
and the agent's reason. It has no configuration and no diff, but the reason is the agent's
own text and is read by whoever can see the device.

- **Nothing of the device is changed**: not its fields, tags, cables or addresses.
- **Holddown never reads an entry back**, so what is in the journal decides nothing.
- **Use another token than the inventory's**, which stays read-only.
- **An entry that cannot be written changes nothing about the change.** The audit log says
  `journal-failed` with the reason, or `journaled`. It is not tried again.
- **The router's name has to be the device's**, and only one device may have it.
- **The agent's call waits for the entry**, at most 10 seconds for each of its two requests.
