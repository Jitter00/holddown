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

## A planned link that goes live

With a `writes` section in the policy, Holddown can finish the record of a new link. The
cable is in NetBox or Nautobot as `planned`; the agent makes the change set that brings it
up and names one end of it:

    writes:
      source: netbox                           # default: the inventory's source
      env_file: ~/.config/holddown/writes.env  # NETBOX_URL=... and NETBOX_TOKEN=...

    holddown_change_set(changes=[...], brings_up=["srl1:ethernet-1/1"], established=[...])

Holddown follows the cable from there and finds everything on the way that is `planned`:
cables, also behind patch panels, and circuits. The approver is shown each write under the
diffs, and the signature is over it:

    == after the confirm, in the source of truth ==
    cable #12 (srl1:ethernet-1/1 - srl2:ethernet-1/1): status planned -> connected

**When it is written.** Once every router of the set is confirmed, and not before. A set that
is rolled back, denied or left unconfirmed writes nothing, and the link stays planned.

**What the agent cannot do.** It names a link, and never an object, a field or a value.
Holddown only ever sets a cable from planned to connected and a circuit from planned to
active. Something else on the link (offline, decommissioning) refuses the set
(`not-planned`). Names, tags, `mgmt_only`, addresses and everything else are never written.

**A person always approves it**, also when every router of the set is a lab router: a
connected link is one that Holddown counts as another path when it judges later changes.

**It is read again** before the commit and just before each write. When the status or the
ends are others by then, the commit is refused (`inventory-changed`), or, after the confirm,
that object is not written.

**A write that fails** changes nothing about the change, which is confirmed. The agent and a
person are told (`source-write-failed`), since the network and the record then differ, and
it is not tried again. `holddown log` has every write (`source-written`), with the change
set, the request and the approver.

| Source | The token may |
|---|---|
| `netbox` | view `dcim.device`, `dcim.interface`, `dcim.cable`, `circuits.circuit`, `circuits.circuittermination`; change `dcim.cable`, `circuits.circuit` |
| `nautobot` | the same, and view `dcim.frontport`, `dcim.rearport`, `extras.status` |

Use a token of its own, not the inventory's or the journal's. Neither tool can limit a token
to one field, so this one could change more of a cable than Holddown does: keep its file as
safe as the approvers' keys, where no agent can read it.

- **Hold the set to a check that shows the link works** (`established`, `reachable`).
  Holddown does not work out by itself whether the link came up: without a check, "live"
  means that the change was confirmed.
- **The impact analysis does not count a planned link**, also not in the set that brings it
  up. Its ports are shown as edge ports there.
- **A proxy that is stopped between the confirm and the write** leaves the link planned.
  Nothing tells of that. It errs on the safe side: the link is not counted as a path.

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
