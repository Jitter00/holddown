# Inventory: device facts from a source of truth

Two facts decide how a change is judged and are not in the change itself: whether the router
is production, and which of its interfaces carry management access. By default the first
comes from the `devices` list of the policy file and the second is each adapter's assumption
(`fxp0`, `mgmt0`, the lab's `Ethernet0/0` or `GigabitEthernet1`, any `MgmtEth` port).

With an `inventory` section in the policy, Holddown reads both from a source of truth instead:
NetBox or Nautobot.

## Start with NetBox

For somebody who has NetBox and has just installed Holddown. NetBox does not tell Holddown
how to reach a router, only how to judge a change on it, so there are two lists, and a
router has to have **the same name in both**:

| What | Where it comes from |
|---|---|
| a router's address and login | `devices.json`, which the MCP server behind Holddown reads; it is not made from NetBox |
| whether it is production, and its management interfaces | NetBox |
| sites, addresses and links, for the impact analysis | NetBox, or `topology.yaml` |
| its platform | the policy: `adapter`, or `platform` for each router |

The files below are in `~/.config/holddown/`; on a bastion they are in `/etc/holddown/`
([Reference deployment](deployment.md)).

1. **In NetBox,** give each device the tag `env:production` or `env:lab` (the tag's name,
   not its slug), and set `mgmt_only` on its management interfaces. The impact analysis also
   needs sites, addresses on the interfaces, cables that are `connected` and circuits that
   are `active`. Make a read-only token that can view
   [these object types](impact-analysis.md#the-topology-from-netbox-or-nautobot).
2. **Write the starter files.** `--lab` is not needed, since the labels come from NetBox:

       holddown init --adapter <adapter>

3. **List the routers in `devices.json`,** in the format your MCP server reads. For
   multivendor-netconf-mcp, a device that NetBox calls `edge1`:

       {"edge1": {"host": "192.0.2.11", "platform": "junos", "username": "holddown"}}

   The other servers are on their [platform's page](platforms/README.md). `init` prints
   where the file goes; for the `junos` adapter it is `~/devices.json`.
4. **Put the token in `inventory.env`,** and run `chmod 600` on it:

       NETBOX_URL=https://netbox.example.net
       NETBOX_TOKEN=...

5. **Edit `policy.yaml`.** Add the `inventory` section, and change the `topology` section
   that is there:

       inventory:
         source: netbox
         env_file: ~/.config/holddown/inventory.env

       topology:
         source: inventory
         file: topology.yaml     # optional: what NetBox does not hold

   The `devices` list is then not used for labels. Keep it where it gives each router its
   `platform` ([more than one kind of router](platforms/README.md#routers-of-more-than-one-kind-behind-one-server));
   an `env` in it is ignored.
6. **Add an approver:**

       ssh-keygen -t ed25519 -f ~/.ssh/holddown_approver -C "holddown approvals"
       holddown allow-signer <name> ~/.ssh/holddown_approver.pub

7. **Register the proxy and check what it read.** Run the first command, start an agent
   session, then run the second:

       claude mcp add <name> -- holddown proxy
       holddown log

   `inventory-loaded` says how many routers were read, and `topology-loaded` how many
   routers and links. `inventory-unavailable` and `topology-unavailable` say why a read
   failed.

**To start with some of the devices,** give those a tag of their own in NetBox and name its
slug in the `inventory` section:

    only: {tag: holddown}

`only` limits what is read from NetBox, and not which routers the agent can reach. A router
that is in `devices.json` and left out here can still be changed, as a production router. To
keep the agent away from a router, leave it out of `devices.json`. More is under
[Reading a part of a large source](#reading-a-part-of-a-large-source).

**What goes wrong most easily:**

- **A name that differs** between the two lists. The router is production and its management
  interfaces are the adapter's assumption; no message says that NetBox does not know it.
- **A label that is neither production nor lab.** Only `env:production`, `env:prod` and no
  tag at all (or two that differ) are production. Every other, such as `env:staging`, is
  treated as lab: its changes need no dry run and no approval.
- **NetBox cannot be read.** Every router is production until it can.

The `writes` and `journal` sections further down are optional. They write to NetBox with
tokens of their own, and can wait until this works.

## Example policies

Complete policies, without the optional sections that `holddown init` writes as comments.

**NetBox, routers of one kind.** Junos through multivendor-netconf-mcp, and only the devices
with the tag `holddown`:

```yaml
upstream:
  adapter: junos_netconf
  command: uvx
  args: [--from, "multivendor-netconf-mcp==0.6.0", multivendor-netconf-mcp, -f, ~/.config/holddown/devices.json]

inventory:
  source: netbox
  env_file: ~/.config/holddown/inventory.env   # NETBOX_URL=... and NETBOX_TOKEN=...
  only: {tag: holddown}                        # leave out to read every device

topology:
  source: inventory

tools:
  hidden: []
  read: [get_router_list, get_config, get_facts]
  command: [execute_command, execute_command_batch]
  commit: load_and_commit_config
  confirm: confirm_commit

commands:
  allow_prefixes: [show]

production:
  deny_findings: [lockout]        # never allowed
  allow_findings: [description]   # allowed without approval

approvals:
  ttl_minutes: 15
```

**Nautobot, routers of more than one kind.** Each router has its platform in the policy, and
its label comes from Nautobot:

```yaml
upstream:
  server: netconf_mcp
  command: uvx
  args: [--from, "multivendor-netconf-mcp==0.6.0", multivendor-netconf-mcp, -f, ~/.config/holddown/devices.json]

devices:                          # the platform only: an `env` here is ignored
  edge1: {platform: junos}
  edge2: {platform: iosxe}

inventory:
  source: nautobot
  env_file: ~/.config/holddown/inventory.env   # NAUTOBOT_URL=... and NAUTOBOT_TOKEN=...
  only: {site: [Amsterdam, London]}            # `site` is the location on Nautobot

topology:
  source: inventory

tools:
  hidden: []
  read: [get_router_list, get_config, get_facts]
  command: [execute_command, execute_command_batch]
  commit: load_and_commit_config
  confirm: confirm_commit

commands:
  allow_prefixes: [show]

production:
  deny_findings: [lockout]
  allow_findings: [description]

approvals:
  ttl_minutes: 15
```

## The inventory section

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
- **Any label other than `production` or `prod` is treated as lab**, `env:staging` too: the
  rules for production routers do not apply to it.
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
- **It does not limit what the agent can reach.** That is the device list of the MCP server
  behind Holddown.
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
Here Holddown only sets a cable from planned to connected and a circuit from planned to
active. Something else on the link (offline, decommissioning) refuses the set
(`not-planned`). What else Holddown can write is in the sections below; everything that is
not named there (devices, tags, `mgmt_only`) is never written.

**A person always approves it**, also when every router of the set is a lab router: a
connected link is one that Holddown counts as another path when it judges later changes.

**It is read again** before the commit and just before each write. When the status or the
ends are others by then, the commit is refused (`inventory-changed`), or, after the confirm,
that object is not written.

**A write that fails** changes nothing about the change, which is confirmed. The agent and a
person are told (`source-write-failed`), since the network and the record then differ, and
it is not tried again. `holddown log` has every write (`source-written`), with the change
set, the request and the approver.

The token's rights are under "What the token may do" below.

- **Hold the set to a check that shows the link works** (`established`, `reachable`).
  Holddown does not work out by itself whether the link came up: without a check, "live"
  means that the change was confirmed.
- **The impact analysis does not count a planned link**, also not in the set that brings it
  up. Its ports are shown as edge ports there.
- **A proxy that is stopped between the confirm and the write** has the write on disk, in
  its state folder. The next proxy with the same policy finishes it, and so does `holddown
  sweep`.

## A new link, BGP peer, VLAN or customer

With pools in the `writes` section, the agent can reserve what a new link needs before it
writes the configuration:

    writes:                                          # `source` and `env_file` as above
      reserve:
        prefixes:
          p2p: {from: 10.0.0.0/16, length: 31}       # and `vrf`, on Nautobot `namespace`
          customers: {from: 203.0.113.0/24, length: 29}
        vlans:
          access: {group: access}                    # NetBox: the VLAN group's slug
        hold_hours: 24                               # how long an unused one is held
        most: 10                                     # reservations one agent may hold

The agent then has two more tools:

    holddown_free(pool="p2p")                        # a look; nothing is held
    holddown_reserve(pool="p2p", ends=["srl1:ethernet-1/4", "srl3:ethernet-1/3"], cable=true)
    holddown_reserve(pool="customers", vlans="access", name="CUST-A", vrf="CUST-A")

It names a pool and what it is for, and never a prefix, an address or a VLAN id. NetBox or
Nautobot picks the next free one, so two agents that ask at once get different ones.
Holddown passes over a prefix that has an address in it, which NetBox would hand out.

| Object | Reserved as | After the confirm |
|---|---|---|
| prefix, addresses, VLAN | `reserved`; an address is on no interface yet | `active`, the address on its interface |
| cable (`cable: true`) | `planned` | `connected` |
| VRF | not made yet: a VRF has no status in either tool | made; on Nautobot the prefix is assigned to it |

The agent uses these in the configuration and gives the id to the change set:

    holddown_change_set(changes=[...], reservation="1a2b3c4d", established=[...])

- **One approval** covers the routers' changes, the reservation and what is written after the
  confirm. A person always gives it, also for a set of lab routers only.
- **Holddown compares the diffs with the reservation** and tells the approver what differs: a
  reserved address or VLAN that a router's diff does not have, another length, an address of
  a pool that is not reserved for this set. It is told and not refused, since an address can
  be in a diff in a form Holddown does not read.
- **It is given back** (deleted) when the set is denied or rolled back, when `hold_hours`
  pass without a commit, or when the agent asks with `give_back`. If the proxy is gone,
  `holddown sweep` does it. An object that somebody changed meanwhile is left, and people
  are told (`reservation-kept`).
- **A set that ends split**, confirmed on one router and rolled back on another, leaves the
  reservation as it is, and `reservation-kept` asks a person to sort it out.
- **On NetBox a customer's prefix is not moved into the new VRF.** NetBox shows a range as
  free again in its pool once its prefix has moved to a VRF, and would hand it out twice.

Refusals: `no-such-reservation`, `reservation-used`, `too-many-reservations`, `not-planned`
(no such interface, a management interface, a cable there already), `source-unavailable`.

## Taking something out of service

The routers come first. The set that takes the configuration away names the links, each by
one end, or VLANs:

    holddown_change_set(changes=[...], retires=["srl1:ethernet-1/3", "vlan:access:300"])

Before the confirm Holddown reads the routers at both ends, those it guards. The confirm is
refused (`state-not-reached`) while one of them has an IGP neighbour on the link, or has one
of the link's addresses or the VLAN in its running configuration. What cannot be read counts
as in use. After the confirm the cable becomes `decommissioning`, a circuit the same or
`deprovisioning`, and the addresses, the VLAN and a prefix with nothing else in it
`deprecated`.

**Deleting them is a second change** with an approval of its own, and changes no router:

    holddown_change_record(remove=["srl1:ethernet-1/3"], reason="...")

It is refused (`not-planned`) until `remove_after_days` (default 30) after the last change
of any of these objects in the source of truth, and while a router still uses them
(`still-in-use`). A circuit is never deleted. `retire` in place of `remove` marks a link
that no router uses any more, with no change set.

## When the record is wrong

    holddown_compare_record(routers=["srl1", "srl3"])

compares routers with their record and writes nothing: LLDP or CDP neighbours against the
cables, the addresses and descriptions of the running configuration against the interfaces,
and IGP neighbours against the topology. LLDP is read on every platform, and CDP too on IOS,
IOS XE, IOS XR and NX-OS, for the ports where LLDP shows nothing. Where neither is on, the
report says that the neighbours were not read. A Junos neighbour sends a number and the
description of its port by default, so only the device is compared; with `set protocols lldp
port-id-subtype interface-name` on it, the port is compared too. Management interfaces are
left out. Each difference that can be corrected has an id, which the agent gives to

    holddown_change_record(correct=["srl1/5e0f1a2b"], reason="...")

Holddown reads the routers again, so it does not depend on the agent's word: a difference
that is gone is refused (`no-such-difference`). It works out the correction itself, and a
person approves it with what the routers showed under it. A cable is corrected only when the
routers at both ends say the same, and what Holddown cannot place is refused
(`cannot-correct`).

- **Which side is right is for a person to say.** A router that differs from its record may
  be the one that is wrong. The reply tells the agent so, and the approver decides.
- **Descriptions can go without an approval**, with `without_approval: [description]` in the
  `writes` section. Nothing else can be listed there: Holddown judges changes by the rest.

## What the token may do

| For | View | Add | Change | Delete |
|---|---|---|---|---|
| a planned link | `dcim.device`, `dcim.interface`, `dcim.cable`, `circuits.circuit`, `circuits.circuittermination` | | `dcim.cable`, `circuits.circuit` | |
| reservations, besides | `ipam.prefix`, `ipam.ipaddress`, `ipam.vlan`, `ipam.vlangroup`, `ipam.vrf` | `dcim.cable`, `ipam.prefix`, `ipam.ipaddress`, `ipam.vlan`, `ipam.vrf` | `ipam.prefix`, `ipam.ipaddress`, `ipam.vlan` | `dcim.cable`, `ipam.prefix`, `ipam.ipaddress`, `ipam.vlan` |
| out of service and corrections, besides | the same | `dcim.cable`, `ipam.ipaddress` | the same, and `dcim.interface` for descriptions | the same |

Nautobot needs more: view `dcim.frontport`, `dcim.rearport`, `extras.status` and
`ipam.namespace`; for reservations and corrections add `ipam.ipaddresstointerface`, and
`ipam.vrfprefixassignment` for a VRF.

Use a token of its own, not the inventory's or the journal's. Neither tool can limit a token
to one field, so this one could change more than Holddown does: keep its file as safe as the
approvers' keys, where no agent can read it. Give it only the rows you use.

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
