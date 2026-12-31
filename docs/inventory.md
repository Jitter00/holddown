# Inventory: device facts from a source of truth

One fact decides how a change is judged and is not in the change itself: which of the
router's interfaces carry management access. By default that is each adapter's assumption
(`fxp0`, `mgmt0`, the lab's `Ethernet0/0` or `GigabitEthernet1`, any `MgmtEth` port).

With an `inventory` section in the policy, Holddown reads it from a source of truth instead,
NetBox or Nautobot, and can read the topology for the impact analysis there too.

## Start with NetBox

For somebody who has NetBox and has just installed Holddown. Nautobot goes the same way.
`holddown init` reads the routers from it and writes the files for them; the logins are the
one thing you add yourself. If you have neither, see
[Without a source of truth](#without-a-source-of-truth).

| What | Where it comes from |
|---|---|
| a router's name, address and platform | NetBox, when you run `holddown init`; kept in `devices.json` and the policy |
| its login | you, in `devices.json`, which the MCP servers behind Holddown read |
| its management interfaces | NetBox, read again at every dry run and commit |
| whether its platform is still the one in the policy | the same |
| sites, addresses and links, for the impact analysis | the same |

Give the network a name, here `ams`. Its files are in `~/.config/holddown/networks/ams/`; on
a bastion they are in `/etc/holddown/networks/ams/`
([More than one network](deployment.md#more-than-one-network)):

    policy.yaml       one, whatever the vendors
    devices.json      every router, its address and login
    topology.yaml     what NetBox does not hold

1. **In NetBox,** give each device a platform and a primary address, and set `mgmt_only` on its
   management interfaces. The impact analysis also needs sites, addresses on the
   interfaces, cables that are `connected` and circuits that are `active`. Make a read-only
   token that can view
   [these object types](impact-analysis.md#the-topology-from-netbox-or-nautobot), and
   `dcim.platform`, `dcim.manufacturer` and `dcim.devicetype`.
2. **Set the address and the token** in your shell:

       export NETBOX_URL=https://netbox.example.net
       export NETBOX_TOKEN=...

   For Nautobot these are `NAUTOBOT_URL` and `NAUTOBOT_TOKEN`, and `--sot nautobot` below. The
   proxy reads the same variables later, so start your MCP client where they are set too.
   (`sudo` and SSH do not pass them on. On a bastion, put the two lines in a file that only the
   `holddown` user can read, and name it as `env_file` in the policy's `inventory` section.)
3. **Have the files written:**

       holddown init --network ams --sot netbox --only site=ams

   It shows each router with its platform and what says so, the devices it leaves out and
   why, and the files, and writes them after a `yes`. `--only` takes a `site`, a `tag` or a
   `tenant` by its slug; without it every device is read. The MCP servers follow from the
   platforms, and one proxy guards them all.
4. **Check the logins** in `devices.json`. `init` leaves `username` and `password_env`
   empty, and then **the login is by your SSH key**. For a router that takes a password, fill in
   both, `password_env` with the name of an environment variable and not the password:

       "ios1": {"host": "192.0.2.6", "platform": "ios", "username": "holddown", "password_env": "IOS_PASSWORD"}

   SR Linux always needs both. [Logins](platforms/README.md#logins) has every case.
5. **Look through `policy.yaml`:** which changes need no approval, and who is told.
6. **Add an approver:**

       ssh-keygen -t ed25519 -f ~/.ssh/holddown_approver -C "holddown approvals"
       holddown allow-signer <name> ~/.ssh/holddown_approver.pub

7. **Register the proxy and check what it read.** Run the first command, start an agent
   session, then run the second:

       claude mcp add ams -- holddown proxy --network ams
       holddown log

   `inventory-loaded` says how many routers were read, and `topology-loaded` how many
   routers and links. `inventory-unavailable` and `topology-unavailable` say why a read
   failed, and `upstream-unavailable` which MCP server did not start.

**How the platform is found.** Holddown does not guess, because the platform decides how a
router's diff is read. It goes by the device's platform (on Nautobot by the network driver
first), in its usual spellings: `cisco_xe`, `ios-xe`, `juniper_junos`, `nx-os` and the like
([the list](platforms/README.md#platforms-from-an-inventory)). For a name of your own, say
what it is: `--platform cat9k=iosxe`. Without a platform the vendor is enough for Juniper and
Arista only, since Cisco and Nokia have several. A device that is not `active`, has no
primary address, or shares its name with another is left out too.

**When NetBox changes,** run `holddown init --network ams` again; the policy says
which source to read. It shows new routers and
changed addresses and platforms, and writes them after a `yes`; logins, comments and the rest
of the policy stay. Until then a new router has no platform, and its changes are refused
(`unknown-platform`). A router whose platform NetBox now gives as another is not changed
either (`platform-mismatch`, [below](#when-the-source-names-another-platform)). A router that
is gone from NetBox is listed and not removed.

**To start with some of the devices,** give those a tag of their own in NetBox:
`--only tag=holddown`. It is kept in the policy:

    only: {tag: holddown}

An agent reaches the routers under `devices` in the policy and no others. `only` decides which
ones `init` puts there; taking a router away later is an edit of the policy. More is under
[Reading a part of a large source](#reading-a-part-of-a-large-source).

**What goes wrong most easily:**

- **A router renamed** in NetBox, so that the names differ. Its management interfaces are then
  the adapter's assumption; no message says that NetBox does not know it. Running `init` again
  shows it as one that is gone and one that is new.
- **NetBox cannot be read.** What was read last stays in use; before a first read, the
  management interfaces are the adapter's assumption.

The `writes` and `journal` sections further down are optional. They write to NetBox with
tokens of their own, and can wait until this works.

## Without a source of truth

Holddown does not need one. You list the routers yourself, and `init` works out the rest from
their platforms.

1. **List the routers** in `~/.config/holddown/networks/lab/devices.json`, whatever their
   vendors:

       {
         "xe1":  {"host": "192.0.2.2", "platform": "iosxe", "username": "", "password_env": ""},
         "ios1": {"host": "192.0.2.6", "platform": "ios", "username": "holddown",
                  "password_env": "IOS_PASSWORD"}
       }

   `platform` is `iosxe`, `iosxr`, `junos`, `eos`, `ios`, `nxos` or `srlinux`. With an empty
   login your SSH key is used ([Logins](platforms/README.md#logins)).
2. **Have the policy written:**

       holddown init --network lab

   It shows what it found and writes after a `yes`: one policy, with the MCP servers that these
   routers need, and the command that registers the proxy.
3. **Describe the network** in `topology.yaml`, where `init` has put the routers: their sites
   and addresses, and the links. Until then Holddown says "impact not determined" for a
   change instead of what it cuts off.

**To add a router,** put it in `devices.json` and run `init` again. Everything you wrote stays.

The approvals, dry runs and timed commits are the same as with an inventory. What you miss is
that nothing updates these files when the network changes, and that the management
interfaces are each adapter's assumption (`fxp0`, `mgmt0` and the like). `reserve`, `writes` and
`journal` need NetBox or Nautobot. To move to one of those later, start a new network with
`--sot`; a copy of `devices.json` in its folder keeps the logins.

## Example policies

Complete policies, without the optional sections that `holddown init` writes as comments.

**NetBox, routers of one kind.** Junos through multivendor-netconf-mcp, and only the devices
with the tag `holddown`:

```yaml
upstream:
  adapter: junos_netconf
  command: uvx
  args: [--from, "multivendor-netconf-mcp==0.8.0", multivendor-netconf-mcp, -f, ~/.config/holddown/devices.json]

inventory:
  source: netbox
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

commits:
  deny_findings: [lockout]        # never allowed
  allow_findings: [description]   # allowed without approval

approvals:
  ttl_minutes: 15
```

**Nautobot, routers of more than one kind.** Each router has its platform in the policy:

```yaml
upstream:
  server: netconf_mcp
  command: uvx
  args: [--from, "multivendor-netconf-mcp==0.8.0", multivendor-netconf-mcp, -f, ~/.config/holddown/devices.json]

devices:
  edge1: {platform: junos}
  edge2: {platform: iosxe}

inventory:
  source: nautobot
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

commits:
  deny_findings: [lockout]
  allow_findings: [description]

approvals:
  ttl_minutes: 15
```

## The inventory section

NetBox is read directly, through its REST API:

    inventory:
      source: netbox
      refresh_minutes: 5

A token that starts with `nbt_` (a v2 token) is sent as `Bearer`, any other as `Token`;
`NETBOX_VERIFY_SSL=false` accepts a self-signed certificate. To go through NetBox Labs'
MCP server instead, name the command that starts it: Holddown starts it next to the
upstream, and the same `env_file` serves it.

    inventory:
      source: netbox
      command: uvx
      args: [netbox-mcp-server]

| Source | Read through | Management interfaces |
|---|---|---|
| `netbox` | its REST API, or [netbox-mcp-server](https://github.com/netboxlabs/netbox-mcp-server) (read-only) with a `command` | interfaces with `mgmt_only` set |
| `nautobot` | its GraphQL API | the same flag |

Nautobot's own MCP server speaks HTTP only and is installed from a private package index, so
that source needs no `command`; its `env_file` holds `NAUTOBOT_URL` and `NAUTOBOT_TOKEN`:

    inventory:
      source: nautobot

- **It is read again at every dry run and commit**, and otherwise when `refresh_minutes` have
  passed. A change is judged on a read that began after the call came in, and the call
  waits for it.
- **A commit that would now be judged otherwise is refused** (`inventory-changed`): the
  impact analysis came out differently, or the router's management interfaces are others. The answer says what changed. Nothing is
  committed, an approval already given is void, and the change starts again with its dry
  run. What moved in the source without touching the change makes no difference.
- **If the inventory cannot be read, the management interfaces last read are kept**, because
  forgetting them would lift a protection. The audit log records `inventory-loaded` and
  `inventory-unavailable`.
- **Named management interfaces replace the assumption** in the three Cisco adapters. On Junos
  and SR Linux they are added to `fxp0` and `mgmt0`.
- **The agent cannot reach the inventory's server.** The proxy lists and forwards the
  upstream's tools only.
- **Give it a read-only token, in a file only the proxy's user can read.** Whoever can write
  to the source of truth decides which interfaces Holddown protects, so the agent must not
  be able to.

### When the source names another platform

The platform decides which rules read a router's changes, and it comes from the policy:
somebody who can write to NetBox cannot choose the rules. NetBox is asked all the same, with
the management interfaces, and a router that it gives another platform than the policy does
is not changed until a person has made the two agree:

- **A dry run or a commit on that router is refused** (`platform-mismatch`), by itself or as
  a member of a change set. The answer names both platforms and what in the source says so:
  `says xe1 is ios (platform cisco_ios), and Holddown's policy says iosxe`.
- **Commands still run**, by the policy's rules, and so does the confirm of a change that
  was committed before the two differed: refusing it would only roll that change back.
- **To make them agree**, correct the record in the source; or run `holddown init --network
  NAME` again, which shows the router as `was iosxe` and writes the new platform after a
  `yes`. Where the source's name is known to mean another platform, say so in the policy's
  `inventory` section, as `--platform` does: `platforms: {cisco_ios: iosxe}`.
- **What says nothing refuses nothing**: a device without a platform, a platform name that
  Holddown does not know, two devices of one name with different platforms, and a router
  that the source does not have or that `only` leaves out.
- **`inventory-loaded` in the audit log lists these routers** (`platform_mismatch`) at
  every read, so `holddown log` shows them before an agent meets the refusal.

This compares the source with the policy. Neither is the router's own word for what it is:
a record that was wrong when `init` read it is in both.

## Reading a part of a large source

Holddown reads every device, interface, address and circuit, unless the policy says less:

    inventory:
      source: netbox
      only: {site: [ams, lon], tag: holddown}
      max_objects: 50000

- **`only`** names the devices to read by `site` (the location on Nautobot), `tag` and
  `tenant`: NetBox's slugs, and on Nautobot what its filters take, a name or a slug.
  Several names under one of them mean any of them; two of them mean both. Of the rest,
  only what belongs to those devices is read. A name the source does not know is an error,
  and so is anything else under `only`.
- **A device left out is not known**: its management interfaces are the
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

**A person always approves it**, also when every finding of the set is allowed: a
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
  confirm. A person always gives it, also when every finding is allowed.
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
