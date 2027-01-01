# Platforms and upstream servers

Each adapter has a page in this folder that says how a change is written for it, how
its rollback works and how the platform behaved: [srlinux](srlinux.md),
[ios](ios.md), [iosxe](iosxe.md), [iosxr](iosxr.md), [nxos](nxos.md),
[junos_netconf](junos-netconf.md), [eos](eos.md), [pyats](pyats.md). How each platform locks, dry-runs and rolls
back, and what that risks when somebody else configures the router at the same time, is in
[commit-safety](commit-safety.md).

What Holddown knows about an upstream server and the routers behind it is in
`holddown/adapters/`, in two parts. A server is the names of an MCP server's arguments and how
its replies read. A platform is one kind of router as that server shows it: how its diff is
classified into findings, which commands are never allowed, how its BGP sessions read. An
adapter is one server with one platform, and a policy for routers of one kind names it with
`upstream.adapter`.

| Adapter | Upstream server | Rollback |
|---|---|---|
| `junos` | [junos-mcp-server](https://github.com/Juniper/junos-mcp-server) | `commit confirmed`, in minutes |
| `srlinux` | `holddown-srlinux-mcp`, which comes with Holddown | `commit confirmed`, in seconds |
| `ios` | `holddown-ios-mcp`, which comes with Holddown | `configure terminal revert timer`, in minutes |
| `nxos` | `holddown-nxos-mcp`, which comes with Holddown | a job in the switch's own scheduler that restores a checkpoint, in minutes |
| `iosxe` | [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | NETCONF confirmed commit, in seconds |
| `iosxr` | [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | NETCONF confirmed commit, in seconds |
| `junos_netconf` (default) | [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | `commit confirmed`, in whole minutes given as seconds |
| `eos` | [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | a job in the switch's own scheduler that puts the saved configuration back, in seconds |
| `pyats` | [pyATS_MCP](https://github.com/automateyournetwork/pyATS_MCP) | none: read-only through Holddown, which passes its show commands and hides its configure tools ([why](pyats.md)) |

Findings have the same names in all of them, so the `commits:` section of a policy reads
the same for any vendor. A finding is a family or a kind of one (`family.kind`). A policy
that names a family takes in all of its kinds: `deny_findings: [lockout]` denies
`lockout.aaa`, and `allow_findings: [system.time]` allows NTP changes and nothing else under
`system`. A name Holddown does not know is refused when the policy is loaded.

| Family | Kinds | What it covers |
|---|---|---|
| `lockout` | `mgmt`, `aaa`, `access`, `filter`, `automation`, `protect` | the management interface and VRF; users and AAA; SSH, NETCONF, HTTP, SNMP that can write or answer anyone, and other ways in; every access list, firewall filter, zone and control-plane policy; what runs commands later (event policies, scripts, kron, aliases); on Junos, a protection put on a statement or taken off it |
| `description` | | an interface description |
| `interface` | `admin`, `address`, `l2`, `physical` | shut or enabled; IP addresses; switchports, LAGs and VLANs (`l2.vlan.add`, `l2.vlan.change`, below); MTU, speed and duplex |
| `bgp` | | BGP |
| `routing` | `static`, `igp`, `policy`, `mpls`, `instance` | static routes; OSPF, IS-IS, EIGRP and RIP; prefix lists, route maps and policies; MPLS, LDP and RSVP; routing instances |
| `system` | `time`, `logging`, `name`, `discovery`, `snmp` | NTP and the clock; syslog; host name and DNS; LLDP and CDP; SNMP that only reads (a read-only community, traps, location and contact) |
| `other` | | a line that no rule knows, which is never ignored |

SNMP is split by what it grants. A read-only community (on Junos and IOS, one that does
not say otherwise), traps, location and contact are `system.snmp`. A read-write community,
an SNMPv3 user, group or view, the clients or access list of a community, and a community
line written in a form Holddown does not read are `lockout.access`. On IOS, a community
line taken away with its access list is `lockout.access`: what is left may answer anyone.
SR Linux answers SNMP reads only, so all of its SNMP is `system.snmp`. EOS is configured
through OpenConfig, which has no SNMP, so there it is `other`.

A VLAN is `interface.l2.vlan.add` or `interface.l2.vlan.change`; a policy that names
`interface.l2` or `interface` takes in both.

- **`add`** is what only adds: a new VLAN (a bridge domain on an MX or IOS XR) and its
  name, a new tagged subinterface or SVI, a VLAN added to a trunk. The dry run has to show
  that it is new. `allow_findings: [interface.l2.vlan.add]` lets an agent do that
  without an approval; no policy that ships does.
- **`change`** is the rest: a VLAN removed, renamed or retagged, an access or native VLAN, a
  trunk's list replaced, `vlan-tagging` on a port that was there.
- **The address** of a tagged interface or an SVI stays `interface.address`, so a new SVI
  with its address still needs an approval with the allowlist above.
- **A management SVI:** where an inventory names one (`Vlan10`, `irb.10`), a line with its
  VLAN's number is `lockout.mgmt`. On Junos and SR Linux the number is taken from the unit,
  which is a custom and not a rule; a Junos `l3-interface` that names it counts too. A VLAN
  given by name, or a trunk list replaced by one that leaves the VLAN out, is not recognised:
  it is a `change`.
- **Where new cannot be told:** SR Linux's `diff flat` shows a new value the same as a
  replaced one, so every VLAN line there is a `change`. So is a VLAN added to a trunk on EOS
  and through `junos_netconf`, where the change list does not show what the list held, and
  anything in a Junos configuration group.

The management interface is always `lockout.mgmt`, whatever is changed on it. Where an
inventory names a subinterface or a unit, so is the port it sits on. A family can
also appear on its own, as `routing` does for a part of the routing configuration that no
kind names.

## Three built-in MCP servers

For convenience, Holddown comes with three small MCP servers of its own, for platforms where
no published server offered a dry run with the device's own diff and a commit the device
undoes by itself:

| Command | For | Talks to the router over |
|---|---|---|
| `holddown-srlinux-mcp -f devices.json` | Nokia SR Linux | its JSON-RPC interface |
| `holddown-ios-mcp -f devices.json` | Cisco IOS and IOS XE without NETCONF | SSH (netmiko) |
| `holddown-nxos-mcp -f devices.json` | Cisco NX-OS | SSH (netmiko) |

All are installed with Holddown. The IOS and NX-OS ones need netmiko, which Holddown itself
does not: install Holddown as `holddown[ios]` or `holddown[nxos]` to get it. They are upstreams like any other: Holddown
starts one as its own process and guards it through the `srlinux`, `ios` or `nxos` adapter.
None applies any rules. Connected to an agent directly, it commits whatever it is given. [docs/srlinux.md](srlinux.md), [docs/ios.md](ios.md) and [docs/nxos.md](nxos.md) say what each takes in
`devices.json` and how it behaves.

There are two adapters for Junos. With `junos_netconf`, the default, the change list is the
configuration compared as XML, one line per leaf with its path, as for IOS XE and IOS XR; a
change may be XML or set commands. See [docs/junos-netconf.md](junos-netconf.md). `junos`
is for those who run Juniper's own junos-mcp-server. From a server at commit `40b3c3a` or
later Holddown asks for the router's XML comparison and reads it as the same kind of
change list, judged by the same path rules; from an older one the change list is the text
of `show | compare`, and the findings are read from that text. See "The Junos diff as
XML" in [docs/enforcement.md](../enforcement.md).

The Cisco adapters differ in how a change is written and checked:

- `ios` takes command lines over SSH. IOS has no candidate configuration there, so the dry run
  is weaker: the server works out the changed lines against the running configuration, and
  the router first sees the change at the commit. Use it for classic IOS and for routers
  without NETCONF. See [docs/ios.md](ios.md).
- `iosxe` takes XML in the router's own model over NETCONF. The router validates the change
  in its candidate configuration before anything is committed. See
  [docs/iosxe.md](iosxe.md).
- `iosxr` does the same for IOS XR, in its unified (`um`) models, through the same server.
  See [docs/iosxr.md](iosxr.md).

`nxos` is for Nexus switches, over SSH like `ios`. The switch checks each line's syntax in
the dry run, and the rollback is a scheduler job on the switch, because its own `commit
confirmed` only rolls back while the session that committed is still connected. See
[docs/nxos.md](nxos.md).

`eos` is for Arista EOS, through the same server, with changes written as XML in the OpenConfig
models. EOS has no confirmed commit over NETCONF, so the timer is a job the server sets in the
switch's own scheduler, in the same commit as the change: the switch still rolls back by
itself. See [docs/eos.md](eos.md).

## Routers of more than one kind behind one server

multivendor-netconf-mcp serves IOS XE, IOS XR, Junos and EOS from one device list, so one
proxy can guard a network that mixes them. Name the server in place of an adapter, and give
each router its platform:

    upstream:
      server: netconf_mcp
      command: uvx
      args: [--from, "multivendor-netconf-mcp==0.8.0", multivendor-netconf-mcp, -f, devices.json]
    devices:
      edge1: {platform: iosxe}
      edge2: {platform: junos}
    commands:
      allow_prefixes: [show]
      platforms:
        junos: {allow_prefixes: [show, ping]}    # optional: a platform's own list

| `server` | Platforms |
|---|---|
| `netconf_mcp` | `iosxe`, `iosxr`, `junos`, `eos` |
| `junos_mcp_server` | `junos` |
| `holddown_ios_mcp` | `ios` |
| `holddown_nxos_mcp` | `nxos` |
| `holddown_srlinux_mcp` | `srlinux` |
| `pyats_mcp` (read-only) | `ios` |

- **Each router is judged by its own platform**: its diff classifier, its command rules, its
  BGP check, and how long it is given to roll back. A command sent to several routers has
  to pass the rules of each.
- **A router that is not listed has no platform**, and a command, commit or confirm for it
  is refused (`unknown-platform`). Holddown does not guess: the wrong platform would read a
  diff with the wrong classifier. Reads are still forwarded.
- **The platform comes from the policy file**, also where an inventory gives the
  management interfaces. Where the inventory names another platform for a router, its
  changes are refused until the two agree (`platform-mismatch`,
  [When the source names another platform](../inventory.md#when-the-source-names-another-platform)).
- **Policies of this kind for one server share their records** of unconfirmed commits, dry
  runs and approval requests. A policy with `upstream.adapter` keeps its own, as before.
- A policy with `upstream.adapter` can also give single routers another of the server's
  platforms, with the same `{platform: ...}` entry; every other router has the adapter's.

## Routers behind more than one server

A network can need more than one MCP server: IOS XE over NETCONF, and classic IOS over its
command line. Name them all under `upstreams`, by the names in the table above, and give each
router its platform. One proxy then guards the network, and the agent has one set of tools:

    upstreams:
      netconf_mcp:
        command: uvx
        args: [--from, "multivendor-netconf-mcp==0.8.0", multivendor-netconf-mcp, -f, ~/.config/holddown/networks/lab/devices.json]
      holddown_ios_mcp:
        command: holddown-ios-mcp
        args: [-f, ~/.config/holddown/networks/lab/devices.json]
    devices:
      xe1: iosxe
      ios1: ios

- **The platform decides the server.** Where two of the servers have a platform (Junos, behind
  both `netconf_mcp` and `junos_mcp_server`), say which one the router is behind:
  `r1: {platform: junos, server: junos_mcp_server}`.
- **The tools are Holddown's own**, so the policy has no `tools` section, or one with `hidden`
  only. `get_router_list` names the policy's routers with their platforms. `get_config`,
  `execute_command`, `execute_command_batch`, `load_and_commit_config` and `confirm_commit`
  work for every router. A tool that one server alone has (`get_facts`) works for its routers
  and is refused for the others (`not-on-this-router`), and so is an argument.
- **The rollback timer is `confirm_timeout_mins`**, in whole minutes, for every router. Holddown
  gives each server the unit it counts in.
- **A change set can span the servers**: it is approved, committed and confirmed as one.
- **A server that does not start, or stops,** takes only its own routers out
  (`upstream-unavailable`). It is started again with the next agent session.
- **`holddown init --network NAME` writes this policy**
  ([Start with NetBox](../inventory.md#start-with-netbox), or
  [without a source of truth](../inventory.md#without-a-source-of-truth)).
- **The servers can share one `devices.json`** when they are multivendor-netconf-mcp and
  Holddown's own: each is asked about its own routers only. junos-mcp-server needs a
  file of its own.
- `pyats_mcp` is read-only and cannot be one of several. junos-mcp-server's template tool is
  there with `upstream` only.

A policy with `upstream` (one server) works as before, with that server's own tool names.

[`lab/mixed/`](../../lab/mixed/README.md)
has a policy for two platforms behind one server, and what it did on a Junos and an IOS XE
router.

## Platforms from an inventory

`holddown init --network NAME --sot netbox` (or `nautobot`) reads the routers from NetBox or Nautobot and writes one policy,
with the MCP servers they need, and one device list ([Start with
NetBox](../inventory.md#start-with-netbox)). Capitals, spaces and punctuation in a name make no
difference:

| Platform in the inventory | Platform | MCP server |
|---|---|---|
| `junos`, `juniper_junos`; or no platform, and the vendor Juniper | `junos` | `netconf_mcp`; `junos_mcp_server` with `--adapter junos` |
| `iosxe`, `cisco_xe`, `cisco_iosxe` | `iosxe` | `netconf_mcp` |
| `iosxr`, `cisco_xr`, `cisco_iosxr` | `iosxr` | `netconf_mcp` |
| `eos`, `arista_eos`; or no platform, and the vendor Arista | `eos` | `netconf_mcp` |
| `ios`, `cisco_ios` | `ios` | `holddown_ios_mcp` |
| `nxos`, `cisco_nxos` | `nxos` | `holddown_nxos_mcp` |
| `srlinux`, `nokia_srlinux`, `nokia_srl`, `srl` | `srlinux` | `holddown_srlinux_mcp` |

Any other name needs `--platform NAME=PLATFORM`. IOS XE routers are often recorded as
`cisco_ios`, and are then taken for `ios`: correct the record, or use `--platform
cisco_ios=iosxe` where every one of them is IOS XE. IOS XE without NETCONF is the reverse:
`--platform cisco_xe=ios`.

Without an inventory `init` reads the same names from the `platform` of each router in the
network's `devices.json`
([Without a source of truth](../inventory.md#without-a-source-of-truth)). To write a starter
policy for one server with no routers in it, name an adapter: `--adapter iosxe`.

## Logins

`holddown init --network NAME --sot netbox` writes each router into `devices.json` with an
empty login:

    "ios1": {"host": "192.0.2.6", "platform": "ios", "username": "", "password_env": ""}

| `username` | `password_env` | Login |
|---|---|---|
| empty | empty | **your SSH key,** as the user Holddown runs as |
| set | empty | your SSH key, as `username` |
| set | set | the password in the environment variable that `password_env` names |
| empty | set | refused: a password needs a username |

A field that is left out counts as empty. "Your SSH key" is one in your SSH agent, or one in
its usual place in your `.ssh` folder without a passphrase. The router has to know the key:
on Cisco IOS that is `ip ssh pubkey-chain`.

`password_env` is the *name* of a variable and not the password:

    "ios1": {"host": "192.0.2.6", "platform": "ios", "username": "holddown", "password_env": "IOS_PASSWORD"}

    export IOS_PASSWORD='...'     # in the shell that you start the MCP client from

Two servers differ:

- **SR Linux** has no login by SSH key on JSON-RPC, so it needs both fields.
- **junos-mcp-server** has a format, and so a file, of its own, `devices.junos.json`, with
  `username` and `auth` (its own README).

An agent that runs as the same user can read these variables, and the inventory's token with
them. Where it must not, run Holddown on a [bastion](../deployment.md). A variable of your shell
is also not there for `holddown sweep` under cron or a systemd timer, nor for a proxy that is
started over SSH: use an SSH key there. A `password` in the file itself is still read.
