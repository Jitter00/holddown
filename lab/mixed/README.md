# Routers of more than one kind behind one proxy

One [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) with a
Junos router and a Cisco IOS XE router in its device list, and one Holddown proxy in front
of it. The policy names the server (`upstream.server: netconf_mcp`) and gives each router
its platform, so each is judged by its own rules: see
[Routers of more than one kind behind one server](../../README.md#routers-of-more-than-one-kind-behind-one-server).
Not affiliated with Juniper or Cisco.

There is no topology file here, because the two routers do not run in one emulator. It was
tried on `vsrx1` of the Junos lab (a vSRX on KVM, Junos 20.4) and `xe1` of
[`lab/cml-iosxe/`](../cml-iosxe/README.md) (a Catalyst 8000V in Cisco Modeling Labs, IOS XE
17.13), both labelled production in `policy.yaml`.

| File | What it is |
|---|---|
| `devices.example.json` | the routers' addresses and login, to copy to `devices.json` |
| `policy.yaml` | the Holddown policy: one server, a platform per router |
| `mcp.json`, `mcp.direct.json` | MCP client configuration: through Holddown, and without it |
| `link/` | an eBGP session between the two routers, where they run on different hypervisors |

## Run it

The proxy only needs the server to reach both routers' management addresses. A link between
the routers is not needed for that (see below for one).

Copy `devices.example.json` to `devices.json` and put in your routers. Without a
`"password"` the login is by SSH key, and the server looks up the router's host key in
`known_hosts`. A Junos release that does not mark a pending confirmed commit (20.4 is one)
needs `"legacy_pending": true`: see [docs/junos-netconf.md](../../docs/junos-netconf.md).

    uvx --from "multivendor-netconf-mcp==0.4.1" \
          multivendor-netconf-mcp -f lab/mixed/devices.json --models
    claude --mcp-config lab/mixed/mcp.json --strict-mcp-config

The first command reads the routers' YANG modules once, about a minute per software
release. The second starts an agent with Holddown in front of the server, from the
repository root. To approve changes, set up a signing key once (see
[Approval setup](../../README.md#approval-setup)), then:

    export HOLDDOWN_POLICY=$PWD/lab/mixed/policy.yaml
    holddown pending

## What to try

Each of these went as described on 2026-12-06.

- **A change is written as its router's platform writes one.** Set commands or XML on
  `vsrx1`, XML in the native model on `xe1`. Set commands sent to `xe1` are refused
  (`bad-argument`) before anything reaches the router.
- **Each diff is read by its own classifier.** An interface description is `description`
  on both and goes through without an approval. `set system services telnet` on `vsrx1`
  and a new `username` on `xe1` are both `lockout`, and their commits are refused.
- **A command for both routers has to pass the rules of both.** `show log clear` is let
  through for `vsrx1` alone (Junos has no rule against the word; the router finds no file
  of that name) and refused for the two together, because `clear` is a word IOS XE show
  commands may not hold. The refusal says which router it is about.
- **A look counts for the router that answered.** `show interfaces descriptions` sent to
  both is a command on Junos and an error on IOS XE. After it, `vsrx1`'s commit could be
  confirmed and `xe1`'s could not; `xe1` rolled back by itself, and `holddown sweep` found
  it `rolled-back`.
- **A router the policy does not list is refused** (`unknown-platform`), whatever the
  server's device list holds. Reads are still forwarded.
- **The BGP check reads each router with its own command**: `show bgp summary` on `vsrx1`
  and `show ip bgp summary` on `xe1`, before the commit and before the confirm.

Not tried here: an approval, IOS XR or EOS in the same policy, and a BGP change.

## A link between the two routers

`link/` holds what gave `vsrx1` and `xe1` an eBGP session when one ran on KVM (libvirt) and
the other in CML on VMware, on one Linux host. There is no shared segment between the two
hypervisors, so the path is routed through the host and the session is multihop:

    vsrx1 ge-0/0/1 10.0.12.2/30 -- 10.0.12.1 host 192.168.15.1 -- 192.168.15.21 Gi1 xe1

- `hd_xlink.xml`: a routed libvirt network for the vSRX side. Define and start it with
  `virsh`, then attach it to the vSRX as its next interface.
- `vsrx1.set`: the interface, its zone, a host route to `xe1` and the BGP group.
- `xe1.cfg`: a route to the libvirt network through the host, and the BGP neighbour.

What is particular to this pair:

- **`xe1`'s end is its management interface**, which is what its lab connects to the host.
  A second interface in that network would overlap it.
- **Both routers are AS 65001 in their own labs.** `vsrx1` speaks to `xe1` as AS 65101
  (`local-as`, with `no-prepend-global-as` so that 65001 is not in what it sends) and takes
  routes that hold its own AS (`loops 2`).
- **The session comes up and the loopbacks are exchanged; traffic between the loopbacks
  does not pass**, because the host between the routers has no route for them. Give the
  host static routes for that, or use this link for the session alone.
- **Holddown will not make these changes for an agent**: a new interface in a security zone
  is a `lockout`. They were made by a person, on the routers.
- **CML on VMware Workstation or Player for Linux**: the routers inside CML answer the host
  only when the CML guest may put its adapter in promiscuous mode, which needs the account
  that runs VMware to have read and write access to `/dev/vmnet8` (the network the lab
  bridges to). VMware makes that device anew, for root alone, each time its services
  start. A guest that was already running has to reconnect its adapter afterwards.
