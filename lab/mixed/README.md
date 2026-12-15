# Routers of more than one kind behind one proxy

One [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) with a
Junos router and a Cisco IOS XE router in its device list, and one Holddown proxy in front
of it. The policy names the server (`upstream.server: netconf_mcp`) and gives each router
its platform, so each is judged by its own rules: see
[Routers of more than one kind behind one server](../../docs/platforms/README.md#routers-of-more-than-one-kind-behind-one-server).
Not affiliated with Juniper or Cisco.

There is no emulator topology file here, because the two routers do not run in one emulator
(`topology.yaml` lists them for the impact analysis, with no link between them). It was
tried on `vsrx1` of the Junos lab (a vSRX on KVM, Junos 20.4) and `xe1` of
[`lab/cml-iosxe/`](../cml-iosxe/README.md) (a Catalyst 8000V in Cisco Modeling Labs, IOS XE
17.13), both labelled production in `policy.yaml`.

| File | What it is |
|---|---|
| `devices.example.json` | the routers' addresses and login, to copy to `devices.json` |
| `policy.yaml` | the Holddown policy: one server, a platform per router |
| `topology.yaml` | the routers and links the impact analysis places a change on |
| `mcp.json`, `mcp.direct.json` | MCP client configuration: through Holddown, and without it |

## Run it

The proxy only needs the server to reach both routers' management addresses. A link between
the routers is not needed for that.

Copy `devices.example.json` to `devices.json` and put in your routers. Without a
`"password"` the login is by SSH key, and the server looks up the router's host key in
`known_hosts`. A Junos release that does not mark a pending confirmed commit (20.4 is one)
needs `"legacy_pending": true`: see [docs/junos-netconf.md](../../docs/platforms/junos-netconf.md).

    uvx --from "multivendor-netconf-mcp==0.5.1" \
          multivendor-netconf-mcp -f lab/mixed/devices.json --models
    claude --mcp-config lab/mixed/mcp.json --strict-mcp-config

The first command reads the routers' YANG modules once, about a minute per software
release. The second starts an agent with Holddown in front of the server, from the
repository root. To approve changes, set up a signing key once (see
[Approval setup](../../docs/approvals.md#approvals)), then:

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
