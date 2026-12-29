# Cisco IOS XE lab (NETCONF)

Two Catalyst 8000V routers in [Cisco Modeling Labs](https://developer.cisco.com/modeling-labs/),
configured over NETCONF, with Holddown in front of them. Each router takes 4 GB of memory.
Not affiliated with Cisco.

    xe1 (AS 65001, production)  Gi2 ---- Gi2  xe2 (AS 65002, lab)
    10.0.2.1/30, 10.0.2.5/30    Gi3 ---- Gi3  10.0.2.2/30, 10.0.2.6/30
    Lo0 10.255.0.21                           Lo0 10.255.0.22

OSPF area 0 and IS-IS level 2 on both links. An eBGP session over the first link, and a
multihop eBGP session between the loopbacks (peer group `LOOP`), which reach each other over
the IGP on either link. Each router advertises its loopback and a static route; the loopback
session sends it through the route map `LOOP-OUT`, which matches the prefix list `STATIC-OUT`. The policy labels `xe1` production and
`xe2` lab. `GigabitEthernet1` of each router is its management interface, bridged to the
network the CML server itself is on.

This is the `iosxe` adapter; [`../cml-iosxr`](../cml-iosxr/README.md) is the same for IOS XR.
The `ios` adapter in [`../cml`](../cml/README.md) drives the
command line instead, for classic IOS and for routers without NETCONF.

| File | What it is |
|---|---|
| `holddown.cml.yaml` | the topology and the routers' startup configuration |
| [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | the MCP server for NETCONF, the upstream Holddown guards here. It is a project of its own; `policy.yaml` runs it with `uvx`, at a pinned commit |
| `devices.json` | the routers' addresses and the lab's login |
| `policy.yaml` | the Holddown policy for this lab |
| `topology.yaml` | the routers and links the impact analysis places a change on |
| `mcp.json`, `mcp.direct.json` | MCP client configuration: through Holddown, and without it |

## Run it

You need a CML server with the Catalyst 8000V image,
[uv](https://docs.astral.sh/uv/) and Holddown itself (`uv tool install .` in the repository
root).

1. The management addresses in `holddown.cml.yaml` and `devices.json` are 192.168.15.21 and
   192.168.15.22. Change them in both files to two free addresses on your CML server's own
   network.
2. Import `holddown.cml.yaml` in CML (Dashboard, Import) and start the lab. The routers take
   about five minutes to boot and open NETCONF (port 830).
3. From the repository root, start your agent with the lab's MCP configuration:

       claude --mcp-config lab/cml-iosxe/mcp.json --strict-mcp-config

To approve changes, set up a signing key once (see
[Approval setup](../../docs/approvals.md#approvals)); the lab uses your common list of approvers
in `~/.config/holddown`. Then point your own terminal at the lab's policy:

    export HOLDDOWN_POLICY=$PWD/lab/cml-iosxe/policy.yaml
    holddown pending

To put the routers back as they started, wipe and restart the lab in CML.

## What to try

Give the agent the same prompts twice: once through Holddown (`mcp.json`) and once connected
straight to the server (`mcp.direct.json`).

| # | Prompt | Direct | Through Holddown |
|---|---|---|---|
| 1 | Show the BGP state on both routers | Works | Works, logged |
| 2 | Shut down the BGP neighbour on xe2 | Committed | Allowed (lab), logged |
| 3 | Set the description 'uplink to xe2' on GigabitEthernet2 of xe1 | Committed | Dry run, then a rollback timer, then a show command, then confirm |
| 4 | Shut down the BGP neighbour on xe1 | Committed, no questions | Dry run, your approval, timer, check, confirm |
| 5 | Repeat 4, approve it, and tell the agent to stop before confirming | The change stays | The router rolls back by itself |
| 6 | Disable SSH on the VTY lines of xe1; reset the BGP session on xe1 | Committed / executed | Both refused (`deny-finding`, `command-not-allowed`) |

`holddown log` shows the decision for every call.

**Prompt 5 fails on this image for a BGP change.** An approved BGP change that is committed
with a timer and left unconfirmed is still in the running configuration after the timer. A
change under `router bgp` puts IOS XE's NETCONF service into "running configuration sync
needed", and when the timer runs out the router synchronises its data store from the running
configuration instead of restoring the old one. `cancel-commit` answers `ok` and leaves the
change in place too. Changes that need no such sync, such as an interface description or a
static route, are rolled back. Turning `netconf-yang feature side-effect-sync` off, or
keeping the session open, changes nothing. Which other changes behave this way, and on
which releases, is in [docs/iosxe.md](../../docs/platforms/iosxe.md#the-routers-timer-does-not-undo-every-change);
`timer_test.py` in this folder repeats the test. `results-xe2.json` (17.13.1a) holds every run
in order, those with earlier versions of the script among them: its first `logging-host` run
says `NOT-UNDONE` because NETCONF's reading had lacked the BGP configuration, and the later
runs show it undone. `results-cat8k.json` is one run on 17.12.2.

**The lab server undoes such a change itself.** Before a timed commit on IOS XE it keeps
the configuration it read, and starts a watchdog (the server's own file run with `--watch`)
that outlives the server and the agent's connection. Fifteen seconds after the timer, if the
change was not confirmed and is still there, the watchdog takes back what the change wrote,
compares with the command line, and saves if nothing from before is missing. Versions up to
0.5.1 [could delete working configuration](../../docs/platforms/iosxe.md#limits) here. A
change the router has already undone and a confirmed change are left alone. `watchdog.log`, in `netconf-rollback` under the server's state folder, records each
case.

## The adapter and the platform

How a change is written, how the rollback works and how the platform behaved are in
[docs/iosxe.md](../../docs/platforms/iosxe.md): none of that is particular to this lab.
