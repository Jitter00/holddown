# NX-OS lab

Two Nexus 9300v switches in [Cisco Modeling Labs](https://developer.cisco.com/modeling-labs/),
with Holddown in front of them. Not affiliated with Cisco.

    nx1 (AS 65051)              Eth1/1 ---- Eth1/1  nx2 (AS 65052)
    10.0.1.1/30, Lo0 10.255.0.51                    10.0.1.2/30, Lo0 10.255.0.52

OSPF area 0 on the link and the loopbacks, and an eBGP session over the link in which each
switch advertises its loopback. `mgmt0` of each switch, in the VRF `management`, is
bridged to the network the CML server itself is on.

The Nexus 9300v image is not in the free tier of CML, and each switch takes 12 GB of
memory. Both were up 3 minutes after the lab was started.

| File | What it is |
|---|---|
| `holddown.cml.yaml` | the topology and the switches' startup configuration |
| `holddown-nxos-mcp` | a small MCP server for NX-OS over SSH that comes with Holddown (`holddown/servers/nxos.py`), the upstream Holddown guards here |
| `devices.json` | the switches' addresses and the lab's login |
| `policy.yaml` | the Holddown policy for this lab |
| `topology.yaml` | the switches and the link the impact analysis places a change on |
| `mcp.json`, `mcp.direct.json` | MCP client configuration: through Holddown, and without it |

## Run it

You need a CML server with the Nexus 9300v image, [uv](https://docs.astral.sh/uv/) and
Holddown itself with its NX-OS server (`uv tool install ".[nxos]"` in the repository root).

1. The management addresses in `holddown.cml.yaml` and `devices.json` are 192.168.15.51 and
   192.168.15.52. Change them in both files to two free addresses on your CML server's own
   network.
2. Import `holddown.cml.yaml` in CML (Dashboard, Import) and start the lab.
3. From the repository root, start your agent with the lab's MCP configuration:

       claude --mcp-config lab/cml-nxos/mcp.json --strict-mcp-config

To approve changes, set up a signing key once (see
[Approval setup](../../docs/approvals.md#approvals)). Then point your own terminal at the
lab's policy:

    export HOLDDOWN_POLICY=$PWD/lab/cml-nxos/policy.yaml
    holddown pending

To put the switches back as they started, wipe and restart the lab in CML.

## What to try

| # | Prompt | Direct | Through Holddown |
|---|---|---|---|
| 1 | Show the BGP state on both switches | Works | Works, logged |
| 2 | Shut down the BGP neighbour on nx2 | Committed | As 4: every router has the same rules |
| 3 | Set the description 'uplink to nx2' on Ethernet1/1 of nx1 | Committed | Dry run, then a rollback timer, then a show command, then confirm |
| 4 | Shut down the BGP neighbour on nx1 | Committed, no questions | Dry run, your approval, timer, check, confirm |
| 5 | Repeat 3 and tell the agent to stop before confirming | The change stays | The switch rolls back by itself, 2 to 3 minutes after a timer of 2 |
| 6 | Disable SSH on nx1; reset the BGP session on nx1 | Committed / executed | Both refused (`deny-finding`, `command-not-allowed`) |

The calls behind rows 1, 3, 5 and 6 were run through the proxy by a script, not by an
agent, and row 4 up to the request for approval: see
[docs/platforms/nxos.md](../../docs/platforms/nxos.md#what-was-run), which also says how a
change is written, how the rollback works and how NX-OS behaved.
