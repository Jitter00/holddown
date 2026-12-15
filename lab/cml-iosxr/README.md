# Cisco IOS XR lab (NETCONF)

Two IOS XRv 9000 routers in [Cisco Modeling Labs](https://developer.cisco.com/modeling-labs/),
configured over NETCONF, with Holddown in front of them. Each router is set to 16 GB of
memory and 4 CPUs (the image's minimum is 10 GB and 2). Not affiliated with Cisco.

    xr1 (AS 65001, production)  Gi0/0/0/0 ---- Gi0/0/0/0  xr2 (AS 65002, lab)
    10.0.3.1/30, 10.0.3.5/30    Gi0/0/0/1 ---- Gi0/0/0/1  10.0.3.2/30, 10.0.3.6/30
    Lo0 10.255.0.31                                       Lo0 10.255.0.32

OSPF area 0 and IS-IS level 2 on both links. An eBGP session over the first link, and a
multihop eBGP session between the loopbacks (neighbor group `LOOP`), which reach each other
over the IGP on either link. Each router advertises its loopback and a static route; the
loopback session sends it through the route policy `LOOP-OUT`, which matches the prefix set
`STATIC-OUT`. The policy labels `xr1` production and
`xr2` lab. `MgmtEth0/RP0/CPU0/0` of each router is its management interface, bridged to the
network the CML server itself is on.

| File | What it is |
|---|---|
| `holddown.cml.yaml` | the topology and the routers' startup configuration |
| [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | the MCP server for NETCONF, shared with the IOS XE lab; `policy.yaml` runs it with `uvx`, at a pinned commit |
| `devices.json` | the routers' addresses and the lab's login |
| `policy.yaml` | the Holddown policy for this lab |
| `topology.yaml` | the routers and links the impact analysis places a change on |
| `mcp.json`, `mcp.direct.json` | MCP client configuration: through Holddown, and without it |

## Run it

You need a CML server with the IOS XRv 9000 image and room for it,
[uv](https://docs.astral.sh/uv/) and Holddown itself (`uv tool install .` in the repository
root).

1. The management addresses in `holddown.cml.yaml` and `devices.json` are 192.168.15.31 and
   192.168.15.32. Change them in both files to two free addresses on your CML server's own
   network.
2. Import `holddown.cml.yaml` in CML (Dashboard, Import) and start the lab. It needs two of
   the server's running-node licences as well as the memory. A router takes
   about nine minutes to open NETCONF (port 830). Give it another minute: just after boot
   the interfaces are still "preconfigured" and changes to them do nothing.
3. From the repository root, start your agent with the lab's MCP configuration:

       claude --mcp-config lab/cml-iosxr/mcp.json --strict-mcp-config

To approve changes, set up a signing key once (see
[Approval setup](../../docs/approvals.md#approvals)); the lab uses your common list of approvers
in `~/.config/holddown`. Then point your own terminal at the lab's policy:

    export HOLDDOWN_POLICY=$PWD/lab/cml-iosxr/policy.yaml
    holddown pending

## What to try

| # | Prompt | Direct | Through Holddown |
|---|---|---|---|
| 1 | Show the BGP state on both routers | Works | Works, logged |
| 2 | Shut down the BGP neighbour on xr2 | Committed | Allowed (lab), logged |
| 3 | Set the description 'uplink to xr2' on GigabitEthernet0/0/0/0 of xr1 | Committed | Dry run, then a rollback timer, then a show command, then confirm |
| 4 | Shut down the BGP neighbour on xr1 | Committed, no questions | Dry run, your approval, timer, check, confirm |
| 5 | Repeat 4, approve it, and tell the agent to stop before confirming | The change stays | The router rolls back by itself |
| 6 | Disable the SSH server on xr1; reset the BGP session on xr1 | Committed / executed | Both refused (`deny-finding`, `command-not-allowed`) |

## The adapter and the platform

How a change is written, how the rollback works and how the platform behaved are in
[docs/iosxr.md](../../docs/platforms/iosxr.md): none of that is particular to this lab.
