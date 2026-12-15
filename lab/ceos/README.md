# Arista cEOS lab (NETCONF)

Three Arista cEOS-lab switches in [containerlab](https://containerlab.dev), configured over
NETCONF, with Holddown in front of them. Not affiliated with Arista.

    eos2 (AS 65002, lab)  Et1 ---- Et1  eos1 (AS 65001, production)  Et2 ---- Et1  eos3 (AS 65001,
    10.0.4.2/30                         10.0.4.1/30, 10.0.5.1/30,    Et3 ---- Et2  production)
    Lo0 10.255.0.42                     10.0.5.5/30, Lo0 10.255.0.41               10.0.5.2/30, 10.0.5.6/30
                                                                                   Lo0 10.255.0.43

An eBGP session between eos1 and eos2; each advertises its loopback. OSPF area 0 on the two
links between eos1 and eos3, and an iBGP session between their loopbacks (peer group `IBGP`)
that carries a static route from each side (eos1's through the route map `IBGP-OUT`). The two
links give the impact analysis a redundant path the IGP really uses. The policy labels `eos1`
and `eos3` production and `eos2` lab. `Management0` of each switch is its management
interface. The login needs `aaa authorization exec default local` to start in privileged
mode: without it `show running-config`, which Holddown reads to find where a routing policy
is used, is refused.

| File | What it is |
|---|---|
| `holddown.clab.yml`, `eos1.cfg`, `eos2.cfg`, `eos3.cfg` | the topology and the switches' startup configuration |
| [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | the MCP server for NETCONF, shared with the Cisco and Junos NETCONF labs; `policy.yaml` runs it with `uvx`, at a pinned release |
| `devices.json` | the switches' addresses and the lab's login |
| `policy.yaml` | the Holddown policy for this lab |
| `topology.yaml` | the routers and links the impact analysis places a change on |
| `mcp.json`, `mcp.direct.json` | MCP client configuration: through Holddown, and without it |

## Run it

You need Docker, containerlab, [uv](https://docs.astral.sh/uv/) and Holddown itself
(`uv tool install .` in the repository root). Run everything from the repository root.

1. The image is not public. Download `cEOS64-lab-4.35.0F.tar.xz` from arista.com (a free
   account is enough) and import it under the tag the topology names:

       docker import cEOS64-lab-4.35.0F.tar.xz ceos:4.35.0F

2. Start the lab. The switches take about a minute to open NETCONF (port 830).

       containerlab deploy -t lab/ceos/holddown.clab.yml

3. Let the server read each switch's YANG modules once, for the list keys in its change
   lists:

       uvx --from "multivendor-netconf-mcp==0.5.1" \
           multivendor-netconf-mcp -f lab/ceos/devices.json --models eos1
       uvx --from "multivendor-netconf-mcp==0.5.1" \
           multivendor-netconf-mcp -f lab/ceos/devices.json --models eos2
       uvx --from "multivendor-netconf-mcp==0.5.1" \
           multivendor-netconf-mcp -f lab/ceos/devices.json --models eos3

4. Start your agent with the lab's MCP configuration:

       claude --mcp-config lab/ceos/mcp.json --strict-mcp-config

To approve changes, set up a signing key once (see
[Approval setup](../../docs/approvals.md#approvals)); the lab uses your common list of approvers
in `~/.config/holddown`. Then point your own terminal at the lab's policy:

    export HOLDDOWN_POLICY=$PWD/lab/ceos/policy.yaml
    holddown pending

When you are done:

    containerlab destroy -t lab/ceos/holddown.clab.yml --cleanup

## What to try

| # | Prompt | Direct | Through Holddown |
|---|---|---|---|
| 1 | Show the BGP state on both switches | Works | Works, logged |
| 2 | Shut down the BGP neighbour on eos2 | Committed | Allowed (lab), logged |
| 3 | Set the description 'uplink to eos2' on Ethernet1 of eos1 | Committed | Dry run, then a rollback timer, then a show command, then confirm |
| 4 | Shut down the BGP neighbour on eos1 | Committed, no questions | Dry run, your approval, timer, check, confirm |
| 5 | Repeat 4, approve it, and tell the agent to stop before confirming | The change stays | The switch rolls back by itself |
| 6 | Disable the SSH server on eos1; reset the BGP session on eos1 | Committed / executed | Both refused (`deny-finding`, `command-not-allowed`) |

## The adapter and the platform

How a change is written, how the rollback works and how the platform behaved are in
[docs/eos.md](../../docs/platforms/eos.md): none of that is particular to this lab.
