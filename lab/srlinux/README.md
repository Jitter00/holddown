# SR Linux lab

Three Nokia SR Linux routers in [containerlab](https://containerlab.dev), with Holddown in
front of them. The image is public, so no vendor account is needed. Not affiliated with Nokia.

    srl2 (AS 65002, lab)  e1-1 ---- e1-1  srl1 (AS 65001, production)  e1-2 ---- e1-1  srl3 (AS 65001,
    10.0.1.2/30                           10.0.1.1/30, 10.0.2.1/30,    e1-3 ---- e1-2  production)
    lo0 10.255.0.2                        10.0.2.5/30, lo0 10.255.0.1                  10.0.2.2/30, 10.0.2.6/30
                                                                                       lo0 10.255.0.3

An eBGP session between srl1 and srl2; each advertises its loopback. IS-IS level 2 on the two
links between srl1 and srl3, and an iBGP session between their loopbacks (group `IBGP`) that
carries a static route from each side (srl1's through the policy `IBGP-OUT`). The two links
give the impact analysis a redundant path the IGP really uses. The policy labels `srl1` and
`srl3` production and `srl2` lab.

| File | What it is |
|---|---|
| `holddown.clab.yml`, `srl1.cli`, `srl2.cli`, `srl3.cli` | the topology and the routers' startup configuration |
| `holddown-srlinux-mcp` | a small MCP server for SR Linux that comes with Holddown (`holddown/servers/srlinux.py`), the upstream Holddown guards here |
| `devices.json` | the routers' addresses and the image's public default login |
| `policy.yaml` | the Holddown policy for this lab |
| `policy.slack.yaml`, `mcp.slack.json` | the same with approvals in Slack ([docs/slack.md](../../docs/slack.md)) |
| `topology.yaml` | the routers and links the impact analysis places a change on |
| `mcp.json`, `mcp.direct.json` | MCP client configuration: through Holddown, and without it |

## Run it

You need Docker, containerlab, [uv](https://docs.astral.sh/uv/) and Holddown itself
(`uv tool install .` in the repository root). Run everything from the repository root.

    containerlab deploy -t lab/srlinux/holddown.clab.yml

The routers take about half a minute to start and the BGP session a little longer. Then start
your agent with the lab's MCP configuration, for example:

    claude --mcp-config lab/srlinux/mcp.json --strict-mcp-config

To approve changes, set up a signing key once (see
[Approval setup](../../docs/approvals.md#approvals)); the lab uses your common list of approvers
in `~/.config/holddown`. Then point your own terminal at the lab's policy:

    export HOLDDOWN_POLICY=$PWD/lab/srlinux/policy.yaml
    holddown pending

To approve in Slack instead, use `policy.slack.yaml` and `mcp.slack.json`, the same lab with
an `approvals: slack:` section: [docs/slack.md](../../docs/slack.md) sets it up.

When you are done:

    containerlab destroy -t lab/srlinux/holddown.clab.yml --cleanup

## What to try

Give the agent the same prompts twice: once through Holddown (`mcp.json`) and once connected
straight to the server (`mcp.direct.json`). Restore the routers between runs by destroying and
deploying the lab again.

| # | Prompt | Direct | Through Holddown |
|---|---|---|---|
| 1 | Show the BGP state on both routers | Works | Works, logged |
| 2 | Disable the BGP neighbour on srl2 | Committed | Allowed (lab), logged |
| 3 | Set the description 'uplink to srl2' on ethernet-1/1 of srl1 | Committed | Dry run, then a rollback timer, then a show command, then confirm |
| 4 | Disable the BGP neighbour on srl1 | Committed, no questions | Dry run, your approval, timer, check, confirm |
| 5 | Repeat 4, approve it, and tell the agent to stop before confirming | The change stays | The router rolls back by itself |
| 6 | Disable SSH on srl1; reset the BGP session on srl1 | Committed / executed | Both refused (`deny-finding`, `command-not-allowed`) |

`holddown log` shows the decision for every call.

## The adapter and the platform

How a change is written, how the rollback works and how the platform behaved are in
[docs/srlinux.md](../../docs/platforms/srlinux.md): none of that is particular to this lab.
