# Fabric lab: eight routers, designed in NetBox

Two leaves, two spines, two edge routers, a transit provider and a private peer: eight Nokia
SR Linux routers in [containerlab](https://containerlab.dev), with Holddown in front of them.
The design is held in NetBox first, and every router's configuration is built from it. The
image is public, so no vendor account is needed. Not affiliated with Nokia or NetBox Labs.

            transit1 (AS 64496, lab)          peer1 (AS 64497, lab)
             |  TRANSIT-01    |  TRANSIT-02       |  PNI-01
           edge1              +--------------- edge2          AS 65000, production
             |  \                              /  |
             |    \__________    ____________/    |
             |     __________\__/____________     |
             |    /                          \    |
           spine1 (route reflector)         spine2 (route reflector)
             |    \__________    ____________/    |
             |     __________\__/____________     |
             |    /                          \    |
           leaf1                              leaf2

- **Links.** Each leaf and each edge has a link to both spines. Both edges reach the
  transit, over the circuits `TRANSIT-01` and `TRANSIT-02`; only edge2 reaches the peer,
  over `PNI-01`, so that one link has no other path round it.
- **Routing.** OSPF area 0 on the eight links inside AS 65000. iBGP between loopbacks, the
  spines reflecting to the leaves and edges. eBGP from the edges to the transit and the peer.
- **Routes.** The edges announce 203.0.113.0/24; each leaf originates half of it into iBGP.
  The transit sends a default route and two prefixes, the peer one prefix, which the
  transit sends too: the edges prefer the peer's (local preference 200 over 100).
- **Labels.** The six routers of AS 65000 are production. `transit1` and `peer1` stand for
  other networks' routers and are lab: an agent may break them to stage a failure.

| File | What it is |
|---|---|
| `netbox_load.py` | writes the design to NetBox: sites, devices, interfaces, cables, circuits, addresses, AS numbers, environment tags |
| `render.py` | builds every file in the next row from what NetBox holds |
| `holddown.clab.yml`, `<router>.cli`, `devices.json`, `topology.yaml` | the containerlab topology, the routers' startup configuration, the device list and Holddown's topology file: written by `render.py`, not by hand |
| `policy.yaml`, `mcp.json` | the Holddown policy with labels and topology from files, and its MCP client configuration |
| `policy.netbox.yaml`, `mcp.netbox.json` | the same with labels, management interfaces and topology read from NetBox |
| `mcp.direct.json` | MCP client configuration without Holddown |

## Run it

You need Docker, containerlab, [uv](https://docs.astral.sh/uv/) and Holddown itself
(`uv tool install .` in the repository root). Run everything from the repository root. The
rendered files are in the repository, so the lab runs without NetBox:

    containerlab deploy -t lab/fabric/holddown.clab.yml
    claude --mcp-config lab/fabric/mcp.json --strict-mcp-config

The routers take about half a minute to start, OSPF and iBGP another half, and the eBGP
sessions about a minute more. To approve changes, set up a signing key once (see
[Approval setup](../../README.md#approval-setup)), then point your own terminal at the lab's
policy:

    export HOLDDOWN_POLICY=$PWD/lab/fabric/policy.yaml
    holddown pending

When you are done:

    containerlab destroy -t lab/fabric/holddown.clab.yml --cleanup

## With NetBox

1. **Load the design**, with a token that may write:

       NETBOX_URL=http://netbox:8000 NETBOX_TOKEN=... python3 lab/fabric/netbox_load.py

   It needs only Python, and a second run changes nothing. Everything it makes belongs to
   the tenant `holddown-fabric`. What NetBox has no model for (which routers reflect
   routes, the prefixes a router originates, local preference) is in each device's local
   config context, under `bgp`.

2. **Build the files** from NetBox. The settings file holds `NETBOX_URL` and
   `NETBOX_TOKEN`; a read-only token is enough, if it may view devices, interfaces and
   IP addresses:

       uv run python lab/fabric/render.py --settings ~/.config/holddown/inventory.env

   The rules it follows are at the top of `render.py`: a link inside one AS runs OSPF, a
   link between two carries an eBGP session, a route reflector has an iBGP session to
   every other router of its AS. Change the design in NetBox (or in `netbox_load.py`, and
   load it again), then build again.

3. **Deploy**, and start the agent with `mcp.netbox.json`. Holddown then takes each
   router's environment from its `env:` tag, its management interface from `mgmt_only`,
   and the sites, links, circuits and addresses of the impact analysis from NetBox:
   see [Inventory](../../README.md#inventory-device-facts-from-a-source-of-truth). Its
   token needs to view tags as well.

## What to try

Changes of the kind this network would see, as asked of an agent, and what Holddown
answered to the dry run of each on 2026-12-15 (SR Linux 26.7.2, `policy.yaml`).

| # | Change | Holddown's answer |
|---|---|---|
| 1 | Show the BGP and OSPF state | Works, logged |
| 2 | Set the description of leaf1's uplink | No forwarding impact; committed with a timer, checked, confirmed, no approval |
| 3 | Make leaf1's uplink to spine1 passive in OSPF | Approval. Disruptive, with a redundant path: the adjacency goes down, traffic has another path |
| 4 | Shut leaf1's uplink to spine1 | Approval. Disruptive, with a redundant path |
| 5 | Shut both of leaf1's uplinks | Approval. Service impacting: leaf1–spine1 and leaf1–spine2 lose connectivity |
| 6 | Shut the transit session on edge1 | Approval. The session over `TRANSIT-01` goes down; traffic has another path |
| 7 | Shut `PNI-01` on edge2 | Approval. Service impacting: dc1–peer-b and peer-b–transit-a lose connectivity |
| 8 | Change the route reflector cluster id on both spines, as a change set | One approval for the set. Service impacting: every iBGP session of both spines flaps, with the routes each carries listed |
| 9 | Announce a new prefix: a static route on leaf2 and a policy term on both edges, as a change set | One approval for the set. Impact not determined; names the neighbours and prefixes each policy reaches |
| 10 | Prepend the AS path towards the transit and lower its local preference on edge1 | Approval. Impact not determined; names the prefixes received and sent through each policy |
| 11 | Disable SSH on edge1; reset a BGP session | Both refused (`lockout`, `command-not-allowed`) |
| 12 | Disable a session on transit1 | Allowed (lab): committed with a timer, and rolled back by the router when nobody confirmed |

Two were then taken to the end. Change 4 was approved with `holddown approve`, committed
with a 120-second timer, checked (one OSPF adjacency left, both iBGP sessions up, the
default route still there) and confirmed. A change set then brought the link back at a
high OSPF cost on both ends: approved once in Slack, committed on spine1 and leaf1 with
240-second timers, checked on both and confirmed as one.

With `policy.netbox.yaml` the answers to changes 5, 6, 7 and 12 were the same, word for
word: `transit1` was lab by its tag in NetBox, the circuits were named from NetBox, and a
change to `mgmt0` was refused as a lockout because NetBox marks it `mgmt_only`. NetBox
held other labs' routers too; Holddown read them all (`topology-loaded` in the log).

Four answers were not what the change deserves; they are in [TODO.md](../../TODO.md)
under "Impact analysis":

- **A new cluster id on one spine alone** is "service impacting", as it is on both: the
  routes are counted from that spine's side, where each comes in over one session, though
  every leaf and edge still has the other reflector.

- **Draining a spine** with the OSPF overload bit was "impact not determined": an IGP
  setting of the whole router was not read as moving traffic off it. Since then it is
  read as a drain, "Traffic may shift; nothing is cut".
- **A term added to the transit export policy that accepts every BGP route** (a route
  leak) reads like any other policy change. Holddown names the one prefix sent today, not
  the five that would be.
- **With the transit session of edge2 already down** (change 12, then change 6), shutting
  the one on edge1 still has "another path": the other path is judged by the link
  `TRANSIT-02`, which is up, and the state of edge2's session is not read at edge1's dry run.

- **A cost change read as "Disruptive"**. Putting the leaf1–spine1 link back at a high
  OSPF cost, and taking that cost off again, were both "Disruptive, with a redundant
  path", the same headline as shutting the link, though nothing is cut by either. Since
  then a change of IGP metric has a verdict of its own, "Traffic may shift; nothing is
  cut"; the answers quoted here are the ones given on the day.

### The analysis in a model's words

On the same day the lab was used to try the optional summary of the impact analysis by a
language model (`impact_summary` in the policy; in Holddown once pull request #99 is
merged, see "The analysis in a model's words" in the main README). Added to a copy of
`policy.yaml`, with the model reached through a local proxy that holds the key:

    impact_summary:
      api: http://127.0.0.1:8787/anthropic

For the change set that brought the leaf1–spine1 link back at cost 1000, the approver was
shown this in place of five lines of analysis (`claude-opus-5-5`, about three seconds):

    Holddown impact analysis (claude-opus-5-5 summary): Disruptive, with a redundant path.
      │ This change brings up leaf1's uplink to spine1 (ethernet-1/1 on both ends, one of
      │ leaf1's two uplinks), which is currently down on both routers, and sets its OSPF
      │ metric to 1000 on each side. Holddown rates it disruptive, with a redundant path:
      │ as the IGP converges on the new metric, traffic may move to other paths for a
      │ time. Nothing is cut, and leaf1's other uplink, to spine2 on ethernet-1/2, is up
      │ in the IGP today.

A second change set, taking the cost off again on both routers, was shown in Slack with
its summary and denied there: the routers kept the cost. What was seen on the way: asked
for the first time about a shut uplink, the model said the other path was "presumably"
the second uplink, which Holddown's lines do not say; its instructions now forbid naming
a path that no line names.

`holddown log` shows the decision for every call.

## The adapter and the platform

How a change is written, how the rollback works and how the platform behaved are in
[docs/srlinux.md](../../docs/srlinux.md): none of that is particular to this lab.
