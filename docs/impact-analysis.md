# Impact analysis: what a change does to the network

Every approval request carries a **Holddown impact analysis**: a verdict and a few lines on
what the change does to the network, worked out by Holddown and not taken from the agent.
For example:

    Holddown impact analysis: Service impacting: no redundant path.
      BGP session vsrx1–vsrx2 over AMS-LON-01 (vsrx1:ge-0/0/0–vsrx2:ge-0/0/0) will flap
      (authentication-key changed on both ends). No redundant path: ams–lon lose
      connectivity while it is down.

A line that holds for several routers of the change is given once, with their names: a
metric changed on both ends of a link reads `leaf1 and spine1: IGP metric on ... changes`.

The verdict is the worst of: **No forwarding path impact**, **Traffic may shift; nothing
is cut** (an IGP metric changed, or a router drained in the IGP with OSPF's overload or
maximum metric or the IS-IS overload bit: nothing goes down, traffic may take other
paths while the IGP converges), **Disruptive, with a redundant path** (something goes down or flaps),
**Impact not determined**, **Service impacting: no redundant path**.

How it is worked out:

1. **The router's own diff is read for its effects**: a BGP session or group goes down,
   comes up or flaps (a change to its key, peer AS, type, address family...; import and
   export policy apply without a reset), a link goes down or is readdressed, routing
   changes, management access changes, or nothing that forwards traffic changes (NTP,
   SNMP, syslog, names, descriptions). Every platform reads effects: Junos, IOS, IOS XE,
   IOS XR, EOS and SR Linux. Where a platform's diff shows a peer AS added without the
   one it replaces (IOS, SR Linux), that reads as a session that flaps, never as a new
   one. A neighbour in a VRF (a routing instance on Junos, a network instance on SR
   Linux and EOS) is read with its VRF, on every platform.
2. **The effects are placed on a topology**: a directly connected session on the link its
   neighbour's subnet is on, an iBGP or multihop session on the router whose loopback is
   its neighbour. A session in a VRF is looked for on that VRF's interfaces and loopbacks
   only.
3. **What is lost is judged by what still connects**: with the link gone, can the two
   sites (or, within one site, the two routers) still reach each other? A readdressed link
   whose far end is not readdressed in the same change set stops carrying traffic.
4. **What is up now counts.** At the dry run Holddown reads each router's BGP sessions,
   interfaces and OSPF neighbours, with the same show commands as its other checks. A
   session that is already down does not "go down" (the change is no impact on it), a
   link that is already down loses nothing more, and a path round a change counts only
   when its links are up now. The approver is shown what bears on the change, under the
   analysis:

       The network at the dry run:
         srl1: BGP up: 10.0.1.2; BGP already down: 10.0.2.2.

   (In the record, and in the answer to the agent's dry run, these are the last lines of
   the analysis and start `Now on`.)

   The BGP sessions listed are the ones the change changes and the others between the
   same two routers or over the links it changes; a session to a router it has nothing to
   do with is left out. Interfaces are listed only when one of the router's interfaces in
   the topology is down. What cannot be read is said ("not read: BGP sessions") and counts
   as up.
5. **The commit is held to it.** Just before the commit Holddown reads the same again.
   When something that was up at the dry run is down now (the other path went down in the
   meantime), the change was judged, and approved, for another network: the commit is
   refused (`state-changed`), with what changed, nothing is sent, and the change has to be
   dry-run again, which asks the approver again. What came up since does not stop it. A
   change set is compared for every member before its first commit, since a member's
   commit may take down what the next one sees. The audit log keeps `state-read` and
   `state-compared`.
6. **So is the diff.** Just before the commit Holddown also dry-runs the change again, on a
   production router. When the router's diff is no longer the one that was judged (another
   change was committed since, perhaps one approved a minute earlier from the same Slack
   channel, or somebody configured the router), the approval was for another change: the
   commit is refused (`config-changed`), nothing is sent, and the change has to be dry-run
   again, which asks the approver again. A change the router already holds is refused the
   same way. A change set is dry-run again for every member before its first commit. It
   costs one more dry run per commit; `production: recheck_diff: false` turns it off. The
   audit log keeps `diff-rechecked`.

The analysis is computed once, in the proxy, from the diff before secrets are taken out,
stored with the request and **signed with the approval**: an approval counts only for the
analysis the approver was shown. It is deterministic, and holds only keywords from the
configuration, never values.

The topology is a file the policy has to name (a relative path is read next to the policy);
a policy without one does not load, because without it a change to a session or a link
could not be judged. `holddown init` writes one with your lab routers and no links:

    topology:
      file: topology.yaml

and the file lists the routers, their sites, loopbacks and interface addresses, and the
links between them:

    devices:
      vsrx1:
        site: ams
        loopbacks: [192.0.2.1]
        interfaces:
          ge-0/0/0: [10.0.1.1/30]
      vsrx2:
        site: lon
        loopbacks: [192.0.2.2]
        interfaces:
          ge-0/0/0: [10.0.1.2/30]
    links:
      - a: vsrx1:ge-0/0/0
        b: vsrx2:ge-0/0/0
        circuit: AMS-LON-01        # optional

A router's VRFs say which of its interfaces and loopbacks are not in the default VRF;
whatever no VRF lists is in the default:

    devices:
      vsrx1:
        interfaces:
          ge-0/0/0: [10.0.1.1/30]
          ge-0/0/1: [10.0.9.1/30]
        vrfs:
          CUST:
            interfaces: [ge-0/0/1]     # a unit is in its port's VRF unless listed itself
            loopbacks: [10.255.9.1]

A BGP neighbour in CUST is then placed on CUST's interfaces and loopbacks, so two VRFs may
use the same addresses. A link is physical and carries every VRF: it is listed once, under
`links`. Holddown also reads the BGP sessions of each VRF a router has in the topology,
one show command per VRF (`show bgp summary instance CUST` on Junos, `show ip bgp vpnv4
vrf CUST summary` on IOS and IOS XE, `show bgp vrf CUST summary` on IOS XR, `show ip bgp
summary vrf CUST` on EOS; SR Linux shows every network instance at once). In what a router
shows, in `established`, in a change file and in `expected_down`, a neighbour in a VRF is
`address@VRF`: `10.0.9.2@CUST`.

Limits, so that nobody reads more into the words than is there:

- **"Another path" means a link the IGP uses, or one with an Established BGP session of
  its own.** Holddown reads each router's OSPF and IS-IS adjacencies at the dry run (`show
  ospf neighbor` and `show isis adjacency` on Junos and IOS XR, `show ip ospf neighbor` and
  `show isis neighbors` on IOS, IOS XE and EOS, the state tree on SR Linux). A link of the
  topology that neither carries is not a path round anything, and the approver is told so;
  a link the IGP has an adjacency over that the file does not list is counted, named as
  "seen by the IGP". On a router that runs no IGP, or whose adjacencies could not be read,
  every link in the file counts. A path is a path whatever VRF it is in, and that routes
  for the same destinations arrive over it is not checked. An IGP neighbour is placed by
  its system ID (a router's name in the topology) or its router ID (a loopback there).
- **An IGP neighbour that is not the router the topology has at the other end of the link**
  is shown, and a change that would have been harmless for having another path is then
  "could not be judged": a topology that is wrong there may be wrong about that path too.
  Only where the topology has an address for the far port, and only for a neighbour the
  topology knows by its name, loopback or address. `holddown_compare_record` tells what else
  differs ([inventory.md](inventory.md)).
- **An IGP adjacency that was up at the dry run and is down before the commit** asks for
  the approval again (`state-changed`), as a BGP session or an interface does.
- **A neighbour in a VRF the topology does not give its router** is "impact not
  determined", and its session is not read (except on SR Linux, which shows them all): a
  change to it is not held to anything.
- **On Junos, `show bgp summary` lists the peers of every routing instance** under their
  bare addresses, so a neighbour in a VRF is also seen there as if it were in the default.
  Where a VRF peer has the same address as a default one, the default's state may be
  read wrong.
- **An iBGP or multihop session that flaps while its routers still reach each other** is
  judged by the routes it brings. At the dry run Holddown reads the prefixes the router
  has received from that neighbour and from each of its other Established neighbours in
  the same VRF (`show route receive-protocol bgp` on Junos, `show ip bgp neighbors ADDR
  routes` on IOS, IOS XE and EOS, `show bgp neighbor ADDR routes` on IOS XR,
  `received-routes` on SR Linux); at most 16 neighbours and 2000 prefixes each. How many
  each neighbour sent is read first, from the BGP summary: where one sent more than 2000
  (a full table), no routes are fetched, and the approver is shown the counts with
  "impact not determined". Every
  prefix also sent by a session that stays up: "disruptive, with a redundant path". Some
  sent over this one alone: "service impacting", with the prefixes named, though a less
  specific route (a default) may still cover them. Where they cannot be read: "impact not
  determined".
- **A whole BGP group is judged by its members**, read from the router at the dry run
  (`show bgp group NAME` on Junos, `show ip bgp peer-group NAME` on IOS, IOS XE and EOS,
  `show running-config router bgp` on IOS XR, the state tree on SR Linux); BGP as a whole
  by every session the router showed in that VRF. Sessions the change takes down together
  are judged together: a link that is a path only by one of them is no path round another.
  Where the members cannot be read, the group is "impact not determined".
- **Static routes, the IGP and routing policy** are placed where the diff allows. A static
  route added towards a next hop on a link of the topology has no impact; one removed has
  none where the router was not using it (its route to the prefix, read at the dry run,
  goes another way) and is "impact not determined" where it was. An interface taken out of
  the IGP, made passive, or given other authentication, area or network type is judged as
  that link going down; a metric changed, or the whole router drained (the overload or
  maximum metric), is "traffic may shift; nothing is cut"; the IGP removed as a whole takes every adjacency the router
  showed. A routing policy, prefix list or route map that nothing in the running
  configuration uses has no impact, nor has one the change brings in new. One that
  something uses is "impact not determined", bounded: each BGP neighbour it reaches
  (directly, through a peer group, or through a route map or policy that refers to it),
  in which direction, and which of the prefixes received from or sent to that neighbour
  it can touch: for a prefix list or prefix set, those within the entries the change
  touches; for a policy's own terms, every prefix through it. The prefixes are read at
  the dry run (counted first; not past 2000 a neighbour). What the policy then does to
  them, and what it refuses today, are not worked out. IGP settings that are not on
  one interface (reference bandwidth, an area as a whole) stay "impact not determined".
- **VLANs:** a new VLAN, tag or SVI takes nothing down. A changed one may disrupt the
  interface its line names; a VLAN changed or removed by itself is "impact not determined",
  as the change does not say which ports are in it.
- **A router or link missing from the topology** is "impact not determined", not "no
  impact": keep the file up to date with the network. An interface missing from it is
  judged by its IGP adjacency where it has one (the link is "seen by the IGP"), has no
  impact where it is down now, and is said to be an edge port, whose hosts or customers
  are not in the topology, where it is up with no adjacency.

## The topology from NetBox or Nautobot

With an `inventory` section, the topology can be read from the same source of truth, each
time the inventory is read:

    topology:
      source: inventory
      file: topology.yaml     # optional: what the source of truth does not hold

What is read:
- **Sites:** each device's site (its location on Nautobot).
- **Links:** an interface's cable to another device's interface, followed through a
  circuit where the cable ends on one, and named by the circuit's ID. Only a link in
  service counts: every cable on it has the status connected, and the circuit is active.
- **Addresses:** each interface's addresses from IPAM. One with the `loopback` role, or on
  an interface named like a loopback, is a loopback.
- **VRFs:** an interface's own VRF. An address's VRF in IPAM is not used: it is often an
  address space kept for bookkeeping, not a VRF on the router.

Management interfaces (`mgmt_only`) are left out. A loopback that two devices share in one
VRF (lab pairs that reuse addresses) cannot tell them apart, so it is left out for both.
From the file, a device the source of truth does not have, and links between devices it
does not link, are added.

A link that is planned, being decommissioned or on a circuit that is not active is left
out, because it is no path round another one. So is a link whose status the token may not
view. `topology-loaded` in the audit log names each with the reason. A link left out that
an IGP adjacency is up on still counts, as "seen by the IGP", and one that the file lists
is added. The status is what the source of truth records, not what the link does.

Every circuit on a link counts, also one behind a patch panel. Where Holddown cannot check
those, a link that starts at a patch panel is left out: on NetBox when some circuit is not
active and the token may not view circuit terminations, or NetBox is read through its MCP
server, which has no tool for a cable's path.

The read-only token needs to view these object types:

| Source | Object types |
|---|---|
| NetBox | `dcim.device`, `dcim.interface`, `dcim.site`, `extras.tag`, `ipam.ipaddress`, `ipam.vrf`, `circuits.circuit`, `circuits.circuittermination` |
| Nautobot | `dcim.device`, `dcim.interface`, `dcim.location`, `dcim.cablepath`, `extras.tag`, `extras.role`, `extras.status`, `ipam.ipaddress`, `ipam.vrf`, `circuits.circuit`, `circuits.circuittermination` |

Until the first read, the topology is what the file holds, or nothing. A read that fails
keeps the topology last read (`topology-unavailable` in the audit log); a missing link
makes the analysis "impact not determined", never "no impact". `topology-loaded` logs how
many routers and links each read found.

## Policy rules on the analysis

The analysis can decide what a production change meets, as findings of its own:

- **`no_redundant_path`**: the verdict is "Service impacting: no redundant path".
- **`impact_unknown`**: the verdict is "Impact not determined".
- **`impact_undeclared`**: a line of the analysis that says something is lost, or cannot
  be told, names routers, circuits or addresses of which the agent's `affected` mentions
  none. An agent is shown the analysis in the answer to its dry run, so it can name them.

Each can be given one action under `production`:

    production:
      impact:
        no_redundant_path: four_eyes
        impact_unknown: approve
        impact_undeclared: deny

- **`approve`**: a human approval, even for a change whose findings are all in
  `allow_findings`.
- **`four_eyes`**: an approval by someone other than the person the agent works for, for
  this request, whether or not `approvals: four_eyes` is on. The proxy then has to be
  started with `--user NAME`.
- **`deny`**: refused. Refused for `impact_undeclared` alone, the agent is told to dry-run
  again with an `affected` that names what Holddown found.

A finding with no action changes nothing. The same rules hold a change set, judged on the
analysis of the whole set. The findings are listed with the change's own in the approval
request and the audit log.

## The analysis in a model's words (optional)

The lines of the analysis are exact and, for a change that touches many links, long. A
policy can ask for a language model to say the same in two to four sentences for the
approver:

    impact_summary:
      model: claude-opus-5-5          # the default
      # key_file: ~/.config/holddown/anthropic_key
      # api: http://127.0.0.1:8080/   # another server that speaks Anthropic's Messages API
      # effort: low
      # timeout_seconds: 20

It needs the `summary` extra (`pip install 'holddown[summary]'`) and is off without the
section. `impact_summary: true` takes the defaults. The key is the one in `key_file`, or
what the `anthropic` package finds by itself (`ANTHROPIC_API_KEY` in the proxy's
environment, or a sign-in made with `ant auth login`). With `api`, requests go to that
address instead: an https one, or an http one on this host, such as a proxy that holds the
key or a model that runs locally; give such a server's own model name as `model`, and
`effort: ""` if it has no such setting.

With a summary, the approver is shown it in place of Holddown's lines, under Holddown's
own verdict:

    Holddown impact analysis: Traffic may shift; nothing is cut.
      │ This change enables ethernet-1/1 on leaf1, its uplink to spine1 (one of its two),
      │ which is currently down at both ends. It also changes the IGP metric on that link
      │ on both leaf1 and spine1. Traffic may move to other paths while the IGP
      │ converges, but nothing is cut.

The verdict on the first line is Holddown's, not the model's. The message does not say
that a model wrote the text below it: with `impact_summary` in the policy, that is how
every analysis is shown. The request's record names the model (`impact_summary.model`)
and keeps the lines the summary was written from (`impact.lines`), which are still what
is signed; without a summary they are what is shown.

What holds for it:

- **It is written once**, when the approval request is made, and kept with the request:
  `holddown show`, `holddown approve` and the Slack message show the same words.
- **The model is sent what Holddown worked out, and not the diff**: the verdict and lines
  of the analysis, the change's findings, the effects Holddown read out of the diff (a
  kind such as `link.down` or `igp.link`, a target and the keyword that changed), the
  typed values in it (for a known setting such as a metric, a local preference, a peer
  AS or an MTU: a number, an address or a fixed word such as `enable`, with the
  interface or neighbour it is on; for OSPF, IS-IS and BGP alike, never free text, and
  nothing from a line that holds a description or comment), and the routers of the change with their sites and links from the topology,
  so that it can say "leaf1's uplink to spine1, one of its two". The diff itself, and
  the agent's reason, summary and `affected`, are not sent: a description or comment the
  agent wrote never reaches the model. The policy file names where the rest goes; with
  Anthropic's API, those names, addresses and links leave your network.
- **It decides nothing.** The verdict, the findings and the policy's rules are worked out
  before the model is asked. Its words are not part of what an approver signs, and they
  are never sent to the agent.
- **It is checked before it is shown**: plain text of at most 900 characters, with no
  link and no IP address or prefix that the model was not sent. What fails is
  dropped.
- **No summary is not an error.** If the model cannot be reached, takes longer than
  `timeout_seconds`, declines or fails the check, the request is made without one and
  `impact-summary` in the audit log says why. With the default model on Anthropic's API, a
  request the model declines is retried by the API on another model (`fallbacks`).
- The request for approval waits for the model, for at most `timeout_seconds`.

The model can leave something out or put it wrongly, and the approver then sees only its
words and the verdict. Turn this on where that trade is acceptable; the diff below the
analysis is always shown as it is.
