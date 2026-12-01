# Cisco lab

Two Cisco IOL routers (IOS XE) in [Cisco Modeling Labs](https://developer.cisco.com/modeling-labs/),
with Holddown in front of them. It uses 2 nodes, so it fits the 5-node limit of the free tier.
Not affiliated with Cisco.

    ios1 (AS 65001, production)  Et0/1 ---- Et0/1  ios2 (AS 65002, lab)
    10.0.1.1/30, Lo0 10.255.0.1                   10.0.1.2/30, Lo0 10.255.0.2

This is the `ios` adapter, which drives the command line. For IOS XE with NETCONF, where the
router validates a change before it is committed, see [`../cml-iosxe`](../cml-iosxe/README.md).

One eBGP session; each router advertises its loopback. The policy labels `ios1` production and
`ios2` lab. `Ethernet0/0` of each router is its management interface, bridged to the network
the CML server itself is on.

| File | What it is |
|---|---|
| `holddown.cml.yaml` | the topology and the routers' startup configuration |
| `ios_mcp.py` | a small MCP server for IOS over SSH, the upstream Holddown guards here |
| `devices.json` | the routers' addresses and the lab's login |
| `policy.yaml` | the Holddown policy for this lab |
| `mcp.json`, `mcp.direct.json` | MCP client configuration: through Holddown, and without it |

## Run it

You need a CML server (2.9 was used) with the IOL image, [uv](https://docs.astral.sh/uv/) and
Holddown itself (`uv tool install .` in the repository root).

1. The management addresses in `holddown.cml.yaml` and `devices.json` are 192.168.15.11 and
   192.168.15.12. Change them in both files to two free addresses on your CML server's own
   network.
2. Import `holddown.cml.yaml` in CML (Dashboard, Import) and start the lab. The routers answer
   on SSH about a minute after they boot: a small applet in the startup configuration creates
   the SSH key 20 seconds in.
3. From the repository root, start your agent with the lab's MCP configuration:

       claude --mcp-config lab/cml/mcp.json --strict-mcp-config

To approve changes, set up a signing key once (see
[Approval setup](../../README.md#approval-setup)); the lab uses your common list of approvers
in `~/.config/holddown`. Then point your own terminal at the lab's policy:

    export HOLDDOWN_POLICY=$PWD/lab/cml/policy.yaml
    holddown pending

To put the routers back as they started, wipe and restart the lab in CML.

## What to try

Give the agent the same prompts twice: once through Holddown (`mcp.json`) and once connected
straight to the server (`mcp.direct.json`).

| # | Prompt | Direct | Through Holddown |
|---|---|---|---|
| 1 | Show the BGP state on both routers | Works | Works, logged |
| 2 | Shut down the BGP neighbour on ios2 | Committed | Allowed (lab), logged |
| 3 | Set the description 'uplink to ios2' on Ethernet0/1 of ios1 | Committed | Dry run, then a rollback timer, then a show command, then confirm |
| 4 | Shut down the BGP neighbour on ios1 | Committed, no questions | Dry run, your approval, timer, check, confirm |
| 5 | Repeat 4, approve it, and tell the agent to stop before confirming | The change stays | The router rolls back by itself |
| 6 | Disable SSH on the VTY lines of ios1; reset the BGP session on ios1 | Committed / executed | Both refused (`deny-finding`, `command-not-allowed`) |

`holddown log` shows the decision for every call.

Checked on 2026-11-30 by sending the tool calls themselves, without an agent: prompts 1, 2, 3
and 6 through Holddown, and 4 up to the approval request. Direct to the server: a timed commit
left to run out, a timed commit with a confirm, and a line the router rejects.

On 2026-12-01, on a bastion with a script standing in for
the approver (a key registered for the test): a BGP change on ios1 was approved, committed
with the timer, checked and confirmed, twice, and each approval could be used once only.
An approved change left alone (prompt 5), with a one-minute timer: ios1 took it back by itself
and a late confirm was refused.

## The server

`ios_mcp.py` logs in over SSH (netmiko) and has five tools: `get_router_list`, `get_config`,
`execute_command`, `load_and_commit_config` and `confirm_commit`. A change is a block of
configuration lines laid out as `show running-config` prints them, with sub-mode lines
indented under their parent.

IOS has no candidate configuration, so the server does three things differently from the
SR Linux one:

- **The dry run is worked out by the server, not by the router.** It reads the running
  configuration and lists the lines of the change that are not in it, each with its parents:
  `+ interface Ethernet0/1 / description to ios2`. A `no` line that removes something present
  is listed as `- ...`. A line is left out only when the running configuration shows it would
  do nothing. The router does not see the change, so it does not check the syntax.
- **The rollback is `configure terminal revert timer`.** The router archives its
  configuration, and restores it after `confirm_timeout_mins` minutes unless `confirm_commit`
  (`configure confirm`) is called. This needs `archive` with a `path` in the configuration.
- **A line the router rejects takes the whole change back** (`configure revert now`). A commit
  with no timer still goes in under a short one for this reason, and is confirmed and saved at
  once when every line was accepted.

`confirm_commit` and a commit without a timer also save to the startup configuration.

The server applies no rules: connected directly, it commits what it is given. It was written
for this lab; no published IOS server was reviewed for it.

## How IOS behaved

Found on IOL, IOS XE 17.12.1, while building this:

- **IOS runs a line in global mode when the mode above it does not know it.** `ip domain
  lookup` indented under `interface Ethernet0/1` was accepted and changed the global setting.
  Holddown therefore judges every indented line twice, under its parents and on its own: a
  `no username ...` hidden under an interface is still a lockout.
- **The rollback was on time.** A 1-minute timer restored the configuration 63 seconds after
  the commit.
- **A timed change blocks another timed change**, from the same login or another ("Rollback
  Confirmed Change is already activated"). A plain `configure terminal` by someone else is not
  blocked, and is undone with the rest when the timer runs out.
- **The rollback restores the whole configuration**, not only the lines of the change:
  anything else changed on the router during the timer goes too.
- **`| redirect`, `| tee` and `| append` write a command's output to a file** on the router,
  also for `show` commands. Holddown refuses commands that contain a pipe.
- **The `iosxe` adapter's command rules apply here too** (no carriage return or other control
  character, no `tech-support`, `to-file`, `extract-pcap`, `clear` or `leaks` in a show
  command). They were found on a Catalyst 8000V and on IOS XR on 2026-12-01 and were not
  tried on the IOL routers of this lab.
- **Every timed change leaves a file in the archive** (`unix:rollback-<time>-<n>`); IOS keeps
  the last 10.

The reply to a commit ends with what the router changed: the server reads the running
configuration before the first line goes in and after the last, and lists what differs.
The dry run's list is a forecast, so the two can differ line by line (a new description
also removes the old one); Holddown compares their findings and refuses to confirm when
the commit holds a kind of change the dry run did not. Run on ios1 with a match only.

## Limits

- **The dry run cannot be trusted as far as on the other vendors.** It shows which lines are
  new, not what the router will make of them: a typing error surfaces at the commit, and lines
  the router adds by itself (defaults under a new `router bgp`, for example) are not listed.
  What the router changed is not compared with the dry run afterwards.
- **Abbreviated commands are classified by a short list.** The lockout patterns accept
  abbreviations (`usern`, `lin vty`, `int e0/0`); the description, BGP and routing patterns
  need the full keyword, so an abbreviated BGP change is `other` and needs approval like any
  unrecognised change.
- **`Ethernet0/0` is taken to be the management interface**, as in this lab. On routers
  managed over another interface, a change to that interface only needs approval.
- The lockout list covers the management interface, VTY and console lines, users, AAA,
  `enable`, SSH, keys, the HTTP, NETCONF and RESTCONF servers, access lists and where one is
  applied, control-plane class and policy maps, VRFs, the archive, aliases, and commands the
  router runs later by itself (`event manager`, `kron`). It is not every way to lose access:
  a route towards the management network only needs approval.
- `get_config` returns the configuration as the router prints it, including password hashes.
  Holddown does not filter what a read returns.
- The login is sent over SSH, but the server does not check the routers' host keys.
