# Cisco IOS XE lab (NETCONF)

Two Catalyst 8000V routers in [Cisco Modeling Labs](https://developer.cisco.com/modeling-labs/),
configured over NETCONF, with Holddown in front of them. Each router takes 4 GB of memory.
Not affiliated with Cisco.

    xe1 (AS 65001, production)  Gi2 ---- Gi2  xe2 (AS 65002, lab)
    10.0.2.1/30, Lo0 10.255.0.21              10.0.2.2/30, Lo0 10.255.0.22

One eBGP session; each router advertises its loopback. The policy labels `xe1` production and
`xe2` lab. `GigabitEthernet1` of each router is its management interface, bridged to the
network the CML server itself is on.

This is the `iosxe` adapter; [`../cml-iosxr`](../cml-iosxr/README.md) is the same for IOS XR.
The `ios` adapter in [`../cml`](../cml/README.md) drives the
command line instead, for classic IOS and for routers without NETCONF.

| File | What it is |
|---|---|
| `holddown.cml.yaml` | the topology and the routers' startup configuration |
| `../netconf_mcp.py` | a small MCP server for NETCONF, the upstream Holddown guards here |
| `devices.json` | the routers' addresses and the lab's login |
| `policy.yaml` | the Holddown policy for this lab |
| `mcp.json`, `mcp.direct.json` | MCP client configuration: through Holddown, and without it |

## Run it

You need a CML server (2.9 was used) with the Catalyst 8000V image,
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
[Approval setup](../../README.md#approval-setup)); the lab uses your common list of approvers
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

Checked on 2026-11-30 by sending the tool calls themselves, without an agent: prompts 1, 2, 3
and 6 through Holddown, a timed change left to run out, and 4 up to the approval request.
Direct to the server: a timed commit left to run out, one confirmed, and values the router
rejects.

On 2026-12-01, on a bastion with a script standing in for
the approver (a key registered for the test): a BGP change on xe1 was approved, committed
with the timer, checked and confirmed, twice, and each approval could be used once only.

**Prompt 5 fails on this image for a BGP change.** On 2026-12-01 an approved BGP change
(a neighbour description on xe1) was committed with a 60-second timer and left alone: after
the timer it was still in the running configuration. It was reproduced with nothing sent to
the router during the timer. The router's log shows why: a change under `router bgp` puts
IOS XE's NETCONF service into "running configuration sync needed", and when the timer runs
out the router synchronises its data store from the running configuration instead of
restoring the old one. `cancel-commit` answers `ok` and leaves the change in place too. An
interface description and a static route, which need no such sync, were rolled back. Cisco's
configuration guide says a confirmed commit is rolled back when its timer runs out and lists
no exception, and no public bug report was found; turning `netconf-yang feature
side-effect-sync` off, or keeping the session open, changed nothing.

**The lab server now undoes such a change itself.** Before a timed commit on IOS XE it keeps
the configuration it read, and starts a watchdog (the server's own file run with `--watch`)
that outlives the server and the agent's connection. Fifteen seconds after the timer, if the
change was not confirmed and is still there, the watchdog replaces the top-level parts of
the configuration the change touched (for a BGP change, `router`) with what they held
before, and saves. Run on 2026-12-01: the BGP change was restored about 30 seconds after
its timer without the BGP session resetting, a static route the router had already undone
was left alone, and a confirmed change was not touched. `watchdog.log`, in
`netconf-rollback` under Holddown's state folder, records each case.

## The server

`netconf_mcp.py` has five tools: `get_router_list`, `get_config`, `execute_command`,
`load_and_commit_config` and `confirm_commit`.

- **A change is XML in the router's own model**, Cisco-IOS-XE-native, as `get_config` returns
  it. Something is removed with `nc:operation="remove"` on its element.
- **The dry run is the router's.** The server loads the change into the candidate
  configuration and has the router validate it; a wrong value or an unknown element is
  refused there. It then compares candidate with running and prints one line per leaf that
  differs, as its path with list keys in brackets:
  `+ interface GigabitEthernet[2] description = to xe2`. The candidate is discarded.
- **The rollback is a NETCONF confirmed commit**, with a persist id so that it outlives the
  session that made it; `confirm_commit` names that id from a new session. IOS XE needs
  `netconf-yang feature candidate-datastore` for this.
- **A commit without a timer and `confirm_commit` also save** to the startup configuration.
- **Show commands go over the SSH command line**, since that is where an engineer checks a
  result. `get_config` reads over NETCONF.

The server applies no rules: connected directly, it commits what it is given. It does not
check the routers' host keys.

The reply to a commit ends with the change list of that commit, worked out under the same
lock as the commit. Holddown holds it against the dry run's and refuses to confirm when
they differ. This was run on IOS XR, not on IOS XE.

## How IOS XE behaved

Found on Catalyst 8000V, IOS XE 17.13.1, while building this:

- **A wrong value is refused when it is loaded**, before any commit ("invalid-value",
  "unknown-element"), with the path of the element at fault.
- **The rollback was on time.** 60-second timers restored the configuration after 61 to 65
  seconds.
- **Without a persist id, closing the session rolls the change back at once.** With one, the
  change stays until the timer and can be confirmed from another session.
- **A pending confirmed commit locks the configuration.** Another session's commit or dry run
  is refused ("the configuration database is locked", "incorrect persist-id") until it is
  confirmed or rolled back. Nobody else's NETCONF commit can make it permanent.
- **The candidate is shared between sessions.** During a pending commit, discarding the
  candidate returns it to the pending change. The server takes the candidate's lock for every
  dry run and commit and empties it first.
- **The same configuration shows in several models.** The native one holds all of it; the
  IETF and OpenConfig models repeat parts. The dry run compares the native model only, so
  Holddown refuses a change written in any other: it would change the router without
  showing up in a way the rules know.
- **Some `show` commands write, clear or probe, with no pipe.** On xe2,
  `show logging process ios to-file bootflash:x` wrote the file. The router's help lists
  `extract-pcap` next to it ("Extract pcap data to a file"), `clear` after
  `show platform hardware qfp active statistics drop` ("Clear stats after reading") and
  `show memory debug leaks` ("Run the leak detector"); those three were not run. Holddown
  refuses a show command with one of these words or `tech-support`, whole or cut short.
- **A carriage return inside a command starts a second command** on the SSH command line:
  `show clock<CR>show ip interface brief` ran both. Holddown refuses a command that holds
  anything but printable ASCII.

## Limits

- **On IOS XE 17.13 the router's own timer does not undo a BGP change**: see above. The lab
  server's watchdog does, up to about half a minute later than the timer. It restores whole
  top-level parts, so a change somebody else made to the same part during the timer is
  undone with it. If the machine running the server goes down before the timer, nothing
  undoes the change.
- **XML is more work for the agent than command lines**, and the element names have to match
  the model exactly. Reading the part to change with `get_config` first avoids most errors.
- **`GigabitEthernet1` is taken to be the management interface**, as in this lab. On routers
  managed over another interface, a change to that interface only needs approval.
- The lockout list covers the management interface, lines, users, AAA, `enable`, SSH, keys,
  the HTTP, NETCONF and RESTCONF servers, access lists and where one is applied,
  control-plane policing, VRFs, and commands the router runs later by itself
  (`event manager`, `kron`). It is not every way to lose access: a route towards the
  management network only needs approval.
- **A change made on the command line during the timer** was not tested: whether the router
  refuses it, or undoes it with the rest.
- `get_config` returns the configuration as the router holds it, including password hashes,
  and a dry run that removes a user prints that user's hash. Holddown does not filter what
  the router returns.
