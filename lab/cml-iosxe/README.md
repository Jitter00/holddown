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
| [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | the MCP server for NETCONF, the upstream Holddown guards here. It is a project of its own; `policy.yaml` runs it with `uvx`, at a pinned commit |
| `devices.json` | the routers' addresses and the lab's login |
| `policy.yaml` | the Holddown policy for this lab |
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

**Prompt 5 fails on this image for a BGP change.** An approved BGP change that is committed
with a timer and left unconfirmed is still in the running configuration after the timer. A
change under `router bgp` puts IOS XE's NETCONF service into "running configuration sync
needed", and when the timer runs out the router synchronises its data store from the running
configuration instead of restoring the old one. `cancel-commit` answers `ok` and leaves the
change in place too. Changes that need no such sync, such as an interface description or a
static route, are rolled back. Turning `netconf-yang feature side-effect-sync` off, or
keeping the session open, changes nothing.

**The lab server undoes such a change itself.** Before a timed commit on IOS XE it keeps
the configuration it read, and starts a watchdog (the server's own file run with `--watch`)
that outlives the server and the agent's connection. Fifteen seconds after the timer, if the
change was not confirmed and is still there, the watchdog replaces the top-level parts of
the configuration the change touched (for a BGP change, `router`) with what they held
before, and saves. A change the router has already undone and a confirmed change are left
alone. `watchdog.log`, in `netconf-rollback` under the server's state folder, records each
case.

## The server

[multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) has these tools: `get_router_list`, `get_config`, `get_facts`, `get_state`, `execute_command`,
`execute_command_batch`, `load_and_commit_config` and `confirm_commit`.

- **A change is XML in the router's own model**, Cisco-IOS-XE-native, as `get_config` returns
  it. Something is removed with `nc:operation="remove"` on its element.
- **The dry run is the router's.** The server loads the change into the candidate
  configuration and has the router validate it; a wrong value or an unknown element is
  refused there. It then compares candidate with running and prints one line per leaf that
  differs, as its path with list keys in brackets:
  `+ interface GigabitEthernet[2] description = to xe2`. The candidate is discarded.
  Holddown reads such a line as a path of element names and judges it by those names
  alone. A key or a value cannot pass for part of the path: the server writes a `]` in a
  key, a backslash and anything unprintable (a line break among them) as an escape.
- **List keys come from the routers' own YANG modules.** Run once, and again after a
  software upgrade:

      uvx --from "git+https://github.com/Jitter00/multivendor-netconf-mcp@f97be190a2876b9f4f1e1ecc592a57e008ee03ae" \
          multivendor-netconf-mcp -f lab/cml-iosxe/devices.json --models

  For every router in the file it fetches the modules of the configuration model from the
  router (NETCONF `get-schema`), works out the keys of every list and keeps them in
  `netconf-models` under the server's state folder
  (`~/.local/state/multivendor-netconf-mcp`). Routers that announce the same modules
  share one table, so each software release is read once, in about half a minute. A change line then names an entry by all of its keys:
  `+ ip route ip-route-interface-forwarding-list[10.77.0.0,255.255.0.0] mask = ...`.
- **The rollback is a NETCONF confirmed commit**, with a persist id so that it outlives the
  session that made it; `confirm_commit` names that id from a new session. IOS XE needs
  `netconf-yang feature candidate-datastore` for this.
- **A commit without a timer and `confirm_commit` also save** to the startup configuration.
- **Show commands go over the SSH command line**, since that is where an engineer checks a
  result. `get_config` reads over NETCONF.

The server applies no rules: connected directly, it commits what it is given.

It checks a router's host key against `known_hosts` unless told not to. `devices.json` here
sets `"host_key_check": false`: the lab's routers make new keys each time the lab is built.
Leave the check on for routers that keep theirs.

The reply to a commit ends with the change list of that commit, worked out under the same
lock as the commit. Holddown holds it against the dry run's and refuses to confirm when
they differ.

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
- **Without the router's model the server guesses list keys.** Until `--models` has been
  run (see "The server"), it tells the entries of a list apart by their first leaf.
  Entries that share it (two static routes to one prefix with different masks) are not
  compared with each other: each one that changed is listed whole, as removed and as added.
- **Element names are printed without their module.** The comparison keeps same-named
  elements of different modules apart, but both print as the same path.
- **A change made on the command line during the timer** was not tested: whether the router
  refuses it, or undoes it with the rest.
- `get_config` returns the configuration as the router holds it, including password hashes,
  and a dry run that removes a user prints that user's hash. Holddown does not filter what
  the router returns.
