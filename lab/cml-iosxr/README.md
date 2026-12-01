# Cisco IOS XR lab (NETCONF)

Two IOS XRv 9000 routers in [Cisco Modeling Labs](https://developer.cisco.com/modeling-labs/),
configured over NETCONF, with Holddown in front of them. Each router is set to 16 GB of
memory and 4 CPUs (the image's minimum is 10 GB and 2). Not affiliated with Cisco.

    xr1 (AS 65001, production)  Gi0/0/0/0 ---- Gi0/0/0/0  xr2 (AS 65002, lab)
    10.0.3.1/30, Lo0 10.255.0.31                          10.0.3.2/30, Lo0 10.255.0.32

One eBGP session; each router advertises its loopback. The policy labels `xr1` production and
`xr2` lab. `MgmtEth0/RP0/CPU0/0` of each router is its management interface, bridged to the
network the CML server itself is on.

| File | What it is |
|---|---|
| `holddown.cml.yaml` | the topology and the routers' startup configuration |
| `../netconf_mcp.py` | the MCP server for NETCONF, shared with the IOS XE lab |
| `devices.json` | the routers' addresses and the lab's login |
| `policy.yaml` | the Holddown policy for this lab |
| `mcp.json`, `mcp.direct.json` | MCP client configuration: through Holddown, and without it |

## Run it

You need a CML server (2.9 was used) with the IOS XRv 9000 image and room for it,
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
[Approval setup](../../README.md#approval-setup)); the lab uses your common list of approvers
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

Checked on 2026-11-30 by sending the tool calls themselves, without an agent: prompts 1, 2, 3
and 6 through Holddown, a timed change left to run out, and 4 up to the approval request.
Direct to the server, on `xr2`: a timed commit left to run out, one confirmed, a late and a
repeated confirm, and changes the router rejects.

Also run the same day by Claude Code on a separate agent machine, through a bastion
([reference deployment](../../README.md#reference-deployment-agent-separate-from-the-holddown-bastion)):
all six prompts. The agent wrote the XML itself from `get_config` and the tool descriptions,
and every decision matched the table. For 4 and 5 a script on the bastion stood in for the
approver, signing with a key registered for the test: an approved change was committed and
confirmed, the spent approval could not be used again, and an approved change left
unconfirmed was rolled back by the router.

## The server

The same `netconf_mcp.py` as for IOS XE, with `"platform": "iosxr"` in the device list. What
differs on IOS XR:

- **A change is XML in the Cisco-IOS-XR-um-\* models** (the "unified" ones, which follow the
  command line), for example:

      <interfaces xmlns="http://cisco.com/ns/yang/Cisco-IOS-XR-um-interface-cfg">
        <interface><interface-name>GigabitEthernet0/0/0/0</interface-name>
          <description>to xr2</description>
        </interface>
      </interfaces>

- **A line of the dry run starts with the name of its model's top element:**
  `+ interfaces interface[GigabitEthernet0/0/0/0] description = to xr2`,
  `+ router bgp as[65001] neighbors neighbor[10.0.3.2] shutdown`.
- **Nothing is saved separately.** A commit on IOS XR is kept across a restart.
- **A confirm is checked first.** See below.

## How IOS XR behaved

Found on IOS XRv 9000, IOS XR 7.11.1, while building this:

- **Every setting shows in two model families**, the unified one and an older one
  (`Cisco-IOS-XR-*-cfg`), and a write through either shows in both. The dry run compares the
  unified family, so Holddown refuses a change written in any other.
- **The candidate is private to a session**, unlike IOS XE, where it is shared.
- **The router's validation checks the model only.** A wrong value or unknown element is
  refused when the change is loaded. A BGP neighbour pointing at a route policy that does not
  exist passes the dry run and fails at the commit, with nothing applied. An interface
  address that overlaps the management network is accepted and committed.
- **The rollback was a little late.** 60-second timers restored the configuration after 60
  to 69 seconds.
- **Without a persist id, closing the session rolls the change back at once**, as on IOS XE;
  with one, a later session can confirm it.
- **A pending confirmed commit locks the configuration** for other NETCONF sessions
  ("Datastore locked"), and a commit from the command line during the timer said "No
  configuration changes to commit" and did not make the change permanent.
- **The router answers "ok" to a confirm when nothing is pending**, including after the timer
  has already undone the change. The server therefore asks first whether a confirmed commit
  is pending (the router refuses to validate while one is) and reports an error if not.
- **`cancel-commit` with a persist id does not cancel.** It returns "ok", the change stays
  until the timer, and after it a plain commit from another session made the change
  permanent. The server never sends it.
- **New SSH connections are rate-limited.** By default the router resets one that follows
  another within about a second. The lab's startup configuration sets
  `ssh server rate-limit 600`, and the server retries a failed connection.
- **`| file` writes a command's output to a file on the router**, also for `show` commands.
  Holddown refuses commands that contain a pipe.
- **`show tech-support` writes a file with no pipe at all.** Each run on xr2, also of one
  area (`show tech-support eem`), left an archive in `harddisk:/showtech/`. Holddown refuses
  a show command with the word `tech-support`, whole or cut short (`show tech`).
- **A carriage return inside a command starts a second command** on the SSH command line:
  `show clock<CR>show ...` ran both. Holddown refuses a command that holds anything but
  printable ASCII.

The reply to a commit ends with the change list of that commit, worked out under the same
lock as the commit. Holddown holds it against the dry run's and refuses to confirm when
they differ. Run on xr1 with matching lists only.

## Limits

- **`MgmtEth...` interfaces are taken to be the management interfaces.** On routers managed
  in-band, a change to that interface only needs approval.
- The lockout list covers the management interface, the SSH server, AAA and users, the
  NETCONF agent, lines, access lists and where one is applied, LPTS, VRFs, the event
  manager and the Linux side (`tpa`, `linux`). It is not every way to lose access, and the router's
  validation does not help: removing the SSH server passes it.
- **The router's own diff is not used.** IOS XR can print the pending change as command lines
  (`get-cli-config-diff`); the dry run shows the server's comparison instead, as for IOS XE.
- `get_config` returns the configuration as the router holds it, including password hashes,
  and a dry run that removes a user prints that user's hash.
