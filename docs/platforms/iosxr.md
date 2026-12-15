# Cisco IOS XR over NETCONF: the `iosxr` adapter

What the `iosxr` adapter expects of its upstream server, how a change is written and rolled back, and how IOS XR behaved when this was built. A lab to try it in is in [`lab/cml-iosxr/`](../../lab/cml-iosxr/README.md).

## The server

The same server as for IOS XE, with `"platform": "iosxr"` in the device list. What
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
  Holddown judges it by its element names alone, as for IOS XE.
- **List keys come from the router's own YANG modules**, as for IOS XE, after one run of
  the server's `--models` (the command is in [iosxe.md](iosxe.md)).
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
  another within about a second. The startup configuration of the lab's routers sets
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
they differ.

## Limits

- **`MgmtEth...` interfaces are taken to be the management interfaces.** On routers managed
  in-band, a change to that interface only needs approval.
- The lockout list covers the management interface, the SSH server, AAA and users, the
  NETCONF agent, lines, access lists and where one is applied, LPTS, VRFs, the event
  manager and the Linux side (`tpa`, `linux`). It is not every way to lose access, and the router's
  validation does not help: removing the SSH server passes it.
- **Without the router's models the server guesses list keys**, as for IOS XE: until
  `--models` has been run, entries of a list that share their first leaf are each listed
  whole when they change. Element names are printed without their module.
- **The router's own diff is not used.** IOS XR can print the pending change as command lines
  (`get-cli-config-diff`); the dry run shows the server's comparison instead, as for IOS XE.
- `get_config` returns the configuration as the router holds it, including password hashes,
  and a dry run that removes a user prints that user's hash.
