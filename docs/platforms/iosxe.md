# Cisco IOS XE over NETCONF: the `iosxe` adapter

What the `iosxe` adapter expects of its upstream server, how a change is written and rolled back, and how IOS XE behaved when this was built. A lab to try it in is in [`lab/cml-iosxe/`](../../lab/cml-iosxe/README.md).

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

      uvx --from "multivendor-netconf-mcp==0.7.0" \
          multivendor-netconf-mcp -f ~/.config/holddown/devices.json --models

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

It checks a router's host key against `known_hosts` unless told not to. The lab's `devices.json`
sets `"host_key_check": false`: its routers make new keys each time the lab is built.
Leave the check on for routers that keep theirs.

The reply to a commit ends with the change list of that commit, worked out under the same
lock as the commit. Holddown holds it against the dry run's and refuses to confirm when
they differ.

## How IOS XE behaved

Found on Catalyst 8000V, IOS XE 17.13.1, while building this. The rollback was tried again
on 26.02.01 (next section):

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

## Which releases undo an unconfirmed change

A confirmed commit that is not confirmed should be rolled back by the router when its timer
runs out (RFC 6241). Holddown and its server rely on the router for that. **Older IOS XE
releases leave some changes in place; 26.02.01 undoes them all. Run a release that does, and
check yours before relying on it.** Which release was the first is not known: nothing
between 17.13.1a and 26.02.01 was tested.

Tested in December 2026 with NETCONF sent straight to the router, without the server: edit
the candidate, `commit` with `confirmed`, a timeout of 30 or 60 seconds and a persist id,
close the session, wait past the timeout, read the running configuration.

| Change | CSR 1000V 17.3.8a | Catalyst 8000V 17.12.2 | Catalyst 8000V 17.13.1a | Catalyst 8000V 26.02.01 |
|---|---|---|---|---|
| Interface description | undone | undone | undone | undone |
| BGP neighbour (`neighbor 192.0.2.99 remote-as 65099`) | **not undone** | **not undone** | **not undone** | undone |
| BGP neighbour description | not tested | **not undone** | **not undone** | undone |
| BGP `network` under the address family | not tested | **not undone** | **not undone** | undone |
| Local user (`username timertest privilege 1`) | undone | **not undone** | **not undone** | undone |
| `line vty 0 4` / `exec-timeout` | not tested | **not undone** | **not undone** | undone |

Undone on 17.13.1a and 26.02.01, and not tested on 17.3.8a: a static route, an OSPF network,
a new OSPF process, an OSPF cost on an interface, an IS-IS timer, a prefix list, a route map,
an access list, a VRF, a new loopback, a secondary address, an interface shutdown, an NTP
server, a logging host, the SNMP location, the hostname, a banner, and a class map with a
policy map. On 17.12.2 (a Cisco DevNet sandbox) the same changes were undone, except two that
could not be tested there: the interface shutdown and the secondary address.

**To check your release**, run [`lab/cml-iosxe/timer_test.py`](../../lab/cml-iosxe/timer_test.py)
against a lab router. It runs the 24 cases and writes what was applied and what was left for
each. Give it your interface, AS number and an existing BGP neighbour with `--interface`,
`--as` and `--neighbor`; `--only bgp-neighbor,username,line-vty` takes about three minutes.
Use a lab router: it changes BGP, users and VTY lines, and one case shuts the interface down.
The runs behind the table are next to it: `results-xe3.json` (26.02.01), `results-xe2.json`
(17.13.1a) and `results-cat8k.json` (17.12.2); 17.3.8a was tested by hand and has no file.

**On a release that leaves a change in place**, Holddown says so and does not repair it.
After the timer it asks the router with a new dry run, and when the change is still there it
alerts the agent and the people it notifies. `rollback_commit` ends in an error there when
the cancel changed nothing.

On 26.02.01 these were tried as well: `cancel-commit` undoes a BGP change at once, a confirm
or a cancel after the timer is refused ("incorrect persist-id"), and the candidate is clean
after the timer.

What goes with a change that is not undone (17.13.1a):

- **The log names it at the commit.** `%DMI-5-SYNC_NEEDED: Configuration change requiring
  running configuration sync detected - 'router bgp 65002'` is logged every five seconds
  for the whole timer. A change that is undone logs no such line at its commit.
- **At the timeout the router synchronises instead of restoring.** For a change it undoes,
  the log shows `%DMI-5-CONFIG_I: Configured from NETCONF/RESTCONF by system` one timer after
  the commit. For a BGP change that line is missing, and `SYNC_START` and `SYNC_COMPLETE`
  appear in its place.
- **The router's own notifications say so.** A session subscribed to NETCONF notifications
  receives `netconf-confirmed-commit` with `timeout`, then a `netconf-config-change` made by
  the server: a `replace` of the description for the interface change, but a `create` of
  neighbour 192.0.2.99 for the BGP change.
- **Nothing is left pending.** After the timeout `cancel-commit` with the persist id is
  refused ("incorrect persist-id"): the router holds the change as ordinary configuration.

Two more things seen during these tests:

- **The NETCONF running data store can lack configuration that the router has**, and
  waiting does not help. Readings on 17.13.1a after some of these tests had no BGP
  configuration at all, or lacked a neighbour, while the command line showed both. One case
  repeats every time: `network`, `redistribute` and a neighbour's route map written directly
  under `router bgp` are not in the reading until an `address-family ipv4` exists. On
  26.02.01 `network` and `redistribute` are missing in the same way.
- **After the timer undoes a change, 17.13.1a still holds the edit in the candidate**, and
  the next commit brings it back unless the candidate is discarded first. 26.02.01 does not.

IOL 17.12.1 has no `netconf-yang`; its command-line rollback (`configure terminal revert
timer`, the `ios` adapter's) undid a BGP neighbour, a neighbour description, a local user and
an interface description.

## Limits

- **The rollback is only as good as the router's.** Up to 17.13.1a the timer leaves a BGP
  change in place, and on some releases a local user or a VTY line setting (previous
  section). Earlier versions of the server restored those changes themselves; that is gone.
- **Do not use multivendor-netconf-mcp 0.5.1 or older with IOS XE.** Its own rollback can
  delete BGP configuration that the change did not touch, and saves the result to startup.
- **XML is more work for the agent than command lines**, and the element names have to match
  the model exactly. Reading the part to change with `get_config` first avoids most errors.
- **`GigabitEthernet1` is taken to be the management interface**, as in the lab, unless an inventory
  names another. On routers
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
