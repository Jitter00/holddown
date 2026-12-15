# Cisco IOS over SSH: the `ios` adapter

What the `ios` adapter expects of its upstream server, how a change is written and rolled back, and how IOS behaved when this was built. A lab to try it in is in [`lab/cml/`](../../lab/cml/README.md). For IOS XE with NETCONF, where the router validates a change before it is committed, see [iosxe.md](iosxe.md).

## The server

`holddown-ios-mcp` logs in over SSH (netmiko) and has five tools: `get_router_list`, `get_config`,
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
- **A change goes in under the configuration lock**: `configure terminal lock revert timer
  N`. While its lines go in, nobody else can enter configuration mode ("Configuration mode
  is locked by process ..."), and a session already in it is put back to exec mode at its
  next line. When somebody else holds the lock, the server changes nothing and says so. The
  lock ends at `end`, so it does not cover the rollback timer that follows (see below).
- **The rollback is `configure terminal revert timer`.** The router archives its
  configuration, and restores it after `confirm_timeout_mins` minutes unless `confirm_commit`
  (`configure confirm`) is called. This needs `archive` with a `path` in the configuration.
- **A line the router rejects takes the whole change back** (`configure revert now`). A commit
  with no timer still goes in under a short one for this reason, and is confirmed and saved at
  once when every line was accepted.

`confirm_commit` and a commit without a timer also save to the startup configuration.

The server applies no rules: connected directly, it commits what it is given. It was written
for Holddown; no published IOS server was reviewed for it.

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
  blocked once the change's lines are in, and is undone with the rest when the timer runs
  out.
- **`configure terminal lock` needs no global setting** (`configuration mode exclusive` is
  not configured on the lab routers), and goes with `revert timer` in one command. Tried on
  2026-12-14: a second session was refused while the lock was held, and could configure
  again once the first one left configuration mode. `show configuration lock` shows who
  holds it.
- **The rollback restores the whole configuration**, not only the lines of the change:
  anything else changed on the router during the timer goes too. So the server keeps the
  running configuration as it was right after the commit, and **refuses the confirm when
  somebody else configured the router since**: it lists what changed, and confirms and
  saves nothing. A person decides on the router (`configure confirm`, or letting the timer
  run). A router that has already rolled back is told apart: it is back as it was before
  the commit.
- **`| redirect`, `| tee` and `| append` write a command's output to a file** on the router,
  also for `show` commands. Holddown refuses commands that contain a pipe.
- **The `iosxe` adapter's command rules apply here too** (no carriage return or other control
  character, no `tech-support`, `to-file`, `extract-pcap`, `clear` or `leaks` in a show
  command).
- **Every timed change leaves a file in the archive** (`unix:rollback-<time>-<n>`); IOS keeps
  the last 10.

The reply to a commit ends with what the router changed: the server reads the running
configuration before the first line goes in and after the last, and lists what differs.
The dry run's list is a forecast, so the two can differ line by line (a new description
also removes the old one); Holddown compares their findings and refuses to confirm when
the commit holds a kind of change the dry run did not.

## Limits

- **The dry run cannot be trusted as far as on the other vendors.** It shows which lines are
  new, not what the router will make of them: a typing error surfaces at the commit, and lines
  the router adds by itself (defaults under a new `router bgp`, for example) are not listed.
  What the router changed is not compared with the dry run afterwards.
- **Abbreviated commands are classified by a short list.** The lockout patterns accept
  abbreviations (`usern`, `lin vty`, `int e0/0`); the description, BGP and routing patterns
  need the full keyword, so an abbreviated BGP change is `other` and needs approval like any
  unrecognised change.
- **`Ethernet0/0` is taken to be the management interface**, as in the lab, unless an inventory names
  another. On routers
  managed over another interface, a change to that interface only needs approval.
- The lockout list covers the management interface, VTY and console lines, users, AAA,
  `enable`, SSH, keys, the HTTP, NETCONF and RESTCONF servers, access lists and where one is
  applied, control-plane class and policy maps, VRFs, the archive, aliases, and commands the
  router runs later by itself (`event manager`, `kron`). It is not every way to lose access:
  a route towards the management network only needs approval.
- `get_config` returns the configuration as the router prints it, including password hashes.
  Holddown does not filter what a read returns.
- The login is sent over SSH, but the server does not check the routers' host keys.
