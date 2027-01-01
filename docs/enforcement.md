# What the proxy enforces

The tool and argument names below are junos-mcp-server's; the rules are the same for every
adapter.

- Hides `execute_junos_pfe_command`.
- `render_and_apply_j2_template` renders and commits nothing. junos-mcp-server renders the
  template, with no router named and `apply_config` left out, and Holddown takes the
  result from there: for one router it is dry-run with `load_and_commit_config`, and the
  agent commits that configuration with the same tool; for two or more it becomes a
  change set of one member per router (see
  [A change on more than one router](#a-change-on-more-than-one-router)). So a template
  meets every rule a change written by hand does. A policy that lists the tool under
  `hidden`, as the ones `holddown init` wrote before did, keeps it hidden.
- CLI commands: `show` only, and after a `|` only `display` and `compare`. `save`, `append`
  and `tee` write a file on the router, and the router ignores `match`, `count` and the
  other filters when a command arrives over NETCONF, as it does from junos-mcp-server.
  The proxy adds these rules to the description of the command tools it shows the agent,
  so the agent knows them before its first call.
- Arguments: a call carrying an argument the upstream tool does not declare is refused, so
  the upstream never acts on something the rules did not see. So is a dry-run flag that is
  not true or false, or a timer that is not a whole number: the upstream could read those
  differently from Holddown.
- A change, on any router (there is one rule for all of them):
  1. the exact change must be dry-run first;
  2. the commit must use `confirm_timeout_mins`;
  3. anything touching management access is denied;
  4. anything except an interface description needs `holddown approve`;
  5. `confirm_commit` is accepted only for a change the proxy saw committed, before its timer
     runs out, and after a `show` command has run on the router;
  6. the timer may not be longer than `commits.max_timer_minutes` (15 unless set), and
     the approver is shown it;
  7. `confirm_commit` is refused until the BGP sessions are what the change means them to
     be (`state-not-reached`). The proxy reads them itself before the commit and before the
     confirm: a neighbour the diff shuts down or removes has to be down, any other
     neighbour the diff touches has to be Established, and no other session that was
     Established may be lost. `commits.bgp_check: false` turns this off;
  8. `confirm_commit` is refused when the change list in the commit's reply is not the one
     of the dry run (`commit-differs`): the router's configuration moved in between, or the
     upstream did something else. The router then rolls back when the timer runs out;
  9. with a `witness` in the policy, the same holds for what Holddown reads on the router
     itself after the commit (next section).

### Policies with production and lab routers

Before, a router could be labelled `lab`, and a change on it then needed no dry run, no
approval, no timer and no check. That is gone: a label that turns the rules off is easily
wrong, and reads were free on every router anyway. To let a kind of change through without
an approval, name its finding in `allow_findings`; it still needs the dry run, the timer and
the checks.

An older policy still loads, and only gets stricter:

- `router: lab`, `router: production` and `env:` under `devices` are read and mean nothing.
  When there were lab routers, the proxy names them once as it starts, on stderr and in the
  audit log (`labels-ignored`).
- The section `production:` is the older name of `commits:`, with the same keys. A policy
  that has both does not load.
- An `env:` tag in NetBox or Nautobot is no longer read.
- The JSON that a `reason_validator` is given has no `label` any more.

## A second look at a commit: the witness

The diff of a dry run, the change list of a commit and the output of every show command
reach Holddown through the upstream MCP server. If that server is wrong about a change, the
rules and the approver judge something the router did not do, and a server that is wrong
in the same way at the dry run and at the commit is not caught by rule 8.

A witness is a second way to the router that the upstream has no part in:

    witness:
      command: [ssh, -F, /etc/holddown/witness_ssh_config]
      # required: false     # confirm also when the witness could not read the router

- After every commit that had a dry run, Holddown runs the command with the router's name
  and one show command after it, and holds the output against the diff of the dry run. A
  difference is a `commit-differs`: the confirm is refused and the router rolls back when
  its timer runs out. The audit log has a `witness-read` entry per commit.
- **Junos only, so far**, with both adapters. The command is
  `show system rollback compare 1 0`, the router's own diff of its last commit. With
  With `junos` (junos-mcp-server) and a server that returns the text of `show | compare`,
  the two diffs have one form and are compared line by line. Where that server returns
  XML (see "The Junos diff as XML" below), and with `junos_netconf`, the change list has
  another form, so they are compared by findings: the router's diff may not hold a kind
  of change the approved one did not.
  Other platforms are committed as without a witness; the proxy writes
  `witness-unavailable` to the audit log when it starts.
- **The login is for reading and is not the upstream's.** With `ssh`, the configuration
  file gives each router's address, the user, the key and a `known_hosts` file, readable
  by the proxy's user only. On Junos a login of class `read-only` with the
  `view-configuration` permission is enough. A secret that one login is shown and the
  other is not does not count as a difference; the rest of the line does.
- **A router the witness cannot read is not confirmed** (the
  program fails, or takes longer than 15 seconds). `required: false` lets such a commit
  be confirmed; the failure is still in the audit log.
- The program is not run by a shell, and a router name that is not letters, digits, `.`,
  `_` and `-` is not passed to it.

The witness looks after the commit. It does not check the diff of the dry run before an
approval, and an upstream that holds the routers' write credentials can still commit, or
confirm, something nobody asked for. What it adds is that a commit other than the approved
one is seen while the router can still roll it back.

Run on 2026-12-12 on a vSRX with Junos 20.4R3, with both adapters: during a pending
`commit confirmed` the router's record was, line for line, the `show | compare` of the dry
run, for an interface description and for a BGP change, and both were confirmed. With the
witness pointed at another router the confirm was refused and the router rolled back at
its timer. One difference was seen that is the router's doing: for a new login Junos adds
a `uid` line at the commit, which no dry run shows. Such a change is a lockout and is
refused anyway; any other statement the router completes at the
commit would be taken for a difference with the `junos` adapter, and the change rolled
back.

## The Junos diff as XML

junos-mcp-server returns a change as the text of `show | compare`, or, since
[PR #38](https://github.com/Juniper/junos-mcp-server/pull/38) (commit `40b3c3a`,
2026-12-31, after release v1.2.0), as the router's XML comparison when it is asked with
`diff_format: xml`.

- **Holddown asks for XML where the server declares the argument**, on every call of the
  commit tool: the agent's dry run and commit, the dry run before a commit and the one
  after a timer. The agent is not shown `diff_format` and a call that gives it is refused
  (`unknown-argument`).
- **The XML is written as a change list**, one line per changed element with its full
  path, in the form `junos_netconf` reads
  (`+ interfaces interface[ge-0/0/0] description = to vsrx2`). That list is what the
  agent gets, what the rules classify (the path rules of `junos_netconf`), what an
  approver reads and signs, and what the commit's own list is held against line by line.
  No XML is shown or stored, so there is one form to agree on.
- **A server without the argument is read as before**: the text, with the `junos`
  adapter's own parser. Nothing has to be set for either.
- **A reply whose XML cannot be read** is a failed dry run, or a commit that does not say
  what changed, which is not confirmed.
- **What the XML leaves out is read from the configuration.** A deleted statement comes
  as an empty element, whether it was one leaf or all of `protocols`; a block that is
  switched off or on comes without its content too. At the dry run Holddown reads the
  router's configuration (`show configuration | display set`) and writes under such a
  line, indented, each statement it holds as the router writes it: with `-` for what
  goes out of force, with `+` for what comes into it when a statement is switched on.

  ```
  - groups[G] name = G
      - groups G interfaces ge-0/0/3 description spare
  ```

  Those statements are judged by the `junos` adapter's rules for the text of
  `show | compare`, which lists the same statements for a removal. So a group with a
  description in it is a `description`, a removed interface is what it held, and an
  interface that is switched on is a `lockout.filter` only if a filter is applied on
  it. junos-mcp-server's command tool cannot return the configuration as XML, which is
  why the statements are in the other form. What is switched off inside
  the statement is left out: it is in force neither before nor after. The approver reads
  and signs the lines. A leaf that the change gives a new value is not looked up.
- **The commit's list is filled with what the dry runs read.** By the commit the
  statement is gone, so the lines under it come from what this session's dry runs of
  that router read, the one made just before the commit included (`recheck_diff`).
  Without one, the commit's list has the line alone and is not the dry run's: the
  commit is not confirmed.
- **Where the configuration cannot be read**, or the statement is not found in it (the
  CLI names some statements otherwise than the XML does), the line is
  judged as everything the rules know beneath its path: a removed interface is every
  kind of interface change, and a configuration group that goes is every finding, the
  lockouts among them. One thing is left out: a filter applied in what is removed or
  switched off. It goes with the interface, VLAN or forwarding table it was applied on
  and filters nothing new, so it is no `lockout.filter`; in a statement that is switched
  on it is, because it comes into force unseen.
- **What a group brings into a statement is not read.** The configuration is read as it
  is written, as the text of `show | compare` is: a filter that a group puts on an
  interface is not among the lines of that interface when it is switched on.
- **A new entry is judged by what is put in it.** The XML names a new group, interface
  or other list entry in a line of its own (`+ groups[G] name = G`). Where no rule reads
  that line and other lines put something in the entry, it adds no finding, as a block
  in the text adds none.
- **Junos behind multivendor-netconf-mcp (`junos_netconf`) is judged the same way.** Its
  change list names every leaf of what is removed, so only a statement that is switched
  off or on is looked up (`get_config` with `format: set`), and an entry's `name` line
  adds no finding beside the lines for what is in it.
- Anything in the XML that Holddown does not know (another `operation`, another
  attribute) is a line no rule reads, and so `other`.
- Run on a vSRX with Junos 20.4R3.8 on 2027-01-01: a description changed and restored,
  from dry run to confirm; a description removed, whose commit was filled and held to
  its dry run; and dry runs of BGP removed, a BGP group switched off, the security
  zones removed and SSH switched off. Over NETCONF, dry runs of a BGP group switched
  off and removed and of a group made.
  A statement switched back on (`active="active"`) and one unprotected
  (`unprotect="unprotect"`) were seen there too, on a test group committed switched off
  and protected.

## Protected statements on Junos

Junos lets a person protect a statement (`protect interfaces fxp0`): the router then
refuses every change to it and to what is in it until the protection is taken off
(`unprotect`). It is a guard against accidents, not a permission: whoever may configure
the statement may unprotect it.

An agent may do neither through Holddown, with either Junos adapter:

- **A change that protects or unprotects is not sent to the router**, not even as a dry
  run. Holddown reads the change for `protect` and `unprotect` in each form a change can
  have (set commands, braces, XML) and refuses the call.
- **A protection that shows in a diff all the same** is the finding `lockout.protect`,
  which a policy that denies `lockout` refuses with or without an approval.

So an agent cannot change a protected statement: the router refuses the change while the
protection is on, and Holddown refuses to take it off. Two things seen on a vSRX with
Junos 20.4R3.8 on 2027-01-01 are why putting one on is refused as well:

- **The rollback of a confirmed commit does not undo it.** A commit with a one-minute
  timer that made a protected group was not confirmed; the router rolled back, and the
  group was still in the configuration, protected. A change that protects what it
  makes would outlast the timer that Holddown relies on.
- **A dry run leaves the mark behind.** junos-mcp-server's dry run loads the change into
  the candidate configuration and rolls it back; a `protect` stayed in the candidate
  and went out with the next commit on that router, whoever made it.

## Secrets in what a router shows

A router shows its login the hashed passwords, the reversibly encoded keys and a few
plain-text secrets of its configuration, and an agent may read the configuration. The
proxy replaces them with `REDACTED-BY-HOLDDOWN` before a text leaves it:

- in every reply to the agent, from a read tool or a show command, as text, set commands,
  XML or JSON;
- in the diff of a dry run and of a commit, as the agent sees it and as an approver, Slack,
  the audit log and the policy's validator get it. The approver signs the redacted diff.
  The rules still read the diff as the router gave it, so a change of a login is a
  `lockout` as before.

What is replaced: values of the form `$1$...`, `$6$...`, `$9$...` and the like wherever
they stand, private keys in PEM, and the value after a word that takes a secret
(`password`, `secret`, `key-string`, `authentication-key`, `pre-shared-key`, the `key` of
a TACACS+ or RADIUS server, an SNMP `community`, the `auth` and `priv` of an SNMP user),
on a command line and as an XML element or a JSON member. The audit log records how many
values were replaced in a reply (`redacted`), never the values.

Two things follow for the agent, and the tool descriptions tell it both:

- A change whose text holds `REDACTED-BY-HOLDDOWN` is refused (`redacted-value`): sent
  back to a router, the mark would become the password. A change leaves out the statements
  that hold a secret it does not set.
- Filtering a command's output is the proxy's work. The `include`, `exclude`, `head`,
  `tail` and `count` arguments of the command tools (multivendor-netconf-mcp and
  Holddown's two servers have them) are taken off the call, the upstream is asked for the
  whole output, and the filter is applied to the redacted text. A filter that ran on the
  router or in the upstream would see the secrets, and a pattern that matches or not reads
  one out a character at a time. For the same reason `| grep` is refused on SR Linux, the
  IOS server cuts a `section` of the configuration itself, and evidence for a reason is
  looked for in the redacted output.

In the policy file:

    redact:
      also: ['license key (\S+)']   # the site's own patterns; the first group is replaced
      # secrets: false              # turn redaction off

This is a list of patterns, not a guarantee: see [Limits](limits.md#limits).

## A change on more than one router

Both ends of a link, or a filter and the routers that use it, are one change to the person
who approves it. A change set makes them one to Holddown. The proxy adds three tools of
its own to the upstream's:

1. `holddown_change_set` takes `changes`: one entry per router, in the order to commit
   them, each with the arguments the commit tool takes for it. Holddown dry-runs every
   entry and records the set. If one dry run fails or is refused, no set is made. It also
   takes `established`: BGP sessions, each a router of the set and a neighbour's address,
   that have to be Established before the set is confirmed.
2. `holddown_commit_change_set` commits the set. Holddown holds every router of it,
   judges the set as one, and commits the members itself, in order (see below for all at
   once):
   - one member that touches management access refuses them all;
   - if any member needs an approval, the call asks for one, for the whole set.
     `holddown approve` shows every router, every diff, the timer and the sessions the set
     is held to, and the one signature covers them all;
   - every member gets the same rollback timer. Holddown sizes it from
     the number of members: 30 seconds for each commit, two minutes for the checks and 5
     seconds for each confirm, in whole minutes, given to each router in its own unit. The
     agent can ask for longer with `timer_seconds`. A set that needs more than
     `commits.max_timer_minutes` is refused before anything is committed;
   - the first member whose commit fails, or changes something else than its dry run
     showed, stops the rest (`change-set-stopped`). Nothing of the set is then confirmed.
   The commit tool refuses a member of a set by itself.

   **In order or all at once.** By default the members are committed one after the other,
   in the order of `changes`: the router farthest from the agent first, so that a change
   on a near router cannot cut the path to one not yet committed, and a failure leaves the
   routers after it untouched. Where every router is managed out of band, so that no
   change can cut the path to another, the policy can have them committed all at once:

       changes:
         set_commit: together     # default: in-order

   A member that fails then does not stop the others, which are already being committed;
   nothing of the set is confirmed, and what was committed rolls back by itself. The agent
   cannot choose this: it is how the network is managed, not a property of one change.
3. `holddown_confirm_change_set` confirms every member or none. Before the first confirm is
   sent, every member has to be committed and still unconfirmed, unchanged from its dry
   run, looked at with a `show` command and with time left on its
   timer. Then Holddown looks itself:
   - it runs a command on every member, up to three times, and refuses the confirm when
     one does not answer (`member-unreachable`): a change on one router that cut the path
     to another is found here;
   - it reads the BGP sessions each member's own change touches, as for any change, and
     the sessions listed under `established` (`state-not-reached`).
   `confirm_commit` for one member alone is refused.

A set that is not confirmed is taken back by the routers themselves, each when its own
timer runs out. The routers of a set can be of different kinds, and behind
different servers of one policy: each member is read as its own platform reads a diff. Hide any of the three tools by
listing it under `tools: hidden`.

## What a change is held to: standing checks and change files

A check decides whether a change is confirmed. It does not stop the commit: the change is
on the router, under its rollback timer, and a check that does not pass leaves it to roll
back. There are three kinds. The policy's and the change file's are a person's to write;
an agent can add checks to a change set, and cannot take any away.

**Standing checks** are in the policy file and hold for every change, one router's or a
set's, before a confirm on that router. They are the short list of what no change may
break: BGP sessions that have to be Established, addresses that have to answer a ping
from the router, and prefixes that have to be in its routing table.

    checks:
      established:
        vsrx1: [10.0.1.2]
      reachable:                # Holddown pings from the router
        vsrx1:
          - 192.0.2.1
          - {address: 10.255.0.2, source: 10.255.0.1}
      prefixes:                 # that exact IPv4 prefix, as the active route
        vsrx1:
          - 0.0.0.0/0
          - {prefix: 10.255.0.2/32, next_hop: 10.0.1.2}
      seconds: 60               # how long a change gets to pass its checks

- A ping is five packets, and all of them or all but one have to come back (the first is
  often lost to ARP). With `source` it leaves from that address of the router, which is
  how a loopback-to-loopback path is tried.
- A prefix has to be in the table as itself: a covering route does not count. With
  `next_hop`, one of its next hops has to be that address.
- A ping that cannot be run and a table that cannot be read count as failed.
- Not everywhere: through multivendor-netconf-mcp an Arista switch has no ping (it needs
  privileged mode), and on SR Linux Holddown reads whether a prefix is active and not
  its next hop. A policy that asks for either is not loaded.

**Between the routers of a change set** the same two checks are how a set is held to what
it is for. `holddown_change_set` takes `reachable` and `prefixes`, by router of the set,
next to `established`; a change file takes them too, for any router. They are part of
what the approver is shown and signs. This is the check that sees a set which left every
session and interface up and still cut the path: on two lab vSRX routers, a set that
removed one router's BGP export policy kept both sessions Established, and was rolled
back on both routers because the other's loopback no longer answered and its /32 was
gone.

**The baseline** is for the changes nobody wrote checks for, which is most of what an
agent makes on its own. The policy names kinds of state, not items:

    checks:
      baseline: [interfaces, ospf, routes]
      routes_drop_percent: 10   # the default

Holddown reads each router of a change for each kind just before the commit and again before
the confirm, with its own show commands, and holds the change to "nothing got worse":

- every interface that was up is up (on Junos a unit is an interface of its own);
- every OSPF neighbour that was adjacent (Full, or 2-Way on a LAN) is;
- no routing table has lost more than `routes_drop_percent` of its routes.

What was down before, and what came up, does not count. Anything else refuses the
confirm (`state-not-reached`), and when the check window is over the change is rolled
back, as for any other check. The BGP sessions were already read this way
(`commits: bgp_check`) and still are.

- A kind that cannot be read before the commit stops the commit (`baseline-unread`), and
  nothing is sent to the router: afterwards nobody could say what the change cost. A kind
  that cannot be read before the confirm counts as a failed check.
- For a change set every member is read before the first commit, so that what a change
  on one router takes down on another is seen.
- The cost is a good change undone because something else on the router dropped while it
  was waiting. Inside the check window a failed check only refuses the confirm, which
  covers what drops and comes back; the audit log (`baseline-checked`) says what was held
  against a change.

**A change that is meant to take something down says so with its dry run**, in
`expected_down` on the commit tool, or by router on `holddown_change_set`:

    expected_down:
      interfaces: [ge-0/0/2]    # a name covers its units
      bgp: [10.0.2.2]
      ospf: [10.0.2.2]
      routes: [inet.0]          # a table that may lose routes

The baseline lets these go, and nothing else. A change that names anything there always
needs a human approval, whatever its findings and the policy's allowlist: the approver
is shown the list, it is part of what is signed, and the same change dry-run again with
another list needs a new answer. It can only name kinds Holddown reads on that router,
and it cannot name a BGP session of the standing checks (`contradicts-check`): those are
for a person to set aside, in a change file.

**A change file** is for one change request. A person writes it in the `changes` folder
next to the policy file (`/etc/holddown/changes/CR-1234.yaml` on a bastion; `changes: dir`
names another folder), and the agent gives its name as `change` to `holddown_change_set`.

    summary: move the peering with AS65002 to the new link
    routers: [vsrx1, vsrx2]     # the only routers the change may touch
    timer_minutes: 5            # the router's own rollback timer: the last resort
    check_seconds: 60           # how long the checks get to pass
    established:                # sessions that have to be Established
      vsrx1: [10.0.9.2]
    down:                       # sessions meant to be down
      vsrx1: [10.0.1.2]
    reachable:                  # as in the policy's checks
      vsrx1: [{address: 10.255.0.2, source: 10.255.0.1}]
    prefixes:
      vsrx2: [{prefix: 10.255.0.1/32, next_hop: 10.0.9.1}]
    ospf_full:                  # OSPF neighbours that have to be Full
      vsrx1: [10.255.0.2]
    interface_errors:           # new errors an interface may count after the commit
      vsrx1: [{interface: ge-0/0/1, max: 0}]
    traffic:                    # the most traffic an interface may carry
      vsrx1: [{interface: ge-0/0/1, max_bps: 100000}]

- Every field is optional. `routers` refuses a set that names any other router.
- `established` adds to the standing checks and to what the agent listed; it may name a
  router that is not in the set.
- `down` is the one way to set a standing check aside: the session is taken off the list
  for this change, a session lost by the change is not held against it, and the confirm
  waits until the session is down.
- `ospf_full`, `interface_errors` and `traffic` are a change file's alone, for any
  router Holddown makes changes on:
  - `ospf_full` names neighbours by address or router ID (on SR Linux by router ID).
    Each has to be Full: 2-Way, which the baseline lets pass, does not count, and a
    router ID met over several links has to be Full on every one.
  - An interface is named in full, as the router prints it (`GigabitEthernet2`, not
    `Gi2`), and is a physical one: a unit or subinterface has no counters of its own.
  - `interface_errors` names physical interfaces and the most new errors (`max`, 0 when
    the entry is the name alone) each may count, input and output errors together.
    Holddown reads the counters just before the first commit and again before the
    confirm, and holds the change to the difference. Counters that cannot be read before
    the commit stop it (`baseline-unread`), and nothing is sent to a router.
  - `traffic` names physical interfaces and the most each may carry (`max_bps`), in
    either direction, as the router's own rate says before the confirm. It is how a drain
    is held to having moved the traffic away. The rate is an average the router keeps:
    over five minutes by default on IOS, IOS XE, IOS XR and EOS (the interface's
    `load-interval`), so `check_seconds` has to leave it time to fall. IOS, IOS XE and
    IOS XR print it in steps of 1000 bits/sec, and on IOS and IOS XE a link that carries
    only routing hellos reads 0.
- `timer_minutes` is the rollback timer of every member, in place of the one Holddown
  works out. It has to cover the commits and may not be longer than
  `commits.max_timer_minutes`.
- `check_seconds` is the check window of this change, in place of the policy's
  `checks: seconds`. It is shorter than the timer.
- The file is read when the set is made, and what it says is part of what the approver is
  shown and signs. A change to the file afterwards does not reach that set.
- With a change file a set can be one router. `changes: required: true` refuses a change
  set that names no change file. A commit of one change by itself has no change file.

**Two timers.** The router's rollback timer is the last resort: it acts when nobody can
reach the router any more, and it is the only one that needs nothing from Holddown. The
check window is shorter and is Holddown's: a session can drop and come back after a
change, so a check that fails inside the window only refuses the confirm. When the window
is over, Holddown reads the checks itself, whether or not the agent has asked for a
confirm, and a change that is not in the state it is held to is rolled back at once, a
set on every member, the last one committed first. A confirm after the window that fails
its checks does the same (`checks-failed`). A change that passes is left for the agent to
confirm, as before.

- Rolling back before the timer needs a tool for it in the upstream server, named under
  `tools: rollback` (`rollback_commit` by default). `holddown-ios-mcp` and
  `holddown-srlinux-mcp` have one, and multivendor-netconf-mcp has one since 0.5.0. Juniper's junos-mcp-server does not: without the tool the check window
  changes nothing, the refusal says so, and the change is left to its timer. The agent
  is never shown the tool.
- The proxy that made the commit does the looking. If it is gone when the window ends,
  the timer is what is left.
- A router that cannot be reached when the window ends counts as a failed check: the
  members that can be reached are rolled back, and the one that cannot has its timer.

**A change that could never pass is not committed.** If a change's diff takes down a BGP
session (removes the neighbour or shuts it down) that the change is held to have
Established, the commit is refused (`contradicts-check`) and nothing reaches the router.
A change file that lists the session under `down` is how a person says it is meant.

## Why a change is made: a change request, or the agent's reason

A change that a person asked for has a change request, and the agent names it
(`change: CR-1234` on `holddown_change_set`, where its change file is). A change the agent
decided on itself, to fix something it found, say, has no change request: the agent says
why in `reason`, an argument Holddown adds to the commit tool and to
`holddown_change_set`. It is given with the dry run, and Holddown never passes it on to
the router.

Whoever approves the change is shown which of the two it is, above the diff:

    for       change request CR-1234, on file: move the peering with AS65002
    reason    the agent's own words, which nobody has checked:
                  xe1 drops packets on Gi2 since 09:10: readdressing it to the spare /30

- The reason is part of what is signed. An approval counts for the change with the reason
  its signer was shown; a dry run with another reason needs its own approval.
- It goes to the audit log with the dry run, the approval request and the commit, and
  into the notice of an approval request.
- It is one paragraph of plain text, 400 characters at most.
- `reason: required` under `commits` in the policy makes it a rule: a change
  is refused at its dry run (`reason-required`) unless it has a change
  request or a reason. Without that line a change may have neither, and the approver is
  told so ("none given, and no change request").

**A summary, and what could be affected.** For a change that is more than a line or
two, the agent can give two more things with its reason: `summary`, what the change
does in plain words (800 characters), and `affected`, up to twelve lines naming what
could be affected: a device, a link, a session, a customer or a service. Both are
shown above the diff, labelled as the agent's account, with the parts of the
configuration the diff touches as Holddown reads them (for a Junos diff, its `[edit]`
paths):

    summary   the agent's own account of the change, which nobody has checked:
                  Takes the eBGP session to 10.0.2.2 out of service; routes stay on link 1.
    affected  what the agent says the change could affect; the list may not be complete:
                  - vsrx2: its session to 10.0.2.1 goes down
                  - traffic to 10.255.0.2/32: stays on ge-0/0/0
    touches   as Holddown reads the diff:
                  protocols bgp group EBGP

They belong to the dry run, are signed into the approval like the reason, and go to the
validator. `summary: required` under `commits` makes a reason without both a refusal
(`summary-required`).

The reason is the agent's claim: the diff and the findings are what the router and
Holddown say about the change, the reason is what the agent says. Two things can be
held against it.

**Evidence, read by Holddown.** With a reason the agent can give `evidence`: up to five
show commands, each with a router and a piece of text from the output that the reason
rests on.

    evidence:
      - router_name: xe1
        command: show interfaces GigabitEthernet2
        shows: input errors

Holddown runs each command itself, under the command rules, before the dry run. If a
line of the output holds the text, that line is kept; if none does, or the command cannot
be run, the dry run is refused (`evidence-not-found`, `evidence-not-read`) and nothing is
put on record.

The lines kept are in the request's record (`evidence` in its file under `approvals/` in
the state folder) and are part of what is signed. They are not shown in the approval
message: Holddown has already checked that the text was there, and the message is for
what the change does. Evidence shows that a text was there to read, not that the change
is the right answer to it.

An agent that acts on an alert, a metric or a log line cites that instead. The policy
lists the monitoring systems Holddown may ask, Prometheus and Loki for now:

    events:
      prometheus:
        url: http://prometheus.example.net:9090
      logs:
        kind: loki                 # the entry's name, when it is not given
        url: https://loki.example.net
        token_env: LOKI_TOKEN      # the environment variable with a bearer token
        minutes: 30                # how far back a log query looks; 60 by default

and a piece of evidence is then a source and a query, PromQL or LogQL:

    evidence:
      - source: prometheus
        query: ALERTS{alertname="RouterUnreachable", alertstate="firing", router="xe1"}
      - source: logs
        query: '{host="xe1"} |= "ADJCHANGE"'

Holddown runs the query with its own access; the agent gives no address and no token,
and needs its own read access to the system only to notice the event. A query holds
when it returns something right now: series for Prometheus (so a threshold goes in the
query, `rate(ifInErrors[5m]) > 10`), log lines or series in the last `minutes` for
Loki. The first three results are shown to the approver, and the count of the rest:

                  prometheus (prometheus), `ALERTS{alertname="RouterUnreachable", ...}`, returns:
                      ALERTS{alertname="RouterUnreachable", alertstate="firing", router="xe1"} = 1
                  logs (loki), `{host="xe1"} |= "ADJCHANGE"`, returns:
                      2026-12-10 17:52:55Z {host="xe1"} %BGP-5-ADJCHANGE: neighbor 10.0.0.2 Down

A query that returns nothing, a source that does not answer in ten seconds, and a query
that returns a single value (`time()`), are refusals like the ones above.

`evidence: required` under `commits` makes a reason without evidence a refusal
(`evidence-required`). A change with a change request needs neither.

**A validator of your own.** `reason_validator` under `commits` names a program
(a list: the program and its arguments, not run by a shell). For every change
that comes with a reason, Holddown runs it after the dry run and
gives it one JSON object on standard input:

    {"routers": ["xe1"], "findings": ["other"], "diff": "...",
     "reason": "...", "evidence": [{"router": "xe1", "command": "...", "shows": "...",
     "lines": ["..."], "at": 1765357200}], "user": "alice"}

(a piece from a monitoring system has `source`, `kind`, `query`, `lines`, `total` and
`at`)

- Exit status 0 accepts the reason. What the program prints (300 characters are kept) is
  shown to the approver under the reason.
- Any other status refuses the change (`reason-rejected`); what it prints is given to
  the agent. The dry run is not kept, so the change cannot be committed.
- A program that cannot be started, or has not answered after 30 seconds, refuses as
  well (`validator-failed`).

What the program checks is yours to decide: that the monitoring system has an open
alert for the router, that the change is inside a maintenance window, or what a second
model makes of the reason and the diff. It runs as the user the proxy runs as, with
what that user can reach. Holddown's own rules stay as they are whatever it answers: it
can refuse a change, not allow one.

Evidence, the validator's answer and the reason are all part of what the approver signs.

Files: policy in `~/.config/holddown/policy.yaml` (or `$HOLDDOWN_POLICY`, or
[a folder per network](deployment.md#more-than-one-network)), with
`allowed_signers` (see [Approval setup](approvals.md#approvals)); state in
`~/.local/state/holddown/` (`audit.jsonl`, `approvals/`, `upstream.log`), or `$HOLDDOWN_STATE`.
A bastion install uses `/etc/holddown` and `/var/lib/holddown` instead (see below).
