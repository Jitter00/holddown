# Limits

**Status: proof of concept.** Do not rely on it for a production network yet. Whoever puts it
in front of a production network is responsible for validating it there first, with their own
tests. Open work is in [TODO.md](../TODO.md). Not affiliated with Juniper Networks, Nokia, Cisco
or Arista.

- **Advisory on a single machine.** The agent's shell can still reach the routers, the device
  credentials and the policy file. See the [reference deployment](deployment.md).
- **Seven adapters.** Junos through junos-mcp-server or multivendor-netconf-mcp; SR Linux and
  Cisco IOS through Holddown's own two servers; IOS XE, IOS XR and Arista EOS through
  multivendor-netconf-mcp. Any other server needs an adapter.
- **With the `ios` adapter the dry run is not the router's.** The change list is worked out by
  the lab server, the router does not check the syntax until the commit, and what the router
  then changed is not compared with the dry run. The `iosxe` and `iosxr` adapters do not
  have this limit.
- **With the `iosxe` adapter the rollback needs a recent IOS XE.** Releases up to 17.13.1a
  leave an unconfirmed BGP change in place when the timer runs out; 26.02.01 undoes it.
  Holddown alerts when a change is still there after its timer, and does not repair it. Check
  your release first: `docs/platforms/iosxe.md` says how.
- **A server that stops stays stopped** until the agent's session is started again. With
  `upstreams`, only its own routers are out until then.
- **The rules are simple.** Changes are classified by a short list of patterns; the list of
  changes treated as a lockout is long (management interfaces, logins, management servers,
  every packet filter, VRFs) but is not every way to lose management access: a route towards
  the management network only needs approval.
- **Only BGP is checked unless you ask for more.** Before a confirm the proxy reads the BGP
  sessions by itself. Interfaces, OSPF neighbours, routing tables, pings and prefixes are
  checked when the policy's `checks` name them; OSPF neighbours that have to be Full, new
  interface errors and traffic levels only when a change file does (see
  [What a change is held to](enforcement.md#what-a-change-is-held-to-standing-checks-and-change-files)).
  With none of these set, any `show` command by the agent is enough to confirm a change that
  does not cost a BGP session.
- **Redaction knows the secrets it has a pattern for.** A secret in a statement or a show
  command that `holddown/redact.py` does not know reaches the agent; addresses, names and
  topology always do. Now and then it replaces a word that is not a secret: the word after
  "password" in a line of prose, the text of an XML element named `key`. The patterns were written from the
  configuration syntax of each platform and run against made-up values in the tests.
- **On Junos, anybody's commit confirms Holddown's change.** A commit by an engineer while a
  change waits for its confirm makes it permanent, whatever Holddown's checks would have
  said. Neither Holddown nor the server can stop it ([junos-netconf](platforms/junos-netconf.md)).
- **A rollback limits how long a bad change lasts, not whether it happens.** An approved change
  is live until it is confirmed or rolled back, and a router can roll back up to a minute late.
- **A change set is confirmed router by router.** There is no commit across routers. All
  the checks pass before the first confirm is sent, but the confirms then go out one at a
  time: a router that cannot be reached at that moment rolls back while the others keep
  the change. Holddown reports the split (`change-set-split`) and a second call tries the
  rest; it does not undo what was confirmed. Holddown does not know how the routers
  are connected: the commit order is the caller's (or the policy commits them all at
  once), a wrong one makes the set fail and roll back, and the only checks across routers are that each one answers and the BGP sessions
  the caller listed. A commit that takes longer than the 30 seconds the timers allow for
  eats into the time for the checks.
- **Another user's commit confirms a pending change.** On Junos any commit confirms a pending
  `commit confirmed`. Holddown cannot prevent it; when the timer has run out it dry-runs the
  change again, and reports a change that is still on the router to the agent and in the
  audit log. SR Linux refuses other commits while one is unconfirmed.
- **The audit log holds what a commit changed, and is not a copy of the configuration.**
  The record of a commit has the change list the router gave for it (`holddown log --diff`),
  or the diff of the dry run where the server gives none, after redaction and up to 400
  lines. A change that rolled back is in the log as committed and then as rolled back. The
  log is readable by the approvers' group, and nothing prunes it.
- **State is per person, on one machine unless a database is named.** Unconfirmed commits
  are kept on disk and hold across agent connections and engineers (`holddown pending`
  lists them). Dry-run plans and approval requests are kept on disk per person: after a
  dropped connection the agent retries the commit with the dry run and the approval it
  had. Two bastions share none of this, unless both keep it in one PostgreSQL database
  ([deployment.md](deployment.md#two-bastions)). That database is then what both depend
  on: Holddown brings no failover for it, and refuses every commit while it cannot be
  reached. Policies, signers and device lists are not shared either way. Run on two
  bastions with one vSRX and a single PostgreSQL 16 (2027-01-02); not with a database that
  fails over, and not with Slack.
- **Junos 20.4 needs a recent junos-mcp-server.** Before commit `4114ac3` (2026-12-30, after
  release v1.2.0) it cannot detect a pending commit confirmed there, so `confirm_commit`
  fails and the change rolls back.
- **The `junos` adapter reads one of two forms.** From junos-mcp-server at commit `40b3c3a`
  or later it reads the router's XML comparison, with the path rules of `junos_netconf`;
  from an older one, release v1.2.0 included, the text of `show | compare`, with a parser
  of its own that rebuilds each statement's place from indentation and braces. In the XML
  a removed block comes without its content, which Holddown reads from the
  configuration at the dry run; where it cannot, the block is judged as all it could
  hold. What a group brings into a statement that is switched on is not read
  (docs/enforcement.md, "The Junos diff as XML").

What Holddown is meant to stop, what it relies on and where it falls short is set out in
[THREAT_MODEL.md](../THREAT_MODEL.md). Reports of ways around the rules are welcome: see
[SECURITY.md](../SECURITY.md).
