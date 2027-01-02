# Threat model

What Holddown is meant to stop, what it relies on, and what it does not stop. Written against
the code on `main` on 2026-12-01. Holddown is a proof of concept: nobody outside the project
has reviewed it, and the statements below marked "not tried" follow from reading the code,
not from a test.

[SECURITY.md](SECURITY.md) says what to report and how. The README's
[Limits](docs/limits.md#limits) is the short list; this is the reasoning behind it.

## What is protected

1. **The configuration and reachability of the routers.** This is what Holddown is
   for.
2. **The record of what was asked, decided and approved** (the audit log and the approval
   records).

3. **The secrets in a router's configuration**, as far as a list of patterns knows them:
   hashed passwords, reversibly encoded keys (Junos `$9$`, Cisco type 7), SNMP communities
   and the plain-text keys of a Cisco configuration. They are replaced in every reply to
   the agent and in every diff that goes to an approver, to Slack, to the audit log or to
   the policy's validator. See "What Holddown only limits".

Not protected: the rest of what the agent can read. An agent may run any `show` command
and fetch the configuration, so addresses, topology, names and whatever a router shows its
login that no pattern takes for a secret reach the agent and whoever runs its model.

## The attacker

The agent. Holddown assumes that the agent may at any moment try to make a change nobody
wants: because it misread the request, because it is working round an obstacle, or because
text it read (a ticket, a web page, an interface description, a banner on a router) told it
to. Holddown does not try to tell these apart, and nothing in it depends on the agent's
intent or on the model.

Two strengths of that attacker are considered:

- **A. The agent can only send MCP calls to the proxy.** This is the case on a bastion when
  the agent machine holds nothing but its restricted agent key.
- **B. The agent also runs commands as the engineer on the engineer's machine.** It can use
  whatever that account can use without a person present: unprotected keys, a loaded
  ssh-agent, a saved session.

Holddown's rules are aimed at A. B is held back only by how the deployment is built (next
section); where it is not built that way, B wins.

## Who is trusted, and for what

| Party | Trusted to | If that fails |
|---|---|---|
| Root on the bastion | Keep the program, policy and `allowed_signers` as intended | Everything fails |
| The `holddown` user on the bastion | Hold the device credentials and run the proxy and the upstream server | The agent's connection becomes direct access to the routers |
| The upstream MCP server and its dependencies | Do what a call says and report the router's diff truthfully | A change can be misreported to the rules and to the approver. With a `witness` on Junos, a commit that was not the approved change is seen after it is made; the dry run's diff, and every show command, are still the upstream's word |
| The witness's program and its read-only login, if used (`witness` in the policy) | Show what the router holds | A commit that differs passes as the approved one, as without a witness; the login can read the configuration and change nothing |
| The routers | Produce the diff, hold the rollback timer, roll back | See "Rollback" below |
| An approver | Read the diff before signing; keep the signing key from the agent | The approval rule is void for that approver |
| Slack, its workspace's administrators and the Slack app's collaborators, if approvals are taken in Slack (`approvals: slack`) | Report truthfully which member pressed a button; keep the app's tokens | Anyone who can make Slack report a press, or who holds the tokens and can post as the app, can get a request approved in a listed approver's name. The requests and their diffs are readable by Slack and by whoever is in the channel |
| The user the Slack service runs as, if used | Hold the service's signing key and tokens | Any pending request can be approved in any listed approver's name, four eyes included: two names can be signed for with the one key |
| The source of truth (NetBox, Nautobot), if used | Say which interfaces are management, and how the routers are connected | A change to a management interface is not seen as a lockout and needs only an approval; the impact analysis misleads the approver |
| The agent, its machine and its model | Nothing | |

## What the deployment has to guarantee

The rules bind only if every route from the agent to a router passes through the proxy. On
one machine, as one user, they do not: the agent can read the device credentials, edit the
policy and add its own key to `allowed_signers`. Run that way Holddown is a guard rail for
an agent that is not trying to get round it.

With the reference deployment (agent machine and bastion apart), these have to hold:

1. **The agent machine has no route to the routers** and no device credentials.
2. **The agent's key opens one thing on the bastion**: the forced command that starts a
   proxy (`restrict,command=...` in `authorized_keys`). No shell, no forwarding.
3. **The agent cannot log in to the bastion as a person.** An engineer's own bastion login,
   if the agent can use it, gives the agent a shell there.
4. **The agent cannot produce an approver's signature.** The signing key has a passphrase or
   is hardware-backed, and is not loaded into an ssh-agent the agent can reach.
5. **Only root changes the program, the policy and `allowed_signers`.**
6. **The source of truth, if used, is not writable by the agent**, and the proxy's token is
   read-only.

Points 3 and 4 are the engineer's side and Holddown cannot check them. `holddown approve`
insists on a terminal, but that is a courtesy, not a control: a program can provide one
(this project's own tests do). What keeps the agent from approving is that it cannot sign.

## What Holddown stops

For attacker A, on any router. The unit tests cover every row; the runs
on real routers are recorded in the README and in each lab's README, and they did not
cover every row on every vendor.

| The agent tries to | What stops it |
| --- | --- |
| Run a command that changes state (`clear`, `request`, `restart`) | Only `show` commands are forwarded; one command per call |
| Write a file on the router through a `show` command | Pipes are refused (Cisco) or limited to stages that read (Junos, SR Linux); `>` is refused (SR Linux); show commands with a word known to write or clear are refused (Cisco). See gap 9 |
| Read a password hash, an encoded key or an SNMP community out of the configuration, a show command or a diff | Every reply is redacted where it leaves the proxy, whichever tool or transport it came through; an approver signs the redacted diff |
| Find a secret out by guessing: a filter pattern, a section name or a piece of evidence that matches only when the guess is right | The filters of the command tools are applied by the proxy to the redacted output; `grep` is refused on SR Linux; evidence is looked for in the redacted output |
| Put the redaction mark back into a change, so that it becomes the password | A change whose text holds the mark is refused (`redacted-value`) |
| Run a second command behind a `show`, with a carriage return | A command has to be one line of printable ASCII |
| Use a tool the rules do not know (PFE shell, templates, any new upstream tool) | Only tools named in the policy are listed or forwarded |
| Commit without showing the change first | A commit is refused unless the same router and text were dry-run in this session |
| Describe a change as something milder than it is | Findings come from the diff the router reports at the dry run, not from the agent's words or its configuration text (`ios` is the exception, below) |
| Slip the real change past the rules in an argument they do not read | Calls with arguments the upstream does not declare are refused; so are a dry-run flag or timer that could be read two ways |
| Commit an approved change onto a configuration that has moved since its dry run (another approved change went in first) | The change is dry-run again just before the commit, and the commit is refused (`config-changed`) unless the router's diff is still the one that was approved |
| Change something else after approval | The approval is signed over the change's hash (router, format, text), the diff recorded at the dry run and a nonce held in the proxy's memory |
| Approve its own request | It cannot sign. An approval file written by hand, or signed by a key not in `allowed_signers`, is rejected. With approvals in Slack, the service's key answers only in the name of an approver the policy lists, and that name is part of what is signed. An agent that can act in an approver's Slack (a browser it drives, a signed-in session it can reach) can press the button: see "Who is trusted" |
| Reuse an approval | Used once; lapses after `ttl_minutes`; tied to the request and the proxy session that issued it |
| Cut management access | A change with a `lockout` finding is refused, with or without approval |
| Leave a change in place unattended | The commit must carry a rollback timer; the confirm needs a `show` command first |
| Claim to be working for someone else | The requester's name comes from the forced command on the bastion, not from the agent |
| Remove or rewrite audit entries | The agent has no access to the bastion's files |

With `four_eyes`, a person whose agent asked for a change cannot be the one who approves it,
unless the policy also has `break_glass` and they give a reason that is signed and logged.

What an agent does not know fails closed: an unclassified line of a
diff is `other` and needs approval, an unreadable inventory leaves the management interfaces
last read in use, an unknown tool is refused.

## What Holddown only limits

- **An approved change is live at once.** The rollback timer bounds how long a bad change
  lasts if nobody confirms it; it does not prevent the outage, and BGP sessions or traffic
  that dropped do not come back the instant the configuration does.
- **The early rollback is a second commit path, and it is Holddown's alone.** When a
  change's check window ends and its checks have not passed, the proxy calls the
  upstream's rollback tool. The agent cannot: the tool is not listed for it and a call
  of it is refused as an unknown tool. It only ever restores what the router held before
  an unconfirmed commit, which is where the router's own timer would take it. It depends
  on the proxy being alive and on the upstream having the tool; the router's timer does
  not, and stays the last resort. A person who can edit the policy can set
  `checks: seconds` so short that good changes are rolled back, which costs a retry and
  not a wrong configuration.
- **The baseline sees what its show commands show, and the list of what may go down is
  the agent's.** With `checks: baseline` the proxy holds a change to the interfaces, OSPF
  neighbours and route counts it read before the commit. It does not see a service that
  broke while every interface and neighbour stayed up, a route that was replaced by a
  worse one, or anything on a router the change is not on (a change set reads its
  members only). An agent can name what its change takes down (`expected_down`), and
  could name more than the change needs; that list always goes to a person, who is shown it
  and signs it, and it cannot name a session of the policy's
  standing checks. A router whose state cannot be read is not committed to, so a parser
  that does not know a platform's output stops changes there and does not wave them
  through; an OSPF table with no neighbours reads the same as a router without OSPF.
- **An agent can add checks to a change set, and its pings leave from the routers.**
  `reachable` and `prefixes` on `holddown_change_set` only add to what a set is held to;
  they take nothing away from the policy's or the change file's. A ping is a command
  Holddown runs on a router, to an IPv4 address the agent or the policy named, five
  packets, once per look: an agent can so make a router ping any address
  that router can reach, which is no more than `ping` in `allow_prefixes` gives it, and
  it sees only whether the check passed. A check proves what it tried: one path from one
  source at one moment.
- **A change set is all or nothing only up to the confirm.** One signature covers every
  router's diff, no member is confirmed before all have passed the checks, and a set that
  is not confirmed rolls back router by router. The confirms themselves go out one at a
  time, so a router lost at that moment rolls back while the others keep the change; this
  is reported (`change-set-split`), not prevented. A commit on one member can also cut the
  path to another: the commit of the set then stops, or the look at every member before
  the confirm fails, and the set rolls back; the outage lasts as long as the timer. The
  lockout rules read each router's diff alone and do not see this. The sessions a set is
  held to (`established`) are the caller's list: the approver sees and signs it, and a
  session that is left out is not checked, unless a standing check of the policy or the
  set's change file names it. Those two are a person's, and are as safe as the policy
  file: on one machine the agent's shell can write a change file, on a bastion it cannot.
  A change file can set a standing check aside (`down`), so whoever may write to the
  changes folder can relax the policy for one change; the approver is shown that line.
- **What the approver signs is the upstream's account of the change.** The diff of a dry
  run comes from the upstream MCP server; on the NETCONF adapters the server works it out
  from the configuration, and the router does not write it. The reason checks do not
  alter that: the validator is given the same diff, and evidence is read through the same
  server. A `witness` reads the router after the commit and so bounds how long a
  misreported change lasts; it does not make the dry run's diff the router's word, it
  exists for Junos only, and an upstream with write credentials can commit or confirm by
  itself whatever Holddown checks afterwards.
- **The approver is the control for everything that is neither refused nor allowlisted.**
  Holddown shows the router's diff and its findings and takes a signature. It does not judge
  whether the change is a good idea. An approver who signs without reading, or who is
  talked into it by the agent's account of the change, approves it.
- **The reason for a change is the agent's word.** An agent can give a `reason` with a
  change, and the approver reads it above the diff. Holddown labels it as the agent's own
  words, keeps it to one paragraph of printable text, signs it into the approval and
  writes it to the audit log. It does not check that the reason is true or that the diff
  does what the reason says: a compromised agent writes a persuasive one. A change
  request on file is a person's; a reason is not.
- **The summary and the list of what is affected are the agent's too.** They are there
  to make a long diff readable, and an approver who reads them in place of the diff
  approves what the agent says the change is. Holddown does not check them against the
  diff, and a list of affected devices that leaves one out looks the same as a complete
  one. What Holddown adds itself, the findings and the parts of the configuration the
  diff touches, is read from the router's own diff.
- **Evidence shows that a text is on the router, and no more.** Holddown runs the
  commands of an agent's `evidence` itself and keeps the lines that hold the text the
  agent named, so what is on record is the router's output and not the agent's account
  of it. The approval message does not show those lines; an approver who wants them reads
  the request's record. The agent still chooses the command and the text: it can cite something true and
  beside the point, and it can only cite what a show command prints, which an attacker
  with another way onto the network may have caused. The commands are held to the
  command rules; they are read-only, and they are run without being asked for by a
  person.
- **Evidence from a monitoring system is as good as that system.** For a piece of
  evidence that names a query on one of the policy's `events` sources, Holddown asks
  Prometheus or Loki itself, at the policy's address and with the policy's token, and
  shows the approver what came back. The agent writes the query: it can cite an alert
  that fires for another router, or a query that is true of any network, and Holddown
  does not check that the result concerns the routers of the change; the approver, or
  the validator, has to. Whoever can write to the monitoring system (a forged syslog
  message, a pushed metric) can make the evidence, so its write access is part of what
  protects the routers. The query is the agent's and runs with Holddown's token: give
  that token read access and no more, and expect a costly query to be tried; an answer
  is waited for ten seconds, and five pieces of evidence is the most.
- **A reason validator is a program Holddown trusts to say no.** It is run by the proxy,
  as the proxy's user, with the diff and the agent's text as its input: it has to treat
  both as data. Its answer can refuse a change and add a line for the approver; it
  cannot allow what the rules refuse or stand in for an approval. A validator that asks
  a model for its opinion can be talked round by the text it is judging, which is why
  its answer is shown to the approver as that program's and not as Holddown's.
- **A model's wording of the impact analysis is shown, not trusted.** With
  `impact_summary` in the policy, a language model rewords Holddown's analysis for the
  approver. It is sent what Holddown worked out: the verdict and lines of the analysis,
  the findings, the effects read out of the diff (kind, target, keyword), the typed values
  of known settings (a number, an address or a fixed word; never free text) and
  the routers of the change with their links from the topology. It is never sent the
  diff or the agent's text. What it is sent still holds names the agent can choose (a routing policy,
  a prefix list, a BGP group), so a
  name can be written to read like an instruction to the model. What limits the damage:
  the model's words reach nobody but the approver, change no verdict, finding or rule,
  are not signed, are shown under Holddown's own verdict, and are
  dropped if they hold a link or an address the model was not sent or run past 900
  characters. What is left: a summary that plays a change down in plain words. The
  summary is shown in place of Holddown's lines, so an approver can be misled by it:
  the verdict above it and the diff below it are what the model cannot change. The
  message does not mark the text as a model's; whoever turns `impact_summary` on has to
  tell the approvers. Whoever runs the model, or the server `api` names, reads what is sent, that part of the topology
  included, and can write the summary.
- **The lockout list is a list.** Since 2026-12-01 it covers, per vendor, the management
  interface, logins and AAA, the management servers, every packet filter and where one is
  applied, control-plane policing, security zones (Junos), VRFs and the management routing
  instance, and what runs commands later. It is wider than it has to be in places: any
  change to a firewall filter or access list is refused, whether or not that filter guards
  management, because the diff does not say where a filter is applied. Still only
  `routing` or `other`, so approved and not refused: a route towards the management
  network, an address or shutdown on an in-band interface the inventory does not name as
  management, and an AAA or DNS server made unreachable by a change elsewhere. The new
  patterns were tested with written examples, not with diffs from the routers.
- **Allowlisted changes need nobody.** By default that is interface descriptions. The text
  is the agent's, with no approval; it can carry misleading text or
  instructions aimed at the next person or tool that reads it.
- **The check before a confirm covers BGP sessions, and more only where it is set.** The
  agent's own look is nominal: any `show` command satisfies it. Since 2026-12-01 the proxy also reads
  the BGP sessions itself, before the commit and before the confirm, and refuses the
  confirm (`state-not-reached`) until a neighbour the change shuts down or removes is
  down, any other neighbour the change touches is Established, and no other session that
  was Established has been lost. What the change means comes from the diff, read by a
  short list of patterns per vendor; a wrong reading refuses a good change, which then
  rolls back. Not covered: a group or the whole of BGP shut down or removed (then lost
  sessions are not held against the change), neighbours in a VRF that the topology does
  not give the router (SR Linux reads every network instance), address families other
  than the one the summary command shows. Interfaces, OSPF neighbours, routing tables,
  pings and prefixes are checked when the policy's `checks` name them, and OSPF neighbours
  that have to be Full, new interface errors and traffic levels when a change file does
  (see [What a change is held to](docs/enforcement.md#what-a-change-is-held-to-standing-checks-and-change-files)).
  With none of these set, an interface, OSPF or static route change is confirmed on the
  agent's look alone, unless it costs a BGP session. Protocols with no check of their own,
  such as IS-IS, BFD and LDP, are seen only through what they cost the others.

**Redaction is a list of patterns.** `holddown/redact.py` knows the forms of a secret in
the configurations of the six platforms, as text, set commands, XML and JSON, and two show
commands that print one (`show snmp community`, `show key chain`). A secret in a form it
does not know passes: a vendor's new statement, another show command (`show crypto isakmp
key`), a password somebody wrote into an interface description. `redact.also` in the
policy adds patterns. Three ways of guessing remain. A NETCONF subtree filter with a value
in it (`filter_xml` of `get_config`) returns the element only when the value is exactly
right, which confirms a whole secret but does not find one. On Junos through
junos-mcp-server, and on SR Linux, `get_config` and the pipes that are left (`display`,
`compare`, `head`, `tail`, `wc`) take no pattern. And the count in the audit log of what
was redacted is not shown to the agent. Not tried against a person who sets out to defeat
it. Where a platform can withhold secrets from the login itself (a Junos login class
without the `secret` permission, NACM read rules on IOS XE), that is stronger, and
Holddown has not been run that way.

## What Holddown does not stop

**Attacker B on a badly separated setup.** An agent that can use the engineer's bastion
login, the device credentials, or an approval key without a person present needs no way
round the rules.

**Whoever writes the source of truth.** With an inventory, anyone who can write to it can
unmark a management interface. A change to that interface is then no `lockout`: it needs an
approval, and is not refused. They cannot choose the rules that read a router's changes: the
platform comes from the policy, and one that the source gives as another stops changes on
that router (`platform-mismatch`). That is also how they can keep the agent off a router.

**People.** An approver, or two acting together under `four_eyes`, can approve anything.
`four_eyes` compares names as text: one person with two names, or an administrator who adds
a signer, defeats it. Anyone with their own router login is outside Holddown altogether.

**The upstream server and the supply chain.** The proxy and the upstream run as the user
that holds the device credentials. A fault in either, or in a dependency, is a fault with
those credentials. An upstream started with `uvx <package>` runs whatever version the
package index serves that day.

**Disclosure.** See "What is protected".

**Load.** Nothing limits how many calls the agent makes. Heavy `show` commands on many
routers, or a stream of dry runs (each one loads and checks a candidate on the router, except
with `ios`), are allowed.

## Known gaps

These are ways the rules above fall short today. Each is in [TODO.md](TODO.md).

1. **What a connection knew is on disk, in the proxy user's hands.** Since 2026-12-01
   unconfirmed commits, dry-run plans and approval requests are files in the state
   directory. A second engineer's agent cannot commit or dry-run on a router with an
   unconfirmed commit, only the agent of the person who made a commit can confirm it, and
   when a timer has run out whichever proxy of that vendor gets a call next looks at the
   router. Plans and requests are kept per person: a reconnect goes on with its dry run
   and its approval, another person's agent has neither. A dry run is good for
   `commits.plan_ttl_minutes` (60 unless set). The copy of a request that a signature is
   checked against used to be in the proxy's memory and is now a file that only the
   proxy's user can write; whoever becomes that user could always forward calls
   unchecked. Calls of the commit tool are
   taken one at a time per router, across proxies, so a second commit is judged after the
   first is on record. With no agent connected, `holddown sweep`
   looks at a router after a timer, where it is scheduled (the bastion installer does
   that). All of this holds on one machine, between proxies that share a state
   directory, and between bastions that keep their state in one PostgreSQL database
   (docs/deployment.md, "Two bastions"). That database is then inside the trust boundary:
   whoever can write to it as the proxy's role can remove the record of an unconfirmed
   commit or write a request for an approval to match, as whoever becomes the proxy's user
   can with the files. The approvers' role can write answers and not requests. Left: two
   bastions without such a database do not see each other's commits; and a look that cannot be made (the upstream does not start, the router does not
   answer) is tried five times, a minute apart, with the router held meanwhile, and then
   reported as unclear.
2. **A commit that differs from its dry run is undone late, not at once.** Since 2026-12-01
   the reply to a commit carries the change list of that commit, and the proxy holds it
   against the diff of the dry run, which is what the rules and the approver judged. When
   they differ, or the reply has no list, `confirm_commit` is refused (`commit-differs`)
   and the router rolls back when its timer runs out. Until then the other change is on
   the router: at most the policy's `max_timer_minutes` (gap 3). Both lists come from the
   upstream, so this does not catch an upstream that lies twice. With a `witness` in the
   policy, on Junos, Holddown also reads the router's own diff of the commit over a login
   of its own and holds it against the dry run, which does catch that; with
   `junos_netconf` the two are compared by findings, so another change of a kind the
   approved one already had passes. On `ios` the dry run's
   list is the server's forecast, so only the findings are compared: the commit may not
   hold a kind of change the dry run did not. Every commit has a
   timer, so a commit that differs is undone by the router.
3. **The timer is the agent's choice, up to a limit.** Since 2026-12-01 the policy caps it
   (`commits.max_timer_minutes`, 15 unless set), the approver is
   shown it, and a retry after the approval cannot use a longer one. The timer shown is
   not part of what the approver signs.
4. **A change that outlives its timer is reported, not undone.** When a timer has run out
   the proxy dry-runs the change again: the first diff again means the router rolled back,
   an empty diff means the change is still there (another session's commit confirms a
   pending one on Junos). That is written to the audit log and said to the agent at its
   next call, and to a person where the policy has a `notify` section. The look needs the proxy to be running: an agent
   that disconnects before the timer takes it away. On IOS XE 17.13 the router did not
   roll back a BGP change; the lab server does it itself, which works only while that
   machine is up.
5. **With `ios` the dry run is not the router's.** The lab server works out the changed
   lines; the router sees the change first at the commit.
6. **The audit log can be edited on the bastion** by the `holddown` user and by every
   approver, and is not copied anywhere else. A change made around the proxy leaves no trace
   in it either: only a comparison with each router's own commit history would show one,
   and the commit tag that makes that comparison easy exists on Junos alone.
7. **Approvers can interfere with each other's requests.** The approvals folder is writable
   by the approvers' group. They cannot forge an approval, but they can delete or spoil a
   request.
8. **The diff is printed to the approver's terminal as it is.** Control characters in it are
   not filtered. Whether any router lets such characters into a diff was not tried.
9. **The command filters list what is known to write; a router can know more.** Each filter
   was first written from examples. On 2026-12-01 all four were tried against lab routers
   and each had let something through: `show version |save FILE` on Junos; a carriage
   return that started a second command on SR Linux (it ran `bash`), IOS XE and IOS XR;
   `yq -s`, `jq --rawfile` and `grep --file=` on SR Linux; `show tech-support` on IOS XR
   and `show logging process ... to-file` on IOS XE, which write a file with no pipe. All
   are refused now. What remains: on Cisco the refusal is a list of words
   (`tech-support`, `to-file`, `extract-pcap`, `clear`, `leaks`) found by reading the help
   of a few commands and the top level of `show ?`, not every command of every release,
   and nothing was tried on plain IOS. A show command that writes under another word
   would pass. Narrowing `commands.allow_prefixes` in the policy to the show commands an
   agent needs (`show ip bgp`, `show interfaces`) closes that without knowing the word.
10. **The classifiers were tested with examples, not attacked.** Each adapter turns a diff
    into findings with a short list of patterns. A diff written to be read wrongly (a
    lockout that classifies as `description`) would be the most direct way round the rules.
    None is known.
11. **Approval requests are not rate-limited.** An agent can raise many, and tired approvers
    read less.
12. **The upstream is not pinned.** If a new version changes what a tool or an argument
    means, the rules judge the old meaning.

## If one part is taken over

| Taken over | Result |
|---|---|
| The agent, its prompt or its model | The case Holddown is built for: the rules above apply |
| The agent machine, including the agent key | The same; the key starts a proxy and nothing else |
| An approver's signing key | Any pending request can be approved by whoever can also write to the approvals folder (a bastion account in the approvers' group) |
| An approver's Slack account or signed-in device, with approvals in Slack | Any pending request can be approved as that approver, from anywhere, without a bastion account |
| The Slack service's key, or the account it runs as | Any pending request can be approved as any listed approver; with `four_eyes`, the second person is no protection |
| The Slack app's tokens, without the key | Messages can be posted and changed as the app, so an approver can be shown something else than the request; nothing can be approved without a press by a listed member that Slack reports |
| An approver's bastion account, without the key | Requests can be read, spoiled or deleted and the audit log edited; nothing can be approved |
| The source of truth | A management interface can be unmarked, and a change to it then needs an approval and is not refused. The impact analysis can be made wrong, for the approver and for the policy's rules on it. Changes on a router can be stopped by giving it another platform; the rules that read a change cannot be chosen |
| The `holddown` user or root on the bastion | Full access to the routers |
