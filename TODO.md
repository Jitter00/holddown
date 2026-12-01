# TODO

## Before production

From a review of the repository on 2026-12-01: the five changes that stand between this
proof of concept and a production network, in the order to do them. Where an item is
already listed further down, this names its section and the item stays there.

1. **Attack the classifiers and the command filters.**
   - [ ] Try by hand to get round the rules. This does not stand in for validation by
         whoever puts Holddown in front of a production network: running their own tests
         first is their responsibility.
   - [ ] Where a device gives its diff as structured data (XML, model paths), classify
         that and not text matched by patterns.
   - Listed under "Gaps in the proxy": make each classifier misread a diff; an allowlist of
     show commands on Cisco; the command syntax of plain IOS and Junos.
2. **Real upstream servers, pinned.**
   - [ ] Run every adapter on a software release its vendor still supports, and on hardware,
         not only on virtual lab images. Junos was tested on 20.4, which is out of support.
   - [ ] Adapters for the MCP servers people already run for Cisco and Nokia devices; four
         of the five adapters guard this repository's own lab servers.
   - Listed under "More vendors and servers": pin each upstream and refuse to start when
     its tools differ; an adapter for a third-party SR Linux or gNMI server.
3. **An audit trail that cannot be edited, held against the routers.**
   - Listed under "Multi-user": send the audit log somewhere the bastion's users cannot
     edit. Under "Containment and detection": compare each device's commit history with
     the audit log. Under "Requester and approver as separate people": a commit comment on
     the other vendors, which that comparison needs.
4. **Approvals that fit how an operations team works.**
   - Listed under "Approvals": a way to approve without a shell on the bastion. Under
     "Gaps in the proxy": the timer as part of what the approver signs; a limit on open
     approval requests. Under "Requester and approver as separate people": requester and
     signer names from one place.
5. **A deployment that has been proven.**
   - [ ] Publish the package (PyPI), so that an install does not need a checkout.
   - [ ] Go through every item in this file that says a thing was written and not run, and
         run it, before adding anything new.
   - Listed under "Bastion": the installer on a fresh host. Under "Containment and
     detection": the agent in a container. Under "Multi-user": two bastions in front of
     the same routers. Under "Gaps in the proxy": checks before a confirm for more than
     BGP. Under "More vendors and servers": a rollback on IOS XE that the router holds.

## Requester and approver as separate people

- [x] **Requester identity.** `holddown proxy --user NAME`, set per agent key in
      `authorized_keys` by `deploy/add-agent.sh`, written to every audit line and approval
      request.
- [x] **Four-eyes rule.** `approvals.four_eyes`: the proxy refuses an approval signed by the
      requester, and `holddown approve` says so. `approvals.break_glass` lets the requester
      approve alone with a signed, logged reason (`--alone`).
- [x] **Commit tag.** `[holddown change=... by=... req=... approved=...]` in the commit
      comment, on Junos; the lab servers for the other vendors take no comment.
- [ ] Take the requester and signer names from one place, so that one person cannot carry
      two names. Today they are compared as text and `add-agent.sh` only warns.
- [ ] A commit comment, or its nearest equivalent, on the other vendors.
- [x] Tell someone when break-glass is used, not only the audit log: the policy's `notify`
      section (a webhook, a command, or both).
- [ ] **Later: per-finding or per-router approver rules.** Needs a design for the policy
      format first.

## Multi-user

- [x] Unconfirmed commits recorded on disk, one file per router, so that one unconfirmed change
      per router holds across engineers. Only the agent of the person who committed can
      confirm. Run on srl1 on 2026-12-01 with separate proxy processes for two users.
- [x] Two commits on one router at the same instant both passed: the record was written
      when the commit returned. Every call of the commit tool now holds a lock on its
      router, across proxies. Run on srl1 on 2026-12-01: two proxy processes committed
      within the same millisecond, one commit reached the router.
- [ ] The lock and the records are files on one machine. Two bastions in front of the
      same routers do not see each other's.
- [x] With commits on disk, a look after a timer still waited for the next call of an agent
      of that vendor. `holddown sweep` does it with no agent connected; the bastion
      installer schedules it once a minute with a systemd timer. The command was run on
      srl1 on 2026-12-01 (a change that rolled back, and one accepted behind the proxy).
- [x] The systemd timer: installed by the installer on the trial bastion on 2026-12-01,
      enabled, and running once a minute (seen in the journal).
- [x] A look that could not be made was reported as unclear and its record was gone. It is
      now tried five times, a minute apart, with the commit kept on record meanwhile.
- [x] The installer on the trial bastion made `pending` (holddown, group approvers, 2750)
      and the state folder sticky (3770), seen on 2026-12-01.
- [ ] Check on the bastion that the sticky bit on the state folder does not get in an
      approver's way: approve a request there.
- [ ] Send the audit log somewhere the bastion's users cannot edit (for example remote syslog).
- [x] Keep dry-run plans and approval requests across a proxy restart or reconnect, per
      person. Run on srl1 on 2026-12-01: a dry run used from a later connection, and the
      same request id offered again after a reconnect. An approval given while the agent
      was away was tested with signed records, not on the lab.
- [ ] Approve a request while its agent is disconnected, then reconnect and commit, on the
      bastion.

## Gaps in the proxy

- [x] Reject unknown argument names (upstream accepts `config` as an alias for `config_text`,
      which Holddown does not hash).
- [x] Expire dry-run plans, as approval requests do: `production.plan_ttl_minutes`, 60 by
      default.
- [x] When a confirm timer runs out, check the router instead of assuming it rolled back:
      another user's commit confirms a pending `commit confirmed`. The proxy dry-runs the
      change again and reports one that is still in place. Run on srl1 and vsrx1 on
      2026-12-01, both ways.
- [x] Tell a person, not only the agent and the audit log, when a change outlived its
      timer or a commit differed from its dry run. Both were sent from srl1 to a local
      webhook and a command on 2026-12-01; break-glass was sent by `notify-test` only.
- [ ] A notification that cannot be sent is logged and the change goes on. Decide whether
      break-glass should be refused when nobody can be told.
- [ ] Send a break-glass notification from a real `holddown approve --alone`, and one to a
      real chat service; so far the receiver was a local listener.
- [ ] Notify when a production commit is refused as a lockout, and when a confirm was
      refused until its timer ran out (`state-not-reached`).
- [x] The look at the router after a timer died with the proxy. With the commits on disk,
      the next proxy of that vendor to get a call does it.
- [ ] Run the look after a timer on IOS, IOS XE and IOS XR.
- [x] Post-checks that mean something, for BGP: the proxy reads the sessions before the
      commit and before the confirm, and refuses the confirm until they are what the diff
      means them to be. Run on srl1, vsrx1 and xr1 on 2026-12-01 (a neighbour shut down,
      then brought back and confirmed too early). The item's first wording follows.
- [ ] Run the BGP check on IOS and IOS XE; their parsers were written from the output
      format and tested with examples.
- [ ] The same for what else a change can mean: an interface up, an OSPF or IS-IS
      adjacency, a route present.
- [ ] BGP neighbours in a VRF, and address families besides IPv4 unicast on Cisco.
- [x] Any `show` command satisfied look-before-confirm.
      In the bastion trial a single `show bgp summary` right after a restore still showed the
      peer in Active; a BGP change should need the session state the change was meant to
      produce before `confirm_commit` is accepted.
- [x] Say in the `plan-first` refusal that a dry run serves one commit, when the plan was
      used up and not missing.
- [x] Say at the dry run what will happen at the commit. The proxy knows the findings as soon
      as the dry run returns, so its result can carry "this will be denied", "this will need
      approval" or "this can be committed". Today a change that can never go through (for
      example `system services`) passes its dry run without comment.
- [x] Give `deny-finding` a next step, as the other refusals have: the change has to be made
      by a person, outside the agent.
- [x] An upper limit on the rollback timer, set in the policy
      (`production.max_timer_minutes`, 15 by default); the approver is shown the timer and
      a retry cannot lengthen it.
- [ ] Make the timer part of what the approver signs.
- [x] After a commit, compare what the router changed with the diff of the dry run, on all
      adapters, and refuse to confirm when they differ, so that the router's timer takes
      the change back. Run on srl1 (a match, a difference and a reply without a list),
      vsrx1, xr1 and ios1 (a match each) on 2026-12-01.
- [ ] Undo a commit that differs at once, not at the end of its timer. Needs a way to roll
      back through each upstream; junos-mcp-server has none.
- [ ] Run the comparison on IOS XE, and a commit that differs on Junos, IOS and IOS XR; only
      SR Linux saw a real difference.
- [ ] The bastion's copies of the lab servers reply to a commit without a change list until
      they are upgraded, and every confirm there is refused until then.
- [x] Go through each vendor's command syntax for ways a `show` command can write or change
      something. Done on lab routers on 2026-12-01 for SR Linux, IOS XE and IOS XR: a
      carriage return ran a second command on all three, and each had show commands or
      pipe stages that write files (threat model, gap 9).
- [ ] The same on plain IOS (the IOL lab was not started for it) and for the Junos commands
      without a pipe.
- [ ] On Cisco, replace the list of refused words with a list of the show commands that are
      allowed, or ship a narrower `allow_prefixes` in the lab policies: the word list holds
      only what was found.
- [ ] The lab servers pass a command to the router as it comes. Refuse control characters
      there too, for anyone who runs them without Holddown in front.
- [ ] Try to make each classifier misread a diff (a lockout that classifies as
      `description`), instead of only testing it with examples.
- [ ] Filter control characters out of the diff `holddown approve` prints.
- [ ] Limit how many approval requests an agent can have open.
- [ ] Decide whether `get_router_list` should show management addresses to the agent's machine;
      it needs only the router names.
- [x] Widen what counts as a lockout: the loopback and every firewall filter or access list,
      security zones, VRFs and the management instance, control-plane policing, event
      policies, on all five adapters. Junos statements inside a group or switched off
      (`inactive:`) are now classified too.
- [ ] A route towards the management network is still `routing`. Refusing it needs the
      management prefixes of each router, from the inventory.
- [ ] Run a dry run of one change per new lockout pattern on each lab router: the patterns
      were written from the configuration syntax, and the path names in the IOS XE and
      IOS XR change lists were not checked against a router.

## Bastion

- [ ] Run `deploy/install-bastion.sh` on a fresh host. It has run once, as an upgrade of the
      hand-built trial bastion (2026-11-30).
- [x] Upgrade the trial bastion from `main` (per-request ids, clearer refusals).
- [ ] Approve a request end to end on the upgraded bastion; only the request side was tested.
- [ ] Rerun demo prompt 3 (description on vsrx1) after removing the existing description; it
      has been a no-op in every run since the first.
- [ ] Finish the direct (no Holddown) comparison: prompt 5 and `clear bgp` were never run
      direct.

## Approvals

- [ ] Test signing through a forwarded ssh-agent; only key files have been used.
- [ ] A way to approve without a shell on the bastion: an approval page on a separate listener,
      or a chat or ticket integration.

## Containment and detection

- [ ] A reference layout for running the agent in a container that holds no keys and has one
      route out, to the bastion.
- [ ] Compare each device's commit history with the audit log: a commit with no matching entry
      went around the proxy.
- [ ] Guidance for the engineer's own access to the bastion: a hardware-backed or second-factor
      login, no TCP forwarding, no personal device keys stored there.
- [ ] An example device-side filter that accepts management only from the bastion.

## More vendors and servers

- [x] An adapter per upstream server: its tool classification, what its arguments mean, how
      its replies are recognised and its diff classifier, in one module (`holddown/adapters/`).
- [x] A second vendor, with its own diff classifier and rollback mechanism, and a lab to test
      it against: Nokia SR Linux, in `lab/srlinux/`.
- [x] A third vendor without a candidate configuration: Cisco IOS and IOS XE, in `lab/cml/`,
      with the rollback done by `configure terminal revert timer`.
- [x] Cisco IOS XE over NETCONF (`iosxe`, `lab/cml-iosxe/`), with the router's own validation
      of the candidate and a confirmed commit.
- [x] Cisco IOS XR over NETCONF (`iosxr`, `lab/cml-iosxr/`), on the same lab server.
- [ ] On IOS XR, show the router's own diff of the pending change (`get-cli-config-diff`)
      next to the server's comparison.
- [x] Approve a request end to end in the IOS and IOS XE labs; it was done in the IOS XR lab,
      with a script standing in for the approver.
- [x] **IOS XE does not roll back an unconfirmed BGP change** (17.13, NETCONF confirmed
      commit; found 2026-12-01). The `iosxe` lab server now restores the configuration it
      read before the commit, from a watchdog that outlives it.
- [ ] Find which IOS XE changes besides `router bgp` the router's timer does not undo, and
      whether later releases do; ask Cisco (no public bug report was found).
- [ ] The IOS XE watchdog dies with its machine. A rollback the router itself holds (an
      EEM applet or `configure replace` armed on the router) would not.
- [ ] On IOS XE, see what a command-line change made during a confirmed commit's timer does.
- [x] On IOS, compare what the router changed with the dry run's change list. The server
      reads the running configuration before and after a commit and replies with what
      differs; the proxy compares the findings, since the dry run's list is a forecast.
- [ ] Several upstreams behind one proxy; today a proxy guards one server, so two vendors
      means two proxies.
- [ ] An adapter for a third-party SR Linux or gNMI server (for example gnmi-mcp-server), so
      that Holddown is not only guarding this repository's own lab server there.
- [x] An approved change left to roll back in the IOS and IOS XE labs: undone on IOS,
      not undone on IOS XE (the item above).
- [ ] Approve a request end to end in the SR Linux lab; the approval code is shared with
      Junos but was only exercised there.
- [x] A commit and confirm on the vSRX lab with the adapter code; after the refactor only show
      commands, refusals and dry runs were rerun on Junos.
- [ ] Pin each upstream to a version, and refuse to start (or hide the changed tools) when its
      tool list or schemas differ from what the adapter was written against.
- [ ] Read-only servers (inventory, monitoring) behind a plain tool allowlist.

## Inventory

- [x] Read a router's environment and management interfaces from NetBox, through
      netbox-mcp-server, instead of from the policy file and the adapters' assumptions.
- [x] The same from Nautobot, over its GraphQL API (its own MCP server speaks HTTP only and
      is installed from a private package index).
- [x] Stop the source of truth while a proxy runs and see every router become production;
      so far only the tests cover that.
- [ ] Write a read-only inventory token setup into the bastion installer, or its README.
- [ ] Take the lab servers' device lists (names, addresses, platform) from the inventory too.
- [ ] A guarded source-of-truth server for the agent: reads allowed, writes on approval.
- [ ] Write each committed, approved or rolled-back change to the device's journal.

## Project

- [x] Cut the first release (0.1.0) by merging the release pull request.
- [x] A lab anyone can run, on freely available images (`lab/srlinux/`).
- [ ] The six demo prompts scripted, so the lab can show the difference without an agent.
- [x] A written threat model: what Holddown stops, what it does not, and what it assumes
      ([THREAT_MODEL.md](THREAT_MODEL.md)).
- [ ] Setup notes for agents and harnesses other than Claude Code.
