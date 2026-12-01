# TODO

## Requester and approver as separate people

Not started. Build the first three together; the commit tag and the four-eyes rule both need
the requester's name.

- [ ] **Requester identity.** A `--user` argument on `holddown proxy`, set per agent key in
      `authorized_keys` (`command="/usr/local/bin/holddown proxy --user alice"`), stored in the
      session and written to every audit line and approval request.
- [ ] **Four-eyes rule.** One policy setting for whether self-approval is allowed. When it is
      not, the proxy refuses an approval whose signer is the requester, and `holddown approve`
      says so before signing.
- [ ] **Commit tag.** The proxy appends the request id, requester and approver to the commit
      comment (for example `[holddown req=ab12cd34 by=alice approved=bob]`), so the router's
      own commit log points back to the audit log.
- [ ] **Later: per-finding or per-router approver rules.** Needs a design for the policy
      format first.

To settle before building:

- How the requester names in `authorized_keys` and the approver names in `allowed_signers` are
  kept in step; a mismatch silently defeats the rule.
- What happens when no second person is available (break-glass).
- Testing needs a second identity on the bastion: another account, agent key and signing key.

## Multi-user

- [ ] Unconfirmed commits recorded on disk, one file per router, so that one unconfirmed change
      per router holds across engineers.
- [ ] Send the audit log somewhere the bastion's users cannot edit (for example remote syslog).
- [ ] Keep dry-run plans and approval requests across a proxy restart or reconnect; today a
      dropped connection means a new dry run and a new approval.

## Gaps in the proxy

- [x] Reject unknown argument names (upstream accepts `config` as an alias for `config_text`,
      which Holddown does not hash).
- [ ] Expire dry-run plans, as approval requests now do.
- [ ] When a confirm timer runs out, check the router instead of assuming it rolled back:
      another user's commit confirms a pending `commit confirmed`.
- [ ] Post-checks that mean something: today any `show` command satisfies look-before-confirm.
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
- [ ] Decide whether `get_router_list` should show management addresses to the agent's machine;
      it needs only the router names.
- [ ] Widen what counts as a lockout. Today it is `fxp0` and a few `system` paths; a firewall
      filter on lo0, security-zone host-inbound settings or a route towards the management
      network only need approval.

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
- [ ] **IOS XE does not roll back an unconfirmed BGP change** (17.13, NETCONF confirmed
      commit; found 2026-12-01, see `lab/cml-iosxe/README.md`). Find which changes are
      affected, and give the `iosxe` lab server a rollback that works for them: its own
      check when the timer runs out, restoring the configuration it read before the commit.
- [ ] On IOS XE, see what a command-line change made during a confirmed commit's timer does.
- [ ] On IOS, compare what the router changed (the archive's diff after the commit) with the
      dry run's change list, and take the change back when they differ.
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
- [ ] A written threat model: what Holddown stops, what it does not, and what it assumes.
- [ ] Setup notes for agents and harnesses other than Claude Code.
