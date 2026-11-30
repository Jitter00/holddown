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
- [ ] Say at the dry run what will happen at the commit. The proxy knows the findings as soon
      as the dry run returns, so its result can carry "this will be denied", "this will need
      approval" or "this can be committed". Today a change that can never go through (for
      example `system services`) passes its dry run without comment.
- [ ] Give `deny-finding` a next step, as the other refusals have: the change has to be made
      by a person, outside the agent.
- [ ] Decide whether `get_router_list` should show management addresses to the agent's machine;
      it needs only the router names.

## Bastion

- [ ] Run `deploy/install-bastion.sh` on a fresh host. It has run once, as an upgrade of the
      hand-built trial bastion (2026-11-30).
- [x] Upgrade the trial bastion from `main` (per-request ids, clearer refusals).
- [ ] Approve a request end to end on the upgraded bastion; only the request side was tested.
- [ ] Rerun demo prompt 3 (description on vsrx1) after removing the existing description; it
      has been a no-op in every run since the first.

## Upstream

- [ ] Report the Junos 20.4 pending-detection problem to junos-mcp-server (`patches/README.md`).
