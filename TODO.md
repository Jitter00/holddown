# TODO

## Before production

From a review of the repository on 2026-12-01: the five changes that stand between this
proof of concept and a production network, in the order to do them. Where an item is
already listed further down, this names its section and the item stays there.

1. **Attack the classifiers and the command filters.**
   - [ ] Try by hand to get round the rules. This does not stand in for validation by
         whoever puts Holddown in front of a production network: running their own tests
         first is their responsibility.
   - [x] The `junos` adapter classifies paths, as `junos_netconf` does, where
         junos-mcp-server gives the router's XML comparison (commit `40b3c3a` or later);
         with an older server it still classifies the text of `show | compare`.
   - [ ] In that XML a removed block comes without its content, which is read from the
         configuration as it is written. What a group brings into a statement that is
         switched on (a filter on an interface) is not among it: read the configuration
         with `display inheritance` as well.
   - [ ] That read is the whole configuration, once for each dry run that removes a
         statement or switches one off or on. Read only the statement, where a large
         configuration makes it slow.
   - [x] `junos_netconf` judges a block that is switched off or on (`+ interfaces
         inactive`) by what is in it, read from the configuration as `junos` does for
         the XML, and a new or removed entry by what is in it.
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
   - Listed under "Containment and detection": the agent in a container. Under
     "Multi-user": two bastions in front of the same routers. Under "Gaps in the proxy":
     checks before a confirm for more than BGP. Under "More vendors and servers": a
     rollback on IOS XE that the router holds.

## Requester and approver as separate people

- [ ] Take the requester and signer names from one place, so that one person cannot carry
      two names. Today they are compared as text and `add-agent.sh` only warns.
- [ ] A commit comment, or its nearest equivalent, on the other vendors.
- [ ] **Later: per-finding or per-router approver rules.** Needs a design for the policy
      format first.

## Multi-user

- [x] The lock and the records are files on one machine. Two bastions in front of the
      same routers do not see each other's. With `HOLDDOWN_STATE_URL` they are kept in one
      PostgreSQL database (`holddown/pgstate.py`, docs/deployment.md "Two bastions").
      Run on 2027-01-02 as two proxies on one machine, each with a state folder of its
      own, against vsrx1 and a PostgreSQL 16 on a VM.
  - [x] Run it on two bastion VMs, from the installer (2027-01-02, an agent key on a third
        VM, vsrx1): the two address files and who can read them, `holddown state --grant`,
        the sweep timers of both. A commit through one was refused through the other, and
        confirmed through the other while the first VM was suspended; a change asked for
        through one was approved by a person on the other and committed there with the
        first suspended.
  - [ ] Nothing gives a second bastion what the first has: the policies, the signers, the
        agents' keys, a login on the routers and a place in their management filters were
        copied and made by hand. Write it down in docs/deployment.md, or have a command
        pack it.
  - [x] A bastion whose clock is behind (15 seconds, after its VM was suspended) was only
        found by `holddown state`. The proxy now refuses commits there (`clock-differs`)
        and the sweep fails; a bastion that is ahead looks at no router.
  - [ ] The clock is held against the database's, so a database machine with a wrong clock
        stops the commits of every bastion. And nobody is told but the agent and whoever
        reads the sweep's unit: no notice goes out.
  - [x] `holddown slack` twice on one database, against Slack (2027-01-02, two services on
        one machine with a state folder each, as the approvers' role): one posted and the
        other stood by; with the first stopped the second was connected 14 seconds later,
        did not post the request again, and took an Approve and a Deny.
  - [ ] Not run with one service on each of two bastions: each needs the Slack tokens and
        the same signing key, or a key of its own in `allowed_signers`.
  - [ ] `holddown check` (see "Bastion") compares the policy, the topology and the signers
        of this bastion with what the others have: keep a hash of each in the database.
  - [ ] A write is not tried again when the connection to the database drops in the middle
        of it, and the call fails. After a failover of the database the first call of each
        proxy fails once.
  - [ ] While the database cannot be reached, a show command is refused too: every call
        writes to the audit log there. Let reads through, with their lines in the bastion's
        own file, and say so in the log once the database is back.
  - [ ] A database that goes away between a commit and its record leaves an unconfirmed
        commit that no bastion knows of, until the router takes it back: another bastion's
        dry run in that time confirms it on Junos.
- [ ] Send the audit log somewhere the bastion's users cannot edit (for example remote syslog).

## Gaps in the proxy

- [ ] Change sets (`holddown_change_set`) were run against a stand-in server only: run one
      on two lab routers, with an approval, a session under `established`, a member that
      fails and a timer that runs out. Measure how long a commit takes on each platform:
      the timers allow 30 seconds for one.
- [ ] Change sets: find the sessions between two members without being told (needs each
      router's own addresses).
- [ ] Change sets with routers of more than one kind were run against a stand-in only
      (IOS XE and Junos behind multivendor-netconf-mcp): run one in `lab/mixed/`.
- [ ] The check window and the early rollback of one change were run on SR Linux 26.7 and
      on vSRX 20.4 behind a patched junos-mcp-server (2026-12-10): a change whose check
      failed was rolled back when the window ended, 30 seconds into a 300-second timer
      and 60 seconds into a 5-minute one. Not run on a router: a change set rolled back
      on several members, a confirm that comes after the window, and `rollback_commit`
      of `holddown-ios-mcp` (`configure revert now`).
- [ ] `rollback_commit` for junos-mcp-server is a local branch so far (rollback 1 and
      commit, refused unless a commit confirmed is pending), rebased on the server's main and
      run through Holddown on vSRX 20.4 on 2026-12-30: propose it to Juniper.
- [ ] `rollback_commit` of multivendor-netconf-mcp was run on EOS, Junos, IOS XE and IOS XR
      and is not released: raise the version `holddown init` pins (`NETCONF_MCP` in
      `adapters/iosxe.py`) when it is, and run the early rollback through Holddown there.
- [ ] The reason for a change (`reason`, `commits: reason: required`), its `evidence`
      and the `reason_validator` program were run against a stand-in server only: run
      them on the lab routers, with a validator that looks something up. Evidence from
      the policy's `events` sources was run against a Prometheus and a Loki in
      containers on 2026-12-10 (a firing alert, a log line, a query that returns
      nothing, one that does not parse), with the stand-in server for the routers.
      On 2026-12-10 an agent on watch was run against the two vSRX with junos-mcp-server:
      loss on one of two links, an alert, and a BGP neighbor deactivated with a reason,
      a summary, what is affected and five pieces of evidence, up to the approval
      request. The approval, the commit and the confirm were not run.
      Then: a change request for one change without a set of one; the reason or the
      change request in the router's commit comment; `holddown log` showing it.
- [ ] What a change could affect, worked out by Holddown and not only said by the agent
      (`summary`, `affected`): the BGP sessions and interfaces a diff names on each
      platform (the `touches` line is Junos `[edit]` paths only), and from the source
      of truth, what hangs off them (the far end of a link, a customer, a service).
- [ ] More sources of events than Prometheus and Loki (`holddown/events.py`): an alert
      manager, Elastic, Splunk, a telemetry database. And a check that what a query
      returns concerns the routers of the change, which is the approver's to see today.
- [ ] `holddown sweep` does not look when a check window ends: only the proxy that made
      the commit does.
- [ ] `ospf_full`, `interface_errors` and `traffic` are a change file's only. Then: as
      standing checks of the policy and as an agent's own on a change set; a least
      traffic (`min_bps`) next to the most; IS-IS. Run through the proxy on the cEOS lab
      (a change confirmed, one refused before its commit, one rolled back when its
      window ended), and the parsers against a lab vSRX and SR Linux (SR Linux's OSPF
      tree from the baseline's parser: that lab runs no OSPF). The same three changes
      were run through the proxy on IOL 17.12 (`ios`), Catalyst 8000V 17.13 (`iosxe`)
      and IOS XRv 9000 7.11 (`iosxr`) on 2026-12-15, and their parsers needed no
      change. Not seen on a router: a neighbour that is not Full, and an interface
      that counts new errors. Traffic rates on these virtual routers are not to be
      trusted (a link with only hellos on it read 0 bits/sec on IOL and the 8000V).
- [ ] Change files (`changes/CR-1234.yaml`) and standing checks were run against a
      stand-in server only. Then: `changes: required` for a commit of one change too;
      the change request's name in the commit comment; change requests read from
      ServiceNow or Jira in place of a file.
- [ ] Permissions per router: every router has the same rules. Some could be given more, such
      as an `allow_findings` of their own, without a label that turns the checks off.
- [ ] A notification that cannot be sent is logged and the change goes on. Decide whether
      break-glass should be refused when nobody can be told.
- [ ] Send a break-glass notification from a real `holddown approve --alone`, and one to a
      real chat service; so far the receiver was a local listener.
- [ ] Notify when a commit is refused as a lockout.
- [ ] Of the notices of a failed change, the one of a change that was not confirmed and
      rolled back was run on vSRX 20.4 (2026-12-29), with an approval in Slack and
      without. The others were run against a stand-in only. Then on a router: cut the path during a commit and during a
      confirm, on NX-OS above all, where a confirm cut off halfway leaves the change in
      place and not saved. A proxy that is killed (not stopped) during a commit leaves no
      record of it.
- [ ] Run the look after a timer on IOS, IOS XE and IOS XR.
- [ ] Run the BGP check on IOS and IOS XE; their parsers were written from the output
      format and tested with examples.
- [ ] The baseline (`checks: baseline`, `expected_down`) was run on vSRX 20.4, IOL
      17.12 (`ios`), Catalyst 8000V 17.13 (`iosxe`) and IOS XRv 9000 7.11 (2026-12-11).
      On each, an interface shut down without `expected_down` was refused at the confirm
      (the interface, its BGP session, and on Cisco the route count; on IOL the OSPF
      neighbour too) and rolled back by Holddown when its 45-second window ended; with
      `expected_down` it went to the approval gate. The approval, and a confirm with
      something named down, were run against a stand-in only. The SR Linux 26.7 and
      cEOS 4.35 parsers were read against a router, without a change. An OSPF neighbour
      was read on IOL only: run it on the other platforms.
- [ ] More for the baseline: IS-IS adjacencies, BFD, LDP and RSVP sessions, LAG member
      counts, SR Linux subinterfaces, IPv6 route counts on the Cisco platforms and EOS,
      prefixes received per BGP peer, chassis alarms. A monitoring query that has to
      return nothing (`events`), which sees the network from outside the router.
- [ ] The ping and prefix checks (`checks: reachable`, `prefixes`; the same on a change
      set and in a change file) were run on two vSRX 20.4 (2026-12-11): a set that removed
      one router's BGP export policy kept both sessions Established and was rolled back
      on both routers when its window ended, for a loopback that no longer answered and a
      /32 that was gone. The commands and parsers were run on IOL 17.12, Catalyst 8000V
      17.13, IOS XRv 9000 7.11, SR Linux 26.7 and cEOS 4.35 (routes only), without a
      change. Then: a VRF or network instance other than the default; IPv6; the next hop
      on SR Linux; ping on EOS (multivendor-netconf-mcp runs commands unprivileged);
      a check from a router that is not in the set (the agent's own are by member); loss
      and latency thresholds.
- [ ] A change whose own diff takes a BGP session down is let through the BGP check by
      its diff, without `expected_down`, and needs an approval only by its findings.
      Decide whether it should always need one too.
- [ ] `expected_down` with routers a change is not on: the far end of a link is read
      only when it is a member of the set.
- [ ] Address families besides IPv4 unicast on Cisco.
- [ ] BGP neighbours in a VRF (2026-12-13) were tested against stand-ins only. Run them
      on each platform: the per-VRF show commands, the IOS XE change-list path under
      `address-family with-vrf`, and the EOS network-instance key. On Junos, read the
      default `show bgp summary` without the routing instances' peers.
- [ ] Make the timer part of what the approver signs.
- [ ] Undo a commit that differs at once, not at the end of its timer. Needs a way to roll
      back through each upstream; junos-mcp-server has none.
- [ ] Run the comparison on IOS XE, and a commit that differs on Junos, IOS and IOS XR; only
      SR Linux saw a real difference.
- [ ] The bastion's copies of the lab servers reply to a commit without a change list until
      they are upgraded, and every confirm there is refused until then.
- [ ] The same on plain IOS (the IOL lab was not started for it) and for the Junos commands
      without a pipe.
- [ ] On Cisco, replace the list of refused words with a list of the show commands that are
      allowed, or ship a narrower `allow_prefixes` in the lab policies: the word list holds
      only what was found.
- [ ] Try to make each classifier misread a diff (a lockout that classifies as
      `description`), instead of only testing it with examples. Done for `junos`
      (`tests/test_evasion_junos.py`: changes that must be a lockout, changes that must
      never pass alone, ordinary changes that must not be refused), with diffs written by
      hand but for one a vSRX printed: run them on a router. Open: the same for
      `junos_netconf`, `ios`, `iosxe`, `iosxr`, `eos` and `srlinux`.
- [ ] On Junos a change to a prefix list is a lockout when a filter on the loopback or a
      management port matches on the list, read at the dry run from `show configuration |
      display inheritance | display set` (`junos` and `junos_netconf`). What that command
      prints was checked on a vSRX 20.4 (2026-12-23); the check itself was not run through
      the proxy on a router, and not at all through multivendor-netconf-mcp. Not seen: a
      global security policy to `junos-host`, and what `apply-groups` of an existing
      group brings in. The same for the access lists and prefix lists of the other
      platforms (control plane, VTY lines).
- [ ] Decide whether `get_router_list` should show management addresses to the agent's machine;
      it needs only the router names.
- [ ] A route towards the management network is still `routing`. Refusing it needs the
      management prefixes of each router, from the inventory.
- [ ] Run a dry run of one change per new lockout pattern on each lab router: the patterns
      were written from the configuration syntax, and the path names in the IOS XE and
      IOS XR change lists were not checked against a router. The same goes for every kind
      of `interface`, `routing` and `system`: the paths for EOS (OpenConfig), IOS XR (um)
      and SR Linux were written from the models, not from a router's change list. A
      wrong path falls to `other`, which needs an approval, so the risk is a change that
      asks when it need not, not one that passes when it should not.

## The upstream's word

What a router did is still mostly what the upstream MCP server says it did. The witness
(`holddown/witness.py`) reads the router's own diff of a commit, on Junos.

- [ ] Statements Junos completes at the commit (the `uid` of a new login) are in the
      witness's diff and not in the dry run's. Find the others, and leave them out of the
      line-by-line comparison. Not tried: a change that holds a secret, and a change set.
- [ ] A witness for IOS XE, IOS XR, EOS and SR Linux. None has a command for the diff of
      the last commit: read the configuration before and after, and compare the two in
      Holddown.
- [ ] Read the BGP sessions, the baseline, the evidence and the look after a timer through
      the witness too; they are show commands run by the upstream.
- [ ] Check the dry run before the approval: a login that may load a candidate and compare
      it, and may not commit (Junos: a class that denies `commit`).
- [ ] With `junos_netconf`, compare the witness's diff and the server's change list line
      by line, by turning one form into the other.
- [ ] Roll a commit that differs back at once where the upstream has a rollback tool; today
      it waits for the router's timer.
- [ ] Write up limits on the upstream's own router login, so that the router refuses the
      lockout paths whatever the upstream sends (Junos `deny-configuration-regexps`,
      TACACS+ command authorisation).
- [ ] The bastion installer does not set up the witness's ssh configuration.

## Redaction

- [ ] Run it against the labs: fetch each router's whole configuration in every form its
      server offers, through the proxy, and have a person search the replies for the
      lab's passwords and for `$n$` values. The patterns were written from the syntax and
      tested on made-up values. Run on 2026-12-12 on one router of each lab, with the
      configuration read by every read tool and by the show or info commands the rules
      allow: vSRX 20.4 through junos-mcp-server (braces, set, `display inheritance`) and
      through multivendor-netconf-mcp (XML, set, text); IOL (`get_config`, running and
      startup configuration); Catalyst 8000V and IOS XRv 9000 (XML and the running
      configuration); cEOS (XML only: the server's login is not privileged, so `show
      running-config` is refused by the switch); SR Linux (`info` in braces, flat, as
      JSON, and from state). No `$n$` value, no lab password and no line Junos marks
      `SECRET-DATA` was left. The lab configurations hold few kinds of secret (login
      hashes, one SNMP community and one TLS key on SR Linux): a BGP or OSPF key, a
      TACACS+ key and an SNMP community on the Cisco and Arista routers have only been
      tested on made-up values. Not run: Junos configuration as JSON, which neither
      server returns.
- [ ] Refuse or redact the show commands that print a secret outside the configuration
      (`show crypto isakmp key`, `show aaa`, `show system login` variants); only `show
      snmp community` and `show key chain` are known.
- [ ] Withhold secrets on the router itself where the platform can: a Junos login class
      without the `secret` permission, NACM read rules on IOS XE. Check that the dry run's
      diff still shows a change of a login, or the lockout rule goes blind.
- [ ] A NETCONF subtree filter with a value in it (`filter_xml`) confirms a whole secret
      that is guessed right. Refuse content-match nodes in a filter, or redact before
      matching.
- [ ] `multivendor-netconf-mcp` and Holddown's servers still apply their own filters when
      they are run without the proxy; that is their user's choice, and their documents
      should say so.

## Bastion

- [ ] Rerun demo prompt 3 (description on vsrx1) after removing the existing description; it
      has been a no-op in every run since the first.
- [ ] Finish the direct (no Holddown) comparison: prompt 5 and `clear bgp` were never run
      direct.

A first network on a bastion, with an agent on another machine, was set up by hand on
2026-12-31. It took about fifteen steps, and each of these stopped it once:

- [ ] `holddown check --network NAME`: is this network ready? As the proxy's user it starts
      the servers, reads the inventory and tries each router, and prints one line per
      problem with the command that fixes it (a server that does not start, a token that
      is not there, an address nothing answers at, a host key that is not known, a router
      with no login, no agent key). Also for a network on one's own machine. Open: whether
      it logs in to every router by default, which is slow on a large network.
- [ ] `init` on a bastion writes the inventory's address and token, which it was just
      given, into the network's `inventory.env` and names it as `env_file`. Today that is
      two steps by hand, and until then the proxy reads nothing from the source.
- [ ] `init` on a bastion makes the network's proxy command, `holddown-NAME`, itself. Today
      the installer has to be run again for it.
- [ ] Logins for every router of a network in one go: `init --username NAME --key-file
      PATH`. `key_file` is in multivendor-netconf-mcp's README only, and a key that is not
      in the usual place is not offered.
- [ ] A command that reads each router's host key, shows the fingerprints and records them
      for the proxy's user after a `yes`. Today each is added by hand with `ssh-keyscan`.
- [ ] `deploy/setup-agent.sh` tries the connection and says when the key has not been
      added on the bastion yet: the MCP client shows only "Connection closed". It prints
      the `add-agent.sh` line last and by itself, and keeps it in a file.
- [ ] The installer says "Slack: not started" as a failure on every run where the token
      files are empty and nobody asked for Slack. Say it once, as a note.

## Approvals

- [ ] Test signing through a forwarded ssh-agent; only key files have been used.
- [ ] A way to approve without a shell on the bastion: an approval page on a separate listener,
      or a chat or ticket integration.
- [ ] Show the approver every check a change is held to before its confirm, saying who set
      each. Today "before the confirm" (`ChangeSet.text`) lists only what the agent or a
      change file named, and only for a change set; a change on one router shows "Takes
      down" alone. Checked and not shown: the policy's standing sessions, pings and
      prefixes; what the diff means for each neighbour it touches (`bgp_expect`); that
      nothing up before the commit is down after it; the baseline (interfaces, OSPF,
      routes). The list then reads as if it were all: in the lab on 2026-12-13 the agent's
      four sessions only repeated what the policy and the diff required anyway.
      Decided 2026-12-13: what the agent, a change file and the diff add is listed in full;
      the policy's part is one line of summary (for example "and the policy's standing
      checks: 2 BGP sessions; baseline of interfaces, OSPF neighbours, routes"). What is
      added to the message is shown and not signed: the policy's checks cannot be changed
      by the agent, and the diff they come from is signed already. Needs the state read at
      the request (see "Gaps in the proxy") to name what "nothing up before is down after"
      covers.

## Containment and detection

- [ ] A reference layout for running the agent in a container that holds no keys and has one
      route out, to the bastion.
- [ ] Compare each device's commit history with the audit log: a commit with no matching entry
      went around the proxy.
- [ ] Guidance for the engineer's own access to the bastion: a hardware-backed or second-factor
      login, no TCP forwarding, no personal device keys stored there.

## More vendors and servers

- [ ] On IOS XR, show the router's own diff of the pending change (`get-cli-config-diff`)
      next to the server's comparison.
- [ ] After a timer on IOS XE, have Holddown compare the running configuration with the one
      before the change and say so when they differ.
- [ ] On IOS XE, see what a command-line change made during a confirmed commit's timer does.
- [ ] Several upstreams behind one proxy (`upstreams`): on 2026-12-31 change sets over a
      Catalyst 8000V (NETCONF) and an IOL router (command line) were confirmed, and one was
      left and rolled back on both. Not run there: an approval, and a set over more than
      two servers.
- [ ] Start a server that stopped again during a session; its routers are out until the
      agent's session is started again.
- [ ] A policy with a platform per router was run on 2026-12-06 against a vSRX (Junos 20.4)
      and a Catalyst 8000V (IOS XE 17.13) behind one multivendor-netconf-mcp, with an eBGP
      session between the two. Not run there: an approval, IOS XR and EOS in the same
      policy, and a BGP change that the far router's sessions are checked for.
- [ ] Check a router's platform against what the router says it is (`get_facts`); today it is
      what the policy file says, which `holddown init --network` takes from the inventory.
- [ ] One lab topology that mixes the platforms, in place of one folder per vendor under
      `lab/`. `lab/mixed/` has a policy for two routers of your own, and no emulator
      topology file.
- [ ] The README's walk-through and the bastion installer still speak of junos-mcp-server
      first; `holddown init` now writes a policy for multivendor-netconf-mcp.
- [ ] An adapter for a third-party SR Linux or gNMI server (for example gnmi-mcp-server), so
      that Holddown is not only guarding this repository's own lab server there.
- [ ] Pin each upstream to a version, and refuse to start (or hide the changed tools) when its
      tool list or schemas differ from what the adapter was written against.
- [ ] Read-only servers (inventory, monitoring) behind a plain tool allowlist.

- [ ] NX-OS (`nxos`, `holddown-nxos-mcp`) was run on one Nexus 9300v, 10.4(2)F, through the
      proxy by a script (docs/platforms/nxos.md). Not run: an agent on it, a commit with a
      human approval, the BGP and state checks at a confirm (their parsers are written from
      that switch's output), a change file.
- [ ] NX-OS: what `configure dual-stage` does while somebody else is configuring the
      switch, and whether the server can take a lock for the change. Neither was tried.
- [ ] NX-OS: no impact analysis (`effects`), no IS-IS, no VRF-aware checks; vPC, VXLAN and
      port-channel lines are `other` or `interface.l2` without a closer look.
- [ ] NX-OS: the dry run does not catch what only the commit's verification refuses (seen
      with `mtu 9000`), and a feature has to be on before lines that need it pass the line
      check. A verify-only step would close both; none was found in 10.4(2)F.

## Inventory

- [ ] Write a read-only inventory token setup into the bastion installer, or its README.
- [ ] `holddown init` with a Nautobot token that may not view platforms and device types says
      "it has no platform" for every router (seen on 2027-01-01). A device there always has a
      device type, so an empty one means that the token may not view it: say that instead.
- [ ] `platform-mismatch` (a router that the source gives another platform than the policy
      is not changed) was written on 2026-12-31. The platforms were read from NetBox that
      day, for the 18 routers of a network, and all agreed with the policy. Not run: a
      refusal through the proxy with a record that differs, Nautobot, and a token that may
      not view platforms.
- [ ] Ask the router what it is, and hold its platform to that. `platform-mismatch` compares
      the source with the policy, and a record that was wrong when `init` read it is in
      both (IOS XE recorded as `cisco_ios`). It needs every MCP server to say what the router
      reports: its NETCONF capabilities, or `show version`. With it, decide whether `devices`
      in the policy still has to hold the platform, or only which routers an agent reaches.

### Writing to NetBox and Nautobot

Holddown reads both, and writes how each change ended to the device's journal. The plan for
the rest, in the order to do it. The rule for all of it: Holddown judges a change by this
data, so whatever it relies on is never the agent's to change by itself.

1. **Read the data when it matters.** Done.
2. **The rules for a write.** Done.
3. **A planned link goes live.** Done.
4. **A new link or BGP peer.** Done.
5. **A new VLAN or customer.** Done. On NetBox the customer's prefix stays in its pool and is
   not moved into the new VRF.
6. **Taking something out of service.** Done.
7. **The record is wrong.** Done.

Decided on 2026-12-30:
- The tools for these writes are Holddown's own, for NetBox and Nautobot alike, and not
  NetBox's MCP server behind Holddown.
- A planned link is not counted as a path, also not within the change set that brings it up.
  A corner case, to look at again if somebody needs it.

## Project

- [ ] The six demo prompts scripted, so the lab can show the difference without an agent.
- [ ] Setup notes for agents and harnesses other than Claude Code.
- [ ] `holddown init --network NAME --register CLIENT`: register the proxy with the agent's
      MCP client, in place of the line `init` prints for a person to run. Only where the
      agent is on the same machine as Holddown: on a bastion the agent's machine registers
      the proxy (`deploy/setup-agent.sh`), and `init` runs there as root.
  - `--register claude`: `claude mcp add --scope user NAME -- holddown proxy --network
    NAME`. Written on 2026-12-31 and taken out again, tested with a stand-in for `claude`
    only. It stopped before anything was written when run as root or with no `claude`
    command, registered only once no router was waiting for a login, left a server of that
    name alone, and did not pass the inventory's token to the client.
  - `--register netclaw`: an entry under `mcp` → `servers` in `~/.openclaw/openclaw.json`
    with the full path of `holddown`, the inventory's address and token where the gateway
    reads them, and a gateway restart. NetClaw's own entries that reach the routers
    (`junos-mcp`, pyATS, `multivendor-cli`, gNMI) have to go or be replaced, and its Junos
    skill names junos-mcp-server's tools, which a network uses only with `--adapter junos`.
    NetClaw's `scripts/holddown-enable.sh` does this for one server: a `--network` option
    there may be the better place.
  - Other clients: one writer for each, since each keeps its MCP servers in a file of its
    own.
- [ ] A recorded demo of remediation: packet loss on a link fires an alert, an agent
      proposes taking the link out of service, Holddown checks the evidence and asks for
      approval in Slack, and traffic moves to the other path (`lab/srlinux-remediation/`).
- [ ] Approvals in Slack (`holddown slack`) were run against a real workspace on
      2026-12-11, with the tokens held by keyveil: a request shown, approved with the
      button, committed on vSRX 20.4, and the agent told by
      `holddown_wait_for_approval`. Not run against Slack yet: a denial, the break-glass
      form, a description that goes on in replies, a request answered with
      `holddown approve`, a lapse, a reconnect.
- [ ] `deploy/install-bastion.sh` does not set up the Slack service: a user of its own in
      `holddown-approvers`, a systemd unit, and files for its key and tokens that the
      `holddown` user cannot read.

## Impact analysis

- [ ] The analysis in a model's words (`impact_summary`, `holddown/reword.py`), tried
      on the SR Linux fabric lab on 2026-12-15. Still open:
  - The typed values a change sets (`effects.values`) were checked on hand-written
    SR Linux, Junos and IOS XR lines only. Run them on real diffs of EOS, IOS, IOS XE
    and Junos over NETCONF, and on a Junos diff with nested blocks.
  - A value set inside a routing policy has no policy name with it, and a removed
    setting has no old value where the diff does not show one: read the old value from
    the running configuration at the dry run.
  - The list of settings is short (metrics, preferences, timers, MTU, AS numbers, admin
    state). Add what approvers miss; keep every value typed.
  - The summary is shown in place of Holddown's lines. Offer the lines on request: a
    `holddown show --lines`, and a thread reply or a button in Slack.
  - Nothing measures how often a summary leaves out or misstates a line. Keep a set of
    recorded analyses with what a summary must and must not say, and run it when the
    instructions or the model change.
  - Not tried: a model on this host (`api:` with a local server), a slow or failing API
    in a real approval, and what a summary costs for a large change set.
  - An opt-in to send the redacted diff as well was considered and left out: every
    string in a diff is the agent's.
- [x] Run the impact reads end to end through a dry run on a lab with an IGP. Done
      2026-12-13 through the real proxy on the cEOS lab (OSPF) and the SR Linux lab (IS-IS),
      each with a third router on two links and iBGP between loopbacks: an IGP link shut,
      made passive and taken out of the IGP, both links shut, a group shut (SR Linux) or
      reset (EOS), a static route removed, a policy and a prefix list edited, an iBGP session
      reset. Fixed on the way: SR Linux IS-IS adjacencies were never read (26.7 says `state`,
      not `adjacency-state`); a link the IGP does not use still counted as another path,
      because the far end is never read at a dry run; a policy's use was read from names in
      the line (STATIC-OUT as "routes", a use in IBGP-OUT as "BGP"); the cEOS lab's login
      could not read `show running-config` (needs `aaa authorization exec default local`).
- [x] The same dry runs on IOS, IOS XE and IOS XR. Done 2026-12-13: each CML lab rebuilt
      with a second link, OSPF and IS-IS on both, a static route, a route map or policy, and
      a multihop eBGP session between the loopbacks (in place of iBGP: the two routers are
      in different AS). Fixed on the way: IS-IS on IOS XR, IOS and IOS XE names interfaces
      short (Gi0/0/0/0, Et0/1), so every link was counted twice and two links shut still
      had "another path"; IOS XR read a route-policy applied under a neighbour as its
      definition ("nothing uses it"), a neighbor-group shut as all of BGP, and a static
      route not at all; IOS and IOS XE read the IGP under an interface (`ip router isis`,
      `ip ospf cost`) as an address change; IOS XE read OSPF passive-interface as
      undetermined, a static route's mask as its next hop, and a prefix-list as a policy
      named "prefixes" that nothing uses.
- [ ] From the dry runs on the fabric lab (`lab/fabric/`, eight SR Linux routers,
      2026-12-15):
  - Another path is judged by links alone. With edge2's transit session down and its
    link up, shutting edge1's transit session still "has another path": read the far
    routers' sessions to the same neighbour AS at the dry run (this is the state at
    request under "Gaps in the proxy").
  - [x] The OSPF overload bit, the usual way to drain a router, was "impact not
    determined" on SR Linux and, on Junos, "the IGP is started: no forwarding path
    impact" (found on the vSRX copy of the lab, 2026-12-15). It is read as a drain now:
    "Traffic may shift; nothing is cut". Still open: with IS-IS a drained router carries
    no transit traffic at all, so what is reached only through it is cut; the analysis
    does not tell the two IGPs apart, nor does it name the paths that remain.
  - A term added to an export policy that accepts every BGP route reads like any policy
    change, with the prefixes sent today. Say when a change makes an export policy accept
    routes by protocol alone, and count what the router holds that would then be sent.
  - A site with one link (the peer behind `PNI-01`) is said to lose every other site,
    the transit's too ("peer-b–transit-a lose connectivity"), though this network carries
    no traffic between the two: a site's role (ours, or another network's) is not known.
  - A route reflector change on one spine alone is "service impacting": each route is
    said to come in "over no other session", which is true of that spine, while every
    client still has the other reflector. Judge a reflector's sessions from its
    clients' side. Whether SR Linux flaps the sessions on a new cluster id was not
    checked on the routers either.
  - An IGP metric set on a link that is down, in a change set that also enables it, is
    "Disruptive, with a redundant path": the state read at the dry run says the
    interface is down, and the verdict does not use it.
  - [x] A fifth verdict, between "No forwarding path impact" and "Disruptive, with a
    redundant path", for a change that moves traffic and cuts nothing: "Traffic may
    shift; nothing is cut" (`shift`), given to a change of IGP metric. An approver had
    stopped twice on "Disruptive" for a cost change on one leaf uplink. Still to judge
    this way: IGP timers changed alike on both ends in one change set, and BGP
    attributes that only move traffic (local preference, MED, prepend), which are
    "Impact not determined" today.
  - Run the same day: an approved commit (a leaf uplink shut, signed in a terminal) and a
    change set over a spine and a leaf approved in Slack, committed, checked and
    confirmed; both iBGP sessions of the leaf stayed up throughout.
  - The topology reader needs a token that may view IP addresses, which the README's
    inventory section does not say; without it the read fails with a 403.
- [ ] A session reset says its routes are "withdrawn ... unless a less specific route
      covers them" when the IGP carries the same prefix (eos3's loopback over OSPF): look
      at the router's route for each prefix, as a static route removed does.
- [ ] Small lines seen in the IGP lab runs: on EOS an interface made passive in OSPF gives
      two lines (adjacency changes, and made passive); a static route removed gives a
      "routing change (static)" line as well as its own. OpenConfig on EOS has no peer group
      shutdown, so a group shut was run on SR Linux only.
- [ ] A verdict for an iBGP session that carries a full table: compare counts (how many
      prefixes come in over this session alone) instead of the prefixes one by one, which
      stops at 2000 a neighbour.
- [x] A routing policy that something uses is still "impact not determined": work out
      which received or sent prefixes it changes. Done 2026-12-13 as a bound: each BGP
      neighbour the policy reaches (directly, through a group, or through a route map or
      policy that refers to it), in which direction, and the prefixes received from or
      sent to it that the change can touch; exact for a prefix list or set (those within
      the changed entries), every prefix through it otherwise. Run on cEOS, SR Linux, IOS,
      IOS XR and vSRX. Junos `test policy` was not used: it runs the committed policy,
      not the candidate.
- [ ] A changed policy's verdict is still "impact not determined": what it does to the
      prefixes it reaches (refuses, accepts, changes attributes) is not worked out, and
      the prefixes it refuses or holds back today are not read (received and advertised
      routes are after policy). Junos `show route receive-protocol ... hidden` and IOS
      soft-reconfiguration inbound would show the refused side.

## From the first design, not built

The high-level design of 2026-11-25 promised these. None is built, and none was on this
list until the design was checked against the project on 2026-12-15. Each is to be built
or dropped.

- [ ] Replayable verdicts and a tamper-evident audit log: every decision reproducible
      from the record of its inputs, and the log hash-chained so that a removed or
      altered line shows. Today the log is a plain file on the bastion (see "send the
      log off the bastion" above).
- [ ] `holddown doctor`: a command that tests the deployment itself (is the proxy the
      only way to the routers, are the keys and permissions as the bastion model wants
      them) and says where it is only advisory. With it, a label on a verdict given by a
      deployment that cannot enforce it.
- [ ] The OpenClaw integration (Holddown as its trusted tool policy, in place of a proxy
      in front of each server) and an export of the audit trail to GAIT.
- [ ] A team service over HTTP: one Holddown for several engineers and agents, in place
      of a proxy started per agent over SSH.
- [ ] An operator's break-glass for when Holddown itself is down: a way to the routers
      that is on the record and ends by itself. The break-glass that exists is the way
      round the four-eyes rule, which is another thing.
- [ ] The evasion and false-block test suites: changes written to get past the findings,
      and ordinary changes that must not be refused, each with a pass bar, run on every
      release.
- [ ] Tools whose effect is not in their arguments (Ansible, Terraform, a script by
      name): Holddown judges a diff it is given, and such a tool gives none before it
      runs.
- [ ] More inventories: ServiceNow CMDB, a generic HTTP source and Infrahub, next to
      NetBox and Nautobot.
