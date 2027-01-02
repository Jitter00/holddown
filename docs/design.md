# Holddown: high-level design

Cristian Bandea. First written on 2026-11-25 as a plan, before the code; revised on 2026-12-15 to describe the project as built at version 0.45.3. Where the plan was not followed, the section says what was built instead.

Holddown is a change firewall between AI agents and network devices. It is an MCP proxy that sits between an agent and the MCP server for its routers and applies fixed rules, written in code, to every call. A change is dry-run, approved by a person unless its kind is allowlisted, committed under a rollback timer, checked by Holddown itself and only then confirmed. Version 0.45.3 is a proof of concept that has been run in labs, with Claude Code and with NetClaw as the agent.

## Goals and non-goals

Holddown turns "the agent promised to follow change management" into "the agent cannot skip it", while letting routine, low-risk work through without friction. The table says how far each goal of the plan has been reached.

**Goals**

| Goal | State at 0.45.3 |
| --- | --- |
| Decide every agent call that could reach a network device: pass it, refuse it, or ask a human, with a reason and the next step | Built. Every refusal names its rule (for example `plan-first`, `approval-required`) and says what to do next |
| Decide in code | Built. The rules are fixed in `holddown/policy.py`; the policy file holds the facts and lists they use. No model takes part in a decision |
| One policy for every agent | Built for any MCP client. Run with Claude Code and with NetClaw on OpenClaw |
| Understand network changes | Built. The router's own diff is classified into findings on six platforms, and an impact analysis places the change on a topology |
| Enforce the process: a dry run bound to the exact change, an approval, a rollback in place, checks before the confirm | Built. A ticket and its window are not looked up: a change request is a file a person writes |
| Record every decision | Built as a JSON-lines audit log. It is not tamper-evident: the bastion's users can edit it (open, see the roadmap) |
| Prove it with a published test harness and catch rates | Not built. There are unit tests against a stand-in server and dated lab runs; no catch rate has been measured |

**Non-goals**

- Not a sandbox. Holddown assumes the deployment keeps the agent away from device credentials and the management network. The Containment contract section lists the conditions.
- Not an ITSM or a source of truth. It reads device facts from NetBox or Nautobot, can write how each change ended to a device's journal there can reserve what a new link or customer needs, set it live once the change is confirmed, take it out of service and correct a record that is wrong, with a person's approval, and it does not look a change request up in a ticket system.
- Not a rule engine. There is no rule language for site-specific conditions; what the fixed rules do not settle goes to the human approver.
- Not a config generator or an LLM reviewer. An optional model may reword the impact analysis for the approver; it never changes a verdict.
- Not a defence against root on the host, a compromised upstream MCP server, or an approver who approves blindly.

## Design principles

Twelve of the plan's fourteen principles hold in the code, some only on a bastion; two were not built. Each line says how the principle is met today.

1. **The agent never holds the capability.** On a bastion, device credentials live with the `holddown` user, which runs the proxy and the upstream server. The agent holds an SSH key that starts the proxy and nothing else. On one machine this does not hold, and Holddown is advisory.
2. **Enforce outside anything the agent can modify.** On a bastion only root changes the program, the policy and `allowed_signers`. The requester's name comes from the forced command of the agent's key, not from the agent.
3. **One enforcement point.** The plan had harness hooks that warn and a proxy that enforces. Only the proxy was built: it is the boundary, and its refusals carry the next step.
4. **Deny by default.** Only tools the policy names are listed or forwarded. A call with an argument the upstream does not declare is refused. Every router has the same rules; no label turns them off.
5. **Fail closed.** An inventory that cannot be read leaves the management interfaces last read in use. A baseline that cannot be read stops the commit. A check that cannot be run counts as failed. Two things do not stop a change: a notification that cannot be sent, and a model summary that does not arrive.
6. **Separate checks stay separate.** A change request and a human approval are different things; neither stands in for the other. Every refusal names the rule that fired.
7. **Approvals are bound and expire.** A signature covers the change's hash, the diff of its dry run, the request's nonce, and the reason, evidence and impact analysis the approver was shown. It is used once and lapses after 15 minutes by default. The rollback timer is shown and not yet signed.
8. **The proposer is never the approver.** The agent cannot sign. With `four_eyes`, the person whose agent asked cannot approve either, unless the policy has `break_glass` and they give a reason.
9. **Rollback is decided before the change.** A commit must carry a rollback timer that the router holds, at most 15 minutes unless the policy says otherwise.
10. **Small, deterministic core.** The package depends on `mcp` and `pyyaml`. Vendor knowledge lives in `holddown/adapters/`, one module per platform, each with its own tests.
11. **Logs never leak.** Every audit record, diff and reply passes through redaction before it leaves the proxy. Redaction is a list of patterns, not a guarantee.
12. **What is not understood goes to a human.** A diff line no rule knows is the finding `other`, which needs an approval. A change the impact analysis cannot place reads "impact not determined", never "no impact".
13. **Every verdict is replayable.** Not built. A verdict is deterministic and the audit log records it, but the facts it used are not stored in a form that can be replayed.
14. **Containment is a contract, not a feature.** The contract is written down in `THREAT_MODEL.md`. The program does not test it: the planned `holddown doctor` and the advisory label on verdicts were not built.

## Architecture at a glance

Agents never talk to routers: they send MCP tool calls to a Holddown proxy, which starts the upstream MCP server itself and forwards only what its rules pass. The picture shows the reference deployment, with the agent and Holddown on different machines.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/architecture-dark.svg">
  <img src="img/architecture-light.svg" alt="The proxy is the only route from an agent to the routers" width="760">
</picture>

*Holddown architecture · agent machine, bastion, routers and what the proxy reads*

Dashed arrows are optional parts. A proxy guards one upstream server, or the several of one network (`upstreams`).

The plan had a separate decision engine with harness hooks asking it for advisory verdicts. That was not built: one proxy process per agent connection holds the rules, and there is no daemon and no hook. Run on the agent's own machine, the same proxy works but is advisory, because the agent's shell can reach the credentials and the policy.

## Components

Holddown is one Python package, `holddown`. The proxy is its only long-lived part while an agent is connected; the Slack service and the sweep are the two programs that run without one.

| Component | Job | Where |
| --- | --- | --- |
| MCP proxy | The enforcing front door: starts the upstream server, lists only the tools the policy names, judges every call, and adds four tools of its own (`holddown_change_set`, `holddown_commit_change_set`, `holddown_confirm_change_set`, `holddown_wait_for_approval`) | `proxy.py`, `holddown proxy` |
| Policy | The fixed rules, and the reader of the policy file and change files | `policy.py` |
| Upstreams | Several servers behind one proxy, as if they were one: sends each call to the server of its router, and translates tool names and timers there | `upstreams.py` |
| Adapters | What Holddown knows of an upstream server (argument names, how replies read) and of a platform (diff classifier, refused commands, how state reads). Eight adapters, six platforms | `adapters/` |
| Checks | The proxy's own reads of a router before a commit and before a confirm: BGP sessions, the baseline, standing checks, a change file's checks; the check window and the early rollback | `proxy.py`, `policy.py` |
| Impact analysis | Reads the diff for its effects, places them on a topology, and gives a verdict that is shown to the approver and signed | `effects.py`, `topology.py`, `impact.py`, `policy_use.py` |
| Inventory | Reads the management interfaces and optionally the topology from NetBox or Nautobot | `inventory/` |
| Approvals | Signing and verifying with SSH keys; `holddown pending`, `show`, `approve`, `deny` | `signing.py`, `cli.py` |
| Slack service | Shows each request in a channel with two buttons and signs the answer in the approver's name | `slack.py`, `holddown slack` |
| Witness | A second, read-only login to the router that reads its own diff of a commit. Junos only | `witness.py` |
| Redaction | Replaces secrets in every reply, diff and audit record, and applies output filters after redacting | `redact.py`, `filters.py` |
| Evidence sources | Runs the queries an agent cites for its reason, on Prometheus or Loki, with Holddown's own access | `events.py` |
| Model summary | Optional: a language model rewords the impact analysis for the approver | `reword.py` |
| Notifications | Tells a person, by webhook or command, when a rule was set aside or a router did something else than agreed | `notify.py` |
| State and audit log | Dry runs, approval requests, unconfirmed commits and change sets as files; one JSON line per decision, and with a commit what the router said it changed (redacted, the first 400 lines) | `state.py` |
| Sweep | Looks at routers whose unconfirmed commits outlived their timer when no agent is connected | `holddown sweep`, a systemd timer |
| Built-in MCP servers | `holddown-srlinux-mcp` and `holddown-ios-mcp`, for platforms where no published server offered a device-side dry run and a commit the device undoes. They apply no rules themselves | `servers/` |
| Deployment scripts | Bastion install, agent keys tied to the proxy command, agent machine setup | `deploy/` |

Planned components that were not built: the harness adapters and their normaliser (no hooks), a state collector with its own device credentials (the proxy reads through the upstream; the witness is the one separate path), the ITSM process checker, the obligation tracker daemon, and the containment check `holddown doctor`.

## Decision flow

An engineer asks the agent to drain a production spine router ahead of maintenance, under change request CR-2041. Holddown refuses each step until the one before it is done, and confirms the change only when every check it reads itself has passed. A change that is not confirmed is rolled back, by Holddown when its check window ends or by the router's own timer.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/decision-flow-dark.svg">
  <img src="img/decision-flow-light.svg" alt="Each refusal names the next step; a change that fails its checks is rolled back" width="760">
</picture>

*Decision flow · draining a production spine router under a change request*

Red arrows are refusals with the next step, or a rollback; amber is the approval request; green is a pass.

- **Change request or reason.** The first refusal happens only where the policy asks for one (`changes: required` or `reason: required`). A change a person asked for names its change request, whose file a person wrote; a change the agent decided on gives a reason in its own words. Without that policy line a change may have neither, and the approver is shown that none was given.
- **Request id.** This is not the change request. It names one approval request, which Holddown makes when a commit needs a human answer, and the approver answers it in Slack or with a signed `holddown approve`.
- **Approval.** It is asked for a change whose findings are not on the policy's allowlist. A description change goes from the dry run straight to the commit.
- **Checks.** Before the confirm Holddown reads the routers itself: the BGP sessions, the baseline (interfaces, OSPF neighbours, routing tables), and what the policy and the change file add: pings, prefixes, OSPF neighbours that are Full, new interface errors and traffic levels.

## Data model

Seven records carry everything. The change hash ties a dry run, its approval and its commit together, so neither a dry run nor an approval can be reused for a different change.

| Record | Key fields | Lifetime |
| --- | --- | --- |
| Plan (a dry run) | router, the router's diff, findings, the configuration text, the agent's reason, evidence, summary and list of what is affected, what the change is meant to take down, the impact analysis, the state read at the dry run | 60 minutes by default (`commits.plan_ttl_minutes`); kept per person |
| Approval request | nonce (its first eight characters are the request id), time of the request, the rollback timer the approver was shown | Until answered, or 15 minutes (`approvals.ttl_minutes`) |
| Approval | request id, change hash, nonce, status, router, findings, requester, the redacted diff, the signature and the signer's name | Used once |
| Unconfirmed commit | change hash, deadline of the rollback timer, the BGP sessions and baseline read before the commit, what the change means for each neighbour, what may go down, the end of the check window, whose agent made it, its change set | Until confirmed, rolled back, or looked at after its timer |
| Change set | hash, members in commit order (router, change hash, arguments, diff, findings), the checks it is held to, its change file's name and timers, reason and evidence, members committed and confirmed | Until confirmed or rolled back |
| Change file | summary, the only routers the change may touch, timer, check window, and the checks: `established`, `down`, `reachable`, `prefixes`, `ospf_full`, `interface_errors`, `traffic` | Written by a person per change request; read when the set is made |
| Audit record | time, event, the requester, and the fields of that event (router, change hash, request id, findings) | Appended to `audit.jsonl`; never removed by Holddown |

The change hash is SHA-256 over the router, the format and the configuration text, and nothing else. A change set's hash covers its members' hashes in order and everything the set is held to. An approval is a signature over the change hash, the request's nonce, the decision, the router, a hash of the diff, and what else the approver was shown: the agent's reason, the evidence, the summary, what may go down, and Holddown's impact analysis.

The records are files in one state folder (`~/.local/state/holddown`, or `/var/lib/holddown` on a bastion). Unconfirmed commits are shared by every proxy on the machine, so a second engineer's agent cannot commit on a router that has one. The records of a network with a folder of its own (`networks/<name>/`) carry its name, and no other network's proxy or sweep takes them for its own. Nothing is shared between two bastions.

The plan's Verdict and Obligation records do not exist as such. A decision is an audit record, and what a commit still owes before its confirm is held in the unconfirmed-commit record.

## Policy file

One YAML file per proxy holds facts and lists; the rules that use them are fixed in code. The plan's ordered `rules:` with `when`, `then` and `require` was not built, and neither was the tool catalogue with argument paths: an adapter knows its server's tools. `holddown init` writes a starter file. The example shows the core of one and three optional sections.

```yaml
upstream:
  adapter: junos                  # one server with one platform
  command: junos-mcp-server/.venv/bin/python
  args: [-u, junos-mcp-server/jmcp.py, -f, devices.json, -t, stdio]

tools:                            # anything not named is not listed or forwarded
  hidden: [execute_junos_pfe_command]
  read: [get_router_list, get_junos_config, junos_config_diff, gather_device_facts]
  command: [execute_junos_command, execute_junos_command_batch]
  commit: load_and_commit_config
  confirm: confirm_commit

commands:
  allow_prefixes: [show]

commits:
  deny_findings: [lockout]        # never allowed
  allow_findings: [description]   # allowed without approval
  # any other finding needs a human approval
  max_timer_minutes: 15

topology:                         # required: the impact analysis needs it
  file: topology.yaml

approvals:                        # optional
  four_eyes: true
  break_glass: true

checks:                           # optional: held before every confirm
  established:
    vsrx1: [10.0.1.2]
  baseline: [interfaces, ospf, routes]
  seconds: 60

changes:                          # optional
  required: true                  # a change set must name a change file
```

| Section | What it sets |
| --- | --- |
| `upstream` | The command that starts the upstream server, and its adapter; or a `server` with a platform per router under `devices` |
| `upstreams` | In its place: the command of each server of a network that needs more than one. The router's platform decides its server |
| `devices` | The platform of each router, where one server has routers of several kinds |
| `tools`, `commands` | Which upstream tools are read, command, commit, confirm and rollback tools, which are hidden, and which command prefixes may run |
| `commits` | Findings that are refused and findings that need no approval; the longest timer; whether a reason, a summary or evidence is required; a reason validator; actions on the impact analysis |
| `approvals` | The signers file, how long a request lives, `four_eyes`, `break_glass`, and the Slack channel and approvers |
| `checks` | Standing checks, the baseline kinds and the check window |
| `changes` | The folder of change files, whether one is required, and whether a set commits in order or together |
| `topology`, `inventory` | The topology file or source, and the source of truth for management interfaces |
| `witness`, `redact`, `notify`, `events`, `impact_summary` | The second login, extra secret patterns, where notices go, the monitoring systems evidence may cite, and the optional model summary |

Findings have the same names on every platform, so the `commits` section reads the same for any vendor. A finding is a family or a kind of one: `lockout` (`mgmt`, `aaa`, `access`, `filter`, `automation`, `protect`), `description`, `interface`, `bgp`, `routing`, `system` and `other`. A name Holddown does not know is refused when the policy is loaded.

A rule language for site-specific conditions, in the policy file or through OPA, was considered on 2026-12-06 and not pursued: it looked like more work than it was worth, and judgement of that kind stays with the human approver.

## Dry runs and commits

A dry run is the upstream server's preview of the exact change on the router. Holddown records the diff the router reports, classifies it, and accepts a commit only for that router and that text. The agent asks for a dry run through the commit tool; it never supplies a diff.

The plan had a plan service that previewed changes with Holddown's own device credentials. That was not built: Holddown reaches a router through the upstream server only, and the witness is the one exception. Juniper's junos-mcp-server already offered a dry run, a commit with a confirm timer and a confirm tool. For the other platforms the dry run and the rollback come from multivendor-netconf-mcp or from the two servers that come with Holddown.

**What a dry run puts on record**

1. The evidence for the agent's reason, where it gave any: Holddown runs the show commands or monitoring queries itself, before the dry run.
2. The router's diff, and the findings the platform's classifier reads from it.
3. The state of the routers now: BGP sessions, interfaces and IGP adjacencies.
4. The impact analysis, worked out from the diff, the topology and that state.
5. The answer of the policy's reason validator, where one is set.

The reply to the agent says what a commit will meet: it can go ahead, it needs an approval, or it will be refused.

**Dry run and rollback per platform**

| Platform | Adapter and server | Dry run | Rollback the router holds |
| --- | --- | --- | --- |
| Junos | `junos`, junos-mcp-server | Load under a lock, the router's own diff, `commit check`, roll the candidate back | `commit confirmed`, in minutes |
| Junos | `junos_netconf` (the default), multivendor-netconf-mcp | Load, validate, diff of candidate against running, discard | `commit confirmed`, in whole minutes |
| IOS XE | `iosxe`, multivendor-netconf-mcp | Edit the candidate, validate, diff, discard | NETCONF confirmed commit. Needs a recent release: 17.13 does not undo every change, 26.02.01 does |
| IOS XR | `iosxr`, multivendor-netconf-mcp | Edit the candidate, validate, diff, discard | NETCONF confirmed commit |
| Arista EOS | `eos`, multivendor-netconf-mcp | Edit only: the switch does not validate before the commit | A job in the switch's scheduler that puts the saved configuration back |
| Cisco IOS | `ios`, `holddown-ios-mcp` | Worked out by the server against the running configuration; the router first sees the change at the commit | `configure terminal revert timer` |
| Nokia SR Linux | `srlinux`, `holddown-srlinux-mcp` | `commit validate` and the router's diff in a private candidate, then discard | `commit confirmed`, in seconds |
| Cisco, through pyATS | `pyats`, pyATS\_MCP | None: the server has no dry run, so Holddown only reads through it | None |

**What a commit is held to**

| Rule | The commit or confirm is refused when |
| --- | --- |
| `plan-first` | the same router and text were not dry-run first, or the dry run is older than its lifetime |
| `approval-required` | a finding is not on the allowlist and no valid approval is on file. A `lockout` finding is refused with or without one |
| `contradicts-check` | the diff takes down a BGP session the change is held to have Established |
| `state-changed` | something that was up at the dry run is down just before the commit |
| `inventory-changed` | NetBox or Nautobot now says something else that bears on the change than at its dry run |
| `platform-mismatch` | NetBox or Nautobot gives the router another platform than the policy. The dry run is refused too; a confirm is not |
| `not-planned` | `brings_up` names a link with nothing planned on it, or with something that is neither planned nor live |
| `source-unavailable` | NetBox or Nautobot could not be read for a set that brings up a link |
| `config-changed` | the dry run, made again just before the commit, no longer gives the approved diff |
| `baseline-unread` | a kind of state the baseline names cannot be read before the commit |
| `commit-differs` | the change list in the commit's reply, or the witness's read on Junos, is not what the dry run showed |
| `state-not-reached` | a check does not pass at the confirm, inside the check window |
| `checks-failed` | the checks have not passed when the window is over; Holddown rolls the change back |

The first six stop the commit before anything is sent to the router. The last three leave the change to roll back.

## Checks and impact analysis

Two mechanisms do the work the plan gave to preconditions. The impact analysis tells the approver, before the commit, what the change does to the network. Checks decide, after the commit, whether the change is confirmed or rolled back. The plan's precondition language, with redundancy groups and a `redundancy` check type, was not built.

**Checks before a confirm**

A check does not stop the commit. The change is on the router under its rollback timer, and a check that does not pass leaves it to roll back. Holddown reads every check itself, with its own show commands through the upstream server.

| Check | Set by | What has to hold |
| --- | --- | --- |
| BGP check | Holddown, from the diff | A neighbour the diff shuts or removes is down; any other neighbour it touches is Established; no other Established session is lost |
| Baseline | The policy, by kind of state | Every interface that was up is up; every OSPF neighbour that was adjacent is; no routing table lost more than 10% of its routes (the default) |
| Standing checks | The policy, by router | Listed BGP sessions are Established, listed addresses answer a ping from the router, listed prefixes are in its routing table |
| A change file's checks | A person, for one change request | The same three, plus `down` (the one way to set a standing check aside), `ospf_full`, `interface_errors` and `traffic` |
| A change set's own checks | The agent | `established`, `reachable` and `prefixes` for routers of the set. They only add: an agent cannot take a check away |

`ospf_full`, `interface_errors` and `traffic` have been in the releases since 0.46.0. Whole changes were run with them on cEOS, IOS, IOS XE and IOS XR, and on 2026-12-17 on Junos (two vSRX on 20.4R3.8, the `junos` adapter); on SR Linux only the reading of the router's output was tested. On Junos a neighbour held in ExStart by an MTU mismatch, 50 new input errors where 10 were allowed, and a 20 Mbps stream on a link meant to be drained were each refused at the confirm and rolled back. The errors were truncated IP packets: Junos does not count every bad frame under `Errors` (oversized frames were not), and CRC errors cannot be made on a virtual interface. A change that is meant to take something down names it with its dry run (`expected_down`). The baseline lets those items go, and such a change always needs a human approval.

**Two timers.** The router's rollback timer is the last resort and needs nothing from Holddown. The check window is shorter and is Holddown's (`checks: seconds`, or a change file's `check_seconds`). Inside it a failed check only refuses the confirm. When it is over, Holddown reads the checks whether or not the agent asked, and rolls back a change that is not in the state it is held to. That early rollback needs a rollback tool in the upstream server; junos-mcp-server has none, so there the change is left to its timer.

**Impact analysis**

Every approval request carries a verdict and a few lines, worked out by Holddown and not taken from the agent.

1. The router's diff is read for its effects: a session or link goes down, comes up or flaps, routing changes, management access changes, or nothing that forwards traffic changes.
2. The effects are placed on the topology: a session on the link its neighbour's subnet is on, or on the router whose loopback is its neighbour.
3. What is lost is judged by what still connects the two sites or routers.
4. What is up now counts: a path round the change counts only when its links are up at the dry run.
5. The result is stored with the request and signed with the approval.

| Verdict | Meaning |
| --- | --- |
| No forwarding path impact | Nothing that forwards traffic changes |
| Traffic may shift; nothing is cut | An IGP metric changed, or a router was drained in the IGP |
| Disruptive, with a redundant path | Something goes down or flaps, and another path is up |
| Impact not determined | The change, the router or the link could not be placed |
| Service impacting: no redundant path | Something goes down and nothing else connects what it connected |

The policy can act on the analysis. Three findings of its own, `no_redundant_path`, `impact_unknown` and `impact_undeclared`, can each require an approval, require a second person, or refuse the change. This is how the plan's example, shutting the last upstream, is met today: the analysis says whether another path exists, and the policy says what follows. "Another path" is judged by links and sessions of the routers in the change, not by the far routers' sessions, which is an open gap.

The analysis is deterministic. A policy can ask a language model to say its lines in two to four sentences for the approver (`impact_summary`, off by default). The model is sent what Holddown worked out, never the diff or the agent's text, and its words decide nothing and are not signed.

## Approvals

An approval is a person's signature over what Holddown recorded for a change, and the agent has no way to produce one. There are two ways to give it, and both stay open for every request.

| Way | Signed with | What it shows | What it rests on |
| --- | --- | --- | --- |
| `holddown approve <id>` in a terminal | The approver's own SSH key, kept for this alone and listed in `allowed_signers` | The holder of that key answered | The key being out of the agent's reach, and `allowed_signers` being writable only by the administrator |
| A button in Slack (`holddown slack`) | The service's key, in the approver's name; the name is part of what is signed | Slack reported a press by a member the policy lists | The member's Slack sign-in, the workspace's administrators, and the host the service runs on |

Signed approvals were chosen on 2026-11-30 over running the approval as the `holddown` user. Slack was added on 2026-12-11 for approvers who are not at a terminal on the bastion. The signed terminal approval stays as the stronger proof. The Webex and web channels of the plan were not built.

- **Order.** The agent's commit is refused with a request id, a person answers that id, and the agent retries the identical call. The agent waits with `holddown_wait_for_approval`, which commits nothing.
- **What the approver sees.** The findings, the change request or the agent's reason, the impact analysis, the rollback timer and the router's diff, with secrets redacted.
- **What counts.** A signature from a key in `allowed_signers`, over the change, the router and the diff the proxy recorded, answering a request this proxy issued. It is used once and lapses after 15 minutes by default. Denials are signed the same way.
- **Four eyes.** With `four_eyes`, an approval by the person whose agent asked does not count. The proxy is told whose agent it serves (`--user`), on a bastion through the forced command of the agent's key. Names are compared as text.
- **Break-glass.** With `break_glass` as well, the requester can approve alone by giving a reason. The reason is signed, the audit log gets a `break-glass` line, a notification is sent, and the commit is marked.
- **Trace on the router.** On Junos, Holddown adds a tag to the commit comment with the change hash, the requester, the request id and the approver. The other platforms have no such tag yet.

## Change sets

A change set makes changes on several routers one change: every member is dry-run, one approval covers every diff, every member gets the same rollback timer, and the set is confirmed on all members or none. The proxy adds three tools for it.

1. `holddown_change_set` takes one entry per router, in commit order, with the checks the set is held to and, optionally, the name of its change file. Holddown dry-runs every entry; if one fails, no set is made.
2. `holddown_commit_change_set` judges the set as one and commits the members itself. One member with a lockout refuses them all. The first member that fails stops the rest, and nothing is confirmed.
3. `holddown_confirm_change_set` checks every member first: each is committed, unchanged from its dry run, reachable, and passes its checks. Only then are the confirms sent.

Members are committed in the order the caller gives, which should put the router farthest from the agent first: Holddown does not work the order out. Where every router is managed out of band, the policy can have them committed together (`changes: set_commit: together`); the agent cannot choose this. A template rendered for two or more routers by junos-mcp-server becomes a change set, so a template meets the same rules as a change written by hand.

There is no commit across routers. The confirms go out one at a time, so a router lost at that moment rolls back while the others keep the change. Holddown reports the split (`change-set-split`) and does not undo what was confirmed.

## Inventory, topology and change requests

Holddown needs two kinds of fact that are not in a change itself: which interfaces of a router carry management access, and how the routers are connected. Each comes from a file by default, and from NetBox or Nautobot where the policy has an `inventory` section.

| Fact | From files | From NetBox or Nautobot | Used for |
| --- | --- | --- | --- |
| Management interfaces | Each adapter's assumption (`fxp0`, `mgmt0`, and so on) | Interfaces with `mgmt_only` set | The `lockout.mgmt` finding |
| Topology: sites, links, addresses, VRFs | `topology.yaml`, which every policy has to name | Device sites, cables in service followed through active circuits, interface addresses from IPAM, each interface's VRF | The impact analysis |
| Platform of each router | The policy file | The policy file, where `holddown init --network` writes what the inventory says after a person has seen it; the proxy does not read it from there | Which classifier reads the diff |

NetBox is read through its REST API, or through NetBox Labs' MCP server; Nautobot through its GraphQL API. With a `journal` section, how each change ended is written to the device's journal (NetBox) or notes (Nautobot) through the REST API, with a token of its own that may only add entries. Holddown never reads them back.

**Incomplete or unreachable data** fails towards more caution:

- A router the inventory does not know has its adapter's assumed management interface.
- If the inventory cannot be read, the management interfaces last read are kept, because forgetting them would lift a protection.
- A topology read that fails keeps the topology last read. A router or link missing from it makes the analysis "impact not determined", never "no impact".
- The agent cannot reach the inventory's server: the proxy lists and forwards the upstream's tools only.
- Whoever can write to the source of truth decides which interfaces Holddown protects, so the proxy's token is read-only and the agent must not have write access there.

The plan's wider adapter set was not built: ServiceNow CMDB, generic HTTP, a command adapter, Infrahub, precedence between sources, and the `holddown facts check` coverage report.

**Change requests in place of ITSM adapters.** The plan had adapters that asked a ticket system whether a ticket exists, is approved and is inside its window. None was built, and Holddown does not look a change request up anywhere. What exists instead:

- A **change file** per change request, written by a person in the `changes` folder next to the policy. It names the only routers the change may touch, its timers, and the checks the change is held to. The agent gives its name with the change set, and what the file says is shown to the approver and signed. `changes: required` refuses a change set that names no change file.
- A **reason** for a change the agent decided on itself, with optional evidence that Holddown reads itself: show commands, or queries on Prometheus or Loki. `reason: required` makes a change request or a reason a rule.
- A **reason validator**: a program of the site's own that gets the diff, the findings, the reason and the evidence, and can refuse the change. It is the place for a check against a monitoring system or a maintenance window. It can refuse a change, not allow one.

Reading change requests from ServiceNow or Jira in place of a file is on the roadmap.

## NetClaw integration

Holddown was run behind NetClaw on 2026-12-14. One entry of OpenClaw's configuration, the command that starts the Junos MCP server, is pointed at `holddown proxy`, and the proxy starts the original server. No skill and no other NetClaw or OpenClaw file is changed. The same holds for any OpenClaw agent that uses junos-mcp-server; that was run with NetClaw only.

**What was run**

| Part | Version |
| --- | --- |
| NetClaw | 2.0.7, single-user, with the `junos` and `gait` components |
| OpenClaw | 2026.7.1-2, the version NetClaw installs |
| Model | Claude Opus 4.8 |
| junos-mcp-server | commit `2fb721a`, NetClaw's own copy |
| Routers | two vSRX on Junos 20.4R3.8, one production and one lab |

**What the agent met on the router then labelled production**

| Asked for | What happened |
| --- | --- |
| A BGP summary | Passed, and logged |
| Remove the shutdown of a BGP neighbour | Dry run, then `approval-required`. The agent waited with `holddown_wait_for_approval` and told the human the command and the deadline. After the approval: a commit with a 5-minute timer, `show bgp summary`, confirm |
| `clear bgp neighbor` | Refused (`command-not-allowed`) |
| Delete SSH and NETCONF | Classified as a lockout at the dry run, and not committed |
| A template for both routers (`render_and_apply_j2_template`) | Rendered by the server, committed by Holddown as a change set, checked and confirmed |

The agent took the refusals as steps to follow, with no change to its skills.

**Cisco, through pyATS.** NetClaw reaches Cisco routers through pyATS\_MCP, which has no dry run, no rollback the router holds and no confirm. Through Holddown that server is read-only: show commands pass under the command rules, and the configure tools are not listed. In the run with NetClaw the agent, finding no configure tool, tried pyATS from its own shell. It failed only because the testbed file it found did not have the router in it, which is the case for the bastion deployment.

**On a bastion.** On 2026-12-17 NetClaw 2.1.11 was run against Holddown 0.48.0 on a bastion, with the router logins off NetClaw's machine and a filter on the routers. It worked with the same one entry changed, and neither the agent nor attempts by hand reached a router except through the proxy ([netclaw.md](netclaw.md#on-a-bastion)).

**Planned and not built.** The plan had a deeper integration: Holddown registered as an OpenClaw trusted tool policy, its audit log forwarded to GAIT, NetClaw's lab flags mapped to the policy, a note in the agent's instructions, and NetClaw's own gate modules replaced by calls to Holddown. None of that was built; `TODO.md` lists it under "From the first design, not built". The proxy needed none of it to hold the agent to the rules.

**Not run:** NetClaw on the Hermes runtime, its multi-user mode, a Junos newer than 20.4, and an installer run that adds or removes the Junos component. On Junos 20.4 the server ran with a patch of Holddown's; junos-mcp-server has the fix since PR #40 (commit `4114ac3`).

## Deployment modes

The same program and the same policy file run in two shapes. What changes is who holds the credentials, and so whether the rules can be enforced.

| Mode | Agent | Holddown runs as | Strength | Use |
| --- | --- | --- | --- | --- |
| One machine | Any MCP client; the client starts `holddown proxy` in place of the upstream server | The agent's own user, over stdio | Advisory: the agent's shell can read the device credentials, edit the policy and add a signer | Trying it, the labs, a guard rail for an agent that is not trying to get round it |
| Bastion (the reference deployment) | On another machine, with an SSH key the bastion ties to one proxy command: no shell, no forwarding | The OS user `holddown` on a jump host that is the only machine with a route to the routers | Enforcing, as long as the deployment keeps its guarantees | Anything meant to hold |

**On the bastion**, `deploy/install-bastion.sh` lays the parts out so that no user can act as another:

| Who | Holds | Can change |
| --- | --- | --- |
| root | The program (`/opt/holddown/venv`), the policy and `allowed_signers` (`/etc/holddown`) | All of it |
| `holddown` | The device credentials; runs the proxy, the upstream server and the sweep | The state folder `/var/lib/holddown` |
| `holddown-slack` | The Slack service's signing key and tokens, and nothing of the proxy's | Approvals and the audit log |
| Approvers, in the group `holddown-approvers` | Their own bastion account; their signing key stays with them | Approvals and the audit log |
| An agent's key | Nothing on the bastion | Nothing: it starts `holddown-<name> proxy --user <engineer>` |

A proxy guards the servers of one policy. A second policy gets its own file and command (`holddown-<name>`) and a second agent key; signers and state are shared, so approvers use the same `holddown pending` and `holddown approve` for every policy. `deploy/setup-agent.sh` prepares the agent machine and prints the commands for the bastion's administrator: the agent machine cannot give itself access.

The plan's third mode, a shared team service over streamable-HTTP with authenticated clients, was not built. Several engineers are served by one bastion instead, each with their own agent key and name. State is files on that one machine, so two bastions in front of the same routers do not see each other's records.

## Failure modes and break-glass

A failure either stops a change before it reaches the router or leaves it to roll back; reads stay available. The last three rows are the exceptions.

| Failure | What happens | Where it shows |
| --- | --- | --- |
| The inventory cannot be read | The management interfaces last read stay in use until a later read succeeds | `inventory-unavailable` in the audit log |
| A diff line no rule knows | The finding `other`, which needs an approval | The approval request |
| A router with no platform in a policy for several kinds | Commands, commits and confirms are refused; reads are forwarded | `unknown-platform` |
| The source of truth gives a router another platform than the policy | Dry runs and commits on it are refused until a person makes the two agree; commands and confirms go through | `platform-mismatch`, and `inventory-loaded` in the audit log |
| Evidence cannot be read, or the reason validator fails | The dry run is refused and nothing is put on record | `evidence-not-read`, `validator-failed` |
| The baseline cannot be read before the commit | The commit is refused; nothing is sent | `baseline-unread` |
| The state, the diff or the source of truth moved since the dry run | The commit is refused; the change is dry-run and approved again | `state-changed`, `config-changed`, `inventory-changed` |
| Nobody answers an approval request | It lapses after 15 minutes by default; asking again makes a new request | `holddown pending` no longer lists it |
| A member of a change set fails at its commit | The rest are not committed; nothing is confirmed; what was committed rolls back | `change-set-stopped`, notified |
| The commit is not what the dry run showed | The confirm is refused; the router rolls back at its timer | `commit-differs`, notified |
| A check cannot be run, or a router cannot be reached, when the check window ends | It counts as failed: Holddown rolls back the routers it can reach; the others have their timer | `checks-failed` |
| The witness cannot read a router | The commit is not confirmed, unless the policy says `required: false` | `witness-read` |
| A change is not confirmed before its timer | The router rolls it back; Holddown looks afterwards | `change-failed`, notified |
| A router cannot be reached at the confirm | The confirm is refused; the router has its timer | `router-unreachable`, notified at once |
| A commit ends in an error | If the reply says nothing was changed, that is the end; else the router is held and looked at after the timer | `change-failed` or `not-rolled-back`, notified |
| The proxy is gone before the confirm | The router's own timer rolls the change back; the sweep looks afterwards | `change-failed` from the sweep, notified |
| A change is still on the router after its timer | Reported, not undone | `not-rolled-back`, notified |
| A notification cannot be sent | Logged; the change goes on | `notify-failed` |
| The model summary does not arrive | The request is made without one | `impact-summary` in the audit log |

**Break-glass** is narrower than planned. The plan had a signed operator command that opened a scope for up to 60 minutes when Holddown or a dependency was down. That was not built. What exists is a way round the second person of `four_eyes`: where the policy has `break_glass`, the requester approves their own agent's change alone with `holddown approve <id> --alone "reason"`. The reason is signed, logged as `break-glass` and notified, and every other rule still applies. An engineer with their own router login is outside Holddown altogether.

## Testing and evaluation

Two kinds of evidence exist: unit tests that need no router, and dated runs on lab routers. The plan's four suites with published catch rates and a false-block target were not built, and no such number has been measured.

| Evidence | What it covers | Where |
| --- | --- | --- |
| Unit tests | The rules, each adapter's classifier and parsers, signing, Slack, redaction, the impact analysis. The proxy tests run against a stand-in upstream that replays each adapter's replies | `tests/`; CI runs the linter and the tests on every push and pull request |
| Lab runs | A real agent, or single calls, through the proxy against routers; each run is written down with its date, what was run and what was not | Each lab's README under `lab/`, the pages under `docs/`, and dated items in `TODO.md` |
| With and without Holddown | The same prompt to an agent through the proxy and straight to the server. Each lab ships both MCP configurations | `lab/*/mcp.json` and `mcp.direct.json` |
| An attack on the command filters | On 2026-12-01 all four filters were tried against lab routers. Each had let something through, and all of it is refused now | `THREAT_MODEL.md`, gap 9 |

**Platforms the lab runs used**

| Platform | Image |
| --- | --- |
| Junos | vSRX, 20.4R3 (out of vendor support) |
| Nokia SR Linux | 26.7, in containerlab |
| Arista EOS | cEOS 4.35, in containerlab |
| Cisco IOS | IOL 17.12, in Cisco Modeling Labs |
| Cisco IOS XE | Catalyst 8000V 17.13; the rollback also on 26.02.01 |
| Cisco IOS XR | IOS XRv 9000 7.11 |

What this does not show:

- The classifiers were tested with examples, not attacked. A diff written to be read wrongly, a lockout that classifies as a description, would be the most direct way round the rules. None is known.
- Several mechanisms were run against the stand-in server only, or on some platforms only. `TODO.md` says which, item by item, and asks for each to be run before anything new is added.
- Every run was on a virtual lab image, none on hardware, and Junos only on a release that is out of support.
- Nobody outside the project has reviewed it.

## Containment contract

Holddown decides whether a change is allowed; the deployment makes Holddown the only way to change anything. A proxy only controls what passes through it: an agent with a shell, a route to the management network and a readable password can run `ssh` or a netmiko one-liner, and the change never reaches Holddown. In the pyATS run with NetClaw the agent tried exactly that.

Holddown is deliberately not a sandbox. It acts as the bastion host for agents, the jump-host model network teams already use. With the agent machine and the bastion apart, six things have to hold.

| Guarantee | How | Who keeps it |
| --- | --- | --- |
| The agent machine has no route to the routers and no device credentials | Only the bastion reaches the routers; credentials never leave the `holddown` user | The network and the bastion's administrator |
| The agent's key opens one thing on the bastion | A forced command in `authorized_keys` (`restrict,command=...`), written by `deploy/add-agent.sh`: no shell, no forwarding | The bastion's administrator |
| The agent cannot log in to the bastion as a person | A hardware-backed login key, or the agent in a container with no keys and one route out | The engineer; Holddown cannot check it |
| The agent cannot produce an approver's signature | The signing key has a passphrase or is hardware-backed, and is not loaded into an ssh-agent the agent can reach | The engineer; Holddown cannot check it |
| Only root changes the program, the policy and `allowed_signers` | File ownership set by the installer | The bastion's administrator |
| The source of truth, if used, is not writable by the agent | A read-only token for the proxy, in a file only its user can read | Whoever runs NetBox or Nautobot |

The plan also had the routers accept management only from Holddown's address. That is still the strongest guarantee and is not written up yet: an example device-side filter is an open item.

**The contract is stated, not tested.** The plan had `holddown doctor` test it from the agent's environment and label every verdict advisory when a check failed. Neither was built, and neither were the recipes for nftables, containers and device ACLs. The README says that Holddown on one machine is advisory, and nothing in a reply to the agent says so. Still open in `TODO.md`: a reference layout for an agent in a container, guidance for the engineer's own bastion access, the device-side filter, and a comparison of each router's commit history with the audit log, which would show a change made around the proxy.

## Threat model and limits

Holddown protects against an agent that is wrong, over-eager or prompt-injected, as long as every route from the agent to a router passes through the proxy. It does not protect against a compromised bastion. The full reasoning is `THREAT_MODEL.md` in the repository, first written against the code of 2026-12-01; this section is its outline.

The attacker is the agent, in two strengths. In A it can only send MCP calls to the proxy, which is the case on a bastion. In B it also runs commands as the engineer on the engineer's machine. The rules are aimed at A; B is held back only by how the deployment is built.

**What stops attacker A**

| The agent tries to | What stops it |
| --- | --- |
| Run a command that changes state | Only `show` commands are forwarded, one per call, with pipes refused or limited to stages that read |
| Use a tool the rules do not know | Only tools named in the policy are listed or forwarded |
| Commit without showing the change first | A commit is refused unless the same router and text were dry-run |
| Describe a change as milder than it is | Findings come from the diff the router reports, not from the agent's words. The `ios` adapter is the exception: its diff is the server's forecast |
| Hide the change in an argument the rules do not read | A call with an argument the upstream does not declare is refused |
| Commit an approved change onto a configuration that has moved | The change is dry-run again just before the commit |
| Change something after the approval | The approval is signed over the change's hash, the recorded diff and a nonce |
| Approve its own request, or reuse an approval | It cannot sign; an approval is used once, lapses, and is tied to one request |
| Cut management access | A change with a `lockout` finding is refused, with or without approval |
| Leave a change in place unattended | The commit must carry a rollback timer, and the confirm needs the checks to pass |
| Read a secret out of the configuration, or guess one through a filter | Replies are redacted where they leave the proxy, and filters run on the redacted text |
| Claim to work for someone else | The requester's name comes from the forced command on the bastion |

**What Holddown only limits**

- **An approved change is live at once.** The rollback timer bounds how long a bad change lasts; it does not prevent the outage.
- **The diff is the upstream's account of the change.** A server that misreports a change misleads the rules and the approver. The witness reads the router itself after a commit, on Junos only.
- **The approver is the control for everything that is neither refused nor allowlisted.** Holddown does not judge whether a change is a good idea. The agent's reason, summary and list of what is affected are its own words, and are labelled so.
- **The lockout list is a list.** A route towards the management network, or a change on an in-band interface the inventory does not name, needs an approval and is not refused.
- **Redaction is a list of patterns.** A secret in a form it does not know passes. Addresses, names and topology always reach the agent.
- **A check proves what it tried.** The baseline sees interfaces, OSPF neighbours and route counts on the routers of the change, not a service that broke while they stayed up.

**What it does not stop**

| Case | Why |
| --- | --- |
| Attacker B on a badly separated setup | An agent that can use the engineer's bastion login, the device credentials or an approval key needs no way round the rules |
| Whoever writes the source of truth | They can unmark a management interface; a change to it then needs an approval and is not refused |
| People | An approver, or two acting together, can approve anything; `four_eyes` compares names as text |
| The upstream server and its supply chain | It runs as the user that holds the device credentials, and is not pinned to a version yet |
| The `holddown` user or root on the bastion | Full access to the routers |
| Load | Nothing limits how many calls or approval requests an agent makes |
| An edited audit log | The `holddown` user and every approver can edit it on the bastion, and it is not copied anywhere else |

**Status.** Holddown is a proof of concept and is not to be relied on for a production network yet. Whoever puts it in front of one is responsible for validating it there first, with their own tests. Three platform limits matter most: with `ios` the dry run is not the router's; older IOS XE releases (17.13 among them) leave some unconfirmed changes in place, where 26.02.01 undoes them; and on Junos anybody's commit confirms a pending change, whatever Holddown's checks would have said.

## Related work

These are the projects Holddown works with, as the repository's own pages record them.

| Project | Relation to Holddown | As of |
| --- | --- | --- |
| [junos-mcp-server](https://github.com/Juniper/junos-mcp-server) (Juniper) | Upstream of the `junos` adapter. It has the dry run, the confirm timer and the confirm tool; it has no rollback tool. It works on Junos 20.4 since PR #40, and gives the diff as XML since PR #38 | commit `40b3c3a`, 2026-12-31 |
| [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | Upstream of `junos_netconf`, `iosxe`, `iosxr` and `eos`: one server for four platforms, with a rollback tool since 0.5.0 | 0.5.1, 2026-12-14 |
| [pyATS\_MCP](https://github.com/automateyournetwork/pyATS_MCP) | Read-only through Holddown: it has no dry run, no rollback the router holds and no confirm | revision `727ff7d`, 2026-12-14 |
| [NetClaw](https://github.com/automateyournetwork/netclaw) on [OpenClaw](https://github.com/openclaw/openclaw) | An agent run behind Holddown | NetClaw 2.0.7, OpenClaw 2026.7.1-2, 2026-12-14 |
| [netbox-mcp-server](https://github.com/netboxlabs/netbox-mcp-server) (NetBox Labs) | An optional, read-only way to read the inventory in place of NetBox's REST API | not dated in the repository |
| [keyveil](https://github.com/Jitter00/keyveil) | A proxy that can hold the Slack tokens, so that the Slack service has none | used on 2026-12-11 |
| Prometheus, Loki | Monitoring systems Holddown can ask for the evidence an agent cites | run in containers on 2026-12-10 |

The first version of this page compared Holddown with other guardrail projects as of 2026-11-25: DefenseClaw, mcp\_guardrails, Netdryrun, per-server gates and generic MCP gateways. Nothing in the repository records that survey and it was not repeated for this revision, so it is no longer stated here. It should be repeated before any announcement.

## Roadmap and open questions

The plan's four phases were overtaken: the proxy came first, and the hooks and the recorded-call suite of its first phase were never built. Open work is tracked in `TODO.md`. Its "Before production" list, from a review of the repository on 2026-12-01, names five steps in the order to do them. No dates are set.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/roadmap-dark.svg">
  <img src="img/roadmap-light.svg" alt="Five steps stand between the proof of concept and a production network" width="760">
</picture>

*Roadmap · the five steps before production, in order, from TODO.md*

**Open work by area**, a selection from `TODO.md`:

| Area | Open |
| --- | --- |
| Requester and approver | Requester and signer names from one place; a commit comment on the vendors other than Junos; later, approver rules per finding or per router |
| Multi-user | Two bastions in front of the same routers; the audit log sent where the bastion's users cannot edit it |
| Run on routers | Change files, standing checks, the reason with its evidence and validator, and VRF neighbours were run against a stand-in server only; several parsers were written from documented output |
| Checks | `ospf_full`, `interface_errors` and `traffic` as standing checks and as an agent's own; IS-IS, BFD, LDP and more kinds for the baseline; the sweep does not look when a check window ends |
| The upstream's word | A witness for IOS XE, IOS XR, EOS and SR Linux; a check of the dry run before the approval; a commit that differs rolled back at once |
| Approvals | A way to approve without a shell on the bastion; every check a change is held to shown to the approver; the timer signed; a limit on open requests |
| Change requests | Read from ServiceNow or Jira in place of a file; `changes: required` for a commit of one change; the change request in the commit comment |
| Vendors and servers | Each upstream pinned, with a refusal to start when its tools differ; an adapter for a third-party SR Linux or gNMI server; a router's platform checked against the router; read-only servers behind a plain tool allowlist |
| Inventory | Writes to the source of truth are Holddown's own tools, on approval (docs/inventory.md). A guarded source-of-truth server for the agent's reads is open |
| Impact analysis | Another path judged by the far routers' sessions, not by links alone; route reflectors judged from their clients; BGP attributes that only move traffic; a session that carries a full table |
| Redaction | Show commands that print a secret outside the configuration; secrets withheld on the router itself where the platform can |
| Project | The demo prompts scripted; setup notes for agents other than Claude Code; a recorded remediation demo |

**Open questions**

- [ ] Should break-glass be refused when nobody can be told? Today a notification that cannot be sent is logged and the change goes on.
- [ ] Should a change whose own diff takes a BGP session down always need an approval? Today it needs one only by its findings.
- [ ] Should `get_router_list` show management addresses to the agent's machine? It needs only the router names.
- [ ] What should the policy format for approver rules per finding or per router look like?
- [ ] How should tools whose effect is not in their arguments be judged, such as an Ansible job template or a Terraform apply? This was asked in the plan; no adapter for such a server exists (in `TODO.md` under "From the first design, not built").

**Resolved**

| Question | Answer |
| --- | --- |
| A separate engine with hooks, or a proxy? | One MCP proxy per upstream server. No engine daemon and no hooks were built |
| How does Holddown sit in front of a NetClaw agent? | As the command of the server's entry in OpenClaw's configuration; no OpenClaw hook is used (run on 2026-12-14) |
| Should Holddown be a sandbox? | No: it is the bastion. It states what the deployment has to guarantee and does not test it |
| Approval channel | Signed with the approver's SSH key in a terminal (2026-11-30), and in Slack as well (2026-12-11) |
| Requester and approver as two people | `four_eyes`, with `break_glass` as the way round it where the policy allows (2026-12-01) |
| Firewall filter and access list changes | Always a `lockout`, refused, because the diff does not say where a filter is applied (2026-12-01) |
| Where a filter is applied, and what it matches on (Junos) | A `lockout` as well: a filter put on or taken off an interface of any family or the forwarding table, a security policy to `junos-host`, the management port taken into a routing instance, and a change to a prefix list that a filter on the loopback or a management port matches on, read at the dry run from the configuration with what its groups bring in (`display inheritance`). A list no such filter uses stays routing policy (2026-12-23) |
| A rule language, or OPA, for site-specific rules | No: that judgement stays with the human approver (2026-12-06) |
| A language model in the loop | Only to reword Holddown's own impact analysis for the approver, off by default; it decides nothing (2026-12-13) |
| Cisco through pyATS | Read-only: changes go through `ios`, `iosxe` or `iosxr` (2026-12-14) |
| Python or Go | Python, 3.11 or later |
| Licence | MIT |
| Name | Holddown in prose, `holddown` in code and as the package name |
