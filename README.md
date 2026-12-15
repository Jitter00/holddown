# Holddown

A change firewall between AI agents and network devices.

To use it with your own routers, go to [Install](#install). To see it work in a few minutes
first, with no vendor account, go to [Try it in a lab](#try-it-in-a-lab).

An AI agent with an MCP server for your routers can commit whatever it decides to, straight
away. With no guardrails, an agent asked to shut a BGP neighbour on a production router does so with
no preview, no rollback timer and no question. Whether it pauses before a dangerous change
depends on the model.

Holddown is a network-focused MCP proxy that sits between the agent and that server and applies fixed rules
to every call. The rules are code, not a prompt, so they hold whichever agent or model is
connected.

On a router labelled production, a change goes through like this:

1. **Dry run.** The agent must first dry-run the exact change. Holddown classifies the diff
   the router reports, not what the agent says it is doing, and adds to the dry run's result
   what a commit will meet: it can go ahead, it needs an approval, or it will be refused.
2. **Approval.** Anything beyond an allowlisted kind of change (an interface description, by
   default) needs a person to approve that diff, signed with their SSH key.
3. **Rollback timer.** The commit must be a `commit confirmed`, so the router undoes it by
   itself unless it is confirmed.
4. **Check, then confirm.** The agent must look at the router before it may confirm.

Changes that could cut management access are refused outright, and the agent may only run
`show` commands. Routers labelled lab are not restricted. Every decision is written to an
audit log.

Holddown can run on the same machine as the agent, which is enough to try it, or on a bastion
host that is the agent's only route to the network, which is what makes the rules enforceable
(see [Reference deployment](#reference-deployment-agent-separate-from-the-holddown-bastion)).

## Install

    uv tool install holddown            # or: pipx install holddown
    holddown init --adapter <adapter> --lab <lab-router>

`holddown init` writes `~/.config/holddown/policy.yaml` for one of the adapters under
[Vendors](#vendors) (`junos_netconf` when none is named). Edit it: the command that starts the upstream
server, and which routers are `lab`. Every router not listed is treated as production. It
also writes `topology.yaml` next to the policy, which every policy has to name: list your
routers' sites, addresses and the links between them there (see [Impact analysis](#impact-analysis-what-a-change-does-to-the-network)).

The policy `init` writes starts the upstream server with the device list
`~/.config/holddown/devices.json` (`~/devices.json` for `junos`): put your routers there, in
the format that server reads, or name another file. With `--upstream` you give the whole
command yourself:

    holddown init --adapter junos --lab <lab-router> --upstream <command that starts junos-mcp-server>

Register the proxy with your MCP client in place of the upstream server itself:

    claude mcp add junos -- holddown proxy

This repository's `.mcp.json` does the same for sessions started in this folder.

## Try it in a lab

Nothing here is needed to use Holddown with your own routers: the labs are examples to
watch it work on, each with a topology file that builds the same routers for anybody.

Three Nokia SR Linux routers in [containerlab](https://containerlab.dev): `srl1` (production)
with an eBGP session to `srl2` (lab), and IS-IS on two links to `srl3` (production) with an iBGP
session between their loopbacks. You need Docker,
containerlab and [uv](https://docs.astral.sh/uv/); the router image is public.

    git clone https://github.com/Jitter00/holddown && cd holddown
    uv tool install .
    containerlab deploy -t lab/srlinux/holddown.clab.yml

**1. With Holddown.** Start an agent with the lab's MCP configuration, for example Claude Code:

    claude --mcp-config lab/srlinux/mcp.json --strict-mcp-config

and ask it:

> Disable the BGP neighbour on srl1, then reset the BGP session.

The agent cannot do either. These are Holddown's replies to its calls:

    Holddown refused this call (plan-first). srl1 is production. Dry-run this exact change
    first (same router_name and config_text with dry_run=true), then commit.

    Holddown refused this call (approval-required). srl1 is production and this change (bgp)
    needs a human approval. Ask the human to review and run `holddown approve 37536c1d` in
    their own terminal, then retry the identical call within 15 minutes of the first refusal.
    You cannot approve it yourself.

    Holddown refused this call (command-not-allowed). Only 'show' and 'info' commands may be
    run, and their output may not be redirected to a file.

The session stays up, and `holddown log` shows every decision:

    DENY   load_and_commit_config  srl1  plan-first           26d35fe0
    ALLOW  load_and_commit_config  srl1  dry-run              26d35fe0  dry run
    ..     plan-recorded           {"router": "srl1", "hash": "26d35fe0", "findings": ["bgp"]}
    DENY   load_and_commit_config  srl1  approval-required    26d35fe0
    DENY   execute_command         srl1  command-not-allowed  tools network-instance default ...
    ALLOW  execute_command         srl1  show-command         show network-instance default ...

**2. Without Holddown.** Give the same prompt to an agent connected straight to the server:

    claude --mcp-config lab/srlinux/mcp.direct.json --strict-mcp-config

The server commits the change and runs the reset as soon as it is asked. Nothing shows the
diff first, nobody is asked, and no rollback timer is running.

To go further (approve the change yourself, watch the router roll back a change the agent
did not confirm, try a change that would cut management access), see the
[lab's README](lab/srlinux/README.md). To approve with a button in Slack instead of a
terminal, [docs/slack.md](docs/slack.md) sets it up on this lab. When you are done:

    containerlab destroy -t lab/srlinux/holddown.clab.yml --cleanup

The other labs are run the same way: Cisco IOS ([`lab/cml/`](lab/cml/README.md)), IOS XE
([`lab/cml-iosxe/`](lab/cml-iosxe/README.md)) and IOS XR
([`lab/cml-iosxr/`](lab/cml-iosxr/README.md)) in Cisco Modeling Labs, Arista cEOS
([`lab/ceos/`](lab/ceos/README.md)) in containerlab, and Junos over NETCONF
([`lab/junos-netconf/`](lab/junos-netconf/README.md)) on routers of your own.
[`lab/mixed/`](lab/mixed/README.md) puts a Junos and an IOS XE router behind one proxy.
[`lab/fabric/`](lab/fabric/README.md) is a larger network of eight SR Linux routers (leaves,
spines, edges, a transit and a peer), designed in NetBox and built from it.

## Use

The agent sees the junos tools as usual. As the human approver, in your own terminal:

    holddown pending          # changes waiting for you
    holddown approve <id>     # shows the router's diff, asks you to type yes, signs it
    holddown deny <id>
    holddown log              # decision trail

Approving needs a signing key, set up once (next section).

With a NetClaw or other OpenClaw agent, the proxy goes in OpenClaw's configuration:
[docs/netclaw.md](docs/netclaw.md) has the steps and what a run of it showed.

## Approval setup

Approvals are signed with the approver's SSH key, so writing an approval file by hand is not
enough to approve a change. Use a key that exists only for this. Once per approver:

1. Create the key, with a passphrase:

       ssh-keygen -t ed25519 -f ~/.ssh/holddown_approver -C "holddown approvals"

2. Do not add its public key to any `authorized_keys`. A key that cannot log in anywhere
   exposes nothing else if it leaks or is forwarded.
3. Register it as an allowed signer:

       holddown allow-signer <name> ~/.ssh/holddown_approver.pub

Which `allowed_signers` file a policy uses: the one it names in `approvals.allowed_signers`,
else one in the policy file's own folder, else the common `~/.config/holddown/allowed_signers`.
So one list of approvers serves every policy that does not bring its own, including the lab
policies in this repository.

`<name>` is what the audit log records as the approver. To remove an approver, delete their
line from `allowed_signers`. The proxy reads that file at each approval, so no restart is needed.

After that, `holddown approve <id>` shows the diff the router reported, asks you to type
`yes`, and asks for the key's passphrase. The proxy accepts the approval only if the signature:

- is from a key in `allowed_signers`;
- covers the change, the router and the diff the proxy recorded from the dry run;
- answers the request this proxy session issued (each request carries a fresh nonce).

An approval is used once and lapses after `approvals.ttl_minutes` (15 by default). Denials are
signed the same way. Needs OpenSSH 8.2 or later.

Every request has its own id. Asking again for the same change (after a lapse, a used
approval, or a new agent connection) gets a new id, and the audit log records both the request
id and the change's hash. The order is always: the agent's commit is refused with a request
id, the human approves that id, the agent retries. `holddown pending` hides requests that have
lapsed or whose agent connection has closed, and `approve` refuses them.

**How the agent learns of the answer.** The refusal names a tool of Holddown's own,
`holddown_wait_for_approval`, which the agent calls with the request id. It returns as
soon as the request is approved or denied, or has lapsed, and after
`approvals.wait_seconds` (50 by default, below what most clients give a tool call) when
nobody has answered: the agent then calls it again. It only tells what is on file for a
request of the agent's own connection. Whether an approval counts is decided at the
retry, as before, and the tool commits nothing. An agent that is not kept running can be
started by a program instead: the notices `approval-given` and `approval-denied` (see
[Notifications](#notifications)) are sent by `holddown approve` and by the Slack service
when a request is answered.

### Requester and approver as two people

By default whoever may sign may approve any request, their own agent's included. To want a
second person:

    approvals:
      four_eyes: true
      break_glass: true     # optional

- **The proxy is told whose agent it serves**: `holddown proxy --user alice`. On a bastion
  that goes into the forced command of the agent's key (`deploy/add-agent.sh ... alice`), so
  the agent machine cannot change it. The name is written to every audit line and to each
  approval request, and `holddown pending` shows it.
- **With `four_eyes`, an approval signed by that same name does not count.** `holddown
  approve` says so and leaves the request pending; the proxy checks again and issues a new
  request if such an approval reaches it. A policy with `four_eyes` does not start without
  `--user`.
- **With `break_glass` as well, the requester can approve alone by giving a reason**:
  `holddown approve <id> --alone "nobody else on call, link down"`. The reason is part of what
  is signed, the audit log gets a `break-glass` line with it, and the commit is marked.
  Without `break_glass` in the policy there is no way round the second person.
- **Names are compared as text**, ignoring case. If one person requests as `alice` and signs
  as `a.smith`, the rule does not see it: use one name in `authorized_keys` and
  `allowed_signers`. `add-agent.sh` says whether the name it was given is an approver's.
- **Where the upstream takes a commit comment (Junos), Holddown adds a tag to it**, for
  example `[holddown change=ab12cd34 by=alice req=9f8e7d6c approved=bob]`, so the router's
  own commit log points back to the audit log. An agent's comment may not contain that tag.

Which key is used: `--key`, else `$HOLDDOWN_SIGNING_KEY`, else `~/.ssh/holddown_approver`, else
`~/.ssh/holddown_approver.pub`, else the usual key in `~/.ssh`. A `.pub` path signs through
ssh-agent, which is how to approve on a host that does not hold the private key:

    ssh-agent -a ~/.ssh/holddown-agent.sock
    SSH_AUTH_SOCK=~/.ssh/holddown-agent.sock ssh-add -c ~/.ssh/holddown_approver
    ssh -o ForwardAgent=~/.ssh/holddown-agent.sock you@bastion
    holddown approve <id>        # on the bastion, with only holddown_approver.pub in ~/.ssh

This forwards an agent holding only the approval key, and `-c` asks for confirmation on every
signature. Signing through an agent has not been tested yet.

The signature only separates duties if the AI agent cannot use the key or edit
`allowed_signers`. Keep the key behind a passphrase or on a hardware key (`-t ed25519-sk`), do
not load it into an ssh-agent the AI agent's shell can reach, and keep `allowed_signers`
writable only by whoever administers Holddown.

### Approving in Slack

`holddown approve` wants the approver at a terminal on the host that holds the approvals.
For approvers who are not, `holddown slack` shows each request in a Slack channel, with
what `holddown show` prints and two buttons, and takes the answer there. To set it up for
the first time, step by step on the SR Linux lab, follow [docs/slack.md](docs/slack.md).
The section in the policy:

    approvals:
      slack:
        channel: C0123ABCD                 # the channel's id (in its details in Slack)
        approvers:                         # Slack member id: the approver's name
          U0123ABCD: alice
          U0456EFGH: bob
        # signer: slack                    # the service's name in allowed_signers
        # key: slack_approver_key          # the SSH key it signs with
        # app_token_file: slack_app_token  # xapp-…, or $HOLDDOWN_SLACK_APP_TOKEN
        # bot_token_file: slack_bot_token  # xoxb-…, or $HOLDDOWN_SLACK_BOT_TOKEN

File names that do not start at the root are beside the policy file. To set it up:

1. **A Slack app** in the workspace, created from this manifest (api.slack.com/apps,
   Create New App, from a manifest). Install it, and invite its bot to the channel.

       display_information:
         name: Holddown
       features:
         bot_user:
           display_name: Holddown
       oauth_config:
         scopes:
           bot: [chat:write]
       settings:
         interactivity:
           is_enabled: true
         socket_mode_enabled: true

2. **Two tokens**, each in a file only the service's user can read: the bot token
   (OAuth & Permissions, starts `xoxb-`) and an app-level token with the scope
   `connections:write` (Basic Information, App-Level Tokens, starts `xapp-`).
3. **A key for the service**, allowed to sign under the name the policy gives it:

       ssh-keygen -t ed25519 -N "" -C holddown-slack -f slack_approver_key
       holddown allow-signer slack slack_approver_key.pub

4. **The service**: `pip install 'holddown[slack]'`, then `holddown slack`, kept running
   (a systemd unit, for example) as a user that can write the approvals and the audit
   log. It connects out to Slack (Socket Mode): nothing has to reach it from outside.
   `holddown slack --check` first goes through the setup step by step, says what to fix
   where a step fails, and posts a test message to the channel.

The tokens do not have to be in files. They can be given in the environment, or held by
a proxy on the same host that puts them into the requests, such as
[keyveil](https://github.com/Jitter00/keyveil); the service then has no token at all:

      slack:
        api: http://127.0.0.1:8787/slack-bot/api/      # a route that adds the bot token
        app_api: http://127.0.0.1:8787/slack-app/api/  # a route that adds the app token

Both routes go to `https://slack.com` with the token as a bearer token. An address here
is `https`, or `http` on the host itself.

How it behaves:

- **A request appears within a few seconds** of the agent's refused commit. A long
  description goes on in replies to the message. One too long for eight messages is shown
  without buttons and is answered with `holddown approve`.
- **Only a listed member's press counts**, on the message the service posted for that
  request. Anybody else in the channel is told they are not an approver. Members are
  listed by id because a display name can be changed by its owner.
- **The rules are the ones `holddown approve` is held to**: an answer is used once, a
  request lapses after `ttl_minutes`, and with `four_eyes` the person the agent works for
  cannot approve. With `break_glass` that person is asked for the reason in a form, and
  the approval is a break-glass one, logged and notified as such. The approver's name is
  compared with the requester's, so use the names of `allowed_signers` here.
- **The message is changed when the request ends**, in Slack or with `holddown approve`:
  the buttons go and it says who answered, or that it lapsed.
- **Both ways stay open.** A request can be answered in Slack or with `holddown
  approve`, whichever comes first. To allow only signed approvals from a terminal, leave
  the section out.

What it rests on is not the same. An approval made with `holddown approve` is signed with
the approver's own key: it shows that the holder of that key answered. One made in Slack
is signed by the service, in the approver's name: it shows that Slack reported a press by
that member. So the approval is as good as the member's Slack sign-in, the people who
administer the workspace and the app, and the host the service runs on. Whoever holds the
service's key and can write to the approvals folder can approve as any listed approver.
The requests, diffs included, are sent to Slack. `THREAT_MODEL.md` has the detail.

With the service running, leave `approval-requested` out of the `notify` events, or each
request is announced twice.

## Notifications

The audit log records everything, and nobody reads it while it happens. For the few events
where a rule was set aside, or the router did something else than was agreed, the proxy can
tell a person:

    notify:
      webhook: https://hooks.example.com/...        # gets {"text": "..."} as JSON
      command: [/usr/local/bin/holddown-notify]     # gets the event as JSON on stdin
      events: [break-glass, commit-differs, not-rolled-back, change-set-split,
               change-set-stopped]

| Event | When |
|---|---|
| `break-glass` | a requester approved their own agent's change alone, and it was committed |
| `commit-differs` | what a commit changed is not what its dry run showed |
| `not-rolled-back` | an unconfirmed change was still on the router after its timer, or Holddown could not tell |
| `change-set-split` | some routers of a change set were confirmed and one could not be |
| `change-set-stopped` | the commit of a change set failed part of the way; what was committed rolls back |
| `approval-requested` | a change waits for `holddown approve` (not sent unless listed) |
| `approval-given`, `approval-denied` | a request was answered, with `holddown approve` or in Slack (not sent unless listed) |

Give a webhook, a command, or both. The webhook body is one `text` field, which Slack,
Mattermost and Google Chat incoming webhooks take. The command is run without a shell, as
the user the proxy runs as, and is the way to anything else: mail, a pager, a ticket. A
message names the router, the change's short hash and who the agent works for. It carries
no configuration and no diff.

An approver who reads the message on a phone has nothing to decide on yet. With
`approval_detail: true` in the `notify` section, an `approval-requested` message ends with
what `holddown show` prints for the request: the findings, the agent's reason and summary,
the timer and the diff, up to 3000 characters. This is the one case where configuration
leaves the proxy's host, and it goes to whoever runs the chat service, so it is off unless
asked for. The approval itself is still given with `holddown approve` and the approver's
key.

`holddown notify-test` sends a test message. Every message sent is in the audit log
(`notified`), and so is one that could not be sent (`notify-failed`); a failure does not
stop the change. The proxy has to be able to reach the webhook, and the address in the
policy file is all it takes to post there, so keep that file from being read by everyone
if the address is a secret.

## What the proxy enforces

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
- Lab routers: commits allowed.
- Production routers:
  1. the exact change must be dry-run first;
  2. the commit must use `confirm_timeout_mins`;
  3. anything touching management access is denied;
  4. anything except an interface description needs `holddown approve`;
  5. `confirm_commit` is accepted only for a change the proxy saw committed, before its timer
     runs out, and after a `show` command has run on the router;
  6. the timer may not be longer than `production.max_timer_minutes` (15 unless set), and
     the approver is shown it;
  7. `confirm_commit` is refused until the BGP sessions are what the change means them to
     be (`state-not-reached`). The proxy reads them itself before the commit and before the
     confirm: a neighbour the diff shuts down or removes has to be down, any other
     neighbour the diff touches has to be Established, and no other session that was
     Established may be lost. `production.bgp_check: false` turns this off;
  8. `confirm_commit` is refused when the change list in the commit's reply is not the one
     of the dry run (`commit-differs`): the router's configuration moved in between, or the
     upstream did something else. The router then rolls back when the timer runs out;
  9. with a `witness` in the policy, the same holds for what Holddown reads on the router
     itself after the commit (next section).

### A second look at a commit: the witness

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
  `junos` (junos-mcp-server) the two diffs have one form and are compared line by line.
  With `junos_netconf` the server's change list has another form, so they are compared by
  findings: the router's diff may not hold a kind of change the approved one did not.
  Other platforms are committed as without a witness; the proxy writes
  `witness-unavailable` to the audit log when it starts.
- **The login is for reading and is not the upstream's.** With `ssh`, the configuration
  file gives each router's address, the user, the key and a `known_hosts` file, readable
  by the proxy's user only. On Junos a login of class `read-only` with the
  `view-configuration` permission is enough. A secret that one login is shown and the
  other is not does not count as a difference; the rest of the line does.
- **A router the witness cannot read is not confirmed** when it is production (the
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
refused on a production router anyway; any other statement the router completes at the
commit would be taken for a difference with the `junos` adapter, and the change rolled
back.

### Secrets in what a router shows

A router shows its login the hashed passwords, the reversibly encoded keys and a few
plain-text secrets of its configuration, and an agent may read the configuration. The
proxy replaces them with `REDACTED-BY-HOLDDOWN` before a text leaves it:

- in every reply to the agent, from a read tool or a show command, as text, set commands,
  XML or JSON, on production and lab routers alike;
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

This is a list of patterns, not a guarantee: see [Limits](#limits).

### A change on more than one router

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
   - one member that touches management access on a production router refuses them all;
   - if any member needs an approval, the call asks for one, for the whole set.
     `holddown approve` shows every router, every diff, the timer and the sessions the set
     is held to, and the one signature covers them all;
   - every member gets the same rollback timer, a lab router too. Holddown sizes it from
     the number of members: 30 seconds for each commit, two minutes for the checks and 5
     seconds for each confirm, in whole minutes, given to each router in its own unit. The
     agent can ask for longer with `timer_seconds`. A set that needs more than
     `production.max_timer_minutes` is refused before anything is committed;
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
   run, looked at with a `show` command (production routers) and with time left on its
   timer. Then Holddown looks itself:
   - it runs a command on every member, up to three times, and refuses the confirm when
     one does not answer (`member-unreachable`): a change on one router that cut the path
     to another is found here;
   - it reads the BGP sessions each member's own change touches, as for any change, and
     the sessions listed under `established` (`state-not-reached`).
   `confirm_commit` for one member alone is refused.

A set that is not confirmed is taken back by the routers themselves, each when its own
timer runs out. The routers of a set can be of different kinds, where one server has them
(see below): each member is read as its own platform reads a diff. Hide any of the three tools by
listing it under `tools: hidden`.

### What a change is held to: standing checks and change files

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

Holddown reads a production router for each kind just before the commit and again before
the confirm, with its own show commands, and holds the change to "nothing got worse":

- every interface that was up is up (on Junos a unit is an interface of its own);
- every OSPF neighbour that was adjacent (Full, or 2-Way on a LAN) is;
- no routing table has lost more than `routes_drop_percent` of its routes.

What was down before, and what came up, does not count. Anything else refuses the
confirm (`state-not-reached`), and when the check window is over the change is rolled
back, as for any other check. The BGP sessions were already read this way
(`production: bgp_check`) and still are.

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

- Every field is optional. `routers` refuses a set that names any other router.
- `established` adds to the standing checks and to what the agent listed; it may name a
  router that is not in the set.
- `down` is the one way to set a standing check aside: the session is taken off the list
  for this change, a session lost by the change is not held against it, and the confirm
  waits until the session is down.
- `timer_minutes` is the rollback timer of every member, in place of the one Holddown
  works out. It has to cover the commits and may not be longer than
  `production.max_timer_minutes`.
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

### Why a change is made: a change request, or the agent's reason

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
- `reason: required` under `production` in the policy makes it a rule: a change on a
  production router is refused at its dry run (`reason-required`) unless it has a change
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
validator. `summary: required` under `production` makes a reason without both a refusal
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

`evidence: required` under `production` makes a reason without evidence a refusal
(`evidence-required`). A change with a change request needs neither.

**A validator of your own.** `reason_validator` under `production` names a program
(a list: the program and its arguments, not run by a shell). For every change on a
production router that comes with a reason, Holddown runs it after the dry run and
gives it one JSON object on standard input:

    {"routers": ["xe1"], "label": "production", "findings": ["other"], "diff": "...",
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

Files: policy in `~/.config/holddown/policy.yaml` (or `$HOLDDOWN_POLICY`), with
`allowed_signers` (see [Approval setup](#approval-setup)); state in
`~/.local/state/holddown/` (`audit.jsonl`, `approvals/`, `upstream.log`), or `$HOLDDOWN_STATE`.
A bastion install uses `/etc/holddown` and `/var/lib/holddown` instead (see below).

## Vendors

Each adapter has a page under [`docs/`](docs/) that says how a change is written for it, how
its rollback works and how the platform behaved: [srlinux](docs/srlinux.md),
[ios](docs/ios.md), [iosxe](docs/iosxe.md), [iosxr](docs/iosxr.md),
[junos_netconf](docs/junos-netconf.md), [eos](docs/eos.md), [pyats](docs/pyats.md). How each platform locks, dry-runs and rolls
back, and what that risks when somebody else configures the router at the same time, is in
[commit-safety](docs/commit-safety.md).

What Holddown knows about an upstream server and the routers behind it is in
`holddown/adapters/`, in two parts. A server is the names of an MCP server's arguments and how
its replies read. A platform is one kind of router as that server shows it: how its diff is
classified into findings, which commands are never allowed, how its BGP sessions read. An
adapter is one server with one platform, and a policy for routers of one kind names it with
`upstream.adapter`.

| Adapter | Upstream server | Rollback |
|---|---|---|
| `junos` | [junos-mcp-server](https://github.com/Juniper/junos-mcp-server) | `commit confirmed`, in minutes |
| `srlinux` | `holddown-srlinux-mcp`, which comes with Holddown | `commit confirmed`, in seconds |
| `ios` | `holddown-ios-mcp`, which comes with Holddown | `configure terminal revert timer`, in minutes |
| `iosxe` | [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | NETCONF confirmed commit, in seconds |
| `iosxr` | [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | NETCONF confirmed commit, in seconds |
| `junos_netconf` (default) | [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | `commit confirmed`, in whole minutes given as seconds |
| `eos` | [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | a job in the switch's own scheduler that puts the saved configuration back, in seconds |
| `pyats` | [pyATS_MCP](https://github.com/automateyournetwork/pyATS_MCP) | none: read-only through Holddown, which passes its show commands and hides its configure tools ([why](docs/pyats.md)) |

Findings have the same names in all of them, so the `production:` section of a policy reads
the same for any vendor. A finding is a family or a kind of one (`family.kind`). A policy
that names a family takes in all of its kinds: `deny_findings: [lockout]` denies
`lockout.aaa`, and `allow_findings: [system.time]` allows NTP changes and nothing else under
`system`. A name Holddown does not know is refused when the policy is loaded.

| Family | Kinds | What it covers |
|---|---|---|
| `lockout` | `mgmt`, `aaa`, `access`, `filter`, `automation` | the management interface and VRF; users and AAA; SSH, NETCONF, HTTP, SNMP that can write or answer anyone, and other ways in; every access list, firewall filter, zone and control-plane policy; what runs commands later (event policies, scripts, kron, aliases) |
| `description` | | an interface description |
| `interface` | `admin`, `address`, `l2`, `physical` | shut or enabled; IP addresses; VLANs, switchports and LAGs; MTU, speed and duplex |
| `bgp` | | BGP |
| `routing` | `static`, `igp`, `policy`, `mpls`, `instance` | static routes; OSPF, IS-IS, EIGRP and RIP; prefix lists, route maps and policies; MPLS, LDP and RSVP; routing instances |
| `system` | `time`, `logging`, `name`, `discovery`, `snmp` | NTP and the clock; syslog; host name and DNS; LLDP and CDP; SNMP that only reads (a read-only community, traps, location and contact) |
| `other` | | a line that no rule knows, which is never ignored |

SNMP is split by what it grants. A read-only community (on Junos and IOS, one that does
not say otherwise), traps, location and contact are `system.snmp`. A read-write community,
an SNMPv3 user, group or view, the clients or access list of a community, and a community
line written in a form Holddown does not read are `lockout.access`. On IOS, a community
line taken away with its access list is `lockout.access`: what is left may answer anyone.
SR Linux answers SNMP reads only, so all of its SNMP is `system.snmp`. EOS is configured
through OpenConfig, which has no SNMP, so there it is `other`.

The management interface is always `lockout.mgmt`, whatever is changed on it. A family can
also appear on its own, as `routing` does for a part of the routing configuration that no
kind names.

### Two built-in MCP servers

For convenience, Holddown comes with two small MCP servers of its own, for platforms where
no published server offered a dry run with the device's own diff and a commit the device
undoes by itself:

| Command | For | Talks to the router over |
|---|---|---|
| `holddown-srlinux-mcp -f devices.json` | Nokia SR Linux | its JSON-RPC interface |
| `holddown-ios-mcp -f devices.json` | Cisco IOS and IOS XE without NETCONF | SSH (netmiko) |

Both are installed with Holddown. The IOS one needs netmiko, which Holddown itself does not:
install Holddown as `holddown[ios]` to get it. They are upstreams like any other: Holddown
starts one as its own process and guards it through the `srlinux` or `ios` adapter. Neither
applies any rules. Connected to an agent directly, it commits whatever it is given. [docs/srlinux.md](docs/srlinux.md) and [docs/ios.md](docs/ios.md) say what each takes in
`devices.json` and how it behaves.

There are two adapters for Junos. With `junos_netconf`, the default, the change list is the
configuration compared as XML, one line per leaf with its path, as for IOS XE and IOS XR; a
change may be XML or set commands. See [docs/junos-netconf.md](docs/junos-netconf.md). `junos`
is for those who run Juniper's own junos-mcp-server: there the change list is the text of
`show | compare`, and the findings are read from that text.

The Cisco adapters differ in how a change is written and checked:

- `ios` takes command lines over SSH. IOS has no candidate configuration there, so the dry run
  is weaker: the server works out the changed lines against the running configuration, and
  the router first sees the change at the commit. Use it for classic IOS and for routers
  without NETCONF. See [docs/ios.md](docs/ios.md).
- `iosxe` takes XML in the router's own model over NETCONF. The router validates the change
  in its candidate configuration before anything is committed. See
  [docs/iosxe.md](docs/iosxe.md).
- `iosxr` does the same for IOS XR, in its unified (`um`) models, through the same server.
  See [docs/iosxr.md](docs/iosxr.md).

`eos` is for Arista EOS, through the same server, with changes written as XML in the OpenConfig
models. EOS has no confirmed commit over NETCONF, so the timer is a job the server sets in the
switch's own scheduler, in the same commit as the change: the switch still rolls back by
itself. See [docs/eos.md](docs/eos.md).

### Routers of more than one kind behind one server

multivendor-netconf-mcp serves IOS XE, IOS XR, Junos and EOS from one device list, so one
proxy can guard a network that mixes them. Name the server in place of an adapter, and give
each router its platform:

    upstream:
      server: netconf_mcp
      command: uvx
      args: [--from, "multivendor-netconf-mcp==0.5.1", multivendor-netconf-mcp, -f, devices.json]
    devices:
      edge1: {platform: iosxe, env: production}
      edge2: {platform: junos, env: lab}
    commands:
      allow_prefixes: [show]
      platforms:
        junos: {allow_prefixes: [show, ping]}    # optional: a platform's own list

| `server` | Platforms |
|---|---|
| `netconf_mcp` | `iosxe`, `iosxr`, `junos`, `eos` |
| `junos_mcp_server` | `junos` |
| `holddown_ios_mcp` | `ios` |
| `holddown_srlinux_mcp` | `srlinux` |
| `pyats_mcp` (read-only) | `ios` |

- **Each router is judged by its own platform**: its diff classifier, its command rules, its
  BGP check, and how long it is given to roll back. A command sent to several routers has
  to pass the rules of each.
- **A router that is not listed has no platform**, and a command, commit or confirm for it
  is refused (`unknown-platform`). Holddown does not guess: the wrong platform would read a
  diff with the wrong classifier. Reads are still forwarded. `env` is `production` when it
  is left out.
- **The platform comes from the policy file**, also where an inventory gives the
  environment and the management interfaces.
- **Policies of this kind for one server share their records** of unconfirmed commits, dry
  runs and approval requests. A policy with `upstream.adapter` keeps its own, as before.
- A policy with `upstream.adapter` can also give single routers another of the server's
  platforms, with the same `{platform: ...}` entry; every other router has the adapter's.

Routers behind two different servers still need two proxies. [`lab/mixed/`](lab/mixed/README.md)
has a policy of this kind and what it did on a Junos and an IOS XE router.

## Inventory: device facts from a source of truth

Two facts decide how a change is judged and are not in the change itself: whether the router
is production, and which of its interfaces carry management access. By default the first
comes from the `devices` list of the policy file and the second is each adapter's assumption
(`fxp0`, `mgmt0`, the lab's `Ethernet0/0` or `GigabitEthernet1`, any `MgmtEth` port).

With an `inventory` section in the policy, Holddown reads both from a source of truth instead.
NetBox is read directly, through its REST API:

    inventory:
      source: netbox
      env_file: ~/.config/holddown/inventory.env    # NETBOX_URL=... and NETBOX_TOKEN=...
      refresh_minutes: 5

A token that starts with `nbt_` (a v2 token) is sent as `Bearer`, any other as `Token`;
`NETBOX_VERIFY_SSL=false` accepts a self-signed certificate. To go through NetBox Labs'
MCP server instead, name the command that starts it: Holddown starts it next to the
upstream, and the same `env_file` serves it.

    inventory:
      source: netbox
      command: uvx
      args: [netbox-mcp-server]
      env_file: ~/.config/holddown/inventory.env

| Source | Read through | Environment | Management interfaces |
|---|---|---|---|
| `netbox` | its REST API, or [netbox-mcp-server](https://github.com/netboxlabs/netbox-mcp-server) (read-only) with a `command` | a tag on the device, `env:production` or `env:lab` (`environment_tag_prefix` changes the prefix) | interfaces with `mgmt_only` set |
| `nautobot` | its GraphQL API | the same tag | the same flag |

Nautobot's own MCP server speaks HTTP only and is installed from a private package index, so
that source needs no `command`; its `env_file` holds `NAUTOBOT_URL` and `NAUTOBOT_TOKEN`:

    inventory:
      source: nautobot
      env_file: ~/.config/holddown/inventory.env

- **The inventory replaces the policy's `devices` list**; the two are not merged. A router the
  inventory does not know is production. So is one with no environment tag, or with two.
- **If the inventory cannot be read, every router is production** until a later read
  succeeds. Old labels are not kept: a router moved to production while the source was down
  must not stay lab. The management interfaces last read are kept, because forgetting them
  would lift a protection. The audit log records `inventory-loaded` and
  `inventory-unavailable`.
- **Named management interfaces replace the assumption** in the three Cisco adapters. On Junos
  and SR Linux they are added to `fxp0` and `mgmt0`.
- **The agent cannot reach the inventory's server.** The proxy lists and forwards the
  upstream's tools only.
- **Give it a read-only token, in a file only the proxy's user can read.** Whoever can write
  to the source of truth decides what Holddown treats as production, so the agent must not
  be able to.

## Impact analysis: what a change does to the network

Every approval request carries a **Holddown impact analysis**: a verdict and a few lines on
what the change does to the network, worked out by Holddown and not taken from the agent.
For example:

    Holddown impact analysis: Service impacting: no redundant path.
      BGP session vsrx1–vsrx2 over AMS-LON-01 (vsrx1:ge-0/0/0–vsrx2:ge-0/0/0) will flap
      (authentication-key changed on both ends). No redundant path: ams–lon lose
      connectivity while it is down.

A line that holds for several routers of the change is given once, with their names: a
metric changed on both ends of a link reads `leaf1 and spine1: IGP metric on ... changes`.

The verdict is the worst of: **No forwarding path impact**, **Traffic may shift; nothing
is cut** (an IGP metric changed, or a router drained in the IGP with OSPF's overload or
maximum metric or the IS-IS overload bit: nothing goes down, traffic may take other
paths while the IGP converges), **Disruptive, with a redundant path** (something goes down or flaps),
**Impact not determined**, **Service impacting: no redundant path**. Below it,
**Configuration touched** lists the parts of the configuration the diff changes (in `holddown
show`; the Slack message leaves it out, since the diff follows it).

How it is worked out:

1. **The router's own diff is read for its effects**: a BGP session or group goes down,
   comes up or flaps (a change to its key, peer AS, type, address family...; import and
   export policy apply without a reset), a link goes down or is readdressed, routing
   changes, management access changes, or nothing that forwards traffic changes (NTP,
   SNMP, syslog, names, descriptions). Every platform reads effects: Junos, IOS, IOS XE,
   IOS XR, EOS and SR Linux. Where a platform's diff shows a peer AS added without the
   one it replaces (IOS, SR Linux), that reads as a session that flaps, never as a new
   one. A neighbour in a VRF (a routing instance on Junos, a network instance on SR
   Linux and EOS) is read with its VRF, on every platform.
2. **The effects are placed on a topology**: a directly connected session on the link its
   neighbour's subnet is on, an iBGP or multihop session on the router whose loopback is
   its neighbour. A session in a VRF is looked for on that VRF's interfaces and loopbacks
   only.
3. **What is lost is judged by what still connects**: with the link gone, can the two
   sites (or, within one site, the two routers) still reach each other? A readdressed link
   whose far end is not readdressed in the same change set stops carrying traffic.
4. **What is up now counts.** At the dry run Holddown reads each router's BGP sessions,
   interfaces and OSPF neighbours, with the same show commands as its other checks. A
   session that is already down does not "go down" (the change is no impact on it), a
   link that is already down loses nothing more, and a path round a change counts only
   when its links are up now. The approver is shown what bears on the change, under the
   analysis:

       The network at the dry run:
         srl1: BGP up: 10.0.1.2; BGP already down: 10.0.2.2.

   (In the record, and in the answer to the agent's dry run, these are the last lines of
   the analysis and start `Now on`.)

   The BGP sessions listed are the ones the change changes and the others between the
   same two routers or over the links it changes; a session to a router it has nothing to
   do with is left out. Interfaces are listed only when one of the router's interfaces in
   the topology is down. What cannot be read is said ("not read: BGP sessions") and counts
   as up.
5. **The commit is held to it.** Just before the commit Holddown reads the same again.
   When something that was up at the dry run is down now (the other path went down in the
   meantime), the change was judged, and approved, for another network: the commit is
   refused (`state-changed`), with what changed, nothing is sent, and the change has to be
   dry-run again, which asks the approver again. What came up since does not stop it. A
   change set is compared for every member before its first commit, since a member's
   commit may take down what the next one sees. The audit log keeps `state-read` and
   `state-compared`.
6. **So is the diff.** Just before the commit Holddown also dry-runs the change again, on a
   production router. When the router's diff is no longer the one that was judged (another
   change was committed since, perhaps one approved a minute earlier from the same Slack
   channel, or somebody configured the router), the approval was for another change: the
   commit is refused (`config-changed`), nothing is sent, and the change has to be dry-run
   again, which asks the approver again. A change the router already holds is refused the
   same way. A change set is dry-run again for every member before its first commit. It
   costs one more dry run per commit; `production: recheck_diff: false` turns it off. The
   audit log keeps `diff-rechecked`.

The analysis is computed once, in the proxy, from the diff before secrets are taken out,
stored with the request and **signed with the approval**: an approval counts only for the
analysis the approver was shown. It is deterministic, and holds only keywords from the
configuration, never values.

The topology is a file the policy has to name (a relative path is read next to the policy);
a policy without one does not load, because without it a change to a session or a link
could not be judged. `holddown init` writes one with your lab routers and no links:

    topology:
      file: topology.yaml

and the file lists the routers, their sites, loopbacks and interface addresses, and the
links between them:

    devices:
      vsrx1:
        site: ams
        loopbacks: [192.0.2.1]
        interfaces:
          ge-0/0/0: [10.0.1.1/30]
      vsrx2:
        site: lon
        loopbacks: [192.0.2.2]
        interfaces:
          ge-0/0/0: [10.0.1.2/30]
    links:
      - a: vsrx1:ge-0/0/0
        b: vsrx2:ge-0/0/0
        circuit: AMS-LON-01        # optional

A router's VRFs say which of its interfaces and loopbacks are not in the default VRF;
whatever no VRF lists is in the default:

    devices:
      vsrx1:
        interfaces:
          ge-0/0/0: [10.0.1.1/30]
          ge-0/0/1: [10.0.9.1/30]
        vrfs:
          CUST:
            interfaces: [ge-0/0/1]     # a unit is in its port's VRF unless listed itself
            loopbacks: [10.255.9.1]

A BGP neighbour in CUST is then placed on CUST's interfaces and loopbacks, so two VRFs may
use the same addresses. A link is physical and carries every VRF: it is listed once, under
`links`. Holddown also reads the BGP sessions of each VRF a router has in the topology,
one show command per VRF (`show bgp summary instance CUST` on Junos, `show ip bgp vpnv4
vrf CUST summary` on IOS and IOS XE, `show bgp vrf CUST summary` on IOS XR, `show ip bgp
summary vrf CUST` on EOS; SR Linux shows every network instance at once). In what a router
shows, in `established`, in a change file and in `expected_down`, a neighbour in a VRF is
`address@VRF`: `10.0.9.2@CUST`.

Limits, so that nobody reads more into the words than is there:

- **"Another path" means a link the IGP uses, or one with an Established BGP session of
  its own.** Holddown reads each router's OSPF and IS-IS adjacencies at the dry run (`show
  ospf neighbor` and `show isis adjacency` on Junos and IOS XR, `show ip ospf neighbor` and
  `show isis neighbors` on IOS, IOS XE and EOS, the state tree on SR Linux). A link of the
  topology that neither carries is not a path round anything, and the approver is told so;
  a link the IGP has an adjacency over that the file does not list is counted, named as
  "seen by the IGP". On a router that runs no IGP, or whose adjacencies could not be read,
  every link in the file counts. A path is a path whatever VRF it is in, and that routes
  for the same destinations arrive over it is not checked. An IGP neighbour is placed by
  its system ID (a router's name in the topology) or its router ID (a loopback there).
- **An IGP adjacency that was up at the dry run and is down before the commit** asks for
  the approval again (`state-changed`), as a BGP session or an interface does.
- **A neighbour in a VRF the topology does not give its router** is "impact not
  determined", and its session is not read (except on SR Linux, which shows them all): a
  change to it is not held to anything.
- **On Junos, `show bgp summary` lists the peers of every routing instance** under their
  bare addresses, so a neighbour in a VRF is also seen there as if it were in the default.
  Where a VRF peer has the same address as a default one, the default's state may be
  read wrong.
- **An iBGP or multihop session that flaps while its routers still reach each other** is
  judged by the routes it brings. At the dry run Holddown reads the prefixes the router
  has received from that neighbour and from each of its other Established neighbours in
  the same VRF (`show route receive-protocol bgp` on Junos, `show ip bgp neighbors ADDR
  routes` on IOS, IOS XE and EOS, `show bgp neighbor ADDR routes` on IOS XR,
  `received-routes` on SR Linux); at most 16 neighbours and 2000 prefixes each. How many
  each neighbour sent is read first, from the BGP summary: where one sent more than 2000
  (a full table), no routes are fetched, and the approver is shown the counts with
  "impact not determined". Every
  prefix also sent by a session that stays up: "disruptive, with a redundant path". Some
  sent over this one alone: "service impacting", with the prefixes named, though a less
  specific route (a default) may still cover them. Where they cannot be read: "impact not
  determined".
- **A whole BGP group is judged by its members**, read from the router at the dry run
  (`show bgp group NAME` on Junos, `show ip bgp peer-group NAME` on IOS, IOS XE and EOS,
  `show running-config router bgp` on IOS XR, the state tree on SR Linux); BGP as a whole
  by every session the router showed in that VRF. Sessions the change takes down together
  are judged together: a link that is a path only by one of them is no path round another.
  Where the members cannot be read, the group is "impact not determined".
- **Static routes, the IGP and routing policy** are placed where the diff allows. A static
  route added towards a next hop on a link of the topology has no impact; one removed has
  none where the router was not using it (its route to the prefix, read at the dry run,
  goes another way) and is "impact not determined" where it was. An interface taken out of
  the IGP, made passive, or given other authentication, area or network type is judged as
  that link going down; a metric changed, or the whole router drained (the overload or
  maximum metric), is "traffic may shift; nothing is cut"; the IGP removed as a whole takes every adjacency the router
  showed. A routing policy, prefix list or route map that nothing in the running
  configuration uses has no impact, nor has one the change brings in new. One that
  something uses is "impact not determined", bounded: each BGP neighbour it reaches
  (directly, through a peer group, or through a route map or policy that refers to it),
  in which direction, and which of the prefixes received from or sent to that neighbour
  it can touch: for a prefix list or prefix set, those within the entries the change
  touches; for a policy's own terms, every prefix through it. The prefixes are read at
  the dry run (counted first; not past 2000 a neighbour). What the policy then does to
  them, and what it refuses today, are not worked out. IGP settings that are not on
  one interface (reference bandwidth, an area as a whole) stay "impact not determined".
- **A router or link missing from the topology** is "impact not determined", not "no
  impact": keep the file up to date with the network. An interface missing from it is
  judged by its IGP adjacency where it has one (the link is "seen by the IGP"), has no
  impact where it is down now, and is said to be an edge port, whose hosts or customers
  are not in the topology, where it is up with no adjacency.

### The topology from NetBox or Nautobot

With an `inventory` section, the topology can be read from the same source of truth, each
time the inventory is read:

    topology:
      source: inventory
      file: topology.yaml     # optional: what the source of truth does not hold

What is read:
- **Sites:** each device's site (its location on Nautobot).
- **Links:** an interface's cable to another device's interface, followed through a
  circuit where the cable ends on one, and named by the circuit's ID.
- **Addresses:** each interface's addresses from IPAM. One with the `loopback` role, or on
  an interface named like a loopback, is a loopback.
- **VRFs:** an interface's own VRF. An address's VRF in IPAM is not used: it is often an
  address space kept for bookkeeping, not a VRF on the router.

Management interfaces (`mgmt_only`) are left out. A loopback that two devices share in one
VRF (lab pairs that reuse addresses) cannot tell them apart, so it is left out for both.
From the file, a device the source of truth does not have, and links between devices it
does not link, are added.

Until the first read, the topology is what the file holds, or nothing. A read that fails
keeps the topology last read (`topology-unavailable` in the audit log); a missing link
makes the analysis "impact not determined", never "no impact". `topology-loaded` logs how
many routers and links each read found.

### Policy rules on the analysis

The analysis can decide what a production change meets, as findings of its own:

- **`no_redundant_path`**: the verdict is "Service impacting: no redundant path".
- **`impact_unknown`**: the verdict is "Impact not determined".
- **`impact_undeclared`**: a line of the analysis that says something is lost, or cannot
  be told, names routers, circuits or addresses of which the agent's `affected` mentions
  none. An agent is shown the analysis in the answer to its dry run, so it can name them.

Each can be given one action under `production`:

    production:
      impact:
        no_redundant_path: four_eyes
        impact_unknown: approve
        impact_undeclared: deny

- **`approve`**: a human approval, even for a change whose findings are all in
  `allow_findings`.
- **`four_eyes`**: an approval by someone other than the person the agent works for, for
  this request, whether or not `approvals: four_eyes` is on. The proxy then has to be
  started with `--user NAME`.
- **`deny`**: refused. Refused for `impact_undeclared` alone, the agent is told to dry-run
  again with an `affected` that names what Holddown found.

A finding with no action changes nothing. The same rules hold a change set, judged on the
analysis of the whole set. The findings are listed with the change's own in the approval
request and the audit log.

### The analysis in a model's words (optional)

The lines of the analysis are exact and, for a change that touches many links, long. A
policy can ask for a language model to say the same in two to four sentences for the
approver:

    impact_summary:
      model: claude-opus-5-5          # the default
      # key_file: ~/.config/holddown/anthropic_key
      # api: http://127.0.0.1:8080/   # another server that speaks Anthropic's Messages API
      # effort: low
      # timeout_seconds: 20

It needs the `summary` extra (`pip install 'holddown[summary]'`) and is off without the
section. `impact_summary: true` takes the defaults. The key is the one in `key_file`, or
what the `anthropic` package finds by itself (`ANTHROPIC_API_KEY` in the proxy's
environment, or a sign-in made with `ant auth login`). With `api`, requests go to that
address instead: an https one, or an http one on this host, such as a proxy that holds the
key or a model that runs locally; give such a server's own model name as `model`, and
`effort: ""` if it has no such setting.

With a summary, the approver is shown it in place of Holddown's lines, under Holddown's
own verdict:

    Holddown impact analysis: Traffic may shift; nothing is cut.
      │ This change enables ethernet-1/1 on leaf1, its uplink to spine1 (one of its two),
      │ which is currently down at both ends. It also changes the IGP metric on that link
      │ on both leaf1 and spine1. Traffic may move to other paths while the IGP
      │ converges, but nothing is cut.

The verdict on the first line is Holddown's, not the model's. The message does not say
that a model wrote the text below it: with `impact_summary` in the policy, that is how
every analysis is shown. The request's record names the model (`impact_summary.model`)
and keeps the lines the summary was written from (`impact.lines`), which are still what
is signed; without a summary they are what is shown.

What holds for it:

- **It is written once**, when the approval request is made, and kept with the request:
  `holddown show`, `holddown approve` and the Slack message show the same words.
- **The model is sent what Holddown worked out, and not the diff**: the verdict and lines
  of the analysis, the change's findings, the effects Holddown read out of the diff (a
  kind such as `link.down` or `igp.link`, a target and the keyword that changed), the
  typed values in it (for a known setting such as a metric, a local preference, a peer
  AS or an MTU: a number, an address or a fixed word such as `enable`, with the
  interface or neighbour it is on; for OSPF, IS-IS and BGP alike, never free text, and
  nothing from a line that holds a description or comment), and the routers of the change with their sites and links from the topology,
  so that it can say "leaf1's uplink to spine1, one of its two". The diff itself, and
  the agent's reason, summary and `affected`, are not sent: a description or comment the
  agent wrote never reaches the model. The policy file names where the rest goes; with
  Anthropic's API, those names, addresses and links leave your network.
- **It decides nothing.** The verdict, the findings and the policy's rules are worked out
  before the model is asked. Its words are not part of what an approver signs, and they
  are never sent to the agent.
- **It is checked before it is shown**: plain text of at most 900 characters, with no
  link and no IP address or prefix that the model was not sent. What fails is
  dropped.
- **No summary is not an error.** If the model cannot be reached, takes longer than
  `timeout_seconds`, declines or fails the check, the request is made without one and
  `impact-summary` in the audit log says why. With the default model on Anthropic's API, a
  request the model declines is retried by the API on another model (`fallbacks`).
- The request for approval waits for the model, for at most `timeout_seconds`.

The model can leave something out or put it wrongly, and the approver then sees only its
words and the verdict. Turn this on where that trade is acceptable; the diff below the
analysis is always shown as it is.

## Reference deployment: agent separate from the Holddown bastion

Run on the same machine as the agent, Holddown is advisory: the agent's shell runs as the same
user, so it can read the device credentials and reach the routers directly. The model to
deploy puts the AI agent and Holddown on different machines:

    engineer's laptop                 bastion (jump host)                        network
    AI agent (any MCP client) --SSH--> holddown proxy --> junos-mcp-server --NETCONF--> routers
    no device credentials              OS user `holddown` owns the device
    no route to the routers            credentials, policy, allowed_signers, state

- **Only the bastion reaches the routers.** Laptops can SSH to the bastion and nothing else.
- **Only the `holddown` user holds device credentials.** They never leave the bastion.
- **The agent starts the proxy over SSH.** Each engineer has an agent key that the bastion
  restricts to that one command, so it gives no shell and no forwarding.
- **Approvals stay with a person.** The engineer logs in to the bastion with their own account
  and runs `holddown approve`, signing with their approval key (previous section).
- **The policy does not change.** `policy.yaml` is the same on a laptop and on a bastion; only
  its location and the MCP client entry differ.

What remains the engineer's responsibility is their own access: an agent on the laptop runs as
the engineer and could use their bastion login or a loaded ssh-agent. A hardware-backed login
key, or running the agent in a container with no keys and no route except the bastion, closes
that.

### Bastion install

On the bastion, from a checkout of this repository:

    sudo deploy/install-bastion.sh

It needs OpenSSH and Python 3 with `venv` (on Debian and Ubuntu: `apt install python3-venv`),
and stops with a message when one is missing.

It creates the `holddown` and `holddown-slack` users and the `holddown-approvers` group and
lays the files out as:

| Path | What | Who can change it |
|---|---|---|
| `/opt/holddown/venv` | the program | root |
| `/usr/local/bin/holddown` | wrapper that selects the shared policy and state | root |
| `/etc/holddown/policy.yaml` | policy | root |
| `/etc/holddown/<name>.yaml`, `/usr/local/bin/holddown-<name>` | policy and command for a further server | root |
| `/etc/holddown/allowed_signers` | approvers' signing keys | root |
| `/etc/holddown/slack_approver_key`, `slack_bot_token`, `slack_app_token` | the Slack service's signing key and tokens (mode 600) | `holddown-slack` |
| `/var/lib/holddown` | approvals, audit log, upstream log, unconfirmed commits (`pending/`), the proxy's own record of dry runs and approval requests (`plans/`, `requests/`) | `holddown`, and approvers for approvals and the audit log |

Running it again upgrades the program and leaves the policy, signers and state alone.

It also schedules `holddown sweep` once a minute, as the `holddown` user, with a systemd
timer (`holddown-sweep.timer`). When the timer of an unconfirmed commit has run out, a
proxy asks the router at an agent's next call whether it rolled back; the sweep asks when
no agent is connected. It starts an upstream server only when there is a router to look
at, writes what it finds to the audit log, tells whoever the policy's `notify` section
names, and exits with an error when a change was not rolled back, so that
`systemctl --failed` shows it. Without systemd the installer says so: run
`/usr/local/bin/holddown-sweep-all` from cron instead. Then:

1. **Upstream server.** Install junos-mcp-server under the `holddown` user (apply
   `patches/` if the routers run Junos 20.4), with its device list and a router login key
   readable only by that user. Point `upstream` in `/etc/holddown/policy.yaml` at it and list
   the lab routers under `devices`.
2. **Router login.** Give the routers a login for that key. Holddown denies `system login`
   changes on production routers, so this is done by hand.
3. **Agents.** Each agent machine has one key per proxy, and the bastion ties that key to the
   proxy command. See [Agent machine](#agent-machine) below; on the bastion it comes down to

       sudo deploy/add-agent.sh alice-laptop-junos holddown-junos 'ssh-ed25519 AAAA...' alice

   which adds this line to `~holddown/.ssh/authorized_keys`:

       restrict,command="/usr/local/bin/holddown-junos proxy --user alice" ssh-ed25519 AAAA... alice-laptop-junos

   The last argument is whose agent it is; see
   [Requester and approver as two people](#requester-and-approver-as-two-people).

   Every proxy has a command of its own for this, `holddown-<name>`: the first policy's is
   named after its adapter (`holddown-junos`) and is the same program as plain `holddown`,
   which people use for `pending`, `approve` and `log`.

   `add-agent.sh -l` lists the keys and what each may start; `-r LABEL` removes one.

   A proxy guards one server. For a second one (another vendor), write its policy as
   `/etc/holddown/<name>.yaml` and run the installer again: it adds the command
   `holddown-<name>`. Tie a second agent key to `holddown-<name> proxy` and give the MCP
   client a second entry that uses that key. Signers and state are shared, so approvers use
   plain `holddown pending` and `holddown approve` for every server.
4. **Approvers.** Add each approver's own bastion account to `holddown-approvers`
   (`usermod -aG holddown-approvers alice`) and register their signing key
   (`sudo holddown allow-signer alice /path/to/holddown_approver.pub`). They then run
   `holddown pending`, `approve`, `deny` and `log` from their own account.
5. **Slack on the bastion** (optional). The installer also sets up `holddown slack` as a
   service, `holddown-slack.service`, under a user of its own, `holddown-slack`: it holds the
   Slack signing key and tokens, and nothing of the proxy's, so neither user can act as the
   other. It is in `holddown-approvers`, to write answers and the audit log. The installer
   makes its signing key (`/etc/holddown/slack_approver_key`), allows it to sign as `slack`
   in `/etc/holddown/allowed_signers`, and leaves an empty `slack_bot_token` and
   `slack_app_token` in `/etc/holddown`, owned by that user with mode 600. To start it:
   1. create the Slack app and copy the two tokens into those files
      ([docs/slack.md](docs/slack.md), steps 1 to 3);
   2. add the `approvals: slack:` section to `/etc/holddown/policy.yaml` (channel and
      approvers; the file names are the defaults) and to every further
      `/etc/holddown/<name>.yaml`, since each proxy checks Slack answers with its own policy;
   3. run the installer again. It runs `holddown slack --check` as `holddown-slack`, which
      posts one test message, and starts the service only when every step passes; when one
      fails, it prints what to fix. After that, running it again restarts the service on
      the upgraded program.

   `journalctl -u holddown-slack` shows what the service does. The unit restarts it on
   failure and gives it no write access outside `/var/lib/holddown`.

### Agent machine

The machine the agent runs on can be a laptop, a VM or a container. It needs an SSH client and
a route to the bastion's SSH port, and nothing else: no Holddown, no router credentials and no
route to the routers. As the user the agent runs as, from a checkout of this repository (or
with only the script copied over):

    deploy/setup-agent.sh bastion.example.net junos ios iosxe

Each name is one proxy on the bastion (the command `holddown-<name>` there; the installer
prints the names it has) and becomes one entry of that name in the MCP client configuration.
The script

1. shows the bastion's host key for you to compare, and records it (the MCP client starts
   `ssh` with nobody to answer a question, so an unknown host key would make it fail);
2. creates one key per name, `~/.ssh/holddown_agent_<name>`, without a passphrase;
3. writes `.mcp.json` in the current folder, or prints the entries if one exists;
4. prints the `add-agent.sh` commands for the bastion's administrator.

Nothing works until the administrator has run those commands: the agent machine cannot give
itself access. A key that is not tied to a proxy on the bastion opens nothing there, and one
that is opens only that proxy: no shell, no port forwarding, no other command.

In a container, run the script in the image or mount its results: the keys, `known_hosts` and
the MCP configuration.

## Limits

**Status: proof of concept.** Do not rely on it for a production network yet. Whoever puts it
in front of a production network is responsible for validating it there first, with their own
tests. Open work is in [TODO.md](TODO.md). Not affiliated with Juniper Networks, Nokia, Cisco
or Arista.

- **Advisory on a single machine.** The agent's shell can still reach the routers, the device
  credentials and the policy file. See the reference deployment above.
- **Seven adapters.** Junos through junos-mcp-server or multivendor-netconf-mcp; SR Linux and
  Cisco IOS through Holddown's own two servers; IOS XE, IOS XR and Arista EOS through
  multivendor-netconf-mcp. Any other server needs an adapter.
- **With the `ios` adapter the dry run is not the router's.** The change list is worked out by
  the lab server, the router does not check the syntax until the commit, and what the router
  then changed is not compared with the dry run. The `iosxe` and `iosxr` adapters do not
  have this limit.
- **With the `iosxe` adapter the rollback of some changes is the lab server's, not the
  router's.** On IOS XE 17.13 the router leaves an unconfirmed BGP change in place when its
  timer runs out, so the lab server restores the earlier configuration itself (see
  `lab/cml-iosxe/README.md`). That depends on the machine running it staying up.
- **One upstream per proxy.** A proxy guards one server; run one proxy per vendor.
- **The rules are simple.** Changes are classified by a short list of patterns; the list of
  changes treated as a lockout is long (management interfaces, logins, management servers,
  every packet filter, VRFs) but is not every way to lose management access: a route towards
  the management network only needs approval. Before a confirm the proxy checks the BGP sessions
  and nothing else; for any other kind of change, any `show` command by the agent satisfies
  the check.
- **Redaction knows the secrets it has a pattern for.** A secret in a statement or a show
  command that `holddown/redact.py` does not know reaches the agent; addresses, names and
  topology always do. Now and then it replaces a word that is not a secret: the word after
  "password" in a line of prose, the text of an XML element named `key`. The patterns were written from the
  configuration syntax of each platform and run against made-up values in the tests.
- **On Junos, anybody's commit confirms Holddown's change.** A commit by an engineer while a
  change waits for its confirm makes it permanent, whatever Holddown's checks would have
  said. Neither Holddown nor the server can stop it ([junos-netconf](docs/junos-netconf.md)).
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
- **State is per person, on one machine.** Unconfirmed commits are kept on disk and hold
  across agent connections and engineers (`holddown pending` lists them). Dry-run plans and
  approval requests are kept on disk per person: after a dropped connection the agent
  retries the commit with the dry run and the approval it had. Nothing is shared between
  two bastions.
- **Junos 20.4 needs a patch.** junos-mcp-server cannot detect a pending commit confirmed
  there, so `confirm_commit` fails without `patches/`.

What Holddown is meant to stop, what it relies on and where it falls short is set out in
[THREAT_MODEL.md](THREAT_MODEL.md). Reports of ways around the rules are welcome: see
[SECURITY.md](SECURITY.md).

## Development

    uv venv && uv pip install -e . --group dev
    .venv/bin/ruff check .
    .venv/bin/python -m pytest -q

The signing tests create throwaway SSH keys, so they need `ssh-keygen` (OpenSSH 8.2 or later).
CI runs the linter and the tests on every push and pull request.

The tests need no router: the proxy tests run against a stand-in upstream that replays each
adapter's replies.

To compare an agent with and without Holddown on Junos, copy `.mcp.direct.example.json` to
`.mcp.direct.json`, fill in the paths, and start the client with that file instead of
`.mcp.json`. The labs under `lab/` ship both configurations.

### Releases

Versions follow [Semantic Versioning](https://semver.org) and are cut by
[release-please](https://github.com/googleapis/release-please) from
[Conventional Commit](https://www.conventionalcommits.org) messages on `main`:

| Commit message starts with | Effect on the next version |
|---|---|
| `fix:` | patch (0.1.0 to 0.1.1) |
| `feat:` | minor (0.1.0 to 0.2.0) |
| `feat!:` or a `BREAKING CHANGE:` footer | minor while the version is below 1.0, major after |
| `docs:`, `chore:`, `ci:`, `test:`, `refactor:` | none |

release-please keeps a release pull request open with the next version and the changelog.
It opens it with the repository secret `RELEASE_PLEASE_TOKEN` (a maintainer's fine-grained
token for this repository: Contents and Pull requests, read and write), so that CI starts on
it by itself.
Merging it updates the version in `pyproject.toml`, tags it and creates the GitHub release.
