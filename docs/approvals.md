# Approvals

Approvals are signed with the approver's SSH key, so writing an approval file by hand is not
enough to approve a change. Use a key that exists only for this. Once per approver:

1. Create the key, with a passphrase:

       ssh-keygen -t ed25519 -f ~/.ssh/holddown_approver -C "holddown approvals"

2. Do not add its public key to any `authorized_keys`. A key that cannot log in anywhere
   exposes nothing else if it leaks or is forwarded.
3. Register it as an allowed signer:

       holddown allow-signer <name> ~/.ssh/holddown_approver.pub

Which `allowed_signers` file a policy uses: the one it names in `approvals.allowed_signers`,
else one in the policy file's own folder, else, for a
[network](deployment.md#more-than-one-network), the one in the folder above `networks/`, else the
common `~/.config/holddown/allowed_signers`.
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

An agent can have `approvals.max_open` requests waiting for an answer at a time (5 by
default, 1 to 100). Past that a commit that needs an approval is refused without a new
request (`too-many-requests`) until one of them is answered or lapses. A change set is one
request, however many routers it has. The count is per person's agent and per policy.

`holddown show`, `pending`, `approve` and `deny` print the diff and the agent's text with
every character that is not printable shown as its code (`\x1b`, `\r`, `\u202e`), and say
so under the diff. An escape sequence in a diff can therefore not hide or rewrite a line on
the approver's screen. What is signed is the diff as it was recorded.

**How the agent learns of the answer.** The refusal names a tool of Holddown's own,
`holddown_wait_for_approval`, which the agent calls with the request id. It returns as
soon as the request is approved or denied, or has lapsed, and after
`approvals.wait_seconds` (50 by default, below what most clients give a tool call) when
nobody has answered: the agent then calls it again. It only tells what is on file for a
request of the agent's own connection. Whether an approval counts is decided at the
retry, as before, and the tool commits nothing. An agent that is not kept running can be
started by a program instead: the notices `approval-given` and `approval-denied` (see
[Notifications](notifications.md#notifications)) are sent by `holddown approve` and by the Slack service
when a request is answered.

## Requester and approver as two people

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

## Approving in Slack

`holddown approve` wants the approver at a terminal on the host that holds the approvals.
For approvers who are not, `holddown slack` shows each request in a Slack channel, with
what `holddown show` prints and two buttons, and takes the answer there. To set it up for
the first time, step by step on the SR Linux lab, follow [docs/slack.md](slack.md).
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
