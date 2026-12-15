# Approvals in Slack: a quick start

From nothing to approving an agent's change with a button in Slack, in about fifteen
minutes. It uses the SR Linux lab, so you can see it work before you point it at your own
routers. What the service does and what a Slack approval proves is in the README,
[Approving in Slack](approvals.md#approving-in-slack).

You need:

- Holddown with the Slack extra, from the repository root: `uv tool install '.[slack]'`
- the SR Linux lab running (README, [Try it in a lab](../README.md#try-it-in-a-lab))
- a Slack workspace where you may install an app, and a channel for the requests

Run every command from the repository root.

## 1. Create the Slack app

At [api.slack.com/apps](https://api.slack.com/apps): **Create New App**, **From a
manifest**, pick the workspace, and paste:

```yaml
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
```

`chat:write` is the one scope the bot needs: it posts the requests and changes them when
they end. Socket Mode means the service connects out to Slack, so nothing has to reach
your host from the internet.

## 2. Get the two tokens

Each goes in its own file that only you can read. The lab's Slack policy looks for them in
`~/.config/holddown`.

1. **The bot token** (`xoxb-…`): **Install App** (or OAuth & Permissions), install it to the
   workspace, and copy the Bot User OAuth Token.
2. **The app-level token** (`xapp-…`): **Basic Information**, **App-Level Tokens**,
   **Generate Token and Scopes**, any name, scope `connections:write`.

Write them without echoing them into your shell history, for example with an editor:

    mkdir -p ~/.config/holddown
    (umask 077; touch ~/.config/holddown/slack_bot_token ~/.config/holddown/slack_app_token)
    $EDITOR ~/.config/holddown/slack_bot_token      # paste the xoxb- token
    $EDITOR ~/.config/holddown/slack_app_token      # paste the xapp- token

The tokens can come from the environment instead (`HOLDDOWN_SLACK_BOT_TOKEN`,
`HOLDDOWN_SLACK_APP_TOKEN`), or from a proxy that holds them; see the README.

## 3. The channel and the people

- **Invite the bot** to the channel: type `/invite @Holddown` there.
- **The channel's id**: open the channel's details (click its name); the id is at the
  bottom and starts with `C`.
- **Each approver's member id**: their profile, the **⋮** menu, **Copy member ID** (starts
  with `U`). Members are listed by id because a display name can be changed by its owner.

## 4. The service's signing key

The service signs each answer given in Slack, in the approver's name, with a key of its
own. The proxy takes those answers only from that key:

    export HOLDDOWN_POLICY=$PWD/lab/srlinux/policy.slack.yaml
    ssh-keygen -t ed25519 -N "" -C holddown-slack -f ~/.config/holddown/slack_approver_key
    holddown allow-signer slack ~/.config/holddown/slack_approver_key.pub

`allow-signer` adds it to the approvers' list the policy uses, and prints which file that
is: `~/.config/holddown/allowed_signers`, unless the lab folder has an `allowed_signers` of
its own. `slack` is the service's name there; it may not be the name of an approver. Keep
`HOLDDOWN_POLICY` set in this terminal for the steps below.

## 5. The policy

Open `lab/srlinux/policy.slack.yaml`, which is the lab's policy with a Slack section, and
put in the channel id and your member id with your name:

```yaml
approvals:
  ttl_minutes: 15
  slack:
    channel: C0123ABCD
    approvers:
      U0123ABCD: alice
```

Use the name you approve as in `allowed_signers` if you also approve from a terminal: with
`four_eyes` it is compared with the name of the person the agent works for.

## 6. Check it

    holddown slack --check

It goes through the setup one step at a time and ends by posting a test message to the
channel, which names the approvers as Slack sees them:

```
ok    the policy has an approvals: slack: section
ok    slack_sdk is installed
ok    1 approver(s): alice (U0123ABCD)
ok    the service's signing key: /home/alice/.config/holddown/slack_approver_key
ok    only its owner can read the signing key
ok    allowed_signers lets it sign as 'slack'
ok    the approvals and the audit log can be written: /home/alice/.local/state/holddown
ok    the bot token: bot holddown in your-workspace
ok    the app-level token opens a Socket Mode connection
ok    a test message was posted to C0123ABCD: check the names it shows
```

A step that fails says why, and what to do; see [When something fails](#when-something-fails).
It exits with 1 when a step failed.

## 7. Run it and approve a change

Start the service in that terminal and leave it running:

    holddown slack

In another terminal, start an agent through the proxy with the Slack policy:

    claude --mcp-config lab/srlinux/mcp.slack.json --strict-mcp-config

and ask it:

> Disable the BGP neighbour on srl1.

srl1 is production and a BGP change needs approval, so the agent's commit is refused and
a request appears in the channel within a few seconds: the agent's reason, what the change
could affect, Holddown's impact analysis and the diff, with **Approve** and **Deny**.
Approve it. The agent commits under a rollback timer, checks, and confirms; the message
says who approved it.

Answer only as a listed member: anybody else who presses a button is told they are not an
approver. `holddown pending` and `holddown approve` work as before; whichever answer comes
first counts.

To put the session back afterwards, ask the agent to enable the neighbour again, which
needs one more approval.

## When something fails

| What `--check` or the service says | What to do |
|---|---|
| `no Slack token: set HOLDDOWN_SLACK_BOT_TOKEN or write it to …` | The token file is missing or unreadable at that path |
| `invalid_auth` | The token is wrong or from another app: copy it again |
| `not_allowed_token_type` | The two tokens are swapped: the bot token starts `xoxb-`, the app-level token `xapp-` |
| `missing_scope` | The bot lacks `chat:write`, or the app-level token `connections:write`; reinstall the app after adding a scope |
| `account_inactive`, `token_revoked` | The app was uninstalled or the token revoked: reinstall, copy the new token |
| The app-level token step fails | Also check that Socket Mode is on (Socket Mode in the app's settings) |
| `channel_not_found` | The channel id is wrong, or the channel is private and the bot was not invited |
| `not_in_channel` | `/invite @Holddown` in the channel |
| `allowed_signers lets it sign as 'slack'` fails | Run the `holddown allow-signer` command it prints; the file it names is the one the policy uses |
| `only its owner can read the signing key` fails | `chmod 600` the key |
| The test message names the wrong people | A member id in `approvers` is wrong |
| A request never appears | Is `holddown slack` running? `holddown pending` shows whether a request was made at all. The service and the proxy must share the state folder: the same user, and the same `HOLDDOWN_STATE` if you set one |
| A press says you are not an approver | Your member id is not under `approvers` |

## How to run it

Whoever can read the service's signing key, or its tokens, can approve as any listed
approver: the proxy takes what that key signs. So the question is which user runs it,
next to the user the agent runs as.

| Where | How | For |
|---|---|---|
| Your own machine, in a terminal | `holddown slack`, as above; Ctrl-C stops it | Trying it, on a lab. Not a real control: the agent runs as you, so its shell can read the key and the tokens in `~/.config/holddown` and approve its own changes |
| Your own machine, as a user service | the unit below, `systemctl --user` | The same, without a terminal held open, restarted when it fails. Still the agent's user: no safer |
| A bastion | `holddown-slack.service`, set up by `deploy/install-bastion.sh` under a user of its own ([Slack on the bastion](deployment.md#bastion-install)) | Real approvals. The agent reaches the bastion only through its proxy command, and the key and tokens are readable only by `holddown-slack` |

For real approvals, run it on the bastion, or anywhere the agent has no shell as the
service's user.

A user unit, `~/.config/systemd/user/holddown-slack.service`:

```ini
[Unit]
Description=Holddown: approval requests in Slack (lab)

[Service]
Environment=HOLDDOWN_POLICY=%h/holddown/lab/srlinux/policy.slack.yaml
ExecStart=%h/.local/bin/holddown slack
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
```

with the path to your checkout in `HOLDDOWN_POLICY`, then
`systemctl --user enable --now holddown-slack` and `journalctl --user -u holddown-slack`.

## Your own routers

The same section goes into your own policy (`holddown init` writes one with the section
commented out). On a bastion, `deploy/install-bastion.sh` sets the service up for you; see
[How to run it](#how-to-run-it). The requests, diffs included, are sent to Slack;
`THREAT_MODEL.md` has the detail.
