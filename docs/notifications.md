# Notifications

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
