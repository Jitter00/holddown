# Notifications

The audit log records everything, and nobody reads it while it happens. With a `notify`
section in the policy, a person is told when it matters. The rule for changes: **once a
commit was sent to a router, it ends confirmed or a person is told.**

    notify:
      webhook: https://hooks.example.com/...        # gets {"text": "..."} as JSON
      command: [/usr/local/bin/holddown-notify]     # gets the event as JSON on stdin
      events: [break-glass, approval-requested]     # on top of the changes that failed

These are always sent, whatever `events` lists:

| Event | When |
|---|---|
| `change-failed` | a commit was refused by the router; or a change was not confirmed and is off the router again. It says why: nobody confirmed it, a check did not pass, the confirm failed |
| `router-unreachable` | Holddown cannot reach a router while its change is not confirmed: when the checks are due, at the confirm, or after a commit that ended in an error. Sent at once, once per change; how it ended follows |
| `commit-differs` | what a commit changed is not what its dry run showed |
| `not-rolled-back` | an unconfirmed change was still on the router after its timer, or Holddown could not tell |
| `change-set-split` | some routers of a change set were confirmed and one could not be |
| `change-set-stopped` | the commit of a change set failed part of the way; what was committed rolls back |
| `rolled-back-early` | the checks did not pass in the time they had, and Holddown rolled the change back |
| `source-write-failed` | a change is confirmed or approved, and what it writes to NetBox or Nautobot could not be written |
| `reservation-kept` | a reservation in NetBox or Nautobot was not used or given back as a whole, and a person has to look at it |

These are sent when `events` lists them. Without `events`, `break-glass` is:

| Event | When |
|---|---|
| `break-glass` | a requester approved their own agent's change alone, and it was committed |
| `approval-requested` | a change waits for `holddown approve` (not sent unless listed) |
| `approval-given`, `approval-denied` | a request was answered, with `holddown approve` or in Slack (not sent unless listed) |

A change is told of once: where one of the specific events said that it rolls back,
`change-failed` does not follow, and a change set is told of as a whole. If it then does not
roll back, `not-rolled-back` says so. A call that Holddown refused before it reached the
router, a dry run that failed, and a confirm that worked at a second try are not told.

**A commit that ended in an error** may be on the router all the same: the connection can
drop after the router took it. Unless the server's reply says that nothing was changed,
Holddown keeps such a commit on record, lets nothing else be committed on the router, and
looks at it when the timer would have run out. It does not look earlier, since a dry run
can confirm a pending commit (`commit check` on Junos).

**If the proxy is gone** when the timer runs out, `holddown sweep` looks and tells. The
bastion installer runs it every minute; elsewhere, run it from cron or a systemd timer.
A policy without a `notify` section tells nobody: `holddown proxy` says so on stderr and in
the audit log (`notify-missing`) when it starts.

Give a webhook, a command, or both. The webhook body is one `text` field, which Slack,
Mattermost and Google Chat incoming webhooks take. The command is run without a shell, as
the user the proxy runs as, and is the way to anything else: mail, a pager, a ticket. A
message names the router, the change's short hash and who the agent works for. One about a
change that failed ends with the approval request it was committed with, who approved it
and the agent's reason, so that it can be traced to what was approved. It carries no
configuration and no diff.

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
