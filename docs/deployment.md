# Reference deployment: agent separate from the Holddown bastion

Run on the same machine as the agent, Holddown is advisory: the agent's shell runs as the same
user, so it can read the device credentials and reach the routers directly. The model to
deploy puts the AI agent and Holddown on different machines:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/deployment-dark.svg">
  <img src="img/deployment-light.svg" alt="The agent machine reaches the Holddown proxy on the bastion over SSH; the proxy sits in front of the MCP server, which holds the device logins and talks to the routers. An approver signs an answer on the bastion with their own SSH key, or presses Approve or Deny in a Slack channel, where a service on the bastion posts each request and signs the answers. The bastion reads an optional source of truth, NetBox or Nautobot, read-only." width="760">
</picture>

To set up a first network in order, follow the [quick start](bastion-quickstart.md). This page
is the reference.

- **Only the bastion reaches the routers.** Laptops can SSH to the bastion and nothing else.
- **Only the `holddown` user holds device credentials.** They never leave the bastion.
- **The agent starts the proxy over SSH.** Each engineer has an agent key that the bastion
  restricts to that one command, so it gives no shell and no forwarding.
- **Approvals stay with a person.** The engineer logs in to the bastion with their own account
  and runs `holddown approve`, signing with their approval key ([Approvals](approvals.md)). Or they
  answer in Slack: a service on the bastion, under a user of its own, posts each request to
  one channel and signs the answers of the people the policy lists
  ([Approving in Slack](approvals.md#approving-in-slack)). It connects out to Slack, so nothing has to
  reach the bastion from the internet.
- **The policy does not change.** `policy.yaml` is the same on a laptop and on a bastion; only
  its location and the MCP client entry differ.

What remains the engineer's responsibility is their own access: an agent on the laptop runs as
the engineer and could use their bastion login or a loaded ssh-agent. A hardware-backed login
key, or running the agent in a container with no keys and no route except the bastion, closes
that.

## Adopting it in steps

Nothing says an agent has to be given every kind of change on the first day. The policy
can start narrow and be widened as the audit log shows how the agent behaves:

1. **Read-only.** List the commit and the confirm tool, and Holddown's own change set
   tools, under `tools: hidden`. The agent can then only run `show` commands, and a call
   to any of those tools is refused (`hidden-tool`). With junos-mcp-server's names (each
   platform's page under [platforms](platforms/README.md) has its own):

       tools:
         hidden: [execute_junos_pfe_command, render_and_apply_j2_template,
                  load_and_commit_config, confirm_commit, holddown_change_set,
                  holddown_commit_change_set, holddown_confirm_change_set]

   `holddown log` shows what the agent asked for, and what it tried.
2. **Low-impact changes, without an approval.** Take those tools out of `hidden` again.
   With `allow_findings: [description]`, which is what `holddown init` writes, an
   interface description goes through after a dry run, under a rollback timer, and
   every other change waits for a person.
3. **Bigger changes, each one approved.** Keep the allowlist short and let people approve
   the rest. `reason: required` makes the agent say why, and a change file holds a planned
   change to the routers and the checks its change request names
   ([What the proxy enforces](enforcement.md)).
4. **A longer allowlist.** Add a kind of finding to `allow_findings` when its approvals
   have become routine, one at a time, and keep `deny_findings: [lockout]` throughout.

Each step is an edit of the policy file, which the agent cannot reach on a bastion; the
proxy reads it when it starts.

## More than one network

Each network has a folder with a policy, a topology and a device list of its own. This is
the same on a laptop, under `~/.config/holddown/`, and on a bastion, under `/etc/holddown/`:

    policy.yaml, topology.yaml, devices.json      one network without a name
    allowed_signers                               the approvers of every network
    networks/ams/policy.yaml                      the network ams
    networks/ams/topology.yaml, devices.json

To make one and to connect an agent to it (`init` finds the MCP servers itself, from
[NetBox or Nautobot](inventory.md#start-with-netbox) or from
[the network's `devices.json`](inventory.md#without-a-source-of-truth)):

    holddown init --network ams
    claude mcp add ams -- holddown proxy --network ams

- **A network's records are its own.** An unconfirmed change, a dry run or a reservation on
  `edge1` of one network says nothing about `edge1` of another. All of them are in one state
  folder, so `holddown pending`, `show`, `approve`, `deny` and `log` cover every network and
  name it. A request is judged by the policy it came from.
- **The folder decides the network,** so choosing the same file with `HOLDDOWN_POLICY` comes to
  the same. A name has small letters, digits and `-`.
- **Approvers are shared** unless a network has an `allowed_signers` in its own folder; then
  only that file counts there.
- **A network has one policy and one proxy,** whatever its vendors
  ([Routers behind more than one server](platforms/README.md#routers-behind-more-than-one-server)).
- **`holddown sweep --network ams`** looks after that network.
- **Moving a policy you have** into `networks/`: first wait until `holddown pending` shows no
  unconfirmed change and nothing to approve. Its records stay under the old name and are not
  found from the new one.

On a bastion, run `sudo holddown init --network ams` (with `--sot netbox`, also
`sudo --preserve-env=NETBOX_URL,NETBOX_TOKEN`), edit the files, and run the installer
again. It adds the command `holddown-ams` for agent keys, takes the network into the sweep, and makes `devices*.json` and `inventory.env` readable
by the `holddown` user alone. It stops when two proxies would have the same command. Where
the policy is under `/etc/holddown`, `init` ends with these steps in place of the
`claude mcp add` line, and with `deploy/setup-agent.sh` for the
[agent's machine](#agent-machine). The
Slack service reads `/etc/holddown/policy.yaml`: its channel and approvers are for every
network, and a network's policy needs the same `approvals: slack:` section to accept them.

## Bastion install

On the bastion, from a checkout of this repository:

    sudo deploy/install-bastion.sh

It needs OpenSSH and Python 3 with `venv` (on Debian and Ubuntu: `apt install python3-venv`),
and stops with a message when one is missing.

It creates the `holddown` and `holddown-slack` users and the `holddown-approvers` group and
lays the files out as:

| Path | What | Who can change it |
|---|---|---|
| `/opt/holddown/venv` | the program, with the MCP servers a network's policy starts: Holddown's own and multivendor-netconf-mcp. The commands below look there first | root |
| `/usr/local/bin/holddown` | wrapper that selects the shared policy and state | root |
| `/etc/holddown/policy.yaml` | policy | root |
| `/etc/holddown/<name>.yaml`, `/usr/local/bin/holddown-<name>` | policy and command for a further server | root |
| `/etc/holddown/networks/<name>/`, `/usr/local/bin/holddown-<name>` | the files and the command of a [further network](#more-than-one-network) | root |
| `/etc/holddown/devices.json`, `inventory.env`, also in a network's folder | router logins, and the inventory's token (mode 600) | `holddown` |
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

1. **The network.** `sudo holddown init --network NAME` writes its policy and device list
   ([More than one network](#more-than-one-network)), and the installer, run again, adds its
   command. The MCP servers it names are installed already. Only junos-mcp-server
   (`--adapter junos`) is installed by hand, under the `holddown` user: commit `4114ac3` or
   later if the routers run Junos 20.4.
2. **Router login.** Give the routers a login for an SSH key of the `holddown` user, and record
   their host keys in that user's `known_hosts`: a NETCONF router whose key is not there is
   refused. Holddown denies `system login` changes, so this is done by hand
   ([quick start](bastion-quickstart.md#3-make-the-key-for-the-routers), steps 3 to 5).
3. **Agents.** Each agent machine has one key per proxy, and the bastion ties that key to the
   proxy command. See [Agent machine](#agent-machine) below; on the bastion it comes down to

       sudo deploy/add-agent.sh alice-laptop-junos holddown-junos 'ssh-ed25519 AAAA...' alice

   which adds this line to `~holddown/.ssh/authorized_keys`:

       restrict,command="/usr/local/bin/holddown-junos proxy --user alice" ssh-ed25519 AAAA... alice-laptop-junos

   The last argument is whose agent it is; see
   [Requester and approver as two people](approvals.md#requester-and-approver-as-two-people).

   Every proxy has a command of its own for this, `holddown-<name>`: the first policy's is
   named after its adapter (`holddown-junos`) and is the same program as plain `holddown`,
   which people use for `pending`, `approve` and `log`.

   `add-agent.sh -l` lists the keys and what each may start; `-r LABEL` removes one.

   Routers of another vendor go in the same policy, also where they need a second MCP server
   ([Routers behind more than one server](platforms/README.md#routers-behind-more-than-one-server)).
   For a separate policy, write it as `/etc/holddown/<name>.yaml` and run the installer again:
   it adds the command `holddown-<name>`. Tie a second agent key to `holddown-<name> proxy` and give the MCP
   client a second entry that uses that key. Signers and state are shared, so approvers use
   plain `holddown pending` and `holddown approve` for every policy.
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
      ([docs/slack.md](slack.md), steps 1 to 3);
   2. add the `approvals: slack:` section to `/etc/holddown/policy.yaml` (channel and
      approvers; the file names are the defaults) and to every further
      `/etc/holddown/<name>.yaml`, since each proxy checks Slack answers with its own policy;
   3. run the installer again. It runs `holddown slack --check` as `holddown-slack`, which
      posts one test message, and starts the service only when every step passes; when one
      fails, it prints what to fix. After that, running it again restarts the service on
      the upgraded program.

   `journalctl -u holddown-slack` shows what the service does. The unit restarts it on
   failure and gives it no write access outside `/var/lib/holddown`.

## Management from the bastion only

The agent's machine should have no route to the routers' management ports. Where the network
cannot see to that, or as a second layer, the routers can. On Junos, with `192.0.2.10` as the
bastion and `192.0.2.20` as a machine people manage the routers from:

    set policy-options prefix-list HOLDDOWN-MGMT 192.0.2.10/32
    set policy-options prefix-list HOLDDOWN-MGMT 192.0.2.20/32
    set firewall family inet filter PROTECT-MGMT term allowed from source-prefix-list HOLDDOWN-MGMT
    set firewall family inet filter PROTECT-MGMT term allowed then accept
    set firewall family inet filter PROTECT-MGMT term block-mgmt from protocol tcp
    set firewall family inet filter PROTECT-MGMT term block-mgmt from destination-port [ 22 23 80 443 830 3221 3222 ]
    set firewall family inet filter PROTECT-MGMT term block-mgmt then count blocked-mgmt
    set firewall family inet filter PROTECT-MGMT term block-mgmt then discard
    set firewall family inet filter PROTECT-MGMT term rest then accept
    set interfaces lo0 unit 0 family inet filter input PROTECT-MGMT

On `lo0` it covered the management port as well on vSRX 20.4R3.8, where it was run on
2026-12-17 ([NetClaw on a bastion](netclaw.md#on-a-bastion)). Commit it with `commit
confirmed`, and log in again from the bastion before the second commit. It is IPv4 only, and a
router that already has a filter on `lo0` needs these terms put into that one. Holddown treats a
filter change as a lockout, so a person makes this one. It goes by source address, which a
machine on the bastion's own segment could take; keep the agent on another one.

## Agent machine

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
