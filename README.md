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

```
Without:  AI agent ──────────────► MCP server ──► network devices

With:     AI agent ──► Holddown ──► MCP server ──► network devices
                          │
                          ├─ no direct access: only the Holddown machine (a bastion) has the logins and can reach the devices
                          ├─ dry run first, on the device's own diff
                          ├─ impact analysis: what goes down, is there another path
                          ├─ lockout protection: changes that could cut management access are refused
                          ├─ human approval, in a terminal or in Slack
                          ├─ rollback timer: the change is undone unless it is confirmed
                          ├─ network checks before the confirm: BGP, and OSPF, routes, pings and more if set
                          └─ secrets redacted, every decision logged
```

**Integrated into [NetClaw](https://github.com/automateyournetwork/netclaw):** NetClaw ships the
`holddown` skill and `scripts/integrations/holddown-enable.sh`, which puts Holddown in front of its Junos
server, on one machine or on a bastion, and checks that Holddown is what answers and that no tool
can approve ([NetClaw's guide](https://github.com/automateyournetwork/netclaw/blob/main/docs/HOLDDOWN.md)).

The agent can be any MCP client, such as Claude Code, NetClaw or Hermes. It has been run with
Claude Code and with NetClaw on OpenClaw; Hermes has not been tried yet. Taking away its direct
access needs Holddown on a separate machine: see [Deployment](#deployment).

On every router, a change goes through like this:

1. **Dry run.** The agent must first dry-run the exact change. Holddown classifies the diff
   the router reports, not what the agent says it is doing, and adds to the dry run's result
   what a commit will meet: it can go ahead, it needs an approval, or it will be refused.
2. **Approval.** Anything beyond an allowlisted kind of change (an interface description, by
   default) needs a person to approve that diff, signed with their SSH key.
3. **Rollback timer.** The commit must be a `commit confirmed`, so the router undoes it by
   itself unless it is confirmed.
4. **Check, then confirm.** The agent must look at the router before it may confirm.

The same steps as calls, for a change a person asked for through a change request (here,
draining a spine router ahead of maintenance):

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/decision-flow-dark.svg">
  <img src="docs/img/decision-flow-light.svg" alt="Sequence of calls between the agent, Holddown, the approver and the routers: dry run, approval, commit with a rollback timer, then the checks Holddown reads itself before it confirms or rolls back" width="760">
</picture>

Red is a refusal that names the next step, or a rollback; amber is the approval request;
green is a pass. The first refusal is only met where the policy asks for a change request
or a reason, and the approval only for a change that is not on the policy's allowlist.

Changes that could cut management access are refused outright, and the agent may only run
`show` commands. The same rules hold for every router. Every decision is written to an
audit log.

How it is built, and why that way, is in the [high-level design](docs/design.md).

Holddown can run on the same machine as the agent, which is enough to try it, or on a bastion
host that is the agent's only route to the network, which is what makes the rules enforceable
(see [Deployment](#deployment)).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/architecture-dark.svg">
  <img src="docs/img/architecture-light.svg" alt="The agent machine holds no device credentials and reaches the bastion over SSH; on the bastion the Holddown proxy sits in front of the upstream server, the policy files, the approvals and the audit log; below are the routers, an optional inventory, the approvers and notifications" width="760">
</picture>

## Install

    uv tool install holddown            # or: pipx install holddown
    holddown init --adapter <adapter>

`holddown init` writes `~/.config/holddown/policy.yaml` for one of the adapters listed in
[Platforms](docs/platforms/README.md) (`junos_netconf` when none is named). Edit it: the command that starts the upstream
server, and which kinds of change need no approval. It also writes `topology.yaml` next to the policy, which every policy has to name: list your
routers' sites, addresses and the links between them there (see [Impact analysis](docs/impact-analysis.md)).

**For a network of several vendors,** `init` finds the routers and writes these files itself,
from NetBox or Nautobot or from a list of your own, and one proxy guards them all:

    holddown init --network ams --sot netbox
    claude mcp add ams -- holddown proxy --network ams

[Start with NetBox](docs/inventory.md#start-with-netbox) has the steps, and
[Without a source of truth](docs/inventory.md#without-a-source-of-truth) those for a list.

The policy `init` writes starts the upstream server with the device list
`~/.config/holddown/devices.json`: put your routers there, in the format that server reads,
or name another file. With `--upstream` you give the whole
command yourself:

    holddown init --adapter junos --upstream <command that starts junos-mcp-server>

Register the proxy with your MCP client in place of the upstream server itself:

    claude mcp add junos -- holddown proxy

For more than one network, give each a name: `holddown init --network ams` makes the same
files in `~/.config/holddown/networks/ams/`, and `holddown proxy --network ams` guards it
([More than one network](docs/deployment.md#more-than-one-network)).

This repository's `.mcp.json` does the same for sessions started in this folder.

## Try it in a lab

Nothing here is needed to use Holddown with your own routers: the labs are examples to
watch it work on, each with a topology file that builds the same routers for anybody.

Three Nokia SR Linux routers in [containerlab](https://containerlab.dev): `srl1`
with an eBGP session to `srl2`, and IS-IS on two links to `srl3` with an iBGP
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

    Holddown refused this call (plan-first). Dry-run this exact change on srl1
    first (same router_name and config_text with dry_run=true), then commit.

    Holddown refused this call (approval-required). This change on srl1 (bgp)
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
([`lab/cml-iosxe/`](lab/cml-iosxe/README.md)), IOS XR
([`lab/cml-iosxr/`](lab/cml-iosxr/README.md)) and NX-OS
([`lab/cml-nxos/`](lab/cml-nxos/README.md)) in Cisco Modeling Labs, Arista cEOS
([`lab/ceos/`](lab/ceos/README.md)) in containerlab, and Junos over NETCONF
([`lab/junos-netconf/`](lab/junos-netconf/README.md)) on routers of your own.
[`lab/mixed/`](lab/mixed/README.md) puts a Junos and an IOS XE router behind one proxy.
[`lab/fabric/`](lab/fabric/README.md) is a larger network of eight SR Linux routers (leaves,
spines, edges, a transit and a peer), designed in NetBox and built from it.

## Use

The agent sees the upstream server's tools as usual, and Holddown's replies tell it what to
do next. As the human approver, in your own terminal:

    holddown pending          # changes waiting for you
    holddown approve <id>     # shows the router's diff, asks you to type yes, signs it
    holddown deny <id>
    holddown log              # decision trail
    holddown log --diff       # with what each commit changed on its router
    holddown log --change ID  # everything on record about one change

Approvals are signed with an SSH key, so writing an approval file by hand is not enough to
approve a change. Use a key that exists only for this, with a passphrase, and do not add it
to any `authorized_keys`. Once per approver:

    ssh-keygen -t ed25519 -f ~/.ssh/holddown_approver -C "holddown approvals"
    holddown allow-signer <name> ~/.ssh/holddown_approver.pub

Approvers who are not at a terminal can answer with a button in Slack instead:
[docs/slack.md](docs/slack.md) sets that up. What an approval covers, when it lapses and how
to want two people for a change is in [Approvals](docs/approvals.md).

With a NetClaw or other OpenClaw agent, the proxy goes in OpenClaw's configuration:
[docs/netclaw.md](docs/netclaw.md) has the steps and what a run of it showed.

## Deployment

Run on the same machine as the agent, Holddown is advisory: the agent's shell runs as the
same user, so it can read the device credentials and reach the routers directly. The model
to deploy puts the agent and Holddown on different machines:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/deployment-dark.svg">
  <img src="docs/img/deployment-light.svg" alt="The agent machine reaches the Holddown proxy on the bastion over SSH; the proxy sits in front of the MCP server, which holds the device logins and talks to the routers. An approver signs an answer on the bastion with their own SSH key, or presses Approve or Deny in a Slack channel, where a service on the bastion posts each request and signs the answers. The bastion reads an optional source of truth, NetBox or Nautobot, read-only." width="760">
</picture>

Only the bastion reaches the routers and holds their credentials. The agent's key starts
the proxy there and nothing else, and approvals stay with a person. The installer and the
steps for both machines are in the [bastion quick start](docs/bastion-quickstart.md), and the
details in [Reference deployment](docs/deployment.md).

An agent does not have to be given every kind of change at once: start read-only, then
allow low-impact changes, then bigger ones under approval
([Adopting it in steps](docs/deployment.md#adopting-it-in-steps)).

## Documentation

| Page | What it covers |
|---|---|
| [High-level design](docs/design.md) | how Holddown is built, and why that way |
| [What the proxy enforces](docs/enforcement.md) | the rules, the witness, secrets in output, changes on more than one router, checks and change files, change requests and reasons |
| [Approvals](docs/approvals.md) | signing keys, requester and approver as two people, approving in Slack |
| [Slack quick start](docs/slack.md) | approvals in Slack from nothing, on the SR Linux lab |
| [Notifications](docs/notifications.md) | telling people and programs what happened |
| [Platforms](docs/platforms/README.md) | the adapters and upstream servers, one page per platform, routers of more than one kind |
| [Inventory](docs/inventory.md) | a quick start with NetBox, and device facts from NetBox or Nautobot |
| [Impact analysis](docs/impact-analysis.md) | what a change does to the network, the topology file, policy rules on the analysis |
| [Bastion quick start](docs/bastion-quickstart.md) | a first network on a bastion, from two empty machines to an approved change |
| [Reference deployment](docs/deployment.md) | the bastion install and the agent machine |
| [NetClaw and OpenClaw](docs/netclaw.md) | Holddown behind an OpenClaw agent |
| [Limits](docs/limits.md) and [threat model](THREAT_MODEL.md) | what it does not do, and the reasoning |

## Limits

**Status: proof of concept.** Do not rely on it for a production network yet. Whoever puts it
in front of a production network is responsible for validating it there first, with their own
tests. What it does not do is listed in [Limits](docs/limits.md), and open work is in
[TODO.md](TODO.md). Not affiliated with Juniper Networks, Nokia, Cisco or Arista.

## Disclaimer

Holddown is provided as it is, with no warranty of any kind, under the
[MIT licence](LICENSE). The author is not responsible for an outage, a lost configuration
or any other damage on a network it is used with. Before you use it on a production
network, test it yourself, against your own routers, software versions and policy, and
keep your own way back in.

## Development

    uv venv && uv pip install -e . --group dev
    .venv/bin/ruff check .
    .venv/bin/python -m pytest -q

The tests need no router. How to send a change, how releases are cut and how to write an
adapter for another platform or MCP server are in [CONTRIBUTING.md](CONTRIBUTING.md).
