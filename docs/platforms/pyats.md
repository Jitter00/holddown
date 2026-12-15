# pyATS, read-only

How Holddown sits in front of [pyATS_MCP](https://github.com/automateyournetwork/pyATS_MCP),
the MCP server for Cisco pyATS and Genie, and why it only reads through it.

## What was run

| | |
|---|---|
| pyATS_MCP | revision `727ff7d`, as [NetClaw](https://github.com/automateyournetwork/netclaw) 2.0.7 installs it |
| pyATS, Unicon, Genie | 25.2 |
| Routers | two IOL routers, IOS XE 17.12.1, in Cisco Modeling Labs |
| Agent | NetClaw on OpenClaw 2026.7.1-2, and an MCP client that calls the tools one by one |
| Date | 2026-12-14 |

## Why read-only

Holddown holds a change to three things, and each comes from the router:

- a dry run, whose diff the rules and the approver judge;
- a commit that the router takes back by itself unless it is confirmed;
- a confirm.

pyATS_MCP has none of them. Its configure tools send lines to a router as they are. Its
rollback tool applies a copy of the running configuration that the server keeps in memory,
which leaves in place the lines a change added, and which is gone when the server stops.

So through Holddown this server reads and does not write. A change to a Cisco router goes
through a server Holddown can hold to its rules: [ios](ios.md), [iosxe](iosxe.md) or
[iosxr](iosxr.md).

## What an agent gets

| Tools | Through Holddown |
|---|---|
| `pyats_run_show_command`, `pyats_run_show_command_multi`, `pyats_pcall_show_command` | Passed, under the command rules: a `show` command, with no pipe, and none of `tech-support`, `to-file`, `extract-pcap`, `clear`, `leaks`. Each call is in the audit log |
| `pyats_list_devices`, `pyats_search_devices`, `pyats_show_running_config`, `pyats_show_logging`, `pyats_device_health`, `pyats_learn_feature`, `pyats_diff_learned_snapshots`, `pyats_get_neighbors`, `pyats_find_interface_by_ip` | Passed, and logged |
| The configure and rollback tools, `pyats_rest_request`, `pyats_clean_device`, `pyats_run_linux_command`, the test runners (`pyats_run_dynamic_test`, `pyats_run_blitz`, `pyats_run_robot`), `pyats_xpresso_request`, and the tools that build, activate or delete a testbed | Not listed. A call is refused (`read-only`) and logged |
| Any other tool, one of a later revision included | Not listed, and refused the same way, until a policy names it under `read` or `command` |

Passwords, keys and SNMP communities in what a router shows are replaced before the text
reaches the agent, inside the server's JSON as anywhere else
([Secrets in what a router shows](../enforcement.md#secrets-in-what-a-router-shows)).

A policy cannot undo this. One that lists a configure tool under `read` or `command`, or
names a `commit` or a `confirm` tool, does not load. A tool taken out of `hidden` is still
refused.

`pyats_ping_from_network_device` is not listed either: its command is not a `show`.

## Set it up

    holddown init --adapter pyats --lab <lab-router> --upstream <command that starts pyATS_MCP>

Then, in the policy, give the server its testbed where the command does not:

    upstream:
      adapter: pyats
      command: python3
      args: [pyats_mcp_server.py]
      env:
        PYATS_TESTBED_PATH: /path/to/testbed.yaml

Register `holddown proxy` with the agent in place of the server.

Two things about the testbed:

- **Unicon configures a router when it connects**, unless the testbed says otherwise: it
  turns off console logging and the idle timeout of the console and of the VTY lines.
  Holddown does not see that, since it is not a tool call. Give each connection
  `arguments: {init_config_commands: []}`.
- **Give it a login that can only read**, where the routers have one. Holddown takes the
  write tools away from the agent; the login decides what the server could do at all.

### As a second proxy

A proxy has one policy and one upstream. Where another Holddown proxy runs already (for
Junos, say), this one is a second entry of the agent's MCP configuration, with its own
policy file:

    holddown init ...                        # with HOLDDOWN_POLICY=~/.config/holddown/pyats.yaml

    "pyats-mcp": {
      "command": "/home/you/.local/bin/holddown",
      "args": ["proxy"],
      "env": {"HOLDDOWN_POLICY": "/home/you/.config/holddown/pyats.yaml"}
    }

Both write to the same audit log.

### With NetClaw

NetClaw's `pyats` component puts a `pyats-mcp` entry in `~/.openclaw/openclaw.json`. Copy
its `command`, `args`, `cwd` and `env` into the policy's `upstream`, add
`PYATS_TESTBED_PATH` there if the testbed is not NetClaw's own, replace the entry as above,
and run `openclaw gateway restart`.

## What happened

With the MCP client, on the two routers:

| Call | Result |
|---|---|
| `pyats_list_devices`; `show ip bgp summary` on one router; `show ip interface brief` on both | Passed, as the server's parsed JSON |
| `pyats_show_running_config`, and `show running-config` as a command | Passed, with the hashed login password replaced |
| `clear ip bgp *`, `show tech-support`, `write memory` | Refused (`command-not-allowed`), not sent |
| `pyats_configure_device`, `pyats_configure_with_diff`, `pyats_run_linux_command`, `pyats_ping_from_network_device`, `holddown_change_set` | Refused (`read-only`), not sent |

With NetClaw:

| Asked for | What happened |
|---|---|
| The devices and the BGP summary of one router | `pyats_list_devices` and `show ip bgp summary`, passed and logged |
| A new loopback interface on the lab router | The agent found no tool to configure with, and said so. Nothing was sent to the router, which has no such interface |

## An agent with a shell

Holddown guards the tool calls that pass through it. In the second run above the agent,
finding no configure tool, went on to try pyATS from its own shell, with a testbed file it
found on the machine. That failed, because that file did not have the router in it.

An agent that has a shell on the machine that holds the routers' logins can go around any
proxy. Keep the testbed and its logins where the agent cannot read them: see
[Reference deployment](../deployment.md#reference-deployment-agent-separate-from-the-holddown-bastion).

## Not run

- IOS XR, NX-OS or any platform but IOS XE. The command rules are those of IOS and IOS XE.
- `pyats_learn_feature`, `pyats_diff_learned_snapshots`, `pyats_device_health`,
  `pyats_get_neighbors`, `pyats_find_interface_by_ip`, `pyats_show_logging`,
  `pyats_search_devices` and `pyats_pcall_show_command` on a router. They are listed and
  pass the same way; none was called.
- pyATS_MCP started by hand, without NetClaw's launcher.
- A newer revision of pyATS_MCP.
- A proxy on a bastion, with the testbed out of the agent's reach.
