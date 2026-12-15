# Junos over NETCONF

[multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp), with `"platform": "junos"`
in the device list. It is a second way to reach Junos routers, next to Juniper's
[junos-mcp-server](https://github.com/Juniper/junos-mcp-server), which the `junos` adapter
is written for. Not affiliated with Juniper.

Holddown's adapter for it is `junos_netconf`. Connected to an agent directly, the server
applies no rules and commits what it is given. There is no emulator topology here: it was tried on
two vSRX routers with one eBGP session between them, `vsrx1` labelled production and
`vsrx2` lab in `policy.yaml`.

| File | What it is |
|---|---|
| [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | the MCP server for NETCONF, shared with the Cisco labs; `policy.yaml` runs it with `uvx`, at a pinned commit |
| `devices.example.json` | the routers' addresses and login, to copy to `devices.json` |
| `policy.yaml` | the Holddown policy for this lab |
| `topology.yaml` | the routers and links the impact analysis places a change on |
| `mcp.json`, `mcp.direct.json` | MCP client configuration: through Holddown, and without it |

## Run it

Copy `devices.example.json` to `devices.json` and put in your routers. Without a
`"password"` the login is by SSH key, from your agent or your own keys. The routers need
`set system services netconf ssh`. The server looks up each router's host key in
`known_hosts` and refuses a router that is not there (see Limits).

    uvx --from "multivendor-netconf-mcp==0.5.1" \
          multivendor-netconf-mcp -f lab/junos-netconf/devices.json --models
    claude --mcp-config lab/junos-netconf/mcp.json --strict-mcp-config

The first command reads the routers' YANG modules once, for the keys of their lists; it
takes about a minute per software release. The second starts an agent with Holddown in
front of the server, from the repository root. To approve changes, set up a signing key
once (see [Approval setup](../../docs/approvals.md#approvals)), then:

    export HOLDDOWN_POLICY=$PWD/lab/junos-netconf/policy.yaml
    holddown pending

## The adapter and the platform

How a change is written, how the rollback works and how the platform behaved are in
[docs/junos-netconf.md](../../docs/platforms/junos-netconf.md): none of that is particular to this lab.
