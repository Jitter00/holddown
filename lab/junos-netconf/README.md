# Junos over NETCONF

[multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp), with `"platform": "junos"`
in the device list. It is a second way to reach Junos routers, next to Juniper's
[junos-mcp-server](https://github.com/Juniper/junos-mcp-server), which the `junos` adapter
is written for. Not affiliated with Juniper.

Holddown's adapter for it is `junos_netconf`. Connected to an agent directly, the server
applies no rules and commits what it is given. There is no topology here: it was tried on
two vSRX routers with one eBGP session between them, `vsrx1` labelled production and
`vsrx2` lab in `policy.yaml`.

| File | What it is |
|---|---|
| [multivendor-netconf-mcp](https://github.com/Jitter00/multivendor-netconf-mcp) | the MCP server for NETCONF, shared with the Cisco labs; `policy.yaml` runs it with `uvx`, at a pinned commit |
| `devices.example.json` | the routers' addresses and login, to copy to `devices.json` |
| `policy.yaml` | the Holddown policy for this lab |
| `mcp.json`, `mcp.direct.json` | MCP client configuration: through Holddown, and without it |

## Run it

Copy `devices.example.json` to `devices.json` and put in your routers. Without a
`"password"` the login is by SSH key, from your agent or your own keys. The routers need
`set system services netconf ssh`. The server looks up each router's host key in
`known_hosts` and refuses a router that is not there (see Limits).

    uvx --from "git+https://github.com/Jitter00/multivendor-netconf-mcp@b39bb5ae0687930fcd492560e675191a3af470e5" \
          multivendor-netconf-mcp -f lab/junos-netconf/devices.json --models
    claude --mcp-config lab/junos-netconf/mcp.json --strict-mcp-config

The first command reads the routers' YANG modules once, for the keys of their lists; it
takes about a minute per software release. The second starts an agent with Holddown in
front of the server, from the repository root. To approve changes, set up a signing key
once (see [Approval setup](../../README.md#approval-setup)), then:

    export HOLDDOWN_POLICY=$PWD/lab/junos-netconf/policy.yaml
    holddown pending

## What Holddown reads

- **Findings come from the path of each line**, not from text: `system services ...` is a
  lockout however the change was written, and a quoted name or a description cannot pass
  for part of a path.
- **The management interfaces are `fxp0`, `lo0`, `em0`, `me0` and `vme`**, and any the
  inventory names. Anything on them is a lockout, and so is an interface whose name is a
  wildcard in a group (`<*>`), an `interface-range`, and the `mgmt_junos` routing instance.
- **A statement in a group is judged as the statement it becomes** where the group is
  applied: `groups[G] system services telnet` is a lockout.
- **Switching a statement off counts.** `deactivate` on a BGP neighbour means the session
  is expected to go down, as `shutdown` does; on a group or on BGP as a whole it means
  sessions go down that the change does not name.
- **Give the timer in whole minutes** (`confirm_timeout_secs: 120`). The router rounds
  anything else up, and Holddown would stop accepting a confirm before the router does.

## What differs on Junos

- **A change is XML or set commands.** `<configuration>` as `get_config` returns it, with
  or without its `xmlns`, or lines of `set`, `delete`, `activate` and `deactivate`.
- **The dry run reads the same either way.** The server loads the change into the
  candidate, has the router check it (`commit check`), and compares candidate and committed
  configuration as XML: `+ interfaces interface[ge-0/0/0] description = to vsrx1`. It does
  not use the router's text diff.
- **A statement that is switched off shows as such.** `deactivate` adds a line ending in
  `inactive`; a leaf's value gains ` (inactive)`.
- **The timer counts in minutes.** `confirm_timeout_secs` is rounded up to whole minutes.
- **A commit can carry a comment** (`comment`), which goes into the router's commit log.
- **Show commands go over NETCONF too**, so there is one login and one port.
- **The candidate is shared and is left alone.** If it already holds uncommitted changes,
  the server loads nothing and says so; it never discards somebody else's work.
- **A commit that would change nothing is an error.** It would start no timer, and
  Holddown would wait for a confirm the router knows nothing of.
- **A commit while a confirmed commit is pending is refused.** On Junos any later commit
  makes the pending one permanent.

## How Junos behaved

Found on vSRX, Junos 20.4R1, while building this:

- **The rollback was a little late.** A 1-minute timer restored the configuration 64
  seconds after the commit.
- **The router does not give its comparison as XML.** `get-configuration` with
  `compare="rollback"` returned the text diff for `format="xml"` and `format="json"` alike.
- **Nothing in the commit history marks a pending confirmed commit** on this release.
  Newer ones have `<commit-confirmed>rollback pending</commit-confirmed>`. Here a pending
  one is told by its comment ("commit confirmed, rollback in ..."), which holds only
  because confirming or rolling back adds a history entry. Set `"legacy_pending": true`
  for such a router; without it the server finds nothing pending there and refuses to
  confirm.
- **The hello message names no YANG modules.** The table of list keys is filed under the
  list of modules the router serves instead.
- **`get-schema` answers in an element of Junos's own**, which ncclient does not read; the
  server reads the reply itself.
- **Most pipes are dropped without a word.** Sent over NETCONF,
  `show bgp summary | match Establ` returned the whole summary, and so did `count`,
  `except`, `find`, `last`, `trim` and `no-more`. `| display set` and
  `| compare rollback 1` on `show configuration` did what they say. PyEZ's `cli()`
  documents the same, and junos-mcp-server behaved the same way. The server therefore
  takes no pipe and filters the output itself (`include`, `exclude`, `head`, `tail`,
  `count`), and `get_config` gives set commands and the diff against a rollback. Holddown
  refuses a pipe with this adapter, and lets through `display` and `compare` only with
  the `junos` adapter.
- **Validation errors come without a tag or a path**, as text: "Referenced filter 'NOPE'
  is not defined".

## Limits

- Tried on one release, on virtual routers, with key login only.
- `logical-systems` and `tenants` hold whole configurations of their own. A change inside
  one is `other` and needs approval, whatever it is.
- `groups` and `apply-groups` are compared as they are written. What a group changes
  where it is applied does not show under the places it applies to.
- Any exec command is passed to the router as it comes.
- `get_config` returns the configuration as the router holds it, including password hashes.
- The server refuses a router whose host key is not in `known_hosts`. Add the keys after
  checking them (`ssh-keyscan -p 830 <router>` prints one), or in a lab set
  `"host_key_check": false` in `devices.json`.
