# Junos over NETCONF (lab server)

The lab's NETCONF server, [`../netconf_mcp.py`](../netconf_mcp.py), with `"platform": "junos"`
in the device list. It is a second way to reach Junos routers, next to Juniper's
[junos-mcp-server](https://github.com/Juniper/junos-mcp-server), which the `junos` adapter
is written for. Not affiliated with Juniper.

**Holddown has no adapter for this server on Junos yet.** Connected to an agent directly it
applies no rules and commits what it is given. There is no topology here either: it was
tried on two vSRX routers with one eBGP session between them.

## Run it

Copy `devices.example.json` to `devices.json` and put in your routers. Without a
`"password"` the login is by SSH key, from your agent or your own keys. The routers need
`set system services netconf ssh`.

    uv run lab/netconf_mcp.py -f lab/junos-netconf/devices.json --models
    uv run lab/netconf_mcp.py -f lab/junos-netconf/devices.json

The first command reads the routers' YANG modules once, for the keys of their lists; it
takes about a minute per software release. The second is the MCP server.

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
- **Validation errors come without a tag or a path**, as text: "Referenced filter 'NOPE'
  is not defined".

## Limits

- Tried on one release, on virtual routers, with key login only.
- `groups` and `apply-groups` are compared as they are written. What a group changes
  where it is applied does not show under the places it applies to.
- Any exec command is passed to the router as it comes.
- `get_config` returns the configuration as the router holds it, including password hashes.
- The server does not check the routers' host keys.
