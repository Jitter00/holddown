# Nokia SR Linux: the `srlinux` adapter

What the `srlinux` adapter expects of its upstream server, how a change is written and rolled back, and how SR Linux behaved when this was built. A lab to try it in is in [`lab/srlinux/`](../../lab/srlinux/README.md).

## The server

`holddown-srlinux-mcp` talks to the routers' JSON-RPC interface and has five tools: `get_router_list`,
`get_config`, `execute_command`, `load_and_commit_config` and `confirm_commit`. A change is a
list of CLI lines, each starting with `set / ` or `delete / `. A dry run returns the router's
own `diff flat`; a commit with `confirm_timeout_secs` is a `commit confirmed`, which the router
undoes by itself unless `confirm_commit` is called.

Its entry in `devices.json` needs both `username` and `password_env`, since JSON-RPC has no
login by SSH key ([Logins](README.md#logins)).

It was written because no published SR Linux MCP server offered a dry run with the
device's diff and a confirmed commit. It applies no rules: connected directly, it commits what
it is given. It sends the login over plain HTTP, which is how containerlab sets the routers up;
set `"scheme": "https"` in `devices.json` for anything else.

The reply to a commit ends with the `diff flat` taken in the committing session, right
before the commit. Holddown holds it against the diff of the dry run and refuses to confirm
when they differ. `diff flat` does not show the value a setting had before.

## How SR Linux behaved

Found on SR Linux 26.7.2 while building this:

- **A confirmed commit blocks every other commit.** While one is unconfirmed the router refuses
  any other commit, from the same login or another candidate ("commit confirmed in progress").
  Unlike Junos, somebody else's commit cannot make a pending change permanent.
- **The rollback was on time.** Timers of 15, 20 and 60 seconds fired within a few seconds of
  the deadline in every run.
- **A failed request leaves its candidate open**, with the failed changes still in it, and the
  next request from the same login picks them up. The server empties the candidate at the start
  of every session.
- **`>` writes a command's output to a file on the router**, also for `show` and `info`
  commands. Holddown refuses commands that contain it.
- **A carriage return inside a command starts a second command.** Sent over JSON-RPC as one
  entry, `show version<CR>bash touch /tmp/x` printed the version and created the file: a
  shell command on the router, behind a `show`. Holddown now refuses a command that holds
  anything but printable ASCII, on every adapter.
- **A pipe takes a fixed list of stages** (`as`, `filter`, `grep`, `head`, `jq`, `more`,
  `no-more`, `tail`, `wc`, `yq`), not any Linux command. Three of them reach files all the
  same: `yq -s` wrote a file in `/tmp`, `jq --rawfile` and `yq 'load("...")'` returned
  files the login can read (the saved configuration among them), and `grep` is handed
  options the CLI does not know as they are (`--file=`, `--recursive`). Holddown refuses
  `jq` and `yq`, and lets `head`, `tail` and `wc` take only the options it lists. Since
  secrets are redacted it refuses `grep` too: it runs on the router, on output that still
  holds them, and a pattern that matches or not finds one out. The command tool's
  `include` and `exclude` arguments search the redacted output instead.
- **A single quote quotes**, as a double quote does. Holddown reads only the double quote
  when it looks for pipes, so it refuses a command with a single quote in it.
- **`diff flat` names the full path of every change** on one line. Deleting `system` as a whole
  showed one line per configured subtree under it; Holddown also treats a delete that names
  `system`, `interface`, `network-instance` or `acl` on its own as a lockout.

## Limits

- The lockout list covers `mgmt0`, the `mgmt` network instance, every ACL, and the `system`
  paths for login, roles, management servers and the event handler. It is not every way to lose access: an
  address change on the interface the session arrives on only needs approval.
- `get_config` returns the configuration as the router prints it, including password hashes
  and keys. Holddown does not filter what a read returns.
