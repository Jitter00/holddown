# Contributing

Holddown is a proof of concept, and changes are welcome: a fix, a platform, a rule that
reads a diff wrongly. For anything that lets an agent get past the rules, see
[SECURITY.md](SECURITY.md) first and report it privately. Open work is in [TODO.md](TODO.md).

## Set up and test

uv venv && uv pip install -e . --group dev
    .venv/bin/ruff check .
    .venv/bin/python -m pytest -q

The signing tests create throwaway SSH keys, so they need `ssh-keygen` (OpenSSH 8.2 or later).
CI runs the linter and the tests on every push and pull request.

The tests need no router: the proxy tests run against a stand-in upstream that replays each
adapter's replies.

To compare an agent with and without Holddown on Junos, copy `.mcp.direct.example.json` to
`.mcp.direct.json`, fill in the paths, and start the client with that file instead of
`.mcp.json`. The labs under `lab/` ship both configurations.

## Sending a change

- Changes reach `main` through a pull request; CI has to pass on it.
- Write the pull request's title as a [Conventional Commit](https://www.conventionalcommits.org)
  (`fix: ...`, `feat: ...`, `docs: ...`): it becomes the commit on `main` and the line in
  the changelog, so say what changes for the person using Holddown.
- A change to a rule or a parser comes with a test. Where the text of a router or an
  upstream server is parsed, use text a real one printed, and say in the test which
  software version printed it.
- Say in the pull request what was run on a router and what was not.
- A setting, a refusal or a tool the agent sees is documented in the page under
  [`docs/`](docs/) that covers it. The README stays short.

## Releases

Versions follow [Semantic Versioning](https://semver.org) and are cut by
[release-please](https://github.com/googleapis/release-please) from
[Conventional Commit](https://www.conventionalcommits.org) messages on `main`:

| Commit message starts with | Effect on the next version |
|---|---|
| `fix:` | patch (0.1.0 to 0.1.1) |
| `feat:` | minor (0.1.0 to 0.2.0) |
| `feat!:` or a `BREAKING CHANGE:` footer | minor while the version is below 1.0, major after |
| `docs:`, `chore:`, `ci:`, `test:`, `refactor:` | none |

release-please keeps a release pull request open with the next version and the changelog.
It opens it with the repository secret `RELEASE_PLEASE_TOKEN` (a maintainer's fine-grained
token for this repository: Contents and Pull requests, read and write), so that CI starts on
it by itself.
Merging it updates the version in `pyproject.toml`, tags it and creates the GitHub release.

## How to write an adapter

An adapter is what Holddown knows about one upstream MCP server and one kind of router
behind it. It is in two parts, both dataclasses in
[`holddown/adapters/__init__.py`](holddown/adapters/__init__.py), where every field is
described:

- a **`Server`**: the dialect of one MCP server. The names of its tools and arguments, how
  a successful dry run, commit and confirm reply read, how a failure starts, and how to
  take the device's diff out of a dry-run reply.
- a **`Platform`**: one kind of router as that server shows it. How a diff is classified
  into findings, which commands are never allowed, and how its BGP sessions read.

The rules in `holddown/policy.py` are the same for every vendor and are not touched.

**First: can the platform be held to the rules?** The upstream has to offer, for that
platform, a dry run that returns the device's own diff, and a commit the router takes
back by itself when it is not confirmed. Without both, the adapter can only be read-only
(see [pyats](docs/platforms/pyats.md)). [commit-safety](docs/platforms/commit-safety.md)
compares how the platforms so far lock, dry-run and roll back.

**A platform behind a server Holddown already knows** (the usual case: another NOS
through multivendor-netconf-mcp). [`eos.py`](holddown/adapters/eos.py) is the shortest
example:

1. Add `holddown/adapters/<name>.py` with a `PLATFORM`. Start from the nearest one with
   `dataclasses.replace(...)` and give it its own:
   - `findings(diff, mgmt=...)`: the findings in a device diff, from the names in
     `FINDINGS`. A line no rule knows has to come out as `other`, never as nothing, and
     anything that can cut management access as a `lockout`. This is the part to spend
     the time on.
   - `dry_run_ok`, `command_banned`, `command_refusal`, `allow_prefixes`, `config_problem`.
   - `bgp_command`, `bgp_states` and `bgp_expect`, so that Holddown can read the sessions
     itself before a commit and before a confirm.
2. Name the module in the server's `platforms={...}`, and add an entry to `ADAPTERS`
   so that `holddown init --adapter <name>` and `upstream.adapter` know it.
3. The rest is optional, and each field says which check or analysis goes without it:
   `baseline`, `igp`, `route`, `ping`, `ospf_full`, `counters`, `effects`
   (the impact analysis), `witness_command`.

**A new MCP server** also needs a `SERVER` in a module of its own, named in `SERVERS`.
[`srlinux.py`](holddown/adapters/srlinux.py) has both parts in one file.

**Tests and a lab.** Each adapter has `tests/test_<name>.py`, which loads the policy of
its lab under `lab/`, so the example that ships is the one that is tested. Cover at
least: a description (allowed), a BGP change (approval), a management change (lockout),
a line the rules do not know (`other`), a banned command, and the BGP summary parser. The
lab folder holds a topology anybody can build, `policy.yaml`, `topology.yaml`, the MCP
configurations with and without Holddown, and a README; `lab/ceos/` is a model.

**A page.** Add `docs/platforms/<name>.md` (how a change is written, how the rollback
works, how the platform behaved, with the software version) and a row in the table in
[docs/platforms/README.md](docs/platforms/README.md).
