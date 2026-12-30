# How each platform takes a change: locks, dry runs and rollbacks

What the upstream server does on each platform when Holddown dry-runs, commits and rolls
back a change, and what can go wrong when somebody else configures the same router at the
same time. Read from the code of each server (junos-mcp-server as checked out for the lab,
multivendor-netconf-mcp 0.6.0 as pinned in `pyproject.toml`, and the two servers that come
with Holddown) on 2026-12-14. What was tried on a router says so; the rest is from the code
and the vendors' documented behaviour, and is marked where it was not checked.

| Platform | Server | Exclusive while the change goes in | Dry run | Commit and rollback | Risk |
|---|---|---|---|---|---|
| Junos | junos-mcp-server | Yes: locks the candidate (`Config.lock()`); fails if anyone holds the lock or has uncommitted changes | Load, router's own diff, `commit check`, then rollback of the candidate and unlock | `commit confirmed N` (minutes) under the lock; refused while another confirmed commit is pending | **Low.** A dry run leaves nothing behind. After the commit, anyone's `commit` makes Holddown's pending change permanent (Junos confirms a pending commit on any later commit), and a rollback undoes only the confirmed commit |
| Junos | multivendor-netconf-mcp (`junos_netconf`) | Yes: locks the candidate; refuses if the candidate holds changes that are not its own | Load, `validate`, diff of candidate against running, discard | `commit confirmed` in whole minutes; refused while one is pending | **Low.** Same as above |
| IOS XE | multivendor-netconf-mcp (`iosxe`) | Locks the candidate; refuses if it holds changes that are not its own (since 0.5.1; before, it **discarded whatever was in it**) | Edit, `validate`, diff of candidate against running, discard | NETCONF confirmed commit with a persist id (seconds). Older releases do not undo every unconfirmed change: 17.13.1a leaves a BGP change in place, 26.02.01 undoes all 24 kinds tried ([iosxe](iosxe.md#which-releases-undo-an-unconfirmed-change)) | **Low** on a release that undoes every change. **Medium** on an older one: an unconfirmed change can stay, and Holddown then alerts and does not repair it. Whether the candidate lock also blocks CLI `configure terminal` was not checked |
| IOS XR | multivendor-netconf-mcp (`iosxr`) | Locks the candidate; refuses if it holds changes that are not its own (since 0.5.1) | Edit, `validate`, diff, discard | NETCONF confirmed commit with a persist id (seconds); confirm checks first that one is pending | **Low to medium.** XR's commit model keeps CLI sessions' changes in their own buffers, so a CLI user's work is not in the NETCONF candidate (not checked); nothing is committed or discarded that is not the server's |
| Arista EOS | multivendor-netconf-mcp (`eos`) | Locks the candidate (a `configure session` someone has open on the CLI holds it, so the lock fails then), then discards | Edit only: EOS ends the session on `<validate>`, so the dry run catches what the model refuses and not what the switch refuses at the commit | Plain commit. The timer is a job in the switch's scheduler that runs `configure replace` with a copy taken just before; the server's watchdog loads the copy if the job did not | **High.** The dry run is the weakest of the NETCONF platforms. The rollback replaces the **whole** configuration; the confirm is refused when anybody configured the switch during the timer (since 0.5.1), so a person decides whether their work is kept or lost. A plain CLI `configure terminal` is not a configure session and is not blocked by the lock (not checked) |
| Cisco IOS | `holddown-ios-mcp` (`ios`) | **Yes, since 2026-12-14**: `configure terminal lock revert timer N`. Refuses when someone else holds the lock; a session already in configuration mode is put back to exec mode. Tried on IOL 17.12.1 | Worked out by the server against `show running-config`; the router never sees the change and does not check its syntax | Lines go into the running configuration one by one, each live at once; a rejected line reverts everything. `configure confirm` and `write memory` | **Medium to high.** The lock ends at `end`, but the rollback timer runs on and puts back the whole configuration. The confirm is refused when anybody configured the router during the timer, so their work is not saved with the change without a person deciding. The dry run is still a forecast: the router sees the change only at the commit |
| Cisco NX-OS | `holddown-nxos-mcp` (`nxos`) | Not known: the change is cached in `configure dual-stage` and applied by its `commit` as a whole; what that does while somebody else configures was not tried | Each line's syntax checked by the switch in `configure dual-stage`, then `abort`; the change list is worked out by the server against `show running-config` | Checkpoint, then a job in the switch's scheduler that restores it (whole minutes, up to one more). The switch's own `commit confirmed` is not used: it rolls back only while the committing session is connected (10.4(2)F). Refused while a timed commit is pending | **Medium.** The rollback restores the whole checkpoint, so it also undoes what others changed after the commit; the confirm refuses when the running configuration is no longer what the commit left. Tried on one Nexus 9300v release only |
| Nokia SR Linux | `holddown-srlinux-mcp` (`srlinux`) | Private candidate (`enter candidate private`) per call; other users' work is not in it | `commit validate` and the router's `diff flat` in the private candidate, then discard | `commit confirmed timeout N` (seconds) | **Low.** Nothing of anyone else's is committed or discarded. How a rollback of the confirmed commit treats another private candidate committed during the timer was not checked |
| Nokia SR OS | none | | | | **Not supported.** Model-driven SR OS has what Holddown needs (private, exclusive and global candidates, `validate`, `compare`, `commit confirmed`), so an adapter would follow the SR Linux one: a private or exclusive candidate over NETCONF or MD-CLI |

## What Holddown adds on every platform

- **One change per router at a time** through Holddown: a router with a pending change is
  held, and a set holds all its routers before the first commit.
- **The dry run is made again just before the commit** (production routers): a commit
  whose diff is no longer the approved one, because the configuration moved in between,
  is refused before anything is sent (`config-changed`).
- **The commit is held to its dry run.** The commit's own change list is compared with the
  dry run's findings, and the confirm is refused when they differ (`commit-differs`); the
  router then rolls back by itself. With the witness (Junos), what the router committed is
  also read separately.
- **Holddown's own locks do not reach people.** They stop two agents colliding, not an
  engineer on the console. The router-side locks above are what do that, and only on the
  platforms that have them.

## Done since the first version of this page

- IOS XE and IOS XR: a candidate holding work that is not the server's is refused, as on
  Junos (multivendor-netconf-mcp 0.5.1).
- Cisco IOS and Arista EOS: the confirm is refused when somebody else configured the router
  during the timer, with what they changed (IOS in `holddown-ios-mcp`; EOS in multivendor-netconf-mcp
  0.5.1).
- Junos: anybody's commit during the timer confirms Holddown's change. Holddown cannot stop
  that; it is said in [junos-netconf](junos-netconf.md) and under the README's Limits.

## Open points

- Arista EOS: the server still discards the candidate after taking its lock. A CLI
  configure session holds that lock, so this only reaches another NETCONF client's
  unlocked work; the same check as on IOS XE was not added, because the switch adds
  settings of its own and the candidate was not compared with the running configuration
  on a real switch.
- None of the new checks has been tried on IOS XE, IOS XR or EOS hardware: they are tested
  with stand-ins. The IOS lock was tried on IOL.
