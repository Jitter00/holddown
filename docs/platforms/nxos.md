# Cisco NX-OS over SSH: the `nxos` adapter

For Nexus switches. Not affiliated with Cisco. Everything on this page was seen on a
Nexus 9300v with NX-OS 10.4(2)F in Cisco Modeling Labs (2026-12-28). On 10.6(4) a change
set with a new VLAN and a VRF, its rollback and its confirm, and the LLDP and CDP neighbours
were run too (2026-12-30). Nothing was run on hardware. The lab is [`lab/cml-nxos`](../../lab/cml-nxos/README.md).

## The server

`holddown-nxos-mcp -f devices.json` comes with Holddown (`holddown/servers/nxos.py`) and
talks to the switch over SSH with netmiko: install Holddown as `holddown[nxos]`.
`devices.json` is the same as for the `ios` adapter:

    {"nx1": {"host": "192.168.15.51", "username": "holddown", "password": "..."}}

The login needs the `network-admin` role. The switch needs `feature scheduler`, which holds
the rollback of a timed commit; the server does not switch it on and refuses a timed commit
without it.

A change is configuration lines laid out as `show running-config` prints them, sub-mode
lines indented under their parent:

    interface Ethernet1/1
      description to nx2
    router bgp 65051
      neighbor 10.0.1.2
        shutdown

- **Dry run.** The lines are typed into `configure dual-stage`, where the switch checks the
  syntax of each line and applies nothing, then `abort`. The change list is worked out by
  the server against `show running-config`, as for `ios`. The switch has no verify-only
  command there, so what it refuses only at the commit is not caught by the dry run: `mtu
  9000` on a port passed the line check and was refused by the commit's verification
  ("commit verification failed"), with nothing changed.
- **Commit.** The lines go into `configure dual-stage` again and `commit` applies them as a
  whole. The reply ends with the lines that differ between the running configuration read
  before and after, which is what Holddown holds against the dry run. A commit without a
  timer is saved to the startup configuration.
- **Timed commit.** Before the change, the server takes a checkpoint named `holddown` and
  sets a scheduler job of the same name that runs `rollback running-config checkpoint
  holddown` once, after the given minutes. `confirm_commit` removes the schedule, the job
  and the checkpoint and saves the configuration. The switch runs the job by itself, with
  no session open.
- **`rollback_commit`** restores the checkpoint at once. The proxy does not offer it to
  the agent: a change that is not confirmed is left to the timer.

## How NX-OS behaved

- **`commit confirmed` is tied to the session.** `configure dual-stage` has `commit
  confirmed <seconds>`, and it did roll back, 36 seconds after a 30-second commit, while
  the session that committed stayed connected. With the session closed, or its TCP
  connection cut, the change stayed for good. That is the case a rollback timer is for, so
  the server does not use it.
- **The scheduler rollback has an order.** The checkpoint has to hold the job and the
  schedule, or the rollback tries to delete the job it is running in and fails ("Delete job
  failed", "Rollback Patch is not Empty"). And a job line that names a checkpoint which
  does not exist yet is dropped without an error. So: checkpoint, job and schedule,
  checkpoint again; then the server reads the job back before it changes anything.
- **The timer is coarse.** `time start +N` fires at a full minute, N-1 to N minutes later.
  The server asks for one minute more, so a timer of 2 runs out after 2 to 3 minutes.
  The rollback itself took about 6 seconds.
- **After the timer ran,** the used schedule, job and checkpoint stay on the switch until
  the next commit or confirm through the server, which removes them. A schedule that has
  just run can refuse to be deleted once ("schedule in progress"); the server tries twice.
- **Exec commands run from configuration mode**, with no `do`: `show clock`, `echo` and
  `checkpoint` all ran there. And a `;` ends a command and starts another (`show clock ;
  show hostname` printed both). So a change with a line that reads as an exec command
  (`reload`, `copy`, `rollback`, `write`, `run`, ... also cut short), a `;`, a `?` or a
  banner is refused (`bad-argument`) before the switch sees it, and a show command with
  `;`, `|`, `>` or `?` is refused (`command-not-allowed`).
- **A feature is a line like any other.** `no feature bgp` takes the whole BGP
  configuration with it; the change list shows the one line. `feature` lines are
  classified by what they switch: `bgp`, `routing.igp`, `lockout.access` (ssh, nxapi,
  netconf, bash-shell, ...), `lockout.aaa` (tacacs+, ldap), `lockout.automation`
  (scheduler). `router ospf 1` in the same change as `feature ospf` was refused by the
  line check, which runs before the feature exists: send the feature first.

## What was run

Through `holddown proxy` with the lab's policy, on `nx1` (production) and `nx2` (lab):

| Call | Result |
|---|---|
| `show ip bgp summary`, `show interface` | passed, session Established |
| `show clock ; show hostname`, `reload` | `command-not-allowed` |
| commit of a description without a dry run | `plan-first` |
| the same after a dry run, no timer | `rollback-not-armed` |
| with a timer, then confirm at once | `check-before-confirm` |
| a show command, then confirm | confirmed; the change is in the startup configuration and the scheduler is empty |
| a description with a 1-minute timer, never confirmed | back as before after the timer; `nothing-to-confirm`; BGP session untouched |
| shutting a BGP neighbour | `approval-required` (the approval itself was not given in this run) |
| `no feature ssh` | dry run warns, commit `deny-finding` |
| a change with a `reload` line | `bad-argument` |
| a commit on `nx2` without dry run or timer | allowed (`lab`) |

Against the server directly: a commit while one is pending is refused; `rollback_commit`
restored a description and removed a BGP neighbour; a line the switch does not know is
reported with the switch's message and nothing changes.

## Limits

- **No device diff.** As for `ios`, the dry run's change list is the server's own work, and
  the lines a commit changed are read back after it.
- **Other sessions.** What `configure dual-stage` does when somebody else is configuring
  the switch was not tried. The confirm does compare: if the running configuration is no
  longer what the commit left, it refuses and says so.
- **A rollback restores the whole checkpoint**, so it also undoes what anybody else changed
  on the switch after the commit.
- **A reboot during the timer** comes up with the startup configuration, which a timed
  commit does not touch: the change is gone and so are the job and the schedule, unless
  somebody saved in between.
- **Impact analysis.** Holddown does not yet read what an NX-OS change does to the
  topology ("impact not determined"). The state before and after a commit is read:
  interfaces, OSPF neighbours, routes per VRF, BGP sessions.
- **IS-IS, VRF-aware BGP checks, vPC and VXLAN** were not tried. Lines no rule knows are
  `other`, which needs an approval.
- **NETCONF and NX-API** are not used.
