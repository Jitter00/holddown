# Arista EOS over NETCONF: the `eos` adapter

What the `eos` adapter expects of its upstream server, how a change is written and rolled back, and how EOS behaved when this was built. A lab to try it in is in [`lab/ceos/`](../lab/ceos/README.md).

## The server

The same server as for IOS XE ([iosxe.md](iosxe.md)), with `"platform": "eos"` in the device list. Its own notes on
EOS are in its
[docs/arista.md](https://github.com/Jitter00/multivendor-netconf-mcp/blob/main/docs/arista.md).
What differs on EOS:

- **A change is XML in the OpenConfig models**, for example:

      <interfaces xmlns="http://openconfig.net/yang/interfaces">
        <interface><name>Ethernet1</name>
          <config><description>to eos2</description></config>
        </interface>
      </interfaces>

- **A line of the dry run starts with the name of its model's top element**, and a setting
  sits in a `config` container:
  `+ interfaces interface[Ethernet1] config description = to eos2`,
  `+ network-instances network-instance[default] protocols protocol[oc-pol-types:BGP,BGP] bgp neighbors neighbor[10.0.4.2] config enabled = false`.
  Holddown judges it by its element names alone, as for IOS XE.
- **The rollback timer is a job in the switch's own scheduler.** EOS has no confirmed commit
  over NETCONF. With a timer the server saves the running configuration to flash and, in
  the same commit as the change, sets a job that puts that copy back. A confirm takes the
  job out and saves. The switch needs no server and no agent to roll back, as with a
  confirmed commit; what differs is that the job is configuration, so somebody on the
  command line sees it (`show schedule summary`) and can remove it.
- **The shortest timer is 10 seconds**, and the server's login has to be allowed to configure
  `schedule` (`network-admin` is).
- **A confirm saves the configuration.** A commit without a timer does too.
- **A confirm is refused when somebody else configured the switch during the timer.** The
  job puts back a copy of the whole configuration, so their work would be lost if the timer
  runs out, and saved with the change by a confirm. The server keeps the configuration as
  it was right after the commit and compares it with the switch's before it confirms; when
  something else changed, it lists it and confirms nothing. A person decides on the switch.
  (multivendor-netconf-mcp, branch `fix/foreign-candidate`, not yet released.)

## How EOS behaved

Found on cEOS-lab 4.35.0F, while building this:

- **The dry run checks less than on the other platforms.** EOS has no `validate`: the
  switch checks a change against the models when it is loaded, and the rest at the commit.
- **A commit can answer "ok" and apply less than the dry run showed.** The server lists
  what was not applied under its change list. Holddown then finds the commit's list
  different from the dry run's, does not confirm, and the switch rolls back.
- **A setting given its default value is one of those.** A neighbour switched off with
  `<enabled>false</enabled>` is not switched on by `<enabled>true</enabled>`: the switch
  takes the leaf away instead, the commit's list differs from the dry run's, and on a
  production switch the change is not confirmed. Remove the leaf to switch the neighbour on:

      <config><enabled xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" nc:operation="remove"/></config>

- **The switch rolled back on time.** With 20-second timers the configuration was back 21
  seconds after the commit. The server's own look comes 15 seconds after the timer, and
  Holddown's 45 seconds after it.
- **Only OpenConfig is compared.** A setting that has no place in the switch's OpenConfig
  models cannot be changed through this server, and Holddown refuses a change written in
  any other model, Arista's own `<commands>` element for CLI lines included.
- **`show ... > flash:file` writes a file** in privileged mode, as `| redirect` and `| tee`
  do. Holddown refuses commands that contain a pipe or a `>`.
- **A neighbour's description comes first on its line in `show ip bgp summary`.** Holddown
  reads the line from its end, so a description cannot pass for a session.
