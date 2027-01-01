"""The router's XML comparison from junos-mcp-server (`diff_format: xml`), read as a
change list and judged by junos_netconf's path rules.

The XML below is what a vSRX running Junos 20.4R3.8 returned on 2027-01-01 for each
change, loaded into its candidate and rolled back; the text beside it is `show | compare`
for the same candidate.
"""
import asyncio
import pathlib
from types import SimpleNamespace

import pytest
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session as connect
from test_proxy import CASES

from holddown import adapters, proxy, redact, upstreams, witness
from holddown import effects as fx
from holddown import policy as pol
from holddown.adapters import junos, junos_xml
from holddown.state import Session


def xml(body):
    return f"<configuration>{body}</configuration>"


def at(path, inner):
    """`inner` under the elements of `path`; a step `name=key` is a list entry."""
    for step in reversed(path.split()):
        name, _, key = step.partition("=")
        inner = f"<{name}>" + (f"<name>{key}</name>" if key else "") + inner + f"</{name}>"
    return xml(inner)


GE0 = "interfaces interface=ge-0/0/0"
EBGP = "protocols bgp group=EBGP"
# name: (the XML, its change list, the text of `show | compare`)
SEEN = {
    "a leaf changed": (
        at(GE0, '<description operation="delete"/>'
                '<description operation="create">changed</description>'),
        ["- interfaces interface[ge-0/0/0] description",
         "+ interfaces interface[ge-0/0/0] description = changed"],
        '[edit interfaces ge-0/0/0]\n-   description "to vsrx2 ge-0/0/0";\n'
        "+   description changed;"),
    "a leaf set to nothing": (
        at(GE0, '<description operation="delete"/><description operation="create"/>'),
        ["- interfaces interface[ge-0/0/0] description",
         "+ interfaces interface[ge-0/0/0] description"],
        '[edit interfaces ge-0/0/0]\n-   description "to vsrx2";\n+   description "";'),
    "a neighbour switched off": (
        at(EBGP, '<neighbor inactive="inactive" operation="merge"><name>10.0.1.2</name>'
                 "</neighbor>"),
        ["+ protocols bgp group[EBGP] neighbor[10.0.1.2] inactive"],
        "[edit protocols bgp group EBGP]\n!      inactive: neighbor 10.0.1.2 { ... }"),
    "a leaf switched off": (
        at(GE0, '<description inactive="inactive" operation="merge">to vsrx2</description>'),
        ["- interfaces interface[ge-0/0/0] description = to vsrx2",
         "+ interfaces interface[ge-0/0/0] description = to vsrx2 (inactive)"],
        '[edit interfaces ge-0/0/0]\n!    inactive: description "to vsrx2";'),
    "a block switched off": (
        at("system services", '<ssh inactive="inactive" operation="merge">\n      </ssh>'),
        ["+ system services ssh inactive"],
        "[edit system services]\n!     inactive: ssh { ... }"),
    "a neighbour removed": (
        at(EBGP, '<neighbor operation="delete"><name>10.0.1.2</name></neighbor>'),
        ["- protocols bgp group[EBGP] neighbor[10.0.1.2] name = 10.0.1.2"],
        "[edit protocols bgp group EBGP]\n-     neighbor 10.0.1.2 {\n"
        '-         description "vsrx2 over ge-0/0/0";\n-     }'),
    "a group made, its neighbour switched off": (
        at("protocols bgp",
           '''<group insert="after" key="[ name='XE' ]" operation="create">'''
           "<name>PROBE</name><type>external</type>"
           '<neighbor inactive="inactive"><name>192.0.2.99</name><peer-as>65099</peer-as>'
           "</neighbor></group>"),
        ["+ protocols bgp group[PROBE] name = PROBE",
         "+ protocols bgp group[PROBE] type = external",
         "+ protocols bgp group[PROBE] neighbor[192.0.2.99] inactive",
         "+ protocols bgp group[PROBE] neighbor[192.0.2.99] name = 192.0.2.99",
         "+ protocols bgp group[PROBE] neighbor[192.0.2.99] peer-as = 65099"],
        "[edit protocols bgp]\n+    group PROBE {\n+        type external;\n"
        "+        inactive: neighbor 192.0.2.99 {\n+            peer-as 65099;\n"
        "+        }\n+    }"),
    "a prefix list and a term": (
        at("policy-options",
           '<prefix-list operation="create"><name>PL</name>'
           "<prefix-list-item><name>10.0.0.0/8</name></prefix-list-item></prefix-list>"
           "<policy-statement><name>EXPORT-LO0</name>"
           '''<term insert="after" key="[ name='lo0' ]" operation="create">'''
           "<name>new</name><from><protocol>static</protocol><protocol>direct</protocol>"
           "</from><then><reject/></then></term></policy-statement>"),
        ["+ policy-options prefix-list[PL] name = PL",
         "+ policy-options prefix-list[PL] prefix-list-item[10.0.0.0/8] name = 10.0.0.0/8",
         "+ policy-options policy-statement[EXPORT-LO0] term[new] name = new",
         "+ policy-options policy-statement[EXPORT-LO0] term[new] from protocol = static",
         "+ policy-options policy-statement[EXPORT-LO0] term[new] from protocol = direct",
         "+ policy-options policy-statement[EXPORT-LO0] term[new] then reject"],
        "[edit policy-options]\n+   prefix-list PL {\n+       10.0.0.0/8;\n+   }\n"
        "[edit policy-options policy-statement EXPORT-LO0]\n+    term new {\n"
        "+        from protocol [ static direct ];\n+        then reject;\n+    }"),
    "a group of the configuration, applied": (
        xml('<groups operation="create"><name>G</name><interfaces><interface>'
            "<name>&lt;ge-*&gt;</name><mtu>1500</mtu></interface></interfaces></groups>"
            '<apply-groups operation="create">G</apply-groups>'),
        ["+ groups[G] name = G",
         "+ groups[G] interfaces interface[<ge-*>] name = <ge-*>",
         "+ groups[G] interfaces interface[<ge-*>] mtu = 1500",
         "+ apply-groups = G"],
        "[edit]\n+  groups {\n+      G {\n+          interfaces {\n"
        "+              <ge-*> {\n+                  mtu 1500;\n+              }\n"
        "+          }\n+      }\n+  }\n+  apply-groups G;"),
    "a policy for traffic to the router": (
        at("security",
           '<policies operation="create"><policy><from-zone-name>lab</from-zone-name>'
           "<to-zone-name>junos-host</to-zone-name><policy><name>P</name>"
           "<match><source-address>any</source-address></match>"
           "<then><permit>\n   </permit></then></policy></policy></policies>"),
        ["+ security policies policy[lab,junos-host] from-zone-name = lab",
         "+ security policies policy[lab,junos-host] to-zone-name = junos-host",
         "+ security policies policy[lab,junos-host] policy[P] name = P",
         "+ security policies policy[lab,junos-host] policy[P] match source-address = any",
         "+ security policies policy[lab,junos-host] policy[P] then permit"],
        "[edit security]\n+   policies {\n+       from-zone lab to-zone junos-host {\n"
        "+           policy P {\n+               match {\n"
        "+                   source-address any;\n+               }\n"
        "+               then {\n+                   permit;\n+               }\n"
        "+           }\n+       }\n+   }"),
    "a filter on the loopback": (
        xml("<interfaces><interface><name>lo0</name><unit><name>0</name><family><inet>"
            '<filter><input><filter-name operation="delete"/>'
            '<filter-name operation="create">F</filter-name></input></filter>'
            "</inet></family></unit></interface></interfaces>"),
        ["- interfaces interface[lo0] unit[0] family inet filter input filter-name",
         "+ interfaces interface[lo0] unit[0] family inet filter input filter-name = F"],
        "[edit interfaces lo0 unit 0 family inet filter]\n-   input OLD;\n+   input F;"),
    "a login and a key": (
        xml('<system><login><user operation="create"><name>probe</name>'
            "<class>read-only</class><authentication><encrypted-password>$6$jJYGlhmy$nqM5"
            "</encrypted-password></authentication></user></login></system>"
            "<protocols><bgp><group><name>EBGP</name>"
            '<authentication-key operation="create">$9$BMp1EyM87s2a</authentication-key>'
            "</group></bgp></protocols>"),
        ["+ system login user[probe] name = probe",
         "+ system login user[probe] class = read-only",
         "+ system login user[probe] authentication encrypted-password = $6$jJYGlhmy$nqM5",
         "+ protocols bgp group[EBGP] authentication-key = $9$BMp1EyM87s2a"],
        "[edit system login]\n+    user probe {\n+        class read-only;\n"
        "+        authentication {\n"
        '+            encrypted-password "$6$jJYGlhmy$nqM5"; ## SECRET-DATA\n'
        "+        }\n+    }\n[edit protocols bgp group EBGP]\n"
        '+    authentication-key "$9$BMp1EyM87s2a"; ## SECRET-DATA'),
    "a static route and a routing instance": (
        xml('<routing-instances operation="create"><instance><name>CUST</name>'
            "<protocols><bgp><group><name>C</name><neighbor><name>192.0.2.5</name>"
            "<peer-as>65010</peer-as></neighbor></group></bgp></protocols>"
            "<instance-type>vrf</instance-type></instance></routing-instances>"
            "<routing-options><static><route><name>198.51.100.0/24</name>"
            '<discard operation="delete"/><next-hop operation="create">10.0.1.2</next-hop>'
            "</route></static></routing-options>"),
        ["+ routing-instances instance[CUST] name = CUST",
         "+ routing-instances instance[CUST] protocols bgp group[C] name = C",
         "+ routing-instances instance[CUST] protocols bgp group[C] neighbor[192.0.2.5] "
         "name = 192.0.2.5",
         "+ routing-instances instance[CUST] protocols bgp group[C] neighbor[192.0.2.5] "
         "peer-as = 65010",
         "+ routing-instances instance[CUST] instance-type = vrf",
         "- routing-options static route[198.51.100.0/24] discard",
         "+ routing-options static route[198.51.100.0/24] next-hop = 10.0.1.2"],
        "[edit]\n+  routing-instances {\n+      CUST {\n+          instance-type vrf;\n"
        "+          protocols {\n+              bgp {\n+                  group C {\n"
        "+                      neighbor 192.0.2.5 {\n"
        "+                          peer-as 65010;\n+                      }\n"
        "+                  }\n+              }\n+          }\n+      }\n+  }\n"
        "[edit routing-options static route 198.51.100.0/24]\n-    discard;\n"
        "+    next-hop 10.0.1.2;"),
    "a group moved and changed": (
        at("protocols bgp",
           '<group insert="first" operation="merge"><name>XE</name></group>'
           '<group><name>XE</name><description operation="delete"/>'
           '<description operation="create">moved</description></group>'),
        ["+ protocols bgp group[XE] insert = first",
         "- protocols bgp group[XE] description",
         "+ protocols bgp group[XE] description = moved"],
        "[edit protocols bgp]\n!    group XE { ... }\n[edit protocols bgp group XE]\n"
        '-    description "xe1";\n+    description moved;'),
    "values that read like a line": (
        xml("<interfaces><interface><name>ge-0/0/0</name>"
            '<description operation="create">a ] b = c \\\\ d; + x</description>'
            '</interface></interfaces><snmp operation="create"><location>line [1]'
            "</location></snmp>"),
        ["+ interfaces interface[ge-0/0/0] description = a ] b = c \\\\\\\\ d; + x",
         "+ snmp location = line [1]"],
        '[edit interfaces ge-0/0/0]\n+   description "a ] b = c \\\\ d; + x";\n'
        '[edit]\n+  snmp {\n+      location "line [1]";\n+  }'),
}
# What the XML leaves out: the router's text names everything that goes.
REMOVED = {
    "all protocols": (
        xml('<protocols operation="delete"/>'), ["- protocols"],
        {"bgp", "routing.igp", "routing.mpls", "routing.static", "system.discovery"}),
    "the services": (
        at("system", '<services operation="delete"/>'), ["- system services"],
        {"lockout.access"}),
    "every interface": (
        xml('<interfaces operation="delete"/>'), ["- interfaces"],
        {"lockout.mgmt", "interface.address", "interface.admin"}),
    "one interface": (
        at("interfaces", '<interface operation="delete"><name>ge-0/0/2</name></interface>'),
        ["- interfaces interface[ge-0/0/2] name = ge-0/0/2"],
        {"interface.address", "interface.l2"}),
    "a unit's family": (
        at(GE0 + " unit=0 family", '<inet operation="delete"/>'),
        ["- interfaces interface[ge-0/0/0] unit[0] family inet"],
        {"interface.address"}),
    "the system": (
        xml('<system operation="delete"/>'), ["- system"],
        {"lockout.aaa", "lockout.access", "lockout.automation", "lockout.mgmt",
         "system.time"}),
    "every routing instance": (
        xml('<routing-instances operation="delete"/>'), ["- routing-instances"],
        {"lockout.mgmt", "bgp", "routing.instance"}),
    "one routing instance": (
        at("routing-instances",
           '<instance operation="delete"><name>CUST</name></instance>'),
        ["- routing-instances instance[CUST] name = CUST"],
        {"lockout.mgmt", "bgp"}),
    "security": (
        xml('<security operation="delete"/>'), ["- security"], {"lockout.filter"}),
    "a group of the configuration": (
        xml('<groups operation="delete"><name>G</name></groups>'),
        ["- groups[G] name = G"], set(junos_xml.EVERY)),
    "all protocols, switched off": (
        xml('<protocols inactive="inactive" operation="merge">\n  </protocols>'),
        ["+ protocols inactive"], {"bgp", "routing.igp"}),
    "every interface, switched on": (
        xml('<interfaces active="active" operation="merge"/>'),
        ["- interfaces inactive"], {"lockout.mgmt", "lockout.filter"}),
}


@pytest.mark.parametrize("name", SEEN)
def test_the_xml_reads_as_a_change_list(name):
    source, listed, _ = SEEN[name]
    assert junos_xml.lines(source) == listed


@pytest.mark.parametrize("name", SEEN)
def test_the_change_list_is_judged_as_the_text_is(name):
    source, listed, text = SEEN[name]
    found = set(junos.PLATFORM.findings("\n".join(listed)))
    # The text parser calls a few statements `other` that the path rules place.
    assert found == set(junos.findings(text)) - {"other"} or found == set(junos.findings(text))


@pytest.mark.parametrize("name", REMOVED)
def test_what_goes_without_its_content_is_judged_as_all_it_can_hold(name):
    source, listed, holds = REMOVED[name]
    assert junos_xml.lines(source) == listed
    assert holds <= set(junos.PLATFORM.findings("\n".join(listed)))


# A filter that goes with what it was applied on filters nothing new: no lockout.
APPLIED = ("- interfaces", "- interfaces interface[ge-0/0/2] name = ge-0/0/2",
           "+ interfaces interface[ge-0/0/2] inactive",
           "- interfaces interface[ge-0/0/0] unit[0] family inet",
           "- routing-instances instance[CUST] name = CUST", "- forwarding-options",
           "- vlans vlan[V] name = V", "- bridge-domains")


@pytest.mark.parametrize("line", APPLIED)
def test_a_filter_applied_in_what_goes_is_no_lockout(line):
    assert "lockout.filter" not in junos.PLATFORM.findings(line)


@pytest.mark.parametrize("line", [
    "- interfaces interface[ge-0/0/2] inactive", "- interfaces inactive",
    "- routing-instances instance[CUST] inactive", "- forwarding-options inactive"])
def test_a_filter_applied_in_what_is_switched_on_is_a_lockout(line):
    assert "lockout.filter" in junos.PLATFORM.findings(line)


@pytest.mark.parametrize("line", [
    "- firewall", "- security", "- security zones", "- security policies",
    "+ firewall inactive", "- interfaces interface[ge-0/0/2] unit[0] family inet filter"])
def test_a_filter_or_a_zone_that_goes_is_still_a_lockout(line):
    assert "lockout.filter" in junos.PLATFORM.findings(line)


def test_a_leaf_that_goes_is_judged_as_itself():
    for line, finding in (
            ("- interfaces interface[ge-0/0/2] description", "description"),
            ("- interfaces interface[ge-0/0/2] mtu", "interface.physical"),
            ("- protocols bgp group[EBGP] neighbor[10.0.1.2] name = 10.0.1.2", "bgp"),
            ("- protocols bgp group[EBGP] name = EBGP", "bgp"),
            ("- system services", "lockout.access")):
        assert junos.PLATFORM.findings(line) == (finding,), line


def test_the_management_port_is_told_by_its_name():
    gone = junos_xml.lines(at("interfaces", '<interface operation="delete">'
                                            "<name>fxp0</name></interface>"))
    assert "lockout.mgmt" in junos.PLATFORM.findings("\n".join(gone))
    named = "- interfaces interface[ge-0/0/3] name = ge-0/0/3"
    assert "lockout.mgmt" not in junos.PLATFORM.findings(named)
    assert "lockout.mgmt" in junos.PLATFORM.findings(named, ["ge-0/0/3"])


@pytest.mark.parametrize("source", [
    at(GE0, '<description operation="replace">x</description>'),
    at(GE0, '<description operation="merge">x</description>'),
    at(GE0, '<description operation="create" frozen="frozen">x</description>'),
    at("protocols bgp", '<group operation="create"><name>A</name>'
                        '<type operation="delete"/></group>'),
    at("protocols bgp", '<group odd="1"><name>A</name></group>'),
])
def test_what_is_not_known_is_never_ignored(source):
    listed = junos_xml.lines(source)
    assert any(line.startswith("? ") for line in listed)
    assert "other" in junos.PLATFORM.findings("\n".join(listed))
    assert fx.Effect(fx.UNKNOWN, "unparsed line") in junos.PLATFORM.effects("\n".join(listed))


def test_a_mark_is_a_line_of_its_own():
    entry = '<interface {}><name>ge-0/0/0</name></interface>'
    for said, line in (
            ('protect="protect" operation="merge"', "+ interfaces interface[ge-0/0/0] protect"),
            ('unprotect="unprotect" operation="merge"',
             "- interfaces interface[ge-0/0/0] protect"),
            ('active="active" operation="merge"',
             "- interfaces interface[ge-0/0/0] inactive")):
        assert junos_xml.lines(at("interfaces", entry.format(said))) == [line]
    assert junos_xml.lines(at(GE0, '<description active="active" operation="merge">x'
                                   "</description>")) == [
        "- interfaces interface[ge-0/0/0] description = x (inactive)",
        "+ interfaces interface[ge-0/0/0] description = x"]


def test_a_key_or_a_value_cannot_read_as_a_path_or_a_second_line():
    listed = junos_xml.lines(at(
        "policy-options",
        '<prefix-list operation="create"><name>a] firewall filter[x</name></prefix-list>'
        '<policy-statement operation="create"><name>P</name>'
        "<description>one\n+ system login user[root] name = root</description>"
        "</policy-statement>"))
    assert len(listed) == 3 and all(line.startswith("+ policy-options ") for line in listed)
    assert junos.PLATFORM.findings("\n".join(listed)) == ("routing.policy",)


@pytest.mark.parametrize("source, says", [
    ("[edit interfaces ge-0/0/0]\n+   description x;", "not XML"),
    ("<configuration-information><configuration-output>[edit]</configuration-output>"
     "</configuration-information>", "not <configuration>"),
    ('<!DOCTYPE c [<!ENTITY a "b">]><configuration/>', "declaration"),
    ("", "not XML"),
])
def test_what_is_not_a_comparison_is_not_read(source, says):
    with pytest.raises(ValueError, match=says):
        junos_xml.lines(source)


def test_the_effects_of_a_change_list():
    def effects(name, table=SEEN):
        return set(junos.PLATFORM.effects("\n".join(table[name][1])))

    E = fx.Effect
    assert effects("a neighbour switched off") == {E(fx.SESSION_DOWN, "10.0.1.2")}
    assert effects("a neighbour removed") == {E(fx.SESSION_DOWN, "10.0.1.2")}
    assert effects("a leaf changed") == {E(fx.NONE, "interface", "description")}
    assert effects("a group moved and changed") == {
        E(fx.NONE, "bgp", "order"), E(fx.NONE, "bgp", "description")}
    assert effects("all protocols", REMOVED) == {E(fx.GROUP_DOWN, "")}
    assert E(fx.LINK_DOWN, "ge-0/0/2") in effects("one interface", REMOVED)
    assert not any(effect.kind == fx.MANAGEMENT
                   for effect in effects("one interface", REMOVED))


def test_what_a_change_list_means_for_bgp():
    def expect(name, table=SEEN):
        return junos.PLATFORM.bgp_expect("\n".join(table[name][1]))

    assert expect("a neighbour switched off") == ({"10.0.1.2": "down"}, False)
    assert expect("a neighbour removed") == ({"10.0.1.2": "down"}, False)
    assert expect("a static route and a routing instance") == (
        {"192.0.2.5@CUST": "up"}, False)
    for name in ("all protocols", "one routing instance", "every routing instance",
                 "a group of the configuration", "all protocols, switched off"):
        assert expect(name, REMOVED) == ({}, True), name
    assert expect("one interface", REMOVED) == ({}, False)
    assert junos.PLATFORM.bgp_expect("- protocols bgp") == ({}, True)
    assert junos.PLATFORM.bgp_expect("- protocols bgp group[EBGP] name = EBGP") == ({}, True)


def test_the_prefix_lists_of_a_change_list():
    changed, _, _ = junos.PLATFORM.filter_lists
    assert changed("\n".join(SEEN["a prefix list and a term"][1])) == {"PL"}
    assert changed("[edit policy-options]\n+   prefix-list PL {\n+       10.0.0.0/8;\n+   }") \
        == {"PL"}


def test_the_text_of_the_router_is_still_read_as_text():
    for _, _, text in SEEN.values():
        assert not junos_xml.is_one(text)
    for _, listed, _ in [*SEEN.values(), *((a, b, None) for a, b, _ in REMOVED.values())]:
        assert junos_xml.is_one("\n".join(listed))
    assert not junos_xml.is_one("") and not junos_xml.is_one("garbage\n")
    assert junos.PLATFORM.findings(SEEN["a leaf changed"][2]) == ("description",)


# -- the replies -----------------------------------------------------------------------

DRY = "Dry run: commit check passed on vsrx1.\nChanges:\n"
DONE = ("Configuration successfully loaded and committed on vsrx1.\n\n\u23f3 Commit is "
        "pending confirmation: vsrx1 will automatically roll back in 1 minute(s) unless "
        "confirm_commit is called for it.\n\nChanges:\n")
CHANGE, LISTED, TEXT = SEEN["a leaf changed"]


def test_a_reply_has_the_change_list_in_place_of_the_xml():
    assert junos_xml.reply(DRY + CHANGE) == DRY + "\n".join(LISTED)
    done = junos_xml.reply(DONE + CHANGE)
    assert done.startswith(junos.SERVER.commit_ok)
    assert junos.SERVER.committed_diff(done) == "\n".join(LISTED)
    assert junos.SERVER.diff_of(junos_xml.reply(DRY + CHANGE)) == "\n".join(LISTED)
    plain = "Error: commit check failed on vsrx1; the candidate was rolled back."
    assert junos_xml.reply(plain) == plain
    assert junos.SERVER.diff_of(junos_xml.reply(DRY + "<configuration/>")) == ""


def test_a_reply_that_cannot_be_read_is_a_failed_dry_run_or_a_commit_that_says_nothing():
    dry = junos_xml.reply(DRY + TEXT)
    assert dry.startswith(junos.SERVER.failure_prefixes) and "nothing was committed" in dry
    done = junos_xml.reply(DONE + TEXT)
    assert done.startswith(junos.SERVER.commit_ok)
    assert junos.SERVER.committed_diff(done) is None


def jmcp(calls, declares=True, commit_xml=None, commit_note="", source=None, config=None):
    """junos-mcp-server as it answers a change to one description: with `declares` it
    has `diff_format`, and gives XML when asked."""
    case, server = CASES["junos"], Server("junos-mcp-server")
    policy = pol.load(case["policy"])
    a = policy.adapter
    props = {name: {} for name in (a.router, a.command, a.config, a.dry_run, a.timer,
                                   a.comment)}
    if declares:
        props["diff_format"] = {"type": "string", "enum": ["text", "xml"]}
    source = source or at(GE0, '<description operation="create">to-vsrx2</description>')

    @server.list_tools()
    async def list_tools():
        return [types.Tool(name=n, inputSchema={"type": "object", "properties": props})
                for n in [*policy.read, *policy.command, policy.commit, policy.confirm]]

    @server.call_tool(validate_input=False)
    async def call_tool(name, args):
        calls.append((name, args))
        as_xml = declares and args.get("diff_format") == "xml"
        if name == policy.commit and args.get(a.dry_run):
            text = DRY + source if as_xml else case["dry_run_reply"]
        elif name == policy.commit:
            text = (DONE + (commit_xml or source) if as_xml else case["commit_reply"])
            text += commit_note
        elif name == policy.confirm:
            text = case["confirm_reply"]
        elif args.get(a.command) == junos_xml.HELD:
            if config is None:
                raise ValueError("no configuration")
            text = config
        else:
            text = "some output"
        return [types.TextContent(type="text", text=text)]

    return policy, server


def through(server, policy, steps):
    session = Session()

    async def main():
        async with connect(server) as upstream:
            async with connect(proxy.build(upstream, policy, session)) as agent:
                tools = (await agent.list_tools()).tools
                return tools, [await agent.call_tool(name, args) for name, args in steps]

    tools, results = asyncio.run(main())
    return session, tools, results


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path))


def change(policy, **more):
    a, case = policy.adapter, CASES["junos"]
    return policy.commit, {a.router: "vsrx1", a.config: case["config"], **more}


def a_change(policy):
    a, case = policy.adapter, CASES["junos"]
    return [change(policy, **{a.dry_run: True}), change(policy, **case["timer"]),
            (case["command_tool"], {a.router: "vsrx1", a.command: case["show"]}),
            (policy.confirm, {a.router: "vsrx1"})]


def test_the_proxy_asks_for_xml_and_the_agent_reads_a_change_list():
    calls = []
    policy, server = jmcp(calls)
    session, tools, results = through(server, policy, a_change(policy))
    assert [r.isError for r in results] == [False, False, False, False]
    line = "+ interfaces interface[ge-0/0/0] description = to-vsrx2"
    assert results[0].content[0].text == DRY + line
    assert "<configuration" not in "".join(
        block.text for result in results for block in result.content)
    # Every call of the commit tool asked for XML, and the agent is not shown the argument.
    asked = [args.get("diff_format") for name, args in calls if name == policy.commit]
    assert asked and set(asked) == {"xml"}
    commit = next(tool for tool in tools if tool.name == policy.commit)
    assert "diff_format" not in commit.inputSchema["properties"]


def test_the_agent_cannot_choose_the_form():
    calls = []
    policy, server = jmcp(calls)
    _, _, results = through(server, policy, [
        change(policy, **{policy.adapter.dry_run: True, "diff_format": "text"})])
    assert results[0].isError and "(unknown-argument)" in results[0].content[0].text
    assert not calls


def test_a_server_without_the_argument_is_read_as_text():
    calls = []
    policy, server = jmcp(calls, declares=False)
    session, _, results = through(server, policy, a_change(policy))
    assert [r.isError for r in results] == [False, False, False, False]
    assert results[0].content[0].text == CASES["junos"]["dry_run_reply"]
    assert not any("diff_format" in args for _, args in calls)


def test_a_commit_that_changed_something_else_is_not_confirmed():
    calls = []
    more = xml("<interfaces><interface><name>ge-0/0/0</name>"
               '<description operation="create">to-vsrx2</description></interface>'
               '</interfaces><system><services><ssh operation="delete"/></services></system>')
    policy, server = jmcp(calls, commit_xml=more)
    session, _, results = through(server, policy, a_change(policy))
    assert "(commit-differs)" in results[3].content[0].text
    assert session.pending["vsrx1"].differs


def test_a_commit_whose_xml_cannot_be_read_is_not_confirmed():
    calls = []
    policy, server = jmcp(calls, commit_xml="<configuration><interfaces>")
    _, _, results = through(server, policy, a_change(policy))
    assert not results[1].isError
    assert "does not say what changed" in results[3].content[0].text


def test_the_wrapper_is_put_on_once_and_asks_only_the_commit_tool():
    policy = pol.load(CASES["junos"]["policy"])
    sent = []

    class Session_:
        async def list_tools(self):
            return SimpleNamespace(tools=[types.Tool(
                name=policy.commit, inputSchema={"type": "object", "properties": {
                    "diff_format": {}, "config_text": {}}})])

        async def call_tool(self, name, args=None):
            sent.append((name, args))
            return types.CallToolResult(content=[types.TextContent(
                type="text", text=DRY + CHANGE)], isError=False)

    one = upstreams.single(Session_(), policy)
    assert upstreams.single(one, policy) is one
    # A call that comes before the tools were listed, as a sweep's does.
    reply = asyncio.run(one.call_tool(policy.commit, {"dry_run": True}))
    assert reply.content[0].text == DRY + "\n".join(LISTED)
    asyncio.run(one.call_tool("get_junos_config", {"router_name": "vsrx1"}))
    # The change list names nothing as a whole, so the configuration is not read.
    assert sent == [(policy.commit, {"dry_run": True, "diff_format": "xml"}),
                    ("get_junos_config", {"router_name": "vsrx1"})]
    srl = pol.load(CASES["srlinux"]["policy"])
    plain = Session_()
    assert upstreams.single(plain, srl) is plain


def test_one_of_several_servers_is_asked_for_xml_too():
    sent = []

    class Jmcp:
        def __init__(self, declares):
            self.declares = declares

        async def list_tools(self):
            properties = {"config_text": {}, **({"diff_format": {}} if self.declares else {})}
            return SimpleNamespace(tools=[types.Tool(
                name="load_and_commit_config",
                inputSchema={"type": "object", "properties": properties})])

        async def call_tool(self, name, args=None):
            sent.append(args)
            return types.CallToolResult(content=[types.TextContent(
                type="text", text=DRY + (CHANGE if "diff_format" in args else TEXT))],
                isError=False)

    for declares, listed in ((True, "\n".join(LISTED)), (False, TEXT)):
        several = upstreams.Upstreams(
            SimpleNamespace(upstreams={"junos_mcp_server": {}}, platforms={}),
            {"junos_mcp_server": Jmcp(declares)})
        server = several.servers["junos_mcp_server"]
        # Before the tools were listed, as a sweep calls.
        reply = asyncio.run(several._send(server, "load_and_commit_config", {"dry_run": True}))
        assert reply.content[0].text == DRY + listed
        assert ("diff_format" in sent[-1]) is declares
        shown = several.offers["junos_mcp_server"]["load_and_commit_config"]
        assert "diff_format" not in shown.inputSchema["properties"]


def test_the_witness_holds_a_change_list_by_its_findings_and_text_line_by_line():
    a = junos.PLATFORM
    by_text = SimpleNamespace(diff=TEXT, findings=("description",))
    assert witness.differs(a, by_text, TEXT, redact.Redactor()) == ""
    by_list = SimpleNamespace(diff="\n".join(LISTED), findings=("description",))
    assert witness.differs(a, by_list, TEXT, redact.Redactor()) == ""
    more = TEXT + "\n[edit system services]\n-    ssh;"
    assert "lockout.access" in witness.differs(a, by_list, more, redact.Redactor())
    assert "not the diff" in witness.differs(a, by_text, more, redact.Redactor())


# -- what a statement holds that the comparison names as a whole -------------------------

CONFIG = """set version 20.4R3.8
set groups G interfaces ge-0/0/3 description spare
set groups WIDE firewall filter F term a then accept
set system services ssh
set interfaces ge-0/0/2 description "to vsrx2 (second link)"
set interfaces ge-0/0/2 unit 0 family inet address 10.0.0.1/24
set interfaces ge-0/0/20 description "not this one"
set interfaces ge-0/0/5 unit 0 family inet filter input PROTECT
set interfaces ge-0/0/6 description plain
set interfaces ge-0/0/6 mtu 9000
set interfaces fxp0 unit 0 family inet address 192.0.2.10/24
set protocols bgp group XE type external
set protocols bgp group XE neighbor 192.168.15.21 peer-as 65001
set protocols bgp group IN neighbor 10.0.1.2 peer-as 65001
set security policies from-zone lab to-zone junos-host policy P then permit
set routing-instances CUST interface ge-0/0/7.0
deactivate interfaces ge-0/0/5
deactivate interfaces ge-0/0/6
deactivate interfaces ge-0/0/6 mtu
protect interfaces ge-0/0/6
"""
GROUP = "- groups[G] name = G"
PORT = "- interfaces interface[ge-0/0/2] name = ge-0/0/2"
XE = ["protocols bgp group XE type external",
      "protocols bgp group XE neighbor 192.168.15.21 peer-as 65001"]
HOLDS = {
    GROUP: (["- groups G interfaces ge-0/0/3 description spare"], {"description"}),
    "- groups[WIDE] name = WIDE": (
        ["- groups WIDE firewall filter F term a then accept"], {"lockout.filter"}),
    "- groups[G] interfaces interface[ge-0/0/3] name = ge-0/0/3": (
        ["- groups G interfaces ge-0/0/3 description spare"], {"description"}),
    PORT: (['- interfaces ge-0/0/2 description "to vsrx2 (second link)"',
            "- interfaces ge-0/0/2 unit 0 family inet address 10.0.0.1/24"],
           {"description", "interface.address"}),
    # Switched on: what is in it comes into force, a filter too.
    "- interfaces interface[ge-0/0/5] inactive": (
        ["+ interfaces ge-0/0/5 unit 0 family inet filter input PROTECT"],
        {"lockout.filter"}),
    # What is switched off inside it stays off, and a mark changes nothing.
    "- interfaces interface[ge-0/0/6] inactive": (
        ["+ interfaces ge-0/0/6 description plain"], {"description"}),
    "+ protocols bgp group[XE] inactive": ([f"- {one}" for one in XE], {"bgp"}),
    "- protocols bgp group[XE] name = XE": ([f"- {one}" for one in XE], {"bgp"}),
    "- protocols": ([*(f"- {one}" for one in XE),
                     "- protocols bgp group IN neighbor 10.0.1.2 peer-as 65001"], {"bgp"}),
    # A removed leaf comes without its value.
    "- interfaces interface[ge-0/0/2] description": (
        ['- interfaces ge-0/0/2 description "to vsrx2 (second link)"'], {"description"}),
    "- security policies policy[lab,junos-host] policy[P] name = P": (
        ["- security policies from-zone lab to-zone junos-host policy P then permit"],
        {"lockout.filter"}),
    "- routing-instances instance[CUST] name = CUST": (
        ["- routing-instances CUST interface ge-0/0/7.0"], {"routing.instance"}),
    # Every interface that is in force, the management port among them.
    "- interfaces": (
        ['- interfaces ge-0/0/2 description "to vsrx2 (second link)"',
         "- interfaces ge-0/0/2 unit 0 family inet address 10.0.0.1/24",
         '- interfaces ge-0/0/20 description "not this one"',
         "- interfaces fxp0 unit 0 family inet address 192.0.2.10/24"],
        {"description", "interface.address", "lockout.mgmt"}),
}


def with_held(line, config=CONFIG):
    found = junos_xml.held([line], config)
    return "\n".join([line, *(junos_xml.INDENT + row for row in found.get(line, ()))])


@pytest.mark.parametrize("line", HOLDS)
def test_what_a_statement_holds_is_read_from_the_configuration(line):
    rows, holds = HOLDS[line]
    assert junos_xml.held([line], CONFIG) == {line: rows}
    diff = with_held(line)
    assert junos_xml.is_one(diff)
    assert set(junos.PLATFORM.findings(diff)) == holds


def test_a_removed_interface_without_a_filter_is_no_lockout_and_one_switched_on_with_one_is():
    assert not any(f.startswith("lockout") for f in junos.PLATFORM.findings(with_held(PORT)))
    on = with_held("- interfaces interface[ge-0/0/5] inactive")
    assert "lockout.filter" in junos.PLATFORM.findings(on)
    assert "lockout.filter" not in junos.PLATFORM.findings(
        with_held("- interfaces interface[ge-0/0/6] inactive"))


@pytest.mark.parametrize("line, config", [
    ("- interfaces interface[ge-9/9/9] name = ge-9/9/9", CONFIG),  # not in it
    (GROUP, ""), (GROUP, "error: syntax error"), (GROUP, None),
    (GROUP, "1 validation error for TextContent"),
    ("- system services ssh", CONFIG),                           # holds nothing more
    # Named otherwise in the CLI than in the XML: not found, so not guessed.
    ("- system login user[bob] authentication", CONFIG),
])
def test_what_cannot_be_read_is_judged_as_all_it_can_hold(line, config):
    assert junos_xml.held([line], config) == {}
    assert with_held(line, config) == line
    assert set(junos.PLATFORM.findings(line)) >= junos_xml.beneath(
        junos_xml._whole(junos_xml.parse_line(line)))


def test_only_the_lines_of_the_proxy_say_what_a_statement_holds():
    # The router's own lines for a change inside a block that is switched on do not
    # say what else is in the block.
    on = "- interfaces interface[ge-0/0/6] inactive"
    theirs = on + "\n+ interfaces interface[ge-0/0/6] description = plain"
    assert "lockout.filter" not in junos.PLATFORM.findings(with_held(on))
    assert "lockout.filter" in junos.PLATFORM.findings(theirs)
    # A line the proxy added is not looked up again.
    assert junos_xml.held(with_held(on).splitlines(), CONFIG) == junos_xml.held([on], CONFIG)


def test_a_statement_is_found_by_its_words_and_not_by_its_start():
    # ge-0/0/2 is not ge-0/0/20, and a quoted word is one word.
    found = junos_xml.held([PORT], CONFIG)[PORT]
    assert not any("ge-0/0/20" in row for row in found)
    config = 'set groups "A B" system host-name r1\nset groups A system host-name r2\n'
    assert junos_xml.held(["- groups[A B] name = A B"], config) == {
        "- groups[A B] name = A B": ['- groups "A B" system host-name r1']}


def test_the_effects_of_what_a_statement_holds():
    E = fx.Effect
    for line in ("+ protocols bgp group[XE] inactive", "- protocols bgp group[XE] name = XE"):
        gone = set(junos.PLATFORM.effects(with_held(line)))
        assert {E(fx.SESSION_DOWN, "192.168.15.21"), E(fx.GROUP_DOWN, "XE")} <= gone
        # The other group is not touched.
        assert not any(e.target in ("", "IN", "10.0.1.2") for e in gone), gone
        assert junos.PLATFORM.bgp_expect(with_held(line)) == (
            {"192.168.15.21": "down"}, True)
    assert junos.PLATFORM.bgp_expect(with_held("- protocols")) == (
        {"192.168.15.21": "down", "10.0.1.2": "down"}, True)
    group = set(junos.PLATFORM.effects(with_held(GROUP)))
    assert not any(effect.kind in (fx.UNKNOWN, fx.MANAGEMENT) for effect in group)
    port = set(junos.PLATFORM.effects(with_held(PORT)))
    assert E(fx.LINK_DOWN, "ge-0/0/2") in port
    assert not any(effect.kind == fx.MANAGEMENT for effect in port)
    on = set(junos.PLATFORM.effects(with_held("- interfaces interface[ge-0/0/5] inactive")))
    assert E(fx.LINK_UP, "ge-0/0/5") in on
    assert any(effect.kind == fx.MANAGEMENT for effect in on)


def test_a_prefix_list_in_what_a_statement_holds_is_a_changed_list():
    config = "set groups G policy-options prefix-list MGMT 10.0.0.0/8\n"
    assert junos.PLATFORM.filter_lists[0](with_held(GROUP, config)) == {"MGMT"}


def test_a_reply_is_filled_under_each_line_and_nowhere_else():
    text = DRY + "\n".join([GROUP, "+ system host-name = r1"])
    assert junos_xml.whole_lines(text) == [GROUP]
    found = junos_xml.held(junos_xml.whole_lines(text), CONFIG)
    assert junos_xml.filled(text, found) == DRY + "\n".join(
        [GROUP, *(junos_xml.INDENT + row for row in HOLDS[GROUP][0]),
         "+ system host-name = r1"])
    assert junos_xml.filled(text, {}) == text
    assert junos_xml.whole_lines("Error: no") == []
    # A leaf that is given a new value is not looked up.
    assert junos_xml.whole_lines(DRY + "\n".join(LISTED)) == []


REMOVAL = xml('<groups operation="delete"><name>G</name></groups>')


def test_the_proxy_reads_what_a_removed_group_holds_and_the_commit_is_held_to_it():
    calls = []
    policy, server = jmcp(calls, source=REMOVAL, config=CONFIG)
    session, tools, results = through(server, policy, a_change(policy))
    assert [r.isError for r in results] == [False, False, False, False], [
        r.content[0].text for r in results]
    listed = "\n".join([GROUP, *(junos_xml.INDENT + row for row in HOLDS[GROUP][0])])
    assert results[0].content[0].text == DRY + listed
    # The commit's own list names the group only: it is filled with what the dry run read.
    assert listed in results[1].content[0].text
    assert any(args.get(policy.adapter.command) == junos_xml.HELD for _, args in calls)


def test_a_group_whose_content_cannot_be_read_is_refused_as_a_lockout():
    calls = []
    policy, server = jmcp(calls, source=REMOVAL)
    _, _, results = through(server, policy, a_change(policy)[:2])
    assert results[0].content[0].text == DRY + GROUP
    assert results[1].isError and "lockout" in results[1].content[0].text


def said(text):
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)],
                                isError=False)


def test_a_commit_is_not_filled_with_what_no_dry_run_read():
    memory, a = {}, junos.PLATFORM
    asked = []

    async def call(tool, args):
        asked.append((tool, args))
        return said(CONFIG)

    async def fill(text, router="vsrx1", **more):
        reply = await upstreams.diff_filled(a, junos.SERVER, said(text),
                                            {"router_name": router, **more}, memory, call)
        return reply.content[0].text

    async def main():
        assert await fill(DONE + GROUP) == DONE + GROUP
        dry = await fill(DRY + GROUP, dry_run=True)
        assert junos_xml.INDENT in dry
        assert asked == [("execute_junos_command", {
            "router_name": "vsrx1", "command": "show configuration | display set"})]
        assert (await fill(DONE + GROUP)).endswith(dry.split("Changes:")[1])
        assert await fill(DONE + GROUP, router="vsrx2") == DONE + GROUP
        assert len(asked) == 1                  # a commit reads nothing
    asyncio.run(main())


# -- the same for Junos behind multivendor-netconf-mcp -----------------------------------

NETCONF = adapters.get("junos_netconf")
OFF = "+ interfaces interface[ge-0/0/2] inactive"
ON = "- interfaces interface[ge-0/0/5] inactive"


def test_over_netconf_a_statement_switched_off_or_on_is_read_from_the_configuration():
    asked = []

    async def call(tool, args):
        asked.append((tool, args))
        return said(CONFIG)

    async def fill(line):
        reply = await upstreams.diff_filled(
            NETCONF, NETCONF.server, said("Dry run: validated by r1.\nChanges:\n" + line),
            {"router_name": "r1", "dry_run": True}, {}, call)
        return reply.content[0].text.split("Changes:\n")[1]

    # A reply that gives its text a second time, as this server's do, is filled in both.
    twice = said("Dry run: validated by r1.\nChanges:\n" + OFF)
    twice.structuredContent = {"result": twice.content[0].text}
    both = asyncio.run(upstreams.diff_filled(
        NETCONF, NETCONF.server, twice, {"router_name": "r1", "dry_run": True}, {}, call))
    assert junos_xml.INDENT in both.content[0].text
    assert both.structuredContent == {"result": both.content[0].text}
    asked.clear()
    off, on = asyncio.run(fill(OFF)), asyncio.run(fill(ON))
    assert asked[0] == ("get_config", {"router_name": "r1", "format": "set"})
    assert off.splitlines()[1:] == [
        '    - interfaces ge-0/0/2 description "to vsrx2 (second link)"',
        "    - interfaces ge-0/0/2 unit 0 family inet address 10.0.0.1/24"]
    assert NETCONF.findings(off) == ("description", "interface.address")
    assert on.splitlines()[1:] == [
        "    + interfaces ge-0/0/5 unit 0 family inet filter input PROTECT"]
    assert NETCONF.findings(on) == ("lockout.filter",)
    assert fx.Effect(fx.LINK_DOWN, "ge-0/0/2") in NETCONF.effects(off)
    group = "+ protocols bgp group[XE] inactive"
    assert NETCONF.bgp_expect(with_held(group)) == ({"192.168.15.21": "down"}, True)


def test_over_netconf_what_was_not_read_is_all_it_can_hold():
    assert "lockout.filter" in NETCONF.findings(ON)
    assert "lockout.filter" not in NETCONF.findings(OFF)
    assert {"interface.address", "interface.l2"} <= set(NETCONF.findings(OFF))


def test_over_netconf_a_removal_names_every_leaf_and_is_not_looked_up():
    # The server compares two configurations: what goes is in the list.
    gone = ("- interfaces interface[ge-0/0/2] name = ge-0/0/2\n"
            "- interfaces interface[ge-0/0/2] description = to vsrx2")
    assert junos_xml.whole_lines("Changes:\n" + gone, True) == []
    assert junos_xml.whole_lines("Changes:\n" + gone) != []
    assert NETCONF.findings(gone) == ("description",)
    assert NETCONF.findings("- interfaces interface[ge-0/0/2] mtu") == ("interface.physical",)


@pytest.mark.parametrize("sign", "+-")
def test_over_netconf_an_entry_is_judged_by_what_is_in_it(sign):
    listed = [f"{sign} groups[G] name = G",
              f"{sign} groups[G] interfaces interface[ge-0/0/7] name = ge-0/0/7",
              f"{sign} groups[G] interfaces interface[ge-0/0/7] description = spare"]
    assert NETCONF.findings("\n".join(listed)) == ("description",)
    assert NETCONF.findings(listed[0]) == ("other",)
    assert not any(effect.kind == fx.UNKNOWN for effect in NETCONF.effects("\n".join(listed)))


def test_one_netconf_server_is_wrapped_where_a_platform_reads_the_configuration():
    lab = pathlib.Path(__file__).parent.parent / "lab"
    policy = pol.load(lab / "junos-netconf" / "policy.yaml")
    assert isinstance(upstreams.single(object(), policy), upstreams.Single)
    # One whose platforms are told all they need by the change list is asked as before.
    plain = object()
    assert upstreams.single(plain, pol.load(CASES["iosxe"]["policy"])) is plain


def test_a_new_entry_is_judged_by_what_is_put_in_it():
    made = xml('<groups operation="create"><name>G</name><interfaces><interface>'
               '<name>ge-0/0/7</name><description>spare</description></interface>'
               '</interfaces></groups>')
    listed = junos_xml.lines(made)
    assert listed == ["+ groups[G] name = G",
                      "+ groups[G] interfaces interface[ge-0/0/7] name = ge-0/0/7",
                      "+ groups[G] interfaces interface[ge-0/0/7] description = spare"]
    assert junos.PLATFORM.findings("\n".join(listed)) == ("description",)
    assert not any(effect.kind == fx.UNKNOWN
                   for effect in junos.PLATFORM.effects("\n".join(listed)))
    # An entry with nothing in it, where no rule reads its place, is still `other`.
    assert junos.PLATFORM.findings(listed[0]) == ("other",)
    assert junos.PLATFORM.findings("\n".join(listed[:2])) == ("other",)
    # Another entry's lines do not stand for this one's, and a rule's finding stays.
    assert "other" in junos.PLATFORM.findings("+ groups[G] name = G\n+ groups[GG] x = 1")
    assert junos.PLATFORM.findings(
        "+ protocols bgp group[N] name = N\n+ protocols bgp group[N] type = external"
    ) == ("bgp",)
    assert "lockout.aaa" in junos.PLATFORM.findings(
        "+ groups[G] name = G\n+ groups[G] system login user[x] name = x\n"
        "+ groups[G] system login user[x] uid = 2000")


def test_a_statement_switched_back_on_and_unprotected_as_a_vsrx_gives_them():
    # Junos 20.4R3.8, 2027-01-01: a group that was committed protected, with an
    # interface in it switched off.
    both = xml("""<groups unprotect="unprotect" operation="merge">
    <name>HDTEST</name>
    <interfaces>
      <interface active="active" operation="merge">
        <name>ge-0/0/7</name>
        <mtu operation="delete"/>
        <mtu operation="create">9000</mtu>
      </interface>
    </interfaces>
  </groups>""")
    on = "- groups[HDTEST] interfaces interface[ge-0/0/7] inactive"
    assert junos_xml.lines(both) == [
        "- groups[HDTEST] protect", on,
        "- groups[HDTEST] interfaces interface[ge-0/0/7] mtu",
        "+ groups[HDTEST] interfaces interface[ge-0/0/7] mtu = 9000"]
    assert junos_xml.lines(xml(
        '<groups unprotect="unprotect" operation="merge">\n    <name>HDTEST</name>\n  '
        '</groups>')) == ["- groups[HDTEST] protect"]
    # What the router's `display set` showed for it.
    config = ('set groups HDTEST interfaces ge-0/0/7 description "holddown test"\n'
              "set groups HDTEST interfaces ge-0/0/7 mtu 1600\n"
              "deactivate groups HDTEST interfaces ge-0/0/7\nprotect groups HDTEST\n")
    assert junos_xml.held([on], config) == {on: [
        '+ groups HDTEST interfaces ge-0/0/7 description "holddown test"',
        "+ groups HDTEST interfaces ge-0/0/7 mtu 1600"]}


# -- protect and unprotect ---------------------------------------------------------------

# From the vSRX (Junos 20.4R3.8, 2027-01-01): a protected leaf unprotected, and the same
# leaf unprotected and changed under a group that is unprotected too.
UNPROTECT_LEAF = xml("""<groups>
    <name>HDTEST</name>
    <interfaces>
      <interface>
        <name>ge-0/0/7</name>
        <description unprotect="unprotect" operation="merge">holddown test</description>
      </interface>
    </interfaces>
  </groups>""")
UNPROTECT_AND_CHANGE = xml("""<groups unprotect="unprotect" operation="merge">
    <name>HDTEST</name>
    <interfaces>
      <interface>
        <name>ge-0/0/7</name>
        <description operation="delete" protect="protect"/>
        <description operation="create" unprotect="unprotect">changed</description>
      </interface>
    </interfaces>
  </groups>""")
PROTECT_TEXT = {
    "a block unprotected": "[edit groups]\n!   unprotect: HDTEST { ... }\n",
    "a leaf unprotected": ("[edit groups HDTEST interfaces ge-0/0/7]\n"
                           '!     unprotect: description "holddown test";\n'),
    "a leaf protected": '[edit interfaces ge-0/0/2]\n!    protect: description "x";\n',
    "a protected leaf changed": ("[edit groups HDTEST interfaces ge-0/0/7]\n"
                                 '-    protect: description "holddown test";\n'
                                 "+    description changed;\n"),
    "a protected block made": ("[edit groups]\n+  protect: HDT2 {\n+      system {\n"
                               '+          location building "x";\n+      }\n+  }\n'),
}


@pytest.mark.parametrize("source", [
    xml('<groups unprotect="unprotect" operation="merge"><name>G</name></groups>'),
    xml('<groups protect="protect" operation="merge"><name>G</name></groups>'),
    UNPROTECT_LEAF, UNPROTECT_AND_CHANGE,
    at(GE0, '<description protect="protect" operation="merge">to-vsrx2</description>'),
])
def test_a_protection_put_on_or_taken_off_is_refused_in_the_xml(source):
    listed = "\n".join(junos_xml.lines(source))
    for a in (junos.PLATFORM, NETCONF):
        assert "lockout.protect" in a.findings(listed), listed


@pytest.mark.parametrize("name", PROTECT_TEXT)
def test_a_protection_put_on_or_taken_off_is_refused_in_the_text(name):
    assert "lockout.protect" in junos.findings(PROTECT_TEXT[name])


def test_a_statement_that_stays_protected_or_only_says_the_word_is_not_one():
    beside = ("[edit groups]\n   protect: HDTEST { ... }\n"
              "[edit interfaces ge-0/0/2]\n+   description x;\n")
    assert junos.findings(beside) == ("description",)
    assert junos.PLATFORM.findings(
        "+ interfaces interface[x] description = uplink (protected)") == ("description",)
    assert junos.PLATFORM.findings(
        "+ protocols mpls interface[x] link-protection") != ("lockout.protect",)


@pytest.mark.parametrize("text, refused", [
    ("unprotect groups HDTEST", True),
    ("set system host-name r1\n  protect interfaces ge-0/0/0", True),
    ("interfaces { protect: ge-0/0/0 { unit 0; } }", True),
    ("system {\n    unprotect: host-name r1;\n}", True),
    ('<configuration><groups unprotect="unprotect"><name>G</name></groups></configuration>',
     True),
    ("<configuration><system protect = 'protect'/></configuration>", True),
    ('set interfaces ge-0/0/0 description "protect: core"', False),
    ("set interfaces ge-0/0/0 description protect", False),
    ("set protocols mpls protection x", False),
    ("delete firewall filter protect", False),
    ("<configuration><system><host-name>protect</host-name></system></configuration>",
     False),
])
def test_a_change_that_protects_or_unprotects_is_not_sent_to_the_router(text, refused):
    for a in (junos.PLATFORM, NETCONF):
        assert bool(a.config_problem(text)) is refused


def test_the_proxy_refuses_a_protect_before_any_dry_run():
    # A dry run of one leaves the mark in the router's candidate configuration.
    calls = []
    policy, server = jmcp(calls)
    a = policy.adapter
    _, _, results = through(server, policy, [
        (policy.commit, {a.router: "vsrx1", a.config: "protect interfaces ge-0/0/2",
                         a.dry_run: True})])
    assert results[0].isError and "protect" in results[0].content[0].text
    assert not any(name == policy.commit for name, _ in calls)


def test_a_denied_change_is_told_for_what_it_is():
    assert "management access to r1" in pol.danger(["lockout.aaa"], "r1")
    assert "management access" in pol.danger(["lockout.aaa", "lockout.protect"])
    assert pol.danger(["lockout.protect"], "r1") == (
        "puts a protection against changes on a statement or takes one off on r1")
