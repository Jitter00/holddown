"""The Cisco IOS XE (NETCONF) adapter: its change classifier and the rules applied through it."""
import importlib.util
import re
from pathlib import Path

import pytest

from holddown import policy as pol
from holddown.state import Plan, Session

LAB = Path(__file__).parents[1] / "lab"
# The lab's own policy, so the shipped example is the one that is tested.
POLICY = pol.load(LAB / "cml-iosxe" / "policy.yaml")
XE = POLICY.adapter
TOOL = "load_and_commit_config"
NATIVE = '<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">%s</native>'
BGP = NATIVE % ('<router><bgp xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-bgp"><id>65001</id>'
                "<neighbor><id>10.0.2.2</id><shutdown/></neighbor></bgp></router>")
DESC = NATIVE % ("<interface><GigabitEthernet><name>2</name><description>to xe2</description>"
                 "</GigabitEthernet></interface>")
USER = NATIVE % "<username><name>other</name><privilege>15</privilege></username>"
# Change lists as the lab server printed them on a Catalyst 8000V, IOS XE 17.13.
BGP_DIFF = "+ router bgp[65001] neighbor[10.0.2.2] shutdown"
DESC_DIFF = "+ interface GigabitEthernet[2] description = to xe2"
USER_DIFF = "+ username[other] name = other\n+ username[other] privilege = 15"


def commit(router, text, **extra):
    return {"router_name": router, "config_text": text, **extra}


def planned(router, text, diff):
    session = Session()
    digest = pol.change_hash(XE, router, commit(router, text))
    session.plans[digest] = Plan(router, diff, XE.findings(diff), text)
    return session


@pytest.mark.parametrize("diff,expected", [
    (BGP_DIFF, ("bgp",)),
    (DESC_DIFF, ("description",)),
    ("- interface GigabitEthernet[2] description = to xe2", ("description",)),
    ("+ interface Loopback[0] description = a = b", ("description",)),
    (USER_DIFF, ("lockout",)),
    ("- username[holddown] secret secret = $9$abc", ("lockout",)),
    # The management interface of the lab.
    ("+ interface GigabitEthernet[1] shutdown", ("lockout",)),
    ("+ interface GigabitEthernet[1] description = x", ("lockout",)),
    ("+ interface GigabitEthernet[10] shutdown", ("other",)),
    ("+ interface GigabitEthernet[2] shutdown", ("other",)),
    ("- line vty[0] transport input ssh = true", ("lockout",)),
    ("+ aaa new-model", ("lockout",)),
    ("+ enable secret secret = x", ("lockout",)),
    ("- ip ssh version = 2", ("lockout",)),
    # Wider lockout, as for the ios adapter.
    ('+ interface GigabitEthernet[2] ip access-group in acl acl-name = MGMT', ('lockout',)),
    ('+ interface GigabitEthernet[2] vrf forwarding = Mgmt-vrf', ('lockout',)),
    ('+ vrf definition[Mgmt-vrf] address-family ipv4', ('lockout',)),
    ('+ ipv6 access-list named-access-list[MGMT6] sequence = 10', ('lockout',)),
    ('+ policy policy-map[COPP] class[COPP-SSH] action-list[police]', ('lockout',)),
    ('- ip http secure-server = true', ('lockout',)),
    ('+ ip tacacs source-interface Loopback = 0', ('lockout',)),
    ('- netconf-yang', ('lockout',)),
    ('+ ip name-server no-vrf = 192.0.2.53', ('other',)),
    ("+ ip access-list extended[MGMT] access-list-seq-rule[10] sequence = 10", ("lockout",)),
    ("+ event manager applet[X] name = X", ("lockout",)),
    ("+ ip route ip-route-interface-forwarding-list prefix = 10.9.0.0", ("routing",)),
    ("+ route-map[EXPORT] name = EXPORT", ("routing",)),
    ("+ router ospf[1] id = 1", ("routing",)),
    ("- hostname = xe2\n+ hostname = other", ("other",)),
    ("+ interface Loopback[5] name = 5", ("other",)),
    # Names that only start like a lockout path.
    ("+ ip sshx = 1", ("other",)),
    ("+ lineage = 1", ("other",)),
    (BGP_DIFF + "\n" + DESC_DIFF, ("bgp", "description")),
    ("a line in a format this parser has never seen", ("other",)),
    ("", ()),
    # A key or a value is never read as part of the path.
    ("+ interface GigabitEthernet[5\\] description = x] shutdown", ("other",)),
    ("+ interface GigabitEthernet[2] shutdown = ] description = x", ("other",)),
    ("+ hostname = x username[a] name = a", ("other",)),
    ("+ route-map[A B] name = A B", ("routing",)),
    ("+ interface GigabitEthernet[1.5] description = x", ("lockout",)),
    ("+ interface Loopback[1] description = x", ("description",)),
    # Below a description, or a description somewhere else, is not the interface's own.
    ("+ interface GigabitEthernet[2] description extra = x", ("other",)),
    ("+ interface GigabitEthernet[2] service description = x", ("other",)),
    # Lines that are not whole.
    ("+ interface GigabitEthernet[2 description = x", ("other",)),
    ("+ interface GigabitEthernet[2]description = x", ("other",)),
    ("+ = x", ("other",)),
    ("+", ("other",)),
])
def test_findings(diff, expected):
    assert XE.findings(diff) == expected


@pytest.mark.parametrize("line,expected", [
    (DESC_DIFF, ("+", (("interface", None), ("GigabitEthernet", "2"), ("description", None)),
                 "to xe2")),
    ("- netconf-yang", ("-", (("netconf-yang", None),), None)),
    ("+ a[x\\]y\\\\z] b = c = d", ("+", (("a", "x]y\\z"), ("b", None)), "c = d")),
    ("+ a[] b", ("+", (("a", ""), ("b", None)), None)),
    ("? a", None),
    ("+ a[x", None),
])
def test_a_change_line_is_read_as_steps(line, expected):
    from holddown.adapters import iosxe
    assert iosxe.parse_line(line) == expected


@pytest.mark.parametrize("tool,args,session,decision,rule", [
    ("get_config", {"router_name": "xe1"}, Session(), "allow", "read"),
    ("execute_command", {"router_name": "xe1", "command": "show ip bgp summary"}, Session(), "allow", "show-command"),
    ("execute_command", {"router_name": "xe1", "command": "clear ip bgp *"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "xe1", "command": "show version | redirect flash:x"}, Session(), "deny", "command-not-allowed"),
    # On xe2 (17.13.1a) a carriage return ran a second command, to-file wrote a file in
    # bootflash:, and the help lists extract-pcap, a trailing clear and the leak detector.
    ("execute_command", {"router_name": "xe1", "command": 'show clock\rreload'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "xe1", "command": "show logging process ios extract-pcap"}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "xe1", "command": 'show logging process ios to-file bootflash:x'}, Session(), "deny", "command-not-allowed"),
    ("execute_command", {"router_name": "xe1", "command": 'show tech'}, Session(), "deny", "command-not-allowed"),
    ("made_up_tool", {}, Session(), "deny", "unknown-tool"),
    # lab
    (TOOL, commit("xe2", BGP), Session(), "allow", "lab"),
    # production
    (TOOL, commit("xe1", BGP, dry_run=True), Session(), "allow", "dry-run"),
    (TOOL, commit("xe1", BGP), Session(), "deny", "plan-first"),
    (TOOL, commit("xe1", BGP, confirm_timeout_secs=120), planned("xe1", BGP, BGP_DIFF), "ask", "approval-required"),
    (TOOL, commit("xe1", DESC), planned("xe1", DESC, DESC_DIFF), "deny", "rollback-not-armed"),
    (TOOL, commit("xe1", DESC, confirm_timeout_secs=120), planned("xe1", DESC, DESC_DIFF), "allow", "allowlisted-change"),
    (TOOL, commit("xe1", USER, confirm_timeout_secs=120), planned("xe1", USER, USER_DIFF), "deny", "deny-finding"),
    # The dry run compares the native model only: a change through another model, which the
    # router would apply to the same configuration, is refused before it is sent.
    (TOOL, commit("xe1", '<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><interface><name>GigabitEthernet1</name><enabled>false</enabled></interface></interfaces>', dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("xe1", "<config>" + DESC + '<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm"/></config>', dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("xe1", "<config>" + DESC + "</config>", dry_run=True), Session(), "allow", "dry-run"),
    (TOOL, commit("xe1", "interface GigabitEthernet2\n description x", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("xe1", "<config/>", dry_run=True), Session(), "deny", "bad-argument"),
    (TOOL, commit("xe1", '<!DOCTYPE x [<!ENTITY a "b">]>' + DESC, dry_run=True), Session(), "deny", "bad-argument"),
    # Values that Holddown and the upstream could read differently.
    (TOOL, commit("xe1", DESC, dry_run="false"), Session(), "deny", "bad-argument"),
    (TOOL, commit("xe1", DESC, confirm_timeout_secs="0"), planned("xe1", DESC, DESC_DIFF), "deny", "bad-argument"),
])
def test_decide(tool, args, session, decision, rule):
    verdict = pol.decide(POLICY, session, tool, args)
    assert (verdict.decision, verdict.rule) == (decision, rule)


def test_the_same_text_is_a_different_change_per_adapter():
    ios = pol.load(LAB / "cml" / "policy.yaml").adapter
    assert pol.change_hash(XE, "r1", commit("r1", DESC)) != pol.change_hash(ios, "r1", commit("r1", DESC))


@pytest.fixture(scope="module")
def server():
    """The lab server's change list, the text the classifier is given on a real dry run."""
    pytest.importorskip("ncclient")
    pytest.importorskip("netmiko")
    spec = importlib.util.spec_from_file_location("netconf_mcp", LAB / "netconf_mcp.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reply(body):
    return ('<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">' + NATIVE % body + "</data>")


RUNNING = reply(
    "<hostname>xe1</hostname>"
    "<username><name>holddown</name><privilege>15</privilege></username>"
    "<interface>"
    "<GigabitEthernet><name>1</name><description>management</description></GigabitEthernet>"
    "<GigabitEthernet><name>2</name></GigabitEthernet>"
    "<Loopback><name>0</name></Loopback>"
    "</interface>"
    '<router><bgp xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-bgp"><id>65001</id>'
    "<neighbor><id>10.0.2.2</id><remote-as>65002</remote-as></neighbor></bgp></router>")


@pytest.mark.parametrize("old,new,expected", [
    ("<GigabitEthernet><name>2</name></GigabitEthernet>",
     "<GigabitEthernet><name>2</name><description>to xe2</description></GigabitEthernet>",
     [DESC_DIFF]),
    ("<remote-as>65002</remote-as></neighbor>", "<remote-as>65002</remote-as><shutdown/></neighbor>",
     [BGP_DIFF]),
    ("<hostname>xe1</hostname>", "<hostname>other</hostname>", ["- hostname = xe1", "+ hostname = other"]),
    # An entry of a list with one entry is still named by its key.
    ("<username><name>holddown</name><privilege>15</privilege></username>", "",
     ["- username[holddown] name = holddown", "- username[holddown] privilege = 15"]),
    ("<Loopback><name>0</name></Loopback>",
     "<Loopback><name>0</name></Loopback><Loopback><name>5</name><shutdown/></Loopback>",
     ["+ interface Loopback[5] name = 5", "+ interface Loopback[5] shutdown"]),
    ("<description>management</description>", "<description>management</description>", []),
])
def test_the_servers_change_list(server, old, new, expected):
    assert old in RUNNING
    platform = server.PLATFORMS["iosxe"]
    assert server.changes(RUNNING, RUNNING.replace(old, new), platform) == expected


ROUTE = ("<ip-route-interface-forwarding-list><prefix>10.77.0.0</prefix><mask>%s</mask>"
         "<fwd-list><fwd>Null0</fwd></fwd-list></ip-route-interface-forwarding-list>")


def routes(*masks):
    return reply("<ip><route>" + "".join(ROUTE % mask for mask in masks) + "</route></ip>")


@pytest.mark.parametrize("new", [("255.0.0.0", "255.255.0.0"), ("255.255.0.0", "255.0.0.0")])
def test_entries_that_share_their_first_leaf_are_not_taken_for_one(server, new):
    """A static route is keyed by prefix and mask. Told apart by the prefix alone, a second
    route to it would be compared with itself and the new one not seen."""
    platform = server.PLATFORMS["iosxe"]
    old = routes("255.255.0.0")
    where = "ip route ip-route-interface-forwarding-list[10.77.0.0]"
    lines = [f"+ {where} prefix = 10.77.0.0", f"+ {where} mask = 255.0.0.0",
             f"+ {where} fwd-list fwd = Null0"]
    assert server.changes(old, routes(*new), platform) == lines
    assert XE.findings("\n".join(lines)) == ("routing",)
    assert server.changes(routes(*new), old, platform) == [
        line.replace("+", "-", 1) for line in lines]
    assert server.changes(routes(*new), routes(*reversed(new)), platform) == []


YANG = {
    "lab-native": """
        module lab-native {
          namespace "http://cisco.com/ns/yang/Cisco-IOS-XE-native"; prefix ios;
          import lab-types { prefix t; }
          container native {
            container banner { leaf name { type string; } leaf text { type string; } }
            container ip { container route {
              list ip-route-interface-forwarding-list {
                key "prefix mask";
                leaf prefix { type t:address; } leaf mask { type t:address; }
                list fwd-list { key fwd; leaf fwd { type string; } }
              }
              choice how { case one { list by-choice { key a; leaf a { type string; } } } }
            } }
            container router { }
            list seen { config false; key a; leaf a { type string; } }
          }
        }""",
    "lab-bgp": """
        module lab-bgp {
          namespace "http://cisco.com/ns/yang/Cisco-IOS-XE-bgp"; prefix bgp;
          import lab-native { prefix ios; }
          augment "/ios:native/ios:router" { list bgp {
            key id; leaf id { type string; }
            list neighbor { key id; leaf id { type string; } leaf remote-as { type string; } }
          } }
        }""",
    "lab-types": """
        module lab-types {
          namespace "urn:lab:types"; prefix t;
          typedef address { type string; }
        }""",
}
IOS, IOSBGP = (f"{{http://cisco.com/ns/yang/Cisco-IOS-XE-{name}}}" for name in ("native", "bgp"))


@pytest.fixture(scope="module")
def lists(server):
    pytest.importorskip("pyang")
    return server.list_keys(YANG, re.compile(r"^lab-(?!types)"))


def test_list_keys_come_from_the_model(lists):
    route = f"/{IOS}native/{IOS}ip/{IOS}route"
    assert lists == {
        f"{route}/{IOS}ip-route-interface-forwarding-list": ["prefix", "mask"],
        f"{route}/{IOS}ip-route-interface-forwarding-list/{IOS}fwd-list": ["fwd"],
        f"{route}/{IOS}by-choice": ["a"],
        f"/{IOS}native/{IOS}router/{IOSBGP}bgp": ["id"],
        f"/{IOS}native/{IOS}router/{IOSBGP}bgp/{IOSBGP}neighbor": ["id"],
    }


def test_modules_that_cannot_be_read_are_an_error(server):
    pytest.importorskip("pyang")
    with pytest.raises(ValueError):
        server.list_keys({"lab-native": YANG["lab-native"]}, re.compile("^lab-native"))


def test_with_the_model_an_entry_is_named_by_all_its_keys(server, lists):
    platform = server.PLATFORMS["iosxe"]
    where = "ip route ip-route-interface-forwarding-list"
    assert server.changes(routes("255.255.0.0"), routes("255.0.0.0", "255.255.0.0"),
                          platform, lists) == [
        f"+ {where}[10.77.0.0,255.0.0.0] prefix = 10.77.0.0",
        f"+ {where}[10.77.0.0,255.0.0.0] mask = 255.0.0.0",
        f"+ {where}[10.77.0.0,255.0.0.0] fwd-list[Null0] fwd = Null0"]
    # One of two routes to a prefix changes: only what changed in it is listed.
    both = routes("255.0.0.0", "255.255.0.0")
    lines = server.changes(both, both.replace("Null0", "Null1", 1), platform, lists)
    assert lines == [f"- {where}[10.77.0.0,255.0.0.0] fwd-list[Null0] fwd = Null0",
                     f"+ {where}[10.77.0.0,255.0.0.0] fwd-list[Null1] fwd = Null1"]
    assert XE.findings("\n".join(lines)) == ("routing",)
    # The lists the lab's tests know keep their names.
    assert server.changes(RUNNING, RUNNING.replace(
        "<remote-as>65002</remote-as></neighbor>",
        "<remote-as>65002</remote-as><shutdown/></neighbor>"), platform, lists) == [BGP_DIFF]


def test_what_the_model_does_not_hold_is_still_named_by_its_first_leaf(server, lists):
    """A management interface without its name in the line would not be seen as one."""
    platform = server.PLATFORMS["iosxe"]
    old = "<GigabitEthernet><name>2</name></GigabitEthernet>"
    new = "<GigabitEthernet><name>2</name><description>to xe2</description></GigabitEthernet>"
    assert server.changes(RUNNING, RUNNING.replace(old, new), platform, lists) == [DESC_DIFF]


def test_a_key_or_a_value_cannot_write_a_line_of_its_own(server):
    platform = server.PLATFORMS["iosxe"]
    hostile = ("<interface><GigabitEthernet><name>5] description = x</name><shutdown/>"
               "<description>a&#10;+ interface Loopback[0] description = b\\</description>"
               "</GigabitEthernet></interface>")
    lines = server.changes(reply(""), reply(hostile), platform)
    assert lines == [
        "+ interface GigabitEthernet[5\\] description = x] name = 5] description = x",
        "+ interface GigabitEthernet[5\\] description = x] shutdown",
        "+ interface GigabitEthernet[5\\] description = x] description = "
        "a\\u000a+ interface Loopback[0] description = b\\\\"]
    assert XE.findings("\n".join(lines)) == ("description", "other")


def test_the_server_refuses_what_the_adapter_refuses(server):
    platform = server.PLATFORMS["iosxe"]
    for text in ('<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"/>', "not xml",
                 "<config/>", '<!DOCTYPE x [<!ENTITY a "b">]>' + DESC):
        assert XE.config_problem(text), text
        with pytest.raises(ValueError):
            server.config_element(text, platform)
    assert XE.config_problem(DESC) == ""
    assert len(server.config_element(DESC, platform)) == 1


# The lab server's own rollback: IOS XE 17.13 leaves an unconfirmed BGP change in place.

NS = "{http://cisco.com/ns/yang/Cisco-IOS-XE-native}"
OP = "{urn:ietf:params:xml:ns:netconf:base:1.0}operation"


def restore(server, now, touched):
    return server.restore_config(RUNNING, now, [NS + t for t in touched],
                                 server.PLATFORMS["iosxe"])


def test_restore_is_nothing_when_the_router_rolled_back_itself(server):
    assert restore(server, RUNNING, ["router", "interface", "username"]) is None


def test_restore_replaces_the_touched_part_as_it_was(server):
    now = RUNNING.replace("<remote-as>65002</remote-as>",
                          "<remote-as>65002</remote-as><description>x</description>")
    config = restore(server, now, ["router"])
    (native,) = config
    (router,) = native
    assert router.tag == NS + "router" and router.get(OP) == "replace"
    assert b"<description>" not in server.etree.tostring(router)
    assert b"65002" in server.etree.tostring(router)


def test_restore_leaves_alone_what_the_change_did_not_touch(server):
    # Somebody else changed the hostname meanwhile; the unconfirmed change was to BGP.
    now = RUNNING.replace("<hostname>xe1</hostname>", "<hostname>other</hostname>")
    assert restore(server, now, ["router"]) is None
    (native,) = restore(server, now, ["hostname"])
    assert [(e.tag, e.text, e.get(OP)) for e in native] == [(NS + "hostname", "xe1", "replace")]


def test_restore_removes_a_list_entry_that_was_not_there(server):
    now = RUNNING.replace("<interface>", "<username><name>other</name></username><interface>")
    (native,) = restore(server, now, ["username"])
    gone, back = native
    assert gone.get(OP) == "remove" and [e.text for e in gone] == ["other"]
    assert back.get(OP) == "replace" and back[0].text == "holddown"


def test_restore_removes_a_part_that_did_not_exist(server):
    now = RUNNING.replace("<interface>", "<banner><motd>hi</motd></banner><interface>")
    (native,) = restore(server, now, ["banner"])
    assert [(e.tag, e.get(OP), len(e)) for e in native] == [(NS + "banner", "remove", 0)]


def test_a_timed_commit_is_recorded_and_refuses_a_second(server, tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path))
    monkeypatch.setattr(server.subprocess, "Popen", lambda *a, **k: None)
    monkeypatch.setitem(server.DEVICES, "xe1", {"platform": "iosxe"})
    config = server.config_element(BGP, server.PLATFORMS["iosxe"])
    token = server._arm("xe1", config, RUNNING, 60)
    record = server._record("xe1")
    assert record["touched"] == [NS + "router"] and record["before"] == RUNNING
    assert "unconfirmed change" in server.load_and_commit_config("xe1", BGP, dry_run=True)
    server._forget("xe1", "another-token")
    assert server._record("xe1") is not None
    server._forget("xe1", token)
    assert server._record("xe1") is None
    assert "no confirmed commit is pending" in server.confirm_commit("xe1")


@pytest.mark.parametrize("diff,expect,wide", [
    ('+ router bgp[65001] neighbor[10.0.2.2] shutdown', {'10.0.2.2': 'down'}, False),
    ('- router bgp[65001] neighbor[10.0.2.2] shutdown', {'10.0.2.2': 'up'}, False),
    ('- router bgp[65001] neighbor[10.0.2.2] remote-as = 65002', {'10.0.2.2': 'down'}, False),
    ('- router bgp[65001] neighbor[10.0.2.2] remote-as = 65002\n+ router bgp[65001] neighbor[10.0.2.2] remote-as = 65009', {'10.0.2.2': 'up'}, False),
    ('+ router bgp[65001] address-family no-vrf ipv4[unicast] ipv4-unicast neighbor[10.0.2.2] activate', {'10.0.2.2': 'any'}, False),
    ('+ router bgp[65001] neighbor[PEERS] shutdown', {}, True),
])
def test_what_a_change_means_for_each_bgp_neighbour(diff, expect, wide):
    assert XE.bgp_expect(diff) == (expect, wide)
