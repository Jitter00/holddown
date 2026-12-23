"""The filters of a command's output, and the two places in Holddown's own servers where
a pattern used to be tried on the router."""
import importlib

import pytest

from holddown import filters

TEXT = "one alpha\ntwo beta\nthree ALPHA\nfour gamma"


@pytest.mark.parametrize("asked, left", [
    ({}, TEXT),
    (dict(include="alpha"), "one alpha\nthree ALPHA"),              # case is ignored
    (dict(exclude="alpha"), "two beta\nfour gamma"),
    (dict(include="a$", exclude="^one"), "two beta\nthree ALPHA\nfour gamma"),
    (dict(head=2), "one alpha\ntwo beta"),
    (dict(tail=1), "four gamma"),
    (dict(include="alpha", tail=1), "three ALPHA"),
    (dict(count=True), "Count: 4 lines"),
    (dict(include="alpha|beta", count=True), "Count: 3 lines"),
    (dict(include="delta"), "(no lines match)"),
    (dict(include="delta", count=True), "Count: 0 lines"),
])
def test_shape(asked, left):
    assert filters.shape(TEXT, **asked) == left


@pytest.mark.parametrize("asked", [
    dict(include="("), dict(exclude="["), dict(include="x" * 201), dict(include=3),
    dict(head=-1), dict(tail=-1), dict(head=1, tail=1), dict(head="1"), dict(head=True),
    dict(count="true"), dict(count=1)])
def test_a_filter_that_cannot_be_read_is_an_error(asked):
    with pytest.raises(ValueError):
        filters.shape(TEXT, **asked)


def test_the_filters_are_taken_off_a_call():
    args = {"router_name": "xe1", "command": "show version", "include": "x", "count": True}
    assert filters.taken(args) == (
        {"router_name": "xe1", "command": "show version"}, {"include": "x", "count": True})
    assert filters.taken({"router_name": "xe1"}) == ({"router_name": "xe1"}, {})


def test_a_reply_is_shaped_as_a_whole_or_router_by_router():
    asked = {"include": "alpha", "head": 1}
    assert filters.shaped(TEXT, {}) == TEXT
    assert filters.shaped(TEXT, asked) == "one alpha"
    assert filters.shaped("Error: no such router", asked, ("Error",)) == "Error: no such router"
    batch = f"=== r1 ===\n{TEXT}\n\n=== r2 ===\nError on r2: timed out\n\n=== r3 ===\nno match"
    assert filters.shaped(batch, asked, ("Error",), batch=True) == (
        "=== r1 ===\none alpha\n\n=== r2 ===\nError on r2: timed out\n\n"
        "=== r3 ===\n(no lines match)")
    # One router's reply, by the batch tool's name: nothing to split.
    assert filters.shaped(TEXT, asked, batch=True) == "one alpha"


RUNNING = """\
Building configuration...
!
hostname ios1
!
enable secret 9 $9$abcdefghij$KLMNOPQRSTUV
!
username holddown privilege 15 secret 9 $9$abcdefghij$KLMNOPQRSTUV
username ops privilege 1 secret 9 $9$zyxwvutsrq$ponmlkjihgfe
!
interface Ethernet0/0
 description mgmt
 ip address 192.168.15.11 255.255.255.0
!
interface Ethernet0/1
 description to ios2
 ip address 10.0.1.1 255.255.255.252
!
router bgp 65001
 neighbor 10.0.1.2 remote-as 65002
 neighbor 10.0.1.2 password 7 0822455D0A16
!
snmp-server community s3cr3tRO RO
end"""


@pytest.fixture(scope="module")
def ios():
    pytest.importorskip("netmiko")
    return importlib.import_module("holddown.servers.ios")


@pytest.mark.parametrize("section, first_lines", [
    ("", None),
    ("interface", ["interface Ethernet0/0", "interface Ethernet0/1"]),
    ("interface Ethernet0/1", ["interface Ethernet0/1"]),
    ("router bgp", ["router bgp 65001"]),
    ("ROUTER BGP", ["router bgp 65001"]),
    ("username", ["username holddown privilege 15 secret 9 $9$abcdefghij$KLMNOPQRSTUV",
                  "username ops privilege 1 secret 9 $9$zyxwvutsrq$ponmlkjihgfe"]),
    ("username ops", ["username ops privilege 1 secret 9 $9$zyxwvutsrq$ponmlkjihgfe"]),
    ("no such", []),
])
def test_the_ios_server_cuts_sections_itself(ios, section, first_lines):
    cut = ios.sections(RUNNING, section)
    if first_lines is None:
        assert cut == RUNNING
    else:
        assert [line for line in cut.splitlines() if line[:1] != " "] == first_lines
    if section == "router bgp":
        assert cut.splitlines()[1:] == [" neighbor 10.0.1.2 remote-as 65002",
                                        " neighbor 10.0.1.2 password 7 0822455D0A16"]


@pytest.mark.parametrize("right, wrong", [
    ("secret 9 .9.a", "secret 9 .9.b"),                 # . for the $ a section may not hold
    ("username holddown privilege 15 secret 9 .9.abcdefghij", "username ops privilege 1 "
     "secret 9 .9.abcdefghij"),
    ("community s3", "community s4"),
    ("enable secret 9 .9.abc", "enable secret 9 .9.abd")])
def test_a_section_cannot_be_tried_on_a_secret(ios, right, wrong):
    """The router's own `| section` matched the whole line, the secret in it too, so a
    guess that began as the secret begins returned the line and another returned nothing."""
    assert ios.SECTION.match(right) and ios.SECTION.match(wrong)
    assert ios.sections(RUNNING, right) == ios.sections(RUNNING, wrong) == ""


def test_the_servers_own_command_tools_take_the_filters(ios, monkeypatch):
    """For whoever runs them without the proxy. Through the proxy they are never used."""
    class Session:
        def __init__(self, name):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def run(self, command):
            return TEXT

    monkeypatch.setattr(ios, "Router", Session)
    assert ios.execute_command("ios1", "show x", include="alpha", count=True) == "Count: 2 lines"
    assert ios.execute_command("ios1", "show x") == TEXT
    with pytest.raises(ValueError):
        ios.execute_command("ios1", "show x", include="(")
    srlinux = importlib.import_module("holddown.servers.srlinux")
    monkeypatch.setattr(srlinux, "cli", lambda router, commands: [TEXT])
    assert srlinux.execute_command("srl1", "show x", exclude="alpha", head=1) == "two beta"
    assert srlinux.execute_command("srl1", "show x") == TEXT
    with pytest.raises(ValueError):
        srlinux.execute_command("srl1", "show x", head=1, tail=1)


@pytest.mark.parametrize("command", [
    "show clock\rshow ip interface brief", "show clock\nreload", "show version\x1b[A",
    "show version\x7f", "show interf\tace", "show vérsion", "show clock\u202e", "", "  ", None])
def test_the_servers_own_command_tools_refuse_what_is_not_one_command_line(
        ios, monkeypatch, command):
    """A carriage return in a command ran a second one on the router. Holddown refuses
    such a command; the servers do as well, for whoever runs them without it."""
    ran = []

    class Session:
        def __init__(self, name):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def run(self, command):
            ran.append(command)
            return TEXT

    monkeypatch.setattr(ios, "Router", Session)
    srlinux = importlib.import_module("holddown.servers.srlinux")
    monkeypatch.setattr(srlinux, "cli", lambda router, commands: ran.append(commands) or [TEXT])
    for server, router in ((ios, "ios1"), (srlinux, "srl1")):
        with pytest.raises(ValueError, match="command"):
            server.execute_command(router, command)
    assert not ran
