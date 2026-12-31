"""`holddown init --network` with an inventory: which router is what, and the files it writes."""
import argparse
import json
import stat
import urllib.parse

import pytest
import yaml

from holddown import cli
from holddown import discover as di
from holddown import policy as pol
from holddown.discover import Device
from holddown.inventory import nautobot, netbox

# name, status, platform (NetBox's slug, Nautobot's driver), vendor, address
ROWS = [
    ("vsrx1", "active", "junos", "Juniper", "192.0.2.1/24"),
    ("xe1", "active", "ios-xe", "Cisco", "192.0.2.2/24"),
    ("xr1", "active", "cisco_xr", "Cisco", "192.0.2.3/24"),
    ("eos1", "active", "arista_eos", "Arista", "2001:db8::4/64"),
    ("nx1", "active", "cisco_nxos", "Cisco", "192.0.2.5/24"),
    ("ios1", "active", "cisco_ios", "Cisco", "192.0.2.6/24"),
    ("srl1", "active", "srlinux", "Nokia", "192.0.2.7/24"),
    ("qfx1", "active", None, "Juniper", "192.0.2.8/24"),
    ("cat1", "active", "cat9k", "Cisco", "192.0.2.9/24"),
    ("nok1", "active", None, "Nokia", "192.0.2.10/24"),
    ("old1", "decommissioning", "junos", "Juniper", "192.0.2.11/24"),
    ("new1", "active", "junos", "Juniper", None),
]


def clear(monkeypatch):
    for name in ("NETBOX_URL", "NETBOX_TOKEN", "NAUTOBOT_URL", "NAUTOBOT_TOKEN"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(params=["netbox", "nautobot"])
def source(request, tmp_path, monkeypatch):
    """A configuration folder whose networks read `rows` from NetBox or Nautobot."""
    rows, seen = [list(row) for row in ROWS], []

    def get(url, token, verify):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        seen.append(query)
        assert urllib.parse.urlparse(url).path == "/api/dcim/devices/" and token == "t0k3n"
        return {"count": len(rows), "next": None, "results": [
            {"name": name, "status": {"value": status, "label": status.title()},
             "platform": platform and {"slug": platform, "name": platform},
             "device_type": {"model": "m", "manufacturer": {"name": vendor}},
             "primary_ip": address and {"address": address}}
            for name, status, platform, vendor, address in rows]}

    def post(url, token, verify, body):
        seen.append(body["query"])
        return [{"name": name, "status": {"name": status.title()},
                 "platform": platform and {"name": "x " + platform, "network_driver": platform},
                 "device_type": {"manufacturer": {"name": vendor}},
                 "primary_ip4": {"address": address} if address and ":" not in address else None,
                 "primary_ip6": {"address": address} if address and ":" in address else None}
                for name, status, platform, vendor, address in rows]

    monkeypatch.setattr(netbox, "_get", get)
    monkeypatch.setattr(nautobot, "_post", post)
    monkeypatch.setenv("HOLDDOWN_POLICY", str(tmp_path / "policy.yaml"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    clear(monkeypatch)
    monkeypatch.setitem(DEFAULTS, "sot", request.param)
    monkeypatch.setenv(f"{request.param.upper()}_URL", "http://sot")
    monkeypatch.setenv(f"{request.param.upper()}_TOKEN", "t0k3n")
    folder = tmp_path / "networks" / "ams"
    return argparse.Namespace(name=request.param, rows=rows, seen=seen, folder=folder,
                              base=tmp_path)


DEFAULTS = {}


def init(**more):
    cli.cmd_init(argparse.Namespace(**{
        "sot": None,
        "network": "ams", "adapter": None, "upstream": None,
        "force": False, "only": None, "platform": None, "yes": True, **DEFAULTS, **more}))


def files(folder):
    return {path.name: path.read_text() for path in folder.iterdir()}


@pytest.mark.parametrize("names, vendor, platform", [
    (["cisco_xe"], "Cisco", "iosxe"), (["ios-xe", "Cisco IOS-XE"], "Cisco", "iosxe"),
    (["Cisco IOS"], "Cisco", "ios"), (["nx-os"], "Cisco", "nxos"), (["IOS XR"], "", "iosxr"),
    (["juniper-junos"], "", "junos"), (["nokia_srl"], "Nokia", "srlinux"),
    ([], "Juniper Networks", "junos"), ([], "Arista", "eos"),
    # Never a guess: a vendor with several, a name nobody knows, and names that disagree.
    ([], "Cisco", None), ([], "Nokia", None), ([], "", None), (["screenos"], "Juniper", None),
    (["nokia_sros"], "Nokia", None), (["cisco_ios", "ios-xe"], "Cisco", None),
])
def test_what_a_platform_or_a_vendor_says(names, vendor, platform):
    found, why = di.platform_of(Device("r", "active", tuple(names), vendor))
    assert found == platform and why


def test_a_new_network_gets_one_policy_for_every_server(source, capsys):
    init()
    shown = capsys.readouterr().out
    raw = yaml.safe_load((source.folder / "policy.yaml").read_text())
    assert set(raw["upstreams"]) == {
        "netconf_mcp", "holddown_ios_mcp", "holddown_nxos_mcp", "holddown_srlinux_mcp"}
    assert raw["devices"] == {"eos1": "eos", "ios1": "ios", "nx1": "nxos", "qfx1": "junos",
                              "srl1": "srlinux", "vsrx1": "junos", "xe1": "iosxe",
                              "xr1": "iosxr"}
    assert "tools" not in raw and "upstream" not in raw
    assert raw["inventory"]["source"] == source.name and raw["topology"]["source"] == "inventory"
    assert set(files(source.folder)) == {"policy.yaml", "devices.json", "topology.yaml"}
    listed = json.loads((source.folder / "devices.json").read_text())
    assert set(listed) == set(raw["devices"])
    assert listed["xe1"] == {
        "host": "192.0.2.2", "platform": "iosxe", "username": "", "password_env": ""}
    assert listed["eos1"]["host"] == "2001:db8::4" and listed["nx1"]["platform"] == "nxos"
    assert stat.S_IMODE((source.folder / "devices.json").stat().st_mode) == 0o600
    one = pol.load(source.folder / "policy.yaml")
    assert one.network == "ams" and one.scope == "ams.network" and one.inventory.wants_topology
    assert {name: a.server.name for name, a in one.platforms.items()}["srl1"] == \
        "holddown_srlinux_mcp"
    for its in one.upstreams.values():
        assert str(source.folder / "devices.json") in its["args"]
    # What is left out, and why; the logins that are missing; and no token anywhere.
    for part in ("cat1", "platform cat9k is not one Holddown knows", "Nokia has several",
                 "its status is decommissioning", "it has no primary address",
                 "vendor Juniper", "srl1 cannot be logged in to yet: this server has no login",
                 "nx1, qfx1, vsrx1, xe1, xr1 will be logged in to with your SSH key",
                 "from its environment too",
                 "claude mcp add ams -- holddown proxy --network ams\n"):
        assert part in shown, part
    assert shown.count("claude mcp add") == 1
    assert "t0k3n" not in shown + "".join(files(source.folder).values())


def test_on_a_bastion_it_names_the_installer_and_the_agents_machine(source, capsys, monkeypatch):
    monkeypatch.setattr(pol, "BASTION", source.base)
    init()
    shown = capsys.readouterr().out
    for part in ("\nOn a bastion the agent is on another machine, so no MCP client is "
                 "registered here. Next:\n",
                 "  sudo deploy/install-bastion.sh ", "it adds the proxy command holddown-ams\n",
                 "  deploy/setup-agent.sh <bastion> ams ",
                 f"put both in {source.folder / 'inventory.env'}, as NAME=value lines",
                 "as `env_file` in the policy's `inventory` section\n"):
        assert part in shown, part
    # Nothing in it is for an MCP client on this machine.
    assert "claude mcp add" not in shown and "start your MCP client" not in shown
    # A bastion has no `uvx`: the NETCONF server is the one the installer put there.
    written = (source.folder / "policy.yaml").read_text()
    assert "uvx" not in written
    assert "    command: multivendor-netconf-mcp\n    args: [-f, " in written
    assert "t0k3n" not in shown
    # A second run that changes nothing ends as it does anywhere else.
    init()
    shown = capsys.readouterr().out
    assert "Nothing to write" in shown and "On a bastion" not in shown


def test_it_says_which_logins_are_missing(source, capsys):
    source.rows[:] = [row for row in source.rows if row[0] == "nx1"]
    init()
    assert "env_file" not in yaml.safe_load(
        (source.folder / "policy.yaml").read_text())["inventory"]
    listed = source.folder / "devices.json"
    host = {"host": "192.0.2.5", "platform": "nxos"}
    for login, said in (
            ({}, "nx1 will be logged in to with your SSH key"),
            ({"username": "u", "password_env": ""}, "nx1 will be logged in to with your SSH key"),
            ({"username": "", "password_env": "NX"}, "nx1 cannot be logged in to yet"),
            ({"username": "u", "password_env": "NX"}, ""),
            ({"username": "u", "password": "hunter2"}, "")):
        listed.write_text(json.dumps({"nx1": {**host, **login}}))
        capsys.readouterr()
        init()
        shown = capsys.readouterr().out
        assert said in shown and (said or "nx1 will" not in shown and "nx1 cannot" not in shown)
        assert "hunter2" not in shown
        # A list from before these fields gets them, empty.
        assert json.loads(listed.read_text())["nx1"] == {
            **host, **(login or {"username": "", "password_env": ""})}


def test_only_and_platform_are_kept_in_the_policy(source):
    init(only=["site=ams,lon", "tag=holddown"], platform=["cat9k=iosxe"])
    one = pol.load(source.folder / "policy.yaml")
    assert one.raw["inventory"]["only"] == {"site": ["ams", "lon"], "tag": "holddown"}
    assert one.adapter_for("cat1").platform.name == "iosxe"
    if source.name == "netbox":
        assert source.seen[-1]["site"] == ["ams", "lon"]
    else:
        assert 'location: ["ams", "lon"]' in source.seen[-1]
    # The next run knows both without being told, and may not be told otherwise.
    before = files(source.folder)
    init()
    assert files(source.folder) == before and ("site" in str(source.seen[-1])
                                               or "location" in str(source.seen[-1]))
    with pytest.raises(SystemExit, match="change `only` in its `inventory` section"):
        init(only=["site=par"])


def test_junos_through_junipers_own_server(source):
    """It has a device list in a format, and so a file, of its own, and its routers name it:
    multivendor-netconf-mcp has their platform too."""
    init(adapter="junos")
    assert json.loads((source.folder / "devices.junos.json").read_text()) == {
        name: {"ip": address, "port": 22}
        for name, address in (("vsrx1", "192.0.2.1"), ("qfx1", "192.0.2.8"))}
    assert "vsrx1" not in json.loads((source.folder / "devices.json").read_text())
    one = pol.load(source.folder / "policy.yaml")
    assert one.adapter_for("vsrx1").server.name == "junos_mcp_server"
    assert one.raw["devices"]["vsrx1"] == {"platform": "junos", "server": "junos_mcp_server"}
    before = files(source.folder)
    init()                                  # and it stays there
    assert files(source.folder) == before
    with pytest.raises(SystemExit, match="Junos routers are behind junos_mcp_server"):
        init(adapter="junos_netconf")


def test_a_junos_router_names_its_server_once_another_has_its_platform(source):
    rows = list(source.rows)
    source.rows[:] = [row for row in rows if row[2] == "junos"]
    init(adapter="junos")
    path = source.folder / "policy.yaml"
    path.write_text(path.read_text().replace(
        "{platform: junos, server: junos_mcp_server}", "junos   # enough so far"))
    assert pol.load(path).adapter_for("vsrx1").server.name == "junos_mcp_server"
    source.rows[:] = rows
    init()
    assert ("  vsrx1: {platform: junos, server: junos_mcp_server}   # enough so far\n"
            in path.read_text())
    assert pol.load(path).adapter_for("xe1").server.name == "netconf_mcp"


def test_a_second_run_adds_what_is_new_and_keeps_what_a_person_wrote(source, capsys):
    init()
    path, listed = source.folder / "policy.yaml", source.folder / "devices.json"
    text = path.read_text().replace(
        "  xe1: iosxe", "  # the one in the basement\n  xe1: iosxe  # old")
    path.write_text(text.replace("ttl_minutes: 15", "ttl_minutes: 7   # ours"))
    logins = json.loads(listed.read_text())
    logins["xe1"].update(username="netconf", password_env="XE1", port=831)
    listed.write_text(json.dumps(logins))
    listed.chmod(0o640)
    source.rows[1][4] = "198.51.100.2/24"                               # xe1 has moved
    source.rows[3][2] = "junos"                                         # eos1 is another now
    source.rows[2][0] = "xr9"                                           # xr1 gone, xr9 new
    capsys.readouterr()
    init()
    shown = capsys.readouterr().out
    after = path.read_text()
    assert "  # the one in the basement\n  xe1: iosxe  # old\n" in after
    assert "ttl_minutes: 7   # ours" in after
    devices = yaml.safe_load(after)["devices"]
    assert devices["xr9"] == "iosxr" and devices["eos1"] == "junos"
    assert devices["xr1"] == "iosxr"                      # listed, not removed
    now = json.loads(listed.read_text())
    assert now["xe1"] == {"host": "198.51.100.2", "platform": "iosxe", "username": "netconf",
                          "password_env": "XE1", "port": 831}
    assert now["eos1"]["platform"] == "junos" and set(now) == {*logins, "xr9"}
    assert stat.S_IMODE(listed.stat().st_mode) == 0o640
    assert "not in the inventory, left as they are: xr1" in shown
    assert "xe1: host 192.0.2.2 -> 198.51.100.2" in shown and "1 added; 1 changed" in shown
    assert not list(source.folder.glob(".*.tmp"))


def test_nothing_is_written_without_a_yes(source, monkeypatch):
    with pytest.raises(SystemExit, match="nothing was written"):
        init(yes=False)                                                 # not at a terminal
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _: "y")
    with pytest.raises(SystemExit, match="nothing was written"):
        init(yes=False)
    assert not source.folder.exists()
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    init(yes=False)
    assert (source.folder / "policy.yaml").exists()


def test_a_router_of_another_platform_goes_to_its_server(source, capsys):
    """And a server the network did not need before is added next to the others."""
    source.rows[:] = [row for row in source.rows if row[0] in ("ios1", "xe1")]
    source.rows[0][2] = "cisco_ios"                                     # xe1, taken for ios
    init()
    path = source.folder / "policy.yaml"
    assert list(pol.load(path).upstreams) == ["holddown_ios_mcp"]
    path.write_text(path.read_text().replace(
        "\n# The platform of each", "  # one is enough\n\n# The platform of each", 1))
    source.rows[0][2] = "cisco_xe"
    capsys.readouterr()
    init()
    shown, after = capsys.readouterr().out, path.read_text()
    assert "was ios" in shown and "1 changed; starts netconf_mcp too" in shown
    assert "xe1: platform ios -> iosxe" in shown and "start it again" in shown
    one = pol.load(path)
    assert one.adapter_for("xe1").server.name == "netconf_mcp" and "# one is enough" in after
    assert list(one.upstreams) == ["holddown_ios_mcp", "netconf_mcp"]
    assert json.loads((source.folder / "devices.json").read_text())["xe1"]["platform"] == "iosxe"


def test_nothing_is_replaced_when_the_policy_would_not_load(source):
    init()
    source.rows.append(["xe2", "active", "ios-xe", "Cisco", "192.0.2.20/24"])
    before = files(source.folder)
    real = pol.load

    def load(path=None, text=None):
        if text is not None:
            raise SystemExit("holddown: no")
        return real(path, text)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pol, "load", load)
        with pytest.raises(SystemExit, match="holddown: no"):
            init()
    assert files(source.folder) == before


def test_a_device_list_that_cannot_be_read_stops_it(source):
    init()
    (source.folder / "devices.json").write_text("{ not json")
    source.rows.append(["xe2", "active", "ios-xe", "Cisco", "192.0.2.20/24"])
    before = files(source.folder)
    with pytest.raises(SystemExit, match="nothing was written"):
        init()
    assert files(source.folder) == before


def test_a_source_that_does_not_answer(source, monkeypatch):
    def fail(*_):
        raise RuntimeError("answered 403 Forbidden")
    monkeypatch.setattr(netbox, "_get", fail)
    monkeypatch.setattr(nautobot, "_post", fail)
    with pytest.raises(SystemExit, match="could not be read: RuntimeError: answered 403"):
        init()
    assert not source.folder.exists()


def test_the_source_is_read_only_when_it_is_asked_for(tmp_path, monkeypatch):
    clear(monkeypatch)
    monkeypatch.setenv("HOLDDOWN_POLICY", str(tmp_path / "policy.yaml"))
    monkeypatch.setenv("NETBOX_URL", "http://sot")
    with pytest.raises(SystemExit, match="--sot netbox needs NETBOX_TOKEN in the environment"):
        init(sot="netbox")
    with pytest.raises(SystemExit, match="needs NAUTOBOT_URL and NAUTOBOT_TOKEN in"):
        init(sot="nautobot")
    monkeypatch.setenv("NETBOX_TOKEN", "x")
    with pytest.raises(SystemExit, match="Or have them read from NetBox or Nautobot: --sot") as no:
        init()                                      # what is set in the shell decides nothing
    assert "networks/ams/devices.json, each with its" in str(no.value)
    for more in ({"sot": "netbox"}, {"only": ["site=x"], "yes": False}):
        with pytest.raises(SystemExit, match="are for --network"):
            init(network=None, **more)
    with pytest.raises(SystemExit, match="finds out what the routers are: leave out --up"):
        init(sot="netbox", upstream=["x"])
    with pytest.raises(SystemExit, match="leave out --adapter"):
        init(sot="netbox", adapter="iosxe")
    with pytest.raises(SystemExit, match="--force is not needed"):
        init(sot="netbox", force=True)
    assert not (tmp_path / "networks").exists()
    init(adapter="iosxe", yes=False)                # a starter, for one server, by hand
    assert pol.load(tmp_path / "networks" / "ams" / "policy.yaml").inventory is None
    with pytest.raises(SystemExit, match="List every router of the network in"):
        init(sot="netbox")


def test_a_network_remembers_its_source(source):
    init()
    before = files(source.folder)
    init(sot=None)
    assert files(source.folder) == before
    with pytest.raises(SystemExit, match=f"ams is read from {source.name}"):
        init(sot={"netbox": "nautobot", "nautobot": "netbox"}[source.name])
    with pytest.raises(SystemExit, match="leave out --adapter"):
        init(sot=None, adapter="iosxe")


def test_a_device_list_that_is_there_keeps_its_logins(source):
    source.folder.mkdir(parents=True)
    mine = {"host": "192.0.2.2", "platform": "iosxe", "username": "u", "password_env": "XE"}
    (source.folder / "devices.json").write_text(json.dumps({"xe1": mine}))
    init()
    assert json.loads((source.folder / "devices.json").read_text())["xe1"] == mine
    assert pol.load(source.folder / "policy.yaml").inventory is not None


def test_names_that_are_twice_there_or_read_as_something_else():
    routers, left = di.found([Device(name, "active", (platform,), "", f"192.0.2.{at}")
                              for at, (name, platform) in enumerate([
                                  ("a", "junos"), ("a", "eos"), ("", "junos"), ("123", "eos"),
                                  ("no", "eos"), ("b: {x", "eos")])])
    assert dict(left) == {"a": "2 devices have this name", "": "it has no name"}
    text = di.with_devices("a: 1\ndevices: {}\nb: 2\n", {r.name: r.platform for r in routers}).text
    assert yaml.safe_load(text)["devices"] == dict.fromkeys(("123", "no", "b: {x"), "eos")


@pytest.mark.parametrize("text, after", [
    ("devices:\n  # none: yet\n\ntools: {}\n",
     "devices:\n  xe1: iosxe\n  # none: yet\n\ntools: {}\n"),
    ("devices:\n    r1: ios\n    # last\ntools: {}",
     "devices:\n    r1: ios\n    xe1: iosxe\n    # last\ntools: {}"),
    ('devices:\n  "xe1": ios  # why\n', "devices:\n  xe1: iosxe  # why\n"),
    ("devices:\n  xe1: {platform: ios, server: x}\n", "devices:\n  xe1: iosxe\n"),
])
def test_the_devices_section_is_edited_in_place(text, after):
    edited = di.with_devices(text, {"xe1": "iosxe"})
    assert (edited.text, edited.problem) == (after, "")


@pytest.mark.parametrize("text, problem", [
    ("tools: {}\n", "no `devices` section"), ("devices: {r1: ios}\n", "on one line"),
    ("devices:\n  r1:\n    platform: junos\n", "more than one line"),
    ("devices: &d\n  r1: ios\n", "on one line"),
])
def test_a_section_that_cannot_be_edited_is_left_to_a_person(text, problem):
    edited = di.with_devices(text, {"xe1": "iosxe"})
    assert problem in edited.problem and edited.text == ""
    assert edited.lines == ["  xe1: iosxe"]


def test_a_server_is_added_after_the_last_one():
    def write(name, indent):
        return f"{indent}{name}:\n{indent}  command: x"
    text = "upstreams:\n    a: {command: y,\n        args: [z]}   # mine\n    # end\n\nb: 1\n"
    assert di.with_upstreams(text, {"new": {"command": "x"}}, write).text == text.replace(
        "    # end", "    new:\n      command: x\n    # end")
    for text, problem in (("upstreams: {a: {command: y}}\n", "on one line"),
                          ("upstreams:\n  # none\n", "is empty"), ("a: 1\n", "no `upstreams`")):
        edited = di.with_upstreams(text, {"new": {"command": "x"}}, write)
        assert problem in edited.problem and edited.text == ""


def test_the_lines_to_add_are_shown_where_the_policy_is_not_edited(source, capsys):
    source.rows[:] = [row for row in source.rows if row[0] in ("nx1",)]
    init()
    path = source.folder / "policy.yaml"
    path.write_text(path.read_text().replace("  nx1: nxos", "  nx1:\n    platform: nxos"))
    before = path.read_text()
    source.rows.append(["ios2", "active", "cisco_ios", "Cisco", "192.0.2.21/24"])
    capsys.readouterr()
    init()
    assert path.read_text() == before
    assert "policy.yaml was not edited: its `devices`" in (shown := capsys.readouterr().out)
    assert "upstreams:\n  holddown_ios_mcp:\n    command: holddown-ios-mcp\n" in shown
    assert "devices:\n  ios2: ios\n" in shown


@pytest.fixture
def lists(tmp_path, monkeypatch):
    """A network without an inventory, and a function that writes its devices.json."""
    clear(monkeypatch)
    monkeypatch.setenv("HOLDDOWN_POLICY", str(tmp_path / "policy.yaml"))
    folder = tmp_path / "networks" / "ams"
    folder.mkdir(parents=True)

    def write(**routers):
        (folder / "devices.json").write_text(json.dumps(routers))
    write.folder = folder
    write.read = lambda name="devices.json": json.loads((folder / name).read_text())
    return write


def test_without_an_inventory_the_device_list_says_what_there_is(lists, capsys):
    ios1 = {"host": "192.0.2.6", "platform": "ios", "username": "u", "password_env": "IOS"}
    lists(xe1={"host": "192.0.2.2", "platform": "cisco_xe"}, ios1=ios1,
          srx1={"host": "192.0.2.1", "platform": "junos", "username": "me", "port": 830},
          odd={"host": "192.0.2.9", "platform": "vyos"}, bare={"platform": "eos"},
          none={"host": "192.0.2.10"})
    init()
    shown = capsys.readouterr().out
    one = pol.load(lists.folder / "policy.yaml")
    assert list(one.upstreams) == ["netconf_mcp", "holddown_ios_mcp"]
    assert one.raw["devices"] == {"ios1": "ios", "srx1": "junos", "xe1": "iosxe"}
    assert one.inventory is None and "source" not in one.raw["topology"]
    # One list for every server. What is not understood stays as the person wrote it.
    now = lists.read()
    assert set(now) == {"xe1", "ios1", "srx1", "odd", "bare", "none"} and now["ios1"] == ios1
    assert now["xe1"] == {"host": "192.0.2.2", "platform": "iosxe", "username": "",
                          "password_env": ""}
    assert now["srx1"]["port"] == 830 and now["odd"] == {"host": "192.0.2.9", "platform": "vyos"}
    for part in ("platform vyos is not one Holddown knows", "it has no `host`",
                 "it has no platform", "fill in the sites, addresses and links",
                 "claude mcp add ams -- holddown proxy --network ams\n"):
        assert part in shown, part
    assert set(files(lists.folder)) == {"devices.json", "policy.yaml", "topology.yaml"}
    assert set(yaml.safe_load((lists.folder / "topology.yaml").read_text())["devices"]) == {
        "ios1", "srx1", "xe1"}
    before = files(lists.folder)
    init()
    assert files(lists.folder) == before


def test_a_router_added_to_the_list_later(lists, capsys):
    lists(xe1={"host": "192.0.2.2", "platform": "iosxe"})
    init()
    kept = lists.read()
    lists(**kept, xe2={"host": "192.0.2.3", "platform": "iosxe"},
          ios1={"host": "192.0.2.6", "platform": "ios"})
    capsys.readouterr()
    init()
    shown = capsys.readouterr().out
    assert "2 added; starts holddown_ios_mcp too" in shown and "claude mcp add" not in shown
    one = pol.load(lists.folder / "policy.yaml")
    assert one.raw["devices"] == {"xe1": "iosxe", "xe2": "iosxe", "ios1": "ios"}
    with pytest.raises(SystemExit, match="--only is for"):
        init(only=["site=x"])
    # A server that a person gave a list elsewhere has its routers there, with their logins.
    elsewhere = lists.folder.parent / "ios.json"
    path = lists.folder / "policy.yaml"
    text = path.read_text()
    at = text.index("holddown-ios-mcp")
    path.write_text(text[:at] + text[at:].replace(str(lists.folder / "devices.json"),
                                                  str(elsewhere), 1))
    ios2 = {"host": "192.0.2.7", "platform": "ios", "username": "u", "password_env": "P"}
    lists(**lists.read(), ios2=ios2)
    init()
    assert json.loads(elsewhere.read_text())["ios2"] == ios2 and "ios2" in lists.read()


def test_a_policy_for_one_server_is_not_edited(lists):
    lists(xe1={"host": "192.0.2.2", "platform": "iosxe"})
    init(adapter="junos", upstream=["x"], yes=False)
    before = files(lists.folder)
    with pytest.raises(SystemExit, match="is for one MCP server"):
        init()
    assert files(lists.folder) == before


def test_a_source_in_the_environment_is_not_read_unasked(lists, monkeypatch):
    monkeypatch.setenv("NETBOX_URL", "http://sot")
    monkeypatch.setenv("NETBOX_TOKEN", "t0k3n")
    lists(xe1={"host": "192.0.2.2", "platform": "iosxe"})
    init()
    assert pol.load(lists.folder / "policy.yaml").inventory is None
