"""A folder per network: networks/NAME/ next to the policy, with records of its own."""
import argparse
import asyncio
import json
import sys
import time

import pytest
import yaml
from test_sweep import DIFF, UPSTREAM

from holddown import cli, ledger, notify, proxy
from holddown import policy as pol
from holddown import state as st

ARGS = {"router_name": "edge1", "config_text": "set / interface ethernet-1/1 description x"}


@pytest.fixture
def base(tmp_path, monkeypatch):
    """A configuration folder with the networks ams and lon, each with an SR Linux server
    that answers for its own routers, and no policy outside them."""
    monkeypatch.setenv("HOLDDOWN_POLICY", str(tmp_path / "policy.yaml"))
    monkeypatch.setattr(st, "context", {})
    monkeypatch.setattr(st, "listener", None)
    server = tmp_path / "fake.py"
    server.write_text(UPSTREAM)
    for network in ("ams", "lon"):
        write(tmp_path, network)
        (tmp_path / "networks" / network / "diff").write_text(DIFF)
    return tmp_path


def write(base, network, adapter="srlinux", **more):
    folder = base / "networks" / network
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "topology.yaml").write_text("devices: {}\nlinks: []\n")
    raw = {"upstream": {"adapter": adapter, "command": sys.executable,
                        "args": [str(base / "fake.py"), str(folder / "diff")]},
           "tools": {"read": [], "command": ["execute_command"],
                     "commit": "load_and_commit_config", "confirm": "confirm_commit"},
           "commits": {"deny_findings": ["lockout"], "allow_findings": ["description"]},
           "topology": {"file": "topology.yaml"}, **more}
    (folder / "policy.yaml").write_text(yaml.safe_dump(raw, sort_keys=False))
    return folder / "policy.yaml"


def policy(network):
    return pol.load(pol.network_path(network))


def session(one, user="alice"):
    mine = (one.scope, user)
    return st.Session(user=user, pending=st.DiskPending(one.scope),
                      plans=st.DiskRecords("plans", mine, st.Plan, one.plan_ttl),
                      requests=st.DiskRecords("requests", mine, st.Request, one.approval_ttl),
                      sets=st.DiskRecords("sets", mine, st.ChangeSet, one.plan_ttl))


def unconfirmed(network, ago):
    st.DiskPending(policy(network).scope)["edge1"] = st.Pending(
        "abc12345", time.time() - ago, user="alice", diff=DIFF, args=ARGS)


def request(**more):
    record = {"id": "ab12cd34", "hash": "ef" * 32, "nonce": "n", "status": "pending",
              "router": "edge1", "findings": ["bgp"], "diff": "+ x",
              "requested_at": time.time(), **more}
    st.write_approval(record["id"], record)
    return record


def log():
    return [json.loads(line) for line in
            (st.state_dir() / "audit.jsonl").read_text().splitlines()]


def test_the_path_says_the_network(base, monkeypatch):
    assert policy("ams").network == "ams" and policy("ams").scope == "ams.srlinux"
    # Chosen with the variable in place of --network: the same network, and the same base.
    monkeypatch.setenv("HOLDDOWN_POLICY", str(base / "networks" / "ams" / "policy.yaml"))
    assert pol.load().scope == "ams.srlinux" and pol.base_dir() == base
    assert pol.network_path("lon") == base / "networks" / "lon" / "policy.yaml"
    # From inside its folder, and through a link from somewhere else.
    monkeypatch.chdir(base / "networks" / "ams")
    assert pol.load("policy.yaml").network == "ams"
    (base / "elsewhere").mkdir()
    (base / "elsewhere" / "mine.yaml").symlink_to(base / "networks" / "ams" / "policy.yaml")
    assert pol.place(base / "elsewhere" / "mine.yaml") == ("ams", base)


def test_a_policy_outside_networks_keeps_its_scope_and_its_records(base):
    path = base / "other.yaml"
    path.write_text((base / "networks" / "ams" / "policy.yaml").read_text())
    one = pol.load(path)
    assert (one.network, one.scope) == ("", "srlinux")
    st.DiskPending("srlinux")["edge1"] = st.Pending("abc", time.time() + 60)
    [file] = (st.state_dir() / "pending").glob("*.json")
    assert file.name.startswith("srlinux-") and list(session(one).pending) == ["edge1"]
    assert not list(session(policy("ams")).pending)
    assert [(network, router) for network, router, _ in st.pending_by_network()] == [("", "edge1")]


@pytest.mark.parametrize("name", ["../x", "AMS", "a.b", "", "-a", "a/b"])
def test_a_name_that_cannot_be_a_folder_is_refused(base, name):
    with pytest.raises(SystemExit, match="a name has small letters"):
        pol.network_path(name)
    if name:
        with pytest.raises(SystemExit, match="a name has small letters"):
            pol.load_for({"network": name})


def test_a_network_folder_with_a_wrong_name_does_not_load_as_no_network(base):
    path = write(base, "AMS")
    with pytest.raises(SystemExit, match="a name has small letters"):
        pol.load(path)


def test_two_networks_do_not_see_each_others_records(base):
    ams, lon = session(policy("ams")), session(policy("lon"))
    ams.pending["edge1"] = st.Pending("abc", time.time() + 60, user="alice")
    ams.plans["h1"] = st.Plan("edge1", DIFF, ["description"], "x")
    ams.requests["h1"] = st.Request("n" * 32, time.time())
    assert "edge1" not in lon.pending and "h1" not in lon.plans and "h1" not in lon.requests
    entry = ledger.add(ledger.Entry(policy("ams").scope, "netbox", "alice"))
    assert [one.id for one in ledger.entries(policy("ams").scope)] == [entry.id]
    assert ledger.entries(policy("lon").scope) == []
    # The commit on edge1 of one holds that router there, and not the other's edge1.
    call = {**ARGS, "dry_run": True}
    commit = policy("ams").commit
    held = pol.decide(policy("ams"), ams, commit, call)
    assert (held.decision, held.rule) == ("deny", "unconfirmed-change-pending")
    assert pol.decide(policy("lon"), lon, commit, call).rule == "dry-run"


def test_a_sweep_looks_at_its_own_networks_routers(base):
    unconfirmed("ams", ago=120)
    unconfirmed("lon", ago=120)
    cli.cmd_sweep(argparse.Namespace(network="ams"))
    assert (base / "networks" / "ams" / "diff.calls").read_text() == "edge1 True\n"
    assert not (base / "networks" / "lon" / "diff.calls").exists()
    [record] = [r for r in log() if r["event"] == "timer-expired"]
    assert record["network"] == "ams" and record["state"] == "rolled-back"
    assert [network for network, _, _ in st.pending_by_network()] == ["lon"]


def test_a_request_is_judged_by_the_policy_it_came_from(base, capsys):
    write(base, "ams", approvals={"ttl_minutes": 1})
    write(base, "lon", approvals={"ttl_minutes": 30})
    request(network="ams", requested_at=time.time() - 300)
    cli.cmd_pending(None)                       # there is no policy.yaml outside a network
    assert "1 older request(s) not shown" in capsys.readouterr().out
    request(network="lon", requested_at=time.time() - 300)
    cli.cmd_pending(None)
    shown = capsys.readouterr().out
    assert "Network: lon" in shown and "not shown" not in shown


def test_a_request_of_a_network_that_is_gone_is_shown_and_not_judged_by_another(base, capsys):
    request(network="gone")
    cli.cmd_pending(None)
    shown = capsys.readouterr().out
    assert "Network: gone" in shown and "cannot be answered here" in shown
    with pytest.raises(SystemExit, match="no policy at"):
        pol.load_for({"network": "gone"})


def test_a_further_policy_next_to_the_default_judges_its_own_requests(base, monkeypatch):
    text = (base / "networks" / "ams" / "policy.yaml").read_text()
    (base / "policy.yaml").write_text(text)
    (base / "iosxr.yaml").write_text(text + "approvals: {ttl_minutes: 3}\n")
    assert pol.load(base / "iosxr.yaml").origin == {"policy": "iosxr"}
    assert pol.load().origin == {}
    assert pol.load_for({"policy": "iosxr"}).approval_ttl == 180
    assert pol.load_for({}).approval_ttl == 900
    # One that is not there any more, or was never in that folder: the policy in use.
    assert pol.path_of({"policy": "gone"}) is None and pol.path_of({"policy": "../x"}) is None
    monkeypatch.setenv("HOLDDOWN_POLICY", str(base / "iosxr.yaml"))
    assert pol.load_for({"policy": "iosxr"}).approval_ttl == 180
    assert pol.load_for({}).approval_ttl == 900     # policy.yaml's, whichever is in use
    (base / "policy.yaml").unlink()
    assert pol.load_for({}).approval_ttl == 180


def test_signers_are_shared_unless_a_network_has_its_own(base, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(base / "home"))
    assert policy("ams").allowed_signers == base / "home" / "holddown" / "allowed_signers"
    (base / "allowed_signers").write_text("")
    assert policy("ams").allowed_signers == base / "allowed_signers"
    own = base / "networks" / "ams" / "allowed_signers"
    own.write_text("")
    assert policy("ams").allowed_signers == own
    assert policy("lon").allowed_signers == base / "allowed_signers"


def test_the_log_and_a_message_name_the_network(base, capsys):
    proxy.in_context(policy("ams"))
    st.audit("decision", tool="t", routers=["edge1"], verdict="deny", rule="r")
    cli.cmd_log(argparse.Namespace(n=5))
    assert " ams/edge1 " in capsys.readouterr().out
    record = st.audit("rolled-back-now", router="edge1", hash="abc", why="x")
    assert notify.notice(record)[1].startswith("Holddown, network ams: the unconfirmed change")
    (base / "policy.yaml").write_text((base / "networks" / "ams" / "policy.yaml").read_text())
    proxy.in_context(pol.load())
    assert "network" not in st.audit("x")


@pytest.mark.parametrize("adapter", [name for name in pol.adapters.NAMES])
def test_init_makes_a_network_that_loads(base, adapter, capsys, monkeypatch):
    made = argparse.Namespace(network="new", adapter=adapter, upstream=None,
                              force=False)
    cli.cmd_init(made)
    folder = base / "networks" / "new"
    one = policy("new")
    assert one.network == "new" and one.topology.sites == {}
    lists = [arg for arg in one.upstream["args"] if str(arg).endswith("devices.json")]
    assert lists == [str(folder / "devices.json")] or adapter == "pyats"
    assert "claude mcp add new -- holddown proxy --network new\n" in capsys.readouterr().out


def test_init_on_a_bastion_points_at_the_agents_machine(base, capsys, monkeypatch):
    monkeypatch.setattr(pol, "BASTION", base)
    cli.cmd_init(argparse.Namespace(network="new", adapter="iosxe", upstream=None, force=False))
    shown = capsys.readouterr().out
    assert "\nedit it. On a bastion the agent is on another machine" in shown
    assert "here, again: it adds the proxy command holddown-new\n" in shown
    assert "  deploy/setup-agent.sh <bastion> new " in shown and "claude mcp add" not in shown
    # The policy outside a network: the installer names its command after the adapter.
    monkeypatch.setenv("HOLDDOWN_POLICY", str(base / "policy.yaml"))
    cli.cmd_init(argparse.Namespace(adapter="iosxe", upstream=None, force=False))
    shown = capsys.readouterr().out
    assert "here, again: it prints the proxy commands, each a holddown-<name>\n" in shown
    assert "  deploy/setup-agent.sh <bastion> <name> " in shown and "claude mcp add" not in shown
    # Another folder is not a bastion, whoever runs it.
    monkeypatch.setattr(pol, "BASTION", base / "elsewhere")
    cli.cmd_init(argparse.Namespace(adapter="iosxe", upstream=None, force=True))
    assert "claude mcp add iosxe -- holddown proxy\n" in capsys.readouterr().out


def test_a_network_has_one_policy(base):
    other = base / "networks" / "ams" / "nxos.yaml"
    other.write_text((base / "networks" / "ams" / "policy.yaml").read_text())
    with pytest.raises(SystemExit, match="a network has one policy, policy.yaml"):
        pol.load(other)


def test_init_under_the_home_folder_names_it_with_a_tilde(base, monkeypatch):
    monkeypatch.setenv("HOME", str(base))
    cli.cmd_init(argparse.Namespace(adapter="iosxe", upstream=None, lab=[], force=False))
    assert pol.load().upstream["args"][-1] == "~/devices.json"
    # The proxy of the policy starts and says which it is.
    assert asyncio.run(proxy.sweep()) == ({}, 0)


def test_a_server_is_not_started_in_a_folder_the_proxy_cannot_read(tmp_path, monkeypatch):
    """A proxy started with `sudo -u holddown` from somebody's home is in a folder its user
    may not look into, and a server that looks for a settings file there stops."""
    up = {"command": "~/bin/server", "args": ["-f", "~/devices.json"]}
    monkeypatch.chdir(tmp_path)
    assert proxy.upstream_command(up).cwd is None
    monkeypatch.setattr(proxy.os, "access", lambda path, mode: False)
    monkeypatch.setattr(proxy.Path, "home", lambda: tmp_path / "home")
    assert proxy.upstream_command(up).cwd == str(tmp_path / "home")
    # The policy's own folder for a server is used as it is.
    assert proxy.upstream_command({**up, "cwd": "/srv/server"}).cwd == "/srv/server"
