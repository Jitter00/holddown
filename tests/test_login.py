"""How the built-in servers log in: an SSH key where the device list names no password."""
import getpass
import importlib

import pytest
from netmiko import ConnectHandler

from holddown.servers import srlinux
from holddown.servers.login import login, ssh


@pytest.mark.parametrize("device, expected", [
    ({}, (getpass.getuser(), None)),
    ({"username": "", "password_env": ""}, (getpass.getuser(), None)),
    ({"username": "ops", "password_env": ""}, ("ops", None)),
    ({"username": "ops", "password_env": "R_PASSWORD"}, ("ops", "pw")),
    ({"username": "ops", "password": "old"}, ("ops", "old")),
])
def test_the_login_of_a_router(device, expected, monkeypatch):
    monkeypatch.setenv("R_PASSWORD", "pw")
    assert login("r", device) == expected
    how = ssh("r", device)
    assert (how["username"], how["password"]) == expected
    # What netmiko itself, which has a check of its own on these, hands to paramiko.
    real = ConnectHandler(device_type="cisco_ios", host="192.0.2.1", auto_connect=False, **how)
    asked = real._connect_params_dict()
    assert bool(asked["look_for_keys"]) == asked["allow_agent"] == (expected[1] is None)


@pytest.mark.parametrize("device, problem", [
    ({"username": "ops", "password_env": "R_UNSET"}, "R_UNSET .password_env. is not set"),
    ({"username": "", "password_env": "R_PASSWORD"}, "a password and no username"),
    ({"username": "ops", "password": "a", "password_env": "R_PASSWORD"}, "both password and"),
])
def test_half_a_login_is_refused(device, problem, monkeypatch):
    monkeypatch.setenv("R_PASSWORD", "pw")
    monkeypatch.delenv("R_UNSET", raising=False)
    with pytest.raises(ValueError, match=problem):
        login("r", device)


@pytest.mark.parametrize("name, session", [("ios", "Router"), ("nxos", "Switch")])
def test_the_ssh_servers_use_it(name, session, monkeypatch):
    server, seen = importlib.import_module(f"holddown.servers.{name}"), {}

    def connect(**how):
        seen.update(how)
        raise OSError("enough")
    monkeypatch.setattr(server, "ConnectHandler", connect)
    monkeypatch.setitem(server.DEVICES, "r", {"host": "192.0.2.1", "username": "",
                                              "password_env": ""})
    with pytest.raises(RuntimeError, match="Connection error to r"):
        getattr(server, session)("r")
    assert seen["use_keys"] and seen["allow_agent"] and seen["password"] is None


def test_sr_linux_needs_a_password(monkeypatch):
    monkeypatch.setitem(srlinux.DEVICES, "r", {"host": "192.0.2.1", "username": "",
                                               "password_env": ""})
    with pytest.raises(ValueError, match="no login by SSH key"):
        srlinux.cli("r", ["info"])
