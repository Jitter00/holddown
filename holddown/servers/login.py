"""How the built-in servers log in to a router, from its entry in the device list.

    "username": "", "password_env": ""                      your SSH key, as the user you are
    "username": "holddown", "password_env": ""              your SSH key, as holddown
    "username": "holddown", "password_env": "IOS_PASSWORD"  the password in that variable

A field that is left out counts as empty. A `password` in the file itself is still read.
"""
import getpass
import os


def login(router, device):
    """(username, password) for a router; the password is None where a key is to be used."""
    username, password = device.get("username"), device.get("password")
    variable = device.get("password_env")
    if variable:
        if password:
            raise ValueError(f"Router {router} has both password and password_env.")
        password = os.environ.get(variable)
        if not password:
            raise ValueError(f"Router {router}: the environment variable {variable} "
                             f"(password_env) is not set.")
    if password and not username:
        raise ValueError(f"Router {router} has a password and no username.")
    return username or getpass.getuser(), password or None


def ssh(router, device):
    """The login as netmiko's arguments: the password alone, or else the SSH agent and the
    user's own keys."""
    username, password = login(router, device)
    if password:
        return {"username": username, "password": password}
    # netmiko refuses use_keys=True where no key file is named; any other true value has
    # paramiko look for the user's own keys.
    return {"username": username, "password": None, "use_keys": 1, "allow_agent": True}
