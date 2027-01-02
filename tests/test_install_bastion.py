"""The parts of deploy/install-bastion.sh that decide what is a policy."""
import re
import subprocess
from pathlib import Path

SCRIPT = (Path(__file__).parents[1] / "deploy" / "install-bastion.sh").read_text()


def test_init_knows_a_bastion_by_the_folder_this_writes_policies_to():
    """There `holddown init` names other next steps (policy.on_bastion)."""
    from holddown import policy as pol
    assert f"export HOLDDOWN_POLICY={pol.BASTION}/policy.yaml " in SCRIPT


def test_a_proxy_finds_the_servers_this_installs():
    """`holddown init` names a network's servers without a folder. The installer puts them
    in the program's own, with the NETCONF server in the version Holddown names, and every
    command it writes looks there first."""
    from holddown.adapters import iosxe
    assert '"$REPO[slack,ios,nxos,postgres]"' in SCRIPT
    assert "print(iosxe.NETCONF_MCP)" in SCRIPT and iosxe.NETCONF_MCP.count("==") == 1
    programs = re.findall(r"cat > \S+ <<'?EOF'?\n#!/bin/sh\n(.*?)^EOF$", SCRIPT, re.S | re.M)
    assert len(programs) == 3
    for text in programs:
        before, _, _ = text.partition("/opt/holddown/venv/bin/holddown ")
        path = r"^PATH=/opt/holddown/venv/bin:\\?\$PATH\nexport PATH$"
        assert re.search(path, before, re.M), text


def test_the_sweep_it_writes_takes_every_policy_and_nothing_else(tmp_path):
    """It is a program of its own: nothing of the installer's is defined there."""
    sweep = re.search(r"cat > /usr/local/bin/holddown-sweep-all <<'EOF'\n(.*?)^EOF$", SCRIPT,
                      re.S | re.M)[1]
    for name, text in {"policy.yaml": "upstream:\n", "topology.yaml": "devices: {}\n",
                       "networks/ams/policy.yaml": "# x\nupstreams:\n",
                       "networks/ams/topology.yaml": "links: []\n"}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    fake = tmp_path / "holddown"
    fake.write_text('#!/bin/sh\necho "$1 $HOLDDOWN_POLICY"\n')
    fake.chmod(0o755)
    sweep = sweep.replace("/opt/holddown/venv/bin/holddown", str(fake))
    sweep = sweep.replace("/etc/holddown", str(tmp_path))
    done = subprocess.run(["sh", "-c", sweep], capture_output=True, text=True)
    assert (done.returncode, done.stderr) == (0, "")
    assert done.stdout.splitlines() == [f"sweep {tmp_path}/policy.yaml",
                                        f"sweep {tmp_path}/networks/ams/policy.yaml"]


def test_every_program_it_writes_looks_for_the_state_database():
    """One that did not would keep its records in this machine's files, where another
    bastion does not see them."""
    files = "HOLDDOWN_STATE_URL_FILE=/etc/holddown/state_url:/etc/holddown/state_url_approvers"
    assert SCRIPT.count("HOLDDOWN_STATE=/var/lib/holddown") == SCRIPT.count(files) == 5
