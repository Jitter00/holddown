"""The parts of deploy/install-bastion.sh that decide what is a policy."""
import re
import subprocess
from pathlib import Path

SCRIPT = (Path(__file__).parents[1] / "deploy" / "install-bastion.sh").read_text()


def test_init_knows_a_bastion_by_the_folder_this_writes_policies_to():
    """There `holddown init` names other next steps (policy.on_bastion)."""
    from holddown import policy as pol
    assert f"export HOLDDOWN_POLICY={pol.BASTION}/policy.yaml " in SCRIPT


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
