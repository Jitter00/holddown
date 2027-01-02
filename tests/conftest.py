import shutil
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def topology(request):
    """Every policy names a topology file, read next to it: a policy a test writes to its
    tmp_path finds tests/topology.yaml there."""
    if "tmp_path" in request.fixturenames:
        tmp = request.getfixturevalue("tmp_path")
        if not (tmp / "topology.yaml").exists():
            shutil.copy(Path(__file__).with_name("topology.yaml"), tmp / "topology.yaml")


@pytest.fixture(autouse=True)
def own_state(tmp_path_factory, monkeypatch):
    """No test writes to the state folder of the person who runs it: a request for approval
    there is sent on by their `holddown slack`."""
    monkeypatch.setenv("HOLDDOWN_STATE", str(tmp_path_factory.mktemp("state")))
    # Nor to a database the person's own bastions share.
    monkeypatch.delenv("HOLDDOWN_STATE_URL", raising=False)
    monkeypatch.delenv("HOLDDOWN_STATE_URL_FILE", raising=False)
