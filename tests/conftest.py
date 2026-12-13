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
