"""Keys minted by shared fixtures stay in session scratch and get retired."""
import os
from pathlib import Path
import sys
import tempfile

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux original process metadata")


@pytest.fixture(scope="module")
def shared_key():
    from core.security import mac_key

    path = Path(os.environ["XDG_DATA_HOME"]) / "raptor" / "owned-shared.key"
    assert mac_key.load_or_create_key(path, key_len=32, warn=lambda *args: None)
    return path


def test_shared_fixture_key_is_never_in_the_operators_data_home(shared_key):
    assert shared_key.is_relative_to(tempfile.gettempdir())
    assert Path(os.environ["XDG_DATA_HOME"]) not in shared_key.parents


def test_per_test_owner_leaves_the_shared_record_to_its_module(shared_key):
    from core.security import mac_key

    recorded = {owner.links[-1][1] for owner in mac_key._NORMAL_DENIAL_RECORDS.values()}
    assert shared_key.name in recorded
