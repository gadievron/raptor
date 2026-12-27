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


def test_shared_fixture_leaves_no_record_but_its_key_still_works(shared_key):
    from core.security import mac_key

    assert not mac_key._NORMAL_DENIAL_RECORDS and mac_key._NORMAL_METADATA_SCOPE is None
    original = shared_key.read_bytes()
    assert mac_key.load_or_create_key(
        shared_key, key_len=32, warn=lambda *args: None) == original
    assert len(mac_key._NORMAL_DENIAL_RECORDS) == 1
