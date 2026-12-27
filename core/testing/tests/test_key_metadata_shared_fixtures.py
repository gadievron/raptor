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


@pytest.mark.parametrize("use", [1, 2])
def test_session_models_config_never_outlives_the_test_that_registered_it(use):
    """One leftover record stops every later test on the worker from retiring its own."""
    from core.security import mac_key

    assert not mac_key._NORMAL_DENIAL_RECORDS and mac_key._NORMAL_METADATA_SCOPE is None
    mac_key._normal_register_models_configuration()
    assert len(mac_key._NORMAL_DENIAL_RECORDS) == 1
