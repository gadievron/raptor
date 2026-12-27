"""Run by test_key_metadata_shared_fixtures.py in a session of its own."""
import os
from pathlib import Path

import pytest

from core.security import mac_key


def _require_no_record():
    left = ["/" + "/".join(str(link[1]) for link in record.links)
            for record in mac_key._NORMAL_DENIAL_RECORDS.values()]
    assert not left, "config record left behind: " + ", ".join(left)


@pytest.fixture(scope="module")
def shared_registration():
    mac_key._normal_register_models_configuration()


def test_shared_fixture_registration_is_retired(shared_registration):
    _require_no_record()


@pytest.mark.parametrize("number", range(20))
def test_registration_and_new_key_are_retired(number):
    """More tests than the registry holds records."""
    _require_no_record()
    mac_key._normal_register_models_configuration()
    path = Path(os.environ["XDG_DATA_HOME"]) / "raptor" / f"owned-{number}.key"
    assert mac_key.load_or_create_key(path, key_len=32, warn=lambda *args: None)
