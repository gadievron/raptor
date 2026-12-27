"""Local fixture ownership controls; execute each node in a fresh process."""

import sys

import pytest

from core.inventory import checklist_frame_mac, save_checklist
from core.orchestration.tests.test_inventory_scratch_lifecycle import _owned_frame_metadata
from core.security import _journal_child_descriptors as descriptors
from core.security import mac_key

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux denial metadata")


@pytest.mark.fresh_process  # Leaves failed or foreign key state on purpose.
def test_owned_frame_metadata_refuses_incoming_registration_failure(tmp_path):
    assert mac_key._NORMAL_DENIAL_FAILURE is False
    assert mac_key._NORMAL_METADATA_SCOPE is None
    mac_key._normal_register_consumed_key(checklist_frame_mac._key_path(), -1)
    assert mac_key._NORMAL_DENIAL_FAILURE is True
    with pytest.raises(AssertionError):
        with _owned_frame_metadata(tmp_path):
            pytest.fail("a faulted incoming lifetime cannot be adopted")
    assert mac_key._NORMAL_DENIAL_FAILURE is True
    assert mac_key._NORMAL_METADATA_SCOPE is None
    assert not mac_key._NORMAL_DENIAL_RECORDS


@pytest.mark.fresh_process  # Leaves failed or foreign key state on purpose.
def test_owned_frame_metadata_leaves_prior_owner_untouched(tmp_path):
    assert mac_key._NORMAL_METADATA_SCOPE is None
    assert not mac_key._NORMAL_DENIAL_RECORDS
    path = tmp_path / "other-owner-key"
    path.write_bytes(b"F" * 32)
    path.chmod(0o600)
    warnings = []
    assert mac_key.read_existing_key(path, key_len=32, warn=lambda *args: warnings.append(args)) == b"F" * 32
    assert warnings == []
    scope = mac_key._NORMAL_METADATA_SCOPE
    owned = tuple(mac_key._NORMAL_DENIAL_RECORDS.items())
    assert len(owned) == 1
    with pytest.raises(AssertionError):
        with _owned_frame_metadata(tmp_path):
            pytest.fail("a prior owner's metadata cannot be adopted")
    assert mac_key._NORMAL_METADATA_SCOPE is scope
    assert tuple(mac_key._NORMAL_DENIAL_RECORDS.items()) == owned
    scope.require_active()
    for _, owner in owned:
        owner.require_current()
        assert all(record["attempted"] is False for record in owner.records)
    assert scope in descriptors._ACTIVE and scope.closed is False
    assert mac_key._NORMAL_DENIAL_FAILURE is False


@pytest.mark.fresh_process  # Leaves failed or foreign key state on purpose.
def test_owned_frame_metadata_retires_own_scope_and_preserves_interrupt(tmp_path):
    assert mac_key._NORMAL_METADATA_SCOPE is None
    assert not mac_key._NORMAL_DENIAL_RECORDS
    primary = KeyboardInterrupt("owned body interruption")
    with pytest.raises(KeyboardInterrupt) as caught:
        with _owned_frame_metadata(tmp_path):
            save_checklist(tmp_path / "run", {"files": []})
            scope = mac_key._NORMAL_METADATA_SCOPE
            generation = mac_key._NORMAL_DENIAL_GENERATION
            tokens = tuple(scope.records)
            assert len(mac_key._NORMAL_DENIAL_RECORDS) == 1
            raise primary
    assert caught.value is primary
    assert scope.closed and scope not in descriptors._ACTIVE
    assert all(token.state == "closed" for token in tokens)
    assert mac_key._NORMAL_METADATA_SCOPE is None
    assert not mac_key._NORMAL_DENIAL_RECORDS
    assert mac_key._NORMAL_DENIAL_GENERATION == generation
    assert mac_key._NORMAL_DENIAL_FAILURE is False
    assert mac_key._NORMAL_DENIAL_SEALED is False
