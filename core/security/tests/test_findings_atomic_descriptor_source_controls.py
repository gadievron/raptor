"""Ordinary positive source controls; no close-fault or attempt-counter oracle."""
import json
import os

import pytest

pytestmark = pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py


@pytest.mark.fresh_process  # Needs an interpreter that never held a key.
def test_original_atomic_payload_uses_outer_ledger(tmp_path):
    from core.security import _journal_child_descriptors as descriptors
    from core.json import save_json
    assert not descriptors._ACTIVE
    assert descriptors._CURRENT.get() is None
    assert descriptors._HOOK_READY is False
    assert descriptors._HOOK_ATTEMPTED is False
    assert descriptors._FORK_CHILD is False
    # Genuine hook registration, no fork and no reset of installed callbacks.
    scope = descriptors.DescriptorScope().enter()
    outer = None
    primary = None
    faults = []
    try:
        outer = scope.open(tmp_path / "outer", os.O_CREAT | os.O_RDWR, 0o600)
        for stream in (False, True):
            previous = len(scope.records)
            path = tmp_path / ("stream.json" if stream else "plain.json")
            save_json(path, {"owned": [1, 2, 3]}, stream=stream, _descriptor_scope=scope)
            assert json.loads(path.read_text()) == {"owned": [1, 2, 3]}
            created = scope.records[previous:]
            assert len(created) == 2  # staging file and directory flush FD
            assert all(record.state == "closed" for record in created)
            assert all(not record.adopted for record in created)
            assert descriptors.active_scope() is scope
            assert outer.state == "open"
            os.fstat(outer.fd)
        # A handled caller exception is not this successful write's primary.
        try:
            raise ValueError("unrelated handled caller error")
        except ValueError:
            save_json(tmp_path / "ambient.json", {"success": True}, _descriptor_scope=scope)
        assert json.loads((tmp_path / "ambient.json").read_text()) == {"success": True}
        assert all(record.state == "closed" for record in scope.records[1:])
        previous = len(scope.records)
        save_json(tmp_path / "legacy.json", {"legacy": True})
        assert len(scope.records) == previous  # no implicit ambient enrollment
        assert json.loads((tmp_path / "legacy.json").read_text()) == {"legacy": True}
    except BaseException as error:
        primary = error
    finally:
        if outer is not None and outer.state == "open":
            try:
                scope.close(outer)
            except BaseException as error:
                faults.append(error)
        faults.extend(scope.retire())
    from core.security._journal_grant_exclusions import finish_original_owned_grants
    finish_original_owned_grants(primary, faults)
    assert descriptors.active_scope() is None
    assert not descriptors._ACTIVE
