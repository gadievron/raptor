"""Synthetic original findings helper; import precedes the descriptor scope."""
import json
import os

import pytest

pytestmark = pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py


@pytest.mark.fresh_process
def test_original_findings_payload_joins_explicit_outer_scope(tmp_path):
    # Genuine original modules. Their cold import effects require the named
    # source/resource profile; no backend/package replacement is allowed.
    from core.audit.findings import write_findings
    from core.security import _journal_child_descriptors as descriptors
    from core.security._journal_grant_exclusions import finish_original_owned_grants
    assert not descriptors._ACTIVE
    assert descriptors._CURRENT.get() is None
    assert descriptors._HOOK_READY is False
    assert descriptors._HOOK_ATTEMPTED is False
    assert descriptors._FORK_CHILD is False
    scope = descriptors.DescriptorScope().enter()
    outer = None
    primary = None
    faults = []
    try:
        outer = scope.open(tmp_path / "outer", os.O_CREAT | os.O_RDWR, 0o600)
        path = write_findings([{"id": "synthetic-owned-payload"}], tmp_path, _descriptor_scope=scope)
        assert path == tmp_path / "findings.json"
        assert json.loads(path.read_text()) == [{"id": "synthetic-owned-payload"}]
        assert len(scope.records) == 3
        assert all(record.state == "closed" for record in scope.records[1:])
        assert descriptors.active_scope() is scope
        assert outer.state == "open"
        os.fstat(outer.fd)
    except BaseException as error:
        primary = error
    finally:
        if outer is not None and outer.state == "open":
            try:
                scope.close(outer)
            except BaseException as error:
                faults.append(error)
        faults.extend(scope.retire())
    finish_original_owned_grants(primary, faults)
    assert descriptors.active_scope() is None
    assert not descriptors._ACTIVE
