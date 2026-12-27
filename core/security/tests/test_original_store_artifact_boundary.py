"""Negative metadata preflight units; synthetic stores are not origin proof."""
from types import SimpleNamespace

import pytest

from core.security import _private_key_store as store
from core.security.mac_key import ExistingKeyRefused


@pytest.fixture
def selected_metadata(tmp_path, monkeypatch):
    private = tmp_path / "private"
    private.mkdir()
    stamp = store._directory_stamp(private.stat())
    monkeypatch.setattr(store, "_STORE", SimpleNamespace(directories=[(None, stamp)]))
    checks = []
    monkeypatch.setattr(store, "require_private_store_exclusions", lambda: checks.append("current"))
    return private, checks


@pytest.mark.parametrize("suffix", ["", "new-run", "new-run/nested"])
def test_private_output_refuses_before_mutation(selected_metadata, suffix):
    private, checks = selected_metadata
    output = private / suffix
    with pytest.raises(ExistingKeyRefused, match="outside the selected private store"):
        store.require_original_artifact_directory(output)
    assert list(private.iterdir()) == []
    assert checks == ["current"]


def test_outside_missing_output_is_only_preflight(selected_metadata, tmp_path):
    private, checks = selected_metadata
    output = tmp_path / "data-output" / "new-run"
    store.require_original_artifact_directory(output)
    assert not output.exists()
    assert list(private.iterdir()) == []
    assert checks == ["current", "current"]


def test_selected_symlink_ancestor_refuses(selected_metadata, tmp_path):
    private, checks = selected_metadata
    alias = tmp_path / "alias"
    alias.symlink_to(private, target_is_directory=True)
    with pytest.raises(ExistingKeyRefused, match="direct directories"):
        store.require_original_artifact_directory(alias / "new-run")
    assert list(private.iterdir()) == []
    assert checks == ["current"]


def test_metadata_fault_is_not_absence(selected_metadata, tmp_path, monkeypatch):
    _, checks = selected_metadata
    original = store.os.stat
    fault = PermissionError("fixture probe denied")
    output = tmp_path / "fault"

    def probe(path, **kwargs):
        if str(path) == str(output):
            raise fault
        return original(path, **kwargs)

    monkeypatch.setattr(store.os, "stat", probe)
    with pytest.raises(PermissionError) as caught:
        store.require_original_artifact_directory(output)
    assert caught.value is fault
    assert checks == ["current"]


def test_unowned_destination_preserves_legacy_no_probe(monkeypatch):
    monkeypatch.setattr(store, "_STORE", None)
    monkeypatch.setattr(store, "_FAILURE", False)
    monkeypatch.setattr(store, "_selected_origin", lambda: None)
    # No path protocol/metadata access is needed for an unowned caller.
    store.require_original_artifact_directory(object())


@pytest.mark.parametrize("writer", ["journal", "audit"])
def test_original_writer_checks_before_mkdir_or_entry_access(tmp_path, monkeypatch, writer):
    from core.audit import record
    from core.coverage import journal

    output = tmp_path / "never-created"
    fault = ExistingKeyRefused("fixture destination refused")
    seen = []

    def refuse(path):
        seen.append(path)
        raise fault

    monkeypatch.setattr(store, "require_original_artifact_directory", refuse)
    append = journal.append_entry if writer == "journal" else record.append_audit_log
    with pytest.raises(ExistingKeyRefused) as caught:
        append(output, object())
    assert caught.value is fault
    assert seen == [output]
    assert not output.exists()
