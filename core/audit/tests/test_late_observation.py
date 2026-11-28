import json
import os

import pytest

from core.audit import late_observation as observations


def retain(root, **overrides):
    values = dict(pass_id="run-A:primary-7", attempt_id="attempt-1", generation=1,
                  occurrence=("unit.c", "parse", 12),
                  material="a" * 64, content="completed response",
                  current=True)
    values.update(overrides)
    return observations.retain_late_observation(root, **values)


def test_duplicate_completion_keeps_first_record(tmp_path):
    first = retain(tmp_path)
    before = first.read_bytes()
    assert retain(tmp_path) == first
    assert first.read_bytes() == before
    assert len(list(first.parent.parent.iterdir())) == 1
    with pytest.raises(ValueError, match="conflict"):
        retain(tmp_path, content="different response")
    assert first.read_bytes() == before


def test_stale_return_is_retained_without_authority(tmp_path):
    record = json.loads(retain(tmp_path, current=False).read_text())
    assert record["current_at_return"] is False
    assert record["authoritative"] is False
    assert record["billing_owner"] == "original_runtime"
    assert record["identity"]["primary_attempt_id"] == "attempt-1"
    assert record["identity"]["attempt_id_role"] == "primary_owner_association_not_auxiliary_invoice"
    assert "attempt_id" not in record["identity"]
    assert record["content"] == "completed response"


@pytest.mark.parametrize("change", [
    {"pass_id": "run-B:primary-7"},
    {"attempt_id": "attempt-2"},
    {"generation": 2},
    {"occurrence": ("unit.c", "parse", 13)},
    {"material": "b" * 64},
])
def test_original_associations_never_overwrite_each_other(tmp_path, change):
    first = retain(tmp_path)
    before = first.read_bytes()
    second = retain(tmp_path, **change)
    assert first != second
    assert first.read_bytes() == before


def test_failed_retention_prevents_reusing_attempt(tmp_path):
    identity = dict(pass_id="run-A:primary-7", attempt_id="attempt-1", generation=1,
                    occurrence=("unit.c", "parse", 12), material="a" * 64)
    reservation = observations.reserve_late_observation(tmp_path, **identity)
    # A genuine occupied destination makes no-replace publication fail.
    # Do not replace the very writer definition whose authenticity is checked.
    (reservation.directory / "observation.json").mkdir()
    with pytest.raises(FileExistsError):
        retain(tmp_path, reservation=reservation)
    with pytest.raises(ValueError, match="consumed"):
        retain(tmp_path, reservation=reservation)
    with pytest.raises(FileExistsError):
        observations.reserve_late_observation(tmp_path, **identity)


def test_response_limit_counts_encoded_bytes(tmp_path):
    content = "é" * (observations._MAX_CONTENT_BYTES // 2 + 1)
    with pytest.raises(ValueError, match="content_limit"):
        retain(tmp_path, content=content)
    assert not (tmp_path / "late-observations").exists()


def test_record_symlink_does_not_read_foreign_file(tmp_path):
    record = retain(tmp_path)
    foreign = tmp_path / "foreign"
    foreign.write_text("foreign")
    record.unlink()
    record.symlink_to(foreign)
    with pytest.raises(OSError):
        retain(tmp_path)
    assert foreign.read_text() == "foreign"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires FIFO support")
def test_record_fifo_refuses_without_waiting_for_writer(tmp_path):
    record = retain(tmp_path)
    record.unlink()
    os.mkfifo(record)
    with pytest.raises(ValueError, match="conflict"):
        retain(tmp_path)


def test_boolean_line_is_not_an_occurrence_number(tmp_path):
    with pytest.raises(ValueError, match="invalid_identity"):
        retain(tmp_path, occurrence=("unit.c", "parse", True))


def test_attempt_is_reserved_before_dispatch_and_cannot_be_retried(tmp_path):
    identity = dict(pass_id="run-A:primary-7", attempt_id="attempt-1", generation=1,
                    occurrence=("unit.c", "parse", 12), material="a" * 64)
    reservation = observations.reserve_late_observation(tmp_path, **identity)
    dispatches = ["one actual dispatch"]
    with pytest.raises(FileExistsError):
        observations.reserve_late_observation(tmp_path, **identity)
        dispatches.append("duplicate dispatch")
    assert dispatches == ["one actual dispatch"]
    record = retain(tmp_path, reservation=reservation)
    assert record.is_file()
    with pytest.raises(ValueError, match="consumed"):
        retain(tmp_path, reservation=reservation)


def test_reservation_cannot_complete_another_generation(tmp_path):
    reservation = observations.reserve_late_observation(
        tmp_path, pass_id="run-A:primary-7", attempt_id="attempt-1", generation=1,
        occurrence=("unit.c", "parse", 12), material="a" * 64)
    with pytest.raises(ValueError, match="reservation_mismatch"):
        retain(tmp_path, reservation=reservation, generation=2)
    assert not list((tmp_path / "late-observations").glob("*/observation.json"))


def test_replaced_sync_definition_is_not_called(tmp_path, monkeypatch):
    callbacks = []

    def foreign(path):
        callbacks.append(path)
        raise OSError("foreign sync")

    monkeypatch.setattr(observations, "_sync_directory", foreign)
    with pytest.raises(ValueError, match="definition_changed"):
        retain(tmp_path)
    assert callbacks == []


def test_legacy_tombstone_survives_primary_attempt_label_change(tmp_path):
    # Fixed v2 key and reservation payload: upgrading metadata must not create
    # another paid-attempt namespace for this exact primary association.
    legacy = tmp_path / "late-observations" / "4256d6f85658def3e3ace66924250ee534cfe19224e10061de498ebf7c369bbb"
    legacy.mkdir(parents=True)
    payload = {"schema_version": 1, "state": "reserved", "authoritative": False,
               "identity": {"pass_id": "run-A:primary-7", "attempt_id": "attempt-1",
                            "generation": 1, "occurrence": ["unit.c", "parse", 12],
                            "material": "a" * 64}}
    path = legacy / "reservation.json"
    path.write_text(json.dumps(payload))
    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        observations.reserve_late_observation(
            tmp_path, pass_id="run-A:primary-7", attempt_id="attempt-1", generation=1,
            occurrence=("unit.c", "parse", 12), material="a" * 64)
    assert path.read_bytes() == before
    assert list(legacy.parent.iterdir()) == [legacy]

def retain_successor(root, **overrides):
    values = dict(pass_id="run-A:primary-7", attempt_id="attempt-1", generation=1,
                  occurrence=("unit.c", "parse", 12), material="a" * 64,
                  successor={"schema_version": 1, "predecessor_commit": "0" * 32,
                             "authoritative": False})
    values.update(overrides)
    return observations.retain_late_successor(root, **values)


def test_successor_requires_retained_observation(tmp_path):
    with pytest.raises(ValueError, match="observation_missing"):
        retain_successor(tmp_path)
    retain(tmp_path, occurrence=("unit.c", "parse", 13))
    # A different identity's observation does not serve this successor.
    with pytest.raises(ValueError, match="observation_missing"):
        retain_successor(tmp_path)


def test_successor_refuses_stale_observation(tmp_path):
    retain(tmp_path, current=False)
    with pytest.raises(ValueError, match="not_current"):
        retain_successor(tmp_path)
    assert list((tmp_path / "late-observations").glob("*/successor.json")) == []


def test_duplicate_successor_keeps_first_record(tmp_path):
    retain(tmp_path)
    first = retain_successor(tmp_path)
    before = first.read_bytes()
    assert retain_successor(tmp_path) == first
    assert first.read_bytes() == before
    with pytest.raises(ValueError, match="conflict"):
        retain_successor(tmp_path, successor={"schema_version": 1,
                                              "predecessor_commit": "f" * 32,
                                              "authoritative": False})
    assert first.read_bytes() == before


def test_successor_payload_must_be_bounded_json_object(tmp_path):
    retain(tmp_path)
    with pytest.raises(ValueError, match="invalid_payload"):
        retain_successor(tmp_path, successor=["not", "an", "object"])
    with pytest.raises(ValueError, match="invalid_payload"):
        retain_successor(tmp_path, successor={"content": object()})
    with pytest.raises(ValueError, match="content_limit"):
        retain_successor(
            tmp_path,
            successor={"content": "x" * (observations._MAX_CONTENT_BYTES + 1)})
    assert list((tmp_path / "late-observations").glob("*/successor.json")) == []


def test_successor_symlink_does_not_read_foreign_file(tmp_path):
    retain(tmp_path)
    record = retain_successor(tmp_path)
    foreign = tmp_path / "foreign"
    foreign.write_text("foreign")
    record.unlink()
    record.symlink_to(foreign)
    with pytest.raises(OSError):
        retain_successor(tmp_path)
    assert foreign.read_text() == "foreign"


def test_tampered_observation_identity_is_a_conflict(tmp_path):
    record = retain(tmp_path)
    tampered = json.loads(record.read_text())
    tampered["identity"]["generation"] = 2
    record.write_text(json.dumps(tampered))
    with pytest.raises(ValueError, match="observation_conflict"):
        retain_successor(tmp_path)
    assert list((tmp_path / "late-observations").glob("*/successor.json")) == []


def test_replaced_sync_definition_is_not_called_for_successor(tmp_path, monkeypatch):
    retain(tmp_path)
    callbacks = []

    def foreign(path):
        callbacks.append(path)
        raise OSError("foreign sync")

    monkeypatch.setattr(observations, "_sync_directory", foreign)
    with pytest.raises(ValueError, match="definition_changed"):
        retain_successor(tmp_path)
    assert callbacks == []
