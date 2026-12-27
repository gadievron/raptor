"""Confirmed source-span removal must invalidate active constraint metadata."""

import pytest

from core.annotations.storage import compute_function_hash
from core.audit.constraints import (
    Constraint, load_constraints, open_constraints, refresh_constraint_statuses, save_constraints,
)


SOURCE = "int keep() { return 1; }\n// separator\nint parse() { return 0; }\n"


def _constraint(file="a.c", function="parse", status="open", source_hash=""):
    return Constraint(file=file, function=function, kind="parameter", target="len",
                      rule="len <= 10", violation="bound exceeded", status=status,
                      source_hash=source_hash)


def _checklist():
    return {"files": [{"path": file, "items": [
        {"name": "parse", "line_start": 3, "line_end": 3},
        {"name": "keep", "line_start": 1, "line_end": 1},
    ]} for file in ["a.c", "b.c"]]}


@pytest.mark.parametrize("status", ["open", "depth_limited"])
def test_removed_span_becomes_stale_and_not_propagation_eligible(tmp_path, status):
    source = tmp_path / "a.c"
    source.write_text(SOURCE)
    record = _constraint(status=status, source_hash=compute_function_hash(source, 3, 3))
    source.write_text("int keep() { return 1; }\n")
    result = refresh_constraint_statuses([record], tmp_path, _checklist())
    assert result[0].status == "stale"
    assert open_constraints(result) == []
    assert record.status == status  # Refresh must not mutate supplied records.
    assert result[0].identity == record.identity
    assert result[0].source_hash == record.source_hash


def test_exact_file_and_function_identity_survive_storage_refresh(tmp_path):
    for name in ["a.c", "b.c"]:
        (tmp_path / name).write_text(SOURCE)
    records = [
        _constraint(source_hash=compute_function_hash(tmp_path / "a.c", 3, 3)),
        _constraint(function="keep", source_hash=compute_function_hash(tmp_path / "a.c", 1, 1)),
        _constraint(file="b.c", source_hash=compute_function_hash(tmp_path / "b.c", 3, 3)),
    ]
    store = tmp_path / "records"
    store.mkdir()
    save_constraints(records, store)
    (tmp_path / "a.c").write_text("int keep() { return 1; }\n")
    result = refresh_constraint_statuses(load_constraints(store), tmp_path, _checklist())
    assert [(c.file, c.function, c.status) for c in result] == [
        ("a.c", "parse", "stale"), ("a.c", "keep", "open"), ("b.c", "parse", "open")]
    save_constraints(result, store)
    assert [c.to_dict() for c in load_constraints(store)] == [c.to_dict() for c in result]


def test_same_span_with_changed_bytes_is_stale(tmp_path):
    source = tmp_path / "a.c"
    source.write_text(SOURCE)
    record = _constraint(source_hash=compute_function_hash(source, 3, 3))
    source.write_text(SOURCE.replace("return 0", "return 2"))
    assert refresh_constraint_statuses([record], tmp_path, _checklist())[0].status == "stale"


def test_same_source_is_still_open(tmp_path):
    source = tmp_path / "a.c"
    source.write_text(SOURCE)
    record = _constraint(source_hash=compute_function_hash(source, 3, 3))
    assert refresh_constraint_statuses([record], tmp_path, _checklist()) == [record]
    assert record.status == "open"


def test_missing_source_file_remains_stale(tmp_path):
    record = _constraint(source_hash="stored-source-hash")
    assert refresh_constraint_statuses([record], tmp_path, _checklist())[0].status == "stale"


@pytest.mark.parametrize("status", ["verified", "refuted", "mechanised"])
def test_terminal_status_policy_is_unchanged(tmp_path, status):
    (tmp_path / "a.c").write_text("// stub\n")
    record = _constraint(status=status, source_hash="stored-source-hash")
    assert refresh_constraint_statuses([record], tmp_path, _checklist()) == [record]
    assert record.status == status


def test_missing_checklist_span_remains_unknown_not_stale(tmp_path):
    (tmp_path / "a.c").write_text("// stub\n")
    record = _constraint(source_hash="stored-source-hash")
    checklist = {"files": [{"path": "b.c", "items": [
        {"name": "parse", "line_start": 1, "line_end": 1}]}]}
    assert refresh_constraint_statuses([record], tmp_path, checklist)[0].status == "open"


@pytest.mark.parametrize("read_result", [None, ("// capped fragment\n", True)])
def test_unknown_or_capped_read_is_not_positive_removal_evidence(tmp_path, monkeypatch, read_result):
    from core import staleness
    source = tmp_path / "a.c"
    source.write_text(SOURCE)
    record = _constraint(source_hash=compute_function_hash(source, 3, 3))
    calls = []
    def bounded_read(*args, **kwargs):
        calls.append(args[0])
        return read_result
    monkeypatch.setattr(staleness, "read_text_capped", bounded_read)
    assert refresh_constraint_statuses([record], tmp_path, _checklist())[0].status == "open"
    assert calls == [source]
