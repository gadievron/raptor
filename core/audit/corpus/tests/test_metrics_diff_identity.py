"""Synthetic controls for model-aware classification comparisons."""

from __future__ import annotations

import pytest

from core.audit.corpus.corpus_metrics import compute_metrics, diff_runs


def _row(model: str | None, actual: str, fid: str = "synthetic:f") -> dict:
    return {
        "function_id": fid,
        "model": model,
        "bug_class": "synthetic",
        "expected": "finding",
        "actual": actual,
    }


@pytest.mark.parametrize("side", ["before", "after"])
def test_multimodel_same_function_refuses_even_when_flips_cancel(side):
    rows = [_row("A", "finding"), _row("B", "clean")]
    other = [_row("A", "clean"), _row("B", "finding")]
    before, after = (rows, other) if side == "before" else ([_row("A", "clean")], rows)
    with pytest.raises(ValueError, match="ambiguous repeated function.*select one observation"):
        diff_runs(before, after)
    with pytest.raises(ValueError, match="ambiguous repeated function"):
        diff_runs(list(reversed(before)), list(reversed(after)))


def test_unique_cross_model_flip_preserves_function_comparison_and_order():
    before = [_row("A", "clean"), _row("B", "finding", "synthetic:g")]
    after = [_row("B", "finding"), _row("A", "clean", "synthetic:g")]
    report = diff_runs(before, after)
    assert "2 function(s) changed" in report
    assert "synthetic:f: clean -> finding (improved" in report
    assert "synthetic:g: finding -> clean (regressed" in report
    assert report == diff_runs(list(reversed(before)), list(reversed(after)))


@pytest.mark.parametrize("before_model", [None, ""], ids=["null", "empty"])
def test_legacy_missing_model_matches_runner_default(before_model):
    before = [_row(before_model, "clean")]
    after_row = _row(None, "finding")
    del after_row["model"]

    report = diff_runs(before, [after_row])

    assert ": clean -> finding (improved" in report


def test_different_models_preserve_existing_function_pairing():
    report = diff_runs([_row("A", "clean")], [_row("B", "finding")])
    assert "synthetic:f: clean -> finding (improved" in report


def test_default_and_explicit_model_preserve_existing_function_pairing():
    report = diff_runs([_row(None, "clean")], [_row("A", "finding")])
    assert "synthetic:f: clean -> finding (improved" in report


def test_partial_intersection_only_compares_shared_observations():
    before = [_row("A", "clean"), _row("B", "finding", "synthetic:removed")]
    after = [_row("A", "finding"), _row("B", "clean", "synthetic:added")]

    report = diff_runs(before, after)

    assert "1 function(s) changed" in report
    assert "synthetic:f:" in report
    assert "synthetic:removed" not in report
    assert "synthetic:added" not in report


@pytest.mark.parametrize("duplicate_side", ["before", "after"])
def test_duplicate_model_function_identity_refuses(duplicate_side):
    rows = [_row("A", "clean"), _row("A", "finding")]
    other = [_row("A", "clean")]
    before, after = (rows, other) if duplicate_side == "before" else (other, rows)

    with pytest.raises(ValueError, match=f"{duplicate_side} run has ambiguous"):
        diff_runs(before, after)


def test_missing_and_null_default_duplicate_refuses():
    first = _row(None, "clean")
    second = _row(None, "finding")
    del second["model"]
    with pytest.raises(ValueError, match="ambiguous repeated function"):
        diff_runs([first, second], [])


@pytest.mark.parametrize("field,value", [
    ("function_id", None),
    ("function_id", ""),
    ("function_id", " "),
    ("model", 7),
    ("model", []),
], ids=["null-function", "empty-function", "blank-function", "numeric-model", "list-model"])
def test_invalid_identity_refuses_before_dictionary_overwrite(field, value):
    row = _row("A", "clean")
    row[field] = value
    with pytest.raises(ValueError, match=f"before run has an invalid {field}"):
        diff_runs([row], [])


def test_row_metrics_remain_observations_not_unique_case_count():
    aggregate, _, _ = compute_metrics([_row("A", "finding"), _row("B", "finding")])
    assert aggregate.total == 2
    assert aggregate.tp == 2


def test_ambiguity_outside_intersection_still_refuses():
    before = [_row("A", "clean", "synthetic:removed"),
              _row("B", "finding", "synthetic:removed")]
    with pytest.raises(ValueError, match="before run has ambiguous"):
        diff_runs(before, [_row("A", "finding")])


def test_unique_mixed_models_and_before_expectation_are_preserved():
    before = [_row("A", "clean"), _row("B", "clean", "synthetic:g")]
    after = [_row("B", "finding"), _row("A", "clean", "synthetic:g")]
    after[0]["expected"] = "clean"
    report = diff_runs(before, after)
    assert "1 function(s) changed" in report
    assert "improved, expected=finding" in report
    assert diff_runs(before, before) == "No classification changes."
