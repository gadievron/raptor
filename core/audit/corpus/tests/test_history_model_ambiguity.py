"""Synthetic in-memory history adapter controls; no real store is read."""

from __future__ import annotations

import pytest

from core.audit.corpus.history import (
    _latest_labels, _build_label_records, _compare_runs, _format_trend, _stability_groups,
)


def _run(name="synthetic-run"):
    return {"run_id": name, "pipeline_tree_sha": "synthetic-tree", "label_kind": "real"}


def _row(model, actual="clean", fid="synthetic:f"):
    return {"function_id": fid, "model": model, "actual": actual,
            "expected": "finding", "match": actual == "finding"}


def test_sink_preserves_both_models_before_adapter_refusal():
    rows = [_row("A"), _row("B", "finding")]
    records = _build_label_records(rows, run_id="synthetic-run")
    assert len(records) == 2
    assert [r["model"] for r in records] == ["A", "B"]
    with pytest.raises(ValueError, match="multiple models.*select one model"):
        _latest_labels(_run(), {"synthetic-run": records})
    assert [r["model"] for r in records] == ["A", "B"]


@pytest.mark.parametrize("reverse", [False, True])
def test_opposite_model_observations_refuse_independent_of_order(reverse):
    rows = [_row("A", "finding"), _row("B", "clean")]
    if reverse:
        rows.reverse()
    with pytest.raises(ValueError, match="multiple models"):
        _latest_labels(_run(), {"synthetic-run": rows})


def test_reused_run_same_model_keeps_latest_record_identity():
    first, last = _row("A"), _row("A", "finding")
    assert _latest_labels(_run(), {"synthetic-run": [first, last]}) == {"synthetic:f": last}
    assert _latest_labels(_run(), {"synthetic-run": [first, last]})["synthetic:f"] is last


def test_model_a_b_a_reuse_still_refuses_not_last_wins():
    with pytest.raises(ValueError, match="multiple models"):
        _latest_labels(_run(), {"synthetic-run": [_row("A"), _row("B"), _row("A")]})


def test_legacy_default_reuse_keeps_latest():
    first, middle, last = _row(None), _row(""), _row(None, "finding")
    del first["model"]
    assert _latest_labels(_run(), {"synthetic-run": [first, middle, last]})["synthetic:f"] is last


def test_unique_functions_can_use_different_models():
    rows = [_row("A"), _row("B", "finding", "synthetic:g")]
    assert len(_latest_labels(_run(), {"synthetic-run": rows})) == 2


def test_unique_function_cross_model_runs_keep_flip():
    a, b = _run("a"), _run("b")
    labels = {"a": [_row("A")], "b": [_row("B", "finding")]}
    diff = _compare_runs(a, b, _latest_labels(a, labels), _latest_labels(b, labels))
    assert diff["common"] == 1
    assert diff["flips"]["improved"][0]["function_id"] == "synthetic:f"


@pytest.mark.parametrize("report", ["trend", "stability"])
def test_report_adapter_refuses_ambiguous_run(report):
    runs = [_run("a"), _run("b")]
    labels = {"a": [_row("A"), _row("B", "finding")], "b": [_row("A")]}
    with pytest.raises(ValueError, match="multiple models"):
        if report == "trend":
            _format_trend("synthetic:f", runs, labels)
        else:
            _stability_groups(runs, labels)


def test_trend_and_stability_accept_unique_cross_model_runs():
    runs = [_run("a"), _run("b")]
    labels = {"a": [_row("A")], "b": [_row("B", "finding")]}
    assert "History for synthetic:f" in _format_trend("synthetic:f", runs, labels)
    groups = _stability_groups(runs, labels)
    assert groups[0]["unstable"]["synthetic:f"] == {"a": "clean", "b": "finding"}


@pytest.mark.parametrize("model", [7, []])
def test_invalid_model_identity_refuses(model):
    with pytest.raises(ValueError, match="invalid model identity"):
        _latest_labels(_run(), {"synthetic-run": [_row(model)]})


@pytest.mark.parametrize("command", [["compare", "a", "b"],
                                     ["trend", "--label", "synthetic:f"],
                                     ["stability"]])
def test_cli_ambiguous_reports_refuse_before_stdout_without_store_io(command, monkeypatch, capsys):
    import core.audit.corpus.history as history

    runs = [_run("a"), _run("b")]
    labels = {"a": [_row("A"), _row("B", "finding")], "b": [_row("A")]}
    selected = object()
    calls = []
    monkeypatch.setattr(history, "store_path", lambda: selected)

    def load(store):
        assert store is selected
        calls.append("in-memory-load")
        return runs, labels

    monkeypatch.setattr(history, "_load_store", load)
    assert history.main(command) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "history run has multiple models for one function; "
        "select one model observation per function before reporting\n"
    )
    assert calls == ["in-memory-load"]
