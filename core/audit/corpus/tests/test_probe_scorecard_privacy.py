"""Synthetic probe telemetry controls; no corpus labels or scorecard I/O."""

from __future__ import annotations

from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest

from core.audit.corpus import run_corpus
from core.testing.module_views import module_function_view

if TYPE_CHECKING:
    from core.llm.config import LLMConfig


@pytest.fixture
def probe_scorecard(tmp_path):
    ledger = SimpleNamespace(imports=[], constructors=[], events=[], defaults=0)

    class Recorder:
        def __init__(self, path, *, retain_samples=True):
            ledger.constructors.append((path, retain_samples))

        def record_event(self, **event):
            ledger.events.append(event)

    def default_path():
        ledger.defaults += 1
        return tmp_path / "default-scorecard.json"

    cwe = ModuleType("core.llm.scorecard.cwe")
    cwe.extract_cwe = lambda value: value if value.startswith("CWE-") else None
    paths = ModuleType("core.llm.scorecard.paths")
    paths.default_scorecard_path = default_path
    scorecard = ModuleType("core.llm.scorecard.scorecard")
    scorecard.EventType = SimpleNamespace(CORPUS_GROUND_TRUTH="corpus_ground_truth")
    scorecard.ModelScorecard = Recorder
    imports = {module.__name__: module for module in (cwe, paths, scorecard)}

    def import_local(name, globals=None, locals=None, fromlist=(), level=0):
        ledger.imports.append(name)
        if level == 0 and name in imports:
            return imports[name]
        raise AssertionError(f"unexpected telemetry import: {name}")

    owner = module_function_view(run_corpus, import_hook=import_local)
    return owner, ledger


def _config(path, *, enabled=True, retain=True):
    return cast("LLMConfig", SimpleNamespace(
        scorecard_enabled=enabled,
        scorecard_retain_samples=retain,
        scorecard_path=path,
    ))


def _row(*, match=False, actual="finding") -> dict[str, Any]:
    return {
        "bug_class": "CWE-22", "actual": actual, "match": match,
        "function_id": "SYNTHETIC_PRIVATE_ID",
        "expected": "SYNTHETIC_PRIVATE_EXPECTATION",
        "hypothesis": "SYNTHETIC_PRIVATE_HYPOTHESIS",
    }


def test_probe_scorecard_disabled_performs_no_telemetry_import(probe_scorecard, tmp_path):
    owner, ledger = probe_scorecard
    owner._record_scorecard(
        [_row()], "synthetic-model",
        config=_config(tmp_path / "never-opened.json", enabled=False),
    )
    assert ledger.imports == []
    assert ledger.constructors == []
    assert ledger.events == []
    assert ledger.defaults == 0


@pytest.mark.parametrize("retain", [False, True])
def test_probe_records_aggregate_without_case_samples(probe_scorecard, tmp_path, retain):
    owner, ledger = probe_scorecard
    selected = tmp_path / "selected-scorecard.json"
    owner._record_scorecard(
        [_row(), _row(match=True, actual="clean"), _row(actual="error")],
        "synthetic-model", config=_config(selected, retain=retain),
    )
    assert ledger.constructors == [(selected, False)]
    assert ledger.defaults == 0
    assert ledger.events == [
        {"decision_class": "audit:CWE-22", "model": "synthetic-model",
         "event_type": "corpus_ground_truth", "outcome": "incorrect"},
        {"decision_class": "audit:CWE-22", "model": "synthetic-model",
         "event_type": "corpus_ground_truth", "outcome": "correct"},
    ]
    assert "SYNTHETIC_PRIVATE" not in repr(ledger.events)
    assert all("sample" not in event for event in ledger.events)


def test_probe_legacy_helper_records_counts_without_samples(probe_scorecard, tmp_path):
    owner, ledger = probe_scorecard
    owner._record_scorecard([_row()], "synthetic-model")
    assert ledger.constructors == [(tmp_path / "default-scorecard.json", False)]
    assert ledger.defaults == 1
    assert len(ledger.events) == 1
    assert ledger.events[0]["outcome"] == "incorrect"
    assert "SYNTHETIC_PRIVATE" not in repr(ledger.events)


@pytest.mark.parametrize("model, rows", [("", [_row()]), ("synthetic-model", [])])
def test_unnamed_model_or_empty_probe_has_no_scorecard_effects(probe_scorecard, model, rows):
    owner, ledger = probe_scorecard
    owner._record_scorecard(rows, model)
    assert ledger.imports == []
    assert ledger.constructors == []
    assert ledger.events == []


def test_probe_error_does_not_add_an_observation(probe_scorecard):
    owner, ledger = probe_scorecard
    owner._record_scorecard([{"actual": "error"}], "synthetic-model")
    assert len(ledger.constructors) == 1
    assert ledger.events == []


def test_probe_never_reads_case_details_for_aggregate(probe_scorecard):
    owner, ledger = probe_scorecard

    class PrivateDetails(dict):
        def __getitem__(self, key):
            if key in ("function_id", "expected", "hypothesis"):
                raise AssertionError("case detail read")
            return super().__getitem__(key)

        def get(self, key, default=None):
            if key in ("function_id", "expected", "hypothesis"):
                raise AssertionError("case detail read")
            return super().get(key, default)

    owner._record_scorecard([PrivateDetails(_row())], "synthetic-model")
    assert len(ledger.events) == 1
    assert ledger.events[0]["outcome"] == "incorrect"
    assert "sample" not in ledger.events[0]


def test_non_cwe_aggregate_class_is_preserved(probe_scorecard):
    owner, ledger = probe_scorecard
    owner._record_scorecard([
        {"bug_class": "synthetic-mechanism", "actual": "clean", "match": True},
    ], "synthetic-model")
    assert len(ledger.events) == 1
    assert ledger.events[0]["decision_class"] == "audit:synthetic-mechanism"
    assert ledger.events[0]["outcome"] == "correct"
