"""Successful/non-applicable checks must not become imported issue findings."""

from copy import deepcopy
import hashlib
import os
from pathlib import Path

import pytest
from core.sarif import parser
from core.sarif.import_normalizer import normalize_imported_findings


def _origin():
    actual = Path(parser.__file__).resolve()
    assert actual == Path(__file__).resolve().parents[1] / "parser.py"
    expected = os.environ.get("ANALYSIS_SARIF_KIND_EXPECTED_SHA256")
    if expected is not None:
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == expected


@pytest.fixture(autouse=True)
def _actual_original_parser():
    _origin()


def _result(kind=None, *, include_kind=True, message="check", fingerprint="same"):
    row = {"ruleId": "example-check", "message": {"text": message},
           "fingerprints": {"matchBasedId/v1": fingerprint},
           "locations": [{"physicalLocation": {
               "artifactLocation": {"uri": "sample.py"},
               "region": {"startLine": 1}}}]}
    if include_kind:
        row["kind"] = kind
    return row


def _document(*results):
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "analysis-checker"}}, "results": list(results)}]}


@pytest.mark.parametrize("kind", ["pass", "notApplicable"])
def test_successful_or_inapplicable_check_is_not_issue(kind):
    document = _document(_result(kind))
    original = deepcopy(document)
    assert parser.parse_sarif_document(document) == []
    assert document == original


@pytest.mark.parametrize("kind", ["pass", "notApplicable"])
def test_positive_check_cannot_enter_actual_imported_finding_pipeline(tmp_path, kind):
    (tmp_path / "sample.py").write_text("value = 1\n", encoding="utf-8")
    rows = parser.parse_sarif_document(_document(_result(kind)))
    imported = normalize_imported_findings(rows, tmp_path)
    assert imported.findings == []
    assert imported.stats.findings_skipped == 0


@pytest.mark.parametrize("kind", ["pass", "notApplicable"])
def test_positive_check_cannot_hide_actual_failure_with_same_fingerprint(kind):
    document = _document(_result(kind, message="positive"),
                         _result("fail", message="actual failure"))
    findings = parser.deduplicate_findings(parser.parse_sarif_document(document))
    assert len(findings) == 1
    assert findings[0]["message"] == "actual failure"
    assert findings[0]["finding_id"] == "same"


@pytest.mark.parametrize("kind", ["fail", "review", "open", "informational", "future-kind", None, {}, 0])
def test_other_or_unknown_kinds_keep_conservative_finding_behavior(kind):
    row = parser.parse_sarif_document(_document(_result(kind)))[0]
    assert row["rule_id"] == "example-check"
    assert row["file"] == "sample.py"
    assert row["level"] == "warning"


def test_absent_kind_preserves_original_failure_default():
    assert len(parser.parse_sarif_document(_document(_result(include_kind=False)))) == 1


def test_occurrence_indices_still_point_to_original_raw_result():
    document = _document(_result("pass"), _result("fail"), _result("notApplicable"))
    original = deepcopy(document)
    rows = parser.parse_sarif_document(document, include_occurrences=True)
    assert [(row["sarif_run_index"], row["sarif_result_index"]) for row in rows] == [(0, 1)]
    assert document == original


def test_optional_diagnostic_pin_absent_keeps_ordinary_collection(monkeypatch):
    monkeypatch.delenv("ANALYSIS_SARIF_KIND_EXPECTED_SHA256", raising=False)
    _origin()


@pytest.mark.parametrize("pin", ["", "0" * 64])
def test_supplied_diagnostic_pin_is_not_ignored(monkeypatch, pin):
    monkeypatch.setenv("ANALYSIS_SARIF_KIND_EXPECTED_SHA256", pin)
    with pytest.raises(AssertionError):
        _origin()
