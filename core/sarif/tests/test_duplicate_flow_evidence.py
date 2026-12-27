"""Repeated issue identity must not discard distinct parsed path evidence."""

from copy import deepcopy
import hashlib
import os
from pathlib import Path

import pytest
from core.sarif import parser


def _origin():
    actual = Path(parser.__file__).resolve()
    assert actual == Path(__file__).resolve().parents[1] / "parser.py"
    expected = os.environ.get("ANALYSIS_SARIF_FLOW_EXPECTED_SHA256")
    if expected is not None:
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == expected


@pytest.fixture(autouse=True)
def _actual_original_parser():
    _origin()


def _location(file, line):
    return {"location": {"physicalLocation": {
        "artifactLocation": {"uri": file}, "region": {"startLine": line}}}}


def _result(*sources, tool_id="same-native"):
    return {"ruleId": "example", "fingerprints": {"matchBasedId/v1": tool_id},
            "message": {"text": "one issue"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "sink.py"},
                "region": {"startLine": 20}}}],
            "codeFlows": [{"threadFlows": [{"locations": [
                _location(source, 1), _location("sink.py", 20)]}
                for source in sources]}]}


def _parse(results, tool="analysis-scanner"):
    document = {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": tool}}, "results": results}]}
    original = deepcopy(document)
    rows = parser.parse_sarif_document(document)
    assert document == original
    return rows


def _sources(row):
    path = row.get("dataflow_path")
    if not isinstance(path, dict):
        return []
    return [candidate["source"]["file"]
            for candidate in [path, *path.get("alternative_paths", [])]]


def test_duplicate_results_keep_both_original_source_paths():
    rows = _parse([_result("first.py"), _result("second.py")])
    snapshot = deepcopy(rows)
    unique = parser.deduplicate_findings(rows)
    assert len(unique) == 1
    assert unique[0]["finding_id"] == "same-native"
    assert unique[0]["has_dataflow"] is True
    assert _sources(unique[0]) == ["first.py", "second.py"]
    assert rows == snapshot


@pytest.mark.parametrize("order", [("first.py", "second.py"), ("second.py", "first.py")])
def test_report_order_changes_primary_but_not_retained_evidence(order):
    unique = parser.deduplicate_findings(_parse([_result(source) for source in order]))
    assert len(unique) == 1
    assert _sources(unique[0])[0] == order[0]
    assert set(_sources(unique[0])) == set(order)


def test_existing_alternatives_and_later_alternatives_are_retained_once():
    rows = _parse([_result("first.py", "shared.py"),
                   _result("shared.py", "last.py"), _result("last.py")])
    snapshot = deepcopy(rows)
    unique = parser.deduplicate_findings(rows)
    assert len(unique) == 1
    assert _sources(unique[0]) == ["first.py", "shared.py", "last.py"]
    assert rows == snapshot


def test_later_valid_path_is_not_lost_behind_pathless_duplicate():
    first = _result()
    rows = _parse([first, _result("source.py")])
    assert rows[0]["has_dataflow"] is False
    unique = parser.deduplicate_findings(rows)
    assert len(unique) == 1
    assert unique[0]["finding_id"] == "same-native"
    assert unique[0]["has_dataflow"] is True
    assert _sources(unique[0]) == ["source.py"]


def test_true_duplicates_do_not_inflate_alternative_paths_or_replace_identity():
    row = _parse([_result("same.py")])[0]
    unique = parser.deduplicate_findings([row, deepcopy(row), row])
    assert unique == [row]
    assert unique[0] is row
    assert _sources(unique[0]) == ["same.py"]


def test_different_native_id_and_tool_scope_remain_separate():
    rows = _parse([_result("first.py", tool_id="first"),
                   _result("second.py", tool_id="second")])
    rows.extend(_parse([_result("third.py", tool_id="first")], tool="other-scanner"))
    unique = parser.deduplicate_findings(rows)
    assert len(unique) == 3
    assert {_sources(row)[0] for row in unique} == {"first.py", "second.py", "third.py"}
    assert len({row["finding_id"] for row in unique}) == 3


@pytest.mark.parametrize("malformed", [None, "not-a-path", {},
    {"source": None, "sink": {}, "steps": [], "total_steps": 2}])
def test_malformed_duplicate_cannot_manufacture_path_evidence(malformed):
    row = _parse([_result()])[0]
    duplicate = dict(row, has_dataflow=True, dataflow_path=malformed)
    snapshot = deepcopy([row, duplicate])
    unique = parser.deduplicate_findings([row, duplicate])
    assert unique == [row]
    assert unique[0]["has_dataflow"] is False
    assert [row, duplicate] == snapshot


def test_duplicate_with_no_path_cannot_erase_existing_path():
    unique = parser.deduplicate_findings(_parse([_result("source.py"), _result()]))
    assert len(unique) == 1
    assert unique[0]["has_dataflow"] is True
    assert _sources(unique[0]) == ["source.py"]


def test_absent_optional_pin_keeps_normal_environment(monkeypatch):
    monkeypatch.delenv("ANALYSIS_SARIF_FLOW_EXPECTED_SHA256", raising=False)
    _origin()


@pytest.mark.parametrize("expected", ["", "0" * 64])
def test_supplied_diagnostic_pin_cannot_bypass_origin(monkeypatch, expected):
    monkeypatch.setenv("ANALYSIS_SARIF_FLOW_EXPECTED_SHA256", expected)
    with pytest.raises(AssertionError):
        _origin()
