"""Original writer/parser controls for optional-score conversion failures."""

import json

import pytest

from core.sarif.enriched_writer import build_enriched_sarif
from core.sarif.parser import parse_sarif_document


def _row(score, **extra):
    return {"tool": "PublicFixtureSAST", "rule_id": "public-CWE-79",
            "finding_id": "public-source-42", "file": "source.py",
            "start_line": 42, "message": "self-authored valid source finding",
            "cwe_id": "CWE-79", "exploitability_score": score, **extra}


def _export(row):
    doc = build_enriched_sarif([row], tool_version="public-fixture")
    assert len(doc["runs"]) == 1
    run = doc["runs"][0]
    assert len(run["results"]) == 1
    assert run["invocations"][0]["executionSuccessful"] is True
    actual = parse_sarif_document(doc)
    assert len(actual) == 1
    assert actual[0]["finding_id"] == "public-source-42"
    assert actual[0]["file"] == "source.py" and actual[0]["startLine"] == 42
    json.dumps(doc, allow_nan=False)
    return run["results"][0]["properties"]["raptor"]


@pytest.mark.parametrize("score", [10 ** 400, -(10 ** 400)], ids=["positive", "negative"])
def test_optional_score_overflow_does_not_discard_source_finding(score):
    props = _export(_row(score))
    assert "exploitability_score" not in props
    assert props["verdict"] == "not_analyzed"


def test_optional_score_overflow_keeps_other_findings_and_original_ids():
    rows = [_row(10 ** 400), _row(9.8, finding_id="public-source-43", start_line=43)]
    doc = build_enriched_sarif(rows, tool_version="public-fixture")
    actual = parse_sarif_document(doc)
    assert [finding["finding_id"] for finding in actual] == ["public-source-42", "public-source-43"]
    assert [finding["startLine"] for finding in actual] == [42, 43]
    assert len(doc["runs"][0]["results"]) == 2
    assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is True


@pytest.mark.parametrize("score", [None, True, "junk", float("inf"), float("nan"), {"unexpected": 1}])
def test_optional_score_other_unusable_shapes_remain_unknown(score):
    props = _export(_row(score))
    assert "exploitability_score" not in props


@pytest.mark.parametrize("score,expected", [(9, 9.0), ("9.8", 9.8), (9.8, 9.8)])
def test_optional_score_valid_finite_values_are_preserved(score, expected):
    props = _export(_row(score))
    assert props["exploitability_score"] == expected


@pytest.mark.parametrize("score", [0, -1])
def test_optional_score_nonpositive_display_threshold_is_unchanged(score):
    assert "exploitability_score" not in _export(_row(score))


def test_optional_score_fix_does_not_accept_malformed_required_row():
    doc = build_enriched_sarif([_row(9.8, level=["error"])], tool_version="public-fixture")
    run = doc["runs"][0]
    assert run["results"] == []
    assert run["invocations"][0]["executionSuccessful"] is False
    notifications = run["invocations"][0]["toolExecutionNotifications"]
    assert len(notifications) == 1 and "TypeError" in notifications[0]["message"]["text"]
