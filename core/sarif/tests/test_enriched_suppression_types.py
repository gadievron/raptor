"""Original export controls for genuine-boolean suppression authority."""

import json

import pytest

from core.sarif.enriched_writer import build_enriched_sarif, write_enriched_sarif
from core.sarif.parser import parse_sarif_document


def _row(flag, *, analysis=None, exploitable=False):
    result = {"tool": "PublicFixtureSAST", "rule_id": "public-CWE-79",
              "file": "source.py", "start_line": 42,
              "finding_id": "public-source-42", "message": "self-authored export control",
              "analysis": {"reachability_suppression": flag, **(analysis or {})}}
    if exploitable:
        result["exploitable"] = True
    return result


def _export(row):
    doc = build_enriched_sarif([row], tool_version="public-fixture")
    run = doc["runs"][0]
    assert len(run["results"]) == 1 and run["invocations"][0]["executionSuccessful"] is True
    parsed = parse_sarif_document(doc)
    assert len(parsed) == 1
    assert parsed[0]["finding_id"] == "public-source-42"
    assert parsed[0]["file"] == "source.py" and parsed[0]["startLine"] == 42
    json.dumps(doc, allow_nan=False)
    return run["results"][0]


@pytest.mark.parametrize("flag", ["false", "true", "0", 1, -1, 0.5, [False], {"value": False}],
                         ids=["false-text", "true-text", "zero-text", "integer", "negative",
                              "float", "list", "dictionary"])
def test_untyped_flag_cannot_create_standard_sarif_suppression(flag):
    result = _export(_row(flag))
    assert "suppressions" not in result
    props = result["properties"]["raptor"]
    assert props["verdict"] == "not_analyzed"
    assert props["reachability"] == "not_evaluated"


def test_untyped_flag_does_not_persist_false_suppression_to_real_export(tmp_path):
    path = tmp_path / "actual.sarif"
    assert write_enriched_sarif([_row("false")], path, tool_version="public-fixture") == 1
    actual = json.loads(path.read_text())
    result = actual["runs"][0]["results"][0]
    assert "suppressions" not in result
    assert result["properties"]["raptor"]["verdict"] == "not_analyzed"


@pytest.mark.parametrize("flag", [False, None, 0, "", [], {}],
                         ids=["false", "missing", "zero", "empty-text", "empty-list", "empty-dict"])
def test_falsy_and_unknown_flags_remain_unsuppressed(flag):
    result = _export(_row(flag))
    assert "suppressions" not in result
    assert result["properties"]["raptor"]["verdict"] == "not_analyzed"


def test_real_true_retains_original_suppression_contract_and_precedence():
    result = _export(_row(True, exploitable=True, analysis={"is_true_positive": True}))
    assert result["properties"]["raptor"]["verdict"] == "suppressed"
    assert result["properties"]["raptor"]["reachability"] == "absent"
    assert len(result["suppressions"]) == 1
    assert result["suppressions"][0]["kind"] == "inSource"
    assert "function removed" in result["suppressions"][0]["justification"]


@pytest.mark.parametrize("analysis,exploitable,expected", [
    ({}, True, "exploitable"),
    ({"is_true_positive": True}, False, "confirmed"),
    ({"is_true_positive": False}, False, "ruled_out"),
])
def test_untyped_flag_cannot_override_genuine_existing_verdicts(analysis, exploitable, expected):
    result = _export(_row("false", analysis=analysis, exploitable=exploitable))
    assert "suppressions" not in result
    assert result["properties"]["raptor"]["verdict"] == expected


@pytest.mark.parametrize("verdict", ["reachable", "unknown"])
def test_explicit_reachability_metadata_remains_supported(verdict):
    result = _export(_row("false", analysis={"reachability_verdict": verdict}))
    assert "suppressions" not in result
    assert result["properties"]["raptor"]["reachability"] == verdict
