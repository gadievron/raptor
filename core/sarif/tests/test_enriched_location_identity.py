"""Public writer/parser controls for preserving source coordinate identity."""

import json

import pytest

from core.sarif import emit
from core.sarif.enriched_writer import build_enriched_sarif
from core.sarif.parser import parse_sarif_document


def _finding(**values):
    return {"tool": "PublicFixtureSAST", "rule_id": "public-CWE-79",
            "file": "source.py", "message": "self-authored coordinate identity",
            "cwe_id": "CWE-79", **values}


def _export(finding):
    doc = build_enriched_sarif([finding], tool_version="public-fixture")
    assert len(doc["runs"]) == 1 and len(doc["runs"][0]["results"]) == 1
    result = doc["runs"][0]["results"][0]
    region = result["locations"][0]["physicalLocation"]["region"]
    parsed = parse_sarif_document(doc)
    assert len(parsed) == 1 and parsed[0]["file"] == "source.py"
    json.dumps(doc, allow_nan=False)
    return region, parsed[0]


@pytest.mark.parametrize("invalid", [0, -1, "0", "-3"])
@pytest.mark.parametrize("fallback", ["startLine", "line"])
def test_alias_nonpositive_preferred_start_keeps_known_location(invalid, fallback):
    region, finding = _export(_finding(start_line=invalid, **{fallback: 42}))
    assert region["startLine"] == 42
    assert finding["startLine"] == 42


@pytest.mark.parametrize("invalid", [0, -1, "0", "-3"])
def test_alias_nonpositive_end_keeps_known_endpoint(invalid):
    region, finding = _export(_finding(
        start_line=42, end_line=invalid, endLine=45,
        startColumn=20, endColumn=3,
    ))
    assert region == {"startLine": 42, "endLine": 45, "startColumn": 20, "endColumn": 3}
    assert finding["endLine"] == 45 and finding["endColumn"] == 3


def test_alias_locations_remain_distinct_after_original_api_roundtrip(tmp_path):
    source = tmp_path / "source.py"
    source.write_text("\n".join("marker_" + str(i) for i in range(1, 50)) + "\n")
    rows = [_finding(start_line=0, startLine=line) for line in (42, 43)]
    doc = build_enriched_sarif(rows, tool_version="public-fixture")
    parsed = parse_sarif_document(doc)
    assert [finding["startLine"] for finding in parsed] == [42, 43]
    assert len({finding["finding_id"] for finding in parsed}) == 2
    lines = source.read_text().splitlines()
    assert [lines[finding["startLine"] - 1] for finding in parsed] == ["marker_42", "marker_43"]


@pytest.mark.parametrize("values,expected", [
    ({"start_line": 7, "startLine": 42}, 7),
    ({"start_line": "7", "startLine": 42}, 7),
    ({"start_line": None, "startLine": 42}, 42),
    ({"start_line": True, "startLine": 42}, 42),
    ({"start_line": "junk", "startLine": 42}, 42),
    ({"start_line": 0}, 1),
])
def test_alias_valid_priority_and_legacy_default_remain(values, expected):
    region, finding = _export(_finding(**values))
    assert region["startLine"] == expected and finding["startLine"] == expected


@pytest.mark.parametrize("end", [8, -1, 0, False, True, 1.5, "junk", float("inf"), []])
def test_span_invalid_endpoint_cannot_donate_column_to_start_line(end):
    region, finding = _export(_finding(
        start_line=10, end_line=end, startColumn=4, endColumn=30,
    ))
    assert region["startLine"] == 10 and region["startColumn"] == 4
    assert "endColumn" not in region
    assert "endColumn" not in finding


@pytest.mark.parametrize("end", [None, 10])
def test_span_reversed_same_line_columns_do_not_survive(end):
    region, finding = _export(_finding(
        start_line=10, end_line=end, startColumn=20, endColumn=5,
    ))
    assert region["startColumn"] == 20
    assert "endColumn" not in region and "endColumn" not in finding


@pytest.mark.parametrize("values,expected", [
    ({"start_line": 10, "startColumn": 4, "endColumn": 9},
     {"startLine": 10, "endLine": 10, "startColumn": 4, "endColumn": 9}),
    ({"start_line": 10, "end_line": 11, "startColumn": 20, "endColumn": 3},
     {"startLine": 10, "endLine": 11, "startColumn": 20, "endColumn": 3}),
    ({"start_line": 10, "end_line": 10, "startColumn": 4, "endColumn": 4},
     {"startLine": 10, "endLine": 10, "startColumn": 4, "endColumn": 4}),
    ({"start_line": 10, "startColumn": False, "start_column": 3, "endColumn": 9},
     {"startLine": 10, "endLine": 10, "startColumn": 3, "endColumn": 9}),
])
def test_span_valid_multiline_and_optional_columns_stay_supported(values, expected):
    region, finding = _export(_finding(**values))
    assert region == expected
    assert finding["startLine"] == 10


def test_existing_emit_span_helper_already_preserves_endpoint_ownership():
    # Existing shared behavior is a control, not a new emit implementation.
    assert emit.source_region(10, end_line=8, column=4, end_column=30) == {
        "startLine": 10, "startColumn": 4,
    }
    assert emit.source_region(10, end_line=11, column=20, end_column=3) == {
        "startLine": 10, "endLine": 11, "startColumn": 20, "endColumn": 3,
    }
