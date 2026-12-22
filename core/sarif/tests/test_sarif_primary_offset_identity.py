"""Opaque primary offsets survive the original SARIF parse/merge identity path."""
from copy import deepcopy
import json

import pytest

from core.sarif.parser import deduplicate_findings, merge_sarif, parse_sarif_document


def _result(region, message="same", native=None):
    result = {"ruleId": "R", "message": {"text": message},
              "locations": [{"physicalLocation": {
                  "artifactLocation": {"uri": "src/a.py"}, "region": region}}]}
    if native is not None:
        result["fingerprints"] = {"matchBasedId/v1": native}
    return result


def _document(results):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {
        "name": "fixture", "rules": [{"id": "R"}]}}, "results": results}]}


def _pipeline(tmp_path, results):
    paths = []
    for index, result in enumerate(results):
        path = tmp_path / f"input-{index}.sarif"
        path.write_text(json.dumps(_document([result])), encoding="utf-8")
        paths.append(str(path))
    merged = merge_sarif(paths)
    merged_results = [result for run in merged["runs"] for result in run["results"]]
    parsed = parse_sarif_document(merged)
    return merged_results, deduplicate_findings(parsed)


@pytest.mark.parametrize("offset,length", [("byteOffset", "byteLength"),
                                           ("charOffset", "charLength")])
@pytest.mark.parametrize("first,second", [(0, 4), (4, 10)])
def test_distinct_opaque_offset_anchors_survive_public_parse_and_merge(
        tmp_path, offset, length, first, second):
    results = [_result({offset: first, length: 2}), _result({offset: second, length: 2})]
    direct = deduplicate_findings(parse_sarif_document(_document(results)))
    assert len(direct) == 2
    assert len({row["finding_id"] for row in direct}) == 2
    merged, findings = _pipeline(tmp_path, results)
    assert len(merged) == len(findings) == 2
    assert {row["finding_id"] for row in findings} == {row["finding_id"] for row in direct}
    assert {(row[offset], row[length]) for row in findings} == {(first, 2), (second, 2)}
    assert all(row["startLine"] is None and row["endLine"] is None for row in findings)
    assert all("startColumn" not in row and "endColumn" not in row for row in findings)


@pytest.mark.parametrize("offset,length", [("byteOffset", "byteLength"),
                                           ("charOffset", "charLength")])
def test_distinct_lengths_and_zero_lengths_are_retained(tmp_path, offset, length):
    merged, findings = _pipeline(tmp_path, [_result({offset: 0, length: 0}),
                                          _result({offset: 0, length: 3})])
    assert len(merged) == len(findings) == 2
    assert {row[length] for row in findings} == {0, 3}


def test_byte_and_character_units_are_not_assumed_equivalent(tmp_path):
    merged, findings = _pipeline(tmp_path, [_result({"byteOffset": 4, "byteLength": 2}),
                                          _result({"charOffset": 4, "charLength": 2})])
    assert len(merged) == len(findings) == 2
    assert len({row["finding_id"] for row in findings}) == 2


def test_explicit_zero_anchor_is_distinct_from_absent_anchor(tmp_path):
    merged, findings = _pipeline(tmp_path, [_result({}), _result({"byteOffset": 0})])
    assert len(merged) == len(findings) == 2
    assert sum("byteOffset" in row for row in findings) == 1


def test_same_anchor_keeps_latest_merge_metadata_without_multiplying(tmp_path):
    merged, findings = _pipeline(tmp_path, [_result({"charOffset": 4, "charLength": 2}, "old"),
                                          _result({"charOffset": 4, "charLength": 2}, "latest")])
    assert len(merged) == len(findings) == 1
    assert findings[0]["message"] == "latest"


def test_native_id_collision_preserves_opaque_anchor_identity(tmp_path):
    _, findings = _pipeline(tmp_path, [_result({"byteOffset": 4}, native="native"),
                                       _result({"byteOffset": 8}, native="native")])
    assert len(findings) == 2
    assert len({row["finding_id"] for row in findings}) == 2
    assert {row["source_finding_id"] for row in findings} == {"native"}


@pytest.mark.parametrize("bad", [True, False, -1, "4", 1.5, None, [], {}])
def test_malformed_offset_is_not_new_identity_or_coordinate(tmp_path, bad):
    plain = _result({"startLine": 3, "startColumn": 2})
    malformed = deepcopy(plain)
    malformed["locations"][0]["physicalLocation"]["region"].update(
        {"byteOffset": bad, "byteLength": 7})
    expected = parse_sarif_document(_document([plain]))[0]
    actual = parse_sarif_document(_document([malformed]))[0]
    assert actual == expected
    merged, findings = _pipeline(tmp_path, [plain, malformed])
    assert len(merged) == len(findings) == 1
    assert findings[0] == expected


def test_length_without_offset_is_not_an_anchor(tmp_path):
    merged, findings = _pipeline(tmp_path, [_result({"byteLength": 5}), _result({})])
    assert len(merged) == len(findings) == 1
    assert "byteLength" not in findings[0]


def test_secondary_location_offsets_do_not_rekey_primary_identity(tmp_path):
    one = _result({"startLine": 3})
    two = deepcopy(one)
    two["locations"].append({"physicalLocation": {
        "artifactLocation": {"uri": "src/other.py"}, "region": {"byteOffset": 8}}})
    merged, findings = _pipeline(tmp_path, [one, two])
    assert len(merged) == len(findings) == 1
    assert "byteOffset" not in findings[0]


def test_mixed_anchors_are_preserved_without_choosing_or_converting(tmp_path):
    first = {"startLine": 7, "startColumn": 2, "byteOffset": 0, "charOffset": 0}
    second = dict(first, byteOffset=9)
    merged, findings = _pipeline(tmp_path, [_result(first), _result(second)])
    assert len(merged) == len(findings) == 2
    assert {row["startLine"] for row in findings} == {7}
    assert {row["startColumn"] for row in findings} == {2}
    assert {row["byteOffset"] for row in findings} == {0, 9}
    assert {row["charOffset"] for row in findings} == {0}


@pytest.mark.parametrize("bad", [True, -1, "2", 1.5, None])
def test_bad_length_does_not_invent_extent_or_remove_valid_anchor(tmp_path, bad):
    one = _result({"charOffset": 5})
    two = _result({"charOffset": 5, "charLength": bad})
    expected = parse_sarif_document(_document([one]))[0]
    actual = parse_sarif_document(_document([two]))[0]
    assert actual == expected
    assert actual["charOffset"] == 5
    assert "charLength" not in actual
    merged, findings = _pipeline(tmp_path, [one, two])
    assert len(merged) == len(findings) == 1


def test_anchor_to_finding_identity_is_order_invariant(tmp_path):
    first = _result({"byteOffset": 0, "byteLength": 1})
    second = _result({"byteOffset": 5, "byteLength": 1})
    _, forward = _pipeline(tmp_path, [first, second])
    _, reverse = _pipeline(tmp_path, [second, first])
    assert {row["byteOffset"]: row["finding_id"] for row in forward} == {
        row["byteOffset"]: row["finding_id"] for row in reverse}
