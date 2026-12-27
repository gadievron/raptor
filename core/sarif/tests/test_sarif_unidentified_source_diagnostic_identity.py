"""Anonymous source diagnostics need more than a shared line as identity."""
import copy
import hashlib
import json
import os
from pathlib import Path

import pytest
from core.sarif import parser


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(parser.__file__).resolve()
    assert actual == root / "core/sarif/parser.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_SARIF_ANONYMOUS_ROOT", "ANALYSIS_SARIF_ANONYMOUS_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial anonymous-diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source():
    _origin()


def _result(message):
    return {"message": {"text": message}, "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "shared.py"}, "region": {"startLine": 2}}}]}


def _observations(tmp_path, results, rules=None):
    driver = {"name": "sample-checker"}
    if rules is not None:
        driver["rules"] = rules
    document = {"version": "2.1.0", "runs": [{
        "tool": {"driver": driver}, "results": results}]}
    path = tmp_path / "input.sarif"
    path.write_text(json.dumps(document), encoding="utf-8")
    original = path.read_bytes()
    direct = parser.parse_sarif_findings(path)
    direct_unique = parser.deduplicate_findings(direct)
    merged = parser.merge_sarif([str(path)])
    target = tmp_path / "merged.sarif"
    target.write_text(json.dumps(merged), encoding="utf-8")
    merged_findings = parser.parse_sarif_findings(target)
    merged_unique = parser.deduplicate_findings(merged_findings)
    assert path.read_bytes() == original
    return direct, direct_unique, merged, merged_unique


def test_two_unidentified_source_diagnostics_retain_distinct_evidence(tmp_path):
    first = _result("Unknown identifier left")
    second = _result("Unknown identifier right")
    direct, unique, merged, merged_unique = _observations(tmp_path, [first, second])
    assert len(direct) == len(unique) == len(merged_unique) == 2
    assert len(merged["runs"][0]["results"]) == 2
    assert {row["message"] for row in unique} == {
        "Unknown identifier left", "Unknown identifier right"}
    assert len({row["finding_id"] for row in unique}) == 2
    assert {(row["file"], row["startLine"]) for row in unique} == {("shared.py", 2)}


def test_exact_anonymous_repeat_still_collapses(tmp_path):
    first = _result("Unknown identifier left")
    _direct, unique, merged, merged_unique = _observations(tmp_path, [first, copy.deepcopy(first)])
    assert len(unique) == len(merged_unique) == len(merged["runs"][0]["results"]) == 1


@pytest.mark.parametrize("identity", ["rule", "native", "partial"])
def test_existing_explicit_identity_keeps_latest_report_policy(tmp_path, identity):
    first = _result("old explanation")
    if identity == "rule":
        first["ruleId"] = "known-rule"
    elif identity == "native":
        first["fingerprints"] = {"matchBasedId/v1": "stable-native"}
    else:
        first["partialFingerprints"] = {"primaryLocationLineHash": "stable-partial"}
    second = copy.deepcopy(first)
    second["message"]["text"] = "new explanation"
    _direct, _unique, merged, merged_unique = _observations(tmp_path, [first, second])
    assert len(merged["runs"][0]["results"]) == len(merged_unique) == 1
    assert merged_unique[0]["message"] == "new explanation"


@pytest.mark.parametrize("reference", ["index", "descriptor"])
def test_explicit_descriptor_references_keep_the_existing_context_policy(tmp_path, reference):
    first = _result("old explanation")
    if reference == "index":
        first["ruleIndex"] = 0
    else:
        first["rule"] = {"id": "known-rule"}
    second = copy.deepcopy(first)
    second["message"]["text"] = "new explanation"
    direct, unique, merged, merged_unique = _observations(
        tmp_path, [first, second], rules=[{"id": "known-rule"}])
    assert parser._result_key(first) == parser._result_key(second)
    assert len(direct) == len(merged["runs"][0]["results"]) == 2
    assert len(unique) == len(merged_unique) == 1
    assert len({row["finding_id"] for row in direct}) == 1


def test_anonymous_key_is_stable_across_object_insertion_order():
    original = _result("Unknown identifier left")
    reversed_order = dict(reversed(list(original.items())))
    assert parser._result_key(original) == parser._result_key(reversed_order)
    assert original == _result("Unknown identifier left")


def test_ordinary_environment_needs_no_diagnostic_pins(monkeypatch):
    monkeypatch.delenv("ANALYSIS_SARIF_ANONYMOUS_ROOT", raising=False)
    monkeypatch.delenv("ANALYSIS_SARIF_ANONYMOUS_SHA256", raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(("ANALYSIS_SARIF_ANONYMOUS_ROOT", "ANALYSIS_SARIF_ANONYMOUS_SHA256"), pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial anonymous-diagnostic"):
        _origin()
