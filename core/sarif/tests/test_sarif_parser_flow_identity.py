"""Distinct source-flow findings need unambiguous computed identities."""

import copy
import hashlib
import json
import os
from pathlib import Path

import pytest

from core.sarif import parser

_PINS = ("ANALYSIS_FLOW_ID_EXPECTED_ROOT", "ANALYSIS_FLOW_ID_EXPECTED_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(parser.__file__).resolve()
    assert actual == root / "core/sarif/parser.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty flow identity diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _hop(file, line):
    return {"location": {"physicalLocation": {
        "artifactLocation": {"uri": file}, "region": {"startLine": line},
    }}}


def _result(fingerprint="p", *, end_column=None, source="source_A.py"):
    region = {"startLine": 7, "endLine": 7, "startColumn": 1}
    if end_column is not None:
        region["endColumn"] = end_column
    return {
        "ruleId": "public-rule", "message": {"text": "self-authored flow identity"},
        "partialFingerprints": {"primaryLocationLineHash": fingerprint},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "sample.py"}, "region": region,
        }}],
        "codeFlows": [{"threadFlows": [{"locations": [
            _hop(source, 1), _hop("sample.py", 7),
        ]}]}],
    }


def _document(results, **run_values):
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "PublicFixtureSAST"}},
        "results": results, **run_values,
    }]}


def _pair(end_column=9):
    return [
        _result(f"p\x1fendColumn\x1f{end_column}", source="source_A.py"),
        _result("p", end_column=end_column, source="source_B.py"),
    ]


def _by_flow(findings):
    output = {}
    for finding in findings:
        assert finding["file"] == "sample.py" and finding["startLine"] == 7
        assert finding["has_dataflow"] is True
        flow = finding["dataflow_path"]
        assert flow["total_steps"] == 2 and flow["steps"] == []
        assert flow["sink"]["file"] == "sample.py" and flow["sink"]["line"] == 7
        output[flow["source"]["file"]] = finding["finding_id"]
    return output


@pytest.mark.parametrize("end_column", [1, 9, 100])
def test_original_parse_keeps_distinct_span_and_partial_fingerprint_flow_ids(end_column):
    results = _pair(end_column)
    assert parser._result_key(results[0]) != parser._result_key(results[1])
    findings = parser.parse_sarif_document(_document(results))
    assert len(findings) == 2
    identities = _by_flow(findings)
    assert set(identities) == {"source_A.py", "source_B.py"}
    assert len(set(identities.values())) == 2
    assert len({finding["finding_id"]: finding for finding in findings}) == 2
    assert findings[0].get("endColumn") is None
    assert findings[1]["endColumn"] == end_column


def test_original_flow_id_mapping_is_stable_across_order_and_repeated_parsing():
    forward = _by_flow(parser.parse_sarif_document(_document(_pair())))
    repeated = _by_flow(parser.parse_sarif_document(_document(_pair())))
    backward = _by_flow(parser.parse_sarif_document(_document(list(reversed(_pair())))))
    assert len(set(forward.values())) == 2
    assert forward == repeated == backward


def test_original_disk_entrypoint_retains_both_ids_and_real_flow_endpoints(tmp_path):
    path = tmp_path / "public.sarif"
    path.write_text(json.dumps(_document(_pair())), encoding="utf-8")
    findings = parser.parse_sarif_findings(path)
    assert len(findings) == 2
    assert len(set(_by_flow(findings).values())) == 2


@pytest.mark.parametrize("fingerprint", ["p", "ordinary-line-hash"])
def test_ordinary_computed_ids_preserve_exact_legacy_bytes(fingerprint):
    finding = parser.parse_sarif_document(_document([_result(fingerprint)]))[0]
    legacy = f"public-rule\x1fsample.py\x1f7\x1f7\x1f1\x1f{fingerprint}"
    assert finding["finding_id"] == hashlib.sha256(legacy.encode("utf-8")).hexdigest()
    assert _by_flow([finding]) == {"source_A.py": finding["finding_id"]}


@pytest.mark.parametrize("native", ["native-known", "native\x1fopaque"])
def test_supplied_native_id_remains_authoritative(native):
    result = _result("p\x1fendColumn\x1f9")
    result["fingerprints"] = {"matchBasedId/v1": native}
    finding = parser.parse_sarif_document(_document([result]))[0]
    assert finding["finding_id"] == native
    assert finding["has_dataflow"] is True


def test_reused_supplied_native_ids_are_not_silently_rewritten():
    results = _pair()
    for result in results:
        result["fingerprints"] = {"matchBasedId/v1": "native-known"}
    findings = parser.parse_sarif_document(_document(results))
    assert len(findings) == 2
    assert {finding["finding_id"] for finding in findings} == {"native-known"}


@pytest.mark.parametrize("number", [0, 1])
def test_separator_key_does_not_weaken_typed_cached_hop_conflict_refusal(number):
    result = _result("p\x1fendColumn\x1f9")
    cached = _hop("source_A.py", number)
    reference = {"index": 0, "location": copy.deepcopy(cached["location"])}
    reference["location"]["physicalLocation"]["region"]["startLine"] = bool(number)
    result["codeFlows"][0]["threadFlows"][0]["locations"][0] = reference
    finding = parser.parse_sarif_document(_document([result], threadFlowLocations=[cached]))[0]
    assert finding["has_dataflow"] is False
    assert finding["dataflow_path"] is None


def test_separator_key_retains_agreeing_cached_hop_source_identity():
    result = _result("p\x1fendColumn\x1f9")
    cached = _hop("source_A.py", 1)
    result["codeFlows"][0]["threadFlows"][0]["locations"][0] = {
        "index": 0, "location": copy.deepcopy(cached["location"]),
    }
    finding = parser.parse_sarif_document(_document([result], threadFlowLocations=[cached]))[0]
    assert _by_flow([finding]) == {"source_A.py": finding["finding_id"]}


def test_equivalent_indexed_and_explicit_primary_locations_keep_identity():
    explicit = _result("p\x1fendColumn\x1f9")
    indexed = copy.deepcopy(explicit)
    indexed["locations"][0]["physicalLocation"]["artifactLocation"] = {"index": 0}
    table = [{"location": {"uri": "sample.py"}}]
    findings = parser.parse_sarif_document(_document([explicit, indexed], artifacts=table))
    assert len(findings) == 2
    assert findings[0]["finding_id"] == findings[1]["finding_id"]
    assert _by_flow(findings) == {"source_A.py": findings[0]["finding_id"]}


def test_generic_collection_needs_no_task_environment(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("which,value", [(0, None), (1, None), (0, ""), (1, "")])
def test_partial_or_empty_pins_refuse(monkeypatch, which, value):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(parser.__file__).read_bytes()).hexdigest())
    if value is None:
        monkeypatch.delenv(_PINS[which])
    else:
        monkeypatch.setenv(_PINS[which], value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()
