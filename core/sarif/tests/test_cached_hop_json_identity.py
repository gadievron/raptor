"""Cached SARIF hops must agree as JSON values, not Python bool/numbers."""

import copy
import hashlib
import json
import os
from pathlib import Path

import pytest

from core.sarif import parser

_PINS = ("ANALYSIS_SARIF_EXPECTED_ROOT", "ANALYSIS_SARIF_EXPECTED_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(parser.__file__).resolve()
    assert actual == root / "core/sarif/parser.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty SARIF diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _hop(file="source.py", line=1, column=1):
    return {"location": {"physicalLocation": {
        "artifactLocation": {"uri": file},
        "region": {"startLine": line, "startColumn": column},
    }}}


def _flows(locations):
    return [{"threadFlows": [{"locations": locations}]}]


def _document(locations, cache):
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "SelfAuthoredScanner"}},
        "threadFlowLocations": cache,
        "results": [{"ruleId": "R", "message": {"text": "keep observation"},
                     "fingerprints": {"matchBasedId/v1": "stable-observation"},
                     "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": "anchor.py"},
                         "region": {"startLine": 8}}}],
                     "codeFlows": _flows(locations)}],
    }]}


def _original_parse(document):
    before = copy.deepcopy(document)
    result = parser.parse_sarif_document(document)
    assert document == before
    assert len(result) == 1
    assert result[0]["finding_id"] == "stable-observation"
    assert result[0]["file"] == "anchor.py"
    assert result[0]["startLine"] == 8
    assert result[0]["message"] == "keep observation"
    return result[0]


@pytest.mark.parametrize("field", ["startLine", "startColumn"])
@pytest.mark.parametrize("number", [1, 1.0], ids=["integer", "integral-float"])
def test_inline_boolean_cannot_borrow_cached_concrete_location(field, number):
    cached = _hop()
    cached["location"]["physicalLocation"]["region"][field] = number
    reference = {"index": 0, "location": copy.deepcopy(cached["location"])}
    reference["location"]["physicalLocation"]["region"][field] = True
    finding = _original_parse(_document([reference, _hop("sink.py", 5)], [cached]))
    assert finding["has_dataflow"] is False
    assert finding["dataflow_path"] is None


@pytest.mark.parametrize("cached_boolean", [False, True])
def test_nested_list_boolean_number_conflict_rejects_path(cached_boolean):
    cached = _hop()
    cached["properties"] = {"opaque": [{"flag": cached_boolean}]}
    reference = {"index": 0, "properties": {"opaque": [{"flag": int(cached_boolean)}]}}
    assert parser.extract_dataflow_path(
        _flows([reference, _hop("sink.py", 5)]), thread_flow_locations=[cached],
    ) is None


def test_original_file_loader_rejects_conflict_without_dropping_finding(tmp_path):
    cached = _hop()
    reference = {"index": 0, "location": copy.deepcopy(cached["location"])}
    reference["location"]["physicalLocation"]["region"]["startLine"] = True
    path = tmp_path / "input.sarif"
    path.write_text(json.dumps(_document([reference, _hop("sink.py", 5)], [cached])),
                    encoding="utf-8")
    before = path.read_bytes()
    findings = parser.parse_sarif_findings(path)
    assert path.read_bytes() == before
    assert len(findings) == 1
    assert findings[0]["finding_id"] == "stable-observation"
    assert findings[0]["has_dataflow"] is False
    assert findings[0]["dataflow_path"] is None


@pytest.mark.parametrize("mode", ["index-only", "identical", "numeric-equivalent",
                                  "reordered-objects", "same-boolean"])
def test_valid_cached_and_inline_hops_keep_original_path(mode):
    cached = _hop()
    reference = {"index": 0}
    if mode != "index-only":
        reference["location"] = copy.deepcopy(cached["location"])
    if mode == "numeric-equivalent":
        reference["location"]["physicalLocation"]["region"] = {
            "startLine": 1.0, "startColumn": 1.0,
        }
    elif mode == "reordered-objects":
        reference["location"]["physicalLocation"] = {
            "region": {"startColumn": 1, "startLine": 1},
            "artifactLocation": {"uri": "source.py"},
        }
    elif mode == "same-boolean":
        cached["properties"] = {"opaque": [True, False, None]}
        reference["properties"] = copy.deepcopy(cached["properties"])
    finding = _original_parse(_document([reference, _hop("sink.py", 5)], [cached]))
    assert finding["has_dataflow"] is True
    path = finding["dataflow_path"]
    assert (path["source"]["file"], path["source"]["line"],
            path["source"]["column"]) == ("source.py", 1, 1)
    assert (path["sink"]["file"], path["sink"]["line"]) == ("sink.py", 5)
    assert path["total_steps"] == 2
    assert path["steps"] == []
    assert path["alternative_paths"] == []


@pytest.mark.parametrize("index", [False, True, -2, 1, "0", None])
def test_invalid_reference_index_does_not_gain_a_path(index):
    assert parser.extract_dataflow_path(
        _flows([{"index": index}, _hop("sink.py", 5)]),
        thread_flow_locations=[_hop()],
    ) is None


def test_conflicting_path_does_not_hide_valid_sibling():
    cached = _hop()
    reference = {"index": 0, "location": copy.deepcopy(cached["location"])}
    reference["location"]["physicalLocation"]["region"]["startLine"] = True
    flows = [{"threadFlows": [{"locations": [reference, _hop("bad-sink.py", 9)]},
                              {"locations": [_hop("good.py", 2), _hop("sink.py", 5)]}]}]
    path = parser.extract_dataflow_path(flows, thread_flow_locations=[cached])
    assert path is not None
    assert (path["source"]["file"], path["source"]["line"]) == ("good.py", 2)
    assert path["sink"]["file"] == "sink.py"
    assert path["alternative_paths"] == []


def test_inline_only_boolean_location_keeps_existing_unknown_line():
    finding = _original_parse(_document([_hop(line=True), _hop("sink.py", 5)], []))
    assert finding["has_dataflow"] is True
    assert finding["dataflow_path"]["source"]["line"] == 0


@pytest.mark.parametrize("tags_count, admitted", [(4094, True), (4095, False)])
def test_inline_agreement_node_budget_is_explicit(tags_count, admitted):
    cached = _hop()
    cached["properties"] = {"tags": ["x"] * tags_count}
    reference = {"index": 0, "properties": copy.deepcopy(cached["properties"])}
    path = parser.extract_dataflow_path(
        _flows([reference, _hop("sink.py", 5)]), thread_flow_locations=[cached],
    )
    assert (path is not None) is admitted
    if admitted:
        assert path["source"]["properties"]["tags"] == ["x"] * 16


@pytest.mark.parametrize("depth, admitted", [(63, True), (64, False)])
def test_inline_agreement_depth_budget_is_explicit(depth, admitted):
    value = 0
    for _ in range(depth):
        value = [value]
    cached = _hop()
    cached["properties"] = {"opaque": value}
    reference = {"index": 0, "properties": copy.deepcopy(cached["properties"])}
    path = parser.extract_dataflow_path(
        _flows([reference, _hop("sink.py", 5)]), thread_flow_locations=[cached],
    )
    assert (path is not None) is admitted


def test_missing_cached_property_does_not_equal_explicit_null():
    assert parser.extract_dataflow_path(
        _flows([{"index": 0, "properties": None}, _hop("sink.py", 5)]),
        thread_flow_locations=[_hop()],
    ) is None


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [{_PINS[0]: "."}, {_PINS[1]: "0" * 64},
                                  {_PINS[0]: "", _PINS[1]: "0" * 64},
                                  {_PINS[0]: ".", _PINS[1]: ""}])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    for key, value in pins.items():
        monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()
