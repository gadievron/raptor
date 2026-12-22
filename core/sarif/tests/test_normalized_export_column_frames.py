"""Normalized SARIF export retains recognized primary column units."""

import copy
import hashlib
import json
import os
from pathlib import Path

import pytest
from core.sarif import import_normalizer as normalizer
from core.sarif import parser

_PINS = ("ANALYSIS_NORMALIZED_FRAME_ROOT", "ANALYSIS_NORMALIZED_FRAME_NORMALIZER_SHA256",
         "ANALYSIS_NORMALIZED_FRAME_PARSER_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = [Path(normalizer.__file__).resolve(), Path(parser.__file__).resolve()]
    assert actual == [root / "core/sarif/import_normalizer.py", root / "core/sarif/parser.py"]
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial normalized-frame pins"
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(path.read_bytes()).hexdigest() for path in actual] == list(pins[1:])


@pytest.fixture(autouse=True)
def _actual_modules():
    _origin()


def _document(*frames):
    runs = []
    for number, frame in enumerate(frames):
        run = {"tool": {"driver": {"name": "owned", "rules": [{"id": "R"}]}},
               "results": [{"ruleId": "R", "message": {"text": "owned"},
                            "locations": [{"physicalLocation": {
                                "artifactLocation": {"uri": "owned.py"},
                                "region": {"startLine": number + 1, "startColumn": 3,
                                           "endColumn": 4, "snippet": {"text": "a😀x"}}}}]}]}
        if frame is not None:
            run["columnKind"] = frame
        runs.append(run)
    return {"version": "2.1.0", "runs": runs}


def _observe(document):
    imported = parser.parse_sarif_document(document)
    original = copy.deepcopy(imported)
    emitted = normalizer.findings_to_sarif(imported)
    reparsed = parser.parse_sarif_document(emitted)
    assert imported == original
    return imported, emitted, reparsed


def _finding(**values):
    finding = {"tool": "owned", "rule_id": "R", "finding_id": "id-1", "message": "owned",
               "file": "owned.py", "startLine": 1, "startColumn": 3, "endColumn": 4,
               "snippet": "a😀x", "has_dataflow": False}
    finding.update(values)
    return finding


def test_original_roundtrip_retains_recognized_primary_frame():
    imported, emitted, reparsed = _observe(_document("unicodeCodePoints"))
    assert imported[0]["columnKind"] == "unicodeCodePoints"
    assert emitted["runs"][0]["columnKind"] == "unicodeCodePoints"
    assert reparsed[0]["columnKind"] == "unicodeCodePoints"
    for key in ("file", "startLine", "startColumn", "endColumn", "snippet", "finding_id"):
        assert reparsed[0][key] == imported[0][key]


@pytest.mark.parametrize("frames, expected", [
    ((None, "unicodeCodePoints"), [None, "unicodeCodePoints"]),
    (("unicodeCodePoints", None), ["unicodeCodePoints", None]),
    (("utf16CodeUnits", "unicodeCodePoints"), [None, "unicodeCodePoints"]),
])
def test_incompatible_primary_frames_remain_separate(frames, expected):
    imported, emitted, reparsed = _observe(_document(*frames))
    assert len(imported) == len(reparsed) == 2
    assert [run.get("columnKind") for run in emitted["runs"]] == expected
    assert [row.get("columnKind") for row in reparsed] == expected
    assert [row["startLine"] for row in reparsed] == [1, 2]


def test_equal_recognized_frames_share_one_rule_catalog():
    _, emitted, reparsed = _observe(_document("unicodeCodePoints", "unicodeCodePoints"))
    run, = emitted["runs"]
    assert run["columnKind"] == "unicodeCodePoints"
    assert len(run["results"]) == 2 and len(run["tool"]["driver"]["rules"]) == 1
    assert all(row["columnKind"] == "unicodeCodePoints" for row in reparsed)


@pytest.mark.parametrize("frame", [None, "utf16CodeUnits", "unknown-unit", "unicodeCodepoints", 42,
                                  ["unicodeCodePoints"]])
def test_default_and_unrecognized_frames_keep_exact_legacy_bytes(frame):
    original = _finding()
    supplied = _finding(columnKind=frame)
    expected = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "runs": [{"tool": {"driver": {"name": "owned", "rules": [{"id": "R"}]}},
                          "results": [{"ruleId": "R", "level": "warning", "message": {"text": "owned"},
                                       "locations": [{"physicalLocation": {
                                           "artifactLocation": {"uri": "owned.py"},
                                           "region": {"startLine": 1, "startColumn": 3, "endColumn": 4,
                                                      "snippet": {"text": "a😀x"}}}}],
                                       "fingerprints": {"matchBasedId/v1": "id-1"}}]}]}
    dump = lambda value: json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
    assert dump(normalizer.findings_to_sarif([supplied])) == dump(expected)
    assert dump(normalizer.findings_to_sarif([original])) == dump(expected)


def test_scope_and_cwe_conflicts_are_orthogonal_to_frame_grouping():
    findings = [
        _finding(message="plain-default", finding_id="a", cwe_id="CWE-79"),
        _finding(message="plain-codepoint", finding_id="b", columnKind="unicodeCodePoints", cwe_id=None),
        _finding(message="scoped-default", finding_id="c", rule_scope="a" * 64, cwe_id="CWE-89"),
        _finding(message="scoped-codepoint", finding_id="d", rule_scope="a" * 64,
                 columnKind="unicodeCodePoints", cwe_id="CWE-89"),
    ]
    original = copy.deepcopy(findings)
    emitted = normalizer.findings_to_sarif(findings)
    reparsed = parser.parse_sarif_document(emitted)
    assert len(emitted["runs"]) == len(reparsed) == 4
    by_message = {row["message"]: row for row in reparsed}
    for finding in findings:
        actual = by_message[finding["message"]]
        for key in ("rule_scope", "cwe_id", "columnKind"):
            assert actual.get(key) == finding.get(key)
    assert findings == original


def test_distinct_rules_keep_shared_catalog_within_each_frame():
    findings = [_finding(rule_id=rule, finding_id=f"{rule}-{frame}", rule_scope=scope,
                         columnKind=frame)
                for frame in (None, "unicodeCodePoints")
                for rule, scope in (("first", "a" * 64), ("second", "b" * 64))]
    emitted = normalizer.findings_to_sarif(findings)
    assert len(emitted["runs"]) == 2
    assert [len(run["tool"]["driver"]["rules"]) for run in emitted["runs"]] == [2, 2]
    assert len(parser.parse_sarif_document(emitted)) == 4


def test_flow_flag_keeps_legacy_policy_and_does_not_inherit_neighbor_frame():
    findings = [_finding(columnKind="unicodeCodePoints", has_dataflow=True, dataflow_path=None),
                _finding(columnKind="unicodeCodePoints", finding_id="primary", startLine=2)]
    emitted = normalizer.findings_to_sarif(findings)
    assert [run.get("columnKind") for run in emitted["runs"]] == [None, "unicodeCodePoints"]
    assert all("codeFlows" not in result for run in emitted["runs"] for result in run["results"])
    assert findings[0]["has_dataflow"] is True


def test_ordinary_environment_requires_no_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None, None), (None, "x", None), (None, None, "x"),
                                 ("", "x", "x"), ("x", "", "x"), ("x", "x", "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        monkeypatch.delenv(key, raising=False)
        if value is not None:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial normalized-frame"):
        _origin()
