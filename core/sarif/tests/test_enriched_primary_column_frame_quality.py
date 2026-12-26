"""Known source-column units survive original parser/writer round trips."""
import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.sarif import enriched_writer as writer
from core.sarif.parser import parse_sarif_document

_PINS = ("ANALYSIS_ENRICHED_FRAME_ROOT", "ANALYSIS_ENRICHED_FRAME_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(writer.__file__).resolve()
    assert actual == root / "core/sarif/enriched_writer.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial enriched-frame pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_module():
    _origin()


def _document(*frames):
    runs = []
    for number, frame in enumerate(frames):
        run = {"tool": {"driver": {"name": "owned", "rules": [{"id": "R"}]}},
               "results": [{"ruleId": "R", "message": {"text": "owned"},
                            "locations": [{"physicalLocation": {
                                "artifactLocation": {"uri": "owned.py"},
                                "region": {"startLine": number + 1, "startColumn": 3,
                                           "snippet": {"text": "a😀x"}}}}]}]}
        if frame is not None:
            run["columnKind"] = frame
        runs.append(run)
    return {"version": "2.1.0", "runs": runs}


def _observe(document):
    imported = parse_sarif_document(document)
    original = copy.deepcopy(imported)
    emitted = writer.build_enriched_sarif(imported, tool_version="owned-version")
    reimported = parse_sarif_document(emitted)
    return imported, emitted, reimported, original


def test_original_round_trip_preserves_known_primary_column_unit():
    imported, emitted, reimported, original = _observe(_document("unicodeCodePoints"))
    # All original APIs run before any assertion. The snippet's astral scalar
    # makes code-point column 3 and UTF-16 column 3 denote different positions.
    assert imported[0]["columnKind"] == "unicodeCodePoints"
    assert imported[0]["startColumn"] == 3 and imported[0]["snippet"] == "a😀x"
    assert emitted["runs"][0].get("columnKind") == "unicodeCodePoints"
    assert reimported[0].get("columnKind") == "unicodeCodePoints"
    assert reimported[0]["startColumn"] == 3
    assert reimported[0]["file"] == imported[0]["file"] == "owned.py"
    assert imported == original


def test_mixed_default_and_codepoint_findings_do_not_share_run_frame():
    imported, emitted, reimported, original = _observe(_document(None, "unicodeCodePoints"))
    assert len(imported) == len(reimported) == 2
    assert len(emitted["runs"]) == 2
    assert [run.get("columnKind") for run in emitted["runs"]] == [None, "unicodeCodePoints"]
    assert [finding.get("columnKind") for finding in reimported] == [None, "unicodeCodePoints"]
    assert [finding["startLine"] for finding in reimported] == [1, 2]
    assert imported == original


def test_equal_recognized_frames_retain_one_tool_run_and_rule():
    imported, emitted, reimported, original = _observe(_document("unicodeCodePoints", "unicodeCodePoints"))
    run, = emitted["runs"]
    assert run["columnKind"] == "unicodeCodePoints"
    assert len(run["results"]) == 2 and len(run["tool"]["driver"]["rules"]) == 1
    assert all(finding.get("columnKind") == "unicodeCodePoints" for finding in reimported)
    assert imported == original


@pytest.mark.parametrize("frame", [None, "utf16CodeUnits", "unknown-unit", "unicodeCodepoints", 42],
                         ids=["absent", "default", "unknown", "case-sensitive", "wrong-type"])
def test_legacy_or_unrecognized_frames_keep_legacy_single_run(frame):
    imported, emitted, reimported, original = _observe(_document(frame, None))
    assert all("columnKind" not in finding for finding in imported)
    run, = emitted["runs"]
    assert "columnKind" not in run and len(run["results"]) == 2
    assert all("columnKind" not in finding for finding in reimported)
    assert imported == original


def test_flow_flagged_input_keeps_legacy_frame_policy_outside_primary_only_scope():
    imported = parse_sarif_document(_document("unicodeCodePoints"))
    imported[0]["has_dataflow"] = True
    imported[0]["dataflow_path"] = None
    emitted = writer.build_enriched_sarif(imported, tool_version="owned-version")
    # No new run-level frame is lent to a caller's flow context. This is a
    # legacy-policy preservation control, not a claim that mixed paths are fixed.
    assert "columnKind" not in emitted["runs"][0]


def test_ordinary_environment_needs_no_optional_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")],
                         ids=["root-only", "sha-only", "empty-root", "empty-sha"])
def test_partial_or_empty_optional_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial enriched-frame"):
        _origin()


def test_complete_actual_pins_are_accepted(monkeypatch):
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(writer.__file__).read_bytes()).hexdigest())
    _origin()


def test_complete_wrong_sha_refuses(monkeypatch):
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv(_PINS[1], "0" * 64)
    with pytest.raises(AssertionError):
        _origin()
