"""The parsed-findings sidecar cache around parse_sarif_findings.

One run parses the same SARIF corpus from several consumers (often in
different processes), so ``parse_sarif_findings_cached`` persists the
normalized findings beside the SARIF and reuses them only while the
file's stat signature is unchanged. These tests pin the contract:
cache output identical to a direct parse, stale/corrupt/tampered
sidecars fall back to a real parse, and empty results are never
cached (parse failures also return ``[]`` and must stay retryable).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import core.sarif.parser as sarif_parser
from core.sarif.parser import (
    _findings_sidecar_path,
    parse_sarif_findings,
    parse_sarif_findings_cached,
    write_findings_sidecar,
)


def _sarif_doc(n: int = 2, rule: str = "R-1") -> dict:
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "testtool", "rules": []}},
            "results": [{
                "ruleId": rule,
                "level": "error",
                "message": {"text": f"finding {i}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f"src/f{i}.c"},
                    "region": {"startLine": i + 1},
                }}],
            } for i in range(n)],
        }],
    }


def _write(tmp_path: Path, doc: dict, name: str = "scan.sarif") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(doc))
    return path


def _forbid_parse(monkeypatch):
    def _boom(path, source_root=None):
        raise AssertionError("cache hit expected — no re-parse")
    monkeypatch.setattr(sarif_parser, "parse_sarif_findings", _boom)


def test_miss_parses_publishes_and_then_hits(tmp_path, monkeypatch):
    path = _write(tmp_path, _sarif_doc(3))
    direct = parse_sarif_findings(path)
    assert len(direct) == 3

    first = parse_sarif_findings_cached(path)
    assert first == direct
    assert _findings_sidecar_path(path).exists()

    _forbid_parse(monkeypatch)
    second = parse_sarif_findings_cached(path)
    assert second == direct


def test_rewritten_sarif_invalidates_sidecar(tmp_path):
    path = _write(tmp_path, _sarif_doc(1, rule="OLD"))
    assert parse_sarif_findings_cached(path)[0]["rule_id"] == "OLD"
    path.write_text(json.dumps(_sarif_doc(2, rule="NEW")))

    fresh = parse_sarif_findings_cached(path)
    assert len(fresh) == 2
    assert all(f["rule_id"] == "NEW" for f in fresh)


def test_corrupt_sidecar_falls_back_to_parse(tmp_path):
    path = _write(tmp_path, _sarif_doc(2))
    direct = parse_sarif_findings(path)
    parse_sarif_findings_cached(path)
    _findings_sidecar_path(path).write_text("{not json")
    assert parse_sarif_findings_cached(path) == direct


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(version=99),
    lambda d: d.update(findings="tampered"),
    lambda d: d.update(findings=[["not-a-dict"]]),
    lambda d: d.pop("signature"),
])
def test_tampered_sidecar_shape_rejected(tmp_path, mutate):
    path = _write(tmp_path, _sarif_doc(2))
    direct = parse_sarif_findings(path)
    parse_sarif_findings_cached(path)
    sidecar = _findings_sidecar_path(path)
    data = json.loads(sidecar.read_text())
    mutate(data)
    sidecar.write_text(json.dumps(data))
    assert parse_sarif_findings_cached(path) == direct


def test_empty_results_never_cached(tmp_path):
    path = _write(tmp_path, _sarif_doc(0))
    assert parse_sarif_findings_cached(path) == []
    assert not _findings_sidecar_path(path).exists()


def test_parse_failure_never_cached(tmp_path):
    path = tmp_path / "broken.sarif"
    path.write_text("{definitely not sarif")
    assert parse_sarif_findings_cached(path) == []
    assert not _findings_sidecar_path(path).exists()


def test_missing_file_returns_empty(tmp_path):
    assert parse_sarif_findings_cached(tmp_path / "absent.sarif") == []


def test_write_findings_sidecar_feeds_cached_reads(tmp_path, monkeypatch):
    path = _write(tmp_path, _sarif_doc(1))
    canned = [{"rule_id": "CANNED", "file": "src/x.c", "startLine": 7}]
    write_findings_sidecar(path, canned)

    _forbid_parse(monkeypatch)
    assert parse_sarif_findings_cached(path) == canned


def test_swap_during_parse_does_not_publish(tmp_path, monkeypatch):
    # A file replaced while being parsed must not get the NEW
    # content's signature stamped onto the OLD content's findings.
    path = _write(tmp_path, _sarif_doc(1, rule="OLD"))
    real = parse_sarif_findings

    def _swapping(p, source_root=None):
        out = real(p, source_root)
        Path(p).write_text(json.dumps(_sarif_doc(1, rule="NEW")))
        return out

    monkeypatch.setattr(sarif_parser, "parse_sarif_findings", _swapping)
    assert parse_sarif_findings_cached(path)[0]["rule_id"] == "OLD"
    assert not _findings_sidecar_path(path).exists()

    monkeypatch.undo()
    assert parse_sarif_findings_cached(path)[0]["rule_id"] == "NEW"


def test_sidecar_name_is_hidden_and_non_sarif(tmp_path):
    path = tmp_path / "combined.sarif"
    sidecar = _findings_sidecar_path(path)
    # Never re-ingestable as a report: not *.sarif, and dot-prefixed
    # so prefix-globs over the run dir (semgrep_*.json, ...) miss it.
    assert sidecar.name == ".combined.sarif.findings-cache.json"
    assert sidecar.parent == path.parent
