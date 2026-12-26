"""Public original-API controls for preserving imported URI origins."""

from pathlib import Path

import pytest

from core.sarif import import_normalizer as normalizer
from core.sarif.parser import parse_sarif_document


REMOTE_URIS = [
    "https://remote.example/pkg/target.py",
    "s3://bucket/pkg/target.py",
    "file://foreign/pkg/target.py",
    "//foreign/pkg/target.py",
    "file://user@localhost/pkg/target.py",
    "file://localhost:9000/pkg/target.py",
    "file://localho\u017ft/pkg/target.py",
]


def _location(uri, line=1):
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {"startLine": line},
        },
    }


def _document(uri, flow=None):
    result = {
        "ruleId": "public-origin-CWE-79",
        "message": {"text": "self-authored origin fixture"},
        "properties": {"cwe": ["CWE-79"]},
        "locations": [_location(uri)],
    }
    if flow is not None:
        result["codeFlows"] = [{"threadFlows": [{"locations": [
            {"location": _location(step, i + 1)} for i, step in enumerate(flow)
        ]}]}]
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "PublicFixtureSAST"}},
        "results": [result],
    }]}


@pytest.fixture()
def source(tmp_path):
    root = tmp_path / "source"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg/target.py").write_text(
        "def local_only():\n    return 'LOCAL_SOURCE_NOT_REMOTE'\n",
        encoding="utf-8",
    )
    return root


@pytest.mark.parametrize("uri", REMOTE_URIS)
def test_remote_primary_cannot_borrow_local_source(source, monkeypatch, uri):
    findings = parse_sarif_document(_document(uri))
    assert len(findings) == 1 and findings[0]["file"] == uri
    reads = []
    original = normalizer._read_snippet_lines

    def observe(root, path):
        reads.append(path)
        return original(root, path)

    monkeypatch.setattr(normalizer, "_read_snippet_lines", observe)
    result = normalizer.normalize_imported_findings(findings, source)
    assert result.findings == []
    assert result.stats.uri_unresolved == 1
    assert reads == []


@pytest.mark.parametrize("uri", REMOTE_URIS[:4])
def test_remote_flow_is_refused_without_losing_local_primary(source, uri):
    findings = parse_sarif_document(_document("pkg/target.py", ["pkg/target.py", uri]))
    assert len(findings) == 1 and findings[0]["has_dataflow"]
    result = normalizer.normalize_imported_findings(findings, source)
    assert len(result.findings) == 1
    assert result.findings[0]["file"] == "pkg/target.py"
    assert not result.findings[0]["has_dataflow"]
    assert result.findings[0]["dataflow_path"] is None
    assert any(w.field == "dataflow_path" for w in result.warnings)


@pytest.mark.parametrize("uri", [
    "pkg/target.py",
    "/scanner/checkout/pkg/target.py",
    "///scanner/checkout/pkg/target.py",
    "file:///scanner/checkout/pkg/target.py",
    "file://LOCALHOST/scanner/checkout/pkg/target.py",
    "C:/scanner/checkout/pkg/target.py",
])
def test_local_source_and_legacy_scanner_prefixes_remain_supported(source, uri):
    findings = parse_sarif_document(_document(uri))
    assert len(findings) == 1
    result = normalizer.normalize_imported_findings(findings, source)
    assert len(result.findings) == 1
    assert result.findings[0]["file"] == "pkg/target.py"
    assert "LOCAL_SOURCE_NOT_REMOTE" in result.findings[0]["snippet"]


def test_four_slash_file_uri_keeps_existing_empty_authority_contract(source):
    # Existing callers construct this spelling from an absolute Path.
    uri = f"file:///{source}/pkg/target.py"
    result = normalizer.normalize_imported_findings([
        {"file": uri, "startLine": 1, "cwe_id": "CWE-79", "rule_id": "public"},
    ], source)
    assert len(result.findings) == 1
    assert result.findings[0]["file"] == "pkg/target.py"


def test_local_flow_remains_complete(source):
    result = normalizer.normalize_imported_findings(parse_sarif_document(
        _document("pkg/target.py", ["pkg/target.py", "pkg/target.py"]),
    ), source)
    assert len(result.findings) == 1 and result.findings[0]["has_dataflow"]


def test_ambiguous_basename_stays_unknown(source):
    for folder in ["first", "second"]:
        (source / folder).mkdir()
        (source / folder / "same.py").write_text("pass\n", encoding="utf-8")
    result = normalizer.normalize_imported_findings(parse_sarif_document(
        _document("/scanner/unavailable/same.py"),
    ), source)
    assert result.findings == []


def test_outside_symlink_is_not_read(source, tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("OUTSIDE_MUST_NOT_BE_READ\n", encoding="utf-8")
    (source / "escape.py").symlink_to(outside)
    result = normalizer.normalize_imported_findings(parse_sarif_document(
        _document("escape.py"),
    ), source)
    assert result.findings == []


def test_remote_repeats_are_refused_with_bounded_failure_memo(source):
    uri = REMOTE_URIS[0]
    failed = set()
    successes = {}
    for _ in range(2):
        result = normalizer._resolve_uri(
            uri, source, {"target.py": [Path("pkg/target.py")]}, [2],
            failed_memo=failed, resolved_memo=successes,
            scan_budget=[0], scan_clock=[normalizer._MAX_FULL_SCAN_SECONDS],
        )
        assert result is None and uri in failed
    assert successes == {}
    full = {str(i) for i in range(normalizer._MAX_FAILED_URI_MEMO)}
    assert normalizer._resolve_uri(uri, source, {}, [], failed_memo=full) is None
    assert len(full) == normalizer._MAX_FAILED_URI_MEMO
