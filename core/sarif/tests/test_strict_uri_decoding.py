"""Original-API controls for lossless local SARIF URI byte identity."""

import pytest

from core.sarif import import_normalizer as normalizer
from core.sarif.parser import parse_sarif_document


INVALID_UTF8 = [
    ("bad%FF.py", "bad\ufffd.py"),
    ("bad%C3%28.py", "bad\ufffd(.py"),
    ("bad%E2%82.py", "bad\ufffd.py"),
    ("bad%ED%A0%80.py", "bad\ufffd\ufffd\ufffd.py"),
    ("bad%F4%90%80%80.py", "bad\ufffd\ufffd\ufffd\ufffd.py"),
    ("bad%C0%AF.py", "bad\ufffd\ufffd.py"),
]


def _location(artifact):
    return {"physicalLocation": {
        "artifactLocation": artifact,
        "region": {"startLine": 1},
    }}


def _document(artifact, *, flow=None, bases=None):
    result = {
        "ruleId": "public-URI-CWE-79",
        "message": {"text": "self-authored URI byte identity"},
        "properties": {"cwe": ["CWE-79"]},
        "locations": [_location(artifact)],
    }
    if flow is not None:
        result["codeFlows"] = [{"threadFlows": [{"locations": [
            {"location": _location({"uri": uri})} for uri in flow
        ]}]}]
    run = {"tool": {"driver": {"name": "PublicFixtureSAST"}},
           "results": [result]}
    if bases is not None:
        run["originalUriBaseIds"] = bases
    return {"version": "2.1.0", "runs": [run]}


@pytest.fixture()
def source(tmp_path):
    root = tmp_path / "source"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg/target.py").write_text("GENUINE_LOCAL_TARGET\n", encoding="utf-8")
    return root


@pytest.mark.parametrize("encoded,decoy", INVALID_UTF8)
@pytest.mark.parametrize("shape", ["relative", "file", "base"])
def test_invalid_utf8_cannot_borrow_replacement_filename(source, monkeypatch, encoded, decoy, shape):
    (source / "pkg" / decoy).write_text("UNRELATED_REPLACEMENT_SOURCE\n", encoding="utf-8")
    artifact = {"uri": "pkg/" + encoded}
    bases = None
    if shape == "file":
        artifact = {"uri": "file:///scanner/pkg/" + encoded}
    elif shape == "base":
        artifact = {"uri": encoded, "uriBaseId": "ROOT"}
        bases = {"ROOT": {"uri": "file:///scanner/pkg/"}}
    findings = parse_sarif_document(_document(artifact, bases=bases))
    assert len(findings) == 1 and "%" in findings[0]["file"]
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


@pytest.mark.parametrize("encoded,decoy", INVALID_UTF8[:3])
def test_invalid_flow_hop_cannot_borrow_replacement_source(source, encoded, decoy):
    (source / "pkg" / decoy).write_text("UNRELATED_FLOW_SOURCE\n", encoding="utf-8")
    findings = parse_sarif_document(_document(
        {"uri": "pkg/target.py"}, flow=["pkg/target.py", "pkg/" + encoded],
    ))
    assert findings[0]["has_dataflow"]
    result = normalizer.normalize_imported_findings(findings, source)
    assert len(result.findings) == 1
    assert result.findings[0]["file"] == "pkg/target.py"
    assert not result.findings[0]["has_dataflow"]
    assert result.findings[0]["dataflow_path"] is None
    assert any(w.field == "dataflow_path" for w in result.warnings)


@pytest.mark.parametrize("encoded,filename", [
    ("good%20name.py", "good name.py"),
    ("percent%2520.py", "percent%20.py"),
    ("good%EF%BF%BD.py", "good\ufffd.py"),
    ("snow%E9%9B%AA.py", "snow\u96ea.py"),
    ("plus+name.py", "plus+name.py"),
    ("literal%25FF.py", "literal%FF.py"),
    ("snow%e9%9b%aa.py", "snow\u96ea.py"),
])
@pytest.mark.parametrize("prefix", ["pkg/", "file:///scanner/pkg/"])
def test_valid_utf8_and_percent_literals_preserve_exact_file(source, encoded, filename, prefix):
    (source / "pkg" / filename).write_text("CORRECT_EXACT_SOURCE\n", encoding="utf-8")
    findings = parse_sarif_document(_document({"uri": prefix + encoded}))
    result = normalizer.normalize_imported_findings(findings, source)
    assert len(result.findings) == 1
    assert result.findings[0]["file"] == "pkg/" + filename
    assert "CORRECT_EXACT_SOURCE" in result.findings[0]["snippet"]


def test_invalid_repeat_uses_existing_capped_failure_memo(source):
    (source / "pkg/bad\ufffd.py").write_text("UNRELATED_SOURCE\n", encoding="utf-8")
    failed, resolved = set(), {}
    index = normalizer._build_file_index(source)
    depth, budget, clock = [1], [normalizer._MAX_FAILED_URI_SCANS], [0.0]
    for _ in range(2):
        assert normalizer._resolve_uri(
            "pkg/bad%FF.py", source, index, depth,
            failed_memo=failed, resolved_memo=resolved, scan_budget=budget, scan_clock=clock,
        ) is None
    assert failed == {"pkg/bad%FF.py"} and resolved == {}
    assert budget == [normalizer._MAX_FAILED_URI_SCANS] and clock == [0.0]


def test_valid_but_ambiguous_basename_stays_unknown(source):
    for directory in ["one", "two"]:
        (source / directory).mkdir()
        (source / directory / "same.py").write_text("AMBIGUOUS_SOURCE\n", encoding="utf-8")
    findings = parse_sarif_document(_document({"uri": "/scanner/missing/same.py"}))
    result = normalizer.normalize_imported_findings(findings, source)
    assert result.findings == [] and result.stats.uri_unresolved == 1


def test_encoded_outside_symlink_is_not_read(source, tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("OWN_TEST_OUTSIDE_SOURCE\n", encoding="utf-8")
    (source / "pkg/out side.py").symlink_to(outside)
    findings = parse_sarif_document(_document({"uri": "pkg/out%20side.py"}))
    result = normalizer.normalize_imported_findings(findings, source)
    assert result.findings == [] and result.stats.uri_unresolved == 1
