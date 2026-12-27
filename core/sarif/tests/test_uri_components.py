"""Original-API controls for source-file URI components and directory identity."""

import pytest

from core.sarif import import_normalizer as normalizer
from core.sarif.parser import parse_sarif_document
from core.sarif.tests.test_import_origin_identity import _document


@pytest.fixture()
def source(tmp_path):
    root = tmp_path / "source"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg/target.py").write_text("GENUINE_SOURCE_FILE\n", encoding="utf-8")
    return root


def _based_document(uri, base):
    doc = _document(uri)
    run = doc["runs"][0]
    run["originalUriBaseIds"] = {"ROOT": {"uri": base}}
    run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] = "ROOT"
    return doc


@pytest.mark.parametrize("shape,suffix", [
    ("relative", "?rev=1"),
    ("relative", "#L5"),
    ("relative", "?"),
    ("relative", "#"),
    ("file", "?rev=1"),
    ("file", "#L5"),
    ("base", "?rev=1"),
    ("base", "#L5"),
])
def test_subresource_suffix_cannot_borrow_literal_filename(source, monkeypatch, shape, suffix):
    (source / "pkg" / ("target.py" + suffix)).write_text("UNRELATED_SUFFIX_FILE\n", encoding="utf-8")
    if shape == "base":
        doc = _based_document("target.py" + suffix, "file:///scanner/pkg/")
    else:
        prefix = "pkg/" if shape == "relative" else "file:///scanner/pkg/"
        doc = _document(prefix + "target.py" + suffix)
    findings = parse_sarif_document(doc)
    assert len(findings) == 1 and findings[0]["file"].endswith(suffix)
    reads = []
    original = normalizer._read_snippet_lines

    def observe(root, path):
        reads.append(path)
        return original(root, path)

    monkeypatch.setattr(normalizer, "_read_snippet_lines", observe)
    result = normalizer.normalize_imported_findings(findings, source)
    assert result.findings == [] and result.stats.uri_unresolved == 1
    assert reads == []


@pytest.mark.parametrize("suffix", ["?rev=1", "#L5"])
def test_subresource_hop_is_not_interpreted_as_file(source, suffix):
    (source / "pkg" / ("target.py" + suffix)).write_text("UNRELATED_FLOW_FILE\n", encoding="utf-8")
    findings = parse_sarif_document(_document(
        "pkg/target.py", ["pkg/target.py", "pkg/target.py" + suffix],
    ))
    assert findings[0]["has_dataflow"]
    result = normalizer.normalize_imported_findings(findings, source)
    assert len(result.findings) == 1
    assert result.findings[0]["file"] == "pkg/target.py"
    assert not result.findings[0]["has_dataflow"]
    assert result.findings[0]["dataflow_path"] is None
    assert any(w.field == "dataflow_path" for w in result.warnings)


@pytest.mark.parametrize("encoded,name", [
    ("literal%3F.py", "literal?.py"),
    ("literal%23.py", "literal#.py"),
    ("literal%253F.py", "literal%3F.py"),
    ("literal%2523.py", "literal%23.py"),
])
@pytest.mark.parametrize("prefix", ["pkg/", "file:///scanner/pkg/"])
def test_subresource_encoded_filename_characters_remain_supported(source, encoded, name, prefix):
    (source / "pkg" / name).write_text("CORRECT_LITERAL_FILENAME\n", encoding="utf-8")
    findings = parse_sarif_document(_document(prefix + encoded))
    result = normalizer.normalize_imported_findings(findings, source)
    assert len(result.findings) == 1
    assert result.findings[0]["file"] == "pkg/" + name
    assert "CORRECT_LITERAL_FILENAME" in result.findings[0]["snippet"]


@pytest.mark.parametrize("shape,suffix", [
    ("relative", "/"),
    ("relative", "//"),
    ("relative", "%2F"),
    ("file", "/"),
    ("file", "%2f"),
    ("empty-base", ""),
])
def test_directory_uri_does_not_select_regular_file(source, monkeypatch, shape, suffix):
    if shape == "empty-base":
        doc = _based_document("", "file:///scanner/pkg/target.py/")
    else:
        prefix = "pkg/" if shape == "relative" else "file:///scanner/pkg/"
        doc = _document(prefix + "target.py" + suffix)
    # A slash after the regular file is not a readable filesystem reference.
    with pytest.raises(OSError):
        with open(str(source / "pkg/target.py") + "/", encoding="utf-8"):
            pass
    findings = parse_sarif_document(doc)
    assert len(findings) == 1
    reads = []
    original = normalizer._read_snippet_lines

    def observe(root, path):
        reads.append(path)
        return original(root, path)

    monkeypatch.setattr(normalizer, "_read_snippet_lines", observe)
    result = normalizer.normalize_imported_findings(findings, source)
    assert result.findings == [] and result.stats.uri_unresolved == 1
    assert reads == []


def test_directory_uri_cannot_fall_back_to_same_basename_file(source):
    (source / "pkg/directory.py").mkdir()
    (source / "elsewhere").mkdir()
    (source / "elsewhere/directory.py").write_text("UNRELATED_BASENAME_FILE\n", encoding="utf-8")
    findings = parse_sarif_document(_document("pkg/directory.py/"))
    result = normalizer.normalize_imported_findings(findings, source)
    assert result.findings == [] and result.stats.uri_unresolved == 1


@pytest.mark.parametrize("suffix", ["/", "%2F"])
def test_directory_hop_is_not_promoted_to_file(source, suffix):
    findings = parse_sarif_document(_document(
        "pkg/target.py", ["pkg/target.py", "pkg/target.py" + suffix],
    ))
    assert findings[0]["has_dataflow"]
    result = normalizer.normalize_imported_findings(findings, source)
    assert len(result.findings) == 1
    assert result.findings[0]["file"] == "pkg/target.py"
    assert not result.findings[0]["has_dataflow"]
    assert result.findings[0]["dataflow_path"] is None


@pytest.mark.parametrize("uri,name", [
    ("pkg%2Ftarget.py", "target.py"),
    ("pkg/literal%252F", "literal%2F"),
    ("pkg/literal%5C", "literal\\"),
])
def test_directory_encoded_internal_or_literal_separator_controls(source, uri, name):
    (source / "pkg" / name).write_text("CORRECT_FILE_IDENTITY\n", encoding="utf-8")
    findings = parse_sarif_document(_document(uri))
    result = normalizer.normalize_imported_findings(findings, source)
    assert len(result.findings) == 1
    assert result.findings[0]["file"] == "pkg/" + name
    assert "CORRECT_FILE_IDENTITY" in result.findings[0]["snippet"]


@pytest.mark.parametrize("uri", ["pkg/target.py#L5", "pkg/target.py/"])
def test_component_refusal_keeps_existing_failure_memo_and_budget(source, uri):
    (source / "pkg/target.py#L5").write_text("UNRELATED_LITERAL_SUFFIX\n", encoding="utf-8")
    failed, resolved = set(), {}
    index = normalizer._build_file_index(source)
    depth, budget, clock = [1], [normalizer._MAX_FAILED_URI_SCANS], [0.0]
    for _ in range(2):
        assert normalizer._resolve_uri(
            uri, source, index, depth, failed_memo=failed, resolved_memo=resolved,
            scan_budget=budget, scan_clock=clock,
        ) is None
    assert failed == {uri} and resolved == {}
    assert budget == [normalizer._MAX_FAILED_URI_SCANS] and clock == [0.0]
