"""Byte-zero Go BOM admission through the original public membership API."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import build_membership

_PINS = ("ANALYSIS_GO_BOM_ROOT", "ANALYSIS_GO_BOM_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(build_membership.__file__).resolve()
    assert actual == root / "core/inventory/build_membership.py"
    pins = tuple(os.environ.get(k) for k in _PINS)
    if any(v is not None for v in pins):
        assert all(pins), "partial Go BOM diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def test_original_api_recognizes_byte_zero_bom_modern_constraint():
    source = "\ufeff//go:build ignore\n\npackage p\n"
    assert source.encode("utf-8")[:3] == b"\xef\xbb\xbf"
    assert source.split("\n")[2] == "package p"
    result = build_membership.detect_build_excluded("go", source)
    assert result == build_membership.BuildExcluded(line=1, summary="//go:build ignore")


@pytest.mark.parametrize("header, line, summary", [
    ("\ufeff// +build ignore\n\n", 1, "// +build ignore"),
    ("\ufeff//go:build ignore\r\n\r\n", 1, "//go:build ignore"),
    ("\ufeff// +build ignore\r\n\r\n", 1, "// +build ignore"),
    ("\ufeff\n//go:build ignore\n\n", 2, "//go:build ignore"),
    ("\ufeff// copyright\n//go:build ignore\n\n", 2, "//go:build ignore"),
    ("\ufeff/* docs */\n//go:build ignore\n\n", 2, "//go:build ignore"),
    ("\ufeff// +build linux\n//go:build ignore\n\n", 2, "//go:build ignore"),
], ids=["legacy", "modern-crlf", "legacy-crlf", "own-first-row", "line-comment", "block-comment", "modern-controls"])
def test_leading_bom_preserves_directive_kind_and_physical_line(header, line, summary):
    result = build_membership.detect_build_excluded("go", header + "package p\n")
    assert result == build_membership.BuildExcluded(line=line, summary=summary)


@pytest.mark.parametrize("source", [
    "\ufeff\ufeff//go:build ignore\n\npackage p\n",
    " \ufeff//go:build ignore\n\npackage p\n",
    "\n\ufeff//go:build ignore\n\npackage p\n",
    "// copyright\n\ufeff// +build ignore\n\npackage p\n",
    "\ufeff/*\n//go:build ignore\n*/\npackage p\n",
    "\ufeff/* unclosed\n//go:build ignore\n\npackage p\n",
    "\ufeff/* docs */ //go:build ignore\n\npackage p\n",
    "\ufeff//go:build ignore || linux\n\npackage p\n",
    "\ufeff// +build ignore linux\n\npackage p\n",
    "\ufeffpackage p\n//go:build ignore\n",
    "\ufeffvar text = \"//go:build ignore\"\n\npackage p\n",
], ids=["double-bom", "space-before", "row-before", "interior", "block-lookalike", "unclosed-block", "not-whole-line", "complex-modern", "complex-legacy", "after-package", "string-lookalike"])
def test_no_nonleading_or_repeated_bom_normalization_or_fake_marker(source):
    assert build_membership.detect_build_excluded("go", source) is None


@pytest.mark.parametrize("header", [
    "\ufeff//go:build linux\n// +build ignore\n\n",
    "\ufeff// +build ignore\n//go:build linux\n\n",
], ids=["modern-first", "legacy-first"])
def test_modern_precedence_stays_unknown_with_bom(header):
    assert build_membership.detect_build_excluded("go", header + "package p\n") is None


@pytest.mark.parametrize("language", ["python", "rust", "javascript", "c"])
def test_bom_admission_is_go_only(language):
    assert build_membership.detect_build_excluded(language, "\ufeff//go:build ignore\n\npackage p\n") is None


@pytest.mark.parametrize("marker", ["//go:build ignore", "// +build ignore"], ids=["modern", "legacy"])
def test_existing_no_bom_directive_is_unchanged(marker):
    assert build_membership.detect_build_excluded("go", marker + "\n\npackage p\n") == build_membership.BuildExcluded(line=1, summary=marker)


def test_ordinary_environment_needs_no_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()
