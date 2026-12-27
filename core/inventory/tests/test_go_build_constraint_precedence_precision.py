"""A modern Go build constraint controls over the legacy compatibility line."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import build_membership

_PINS = ("ANALYSIS_GO_BUILD_PRECEDENCE_ROOT", "ANALYSIS_GO_BUILD_PRECEDENCE_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(build_membership.__file__).resolve()
    assert actual == root / "core/inventory/build_membership.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial Go build precedence diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source():
    _origin()


@pytest.mark.parametrize("header", [
    "//go:build linux || !linux\n// +build ignore\n",
    "// +build ignore\n//go:build linux || !linux\n",
], ids=["modern-before-legacy", "legacy-before-modern"])
def test_modern_tautology_cannot_borrow_legacy_ignore(header):
    # The actual Go build reader chooses the modern expression, so this
    # tautology never excludes the translation unit for any tag assignment.
    source = header + "\npackage main\nfunc live() {}\n"
    assert build_membership.detect_build_excluded("go", source) is None


@pytest.mark.parametrize("header", [
    "//go:build linux\n// +build ignore\n",
    "// +build ignore\n//go:build linux\n",
], ids=["modern-before-legacy", "legacy-before-modern"])
def test_non_ignore_modern_expression_keeps_existing_unknown_policy(header):
    # No platform expression evaluator is introduced: the existing API only
    # recognizes exactly ignore, and all other modern expressions stay None.
    assert build_membership.detect_build_excluded(
        "go", header + "\npackage main\nfunc live() {}\n") is None


def test_exact_modern_ignore_retains_its_own_display_line():
    source = "// +build linux\n//go:build ignore\n\npackage main\n"
    result = build_membership.detect_build_excluded("go", source)
    assert isinstance(result, build_membership.BuildExcluded)
    assert (result.line, result.summary) == (2, "//go:build ignore")


def test_legacy_ignore_alone_retains_its_own_display_line():
    source = "// copyright\n// +build ignore\n\npackage main\n"
    result = build_membership.detect_build_excluded("go", source)
    assert isinstance(result, build_membership.BuildExcluded)
    assert (result.line, result.summary) == (2, "// +build ignore")


def test_documented_modern_lookalike_does_not_override_real_legacy():
    source = "/*\n//go:build linux || !linux\n*/\n// +build ignore\n\npackage main\n"
    result = build_membership.detect_build_excluded("go", source)
    assert isinstance(result, build_membership.BuildExcluded)
    assert (result.line, result.summary) == (4, "// +build ignore")


def test_modern_comment_after_package_is_not_a_header_override():
    source = "// +build ignore\n\npackage main\n//go:build linux || !linux\n"
    result = build_membership.detect_build_excluded("go", source)
    assert isinstance(result, build_membership.BuildExcluded)
    assert (result.line, result.summary) == (1, "// +build ignore")


def test_ordinary_environment_needs_no_optional_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_optional_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial Go build precedence"):
        _origin()
