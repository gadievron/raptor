"""A data declaration named main is not a JVM main-method hint."""
from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import extractors, library_detection as library
from core.inventory.extractors import CodeItem, FunctionInfo


def _check_origin():
    root = Path(__file__).resolve().parents[3]
    for module, relative in (
        (library, "core/inventory/library_detection.py"),
        (extractors, "core/inventory/extractors.py"),
    ):
        assert Path(module.__file__).resolve() == root / relative
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_LIBRARY_MAIN_KIND_ROOT", "ANALYSIS_LIBRARY_MAIN_KIND_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial library-main-kind diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(Path(library.__file__).read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source(monkeypatch):
    _check_origin()
    monkeypatch.delenv("RAPTOR_TARGET_KIND", raising=False)


def _observations(tmp_path, source, items):
    # Real public producer-schema objects, not a fake parser. No Java/native
    # extraction is performed by this regression; the Java source is inert.
    # Native Java field -> global shape is separately source-traced only.
    (tmp_path / "pom.xml").write_text(
        "<project><modelVersion>4.0.0</modelVersion><groupId>sample</groupId>"
        "<artifactId>library</artifactId><version>1</version><packaging>jar</packaging></project>",
        encoding="utf-8",
    )
    (tmp_path / "Library.java").write_text(source, encoding="utf-8")
    info = [{"path": "Library.java", "language": "java", "items": items,
             "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest()}]
    before = copy.deepcopy(info)
    kind, reason = library.detect_target_kind(str(tmp_path), info)
    mode = library.resolve_library_mode("auto", str(tmp_path), info)
    assert info == before
    return kind, reason, mode


def test_global_named_main_is_not_a_java_main_method(tmp_path):
    source = ("public class Library {\n"
              "  static final String main = \"label\";\n"
              "  public int api() { return 1; }\n}\n")
    item = CodeItem(name="main", kind="global", line_start=2, line_end=2).to_dict()
    api = FunctionInfo(name="api", line_start=3, line_end=3).to_dict()
    kind, reason, mode = _observations(tmp_path, source, [item, api])
    assert kind == "library"
    assert "no main()" in reason
    assert (mode["enabled"], mode["source"], mode["kind"]) == (True, "auto", "library")


def test_class_named_main_is_not_a_main_method(tmp_path):
    source = "class main {\n  public int api() { return 1; }\n}\n"
    item = CodeItem(name="main", kind="class", line_start=1, line_end=3).to_dict()
    api = FunctionInfo(name="api", line_start=2, line_end=2).to_dict()
    kind, reason, mode = _observations(tmp_path, source, [item, api])
    assert kind == "library" and "no main()" in reason
    assert mode["enabled"] is True and mode["kind"] == "library"


def test_function_main_retains_application_hint(tmp_path):
    source = "class Library {\n  public static void main(String[] args) {}\n}\n"
    item = FunctionInfo(name="main", line_start=2, line_end=2).to_dict()
    kind, reason, mode = _observations(tmp_path, source, [item])
    assert kind == "application" and "with main()" in reason
    assert mode["enabled"] is False and mode["kind"] == "application"


@pytest.mark.parametrize("item", [
    {"name": "main", "kind": "method"},
    {"name": "main"},
    {"name": "main", "kind": "unknown"},
], ids=["legacy-method", "legacy-kindless", "legacy-unknown-kind"])
def test_legacy_nonnegative_main_hints_keep_the_existing_policy(tmp_path, item):
    source = "class Library { public static void main(String[] args) {} }\n"
    kind, reason, mode = _observations(tmp_path, source, [item])
    assert kind == "application" and "with main()" in reason
    assert mode["enabled"] is False and mode["kind"] == "application"


def test_ordinary_environment_needs_no_diagnostic_pins(monkeypatch):
    monkeypatch.delenv("ANALYSIS_LIBRARY_MAIN_KIND_ROOT", raising=False)
    monkeypatch.delenv("ANALYSIS_LIBRARY_MAIN_KIND_SHA256", raising=False)
    _check_origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(("ANALYSIS_LIBRARY_MAIN_KIND_ROOT", "ANALYSIS_LIBRARY_MAIN_KIND_SHA256"), pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial library-main-kind"):
        _check_origin()
