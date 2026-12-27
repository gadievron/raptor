"""Direct Java interface members carry their implicit public access metadata."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import extractors
from core.inventory.builder import build_inventory


@pytest.fixture(autouse=True)
def _original_module_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_JAVA_INTERFACE_VISIBILITY_ROOT", "ANALYSIS_JAVA_INTERFACE_VISIBILITY_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial interface-visibility diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _rows(tmp_path, source, api):
    if api == "native":
        return [row.to_dict() for row in extractors.TreeSitterExtractor("java").extract("Entry.java", source)]
    if api == "factory":
        cache = {}
        rows = extractors.extract_items("Entry.java", "java", source, _tree_cache=cache)
        assert "tree" in cache and not cache["tree"].root_node.has_error
        return [row.to_dict() for row in rows if row.kind == "function"]
    target = tmp_path / "target"
    target.mkdir()
    path = target / "Entry.java"
    raw = source.encode("utf-8")
    path.write_bytes(raw)
    inventory = build_inventory(
        str(target), str(tmp_path / "inventory"), extensions={".java"},
        parallel=False, skip_generated=False, allow_unreachable=True,
        treat_exports_as_entries=False, exclude_patterns=[],
    )
    file, = inventory["files"]
    assert file["path"] == "Entry.java"
    assert file["sha256"] == hashlib.sha256(raw).hexdigest()
    assert path.read_bytes() == raw
    return [row for row in file["items"] if row["kind"] == "function"]


@pytest.mark.parametrize("source,name,line,owner,visibility", [
    ('interface Entry {\n default String run() { return "x"; }\n}\n', "run", 2, "Entry", "public"),
    ('interface Entry {\n static String version() { return "1"; }\n}\n', "version", 2, "Entry", "public static"),
    ('interface Entry {\n String read();\n}\n', "read", 2, "Entry", "public"),
    ('interface Entry {\n private String hidden() { return "z"; }\n}\n', "hidden", 2, "Entry", "private"),
    ('interface Entry {\n private static String hidden() { return "z"; }\n}\n', "hidden", 2, "Entry", "private static"),
    ('interface Entry {\n public default String run() { return "x"; }\n}\n', "run", 2, "Entry", "public"),
    ('interface Entry {\n class Nested {\n  String local() { return "n"; }\n }\n}\n', "local", 3, "Nested", None),
    ('class Outer {\n interface Entry {\n  default String run() { return "x"; }\n }\n}\n', "run", 3, "Entry", "public"),
])
@pytest.mark.parametrize("api", ["native", "factory", "builder"])
def test_only_direct_interface_method_uses_implicit_access(tmp_path, source, name, line, owner, visibility, api):
    assert name + "(" in source.split("\n")[line - 1]
    row, = [item for item in _rows(tmp_path, source, api) if item["name"] == name]
    assert row["line_start"] == row["line_end"] == line
    assert row["metadata"]["class_name"] == owner
    assert row["metadata"]["visibility"] == visibility


@pytest.mark.parametrize("source,name,owner", [
    ('class Entry {\n String run() { return "x"; }\n}\n', "run", "Entry"),
    ('record Entry() {\n String run() { return "x"; }\n}\n', "run", "Entry"),
    ('enum Entry { FIRST;\n String run() { return "x"; }\n}\n', "run", "Entry"),
    ('class Entry {\n Entry() {}\n}\n', "Entry", "Entry"),
    ('interface Entry {\n Object value = new Object() { String local() { return "x"; } };\n}\n', "local", None),
])
@pytest.mark.parametrize("api", ["native", "factory", "builder"])
def test_other_java_owners_keep_legacy_access(tmp_path, source, name, owner, api):
    row, = [item for item in _rows(tmp_path, source, api) if item["name"] == name]
    assert row["line_start"] == row["line_end"] == 2
    assert row["metadata"]["class_name"] == owner
    assert row["metadata"]["visibility"] is None


def test_raw_unicode_unverified_view_does_not_promote_legacy_visibility():
    # Java preprocessing changes the lexical owner; this feature does not
    # repair old raw owner metadata or interpret the escape. Retain access unknown.
    source = ('interface Entry {\n // ' + chr(92) + 'u000a } class Nested {\n'
              ' String run() { return "x"; }\n}\n')
    rows = extractors.TreeSitterExtractor("java").extract("Entry.java", source)
    row, = [item for item in rows if item.name == "run"]
    assert row.line_start == 3 and row.metadata.visibility is None


def test_same_native_extractor_resets_source_verification_on_reentry():
    native = extractors.TreeSitterExtractor("java")
    clean = 'interface Entry {\n default String run() { return "x"; }\n}\n'
    first, = native.extract("Entry.java", clean)
    assert first.metadata.visibility == "public"
    unverified = clean + '// ' + chr(92) + 'u000a\n'
    second, = native.extract("Entry.java", unverified)
    assert second.metadata.visibility is None
    third, = native.extract("Entry.java", clean)
    assert third.metadata.visibility == "public"


def test_oversized_source_view_retains_original_implicit_access_unknown():
    source = '// ' + 'x' * (64 * 1024) + '\ninterface Entry {\n default String run() { return "x"; }\n}\n'
    row, = extractors.TreeSitterExtractor("java").extract("Entry.java", source)
    assert row.line_start == 3 and row.metadata.visibility is None
