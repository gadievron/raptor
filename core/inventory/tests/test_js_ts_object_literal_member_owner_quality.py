"""Existing object-literal units must not borrow a lexical class owner."""
from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


@pytest.fixture(autouse=True)
def _original_source():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_OBJECT_OWNER_ROOT", "ANALYSIS_OBJECT_OWNER_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial object-owner diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _rows(tmp_path, language, suffix, source, api):
    if api in ("native", "factory"):
        cache = {}
        if api == "native":
            items = extractors.TreeSitterExtractor(language).extract(
                "Sample" + suffix, source, _tree_cache=cache)
        else:
            items = extractors.extract_items("Sample" + suffix, language, source, _tree_cache=cache)
        assert "tree" in cache and not cache["tree"].root_node.has_error, "original retained grammar required"
        rows = [item.to_dict() for item in items if item.kind == "function"]
        for row in rows:
            assert extractors.FunctionInfo.from_dict(copy.deepcopy(row)).to_dict() == row
        return rows
    path = tmp_path / ("Sample" + suffix)
    raw = source.encode("utf-8")
    path.write_bytes(raw)
    record = _process_single_file(path, tmp_path, [], skip_generated=False)
    assert record is not None and record["language"] == language
    assert record["sha256"] == hashlib.sha256(raw).hexdigest()
    assert path.read_bytes() == raw
    return [row for row in record["items"] if row["kind"] == "function"]


def _unit(rows, name, line, owner):
    row, = [item for item in rows if item["name"] == name and item["line_start"] == line]
    assert row["metadata"]["class_name"] == owner
    assert isinstance(row["line_end"], int) and row["line_end"] >= line
    return row


@pytest.mark.parametrize("language,suffix", [("javascript", ".js"), ("typescript", ".ts")])
@pytest.mark.parametrize("api", ["native", "factory", "builder"])
def test_object_method_keeps_unit_without_borrowed_class(tmp_path, language, suffix, api):
    source = ('class C {\n config = {\n  run() { return 1; }\n };\n'
              ' direct() { return 2; }\n}\n')
    assert "run()" in source.split("\n")[2] and "direct()" in source.split("\n")[4]
    rows = _rows(tmp_path, language, suffix, source, api)
    run = _unit(rows, "run", 3, None)
    direct = _unit(rows, "direct", 5, "C")
    assert run["line_end"] == 3 and direct["line_end"] == 5
    assert run["metadata"]["class_attributes"] == []
    assert run["metadata"]["visibility"] == direct["metadata"]["visibility"] == "public"
    assert {row["name"] for row in rows} == {"run", "direct"}


@pytest.mark.parametrize("language,suffix", [("javascript", ".js"), ("typescript", ".ts")])
@pytest.mark.parametrize("api", ["native", "factory", "builder"])
def test_named_class_inside_object_method_restores_own_owner(tmp_path, language, suffix, api):
    source = ('class C {\n config = {\n  make() {\n   class Nested {\n'
              '    own() { return 1; }\n   }\n   return new Nested();\n  }\n };\n'
              ' direct() { return 2; }\n}\n')
    rows = _rows(tmp_path, language, suffix, source, api)
    _unit(rows, "make", 3, None)
    own = _unit(rows, "own", 5, "Nested")
    _unit(rows, "direct", 10, "C")
    assert own["metadata"]["class_attributes"] == []
    assert {row["name"] for row in rows} == {"make", "own", "direct"}


@pytest.mark.parametrize("language,suffix", [("javascript", ".js"), ("typescript", ".ts")])
@pytest.mark.parametrize("api", ["native", "factory", "builder"])
def test_top_level_object_remains_without_class_owner(tmp_path, language, suffix, api):
    source = 'const config = {\n run() { return 1; }\n};\n'
    row = _unit(_rows(tmp_path, language, suffix, source, api), "run", 2, None)
    assert row["metadata"]["class_attributes"] == [] and row["line_end"] == 2


@pytest.mark.parametrize("api", ["native", "factory", "builder"])
def test_supported_typescript_direct_field_arrow_keeps_class_owner(tmp_path, api):
    source = ('class C {\n config = {\n  run() { return 1; }\n };\n'
              ' handler = () => { return 3; };\n direct() { return 2; }\n}\n')
    rows = _rows(tmp_path, "typescript", ".ts", source, api)
    _unit(rows, "run", 3, None)
    _unit(rows, "handler", 5, "C")
    _unit(rows, "direct", 6, "C")
    assert {row["name"] for row in rows} == {"run", "handler", "direct"}


@pytest.mark.parametrize("language,suffix", [("javascript", ".js"), ("typescript", ".ts")])
@pytest.mark.parametrize("api", ["native", "factory", "builder"])
def test_existing_named_unit_inside_object_arrow_does_not_borrow_class(tmp_path, language, suffix, api):
    source = ('class C {\n config = {\n  callback: () => {\n'
              '   function helper() { return 1; }\n   return helper;\n  }\n };\n'
              ' direct() { return 2; }\n}\n')
    rows = _rows(tmp_path, language, suffix, source, api)
    _unit(rows, "helper", 4, None)
    _unit(rows, "direct", 8, "C")
    # The unsupported anonymous pair arrow is not given a new declaration name.
    assert {row["name"] for row in rows} == {"helper", "direct"}


@pytest.mark.parametrize("api", ["native", "factory", "builder"])
def test_object_member_does_not_receive_outer_typescript_stereotypes(tmp_path, api):
    source = ('function Controller(constructor: Function) {}\n@Controller\nclass C {\n config = {\n  run() { return 1; }\n };\n'
              ' direct() { return 2; }\n}\n')
    rows = _rows(tmp_path, "typescript", ".ts", source, api)
    run = _unit(rows, "run", 5, None)
    _unit(rows, "direct", 7, "C")
    assert run["metadata"]["class_attributes"] == []
    # Only the negative no-borrow fact is claimed; decorator collection and
    # framework entry semantics are not broadened or assumed by this test.
