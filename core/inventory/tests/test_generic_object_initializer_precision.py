"""Generic brace definitions must not borrow a construction expression head."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file

_PINS = ("ANALYSIS_GENERIC_INITIALIZER_EXPECTED_ROOT", "ANALYSIS_GENERIC_INITIALIZER_EXTRACTORS_SHA256")


@pytest.fixture(autouse=True)
def _original_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty generic-initializer diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _rows(source, via_record, tmp_path, monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    path = tmp_path / "sample.cs"
    path.write_text(source, encoding="utf-8")
    if via_record:
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None
        return [item for item in record["items"] if item["kind"] == "function"]
    return [item.to_dict() for item in extractors.GenericExtractor().extract(str(path), source)]


@pytest.mark.parametrize("via_record", [False, True])
@pytest.mark.parametrize("construction", [
    "var value = new Widget() { Size = 1 };",
    "Widget value = new Widget() { Size = 1 };",
    "var value=new Widget() { Size = 1 };",
    "return new Widget() { Size = 1 };",
])
def test_construction_is_not_a_definition_but_real_factory_remains(construction, via_record, tmp_path, monkeypatch):
    # The return variant and local variants are valid factory bodies; none
    # executes during extraction. This tests inventories, not a C# compiler.
    tail = "" if construction.startswith("return ") else "\nreturn value;"
    source = ("class Widget { public int Size; }\nclass C {\n"
              "public Widget Factory() {\n" + construction + tail + "\n}\n"
              "public void Real() {}\n}\n")
    rows = _rows(source, via_record, tmp_path, monkeypatch)
    assert [item["name"] for item in rows] == ["Factory", "Real"]
    assert rows[0]["line_start"] == 3
    assert "Widget" not in {item["name"] for item in rows}
    for item in rows:
        assert extractors.FunctionInfo.from_dict(item).to_dict() == item


@pytest.mark.parametrize("via_record", [False, True])
def test_allman_factory_and_constructor_are_preserved(via_record, tmp_path, monkeypatch):
    source = ("class Widget { public int Size; }\nclass C {\n"
              "public C() { }\npublic Widget Factory()\n{\n"
              "return new Widget() { Size=1 };\n}\n}\n")
    rows = _rows(source, via_record, tmp_path, monkeypatch)
    assert [(item["name"], item["line_start"]) for item in rows] == [("C", 3), ("Factory", 4)]


@pytest.mark.parametrize("type_name", ["renew", "returnable", "throwable", "awaitable", "yielding", "casework"])
@pytest.mark.parametrize("via_record", [False, True])
def test_complete_identifier_prefixes_are_not_reserved_tokens(type_name, via_record, tmp_path, monkeypatch):
    source = f"class {type_name} {{}}\nclass C {{\npublic {type_name} Real() {{ return null; }}\n}}\n"
    rows = _rows(source, via_record, tmp_path, monkeypatch)
    assert [(item["name"], item["line_start"]) for item in rows] == [("Real", 3)]


@pytest.mark.parametrize("line", [
    "new Widget() { Size=1 };", "return new Widget() { Size=1 };",
    "throw new Problem() { Code=1 };", "// new Widget() { Size=1 };",
    'string marker = "new Widget() { Size=1 }";',
])
def test_expression_heads_cannot_backtrack_into_keyword_suffix(line):
    rows = extractors.GenericExtractor().extract("sample.cs", line)
    assert rows == []


def test_new_member_modifier_and_plain_type_method_keep_existing_capture():
    source = "class C {\npublic new Widget Factory() { return null; }\npublic static int Number() { return 1; }\n}\n"
    rows = extractors.GenericExtractor().extract("sample.cs", source)
    assert [(item.name, item.line_start) for item in rows] == [("Factory", 2), ("Number", 3)]


@pytest.mark.parametrize("source, name", [
    ("fun ordinary() {}", "ordinary"), ("func ordinary() {}", "ordinary"),
    ("function new() {}", "new"), ("def returnable():", "returnable"),
    ("fn ordinary() {}", "ordinary"), ("sub ordinary() {}", "ordinary"),
])
def test_keyword_definition_pattern_is_unchanged(source, name):
    assert [item.name for item in extractors.GenericExtractor().extract("sample.inc", source)] == [name]



@pytest.mark.parametrize("type_name", [
    "@new", "@return", "@throw", "@case", "@await", "@yield", "await", "yield",
])
@pytest.mark.parametrize("via_record", [False, True])
def test_escaped_keyword_and_contextual_type_names_keep_real_methods(type_name, via_record, tmp_path, monkeypatch):
    source = f"class {type_name} {{}}\nclass C {{\npublic {type_name} Factory() {{ return null; }}\n}}\n"
    rows = _rows(source, via_record, tmp_path, monkeypatch)
    assert [(item["name"], item["line_start"]) for item in rows] == [("Factory", 3)]


@pytest.mark.parametrize("via_record", [False, True])
def test_escaped_type_can_be_constructed_without_becoming_a_function(via_record, tmp_path, monkeypatch):
    source = ("class @new { public int Size; }\nclass C {\n"
              "public @new Factory() {\nreturn new @new() { Size=1 };\n}\n}\n")
    rows = _rows(source, via_record, tmp_path, monkeypatch)
    assert [(item["name"], item["line_start"]) for item in rows] == [("Factory", 3)]



@pytest.mark.parametrize("suffix", [".inc", ".c", ".php", ".unknown"])
def test_non_csharp_lane_keeps_original_new_type_token(suffix):
    # C permits new as an identifier/type name. Generic fallback cannot
    # apply C# keyword policy to an unknown or explicitly non-C# file.
    source = "typedef int new;\nnew Factory(void) { return 1; }\n"
    rows = extractors.GenericExtractor().extract("sample" + suffix, source)
    assert [(item.name, item.line_start) for item in rows] == [("Factory", 2)]


@pytest.mark.parametrize("via_record", [False, True])
def test_uppercase_csharp_extension_uses_same_narrow_policy(via_record, tmp_path, monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    source = ("class Widget { public int Size; }\nclass C {\npublic Widget Factory() {\n"
              "return new Widget() { Size=1 };\n}\n}\n")
    path = tmp_path / "sample.CS"
    path.write_text(source, encoding="utf-8")
    if via_record:
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None
        rows = [item for item in record["items"] if item["kind"] == "function"]
    else:
        rows = [item.to_dict() for item in extractors.GenericExtractor().extract(str(path), source)]
    assert [(item["name"], item["line_start"]) for item in rows] == [("Factory", 3)]


def test_non_csharp_factory_dispatch_keeps_new_type_token(tmp_path, monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    source = "typedef int new;\nnew Factory(void) { return 1; }\n"
    path = tmp_path / "sample.inc"
    path.write_text(source, encoding="utf-8")
    rows = extractors.extract_functions(str(path), "inc", source)
    assert [(item.name, item.line_start) for item in rows] == [("Factory", 2)]
