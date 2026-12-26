"""Explicit C# fallback escaped method names remain raw physical observations."""
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


def _rows(source, mode, tmp_path, monkeypatch, suffix=".cs"):
    # Genuine existing fallback selection, restored by monkeypatch after each
    # test. This is not a fake parser or a claim that C# grammar is absent.
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    path = tmp_path / ("sample" + suffix)
    if mode == "builder":
        path.write_text(source, encoding="utf-8")
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None
        return [row for row in record["items"] if row["kind"] == "function"]
    if mode == "factory":
        return [row.to_dict() for row in extractors.extract_functions(str(path), "csharp", source)]
    return [row.to_dict() for row in extractors.GenericExtractor().extract(str(path), source)]


@pytest.mark.parametrize("mode", ["generic", "factory", "builder"])
@pytest.mark.parametrize("name", ["@class", "@return", "@if", "@while", "@ordinary"])
def test_escaped_method_declaration_retains_raw_name_and_physical_header(name, mode, tmp_path, monkeypatch):
    header = "    public int " + name + "(int x) { return x; }"
    source = "class C {\n" + header + "\n}\n"
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"]) for row in rows] == [(name, 2)]
    row = rows[0]
    assert row["line_end"] is None  # No invented complete body/byte-column proof.
    assert row.get("metadata") is None  # No invented class-qualified identity.
    assert "span_hash" not in row  # Original builder refuses unknown-end hashes.
    physical = source.encode().split(b"\n")[row["line_start"] - 1]
    assert physical == header.encode()
    assert row["signature"] is None


@pytest.mark.parametrize("mode", ["generic", "factory", "builder"])
def test_mixed_ordinary_and_escaped_source_order_preserves_legacy_rows(mode, tmp_path, monkeypatch):
    source = ("class C {\npublic void Before() {}\npublic void @class() {}\n"
              "public int @return(int x) { return x; }\npublic void After() {}\n}\n")
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"]) for row in rows] == [
        ("Before", 2), ("@class", 3), ("@return", 4), ("After", 5)]


@pytest.mark.parametrize("mode", ["generic", "factory", "builder"])
def test_allman_and_ordinary_comment_trivia_keep_escaped_header(mode, tmp_path, monkeypatch):
    source = ("class C {\npublic void /* type trivia */ @class() // header trivia\n"
              "/* brace trivia */\n{\n}\n}\n")
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"]) for row in rows] == [("@class", 2)]
    assert rows[0]["line_end"] is None


@pytest.mark.parametrize("noncode", [
    "// public void @ghost() {}",
    "/*\npublic void @ghost() {}\n*/",
    'string note = "public void @ghost() {}";',
    r'string note = "escaped \" public void @ghost() {}";',
])
def test_ordinary_comment_and_string_method_text_never_mints_new_escaped_item(noncode, tmp_path, monkeypatch):
    source = "class C {\n" + noncode + "\npublic void Ordinary() {}\n}\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [row["name"] for row in rows] == ["Ordinary"]


@pytest.mark.parametrize("context", [
    'string note = @"public void @ghost() {}";',
    'string note = $"public void @ghost() {{}}";',
    'string note = """\npublic void @ghost() {}\n""";',
    '#if false\npublic void @ghost() {}\n#endif',
    r'// Unicode identifier/delimiter admission is unknown: \u0041',
    r'// Unicode identifier admission is unknown: \U00000041',
])
def test_unsupported_lexical_context_declines_only_optional_escaped_capability(context, tmp_path, monkeypatch):
    source = "class C {\n" + context + "\npublic void Ordinary() {}\npublic void @Real() {}\n}\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [row["name"] for row in rows] == ["Ordinary"]
    # Missing @Real is an explicit unknown-subset limit, not source absence.


@pytest.mark.parametrize("head", [
    "public @C() {}", "class @C() {}", "record @R() {}",
    "new @Widget() { Size=1 };", "return new @Widget() { Size=1 };",
    "public void @@broken() {}", "public void @1broken() {}",
    "public int @expression() => 1;",
])
def test_constructor_construction_and_unsupported_name_heads_do_not_become_new_methods(head, tmp_path, monkeypatch):
    rows = _rows(head, "generic", tmp_path, monkeypatch)
    assert not any(row["name"].startswith("@") for row in rows)


@pytest.mark.parametrize("type_name", ["@new", "@return", "await", "yield"])
def test_escaped_and_contextual_return_types_keep_raw_method_name(type_name, tmp_path, monkeypatch):
    source = "class " + type_name + " {}\nclass C {\npublic " + type_name + " @class() { return null; }\n}\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"]) for row in rows] == [("@class", 3)]


def test_existing_object_initializer_guard_and_ordinary_constructor_are_unchanged(tmp_path, monkeypatch):
    source = ("class Widget { public int Size; }\nclass C {\npublic C() {}\n"
              "public Widget Factory() {\nreturn new Widget() { Size=1 };\n}\n"
              "public void @class() {}\n}\n")
    rows = _rows(source, "builder", tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"]) for row in rows] == [("C", 3), ("Factory", 4), ("@class", 7)]


@pytest.mark.parametrize("suffix", [".inc", ".c", ".php", ".unknown"])
def test_non_csharp_patterns_and_rows_do_not_gain_escaped_methods(suffix):
    source = "typedef int new;\nnew Factory(void) { return 1; }\npublic void @class() {}\n"
    rows = extractors.GenericExtractor().extract("sample" + suffix, source)
    assert [(row.name, row.line_start) for row in rows] == [("Factory", 2)]


def test_uppercase_csharp_suffix_uses_same_narrow_admission(tmp_path, monkeypatch):
    rows = _rows("class C {\npublic void @class() {}\n}\n", "factory", tmp_path, monkeypatch, suffix=".CS")
    assert [(row["name"], row["line_start"]) for row in rows] == [("@class", 2)]


def test_source_and_line_caps_preserve_existing_ordinary_rows(tmp_path, monkeypatch):
    source = "/*" + "x" * 65536 + "*/\npublic void Ordinary() {}\npublic void @class() {}\n"
    assert [row["name"] for row in _rows(source, "factory", tmp_path, monkeypatch)] == ["Ordinary"]
    source = "public void Ordinary() {}\n" + " " * 16385 + "public void @class() {}\n"
    assert [row["name"] for row in _rows(source, "factory", tmp_path, monkeypatch)] == ["Ordinary"]
