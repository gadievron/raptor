"""One ASCII-dollar Java regex-fallback declaration-name domain."""
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


def _rows(source, mode, tmp_path, monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    path = tmp_path / "sample.java"
    if mode == "builder":
        path.write_text(source, encoding="utf-8")
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None
        return [row for row in record["items"] if row["kind"] == "function"]
    if mode == "factory":
        return [row.to_dict() for row in extractors.extract_functions(str(path), "java", source)]
    return [row.to_dict() for row in extractors.JavaExtractor().extract(str(path), source)]


@pytest.mark.parametrize("mode", ["direct", "factory", "builder"])
@pytest.mark.parametrize("name", ["$work", "work$part", "$", "if$"])
def test_dollar_method_name_is_complete_raw_declaration_with_legacy_metadata(name, mode, tmp_path, monkeypatch):
    header = "    public int " + name + "(int value) { return value; }"
    source = "class C {\n" + header + "\n}\n"
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"]) for row in rows] == [(name, 2)]
    row = rows[0]
    assert row["line_end"] is None and row["signature"] is None
    assert row["metadata"]["return_type"] == "int"
    assert row["metadata"]["visibility"] == "public"
    assert [parameter[0] for parameter in row["metadata"]["parameters"]] == ["value"]
    assert "span_hash" not in row  # No fabricated body-end/byte-column proof.
    assert source.encode().split(b"\n")[row["line_start"] - 1] == header.encode()
    assert extractors.FunctionInfo.from_dict(row).to_dict() == row


def test_ordinary_unicode_word_names_and_dollar_names_keep_source_order(tmp_path, monkeypatch):
    source = "class C {\npublic int α() { return 1; }\npublic int $work() { return 2; }\npublic int café() { return 3; }\n}\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"]) for row in rows] == [("α", 2), ("$work", 3), ("café", 4)]


def test_same_physical_row_keeps_existing_method_and_new_complete_dollar_name(tmp_path, monkeypatch):
    source = "class C { public int $work() { return 1; } public int ordinary() { return 2; } }\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [row["name"] for row in rows] == ["$work", "ordinary"]
    assert all(row["line_start"] == 1 for row in rows)


@pytest.mark.parametrize("text", [
    "// public int $ghost() { return 1; }",
    "/*\npublic int $ghost() { return 1; }\n*/",
    'String note = "public int $ghost() { return 1; }";',
    'String note = """\npublic int $ghost() { return 1; }\n""";',
])
def test_noncode_dollar_headers_do_not_gain_authority(text, tmp_path, monkeypatch):
    source = "class C {\n" + text + "\npublic int ordinary() { return 2; }\n}\n"
    assert [row["name"] for row in _rows(source, "factory", tmp_path, monkeypatch)] == ["ordinary"]


@pytest.mark.parametrize("name", ["1$work", "work$α", "α$work", "$worḱ", "work$\u200cpart"])
def test_partial_or_outside_ascii_name_domain_never_becomes_shorter_alias(name, tmp_path, monkeypatch):
    source = "class C {\npublic int " + name + "() { return 1; }\n}\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert not any("$" in row["name"] for row in rows)


@pytest.mark.parametrize("spacing", ["\u00a0", "\v"])
def test_new_header_does_not_borrow_python_non_java_whitespace(spacing, tmp_path, monkeypatch):
    source = "class C {\npublic int $work" + spacing + "() { return 1; }\n}\n"
    assert not any("$" in row["name"] for row in _rows(source, "factory", tmp_path, monkeypatch))


@pytest.mark.parametrize("head", [
    "public $Worker() {}", "Object value = new $Worker() {};",
    "return new $Worker() {};", "throw new $Problem() {};",
])
def test_constructor_and_expression_heads_keep_existing_type_refusals(head, tmp_path, monkeypatch):
    assert not any("$" in row["name"] for row in _rows(head, "factory", tmp_path, monkeypatch))


def test_unverified_java_unicode_source_keeps_legacy_names_but_no_new_dollar_match(tmp_path, monkeypatch):
    source = r"// raw\u000a unknown preprocessing" + "\nclass C {\npublic int ordinary() { return 1; }\npublic int $work() { return 2; }\n}\n"
    assert [row["name"] for row in _rows(source, "factory", tmp_path, monkeypatch)] == ["ordinary"]


def test_long_name_and_line_decline_new_domain_without_raising_caps(tmp_path, monkeypatch):
    name = "$" + "x" * 128
    source = "class C {\npublic int " + name + "() { return 1; }\npublic int ordinary() { return 2; }\n}\n"
    assert [row["name"] for row in _rows(source, "factory", tmp_path, monkeypatch)] == ["ordinary"]
    source = "class C {\n" + " " * 16385 + "public int $work() { return 1; }\npublic int ordinary() { return 2; }\n}\n"
    assert [row["name"] for row in _rows(source, "factory", tmp_path, monkeypatch)] == ["ordinary"]


def test_raw_dollar_names_do_not_change_non_java_fallback_patterns():
    source = "public int $work() { return 1; }\npublic int ordinary() { return 2; }\n"
    assert [row.name for row in extractors.GenericExtractor().extract("sample.inc", source)] == ["ordinary"]


@pytest.mark.parametrize("mode", ["direct", "factory", "builder"])
@pytest.mark.parametrize("head", [
    "public record $Pair(int value) {}",
    "    public $Worker() {}",
    "    private $Worker() {}",
    "    protected $Worker() {}",
    "    $Worker() {}",
])
def test_record_and_indented_constructor_are_not_dollar_methods(head, mode, tmp_path, monkeypatch):
    source = "class C {\n" + head + "\npublic int $actual() { return 1; }\npublic int ordinary() { return 2; }\n}\n"
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"]) for row in rows] == [("$actual", 3), ("ordinary", 4)]
    assert rows[0]["metadata"]["return_type"] == "int"
