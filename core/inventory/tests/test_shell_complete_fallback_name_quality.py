"""Shell fallback retains whole supported Bash function-name tokens."""
import pytest

from core.inventory.builder import _process_single_file
from core.inventory.extractors import ShellExtractor, extract_functions


@pytest.mark.parametrize("declaration", [
    "function ns::real() {", "function ns::real {", "ns::real() {",
    "function lib::sub::real() {", "lib::sub::real() {",
])
def test_original_fallback_keeps_complete_name_and_source_span(declaration):
    name = declaration.removeprefix("function ").split("(", 1)[0].split(" ", 1)[0]
    source = declaration + "\n    :\n}\n"
    for items in (ShellExtractor().extract("sample.sh", source),
                  extract_functions("sample.sh", "shell", source)):
        assert [(item.name, item.line_start, item.line_end, item.signature) for item in items] == [
            (name, 1, 3, name + "()")]


def test_namespace_siblings_and_real_prefix_neighbor_are_not_seen_collapsed():
    source = ("function ns::real() {\n    :\n}\n"
              "function ns::other() {\n    :\n}\n"
              "function ns() {\n    :\n}\n")
    items = ShellExtractor().extract("sample.sh", source)
    assert [(item.name, item.line_start, item.line_end) for item in items] == [
        ("ns::real", 1, 3), ("ns::other", 4, 6), ("ns", 7, 9)]


@pytest.mark.parametrize("declaration", [
    "function ns:real() {", "function ns:::real() {", "function ns::() {",
    "function ns::1real() {", "function ns/real() {", "function ns@real() {",
])
def test_unsupported_continuations_do_not_fabricate_prefix_function(declaration):
    # These are unsupported by the narrow fallback. No shell validity or
    # absence-of-code claim is inferred from returning no function unit.
    source = declaration + "\n    :\n}\n"
    assert ShellExtractor().extract("sample.sh", source) == []


@pytest.mark.parametrize("name", ["real", "_real", "real-name", "real.name", "real2"])
@pytest.mark.parametrize("form", ["function {name}() {{", "{name}() {{"])
def test_ordinary_existing_name_forms_keep_identity(name, form):
    source = form.format(name=name) + "\n    :\n}\n"
    assert [(item.name, item.line_start, item.line_end)
            for item in ShellExtractor().extract("sample.sh", source)] == [(name, 1, 3)]


def test_original_builder_keeps_both_real_reviewable_names_and_spans(tmp_path):
    source = "function ns::real() {\n    :\n}\nfunction ns::other() {\n    :\n}\n"
    path = tmp_path / "sample.sh"
    path.write_text(source, encoding="utf-8")
    record = _process_single_file(path, tmp_path, [], skip_generated=False)
    assert record is not None and record["language"] == "shell"
    functions = [item for item in record["items"] if item.get("kind") == "function"]
    assert [(item["name"], item["line_start"], item["line_end"]) for item in functions] == [
        ("ns::real", 1, 3), ("ns::other", 4, 6)]
    assert all(isinstance(item.get("span_hash"), str) and item["span_hash"] for item in functions)
    assert path.read_text(encoding="utf-8") == source


def test_comment_and_unrelated_ordinary_definition_remain_unchanged():
    source = "# function ns::comment() {\nfunction real() {\n    :\n}\n"
    assert [(item.name, item.line_start) for item in ShellExtractor().extract("sample.sh", source)] == [("real", 2)]


@pytest.mark.parametrize("unsupported", [
    "function ns::real{() {",
    "function ns::real\u00a0suffix() {",
    "function ns::real\u00a0() {",
])
def test_unsupported_word_continuation_does_not_seen_suppress_real_name(unsupported):
    source = unsupported + "\n    :\n}\nfunction ns::real() {\n    :\n}\n"
    for items in (ShellExtractor().extract("sample.sh", source),
                  extract_functions("sample.sh", "shell", source)):
        assert [(item.name, item.line_start, item.line_end) for item in items] == [("ns::real", 4, 6)]


@pytest.mark.parametrize("unsupported", [
    "function ns::real{() {", "function ns::real\u00a0suffix() {",
    "ns::real\u00a0() {",
])
def test_original_builder_keeps_genuine_later_body_after_unsupported_word(tmp_path, unsupported):
    source = unsupported + "\n    :\n}\nfunction ns::real() {\n    :\n}\n"
    path = tmp_path / "sample.sh"
    raw = source.encode("utf-8")
    path.write_bytes(raw)
    record = _process_single_file(path, tmp_path, [], skip_generated=False)
    assert record is not None and record["language"] == "shell"
    functions = [item for item in record["items"] if item.get("kind") == "function"]
    assert [(item["name"], item["line_start"], item["line_end"]) for item in functions] == [("ns::real", 4, 6)]
    assert path.read_bytes() == raw


@pytest.mark.parametrize("separator", [" ", "\t", "  "])
def test_actual_horizontal_shell_separator_before_body_remains_supported(separator):
    source = "function ns::real" + separator + "{\n    :\n}\n"
    assert [(item.name, item.line_start, item.line_end)
            for item in ShellExtractor().extract("sample.sh", source)] == [("ns::real", 1, 3)]


@pytest.mark.parametrize("unsupported", [
    "ns::real\u00a0() {", "\u00a0ns::real() {", "function\u00a0ns::real() {",
])
def test_non_shell_unicode_separator_does_not_create_partial_posix_or_keyword_name(unsupported):
    source = unsupported + "\n    :\n}\nfunction ns::real() {\n    :\n}\n"
    for items in (ShellExtractor().extract("sample.sh", source),
                  extract_functions("sample.sh", "shell", source)):
        assert [(item.name, item.line_start, item.line_end) for item in items] == [("ns::real", 4, 6)]


@pytest.mark.parametrize("signature", ["function ns::real", "ns::real()"])
def test_original_newline_body_opener_form_is_preserved(signature):
    source = signature + "\n{\n    :\n}\n"
    assert [(item.name, item.line_start, item.line_end)
            for item in ShellExtractor().extract("sample.sh", source)] == [("ns::real", 1, 4)]
