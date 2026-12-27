"""Leading POD examples must not claim real Perl definition identities."""
import pytest

from core.inventory.builder import _process_single_file
from core.inventory.extractors import PerlExtractor, extract_functions


@pytest.mark.parametrize("prefix,line", [("", 4), ("#!/usr/bin/perl\n", 5),
                                         ("# comment\n\n", 6)])
def test_leading_pod_does_not_seen_suppress_real_definition(prefix, line):
    source = prefix + "=pod\nsub real { example(); }\n=cut\nsub real {\n    actual();\n}\n"
    direct = PerlExtractor().extract("sample.pl", source)
    public = extract_functions("sample.pl", "perl", source)
    for items in (direct, public):
        assert [(item.name, item.line_start, item.line_end, item.signature)
                for item in items] == [("real", line, line + 2, "sub real")]


def test_real_builder_carries_actual_body_span_as_reviewable_function(tmp_path):
    source = "=pod\nsub real { example(); }\n=cut\nsub real {\n    actual();\n}\n"
    path = tmp_path / "sample.pl"
    path.write_text(source, encoding="utf-8")
    record = _process_single_file(path, tmp_path, [], skip_generated=False)
    assert record is not None and record["language"] == "perl"
    functions = [item for item in record["items"] if item.get("kind") == "function"]
    assert [(item["name"], item["line_start"], item["line_end"])
            for item in functions] == [("real", 4, 6)]
    assert isinstance(functions[0].get("span_hash"), str) and functions[0]["span_hash"]
    # Published staleness contract: SHA-256[:12] of literal LF-joined
    # raw inclusive span, without a trailing line terminator.
    assert functions[0]["span_hash"] == "148b84ba8d19"
    assert functions[0]["span_hash"] != "6c111da26023"  # documentation example
    assert path.read_text(encoding="utf-8") == source


def test_repeated_leading_pod_blocks_remain_documentation():
    source = "=pod\nsub fake {}\n=cut\n\n=pod\nsub real {}\n=cut\nsub real {}\n"
    assert [(item.name, item.line_start) for item in PerlExtractor().extract("sample.pl", source)] == [("real", 8)]


def test_unterminated_proven_leading_pod_is_not_executable_source():
    source = "# preamble\n=pod\nsub example {}\nsub other {}\n"
    assert PerlExtractor().extract("sample.pl", source) == []


@pytest.mark.parametrize("source,line", [
    ("my $text = <<'DOC';\n=pod\nDOC\nsub real {}\n", 4),
    ('my $text = "\n=pod\n";\nsub real {}\n', 4),
    ("q{\n=pod\n};\nsub real {}\n", 4),
    ("use strict;\n=pod\n=cut\nsub real {}\n", 4),
])
def test_pod_like_text_after_code_does_not_hide_later_actual_definition(source, line):
    assert [(item.name, item.line_start) for item in PerlExtractor().extract("sample.pl", source)] == [("real", line)]


@pytest.mark.parametrize("source,expected", [
    (" =pod\nsub real {}\n", [("real", 2)]),
    ("=podcast\nsub real {}\n", []),
    ("=cut\nsub real {}\n", [("real", 2)]),
])
def test_only_column_one_pod_commands_activate_doc_guard(source, expected):
    assert [(item.name, item.line_start) for item in PerlExtractor().extract("sample.pl", source)] == expected


@pytest.mark.parametrize("declaration,name", [
    ("sub real {}", "real"),
    ("sub Tool::real {}", "Tool::real"),
    ("sub real($value) {}", "real"),
    ("sub real :lvalue {}", "real"),
])
def test_supported_declaration_shapes_and_physical_line_numbers_survive(declaration, name):
    source = "=pod\nsub " + name + " {}\n=cut\n" + declaration + "\n"
    items = PerlExtractor().extract("sample.pl", source)
    assert [(item.name, item.line_start, item.line_end) for item in items] == [(name, 4, 4)]


def test_prototype_does_not_claim_later_body_name():
    source = "=pod\nsub real {}\n=cut\nsub real;\nsub real {}\n"
    assert [(item.name, item.line_start) for item in PerlExtractor().extract("sample.pl", source)] == [("real", 5)]


@pytest.mark.parametrize("opening,closing", [("\n", "\r\n"), ("\r\n", "\n"),
                                           ("\r\n", "\r\n"), ("\n", "\n")])
def test_directives_accept_terminal_cr_without_changing_definition_spans(opening, closing):
    source = "=pod" + opening + "Documentation only.\n=cut" + closing + "sub real {\n actual();\n}\n"
    for items in (PerlExtractor().extract("sample.pl", source),
                  extract_functions("sample.pl", "perl", source)):
        assert [(item.name, item.line_start, item.line_end) for item in items] == [("real", 4, 6)]


@pytest.mark.parametrize("opening,closing", [("\n", "\r\n"), ("\r\n", "\n")])
def test_mixed_eol_repeated_docs_builder_keeps_real_body_and_raw_bytes(tmp_path, opening, closing):
    source = ("=pod" + opening + "sub real { example(); }\n=cut" + closing
              + "\n=pod" + closing + "Documentation only.\n=cut" + opening
              + "sub real {\n actual();\n}\n")
    path = tmp_path / "sample.pl"
    raw = source.encode("utf-8")
    path.write_bytes(raw)
    record = _process_single_file(path, tmp_path, [], skip_generated=False)
    assert record is not None and record["language"] == "perl"
    functions = [item for item in record["items"] if item.get("kind") == "function"]
    assert [(item["name"], item["line_start"], item["line_end"])
            for item in functions] == [("real", 8, 10)]
    assert isinstance(functions[0].get("span_hash"), str) and functions[0]["span_hash"]
    assert functions[0]["span_hash"] == "412fe9a63318"
    assert functions[0]["span_hash"] != "6c111da26023"  # documentation example
    assert path.read_bytes() == raw
