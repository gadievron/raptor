"""Direct Perl extraction admits closed body-backed lexical sub declarations."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import extractors


@pytest.fixture(autouse=True)
def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = (os.environ.get("ANALYSIS_PERL_LEXICAL_SUB_ROOT"),
            os.environ.get("ANALYSIS_PERL_LEXICAL_SUB_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial Perl lexical sub diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _rows(source):
    return extractors.PerlExtractor().extract("sample.pl", source)


def test_original_direct_api_keeps_my_subroutine_body():
    source = "use v5.26;\nmy sub helper {\n return 1;\n}\n"
    items = _rows(source)
    assert [(item.name, item.line_start, item.line_end, item.signature) for item in items] == [
        ("helper", 2, 4, "sub helper")], "body-backed lexical subroutine omitted"
    assert items[0].metadata is None


@pytest.mark.parametrize("modifier", ["my", "state"])
def test_private_declaration_spellings_keep_physical_span_without_binding_claim(modifier):
    source = "use v5.26;\n " + modifier + " sub helper {\n return 1;\n}\n"
    items = _rows(source)
    assert [(item.name, item.line_start, item.line_end, item.signature) for item in items] == [
        ("helper", 2, 4, "sub helper")]
    assert items[0].metadata is None


def test_nested_and_same_spelling_lexical_bodies_are_distinct_physical_units():
    source = ("sub outer {\n my sub helper {\n  return 1;\n }\n}\n"
              "state sub helper {\n return 2;\n}\n")
    assert [(item.name, item.line_start, item.line_end) for item in _rows(source)] == [
        ("outer", 1, 5), ("helper", 2, 4), ("helper", 6, 8)]


@pytest.mark.parametrize("header", ["my sub helper;", "state sub helper;",
                                     "my sub helper($);", "state sub helper() ;"])
def test_bodyless_lexical_declaration_cannot_borrow_next_plain_body(header):
    source = header + "\nsub actual {\n return 1;\n}\n"
    assert [(item.name, item.line_start, item.line_end) for item in _rows(source)] == [
        ("actual", 2, 4)]


@pytest.mark.parametrize("header", ["my sub P::helper {", "state sub 9helper {",
                                     "my sub helper($) {", "my sub helper :lvalue {",
                                     "our sub helper {", "my $helper = sub {"])
def test_outside_closed_lexical_header_domain_adds_no_new_fact(header):
    assert _rows(header + "\n return 1;\n}\n") == []


def test_comments_pod_and_closed_data_literals_do_not_declare_lexical_subs():
    source = ("# my sub fakeComment { }\n=pod\nmy sub fakePod { }\n=cut\n"
              "my $text = q{\nstate sub fakeLiteral { }\n};\n"
              "my sub actual {\n return 1;\n}\n")
    assert [(item.name, item.line_start, item.line_end) for item in _rows(source)] == [
        ("actual", 8, 10)]


def test_unmodelled_interpolating_suffix_cannot_mint_new_lexical_declaration():
    source = 'my $text = "\nmy sub fake { }\n";\n'
    assert _rows(source) == []


def test_empty_statement_inside_body_is_not_a_forward_declaration():
    assert [(item.name, item.line_start, item.line_end) for item in _rows("my sub helper { ; }\n")] == [("helper", 1, 1)]


def test_unclosed_and_excessive_physical_header_add_no_new_lexical_fact():
    assert _rows("my sub helper {\n return 1;\n") == []
    assert _rows("my" + " " * 16385 + "sub helper { return 1; }\n") == []


def test_existing_plain_qualified_prototype_attribute_and_brace_spans_unchanged():
    source = ("sub plain {\n return 1;\n}\n"
              "sub P::qualified {\n return 2;\n}\n"
              "sub proto($) {\n return 3;\n}\n"
              "sub decorated :lvalue {\n return $value;\n}\n"
              "sub bodyless;\n")
    assert [(item.name, item.line_start, item.line_end) for item in _rows(source)] == [
        ("plain", 1, 3), ("P::qualified", 4, 6), ("proto", 7, 9), ("decorated", 10, 12)]
