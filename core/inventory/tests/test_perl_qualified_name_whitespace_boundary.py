"""Ordinary Perl declaration names cannot end before a spaced package separator."""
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
    pins = (os.environ.get("ANALYSIS_PERL_NAME_BOUNDARY_ROOT"),
            os.environ.get("ANALYSIS_PERL_NAME_BOUNDARY_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial Perl name boundary diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _rows(source):
    return extractors.PerlExtractor().extract("sample.pl", source)


@pytest.mark.parametrize("name", ["Foo ::work", "Foo :: work", "Foo\t::work",
                                  "Foo\t ::\twork", "Foo::Bar ::work"])
def test_spaced_qualifier_does_not_mint_prefix_or_hide_genuine_sibling(name):
    source = "sub " + name + " {}\nsub retained {\n return 1;\n}\n"
    assert [(item.name, item.line_start, item.line_end) for item in _rows(source)] == [
        ("retained", 2, 4)], "spaced qualifier minted a partial ordinary name"


@pytest.mark.parametrize("suffix", [" :lvalue {", "($) {", " :method {", " {"])
def test_single_attribute_colon_and_prototype_remain_ordinary_headers(suffix):
    source = "sub Foo::work" + suffix + "\n return $value;\n}\n"
    assert [(item.name, item.line_start, item.line_end, item.signature) for item in _rows(source)] == [
        ("Foo::work", 1, 3, "sub Foo::work")]


def test_plain_forward_and_spaced_qualified_forward_do_not_borrow_next_body():
    source = "sub plain;\nsub Foo ::work;\nsub retained {\n return 1;\n}\n"
    assert [(item.name, item.line_start, item.line_end) for item in _rows(source)] == [
        ("retained", 3, 5)]


@pytest.mark.parametrize("modifier", ["my", "state"])
def test_lexical_body_starting_in_package_separator_is_not_a_name_suffix(modifier):
    source = modifier + " sub helper {::retained();}\n"
    assert [(item.name, item.line_start, item.line_end) for item in _rows(source)] == [
        ("helper", 1, 1)]


def test_closed_noncode_and_simple_qualified_declarations_keep_existing_behavior():
    source = ("# sub Foo ::fake {}\n"
              "my $text = q{sub Foo ::fakeLiteral {}};\n"
              "sub Foo::real {\n return 1;\n}\n")
    assert [(item.name, item.line_start, item.line_end) for item in _rows(source)] == [
        ("Foo::real", 3, 5)]
