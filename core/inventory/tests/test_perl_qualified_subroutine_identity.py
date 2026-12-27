"""Perl regex inventory retains closed explicit namespace identities."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors

_PINS = ("ANALYSIS_PERL_NAMES_EXPECTED_ROOT", "ANALYSIS_PERL_NAMES_EXTRACTORS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty Perl names diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _extract(source, api):
    if api == "direct":
        return extractors.PerlExtractor().extract("sample.pl", source)
    return extractors.extract_functions("sample.pl", "perl", source)


@pytest.mark.parametrize("api", ["direct", "public"])
@pytest.mark.parametrize("name", ["Foo::work", "Foo::Nested::work", "_Foo::_work"])
def test_explicit_qualified_sub_has_exact_original_identity_and_span(api, name):
    source = f"# source\nsub {name} {{\n return 1;\n}}\n"
    items = _extract(source, api)
    assert len(items) == 1
    item = items[0]
    assert item.name == name
    assert item.signature == "sub " + name
    assert item.line_start == 2 and item.line_end == 4
    assert item.metadata is None
    serialized = item.to_dict()
    assert serialized["name"] == name and serialized["signature"] == "sub " + name
    assert extractors.FunctionInfo.from_dict(serialized).to_dict() == serialized


@pytest.mark.parametrize("api", ["direct", "public"])
def test_distinct_qualified_names_do_not_collapse_seen_prefix(api):
    source = ('sub Foo::work { return 1; }\nsub Foo::other { return 2; }\n'
              'sub Bar::work { return 3; }\nsub Foo::work { return 4; }\n')
    items = _extract(source, api)
    assert [item.name for item in items] == ["Foo::work", "Foo::other", "Bar::work", "Foo::work"]
    assert [item.line_start for item in items] == [1, 2, 3, 4]
    assert [item.line_end for item in items] == [1, 2, 3, 4]


@pytest.mark.parametrize("api", ["direct", "public"])
def test_qualified_simple_forward_declaration_is_not_a_body_or_seen_binding(api):
    source = 'sub Foo::work;\nsub Foo::work { return 1; }\nsub ordinary;\n'
    items = _extract(source, api)
    assert [item.name for item in items] == ["Foo::work"]
    assert items[0].line_start == items[0].line_end == 2


@pytest.mark.parametrize("name", ["Foo::", "Foo:::work", "Foo::9work", "Foo::work::", "Foo'work", "Foo ::work", "Foo :: work", "Foo::work-bad"])
def test_unsupported_qualifier_boundaries_cannot_mint_partial_prefix(name):
    source = f"sub {name} {{ return 1; }}\nsub retained {{ return 2; }}\n"
    items = _extract(source, "direct")
    assert [item.name for item in items] == ["retained"]
    assert items[0].line_start == 2


@pytest.mark.parametrize("suffix", [" { return 1; }", "($) { return 1; }", " :lvalue { return 1; }", ":lvalue { return 1; }"])
@pytest.mark.parametrize("name", ["ordinary", "Foo::work"])
def test_existing_prototype_and_attribute_tolerance_is_retained(name, suffix):
    item = _extract("sub " + name + suffix + "\n", "direct")[0]
    assert item.name == name
    assert item.signature == "sub " + name
    assert item.line_start == item.line_end == 1


def test_package_statement_does_not_invent_new_contextual_binding():
    items = _extract('package Foo;\n# sub ghost {}\nsub work { return 1; }\n', "direct")
    assert [item.name for item in items] == ["work"]
    assert items[0].line_start == 3


def test_anonymous_sub_is_not_synthesized_as_named():
    assert _extract('my $callback = sub { return 1; };\n', "direct") == []


def test_nonperl_neighbor_is_unchanged():
    items = extractors.GoExtractor().extract("sample.go", "package sample\nfunc Real() {}\n")
    assert [item.name for item in items] == ["Real"]


def test_diagnostic_pins_optional(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("", None), ("/unused", None), (None, "abc"), ("", "abc")])
def test_partial_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        monkeypatch.delenv(key, raising=False)
        if value is not None:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()


@pytest.mark.parametrize("api", ["direct", "public"])
@pytest.mark.parametrize("name", ["ordinary", "Foo::work"])
def test_comment_adjacent_header_keeps_original_body_span(api, name):
    source = f"sub {name}# headercomment\n{{\n return 1;\n}}\n"
    items = _extract(source, api)
    assert [item.name for item in items] == [name]
    assert items[0].signature == "sub " + name
    assert items[0].line_start == 1 and items[0].line_end == 4
