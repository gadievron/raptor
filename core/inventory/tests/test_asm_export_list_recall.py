"""Assembly simple export lists retain every explicitly declared label."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors
from core.testing.module_state import isolated_module_state

_PINS = ("ANALYSIS_ASM_LIST_EXPECTED_ROOT", "ANALYSIS_ASM_LIST_EXTRACTORS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty ASM list diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _extract(source, api="direct"):
    if api == "direct":
        return extractors.AsmExtractor().extract("sample.s", source)
    with isolated_module_state(extractors, {"_TS_AVAILABLE": False}):
        return extractors.extract_functions("sample.s", "asm", source)


@pytest.mark.parametrize("api", ["direct", "public-regex-fallback"])
@pytest.mark.parametrize("directive", [".globl", ".global", "global"])
@pytest.mark.parametrize("after", [False, True])
def test_original_export_metadata_includes_all_closed_simple_list_names(api, directive, after):
    labels = 'first:\n nop\nsecond:\n ret\nhelper:\n ret\n'
    declaration = f'{directive} first, second\n'
    source = labels + declaration if after else declaration + labels
    items = _extract(source, api)
    assert [item.name for item in items] == ["first", "second", "helper"]
    assert [item.metadata.visibility for item in items] == ["exported", "exported", None]
    start = 1 if after else 2
    assert [item.line_start for item in items] == [start, start + 2, start + 4]
    assert items[0].line_end == start + 1 and items[1].line_end == start + 3
    assert items[1].to_dict()["metadata"]["visibility"] == "exported"
    assert extractors.FunctionInfo.from_dict(items[1].to_dict()).to_dict() == items[1].to_dict()


@pytest.mark.parametrize("declaration", [
    '.globl first, second # third, fourth',
    '.global first, second; .type third, @function',
    'global first, second; third, fourth',
])
def test_comment_or_statement_tail_cannot_donate_other_export_names(declaration):
    items = _extract(declaration + '\nfirst:\n ret\nsecond:\n ret\nthird:\n ret\n')
    assert [item.metadata.visibility for item in items] == ["exported", "exported", None]


@pytest.mark.parametrize("tail", ['first, second,', 'first, second:function', 'first, 9bad', 'first,,second', 'first, second third'])
def test_incomplete_or_unsupported_lists_keep_only_legacy_first_symbol(tail):
    items = _extract('.globl ' + tail + '\nfirst:\n ret\nsecond:\n ret\n')
    assert [item.metadata.visibility for item in items] == ["exported", None]


def test_type_directive_never_exports_an_unrelated_local_label():
    items = _extract('.globl first\n.type second, @function\nfirst:\n ret\nsecond:\n ret\n')
    assert [item.metadata.visibility for item in items] == ["exported", None]


def test_ordinary_single_qualified_symbol_and_seen_rules_remain_legacy():
    items = _extract('global first:function\nfirst:\n ret\nfirst:\n ret\n')
    assert [item.name for item in items] == ["first", "first"]
    assert [item.metadata.visibility for item in items] == ["exported", "exported"]
    assert [item.line_start for item in items] == [2, 4]
    assert [item.line_end for item in items] == [3, 6]


@pytest.mark.parametrize("context", ['/* comment\n.globl first, second\n*/\n', '.asciz "text"\n.globl first, second\n', ".byte 'x'\n.globl first, second\n"])
def test_unmodelled_multiline_lexical_subset_does_not_add_exports(context):
    # The original first-symbol protocol remains unchanged/unqualified;
    # this capability does not attempt a new assembly literal lexer.
    items = _extract(context + 'first:\n ret\nsecond:\n ret\n')
    assert [item.metadata.visibility for item in items] == ["exported", None]


def test_list_name_cap_declines_additional_names_before_set_expansion():
    names = ['first', 'second', *('name' + str(i) for i in range(255))]
    items = _extract('.globl ' + ','.join(names) + '\nfirst:\n ret\nsecond:\n ret\n')
    assert [item.metadata.visibility for item in items] == ["exported", None]


def test_list_raw_line_cap_preserves_only_legacy_first_name():
    source = '.globl first,' + ' ' * 17000 + 'second\nfirst:\n ret\nsecond:\n ret\n'
    assert [item.metadata.visibility for item in _extract(source)] == ["exported", None]


def test_local_numeric_labels_and_other_language_neighbor_are_unchanged():
    assert [item.name for item in _extract('1:\n nop\n.Ltmp:\n nop\nreal:\n ret\n')] == ["real"]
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


@pytest.mark.parametrize("directive", [".globl", ".global", "global"])
def test_export_list_separator_preserves_original_match_spans_and_captures(directive):
    import re

    original = re.compile(r'^[ \t]*(\.globa?l|global)[ \t]+(.*)$')
    for indent in ('', ' ', '\t '):
        for separator in (' ', '\t', ' \t  '):
            for tail in ('', 'first, second', ' first, second ', 'first, second\r',
                         'first, second\n', 'first, second\npoison', '\npoison'):
                source = indent + directive + separator + tail
                before = original.match(source)
                after = extractors.AsmExtractor._EXPORT_LIST_RE.match(source)
                assert (after is None) is (before is None)
                if before is not None:
                    assert after.span() == before.span()
                    assert after.groups() == before.groups()


@pytest.mark.parametrize("api", ["direct", "public-regex-fallback"])
@pytest.mark.parametrize("directive", [".globl", ".global", "global"])
def test_export_list_horizontal_separator_preserves_visibility_and_physical_rows(api, directive):
    source = '\t' + directive + ' \t first, second \r\nfirst:\n ret\nsecond:\n ret\nhelper:\n ret\n'
    items = _extract(source, api)
    assert [(item.name, item.line_start, item.line_end) for item in items] == [
        ('first', 2, 3), ('second', 4, 5), ('helper', 6, 8)]
    assert [item.metadata.visibility for item in items] == ['exported', 'exported', None]
