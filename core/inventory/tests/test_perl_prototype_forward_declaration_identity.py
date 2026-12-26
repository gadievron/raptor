"""Bodyless prototypes must not claim a later Perl subroutine definition."""
import pytest
from core.inventory.extractors import PerlExtractor, FunctionInfo, extract_functions


def _extract(mode, source):
    if mode == "direct":
        return PerlExtractor().extract("sample.pl", source)
    return extract_functions("sample.pl", "perl", source)


@pytest.mark.parametrize("mode", ["direct", "factory"])
@pytest.mark.parametrize("prototype", ["()", "($)", "($$)", "($;@)", "( $ @ )"])
def test_forward_prototype_cannot_hide_actual_definition(mode, prototype):
    source = "sub run" + prototype + "; # declaration\nsub run" + prototype + " {\n return 1;\n}\n"
    items = _extract(mode, source)
    assert len(items) == 1
    item = items[0]
    assert (item.name, item.line_start, item.line_end, item.signature) == ("run", 2, 4, "sub run")
    assert item.metadata is None
    assert FunctionInfo.from_dict(item.to_dict()).to_dict() == item.to_dict()


@pytest.mark.parametrize("mode", ["direct", "factory"])
def test_bodyless_only_plain_qualified_and_crlf_prototypes(mode):
    source = "sub plain;\r\nsub qualified::run($);\r\nsub empty();\r\n"
    assert _extract(mode, source) == []


@pytest.mark.parametrize("mode", ["direct", "factory"])
def test_real_prototypes_and_ordinary_definition_seen_priority(mode):
    source = "sub first($) {\n return 1;\n}\nsub first($);\nsub plain {\n return 2;\n}\n"
    assert [(i.name, i.line_start, i.line_end) for i in _extract(mode, source)] == [("first", 1, 3), ("plain", 5, 7)]


@pytest.mark.parametrize("mode", ["direct", "factory"])
def test_unknown_suffix_and_attributes_preserve_legacy(mode):
    source = "sub decorated($) :lvalue {\n return $value;\n}\n"
    items = _extract(mode, source)
    assert [(i.name, i.line_start, i.line_end) for i in items] == [("decorated", 1, 3)]
