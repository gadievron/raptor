"""Ordered Lua block keywords own spans, without executing Lua."""
import pytest
from core.inventory import extractors
from core.inventory.extractors import FunctionInfo


@pytest.mark.parametrize("tail", ["if true then", "function second()", "while false do"])
def test_closer_before_new_opener_ends_first_function_on_own_row(tail):
    source = "function first()\nend; " + tail + "\n local n=1\nend\n"
    items = extractors.LuaExtractor().extract("sample.lua", source)
    assert [(i.name, i.line_start, i.line_end) for i in items] == [("first", 1, 2)]
    assert items[0].signature == "first()"
    assert FunctionInfo.from_dict(items[0].to_dict()).to_dict() == items[0].to_dict()


@pytest.mark.parametrize("source,expected", [
    ("function first() if true then end\n return 1\nend\n", 3),
    ("function first()\n local inner = function() end\nend\n", 3),
    ("function first()\n repeat local n=1 until true\nend; if true then end\n", 3),
    ("function first() end; if true then end\n", 1),
    ('function first()\n local text="end function if" -- end function\nend; if true then end\n', 3),
    ("function first()\n --[[ end; function ghost() ]]\nend; if true then end\n", 3),
])
def test_original_keyword_noncode_and_nested_geometry(source, expected):
    items = extractors.LuaExtractor().extract("sample.lua", source)
    if source == "function first()\n local inner = function() end\nend\n":
        assert [(item.name, item.line_start, item.line_end) for item in items] == [
            ("first", 1, 3), ("inner", 2, 2)]
        assert [item.signature for item in items] == ["first()", "inner()"]
        assert [item.metadata.visibility for item in items] == ["public", "private"]
        assert [item.metadata.parameters for item in items] == [[], []]
        for item in items:
            assert FunctionInfo.from_dict(item.to_dict()).to_dict() == item.to_dict()
        item = items[0]
    else:
        item, = items
    assert item.name == "first" and item.line_start == 1 and item.line_end == expected


def test_later_header_after_mixed_closing_row_has_own_baseline():
    source = "function first()\nend; if true then\n function second()\n return 2\n end\nend\n"
    assert [(i.name, i.line_start, i.line_end) for i in extractors.LuaExtractor().extract("sample.lua", source)] == [("first", 1, 2), ("second", 3, 5)]


def test_reference_and_shared_helper_start_after_same_row_closer():
    lines = ["end; function next()", " return 1", "end"]
    extractor = extractors.LuaExtractor()
    items = [FunctionInfo(name="next", line_start=1)]
    extractor._fill_line_ends(lines, items)
    assert items[0].line_end == 3
    assert extractor._find_end(lines, 0) == 3


def test_factory_original_fallback_keeps_physical_span(monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    source = "function first()\r\nend; if true then\r\nend\r\n"
    item, = extractors.extract_functions("sample.lua", "lua", source)
    assert (item.name, item.line_start, item.line_end) == ("first", 1, 2)
