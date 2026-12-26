"""Explicit Lua local declarations retain separate source bodies and parameters."""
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
    pins = (os.environ.get("ANALYSIS_LUA_LOCAL_DECLARATION_ROOT"),
            os.environ.get("ANALYSIS_LUA_LOCAL_DECLARATION_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial Lua local declaration diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _rows(source):
    return extractors.LuaExtractor().extract("sample.lua", source)


def test_original_direct_api_keeps_each_nested_local_helper_body():
    source = ("local function first()\n local function helper(left)\n  return left\n end\nend\n"
              "local function second()\n local function helper(right)\n  return right\n end\nend\n")
    items = _rows(source)
    assert [(item.name, item.line_start, item.line_end) for item in items] == [
        ("first", 1, 5), ("helper", 2, 4), ("second", 6, 10), ("helper", 7, 9)], \
        "distinct explicit local declaration body omitted"
    assert items[1].signature == "helper(left)"
    assert items[3].signature == "helper(right)"
    assert items[1].metadata.parameters == [("left", None)]
    assert items[3].metadata.parameters == [("right", None)]
    assert all(item.metadata.visibility == "private" for item in items)


@pytest.mark.parametrize("first,second", [
    ("local function helper(left)", "local function helper(right)"),
    ("local helper = function(left)", "local helper = function(right)"),
    ("local function helper(left)", "local helper = function(right)"),
    ("local helper = function(left)", "local function helper(right)"),
])
def test_each_explicit_local_form_retains_physical_declaration(first, second):
    source = first + "\n return left\nend\n" + second + "\n return right\nend\n"
    items = _rows(source)
    assert [(item.name, item.line_start, item.line_end) for item in items] == [
        ("helper", 1, 3), ("helper", 4, 6)]
    assert [item.signature for item in items] == ["helper(left)", "helper(right)"]
    assert [item.metadata.visibility for item in items] == ["private", "private"]


@pytest.mark.parametrize("reverse", [False, True])
def test_local_and_nonlocal_name_do_not_hide_each_others_body(reverse):
    definitions = [("function helper(globalvalue)", "globalvalue"),
                   ("local function helper(localvalue)", "localvalue")]
    if reverse:
        definitions.reverse()
    source = "".join(header + "\n return " + value + "\nend\n"
                     for header, value in definitions)
    items = _rows(source)
    assert [item.line_start for item in items] == [1, 4]
    assert [item.signature for item in items] == ["helper(" + value + ")"
                                                for _, value in definitions]
    assert [item.metadata.visibility for item in items] == (["private", "public"]
                                                           if reverse else ["public", "private"])


@pytest.mark.parametrize("header", ["function helper(value)", "M.helper = function(value)",
                                     "function M:helper(value)"])
def test_legacy_nonlocal_duplicate_policy_is_unchanged(header):
    source = header + "\n return value\nend\n" + header + "\n return 2\nend\n"
    items = _rows(source)
    assert len(items) == 1
    assert items[0].line_start == 1 and items[0].line_end == 3
    assert items[0].metadata.visibility == "public"


def test_local_position_identity_preserves_ordered_keyword_spans():
    source = ("local function helper(left)\n if left then return left end\nend\n"
              "local function helper(right)\n while right do return right end\nend\n")
    assert [(item.name, item.line_start, item.line_end) for item in _rows(source)] == [
        ("helper", 1, 3), ("helper", 4, 6)]


def test_closed_leading_comment_never_claims_local_declaration_identity():
    source = ("--[=[\nlocal function helper(documented)\nend\n]=]\n"
              "local function helper(first)\n return first\nend\n"
              "local function helper(second)\n return second\nend\n")
    items = _rows(source)
    assert [(item.line_start, item.line_end) for item in items] == [(5, 7), (8, 10)]
    assert [item.signature for item in items] == ["helper(first)", "helper(second)"]


def test_unique_global_local_module_and_colon_forms_remain_unchanged():
    source = ("function first()\nend\nlocal function second()\nend\n"
              "M.third = function(a, ...)\nend\nfunction Class:fourth(value)\nend\n")
    items = _rows(source)
    assert [(item.name, item.line_start, item.line_end) for item in items] == [
        ("first", 1, 2), ("second", 3, 4), ("M.third", 5, 6), ("Class.fourth", 7, 8)]
    assert items[2].metadata.parameters == [("a", None), ("...", None)]


def test_postcode_unknown_comment_contract_is_not_broadened():
    source = 'local text = "prefix"\n--[[\nfunction unknown()\nend\n]]\n'
    assert [item.name for item in _rows(source)] == ["unknown"]
