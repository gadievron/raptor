"""Public macro context must not invent enumerators from initializer operands."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import macro_resolve as module

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/inventory/macro_resolve.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_ENUM_ROLE_ROOT"), os.getenv("ANALYSIS_ENUM_ROLE_SHA"))


def _observe(tmp_path, source, fragment="input"):
    (tmp_path / "owned.h").write_text(source, encoding="utf-8")
    table = module._build_macro_table(tmp_path)
    supplied = module.resolve_macros(tmp_path, fragment, table=table)
    ordinary = module.resolve_macros(tmp_path, fragment)
    width = module.resolve_macros(tmp_path, "WIDTH", table=table)
    return table, supplied, ordinary, width


def test_sizeof_comparison_operand_is_not_an_enumerator(tmp_path):
    source = "int input;\nenum { WIDTH = sizeof input == 4, NEXT = 7 };\n"
    table, supplied, ordinary, width = _observe(tmp_path, source)
    assert table["WIDTH"] == ("", "sizeof input == 4")
    assert table["NEXT"] == ("", "7")
    assert "input" not in table
    assert supplied == ordinary == []
    assert width == [("WIDTH", "sizeof input == 4")]


@pytest.mark.parametrize("expr", ["sizeof input == 4", "sizeof(input = 3)",
                                 "sizeof((input = 1, other = 2))"],
                         ids=["comparison", "unevaluated-assignment", "nested-comma"])
def test_unevaluated_initializer_names_do_not_become_table_entries(tmp_path, expr):
    source = "int input, other;\nenum { WIDTH = " + expr + ", NEXT = 7 };\n"
    table, supplied, ordinary, width = _observe(tmp_path, source, "input other")
    assert set(table) == {"WIDTH", "NEXT"}
    assert table["WIDTH"] == ("", expr)
    assert supplied == ordinary == []
    assert width == [("WIDTH", expr)]


@pytest.mark.parametrize("expr", ["sizeof input != 4", "sizeof input <= 4", "sizeof input >= 4"],
                         ids=["not-equal", "less-equal", "greater-equal"])
def test_existing_other_comparisons_keep_exact_raw_values(tmp_path, expr):
    table, supplied, ordinary, width = _observe(tmp_path, "int input;\nenum { WIDTH = " + expr + ", NEXT = 7 };\n")
    assert table == {"WIDTH": ("", expr), "NEXT": ("", "7")}
    assert supplied == ordinary == []
    assert width == [("WIDTH", expr)]


def test_implicit_items_stay_unresolved_and_later_explicit_item_survives(tmp_path):
    table, supplied, ordinary, _ = _observe(tmp_path, "enum limits { FIRST = 1, IMPLICIT, NEXT = 7 };\n", "IMPLICIT NEXT")
    assert table == {"FIRST": ("", "1"), "NEXT": ("", "7")}
    assert supplied == ordinary == [("NEXT", "7")]


def test_multiline_item_and_nested_parentheses_keep_exact_source_context(tmp_path):
    source = "int input, other;\nenum {\n  WIDTH = sizeof((input = 1,\n                          other = 2)),\n  NEXT = (3 + 4)\n};\n"
    table, supplied, ordinary, width = _observe(tmp_path, source, "input other")
    assert table["WIDTH"] == ("", "sizeof((input = 1,\n                          other = 2))")
    assert table["NEXT"] == ("", "(3 + 4)")
    assert supplied == ordinary == []
    assert width == [("WIDTH", table["WIDTH"][1])]


def test_real_macro_dependency_remains_real_even_inside_initializer(tmp_path):
    source = "#define LIMIT 4\nenum { WIDTH = LIMIT == 4, NEXT = 7 };\n"
    table, supplied, ordinary, width = _observe(tmp_path, source, "LIMIT")
    assert table["LIMIT"] == ("", "4")
    assert supplied == ordinary == [("LIMIT", "4")]
    assert width == [("LIMIT", "4"), ("WIDTH", "LIMIT == 4")]


def test_prior_character_delimiter_values_and_later_items_survive(tmp_path):
    table, _, _, width = _observe(tmp_path, "enum { WIDTH = ',', NEXT = 7 };\n", "WIDTH NEXT")
    assert table == {"WIDTH": ("", "','"), "NEXT": ("", "7")}
    assert width == [("WIDTH", "','")]


def test_multiple_enum_blocks_do_not_share_item_state(tmp_path):
    source = "int input; enum { WIDTH = sizeof input == 4 };\nenum { NEXT = 7 };\n"
    table, supplied, ordinary, _ = _observe(tmp_path, source)
    assert table == {"WIDTH": ("", "sizeof input == 4"), "NEXT": ("", "7")}
    assert supplied == ordinary == []


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("pins", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_pins_refused(pins):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(*pins)
