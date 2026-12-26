"""One recall cause: known Java Strings use UTF-16 code-unit indexing."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ("ANALYSIS_UTF16_EXPECTED_ROOT", "ANALYSIS_UTF16_FOLD_SHA256")


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty UTF16 diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _fold(expression):
    parser = folder._parser()
    assert parser is not None, "original Java grammar required; unavailable is not a pass"
    source = ("class Query { void query() { Object result = " + expression + "; } }").encode()
    tree = parser.parse(source)
    assert not tree.root_node.has_error, expression
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "variable_declarator":
            name = node.child_by_field_name("name")
            if name is not None and name.text == b"result":
                value = node.child_by_field_name("value")
                assert value is not None
                return folder.fold_expr(value, lambda _name, _depth: folder.REFUSE)
        stack.extend(node.named_children)
    pytest.fail("original parser must retain actual expression")


@pytest.mark.parametrize("expression,expected", [
    ('"😀".length()', 2),
    ('"A😀B".length()', 4),
    ('"😀😀".length()', 4),
    ('"𝄞".length()', 2),
    ('"A😀B".substring(1, 3)', "😀"),
    ('"A😀B".substring(3)', "B"),
    ('"😀".substring(2)', ""),
    ('"😀".substring(0, 0)', ""),
    ('"A😀B".substring(0, 1)', "A"),
    ('"A😀B".substring(1).length()', 3),
    ('"A😀B".substring(1, 3).length()', 2),
])
def test_known_astral_string_uses_java_code_units(expression, expected):
    assert _fold(expression) == expected


@pytest.mark.parametrize("expression,expected_unit", [
    ('"😀".charAt(0)', 0xD83D),
    ('"😀".charAt(1)', 0xDE00),
    ('"A😀B".charAt(1)', 0xD83D),
    ('"A😀B".charAt(2)', 0xDE00),
    ('"A😀B".charAt(3)', 0x0042),
    ('"𝄞".charAt(0)', 0xD834),
    ('"𝄞".charAt(1)', 0xDD1E),
    ('"😀".substring(0, 1).charAt(0)', 0xD83D),
    ('"😀".substring(1).charAt(0)', 0xDE00),
])
def test_char_at_returns_exact_char_code_unit(expression, expected_unit):
    result = _fold(expression)
    assert type(result) is folder._JavaChar
    assert len(result) == 1
    assert ord(result) == expected_unit


@pytest.mark.parametrize("expression,expected", [
    ('"😀".substring(0, 1)', chr(0xD83D)),
    ('"😀".substring(1)', chr(0xDE00)),
    ('"A😀B".substring(0, 2)', "A" + chr(0xD83D)),
    ('"A😀B".substring(2)', chr(0xDE00) + "B"),
    ('"😀".substring(0, 1).length()', 1),
    ('"😀".substring(1).length()', 1),
    ('"😀".substring(0, 1).concat("x").length()', 2),
    ('"😀".substring(1).concat("xy").length()', 3),
    ('"😀".substring(0, 1).concat("😀".substring(1)).length()', 2),
])
def test_split_pairs_preserve_units_without_normalization_claim(expression, expected):
    assert _fold(expression) == expected


@pytest.mark.parametrize("expression", [
    '"😀".charAt(-1)', '"😀".charAt(2)', '"😀".charAt(true)',
    '"😀".substring(-1)', '"😀".substring(3)',
    '"😀".substring(2, 1)', '"😀".substring(0, 3)',
    '"😀".substring(true)', '"😀".length(0)',
    '"😀".substring(0, 2) == "😀"',
    '"😀".substring(0, 2) != "😀"',
    '"😀".charAt(0) + "😀".charAt(1)',
    '"😀".charAt(0) + 1',
    '"😀".charAt(0) == 55357', '"😀".charAt(1) != 56832',
    '"😀".toLowerCase()', '"😀".toUpperCase()',
    'unknown.length()',
])
def test_existing_unknown_reference_arithmetic_and_bounds_refusals(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize("expression,expected", [
    ('"".length()', 0), ('"abc".length()', 3), ('"é".length()', 1),
    ('"abc".substring(1)', "bc"), ('"abc".substring(1, 2)', "b"),
    ('"abc".charAt(1)', "b"), ('"a".concat("b")', "ab"),
    ('" a ".trim()', "a"), ('"😀".trim()', "😀"),
    ('"ABC".toLowerCase()', "abc"),
])
def test_existing_bmp_and_ascii_positives(expression, expected):
    assert _fold(expression) == expected


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    _assert_original_origins()


def test_partial_diagnostic_pins_refuse(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(_PIN_NAMES[0], str(Path(__file__).resolve().parents[3]))
    with pytest.raises(AssertionError, match="partial or empty"):
        _assert_original_origins()
