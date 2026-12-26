"""One recall cause: Java trim's fixed code-unit set also handles Unicode."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ("ANALYSIS_TRIM_EXPECTED_ROOT", "ANALYSIS_TRIM_FOLD_SHA256")


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty trim diagnostic pins"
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
    ('" é ".trim()', "é"),
    ('"é".trim()', "é"),
    ('" αβ ".trim()', "αβ"),
    ('" 中文 ".trim()', "中文"),
    ('" 😀 ".trim()', "😀"),
    ('"😀".trim()', "😀"),
    ('"  é x  ".trim()', "é x"),
    (r'"\t é \n".trim()', "é"),
    (r'"\bé\f\r".trim()', "é"),
    ('" é ".trim()', " é "),
    ('"  é  ".trim()', " é "),
    ('" é ".trim()', " é "),
    ('"  é  ".trim()', " é "),
    ('"　é　".trim()', "　é　"),
])
def test_known_unicode_trim_uses_only_java_fixed_strip_set(expression, expected):
    assert _fold(expression) == expected


@pytest.mark.parametrize("expression,expected", [
    ('" é ".trim().length()', 1),
    ('" 😀 ".trim().length()', 2),
    ('"  é  ".trim().length()', 3),
    ('" éx ".trim().substring(1)', "x"),
    ('" é ".trim().concat("x")', "éx"),
    ("('é' + \" \").trim()", "é"),
    ('" é ".trim().length() == 1 ? "one" : "other"', "one"),
    ('"  é  ".trim().length() == 1 ? "wrong" : "retained"', "retained"),
])
def test_real_original_fold_composition_preserves_values_and_branch(expression, expected):
    assert _fold(expression) == expected


def test_trim_then_char_at_preserves_actual_char_provenance():
    value = _fold('" é ".trim().charAt(0)')
    assert type(value) is folder._JavaChar
    assert ord(value) == 0xE9


@pytest.mark.parametrize("expression", [
    '"é".trim(1)', '"é".trim(true)', '"é".trim(unknown)',
    'unknown.trim()', 'true.trim()',
    "'é'.trim()", "'x'.trim()",
    '"é".charAt(0).trim()', '"x".charAt(0).trim()',
    '"é".toLowerCase()', '"é".toUpperCase()',
    '"I".toLowerCase()', '"i".toUpperCase()',
    '" é ".trim() == "é"', '" é ".trim() != "é"',
])
def test_unknown_arguments_case_locale_and_reference_refusals_unchanged(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize("expression,expected", [
    ('" a ".trim()', "a"), ('"".trim()', ""), ('"   ".trim()', ""),
    (r'"\t x \n".trim()', "x"),
    ('"ABC".toLowerCase()', "abc"), ('"abc".toUpperCase()', "ABC"),
    ('"abc".length()', 3),
])
def test_existing_ascii_neighbors(expression, expected):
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
