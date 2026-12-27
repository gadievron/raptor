"""Known Java char values cannot stand in for String API receiver/argument."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_PRIMITIVE_EXPECTED_ROOT', 'ANALYSIS_PRIMITIVE_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty primitive diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _fold(expression):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    tree = parser.parse(('class C { void m() { Object result = ' + expression + '; } }').encode())
    # Grammar admits these expressions. Known char receivers/arguments are
    # type-inapplicable; do not execute or pretend a Java compiler accepted them.
    assert not tree.root_node.has_error, expression
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == 'variable_declarator':
            name = node.child_by_field_name('name')
            if name is not None and name.text == b'result':
                value = node.child_by_field_name('value')
                assert value is not None
                return folder.fold_expr(value, lambda _n, _d: folder.REFUSE)
        stack.extend(node.named_children)
    pytest.fail('original parser must retain expression')


@pytest.mark.parametrize('expression', [
    "'a'.length()", "'a'.trim()", "'é'.trim()", "'a'.toUpperCase()",
    "'é'.substring(0)",
    '"😀".charAt(0).length()', '"😀".charAt(1).substring(0)',
    '"😀".charAt(1).concat("x")',
    '"x".concat(\'a\')', '"x".concat("😀".charAt(0))',
])
def test_known_char_cannot_supply_a_string_receiver_or_concat_argument(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('String.valueOf(\'a\').length()', 1),
    ('String.valueOf("😀".charAt(0)).length()', 1),
    ('"x" + \'a\'', 'xa'),
    ('"x" + "😀".charAt(0)', 'x' + chr(0xD83D)),
    ('"😀".substring(0, 1).length()', 1),
    ('"x".concat("a")', 'xa'),
    ('"x".concat(String.valueOf("😀".charAt(0)))', 'x' + chr(0xD83D)),
    ('"😀".charAt(0)', chr(0xD83D)),
    ('" a ".trim()', 'a'),
])
def test_real_string_and_explicit_char_conversion_neighbors(expression, expected):
    value = _fold(expression)
    assert value == expected
    if expression == '"😀".charAt(0)':
        assert type(value) is folder._JavaChar
    elif isinstance(expected, str):
        assert type(value) is str


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    _assert_original_origins()


def test_partial_diagnostic_pins_refuse(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(_PIN_NAMES[0], str(Path(__file__).resolve().parents[3]))
    with pytest.raises(AssertionError, match='partial or empty'):
        _assert_original_origins()
