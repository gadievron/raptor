"""One recall cause: unary plus preserves an already-known signed Java int."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_PLUS_EXPECTED_ROOT', 'ANALYSIS_PLUS_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty unary-plus diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _expression(expression):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    tree = parser.parse(('class C { void m() { Object result = ' + expression + '; } }').encode())
    assert not tree.root_node.has_error, expression
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == 'variable_declarator':
            name = node.child_by_field_name('name')
            if name is not None and name.text == b'result':
                value = node.child_by_field_name('value')
                assert value is not None
                return value
        stack.extend(node.named_children)
    pytest.fail('original parser must retain actual expression')


def _fold(expression, values=None):
    table = values or {}
    return folder.fold_expr(_expression(expression), lambda name, _depth: table.get(name, folder.REFUSE))


@pytest.mark.parametrize('expression,expected', [
    ('+1', 1), ('+0', 0), ('+2147483647', 2147483647),
    ('+(-2147483648)', -2147483648), ('+(-2147483647 - 1)', -2147483648),
    ('+(1 + 2)', 3), ('+ +1', 1), ('-(+2)', -2),
    ('+2 == 2', True), ('+2 != 3', True), ('+(-2) < 0', True),
    ('(+2 == 2) ? 7 : 8', 7),
    ('(+2 == 3) ? "wrong" : "right"', 'right'),
])
def test_original_api_recovers_unary_plus_and_composition(expression, expected):
    value = _fold(expression)
    assert value == expected
    assert type(value) is type(expected)


def test_actual_original_node_is_unary_plus_with_original_operand():
    node = _expression('+(1 + 2)')
    assert node.type == 'unary_expression'
    assert node.child_by_field_name('operator').type == '+'
    assert node.child_by_field_name('operand').type == 'parenthesized_expression'


@pytest.mark.parametrize('value', [-2147483648, -1, 0, 2147483647])
def test_known_int_name_uses_original_name_resolution_contract(value):
    assert _fold('+known', {'known': value}) == value


@pytest.mark.parametrize('expression', [
    '+true', '+false', "+'A'", '+"text"', '+1.0', '+1L', '+null',
    '+unknown', '+2147483648', '+2147483649', '+(2147483647 + 1)',
    '+(-2147483648 - 1)', '+(true ? 1 : unknown)',
    '++known', 'known++', '--known', 'known--',
])
def test_unknown_wrong_type_width_overflow_and_updates_remain_refused(expression):
    assert _fold(expression, {'known': 1}) is folder.REFUSE


@pytest.mark.parametrize('value', [
    True, False, 'text', None, 1.0, -2147483649, 2147483648,
])
def test_name_values_do_not_widen_the_supported_integer_domain(value):
    assert _fold('+known', {'known': value}) is folder.REFUSE


def test_known_char_name_stays_outside_unmodelled_numeric_promotion():
    assert _fold('+known', {'known': folder._JavaChar('A')}) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('-1', -1), ('!true', False), ('!false', True), ('1 + 2', 3),
    ('-2147483648', -2147483648), ('2147483647', 2147483647),
    ('"plain"', 'plain'), ("'A' == 65", True),
])
def test_existing_original_literal_and_unary_neighbors(expression, expected):
    assert _fold(expression) == expected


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


def test_complement_capability_transition_retains_exact_value():
    result = _fold('~1')
    assert result == -2
    assert type(result) is int
