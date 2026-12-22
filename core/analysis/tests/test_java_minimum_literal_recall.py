"""One cause: the immediate decimal operand spelling for Java int minimum."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_MINIMUM_EXPECTED_ROOT', 'ANALYSIS_MINIMUM_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty minimum diagnostic pins'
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
    pytest.fail('original parser must retain the actual expression')


def _fold(expression):
    return folder.fold_expr(_expression(expression), lambda _n, _d: folder.REFUSE)


@pytest.mark.parametrize('expression,expected', [
    ('-2147483648', -2147483648),
    ('0x80000000', -2147483648),
    ('(-2147483648)', -2147483648),
    ('- /* actual operand */ 2147483648', -2147483648),
    ('-2147483648 + 1', -2147483647),
    ('-2147483648 < 0', True),
    ('-2147483648 == (-2147483647 - 1)', True),
    ('-2147483648 != 0', True),
    ('(-2147483648 < 0) ? "minimum" : unknown', 'minimum'),
])
def test_original_api_recovers_decimal_minimum_and_composition(expression, expected):
    value = _fold(expression)
    assert value == expected
    assert type(value) is type(expected)


def test_original_parser_retains_immediate_decimal_operand_identity():
    node = _expression('-2147483648')
    assert node.type == 'unary_expression'
    assert node.child_by_field_name('operator').type == '-'
    operand = node.child_by_field_name('operand')
    assert operand.type == 'decimal_integer_literal'
    assert operand.text == b'2147483648'


@pytest.mark.parametrize('expression', [
    '2147483648', '+2147483648', '-2147483649', '2147483649',
    '-(2147483648)', '-(+2147483648)',
    '-2147483648L', '-9223372036854775808L',
    '-0x80000000', '-020000000000', '-0b10000000000000000000000000000000',
    '-2147483648.0', '-true', '-null',
    '-2147483648 - 1', '-2147483648 / -1', '-(-2147483648)',
    '2147483647 + 1',
])
def test_positive_oversize_other_widths_and_existing_overflow_refuse(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('2147483647', 2147483647), ('-2147483647', -2147483647),
    ('-0', 0), ('1 + 2', 3), ('-2147483647 - 1', -2147483648),
    ('2147483647 > 0', True), ('-7 / 3', -2), ('-7 % 3', -1),
    ('"plain"', 'plain'), ("'A' == 65", True),
])
def test_existing_original_literal_and_arithmetic_neighbors(expression, expected):
    assert _fold(expression) == expected


def test_parenthesized_magnitude_does_not_have_immediate_operand_identity():
    node = _expression('-(2147483648)')
    assert node.type == 'unary_expression'
    assert node.child_by_field_name('operand').type == 'parenthesized_expression'
    assert folder.fold_expr(node, lambda _n, _d: folder.REFUSE) is folder.REFUSE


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
