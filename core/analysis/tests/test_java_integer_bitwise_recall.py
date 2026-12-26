"""One recall cause: bounded known Java int binary bitwise operations."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_BITWISE_EXPECTED_ROOT', 'ANALYSIS_BITWISE_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty bitwise diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _expression(expression):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    source = 'class C { void m() { Object result = ' + expression + '; } }'
    tree = parser.parse(source.encode())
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
    pytest.fail('original parser must retain the actual bitwise expression')


def _fold(expression, names=None):
    values = names or {}
    return folder.fold_expr(_expression(expression),
                            lambda name, _depth: values.get(name, folder.REFUSE))


# Operator variants exercise ONE missing integer-bitwise model, not three credits.
@pytest.mark.parametrize('expression,expected', [
    ('255 & 15', 15),
    ('0xff & 15', 15),
    ('255 & 0x0f', 15),
    ('8 | 3', 11),
    ('15 ^ 10', 5),
    ('0 & 2147483647', 0),
    ('0 | 2147483647', 2147483647),
    ('2147483647 ^ 2147483647', 0),
    ('-1 & 127', 127),
    ('-8 | 3', -5),
    ('-1 ^ 2147483647', -2147483648),
    ('(-2147483647 - 1) & -1', -2147483648),
    ('(-2147483647 - 1) | 2147483647', -1),
    ('(-2147483647 - 1) ^ -1', 2147483647),
    ('2147483647 ^ -1', -2147483648),
    ('(240 + 15) & 15', 15),
    ('(1 | 2) & 3', 3),
    ('1 | (2 & 3)', 3),
    ('(255 & 15) == 15', True),
    ('(8 | 3) != 11', False),
    ('(15 ^ 10) + 1', 6),
    ('(255 & 15) == 15 ? "masked" : "other"', 'masked'),
    ('(8 | 3) == 8 ? "wrong" : "other"', 'other'),
])
def test_original_api_known_int_bitwise_values_and_guards(expression, expected):
    result = _fold(expression)
    assert result == expected
    assert type(result) is type(expected)


@pytest.mark.parametrize('operator', ['&', '|', '^'])
def test_original_parser_preserves_actual_operator_identity(operator):
    node = _expression('7 ' + operator + ' 3')
    assert node.type == 'binary_expression'
    assert node.child_by_field_name('operator').type == operator
    assert node.child_by_field_name('left').text == b'7'
    assert node.child_by_field_name('right').text == b'3'


@pytest.mark.parametrize('operator,expected', [('&', 2), ('|', 7), ('^', 5)])
def test_original_resolver_callback_supplies_known_bounded_ints(operator, expected):
    result = _fold('left ' + operator + ' right', {'left': 6, 'right': 3})
    assert type(result) is int
    assert result == expected


@pytest.mark.parametrize('expression', [
    "'a' & 7", "7 | 'a'", "'a' ^ 'b'",
    '"a" & 1', '1 | "a"', 'null ^ 1',
    'unknown & 0', '0 & unknown', '-1 | unknown',
    '2147483648 & 1', '1 | 2147483648', '2147483648L ^ 1',
    '1L & 1', '1.0 | 1', '1 ^ 1.0',
    '(2147483647 + 1) & 0',
])
def test_unknown_nonint_other_widths_and_unimplemented_operators_refuse(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('operator', ['&', '|', '^'])
@pytest.mark.parametrize('values', [
    {'left': 2147483648, 'right': 0},
    {'left': 0, 'right': 2147483648},
    {'left': -2147483649, 'right': -1},
    {'left': -1, 'right': -2147483649},
    {'left': True, 'right': 1},
    {'left': 1, 'right': False},
])
def test_resolved_operands_cannot_bypass_signed32_or_bool_refusal(operator, values):
    assert _fold('left ' + operator + ' right', values) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('1 + 2', 3), ('9 - 4', 5), ('3 * 4', 12),
    ('-7 / 3', -2), ('-7 % 3', -1),
    ('1 < 2', True), ('1 == 1', True),
    ('false && unknown', False), ('true || unknown', True),
    ('"a" + "b"', 'ab'), ("'A' == 65", True),
])
def test_existing_original_arithmetic_logical_and_literal_neighbors(expression, expected):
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
    result = _fold('~0')
    assert result == -1
    assert type(result) is int


@pytest.mark.parametrize('expression,expected', [('1 << 2', 4), ('8 >> 1', 4), ('-1 >>> 1', 2147483647)])
def test_new_masked_signed32_shift_capability(expression, expected):
    value = _fold(expression)
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('expression,expected', [
    ('true & false', False), ('true | false', True), ('true ^ false', True),
])
def test_known_boolean_eager_overload_capability_transition(expression, expected):
    result = _fold(expression)
    assert type(result) is bool
    assert result is expected
