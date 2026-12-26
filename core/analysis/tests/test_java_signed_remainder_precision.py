"""One cause: source-proven Java int minimum divided by negative one."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PINS = ('ANALYSIS_SIGNED_DIVISION_EXPECTED_ROOT', 'ANALYSIS_SIGNED_DIVISION_FOLD_SHA256')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty signed division diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_original_module():
    _origin()


def _value_node(expression):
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
    pytest.fail('original parser must retain expression')


def _fold(expression, values=None, *, allow_taint_free=False):
    table = values or {}
    return folder.fold_expr(
        _value_node(expression), lambda name, _depth: table.get(name, folder.REFUSE),
        allow_taint_free=allow_taint_free,
    )


@pytest.mark.parametrize('expression', [
    '-2147483648 / -1', '(-2147483648) / (-1)',
    '0x80000000 / -1', '020000000000 / -1',
    '0b10000000000000000000000000000000 / -1',
    '(-2147483647 - 1) / -1', '(1 << 31) / -1',
    '-2147483648 / (~0)', '-2147483648 / (0 - 1)',
    '-2147483648 / - /* operand */ 1',
])
def test_original_api_preserves_java_int_minimum_division_overflow(expression):
    value = _fold(expression)
    assert type(value) is int
    assert value == -2147483648


@pytest.mark.parametrize('expression,expected', [
    ('(-2147483648 / -1) < 0', True),
    ('(-2147483648 / -1) == -2147483648', True),
    ('(-2147483648 / -1) + 1', -2147483647),
    ('(-2147483648 / -1) % 3', -2),
    ('(-2147483648 / -1) < 0 ? "wrapped" : "wrong"', 'wrapped'),
])
def test_original_api_composes_the_wrapped_value_without_branch_guessing(expression, expected):
    value = _fold(expression)
    assert type(value) is type(expected)
    assert value == expected


def test_original_index_retains_source_width_for_the_literal_rhs():
    source = ('class C { void m() {\n'
              'int result = -2147483648 / -1;\n'
              '} }')
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    rhs = index.rhs_at(2, 'result')
    assert rhs is not None
    value = folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE)
    assert type(value) is int and value == -2147483648


@pytest.mark.parametrize('expression,expected', [
    ('7 / 3', 2), ('-7 / 3', -2), ('7 / -3', -2), ('-7 / -3', 2),
    ('7 % 3', 1), ('-7 % 3', -1), ('7 % -3', 1), ('-7 % -3', -1),
    ('-2147483648 % -1', 0), ('-2147483648 / 1', -2147483648),
    ('-2147483648 / 2', -1073741824), ('2147483647 / -1', -2147483647),
])
def test_existing_signed_truncation_and_remainder_neighbors(expression, expected):
    value = _fold(expression)
    assert type(value) is int and value == expected


@pytest.mark.parametrize('expression', [
    'left / -1', '-2147483648 / right', '(left + 0) / -1',
    '(true ? -2147483648 : 1) / -1',
    '-2147483648L / -1', '-2147483648 / -1L',
    '-9223372036854775808L / -1L',
    '-2147483648 / 0', '-2147483648 % 0',
    '-2147483648 - 1', '-(-2147483648)', '2147483647 + 1',
    'true / -1', '-2147483648 / false', "'A' / -1", 'null / -1',
])
def test_unproved_width_zero_and_other_unsupported_domains_stay_refused(expression):
    assert _fold(expression, {'left': -2147483648, 'right': -1}) is folder.REFUSE


@pytest.mark.parametrize('allow_taint_free', [False, True])
@pytest.mark.parametrize('values', [
    {'left': folder.TAINT_FREE, 'right': -1},
    {'left': -2147483648, 'right': folder.TAINT_FREE},
    {'left': True, 'right': -1}, {'left': -2147483648, 'right': False},
    {'left': None, 'right': -1}, {'left': 'unknown', 'right': -1},
])
def test_abstract_callback_values_never_authenticate_division_width(values, allow_taint_free):
    assert _fold('left / right', values,
                 allow_taint_free=allow_taint_free) is folder.REFUSE


def test_private_untyped_binop_does_not_gain_a_width_guess():
    assert folder._fold_binop('/', -2147483648, -1) is folder.REFUSE
    assert folder._fold_binop('%', -2147483648, -1) == 0


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for name in _PINS:
        monkeypatch.delenv(name, raising=False)
    _origin()


def test_partial_diagnostic_pins_refuse(monkeypatch):
    for name in _PINS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    with pytest.raises(AssertionError, match='partial or empty'):
        _origin()
