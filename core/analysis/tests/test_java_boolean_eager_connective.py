"""Concrete Java eager Boolean connective overload; original folder APIs only."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_EAGER_BOOL_EXPECTED_ROOT', 'ANALYSIS_EAGER_BOOL_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty eager Boolean diagnostic pins'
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
    pytest.fail('original parser must retain the actual expression')


def _fold(expression, names=None, allow_taint_free=False):
    values = {} if names is None else names
    return folder.fold_expr(_expression(expression),
                            lambda name, _depth: values.get(name, folder.REFUSE),
                            allow_taint_free=allow_taint_free)


# Hardcoded Java truth values, not an operator-based implementation oracle.
@pytest.mark.parametrize('expression,expected', [
    ('false & false', False), ('false & true', False),
    ('true & false', False), ('true & true', True),
    ('false | false', False), ('false | true', True),
    ('true | false', True), ('true | true', True),
    ('false ^ false', False), ('false ^ true', True),
    ('true ^ false', True), ('true ^ true', False),
])
def test_original_api_eager_boolean_truth_values(expression, expected):
    result = _fold(expression)
    assert type(result) is bool
    assert result is expected


@pytest.mark.parametrize('operator,expected', [('&', False), ('|', True), ('^', True)])
def test_known_boolean_callback_reads_both_operands(operator, expected):
    seen = []

    def resolve(name, depth):
        seen.append((name, depth))
        return {'left': False, 'right': True}[name]

    node = _expression('left ' + operator + ' right')
    assert node.child_by_field_name('operator').type == operator
    result = folder.fold_expr(node, resolve)
    assert result is expected
    assert type(result) is bool
    assert [name for name, _depth in seen] == ['left', 'right']
    assert all(type(depth) is int and depth > 0 for _name, depth in seen)


@pytest.mark.parametrize('expression', ['false & right', 'true | right', 'true ^ right'])
def test_eager_right_callback_error_is_not_silently_discarded(expression):
    seen = []

    def resolve(name, _depth):
        seen.append(name)
        raise RuntimeError('original resolver error')

    with pytest.raises(RuntimeError, match='original resolver error'):
        folder.fold_expr(_expression(expression), resolve)
    assert seen == ['right']


@pytest.mark.parametrize('expression', [
    'false & unknown', 'true | unknown', 'false ^ unknown',
    'unknown & false', 'unknown | true', 'unknown ^ true',
    'true & unknown', 'false | unknown', 'true ^ unknown',
])
@pytest.mark.parametrize('allow_taint_free', [False, True])
def test_no_eager_boolean_short_circuit_or_unknown_promotion(expression, allow_taint_free):
    assert _fold(expression, allow_taint_free=allow_taint_free) is folder.REFUSE


@pytest.mark.parametrize('operator', ['&', '|', '^'])
@pytest.mark.parametrize('value', [1, 0, 'true', None, 1.0, folder.TAINT_FREE, folder.REFUSE])
@pytest.mark.parametrize('boolean_on_left', [False, True])
@pytest.mark.parametrize('allow_taint_free', [False, True])
def test_mixed_callback_domains_never_coerce(operator, value, boolean_on_left, allow_taint_free):
    values = {'left': True, 'right': value} if boolean_on_left else {'left': value, 'right': False}
    assert _fold('left ' + operator + ' right', values, allow_taint_free) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    "true & 'a'", "'a' | false", "true ^ 'a'",
    'true & 1', '0 | false', 'true ^ 1L',
    'true & null', '"true" | false', 'true ^ new Boolean(false)',
    'false & missing()', 'true | missing()', 'true ^ missing()',
    'false & (1 / 0 == 0)', 'true | (1 / 0 == 0)',
])
@pytest.mark.parametrize('allow_taint_free', [False, True])
def test_unsupported_source_operands_and_errors_refuse(expression, allow_taint_free):
    assert _fold(expression, allow_taint_free=allow_taint_free) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('(true & false) ? "wrong" : "right"', 'right'),
    ('(false | true) ? "right" : "wrong"', 'right'),
    ('(true ^ true) ? "wrong" : "right"', 'right'),
    ('(1 < 2) & (3 == 3)', True),
    ('!false ^ (1 > 2)', True),
    ('true & (false | true)', True),
])
def test_boolean_expression_composition_and_original_branch_selection(expression, expected):
    result = _fold(expression)
    assert result == expected
    assert type(result) is type(expected)


@pytest.mark.parametrize('expression,expected', [
    ('true & false', False), ('true | false', True), ('true ^ false', True),
])
def test_index_rhs_is_ast_then_original_fold(expression, expected):
    source = 'class C { void m() {\nboolean result = ' + expression + ';\n} }'
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    node = index.rhs_at(2, 'result')
    assert node is not None
    result = folder.fold_expr(node, lambda _name, _depth: folder.REFUSE)
    assert type(result) is bool
    assert result is expected


@pytest.mark.parametrize('expression,expected', [
    ('false && unknown', False), ('true || unknown', True),
    ('true && false', False), ('false || true', True),
    ('6 & 3', 2), ('6 | 3', 7), ('6 ^ 3', 5),
    ('-1 ^ 2147483647', -2147483648), ('1 << 2', 4),
    ('"a".equalsIgnoreCase("A")', True),
])
def test_predecessor_logical_integer_and_method_contracts(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected)
    assert result == expected


@pytest.mark.parametrize('expression', ['true &', 'false |', 'true ^'])
def test_malformed_source_has_no_admitted_index(expression):
    assert folder._parser() is not None, 'original Java grammar required'
    source = 'class C { void m() {\nboolean result = ' + expression + ';\n} }'
    index = folder.JavaConstIndex(source, (1, 3))
    assert not index.ok


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    _assert_original_origins()


@pytest.mark.parametrize('pins', [('root', None), (None, 'hash'), ('', ''), ('root', '')])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for name, value in zip(_PIN_NAMES, pins):
        monkeypatch.delenv(name, raising=False)
        if value is not None:
            monkeypatch.setenv(name, value)
    with pytest.raises(AssertionError, match='partial or empty'):
        _assert_original_origins()
