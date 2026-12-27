"""One cause: Java int shifts mask distance and preserve signed 32-bit results."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_SHIFT_EXPECTED_ROOT', 'ANALYSIS_SHIFT_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty shift diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _value_node(expression):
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
    pytest.fail('original parser must retain expression')


def _fold(expression, values=None, *, allow_taint_free=False):
    table = values or {}
    return folder.fold_expr(
        _value_node(expression), lambda name, _depth: table.get(name, folder.REFUSE),
        allow_taint_free=allow_taint_free,
    )


@pytest.mark.parametrize('expression,expected', [
    ('1 << 0', 1), ('1 << 1', 2), ('1 << 2', 4),
    ('1 << 30', 1073741824), ('1 << 31', -2147483648),
    ('1 << 32', 1), ('1 << 33', 2), ('1 << -1', -2147483648),
    ('1 << -32', 1), ('1 << -2147483648', 1),
    ('1 << 2147483647', -2147483648), ('-1 << 1', -2),
    ('-2147483648 << 1', 0), ('2147483647 << 1', -2),
    ('0 << 2147483647', 0),
    ('8 >> 1', 4), ('-8 >> 1', -4), ('-9 >> 1', -5),
    ('-1 >> 31', -1), ('-2147483648 >> 31', -1),
    ('-2147483648 >> 1', -1073741824), ('2147483647 >> 31', 0),
    ('-2147483648 >> 32', -2147483648), ('8 >> -1', 0), ('-8 >> -1', -1),
    ('-1 >>> 0', -1), ('-1 >>> 1', 2147483647), ('-1 >>> 31', 1),
    ('-1 >>> 32', -1), ('-2147483648 >>> 0', -2147483648),
    ('-2147483648 >>> 1', 1073741824), ('-2147483648 >>> 31', 1),
    ('-2147483648 >>> 32', -2147483648), ('8 >>> -1', 0),
    ('2147483647 >>> 1', 1073741823), ('0xffffffff >>> 4', 268435455),
    ('0x80000000 >>> 31', 1), ('0xff << 1', 510),
    ('0xff >> 1', 127), ('0xff >>> 1', 127),
    ('(1 << 4) << 1', 32), ('(0xffffffff >>> 1) & 15', 15),
    ('~(1 << 31)', 2147483647),
])
def test_original_api_known_signed32_masked_shift_values(expression, expected):
    value = _fold(expression)
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('expression,right,expected', [
    ('1 << right', 32, 1), ('1 << right', -1, -2147483648),
    ('-2147483648 << right', 1, 0), ('2147483647 << right', 1, -2),
    ('-9 >> right', 1, -5), ('-2147483648 >> right', 31, -1),
    ('-1 >> right', -2147483648, -1), ('8 >> right', 2147483647, 0),
    ('-1 >>> right', 0, -1), ('-1 >>> right', 1, 2147483647),
    ('-2147483648 >>> right', -1, 1), ('-1 >>> right', -2147483648, -1),
])
def test_original_resolver_supplies_bounded_distances_not_left_width(expression, right, expected):
    value = _fold(expression, {'right': right})
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('expression', [
    'left << 32', 'left >> 1', 'left >>> 1', '(left + 0) << 32',
    '(+left) << 32', '(~left) >>> 1', '(left & 1) << 32',
    '(true ? 1 : 2) << 1', '"x".length() << 1',
])
def test_unproved_left_width_is_not_guessed_from_small_known_values(expression):
    assert _fold(expression, {'left': 1}) is folder.REFUSE


@pytest.mark.parametrize('declaration', ['long left = 1;', 'int left = 1;'])
def test_original_index_scalar_value_does_not_authenticate_declared_width(declaration):
    source = 'class C { void m() {\n' + declaration + '\nlong result = left << 32;\n} }'
    index = folder.JavaConstIndex(source, (1, 4))
    assert index.ok
    left_node = index.rhs_at(2, 'left')
    result_node = index.rhs_at(3, 'result')
    assert left_node is not None and result_node is not None
    known = folder.fold_expr(left_node, lambda _name, _depth: folder.REFUSE)
    assert known == 1 and type(known) is int
    assert folder.fold_expr(result_node, lambda name, _depth:
                            known if name == 'left' else folder.REFUSE) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('(1 << 31) == -2147483648', True),
    ('(1 << 3) == (2 << 2)', True),
    ('(-1 >>> 1) > 0', True), ('(-1 >> 1) < 0', True),
    ('(1 << 32) == 1 ? "masked" : "wrong"', 'masked'),
    ('(-1 >>> 31) + 1', 2), ('-(8 >> 1)', -4),
    ('(1 << 31) < 0 ? "negative" : "wrong"', 'negative'),
])
def test_primitive_shift_results_compose_through_original_branches(expression, expected):
    value = _fold(expression)
    assert type(value) is type(expected)
    assert value == expected


@pytest.mark.parametrize('operator', ['<<', '>>', '>>>'])
@pytest.mark.parametrize('values', [
    {'left': True, 'right': 1}, {'left': 1, 'right': False},
    {'left': 'text', 'right': 1}, {'left': 1, 'right': 'text'},
    {'left': None, 'right': 1}, {'left': 1, 'right': None},
    {'left': 1.0, 'right': 1}, {'left': 1, 'right': 1.0},
    {'left': -2147483649, 'right': 0}, {'left': 2147483648, 'right': 0},
    {'left': 1, 'right': -2147483649}, {'left': 1, 'right': 2147483648},
])
def test_resolver_cannot_widen_operand_domain(operator, values):
    if type(values['left']) is int and values['left'] == 1:
        assert _fold('1 ' + operator + ' right', values) is folder.REFUSE
    else:
        assert _fold('left ' + operator + ' 1', values) is folder.REFUSE


@pytest.mark.parametrize('operator', ['<<', '>>', '>>>'])
def test_int_subclasses_are_not_new_shift_model_values(operator):
    class NonCanonicalInt(int):
        pass

    assert _fold('left ' + operator + ' 1', {'left': NonCanonicalInt(1)}) is folder.REFUSE
    assert _fold('1 ' + operator + ' right', {'right': NonCanonicalInt(1)}) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'true << 1', '1 << false', "'A' << 1", "1 >> 'A'", "'A' >>> 'B'",
    '"text" << 1', '1 >>> "text"', 'null >> 1', 'unknown << 0',
    '0 << unknown', '1L << 1', '1 << 1L', '1.0 >> 1', '1 >>> 1.0',
    '2147483648 << 0', '1 << 2147483648',
    '(2147483647 + 1) << 0', '1 << (2147483647 + 1)',
    'known++ << 1', '1 << ++known',
])
def test_unsupported_source_domains_and_operations_remain_refused(expression):
    assert _fold(expression, {'known': 1}) is folder.REFUSE


@pytest.mark.parametrize('operator', ['<<', '>>', '>>>'])
@pytest.mark.parametrize('allow_taint_free', [False, True])
def test_abstract_values_never_mint_shift_results(operator, allow_taint_free):
    assert _fold('left ' + operator + ' 1', {'left': folder.TAINT_FREE},
                 allow_taint_free=allow_taint_free) is folder.REFUSE
    assert _fold('1 ' + operator + ' right', {'right': folder.TAINT_FREE},
                 allow_taint_free=allow_taint_free) is folder.REFUSE
    assert _fold('left ' + operator + ' 1', {'left': folder._JavaChar('A')},
                 allow_taint_free=allow_taint_free) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('1 << 31', -2147483648), ('-1 >>> 1', 2147483647), ('-9 >> 1', -5),
])
def test_original_index_retains_actual_shift_assignment(expression, expected):
    source = 'class C { void m() {\nint result = ' + expression + ';\n} }'
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    node = index.rhs_at(2, 'result')
    assert node is not None and node.text.decode() == expression
    value = folder.fold_expr(node, lambda _name, _depth: folder.REFUSE)
    assert type(value) is int and value == expected


@pytest.mark.parametrize('operator', ['<<', '>>', '>>>'])
def test_original_parser_preserves_the_shift_operator(operator):
    node = _value_node('1 ' + operator + ' 2')
    assert node.type == 'binary_expression'
    assert node.child_by_field_name('operator').type == operator


@pytest.mark.parametrize('expression', ['1 <<', '>>> 1', '1 << (2 + )', '1 >>> (2 3)'])
def test_original_index_refuses_malformed_source(expression, record_property):
    source = 'class C { void m() {\nint result = ' + expression + ';\n} }'
    index = folder.JavaConstIndex(source, (1, 3))
    assert not index.ok
    assert index.rhs_at(2, 'result') is None
    record_property('qualification_scope', 'original grammar admission refusal; value folding not executed')


@pytest.mark.parametrize('expression,expected', [
    ('1 + 2', 3), ('7 - 3', 4), ('6 * 7', 42), ('-9 / 2', -4),
    ('-9 % 2', -1), ('7 & 3', 3), ('4 | 1', 5), ('7 ^ 3', 4),
    ('~1', -2), ('+1', 1), ("'A' == 65", True), ('"text".length()', 4),
])
def test_existing_numeric_and_string_neighbors_preserve_values(expression, expected):
    value = _fold(expression)
    assert type(value) is type(expected)
    assert value == expected


@pytest.mark.parametrize('expression', ['2147483647 + 1', '-2147483648 - 1',
                                        '2147483647 * 2', '1 / 0', '1 % 0'])
def test_old_arithmetic_overflow_and_zero_refusals_do_not_become_wrap(expression):
    assert _fold(expression) is folder.REFUSE


def test_width_proof_node_cap_declines_a_real_constant_ast(monkeypatch):
    # The left AST has multiple balanced numeric branches, yet stays inside
    # the original folding depth budget. Lower only the new node-work cap.
    expression = '(((1 + 1) * (1 + 1)) + ((1 + 1) * (1 + 1))) << 1'
    value = _fold(expression)
    assert type(value) is int and value == 16
    with monkeypatch.context() as scoped:
        scoped.setattr(folder, '_SHIFT_TYPE_NODE_CAP', 16)
        assert _fold(expression) is folder.REFUSE
    assert _fold(expression) == 16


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
