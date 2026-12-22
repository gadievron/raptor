"""Known signed-int complement through the original Java expression API."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_COMPLEMENT_EXPECTED_ROOT', 'ANALYSIS_COMPLEMENT_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty complement diagnostic pins'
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
    ('~0', -1), ('~1', -2), ('~(-1)', 0), ('~2147483647', -2147483648),
    ('~(-2147483648)', 2147483647), ('~~37', 37),
    ('~(1 + 2)', -4), ('~0xff', -256), ('~0x80000000', 2147483647),
    ('~0xffffffff', 0), ('~0377', -256), ('~0b101', -6),
    ('(~1) & 7', 6), ('~1 == -2', True), ('~1 != -2', False),
    ('(~0 == -1) ? "yes" : "no"', 'yes'),
])
def test_original_api_recovers_integer_complement(expression, expected):
    value = _fold(expression)
    assert value == expected
    assert type(value) is type(expected)


@pytest.mark.parametrize('value,expected', [
    (-2147483648, 2147483647), (-1, 0), (0, -1), (1, -2), (2147483647, -2147483648),
])
def test_name_resolution_preserves_known_signed_int_domain(value, expected):
    result = _fold('~known', {'known': value})
    assert result == expected
    assert type(result) is int


@pytest.mark.parametrize('expression', [
    '~true', '~false', "~'A'", '~"text"', '~1L', '~1.0', '~null', '~unknown',
    '~2147483648', '~(2147483647 + 1)', '~(-2147483648 - 1)',
    '~(true ? 1 : unknown)', '~(known++)', '~(++known)',
])
def test_unsupported_domains_and_neighbor_operators_still_refuse(expression):
    assert _fold(expression, {'known': 1}) is folder.REFUSE


@pytest.mark.parametrize('value', [
    True, False, 'text', None, 1.0, -2147483649, 2147483648,
])
def test_resolver_does_not_widen_integer_domain(value):
    assert _fold('~known', {'known': value}) is folder.REFUSE


@pytest.mark.parametrize('value_kind', ['char', 'taint_free', 'refuse'])
def test_char_and_unknown_abstract_values_never_supply_complement(value_kind):
    value = {'char': folder._JavaChar('A'), 'taint_free': folder.TAINT_FREE,
             'refuse': folder.REFUSE}[value_kind]
    assert _fold('~known', {'known': value}) is folder.REFUSE


def test_original_node_keeps_complement_and_parenthesized_operand():
    node = _expression('~(1 + 2)')
    assert node.type == 'unary_expression'
    assert node.child_by_field_name('operator').type == '~'
    assert node.child_by_field_name('operand').type == 'parenthesized_expression'


def test_original_index_retains_real_local_definition():
    source = 'class C { void m() {\nint result = ~0;\n} }'
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    node = index.rhs_at(2, 'result')
    assert node is not None and node.text == b'~0'
    assert folder.fold_expr(node, lambda _name, _depth: folder.REFUSE) == -1


@pytest.mark.parametrize('expression,expected', [
    ('+1', 1), ('-1', -1), ('!true', False), ('1 & 3', 1), ('1 | 2', 3),
    ('7 ^ 3', 4), ("'A' == 65", True), ('"plain"', 'plain'),
])
def test_existing_original_neighbors_keep_their_values(expression, expected):
    result = _fold(expression)
    assert result == expected
    assert type(result) is type(expected)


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


@pytest.mark.parametrize('expression,expected', [('1 << 2', 4), ('8 >> 1', 4), ('-1 >>> 1', 2147483647)])
def test_new_masked_signed32_shift_capability(expression, expected):
    value = _fold(expression)
    assert type(value) is int
    assert value == expected
