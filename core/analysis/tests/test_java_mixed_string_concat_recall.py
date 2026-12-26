"""Known String concatenation admits proven bounded int and Boolean values."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PINS = ('ANALYSIS_MIXED_CONCAT_EXPECTED_ROOT', 'ANALYSIS_MIXED_CONCAT_FOLD_SHA256')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty mixed concat diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_original_module():
    _origin()


def _node(expression):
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
    return folder.fold_expr(_node(expression),
                            lambda name, _depth: table.get(name, folder.REFUSE),
                            allow_taint_free=allow_taint_free)


@pytest.mark.parametrize('expression,expected', [
    ('"count=" + 3', 'count=3'), ('3 + " items"', '3 items'),
    ('"" + 0', '0'), ('"x" + -7', 'x-7'), ('-7 + "x"', '-7x'),
    ('"min=" + -2147483648', 'min=-2147483648'),
    ('2147483647 + "max"', '2147483647max'),
    ('"x" + (1 + 2)', 'x3'), ('1 + 2 + "x"', '3x'),
    ('"x" + 0xffffffff', 'x-1'), ('"x" + 010', 'x8'),
    ('"x" + 1 + 2', 'x12'), ('"x" + (7 / -3)', 'x-2'),
    ('"x" + (-7 % 3)', 'x-1'), ('"x" + (1 << 31)', 'x-2147483648'),
    ('"x" + (-2147483648 / -1)', 'x-2147483648'),
    ('"x" + true', 'xtrue'), ('false + "x"', 'falsex'),
    ('"x" + (true & false)', 'xfalse'),
])
def test_original_api_mixed_string_conversion_preserves_java_values_and_order(expression, expected):
    result = _fold(expression)
    assert type(result) is str and result == expected


@pytest.mark.parametrize('expression,expected', [
    ('("x" + 3).equals("x3") ? "yes" : unknown', 'yes'),
    ('(true + "x").length()', 5), ('("😀" + 1).length()', 3),
    ('("x" + 3).substring(1)', '3'),
])
def test_original_branch_and_string_consumers_observe_only_known_content(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected) and result == expected


def test_original_index_returns_literal_rhs_ast_to_original_folder():
    source = ('class C { void m() {\n'
              'String result = "x" + (1 + 2);\n} }')
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    rhs = index.rhs_at(2, 'result')
    assert rhs is not None
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE) == 'x3'


@pytest.mark.parametrize('declaration', ['int value = 3;', 'long value = 3;'])
def test_index_scalar_without_operand_width_geometry_is_still_unknown(declaration):
    source = ('class C { void m() {\n' + declaration + '\n'
              'String result = "x" + value;\n} }')
    index = folder.JavaConstIndex(source, (1, 4))
    assert index.ok
    raw = index.rhs_at(2, 'value')
    rhs = index.rhs_at(3, 'result')
    assert raw is not None and rhs is not None
    known = folder.fold_expr(raw, lambda _name, _depth: folder.REFUSE)
    assert known == 3 and type(known) is int
    assert folder.fold_expr(rhs, lambda name, _depth:
                            known if name == 'value' else folder.REFUSE) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    '"x" + value', 'value + "x"', '"x" + (value + 0)',
    '"x" + (true ? 1 : 2)', '"x" + "abc".length()',
])
def test_untyped_integer_callback_does_not_authenticate_char_or_long_width(expression):
    assert _fold(expression, {'value': 97}) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    '"x" + 1L', '(1L) + "x"', '"x" + 1.5', '"x" + null',
    '"x" + unknown', '"x" + (2147483647 + 1)',
    '"x" + -(-2147483648)', '"x" + (int) \'a\'',
])
def test_unmodeled_width_null_float_cast_and_overflow_remain_refused(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"x" + \'a\'', 'xa'), ('\'a\' + "x"', 'ax'),
    ('"a" + "b"', 'ab'), ('1 + 2', 3), ('true | false', True),
])
def test_existing_char_and_nonmixed_neighbors_keep_their_distinct_types(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected) and result == expected


@pytest.mark.parametrize('expression', ['("x" + 3) == "x3"', '(true + "x") != "truex"'])
def test_mixed_content_does_not_gain_reference_identity(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('known,expected', [('a' * 4095, 'a' * 4095 + '1'),
                                           ('😀' * 2047 + 'a', '😀' * 2047 + 'a1')])
def test_full_utf16_output_bound_is_checked_before_allocation(known, expected):
    assert _fold('text + 1', {'text': known}) == expected


@pytest.mark.parametrize('known', ['a' * 4096, '😀' * 2048, 'a' * 4097])
def test_overbound_output_refuses_without_truncating(known):
    assert _fold('text + 1', {'text': known}) is folder.REFUSE


def test_exact_boolean_callback_is_not_rendered_as_python_capitalized_text():
    assert _fold('"x" + flag', {'flag': True}) == 'xtrue'
    assert _fold('flag + "x"', {'flag': False}) == 'falsex'


def test_existing_opt_in_taint_free_concat_does_not_assume_danger_authority():
    assert _fold('"x" + value', {'value': folder.TAINT_FREE}) is folder.REFUSE
    assert _fold('"x" + value', {'value': folder.TAINT_FREE},
                 allow_taint_free=True) is folder.REFUSE
    # No concrete String member needs a danger predicate in this old algebra.
    assert _fold('left + right', {'left': folder.TAINT_FREE, 'right': folder.TAINT_FREE},
                 allow_taint_free=True) is folder.TAINT_FREE


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize('which,value', [(0, None), (1, None), (0, ''), (1, '')])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, which, value):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(folder.__file__).read_bytes()).hexdigest())
    if value is None:
        monkeypatch.delenv(_PINS[which])
    else:
        monkeypatch.setenv(_PINS[which], value)
    with pytest.raises(AssertionError, match='partial or empty'):
        _origin()
