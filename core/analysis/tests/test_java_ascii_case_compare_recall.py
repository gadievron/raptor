"""Closed concrete ASCII equalsIgnoreCase semantics through original APIs."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_ASCII_CASE_EXPECTED_ROOT', 'ANALYSIS_ASCII_CASE_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty ASCII case diagnostic pins'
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
        _value_node(expression), lambda key, _depth: table.get(key, folder.REFUSE),
        allow_taint_free=allow_taint_free,
    )


@pytest.mark.parametrize('value', [chr(i) for i in range(128)])
def test_all_ascii_units_self_equal(value):
    result = _fold('left.equalsIgnoreCase(right)', {'left': value, 'right': value})
    assert type(result) is bool and result is True


@pytest.mark.parametrize('left,right', list(zip('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')))
def test_ascii_letters_compare_in_both_directions(left, right):
    assert _fold('left.equalsIgnoreCase(right)', {'left': left, 'right': right}) is True
    assert _fold('left.equalsIgnoreCase(right)', {'left': right, 'right': left}) is True


@pytest.mark.parametrize('expression,expected', [
    ('"".equalsIgnoreCase("")', True), ('"Run_09".equalsIgnoreCase("rUN_09")', True),
    ('"a".equalsIgnoreCase("B")', False), ('"a".equalsIgnoreCase("aa")', False),
    ('"[".equalsIgnoreCase("{")', False), ('"@".equalsIgnoreCase("`")', False),
    ('"A".equalsIgnoreCase(/* trivia */ "a")', True),
    ('"A".equalsIgnoreCase("a") ? "yes" : "no"', 'yes'),
    ('!"A".equalsIgnoreCase("b")', True),
    ('"A".equals("a")', False),
])
def test_original_literal_and_branch_semantics(expression, expected):
    value = _fold(expression)
    assert type(value) is type(expected) and value == expected


@pytest.mark.parametrize('left,right,expected', [('A'*4096, 'a'*4096, True), ('A'*4096, 'a'*4095+'b', False)])
def test_complete_bounded_operands(left, right, expected):
    assert _fold('left.equalsIgnoreCase(right)', {'left': left, 'right': right}) is expected


@pytest.mark.parametrize('left,right', [
    ('A'*4097, 'a'), ('a', 'A'*4097), ('é', 'É'), ('ß', 'SS'),
    ('İ', 'i'), ('ı', 'I'), ('ſ', 'S'), ('K', 'k'), ('😀', '😀'),
    ('a', folder._JavaChar('A')), (folder._JavaChar('a'), 'A'),
    (None, 'a'), ('a', None), (folder.TAINT_FREE, 'a'),
    ('a', folder.TAINT_FREE), (folder.TAINT_FREE, folder.TAINT_FREE),
])
def test_outside_concrete_ascii_domain_refuses_even_abstract_tier(left, right):
    values = {'left': left, 'right': right}
    assert _fold('left.equalsIgnoreCase(right)', values) is folder.REFUSE
    assert _fold('left.equalsIgnoreCase(right)', values, allow_taint_free=True) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    '"a".equalsIgnoreCase()', '"a".equalsIgnoreCase("A", 0)',
    '"a".equalsIgnoreCase(unknown)', 'unknown.equalsIgnoreCase("a")',
    '"a".equalsIgnoreCase(null)', '"a".equalsIgnoreCase(1)',
    '"a".equalsIgnoreCase(true)', '"a".equalsIgnoreCase(\'A\')',
    "'a'.equalsIgnoreCase(\"A\")", '"a".charAt(0).equalsIgnoreCase("A")',
    '"a" == "A"', '"a".compareToIgnoreCase("A")',
])
def test_unknown_type_arity_reference_and_other_overloads_refuse(expression):
    assert _fold(expression) is folder.REFUSE


def test_index_rhs_is_ast_then_original_fold():
    source = 'class C { void m() {\nboolean result = "ASCII".equalsIgnoreCase("ascii");\n} }'
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    node = index.rhs_at(2, 'result')
    assert node is not None and node.text == b'"ASCII".equalsIgnoreCase("ascii")'
    assert folder.fold_expr(node, lambda _key, _depth: folder.REFUSE) is True



@pytest.mark.parametrize('expression', ['"x"..equalsIgnoreCase("x")', '"x".<String,>equalsIgnoreCase("x")'])
def test_errored_original_calls_refuse_with_honest_grammar_evidence(expression, record_property):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    tree = parser.parse(('class C { void m() { Object result = ' + expression + '; } }').encode())
    assert tree.root_node.has_error
    stack = [tree.root_node]
    calls = []
    while stack:
        node = stack.pop()
        name = node.child_by_field_name('name') if node.type == 'method_invocation' else None
        if name is not None and name.text == b'equalsIgnoreCase' and node.has_error:
            calls.append(node)
        stack.extend(node.named_children)
    if not calls:
        record_property('malformed_call_evidence', 'grammar rejection; errored call absent; fold not executed')
        return
    record_property('malformed_call_evidence', 'retained errored call; original fold executed')
    for node in calls:
        assert folder.fold_expr(node, lambda _key, _depth: folder.REFUSE) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"abc".length()', 3), ('"😀".length()', 2),
    ('"abc".substring(1)', 'bc'), ('"a".concat("b")', 'ab'),
    ('"abc".equals("abc")', True), ('"abc".hashCode()', 96354),
    ('"abc".startsWith("ab")', True), ('"abc".endsWith("x")', False),
    ('~0', -1),
])
def test_predecessor_models_remain_exact(expression, expected):
    value = _fold(expression)
    assert type(value) is type(expected)
    assert value == expected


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
