"""One cause: concrete Java String.compareTo returns its exact UTF-16 difference."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_COMPARE_EXPECTED_ROOT', 'ANALYSIS_COMPARE_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty compare diagnostic pins'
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


@pytest.mark.parametrize('expression,expected', [
    ('"".compareTo("")', 0), ('"abc".compareTo("abc")', 0),
    ('"a".compareTo("z")', -25), ('"z".compareTo("a")', 25),
    ('"abc".compareTo("abz")', -23), ('"abz".compareTo("abc")', 23),
    ('"A".compareTo("a")', -32), ('"a".compareTo("A")', 32),
    ('"".compareTo("abc")', -3), ('"abc".compareTo("")', 3),
    ('"a".compareTo("aa")', -1), ('"aaa".compareTo("a")', 2),
    ('"ab".compareTo("abcde")', -3),
    ('"é".compareTo("e")', 132), ('"é".compareTo("é")', 132),
    ('"é".compareTo("é")', -132),
    ('"😀".compareTo("😁")', -1), ('"😁".compareTo("😀")', 1),
    ('"😀".compareTo("\ue000")', -1987), ('"\ue000".compareTo("😀")', 1987),
    ('"😀".compareTo("🀀")', 1), ('"😀a".compareTo("😀")', 1),
    ('"abc".compareTo(/* original argument */ "abz")', -23),
    ('"abc".compareTo(// original argument\n"abz")', -23),
])
def test_original_api_exact_lexical_difference_not_just_sign(expression, expected):
    value = _fold(expression)
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('expression,expected', [
    ('"😀".substring(0, 1).compareTo("😀")', -1),
    ('"😀".compareTo("😀".substring(0, 1))', 1),
    ('"😀".substring(1).compareTo("😀")', 1475),
    ('"😀".compareTo("😀".substring(1))', -1475),
    ('"😀".substring(0, 1).concat("😀".substring(1)).compareTo("😀")', 0),
    ('"😀".compareTo("😀".substring(0, 1).concat("😀".substring(1)))', 0),
])
def test_original_string_operations_keep_utf16_unit_identity(expression, expected):
    value = _fold(expression)
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('left,right,expected', [
    ('😀', chr(0xD83D) + chr(0xDE00), 0),
    (chr(0xD83D) + chr(0xDE00), '😀', 0),
    (chr(0xD83D), '😀', -1), ('😀', chr(0xD83D), 1),
    (chr(0xDE00), '😀', 1475), ('😀', chr(0xDE00), -1475),
    (chr(0xFFFF), chr(0), 65535), (chr(0), chr(0xFFFF), -65535),
])
def test_original_name_resolution_seam_preserves_unsigned_units(left, right, expected):
    value = _fold('left.compareTo(right)', {'left': left, 'right': right})
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('left,right,expected', [
    ('a' * 4096, 'a', 4095), ('a', 'a' * 4096, -4095),
    ('😀' * 2048, '😀', 4094), ('😀', '😀' * 2048, -4094),
    ('a' * 4095 + 'b', 'a' * 4096, 1),
    ('a' * 4096, 'a' * 4095 + 'b', -1),
])
def test_exact_work_bound_retains_complete_difference(left, right, expected):
    value = _fold('left.compareTo(right)', {'left': left, 'right': right})
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('left,right', [
    ('a' * 4097, 'a'), ('a', 'a' * 4097),
    ('😀' * 2049, '😀'), ('😀', '😀' * 2049),
    ('a' * 4095 + '😀', 'a'), ('a', 'a' * 4095 + '😀'),
])
def test_over_work_bound_refuses_without_returning_truncated_order(left, right):
    assert _fold('left.compareTo(right)', {'left': left, 'right': right}) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    '"abc".compareTo()', '"abc".compareTo("a", 0)',
    '"abc".compareTo(unknown)', 'unknown.compareTo("a")',
    '"abc".compareTo(null)', '"abc".compareTo(1)',
    '"abc".compareTo(true)', '"abc".compareTo(\'a\')',
    "'a'.compareTo(\"a\")", '"abc".charAt(0).compareTo("a")',
    'String.compareTo("a")', '"abc".compareToIgnoreCase("ABC")',
    '"a" == "a"',
])
def test_unsupported_type_arity_unknown_reference_and_other_overloads_refuse(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('expression,values', [
    ('trusted.compareTo("a")', {'trusted': folder.TAINT_FREE}),
    ('"a".compareTo(trusted)', {'trusted': folder.TAINT_FREE}),
    ('trusted.compareTo(trusted)', {'trusted': folder.TAINT_FREE}),
    ('left.compareTo("a")', {'left': folder._JavaChar('a')}),
    ('"a".compareTo(right)', {'right': folder._JavaChar('a')}),
    ('left.compareTo("a")', {'left': None}),
])
def test_abstract_char_and_null_values_never_supply_order_or_clean_results(expression, values):
    assert _fold(expression, values) is folder.REFUSE
    assert _fold(expression, values, allow_taint_free=True) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"abc".compareTo("abz") == -23', True),
    ('"z".compareTo("a") + 1', 26),
    ('"😀".compareTo("\ue000") < 0 ? "selected" : "wrong"', 'selected'),
    ('"abc".compareTo("abc") == 0 ? "equal" : "wrong"', 'equal'),
    ('-"abc".compareTo("abz")', 23),
])
def test_original_branch_and_integer_composition(expression, expected):
    value = _fold(expression)
    assert type(value) is type(expected)
    assert value == expected


def test_original_index_retains_real_local_comparison_definition():
    source = 'class C { void m() {\nint result = "abc".compareTo("abz");\n} }'
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    node = index.rhs_at(2, 'result')
    assert node is not None and node.text == b'"abc".compareTo("abz")'
    assert folder.fold_expr(node, lambda _key, _depth: folder.REFUSE) == -23


@pytest.mark.parametrize('expression', ['"x"..compareTo("x")', '"x".<String,>compareTo("x")'])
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
        if name is not None and name.text == b'compareTo' and node.has_error:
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
