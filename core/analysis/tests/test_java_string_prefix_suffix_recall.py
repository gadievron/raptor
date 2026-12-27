"""One cause: concrete Java Strings provide exact prefix/suffix predicates."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_PREFIX_EXPECTED_ROOT', 'ANALYSIS_PREFIX_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty prefix diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _value_node(expression, *, malformed=False):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    tree = parser.parse(('class C { void m() { Object result = ' + expression + '; } }').encode())
    assert tree.root_node.has_error is malformed, expression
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
    ('"abc".startsWith("a")', True), ('"abc".startsWith("ab")', True),
    ('"abc".startsWith("abc")', True), ('"abc".startsWith("bc")', False),
    ('"abc".startsWith("abcd")', False), ('"abc".startsWith("")', True),
    ('"".startsWith("")', True), ('"".startsWith("a")', False),
    ('"Abc".startsWith("a")', False), ('"éx".startsWith("é")', True),
    ('"éx".startsWith("é")', False),
    ('"abc".endsWith("c")', True), ('"abc".endsWith("bc")', True),
    ('"abc".endsWith("abc")', True), ('"abc".endsWith("ab")', False),
    ('"abc".endsWith("zabc")', False), ('"abc".endsWith("")', True),
    ('"".endsWith("")', True), ('"".endsWith("a")', False),
    ('"abC".endsWith("c")', False), ('"xé".endsWith("é")', True),
    ('"xé".endsWith("é")', False),
    ('"abc".startsWith(/* original argument */ "ab")', True),
    ('"abc".endsWith(// original argument\n"bc")', True),
])
def test_original_api_prefix_suffix_booleans(expression, expected):
    value = _fold(expression)
    assert type(value) is bool
    assert value is expected


@pytest.mark.parametrize('expression,expected', [
    ('"😀x".startsWith("😀")', True),
    ('"x😀".endsWith("😀")', True),
    ('"😀".startsWith("😀".substring(0, 1))', True),
    ('"😀".endsWith("😀".substring(1))', True),
    ('"😀".startsWith("😀".substring(1))', False),
    ('"😀".endsWith("😀".substring(0, 1))', False),
    ('"😀".substring(0, 1).startsWith("😀")', False),
    ('"😀".substring(1).endsWith("😀")', False),
    ('"😀".substring(0, 1).concat("😀".substring(1)).startsWith("😀")', True),
    ('"😀".endsWith("😀".substring(0, 1).concat("😀".substring(1)))', True),
])
def test_utf16_unit_comparison_preserves_surrogate_boundaries(expression, expected):
    value = _fold(expression)
    assert type(value) is bool
    assert value is expected


@pytest.mark.parametrize('method,left,right,expected', [
    ('startsWith', '😀x', chr(0xD83D) + chr(0xDE00), True),
    ('endsWith', 'x😀', chr(0xD83D) + chr(0xDE00), True),
    ('startsWith', chr(0xD83D) + chr(0xDE00) + 'x', '😀', True),
    ('endsWith', 'x' + chr(0xD83D) + chr(0xDE00), '😀', True),
    ('startsWith', '😀', chr(0xD83D), True),
    ('endsWith', '😀', chr(0xDE00), True),
    ('startsWith', '😀', chr(0xDE00), False),
    ('endsWith', '😀', chr(0xD83D), False),
])
def test_original_name_seam_matches_exact_java_units(method, left, right, expected):
    value = _fold('left.' + method + '(right)', {'left': left, 'right': right})
    assert type(value) is bool
    assert value is expected


@pytest.mark.parametrize('method', ['startsWith', 'endsWith'])
@pytest.mark.parametrize('left,right,expected', [
    ('a' * 4096, 'a', True), ('a', 'a' * 4096, False),
    ('😀' * 2048, '😀', True), ('😀', '😀' * 2048, False),
])
def test_exact_model_bound_is_not_a_truncated_comparison(method, left, right, expected):
    value = _fold('left.' + method + '(right)', {'left': left, 'right': right})
    assert type(value) is bool
    assert value is expected


@pytest.mark.parametrize('method', ['startsWith', 'endsWith'])
@pytest.mark.parametrize('left,right', [
    ('a' * 4097, 'a'), ('a', 'a' * 4097),
    ('😀' * 2049, '😀'), ('😀', '😀' * 2049),
])
def test_over_model_bound_refuses_instead_of_returning_partial_truth(method, left, right):
    assert _fold('left.' + method + '(right)', {'left': left, 'right': right}) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    '"abc".startsWith()', '"abc".endsWith()',
    '"abc".startsWith("a", 0)', '"abc".startsWith("a", true)',
    '"abc".endsWith("c", 0)', '"abc".startsWith(unknown)',
    'unknown.endsWith("a")', '"abc".startsWith(null)',
    '"abc".endsWith(1)', '"abc".startsWith(true)',
    '"abc".startsWith(\'a\')', "'a'.endsWith(\"a\")",
    '"abc".charAt(0).startsWith("a")', 'String.startsWith("a")',
    '"abc".contains("a")', '"a" == "a"',
])
def test_type_arity_unknown_reference_and_selected_offset_capability(expression):
    value = _fold(expression)
    if expression == '"abc".startsWith("a", 0)':
        # Explicit UNKNOWN -> known transition; other domains still refuse.
        assert type(value) is bool
        assert value is True
    else:
        assert value is folder.REFUSE


@pytest.mark.parametrize('method', ['startsWith', 'endsWith'])
@pytest.mark.parametrize('expression,values', [
    ('trusted.METHOD("a")', {'trusted': folder.TAINT_FREE}),
    ('"a".METHOD(trusted)', {'trusted': folder.TAINT_FREE}),
    ('trusted.METHOD(trusted)', {'trusted': folder.TAINT_FREE}),
])
def test_abstract_values_never_supply_boolean_or_clean_results(method, expression, values):
    expression = expression.replace('METHOD', method)
    assert _fold(expression, values) is folder.REFUSE
    assert _fold(expression, values, allow_taint_free=True) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"abc".startsWith("a") ? "selected" : "wrong"', 'selected'),
    ('"abc".endsWith("x") ? "wrong" : "selected"', 'selected'),
    ('!"abc".startsWith("x")', True),
    ('"abc".endsWith("c") || unknown', True),
    ('"abc".startsWith("x") && unknown', False),
])
def test_original_boolean_branch_composition(expression, expected):
    value = _fold(expression)
    assert type(value) is type(expected)
    assert value == expected


def test_original_index_retains_a_real_local_predicate_definition():
    source = 'class C { void m() {\nboolean result = "abc".startsWith("ab");\n} }'
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    node = index.rhs_at(2, 'result')
    assert node is not None and node.text == b'"abc".startsWith("ab")'
    assert folder.fold_expr(node, lambda _key, _depth: folder.REFUSE) is True


@pytest.mark.parametrize('expression', ['"x"..startsWith("x")', '"x".<String,>endsWith("x")'])
def test_errored_original_calls_refuse_without_fake_parser_coverage(expression, record_property):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    tree = parser.parse(('class C { void m() { Object result = ' + expression + '; } }').encode())
    assert tree.root_node.has_error
    stack = [tree.root_node]
    calls = []
    while stack:
        node = stack.pop()
        name = node.child_by_field_name('name') if node.type == 'method_invocation' else None
        if name is not None and name.text in (b'startsWith', b'endsWith') and node.has_error:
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
])
def test_prior_string_neighbors_and_hash_parent_remain_exact(expression, expected):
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
