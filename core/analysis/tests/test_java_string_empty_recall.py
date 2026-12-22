"""One cause: known Java String emptiness can provide an exact boolean."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_EMPTY_EXPECTED_ROOT', 'ANALYSIS_EMPTY_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty isEmpty diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _fold(expression, values=None, *, allow_taint_free=False):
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
                # This is the original API's documented constant-name seam,
                # not a target import or replacement evaluator.
                table = values or {}
                return folder.fold_expr(
                    value, lambda key, _depth: table.get(key, folder.REFUSE),
                    allow_taint_free=allow_taint_free,
                )
        stack.extend(node.named_children)
    pytest.fail('original parser must retain expression')


@pytest.mark.parametrize('expression,expected', [
    ('"".isEmpty()', True),
    ('"x".isEmpty()', False),
    ('" ".isEmpty()', False),
    ('"é".isEmpty()', False),
    ('"😀".isEmpty()', False),
    ('"abc".substring(1, 1).isEmpty()', True),
    ('"😀".substring(0, 0).isEmpty()', True),
    ('"😀".substring(0, 1).isEmpty()', False),
    ('"😀".substring(1).isEmpty()', False),
    ('String.valueOf(\'a\').isEmpty()', False),
    ('String.valueOf("😀".charAt(0)).isEmpty()', False),
    (r'"\n".isEmpty()', False),
    ('"".isEmpty(/* no argument */)', True),
    ('"x".isEmpty(// still zero arguments\n)', False),
])
def test_known_string_emptiness_is_an_exact_original_api_boolean(expression, expected):
    value = _fold(expression)
    assert type(value) is bool
    assert value is expected


@pytest.mark.parametrize('expression,expected', [
    ('"".isEmpty() ? "empty" : "wrong"', 'empty'),
    ('"x".isEmpty() ? "wrong" : "nonempty"', 'nonempty'),
    ('!"x".isEmpty()', True),
    ('"".isEmpty() == true', True),
    ('"x".isEmpty() != true', True),
    ('"x".isEmpty() && unknown', False),
    ('"".isEmpty() || unknown', True),
])
def test_real_original_branch_and_primitive_boolean_composition(expression, expected):
    value = _fold(expression)
    assert type(value) is type(expected)
    assert value == expected


@pytest.mark.parametrize('known,expected', [('', True), ('x', False), ('😀', False)])
def test_original_constant_name_resolution_retains_known_string_contract(known, expected):
    value = _fold('known.isEmpty()', {'known': known})
    assert type(value) is bool
    assert value is expected


@pytest.mark.parametrize('expression', [
    '"".isEmpty(0)', '"x".isEmpty(true)', '"x".isEmpty(null)',
    '"x".isEmpty(unknown)', '"x".isEmpty("x")',
    '"x".isEmpty(1, 2)', 'unknown.isEmpty()',
    "'a'.isEmpty()", '"x".charAt(0).isEmpty()',
    '"😀".charAt(0).isEmpty()', 'true.isEmpty()',
    'String.isEmpty()',
    '"x".toLowerCase(unknown)',
    '"I".toLowerCase()', '"i".toUpperCase()',
    '"x".substring(0) == "x"',
])
def test_unknown_type_arity_reference_and_existing_method_refusals(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'trusted.isEmpty(0)', 'trusted.isEmpty(unknown)',
    'trusted.isEmpty(null)', 'trusted.isEmpty("x")',
])
def test_invalid_arity_cannot_reach_abstract_taint_free_success(expression):
    assert _fold(expression, {'trusted': folder.TAINT_FREE}, allow_taint_free=True) is folder.REFUSE


def test_abstract_taint_free_does_not_supply_concrete_string_identity():
    values = {'trusted': folder.TAINT_FREE}
    # The new method is concrete-String-only. It must not mint even an
    # abstract clean result from a sentinel with no proven receiver type.
    assert _fold('trusted.isEmpty()', values, allow_taint_free=True) is folder.REFUSE
    assert _fold('trusted.isEmpty()', values) is folder.REFUSE
    assert _fold('String.valueOf(trusted).isEmpty()', values,
                 allow_taint_free=True) is folder.REFUSE
    assert _fold('trusted.isEmpty() == true', values, allow_taint_free=True) is folder.REFUSE
    assert _fold('trusted.isEmpty() ? "one" : "other"', values,
                 allow_taint_free=True) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"abc".length()', 3), ('"abc".substring(1)', 'bc'),
    ('"abc".concat("x")', 'abcx'), ('" a ".trim()', 'a'),
    ('"ABC".toLowerCase()', 'abc'), ('"abc".toUpperCase()', 'ABC'),
])
def test_existing_known_string_neighbors(expression, expected):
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


def _malformed_call_tree_and_retained_nodes(expression):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    tree = parser.parse(('class C { void m() { Object result = ' + expression + '; } }').encode())
    assert tree.root_node.has_error, 'malformed control must be an actual grammar error'
    stack = [tree.root_node]
    calls = []
    while stack:
        node = stack.pop()
        if node.type == 'method_invocation':
            name = node.child_by_field_name('name')
            if name is not None and name.text == b'isEmpty':
                calls.append(node)
        stack.extend(node.named_children)
    return tree, calls


@pytest.mark.parametrize('expression', [
    '"x"..isEmpty()', '"x".<String,>isEmpty()', '"x".<,String>isEmpty()',
    'trusted..isEmpty()', 'trusted.<String,>isEmpty()', 'trusted.<,String>isEmpty()',
])
def test_actual_malformed_call_refuses_when_errored_node_is_retained(expression, record_property):
    _tree, calls = _malformed_call_tree_and_retained_nodes(expression)
    errored = [call for call in calls if call.has_error]
    if not errored:
        record_property('malformed_call_evidence',
                        'parser rejected malformed spelling; no errored isEmpty call retained; fold not executed')
        return
    record_property('malformed_call_evidence', 'retained errored method_invocation; original fold executed')
    for call in errored:
        args = call.child_by_field_name('arguments')
        record_property('retained_arguments_have_error', args is None or args.has_error)
        result = folder.fold_expr(
            call, lambda key, _depth: folder.TAINT_FREE if key == 'trusted' else folder.REFUSE,
            allow_taint_free=True,
        )
        assert result is folder.REFUSE


@pytest.mark.parametrize('receiver', ['"x"', 'trusted'])
def test_original_grammar_exposes_at_least_one_whole_call_error_outside_arguments(receiver, record_property):
    # This witness must exercise node.has_error on a retained malformed
    # call, rather than passing only through parser rejection.
    candidates = []
    for tail in ('..isEmpty()', '.<String,>isEmpty()', '.<,String>isEmpty()'):
        _tree, calls = _malformed_call_tree_and_retained_nodes(receiver + tail)
        for call in calls:
            args = call.child_by_field_name('arguments')
            if call.has_error and args is not None and not args.has_error:
                candidates.append(call)
    assert candidates, 'retained original grammar must expose a whole-call error with valid arguments'
    record_property('malformed_call_evidence', 'original fold executed on errored call with nonerrored arguments')
    for call in candidates:
        assert folder.fold_expr(
            call, lambda key, _depth: folder.TAINT_FREE if key == 'trusted' else folder.REFUSE,
            allow_taint_free=True,
        ) is folder.REFUSE


def test_known_string_equals_capability_transition():
    value = _fold('"x".equals("x")')
    assert type(value) is bool
    assert value is True
