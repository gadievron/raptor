"""One cause: known Java Strings can supply their specified signed int hash."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_HASH_EXPECTED_ROOT', 'ANALYSIS_HASH_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty hash diagnostic pins'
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
                table = values or {}
                # The original API documents this constant-name seam.
                return folder.fold_expr(
                    value, lambda key, _depth: table.get(key, folder.REFUSE),
                    allow_taint_free=allow_taint_free,
                )
        stack.extend(node.named_children)
    pytest.fail('original parser must retain expression')


# Expected vectors are fixed values, independently checked by the expanded
# UTF-16 polynomial. There is no test-side hasher or replacement evaluator.
@pytest.mark.parametrize('expression,expected', [
    ('"".hashCode()', 0), ('"a".hashCode()', 97), ('"A".hashCode()', 65),
    ('"Aa".hashCode()', 2112), ('"BB".hashCode()', 2112),
    ('"abc".hashCode()', 96354), ('"hello".hashCode()', 99162322),
    ('"Hello".hashCode()', 69609650), ('"zzzzzz".hashCode()', -685785664),
    ('"é".hashCode()', 233), ('"é".hashCode()', 3900),
    ('"😀".hashCode()', 1772899), ('"𝄞".hashCode()', 1772394),
    ('"A😀B".hashCode()', 56896350), ('"😀😀".hashCode()', 1705528838),
    (r'"\n".hashCode()', 10), (r'"a\n".hashCode()', 3017),
    ('"abc".hashCode(/* no argument */)', 96354),
    ('"abc".hashCode(// still zero arguments\n)', 96354),
])
def test_original_api_known_string_hash_values(expression, expected):
    value = _fold(expression)
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('expression,expected', [
    ('"😀".substring(0, 1).hashCode()', 55357),
    ('"😀".substring(1).hashCode()', 56832),
    ('"😀".substring(0, 1).concat("😀".substring(1)).hashCode()', 1772899),
    ('String.valueOf("😀".charAt(0)).hashCode()', 55357),
    ('String.valueOf(\'a\').hashCode()', 97),
    ('("x" + "😀".charAt(0)).hashCode()', 59077),
])
def test_utf16_halves_and_explicit_string_conversions_remain_strings(expression, expected):
    value = _fold(expression)
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('expression,expected', [
    ('"abc".hashCode() == 96354', True),
    ('"Aa".hashCode() == 2112', True), ('"BB".hashCode() == 2112', True),
    ('"Aa".equals("BB")', False),
    ('"abc".hashCode() + 1', 96355),
    ('"zzzzzz".hashCode() < 0 ? "negative" : "wrong"', 'negative'),
    ('"".hashCode() == 0 ? "zero" : "wrong"', 'zero'),
    ('String.valueOf("abc".hashCode()).equals("96354")', True),
    ('+"abc".hashCode()', 96354),
])
def test_real_original_branch_arithmetic_and_collision_controls(expression, expected):
    value = _fold(expression)
    assert type(value) is type(expected)
    assert value == expected


@pytest.mark.parametrize('known,expected', [('', 0), ('abc', 96354), ('😀', 1772899)])
def test_original_constant_name_resolution_supplies_concrete_string(known, expected):
    value = _fold('known.hashCode()', {'known': known})
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('expression', [
    '"x".hashCode(0)', '"x".hashCode(true)', '"x".hashCode(null)',
    '"x".hashCode(unknown)', '"x".hashCode("x")', '"x".hashCode(1, 2)',
    'unknown.hashCode()', "'a'.hashCode()", '"x".charAt(0).hashCode()',
    '"😀".charAt(0).hashCode()', 'true.hashCode()', 'String.hashCode()',
    '"Aa".hashCode() == "BB".hashCode()',
    'String.valueOf("abc".hashCode()) == "96354"',
    '"abc".hashCode() * 2147483647',
])
def test_wrong_type_arity_unknown_reference_and_other_overflow_refusals(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('known', [None, 42, True, 1.5])
def test_non_string_known_values_do_not_gain_a_hash(known):
    assert _fold('known.hashCode()', {'known': known}) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'trusted.hashCode()', 'trusted.hashCode(0)',
    'trusted.hashCode(unknown)', 'String.valueOf(trusted).hashCode()',
    'trusted.hashCode() == 0',
])
def test_abstract_taint_free_never_mints_a_hash_or_new_clean_result(expression):
    values = {'trusted': folder.TAINT_FREE}
    assert _fold(expression, values, allow_taint_free=True) is folder.REFUSE
    assert _fold(expression, values) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"abc".length()', 3), ('"abc".substring(1)', 'bc'),
    ('"abc".concat("x")', 'abcx'), ('" a ".trim()', 'a'),
    ('"".isEmpty()', True), ('"x".equals("x")', True),
])
def test_existing_known_string_neighbors_unchanged(expression, expected):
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


def _errored_calls(expression):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    source = 'class C { void m() { Object result = ' + expression + '; } }'
    tree = parser.parse(source.encode())
    assert tree.root_node.has_error, 'malformed control must be a real grammar error'
    index = folder.JavaConstIndex(source, (1, 1))
    assert index.ok is False
    stack = [tree.root_node]
    calls = []
    while stack:
        node = stack.pop()
        if node.type == 'method_invocation':
            name = node.child_by_field_name('name')
            if name is not None and name.text == b'hashCode' and node.has_error:
                calls.append(node)
        stack.extend(node.named_children)
    return calls


@pytest.mark.parametrize('expression', [
    '"x"..hashCode()', '"x".<String,>hashCode()',
    'trusted..hashCode()', 'trusted.<String,>hashCode()',
])
def test_errored_call_cannot_provide_a_hash_when_retained(expression, record_property):
    calls = _errored_calls(expression)
    if not calls:
        record_property('qualification_scope',
                        'source_admission_refused; no errored call retained; value_fold_not_executed')
        return
    record_property('qualification_scope', 'original fold executed on errored retained call')
    for node in calls:
        assert folder.fold_expr(
            node, lambda key, _depth: folder.TAINT_FREE if key == 'trusted' else folder.REFUSE,
            allow_taint_free=True,
        ) is folder.REFUSE


def test_original_grammar_exposes_whole_call_error_with_valid_arguments(record_property):
    candidates = []
    for expression in ('"x"..hashCode()', '"x".<String,>hashCode()'):
        for node in _errored_calls(expression):
            args = node.child_by_field_name('arguments')
            if args is not None and not args.has_error:
                candidates.append(node)
    assert candidates, 'retained grammar must expose whole-call error outside arguments'
    for node in candidates:
        assert folder.fold_expr(node, lambda _name, _depth: folder.REFUSE) is folder.REFUSE
    record_property('qualification_scope', 'original fold on whole-call error with valid arguments')


@pytest.mark.parametrize('kind,expected', [
    ('ascii4096', -92209152), ('ascii4097', None),
    ('astral4096units', 270407680), ('astral4097units', None),
    ('mixed4097units', None), ('astral8192units', None),
])
def test_new_hash_model_has_an_explicit_utf16_work_bound(kind, expected):
    texts = {
        'ascii4096': 'a' * 4096,
        'ascii4097': 'a' * 4097,
        'astral4096units': '😀' * 2048,
        'astral4097units': '😀' * 2048 + 'a',
        'mixed4097units': 'a' * 4095 + '😀',
        'astral8192units': '😀' * 4096,
    }
    value = _fold('"' + texts[kind] + '".hashCode()')
    if expected is None:
        assert value is folder.REFUSE
    else:
        assert type(value) is int
        assert value == expected


def test_hash_work_bound_does_not_change_other_string_models():
    assert _fold('"' + 'a' * 4097 + '".length()') == 4097


def test_ascii_equals_ignore_case_capability_transition():
    assert _fold('"x".equalsIgnoreCase("X")') is True
