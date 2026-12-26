"""Known String content survives bounded identity-returning calls only."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PINS = ('ANALYSIS_STRING_ID_EXPECTED_ROOT', 'ANALYSIS_STRING_ID_FOLD_SHA256')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty String identity diagnostic pins'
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


class _Text(str):
    pass


@pytest.mark.parametrize('method', ['toString', 'intern'])
@pytest.mark.parametrize('expression,expected', [
    ('"known"', 'known'), ('""', ''), ('"😀"', '😀'),
    ('"a\\nb"', 'a\nb'), ('"é"', 'é'),
])
def test_original_literal_known_string_content_is_preserved(method, expression, expected):
    value = _fold(expression + '.' + method + '()')
    assert type(value) is str and value == expected


@pytest.mark.parametrize('method', ['toString', 'intern'])
@pytest.mark.parametrize('known', ['known', '', '😀', '\ud800', '\udc00', '\ud83d\ude00'])
def test_original_resolver_preserves_exact_units_without_normalization(method, known):
    result = _fold('value.' + method + '()', {'value': known})
    assert type(result) is str and result == known


@pytest.mark.parametrize('method', ['toString', 'intern'])
@pytest.mark.parametrize('known', ['a' * 4096, '😀' * 2048])
def test_exact_utf16_unit_bound_is_admitted(method, known):
    result = _fold('value.' + method + '()', {'value': known})
    assert type(result) is str and result == known


@pytest.mark.parametrize('method', ['toString', 'intern'])
@pytest.mark.parametrize('known', ['a' * 4097, '😀' * 2049])
def test_whole_overbound_input_is_refused_without_truncating(method, known):
    assert _fold('value.' + method + '()', {'value': known}) is folder.REFUSE


@pytest.mark.parametrize('method', ['toString', 'intern'])
@pytest.mark.parametrize('known', [folder.TAINT_FREE, folder.REFUSE, None, True, 1, 1.0,
                                  folder._JavaChar('x'), _Text('known')])
@pytest.mark.parametrize('allow', [False, True])
def test_unknown_non_plain_string_and_abstract_receivers_do_not_gain_value(method, known, allow):
    assert _fold('value.' + method + '()', {'value': known},
                 allow_taint_free=allow) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    '"x".toString(1)', '"x".intern(1)', '"x".toString(null)',
    '"x".intern(unknown)', 'String.toString()', 'String.intern()',
    "'x'.toString()", '(1L).toString()', 'unknown.toString()',
])
def test_wrong_arity_unbound_class_and_nonstring_calls_stay_refused(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('method', ['toString', 'intern'])
@pytest.mark.parametrize('trivia', ['/* only trivia */', '// only trivia\n'])
def test_zero_argument_trivia_does_not_create_an_argument(method, trivia):
    assert _fold('"known".' + method + '(' + trivia + ')') == 'known'


@pytest.mark.parametrize('expression', [
    '"x".intern() == "x"', '"x".toString() == "x"',
    '"x".intern() != "x".intern()', 'value.intern() == value',
])
def test_no_reference_comparison_is_inferred_from_content_identity(expression):
    assert _fold(expression, {'value': 'x'}) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"known".toString().equals("known") ? "yes" : unknown', 'yes'),
    ('"known".intern().length()', 5), ('"😀".intern().charAt(0)', folder._JavaChar('\ud83d')),
    ('"x".toString().intern().concat("y")', 'xy'),
])
def test_existing_value_consumers_use_content_without_reference_claims(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected) and result == expected


@pytest.mark.parametrize('method', ['toString', 'intern'])
def test_original_index_returns_actual_rhs_before_original_fold(method):
    source = ('class C { void m() {\nString value = "known";\n'
              'String result = value.' + method + '();\n} }')
    index = folder.JavaConstIndex(source, (1, 4))
    assert index.ok
    raw = index.rhs_at(2, 'value')
    result = index.rhs_at(3, 'result')
    assert raw is not None and result is not None
    known = folder.fold_expr(raw, lambda _name, _depth: folder.REFUSE)
    assert known == 'known'
    folded = folder.fold_expr(result, lambda name, _depth:
                              known if name == 'value' else folder.REFUSE)
    assert type(folded) is str and folded == 'known'


@pytest.mark.parametrize('method', ['toString', 'intern'])
def test_receiver_lookup_occurs_once_and_exceptions_are_not_relabelled(method):
    seen = []

    def resolve(name, _depth):
        seen.append(name)
        return 'known'

    assert folder.fold_expr(_node('value.' + method + '()'), resolve) == 'known'
    assert seen == ['value']

    def failing(_name, _depth):
        raise RuntimeError('owned String identity lookup fault')

    with pytest.raises(RuntimeError, match='owned String identity lookup fault'):
        folder.fold_expr(_node('value.' + method + '()'), failing, allow_taint_free=True)


@pytest.mark.parametrize('expression,expected', [
    ('-2147483648 / -1', -2147483648), ('"ab".repeat(2)', 'abab'),
    ('"A😀B".codePointAt(1)', 128512), ('(java.lang.String) "known"', 'known'),
])
def test_current_neighbors_remain_unchanged(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected) and result == expected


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
