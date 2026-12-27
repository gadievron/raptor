"""One cause: bounded concrete Java literal replacement uses UTF-16 units."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PINS = ('ANALYSIS_REPLACE_EXPECTED_ROOT', 'ANALYSIS_REPLACE_FOLD_SHA256')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty replacement diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _node(expression):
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
    pytest.fail('original parser must retain expression')


def _fold(expression, values=None, *, allow_taint_free=False):
    table = values or {}
    return folder.fold_expr(
        _node(expression), lambda key, _depth: table.get(key, folder.REFUSE),
        allow_taint_free=allow_taint_free,
    )


def _literal(value):
    escaped = value.replace('\\', '\\\\').replace('"', '\\"')
    escaped = escaped.replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
    return '"' + escaped + '"'


def _expression(receiver, target, replacement):
    return _literal(receiver) + '.replace(' + _literal(target) + ', ' + _literal(replacement) + ')'


class _Text(str):
    pass


_LITERALS = [
    ('', '', '', ''),
    ('', '', 'x', 'x'),
    ('abc', 'b', 'XY', 'aXYc'),
    ('aaaa', 'aa', 'b', 'bb'),
    ('ababa', 'aba', 'x', 'xba'),
    ('aaa', 'aa', 'x', 'xa'),
    ('abc', 'z', 'q', 'abc'),
    ('abc', '', '-', '-a-b-c-'),
    ('abc', 'b', '', 'ac'),
    ('abc', 'abc', '', ''),
    ('a"a', '"', 'x', 'axa'),
    ('a.a', '.', '$', 'a$a'),
    ('aaa', 'a', '$1', '$1$1$1'),
    ('a\\a', '\\', '$1', 'a$1a'),
    ('😀', '😀', 'x', 'x'),
    ('😀x😀', 'x', '😀', '😀😀😀'),
    ('é', 'é', 'x', 'é'),
    ('é', 'é', 'x', 'é'),
    ('😀', '', '-', '-\ud83d-\ude00-'),
    ('ab', 'ab', 'a', 'a'),
    ('aa', 'a', 'aa', 'aaaa'),
    ('a\na', '\n', '\t', 'a\ta'),
    ('abc', 'abc', 'abc', 'abc'),
]


@pytest.mark.parametrize('receiver,target,replacement,expected', _LITERALS,
                         ids=[f'literal-{i}' for i in range(len(_LITERALS))])
def test_original_api_literal_replacement_values(receiver, target, replacement, expected):
    value = _fold(_expression(receiver, target, replacement))
    assert type(value) is str
    assert value == expected


_UNITS = [
    ('😀', '\ud83d', 'x', 'x\ude00'),
    ('😀', '\ude00', 'x', '\ud83dx'),
    ('\ud83d\ude00', '😀', 'x', 'x'),
    ('😀', '', '.', '.\ud83d.\ude00.'),
    ('', '', '😀', '😀'),
    ('\ud83d', '\ud83d', '😀', '😀'),
    ('\ude00', '\ud83d', 'x', '\ude00'),
    ('\ud83dx\ude00', 'x', '', '😀'),
    ('😀😀', '\ud83d', '', '\ude00\ude00'),
    ('😀😀', '\ude00', '', '\ud83d\ud83d'),
    ('ababa', 'aba', 'x', 'xba'),
    ('aaaa', 'aa', '', ''),
    ('a', 'a', '\ud83d\ude00', '😀'),
]


@pytest.mark.parametrize('receiver,target,replacement,expected', _UNITS,
                         ids=[f'units-{i}' for i in range(len(_UNITS))])
def test_original_name_seam_preserves_unsigned_utf16_units(receiver, target, replacement, expected):
    value = _fold('receiver.replace(target, replacement)', {
        'receiver': receiver, 'target': target, 'replacement': replacement,
    })
    assert type(value) is str
    assert value == expected


_BOUNDS = [
    ('a' * 4096, 'a', 'b', 'b' * 4096),
    ('a', 'a', 'b' * 4096, 'b' * 4096),
    ('', '', 'b' * 4096, 'b' * 4096),
    ('😀' * 2048, '😀', 'a', 'a' * 2048),
    ('a' * 2048, 'a', '😀', '😀' * 2048),
    ('a' * 4096, '', '', 'a' * 4096),
    ('a' * 4096, 'x', 'b' * 4096, 'a' * 4096),
    ('a' * 4096, 'a' * 4096, '', ''),
]


@pytest.mark.parametrize('receiver,target,replacement,expected', _BOUNDS,
                         ids=[f'bound-{i}' for i in range(len(_BOUNDS))])
def test_whole_input_and_output_unit_bound_is_admitted(receiver, target, replacement, expected):
    value = _fold('receiver.replace(target, replacement)', {
        'receiver': receiver, 'target': target, 'replacement': replacement,
    })
    assert type(value) is str
    assert value == expected


_OVER_BOUNDS = [
    ('a' * 4097, 'a', 'b'),
    ('a', 'a' * 4097, 'b'),
    ('a', 'a', 'b' * 4097),
    ('😀' * 2049, 'a', 'b'),
    ('a', '😀' * 2049, 'b'),
    ('a', 'a', '😀' * 2049),
    ('a' * 4095 + '😀', 'a', 'b'),
    ('a', 'a' * 4095 + '😀', 'b'),
    ('a', 'a', 'b' * 4095 + '😀'),
    ('a' * 4096, '', 'x'),
    ('a' * 4096, 'a', 'bb'),
    ('a' * 4096, 'a', 'b' * 4096),
    ('😀' * 2048, '\ud83d', 'xx'),
    ('a', '', 'b' * 4096),
]


@pytest.mark.parametrize('receiver,target,replacement', _OVER_BOUNDS,
                         ids=[f'over-bound-{i}' for i in range(len(_OVER_BOUNDS))])
def test_work_limit_never_folds_truncated_inputs_or_large_output(receiver, target, replacement):
    assert _fold('receiver.replace(target, replacement)', {
        'receiver': receiver, 'target': target, 'replacement': replacement,
    }) is folder.REFUSE


@pytest.mark.parametrize('allow_taint_free', [False, True])
@pytest.mark.parametrize('role', ['receiver', 'target', 'replacement'])
@pytest.mark.parametrize('bad', [None, 1, False, folder.TAINT_FREE, folder._JavaChar('a'),
                                 _Text('a'), ('a',)],
                         ids=['null', 'int', 'bool', 'taint-free', 'char', 'subclass', 'tuple'])
def test_unknown_abstract_and_non_string_domains_remain_refused(allow_taint_free, role, bad):
    values = {'receiver': 'abc', 'target': 'a', 'replacement': 'b'}
    values[role] = bad
    assert _fold('receiver.replace(target, replacement)', values,
                 allow_taint_free=allow_taint_free) is folder.REFUSE


_UNSUPPORTED = [
    '"abc".replace()',
    '"abc".replace("a")',
    '"abc".replace("a", "b", "c")',
    '"abc".replace(unknown, "b")',
    'unknown.replace("a", "b")',
    '"abc".replace("a", unknown)',
    '"abc".replace(null, "b")',
    '"abc".replace("a", null)',
    '"abc".replace(1, "b")',
    '"abc".replace("a", true)',
    '\'a\'.replace("a", "b")',
    '"abc".replace(\'a\', "b")',
    '"abc".replace("a", \'b\')',
    '"abc".replaceAll("a", "b")',
    '"abc".replaceFirst("a", "b")',
    'String.replace("a", "b")',
]


@pytest.mark.parametrize('allow_taint_free', [False, True])
@pytest.mark.parametrize('expression', _UNSUPPORTED,
                         ids=[f'unsupported-{i}' for i in range(len(_UNSUPPORTED))])
def test_regex_char_arity_unknown_and_static_calls_do_not_gain_support(expression, allow_taint_free):
    assert _fold(expression, allow_taint_free=allow_taint_free) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"abc".replace(/* target */ "b", "x")', 'axc'),
    ('"abc".replace("b", // replacement\n"x")', 'axc'),
    ('"ab".replace(/* left */ "a" /* trail */, /* right */ "z")', 'zb'),
])
def test_argument_trivia_keeps_exactly_two_real_parameters(expression, expected):
    value = _fold(expression)
    assert type(value) is str and value == expected


_BRANCHES = [
    ('"a".replace("a", "b").equals("b") ? "right" : "wrong"', 'right'),
    ('"a".replace("a", "").isEmpty() ? "right" : "wrong"', 'right'),
    ('"😀".replace("😀", "x").length() == 1 ? "right" : "wrong"', 'right'),
    ('"ababa".replace("aba", "x").equals("xa") ? "wrong" : "right"', 'right'),
]


@pytest.mark.parametrize('expression,expected', _BRANCHES,
                         ids=[f'branch-{i}' for i in range(len(_BRANCHES))])
def test_original_branch_and_existing_consumers_observe_replacement(expression, expected):
    value = _fold(expression)
    assert type(value) is str
    assert value == expected


_INDEX_CASES = [
    ('"banana".replace("na", "x")', 'baxx'),
    ('"😀".replace("😀", "x")', 'x'),
    ('"ab".replace("", "-")', '-a-b-'),
]


@pytest.mark.parametrize('expression,expected', _INDEX_CASES,
                         ids=[f'index-{i}' for i in range(len(_INDEX_CASES))])
def test_actual_original_index_returns_ast_then_original_fold(expression, expected):
    source = 'class C { void m() {\nString result = ' + expression + ';\n} }'
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    node = index.rhs_at(2, 'result')
    assert node is not None and node.start_point.row == 1
    assert node.type == 'method_invocation'
    value = folder.fold_expr(node, lambda _name, _depth: folder.REFUSE)
    assert type(value) is str
    assert value == expected


@pytest.mark.parametrize('expression', [
    '"abc".replace(, "b")', '"abc".replace("a",)', '"abc".replace("a", "b"',
])
def test_malformed_source_cannot_be_admitted_by_original_index(expression):
    source = 'class C { void m() { Object result = ' + expression + '; } }'
    index = folder.JavaConstIndex(source, (1, 1))
    assert not index.ok


_NEIGHBORS = [
    ('"abc".indexOf("b")', 1),
    ('"aba".lastIndexOf("a")', 2),
    ('"😀".length()', 2),
    ('"abc".substring(1)', 'bc'),
    ('"a".concat("b")', 'ab'),
    ('" Aa ".trim()', 'Aa'),
    ('"ab".startsWith("a")', True),
    ('"ab".endsWith("b")', True),
    ('"abc".equalsIgnoreCase("ABC")', True),
    ('true & false', False),
    ('1 << 2', 4),
    ('"Aa".hashCode()', 2112),
]


@pytest.mark.parametrize('expression,expected', _NEIGHBORS,
                         ids=[f'neighbor-{i}' for i in range(len(_NEIGHBORS))])
def test_existing_string_numeric_and_eager_boolean_models_remain_unchanged(expression, expected):
    value = _fold(expression)
    assert type(value) is type(expected)
    assert value == expected


def test_known_name_callbacks_are_folded_in_original_receiver_argument_order():
    seen = []
    values = {'receiver': 'ab', 'target': 'a', 'replacement': 'x'}

    def resolve(name, _depth):
        seen.append(name)
        return values[name]

    value = folder.fold_expr(_node('receiver.replace(target, replacement)'), resolve)
    assert seen == ['receiver', 'target', 'replacement']
    assert type(value) is str and value == 'xb'


def test_original_resolver_exception_is_not_relabelled_known_or_taint_free():
    class ExpectedError(Exception):
        pass

    def resolve(name, _depth):
        if name == 'replacement':
            raise ExpectedError('owned replacement lookup failure')
        return {'receiver': 'ab', 'target': 'a'}[name]

    with pytest.raises(ExpectedError, match='owned replacement lookup failure'):
        folder.fold_expr(_node('receiver.replace(target, replacement)'), resolve,
                         allow_taint_free=True)


def test_expansion_refusal_does_not_construct_an_output_string(monkeypatch):
    def forbidden_output(_units):
        pytest.fail('over-bound output must not reach string construction')

    monkeypatch.setattr(folder, '_string_from_utf16_units', forbidden_output)
    assert _fold('receiver.replace(target, replacement)', {
        'receiver': 'a' * 4096, 'target': 'a', 'replacement': 'b' * 4096,
    }) is folder.REFUSE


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
