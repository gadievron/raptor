"""One cause: concrete Java String repetition preserves UTF-16 units."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PINS = ('ANALYSIS_REPEAT_EXPECTED_ROOT', 'ANALYSIS_REPEAT_FOLD_SHA256')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty repeat diagnostic pins'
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


class _Text(str):
    pass


class _Count(int):
    pass


_LITERAL_CASES = [
    ('', 0, ''), ('', 1, ''), ('', 2147483647, ''),
    ('a', 0, ''), ('a', 1, 'a'), ('a', 3, 'aaa'),
    ('ab', 3, 'ababab'), ('aaaa', 2, 'aaaaaaaa'),
    ('a\n', 2, 'a\na\n'), ('"', 2, '""'), ('\\', 2, '\\\\'),
    ('😀', 0, ''), ('😀', 1, '😀'), ('😀', 2, '😀😀'),
    ('é', 2, 'éé'),
]


@pytest.mark.parametrize('receiver,count,expected', _LITERAL_CASES,
                         ids=[f'literal-{i}' for i in range(len(_LITERAL_CASES))])
def test_original_api_known_literal_repetition(receiver, count, expected):
    result = _fold(_literal(receiver) + f'.repeat({count})')
    assert type(result) is str
    assert result == expected


_UNIT_CASES = [
    ('\udc00\ud800', 2, '\udc00𐀀\ud800'),
    ('\ud800', 2, '\ud800\ud800'),
    ('\udc00', 2, '\udc00\udc00'),
    ('\ud83d\ude00', 2, '😀😀'),
    ('😀', 2, '😀😀'),
    ('x\ud800', 2, 'x\ud800x\ud800'),
    ('\udc00x\ud800', 2, '\udc00x𐀀x\ud800'),
    ('\udc00\ud800', 0, ''),
]


@pytest.mark.parametrize('receiver,count,expected', _UNIT_CASES,
                         ids=[f'units-{i}' for i in range(len(_UNIT_CASES))])
def test_original_name_seam_preserves_cross_repeat_utf16_boundaries(receiver, count, expected):
    result = _fold('receiver.repeat(count)', {'receiver': receiver, 'count': count})
    assert type(result) is str
    assert result == expected


_BOUND_CASES = [
    ('a' * 4096, 1, 'a' * 4096),
    ('a' * 2048, 2, 'a' * 4096),
    ('😀' * 2048, 1, '😀' * 2048),
    ('😀' * 1024, 2, '😀' * 2048),
    ('', 2147483647, ''), ('a', 4096, 'a' * 4096),
    ('', 0, ''), ('a' * 4096, 0, ''),
]


@pytest.mark.parametrize('receiver,count,expected', _BOUND_CASES,
                         ids=[f'bound-{i}' for i in range(len(_BOUND_CASES))])
def test_full_input_and_output_unit_bound_is_admitted(receiver, count, expected):
    result = _fold('receiver.repeat(count)', {'receiver': receiver, 'count': count})
    assert type(result) is str
    assert result == expected


_REFUSED_WORK = [
    ('a' * 4097, 0), ('😀' * 2049, 0), ('a', 4097), ('ab', 2049),
    ('😀', 2049), ('', -1), ('a', -2147483648), ('', 2147483648),
    ('', -2147483649), ('a' * 4096, 2147483647),
]


@pytest.mark.parametrize('receiver,count', _REFUSED_WORK,
                         ids=[f'work-{i}' for i in range(len(_REFUSED_WORK))])
def test_negative_or_out_of_domain_work_refuses_without_truncating(receiver, count):
    assert _fold('receiver.repeat(count)', {'receiver': receiver, 'count': count}) is folder.REFUSE


_RECEIVER_DOMAINS = [folder.TAINT_FREE, folder._JavaChar('a'), _Text('a'), None, True, 1, ()]
_COUNT_DOMAINS = [folder.TAINT_FREE, folder._JavaChar('a'), True, None, '2', 2.0,
                  _Count(2), (), folder.REFUSE]


@pytest.mark.parametrize('abstract', [False, True])
@pytest.mark.parametrize('receiver', _RECEIVER_DOMAINS,
                         ids=[f'receiver-{i}' for i in range(len(_RECEIVER_DOMAINS))])
def test_non_plain_string_receiver_never_gains_known_or_abstract_result(receiver, abstract):
    assert _fold('receiver.repeat(count)', {'receiver': receiver, 'count': 2},
                 allow_taint_free=abstract) is folder.REFUSE


@pytest.mark.parametrize('abstract', [False, True])
@pytest.mark.parametrize('count', _COUNT_DOMAINS,
                         ids=[f'count-{i}' for i in range(len(_COUNT_DOMAINS))])
def test_non_canonical_count_never_coerces(count, abstract):
    assert _fold('receiver.repeat(count)', {'receiver': 'a', 'count': count},
                 allow_taint_free=abstract) is folder.REFUSE


_UNSUPPORTED = [
    '"a".repeat()', '"a".repeat(1, 2)', '"a".repeat(1L)',
    "'a'.repeat(2)", 'String.repeat(2)', '"a".repeat(1.0)',
    '"a".repeat(true)', '"a".repeat(null)', '"a".repeat("2")',
    '"".repeat(-1)', '"a".repeat(-1)', '"a".repeat(unknown)',
    'unknown.repeat(2)', '"a".repeat(count + unknown)',
    '"a".replaceAll("a", "x")', '"a".repeat(0x80000000)',
]


@pytest.mark.parametrize('abstract', [False, True])
@pytest.mark.parametrize('expression', _UNSUPPORTED,
                         ids=[f'unsupported-{i}' for i in range(len(_UNSUPPORTED))])
def test_unknown_char_long_regex_and_arity_paths_remain_refused(expression, abstract):
    assert _fold(expression, allow_taint_free=abstract) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    '"ab".repeat(/* times */ 2)',
    '"ab".repeat(// times\n2)',
    '"ab".repeat(/* left */ 2 /* right */)',
])
def test_argument_trivia_preserves_one_real_parameter(expression):
    assert _fold(expression) == 'abab'


@pytest.mark.parametrize('expression,expected', [
    ('"a".repeat(2).equals("aa") ? "yes" : "no"', 'yes'),
    ('"😀".repeat(2).length() == 4 ? "yes" : "no"', 'yes'),
    ('"ab".repeat(2).indexOf("ba")', 1),
    ('"a".repeat(2).concat("b")', 'aab'),
])
def test_original_branch_and_existing_consumers_observe_repeated_value(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected)
    assert result == expected


@pytest.mark.parametrize('expression,expected', [
    ('"ab".repeat(2)', 'abab'), ('"".repeat(2147483647)', ''),
    ('"😀".repeat(2)', '😀😀'),
])
def test_original_index_rhs_is_ast_then_original_fold(expression, expected):
    source = 'class C { void m() {\n String value = ' + expression + ';\n} }'
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    rhs = index.rhs_at(2, 'value')
    assert rhs is not None and not isinstance(rhs, (str, int, bool))
    result = folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE)
    assert type(result) is str
    assert result == expected


@pytest.mark.parametrize('source', [
    'class C { void m() { String value = "a".repeat(; } }',
    'class C { void m() { String value = "a".repeat(2; } }',
    'class C { void m() { String value = "a".repeat(,2); } }',
])
def test_malformed_source_has_no_admitted_original_index(source):
    index = folder.JavaConstIndex(source, (1, 1))
    assert not index.ok
    assert index.rhs_at(1, 'value') is None


@pytest.mark.parametrize('expression,expected', [
    ('"abc".replace("b", "x")', 'axc'),
    ('"abc".substring(1)', 'bc'), ('"😀".length()', 2),
    ('"abc".indexOf("b")', 1), ('"abc".equalsIgnoreCase("ABC")', True),
    ('"ab".startsWith("a")', True), ('"abc".hashCode()', 96354),
    ('1 << 2', 4), ('true | false', True), ('" a ".trim()', 'a'),
    ('-2147483648 / -1', -2147483648), ('-2147483648 % -1', 0),
])
def test_predecessor_string_numeric_and_boolean_models_are_preserved(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected)
    assert result == expected


def test_original_receiver_then_count_lookup_order():
    seen = []

    def resolve(name, _depth):
        seen.append(name)
        return {'receiver': 'a', 'count': 2}.get(name, folder.REFUSE)

    assert folder.fold_expr(_node('receiver.repeat(count)'), resolve) == 'aa'
    assert seen == ['receiver', 'count']


def test_count_lookup_error_is_not_silently_relabelled_known_or_taint_free():
    def resolve(name, _depth):
        if name == 'receiver':
            return 'a'
        raise RuntimeError('owned repeat count lookup fault')

    with pytest.raises(RuntimeError, match='owned repeat count lookup fault'):
        folder.fold_expr(_node('receiver.repeat(count)'), resolve, allow_taint_free=True)


def test_output_bound_refusal_does_not_invoke_output_constructor(monkeypatch):
    def forbidden_output(_units):
        pytest.fail('oversized repeated output must not be constructed')

    monkeypatch.setattr(folder, '_string_from_utf16_units', forbidden_output)
    assert _fold('receiver.repeat(count)', {'receiver': 'a' * 4096, 'count': 4096}) is folder.REFUSE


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
