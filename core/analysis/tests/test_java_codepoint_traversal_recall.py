"""One cause: concrete Java String code-point traversal preserves UTF-16 boundaries."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PINS = ('ANALYSIS_CODEPOINT_EXPECTED_ROOT', 'ANALYSIS_CODEPOINT_FOLD_SHA256')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty code-point diagnostic pins'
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



_AT = [("A😀B", 0, 65), ("A😀B", 1, 128512), ("A😀B", 2, 56832),
       ("A😀B", 3, 66), ("abc", 2, 99)]
_BEFORE = [("A😀B", 1, 65), ("A😀B", 2, 55357), ("A😀B", 3, 128512),
           ("A😀B", 4, 66), ("abc", 3, 99)]
_COUNT = [("A😀B", 0, 4, 3), ("A😀B", 1, 3, 1), ("A😀B", 1, 2, 1),
          ("A😀B", 2, 3, 1), ("A😀B", 0, 2, 2), ("A😀B", 2, 4, 2),
          ("A😀B", 1, 1, 0), ("A😀B", 4, 4, 0), ("", 0, 0, 0)]
_OFFSET = [("A😀B", 0, 0, 0), ("A😀B", 0, 1, 1), ("A😀B", 0, 2, 3),
           ("A😀B", 0, 3, 4), ("A😀B", 4, -1, 3), ("A😀B", 4, -2, 1),
           ("A😀B", 4, -3, 0), ("A😀B", 2, 1, 3), ("A😀B", 2, -1, 1),
           ("A😀B", 1, 1, 3), ("A😀B", 3, -1, 1), ("", 0, 0, 0)]


@pytest.mark.parametrize('receiver,index,expected', _AT,
                         ids=[f'at-{i}' for i in range(len(_AT))])
def test_original_literal_code_point_at(receiver, index, expected):
    result = _fold(_literal(receiver) + f'.codePointAt({index})')
    assert type(result) is int
    assert result == expected


@pytest.mark.parametrize('receiver,index,expected', _BEFORE,
                         ids=[f'before-{i}' for i in range(len(_BEFORE))])
def test_original_literal_code_point_before(receiver, index, expected):
    result = _fold(_literal(receiver) + f'.codePointBefore({index})')
    assert type(result) is int
    assert result == expected


@pytest.mark.parametrize('receiver,lo,hi,expected', _COUNT,
                         ids=[f'count-{i}' for i in range(len(_COUNT))])
def test_original_literal_code_point_count(receiver, lo, hi, expected):
    result = _fold(_literal(receiver) + f'.codePointCount({lo}, {hi})')
    assert type(result) is int
    assert result == expected


@pytest.mark.parametrize('receiver,index,offset,expected', _OFFSET,
                         ids=[f'offset-{i}' for i in range(len(_OFFSET))])
def test_original_literal_offset_by_code_points(receiver, index, offset, expected):
    result = _fold(_literal(receiver) + f'.offsetByCodePoints({index}, {offset})')
    assert type(result) is int
    assert result == expected


_UNITS = [
    ('\ud800\udc00', 'codePointAt(0)', 65536),
    ('\ud800\udc00', 'codePointBefore(2)', 65536),
    ('\ud800\udc00', 'codePointCount(0, 2)', 1),
    ('\ud800\udc00', 'offsetByCodePoints(0, 1)', 2),
    ('\ud800', 'codePointAt(0)', 55296),
    ('\ud800', 'codePointBefore(1)', 55296),
    ('\ud800', 'codePointCount(0, 1)', 1),
    ('\ud800', 'offsetByCodePoints(1, -1)', 0),
    ('\udc00', 'codePointAt(0)', 56320),
    ('\udc00', 'codePointBefore(1)', 56320),
    ('\udc00\ud800', 'codePointCount(0, 2)', 2),
    ('\udc00\ud800', 'offsetByCodePoints(0, 2)', 2),
    ('\x00', 'codePointAt(0)', 0),
]


@pytest.mark.parametrize('receiver,call,expected', _UNITS,
                         ids=[f'units-{i}' for i in range(len(_UNITS))])
def test_original_name_seam_preserves_lone_and_split_surrogate_units(receiver, call, expected):
    result = _fold('receiver.' + call, {'receiver': receiver})
    assert type(result) is int
    assert result == expected


_INVALID = ['codePointAt(-1)', 'codePointAt(4)', 'codePointBefore(0)',
            'codePointBefore(5)', 'codePointCount(-1, 1)', 'codePointCount(2, 1)',
            'codePointCount(0, 5)', 'offsetByCodePoints(-1, 0)',
            'offsetByCodePoints(5, 0)', 'offsetByCodePoints(0, -1)',
            'offsetByCodePoints(4, 1)', 'offsetByCodePoints(0, 4)',
            'offsetByCodePoints(0, 2147483647)',
            'offsetByCodePoints(4, -2147483648)']


@pytest.mark.parametrize('call', _INVALID)
def test_invalid_ranges_and_huge_offsets_remain_unknown(call):
    assert _fold('"A😀B".' + call) is folder.REFUSE


@pytest.mark.parametrize('receiver,call,expected', [
    ('a' * 4096, 'codePointCount(0, 4096)', 4096),
    ('😀' * 2048, 'codePointCount(0, 4096)', 2048),
    ('😀' * 2048, 'offsetByCodePoints(0, 2048)', 4096),
    ('😀' * 2048, 'offsetByCodePoints(4096, -2048)', 0),
    ('😀' * 2048, 'codePointAt(4094)', 128512),
    ('😀' * 2048, 'codePointBefore(4096)', 128512),
], ids=[f'bound-{i}' for i in range(6)])
def test_whole_input_unit_bound_is_admitted(receiver, call, expected):
    result = _fold('receiver.' + call, {'receiver': receiver})
    assert type(result) is int
    assert result == expected


@pytest.mark.parametrize('receiver', ['a' * 4097, '😀' * 2049])
@pytest.mark.parametrize('call', ['codePointAt(0)', 'codePointBefore(1)',
                                  'codePointCount(0, 0)', 'offsetByCodePoints(0, 0)'])
def test_overbound_inputs_refuse_without_truncation(receiver, call):
    assert _fold('receiver.' + call, {'receiver': receiver}) is folder.REFUSE


@pytest.mark.parametrize('call', ['codePointAt(0)', 'codePointBefore(0)',
                                  'codePointCount(0, 1)', 'offsetByCodePoints(0, 1)'])
def test_empty_input_invalid_bounds_refuse(call):
    assert _fold('"".' + call) is folder.REFUSE


_BAD_INDEX = [True, False, 1.0, '1', None, folder.TAINT_FREE, folder.REFUSE,
              folder._JavaChar('a'), _Count(1), 2147483648, -2147483649]


@pytest.mark.parametrize('value', _BAD_INDEX,
                         ids=[f'domain-{i}' for i in range(len(_BAD_INDEX))])
@pytest.mark.parametrize('allow', [False, True])
@pytest.mark.parametrize('call', ['codePointAt(value)', 'codePointBefore(value)',
                                  'codePointCount(0, value)', 'offsetByCodePoints(0, value)'])
def test_noncanonical_argument_domains_never_become_known_or_clean(value, allow, call):
    assert _fold('"abc".' + call, {'value': value},
                 allow_taint_free=allow) is folder.REFUSE


@pytest.mark.parametrize('value', [None, folder.TAINT_FREE, folder.REFUSE, True,
                                   1, folder._JavaChar('a'), _Text('abc')],
                         ids=[f'receiver-{i}' for i in range(7)])
@pytest.mark.parametrize('allow', [False, True])
def test_non_string_receivers_refuse_before_abstract_propagation(value, allow):
    assert _fold('receiver.codePointCount(0, 1)', {'receiver': value},
                 allow_taint_free=allow) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    '"abc".codePointAt()', '"abc".codePointAt(0, 1)',
    '"abc".codePointBefore()', '"abc".codePointCount(0)',
    '"abc".codePointCount(0, 1, 2)', '"abc".offsetByCodePoints(0)',
    '"abc".codePointAt(0L)', '"abc".codePointAt(unknown)',
    'String.codePointCount(0, 1)', '"abc".codePoints()',
])
def test_wrong_arity_long_unknown_and_other_methods_remain_unsupported(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"A😀B".codePointAt(/* unit */ 1)', 128512),
    ('"A😀B".codePointBefore(3 /* end */)', 128512),
    ('"A😀B".codePointCount(/* lo */ 0, /* hi */ 4)', 3),
    ('"A😀B".offsetByCodePoints(0, /* points */ 2)', 3),
])
def test_trivia_does_not_change_real_argument_arity(expression, expected):
    assert _fold(expression) == expected


@pytest.mark.parametrize('expression,expected', [
    ('"A😀B".codePointCount(0, 4) == 3 ? "right" : "wrong"', 'right'),
    ('"A😀B".codePointAt(1) == 128512', True),
    ('"A😀B".codePointBefore(3) == 128512', True),
    ('"A😀B".offsetByCodePoints(0, 2) + 1', 4),
])
def test_original_branch_and_numeric_consumers_observe_code_points(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected)
    assert result == expected


@pytest.mark.parametrize('expression,expected', [
    ('"A😀B".codePointAt(1)', 128512),
    ('"A😀B".codePointBefore(3)', 128512),
    ('"A😀B".codePointCount(0, 4)', 3),
    ('"A😀B".offsetByCodePoints(0, 2)', 3),
])
def test_actual_original_index_returns_ast_then_original_fold(expression, expected):
    source = 'void m() {\n int value = ' + expression + ';\n}'
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    rhs = index.rhs_at(2, 'value')
    assert rhs is not None and hasattr(rhs, 'type')
    result = folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE)
    assert type(result) is int
    assert result == expected


@pytest.mark.parametrize('source', [
    'int value = "x".codePointAt(;', 'int value = "x".codePointCount(0, ;',
    'int value = "x".offsetByCodePoints(0, ;',
])
def test_malformed_source_has_no_admitted_original_index(source):
    index = folder.JavaConstIndex(source, (1, 1))
    assert not index.ok
    assert index.rhs_at(1, 'value') is None


@pytest.mark.parametrize('expression,expected', [
    ('"😀".length()', 2), ('"😀".charAt(0)', folder._JavaChar('\ud83d')),
    ('"😀".substring(0, 1)', '\ud83d'), ('"ab".repeat(2)', 'abab'),
    ('"ababa".replace("aba", "x")', 'xba'), ('"abc".indexOf("b")', 1),
    ('true | false', True), ('1 << 3', 8),
    ('-2147483648 / -1', -2147483648), ('-2147483648 % -1', 0),
])
def test_original_unit_string_and_numeric_neighbors_are_unchanged(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected)
    assert result == expected
    assert _fold('"x" == "x"') is folder.REFUSE


def test_original_name_lookups_keep_receiver_then_argument_order():
    observed = []
    def lookup(name, _depth):
        observed.append(name)
        return {'receiver': 'A😀B', 'lo': 0, 'hi': 4}[name]
    result = folder.fold_expr(_node('receiver.codePointCount(lo, hi)'), lookup)
    assert result == 3
    assert observed == ['receiver', 'lo', 'hi']


def test_original_resolver_exception_is_not_relabelled_known_or_clean():
    def lookup(name, _depth):
        if name == 'receiver':
            return 'abc'
        raise RuntimeError('resolver refuses index')
    with pytest.raises(RuntimeError, match='resolver refuses index'):
        folder.fold_expr(_node('receiver.codePointAt(index)'), lookup,
                         allow_taint_free=True)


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
