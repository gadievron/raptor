"""Bounded String offset overloads use Java UTF-16/clamping semantics."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PINS = ('ANALYSIS_OFFSET_SEARCH_EXPECTED_ROOT', 'ANALYSIS_OFFSET_SEARCH_FOLD_SHA256')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty offset search diagnostic pins'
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
    ('"ababa".indexOf("ba", 0)', 1), ('"ababa".indexOf("ba", 2)', 3),
    ('"ababa".indexOf("ba", -1)', 1), ('"ababa".indexOf("ba", 5)', -1),
    ('"ababa".indexOf("", 2147483647)', 5), ('"ababa".indexOf("", -2147483648)', 0),
    ('"ababa".lastIndexOf("ba", 4)', 3), ('"ababa".lastIndexOf("ba", 2)', 1),
    ('"ababa".lastIndexOf("ba", 0)', -1), ('"ababa".lastIndexOf("ba", -1)', -1),
    ('"ababa".lastIndexOf("", 2147483647)', 5), ('"ababa".lastIndexOf("", -1)', -1),
    ('"ababa".startsWith("ba", 1)', True), ('"ababa".startsWith("ba", 2)', False),
    ('"ababa".startsWith("", 5)', True), ('"ababa".startsWith("", 6)', False),
    ('"ababa".startsWith("", -1)', False), ('"ababa".startsWith("longer", 0)', False),
])
def test_original_literal_offset_rules_do_not_borrow_python_negative_indices(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected) and result == expected


@pytest.mark.parametrize('method,offset,expected', [
    ('indexOf', 0, 0), ('indexOf', -1, 0), ('indexOf', 2147483647, 0),
    ('lastIndexOf', 0, 0), ('lastIndexOf', -1, -1), ('lastIndexOf', 2147483647, 0),
    ('startsWith', 0, True), ('startsWith', -1, False), ('startsWith', 1, False),
])
def test_empty_receiver_and_needle_keep_distinct_method_boundaries(method, offset, expected):
    result = _fold('receiver.' + method + '(needle, offset)',
                   {'receiver': '', 'needle': '', 'offset': offset})
    assert type(result) is type(expected) and result == expected


@pytest.mark.parametrize('method,offset,expected', [
    ('indexOf', 0, 1), ('indexOf', 2, 4), ('indexOf', 5, -1),
    ('lastIndexOf', 2147483647, 4), ('lastIndexOf', 3, 1), ('lastIndexOf', 0, -1),
    ('startsWith', 1, True), ('startsWith', 2, False), ('startsWith', 4, True),
])
def test_supplementary_matches_use_utf16_start_positions(method, offset, expected):
    result = _fold('receiver.' + method + '(needle, offset)',
                   {'receiver': 'A😀B😀C', 'needle': '😀', 'offset': offset})
    assert type(result) is type(expected) and result == expected


@pytest.mark.parametrize('method,needle,offset,expected', [
    ('indexOf', '\ude00', 0, 2), ('indexOf', '\ude00', 3, 5),
    ('lastIndexOf', '\ude00', 4, 2), ('lastIndexOf', '\ude00', 5, 5),
    ('startsWith', '\ude00', 2, True), ('indexOf', '\ud83d', 2, 4),
])
def test_single_surrogate_half_is_a_string_needle_not_a_codepoint_overload(method, needle, offset, expected):
    result = _fold('receiver.' + method + '(needle, offset)',
                   {'receiver': 'A😀B😀C', 'needle': needle, 'offset': offset})
    assert type(result) is type(expected) and result == expected


@pytest.mark.parametrize('expression,expected', [
    ('"ababa".indexOf("ba", 2) == 3 ? "found" : unknown', 'found'),
    ('"ababa".startsWith("ba", 1) ? "yes" : unknown', 'yes'),
    ('"ababa".lastIndexOf("ba", 2) + 1', 2),
])
def test_original_branch_and_numeric_consumers_observe_only_known_values(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected) and result == expected


def test_original_index_rhs_retains_ast_and_real_string_binding():
    source = ('class C { void m() {\nString text = "ababa";\n'
              'int result = text.indexOf("ba", 2);\n} }')
    index = folder.JavaConstIndex(source, (1, 4))
    assert index.ok
    raw = index.rhs_at(2, 'text')
    rhs = index.rhs_at(3, 'result')
    assert raw is not None and rhs is not None
    known = folder.fold_expr(raw, lambda _name, _depth: folder.REFUSE)
    assert known == 'ababa'
    assert folder.fold_expr(rhs, lambda name, _depth:
                            known if name == 'text' else folder.REFUSE) == 3


class _Index(int):
    pass


class _Text(str):
    pass


@pytest.mark.parametrize('method', ['startsWith', 'indexOf', 'lastIndexOf'])
@pytest.mark.parametrize('receiver', [None, folder.TAINT_FREE, folder._JavaChar('a'),
                                    _Text('abc'), True, 1])
def test_non_plain_string_receiver_stays_unknown_with_abstract_opt_in(method, receiver):
    assert _fold('receiver.' + method + '("a", 0)', {'receiver': receiver},
                 allow_taint_free=True) is folder.REFUSE


@pytest.mark.parametrize('method', ['startsWith', 'indexOf', 'lastIndexOf'])
@pytest.mark.parametrize('offset', [True, False, 1.0, '1', None, folder.TAINT_FREE,
                                  folder._JavaChar('a'), _Index(1), 2147483648, -2147483649])
@pytest.mark.parametrize('allow', [False, True])
def test_noncanonical_or_unknown_offset_never_becomes_a_known_or_abstract_result(method, offset, allow):
    assert _fold('"abc".' + method + '("a", offset)', {'offset': offset},
                 allow_taint_free=allow) is folder.REFUSE


@pytest.mark.parametrize('method', ['startsWith', 'indexOf', 'lastIndexOf'])
@pytest.mark.parametrize('argument', [None, folder.TAINT_FREE, folder._JavaChar('a'), _Text('a'), 97, True])
def test_unknown_or_nonstring_needle_does_not_enable_int_codepoint_overloads(method, argument):
    value = _fold('"abc".' + method + '(needle, 0)', {'needle': argument},
                  allow_taint_free=True)
    if method in ('indexOf', 'lastIndexOf') and type(argument) is int and argument == 97:
        # Known canonical int U+0061 now selects this exact supported
        # overload. startsWith and every other old nonstring guard refuse.
        assert type(value) is int
        assert value == 0
    else:
        assert value is folder.REFUSE


@pytest.mark.parametrize('expression', [
    '"abc".indexOf(97, 0)', '"abc".lastIndexOf(97, 0)', '"abc".startsWith(97, 0)',
    '"abc".indexOf("a", 0L)', '"abc".indexOf("a", unknown)',
    '"abc".indexOf("a", 0, 1)', '"abc".startsWith("a", 0, 1)',
    '"abc".endsWith("a", 0)', 'unknown.indexOf("a", 0)',
])
def test_other_overloads_arities_class_and_unknown_paths_remain_refused(expression):
    value = _fold(expression)
    if expression in ('"abc".indexOf(97, 0)', '"abc".lastIndexOf(97, 0)'):
        # Exact UNKNOWN -> 0 transition for the newly modelled int
        # overloads; all remaining old arity/type/unknown cases stay refused.
        assert type(value) is int
        assert value == 0
    else:
        assert value is folder.REFUSE


@pytest.mark.parametrize('method,expected', [('indexOf', 4095), ('lastIndexOf', 4095), ('startsWith', True)])
def test_complete_utf16_input_bound_is_supported(method, expected):
    result = _fold('receiver.' + method + '("a", 4095)', {'receiver': 'a' * 4096})
    assert type(result) is type(expected) and result == expected


@pytest.mark.parametrize('method', ['startsWith', 'indexOf', 'lastIndexOf'])
@pytest.mark.parametrize('receiver,needle', [('a' * 4097, ''), ('😀' * 2049, ''), ('a', 'a' * 4097)])
def test_overbound_inputs_refuse_even_if_an_empty_or_impossible_search_seems_simple(method, receiver, needle):
    assert _fold('receiver.' + method + '(needle, 0)',
                 {'receiver': receiver, 'needle': needle}) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"ababa".indexOf("ba")', 1), ('"ababa".lastIndexOf("ba")', 3),
    ('"ababa".startsWith("ab")', True), ('"ababa".endsWith("ba")', True),
    ('"x" + 3', 'x3'), ('"x".intern()', 'x'), ('-2147483648 / -1', -2147483648),
])
def test_single_argument_search_and_staged_predecessor_capabilities_are_unchanged(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected) and result == expected


def test_offset_branch_does_not_infer_string_reference_identity():
    assert _fold('("abc".startsWith("a", 0) ? "a" : "b") == "a"') is folder.REFUSE


@pytest.mark.parametrize('method', ['startsWith', 'indexOf', 'lastIndexOf'])
@pytest.mark.parametrize('offset', ['1L', '-1L', '0x1L', '(long) 1', '((long) 0)'])
def test_obvious_long_syntax_refuses_before_offset_value_admission(method, offset):
    assert _fold('"abc".' + method + '("a", ' + offset + ')') is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"abc".charAt(offset)', folder._JavaChar('b')),
    ('"abc".substring(offset, 2)', 'b'),
])
def test_existing_value_domain_index_models_keep_their_valid_call_contract(expression, expected):
    result = _fold(expression, {'offset': 1})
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
