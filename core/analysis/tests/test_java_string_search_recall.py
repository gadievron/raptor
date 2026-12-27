"""One cause: concrete Java String subsequence searches return UTF-16 offsets."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_SEARCH_EXPECTED_ROOT', 'ANALYSIS_SEARCH_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty search diagnostic pins'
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
    ('"".indexOf("")', 0), ('"".lastIndexOf("")', 0),
    ('"abc".indexOf("")', 0), ('"abc".lastIndexOf("")', 3),
    ('"".indexOf("a")', -1), ('"".lastIndexOf("a")', -1),
    ('"abc".indexOf("abc")', 0), ('"abc".lastIndexOf("abc")', 0),
    ('"ababa".indexOf("aba")', 0), ('"ababa".lastIndexOf("aba")', 2),
    ('"abc".indexOf("b")', 1), ('"abc".lastIndexOf("b")', 1),
    ('"abc".indexOf("abcd")', -1), ('"abc".lastIndexOf("abcd")', -1),
    ('"abc".indexOf("A")', -1), ('"abc".lastIndexOf("A")', -1),
    ('"éxé".indexOf("é")', 0), ('"éxé".lastIndexOf("é")', 2),
    ('"é".indexOf("é")', -1), ('"é".lastIndexOf("é")', -1),
    ('"😀x😀".indexOf("😀")', 0), ('"😀x😀".lastIndexOf("😀")', 3),
    ('"😀x😀".indexOf("x")', 2), ('"😀x😀".lastIndexOf("x")', 2),
    ('"😀😀".indexOf("")', 0), ('"😀😀".lastIndexOf("")', 4),
    ('"abc".indexOf(/* one argument */ "b")', 1),
    ('"abc".lastIndexOf(// one argument\n"b")', 1),
])
def test_original_api_returns_exact_utf16_subsequence_offsets(expression, expected):
    value = _fold(expression)
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('expression,expected', [
    ('"😀".indexOf("😀".substring(0, 1))', 0),
    ('"😀".lastIndexOf("😀".substring(0, 1))', 0),
    ('"😀".indexOf("😀".substring(1))', 1),
    ('"😀".lastIndexOf("😀".substring(1))', 1),
    ('"😀😀".lastIndexOf("😀".substring(0, 1))', 2),
    ('"😀😀".lastIndexOf("😀".substring(1))', 3),
    ('"😀".indexOf(String.valueOf("😀".charAt(1)))', 1),
    ('"😀".lastIndexOf(String.valueOf("😀".charAt(0)))', 0),
    ('"😀".substring(0, 1).concat("😀".substring(1)).indexOf("😀")', 0),
    ('"😀".indexOf("😀".substring(0, 1).concat("😀".substring(1)))', 0),
])
def test_original_string_operations_preserve_partial_and_recombined_units(expression, expected):
    value = _fold(expression)
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('method', ['indexOf', 'lastIndexOf'])
@pytest.mark.parametrize('left,right,expected', [
    ('😀', chr(0xD83D), 0), ('😀', chr(0xDE00), 1),
    (chr(0xD83D) + chr(0xDE00), '😀', 0),
    ('😀', chr(0xD83D) + chr(0xDE00), 0),
    (chr(0xD83D), '😀', -1), (chr(0xDE00), '😀', -1),
])
def test_original_constant_name_seam_keeps_unsigned_unit_identity(method, left, right, expected):
    value = _fold('left.' + method + '(right)', {'left': left, 'right': right})
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('method,left,right,expected', [
    ('indexOf', 'a' * 4095 + 'b', 'b', 4095),
    ('lastIndexOf', 'a' * 4095 + 'b', 'b', 4095),
    ('indexOf', 'a' * 4096, 'a' * 4096, 0),
    ('lastIndexOf', 'a' * 4096, 'a' * 4096, 0),
    ('indexOf', '😀' * 2048, '😀', 0),
    ('lastIndexOf', '😀' * 2048, '😀', 4094),
    ('indexOf', '😀' * 2048, '', 0),
    ('lastIndexOf', '😀' * 2048, '', 4096),
])
def test_full_work_bound_returns_complete_offsets(method, left, right, expected):
    value = _fold('left.' + method + '(right)', {'left': left, 'right': right})
    assert type(value) is int
    assert value == expected


@pytest.mark.parametrize('method', ['indexOf', 'lastIndexOf'])
@pytest.mark.parametrize('left,right', [
    ('a' * 4097, 'a'), ('a', 'a' * 4097),
    ('😀' * 2049, '😀'), ('😀', '😀' * 2049),
    ('a' * 4095 + '😀', 'a'), ('a', 'a' * 4095 + '😀'),
    ('a' * 4097, ''), ('', 'a' * 4097),
])
def test_over_work_bound_refuses_without_searching_truncated_operands(method, left, right):
    assert _fold('left.' + method + '(right)', {'left': left, 'right': right}) is folder.REFUSE


@pytest.mark.parametrize('method', ['indexOf', 'lastIndexOf'])
@pytest.mark.parametrize('receiver,arguments', [
    ('"abc"', ''), ('"abc"', '"a", 0'),
    ('"abc"', 'unknown'), ('unknown', '"a"'),
    ('"abc"', 'null'), ('"abc"', '1'),
    ('"abc"', 'true'), ('"abc"', "'a'"),
    ("'a'", '"a"'), ('"abc".charAt(0)', '"a"'),
    ('String', '"a"'),
])
def test_arity_domains_and_selected_offset_capability(method, receiver, arguments):
    value = _fold(receiver + '.' + method + '(' + arguments + ')')
    if receiver == '"abc"' and arguments == '"a", 0':
        # Explicit UNKNOWN -> known transition for these two offset overloads.
        assert type(value) is int
        assert value == 0
    elif receiver == '"abc"' and arguments == '1':
        # Explicit int-codepoint capability transition: no U+0001 unit
        # exists in this String; Java returns -1 for either search.
        assert type(value) is int
        assert value == -1
    else:
        assert value is folder.REFUSE


@pytest.mark.parametrize('method', ['indexOf', 'lastIndexOf'])
@pytest.mark.parametrize('receiver,argument', [
    (folder.TAINT_FREE, 'a'), ('a', folder.TAINT_FREE),
    (folder.TAINT_FREE, folder.TAINT_FREE),
    (folder._JavaChar('a'), 'a'), ('a', folder._JavaChar('a')),
    (None, 'a'), ('a', None),
])
def test_abstract_primitive_and_null_values_never_mint_offsets_or_clean_results(method, receiver, argument):
    expression = 'left.' + method + '(right)'
    values = {'left': receiver, 'right': argument}
    assert _fold(expression, values) is folder.REFUSE
    assert _fold(expression, values, allow_taint_free=True) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"😀x".indexOf("x") == 2 ? "selected" : "wrong"', 'selected'),
    ('"ababa".lastIndexOf("aba") + 1', 3),
    ('"abc".indexOf("z") < 0', True),
    ('"😀😀".lastIndexOf("") == 4', True),
    ('-"abc".indexOf("b")', -1),
])
def test_original_branch_and_integer_composition(expression, expected):
    value = _fold(expression)
    assert type(value) is type(expected)
    assert value == expected


def test_original_index_retains_real_local_search_definition():
    source = 'class C { void m() {\nint result = "😀x".indexOf("x");\n} }'
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    node = index.rhs_at(2, 'result')
    assert node is not None and node.text == '"😀x".indexOf("x")'.encode()
    assert folder.fold_expr(node, lambda _key, _depth: folder.REFUSE) == 2


@pytest.mark.parametrize('expression', ['"x"..indexOf("x")', '"x".<String,>lastIndexOf("x")'])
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
        if name is not None and name.text in (b'indexOf', b'lastIndexOf') and node.has_error:
            calls.append(node)
        stack.extend(node.named_children)
    if not calls:
        record_property('malformed_call_evidence', 'grammar rejection; errored call absent; fold not executed')
        return
    record_property('malformed_call_evidence', 'retained errored call; original fold executed')
    for node in calls:
        assert folder.fold_expr(node, lambda _key, _depth: folder.REFUSE) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"😀".length()', 2), ('"abc".substring(1)', 'bc'),
    ('"abc".equals("abc")', True), ('"abc".hashCode()', 96354),
    ('"abc".startsWith("ab")', True), ('"abc".endsWith("x")', False),
    ('"abc".compareTo("abz")', -23), ('~0', -1),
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
