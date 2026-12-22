"""One cause: known Java String values can supply exact equals predicates."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_EQUALS_EXPECTED_ROOT', 'ANALYSIS_EQUALS_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty equals diagnostic pins'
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
                # Use the original API's constant-name resolution seam.
                return folder.fold_expr(
                    value, lambda key, _depth: table.get(key, folder.REFUSE),
                    allow_taint_free=allow_taint_free,
                )
        stack.extend(node.named_children)
    pytest.fail('original parser must retain expression')


@pytest.mark.parametrize('expression,expected', [
    ('"".equals("")', True),
    ('"x".equals("x")', True),
    ('"x".equals("y")', False),
    ('"".equals("x")', False),
    ('"x".equals("")', False),
    ('"ABC".equals("abc")', False),
    ('"é".equals("é")', True),
    ('"é".equals("é")', False),
    ('"😀".equals("😀")', True),
    ('"😀".equals("𝄞")', False),
    (r'"\n".equals("\n")', True),
    (r'"\n".equals("\t")', False),
    ('"x".equals(/* actual String argument */ "x")', True),
    ('"x".equals(// actual String argument\n"y")', False),
    ('String.valueOf(\'a\').equals("a")', True),
    ('"a".equals(String.valueOf(\'a\'))', True),
])
def test_concrete_string_value_equality_is_an_exact_original_api_boolean(expression, expected):
    value = _fold(expression)
    assert type(value) is bool
    assert value is expected


@pytest.mark.parametrize('expression,expected', [
    ('"😀".substring(0, 1).concat("😀".substring(1)).equals("😀")', True),
    ('"😀".equals("😀".substring(0, 1).concat("😀".substring(1)))', True),
    ('"😀".substring(0, 1).equals("😀".substring(0, 1))', True),
    ('"😀".substring(1).equals("😀".substring(1))', True),
    ('"😀".substring(0, 1).equals("😀".substring(1))', False),
    ('"😀".substring(0, 1).equals("😀")', False),
    ('"😀x".substring(1).equals("😀".substring(1).concat("x"))', True),
    ('String.valueOf("😀".charAt(0)).equals("😀".substring(0, 1))', True),
])
def test_utf16_units_match_across_complete_pairs_and_lone_string_halves(expression, expected):
    value = _fold(expression)
    assert type(value) is bool
    assert value is expected


@pytest.mark.parametrize('expression,expected', [
    ('"allow".equals("allow") ? "selected" : "wrong"', 'selected'),
    ('"allow".equals("deny") ? "wrong" : "selected"', 'selected'),
    ('!"allow".equals("deny")', True),
    ('"x".equals("x") == true', True),
    ('"x".equals("y") != true', True),
    ('"x".equals("y") && unknown', False),
    ('"x".equals("x") || unknown', True),
])
def test_original_boolean_and_branch_composition(expression, expected):
    value = _fold(expression)
    assert type(value) is type(expected)
    assert value == expected


@pytest.mark.parametrize('left,right,expected', [
    ('same', 'same', True), ('left', 'right', False),
    ('😀', chr(0xD83D) + chr(0xDE00), True),
])
def test_original_constant_name_seam_preserves_string_units(left, right, expected):
    value = _fold('left.equals(right)', {'left': left, 'right': right})
    assert type(value) is bool
    assert value is expected


@pytest.mark.parametrize('expression', [
    '"x".equals()', '"x".equals("x", "x")',
    '"x".equals(unknown)', 'unknown.equals("x")',
    '"1".equals(1)', '"true".equals(true)', '"x".equals(null)',
    '"a".equals(\'a\')', "'a'.equals(\"a\")",
    '"x".charAt(0).equals("x")',
    '"😀".substring(0, 1).equals("😀".charAt(0))',
    'String.equals("x")', 'true.equals("true")',
    '"x" == "x"', '"x" != "y"',
    '"😀".substring(0, 2) == "😀"',
    r'"\u0061".equals("a")',
])
def test_unknown_boxed_char_type_arity_reference_and_unsupported_method_refusals(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('expression,values', [
    ('trusted.equals("x")', {'trusted': folder.TAINT_FREE}),
    ('"x".equals(trusted)', {'trusted': folder.TAINT_FREE}),
    ('trusted.equals(trusted)', {'trusted': folder.TAINT_FREE}),
    ('trusted.equals()', {'trusted': folder.TAINT_FREE}),
    ('trusted.equals("x", "x")', {'trusted': folder.TAINT_FREE}),
    ('"x".equals(trusted) == true', {'trusted': folder.TAINT_FREE}),
])
def test_abstract_taint_free_never_supplies_concrete_string_equality(expression, values):
    assert _fold(expression, values, allow_taint_free=True) is folder.REFUSE
    assert _fold(expression, values) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    '"x"..equals("x")', '"x".<String,>equals("x")',
    'trusted..equals("x")', 'trusted.<String,>equals("x")',
])
def test_retained_errored_equals_call_refuses_without_faking_parser_coverage(expression, record_property):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    tree = parser.parse(('class C { void m() { Object result = ' + expression + '; } }').encode())
    assert tree.root_node.has_error
    stack = [tree.root_node]
    errored = []
    while stack:
        node = stack.pop()
        name = node.child_by_field_name('name') if node.type == 'method_invocation' else None
        if name is not None and name.text == b'equals' and node.has_error:
            errored.append(node)
        stack.extend(node.named_children)
    if not errored:
        record_property('malformed_call_evidence', 'grammar rejection; no errored equals call retained; fold not executed')
        return
    record_property('malformed_call_evidence', 'retained errored equals call; original fold executed')
    for node in errored:
        assert folder.fold_expr(
            node, lambda key, _depth: folder.TAINT_FREE if key == 'trusted' else folder.REFUSE,
            allow_taint_free=True,
        ) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"".isEmpty()', True), ('"x".isEmpty()', False),
    ('"abc".length()', 3), ('"😀".length()', 2),
    ('" é ".trim()', 'é'), ('"abc".substring(1)', 'bc'),
    ('"abc".concat("x")', 'abcx'),
])
def test_existing_known_string_neighbors(expression, expected):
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


def test_octal_literal_string_equality_capability_transition():
    assert _fold(r'"\141".equals("a")') is True


def test_ascii_equals_ignore_case_capability_transition():
    assert _fold('"x".equalsIgnoreCase("X")') is True
