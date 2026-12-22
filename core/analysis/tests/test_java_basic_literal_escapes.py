"""One recall cause: the closed basic Java literal-escape subset."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_LITERAL_EXPECTED_ROOT', 'ANALYSIS_LITERAL_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty literal diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _expression(expression, malformed=False):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    tree = parser.parse(('class C { void m() { Object result = ' + expression + '; } }').encode())
    if not malformed:
        assert not tree.root_node.has_error, expression
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == 'variable_declarator':
            name = node.child_by_field_name('name')
            if name is not None and name.text == b'result':
                value = node.child_by_field_name('value')
                if value is not None:
                    return value
        stack.extend(node.named_children)
    if malformed:
        assert tree.root_node.has_error, 'absent expression requires honest parser rejection'
        return None
    pytest.fail('original parser must retain the valid expression')


def _fold(expression, malformed=False):
    return folder.fold_expr(_expression(expression, malformed), lambda _n, _d: folder.REFUSE)


# Escape variants are coverage of ONE cause, never separate defect credits.
@pytest.mark.parametrize('escape,expected', [
    ('b', '\b'), ('t', '\t'), ('n', '\n'), ('f', '\f'), ('r', '\r'),
    ('"', '"'), ("'", "'"), ('\\', '\\'),
])
def test_basic_escapes_preserve_string_value_and_char_provenance(escape, expected):
    spelling = '\\' + escape
    assert _fold('"' + spelling + '"') == expected
    value = _fold("'" + spelling + "'")
    assert type(value) is folder._JavaChar
    assert value == expected
    assert _fold("'" + spelling + "' == " + str(ord(expected))) is True
    assert _fold('"' + spelling + '".length()') == 1
    at = _fold('"' + spelling + '".charAt(0)')
    assert type(at) is folder._JavaChar and at == expected


@pytest.mark.parametrize('expression,expected', [
    (r'"a\n".concat("b")', 'a\nb'),
    (r'"a\n".charAt(1)', '\n'),
    (r'''"\n" + '\t' ''', '\n\t'),
    (r'"\\n".length()', 2),
    (r'"\\n".charAt(1)', 'n'),
    (r"'\n' != 10", False),
    (r"'\t' == '\t'", True),
    (r"'\n' == 10 ? 7 : 8", 7),
])
def test_actual_expression_composition(expression, expected):
    assert _fold(expression) == expected


@pytest.mark.parametrize('expression', [
    r'"\n" == "\n"', r'"\n" != "\t"',
    r"'\n' + '\t'", r"'\n' + 1", r"1 + '\n'",
    r'"\n".charAt(-1)', r'"\n".charAt(1)',
    r'"\n".length() + 2147483647',
    r'"\u0061"', r"'\u0061'",
    r'"\\u0061"', '"""\nhello\\n\n"""',
])
def test_unsupported_neighbors_remain_refused(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('expression', [r'"\q"', r"'\q'", r'"\8"', r'"abc\"', r"'\'", r"'\n\t'"])
def test_malformed_escape_neighbors_never_get_a_value(expression, record_property):
    node = _expression(expression, malformed=True)
    if node is None:
        record_property('refusal_evidence', 'parser rejection; no expression retained; fold not executed')
        return
    record_property('refusal_evidence', 'retained actual expression; original fold executed')
    assert folder.fold_expr(node, lambda _n, _d: folder.REFUSE) is folder.REFUSE


def test_space_escape_stays_outside_basic_subset(record_property):
    node = _expression(r'"\s"', malformed=True)
    if node is None:
        record_property('refusal_evidence', 'parser rejection of space escape; fold not executed')
        return
    record_property('refusal_evidence', 'retained actual space-escape expression; original fold executed')
    assert folder.fold_expr(node, lambda _n, _d: folder.REFUSE) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"plain"', 'plain'), ("'a'", 'a'), ('"a" + "b"', 'ab'),
    ('"abc".length()', 3), ("'A' == 65", True), ('1 + 2', 3),
])
def test_existing_literal_and_integer_positives(expression, expected):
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


@pytest.mark.parametrize('expression,expected,is_char', [
    (r'"\0"', '\0', False), (r'"\141"', 'a', False), (r"'\141'", 'a', True),
])
def test_octal_literal_capability_transition(expression, expected, is_char):
    value = _fold(expression)
    assert type(value) is (folder._JavaChar if is_char else str)
    assert value == expected
