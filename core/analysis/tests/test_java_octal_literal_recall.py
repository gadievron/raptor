"""One recall cause: bounded octal escapes preserve Java literal identity."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_OCTAL_EXPECTED_ROOT', 'ANALYSIS_OCTAL_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty octal diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _value_node(expression, *, malformed=False):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    source = 'class C { void m() { Object result = ' + expression + '; } }'
    tree = parser.parse(source.encode())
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
        assert tree.root_node.has_error, 'absent value requires honest grammar rejection'
        return None
    pytest.fail('original parser must retain valid expression')


def _fold(expression):
    return folder.fold_expr(_value_node(expression), lambda _name, _depth: folder.REFUSE)


@pytest.mark.parametrize('expression,expected', [
    (r'"\0"', '\0'), (r'"\00"', '\0'), (r'"\000"', '\0'),
    (r'"\1"', '\x01'), (r'"\7"', '\x07'), (r'"\10"', '\b'),
    (r'"\11"', '\t'), (r'"\12"', '\n'), (r'"\15"', '\r'),
    (r'"\37"', '\x1f'), (r'"\40"', ' '), (r'"\77"', '?'),
    (r'"\101"', 'A'), (r'"\123"', 'S'), (r'"\141"', 'a'),
    (r'"\200"', '\x80'), (r'"\377"', 'ÿ'),
    (r'"a\000b"', 'a\0b'), (r'"\101\102\103"', 'ABC'),
    (r'"\042\047"', '"\''), (r'"\134"', '\\'),
])
def test_original_api_decodes_known_octal_string_values(expression, expected):
    value = _fold(expression)
    assert type(value) is str
    assert value == expected


@pytest.mark.parametrize('expression,expected,number', [
    (r"'\0'", '\0', 0), (r"'\00'", '\0', 0), (r"'\000'", '\0', 0),
    (r"'\1'", '\x01', 1), (r"'\7'", '\x07', 7),
    (r"'\10'", '\b', 8), (r"'\37'", '\x1f', 31), (r"'\40'", ' ', 32),
    (r"'\77'", '?', 63), (r"'\101'", 'A', 65), (r"'\141'", 'a', 97),
    (r"'\200'", '\x80', 128), (r"'\377'", 'ÿ', 255),
    (r"'\047'", "'", 39), (r"'\134'", '\\', 92),
])
def test_original_char_provenance_and_numeric_comparison(expression, expected, number):
    value = _fold(expression)
    assert type(value) is folder._JavaChar
    assert value == expected
    assert _fold(expression + ' == ' + str(number)) is True


@pytest.mark.parametrize('expression,expected', [
    (r'"\400"', ' 0'), (r'"\777"', '?7'), (r'"\7777"', '?77'),
    (r'"\477"', "'7"), (r'"\478"', "'8"), (r'"\378"', '\x1f8'),
    (r'"\1234"', 'S4'), (r'"\0000"', '\0' + '0'),
    (r'"\0377"', '\x1f7'), (r'"\08"', '\0' + '8'),
    (r'"\09"', '\0' + '9'), (r'"\18"', '\x01' + '8'),
    (r'"\3788"', '\x1f88'), (r'"\700"', '80'),
])
def test_maximal_source_digit_consumption_matches_first_digit_bound(expression, expected):
    value = _fold(expression)
    assert type(value) is str
    assert value == expected


@pytest.mark.parametrize('expression,expected', [
    (r'"\101\102".equals("AB")', True),
    (r'"\101".equals("B")', False),
    (r'"\377".length()', 1),
    (r'"\400".length()', 2),
    (r'"\400".charAt(1)', '0'),
    (r'"\141".hashCode()', 97),
    (r'"\101".compareTo("Z")', -25),
    (r'"\101b".startsWith("A")', True),
    (r'"b\141".endsWith("a")', True),
    (r'"\141".equals("a") ? "selected" : "wrong"', 'selected'),
    (r"'\101' == 65 ? 7 : 8", 7),
    (r'"\141".concat("b")', 'ab'),
])
def test_original_expression_composition_uses_decoded_value(expression, expected):
    value = _fold(expression)
    if expression.endswith('.charAt(1)'):
        assert type(value) is folder._JavaChar
    else:
        assert type(value) is type(expected)
    assert value == expected


@pytest.mark.parametrize('expression,expected', [
    (r'"\\141"', '\\141'),
    (r'"\134141"', '\\141'),
    (r'"\134u0061"', '\\u0061'),
    (r'"\\0"', '\\0'),
    (r'"\134\141"', '\\a'),
])
def test_decoded_backslashes_never_trigger_a_second_escape_pass(expression, expected):
    assert _fold(expression) == expected


@pytest.mark.parametrize('source,expected', [
    (r'class C { void m() {' + '\n' + r'String result = "\141";' + '\n} }', 'a'),
    (r'class C { void m() {' + '\n' + r'int result = "\101".length();' + '\n} }', 1),
    (r'class C { void m() {' + '\n' + r'boolean result = "\141".equals("a");' + '\n} }', True),
])
def test_real_original_index_reads_the_original_assignment(source, expected):
    index = folder.JavaConstIndex(source, (1, 3))
    assert index.ok
    node = index.rhs_at(2, 'result')
    assert node is not None and node.start_point.row == 1
    value = folder.fold_expr(node, lambda _key, _depth: folder.REFUSE)
    assert type(value) is type(expected)
    assert value == expected


@pytest.mark.parametrize('expression', [
    r'"\u0061"', r"'\u0061'", r'"\\u0061"',
    '"""\n\\141\n"""',
    r'"\141" == "a"', r'"\141" != "b"',
    r"'\141' + 1", r"1 + '\141'", r"'\1' + '\1'",
    r'"\141".charAt(1)', r'"\141".charAt(-1)',
    r'"\141".equals(unknown)', r'unknown.equals("\141")',
])
def test_existing_unsupported_domains_never_become_clean_or_exact(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    r'"\8"', r'"\9"', r'"\q"', r'"\s"', r"'\400'", r"'\777'",
    r"'\08'", r"'\0000'", r"'\'", r'"abc\"',
])
def test_unsupported_or_invalid_literal_neighbors_refuse_without_fake_parser(expression, record_property):
    node = _value_node(expression, malformed=True)
    if node is None:
        record_property('qualification_scope', 'grammar_admission_guard; literal_fold_not_executed')
        return
    record_property('qualification_scope', 'retained_original_expression; original_fold_executed')
    assert folder.fold_expr(node, lambda _name, _depth: folder.REFUSE) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    (r'"\n"', '\n'), (r'"\t"', '\t'), (r'"\b"', '\b'), (r'"\f"', '\f'),
    (r'"\r"', '\r'), (r'"\""', '"'), (r'"\'"', "'"), (r'"\\"', '\\'),
    ('"plain"', 'plain'), ('1 + 2', 3), ("'A' == 65", True),
])
def test_existing_basic_literal_and_integer_neighbors_keep_values(expression, expected):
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
