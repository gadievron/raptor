"""One cause: bounded non-decimal Java int literal value decoding."""

import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

_PIN_NAMES = ('ANALYSIS_NONDECIMAL_EXPECTED_ROOT', 'ANALYSIS_NONDECIMAL_FOLD_SHA256')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty nondecimal diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _expression(expression, malformed=False):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    tree = parser.parse(('class C { void m() { Object result = ' + expression + '; } }').encode())
    if malformed and tree.root_node.has_error:
        return None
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
    pytest.fail('original parser must retain actual expression')


def _fold(expression):
    return folder.fold_expr(_expression(expression), lambda _name, _depth: folder.REFUSE)


# Bases/variants cover one decoder cause, never three independent credits.
@pytest.mark.parametrize('expression,expected', [
    ('0xff', 255), ('0XDEAD', 57005), ('0x7fffffff', 2147483647),
    ('0x80000000', -2147483648), ('0xffffffff', -1),
    ('0x00ff_FF00', 16776960),
    ('0377', 255), ('017777777777', 2147483647),
    ('020000000000', -2147483648), ('037777777777', -1),
    ('00', 0),
    ('0b101010', 42), ('0B1111_0000', 240),
    ('0b10000000000000000000000000000000', -2147483648),
    ('0b11111111111111111111111111111111', -1),
    ('-0xff', -255), ('-0xffffffff', 1), ('(0xffffffff)', -1),
    ('0xff + 1', 256), ('0b1010 == 10', True), ('0377 != 255', False),
    ('0xff == 255 ? "hex" : "wrong"', 'hex'),
    ('0xffffffff < 0 ? 1 : 2', 1),
])
def test_original_api_decodes_known_nondecimal_signed32_values(expression, expected):
    value = _fold(expression)
    assert value == expected
    assert type(value) is type(expected)


@pytest.mark.parametrize('expression,expected', [
    ('0x7fff__ffff', 2147483647), ('0_377', 255),
])
def test_legal_underscore_spellings_follow_actual_grammar_capability(expression, expected, record_property):
    parser = folder._parser()
    assert parser is not None, 'original Java grammar required; unavailable is not a pass'
    # Use exactly the same complete source as _expression. A grammar that
    # rejects this legal spelling supplies no expression value evidence.
    source = 'class C { void m() { Object result = ' + expression + '; } }'
    tree = parser.parse(source.encode())
    if tree.root_node.has_error:
        index = folder.JavaConstIndex(source, (1, 1))
        assert index.ok is False
        assert index.rhs_at(1, 'result') is None
        record_property('qualification_scope',
                        'grammar_admission_guard; value_fold_not_executed')
        return
    value = _fold(expression)
    assert value == expected
    assert type(value) is type(expected)
    record_property('qualification_scope', 'actual_value_fold_qualified')


@pytest.mark.parametrize('expression,kind', [
    ('0xff', 'hex_integer_literal'), ('0b101', 'binary_integer_literal'),
    ('0377', 'octal_integer_literal'),
])
def test_original_parser_preserves_actual_numeral_kind(expression, kind):
    node = _expression(expression)
    assert node.type == kind
    assert node.text == expression.encode()


@pytest.mark.parametrize('expression', [
    '0x100000000', '040000000000', '0b100000000000000000000000000000000',
    '0xffffffffL', '0x1l', '0377L', '0b101L',
    '-0x80000000', '-020000000000', '-0b10000000000000000000000000000000',
    '0x7fffffff + 1', '0x80000000 - 1',
    '0x1p0', '0x1.0p0',
    '0xff + true', '0xff + unknown',
])
def test_other_widths_float_overflow_unknown_and_unimplemented_operators_refuse(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    '0x_1', '0x1_', '0b_1', '0b1_', '0b2', '08',
])
def test_malformed_numerals_never_supply_a_value(expression, record_property):
    node = _expression(expression, malformed=True)
    if node is None:
        record_property('refusal_evidence', 'original grammar rejection; fold not executed')
        return
    record_property('refusal_evidence', 'original grammar retained expression; fold executed')
    assert folder.fold_expr(node, lambda _name, _depth: folder.REFUSE) is folder.REFUSE


def test_literal_source_work_bound_is_explicit():
    assert _fold('0x' + '0' * 125 + '1') == 1  # Exactly128source bytes.
    assert _fold('0x' + '0' * 126 + '1') is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('255', 255), ('-2147483648', -2147483648), ('1 + 2', 3),
    ("'A' == 65", True), ('"x" + "y"', 'xy'),
    ('false && unknown', False),
])
def test_existing_decimal_char_string_and_logical_neighbors(expression, expected):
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


def test_complement_capability_transition_retains_exact_value():
    result = _fold('~0xff')
    assert result == -256
    assert type(result) is int


@pytest.mark.parametrize('expression,expected', [('0xff << 1', 510), ('0xff >> 1', 127), ('0xff >>> 1', 127)])
def test_new_masked_signed32_shift_capability(expression, expected):
    value = _fold(expression)
    assert type(value) is int
    assert value == expected
