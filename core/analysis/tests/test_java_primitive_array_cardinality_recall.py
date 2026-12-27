"""One indexed fresh primitive-int array extent; no array object or alias export."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

_PINS = ('ANALYSIS_PRIMITIVE_ARRAY_ROOT', 'ANALYSIS_PRIMITIVE_ARRAY_SHA256')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    values = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in values):
        assert all(values), 'partial primitive array diagnostic pins'
        assert Path(values[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == values[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def _case(expression, *, parameters='', prefix='', extra='', imports='', result_type='int'):
    source = (imports + '\nclass C { ' + result_type + ' f(' + parameters + ') {\n'
              + prefix + '\n' + result_type + ' result = ' + expression + ';\n'
              + 'return result;\n} static int tick(){ return 1; } }\n' + extra)
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
    assert index.ok, 'clean original Java index/parser required'
    line = source[:source.index(result_type + ' result =')].count('\n') + 1
    rhs = index.rhs_at(line, 'result')
    assert rhs is not None and rhs.text == expression.encode('utf-8')
    assert rhs.start_point[0] == line - 1
    return index, rhs, source


def _at(expression, *, fold_options=None, **case_options):
    index, rhs, _ = _case(expression, **case_options)
    return folder.fold_expr_at(None, rhs, rhs, index, **(fold_options or {}))


def test_original_index_reads_fresh_int_initializer_cardinality():
    expression = 'new int[]{1, 2, 3}.length'
    index, rhs, source = _case(expression)
    assert rhs.type == 'field_access' and not rhs.has_error and not rhs.has_changes
    array = rhs.child_by_field_name('object')
    field = rhs.child_by_field_name('field')
    assert array is not None and array.type == 'array_creation_expression'
    assert field is not None and field.type == 'identifier' and field.text == b'length'
    assert array.parent == rhs and field.parent == rhs
    parts = [n for n in array.named_children
             if n.type not in {'line_comment', 'block_comment'}]
    assert [(n.type, n.text) for n in parts[:2]] == [
        ('integral_type', b'int'), ('dimensions', b'[]')]
    assert len(parts) == 3 and parts[2].type == 'array_initializer'
    assert [(n.type, n.text) for n in parts[2].named_children] == [
        ('decimal_integer_literal', b'1'), ('decimal_integer_literal', b'2'),
        ('decimal_integer_literal', b'3')]
    declarator = rhs.parent
    assert declarator is not None and declarator.type == 'variable_declarator'
    assert declarator.child_by_field_name('name').text == b'result'
    method = rhs
    for _ in range(16):
        if method.type == 'method_declaration':
            break
        assert method.parent is not None
        method = method.parent
    else:
        raise AssertionError('original direct method owner required')
    assert method.child_by_field_name('name').text == b'f'
    assert method.start_byte < rhs.start_byte < rhs.end_byte < method.end_byte
    raw = source.encode('utf-8')
    assert raw[rhs.start_byte:rhs.end_byte] == expression.encode()
    assert raw[array.start_byte:array.end_byte] == b'new int[]{1, 2, 3}'
    assert rhs.start_byte == array.start_byte < array.end_byte < field.start_byte < rhs.end_byte
    value = folder.fold_expr_at(None, rhs, rhs, index)
    assert value is not folder.REFUSE, 'marked indexed fresh primitive array cardinality refusal'
    assert type(value) is int and value == 3


@pytest.mark.parametrize('expression, expected', [
    ('new int[]{}.length', 0),
    ('new int[]{0}.length', 1),
    ('new int[]{7}.length', 1),
    ('new int[]{-1}.length', 1),
    ('new int[]{-0, 0}.length', 2),
    ('new int[]{-2147483648, 2147483647}.length', 2),
    ('new int[]{9, 9, 9, 9}.length', 4),
    ('new int[]{1, /* literal trivia */ -2, 3,}.length', 3),
    ('(new int[]{1, 2}.length)', 2),
], ids=['empty', 'zero-element', 'singleton', 'signed', 'signed-zero', 'int32-extremes',
        'duplicates-still-count', 'trivia-and-trailing-comma', 'outer-parenthesis'])
def test_manual_cardinality_is_element_count_not_content(expression, expected):
    value = _at(expression)
    assert type(value) is int and value == expected


@pytest.mark.parametrize('expression, parameters, extra', [
    ('new int[]{value}.length', 'int value', ''),
    ('new int[]{tick()}.length', '', 'class Effects { }'),
    ('new int[]{1, tick()}.length', '', ''),
    ('new int[]{boxed}.length', 'Integer boxed', ''),
    ("new int[]{'a'}.length", '', ''),
    ('new int[]{1L}.length', '', ''),
    ('new int[]{2147483648}.length', '', ''),
    ('new int[]{-2147483649}.length', '', ''),
    ('new int[]{+1}.length', '', ''),
    ('new int[]{0x1}.length', '', ''),
    ('new int[]{01}.length', '', ''),
    ('new int[]{1_0}.length', '', ''),
    ('new int[3].length', '', ''),
    ('new int[][]{{1}, {2}}.length', '', ''),
    ('new long[]{1}.length', '', ''),
    ('new Integer[]{1}.length', '', ''),
    ('items.length', 'int[] items', ''),
    ('(new int[]{1}).length', '', ''),
    ('new Box().length', '', 'class Box { int length = 3; }'),
], ids=['unknown-element', 'side-effect-element', 'late-side-effect-element', 'boxed-element',
        'char-promotion-outside-subset', 'long-element-parse-only', 'positive-overflow-parse-only',
        'negative-overflow-parse-only', 'unary-plus-outside-subset', 'hex-outside-subset',
        'octal-outside-subset', 'underscores-outside-subset', 'fixed-dimension-unmodelled',
        'multidimension', 'long-array', 'reference-array', 'alias-array',
        'parenthesized-receiver-outside-subset', 'custom-field'])
def test_unproved_or_other_array_shapes_remain_unknown(expression, parameters, extra):
    # tick is a real source function; the folder must not discard eager calls
    # merely because the number of initializer slots looks statically obvious.
    assert _at(expression, parameters=parameters, extra=extra) is folder.REFUSE


def test_raw_unindexed_and_taint_free_opt_in_do_not_grant_array_authority():
    _, rhs, _ = _case('new int[]{1}.length')
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE) is folder.REFUSE
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE,
                            allow_taint_free=True) is folder.REFUSE


def test_array_value_and_reference_equality_are_not_exported():
    assert _at('new int[]{1}', result_type='int[]') is folder.REFUSE
    assert _at('new int[]{1} == new int[]{1}', result_type='boolean') is folder.REFUSE


def test_whole_initializer_limit_accepts256_and_refuses257():
    assert _at('new int[]{' + ','.join(['1'] * 256) + '}.length') == 256
    assert _at('new int[]{' + ','.join(['1'] * 257) + '}.length') is folder.REFUSE
    assert _at('new int[]{' + ','.join(['1'] * 255 + ['value']) + '}.length',
               parameters='int value') is folder.REFUSE


def test_source_node_and_physical_depth_budgets_include_empty_and_signed():
    expression = 'new int[]{1}.length'
    assert _at('(' * 5 + expression + ')' * 5) == 1
    assert _at('(' * 6 + expression + ')' * 6) is folder.REFUSE
    assert _at('(' * 6 + 'new int[]{}.length' + ')' * 6) is folder.REFUSE
    assert _at('(' * 4 + 'new int[]{-1}.length' + ')' * 4) == 1
    assert _at('(' * 5 + 'new int[]{-1}.length' + ')' * 5) is folder.REFUSE
    assert _at(expression, prefix='/*' + 'x' * 65537 + '*/') is folder.REFUSE
    assert _at(expression, prefix='{}' * 4200) is folder.REFUSE


@pytest.mark.parametrize('kind, expression, expected', [
    ('array', 'new int[]{1}.length', 1),
    ('config', 'new int[]{1}.length', 1),
    ('conduit', 'new int[]{1}.length', 1),
    ('array', 'new int[]{tick()}.length', None),
    ('config', 'new int[]{tick()}.length', None),
    ('conduit', 'new int[]{tick()}.length', None),
], ids=['array-literal', 'config-literal', 'conduit-literal',
        'array-refused-call', 'config-refused-call', 'conduit-refused-call'])
def test_literal_projection_and_refused_elements_add_no_callback_observations(kind, expression, expected):
    seen = []
    def array(node, _resolve, depth):
        seen.append((node.start_byte, node.end_byte, depth))
        return folder.REFUSE
    def config(node, depth):
        seen.append((node.start_byte, node.end_byte, depth))
        return None
    def conduit(node, _refold, depth):
        seen.append((node.start_byte, node.end_byte, depth))
        return None
    kwargs = {'array_resolver': array} if kind == 'array' else {
        'config_resolver': config} if kind == 'config' else {'conduit_resolver': conduit}
    value = _at(expression, fold_options=kwargs)
    assert value is folder.REFUSE if expected is None else type(value) is int and value == expected
    assert seen == []


def test_legacy_external_field_callback_is_preserved_and_array_arm_does_not_consult_it():
    class Fields:
        def __init__(self):
            self.seen = []
        def resolve_field(self, chain, name, allow_taint_free):
            self.seen.append((chain, name, allow_taint_free))
            return 73
    index, rhs, _ = _case('Constants.VALUE', extra='class Constants { static final int VALUE = 73; }')
    fields = Fields()
    index.xfile = fields
    assert folder.fold_expr_at(None, rhs, rhs, index) == 73
    assert fields.seen == [('Constants', 'VALUE', False)]
    index, rhs, _ = _case('new int[]{1, 2}.length')
    index.xfile = fields
    fields.seen.clear()
    assert folder.fold_expr_at(None, rhs, rhs, index) == 2
    assert fields.seen == []


def test_existing_encoded_byte_length_and_integer_field_neighbors_stay_original():
    assert _at('"AB".getBytes(StandardCharsets.UTF_8).length',
               imports='import java.nio.charset.StandardCharsets;') == 2
    assert _at('Integer.SIZE', imports='import java.lang.Integer;') == 32
    assert _at('Integer.BYTES', imports='import java.lang.Integer;') == 4
    # The unchanged standard-field model requires its explicit owner import.
    assert _at('Integer.SIZE') is folder.REFUSE
    assert _at('Integer.BYTES') is folder.REFUSE
    assert _at('"AB".length()') == 2


def test_raw_unicode_source_policy_remains_separate_from_native_positive_admission():
    index, _, _ = _case('new int[]{1}.length')
    assert index.ok
    from core.source.java_unicode import java_unicode_unverified
    source = r'class C { int f(){ int result = new int[]{\u0031}.length; return result; } }'
    assert java_unicode_unverified(source, language='java')
    refused = folder.JavaConstIndex(source, (1, 1))
    assert not refused.ok and refused.rhs_at(1, 'result') is None


def test_ordinary_environment_requires_no_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize('values', [('x', None), (None, 'x'), ('', 'x'), ('x', '')],
                         ids=['root-only', 'digest-only', 'empty-root', 'empty-digest'])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, values):
    for key, value in zip(_PINS, values):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match='partial primitive array'):
        _origin()
