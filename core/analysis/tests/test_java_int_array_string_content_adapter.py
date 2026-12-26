"""Direct int initializer formatting, never a public array scalar."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder


@pytest.fixture(autouse=True)
def _original_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_INT_ARRAY_TEXT_ROOT', 'ANALYSIS_INT_ARRAY_TEXT_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial int-array text diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, imports='import java.util.Arrays;', owner='class C', parameters='int unknown', members='', java=None, root=None):
    prefix = imports + '\n' + owner + ' { ' + members + ' void m(' + parameters + ') throws Exception {\n'
    source = prefix + 'Object result = ' + expression + ';\n} }\n'
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1), java, root)
    line = prefix.count('\n') + 1
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified
        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(line, 'result') is None
        return index, None
    rhs = index.rhs_at(line, 'result')
    assert rhs is not None and rhs.text == expression.encode('utf-8')
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _fold(expression, *, allow=False, **context):
    index, rhs = _index(expression, **context)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


def _expr(elements):
    return 'Arrays.toString(new int[]{' + elements + '})'


@pytest.mark.parametrize('elements,expected', [
    ('', '[]'), ('0', '[0]'), ('1,-2,3', '[1, -2, 3]'),
    ('2147483647,-2147483648', '[2147483647, -2147483648]'),
    ('-0,10,-10', '[0, 10, -10]'),
    ('1, /* literal gap */ -2, // line gap\n3,', '[1, -2, 3]'),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_index_formats_exact_int_array_content(elements, expected, allow):
    actual = _fold(_expr(elements), allow=allow)
    assert type(actual) is str and actual == expected


def test_original_content_and_primitive_predicate_consumers():
    expression = _expr('1,-2')
    assert _fold(expression + '.equals("[1, -2]")') is True
    assert _fold(expression + '.substring(1,2)') == '1'
    assert _fold(expression + '.length()') == 7
    assert _fold(expression + '.equals("[1, -2]") ? 7 : 9') == 7
    assert _fold(expression + ' == "[1, -2]"') is folder.REFUSE
    assert _fold(expression + ' != ' + expression) is folder.REFUSE


@pytest.mark.parametrize('elements', [
    'unknown', '2147483648', '-2147483649', '1L', "'a'", 'true', 'null',
    '1.0', '(1)', '+1', '1+1', '0x1', '01', '1_0',
])
@pytest.mark.parametrize('allow', [False, True])
def test_only_closed_canonical_source_int32_literals_are_admitted(elements, allow):
    assert _fold(_expr(elements), allow=allow) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'Arrays.toString(unknown)', 'Arrays.toString(null)',
    'Arrays.toString(new long[]{1})', 'Arrays.toString(new char[]{65})',
    'Arrays.toString(new byte[]{1})', 'Arrays.toString(new Integer[]{1})',
    'Arrays.toString(new int[][]{{1}})', 'Arrays.toString(new int[1])',
    'Arrays.toString(new int[]{1},unknown)', 'Arrays.toString()',
    'Arrays.deepToString(new int[][]{{1}})', 'new int[]{1}',
])
def test_no_array_alias_other_element_kind_shape_or_object_value(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports': ''}, {'imports': 'import project.Arrays;'},
    {'parameters': 'Object Arrays'}, {'owner': 'class C extends Object'},
    {'owner': 'class C<T>'},
    {'imports': 'import java.util.Arrays; import static project.Names.*;'},
    {'members': '// raw \\u0061\n'}, {'members': '// é\n'},
])
def test_authentic_arrays_target_and_whole_source_guards_are_mandatory(context):
    assert _fold(_expr('1'), **context) is folder.REFUSE


def test_before_work_element_and_output_bounds_and_no_callback_proof():
    elements = ','.join(['-2147483648'] * 32)
    expected = '[' + ', '.join(['-2147483648'] * 32) + ']'
    actual = _fold(_expr(elements))
    assert type(actual) is str and actual == expected and len(actual) == 416
    assert _fold(_expr(elements + ',0')) is folder.REFUSE
    assert _fold(_expr('1'), members=' ' * 65537) is folder.REFUSE
    index, rhs = _index(_expr('1'))
    assert folder.fold_expr(rhs, lambda _name, _depth: '[1]') is folder.REFUSE


def test_existing_terminal_constructor_and_string_neighbors_preserved():
    assert _fold('"old".toString()') == 'old'
    assert _fold('Integer.toString(7)', imports='import java.lang.Integer;') is folder.REFUSE
    assert _fold('Integer.toString(7,10)', imports='import java.lang.Integer;') == '7'
    assert _fold('new String(new byte[]{65,66},"US-ASCII")', imports='import java.lang.String;') == 'AB'
    assert _fold('new BigInteger("65536").pow(2).toString()', imports='import java.math.BigInteger;') == '4294967296'
    assert _fold('URI.create("https://example.com/a").getPath()', imports='import java.net.URI;') == '/a'
    assert _fold('UUID.fromString("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF").toString()', imports='import java.util.UUID;') == 'ffffffff-ffff-ffff-ffff-ffffffffffff'


def test_real_custom_source_summary_keeps_original_priority(tmp_path):
    project = tmp_path / 'project'
    project.mkdir()
    (project / 'Arrays.java').write_text('package project; public class Arrays { public static String toString(int[] ignored) { return "custom"; } }\n')
    app = tmp_path / 'app'
    app.mkdir()
    caller = app / 'C.java'
    imports = 'package app;\nimport project.Arrays;'
    expression = _expr('1')
    source = imports + '\nclass C {  void m(int unknown) throws Exception {\nObject result = ' + expression + ';\n} }\n'
    caller.write_text(source)
    assert _fold(expression, imports=imports, java=str(caller), root=str(tmp_path)) == 'custom'
