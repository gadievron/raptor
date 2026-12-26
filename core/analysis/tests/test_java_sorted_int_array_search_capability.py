"""Unique sorted integer literal array search, no array scalar."""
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
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_ARRAY_SEARCH_ROOT', 'ANALYSIS_ARRAY_SEARCH_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial Array search diagnostics'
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




def _expr(elements, key):
    return 'Arrays.binarySearch(new int[]{' + elements + '},' + key + ')'


@pytest.mark.parametrize('elements,key,expected', [
    ('','0',-1), ('1','1',0), ('1','0',-1), ('1','2',-2),
    ('-5,0,9','-6',-1), ('-5,0,9','-5',0), ('-5,0,9','-1',-2),
    ('-5,0,9','0',1), ('-5,0,9','1',-3), ('-5,0,9','9',2), ('-5,0,9','10',-4),
    ('-2147483648,0,2147483647','-2147483648',0),
    ('-2147483648,0,2147483647','2147483647',2),
    ('-2147483648,0,2147483647','2147483646',-3),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_unique_search_exact_int(elements, key, expected, allow):
    actual = _fold(_expr(elements,key), allow=allow)
    assert type(actual) is int and actual == expected


def test_original_primitive_and_string_consumers():
    expression = _expr('1,3,5','3')
    assert _fold(expression + ' == 1') is True
    assert _fold(expression + ' < 2') is True
    assert _fold('"index=" + ' + expression) is folder.REFUSE
    assert _fold('(' + expression + ' == 1) ? 7 : 9') == 7


@pytest.mark.parametrize('elements,key', [
    ('1,1','1'), ('2,1','1'), ('1,3,2','2'), ('unknown','1'),
    ('1L','1'), ("'1'",'1'), ('true','1'), ('1+1','1'), ('01','1'),
    ('0x1','1'), ('1_0','1'), ('2147483648','1'), ('-2147483649','1'),
    ('1','unknown'), ('1','1L'), ('1',"'1'"), ('1','true'), ('1','+1'),
    ('1','(1)'), ('1','01'), ('1','1+0'), ('1','2147483648'),
])
@pytest.mark.parametrize('allow', [False, True])
def test_unknown_unsorted_duplicate_or_nondirect_inputs_refuse(elements, key, allow):
    assert _fold(_expr(elements,key), allow=allow) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'Arrays.binarySearch(unknown,1)', 'Arrays.binarySearch(new long[]{1},1)',
    'Arrays.binarySearch(new int[1],1)', 'Arrays.binarySearch(new int[][]{{1}},1)',
    'Arrays.binarySearch(new int[]{1})', 'Arrays.binarySearch(new int[]{1},0,1,1)',
    'java.util.Arrays.binarySearch(new int[]{1},1)',
])
def test_no_array_alias_dimensions_or_other_overload(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import project.Arrays;'},
    {'parameters':'Object Arrays'}, {'owner':'class C extends Object'}, {'owner':'class C<T>'},
    {'imports':'import java.util.Arrays; import static project.Names.*;'},
    {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
def test_namespace_and_complete_source_proof(context):
    assert _fold(_expr('1','1'), **context) is folder.REFUSE


def test_bounds_comments_and_old_neighbors():
    elements = ','.join(str(n) for n in range(32))
    assert _fold(_expr(elements,'31')) == 31
    assert _fold(_expr(elements,'32')) == -33
    assert _fold(_expr(elements+',32','32')) is folder.REFUSE
    assert _fold('Arrays.binarySearch(new int[]{1,/* gap */3},/* key */3)') == 1
    assert _fold(_expr('1','1'), members=' '*65537) is folder.REFUSE
    index, rhs = _index(_expr('1','1'))
    assert folder.fold_expr(rhs, lambda _name, _depth:1) is folder.REFUSE
    assert _fold('Arrays.toString(new int[]{-1,2})') == '[-1, 2]'
    assert _fold('Duration.ofMinutes(2).toString()', imports='import java.time.Duration;') == 'PT2M'
    assert _fold('StandardCharsets.UTF_8.name()', imports='import java.nio.charset.StandardCharsets;') == 'UTF-8'
    assert _fold('Integer.bitCount(3)', imports='import java.lang.Integer;') == 2


def test_custom_owned_arrays_retains_old_method_summary(tmp_path):
    project = tmp_path/'project'
    project.mkdir()
    (project/'Arrays.java').write_text('package project; public class Arrays { public static int binarySearch(int[] ignored,int key) { return 7; } }\n')
    app = tmp_path/'app'
    app.mkdir()
    caller = app/'C.java'
    imports = 'package app;\nimport project.Arrays;'
    expression = _expr('1','1')
    source = imports+'\nclass C {  void m(int unknown) throws Exception {\nObject result = '+expression+';\n} }\n'
    caller.write_text(source)
    assert _fold(expression, imports=imports, java=str(caller), root=str(tmp_path)) == 7
