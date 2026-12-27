"""Closed integer-tuple hashing; no object array or callback authority."""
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
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_OBJECTS_TUPLE_HASH_ROOT', 'ANALYSIS_OBJECTS_TUPLE_HASH_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial Array search diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, imports='import java.util.Objects;', owner='class C', parameters='int unknown', members='', java=None, root=None):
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





def _expr(values):
    return 'Objects.hash(' + values + ')'


@pytest.mark.parametrize('values,expected', [
    ('',1), ('0',31), ('1',32), ('1,2',994), ('2,1',1024),
    ('-1,-1',929), ('-0',31), ('2147483647',-2147483618),
    ('-2147483648',-2147483617), ('-2147483648,2147483647',960),
    ('1,/* gap */2',994),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_index_exact_integer_tuple_hash(values, expected, allow):
    actual = _fold(_expr(values), allow=allow)
    assert type(actual) is int and actual == expected


def test_original_primitive_right_and_string_consumers():
    expression = _expr('1,2')
    assert _fold(expression + ' == 994') is True
    assert _fold(expression + ' != 994') is False
    assert _fold('"hash=" + ' + expression) is folder.REFUSE
    assert _fold('(' + expression + ' == 994) ? 7 : 9') == 7


@pytest.mark.parametrize('values', [
    'unknown', 'null', 'true', "'a'", '1L', '1.0', '(1)', '+1',
    '1+1', '0x1', '01', '1_0', '2147483648', '-2147483649',
    'new int[]{1}', 'Integer.valueOf(1)', '"1"',
])
@pytest.mark.parametrize('allow', [False, True])
def test_unknown_or_noncanonical_argument_never_becomes_int_tuple(values, allow):
    assert _fold(_expr(values), allow=allow) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import project.Objects;'},
    {'parameters':'Object Objects'}, {'owner':'class C extends Object'},
    {'owner':'class C<T>'},
    {'imports':'import java.util.Objects; import static project.Names.*;'},
    {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
def test_authentic_namespace_and_complete_source_proof(context):
    assert _fold(_expr('1'), **context) is folder.REFUSE


def test_argument_budget_before_payload_and_raw_callbacks_unknown():
    # Thirty-two zero elements give 31**32 modulo2**32 =2111290369.
    # This literal boundary oracle uses no copied accumulation loop.
    actual = _fold(_expr(','.join(['0']*32)))
    assert type(actual) is int and actual == 2111290369
    assert _fold(_expr(','.join(['0']*33))) is folder.REFUSE
    assert _fold(_expr('1'), members=' '*65537) is folder.REFUSE
    index,rhs = _index(_expr('1'))
    assert folder.fold_expr(rhs, lambda _name,_depth:32) is folder.REFUSE


def test_old_hash_and_scalar_neighbors():
    assert _fold('"abc".hashCode()') == 96354
    assert _fold('Objects.checkIndex(1,2)') == 1
    assert _fold('Objects.requireNonNull("old")') == 'old'
    assert _fold('Arrays.toString(new int[]{1,-2})', imports='import java.util.Arrays;') == '[1, -2]'
    assert _fold('Arrays.binarySearch(new int[]{1,3},3)', imports='import java.util.Arrays;') == 1


def test_owned_custom_objects_summary_preserves_old_priority(tmp_path):
    project=tmp_path/'project'
    project.mkdir()
    (project/'Objects.java').write_text('package project; public class Objects { public static int hash(int ignored) { return 7; } }\n')
    app=tmp_path/'app'
    app.mkdir()
    caller=app/'C.java'
    imports='package app;\nimport project.Objects;'
    expression=_expr('1')
    source=imports+'\nclass C {  void m(int unknown) throws Exception {\nObject result = '+expression+';\n} }\n'
    caller.write_text(source)
    assert _fold(expression, imports=imports, java=str(caller), root=str(tmp_path)) == 7
