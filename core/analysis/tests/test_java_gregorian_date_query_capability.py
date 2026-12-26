"""Gregorian literal date queries without a public date object."""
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
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_LOCALDATE_QUERY_ROOT', 'ANALYSIS_LOCALDATE_QUERY_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial LocalDate query diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, imports='import java.time.LocalDate;', owner='class C', parameters='int unknown', members='', java=None, root=None):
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




def _expr(year, month, day, query='getDayOfYear'):
    return 'LocalDate.of(' + ','.join((year,month,day)) + ').' + query + '()'


@pytest.mark.parametrize('year,month,day,leap,ordinal', [
    ('2000','2','29',True,60), ('1900','3','1',False,60),
    ('2024','3','1',True,61), ('2100','3','1',False,60),
    ('2400','12','31',True,366), ('2023','12','31',False,365),
    ('1','1','1',False,1), ('9999','12','31',False,365),
    ('2024','4','30',True,121), ('2024','7','1',True,183),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_valid_gregorian_queries(year, month, day, leap, ordinal, allow):
    actual_leap = _fold(_expr(year,month,day,'isLeapYear'), allow=allow)
    actual_ordinal = _fold(_expr(year,month,day), allow=allow)
    assert type(actual_leap) is bool and actual_leap is leap
    assert type(actual_ordinal) is int and actual_ordinal == ordinal


def test_original_strict_boolean_and_int_condition_consumers():
    leap = _expr('2000','2','29','isLeapYear')
    ordinal = _expr('2024','3','1')
    assert _fold(leap+' ? 7 : 9') == 7
    assert _fold('!'+leap) is False
    assert _fold(ordinal+' == 61') is True
    assert _fold(ordinal+' < 62') is True
    assert _fold('"day=" + '+ordinal) is folder.REFUSE


@pytest.mark.parametrize('year,month,day', [
    ('1900','2','29'), ('2023','2','29'), ('2024','2','30'),
    ('2024','4','31'), ('0','1','1'), ('10000','1','1'),
    ('2024','0','1'), ('2024','13','1'), ('2024','1','0'), ('2024','1','32'),
    ('unknown','1','1'), ('2024','unknown','1'), ('2024','1','unknown'),
    ('2024L','1','1'), ('+2024','1','1'), ('(2024)','1','1'),
    ('02024','1','1'), ('2024','01','1'), ('2024','1','0x1'),
    ('2024','1',"'1'"), ('2024','1','true'), ('2024','1','1+0'),
])
@pytest.mark.parametrize('query', ['isLeapYear','getDayOfYear'])
def test_invalid_or_unproved_factory_never_yields_query(year, month, day, query):
    assert _fold(_expr(year,month,day,query)) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'LocalDate.of(2024,1,1)', 'LocalDate.of(2024,1).isLeapYear()',
    'LocalDate.of(2024,1,1,1).isLeapYear()',
    'LocalDate.of(2024,1,1).isLeapYear(unknown)',
    'LocalDate.of(2024,1,1).getDayOfYear(1)',
    'LocalDate.of(2024,1,1).getMonthValue()', 'LocalDate.now().isLeapYear()',
    'java.time.LocalDate.of(2024,1,1).isLeapYear()',
])
def test_no_object_clock_other_query_or_arity_authority(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import project.LocalDate;'},
    {'parameters':'Object LocalDate'}, {'owner':'class C extends Object'}, {'owner':'class C<T>'},
    {'imports':'import java.time.LocalDate; import static project.Names.*;'},
    {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
def test_actual_namespace_and_complete_source_proof(context):
    assert _fold(_expr('2024','1','1'), **context) is folder.REFUSE


def test_source_caps_raw_callbacks_and_prior_neighbors():
    assert _fold(_expr('2024','1','1'), members=' '*65537) is folder.REFUSE
    index, rhs = _index(_expr('2024','1','1'))
    assert folder.fold_expr(rhs, lambda _name, _depth:1) is folder.REFUSE
    assert _fold('Duration.ofHours(2).toString()', imports='import java.time.Duration;') == 'PT2H'
    assert _fold('Arrays.binarySearch(new int[]{1,3},3)', imports='import java.util.Arrays;') == 1
    assert _fold('Arrays.toString(new int[]{1,3})', imports='import java.util.Arrays;') == '[1, 3]'
    assert _fold('Objects.hash(1,2)', imports='import java.util.Objects;') == 994
    assert _fold('"old".toString()') == 'old'


def test_custom_owned_factory_retains_old_string_summary(tmp_path):
    project = tmp_path/'project'
    project.mkdir()
    (project/'LocalDate.java').write_text('package project; public class LocalDate { public static String of(int y,int m,int d) { return "custom"; } }\n')
    app = tmp_path/'app'
    app.mkdir()
    caller = app/'C.java'
    imports = 'package app;\nimport project.LocalDate;'
    expression = 'LocalDate.of(2024,1,1).toString()'
    source = imports+'\nclass C {  void m(int unknown) throws Exception {\nObject result = '+expression+';\n} }\n'
    caller.write_text(source)
    assert _fold(expression, imports=imports, java=str(caller), root=str(tmp_path)) == 'custom'
