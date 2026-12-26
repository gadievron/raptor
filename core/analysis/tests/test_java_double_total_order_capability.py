"""Closed double total order without floating-point values."""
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
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_DOUBLE_ORDER_ROOT', 'ANALYSIS_DOUBLE_ORDER_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial Double order diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, imports='import java.lang.Double;', owner='class C', parameters='int unknown', members='', java=None, root=None):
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




def _expr(left, right):
    return 'Double.compare(' + left + ',' + right + ')'


@pytest.mark.parametrize('left,right,expected', [
    ('Double.NEGATIVE_INFINITY','-999999.0',-1),
    ('-999999.0','-1.0',-1), ('-1.0','-0.0',-1),
    ('-0.0','0.0',-1), ('0.0','+0.0',0), ('-0.0','-0.0',0),
    ('0.0','1.0',-1), ('1.0','999999.0',-1),
    ('999999.0','Double.POSITIVE_INFINITY',-1),
    ('Double.POSITIVE_INFINITY','Double.NaN',-1),
    ('Double.NaN','Double.NaN',0), ('Double.NaN','Double.NEGATIVE_INFINITY',1),
    ('Double.POSITIVE_INFINITY','Double.POSITIVE_INFINITY',0),
    ('Double.NEGATIVE_INFINITY','Double.NEGATIVE_INFINITY',0),
    ('2.0','1.0',1), ('-1.0','-2.0',1), ('+23.0','23.0',0),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_total_order_strict_int(left,right,expected,allow):
    actual = _fold(_expr(left,right), allow=allow)
    assert type(actual) is int and actual == expected


def test_original_primitive_conditions_and_retained_width_refusal():
    negative_zero = _expr('-0.0','0.0')
    assert _fold(negative_zero+' == -1') is True
    assert _fold(negative_zero+' < 0') is True
    assert _fold('('+negative_zero+' == -1) ? 7 : 9') == 7
    assert _fold('"order=" + '+negative_zero) is folder.REFUSE
    assert _fold('Double.NaN == Double.NaN') is folder.REFUSE
    assert _fold('Double.NaN != Double.NaN') is folder.REFUSE


@pytest.mark.parametrize('operand', [
    'unknown','null','true',"'0'",'"0.0"','0','0L','0.0f','0.0d',
    '1.00','1.5','1e0','0x1.0p0','01.0','1_0.0','1000000.0',
    '(1.0)','1.0+1.0','-(-1.0)','Double.MIN_VALUE',
    '-Double.POSITIVE_INFINITY','+Double.NaN','java.lang.Double.NaN',
])
@pytest.mark.parametrize('side', ['left','right'])
def test_no_general_float_numeric_boxed_or_expression_authority(operand,side):
    left,right = (operand,'0.0') if side=='left' else ('0.0',operand)
    assert _fold(_expr(left,right)) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'Double.compare()', 'Double.compare(0.0)', 'Double.compare(0.0,1.0,2.0)',
    'java.lang.Double.compare(0.0,1.0)', 'Double.compareTo(0.0,1.0)',
])
def test_no_arity_or_qualified_call_upgrade(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import project.Double;'},
    {'parameters':'Object Double'}, {'owner':'class C extends Object'}, {'owner':'class C<T>'},
    {'imports':'import java.lang.Double; import static project.Names.*;'},
    {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
def test_outer_and_inner_standard_namespace_source_proof(context):
    assert _fold(_expr('Double.NaN','0.0'), **context) is folder.REFUSE


def test_no_global_float_or_field_values_and_source_caps():
    assert _fold('0.0') is folder.REFUSE
    assert _fold('Double.NaN') is folder.REFUSE
    assert _fold(_expr('0.0','1.0'),members=' '*65537) is folder.REFUSE
    index,rhs = _index(_expr('-0.0','0.0'))
    assert folder.fold_expr(rhs, lambda _name,_depth:-1) is folder.REFUSE


def test_prior_categories_integer_compare_and_calendar_unchanged():
    assert _fold('Double.isNaN(Double.NaN)') is True
    assert _fold('Double.isInfinite(Double.NEGATIVE_INFINITY)') is True
    assert _fold('Double.isFinite(-1.5)') is True
    assert _fold('Double.isNaN(0.0)') is False
    assert _fold('Integer.compare(1,2)',imports='import java.lang.Integer;') == -1
    assert _fold('LocalDate.of(2000,2,29).isLeapYear()',imports='import java.time.LocalDate;') is True
    assert _fold('"old".toString()') == 'old'


def test_custom_owned_double_retains_original_method_summary(tmp_path):
    project = tmp_path/'project'
    project.mkdir()
    (project/'Double.java').write_text('package project; public class Double { public static int compare(double a,double b) { return 7; } }\n')
    app = tmp_path/'app'
    app.mkdir()
    caller = app/'C.java'
    imports = 'package app;\nimport project.Double;'
    expression = _expr('0.0','1.0')
    source = imports+'\nclass C {  void m(int unknown) throws Exception {\nObject result = '+expression+';\n} }\n'
    caller.write_text(source)
    assert _fold(expression,imports=imports,java=str(caller),root=str(tmp_path)) == 7
