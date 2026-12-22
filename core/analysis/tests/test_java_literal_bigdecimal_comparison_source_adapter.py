"""Direct literal BigDecimal comparison, without a Decimal/object scalar domain."""
from pathlib import Path
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def test_original_module_origins():
    root=Path(__file__).resolve().parents[3]
    assert Path(folder.__file__).resolve()==root/'core/analysis/const_fold_java.py'


def _index(expression,*,imports='import java.math.BigDecimal;',parameters='String unknown',members='',owner='class C'):
    # String-charset overload declares checked UnsupportedEncodingException.
    prefix=imports+'\n'+owner+' { '+members+' void m('+parameters+') throws Exception {\n'
    source=prefix+'Object result = '+expression+';\n} }\n'
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1))
    line=prefix.count('\n')+1
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified
        assert java_unicode_unverified(source,language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained grammar required'
        assert index.rhs_at(line,'result') is None
        return index,None
    rhs=index.rhs_at(line,'result')
    assert rhs is not None and rhs.text==expression.encode('utf-8')
    assert rhs.start_point[0]==line-1
    return index,rhs


def _fold(expression,*,allow=False,**context):
    index,rhs=_index(expression,**context)
    return folder.fold_expr_at(None,rhs,rhs,index,allow_taint_free=allow)




def _expression(left,right):
    return 'new BigDecimal("'+left+'").compareTo(new BigDecimal("'+right+'"))'


@pytest.mark.parametrize('left,right,expected',[
    ('1','2',-1),('2','1',1),('1.0','1.00',0),('0','-0.00',0),
    ('+1.00','1',0),('-2','-1.9',-1),('-1.9','-2',1),
    ('0.01','0.001',1),('001.00','1',0),
    ('999999999.999999999','999999999.999999998',1),
    ('0.000000001','0',1),('-0.000000001','0',-1),
])
@pytest.mark.parametrize('allow',[False,True])
def test_original_indexed_exact_scaled_decimal_ordering(left,right,expected,allow):
    result=_fold(_expression(left,right),allow=allow)
    assert type(result) is int and result==expected


@pytest.mark.parametrize('text',['','+','-','1e2','1E-2','.1','1.',' 1','1 ',
    '1_0','NaN','Infinity','é','1000000000','0.0000000001','1.2.3'])
def test_unadmitted_decimal_text_is_not_guessed(text):
    assert _fold(_expression(text,'0')) is folder.REFUSE


@pytest.mark.parametrize('expression',[
    'new BigDecimal(1).compareTo(new BigDecimal("1"))',
    'new BigDecimal(unknown).compareTo(new BigDecimal("1"))',
    'new BigDecimal("1").compareTo(unknown)',
    'new BigDecimal("1","2").compareTo(new BigDecimal("1"))',
    'new BigDecimal("1"){}.compareTo(new BigDecimal("1"))',
    'new java.math.BigDecimal("1").compareTo(new java.math.BigDecimal("1"))',
    'new BigDecimal("1").equals(new BigDecimal("1.0"))',
    'new BigDecimal("1")==new BigDecimal("1")',
    'new BigDecimal("1")',
])
def test_no_object_decimal_scalar_arity_anonymous_fqn_equals_or_refeq_upgrade(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context',[
    {'imports':''},{'imports':'import other.BigDecimal;'},{'imports':'import java.math.*;'},
    {'imports':'import java.math.BigDecimal; import static other.Holder.*;'},
    {'imports':'import java.math.BigDecimal; import static other.Holder.BigDecimal;'},
    {'parameters':'Object BigDecimal'},{'members':'Object BigDecimal;'},
    {'members':'class BigDecimal {}'},{'owner':'class C extends Base'},
    {'owner':'class C<T>'},{'members':'// raw \\u0061\n'},{'members':'// é\n'},
])
def test_actual_constructor_type_requires_explicit_authentic_indexed_binding(context):
    assert _fold(_expression('1','2'),**context) is folder.REFUSE


def test_actual_local_type_and_method_typeparameter_shadows_refuse():
    for middle in ('class BigDecimal { BigDecimal(String value) {} int compareTo(BigDecimal other){return 7;} }',):
        source='import java.math.BigDecimal;\nclass C { void m() {\n'+middle+'\nObject result='+_expression('1','2')+';\n} }\n'
        index=folder.JavaConstIndex(source,(1,source.count('\n')+1));assert index.ok
        rhs=index.rhs_at(4,'result');assert rhs is not None
        assert folder.fold_expr_at(None,rhs,rhs,index) is folder.REFUSE
    source='import java.math.BigDecimal;\nclass C { <BigDecimal> void m() {\nObject result='+_expression('1','2')+';\n} }\n'
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1));assert index.ok
    rhs=index.rhs_at(3,'result');assert rhs is not None
    assert folder.fold_expr_at(None,rhs,rhs,index) is folder.REFUSE


def test_old_string_compareto_and_static_target_modes_are_unchanged():
    assert _fold('"a".compareTo("b")')==-1
    assert _fold('"same".compareTo("same")')==0
    assert _fold('Integer.compare(1,2)',imports='import java.lang.Integer;')==-1
    assert _fold('Objects.checkIndex(1,2)',imports='import java.util.Objects;')==1
    _native,rhs=_index(_expression('1','2'))
    assert folder.fold_expr(rhs,lambda _name,_depth:'1') is folder.REFUSE


def test_original_predicate_cfg_and_rd_consume_plain_ordering_int():
    expression=_expression('1.0','1.00')+'==0'
    assert _fold(expression) is True
    source=('import java.math.BigDecimal;\nclass C { void m(java.io.PrintWriter out) {\n'
        'String value;\nif ('+expression+') { value="yes"; } '
        'else { value="no"; }\nout.println(value);\n} }\n')
    cfg=build_java_intraproc_cfg(source,'m');assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink=next(n for n in cfg.nodes() if n.label=='out.println(value);')
    assert {n.label for n in reaching_defs(cfg).at(sink,'value')}=={'value="yes";'}


def test_custom_bigdecimal_source_summary_keeps_original_priority(tmp_path):
    project=tmp_path/'project';project.mkdir()
    (project/'BigDecimal.java').write_text('package project; public class BigDecimal { public BigDecimal(String value){} public int compareTo(BigDecimal other){return 7;} }',encoding='utf-8')
    source='import project.BigDecimal;\nclass C { void m() {\nObject result='+_expression('1','2')+';\n} }\n'
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path));assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is int and result==7
