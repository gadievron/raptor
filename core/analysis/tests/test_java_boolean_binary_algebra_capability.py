"""Closed indexed eager primitive Boolean binary algebra queries."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index(expression, *, imports='import java.lang.Boolean;', parameters='String unknown', members='', owner='class C'):
    source = (imports + '\n' + owner + ' { ' + members + ' void m(' + parameters
              + ') {\nObject result = ' + expression + ';\n} }\n')
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
    # Preserve the exact fixture bytes; members may contain physical LF rows.
    prefix = imports + '\n' + owner + ' { ' + members + ' void m(' + parameters + ') {\n'
    result_line = prefix.count('\n') + 1
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(result_line, 'result') is None
        return index, None
    assert index.ok, 'original retained Java grammar required'
    rhs = index.rhs_at(result_line, 'result')
    assert rhs is not None and rhs.text == expression.encode('utf-8')
    assert rhs.start_point[0] == result_line - 1
    return index, rhs


def _fold(expression, *, allow=False, **context):
    index, rhs = _index(expression, **context)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)




@pytest.mark.parametrize('method,left,right,expected', [
    ('logicalAnd','false','false',False), ('logicalAnd','false','true',False),
    ('logicalAnd','true','false',False), ('logicalAnd','true','true',True),
    ('logicalOr','false','false',False), ('logicalOr','false','true',True),
    ('logicalOr','true','false',True), ('logicalOr','true','true',True),
    ('logicalXor','false','false',False), ('logicalXor','false','true',True),
    ('logicalXor','true','false',True), ('logicalXor','true','true',False),
])
@pytest.mark.parametrize('allow',[False,True])
def test_original_indexed_eager_binary_truth_matrix(method,left,right,expected,allow):
    result=_fold('Boolean.'+method+'('+left+','+right+')',allow=allow)
    assert type(result) is bool and result is expected


@pytest.mark.parametrize('expression,expected', [
    ('Boolean.logicalAnd((true),((false)))',False),
    ('Boolean.logicalOr(/* first */ false, /* second */ true)',True),
    ('Boolean.logicalXor(true,false) ? "yes" : "no"','yes'),
])
def test_parenthesized_literal_trivia_and_original_ternary_consumer(expression,expected):
    result=_fold(expression)
    assert type(result) is type(expected) and result==expected


@pytest.mark.parametrize('expression', [
    'Boolean.logicalAnd(false,unknown)', 'Boolean.logicalOr(true,unknown)',
    'Boolean.logicalXor(true,unknown)', 'Boolean.logicalAnd(unknown,false)',
    'Boolean.logicalOr(unknown,true)', 'Boolean.logicalAnd()',
    'Boolean.logicalAnd(true)', 'Boolean.logicalAnd(true,false,true)',
    'Boolean.logicalAnd(true,null)', 'Boolean.logicalAnd(true,1)',
    'Boolean.logicalAnd(true,1L)', "Boolean.logicalAnd(true,'a')",
    'Boolean.logicalAnd(true,new Boolean(true))',
    'Boolean.logicalAnd(true,Boolean.TRUE)',
    'Boolean.logicalAnd(true,!false)',
    'Boolean.logicalAnd(true,1==1)',
    'java.lang.Boolean.logicalAnd(true,true)',
])
@pytest.mark.parametrize('allow',[False,True])
def test_eager_unknown_or_unproved_boolean_source_never_shortcircuits(expression,allow):
    assert _fold(expression,allow=allow) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import other.Boolean;'}, {'imports':'import java.lang.*;'},
    {'imports':'import java.lang.Boolean; import static other.Holder.*;'},
    {'imports':'import java.lang.Boolean; import static other.Holder.Boolean;'},
    {'parameters':'Object Boolean'}, {'members':'Object Boolean;'},
    {'members':'class Boolean {}'}, {'owner':'class C extends Base'},
    {'owner':'class C<T>'}, {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
def test_boolean_target_requires_unchanged_closed_indexed_source_proof(context):
    assert _fold('Boolean.logicalAnd(true,true)',**context) is folder.REFUSE


def test_raw_callback_and_known_scalar_parameter_do_not_prove_boolean_operand_type():
    _index_value,rhs=_index('Boolean.logicalAnd(true,true)')
    assert folder.fold_expr(rhs,lambda _name,_depth:True) is folder.REFUSE
    assert _fold('Boolean.parseBoolean("true")') is True
    assert _fold('Integer.compare(1,2)',imports='import java.lang.Integer;')==-1
    assert _fold('Boolean.logicalAnd(true,'+'('*10+'false'+')'*10+')') is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('Boolean.logicalAnd(true,false)','value = "no";'),
    ('Boolean.logicalOr(false,true)','value = "yes";'),
    ('Boolean.logicalXor(true,true)','value = "no";'),
])
def test_original_cfg_and_rd_consume_known_boolean_algebra(expression,expected):
    source=('import java.lang.Boolean;\nclass C { void m(java.io.PrintWriter out) {\n'
        'String value;\nif ('+expression+') { value = "yes"; } '
        'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg=build_java_intraproc_cfg(source,'m');assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink=next(n for n in cfg.nodes() if n.label=='out.println(value);')
    assert {n.label for n in reaching_defs(cfg).at(sink,'value')}=={expected}


def test_custom_boolean_source_method_keeps_old_xfile_priority(tmp_path):
    project=tmp_path/'project';project.mkdir()
    (project/'Boolean.java').write_text('package project; public class Boolean { public static boolean logicalAnd(boolean a,boolean b){return false;} }',encoding='utf-8')
    source='import project.Boolean;\nclass C { void m() {\nObject result=Boolean.logicalAnd(true,true);\n} }\n'
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None and rhs.text==b'Boolean.logicalAnd(true,true)'
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is bool and result is False
