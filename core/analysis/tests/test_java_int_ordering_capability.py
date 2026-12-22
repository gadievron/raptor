"""Closed indexed primitive int32 signed/unsigned ordering queries."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index(expression, *, imports='import java.lang.Integer;', parameters='String unknown', members='', owner='class C'):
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




@pytest.mark.parametrize('expression,expected', [
    ('Integer.compare(1,2)',-1), ('Integer.compare(2,1)',1), ('Integer.compare(7,7)',0),
    ('Integer.compare(-1,0)',-1), ('Integer.compareUnsigned(-1,0)',1),
    ('Integer.compare(-2147483648,2147483647)',-1),
    ('Integer.compareUnsigned(-2147483648,2147483647)',1),
    ('Integer.compareUnsigned(0,-1)',-1),
    ('Integer.compareUnsigned(-1,-1)',0),
    ('Integer.compareUnsigned(-2147483648,-1)',-1),
    ('Integer.compare(1+2,7/2)',0),
    ('Integer.compare(/* left */ 4, /* right */ -3)',1),
    ('Integer.compareUnsigned(0xffffffff,0x80000000)',1),
    ('Integer.compare(2,1)+4',5),
    ('"abc".substring(Integer.compare(0,0))','abc'),
])
@pytest.mark.parametrize('allow',[False,True])
def test_original_indexed_signed_and_unsigned_ordering(expression,expected,allow):
    result=_fold(expression,allow=allow)
    assert type(result) is type(expected) and result==expected,ascii(result)


@pytest.mark.parametrize('expression', [
    'Integer.compare()', 'Integer.compare(1)', 'Integer.compare(1,2,3)',
    'Integer.compare(1L,2)', 'Integer.compare(1,2L)',
    'Integer.compare(2147483648,0)', 'Integer.compare(2147483647+1,0)',
    'Integer.compare(true,1)', 'Integer.compare(null,1)', "Integer.compare('a',1)",
    'Integer.compare(1.0,1)', 'Integer.compare((long)1,1)',
    'Integer.compare(unknown,1)', 'Integer.compare(Integer.SIZE,1)',
    'Integer.compare(new Integer(1),2)', 'java.lang.Integer.compare(1,2)',
])
def test_noncanonical_width_arity_values_and_receiver_forms_refuse(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import other.Integer;'}, {'imports':'import java.lang.*;'},
    {'imports':'import java.lang.Integer; import static other.Holder.*;'},
    {'imports':'import java.lang.Integer; import static other.Holder.Integer;'},
    {'parameters':'Object Integer'}, {'members':'Object Integer;'},
    {'members':'class Integer {}'}, {'owner':'class C extends Base'},
    {'owner':'class C<T>'}, {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
@pytest.mark.parametrize('method',['compare','compareUnsigned'])
def test_standard_integer_target_proof_is_not_inferred_from_scalar_or_spelling(context,method):
    assert _fold('Integer.'+method+'(1,2)',**context) is folder.REFUSE


def test_no_raw_callback_target_authority_and_legacy_integer_calls_stay():
    _native,rhs=_index('Integer.compare(1,2)')
    assert folder.fold_expr(rhs,lambda _name,_depth:1) is folder.REFUSE
    assert _fold('Integer.bitCount(-1)')==32
    assert _fold('Integer.parseInt("ff",16)')==255
    assert _fold('Integer.divideUnsigned(-1,2)')==2147483647
    assert _fold('Integer.SIZE')==32


@pytest.mark.parametrize('expression,expected', [
    ('Integer.compare(-1,0)<0','value = "yes";'),
    ('Integer.compareUnsigned(-1,0)<0','value = "no";'),
    ('Integer.compare(7,7)==0','value = "yes";'),
])
def test_original_cfg_and_rd_consume_ordering_without_width_upgrade(expression,expected):
    source=('import java.lang.Integer;\nclass C { void m(java.io.PrintWriter out) {\n'
        'String value;\nif ('+expression+') { value = "yes"; } '
        'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg=build_java_intraproc_cfg(source,'m')
    assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink=next(n for n in cfg.nodes() if n.label=='out.println(value);')
    assert {n.label for n in reaching_defs(cfg).at(sink,'value')}=={expected}


def test_real_custom_integer_method_source_keeps_legacy_summary_priority(tmp_path):
    project=tmp_path/'project';project.mkdir()
    (project/'Integer.java').write_text('package project; public class Integer { public static int compare(int a,int b){return 7;} }',encoding='utf-8')
    source='import project.Integer;\nclass C { void m() {\nObject result=Integer.compare(1,2);\n} }\n'
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None and rhs.text==b'Integer.compare(1,2)'
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is int and result==7
