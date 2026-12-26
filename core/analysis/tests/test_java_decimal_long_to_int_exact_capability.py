"""Closed indexed decimal-long toIntExact narrowing; no global long values."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index(expression, *, imports='import java.lang.Math;', parameters='String unknown', members='', owner='class C'):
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
    ('Math.toIntExact(0L)',0), ('Math.toIntExact(1l)',1), ('Math.toIntExact(-0L)',0),
    ('Math.toIntExact(+7L)',7), ('Math.toIntExact(-7L)',-7),
    ('Math.toIntExact(2147483647L)',2147483647),
    ('Math.toIntExact(-2147483648L)',-2147483648),
    ('Math.toIntExact(/* literal */ 4L)',4),
    ('Math.toIntExact(3L)+2',5),
    ('"abcdef".substring(Math.toIntExact(4L))','ef'),
])
@pytest.mark.parametrize('allow',[False,True])
def test_original_indexed_narrowing_and_content_consumers(expression,expected,allow):
    result=_fold(expression,allow=allow)
    assert type(result) is type(expected) and result==expected,ascii(result)


@pytest.mark.parametrize('argument', [
    '2147483648L','-2147483649L','9223372036854775807L','-9223372036854775808L',
    '9223372036854775808L','-9223372036854775809L',
    '1','true','null',"'a'",'1.0','new Long(1L)','unknown',
    '0x1L','01L','1_0L','(1L)','1L+2L','~1L','- -1L',
])
def test_overflow_unknown_and_unadmitted_long_syntax_refuse(argument):
    assert _fold('Math.toIntExact('+argument+')') is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import other.Math;'}, {'imports':'import java.lang.*;'},
    {'imports':'import java.lang.Math; import static other.Holder.*;'},
    {'imports':'import java.lang.Math; import static other.Holder.Math;'},
    {'parameters':'Object Math'}, {'members':'Object Math;'},
    {'members':'class Math {}'}, {'owner':'class C extends Base'},
    {'owner':'class C<T>'}, {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
def test_math_binding_requires_existing_authentic_indexed_target(context):
    assert _fold('Math.toIntExact(1L)',**context) is folder.REFUSE


@pytest.mark.parametrize('expression',['1L','-1L','2147483647L','Math.toIntExact()',
    'Math.toIntExact(1L,2L)','java.lang.Math.toIntExact(1L)'])
def test_no_standalone_long_or_arity_receiver_upgrade(expression):
    assert _fold(expression) is folder.REFUSE


def test_raw_callback_and_legacy_arithmetic_width_guards_stay():
    _native,rhs=_index('Math.toIntExact(1L)')
    assert folder.fold_expr(rhs,lambda _name,_depth:1) is folder.REFUSE
    assert _fold('Math.addExact(1,2)')==3
    assert _fold('Math.addExact(1L,2L)') is folder.REFUSE
    assert _fold('Character.isDigit(\'0\')',imports='import java.lang.Character;') is True
    assert _fold('Math.toIntExact('+'1'*33+'L)') is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('Math.toIntExact(4L)==4','value = "yes";'),
    ('Math.toIntExact(-2147483648L)<0','value = "yes";'),
    ('Math.toIntExact(2147483647L)<0','value = "no";'),
])
def test_original_cfg_and_rd_consume_narrowed_int_only(expression,expected):
    source=('import java.lang.Math;\nclass C { void m(java.io.PrintWriter out) {\n'
        'String value;\nif ('+expression+') { value = "yes"; } '
        'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg=build_java_intraproc_cfg(source,'m');assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink=next(n for n in cfg.nodes() if n.label=='out.println(value);')
    assert {n.label for n in reaching_defs(cfg).at(sink,'value')}=={expected}


def test_custom_math_source_summary_keeps_original_priority(tmp_path):
    project=tmp_path/'project';project.mkdir()
    (project/'Math.java').write_text('package project; public class Math { public static int toIntExact(long n){return 7;} }',encoding='utf-8')
    source='import project.Math;\nclass C { void m() {\nObject result=Math.toIntExact(1L);\n} }\n'
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None and rhs.text==b'Math.toIntExact(1L)'
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is int and result==7
