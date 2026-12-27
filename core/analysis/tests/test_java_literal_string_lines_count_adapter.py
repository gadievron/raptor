"""Exact literal String lines/count terminal adapter, no Stream/long scalar."""
from pathlib import Path
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def test_original_module_origins():
    root=Path(__file__).resolve().parents[3]
    assert Path(folder.__file__).resolve()==root/'core/analysis/const_fold_java.py'


def _index(expression,*,imports='import java.lang.String;',parameters='String unknown',members='',owner='class C'):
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




def _expression(literal):
    return 'String.valueOf('+literal+'.lines().count())'


@pytest.mark.parametrize('literal,expected',[
    ('""','0'),('"a"','1'),('"\\n"','1'),('"\\r"','1'),('"\\r\\n"','1'),
    ('"\\n\\n"','2'),('"\\n\\r"','2'),('"a\\n"','1'),('"a\\r\\n"','1'),
    ('"a\\nb"','2'),('"a\\rb"','2'),('"a\\r\\nb\\n"','2'),
    ('"\\na\\n"','2'),('"a\\t\\f\\013\\034b"','1'),('"\\0"','1'),
])
@pytest.mark.parametrize('allow',[False,True])
def test_original_indexed_java_line_terminator_cardinality(literal,expected,allow):
    result=_fold(_expression(literal),allow=allow)
    assert type(result) is str and result==expected


@pytest.mark.parametrize('expression,expected',[
    ('String.valueOf("a\\nb".lines().count()).equals("2")',True),
    ('String.valueOf("a\\nb".lines().count()).substring(0)','2'),
    ('String.valueOf(/* count */ "a".lines(/* empty */).count(/* empty */))','1'),
])
def test_existing_original_string_value_consumers_and_trivia(expression,expected):
    result=_fold(expression)
    assert type(result) is type(expected) and result==expected


@pytest.mark.parametrize('expression',[
    '"a".lines()', '"a".lines().count()',
    'String.valueOf(unknown.lines().count())',
    'String.valueOf("a".toString().lines().count())',
    'String.valueOf("a".lines(1).count())',
    'String.valueOf("a".lines().count(1))',
    'String.valueOf("a".lines().filter(x->true).count())',
    'String.valueOf("a".lines().count(),1)',
    'String.valueOf("é".lines().count())',
    'String.valueOf("a\\205b".lines().count())',
    'java.lang.String.valueOf("a".lines().count())',
    'String.valueOf("a".lines().count())=="1"',
])
def test_no_stream_long_unknown_chain_unicode_or_refeq_upgrade(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context',[
    {'imports':''},{'imports':'import other.String;'},{'imports':'import java.lang.*;'},
    {'imports':'import java.lang.String; import static other.Holder.*;'},
    {'imports':'import java.lang.String; import static other.Holder.String;'},
    {'parameters':'Object String'},{'members':'Object String;'},
    {'members':'class String {}'},{'owner':'class C extends Base'},
    {'owner':'class C<T>'},{'members':'// raw \\u0061\n'},{'members':'// é\n'},
])
def test_terminal_adapter_requires_authentic_indexed_string_type_binding(context):
    assert _fold(_expression('"a"'),**context) is folder.REFUSE


def test_caps_are_literal_input_and_no_more_than_four_count_digits():
    assert _fold(_expression('"'+'a'*4096+'"'))=='1'
    assert _fold(_expression('"'+'\\n'*1024+'"'))=='1024'
    # Indexed target proof caps all method CST nodes at 2048 before later guards.
    assert _fold(_expression('"'+'\\n'*2048+'"')) is folder.REFUSE
    assert _fold(_expression('"'+'\\n'*4096+'"')) is folder.REFUSE
    assert _fold(_expression('"'+'a'*4097+'"')) is folder.REFUSE


def test_raw_callbacks_and_previous_valueof_string_base64_domains_stay():
    _native,rhs=_index(_expression('"a"'))
    assert folder.fold_expr(rhs,lambda _name,_depth:'a') is folder.REFUSE
    assert _fold('String.valueOf(7)')=='7'
    assert _fold('String.valueOf(true)')=='true'
    assert _fold('String.valueOf(\'a\')')=='a'
    assert _fold('"a".compareTo("b")')==-1
    assert _fold('Base64.getEncoder().encodeToString("f".getBytes("UTF-8"))',imports='import java.util.Base64;')=='Zg=='


def test_original_predicate_cfg_rd_consumes_line_count_string_only():
    expression=_expression('"a\\r\\nb\\n"')+'.equals("2")'
    assert _fold(expression) is True
    source=('import java.lang.String;\nclass C { void m(java.io.PrintWriter out) {\n'
        'String value;\nif ('+expression+') { value="yes"; } '
        'else { value="no"; }\nout.println(value);\n} }\n')
    cfg=build_java_intraproc_cfg(source,'m');assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink=next(n for n in cfg.nodes() if n.label=='out.println(value);')
    assert {n.label for n in reaching_defs(cfg).at(sink,'value')}=={'value="yes";'}


def test_custom_static_string_valueof_keeps_original_xfile_priority(tmp_path):
    project=tmp_path/'project';project.mkdir()
    (project/'String.java').write_text('package project; public class String { public static java.lang.String valueOf(int value){return "custom";} }',encoding='utf-8')
    source='import project.String;\nclass C { void m() {\nObject result=String.valueOf(1);\n} }\n'
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path));assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is str and result=='custom'
