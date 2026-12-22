"""Exact literal ASCII UTF16-unit numeric sum terminal adapter; no Stream scalar."""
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
    return 'String.valueOf('+literal+'.chars().sum())'


@pytest.mark.parametrize('literal,expected',[
    ('""','0'),('"A"','65'),('"ABC"','198'),('"abc"','294'),
    ('"AA"','130'),('"AZ"','155'),('"ab"','195'),('"ba"','195'),
    ('" a"','129'),('"a\\n"','107'),('"\\r\\n"','23'),
    ('"\\0\\1\\2"','3'),('"\\177\\177"','254'),
    ('"\\t\\f\\013\\034"','60'),
])
@pytest.mark.parametrize('allow',[False,True])
def test_original_indexed_ascii_codeunit_reduction_not_length_or_hash(literal,expected,allow):
    result=_fold(_expression(literal),allow=allow)
    assert type(result) is str and result==expected


@pytest.mark.parametrize('expression,expected',[
    ('String.valueOf("ABC".chars().sum()).equals("198")',True),
    ('String.valueOf("ABC".chars().sum()).substring(1)','98'),
    ('String.valueOf(/* sum */ "A".chars(/* none */).sum(/* none */))','65'),
])
def test_original_string_consumers_and_argument_trivia(expression,expected):
    result=_fold(expression)
    assert type(result) is type(expected) and result==expected


@pytest.mark.parametrize('expression',[
    '"a".chars()','"a".chars().sum()',
    'String.valueOf(unknown.chars().sum())',
    'String.valueOf("a".toString().chars().sum())',
    'String.valueOf("a".codePoints().sum())',
    'String.valueOf("a".chars(1).sum())',
    'String.valueOf("a".chars().sum(1))',
    'String.valueOf("a".chars().filter(x->true).sum())',
    'String.valueOf("a".chars().sum(),1)',
    'String.valueOf("a".chars().min().orElse(0))',
    'String.valueOf("a".chars().max().orElse(0))',
    'String.valueOf("é".chars().sum())',
    'String.valueOf("\\200".chars().sum())',
    'java.lang.String.valueOf("a".chars().sum())',
    'String.valueOf("a".chars().sum())=="97"',
])
def test_no_stream_optionalint_or_unknown_type_unicode_chain_authority(expression):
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
    assert _fold(_expression('"A"'),**context) is folder.REFUSE


def test_bounded_input_prevents_int_sum_overflow_and_bounds_decimal_output():
    assert _fold(_expression('"'+'~'*4096+'"'))=='516096'
    assert _fold(_expression('"'+'\\177'*1024+'"'))=='130048'
    # Escaped source exhausts the existing indexed-target CST budget first.
    assert _fold(_expression('"'+'\\177'*2048+'"')) is folder.REFUSE
    assert _fold(_expression('"'+'\\177'*4096+'"')) is folder.REFUSE
    assert _fold(_expression('"'+'a'*4096+'"'))=='397312'
    assert _fold(_expression('"'+'a'*4097+'"')) is folder.REFUSE


def test_raw_callbacks_and_existing_line_layout_valueof_string_paths_stay():
    _native,rhs=_index(_expression('"A"'))
    assert folder.fold_expr(rhs,lambda _name,_depth:'A') is folder.REFUSE
    assert _fold('String.valueOf(7)')=='7'
    assert _fold('String.valueOf("a\\nb".lines().count())')=='2'
    assert _fold('"a".indent(0)')=='a\n'
    assert _fold('"ab".length()')==2
    assert _fold('"ab".compareTo("ba")')==-1


def test_original_predicate_cfg_rd_consumes_sum_string_only():
    expression=_expression('"ABC"')+'.equals("198")'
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
