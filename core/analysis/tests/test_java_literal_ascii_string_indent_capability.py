"""Direct literal Java ASCII indent layout; no host splitlines or whitespace tables."""
from pathlib import Path
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def test_original_module_origins():
    root=Path(__file__).resolve().parents[3]
    assert Path(folder.__file__).resolve()==root/'core/analysis/const_fold_java.py'


def _index(expression,*,imports='',parameters='int unknown',members='',owner='class C'):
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



@pytest.mark.parametrize('expression,expected',[
    ('"".indent(3)',''),('"a".indent(0)','a\n'),('"a\\n".indent(0)','a\n'),
    ('"a\\r\\nb\\r".indent(0)','a\nb\n'),('"\\n".indent(2)','  \n'),
    ('"a\\n\\n".indent(1)',' a\n \n'),('"a\\r\\nb".indent(2)','  a\n  b\n'),
    ('"  a".indent(-1)',' a\n'),('" a".indent(-64)','a\n'),
    ('"\\t a".indent(-1)',' a\n'),('"\\t a".indent(-2)','a\n'),
    ('"\\013\\f\\034 a".indent(-3)',' a\n'),
    ('"\\0 a".indent(-64)','\0 a\n'),
    ('"a".indent(0x2)','  a\n'),('"a".indent(-0x2)','a\n'),
    ('"a".indent(/* amount */ 1).substring(1)','a\n'),
    ('"a".indent(0).equals("a\\n")',True),
])
@pytest.mark.parametrize('allow',[False,True])
def test_original_indexed_literal_indent_layout_and_consumers(expression,expected,allow):
    result=_fold(expression,allow=allow)
    assert type(result) is type(expected) and result==expected,ascii(result)


@pytest.mark.parametrize('expression',[
    '"a".indent(65)','"a".indent(-65)','"a".indent(unknown)',
    '"a".indent(1L)','"a".indent(true)','"a".indent(null)',
    "\"a\".indent('a')",'"a".indent(1.0)','"a".indent(new Integer(1))',
    '"a".indent(1+1)','"a".indent((1))','"a".indent()', '"a".indent(1,2)',
    '"é".indent(0)','"a\\205b".indent(0)','"a\\240b".indent(-1)',
    '"a".toString().indent(1)', '"a".indent(0)=="a\\n"',
])
@pytest.mark.parametrize('allow',[False,True])
def test_unproved_amount_nonascii_shape_arity_and_identity_refuse(expression,allow):
    assert _fold(expression,allow=allow) is folder.REFUSE


def test_named_string_receiver_and_callbacks_do_not_replace_literal_source_proof():
    source='class C { void m() {\nString text="a";\nObject result=text.indent(1);\n} }\n'
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1));assert index.ok
    rhs=index.rhs_at(3,'result');assert rhs is not None
    assert folder.fold_expr_at(None,rhs,rhs,index) is folder.REFUSE
    _native,rhs=_index('"a".indent(1)')
    assert folder.fold_expr(rhs,lambda _name,_depth:'a') is folder.REFUSE


def test_exact_output_bounds_checked_before_building_result():
    assert _fold('"'+'a'*4095+'".indent(0)')=='a'*4095+'\n'
    assert _fold('"'+'a'*4096+'".indent(0)') is folder.REFUSE
    assert _fold('"'+'a'*4097+'".indent(-64)') is folder.REFUSE
    assert _fold('"'+'\\n'*2048+'".indent(1)')==' \n'*2048
    assert _fold('"'+'\\n'*2049+'".indent(1)') is folder.REFUSE


def test_other_ascii_controls_are_not_line_breaks_and_tabs_are_not_columns():
    result=_fold('"a\\t\\f\\013\\034b".indent(0)')
    assert result=='a\t\f\v\x1cb\n'
    assert _fold('"\\tX".indent(-1)')=='X\n'
    assert _fold('"\\tX".indent(1)')==' \tX\n'


def test_old_string_and_line_count_paths_remain_unchanged():
    assert _fold('"a".toUpperCase()')=='A'
    assert _fold('"  a  ".trim()')=='a'
    assert _fold('"a".repeat(2)')=='aa'
    assert _fold('String.valueOf("a\\nb".lines().count())',imports='import java.lang.String;')=='2'
    assert _fold('"a".compareTo("b")')==-1


def test_original_predicate_cfg_rd_consumes_layout_string_only():
    expression='"a\\r\\nb".indent(1).equals(" a\\n b\\n")'
    assert _fold(expression) is True
    source=('class C { void m(java.io.PrintWriter out) {\n'
        'String value;\nif ('+expression+') { value="yes"; } '
        'else { value="no"; }\nout.println(value);\n} }\n')
    cfg=build_java_intraproc_cfg(source,'m');assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink=next(n for n in cfg.nodes() if n.label=='out.println(value);')
    assert {n.label for n in reaching_defs(cfg).at(sink,'value')}=={'value="yes";'}


def test_actual_custom_source_indent_keeps_legacy_summary_priority(tmp_path):
    package=tmp_path/'project';package.mkdir()
    (package/'Layout.java').write_text('package project; public class Layout { public String indent(int n){return "custom";} }',encoding='utf-8')
    source='import project.Layout;\nclass C { void m() {\nObject result=new Layout().indent(1);\n} }\n'
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path));assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is str and result=='custom'
