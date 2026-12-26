"""Direct ASCII Base64 source adapter without encoder/bytearray scalar values."""
from pathlib import Path
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def test_original_module_origins():
    root=Path(__file__).resolve().parents[3]
    assert Path(folder.__file__).resolve()==root/'core/analysis/const_fold_java.py'


def _index(expression,*,imports='import java.util.Base64;',parameters='String unknown',members='',owner='class C'):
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



@pytest.mark.parametrize('literal,expected',[
    ('""',''),('"f"','Zg=='),('"fo"','Zm8='),('"foo"','Zm9v'),
    ('"foob"','Zm9vYg=='),('"fooba"','Zm9vYmE='),('"foobar"','Zm9vYmFy'),
    ('"Man"','TWFu'),('"sure."','c3VyZS4='),
    ('"\\0\\0\\0"','AAAA'),('"\\177\\177\\177"','f39/'),
    ('"a b"','YSBi'),
])
@pytest.mark.parametrize('allow',[False,True])
def test_original_indexed_literal_source_adapter_bitgroups_and_padding(literal,expected,allow):
    expression='Base64.getEncoder().encodeToString('+literal+'.getBytes("UTF-8"))'
    result=_fold(expression,allow=allow)
    assert type(result) is str and result==expected


@pytest.mark.parametrize('expression,expected',[
    ('Base64.getEncoder().encodeToString("foo".getBytes("UTF-8")).substring(1)','m9v'),
    ('Base64.getEncoder().encodeToString("foo".getBytes("UTF-8")).equals("Zm9v")',True),
    ('Base64.getEncoder(/* factory */).encodeToString("f".getBytes(/* charset */ "UTF-8"))','Zg=='),
])
def test_existing_original_string_consumers_and_argument_trivia(expression,expected):
    result=_fold(expression)
    assert type(result) is type(expected) and result==expected


@pytest.mark.parametrize('expression',[
    'Base64.getEncoder()', '"foo".getBytes("UTF-8")',
    'Base64.getDecoder().encodeToString("foo".getBytes("UTF-8"))',
    'Base64.getUrlEncoder().encodeToString("foo".getBytes("UTF-8"))',
    'Base64.getEncoder(1).encodeToString("foo".getBytes("UTF-8"))',
    'Base64.getEncoder().encodeToString()',
    'Base64.getEncoder().encodeToString("f".getBytes("UTF-8"),1)',
    'Base64.getEncoder().encodeToString("f")',
    'Base64.getEncoder().encodeToString(unknown.getBytes("UTF-8"))',
    'Base64.getEncoder().encodeToString("foo".toString().getBytes("UTF-8"))',
    'Base64.getEncoder().encodeToString("é".getBytes("UTF-8"))',
    'Base64.getEncoder().encodeToString("foo".getBytes("US-ASCII"))',
    'Base64.getEncoder().encodeToString("foo".getBytes("utf-8"))',
    'Base64.getEncoder().encodeToString("foo".getBytes())',
    'Base64.getEncoder().encodeToString("foo".getBytes(unknown))',
    'Base64.getEncoder().encodeToString("foo".getBytes(StandardCharsets.UTF_8))',
    'java.util.Base64.getEncoder().encodeToString("foo".getBytes("UTF-8"))',
    'Base64.getEncoder().encodeToString("foo".getBytes("UTF-8"))=="Zm9v"',
])
def test_no_global_encoder_bytearray_or_unknown_type_charset_authority(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context',[
    {'imports':''},{'imports':'import other.Base64;'},{'imports':'import java.util.*;'},
    {'imports':'import java.util.Base64; import static other.Holder.*;'},
    {'imports':'import java.util.Base64; import static other.Holder.Base64;'},
    {'parameters':'Object Base64'},{'members':'Object Base64;'},
    {'members':'class Base64 {}'},{'owner':'class C extends Base'},
    {'owner':'class C<T>'},{'members':'// raw \\u0061\n'},{'members':'// é\n'},
])
def test_direct_adapter_requires_unchanged_authentic_indexed_standard_factory(context):
    assert _fold('Base64.getEncoder().encodeToString("f".getBytes("UTF-8"))',**context) is folder.REFUSE


def test_output_cap_is_proved_before_group_allocation():
    expression=lambda text:'Base64.getEncoder().encodeToString("'+text+'".getBytes("UTF-8"))'
    assert _fold(expression('foo'*1024))=='Zm9v'*1024
    assert _fold(expression('a'*3073)) is folder.REFUSE
    assert _fold(expression('a'*4097)) is folder.REFUSE


def test_raw_fold_callbacks_and_previous_form_encoding_are_unchanged():
    _native,rhs=_index('Base64.getEncoder().encodeToString("f".getBytes("UTF-8"))')
    assert folder.fold_expr(rhs,lambda _name,_depth:'f') is folder.REFUSE
    assert _fold('URLEncoder.encode("a b","UTF-8")',imports='import java.net.URLEncoder;')=='a+b'
    assert _fold('Objects.checkIndex(1,2)',imports='import java.util.Objects;')==1
    assert _fold('"ab".toUpperCase()')=='AB'


def test_original_cfg_rd_observes_encoded_value_with_checked_exception_fixture():
    source=('import java.util.Base64;\nclass C { void m(java.io.PrintWriter out) throws Exception {\n'
        'String value;\nif (Base64.getEncoder().encodeToString("foo".getBytes("UTF-8")).equals("Zm9v")) '
        '{ value="yes"; } else { value="no"; }\nout.println(value);\n} }\n')
    cfg=build_java_intraproc_cfg(source,'m');assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink=next(n for n in cfg.nodes() if n.label=='out.println(value);')
    assert {n.label for n in reaching_defs(cfg).at(sink,'value')}=={'value="yes";'}


def test_existing_custom_source_method_priority_is_not_intercepted(tmp_path):
    project=tmp_path/'project';project.mkdir()
    (project/'Base64.java').write_text('package project; public class Base64 { public static String encodeToString(String value){return "custom";} }',encoding='utf-8')
    source='import project.Base64;\nclass C { void m() throws Exception {\nObject result=Base64.encodeToString("x");\n} }\n'
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is str and result=='custom'
