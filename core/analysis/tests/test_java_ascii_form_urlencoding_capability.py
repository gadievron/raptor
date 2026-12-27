"""Pure bounded ASCII form encoding, not URI normalization or network IO."""
from pathlib import Path
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def test_original_module_origins():
    root=Path(__file__).resolve().parents[3]
    assert Path(folder.__file__).resolve()==root/'core/analysis/const_fold_java.py'


def _index(expression,*,imports='import java.net.URLEncoder;',parameters='String unknown',members='',owner='class C'):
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
    ('URLEncoder.encode("","UTF-8")',''),
    ('URLEncoder.encode("AZaz09.-*_","UTF-8")','AZaz09.-*_'),
    ('URLEncoder.encode("a b","UTF-8")','a+b'),
    ('URLEncoder.encode("+%/~","UTF-8")','%2B%25%2F%7E'),
    ('URLEncoder.encode("!#$&=?:@,;","UTF-8")','%21%23%24%26%3D%3F%3A%40%2C%3B'),
    ('URLEncoder.encode("[x]","UTF-8")','%5Bx%5D'),
    ('URLEncoder.encode("\\0\\t\\n\\r\\177","UTF-8")','%00%09%0A%0D%7F'),
    ('URLEncoder.encode(/* text */ "a b", /* charset */ "UTF-8")','a+b'),
    ('URLEncoder.encode("a b","UTF-8").substring(1)','+b'),
    ('URLEncoder.encode("a b","UTF-8").equals("a+b")',True),
])
@pytest.mark.parametrize('allow',[False,True])
def test_original_indexed_ascii_form_encoding_and_string_consumers(expression,expected,allow):
    result=_fold(expression,allow=allow)
    assert type(result) is type(expected) and result==expected,ascii(result)


@pytest.mark.parametrize('expression',[
    'URLEncoder.encode("é","UTF-8")','URLEncoder.encode("a","utf-8")',
    'URLEncoder.encode("a","UTF8")','URLEncoder.encode("a","US-ASCII")',
    'URLEncoder.encode("a",unknown)','URLEncoder.encode(unknown,"UTF-8")',
    'URLEncoder.encode(null,"UTF-8")','URLEncoder.encode("a",null)',
    "URLEncoder.encode('a',\"UTF-8\")",'URLEncoder.encode(1,"UTF-8")',
    'URLEncoder.encode(true,"UTF-8")','URLEncoder.encode(new String("a"),"UTF-8")',
    'URLEncoder.encode("a",StandardCharsets.UTF_8)',
    'URLEncoder.encode()','URLEncoder.encode("a")','URLEncoder.encode("a","UTF-8",1)',
    'java.net.URLEncoder.encode("a","UTF-8")',
    'URLEncoder.encode("a","UTF-8") == "a"',
])
@pytest.mark.parametrize('allow',[False,True])
def test_unsupported_unicode_charset_type_arity_identity_and_unknown_domains_refuse(expression,allow):
    assert _fold(expression,allow=allow) is folder.REFUSE


@pytest.mark.parametrize('context',[
    {'imports':''},{'imports':'import other.URLEncoder;'},{'imports':'import java.net.*;'},
    {'imports':'import java.net.URLEncoder; import static other.Holder.*;'},
    {'imports':'import java.net.URLEncoder; import static other.Holder.URLEncoder;'},
    {'parameters':'Object URLEncoder'},{'members':'Object URLEncoder;'},
    {'members':'class URLEncoder {}'},{'owner':'class C extends Base'},
    {'owner':'class C<T>'},{'members':'// raw \\u0061\n'},{'members':'// é\n'},
])
def test_form_encoder_requires_existing_explicit_indexed_target_source_proof(context):
    assert _fold('URLEncoder.encode("a b","UTF-8")',**context) is folder.REFUSE


def test_input_and_output_caps_are_checked_before_encoding_allocation():
    assert _fold('URLEncoder.encode("'+'a'*4096+'","UTF-8")')=='a'*4096
    assert _fold('URLEncoder.encode("'+'a'*4097+'","UTF-8")') is folder.REFUSE
    assert _fold('URLEncoder.encode("'+'%'*1365+'","UTF-8")')=='%25'*1365
    assert _fold('URLEncoder.encode("'+'%'*1366+'","UTF-8")') is folder.REFUSE


def test_raw_callback_and_legacy_objects_char_and_string_domains_stay():
    _native,rhs=_index('URLEncoder.encode("a","UTF-8")')
    assert folder.fold_expr(rhs,lambda _name,_depth:'a') is folder.REFUSE
    assert _fold('Objects.checkIndex(1,2)',imports='import java.util.Objects;')==1
    value=_fold("Character.toUpperCase('a')",imports='import java.lang.Character;')
    assert type(value) is folder._JavaChar and value=='A'
    assert _fold('"ab".toUpperCase()')=='AB'


def test_original_cfg_rd_observes_encoded_content_with_checked_exception_fixture():
    source=('import java.net.URLEncoder;\nclass C { void m(java.io.PrintWriter out) throws Exception {\n'
        'String value;\nif (URLEncoder.encode("a b","UTF-8").equals("a+b")) '
        '{ value="yes"; } else { value="no"; }\nout.println(value);\n} }\n')
    cfg=build_java_intraproc_cfg(source,'m');assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink=next(n for n in cfg.nodes() if n.label=='out.println(value);')
    assert {n.label for n in reaching_defs(cfg).at(sink,'value')}=={'value="yes";'}


def test_custom_source_encoder_keeps_original_xfile_summary_priority(tmp_path):
    project=tmp_path/'project';project.mkdir()
    (project/'URLEncoder.java').write_text('package project; public class URLEncoder { public static String encode(String text,String charset){return "custom";} }',encoding='utf-8')
    source='import project.URLEncoder;\nclass C { void m() throws Exception {\nObject result=URLEncoder.encode("a b","UTF-8");\n} }\n'
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is str and result=='custom'
