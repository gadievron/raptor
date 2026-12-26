"""Closed indexed ASCII char category queries without Unicode tables."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index(expression, *, imports='import java.lang.Character;', parameters='String unknown', members='', owner='class C'):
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





@pytest.mark.parametrize('literal,digit,letter', [
    ("'/'",False,False), ("'0'",True,False), ("'9'",True,False), ("':'",False,False),
    ("'@'",False,False), ("'A'",False,True), ("'Z'",False,True), ("'['",False,False),
    ("'`'",False,False), ("'a'",False,True), ("'z'",False,True), ("'{'",False,False),
    ("'_'",False,False), ("' '",False,False), ("'\\t'",False,False),
    ("'\\0'",False,False), ("'\\177'",False,False), ("'\\101'",False,True),
])
@pytest.mark.parametrize('method',['isDigit','isLetter','isLetterOrDigit'])
@pytest.mark.parametrize('allow',[False,True])
def test_original_indexed_ascii_category_boundaries(literal,digit,letter,method,allow):
    expected=digit if method=='isDigit' else letter if method=='isLetter' else digit or letter
    result=_fold('Character.'+method+'('+literal+')',allow=allow)
    assert type(result) is bool and result is expected


@pytest.mark.parametrize('argument',["'é'", "'中'", "'\\200'", "'\\377'", '48', '48L',
    'true', 'null', 'unknown', '"0"', "('0')", "new Character('0')", 'Character.MAX_VALUE'])
@pytest.mark.parametrize('method',['isDigit','isLetter','isLetterOrDigit'])
def test_nonascii_unknown_or_wrong_source_overload_is_unknown_not_false(argument,method):
    assert _fold('Character.'+method+'('+argument+')') is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import other.Character;'}, {'imports':'import java.lang.*;'},
    {'imports':'import java.lang.Character; import static other.Holder.*;'},
    {'imports':'import java.lang.Character; import static other.Holder.Character;'},
    {'parameters':'Object Character'}, {'members':'Object Character;'},
    {'members':'class Character {}'}, {'owner':'class C extends Base'},
    {'owner':'class C<T>'}, {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
def test_character_target_needs_existing_authentic_indexed_binding(context):
    assert _fold("Character.isDigit('0')",**context) is folder.REFUSE


@pytest.mark.parametrize('expression',["Character.isDigit()", "Character.isDigit('0','1')",
    "java.lang.Character.isDigit('0')", "Character.unknown('0')"])
def test_unknown_methods_arity_and_receiver_forms_refuse(expression):
    assert _fold(expression) is folder.REFUSE


def test_no_raw_callback_target_authority_and_legacy_calls_preserved():
    _native,rhs=_index("Character.isDigit('0')")
    assert folder.fold_expr(rhs,lambda _name,_depth:'0') is folder.REFUSE
    assert _fold('Boolean.logicalAnd(true,false)',imports='import java.lang.Boolean;') is False
    assert _fold('Integer.compare(1,2)',imports='import java.lang.Integer;')==-1
    assert _fold('Boolean.parseBoolean("true")',imports='import java.lang.Boolean;') is True


@pytest.mark.parametrize('expression,expected', [
    ("Character.isDigit('9')",'value = "yes";'),
    ("Character.isLetter('0')",'value = "no";'),
    ("Character.isLetterOrDigit('_')",'value = "no";'),
])
def test_original_cfg_and_rd_consume_ascii_category_bool(expression,expected):
    source=('import java.lang.Character;\nclass C { void m(java.io.PrintWriter out) {\n'
        'String value;\nif ('+expression+') { value = "yes"; } '
        'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg=build_java_intraproc_cfg(source,'m');assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink=next(n for n in cfg.nodes() if n.label=='out.println(value);')
    assert {n.label for n in reaching_defs(cfg).at(sink,'value')}=={expected}


def test_custom_character_source_keeps_original_xfile_summary_priority(tmp_path):
    project=tmp_path/'project';project.mkdir()
    (project/'Character.java').write_text('package project; public class Character { public static boolean isDigit(char c){return false;} }',encoding='utf-8')
    source="import project.Character;\nclass C { void m() {\nObject result=Character.isDigit('0');\n} }\n"
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None and rhs.text==b"Character.isDigit('0')"
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is bool and result is False
