"""Closed indexed ASCII primitive char case mapping; shared String names preserved."""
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






@pytest.mark.parametrize('method,literal,expected', [
    ('toUpperCase',"'a'",'A'),('toUpperCase',"'z'",'Z'),
    ('toUpperCase',"'`'",'`'),('toUpperCase',"'{'",'{'),
    ('toUpperCase',"'A'",'A'),('toUpperCase',"'0'",'0'),
    ('toLowerCase',"'A'",'a'),('toLowerCase',"'Z'",'z'),
    ('toLowerCase',"'@'",'@'),('toLowerCase',"'['",'['),
    ('toLowerCase',"'z'",'z'),('toLowerCase',"'_'",'_'),
    ('toUpperCase',"'\\141'",'A'),('toLowerCase',"'\\101'",'a'),
    ('toUpperCase',"'\\t'",'\t'),('toLowerCase',"'\\177'",'\x7f'),
])
@pytest.mark.parametrize('allow',[False,True])
def test_original_indexed_mapping_returns_exact_primitive_char_kind(method,literal,expected,allow):
    result=_fold('Character.'+method+'('+literal+')',allow=allow)
    assert type(result) is folder._JavaChar and result==expected


@pytest.mark.parametrize('expression,expected', [
    ('"x" + Character.toUpperCase(\'a\')','xA'),
    ('Character.toLowerCase(\'Z\') + "x"','zx'),
    ('Character.toUpperCase(\'a\') == \'A\'',True),
])
def test_existing_original_string_concat_and_primitive_comparison_consumers(expression,expected):
    result=_fold(expression)
    assert type(result) is type(expected) and result==expected


@pytest.mark.parametrize('expression,expected', [
    ('"ab".toUpperCase()','AB'),('"AB".toLowerCase()','ab'),
])
def test_shared_string_method_names_keep_legacy_behavior(expression,expected):
    result=_fold(expression)
    assert type(result) is str and result==expected


@pytest.mark.parametrize('method,initial,expected',[('toUpperCase','ab','AB'),('toLowerCase','AB','ab')])
def test_string_value_receiver_named_character_falls_through_to_old_string_path(method,initial,expected):
    source=('import java.lang.Character;\nclass C { void m() {\n'
        'String Character="'+initial+'";\nObject result=Character.'+method+'();\n} }\n')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1));assert index.ok
    rhs=index.rhs_at(4,'result');assert rhs is not None
    # Originalpointresolver needsrealRD for named String receiver.
    cfg=build_java_intraproc_cfg(source,'m');assert cfg is not None
    at=next(n for n in cfg.nodes() if 'Object result=' in n.label)
    result=folder.fold_expr_at(reaching_defs(cfg),at,rhs,index)
    assert type(result) is str and result==expected


@pytest.mark.parametrize('argument',["'é'","'\\200'",'65','65L','true','null','unknown',
    '"a"',"('a')","new Character('a')",'Character.MAX_VALUE'])
@pytest.mark.parametrize('method',['toUpperCase','toLowerCase'])
def test_nonascii_unknown_wrong_overloads_refuse_not_string_or_int(argument,method):
    assert _fold('Character.'+method+'('+argument+')') is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import other.Character;'}, {'imports':'import java.lang.*;'},
    {'imports':'import java.lang.Character; import static other.Holder.*;'},
    {'imports':'import java.lang.Character; import static other.Holder.Character;'},
    {'parameters':'Object Character'}, {'members':'Object Character;'},
    {'members':'class Character {}'}, {'owner':'class C extends Base'},
    {'owner':'class C<T>'}, {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
def test_static_character_mapping_needs_existing_target_source_proof(context):
    assert _fold("Character.toUpperCase('a')",**context) is folder.REFUSE


@pytest.mark.parametrize('expression',["Character.toUpperCase()", "Character.toLowerCase('A','B')",
    "java.lang.Character.toUpperCase('a')", "Character.toUpperCase('a').toString()",
    "Character.toUpperCase('a') + Character.toLowerCase('Z')",
    "Character.toUpperCase('a') == 65"])
def test_arity_receiver_and_char_identity_boundaries_stay_refused(expression):
    assert _fold(expression) is folder.REFUSE


def test_raw_fold_callbacks_do_not_supply_character_target_proof():
    _native,rhs=_index("Character.toUpperCase('a')")
    assert folder.fold_expr(rhs,lambda _name,_depth:'a') is folder.REFUSE
    assert _fold("Character.isDigit('0')") is True
    assert _fold('Math.toIntExact(1L)',imports='import java.lang.Math;')==1


def test_original_cfg_rd_observes_valid_primitive_comparison():
    source=('import java.lang.Character;\nclass C { void m(java.io.PrintWriter out) {\n'
        'String value;\nif (Character.toUpperCase(\'a\')==\'A\') { value="yes"; } '
        'else { value="no"; }\nout.println(value);\n} }\n')
    cfg=build_java_intraproc_cfg(source,'m');assert cfg is not None
    assert 'if:constant-resolved' in cfg.build_notes
    sink=next(n for n in cfg.nodes() if n.label=='out.println(value);')
    assert {n.label for n in reaching_defs(cfg).at(sink,'value')}=={'value="yes";'}


def test_custom_character_source_mapping_keeps_old_xfile_priority(tmp_path):
    project=tmp_path/'project';project.mkdir()
    (project/'Character.java').write_text("package project; public class Character { public static char toUpperCase(char c){return 'q';} }",encoding='utf-8')
    source="import project.Character;\nclass C { void m() {\nObject result=Character.toUpperCase('a');\n} }\n"
    caller=tmp_path/'C.java';caller.write_text(source,encoding='utf-8')
    index=folder.JavaConstIndex(source,(1,source.count('\n')+1),java_file_path=str(caller),repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None
    rhs=index.rhs_at(3,'result');assert rhs is not None
    result=folder.fold_expr_at(None,rhs,rhs,index)
    assert type(result) is folder._JavaChar and result=='q'
