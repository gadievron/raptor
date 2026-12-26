"""One closed %s/%% constant mini-template language, not general Formatter."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index(expression, *, imports='import java.lang.String;', parameters='String unknown', members='', owner='class C'):
    source = (imports + '\n' + owner + ' { ' + members + ' void m(' + parameters
              + ') {\nObject result = ' + expression + ';\n} }\n')
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(3, 'result') is None
        return index, None
    assert index.ok, 'original retained Java grammar required'
    rhs = index.rhs_at(3, 'result')
    assert rhs is not None and rhs.text == expression.encode('utf-8')
    assert rhs.start_point[0] == 2
    return index, rhs


def _fold(expression, *, allow=False, **context):
    index, rhs = _index(expression, **context)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


@pytest.mark.parametrize('expression,expected', [
    ('String.format("%s:%%:%s","a","b")', 'a:%:b'),
    ('"%s:%%:%s".formatted("a","b")', 'a:%:b'),
    ('String.format("%%%s","a")', '%a'),
    ('"%%%s".formatted("a")', '%a'),
    ('"%%%%".formatted()', '%%'),
    ('String.format("")', ''),
    ('"".formatted()', ''),
    ('"literal".formatted()', 'literal'),
    ('String.format("%s","%s")', '%s'),
    ('"%s%s".formatted("%s","%%")', '%s%%'),
    ('"%s%s".formatted("","")', ''),
    ('"line\\n%s".formatted("a")', 'line\na'),
    ('"%s".formatted("$1")', '$1'),
    ('"%s".formatted("\\\\")', '\\'),
    ('String.format(/* template */ "%s", /* known */ "a")', 'a'),
    ('"%s".formatted("known").length()', 5),
    ('"%s".formatted("known").equals("known")', True),
    ('String.format("%s:%%:%s","a","b").substring(2)', '%:b'),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_api_literal_percent_slots_and_content_consumers(expression, expected, allow):
    result = _fold(expression, allow=allow)
    assert type(result) is type(expected) and result == expected, ascii(result)


@pytest.mark.parametrize('expression', [
    '"%S".formatted("a")', '"%n".formatted()',
    '"%d".formatted("1")', '"%5s".formatted("a")',
    '"%-s".formatted("a")', '"%1$s".formatted("a")',
    '"%<s".formatted("a")', '"%.1s".formatted("a")',
    '"%".formatted()', '"%s".formatted()',
    '"plain".formatted("extra")', 'String.format("%s","a","extra")',
    'String.format()', 'String.format(null,"a")',
    'String.format(unknown,"a")', 'unknown.formatted("a")',
    '"%s".formatted(unknown)', '"%s".formatted(null)',
    '"%s".formatted(1)', '"%s".formatted(true)',
    "\"%s\".formatted('a')", "'a'.formatted()",
    '"%s".formatted(new String("a"))',
    '"é%s".formatted("a")', '"%s".formatted("é")',
    'java.lang.String.format("%s","a")',
])
@pytest.mark.parametrize('allow', [False, True])
def test_general_formatter_domains_objects_abstract_or_unknown_refuse(expression, allow):
    assert _fold(expression, allow=allow) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import other.String;'},
    {'imports':'import java.lang.String; import static other.Holder.*;'},
    {'imports':'import java.lang.String; import static other.Holder.String;'},
    {'parameters':'Object String'}, {'members':'Object String;'},
    {'members':'class String {}'}, {'owner':'class C extends Base'},
])
def test_static_string_target_needs_existing_closed_standard_binding_protocol(context):
    assert _fold('String.format("%s","a")', **context) is folder.REFUSE


@pytest.mark.parametrize('expression', ['String.format("%s","a")', '"%s".formatted("a")'])
def test_no_raw_callback_taint_free_or_uncertain_source_authority(expression):
    _native, rhs = _index(expression)
    assert folder.fold_expr(rhs, lambda _name, _depth: 'a') is folder.REFUSE
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE,
                            allow_taint_free=True) is folder.REFUSE
    for imports in ['import java.lang.String; // \\u0061',
                    'import java.lang.String; // é',
                    'import java.lang.String; /*'+'x'*65536+'*/']:
        index, rhs = _index(expression, imports=imports)
        assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE


def test_exact_slot_count_arg_and_output_caps_no_inserted_template_rescan():
    assert _fold('"'+'%s'*32+'".formatted('+','.join(['"a"']*32)+')') == 'a'*32
    assert _fold('"'+'%s'*33+'".formatted('+','.join(['"a"']*33)+')') is folder.REFUSE
    assert _fold('"%s".formatted("'+'a'*4096+'")') == 'a'*4096
    assert _fold('"x%s".formatted("'+'a'*4096+'")') is folder.REFUSE
    assert _fold('"%s".formatted("'+'a'*4097+'")') is folder.REFUSE
    assert _fold('"'+'a'*4096+'".formatted()') == 'a'*4096
    assert _fold('"'+'a'*4097+'".formatted()') is folder.REFUSE
    assert _fold('"%s".formatted("known") == "known"') is folder.REFUSE


def test_old_string_and_jdk_guard_domains_remain_unchanged():
    assert _fold('String.valueOf(31)') == '31'
    assert _fold('"a".concat("b")') == 'ab'
    assert _fold('"a".toString()') == 'a'
    assert _fold('Math.addExact(1,2)', imports='import java.lang.Math;') == 3
    assert _fold('Integer.bitCount(-1)', imports='import java.lang.Integer;') == 32
    assert _fold('Objects.requireNonNull("known")', imports='import java.util.Objects;') == 'known'
    assert _fold('Math.addExact(1,2)', imports='import other.Math;') is folder.REFUSE
    assert _fold('Integer.bitCount(-1)', imports='import other.Integer;') is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('String.format("%s:%%:%s","a","b").equals("a:%:b")', 'value = "yes";'),
    ('"%s".formatted("known").length() == 99', 'value = "no";'),
])
def test_original_cfg_and_reaching_definitions_observe_only_closed_known_content(expression, expected):
    source = ('import java.lang.String;\nclass C { void m(java.io.PrintWriter out) {\n'
              'String value;\nif (' + expression + ') { value = "yes"; } '
              'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, 'm')
    assert cfg is not None, 'original Java CFG required'
    assert 'if:constant-resolved' in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == 'out.println(value);')
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, 'value')}
    assert definitions == {expected}


def test_original_cfg_unknown_string_argument_keeps_both_reaching_definitions():
    source = ('import java.lang.String;\nclass C { void m(java.io.PrintWriter out, String unknown) {\n'
              'String value;\nif ("%s".formatted(unknown).equals("known")) '
              '{ value = "yes"; } else { value = "no"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, 'm')
    assert cfg is not None, 'original Java CFG required'
    assert 'if:constant-resolved' not in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == 'out.println(value);')
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, 'value')}
    assert definitions == {'value = "yes";', 'value = "no";'}
