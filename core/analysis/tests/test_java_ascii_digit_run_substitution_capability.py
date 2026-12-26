"""One exact regular-language constant substitution, not general regex analysis."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index(expression, *, prefix="", parameters="String unknown"):
    source = ('class C { void m(' + parameters + ') {\n' + prefix
              + '\nString result = ' + expression + ';\n} }\n')
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(source[:source.index('String result =')].count('\n') + 1, 'result') is None
        return index, None
    assert index.ok, 'original retained Java grammar required'
    line = source[:source.index('String result =')].count('\n') + 1
    rhs = index.rhs_at(line, 'result')
    assert rhs is not None and rhs.text == expression.encode('utf-8')
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _fold(expression, *, allow=False):
    index, rhs = _index(expression)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


@pytest.mark.parametrize('expression,expected', [
    ('"a12b345c".replaceAll("[0-9]+", "_")', 'a_b_c'),
    ('"123456".replaceAll("[0-9]+", "_")', '_'),
    ('"".replaceAll("[0-9]+", "_")', ''),
    ('"abc".replaceAll("[0-9]+", "_")', 'abc'),
    ('"0".replaceAll("[0-9]+", "_")', '_'),
    ('"a00b0c".replaceAll("[0-9]+", "")', 'abc'),
    ('"12a345".replaceAll("[0-9]+", "90")', '90a90'),
    ('"1a2".replaceAll("[0-9]+", ".*[](){}+")', '.*[](){}+a.*[](){}+'),
    ('"a12".replaceAll(/* pattern */ "[0-9]+", /* literal */ "_")', 'a_'),
    ('("a" + "12").replaceAll("[0-9]+", "_")', 'a_'),
    ('"1a".concat("22").replaceAll("[0-9]+", "_")', '_a_'),
    ('"a12b345c".replaceAll("[0-9]+", "_").length()', 5),
    ('"a12b345c".replaceAll("[0-9]+", "_").equals("a_b_c")', True),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_api_literal_maximal_runs_and_consumers(expression, expected, allow):
    actual = _fold(expression, allow=allow)
    assert type(actual) is type(expected) and actual == expected, ascii(actual)


@pytest.mark.parametrize('expression', [
    '"a12".replaceAll("[0-9]", "_")',
    '"a12".replaceAll("[0-9]*", "_")',
    '"a12".replaceAll("", "_")',
    '"a12".replaceAll("[0-9]+?", "_")',
    '"a12".replaceAll("[0-9]+", "$0")',
    '"a12".replaceAll("[0-9]+", "\\\\")',
    '"a12".replaceAll("[0-9]+", null)',
    '"a12".replaceAll("[0-9]+", unknown)',
    'unknown.replaceAll("[0-9]+", "_")',
    '"a12".replaceAll(unknown, "_")',
    '"a12".replaceAll("[0-9]+")',
    '"a12".replaceAll("[0-9]+", "_", 1)',
    '"a12".replaceAll("[0-9]+", 0)',
    '"a12".replaceAll("[0-9]+", true)',
    '"a12".replaceAll("[0-9]+", \'_\')',
    '\'1\'.replaceAll("[0-9]+", "_")',
    'null.replaceAll("[0-9]+", "_")',
    '"é12".replaceAll("[0-9]+", "_")',
    '"a12".replaceAll("[0-9]+", "é")',
    '"a١2".replaceAll("[0-9]+", "_")',
])
@pytest.mark.parametrize('allow', [False, True])
def test_unmodelled_patterns_replacement_grammar_types_units_and_unknowns_refuse(expression, allow):
    actual = _fold(expression, allow=allow)
    assert actual is folder.REFUSE, ascii(actual)


def test_no_raw_callback_or_abstract_value_authority():
    _index_value, rhs = _index('"a12".replaceAll("[0-9]+", "_")')
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE) is folder.REFUSE
    index, rhs = _index('unknown.replaceAll("[0-9]+", "_")')
    # Genuine indexed query still refuses its ordinary unknown formal.
    assert folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=True) is folder.REFUSE
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE,
                            allow_taint_free=True) is folder.REFUSE


def test_known_native_local_and_exact_output_bounds():
    source = ('class C { void m(java.io.PrintWriter out) {\n'
              'String text = "a12b345c";\n'
              'String result = text.replaceAll("[0-9]+", "_");\n'
              'out.println(result);\n} }\n')
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
    assert index.ok, 'original retained Java grammar required'
    rhs = index.rhs_at(3, 'result')
    assert rhs is not None and rhs.text == b'text.replaceAll("[0-9]+", "_")'
    cfg = build_java_intraproc_cfg(source, 'm')
    assert cfg is not None, 'original Java CFG required for native local proof'
    sink = next(node for node in cfg.nodes() if node.label == 'out.println(result);')
    assert folder.fold_expr_at(reaching_defs(cfg), sink, rhs, index) == 'a_b_c'
    assert _fold('"' + '1' * 4096 + '".replaceAll("[0-9]+", "_")') == '_'
    assert _fold('"' + '1' * 4097 + '".replaceAll("[0-9]+", "_")') is folder.REFUSE
    assert _fold('"1".replaceAll("[0-9]+", "' + 'x' * 4096 + '")') == 'x' * 4096
    assert _fold('"1a".replaceAll("[0-9]+", "' + 'x' * 4096 + '")') is folder.REFUSE
    assert _fold('"1".replaceAll("[0-9]+", "' + 'x' * 4097 + '")') is folder.REFUSE
    assert _fold('"' + '1a' * 2048 + '".replaceAll("[0-9]+", "xx")') is folder.REFUSE


def test_old_literal_replacement_and_repeat_do_not_take_regex_semantics():
    assert _fold('"a12b345c".replace("[0-9]+", "_")') == 'a12b345c'
    assert _fold('"12".replace("1", "$0")') == '$02'
    assert _fold('"12".repeat(2)') == '1212'
    assert _fold('"abc".replace("", "_")') == '_a_b_c_'


def test_source_unicode_and_budget_veto_are_not_borrowed_exactness():
    expression = '"a12".replaceAll("[0-9]+", "_")'
    index, rhs = _index(expression, prefix='// raw \\u0061\n')
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE
    index, rhs = _index(expression, prefix='/*' + 'x' * 65536 + '*/\n')
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"a12b345c".replaceAll("[0-9]+", "_").equals("a_b_c")', 'value = "yes";'),
    ('"a12b345c".replaceAll("[0-9]+", "_").length() == 99', 'value = "no";'),
])
def test_real_cfg_and_reaching_definitions_observe_constant_content(expression, expected):
    source = ('class C { void m(java.io.PrintWriter out) {\nString value;\nif ('
              + expression + ') { value = "yes"; } else { value = "no"; }\n'
              'out.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, 'm')
    assert cfg is not None, 'original Java CFG required'
    assert 'if:constant-resolved' in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == 'out.println(value);')
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, 'value')}
    assert definitions == {expected}


def test_real_unknown_formal_cfg_keeps_both_reaching_definitions():
    source = ('class C { void m(java.io.PrintWriter out, String unknown) {\nString value;\n'
              'if (unknown.replaceAll("[0-9]+", "_").equals("a_b_c")) '
              '{ value = "yes"; } else { value = "no"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, 'm')
    assert cfg is not None, 'original Java CFG required'
    assert 'if:constant-resolved' not in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == 'out.println(value);')
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, 'value')}
    assert definitions == {'value = "yes";', 'value = "no";'}


@pytest.mark.parametrize('expression,expected', [
    ('"12".matches("[0-9]+")', True),
    ('"0".matches("[0-9]+")', True),
    ('"".matches("[0-9]+")', False),
    ('"a12".matches("[0-9]+")', False),
    ('"12a".matches("[0-9]+")', False),
    ('"12a34".matches("[0-9]+")', False),
    ('"12\\n".matches("[0-9]+")', False),
    ('" 12".matches("[0-9]+")', False),
    ('"12".matches(/* one pattern */ "[0-9]+")', True),
    ('"a12b345c".replaceFirst("[0-9]+", "_")', 'a_b345c'),
    ('"12a34".replaceFirst("[0-9]+", "_")', '_a34'),
    ('"12".replaceFirst("[0-9]+", "_")', '_'),
    ('"".replaceFirst("[0-9]+", "_")', ''),
    ('"abc".replaceFirst("[0-9]+", "_")', 'abc'),
    ('"a00b0".replaceFirst("[0-9]+", "")', 'ab0'),
    ('"1a2".replaceFirst("[0-9]+", "90")', '90a2'),
    ('"1a2".replaceFirst("[0-9]+", ".*+")', '.*+a2'),
    ('"12".matches("[0-9]+") ? 7 : 9', 7),
    ('"a12".replaceFirst("[0-9]+", "_").equals("a_")', True),
])
@pytest.mark.parametrize('allow', [False, True])
def test_same_language_fullmatch_vs_first_run_has_literal_public_api_results(expression, expected, allow):
    actual = _fold(expression, allow=allow)
    assert type(actual) is type(expected) and actual == expected, ascii(actual)


@pytest.mark.parametrize('expression', [
    '"12".matches("[0-9]*")', '"12".matches("[0-9]+", "_")',
    '"12".matches()', '"12".matches(null)',
    'unknown.matches("[0-9]+")', '"12".matches(unknown)',
    '"١2".matches("[0-9]+")', '\'1\'.matches("[0-9]+")',
    '"12".replaceFirst("[0-9]+", "$1")',
    '"12".replaceFirst("[0-9]+", "\\\\")',
    '"12".replaceFirst("[0-9]+", null)',
    'unknown.replaceFirst("[0-9]+", "_")',
    '"12".replaceFirst("[0-9]*", "_")',
    '"12".replaceFirst("[0-9]+")',
    '"12".replaceFirst("[0-9]+", "é")',
])
@pytest.mark.parametrize('allow', [False, True])
def test_extension_preserves_unknown_units_types_arity_and_replacement_refusals(expression, allow):
    assert _fold(expression, allow=allow) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'unknown.matches("[0-9]+")',
    'unknown.replaceFirst("[0-9]+", "_")',
    '"12".matches("[0-9]+")',
    '"12".replaceFirst("[0-9]+", "_")',
])
def test_extension_raw_callbacks_are_not_indexed_string_or_boolean_proof(expression):
    _native, rhs = _index(expression)
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE,
                            allow_taint_free=True) is folder.REFUSE


def test_fullmatch_and_first_output_bounds_do_not_change_reference_equality():
    assert _fold('"' + '1' * 4096 + '".matches("[0-9]+")') is True
    assert _fold('"' + '1' * 4097 + '".matches("[0-9]+")') is folder.REFUSE
    assert _fold('"1".replaceFirst("[0-9]+", "' + 'x' * 4096 + '")') == 'x' * 4096
    assert _fold('"1a".replaceFirst("[0-9]+", "' + 'x' * 4096 + '")') is folder.REFUSE
    assert _fold('"1a2".replaceFirst("[0-9]+", "_") == "_a2"') is folder.REFUSE
    for expression in ['"12".matches("[0-9]+")', '"12".replaceFirst("[0-9]+", "_")']:
        index, rhs = _index(expression, prefix='// raw \\u0061\n')
        assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE


@pytest.mark.parametrize('expression,expected', [
    ('"12".matches("[0-9]+")', 'value = "yes";'),
    ('"a12".matches("[0-9]+")', 'value = "no";'),
    ('"a12b34".replaceFirst("[0-9]+", "_").equals("a_b34")', 'value = "yes";'),
])
def test_original_cfg_rd_observes_fullmatch_or_first_run_without_general_regex(expression, expected):
    source = ('class C { void m(java.io.PrintWriter out) {\nString value;\nif ('
              + expression + ') { value = "yes"; } else { value = "no"; }\n'
              'out.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, 'm')
    assert cfg is not None, 'original Java CFG required'
    assert 'if:constant-resolved' in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == 'out.println(value);')
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, 'value')}
    assert definitions == {expected}
