"""Joined UTF16 units preserve real String switch arms; quality repair only."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


_HIGH = '"😀".substring(0, 1)'
_LOW = '"😀".substring(1)'
_JOINED = [
    _HIGH + '.concat(' + _LOW + ')',
    _HIGH + ' + ' + _LOW,
    _HIGH + ' + "😀".charAt(1)',
    'String.valueOf("😀".charAt(0)) + String.valueOf("😀".charAt(1))',
]


def _index_expression(expression):
    source = "class C { void m(String unknown) {\nObject result = " + expression + ";\n} }\n"
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(2, 'result') is None
        return index, None
    _transport_condition = (index.ok)
    assert _transport_condition, "original retained Java grammar required; unavailable not a pass; Assertion predicate failed: 'index.ok'"
    rhs = index.rhs_at(2, "result")
    _transport_condition = (rhs is not None and rhs.text == expression.encode("utf-8"))
    assert _transport_condition, 'Assertion predicate failed: \'rhs is not None and rhs.text == expression.encode("utf-8")\''
    _transport_condition = (rhs.start_point[0] == 1)
    assert _transport_condition, "Assertion predicate failed: 'rhs.start_point[0] == 1'"
    return index, rhs


def _fold(expression, indexed):
    index, rhs = _index_expression(expression)
    if indexed:
        return folder.fold_expr_at(None, rhs, rhs, index)
    return folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE)


@pytest.mark.parametrize("expression", _JOINED)
@pytest.mark.parametrize("indexed", [False, True])
def test_successful_join_has_the_same_concrete_string_value_as_complete_pair(expression, indexed):
    result = _fold(expression, indexed)
    _transport_condition = (type(result) is str and result == "😀")
    assert _transport_condition, 'Assertion predicate failed: \'type(result) is str and result == "\\U0001f600"\'' + "; actual=" + ascii(result)
    _transport_condition = (result.encode("utf-16-be", "surrogatepass") == b"\xd8\x3d\xde\x00")
    assert _transport_condition, 'Assertion predicate failed: \'result.encode("utf-16-be", "surrogatepass") == b"\\\\xd8\\\\x3d\\\\xde\\\\x00"\'' + "; actual=" + ascii(result)


@pytest.mark.parametrize("expression,expected,units", [
    (_HIGH + '.concat("x")', "\ud83dx", b"\xd8\x3d\x00x"),
    (_LOW + ' + "x"', "\ude00x", b"\xde\x00\x00x"),
    (_LOW + '.concat(' + _HIGH + ')', "\ude00\ud83d", b"\xde\x00\xd8\x3d"),
    (_HIGH + ' + ' + _HIGH, "\ud83d\ud83d", b"\xd8\x3d\xd8\x3d"),
    (_LOW + '.concat(' + _LOW + ')', "\ude00\ude00", b"\xde\x00\xde\x00"),
    ('"a".concat("b")', "ab", b"\x00a\x00b"),
    ('"é" + "x"', "éx", b"\x00\xe9\x00x"),
    ('"😀" + "x"', "😀x", b"\xd8\x3d\xde\x00\x00x"),
    ('"x" + \'a\'', "xa", b"\x00x\x00a"),
    ('\'a\' + "x"', "ax", b"\x00a\x00x"),
    ('"😀" + 1', "😀1", b"\xd8\x3d\xde\x00\x001"),
    ('true + "😀"', "true😀", b"\x00t\x00r\x00u\x00e\xd8\x3d\xde\x00"),
])
def test_lone_reversed_bmp_and_mixed_joins_preserve_exact_java_units(expression, expected, units):
    result = _fold(expression, True)
    _transport_condition = (type(result) is str and result == expected)
    assert _transport_condition, "Assertion predicate failed: 'type(result) is str and result == expected'" + "; actual=" + ascii(result)
    _transport_condition = (result.encode("utf-16-be", "surrogatepass") == units)
    assert _transport_condition, 'Assertion predicate failed: \'result.encode("utf-16-be", "surrogatepass") == units\'' + "; actual=" + ascii(result)


@pytest.mark.parametrize("expression", _JOINED[:2])
def test_content_operations_stay_unit_correct_and_reference_equality_is_not_upgraded(expression):
    _transport_condition = (_fold('(' + expression + ').equals("😀")', True) is True)
    assert _transport_condition, 'Assertion predicate failed: \'_fold(\\\'(\\\' + expression + \\\').equals("\\U0001f600")\\\', True) is True\''
    _transport_condition = (_fold('(' + expression + ').length()', True) == 2)
    assert _transport_condition, 'Assertion predicate failed: "_fold(\'(\' + expression + \').length()\', True) == 2"'
    _transport_condition = (_fold('(' + expression + ').hashCode()', True) == 1772899)
    assert _transport_condition, 'Assertion predicate failed: "_fold(\'(\' + expression + \').hashCode()\', True) == 1772899"'
    _transport_condition = (_fold('(' + expression + ') == "😀"', True) is folder.REFUSE)
    assert _transport_condition, 'Assertion predicate failed: \'_fold(\\\'(\\\' + expression + \\\') == "\\U0001f600"\\\', True) is folder.REFUSE\''
    _transport_condition = (_fold('(' + expression + ') != "😀"', True) is folder.REFUSE)
    assert _transport_condition, 'Assertion predicate failed: \'_fold(\\\'(\\\' + expression + \\\') != "\\U0001f600"\\\', True) is folder.REFUSE\''


@pytest.mark.parametrize("expression", [
    'unknown + "x"', '"x".concat(unknown)',
    "'a' + 'b'", '"x".concat(\'a\')',
    '"x" + 1L', '"x" + unknown',
])
def test_unknown_char_arithmetic_and_unsupported_widths_remain_refused(expression):
    _transport_condition = (_fold(expression, True) is folder.REFUSE)
    assert _transport_condition, "Assertion predicate failed: '_fold(expression, True) is folder.REFUSE'"


def _switch(expression, *, with_default=True, case_literal='"😀"'):
    default = 'default: y = "wrong"; break;\n' if with_default else ""
    source = ('class C { void m(java.io.PrintWriter out, String unknown) {\n'
              'String y = "initial";\n'
              'switch (' + expression + ') {\n'
              'case ' + case_literal + ': y = "match"; break;\n' + default
              + '}\nout.println(y);\n} }\n')
    cfg = build_java_intraproc_cfg(source, "m")
    _transport_condition = (cfg is not None)
    assert _transport_condition, "original Java CFG/grammar is required; Assertion predicate failed: 'cfg is not None'"
    conds = [node for node in cfg.nodes() if node.label.startswith("switch ")]
    _transport_condition = (len(conds) == 1)
    assert _transport_condition, "Assertion predicate failed: 'len(conds) == 1'"
    return cfg, conds[0]


@pytest.mark.parametrize("expression", _JOINED[:2])
@pytest.mark.parametrize("with_default", [False, True])
def test_switch_real_case_reachable_and_wrong_default_definition_pruned(expression, with_default):
    cfg, cond = _switch(expression, with_default=with_default)
    _transport_condition = ("switch:constant-resolved" in cfg.build_notes)
    assert _transport_condition, 'Assertion predicate failed: \'"switch:constant-resolved" in cfg.build_notes\''
    successors = cfg.successors(cond)
    _transport_condition = (any(node.label.startswith('case "😀"') for node in successors))
    assert _transport_condition, 'Assertion predicate failed: \'any(node.label.startswith(\\\'case "\\U0001f600"\\\') for node in successors)\''
    _transport_condition = (not any(node.label.startswith("default") for node in successors))
    assert _transport_condition, 'Assertion predicate failed: \'not any(node.label.startswith("default") for node in successors)\''
    sink = next(node for node in cfg.nodes() if node.label == "out.println(y);")
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, "y")}
    if with_default:
        _transport_condition = (len(successors) == 1)
        assert _transport_condition, "Assertion predicate failed: 'len(successors) == 1'"
        _transport_condition = (definitions == {'y = "match";'})
        assert _transport_condition, 'Assertion predicate failed: \'definitions == {\\\'y = "match";\\\'}\''
    else:
        # Existing no-default CFG also retains a direct conservative join
        # edge. This repair must recover the real case without rewriting CFG.
        _transport_condition = (any(node.label == "switch-end" for node in successors))
        assert _transport_condition, 'Assertion predicate failed: \'any(node.label == "switch-end" for node in successors)\''
        _transport_condition = ('y = "match";' in definitions)
        assert _transport_condition, 'Assertion predicate failed: \'\\\'y = "match";\\\' in definitions\''
        _transport_condition = ('y = "wrong";' not in definitions)
        assert _transport_condition, 'Assertion predicate failed: \'\\\'y = "wrong";\\\' not in definitions\''


def test_switch_literal_neighbor_matches_without_join_and_unknown_keeps_all_edges():
    cfg, cond = _switch('"😀"')
    _transport_condition = ("switch:constant-resolved" in cfg.build_notes)
    assert _transport_condition, 'Assertion predicate failed: \'"switch:constant-resolved" in cfg.build_notes\''
    _transport_condition = (len(cfg.successors(cond)) == 1)
    assert _transport_condition, "Assertion predicate failed: 'len(cfg.successors(cond)) == 1'"
    _transport_condition = (cfg.successors(cond)[0].label.startswith('case "😀"'))
    assert _transport_condition, 'Assertion predicate failed: \'cfg.successors(cond)[0].label.startswith(\\\'case "\\U0001f600"\\\')\''
    cfg, cond = _switch('unknown')
    _transport_condition = ("switch:all-branches" in cfg.build_notes)
    assert _transport_condition, 'Assertion predicate failed: \'"switch:all-branches" in cfg.build_notes\''
    _transport_condition = (any(node.label.startswith('case "😀"') for node in cfg.successors(cond)))
    assert _transport_condition, 'Assertion predicate failed: \'any(node.label.startswith(\\\'case "\\U0001f600"\\\') for node in cfg.successors(cond))\''
    _transport_condition = (any(node.label.startswith('default') for node in cfg.successors(cond)))
    assert _transport_condition, 'Assertion predicate failed: "any(node.label.startswith(\'default\') for node in cfg.successors(cond))"'


def test_existing_mixed_join_cap_and_runtime_string_reference_boundary_remain():
    _transport_condition = (_fold('"' + "a" * 4096 + '" + 1', True) is folder.REFUSE)
    assert _transport_condition, 'Assertion predicate failed: \'_fold(\\\'"\\\' + "a" * 4096 + \\\'" + 1\\\', True) is folder.REFUSE\''
    _transport_condition = (_fold('"abc".substring(0) == "abc"', True) is folder.REFUSE)
    assert _transport_condition, 'Assertion predicate failed: \'_fold(\\\'"abc".substring(0) == "abc"\\\', True) is folder.REFUSE\''
    _transport_condition = (_fold('"abc".concat("") == "abc"', True) is folder.REFUSE)
    assert _transport_condition, 'Assertion predicate failed: \'_fold(\\\'"abc".concat("") == "abc"\\\', True) is folder.REFUSE\''


def test_raw_unicode_surrogate_pair_literal_is_not_an_admitted_two_point_value():
    # Existing decoder rejects raw Unicode preprocessing, even a valid pair.
    # Do not silently add an opposite-direction label normalization authority.
    escaped = r'"\uD83D\uDE00"'
    _transport_condition = (_fold(escaped, False) is folder.REFUSE)
    assert _transport_condition, "Assertion predicate failed: '_fold(escaped, False) is folder.REFUSE'"
    _transport_condition = (_fold(escaped, True) is folder.REFUSE)
    assert _transport_condition, "Assertion predicate failed: '_fold(escaped, True) is folder.REFUSE'"
    # The original public CFG refuses the entire raw-Unicode source before
    # parsing/refinement, rather than producing an all-branches graph.
    for expression, case_literal in [('"😀"', escaped), (escaped, '"😀"')]:
        source = ('class C { void m(java.io.PrintWriter out, String unknown) {\n'
                  'String y = "initial";\n'
                  'switch (' + expression + ') {\n'
                  'case ' + case_literal + ': y = "match"; break;\n'
                  'default: y = "wrong"; break;\n'
                  '}\nout.println(y);\n} }\n')
        cfg = build_java_intraproc_cfg(source, "m")
        _transport_condition = (cfg is None)
        assert _transport_condition, "raw-Unicode CFG refusal required for " + ascii((expression, case_literal))
