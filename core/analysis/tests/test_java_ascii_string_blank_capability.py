"""One closed ASCII whitespace-blankness capability; not trim/emptiness alias."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index_expression(expression):
    source = "class C { void m(String unknown) {\nObject result = " + expression + ";\n} }\n"
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    assert index.ok, "original retained Java grammar required; unavailable not a pass"
    rhs = index.rhs_at(2, "result")
    assert rhs is not None and rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == 1
    return index, rhs


def _fold(expression, indexed=True, *, allow=False):
    index, rhs = _index_expression(expression)
    if indexed:
        return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)
    return folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE)


# The ten ASCII whitespace units in Java Character.isWhitespace.
# Octal fixtures use the existing authentic Java escape decoder, not a model shim.
@pytest.mark.parametrize("code", range(128))
@pytest.mark.parametrize("indexed", [False, True])
def test_original_api_classifies_each_ascii_unit_with_explicit_java_set(code, indexed):
    expression = '"\\' + format(code, '03o') + '".isBlank()'
    expected = code in {9, 10, 11, 12, 13, 28, 29, 30, 31, 32}
    result = _fold(expression, indexed)
    matches = type(result) is bool and result is expected
    assert matches, "ASCII unit=" + ascii(code) + "; actual=" + ascii(result)


@pytest.mark.parametrize("expression,expected", [
    ('"".isBlank()', True), ('" \\t\\n\\r\\f".isBlank()', True),
    ('"\\034\\035\\036\\037".isBlank()', True),
    ('"x".isBlank()', False), ('" x ".isBlank()', False),
    ('"\\000".isBlank()', False), ('"\\033".isBlank()', False),
    ('" \\000 ".isBlank()', False), ('"\\177".isBlank()', False),
    ('(" " + "\\t").isBlank()', True), ('"a".substring(1).isBlank()', True),
    ('"".concat(" ").isBlank()', True), ('"x ".trim().isBlank()', False),
    ('" ".isBlank() ? "blank".length() : 99', 5),
    ('"x".isBlank() == false', True),
])
@pytest.mark.parametrize("allow", [False, True])
def test_known_ascii_strings_and_primitive_boolean_consumers(expression, expected, allow):
    value = _fold(expression, allow=allow)
    agrees = type(value) is type(expected) and value == expected
    assert agrees, "expected=" + ascii(expected) + "; actual=" + ascii(value)


def test_blankness_is_not_trim_or_empty_and_old_models_are_preserved():
    assert _fold('" ".isEmpty()') is False
    assert _fold('" ".isBlank()') is True
    assert _fold('"\\000".trim().isEmpty()') is True
    assert _fold('"\\000".isBlank()') is False
    assert _fold('"😀".length()') == 2
    assert _fold('"I".toLowerCase()') is folder.REFUSE
    assert _fold('"ABCxyz".toLowerCase()') == "abcxyz"


@pytest.mark.parametrize("expression", [
    '"é".isBlank()', '"😀".isBlank()', '"　".isBlank()',
    '"\u00a0".isBlank()', '"\u2003".isBlank()',
    "' '.isBlank()", 'unknown.isBlank()', 'null.isBlank()',
    'new String(" ").isBlank()', '" ".isBlank(1)',
    '" ".isBlank(null)', '" ".isBlank(true)',
])
@pytest.mark.parametrize("allow", [False, True])
def test_unknown_non_ascii_char_abstract_and_wrong_arity_refuse(expression, allow):
    result = _fold(expression, allow=allow)
    refused = result is folder.REFUSE
    assert refused, "expected REFUSE, actual=" + ascii(result)


def test_bounded_whole_receiver_and_comments():
    assert _fold('" ".isBlank(/* none */)') is True
    assert _fold('"' + " " * 4096 + '".isBlank()') is True
    assert _fold('"' + " " * 4097 + '".isBlank()') is folder.REFUSE
    _index, rhs = _index_expression('unknown.isBlank()')
    # Existing callback abstractvalue is not a concrete String/boolean proof.
    result = folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE)
    assert result is folder.REFUSE


@pytest.mark.parametrize("expression,expected_label", [
    ('" \\t".isBlank()', 'value = "blank";'),
    ('"\\000".isBlank()', 'value = "text";'),
])
def test_original_cfg_branch_and_reaching_definitions_observe_only_real_blankness(expression, expected_label):
    source = ('class C { void m(java.io.PrintWriter out) {\nString value;\n'
              'if (' + expression + ') { value = "blank"; } '
              'else { value = "text"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, "m")
    assert cfg is not None, "original Java CFG/grammar required"
    assert "if:constant-resolved" in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == "out.println(value);")
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, "value")}
    assert definitions == {expected_label}


def test_original_cfg_unknown_formal_string_keeps_both_branch_definitions():
    source = ('class C { void m(java.io.PrintWriter out, String unknown) {\n'
              'String value;\nif (unknown.isBlank()) { value = "blank"; } '
              'else { value = "text"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, "m")
    assert cfg is not None, "original Java CFG/grammar required"
    assert "if:constant-resolved" not in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == "out.println(value);")
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, "value")}
    assert definitions == {'value = "blank";', 'value = "text";'}
