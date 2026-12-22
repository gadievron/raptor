"""Known null boxed operands cannot yield a known primitive-comparison bool."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index_comparison(declarations, expression):
    source = ("class C { void m(java.io.PrintWriter out) {\n" + declarations
              + "\nObject result = " + expression + ";\nout.println(result);\n} }\n")
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    assert index.ok, "original retained Java grammar required; unavailable not a pass"
    line = source[:source.index("Object result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == line - 1
    cfg = build_java_intraproc_cfg(source, "m")
    assert cfg is not None, "original CFG required, no fake reaching definitions"
    points = [node for node in cfg.nodes() if node.lineno == line
              and node.label.startswith("Object result")]
    assert len(points) == 1
    rd = reaching_defs(cfg)
    return index, rhs, rd, points[0]


def _at(declarations, expression, *, allow=False):
    index, rhs, rd, point = _index_comparison(declarations, expression)
    return folder.fold_expr_at(rd, point, rhs, index, allow_taint_free=allow)


@pytest.mark.parametrize("declarations,expression", [
    ("Integer boxed = null;", "boxed == 1"),
    ("Integer boxed = null;", "boxed != 1"),
    ("Integer boxed = null;", "1 == boxed"),
    ("Integer boxed = null;", "1 != boxed"),
    ("Integer boxed = null;", "boxed == (1 + 1)"),
    ("Integer boxed = null; int primitive = 1;", "boxed == primitive"),
    ("java.lang.Integer boxed = null;", "boxed != -1"),
    ("Boolean boxed = null;", "boxed == false"),
    ("Boolean boxed = null;", "boxed != true"),
    ("Boolean boxed = null;", "false == boxed"),
    ("Boolean boxed = null;", "true != boxed"),
    ("Boolean boxed = null; boolean primitive = false;", "boxed != primitive"),
])
@pytest.mark.parametrize("allow", [False, True])
def test_original_index_exact_null_does_not_prove_a_primitive_comparison_value(declarations, expression, allow):
    # First prove authentic null admission independently of the comparison.
    assert _at(declarations, "boxed", allow=allow) is None
    result = _at(declarations, expression, allow=allow)
    refused = result is folder.REFUSE
    assert refused, "nullable primitive comparison must refuse, actual=" + ascii(result)


@pytest.mark.parametrize("declarations,expression,expected", [
    ("Integer boxed = null;", "boxed == null", True),
    ("Integer boxed = null;", "null == boxed", True),
    ("Integer boxed = null;", "boxed != (null)", False),
    ("Integer boxed = 200;", "boxed == null", False),
    ("Integer boxed = 200;", "null != boxed", True),
    ("Boolean boxed = null;", "boxed == null", True),
    ("Boolean boxed = false;", "boxed != null", True),
    ("String missing = null; String text = \"x\";", "missing == text", False),
    ("String missing = null; String text = \"x\";", "text != missing", True),
    ("String missing = null;", 'missing != "x"', True),
    ("Integer a = null; Integer b = null;", "a == b", True),
    ("Boolean a = null; Boolean b = null;", "a != b", False),
    ("Integer boxed = 200;", "boxed == 200", True),
    ("Integer boxed = 200;", "boxed != 201", True),
    ("Boolean boxed = true;", "boxed == true", True),
])
def test_explicit_reference_null_and_genuine_nonnull_primitive_controls_remain(declarations, expression, expected):
    value = _at(declarations, expression)
    matches = type(value) is bool and value is expected
    assert matches, "expected=" + ascii(expected) + "; actual=" + ascii(value)


@pytest.mark.parametrize("declarations,expression", [
    ("Integer a = 1000; Integer b = 1000;", "a == b"),
    ("Integer a = 1000; Integer b = 1000;", "a != b"),
    ("Character boxed = null;", "boxed == 'a'"),
    ("String text = \"x\";", 'text == "x"'),
])
def test_existing_boxed_reference_character_and_string_uncertainty_is_not_upgraded(declarations, expression):
    assert _at(declarations, expression) is folder.REFUSE


@pytest.mark.parametrize("expression", ["null == 1", "1 != null", "null == false", "true != null", "null == 'a'"])
def test_invalid_literal_null_primitive_shapes_are_not_used_as_causal_witnesses(expression):
    # These are grammar-only invalid-Java neighbors, never capability proof.
    assert _at("", expression) is folder.REFUSE


@pytest.mark.parametrize("declaration,condition", [
    ("Integer boxed = null;", "boxed == 1"),
    ("Integer boxed = null;", "boxed != 1"),
    ("Boolean boxed = null;", "boxed == false"),
    ("Boolean boxed = null;", "boxed != true"),
])
def test_original_cfg_cannot_select_an_arm_from_unknown_null_unboxing(declaration, condition):
    source = ('class C { void m(java.io.PrintWriter out) {\n' + declaration
              + '\nString value;\nif (' + condition + ') { value = "then"; } '
              'else { value = "else"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, "m")
    assert cfg is not None, "original Java CFG required"
    assert "if:constant-resolved" not in cfg.build_notes
    condition_node = next(node for node in cfg.nodes() if node.label.startswith("if "))
    assert len(cfg.successors(condition_node)) == 2
    sink = next(node for node in cfg.nodes() if node.label == "out.println(value);")
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, "value")}
    assert definitions == {'value = "then";', 'value = "else";'}
    # This is conservative refusal, not simulation of the thrown exception:
    # neither actual runtime execution nor a new exceptional CFG edge is claimed.
