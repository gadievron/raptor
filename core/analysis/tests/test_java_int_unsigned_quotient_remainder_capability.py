"""One unsigned32 quotient/remainder domain through actual Java fold APIs."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index_expression(expression, *, imports="import java.lang.Integer;", parameters="", members="", prefix="", extra="", owner="class C"):
    source = (imports + "\n" + owner + " { " + members + " void m(" + parameters + ") {\n"
              + prefix + "\nObject result = " + expression + ";\n} }\n" + extra)
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(source[:source.index('Object result')].count('\n') + 1, 'result') is None
        return index, None
    assert index.ok, "original retained Java grammar required; unavailable not a pass"
    line = source[:source.index("Object result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _at(expression, *, allow=False, **kwargs):
    index, rhs = _index_expression(expression, **kwargs)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


# Explicit independent unsigned32 boundary oracles, represented as signed Java int.
_ROWS = [
    (0, 1, 0, 0), (1, 1, 1, 0), (7, 3, 2, 1),
    (-1, 1, -1, 0), (-2147483648, 1, -2147483648, 0),
    (2147483647, 1, 2147483647, 0),
    (-1, 2, 2147483647, 1), (-2147483648, 2, 1073741824, 0),
    (-2, 2, 2147483647, 0),
    (1, -1, 0, 1), (-1, -1, 1, 0),
    (-2147483648, -2147483648, 1, 0),
    (-1, -2147483648, 1, 2147483647),
    (-2147483648, -1, 0, -2147483648), (-2, -1, 0, -2),
    (2147483647, -2147483648, 0, 2147483647),
    (-1, 2147483647, 2, 1), (-2147483648, 2147483647, 1, 1),
    (-1, -2, 1, 1), (-2, -2147483648, 1, 2147483646),
]


@pytest.mark.parametrize("dividend,divisor,quotient,remainder", _ROWS)
@pytest.mark.parametrize("allow", [False, True])
def test_original_index_unsigned_operands_and_signed_result_boundaries(dividend, divisor, quotient, remainder, allow):
    for method, expected in (("divideUnsigned", quotient), ("remainderUnsigned", remainder)):
        value = _at(f"Integer.{method}({dividend}, {divisor})", allow=allow)
        matches = type(value) is int and value == expected
        assert matches, "expected=" + ascii(expected) + "; actual=" + ascii(value)


@pytest.mark.parametrize("expression,expected", [
    ("Integer.divideUnsigned(/*bits*/ 0xffffffff, /*divisor*/ 2)", 2147483647),
    ("Integer.remainderUnsigned(1 << 31, 0xffffffff)", -2147483648),
    ("Integer.divideUnsigned(~0, 1 << 31)", 1),
    ("Integer.remainderUnsigned(-1 / 2, 3)", 0),
    ("Integer.divideUnsigned(0xffffffff, 1)", -1),
])
def test_original_int_syntax_width_and_literal_expressions_compose(expression, expected):
    value = _at(expression)
    matches = type(value) is int and value == expected
    assert matches, "expected=" + ascii(expected) + "; actual=" + ascii(value)


def test_string_index_primitive_branch_and_signed_neighbors():
    assert _at('"abcdef".substring(Integer.remainderUnsigned(-1, 4))') == "def"
    assert _at('Integer.divideUnsigned(-1, 1) < 0 ? "wrapped" : "wrong"') == "wrapped"
    assert _at('-1 / 2') == 0
    assert _at('-1 % 2') == -1
    assert _at('Math.floorDiv(-1, 2)', imports="import java.lang.Math;") == -1


@pytest.mark.parametrize("expression", [
    "Integer.divideUnsigned(1, 0)", "Integer.remainderUnsigned(-1, 0)",
    "Integer.divideUnsigned(1, 1-1)", "Integer.remainderUnsigned(-2147483648, -0)",
    "Integer.divideUnsigned()", "Integer.remainderUnsigned(1)",
    "Integer.divideUnsigned(1, 2, 3)",
    "Integer.divideUnsigned(1L, 2)", "Integer.divideUnsigned(1, 2L)",
    "Integer.remainderUnsigned(1.0, 2)", "Integer.remainderUnsigned(1, 2.0)",
    "Integer.divideUnsigned('a', 2)", "Integer.remainderUnsigned(1, 'a')",
    "Integer.divideUnsigned(true, 2)", "Integer.remainderUnsigned(1, false)",
    'Integer.divideUnsigned("1", 2)', "Integer.remainderUnsigned(null, 2)",
    "Integer.divideUnsigned(new Integer(1), 2)",
    "Integer.remainderUnsigned(1, new Integer(2))",
    "Integer.divideUnsigned(point, 2)", "Integer.remainderUnsigned(1, unknown)",
    "Integer.divideUnsigned((int) 1, 2)", "Integer.remainderUnsigned(1, (long) 2)",
    "Integer.divideUnsigned(2147483648, 2)",
    "Integer.remainderUnsigned(2147483647 + 1, 2)",
    "Integer.divideUnsigned(Math.abs(-1), 2)",
    "java.lang.Integer.divideUnsigned(1, 2)", "Long.divideUnsigned(1, 2)",
    "divideUnsigned(1, 2)",
])
@pytest.mark.parametrize("allow", [False, True])
def test_zero_exception_other_width_type_abstract_unknown_and_arity_refuse(expression, allow):
    value = _at(expression, parameters="int point, int unknown", allow=allow)
    refused = value is folder.REFUSE
    assert refused, "expected REFUSE, actual=" + ascii(value)


@pytest.mark.parametrize("imports", [
    "", "import p.Integer;", "import java.lang.*;",
    "import java.lang.Integer; import static p.Values.Integer;",
    "import java.lang.Integer; import static p.Values.*;",
])
def test_explicit_standard_type_and_static_value_import_proof_required(imports):
    assert _at("Integer.divideUnsigned(-1, 2)", imports=imports) is folder.REFUSE


@pytest.mark.parametrize("kwargs", [
    {"parameters": "Object Integer"}, {"members": "Object Integer;"},
    {"prefix": "Object Integer = null;"}, {"extra": "class Integer {}"},
    {"owner": "class C extends Base", "extra": "class Base {}"},
    {"owner": "class C<T>"},
    {"prefix": "if (new Object() instanceof Object Integer) {}"},
])
def test_existing_value_type_owner_pattern_guards_remain_required(kwargs):
    assert _at("Integer.divideUnsigned(-1, 2)", **kwargs) is folder.REFUSE


@pytest.mark.parametrize("prefix", ["//é\n", r"//\u0049nteger" + "\n", " " * 65537])
def test_whole_source_cap_raw_unicode_and_nonascii_refuse(prefix):
    assert _at("Integer.divideUnsigned(-1, 2)", prefix=prefix) is folder.REFUSE


def test_raw_scalar_callback_cannot_prove_target_or_java_int_width():
    _index, rhs = _index_expression("Integer.divideUnsigned(point, unknown)", parameters="int point, int unknown")
    assert folder.fold_expr(rhs, lambda _name, _depth: 1) is folder.REFUSE
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE) is folder.REFUSE


@pytest.mark.parametrize("condition,expected_label", [
    ("Integer.divideUnsigned(-1, 1) < 0", 'value = "yes";'),
    ("Integer.divideUnsigned(-1, 2) < 0", 'value = "no";'),
    ("Integer.remainderUnsigned(-2147483648, -1) == -2147483648", 'value = "yes";'),
    ("Integer.divideUnsigned(-1, -2147483648) == 1", 'value = "yes";'),
])
def test_original_cfg_rd_observes_unsigned_boundaries_and_signed_result(condition, expected_label):
    source = ('import java.lang.Integer;\nclass C { void m(java.io.PrintWriter out) {\n'
              'String value;\nif (' + condition + ') { value = "yes"; } '
              'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, "m")
    assert cfg is not None, "original retained Java CFG required"
    assert "if:constant-resolved" in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == "out.println(value);")
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, "value")}
    assert definitions == {expected_label}
