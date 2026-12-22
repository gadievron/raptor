"""One checked-int32 arithmetic family, not per-method causes."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index_expression(expression, *, imports="import java.lang.Math;", parameters="", members="", prefix="", extra="", owner="class C"):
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


@pytest.mark.parametrize("expression,expected", [
    ("Math.addExact(0, 0)", 0), ("Math.addExact(-7, 3)", -4),
    ("Math.addExact(2147483646, 1)", 2147483647),
    ("Math.addExact(-2147483647, -1)", -2147483648),
    ("Math.addExact(-2147483648, 2147483647)", -1),
    ("Math.subtractExact(7, 3)", 4), ("Math.subtractExact(3, 7)", -4),
    ("Math.subtractExact(-2147483648, -2147483648)", 0),
    ("Math.subtractExact(-1, 2147483647)", -2147483648),
    ("Math.subtractExact(2147483646, -1)", 2147483647),
    ("Math.multiplyExact(0, -2147483648)", 0),
    ("Math.multiplyExact(-2147483648, 1)", -2147483648),
    ("Math.multiplyExact(2147483647, 1)", 2147483647),
    ("Math.multiplyExact(-7, -3)", 21), ("Math.multiplyExact(-7, 3)", -21),
    ("Math.multiplyExact(46340, 46340)", 2147395600),
    ("Math.incrementExact(-1)", 0), ("Math.incrementExact(-2147483648)", -2147483647),
    ("Math.incrementExact(2147483646)", 2147483647),
    ("Math.decrementExact(0)", -1), ("Math.decrementExact(2147483647)", 2147483646),
    ("Math.decrementExact(-2147483647)", -2147483648),
    ("Math.negateExact(0)", 0), ("Math.negateExact(-1)", 1),
    ("Math.negateExact(2147483647)", -2147483647),
    ("Math.negateExact(-2147483647)", 2147483647),
    ("Math.addExact(/*left*/ 1 << 2, /*right*/ 3)", 7),
    ("Math.subtractExact(0x80000000, -1)", -2147483647),
    ("Math.multiplyExact(6 / 2, ~-3)", 6),
])
@pytest.mark.parametrize("allow", [False, True])
def test_original_index_checked_results_are_canonical_exact_int32(expression, expected, allow):
    value = _at(expression, allow=allow)
    matches = type(value) is int and value == expected
    assert matches, "expected=" + ascii(expected) + "; actual=" + ascii(value)


@pytest.mark.parametrize("expression", [
    "Math.addExact(2147483647, 1)", "Math.addExact(-2147483648, -1)",
    "Math.subtractExact(-2147483648, 1)", "Math.subtractExact(2147483647, -1)",
    "Math.multiplyExact(-2147483648, -1)", "Math.multiplyExact(-1, -2147483648)",
    "Math.multiplyExact(46341, 46341)", "Math.multiplyExact(2147483647, 2)",
    "Math.incrementExact(2147483647)", "Math.decrementExact(-2147483648)",
    "Math.negateExact(-2147483648)", "Math.negateExact(0x80000000)",
])
@pytest.mark.parametrize("allow", [False, True])
def test_exceptional_overflow_never_wraps_or_becomes_known_safe_value(expression, allow):
    assert _at(expression, allow=allow) is folder.REFUSE


@pytest.mark.parametrize("expression", [
    "Math.addExact()", "Math.subtractExact(1)", "Math.multiplyExact(1, 2, 3)",
    "Math.incrementExact(1, 2)", "Math.decrementExact()", "Math.negateExact(1, 2)",
    "Math.addExact(1L, 2)", "Math.addExact(1, 2L)",
    "Math.subtractExact(1.0, 2)", "Math.multiplyExact('a', 2)",
    "Math.addExact(true, 2)", "Math.incrementExact(false)",
    'Math.negateExact("1")', "Math.decrementExact(null)",
    "Math.multiplyExact(new Integer(1), 2)", "Math.addExact(point, 2)",
    "Math.incrementExact(unknown)", "Math.negateExact((int) 1)",
    "Math.addExact(2147483648, 2)", "Math.addExact(2147483647 + 1, -1)",
    "Math.addExact(Math.abs(-1), 2)", "Math.toIntExact(1L)",
    "Math.toIntExact(1)", "StrictMath.addExact(1, 2)",
    "java.lang.Math.addExact(1, 2)", "addExact(1, 2)",
])
@pytest.mark.parametrize("allow", [False, True])
def test_other_width_type_abstract_unknown_cast_arity_and_targets_refuse(expression, allow):
    value = _at(expression, parameters="int point, int unknown", allow=allow)
    if expression == "Math.toIntExact(1L)":
        # The closed decimal-long narrowing route deliberately adds this API.
        assert type(value) is int and value == 1
    else:
        refused = value is folder.REFUSE
        assert refused, "expected REFUSE, actual=" + ascii(value)


@pytest.mark.parametrize("imports", [
    "", "import p.Math;", "import java.lang.*;",
    "import java.lang.Math; import static p.Values.Math;",
    "import java.lang.Math; import static p.Values.*;",
])
def test_explicit_standard_type_and_static_value_import_proof_required(imports):
    assert _at("Math.addExact(1, 2)", imports=imports) is folder.REFUSE


@pytest.mark.parametrize("kwargs", [
    {"parameters": "Object Math"}, {"members": "Object Math;"},
    {"prefix": "Object Math = null;"}, {"extra": "class Math {}"},
    {"owner": "class C extends Base", "extra": "class Base {}"},
    {"owner": "class C<T>"},
    {"prefix": "if (new Object() instanceof Object Math) {}"},
])
def test_existing_value_type_owner_and_pattern_guards_remain_required(kwargs):
    assert _at("Math.addExact(1, 2)", **kwargs) is folder.REFUSE


@pytest.mark.parametrize("prefix", ["//é\n", r"//\u004dath" + "\n", " " * 65537])
def test_whole_source_caps_unicode_and_unknown_preprocessing_refuse(prefix):
    assert _at("Math.addExact(1, 2)", prefix=prefix) is folder.REFUSE


def test_raw_scalar_callback_cannot_manufacture_java_int_width_and_math_binding():
    _index, rhs = _index_expression("Math.addExact(point, unknown)", parameters="int point, int unknown")
    assert folder.fold_expr(rhs, lambda _name, _depth: 1) is folder.REFUSE
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE) is folder.REFUSE


def test_string_index_primitive_branch_and_existing_wrap_math_neighbors():
    assert _at('"abcdef".substring(Math.addExact(1, 2))') == "def"
    assert _at('Math.negateExact(-7) == 7 ? "yes" : "wrong"') == "yes"
    # Existing abs/floor special-overflow behavior is distinct from Exact.
    assert _at("Math.abs(-2147483648)") == -2147483648
    assert _at("Math.floorDiv(-2147483648, -1)") == -2147483648
    assert _at("Math.min(-1, 1)") == -1
    assert _at("Math.max(-1, 1)") == 1
    assert _at("2147483647 << 1") == -2
    assert _at("2147483647 + 1") is folder.REFUSE


@pytest.mark.parametrize("condition,expected_label", [
    ("Math.addExact(2147483646, 1) == 2147483647", 'value = "yes";'),
    ("Math.negateExact(-2147483647) < 0", 'value = "no";'),
    ("Math.multiplyExact(-7, 3) < 0", 'value = "yes";'),
])
def test_actual_original_cfg_rd_observes_only_inrange_known_results(condition, expected_label):
    source = ('import java.lang.Math;\nclass C { void m(java.io.PrintWriter out) {\n'
              'String value;\nif (' + condition + ') { value = "yes"; } '
              'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, "m")
    assert cfg is not None, "original retained Java CFG required"
    assert "if:constant-resolved" in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == "out.println(value);")
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, "value")}
    assert definitions == {expected_label}


def test_original_cfg_overflow_refusal_does_not_invent_exception_execution_or_known_branch():
    source = ('import java.lang.Math;\nclass C { void m(java.io.PrintWriter out) {\n'
              'String value;\nif (Math.incrementExact(2147483647) > 0) { value = "yes"; } '
              'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, "m")
    assert cfg is not None
    assert "if:constant-resolved" not in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == "out.println(value);")
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, "value")}
    assert definitions == {'value = "yes";', 'value = "no";'}
