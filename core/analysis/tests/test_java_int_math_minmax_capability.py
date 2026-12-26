"""Closed explicit-import Math(int,int) capability via authentic Java index."""
import pytest
from core.analysis import const_fold_java as folder


def _case(expression, *, imports="import java.lang.Math;", parameters="", members="", prefix="", extra=""):
    source = (imports + "\nclass C { " + members + " void m(" + parameters + ") {\n"
              + prefix + "\nObject result = " + expression + ";\n} }\n" + extra)
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(source[:source.index('Object result')].count('\n') + 1, 'result') is None
        return index, None
    assert index.ok, "retained original Java grammar required; unavailable is not a pass"
    line = source[:source.index("Object result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and rhs.text == expression.encode()
    return index, rhs


def _at(expression, *, allow=False, **kwargs):
    index, rhs = _case(expression, **kwargs)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


@pytest.mark.parametrize("expression,expected", [
    ("Math.min(-2, 3)", -2), ("Math.max(-2, 3)", 3),
    ("Math.min(7, 7)", 7), ("Math.max(0, -0)", 0),
    ("Math.min(-2147483648, 2147483647)", -2147483648),
    ("Math.max(-2147483648, 2147483647)", 2147483647),
    ("Math.min(0x80000000, -1)", -2147483648),
    ("Math.max(0x7fffffff, -1)", 2147483647),
    ("Math.min(-7 / 3, 0)", -2), ("Math.max(-7 % 3, 0)", 0),
    ("Math.max(-2147483648 / -1, 0)", 0),
    ("Math.min(1 << 31, 0)", -2147483648),
    ("Math.max(/* first */ +1, /* second */ ~0)", 1),
    ("Math.min((1 + 2), 4)", 3),
])
@pytest.mark.parametrize("allow", [False, True])
def test_known_source_int_pair_selects_strict_int(expression, expected, allow):
    result = _at(expression, allow=allow)
    assert type(result) is int and result == expected


def test_original_string_argument_and_branch_consumers_use_int_result():
    assert _at('"abcdef".substring(Math.min(2, 3))') == "cdef"
    result = _at("Math.min(-2, 3) < 0")
    assert type(result) is bool and result is True


@pytest.mark.parametrize("expression", [
    "Math.min(1)", "Math.max(1, 2, 3)", "Math.min()",
    "Math.min(1L, 2)", "Math.max(1, -2L)",
    "Math.min('a', 2)", "Math.max(true, 2)",
    'Math.min("1", 2)', "Math.min(null, 2)",
    "Math.min(1.0, 2.0)", "Math.max(new Integer(1), 2)",
    "Math.min(2147483648, 0)", "Math.max(2147483647 + 1, 0)",
    "Math.min(1 / 0, 2)", "Math.min(point, 2)",
    "Math.max((long) 1, 2)", "Math.min((int) 1, 2)",
    "Math.min(Math.max(1, 2), 3)",
])
@pytest.mark.parametrize("allow", [False, True])
def test_unproved_int_width_or_value_never_becomes_clean(expression, allow):
    assert _at(expression, allow=allow, parameters="int point") is folder.REFUSE


@pytest.mark.parametrize("allow", [False, True])
def test_raw_scalar_callback_cannot_prove_static_receiver_or_operand_type(allow):
    index, rhs = _case("Math.min(1, 2)")
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE,
                            allow_taint_free=allow) is folder.REFUSE


@pytest.mark.parametrize("imports", [
    "", "import p.Math;", "import java.lang.*;",
    "import java.lang.Math; import static p.Holder.Math;",
    "import java.lang.Math; import static p.Holder.*;",
])
def test_unknown_or_static_value_import_target_refuses(imports):
    assert _at("Math.min(1, 2)", imports=imports) is folder.REFUSE


def test_unrelated_static_value_import_does_not_shadow_math_type():
    assert _at("Math.min(1, 2)", imports="import java.lang.Math; import static java.lang.Integer.SIZE;") == 1


@pytest.mark.parametrize("kwargs", [
    {"parameters": "Handler Math"},
    {"members": "Handler Math;"},
    {"prefix": "Handler Math = new Handler();"},
])
def test_local_parameter_or_member_value_math_is_not_a_type(kwargs):
    extra = "class Handler { int min(int a, int b) { return 99; } }"
    assert _at("Math.min(1, 2)", extra=extra, **kwargs) is folder.REFUSE


def _source_at(source):
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(source[:source.index('Object result')].count('\n') + 1, 'result') is None
        return folder.fold_expr_at(None, None, None, index)
    assert index.ok, "authentic source fixture must parse"
    line = source[:source.index("Object result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None
    return folder.fold_expr_at(None, rhs, rhs, index)


@pytest.mark.parametrize("owner", ["class C extends Holder", "class C implements Holder", "class C<Math>"])
def test_inherited_or_type_parameter_context_is_unproved(owner):
    source = "import java.lang.Math;\n" + owner + " { void m() {\nObject result = Math.min(1, 2);\n} }"
    assert _source_at(source) is folder.REFUSE


def test_flow_pattern_value_after_terminating_guard_is_not_builtin_math():
    source = ("import java.lang.Math;\nclass C { void m(Object value) {\n"
              "if (!(value instanceof Handler Math)) return;\n"
              "Object result = Math.min(1, 2);\n} }\n"
              "class Handler { int min(int a, int b) { return 99; } }")
    assert _source_at(source) is folder.REFUSE


@pytest.mark.parametrize("comment", [r"// raw\u000a hidden", "// nonASCII é"])
def test_unverified_source_context_refuses_math_capability(comment):
    source = "import java.lang.Math;\nclass C { " + comment + "\nvoid m() {\nObject result = Math.min(1, 2);\n} }"
    assert _source_at(source) is folder.REFUSE


def test_existing_plain_comment_source_remains_admitted():
    assert _at("Math.min(1, 2)", members="/* ordinary member trivia */") == 1


def test_source_and_method_work_bounds_refuse_without_clean_value():
    source = "import java.lang.Math;\nclass C { /*" + "x" * 65536 + "*/ void m() {\nObject result = Math.min(1, 2);\n} }"
    assert _source_at(source) is folder.REFUSE
    assert _at("Math.min(1, 2)", prefix=";" * 2200) is folder.REFUSE


def test_boolean_target_gate_legacy_positive_and_refusal_unchanged():
    assert _at('Boolean.parseBoolean("TrUe")', imports="import java.lang.Boolean;") is True
    assert _at('Boolean.parseBoolean("TrUe")', imports="") is folder.REFUSE
    assert _at('Boolean.parseBoolean("TrUe")', imports="import java.lang.Boolean; import static p.Holder.Boolean;") is folder.REFUSE
