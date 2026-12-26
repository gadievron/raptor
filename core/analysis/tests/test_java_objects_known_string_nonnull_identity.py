"""Closed Objects.requireNonNull known String content; no ref-identity inference."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _index_expression(expression, *, imports="import java.util.Objects;", parameters="String unknown", members="", prefix="", extra="", owner="class C"):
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
    ('Objects.requireNonNull("x")', "x"), ('Objects.requireNonNull("")', ""),
    ('Objects.requireNonNull("x", "message")', "x"),
    ('Objects.requireNonNull("x", "")', "x"),
    ('Objects.requireNonNull(/*value*/ "x", /*message*/ "why")', "x"),
    ('Objects.requireNonNull("a" + "b")', "ab"),
    ('Objects.requireNonNull("abc".substring(1))', "bc"),
    ('Objects.requireNonNull("\\377")', "\u00ff"),
    ('Objects.requireNonNull("\\n")', "\n"),
    ('Objects.requireNonNull("x").concat("y")', "xy"),
    ('Objects.requireNonNull("x").equals("x") ? "yes" : "wrong"', "yes"),
])
@pytest.mark.parametrize("allow", [False, True])
def test_original_index_closed_string_identity_and_content_consumers(expression, expected, allow):
    value = _at(expression, allow=allow)
    matches = type(value) is str and value == expected
    assert matches, "expected=" + ascii(expected) + "; actual=" + ascii(value)


def test_reference_equality_and_null_comparison_contracts_remain_separate():
    assert _at('Objects.requireNonNull("x") == "x"') is folder.REFUSE
    assert _at('Objects.requireNonNull("x") != "x"') is folder.REFUSE
    assert _at('Objects.requireNonNull("x") == null') is False
    assert _at('Objects.requireNonNull("x") != null') is True
    assert _at('Objects.requireNonNull(null) == null') is folder.REFUSE


@pytest.mark.parametrize("expression", [
    'Objects.requireNonNull(null)', 'Objects.requireNonNull(null, "message")',
    'Objects.requireNonNull(unknown)', 'Objects.requireNonNull(1)',
    'Objects.requireNonNull(true)', "Objects.requireNonNull('x')",
    'Objects.requireNonNull(new Integer(1))',
    'Objects.requireNonNull(new String("x"))',
    'Objects.requireNonNull("x", unknown)',
    'Objects.requireNonNull("x", null)',
    'Objects.requireNonNull("x", 1)',
    'Objects.requireNonNull("x", () -> "message")',
    'Objects.requireNonNull()', 'Objects.requireNonNull("x", "a", "b")',
    'java.util.Objects.requireNonNull("x")', 'requireNonNull("x")',
    'Objects.requireNonNull("😀")',
])
@pytest.mark.parametrize("allow", [False, True])
def test_null_exception_unknown_tf_other_type_supplier_arity_and_unproved_shapes_refuse(expression, allow):
    result = _at(expression, allow=allow)
    refused = result is folder.REFUSE
    assert refused, "expected REFUSE, actual=" + ascii(result)


@pytest.mark.parametrize("imports", [
    "", "import p.Objects;", "import java.util.*;",
    "import java.util.Objects; import static p.Values.Objects;",
    "import java.util.Objects; import static p.Values.*;",
])
def test_explicit_standard_type_and_static_value_namespace_must_be_proven(imports):
    assert _at('Objects.requireNonNull("x")', imports=imports) is folder.REFUSE


_OTHER = 'class Other { String requireNonNull(String value) { return "other"; } }'


@pytest.mark.parametrize("kwargs", [
    {"parameters": "Other Objects", "extra": _OTHER},
    {"members": "Other Objects;", "extra": _OTHER},
    {"prefix": "Other Objects = new Other();", "extra": _OTHER},
    {"extra": "class Objects {}"},
    {"owner": "class C extends Base", "extra": "class Base {}"},
    {"owner": "class C<T>"},
    {"prefix": "if (new Object() instanceof Object Objects) {}"},
])
def test_value_type_owner_and_pattern_bindings_cannot_borrow_jdk_objects(kwargs):
    assert _at('Objects.requireNonNull("x")', **kwargs) is folder.REFUSE


def test_unrelated_java_value_name_does_not_change_explicit_objects_type_import():
    assert _at('Objects.requireNonNull("x")', parameters="Object java") == "x"
    # Fullyqualified receiver shape stays unsupported regardless of whether
    # its root spelling might be a runtime value; no qualified binder added.
    assert _at('java.util.Objects.requireNonNull("x")', parameters="Object java") is folder.REFUSE


@pytest.mark.parametrize("prefix", ["//é\n", r"//\u004fbjects" + "\n", " " * 65537])
def test_original_whole_source_caps_ascii_and_unicode_profile_required(prefix):
    assert _at('Objects.requireNonNull("x")', prefix=prefix) is folder.REFUSE


def test_known_receiver_and_message_are_whole_bounded_strings():
    assert _at('Objects.requireNonNull("' + "x" * 4096 + '")') == "x" * 4096
    assert _at('Objects.requireNonNull("' + "x" * 4097 + '")') is folder.REFUSE
    assert _at('Objects.requireNonNull("x", "' + "m" * 4097 + '")') is folder.REFUSE


def test_unindexed_scalar_callback_cannot_manufacture_objects_type_binding():
    _index, rhs = _index_expression('Objects.requireNonNull(unknown)')
    assert folder.fold_expr(rhs, lambda _name, _depth: "known") is folder.REFUSE
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE) is folder.REFUSE


@pytest.mark.parametrize("condition,expected_label", [
    ('Objects.requireNonNull("x").equals("x")', 'value = "yes";'),
    ('Objects.requireNonNull("").isEmpty()', 'value = "yes";'),
    ('Objects.requireNonNull("x") == null', 'value = "no";'),
])
def test_actual_original_cfg_and_reaching_definitions_observe_known_string_content(condition, expected_label):
    source = ('import java.util.Objects;\nclass C { void m(java.io.PrintWriter out) {\n'
              'String value;\nif (' + condition + ') { value = "yes"; } '
              'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, "m")
    assert cfg is not None, "original retained Java CFG required"
    assert "if:constant-resolved" in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == "out.println(value);")
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, "value")}
    assert definitions == {expected_label}


@pytest.mark.parametrize("expression", ['Objects.requireNonNull(unknown)', 'Objects.requireNonNull(null)'])
def test_actual_cfg_unknown_or_throwing_value_never_becomes_a_known_safe_branch(expression):
    source = ('import java.util.Objects;\nclass C { void m(java.io.PrintWriter out, String unknown) {\n'
              'String value;\nif (' + expression + ' == null) { value = "yes"; } '
              'else { value = "no"; }\nout.println(value);\n} }\n')
    cfg = build_java_intraproc_cfg(source, "m")
    assert cfg is not None
    assert "if:constant-resolved" not in cfg.build_notes
    sink = next(node for node in cfg.nodes() if node.label == "out.println(value);")
    definitions = {definition.label for definition in reaching_defs(cfg).at(sink, "value")}
    assert definitions == {'value = "yes";', 'value = "no";'}
