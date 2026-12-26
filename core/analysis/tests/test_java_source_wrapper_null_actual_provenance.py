"""Direct-null actuals cannot vouch for a parameter-derived source row."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import java_source_summaries as summaries


@pytest.fixture(autouse=True)
def _original_source_and_native_parser():
    root = Path(__file__).resolve().parents[3]
    actual = Path(summaries.__file__).resolve()
    assert actual == root / "core/analysis/java_source_summaries.py"
    pins = tuple(os.environ.get(key) for key in ("ANALYSIS_SOURCE_NULL_ROOT", "ANALYSIS_SOURCE_NULL_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial source-null diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    assert summaries._parser() is not None, "original retained Java grammar required"


_PKG = "package demo;\nimport javax.servlet.http.HttpServletRequest;\n"


def _derive(body):
    return summaries._derive_source_summaries(_PKG + "class H {\n" + body + "\n}\n")


@pytest.mark.parametrize("parameters,call,source_call", [
    ("HttpServletRequest request", "inner(null)", "request.getQueryString()"),
    ("HttpServletRequest request, String key", "inner(null, null)", "request.getParameter(key)"),
])
def test_direct_null_actuals_do_not_emit_a_composed_remote_source(parameters, call, source_call):
    result = _derive("private String inner(" + parameters + ") { return " + source_call + "; }\n"
                     "String outer() { return " + call + "; }")
    assert {(item.owner, item.name, item.via) for item in result.summaries} == {("H", "inner", "param")}
    assert result.refusals.get("null_source_receiver_arguments", 0) > 0
    rows = summaries.rows_from_source_summaries(result.summaries)
    assert {(row.type_name, row.name, row.model_kind, row.access_output, row.provenance) for row in rows} == {
        ("H", "inner", "remote", "ReturnValue", "mechanical")}


def test_forwarded_receiver_and_original_depth_two_field_composition_stay():
    result = _derive("""
 HttpServletRequest field;
 H(HttpServletRequest request) { this.field = request; }
 String inner(HttpServletRequest request) { return request.getQueryString(); }
 String forwarded(HttpServletRequest request) { return inner(request); }
 String fromField(String ignored) { return field.getQueryString(); }
 String fieldOuter() { return fromField(null); }
 String fieldDepthTwo() { return fieldOuter(); }
""")
    actual = {item.name: item.via for item in result.summaries}
    assert actual == {"inner": "param", "forwarded": "compose", "fromField": "field", "fieldOuter": "compose", "fieldDepthTwo": "compose"}
    assert not result.refusals
    assert {row.name for row in summaries.rows_from_source_summaries(result.summaries)} == set(actual)


@pytest.mark.parametrize("actual", ["makeRequest()", "(null)"])
def test_unknown_or_parenthesized_actuals_preserve_explicit_legacy_limit(actual):
    # This negative proof is DIRECT-null only, not a full argument binder.
    result = _derive("String inner(HttpServletRequest request) { return request.getQueryString(); }\n"
                     "String outer() { return inner(" + actual + "); }\n"
                     "HttpServletRequest makeRequest() { return null; }")
    assert {item.name for item in result.summaries} == {"inner", "outer"}
    assert "null_source_receiver_arguments" not in result.refusals


def test_same_class_same_arity_overload_stays_refused():
    result = _derive("""
 String inner(HttpServletRequest request) { return request.getQueryString(); }
 String inner(String text) { return text; }
 String outer(HttpServletRequest request) { return inner(request); }
""")
    assert result.summaries == []
    assert result.refusals.get("overload_ambiguity", 0) > 0
    assert summaries.rows_from_source_summaries(result.summaries) == []


_INHERITED_COUNTEREXAMPLE = 'package demo;\nimport javax.servlet.http.HttpServletRequest;\nabstract class Narrow implements HttpServletRequest {}\nclass Base {\n    private HttpServletRequest field;\n    Base(HttpServletRequest request) { this.field = request; }\n    String inner(Narrow ignored) { return field.getQueryString(); }\n}\nclass H extends Base {\n    H(HttpServletRequest request) { super(request); }\n    String inner(HttpServletRequest request) { return request.getQueryString(); }\n    String outer() { return inner(null); }\n}\n'


def test_inherited_more_specific_field_source_keeps_legacy_outer_row():
    result = summaries._derive_source_summaries(_INHERITED_COUNTEREXAMPLE)
    actual = {(item.owner, item.name): item.via for item in result.summaries}
    assert actual[("Base", "inner")] == "field"
    assert actual[("H", "inner")] == "param"
    assert actual[("H", "outer")] == "compose"
    assert ("H", "outer") in {(row.type_name, row.name) for row in summaries.rows_from_source_summaries(result.summaries)}
    assert "null_source_receiver_arguments" not in result.refusals


@pytest.mark.parametrize("header", ["class H implements Runnable", "class H<T>"])
def test_unknown_owner_shapes_do_not_enable_new_null_negative(header):
    source = _PKG + header + " { public void run() {} String inner(HttpServletRequest request) { return request.getQueryString(); } String outer() { return inner(null); } }"
    result = summaries._derive_source_summaries(source)
    assert {item.name for item in result.summaries} == {"inner", "outer"}
    assert "null_source_receiver_arguments" not in result.refusals


@pytest.mark.parametrize("rewrite", ["request = field;", "HttpServletRequest alias = field; request = alias;"])
def test_receiver_write_or_alias_before_return_cannot_enable_new_negative(rewrite):
    result = _derive("HttpServletRequest field; H(HttpServletRequest request) { this.field = request; }\n"
        "private String inner(HttpServletRequest request) { " + rewrite + " return request.getQueryString(); }\n"
        "String outer() { return inner(null); }")
    # Existing shared straight-line qualification may already refuse a write;
    # neither outcome is a proof that this null actual killed a field source.
    assert "null_source_receiver_arguments" not in result.refusals


def test_overridable_direct_callee_preserves_legacy_outer_model():
    result = _derive("String inner(HttpServletRequest request) { return request.getQueryString(); }\n"
                     "String outer() { return inner(null); }")
    assert {item.name for item in result.summaries} == {"inner", "outer"}
    assert "null_source_receiver_arguments" not in result.refusals


@pytest.mark.parametrize("modifier", ["private", "static", "final"])
def test_nonoverridable_direct_callee_null_actual_is_the_closed_subset(modifier):
    result = _derive(modifier + " String inner(HttpServletRequest request) { return request.getQueryString(); }\n"
                     "String outer() { return inner(null); }")
    assert {item.name for item in result.summaries} == {"inner"}
    assert result.refusals.get("null_source_receiver_arguments", 0) > 0


def test_final_plain_owner_permits_closed_direct_callee():
    source = _PKG + "final class H { String inner(HttpServletRequest request) { return request.getQueryString(); } String outer() { return inner(null); } }"
    result = summaries._derive_source_summaries(source)
    assert {item.name for item in result.summaries} == {"inner"}
    assert result.refusals.get("null_source_receiver_arguments", 0) > 0


@pytest.mark.parametrize("formal", ["project.HttpServletRequest", "javax.servlet.http.HttpServletRequest"])
def test_qualified_formal_spelling_never_borrows_a_bare_type_import(formal):
    source = _PKG + "class H { private String inner(" + formal + " request) { return request.getQueryString(); } String outer() { return inner(null); } }"
    result = summaries._derive_source_summaries(source)
    assert {(item.name, item.via) for item in result.summaries} == {("inner", "param"), ("outer", "compose")}
    assert {row.name for row in summaries.rows_from_source_summaries(result.summaries)} == {"inner", "outer"}
    assert "null_source_receiver_arguments" not in result.refusals
    # The foreign-qualified class may define a static getQueryString that
    # reads a stored platform request through null; no such body executes.
    # Platform FQN also conservatively stays legacy, avoiding a package binder.


@pytest.mark.parametrize("extra_import", ["import project.HttpServletRequest;", "import project.*;", "import javax.servlet.http.HttpServletRequest;"])
def test_unknown_or_duplicate_type_import_namespace_declines_new_negative(extra_import):
    source = _PKG + extra_import + "\nclass H { private String inner(HttpServletRequest request) { return request.getQueryString(); } String outer() { return inner(null); } }"
    result = summaries._derive_source_summaries(source)
    assert {item.name for item in result.summaries} == {"inner", "outer"}
    assert "null_source_receiver_arguments" not in result.refusals
