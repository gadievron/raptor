"""A nearby comparison must control the value reaching a Go conversion."""

import pytest

from core.audit.condition_smt import check_integer_narrowing


@pytest.fixture
def go_parser():
    pytest.importorskip("tree_sitter_go")
    from core.audit.condition_extraction import _get_parser

    assert _get_parser("go") is not None


def source(prefix, *, suffix="", cast="uint32", gap=""):
    return (
        "package sample\n"
        "func Read(text string) uint32 {\n"
        " value, err := strconv.Atoi(text)\n"
        " if err != nil { return 0 }\n"
        f" {prefix}\n{gap}"
        f" narrowed := {cast}(value)\n"
        " return uint32(narrowed)\n"
        f" {suffix}\n"
        " return 0\n}\n"
    )


@pytest.mark.parametrize("prefix", [
    "if value < 0 { return 0 }",
    "if value > 4294967295 { return 0 }",
    "if value < 0 || value > 4294967295 { log(value) }",
    "if enabled { if value < 0 || value > 4294967295 { return 0 } }",
    "if value < 0 || value > 4294967295 { if enabled { return 0 } }",
    "if value < 0 || value > 4294967295 { return 0 }; value++",
    "if value < 0 || value > 4294967295 { return 0 }; value = replacement()",
    "if unrelated > 9999 { log(value) }",
    "if value < 0 || value > 1099511627775 { return 0 }",
    "if value < 0 && value > 4294967295 { return 0 }",
])
def test_incidental_incomplete_or_stale_comparison_cannot_hide_conversion(prefix, go_parser):
    result = check_integer_narrowing(source(prefix), language="go")
    assert result.narrowing_found, result
    assert result.solver_status is None


@pytest.mark.parametrize("prefix,suffix", [
    ("if value < 0 || value > 4294967295 { return 0 }", ""),
    ("if value < 0 { return 0 }; if value > 4294967295 { return 0 }", ""),
    ("if 0 > value || 4294967295 < value { return 0 }", ""),
    ("if value >= 0 && value <= 4294967295 {", "}"),
])
def test_full_numeric_range_on_the_reaching_path_avoids_a_false_lead(prefix, suffix, go_parser):
    assert not check_integer_narrowing(source(prefix, suffix=suffix), language="go").narrowing_found


def test_valid_guard_does_not_expire_after_fifteen_unrelated_lines(go_parser):
    text = source("if value < 0 || value > 4294967295 { return 0 }", gap=" ;\n" * 20)
    assert not check_integer_narrowing(text, language="go").narrowing_found


def test_a_signed_destination_requires_its_own_two_sided_range(go_parser):
    text = source("if value < 0 || value > 4294967295 { return 0 }", cast="int32")
    assert check_integer_narrowing(text, language="go").narrowing_found


@pytest.mark.parametrize("prefix", [
    "retain(&value); if value < 0 || value > 4294967295 { return 0 }",
    "mutate := func() { value++ }; retain(mutate); if value < 0 || value > 4294967295 { return 0 }",
    "go run(); if value < 0 || value > 4294967295 { return 0 }",
    "if value < 0 || value > 4294967295 { return 0 }; call()",
])
def test_escaped_storage_and_unmodeled_effects_earn_no_guard_credit(prefix, go_parser):
    assert check_integer_narrowing(source(prefix), language="go").narrowing_found


def test_unavailable_parser_retains_the_lexical_candidate(monkeypatch):
    monkeypatch.setattr("core.audit.condition_extraction._get_parser", lambda *a: None)
    assert check_integer_narrowing(source("if value < 0 || value > 4294967295 { return 0 }"),
                                   language="go").narrowing_found


def test_signed_range_guard_still_avoids_a_false_lead(go_parser):
    text = source("if value < -2147483648 || value > 2147483647 { return 0 }", cast="int32")
    assert not check_integer_narrowing(text, language="go").narrowing_found


def test_a_guard_on_shared_storage_does_not_establish_a_stable_local_value(go_parser):
    text = source("if value < 0 || value > 4294967295 { return 0 }")
    text = text.replace("func Read", "var value int\nvar err error\nfunc Read")
    text = text.replace("value, err :=", "value, err =")
    assert check_integer_narrowing(text, language="go").narrowing_found


def test_a_shadowed_name_does_not_borrow_the_outer_range(go_parser):
    text = source("if value < 0 || value > 4294967295 { return 0 }; { value := replacement()", suffix="}")
    assert check_integer_narrowing(text, language="go").narrowing_found


def test_source_budget_refuses_guard_credit_without_dropping_the_candidate(go_parser):
    text = source("if value < 0 || value > 4294967295 { return 0 }", gap=" ;\n" * 22000)
    assert check_integer_narrowing(text, language="go").narrowing_found


def test_a_returned_closure_does_not_treat_captured_storage_as_private(go_parser):
    text = """package sample
func Make(text string) (func() uint32, func(int)) {
 value, _ := strconv.Atoi(text)
 return func() uint32 {
  if value < 0 || value > 4294967295 { return 0 }
  small := uint32(value)
  return small
 }, func(next int) { value = next }
}
"""
    assert check_integer_narrowing(text, language="go").narrowing_found


def test_a_short_if_initializer_does_not_bind_a_later_global_read(go_parser):
    text = """package sample
var value int
func Read(text string) uint32 {
 if value, _ := strconv.Atoi(text); value > 0 { use(value) }
 if value < 0 || value > 4294967295 { return 0 }
 small := uint32(value)
 return small
}
"""
    assert check_integer_narrowing(text, language="go").narrowing_found


def test_inert_source_padding_preserves_guard_credit_and_line_location(go_parser):
    text = " " * 70000 + "\n" + source("if value < 0 || value > 4294967295 { return 0 }")
    assert not check_integer_narrowing(text, language="go").narrowing_found


def test_condition_depth_refusal_keeps_the_candidate(go_parser):
    condition = "!(" * 70 + "value < 0 || value > 4294967295" + ")" * 70
    assert check_integer_narrowing(source(f"if {condition} {{ return 0 }}"), language="go").narrowing_found


def test_branch_depth_refusal_keeps_the_candidate(go_parser):
    text = source("if true {\n" * 70 + "if value < 0 || value > 4294967295 { return 0 }", suffix="}\n" * 70)
    assert check_integer_narrowing(text, language="go").narrowing_found


def test_invalid_separator_padding_is_not_removed_to_manufacture_a_valid_parse(go_parser):
    text = "\x1c" + source("if value < 0 || value > 4294967295 { return 0 }")
    assert check_integer_narrowing(text, language="go").narrowing_found
