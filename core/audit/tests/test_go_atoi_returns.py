"""Direct Atoi return leads require actual syntax and stable local identity."""

import pytest

from core.audit.condition_smt import check_integer_narrowing
from core.audit.go_narrowing_guards import GoNarrowingGuardContext


@pytest.fixture(autouse=True)
def go_parser():
    pytest.importorskip("tree_sitter_go")
    from core.audit.condition_extraction import _get_parser

    assert _get_parser("go") is not None


def source(prefix="", *, origin="v, _ := strconv.Atoi(text)", returned="uint32(v)", imports='import "strconv"', extra=""):
    return (f"package sample\n{imports}\nfunc Read(text string) uint32 {{\n"
            f" {origin}\n {prefix}\n return {returned}\n}}\n{extra}")


def test_direct_atoi_return_reproducer():
    result = check_integer_narrowing(source(), language="go", function_name="Read")
    assert result.narrowing_found, result
    assert (result.source_type, result.source_width, result.dest_type, result.dest_width) == ("int", 64, "uint32", 32)
    assert result.assign_line == 6
    assert result.solver_status is None
    assert result.witness is None
    assert "diagnostic 64-bit int model" in result.reasoning


@pytest.mark.parametrize("guard", [
    "if v < 0 || v > 4294967295 { return 0 }",
    "if v < 0 { return 0 }; if v > 4294967295 { return 0 }",
])
def test_full_reaching_unsigned_range_suppresses_return_lead(guard):
    assert not check_integer_narrowing(source(guard), language="go").narrowing_found


@pytest.mark.parametrize("guard", ["if v < 0 { return 0 }", "if v > 4294967295 { return 0 }"])
def test_one_sided_range_does_not_hide_return(guard):
    assert check_integer_narrowing(source(guard), language="go").narrowing_found


def test_positive_branch_range_protects_exact_return():
    text = source("if v >= 0 && v <= 4294967295 { return uint32(v) }", returned="0")
    assert not check_integer_narrowing(text, language="go").narrowing_found


@pytest.mark.parametrize("prefix", [
    "v = 1", "v++", "v = replacement()", "unknown()", "p := &v; _ = p",
    "defer unknown()", "go unknown()", "f := func() { use(v) }; _ = f",
    "if enabled { v = 1 }", "if enabled { unknown() }", "for enabled {}",
])
def test_mutation_capture_escape_and_effects_refuse_new_provenance(prefix):
    assert not check_integer_narrowing(source(prefix), language="go").narrowing_found


@pytest.mark.parametrize("imports", [
    "", 'import alias "strconv"', 'import strconv "strconv"',
    'import . "strconv"', 'import _ "strconv"', 'import `strconv`',
    'import "strconv"\nimport "strconv"', 'import "other"',
    'import "strconv"\nimport . "other"',
])
def test_unattested_import_refuses_return(imports):
    assert not check_integer_narrowing(source(imports=imports), language="go").narrowing_found


@pytest.mark.parametrize("origin", [
    "v, _ := strconv.ParseInt(text, 10, 64)", "v, _ := strconv.ParseUint(text, 10, 64)",
    "v, _ := other.Atoi(text)", "v := 1", 'v := "strconv.Atoi(text)"',
    "// v, _ := strconv.Atoi(text)", "if enabled { v, _ := strconv.Atoi(text); _ = v }",
])
def test_only_actual_dominating_atoi_origin_is_admitted(origin):
    assert not check_integer_narrowing(source(origin=origin), language="go").narrowing_found


@pytest.mark.parametrize("returned", [
    "wrap(uint32(v))", "uint32(v), nil", "uint32(obj.v)", "Small(v)",
    "uint32((v))", "(uint32(v))", "uint32(v + 1)",
])
def test_only_direct_single_expression_return_is_admitted(returned):
    assert not check_integer_narrowing(source(returned=returned), language="go").narrowing_found


@pytest.mark.parametrize("prefix", [
    "strconv := fake; _ = strconv", "type uint32 = int", "uint32 := cast; _ = uint32",
    "if enabled { v := 1; return uint32(v) }",
])
def test_lexical_shadow_refuses_return(prefix):
    assert not check_integer_narrowing(source(prefix), language="go").narrowing_found


def test_neighbour_function_and_missing_named_scope_cannot_supply_origin():
    text = source(origin="v := 1", extra="func Other(text string) { v, _ := strconv.Atoi(text); _ = v }")
    assert not check_integer_narrowing(text, language="go", function_name="Read").narrowing_found
    assert not check_integer_narrowing(source(), language="go", function_name="Absent").narrowing_found


def test_closure_after_return_is_still_inspected():
    text = source().replace("return uint32(v)", "return uint32(v)\n f := func() { use(v) }; _ = f")
    assert not check_integer_narrowing(text, language="go").narrowing_found


def test_same_line_returns_keep_distinct_guard_paths():
    text = source("if v >= 0 && v <= 4294967295 { return uint32(v) };", returned="uint32(v)")
    text = text.replace("};\n return uint32(v)", "}; return uint32(v)")
    assert check_integer_narrowing(text, language="go").narrowing_found


def test_raw_import_and_original_line_survive_named_scope_and_padding():
    text = "\n\n" + source(extra="func Other() {}")
    result = check_integer_narrowing(text.replace("\n", "\r\n"), language="go", function_name="Read")
    assert result.narrowing_found
    assert result.assign_line == 8


def test_parser_unavailable_preserves_legacy_assignment_result(monkeypatch):
    text = source().replace("return uint32(v)", "narrowed := uint32(v)\n return narrowed")
    # No named request: the legacy fallback does not require scope parsing.
    expected = check_integer_narrowing(text, language="go").to_dict()
    monkeypatch.setattr(GoNarrowingGuardContext, "_load_root", lambda self: None)
    assert check_integer_narrowing(text, language="go").to_dict() == expected
    assert not check_integer_narrowing(source(), language="go").narrowing_found


@pytest.mark.parametrize("budget", ["_MAX_SOURCE_BYTES", "_MAX_NODES", "_MAX_DEPTH"])
def test_new_path_budget_refusal_preserves_legacy_positive(monkeypatch, budget):
    from core.audit import go_narrowing_guards

    text = source().replace("return uint32(v)", "narrowed := uint32(v)\n return narrowed")
    expected = check_integer_narrowing(text, language="go").to_dict()
    monkeypatch.setattr(go_narrowing_guards, budget, 1)
    assert check_integer_narrowing(text, language="go").to_dict() == expected
    assert not check_integer_narrowing(source(), language="go").narrowing_found


def test_new_discovery_reuses_one_parse(monkeypatch):
    from core.audit.narrowing_guards import NarrowingGuardContext

    original = NarrowingGuardContext._load_root
    calls = []

    def counted(self):
        calls.append(self)
        return original(self)

    monkeypatch.setattr(NarrowingGuardContext, "_load_root", counted)
    context = GoNarrowingGuardContext(source())
    assert list(context.atoi_returns("Read", {"uint32": 32}))
    assert list(context.atoi_returns("Read", {"uint32": 32}))
    assert calls == [context]


def test_sweep_keeps_return_lead_diagnostic_and_zero_inconclusive():
    from core.audit.sweep import _run_smt_verb_inner

    for text, found in ((source(), True), (source("if v < 0 || v > 4294967295 { return 0 }"), False)):
        result = _run_smt_verb_inner(
            file_path="sample.go", function_name="Read", verb="check-integer-narrowing",
            source=text, hypothesis="integer narrowing", target_path=None,
        )
        assert result.outcome == ("confirmed" if found else "inconclusive")
        assert result.details["oracle_scope"] == "type-width-only"
        assert result.details["narrowing_found"] is found
        assert "solver_status" not in result.details


def test_actual_byte_node_and_depth_limits_refuse_new_returns():
    controls = [
        source() + "//" + "x" * 65536,
        source(extra="\n".join(f"var extra{i} int" for i in range(1500))),
        source("if " + "!" * 70 + "enabled { return 0 }"),
    ]
    for text in controls:
        assert not check_integer_narrowing(text, language="go").narrowing_found


def test_signed_return_requires_both_bounds():
    for guard, found in (("if v < -2147483648 || v > 2147483647 { return 0 }", False),
                         ("if v > 2147483647 { return 0 }", True)):
        text = source(guard, returned="int32(v)").replace("func Read(text string) uint32", "func Read(text string) int32")
        result = check_integer_narrowing(text, language="go")
        assert result.narrowing_found is found


def test_invalid_raw_parse_cannot_supply_return_candidate():
    assert not check_integer_narrowing(source() + "func {", language="go").narrowing_found


def test_legacy_positive_is_identical_when_a_return_is_also_present():
    text = source("narrowed := uint32(v)")
    result = check_integer_narrowing(text, language="go").to_dict()
    without_return_cast = check_integer_narrowing(text.replace("return uint32(v)", "return narrowed"), language="go").to_dict()
    assert result == without_return_cast
    assert result["narrowing_found"]
    assert "syntax-bound" not in result["reasoning"]


@pytest.mark.parametrize("signature", [
    "func Read(text string, strconv fake) uint32",
    "func Read(text string, uint32 fake) uint32",
    "func Read[uint32 any](text string) uint32",
])
def test_parameter_and_type_parameter_shadows_refuse_return(signature):
    text = source().replace("func Read(text string) uint32", signature)
    assert not check_integer_narrowing(text, language="go").narrowing_found


def test_receiver_shadow_refuses_return():
    text = source().replace("func Read(text string)", "func (strconv fake) Read(text string)")
    assert not check_integer_narrowing(text, language="go").narrowing_found


def test_ambiguous_named_scope_refuses_return():
    text = source(extra="func Read() {}")
    assert not check_integer_narrowing(text, language="go", function_name="Read").narrowing_found


def test_parser_error_preserves_legacy_assignment_positive():
    text = source("narrowed := uint32(v)", returned="narrowed")
    expected = check_integer_narrowing(text, language="go").to_dict()
    assert check_integer_narrowing(text + "func {", language="go").to_dict() == expected


def test_multiline_returns_keep_distinct_guard_paths():
    text = source("if v >= 0 && v <= 4294967295 {\n return uint32(v)\n }")
    result = check_integer_narrowing(text, language="go")
    assert result.narrowing_found
    assert result.assign_line == 8


@pytest.mark.parametrize("prefix", [
    "if enabled { v = 1 }",
    "if enabled { unknown() }",
    "if enabled { v = replacement() }",
    "if enabled { if ready { return 0 }; v = 1 }",
    "if enabled { if ready { return 0 }; unknown() }",
    "if unknown() { return uint32(v) }",
    "if x := unknown(); x { return uint32(v) }",
    "if x := true; x { return uint32(v) }",
    "if v >= 0 && v <= 4294967295 { return uint32(v) } else { v = 1 }",
    "if v >= 0 && v <= 4294967295 { return uint32(v) } else { unknown() }",
    "if v >= 0 && v <= 4294967295 { return uint32(v) } else {}",
])
def test_prior_branch_reaching_effects_and_ambiguous_conditions_refuse(prefix):
    assert not check_integer_narrowing(source(prefix), language="go").narrowing_found


def test_effects_exclusively_in_exiting_arm_do_not_mutate_fallthrough():
    text = source("if enabled { v = replacement(); return uint32(v) }")
    result = check_integer_narrowing(text, language="go")
    assert result.narrowing_found
    assert result.assign_line == 6
