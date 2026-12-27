"""Public Go origin cases: grouped declarations, call commas, deferred effects."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries


def _rules(body, parameters="raw string, other string, ctx context.Context", result=""):
    source = f"func run({parameters}) {result} {{ {body} }}"
    summary = _extract_go_summaries(source, "public.go").get("run")
    if summary is None:
        return set()
    assert all(rule.evidence_tier.name == "HEURISTIC" for rule in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("declaration", [
    "var (alias = raw)",
    "var (\n alias = raw\n)",
    "var (alias string = raw)",
    "var (first = raw; alias = first)",
    "var (first = raw\n alias string = first\n)",
    "var (left, alias = other, raw)",
    "var (_ = other; alias = raw)",
    "var (alias = (raw))",
])
def test_grouped_initialized_var_keeps_parameter_origin(declaration):
    assert ("raw", 0, "exec.Command", 0) in _rules(
        declaration + "; exec.Command(alias)"
    )


def test_grouped_specs_use_sequential_environments_and_parallel_rhs():
    rules = _rules("var (a, b = raw, other; a, b = b, a); exec.Command(b)")
    # A second var spec cannot redeclare either name in this scope.
    assert ("raw", 0, "exec.Command", 0) not in rules
    assert ("other", 1, "exec.Command", 0) not in rules


def test_valid_grouped_specs_use_prior_environment_for_parallel_rhs():
    rules = _rules("var (a = raw; b, c = other, a); exec.Command(c)")
    assert ("raw", 0, "exec.Command", 0) in rules
    assert ("other", 1, "exec.Command", 0) not in rules


def test_grouped_wrapper_at_character_budget_remains_supported():
    declaration = "var (" + " " * (400 - len("alias = raw")) + "alias = raw)"
    assert ("raw", 0, "exec.Command", 0) in _rules(declaration + "; exec.Command(alias)")


@pytest.mark.parametrize("declaration, destination", [
    ("var (" + " " * 401 + "alias = raw)", "alias"),
    ("var (alias = " + "(" * 40 + "raw" + ")" * 40 + ")", "alias"),
    ("var (" + ";".join(f"v{i} = raw" for i in range(129)) + ")", "v128"),
])
def test_grouped_wrapper_budgets_remain_conservative(declaration, destination):
    assert ("raw", 0, "exec.Command", 0) not in _rules(
        declaration + f"; exec.Command({destination})"
    )


def test_expanded_group_specs_still_share_total_statement_budget():
    # Blank destinations avoid growing the binding table, so this checks the
    # statement budget rather than merely exhausting the name budget.
    body = "alias := raw; " + ";".join("var (_ = raw)" for _ in range(127))
    body += "; exec.Command(alias)"
    assert ("raw", 0, "exec.Command", 0) not in _rules(body)


def test_grouped_var_can_feed_named_result_without_changing_result_index():
    assert ("raw", 0, "return", 0) in _rules(
        "var (alias = raw); out = alias; return", result="(out string)"
    )


@pytest.mark.parametrize("body", [
    "var (alias = raw; missing []string); exec.Command(alias)",
    "var (alias = unknown(raw)); exec.Command(alias)",
    "var (alias = raw; alias = other); exec.Command(alias)",
    "var (alias = raw; unknown()); exec.Command(alias)",
    "var (alias = raw; exec.Command(alias)",
    "if flag { var (alias = raw) }; exec.Command(alias)",
])
def test_grouped_var_unsupported_specs_or_scope_do_not_invent_alias_origin(body):
    assert ("raw", 0, "exec.Command", 0) not in _rules(body)


def test_plain_var_and_constant_neighbors_remain_supported():
    assert ("raw", 0, "exec.Command", 0) in _rules(
        'const note = "safe"; var alias string = raw; exec.Command(alias)'
    )


def test_plain_blank_var_is_a_declaration_without_a_new_binding():
    assert ("raw", 0, "exec.Command", 0) in _rules(
        "var _ = other; alias := raw; exec.Command(alias)"
    )


@pytest.mark.parametrize("prefix", ["_ := other", "var _ = unknown(other)"])
def test_blank_short_declaration_or_effectful_initializer_still_stops(prefix):
    assert ("raw", 0, "exec.Command", 0) not in _rules(
        prefix + "; alias := raw; exec.Command(alias)"
    )


@pytest.mark.parametrize("prefix", ["", "go ", "defer "])
def test_trailing_call_comma_keeps_alias_argument(prefix):
    assert ("raw", 0, "exec.Command", 0) in _rules(
        "alias := raw; " + prefix + "exec.Command(alias,)"
    )


def test_trailing_comma_keeps_multiple_argument_indices():
    rules = _rules("a := other; b := raw; exec.Command(a, b,)")
    assert ("other", 1, "exec.Command", 0) in rules
    assert ("raw", 0, "exec.Command", 1) in rules


def test_trailing_context_call_comma_keeps_context_and_value_positions():
    rules = _rules("alias := raw; exec.CommandContext(ctx, alias,)")
    assert ("ctx", 2, "exec.CommandContext", 0) in rules
    assert ("raw", 0, "exec.CommandContext", 1) in rules


def test_trailing_comma_after_final_variadic_slice_keeps_original_slot():
    assert ("raw", 0, "exec.Command", 1) in _rules(
        'alias := raw; exec.Command("safe", alias...,)', parameters="raw []string"
    )


@pytest.mark.parametrize("call", [
    "exec.Command(,alias)",
    "exec.Command(alias,,)",
    "exec.Command(alias,,other)",
    "unknown(alias,); exec.Command(alias)",
    "exec.Command(mutator(alias),)",
])
def test_comma_or_call_ambiguity_does_not_invent_alias_origin(call):
    assert ("raw", 0, "exec.Command", 0) not in _rules("alias := raw; " + call)


def test_no_trailing_comma_neighbor_is_unchanged():
    assert ("raw", 0, "exec.Command", 0) in _rules("alias := raw; exec.Command(alias)")


@pytest.mark.parametrize("later", [
    "second := other; exec.CommandContext(ctx, second)",
    "second := other; defer exec.CommandContext(ctx, second)",
    "var second string = other; exec.CommandContext(ctx, second)",
])
def test_inert_deferred_call_does_not_execute_before_later_origin(later):
    rules = _rules("first := raw; defer exec.Command(first); " + later)
    assert ("raw", 0, "exec.Command", 0) in rules
    assert ("other", 1, "exec.CommandContext", 1) in rules


def test_inert_defer_preserves_later_named_return_origin():
    rules = _rules("alias := raw; defer exec.Command(alias); out = alias; return",
                   result="(out string)")
    assert ("raw", 0, "exec.Command", 0) in rules
    assert ("raw", 0, "return", 0) in rules


@pytest.mark.parametrize("first_call", [
    "exec.Command(first)",
    "go exec.Command(first)",
    "defer unknown(first)",
    "defer exec.Command(mutator(first))",
    "defer exec.Command(holder.value)",
])
def test_executed_concurrent_unknown_or_effectful_calls_still_stop_later_inference(first_call):
    rules = _rules("first := raw; " + first_call
                   + "; second := other; exec.CommandContext(ctx, second)")
    assert ("other", 1, "exec.CommandContext", 1) not in rules


def test_deferred_slice_expansion_does_not_gain_continuation():
    rules = _rules('alias := raw; defer exec.Command("safe", alias...); '
                   'second := other; exec.CommandContext(ctx, second)',
                   parameters="raw []string, other string, ctx context.Context")
    assert ("other", 1, "exec.CommandContext", 1) not in rules


def test_bound_receiver_remains_a_package_attribution_barrier():
    rules = _rules("first := raw; defer exec.Command(first); "
                   "second := other; exec.Command(second)",
                   parameters="raw string, other string, exec Runner")
    assert ("other", 1, "exec.Command", 0) not in rules
