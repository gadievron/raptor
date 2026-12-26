"""Go callback and aggregate types cannot truncate parameter-flow hints."""

import pytest

from core.analysis.taint_multi_lang import (
    _MAX_GO_PARAM_CHARS,
    _MAX_GO_SIGNATURE_DEPTH,
    _extract_go_functions,
    _parse_go_params,
    _extract_go_summaries,
)


@pytest.mark.parametrize("declaration,index", [
    ("func run(cb func(string, int) error, command string)", 1),
    ("func run(cb func(string) func(int) error, command string)", 1),
    ("func (s *Server) run(cb func(string, int) error, command string)", 1),
    ("func run(meta struct{ Left, Right string }, command string)", 1),
    ("func run(cb func(string), meta struct{ Left, Right string }, command string)", 2),
    ("func run(left, right string, command string)", 2),
    ('func run(meta struct{ Tag string `json:"x,y)"` }, cb func(string, int), command string)', 2),
])
def test_later_parameter_reaches_sink_with_original_position(declaration, index):
    source = declaration + " { exec.Command(command) }"
    summaries = _extract_go_summaries(source, "owned.go")
    assert "run" in summaries
    assert any(
        rule.source_param == "command" and rule.source_index == index
        and rule.sink_call == "exec.Command" and rule.sink_arg_index == 0
        for rule in summaries["run"].taint_rules
    )


@pytest.mark.parametrize("result_type,result_value", [
    ("struct { Value string }", "struct { Value string }{command}"),
    ("interface { Value() string }", "nil"),
    ("(value struct { Left, Right string }, err error)", "struct { Left, Right string }{command, command}, nil"),
    ("func(string, int) error", "nil"),
])
def test_result_type_braces_do_not_replace_function_body(result_type, result_value):
    source = (
        f"func run(command string) {result_type} "
        f"{{ exec.Command(command); return {result_value} }}"
    )
    functions = _extract_go_functions(source)
    assert len(functions) == 1
    name, params, start, end = functions[0]
    assert name == "run"
    assert params == ["command"]
    assert source[start:end].startswith(" exec.Command(command)")
    summaries = _extract_go_summaries(source, "owned.go")
    assert any(rule.source_param == "command" for rule in summaries["run"].taint_rules)


def test_bodyless_declaration_does_not_borrow_following_body():
    source = (
        "func external(command string)\n"
        "func actual(value string) { exec.Command(value) }\n"
    )
    functions = _extract_go_functions(source)
    assert [(name, params) for name, params, _, _ in functions] == [("actual", ["value"])]
    assert set(_extract_go_summaries(source, "owned.go")) == {"actual"}


def test_callback_commas_do_not_mint_parameters_from_types():
    assert _parse_go_params("cb func(string, int) error, command string") == [
        "cb", "command",
    ]


@pytest.mark.parametrize("parameters", [
    "cb func(string], command string",
    "cb func(string), command string {",
    "cb func(" + "x" * _MAX_GO_PARAM_CHARS + "), command string",
    "cb " + "func(" * _MAX_GO_SIGNATURE_DEPTH + "string" + ")" * _MAX_GO_SIGNATURE_DEPTH,
])
def test_malformed_or_over_budget_signature_has_no_partial_summary(parameters):
    source = f"func run({parameters}) {{ exec.Command(command) }}"
    assert _parse_go_params(parameters) is None
    assert _extract_go_functions(source) == []
    assert _extract_go_summaries(source, "owned.go") == {}


def test_supported_generic_receiver_keeps_callback_parameter_indices():
    # Current generic-receiver support composes with the older callback parser.
    source = "func (s *Server[T]) run(cb func(int), command string) { exec.Command(command) }"
    functions = _extract_go_functions(source)
    assert len(functions) == 1
    assert functions[0][0:2] == ("run", ["cb", "command"])
    summaries = _extract_go_summaries(source, "owned.go")
    assert any(rule.source_param == "command" and rule.source_index == 1
               and rule.sink_call == "exec.Command" and rule.sink_arg_index == 0
               for rule in summaries["run"].taint_rules)
    assert not any(rule.source_param == "cb" and rule.source_index == 0
                   and rule.sink_call == "exec.Command"
                   for rule in summaries["run"].taint_rules)
    assert all(rule.evidence_tier.name == "HEURISTIC"
               for rule in summaries["run"].taint_rules)


def test_comment_delimiters_inside_callback_type_are_not_parameters():
    source = "func run(cb func(/* ), fake */ string, int) error, command string) { exec.Command(command) }"
    summaries = _extract_go_summaries(source, "owned.go")
    assert any(rule.source_param == "command" and rule.source_index == 1
               for rule in summaries["run"].taint_rules)
