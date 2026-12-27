"""Go formal-name roles and receiver declarations, using original APIs."""

import pytest

from core.analysis.taint_multi_lang import (
    _extract_go_functions,
    _parse_go_params,
    _extract_go_summaries,
)


def _source(parameters, body, receiver="", declarations=""):
    prefix = "package example\nimport \"os/exec\"\n" + declarations
    receiver = "(" + receiver + ") " if receiver else ""
    return prefix + f"\nfunc {receiver}run({parameters}) {{ {body} }}"


def _summary(parameters, body, receiver="", declarations=""):
    return _extract_go_summaries(
        _source(parameters, body, receiver, declarations), "public.go"
    ).get("run")


def _rules(parameters, body, receiver="", declarations=""):
    summary = _summary(parameters, body, receiver, declarations)
    if summary is None:
        return set()
    assert summary.evidence_tier.name == "HEURISTIC"
    assert all(r.evidence_tier.name == "HEURISTIC" for r in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("parameters, source_name, source_index", [
    ("raw(string)", "raw", 0),
    ("raw(string), other int", "raw", 0),
    ("left, right(string)", "right", 1),
    ("cb(func(string)), raw string", "raw", 1),
    ("cb(func(string, int) error), raw string", "raw", 1),
    ("cb(func(a, b string)), raw string", "raw", 1),
    ("cb(func()), raw string", "raw", 1),
    ("string(string)", "string", 0),
    ("Func(string)", "Func", 0),
])
def test_compact_parenthesized_type_keeps_formal_name_and_index(
    parameters, source_name, source_index,
):
    assert (source_name, source_index, "exec.Command", 0) in _rules(
        parameters, f"alias := {source_name}; exec.Command(alias)"
    )


@pytest.mark.parametrize("parameters", [
    "raw (string)", "cb (func(string, int)), raw string", "raw string",
])
def test_spaced_named_type_neighbors_remain_supported(parameters):
    source_index = 1 if parameters.startswith("cb") else 0
    assert ("raw", source_index, "exec.Command", 0) in _rules(
        parameters, "alias := raw; exec.Command(alias)"
    )


@pytest.mark.parametrize("parameters", [
    "raw()", "raw(unknown(string))", "raw(func(unknown(string)))",
    "raw(string)junk", "raw(string), other", "raw(string",
    "raw(string),, other string", "raw, raw string",
])
def test_compact_type_does_not_invent_bindings_from_malformed_or_value_syntax(parameters):
    assert _parse_go_params(parameters) is None
    assert ("raw", 0, "exec.Command", 0) not in _rules(parameters, "exec.Command(raw)")


@pytest.mark.parametrize("parameters, count", [
    ("string", 1), ("string, error", 2), ("string, []byte", 2), ("Item, string", 2),
])
def test_unnamed_type_list_preserves_slots_without_inventing_names(parameters, count):
    assert _parse_go_params(parameters) == ["_"] * count


@pytest.mark.parametrize("type_name", ["string", "int", "error", "Item"])
def test_local_type_spelling_is_not_an_unnamed_parameter_origin(type_name):
    declarations = "type Item string\n" if type_name == "Item" else ""
    summary = _summary(type_name, f'{type_name} := "fixed"; exec.Command({type_name})',
                       declarations=declarations)
    assert summary is not None
    assert "exec.Command" in summary.callees
    assert summary.evidence_tier.name == "HEURISTIC"
    assert not any(rule.source_param == type_name for rule in summary.taint_rules)


def test_second_unnamed_type_word_is_not_a_formal_binding():
    rules = _rules("string, error", 'error := "fixed"; exec.Command(error)')
    assert ("error", 1, "exec.Command", 0) not in rules


def test_named_parameter_can_have_a_builtin_type_spelling():
    assert _parse_go_params("string string") == ["string"]
    assert ("string", 0, "exec.Command", 0) in _rules("string string", "exec.Command(string)")


def test_grouped_named_parameters_are_not_mistaken_for_unnamed_types():
    assert _parse_go_params("string, raw string") == ["string", "raw"]
    assert ("raw", 1, "exec.Command", 0) in _rules(
        "string, raw string", "alias := raw; exec.Command(alias)"
    )
    assert ("string", 0, "exec.Command", 0) in _rules(
        "string, raw string", "exec.Command(string)"
    )


@pytest.mark.parametrize("parameters", ["*Runner", "...string", "pkg.Type", "map[string]string"])
def test_unsupported_unnamed_types_refuse_instead_of_inventing_names(parameters):
    assert _parse_go_params(parameters) is None


def test_legacy_explicitly_typed_prefix_api_forms_remain_unchanged():
    assert _parse_go_params("*conn net.Conn") == ["conn"]
    assert _parse_go_params("...args string") == ["args"]


@pytest.mark.parametrize("parameters", ["func(string)", "func(string) error", "chan(string)"])
def test_unsupported_unnamed_type_keywords_never_become_formal_names(parameters):
    assert _parse_go_params(parameters) is None


def test_function_type_conversion_is_not_an_unnamed_callback_parameter_origin():
    source = ('package example\nimport "fmt"\n'
              'func run(func(string)) { fmt.Sprintf("%T", (func(string))(nil)) }')
    summary = _extract_go_summaries(source, "public.go").get("run")
    assert summary is None or not any(r.source_param == "func" for r in summary.taint_rules)


@pytest.mark.parametrize("receiver", [
    "Runner", "*Runner", "Runner ", "Box[T]", "*Box[T]", "Pair[A, B]",
])
def test_unnamed_receiver_does_not_hide_explicit_parameter_origin(receiver):
    declarations = "type Runner struct{}\ntype Box[T any] struct{}\ntype Pair[A, B any] struct{}\n"
    assert ("raw", 0, "exec.Command", 0) in _rules(
        "raw string", "alias := raw; exec.Command(alias)", receiver, declarations,
    )


@pytest.mark.parametrize("receiver", ["Runner", "*Runner", "Box[T]", "*Box[T]"])
def test_unnamed_receiver_creates_no_local_receiver_binding(receiver):
    source = _source("raw string", "exec.Command(raw)", receiver)
    bindings, origins = {}, {}
    records = _extract_go_functions(source, receiver_info=origins, receiver_bindings=bindings)
    assert len(records) == 1
    assert records[0][0:2] == ("run", ["raw"])
    assert bindings == {}
    assert origins == {}


@pytest.mark.parametrize("receiver", ["r Runner", "r *Runner", "r Box[T]"])
def test_named_receiver_neighbors_keep_their_existing_binding(receiver):
    source = _source("raw string", "exec.Command(raw)", receiver)
    bindings = {}
    records = _extract_go_functions(source, receiver_bindings=bindings)
    assert len(records) == 1
    assert set(bindings.values()) == {"r"}
    assert ("raw", 0, "exec.Command", 0) in _rules(
        "raw string", "exec.Command(raw)", receiver,
    )


def test_named_exec_receiver_still_retains_declared_member_origin():
    assert ("raw", 0, "Runner.Command", 0) in _rules(
        "raw string", "exec.Command(raw)", "exec Runner",
    )


@pytest.mark.parametrize("receiver", [
    "Runner, Other", "r Runner, s Other", "[]Runner", "**Runner", "pkg.Runner",
    "Box[" + "T" * 401 + "]",
])
def test_unsupported_receiver_shapes_do_not_create_partial_method(receiver):
    assert _extract_go_functions(_source("raw string", "exec.Command(raw)", receiver)) == []


def test_anonymous_function_result_type_is_not_a_named_function():
    source = "var factory = func (Runner) func(raw string) { return nil }"
    assert "func" not in _extract_go_summaries(source, "public.go")
