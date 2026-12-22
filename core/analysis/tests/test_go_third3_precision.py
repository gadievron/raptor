"""Go formal-name roles and receiver declarations, using original APIs."""

import pytest

from core.analysis.taint_multi_lang import (
    _extract_go_functions,
    _parse_go_params,
    extract_go_summaries,
)


def _source(parameters, body, receiver="", declarations=""):
    prefix = "package example\nimport \"os/exec\"\n" + declarations
    receiver = "(" + receiver + ") " if receiver else ""
    return prefix + f"\nfunc {receiver}run({parameters}) {{ {body} }}"


def _summary(parameters, body, receiver="", declarations=""):
    return extract_go_summaries(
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
    assert "func" not in extract_go_summaries(source, "public.go")
