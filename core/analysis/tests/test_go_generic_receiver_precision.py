"""Named Go generic receivers retain ordinary summary argument identities."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


_PREFIX = (
    'package fixture\nimport "os/exec"\n'
    'type Plain struct{}\n'
    'type Box[T any] struct{}\n'
    'type Pair[A, B any] struct{}\n'
)


def _summaries(declaration):
    return _extract_go_summaries(_PREFIX + declaration, "receivers.go")


def _rules(declaration):
    summary = _summaries(declaration).get("Run")
    if summary is None:
        return set()
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert all(r.evidence_tier is EvidenceTier.HEURISTIC for r in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("receiver", [
    "Box[T]", "Box [T]", "*Box\t[T]", "*Box[T]", "Pair[K, V]", "*Pair[K, V]",
    "Pair[K, V,]", "Pair[\nK,\nV,\n]", "Box[Δ]",
])
def test_generic_named_receiver_does_not_hide_direct_parameter_origin(receiver):
    assert _rules(f'func (box {receiver}) Run(raw string) {{ exec.Command(raw) }}') == {
        ("raw", 0, "exec.Command", 0),
    }


def test_receiver_and_type_parameters_do_not_shift_explicit_parameter_indices():
    assert _rules(
        'func (box Pair[K, V]) Run(ignored string, raw string) { exec.Command(raw) }'
    ) == {("raw", 1, "exec.Command", 0)}


def test_nongeneric_named_receiver_neighbor_is_preserved():
    assert _rules('func (box Plain) Run(raw string) { exec.Command(raw) }') == {
        ("raw", 0, "exec.Command", 0),
    }


def test_generic_receiver_does_not_turn_literal_text_into_a_parameter_origin():
    assert _rules('func (box Box[T]) Run(raw string) { exec.Command("raw") }') == set()


@pytest.mark.parametrize("receiver", ["Box[]", "Box[1]", "Box[call()]", "Box[[]string]"])
def test_non_name_receiver_arguments_are_not_admitted(receiver):
    # Malformed receiver-source controls are not safety claims about valid Go.
    assert _rules(f'func (box {receiver}) Run(raw string) {{ exec.Command(raw) }}') == set()


def test_receiver_bracket_group_is_bounded_at_four_hundred_characters():
    receiver = "Box[" + "T" * 401 + "]"
    assert _rules(f'func (box {receiver}) Run(raw string) {{ exec.Command(raw) }}') == set()


def test_generic_free_function_is_not_invented_as_a_supported_method():
    assert _rules('func Run[T any](raw string) { exec.Command(raw) }') == set()


def test_anonymous_function_return_type_does_not_create_a_function_named_func():
    summaries = _summaries(
        'func factory[T any]() func(Box[T]) func(string) {\n'
        ' return func (box Box[T]) func(string) {\n'
        '  return func(raw string) { exec.Command(raw) }\n'
        ' }\n}'
    )
    assert "func" not in summaries
