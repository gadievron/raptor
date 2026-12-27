"""Unsupported literal operators cannot establish unchanged scalar state."""

import pytest

from core.smt_solver import BVProfile
from core.smt_solver import path_feasibility as paths

PROFILE = BVProfile(32, True)
ENTRIES = ("path", "dual", "verb")


@pytest.fixture(autouse=True)
def native_solver():
    pytest.importorskip("z3")


def query(entry, texts):
    conditions = [paths.PathCondition(text, index) for index, text in enumerate(texts)]
    options = dict(profile=PROFILE, reduce_constraints=False)
    if entry == "verb":
        return paths.check_verb_feasibility([], conditions, {}, **options)
    options["use_call_summaries"] = False
    function = paths.check_path_feasibility_dual if entry == "dual" else paths.check_path_feasibility
    return function(conditions, **options)


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("literal", [
    "1_touch", "0x1_touch", "1'000_touch", "'x'_touch", '"x"_touch', 'R"tag(x)tag"_touch',
])
def test_literal_operator_does_not_join_scalar_frames(entry, literal):
    # A literal operator may change State while returning zero.
    result = query(entry, ["State == 0", literal + " == 0", "State == 1"])
    assert result.feasible is None, result


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("middle", [
    "Value1_touch == 0", "_touch == 0", '"1_touch" == 0',
    "State == 0 /* 1_touch */", "1U == 0", "Value == 0 // 1_touch",
])
def test_suffix_spelling_in_data_or_identifiers_does_not_split_frames(entry, middle):
    result = query(entry, ["State == 0", middle, "State == 1"])
    assert result.feasible is False, result


@pytest.mark.parametrize("entry", ENTRIES)
def test_independent_contradiction_after_literal_operator_is_retained(entry):
    result = query(entry, ["1_touch == 0", "State == 1", "Other == 0", "Other == 1"])
    assert result.feasible is False, result
