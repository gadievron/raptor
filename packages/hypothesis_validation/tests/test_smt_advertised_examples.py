"""Advertised arithmetic examples must be complete, usable numeric queries."""

import pytest

from core.smt_solver import BV_C_INT32, BV_C_UINT64
from core.smt_solver.path_feasibility import check_path_feasibility
from packages.hypothesis_validation.adapters.smt import SMTAdapter, _parse_conditions


@pytest.mark.parametrize("profile", ["uint64", "int32"])
def test_advertised_arithmetic_examples_are_complete_queries(tmp_path, profile):
    kind = {"uint64": BV_C_UINT64, "int32": BV_C_INT32}[profile]
    adapter = SMTAdapter(bv_profile=kind)
    assert adapter.is_available(), "advertised numeric examples require the real solver"
    capability = adapter.describe()
    example = capability.syntax_example
    assert example and example.strip() in capability.render_for_prompt()
    conditions = _parse_conditions(example)
    assert conditions, "the advertised contract must contain actual constraints"
    for query in [[condition] for condition in conditions] + [conditions]:
        result = check_path_feasibility(
            query, profile=kind, use_call_summaries=False, reduce_constraints=False,
        )
        assert result.smt_available is True
        assert result.unknown == [], result
        assert result.unknown_reasons == [], result
        assert result.feasible is True, result
    evidence = adapter.run(example, tmp_path, timeout=1)
    assert evidence.success is True, evidence
    assert evidence.predicate_verdict == "sat", evidence
    assert evidence.empty_matches_conclusive is False
    assert evidence.matches, "the arithmetic examples need a numeric witness"
