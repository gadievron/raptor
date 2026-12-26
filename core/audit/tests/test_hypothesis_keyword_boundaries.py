"""Prose introducers must be complete tokens before a comparison."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize("keyword", ["if", "when", "where", "provided that", "assuming"])
@pytest.mark.parametrize("suffix", ["Count", "_Count", "7Count"])
def test_keyword_prefix_is_not_a_comparison_introducer(keyword: str, suffix: str) -> None:
    assert _extract_conditions_from_hypothesis(f"{keyword}{suffix} > 0") == []


@pytest.mark.parametrize("keyword", ["if", "when", "where", "provided that", "assuming"])
@pytest.mark.parametrize("comparison", [" Count > 0", "(Count > 0)", "\tCount > 0"])
def test_complete_keyword_keeps_existing_comparison_forms(keyword: str, comparison: str) -> None:
    conditions = _extract_conditions_from_hypothesis(keyword + comparison)
    assert [condition.text for condition in conditions] == ["Count > 0"]
    assert all(condition.source == "hypothesis" for condition in conditions)
