"""Alternative operator context cannot mint a different hypothesis predicate."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize("word", ["bitand", "bitor", "and_eq", "or_eq", "xor_eq", "not_eq"])
@pytest.mark.parametrize("side", ["left", "right"])
def test_alternative_join_does_not_detach_a_comparison(word: str, side: str) -> None:
    text = f"Other {word} if Count < Limit" if side == "left" else f"if Count < Limit {word} Other"
    assert _extract_conditions_from_hypothesis(text) == []


@pytest.mark.parametrize("text", [
    "compl (if Count < Limit)",
    "compl (Ptr is non-null)",
    "compl (Count is positive)",
])
def test_alternative_complement_is_not_ordinary_prose(text: str) -> None:
    assert _extract_conditions_from_hypothesis(text) == []


@pytest.mark.parametrize(("text", "expected"), [
    ("if Count < bitand", "Count < bitand"),
    ("if bitand < Limit", "bitand < Limit"),
    ("if Count < Limit bitandroid notes", "Count < Limit"),
    ("if (Count < Limit), continue", "Count < Limit"),
])
def test_complete_names_and_word_boundaries_remain_supported(text: str, expected: str) -> None:
    assert [condition.text for condition in _extract_conditions_from_hypothesis(text)] == [expected]
