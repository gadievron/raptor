"""Receipt identity retains Unicode combining and joining name continuations."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("mark", ["\u0301", "\u093e", "\u20dd", "\u200d"])
@pytest.mark.parametrize("side", ["left", "right"])
def test_marked_name_fragment_does_not_match_another_comparison(mark: str, side: str) -> None:
    statement = f"Prefix{mark}Used <= Capacity" if side == "left" else f"Used <= Capacity{mark}Suffix"
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None
    assert _invariant_receipt({"invariants": [entry]}, statement) is entry


@pytest.mark.parametrize(("separated", "joined"), [
    ("Used\u0301 Part <= Capacity", "Used\u0301Part <= Capacity"),
    ("Used <= Capacity\u0301 Part", "Used <= Capacity\u0301Part"),
])
@pytest.mark.parametrize("separated_side", ["statement", "invariant"])
def test_space_after_a_mark_is_not_removed_between_name_tokens(
    separated: str, joined: str, separated_side: str,
) -> None:
    statement = separated if separated_side == "statement" else joined
    invariant = separated if separated_side == "invariant" else joined
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, invariant) is None


@pytest.mark.parametrize("mark", ["\u0301", "\u093e", "\u20dd", "\u200d"])
def test_complete_marked_names_retain_layout_spacing_and_original_entry(mark: str) -> None:
    statement = f"the invariant Prefix{mark}Used \t <= \n Capacity{mark}Suffix holds"
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, f"Prefix{mark}Used<=Capacity{mark}Suffix") is entry


def test_a_later_complete_comparison_can_supply_the_same_entry() -> None:
    statement = "Used <= Capacity\u0301Suffix; the invariant Used <= Capacity holds"
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is entry
