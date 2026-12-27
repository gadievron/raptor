"""Invariant extraction uses the source characters stored in string inputs."""

import pytest

from core.audit.invariant_smt import extract_invariants


@pytest.mark.parametrize("behavior", ["replace", "raise"])
def test_extraction_reads_stored_comparison_segments(behavior: str) -> None:
    class Comparison(str):
        def __getitem__(self, index: object) -> str:
            if behavior == "raise":
                raise RuntimeError("custom source slicing must not run")
            return "Used <= Capacity"

    assert extract_invariants(Comparison("Count <= Limit")) == ["Count <= Limit"]


def test_extraction_uses_stored_text_emptiness() -> None:
    class Comparison(str):
        def __len__(self) -> int:
            return 0

    assert extract_invariants(Comparison("Count <= Limit")) == ["Count <= Limit"]
