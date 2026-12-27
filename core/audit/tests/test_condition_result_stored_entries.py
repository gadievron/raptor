"""Result serializers copy stored mapping entries without virtual lookup."""

from collections.abc import Callable, Iterator

import pytest

from core.audit.condition_smt import (
    AuthBypassResult, HypothesisDisproofResult, IntegerNarrowingResult,
    LockDisciplineResult, PathFeasibilityResult, ResourceLeakResult,
    SignedMismatchResult, SmtSufficiencyResult,
)

Result = (
    AuthBypassResult | HypothesisDisproofResult | IntegerNarrowingResult
    | LockDisciplineResult | PathFeasibilityResult | ResourceLeakResult
    | SignedMismatchResult | SmtSufficiencyResult
)


@pytest.mark.parametrize(
    "factory,field",
    [
        (lambda: SmtSufficiencyResult("guard"), "concrete_values"),
        (lambda: SmtSufficiencyResult("guard"), "witness"),
        (PathFeasibilityResult, "witness"),
        (SignedMismatchResult, "witness"),
        (AuthBypassResult, "witness"),
        (HypothesisDisproofResult, "witness"),
        (IntegerNarrowingResult, "witness"),
        (LockDisciplineResult, "witness"),
        (ResourceLeakResult, "witness"),
    ],
    ids=["sufficiency-values", "sufficiency-witness", "path", "signed",
         "auth-record", "hypothesis", "narrowing", "lock-record", "resource-record"],
)
@pytest.mark.parametrize("raising", [False, True])
def test_mapping_snapshot_uses_stored_entries(
    factory: Callable[[], Result], field: str, raising: bool,
) -> None:
    calls: list[str] = []

    class Metadata(dict[str, str | int]):
        def __iter__(self) -> Iterator[str]:
            return super().__iter__()

        def __getitem__(self, key: str) -> str | int:
            calls.append(key)
            if raising:
                raise RuntimeError("metadata lookup must not run")
            return "altered" if key == "label" else 2

    expected: dict[str, str | int] = {"label": "original"} if field == "concrete_values" else {"Count": 1}
    result = factory()
    setattr(result, field, Metadata(expected))
    record = result.to_dict()
    assert record[field] == expected
    assert type(record[field]) is dict
    assert calls == []
