"""Result field presence follows stored entries rather than virtual truth."""

from collections.abc import Callable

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
        (AuthBypassResult, "bypassed_checks"),
        (HypothesisDisproofResult, "witness"),
        (IntegerNarrowingResult, "witness"),
        (LockDisciplineResult, "witness"),
        (ResourceLeakResult, "witness"),
    ],
    ids=["sufficiency-values", "sufficiency-witness", "path", "signed",
         "auth-witness", "auth-list", "hypothesis", "narrowing", "lock-record",
         "resource-record"],
)
@pytest.mark.parametrize("mode", ["hide", "raise", "invent"])
def test_presence_uses_stored_container_entries(
    factory: Callable[[], Result], field: str, mode: str,
) -> None:
    calls: list[str] = []

    class Mapping(dict[str, str | int]):
        def __bool__(self) -> bool:
            calls.append("bool")
            if mode == "raise":
                raise RuntimeError("metadata truth hook must not run")
            return mode == "invent"

    class Names(list[str]):
        def __bool__(self) -> bool:
            calls.append("bool")
            if mode == "raise":
                raise RuntimeError("metadata truth hook must not run")
            return mode == "invent"

    expected: list[str] | dict[str, str | int]
    result = factory()
    if field == "bypassed_checks":
        names = [] if mode == "invent" else ["check"]
        setattr(result, field, Names(names))
        expected = names
    else:
        values: dict[str, str | int] = {} if mode == "invent" else (
            {"label": "original"} if field == "concrete_values" else {"Count": 1}
        )
        setattr(result, field, Mapping(values))
        expected = values
    record = result.to_dict()
    if mode == "invent":
        assert field not in record
    else:
        assert record[field] == expected
    assert calls == []
