"""Breach-triggered re-measure keeps timing guards off the scheduler lottery."""

from __future__ import annotations

import pytest

from core.testing.timing import min_elapsed


def test_healthy_measurement_runs_exactly_once() -> None:
    calls: list[int] = []

    def measure() -> float:
        calls.append(1)
        return 0.001

    assert min_elapsed(measure, bound_s=1.0) == 0.001
    assert len(calls) == 1


def test_transient_stall_is_absorbed_by_re_measure() -> None:
    # First attempt looks descheduled; the re-measure reveals the
    # operation's true cost and the minimum passes the caller's bound.
    readings = iter([5.0, 0.002])
    calls: list[int] = []

    def measure() -> float:
        calls.append(1)
        return next(readings)

    assert min_elapsed(measure, bound_s=1.0) == 0.002
    assert len(calls) == 2


def test_reproducible_pathology_still_breaches_after_all_attempts() -> None:
    calls: list[int] = []

    def measure() -> float:
        calls.append(1)
        return 7.5

    assert min_elapsed(measure, bound_s=1.0) == 7.5
    assert len(calls) == 3  # DEFAULT_ATTEMPTS exhausted


def test_attempt_budget_is_respected() -> None:
    calls: list[int] = []

    def measure() -> float:
        calls.append(1)
        return 9.0

    assert min_elapsed(measure, bound_s=1.0, attempts=5) == 9.0
    assert len(calls) == 5


def test_zero_attempts_is_rejected() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        min_elapsed(lambda: 0.0, bound_s=1.0, attempts=0)
