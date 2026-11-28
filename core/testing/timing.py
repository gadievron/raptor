"""Scheduler-tolerant wall-clock bounds for timing-guard tests.

Anti-pathology regression guards (quadratic blow-ups, accidental
deadline waits) assert a wall-clock upper bound on deterministic
in-process work. A single measurement makes that bound a scheduler
lottery: a descheduled xdist worker has been OBSERVED to stretch a
microsecond-scale operation to 0.504s under a full ``-n auto``
battery (core/binary/tests/test_pe_signing.py), within ~2x of the
tightest bounds in the tree.

:func:`min_elapsed` is the shared spelling of that suite's remedy:
measure once, and only on a breach re-measure and keep the minimum.
The guarded operations are deterministic, so a genuine pathology
reproduces its cost on every attempt and still fails; a transient
descheduling does not survive the minimum. The fast path stays a
single measurement, so healthy suites pay nothing extra.
"""

from __future__ import annotations

from typing import Callable

# Three attempts total: one more re-measure than the stall needs
# (observed stalls are one-off scheduling events), while a real
# pathology only multiplies a failing test's runtime by three.
# Raising it buys no extra confidence; lowering it to one restores
# the single-measurement lottery this module exists to remove.
DEFAULT_ATTEMPTS = 3


def min_elapsed(
    measure: Callable[[], float],
    bound_s: float,
    attempts: int = DEFAULT_ATTEMPTS,
) -> float:
    """Return the minimum elapsed seconds, re-measuring on breach.

    *measure* runs the guarded operation once (including any
    per-attempt assertions on its result) and returns its elapsed
    wall-clock seconds. The operation runs exactly once while the
    bound holds; each breach of *bound_s* spends one of the remaining
    *attempts* on a re-measure. Callers assert ``< bound_s`` on the
    returned minimum.
    """
    if attempts < 1:
        raise ValueError("attempts must be at least 1")
    best = measure()
    remaining = attempts - 1
    while best >= bound_s and remaining > 0:
        best = min(best, measure())
        remaining -= 1
    return best


__all__ = ["DEFAULT_ATTEMPTS", "min_elapsed"]
