"""Check wall deadlines and their separation from the code timeout."""

from __future__ import annotations

import time

import pytest

from core.testing.wallclock import check_wall_deadline, wall_deadline


class TestWallDeadline:
    def test_prompt_return_passes(self):
        with wall_deadline(10.0, code_bound_s=60.0) as sw:
            pass
        assert sw.wall_s < 10.0

    def test_slow_block_fails(self):
        with pytest.raises(AssertionError, match="served"):
            with wall_deadline(0.05, code_bound_s=300.0):
                time.sleep(0.2)

    def test_insufficient_separation_refused(self):
        # A code-side bound inside 2x of the assert bound cannot be
        # told apart from a load stall — the helper refuses it.
        with pytest.raises(ValueError, match="separation"):
            with wall_deadline(5.0, code_bound_s=8.0):
                pass


class TestCheckWallDeadline:
    def test_pre_measured_duration(self):
        check_wall_deadline(0.1, 5.0, code_bound_s=60.0)
        with pytest.raises(AssertionError, match="served"):
            check_wall_deadline(30.0, 5.0, code_bound_s=60.0)
        with pytest.raises(ValueError, match="separation"):
            check_wall_deadline(0.1, 5.0, code_bound_s=6.0)

    def test_infinite_code_bound_for_hang_regressions(self):
        # "The regression never returns" — code_bound_s=inf documents
        # it and trivially satisfies the separation contract.
        check_wall_deadline(
            0.1, 10.0, code_bound_s=float("inf"), what="drain",
        )
