"""Check CPU budgets during work and idle waits."""

from __future__ import annotations

import time

import pytest

from core.testing.wallclock import cpu_budget


class TestCpuBudget:
    def test_cheap_block_passes(self):
        with cpu_budget(5.0) as sw:
            sum(range(1000))
        assert sw.cpu_s < 5.0
        assert sw.wall_s >= 0.0

    def test_cpu_burn_past_budget_fails(self):
        # Busy-loop until the process has demonstrably burned more
        # CPU than the budget — deterministic in CPU terms.
        with pytest.raises(AssertionError, match="burned"):
            with cpu_budget(0.05, what="busy loop"):
                cpu0 = time.process_time()
                while time.process_time() - cpu0 < 0.15:
                    pass

    def test_idle_wait_does_not_charge_the_budget(self):
        # process_time counts every thread. Isolate the idle control from
        # serving threads left running by other tests in a shuffled worker.
        import subprocess
        import sys
        result = subprocess.run(
            [sys.executable, "-c", """
import time
from pytest import MonkeyPatch
from core.testing.module_bindings import patch_module_attribute
import core.testing.wallclock as consumer
# Preserve the original 2.5x sleep/budget separation.
with consumer.cpu_budget(0.04) as sw:
    time.sleep(0.1)
assert sw.wall_s >= 0.09, sw.wall_s
shared_cpu_clock = time.process_time
with MonkeyPatch.context() as scope:
    patch_module_attribute(scope, consumer, "time", "process_time", time.perf_counter)
    # A wall-clock substitution must charge the same idle wait and fail.
    try:
        with consumer.cpu_budget(0.04):
            time.sleep(0.1)
    except AssertionError as error:
        assert "burned" in str(error), str(error)
    else:
        raise AssertionError("wall-clock CPU measurement passed")
    assert time.process_time is shared_cpu_clock
assert consumer.time is time
"""],
            capture_output=True, text=True, timeout=15,
        )
        assert result.returncode == 0, result.stdout + result.stderr
