"""Controls for phase observation around the genuine audit runner."""

from asyncio import CancelledError
from threading import Event, Thread

import pytest

from core.audit.tests.test_budget_terminal import _wait_for_audit_boundary
from core.llm.client import LLMBudgetExceededError


@pytest.mark.parametrize("error_type", [LLMBudgetExceededError, KeyboardInterrupt, CancelledError])
@pytest.mark.parametrize("published", [False, True])
def test_captured_runner_failure_preserves_identity(error_type, published):
    class Boundary(Event):
        def wait(self, timeout=None):
            raise AssertionError("captured failure must not enter a phase wait")

    boundary = Boundary()
    if published:
        boundary.set()
    failure = error_type("owned runner failure")
    with pytest.raises(error_type) as caught:
        _wait_for_audit_boundary(boundary, 90, [failure], "phase timed out")
    assert caught.value is failure


def test_failure_captured_after_wait_entry_preserves_identity():
    entered_wait = Event()
    errors = []
    failure = KeyboardInterrupt("owned runner failure after observer entry")

    class Boundary(Event):
        def wait(self, timeout=None):
            entered_wait.set()
            return super().wait(timeout)

    boundary = Boundary()

    def producer():
        if entered_wait.wait(2):
            errors.append(failure)

    worker = Thread(target=producer, name="owned-audit-observer-error")
    worker.start()
    try:
        with pytest.raises(KeyboardInterrupt) as caught:
            _wait_for_audit_boundary(boundary, 2, errors, "phase timed out")
        assert caught.value is failure
    finally:
        entered_wait.set()
        worker.join(2)
        assert not worker.is_alive()


def test_phase_publication_without_runner_failure_is_observed():
    boundary = Event()
    boundary.set()
    assert _wait_for_audit_boundary(boundary, 0, [], "phase timed out")


def test_absent_phase_without_failure_keeps_timeout():
    with pytest.raises(AssertionError, match="owned phase timed out"):
        _wait_for_audit_boundary(Event(), 0, [], "owned phase timed out")
