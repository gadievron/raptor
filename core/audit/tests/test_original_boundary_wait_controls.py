"""UNRUN synthetic controls for the actual test helper, not task authority."""
from threading import Event, Thread

import pytest
from core.audit.tests.test_original_panel_task_lifetimes import _wait_for_original_boundary


def test_delayed_background_boundary_after_successful_outer_return():
    entered_wait = Event()
    stop = Event()
    outer_done = Event()
    producer_observations = []

    class Boundary(Event):
        def wait(self, timeout=None):
            entered_wait.set()
            return super().wait(timeout)

    boundary = Boundary()
    actor_results = [('successful-outer-return',)]
    outer_done.set()

    def producer():
        if not entered_wait.wait(5):
            producer_observations.append('helper wait entry missing')
            return
        if not stop.is_set():
            producer_observations.append('helper wait entered')
            boundary.set()

    worker = Thread(target=producer, name='owned-boundary-after-outer-return')
    worker.start()
    try:
        assert outer_done.is_set() and worker.is_alive()
        assert _wait_for_original_boundary(boundary, 2,
            actor_results=actor_results, observer_errors=[])
        assert entered_wait.is_set()
        assert producer_observations == ['helper wait entered']
    finally:
        stop.set()
        entered_wait.set()
        worker.join(2)
        assert not worker.is_alive()


def test_explicit_actor_failure_fails_without_wait_and_preserves_cause():
    class Boundary(Event):
        def wait(self, timeout=None):
            raise AssertionError('captured actor failure must not enter timed wait')

    failure = ValueError('owned original actor failure')
    with pytest.raises(AssertionError, match='original actor failed') as caught:
        _wait_for_original_boundary(Boundary(), 120,
            actor_results=[failure], observer_errors=[])
    assert caught.value.__cause__ is failure


def test_explicit_observer_failure_fails_without_wait():
    class Boundary(Event):
        def wait(self, timeout=None):
            raise AssertionError('captured observer failure must not enter timed wait')

    with pytest.raises(AssertionError, match='original observer failed'):
        _wait_for_original_boundary(Boundary(), 120,
            actor_results=[], observer_errors=[('ValueError', 'owned observer error')])


def test_published_boundary_wins_over_concurrent_recorded_failure():
    boundary = Event()
    boundary.set()
    assert _wait_for_original_boundary(boundary, 120,
        actor_results=[ValueError('owned concurrent failure')], observer_errors=['owned observer error'])


def test_successful_outer_return_without_boundary_keeps_deadline_false():
    assert _wait_for_original_boundary(Event(), 0,
        actor_results=[('successful-outer-return',)], observer_errors=[]) is False
