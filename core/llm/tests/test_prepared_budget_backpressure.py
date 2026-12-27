"""Prepared calls wait for temporary capacity without ending the run."""

from threading import Condition, Event, RLock, Thread
from types import SimpleNamespace

import pytest

from core.llm.budget_errors import LLMBudgetExceededError
from core.llm.client import LLMClient


def _client(*, spent: float = 5.74, pending: float = 10.35, active: float = 34.5):
    client = LLMClient.__new__(LLMClient)
    client.config = SimpleNamespace(
        enable_cost_tracking=True,
        max_cost_per_scan=70.0,
        max_seconds_per_scan=None,
        max_tokens_per_scan=None,
    )
    client._stats_lock = RLock()
    client._prepared_budget_capacity = Condition(client._stats_lock)
    client._prepared_admission_enabled = True
    client._attempt_recovery_gap = None
    client._budget_reserve = 21.0
    client._run_start = None
    client._bound_run_deadline = None
    client.total_cost = spent
    client.providers = {}
    client._pending_usage_reservations = (
        {"unknown": {"reservation_usd": pending}} if pending else {}
    )
    client._prepared_resource_reservations = (
        {"active": {"usd": active, "tokens": 10, "tracking": True}} if active else {}
    )
    return client


def test_prepared_capacity_waits_for_active_attempt_to_settle():
    client = _client()
    quote = SimpleNamespace(reservation_usd=1.5, reservation_tokens=10)
    assert client._effective_spent_locked() > client._effective_cap_locked()
    assert not client.is_budget_exhausted()
    assert client._check_budget(0.0)

    entered = Event()
    finished = Event()
    errors = []
    hold = {}

    def admit():
        entered.set()
        try:
            client._acquire_prepared_budget(quote, {"attempt_id": "next"}, hold)
        except Exception as exc:
            errors.append(exc)
        finally:
            finished.set()

    worker = Thread(target=admit)
    worker.start()
    assert entered.wait(1)
    assert not finished.wait(0.05)

    client._release_prepared_active({"identity": {"attempt_id": "active"}})
    assert finished.wait(2)
    worker.join()
    assert not errors
    assert hold["active"] is True
    assert "next" in client._prepared_resource_reservations


def test_prepared_capacity_still_stops_when_settled_spend_exceeds_cap():
    client = _client(spent=49.0, pending=0.0, active=0.0)
    quote = SimpleNamespace(reservation_usd=1.5, reservation_tokens=10)
    assert client.is_budget_exhausted()
    with pytest.raises(LLMBudgetExceededError):
        client._acquire_prepared_budget(quote, {"attempt_id": "next"}, {})
