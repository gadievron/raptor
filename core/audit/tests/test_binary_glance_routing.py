"""Routing controls only; native authority remains in the original review path."""
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from core.audit import executor
from core.audit.task_graph import TaskGraph
from core.audit.tests.test_executor import _FakeResult, _mock_review_fn
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.audit import orchestrator


@pytest.mark.parametrize("workers", [1, 2])
@pytest.mark.parametrize("identity", [
    {"file": "binary:owned-audit"},
    {"file": "owned-audit", "address": 4096},
    {"file": "owned-audit", "is_binary": True},
])
def test_binary_glance_uses_original_per_unit_route(monkeypatch, workers, identity):
    gap = {"file": "owned-audit", "name": "owned_audit_value", "line_start": 1,
           "priority_score": 0.5, **identity}
    graph = TaskGraph.from_workqueue([gap], [])
    task = graph.serial_order()[0]
    shared = SimpleNamespace(triage_results={task.key: SimpleNamespace(
        bucket=SimpleNamespace(value="glance"))})
    ordinary = []
    def review(gap, *args, **kwargs):
        ordinary.append(gap)
        return _mock_review_fn(gap, *args, **kwargs)
    def forbidden_batch(*args, **kwargs):
        raise AssertionError("binary context reached source batch issuer")
    monkeypatch.setattr(executor, "_get_batch_review_fn", lambda *a: object())
    monkeypatch.setattr(executor, "_process_glance_batch", forbidden_batch)
    # Eligibility is for the source batch, not merely the triage label.
    # Prefix-only binary entries are rejected even by the coarse batch gate;
    # address/explicit binary entries are excluded by the source gate below.
    if identity.get("file", "").startswith("binary:"):
        assert not executor._is_glance(task, shared)
    assert not executor._is_source_glance(task, shared)
    with isolated_audit_shutdown(orchestrator):
        stats = executor.run_executor_sync(graph, object(), shared, MagicMock(),
            _FakeResult(), executor.ExecutorConfig(max_workers=workers),
            review_one_fn=review)
    assert ordinary == [gap]
    assert stats.completed == stats.dispatched == 1


def test_source_glance_eligibility_unchanged():
    task = SimpleNamespace(key="a.py:f:1", gap={"file": "a.py", "name": "f"})
    shared = SimpleNamespace(triage_results={task.key: SimpleNamespace(
        bucket=SimpleNamespace(value="glance"))})
    assert executor._is_glance(task, shared)
    assert executor._is_source_glance(task, shared)
    shared.triage_results[task.key].bucket.value = "investigate"
    assert not executor._is_source_glance(task, shared)


@pytest.mark.parametrize("workers", [1, 2])
def test_source_glance_still_uses_batch_route(monkeypatch, workers):
    gap = {"file": "a.py", "name": "f", "line_start": 1, "priority_score": 0.5}
    graph = TaskGraph.from_workqueue([gap], [])
    task = graph.serial_order()[0]
    shared = SimpleNamespace(triage_results={task.key: SimpleNamespace(
        bucket=SimpleNamespace(value="glance"))})
    batches = []
    def batch(tasks, *args, **kwargs):
        batches.append([t.gap for t in tasks])
    def forbidden_ordinary(*args, **kwargs):
        raise AssertionError("source glance bypassed batch route")
    monkeypatch.setattr(executor, "_get_batch_review_fn", lambda *a: object())
    monkeypatch.setattr(executor, "_process_glance_batch", batch)
    with isolated_audit_shutdown(orchestrator):
        stats = executor.run_executor_sync(graph, object(), shared, MagicMock(),
            _FakeResult(), executor.ExecutorConfig(max_workers=workers),
            review_one_fn=forbidden_ordinary)
    assert batches == [[gap]]
    assert stats.completed == stats.dispatched == 1


@pytest.mark.parametrize("workers", [1, 2])
def test_malformed_file_stays_per_task_error_and_sibling_runs(monkeypatch, workers):
    malformed = {"file": 123, "name": "bad", "line_start": 1,
                 "priority_score": 0.9}
    sibling = {"file": "a.py", "name": "next", "line_start": 1,
               "priority_score": 0.5, "force_review": True}
    graph = TaskGraph.from_workqueue([malformed, sibling], [])
    shared = SimpleNamespace(triage_results={t.key: SimpleNamespace(
        bucket=SimpleNamespace(value="glance")) for t in graph.serial_order()})
    calls = []
    def review(gap, *args, **kwargs):
        calls.append(gap["name"])
        if gap["name"] == "bad":
            raise ValueError("malformed checklist file")
        return _mock_review_fn(gap, *args, **kwargs)
    def forbidden_batch(*args, **kwargs):
        raise AssertionError("malformed binary/source identity entered batch")
    monkeypatch.setattr(executor, "_get_batch_review_fn", lambda *a: object())
    monkeypatch.setattr(executor, "_process_glance_batch", forbidden_batch)
    result = _FakeResult()
    with isolated_audit_shutdown(orchestrator):
        stats = executor.run_executor_sync(graph, object(), shared, MagicMock(),
            result, executor.ExecutorConfig(max_workers=workers), review_one_fn=review)
    assert sorted(calls) == ["bad", "next"]
    assert stats.completed == 2
    assert stats.failed == 1
    assert not stats.budget_stopped
    assert result.errors == 1
    assert {o.function for o in result.outcomes if o.status == "error"} == {"bad"}
