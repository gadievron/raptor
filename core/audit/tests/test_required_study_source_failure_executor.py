"""The actual serial/async executor preserves required study-source failure."""

import threading

import pytest

from core.audit import executor, orchestrator
from core.audit.original_study_failure_data import _RequiredStudySourceFailure
from core.audit.primary_review_input import SourceFoundationUnavailable
from core.audit.shared_state import SharedState
from core.audit.task_graph import TaskGraph
from core.audit.tests.test_executor_floor import _owned_loop
from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused


@pytest.mark.fresh_process  # Leaves key records only it could retire.
@pytest.mark.parametrize("workers", [1, 2], ids=["serial", "async"])
@pytest.mark.parametrize("error_type", [
    _RequiredStudySourceFailure,
    SourceFoundationUnavailable,
    RuntimeError,
    LLMCallAdmissionRefused,
    LLMBudgetExceededError,
    KeyboardInterrupt,
])
def test_original_executor_preserves_scoped_failure_policy(tmp_path, monkeypatch, workers, error_type):
    error = error_type("owned original executor failure")
    gap = {"file": "owned.py", "name": "only", "line_start": 1, "review_tier": "full"}
    graph = TaskGraph.from_workqueue([gap], [])
    config = orchestrator.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / "out")
    result = orchestrator.OrchestratorResult()
    calls = []

    def fail_review(*args, **kwargs):
        calls.append(threading.get_ident())
        raise error

    def forbidden_model(*args, **kwargs):
        pytest.fail("executor error control must never invoke a model")

    if error_type in (LLMBudgetExceededError, KeyboardInterrupt):
        def forbidden_source_classifier(*args, **kwargs):
            pytest.fail("the original governor/cancellation must take priority")
        monkeypatch.setattr(executor, "_is_required_study_source_failure", forbidden_source_classifier)

    with _owned_loop(monkeypatch):
        def run():
            return executor.run_executor_sync(
                graph, forbidden_model, SharedState(), config, result,
                executor.ExecutorConfig(max_workers=workers),
                review_one_fn=fail_review, on_idle=lambda: 0.05,
            )

        if error_type in (_RequiredStudySourceFailure, KeyboardInterrupt):
            with pytest.raises(error_type) as caught:
                run()
            assert caught.value is error
            assert result.errors == 0
            assert result.outcomes == []
        else:
            stats = run()
            if error_type is LLMBudgetExceededError:
                assert stats.budget_stopped
                assert stats.failed == 0
                assert result.terminated_by == "llm_budget_exceeded"
            else:
                assert not stats.budget_stopped
                assert stats.failed == stats.completed == 1
                assert result.errors == 1
    assert len(calls) == 1


class _RawExecutorStop(BaseException):
    pass


@pytest.mark.parametrize("primary_type", [_RequiredStudySourceFailure, _RawExecutorStop, type(None)])
@pytest.mark.parametrize("cleanup_site", ["loop", "pool", "both"])
def test_actual_executor_cleanup_preserves_first_primary(tmp_path, monkeypatch, primary_type, cleanup_site):
    from core.audit.tests.test_executor_floor import _run

    primary = None if primary_type is type(None) else primary_type("original primary")
    loop_error, pool_error = RuntimeError("loop close"), RuntimeError("pool shutdown")
    effects = []
    original_install = executor._install_review_executor

    def install(loop, workers):
        pool = original_install(loop, workers)
        original_close, original_shutdown = loop.close, pool.shutdown

        def close():
            effects.append("loop")
            original_close()
            if cleanup_site in ("loop", "both"):
                raise loop_error

        def shutdown(*args, **kwargs):
            import sys
            direct_cleanup = sys._getframe(1).f_code is executor.run_executor_sync.__code__
            original_shutdown(*args, **kwargs)
            effects.append("pool" if direct_cleanup else "loop-pool")
            if direct_cleanup and cleanup_site in ("pool", "both"):
                raise pool_error

        monkeypatch.setattr(loop, "close", close)
        monkeypatch.setattr(pool, "shutdown", shutdown)
        return pool

    def review(gap, *args, **kwargs):
        if primary is not None:
            raise primary
        return orchestrator.ReviewOutcome(gap["file"], gap["name"], "clean", "owned control")

    monkeypatch.setattr(executor, "_install_review_executor", install)
    expected = primary if primary is not None else (pool_error if cleanup_site == "pool" else loop_error)
    with _owned_loop(monkeypatch), pytest.raises(type(expected)) as caught:
        _run(tmp_path, review)
    assert caught.value is expected
    assert effects == ["loop", "loop-pool", "pool"]


def test_completed_batch_preserves_raw_stop_over_private_source(tmp_path, monkeypatch):
    from core.audit.tests.test_executor_floor import _run

    raw, source = _RawExecutorStop("raw stop"), _RequiredStudySourceFailure("source denial")
    graph = TaskGraph.from_workqueue([
        {"file": "owned.py", "name": name, "line_start": line}
        for name, line in (("source", 1), ("raw", 2))
    ], [])
    barrier = threading.Barrier(2, timeout=3)
    calls = []

    def review(gap, *args, **kwargs):
        calls.append(gap["name"])
        barrier.wait()
        raise source if gap["name"] == "source" else raw

    with _owned_loop(monkeypatch):
        local_asyncio = executor.asyncio
        original_wait = local_asyncio.wait

        async def completed_together(tasks, **kwargs):
            # Keep genuine tasks/errors, forcing their real completion into
            # one harvested batch rather than fabricating completed rows.
            return await original_wait(tasks, return_when=local_asyncio.ALL_COMPLETED, timeout=3)

        monkeypatch.setattr(local_asyncio, "wait", completed_together)
        with pytest.raises(_RawExecutorStop) as caught:
            _run(tmp_path, review, graph=graph)
    assert caught.value is raw
    assert sorted(calls) == ["raw", "source"]


def test_required_source_reaches_owner_from_real_repass(tmp_path, monkeypatch):
    from core.audit.tests.test_executor_floor import _run

    graph = TaskGraph.from_workqueue([{"file": "owned.py", "name": "only", "line_start": 1}], [])
    task = next(iter(graph._tasks.values()))
    monkeypatch.setattr(graph, "repass_tasks", lambda: [task])
    error, calls = _RequiredStudySourceFailure("repass source"), []

    def review(gap, *args, **kwargs):
        calls.append(gap["name"])
        if len(calls) == 2:
            raise error
        return orchestrator.ReviewOutcome(gap["file"], gap["name"], "clean", "owned control")

    with _owned_loop(monkeypatch), pytest.raises(_RequiredStudySourceFailure) as caught:
        _run(tmp_path, review, graph=graph)
    assert caught.value is error and calls == ["only", "only"]


def test_required_source_reaches_owner_during_original_quiesce(tmp_path, monkeypatch):
    import time
    from types import SimpleNamespace
    from core.audit.tests.test_executor_floor import _run

    error, attempts, checkpoints = _RequiredStudySourceFailure("quiesced source"), [], []

    def attempt():
        attempts.append(True)
        return True

    quiescer = SimpleNamespace(
        drain_bound_s=3.0, drain_deadline=lambda: time.monotonic() + 3.0,
        should_attempt=attempt, run_quiesced=lambda: checkpoints.append(True),
        note_drain_timeout=lambda count: pytest.fail("owned denial failed to drain"),
    )

    def review(*args, **kwargs):
        raise error

    with _owned_loop(monkeypatch), pytest.raises(_RequiredStudySourceFailure) as caught:
        _run(tmp_path, review, quiescer=quiescer)
    assert caught.value is error and attempts and checkpoints == []
