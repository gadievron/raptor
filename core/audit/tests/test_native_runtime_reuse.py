"""SOURCE ONLY: genuine original factory/SDKMock/owner registry reuse.

Requires the current-bc63 A producer +explicit CORE policy/source assembly.
Does not seed counters, manufacture a Scope, run native models or prove CLI.
"""
from contextlib import contextmanager
import time
import sys
import pytest
from core.audit import orchestrator as orch
from core.audit import knowledge_runtime
from core.audit import knowledge_resume_normal as normal
from core.audit import knowledge_resume_journal as journal
from core.audit.run_lock import acquire_run_lock
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@contextmanager
def actual_native(sdk_clients, tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    out = tmp_path / "run"
    bundle = sdk_clients(run_dir=out, max_calls=4)
    save_json(out / "audit-run-config.json", {"target_path": str(target.resolve())})
    config = orch.OrchestratorConfig(target_path=target, out_dir=out)
    config.out_dir = out
    config.llm_budget_client = bundle.client
    config._knowledge_checkpoint_requirement = "required"
    config._knowledge_checkpoint_policy = "bc63-core-v1"
    config.study_job_call_limit = 3
    handle = acquire_run_lock(out, "owned-test-native-reuse")
    assert handle is not None and handle.held
    runtime = None
    try:
        runtime = normal.initialize_original_normal_runtime(
            config, deadline_monotonic=orch._checkpoint_metadata_deadline(config))
        assert type(runtime) is knowledge_runtime.AuditKnowledgeRuntime
        yield config, runtime, bundle
    finally:
        try:
            if runtime is not None:
                runtime.close("owned-test-finished")
        finally:
            handle.release()


def test_after_inventory_reuses_actual_factory_owner_queue_and_journal(sdk_clients, monkeypatch, tmp_path):
    created = []
    # Observe the actual constructor without replacing its sealed definition.
    original_code=knowledge_runtime.AuditKnowledgeRuntime.__init__.__code__
    previous=sys.getprofile()
    def observe(frame,event,value):
        if previous is not None:previous(frame,event,value)
        if event=='return' and frame.f_code is original_code:
            created.append(frame.f_locals['self'])
    try:
        sys.setprofile(observe)
        with actual_native(sdk_clients, tmp_path) as (config, runtime, bundle):
            queue = runtime.study_queue
            with journal._REGISTRY_LOCK:
                controller = journal._CONTROLLERS[runtime]
            before = (dict(runtime._calls), dict(runtime._resumed_round_floors), runtime._study_jobs.snapshot())
            selected = orch._knowledge_runtime_for_run(config, {}, start_time=time.monotonic())
            assert selected is runtime and selected.study_queue is queue
            assert created == [runtime]
            with journal._REGISTRY_LOCK:
                assert journal._CONTROLLERS[runtime] is controller
            assert before == (dict(runtime._calls), dict(runtime._resumed_round_floors), runtime._study_jobs.snapshot())
            assert bundle.state["requests"] == []
            assert bundle.client._attempt_reservation_store.pending() == []

    finally:
        sys.setprofile(previous)


def test_actual_native_review_uses_selected_original_primary_wrapper(sdk_clients, monkeypatch, tmp_path):
    with actual_native(sdk_clients, tmp_path) as (config, runtime, bundle):
        actual = runtime.wrap_primary_source_review
        selected = []
        def wrapper(review):
            value = actual(review)
            selected.append((review, value))
            return value
        monkeypatch.setattr(runtime, "wrap_primary_source_review", wrapper)
        def review(*args):
            pytest.fail("this wrapper-selection control does not invoke model/review")
        result = orch._knowledge_review_for_run(config, runtime, review)
        assert len(selected) == 1 and selected[0] == (review, result)
        assert result is not review and bundle.state["requests"] == []


def test_required_missing_runtime_never_enters_legacy_constructor(monkeypatch, tmp_path):
    config = orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / "run")
    config._knowledge_checkpoint_requirement = "required"
    monkeypatch.setattr(knowledge_runtime.AuditKnowledgeRuntime, "__init__",
                        lambda *a, **k: pytest.fail("missing native owner silently replaced"))
    with pytest.raises(ValueError):
        orch._knowledge_runtime_for_run(config, {}, start_time=time.monotonic())
    with pytest.raises(ValueError):
        orch._knowledge_review_for_run(config, None, lambda *_: pytest.fail("review invoked"))


def test_visible_limits_are_negative_fixed_metadata_not_raw_config_claims(tmp_path):
    config = orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / "run")
    config._knowledge_checkpoint_unavailable = "arbitrary text must not be echoed"
    config._knowledge_checkpoint_policy = "bc63-core-v1"
    values = orch._checkpoint_processing_limitations(config)
    assert len(values) == 2
    assert "caller-managed" in values[0] and "unsupported" in values[1]
    assert all("arbitrary text" not in value for value in values)
