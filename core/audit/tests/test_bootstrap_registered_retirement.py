"""SOURCE ONLY: real factory/MAC/controller registered before failure.

Requires selected actual A Runtime +explicit reviewed bc63-core policy assembly.
No controller/Scope/lease/owner is manually inserted. This is not CLI/all3 proof.
"""
import time
import pytest
from core.audit import orchestrator
from core.audit import knowledge_runtime
from core.audit import knowledge_resume_normal as normal
from core.audit import knowledge_resume_journal as journal
from core.audit import knowledge_resume_work_observations as observations
from core.audit.run_lock import acquire_run_lock
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.parametrize("terminal", [ValueError("after real journal bind"), KeyboardInterrupt("after real journal bind")])
def test_failed_factory_after_actual_journal_registration_retires_own_controller(
        sdk_clients, monkeypatch, tmp_path, terminal):
    target = tmp_path / "target"
    target.mkdir()
    out = tmp_path / "run"
    bundle = sdk_clients(run_dir=out, max_calls=4)
    save_json(out / "audit-run-config.json", {"target_path": str(target.resolve())})
    config = orchestrator.OrchestratorConfig(target_path=target, out_dir=out)
    config.out_dir = out
    config.llm_budget_client = bundle.client
    config._knowledge_checkpoint_requirement = "required"
    config._knowledge_checkpoint_policy = "bc63-core-v1"
    config.run_deadline_monotonic = time.monotonic() + 30
    original = observations.unresolved_original_work
    entered = []
    def refuse_after_actual_recovery(*args, **kwargs):
        result = original(*args, **kwargs)  # Real authenticated complete trail reader.
        with journal._REGISTRY_LOCK:
            matches = [(runtime, controller) for runtime, controller in journal._CONTROLLERS.items()
                       if runtime._accounting_config is config]
        assert len(matches) == 1
        runtime, controller = matches[0]
        assert type(runtime) is knowledge_runtime.AuditKnowledgeRuntime
        assert type(controller) is journal.OriginalJournal and controller.runtime() is runtime
        with normal._LOCK:
            assert runtime not in normal._NORMAL  # The exact failed bootstrap gap.
        entered.append((runtime, controller, result))
        raise terminal
    monkeypatch.setattr(observations, "unresolved_original_work", refuse_after_actual_recovery)
    handle = acquire_run_lock(out, "owned-test-bootstrap")
    assert handle is not None and handle.held
    try:
        with pytest.raises(type(terminal)) as seen:
            normal.initialize_original_normal_runtime(config, deadline_monotonic=config.run_deadline_monotonic)
        assert seen.value is terminal and len(entered) == 1
        runtime, controller, _ = entered[0]
        assert runtime._closed and controller._poisoned
        with journal._REGISTRY_LOCK:
            assert runtime not in journal._CONTROLLERS
        with normal._LOCK:
            for registry in (normal._NORMAL, normal._REGISTRATIONS, normal._SCOPED_DISPATCHES,
                             normal._SOURCE_RETURNS, normal._ANSWER_DISPATCHES,
                             normal._LIVE_DISPATCHES, normal._REVIEW_WORKS):
                assert runtime not in registry
        assert normal.original_normal_runtime(config) is None
        assert bundle.state["requests"] == []
        assert bundle.client._attempt_reservation_store.pending() == []
    finally:
        handle.release()
