"""SOURCE controls: real original constructor/factory and actual SDKMock store.

No provider request is issued; original current-context failure is injected
AFTER the genuine Runtime constructor. No synthetic owner/Scope/registry row.
Execution requires the reviewed current-bc63 genuine Runtime constructor bridge.
"""
import time
import pytest
from core.audit import orchestrator
from core.audit import knowledge_runtime
from core.audit import knowledge_resume_normal as normal
from core.llm.budget_errors import LLMBudgetExceededError
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


class BudgetSubclass(LLMBudgetExceededError):
    pass


@pytest.mark.parametrize("kind", ["budget", "budget_subclass", "cancel", "cleanup_cancel", "ordinary"])
def test_actual_factory_context_fault_and_real_close_fault_identity(sdk_clients, monkeypatch, tmp_path, kind):
    primary = {"budget": LLMBudgetExceededError("actual bootstrap cap"),
               "budget_subclass": BudgetSubclass("actual bootstrap cap subclass"),
               "cancel": KeyboardInterrupt("actual bootstrap cancel"),
               "cleanup_cancel": OSError("actual context failure"),
               "ordinary": ValueError("actual context failure")}[kind]
    cleanup = KeyboardInterrupt("actual close cancel") if kind == "cleanup_cancel" else OSError("actual close fault")
    expected = cleanup if kind == "cleanup_cancel" else primary
    target = tmp_path / "target"
    target.mkdir()
    bundle = sdk_clients(run_dir=tmp_path / "run", max_calls=4)
    config = orchestrator.OrchestratorConfig(target_path=target, out_dir=tmp_path / "run")
    config.out_dir = tmp_path / "run"
    config.llm_budget_client = bundle.client
    config._knowledge_checkpoint_requirement = "required"
    config.run_deadline_monotonic = time.monotonic() + 30
    created = []
    close_attempts = []
    actual_init = knowledge_runtime.AuditKnowledgeRuntime.__init__
    actual_close = knowledge_runtime.AuditKnowledgeRuntime.close
    def construct(self, *args, **kwargs):
        actual_init(self, *args, **kwargs)
        created.append(self)
    def close(self, reason):
        close_attempts.append((self, reason))
        try:
            actual_close(self, reason)
        finally:
            # Inject the selected terminal fault even if genuine retirement
            # itself fails; otherwise this fixture never exercises its oracle.
            raise cleanup
    def context(runtime, config, **kwargs):
        assert created == [runtime]
        raise primary
    monkeypatch.setattr(knowledge_runtime.AuditKnowledgeRuntime, "__init__", construct)
    monkeypatch.setattr(knowledge_runtime.AuditKnowledgeRuntime, "close", close)
    monkeypatch.setattr(normal, "current_normal_checkpoint_context", context)
    with pytest.raises(type(expected)) as seen:
        normal.initialize_original_normal_runtime(config, deadline_monotonic=config.run_deadline_monotonic)
    assert seen.value is expected
    assert len(created) == 1 and created[0]._closed
    assert close_attempts == [(created[0], "resume_bootstrap_failed")]
    assert normal.original_normal_runtime(config) is None
    assert bundle.state["requests"] == []
    assert bundle.client._attempt_reservation_store.pending() == []
