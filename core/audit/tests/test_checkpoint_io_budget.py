"""Budget controls; no restored model, unit or run allowance."""
from types import SimpleNamespace
from time import monotonic
import pytest
from core.audit import orchestrator as orch
from core.audit.knowledge_resume_runtime_hooks import checkpoint_io_deadline
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor, closed_optional_metadata as closed_optional_metadata
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.parametrize('value', [True, False, 0, -1, float('nan'), float('inf'), 301, '30', None])
def test_invalid_checkpoint_budget_refuses_construction_and_mutation(tmp_path, value):
    with pytest.raises(ValueError, match='checkpoint_io_timeout_s'):
        orch.OrchestratorConfig(tmp_path, tmp_path / 'out', checkpoint_io_timeout_s=value)
    config = orch.OrchestratorConfig(tmp_path, tmp_path / 'out')
    config.checkpoint_io_timeout_s = value
    with pytest.raises(ValueError, match='checkpoint_io_timeout_s'):
        checkpoint_io_deadline(config=config)


def test_metadata_budget_never_extends_runtime_or_run_deadline(tmp_path, monkeypatch):
    import time
    monkeypatch.setattr(time, 'monotonic', lambda: 100.0)
    config = orch.OrchestratorConfig(tmp_path, tmp_path / 'out')
    assert config.checkpoint_io_timeout_s == 30.0
    assert checkpoint_io_deadline(config=config) == 130.0
    assert config.run_deadline_monotonic is None
    config.run_deadline_monotonic = 110.0
    assert checkpoint_io_deadline(config=config) == 110.0
    runtime = SimpleNamespace(_accounting_config=config, deadline=105.0)
    assert checkpoint_io_deadline(runtime) == 105.0
    runtime.deadline = 100.0
    with pytest.raises(ValueError, match='deadline_unavailable_or_expired'):
        checkpoint_io_deadline(runtime)
    runtime.deadline = float('nan')
    with pytest.raises(ValueError, match='resume_run_deadline_invalid'):
        checkpoint_io_deadline(runtime)


def test_actual_sdk_configured_checkpoint_window_is_finite_and_bounded(sdk_clients, tmp_path, monkeypatch):
    from core.audit import knowledge_resume_journal as journal
    from core.audit.knowledge_resume_runtime_hooks import original_controller
    with original_native_case(sdk_clients, tmp_path, token_cap=30000,
                              checkpoint_io_timeout_s=12.0) as (runtime, config, ctx, bundle):
        observed = []
        original = journal._append_anchor
        def actual_anchor(out_dir, row, deadline):
            remaining = deadline - monotonic()
            assert 0 < remaining <= 12.1
            assert deadline <= runtime.deadline and deadline <= config.run_deadline_monotonic
            observed.append(remaining)
            return original(out_dir, row, deadline)
        monkeypatch.setattr(journal, '_append_anchor', actual_anchor)
        outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle)
        assert observed and max(observed) > 5.0
        assert not original_controller(runtime)._poisoned
        from core.audit import ordinary_primary_publication as publication
        assert publication.require_original_completion_or_publication(outcome)
        assert len(bundle.state['requests']) == len(receipts) == 1
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.max_tokens_per_scan == 30000
        assert bundle.client.config.primary_model.max_tokens == 16
        assert bundle.client.config.max_calls_per_scan == 8


def test_actual_expired_run_refuses_before_another_sdk_call_or_floor(sdk_clients, tmp_path):
    from core.audit.knowledge_resume_runtime_hooks import original_controller
    from core.audit.knowledge_calls import KnowledgeCallRefused
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        invoke_actual_processor(runtime, config, bundle)
        controller = original_controller(runtime)
        before = controller.cursor.sequence
        pending = list(bundle.client._attempt_reservation_store.pending())
        runtime.deadline = config.run_deadline_monotonic = monotonic() - 1.0
        with pytest.raises((ValueError, KnowledgeCallRefused), match='deadline|expired|unavailable'):
            invoke_actual_processor(runtime, config, bundle)
        assert controller.cursor.sequence == before and not controller._poisoned
        assert len(bundle.state['requests']) == 1
        assert bundle.client._attempt_reservation_store.pending() == pending
