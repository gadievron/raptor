"""Unrun genuine-route fault controls; no stand-in issuer or admission."""
from asyncio import CancelledError
from contextlib import contextmanager
import pytest
from core.audit import original_flow_members as flow
from core.audit import original_flow_admission as admission
from core.audit import knowledge_resume_batch_attempts as batch
from core.audit import knowledge_resume_journal as journal
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit.tests.test_original_flow_native_route import original_two_member_flow
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
def test_real_flow_receipt_and_measurement_outside_delegated_metadata_gates(sdk_clients, tmp_path, monkeypatch):
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        controller = hooks.original_controller(runtime)
        depth = [0]
        entered, measures, captures = [], [], []
        original_gate = journal.OriginalJournal.metadata_gate
        @contextmanager
        def gate(self, key):
            with original_gate(self, key):
                if self is controller:
                    depth[0] += 1
                    entered.append(key)
                try:
                    yield
                finally:
                    if self is controller:
                        depth[0] -= 1
        original_measure = flow._measure_flow
        def measured(actual_runtime, issued):
            if actual_runtime is runtime:
                assert depth[0] == 0
                measures.append(issued)
            return original_measure(actual_runtime, issued)
        original_capture = batch._OriginalFlowObservation.capture_original_receipt
        def captured(self, receipt):
            if self.runtime is runtime:
                assert depth[0] == 0
                captures.append(receipt)
            return original_capture(self, receipt)
        monkeypatch.setattr(journal.OriginalJournal, 'metadata_gate', gate)
        monkeypatch.setattr(flow, '_measure_flow', measured)
        monkeypatch.setattr(batch._OriginalFlowObservation, 'capture_original_receipt', captured)
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            assert observation.work_id == issued.work_id
        assert entered and measures and len(captures) == 1 and depth[0] == 0
        assert len(bundle.state['requests']) == 3
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.slow
@pytest.mark.parametrize('primary_kind', [KeyboardInterrupt, SystemExit, CancelledError])
def test_original_aftereffect_terminal_survives_independent_cleanup_faults(sdk_clients, tmp_path, monkeypatch, primary_kind):
    _exercise_cleanup_collision(sdk_clients, tmp_path, monkeypatch,
        primary_kind('original WAL terminal'), OSError('retention cleanup'), OSError('release cleanup'))


@pytest.mark.slow
@pytest.mark.parametrize('cleanup_kind', [KeyboardInterrupt, SystemExit, CancelledError])
def test_first_cleanup_terminal_supersedes_ordinary_aftereffect_failure(sdk_clients, tmp_path, monkeypatch, cleanup_kind):
    _exercise_cleanup_collision(sdk_clients, tmp_path, monkeypatch,
        OSError('original lost WAL acknowledgement'), cleanup_kind('first cleanup terminal'),
        SystemExit('later release terminal'))


def _exercise_cleanup_collision(sdk_clients, tmp_path, monkeypatch, primary, retention_error, release_error):
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        controller = hooks.original_controller(runtime)
        keys = tuple(owner.occurrence for owner in owners)
        before = {key: runtime._calls[key] for key in keys}
        store = bundle.client._attempt_reservation_store
        paid = store.known_spend_usd
        events, durable = [], []
        append_original = journal.OriginalJournal._append
        retain_original, release_original = admission._retain_unknown, admission._release
        def appended(self, kind, body, deadline):
            receipt = append_original(self, kind, body, deadline)
            if self is controller and kind == 'consumption_reserved' and body['work_id'].startswith('flow:'):
                durable.append(receipt)
                raise primary
            return receipt
        def retained(actual_runtime, actual_controller, actual_keys, actual_before):
            retain_original(actual_runtime, actual_controller, actual_keys, actual_before)
            if actual_runtime is runtime:
                events.append('retain')
                raise retention_error
        def released(actual_runtime, ticket):
            release_original(actual_runtime, ticket)
            if actual_runtime is runtime:
                events.append('release')
                assert not admission._owns(actual_runtime, ticket)
                raise release_error
        monkeypatch.setattr(journal.OriginalJournal, '_append', appended)
        monkeypatch.setattr(admission, '_retain_unknown', retained)
        monkeypatch.setattr(admission, '_release', released)
        expected = primary if not isinstance(primary, Exception) else retention_error
        with pytest.raises(type(expected)) as caught:
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
                flow.dispatch_original_flow(issued)
        assert caught.value is expected
        if expected is not primary:
            assert caught.value.__cause__ is primary
        assert events == ['retain', 'release']
        assert len(durable) == 1
        assert len(bundle.state['requests']) == 2 and len(quotes) == 2
        assert store.pending() == [] and store.known_spend_usd == paid
        assert all(runtime._calls[key] >= before[key] + 1 for key in keys)
        assert all(controller.state.floor(key)['calls'] >= before[key] + 1 for key in keys)
        assert all(key in runtime._unknown_calls for key in keys)
