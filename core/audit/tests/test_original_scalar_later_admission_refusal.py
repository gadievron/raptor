"""Actual later structured retry reaches the original three-call governor.

No model/provider/target execution: existing SDK MockTransport, original source
runtime, study, continuation and signed G are used. This is a regression
proposal for failed-later-work retention, not a new completion grant.
"""
import json
import sys

import pytest

from core.audit import orchestrator as orch
from core.audit import ordinary_primary_publication as g
from core.audit import ordinary_primary_native as native
from core.audit import ordinary_generation_transition as generation
from core.audit import primary_review_input as primary
from core.audit.primary_review_input import SourceFoundationUnavailable
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_original_scalar_continuation_G import seed_and_study, run_actual
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata  # noqa: F401
from core.audit.tests.test_native_ordinary_continuation_producer import actual_json
from core.audit.tests._targeted_frame_observer import TargetedFrameObserver
from core.coverage import journal
from core.coverage.ordinary_commit import row_admitted
from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients  # noqa: F401


@pytest.mark.slow
@pytest.mark.parametrize('fault', ['observe', 'forged-marker', 'mismatched-prior', 'wrong-config', 'joint-endpoint'])
def test_actual_scalar_retry_admission_refusal_retains_prior_DATA_for_final_resolver(
        sdk_clients, tmp_path, monkeypatch, fault):  # noqa: F811
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS', '1024')
    created = []

    def three_call_clients(**kwargs):
        assert kwargs['max_calls'] == 8
        kwargs['max_calls'] = 3
        kwargs['retries'] = 2
        bundle = sdk_clients(**kwargs)
        created.append(bundle)
        return bundle

    with original_native_case(three_call_clients, tmp_path, token_cap=100000,
                              model_name='gpt-4o-mini', study_job_call_limit=None) as (
                                  runtime, config, _ctx, bundle):
        prior, result, gap, reservation, initial_receipt = seed_and_study(
            runtime, config, bundle, monkeypatch)
        assert len(created) == 1 and len(bundle.state['requests']) == 2
        assert bundle.client.config.max_calls_per_scan == 3
        assert bundle.client.config.max_retries == 2
        committed = primary._require_completion_or_publication(prior)
        assert committed.pending.ticket.receipt is initial_receipt
        initial_row = journal.latest_entry(config.out_dir, 'unit.py:caller')
        assert initial_row is not None and row_admitted(initial_row, out_dir=config.out_dir)
        original_journal = (config.out_dir / 'review-journal.jsonl').read_bytes()
        original_body, original_status = prior.body, prior.status
        # Genuine HTTP success with invalid structured model DATA. The SDK's
        # next ORIGINAL retry must hit max_calls=3, never a fabricated error.
        bundle.state['transform'] = lambda response: actual_json(response, {})
        endpoints = (g._native_pure, g._native_physical, g._processed_pure,
                     g._processed_physical, generation.postprocessing_current,
                     native._original_primary_outcome_identity_current,
                     primary.original_published_input_identity_current)
        codes = {fn.__code__: fn.__name__ for fn in endpoints}
        trace = []
        issued_markers = []
        callbacks = []
        endpoint_patch = pytest.MonkeyPatch()
        injected = []
        restores = []
        marker_code = generation.mark_original_scalar_refusal.__code__
        reader_code = generation._original_scalar_refusal_snapshot.__code__
        returns = 0
        previous = sys.getprofile()

        def foreign(value, outcome, result, config, prior):
            raise AssertionError('foreign failed-dispatch retainer executed')

        assert foreign.__code__.co_freevars == ()
        if fault == 'joint-endpoint':
            from core.audit import original_source_continuation as scalar
            before = bundle.state['handler']

            def replace_endpoint_in_actual_wire(request):
                before(request)
                assert len(bundle.state['requests']) == 3
                endpoint_patch.setattr(scalar, 'retain_original_scalar_refusal', foreign)
                endpoint_patch.setattr(g, '_SCALAR_REFUSAL_BINDING', (
                    vars(scalar), 'retain_original_scalar_refusal', foreign,
                    foreign.__code__, None, None))
                injected.append(fault)

            bundle.state['handler'] = replace_endpoint_in_actual_wire

        def observe(frame, event, value):
            nonlocal returns
            if event == 'call' and frame.f_code is foreign.__code__:
                callbacks.append('foreign')
            if (event == 'return' and frame.f_code is marker_code and value is not None
                    and frame.f_locals.get('failed') is True):
                data = frame.f_locals['data']
                assert data['failure'] is not None and data['outcome'] is None
                issued_markers.append((frame.f_locals['generation'], value,
                                       frame.f_locals['value'], data['failure']))
            if (event == 'call' and frame.f_code is reader_code and fault not in ('observe', 'joint-endpoint')
                    and issued_markers and not injected):
                selected_generation, marker, handoff, _failure = issued_markers[0]
                if fault == 'forged-marker':
                    restores.append((selected_generation, 'refusal', marker))
                    forged = generation._new_record(
                        generation._ScopedPin, generation._record_field(marker, 'values'))
                    object.__setattr__(selected_generation, 'refusal', forged)
                elif fault == 'wrong-config':
                    restores.append((handoff, 'config', config))
                    object.__setattr__(handoff, 'config', object())
                else:
                    restores.append((handoff, 'prior', prior))
                    object.__setattr__(handoff, 'prior', committed.pending.ticket.native)
                injected.append(fault)
            if event == 'return' and frame.f_code in codes and type(value) is bool:
                returns += 1
                trace.append({'code': codes[frame.f_code], 'line': frame.f_lineno, 'value': value})
                if len(trace) > 512:
                    del trace[0]
            if previous is not None:
                previous(frame, event, value)

        original_failure = None
        frame_observer = None
        try:
            if previous is None:
                frame_observer = TargetedFrameObserver(observe, (
                    *((function.__code__, {'return'}) for function in endpoints),
                    (marker_code, {'return'}),
                    (reader_code, {'call'}),
                    (foreign.__code__, {'call'}),
                )).start()
            else:
                # Callback already chains the prior hook; retain all events.
                sys.setprofile(observe)
            with pytest.raises((LLMCallAdmissionRefused, LLMBudgetExceededError)) as refusal:
                run_actual(runtime, config, bundle, result, reservation)
            original_failure = refusal.value
            assert len(bundle.state['requests']) == 3
            paid = bundle.client._attempt_reservation_store.reported()
            assert len(paid) == 3 and bundle.client._attempt_reservation_store.pending() == []
            assert bundle.client.pending_usage_reservations == []
            assert bundle.client.reported_spend_usd == pytest.approx(sum(row['cost_usd'] for row in paid))
            assert (config.out_dir / 'review-journal.jsonl').read_bytes() == original_journal
            assert any(item is prior for item in result.outcomes) and prior.body == original_body and prior.status == original_status
            # The original owner has retired; historical retention MUST NOT
            # be represented as a fresh completion or publication.
            with pytest.raises(SourceFoundationUnavailable):
                primary._require_completion_or_publication(prior)
            # Run the actual original final consumer. A valid retained DATA
            # route must keep its prior identity and avoid the stale-G path.
            if fault == 'joint-endpoint':
                assert issued_markers == [] and injected == [fault] and callbacks == []
            else:
                assert len(issued_markers) == 1
                assert issued_markers[0][3] is original_failure
            if fault in ('observe', 'joint-endpoint'):
                # With no issued refusal marker the final resolver can leave
                # historical model-clean DATA unchanged. It neither blesses
                # the foreign retainer nor creates a current native result.
                orch._resolve_gate_demoted(result, config, None, config.inventory,
                                           available_tools={})
                assert injected == ([] if fault == 'observe' else [fault])
                if fault == 'joint-endpoint':
                    assert callbacks == [] and issued_markers == []
                    from core.audit.verdict_reuse import outcome_from_entry
                    with pytest.raises(ValueError, match='ordinary_G_zero_cost_reuse_and_reemission_unsupported'):
                        outcome_from_entry(initial_row)
            else:
                with pytest.raises((ValueError, SourceFoundationUnavailable)):
                    orch._resolve_gate_demoted(result, config, None, config.inventory,
                                               available_tools={})
                assert injected == [fault]
            assert any(item is prior for item in result.outcomes)
            assert prior.body == original_body and prior.status == original_status
            with pytest.raises(SourceFoundationUnavailable):
                primary._require_completion_or_publication(prior)
            assert (config.out_dir / 'review-journal.jsonl').read_bytes() == original_journal
        finally:
            if frame_observer is None:
                sys.setprofile(previous)
            else:
                frame_observer.close()
            assert sys.getprofile() is previous
            endpoint_patch.undo()
            assert callbacks == []
            for value, name, original in reversed(restores):
                object.__setattr__(value, name, original)
            (tmp_path / 'original-scalar-later-refusal-returns.json').write_text(json.dumps({
                'rows': trace, 'total_boolean_returns': returns, 'truncated': returns > 512,
                'original_failure_class': type(original_failure).__name__ if original_failure is not None else None}))
