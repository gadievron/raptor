"""A different genuine submitted Future must poison, never authorize, work."""
import sys
import threading
from concurrent.futures import wait

import pytest
from core.audit import orchestrator as orchestrator
from core.audit import original_panel_handoff as panel
from core.audit import ordinary_primary_publication as g
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_original_same_model_panel_sdk import MODEL, select_before_factory
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor
from core.coverage import journal
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
def test_original_dispatcher_refuses_other_real_future_without_publication(sdk_clients, tmp_path):
    assert sys.getprofile() is None and threading.getprofile() is None
    slots, originals, faults, poisoned, errors = {}, {}, [], [], []
    bind_code = panel.bind_original_panel_future.__code__
    current_code = panel.original_panel_task_current.__code__
    codes_code = panel._codes.__code__

    def observe(frame, event, value):
        if event == 'call' and frame.f_code is bind_code:
            key = frame.f_locals['key']
            actual = frame.f_locals['future']
            originals[id(key)] = actual
            slot = slots.setdefault(id(key), (threading.Event(), threading.Event()))
            if not slot[0].wait(20):
                errors.append('worker did not reach actual running-row check')
            if len(originals) == 2 and not faults:
                other = next(future for marker, future in originals.items() if marker != id(key))
                assert other is not actual
                # Python 3.14's write-through frame locals changes only this
                # original call argument. Both objects came from real submits;
                # no executor, Future, frame, private row or issuer is forged.
                before = panel._SUBMISSION_PINS[id(key)]
                assert before[2][0] is actual and before[2][5] is False
                frame.f_locals['future'] = other
                faults.append((key, actual, other, before))
        elif event == 'return' and frame.f_code is bind_code:
            key = frame.f_locals['key']
            row = panel._SUBMISSION_PINS[id(key)]
            if faults and faults[0][0] is key:
                poisoned.append(row)
            slots[id(key)][1].set()
        elif (event == 'call' and frame.f_code is codes_code
                and frame.f_back is not None and frame.f_back.f_code is current_code):
            key = frame.f_back.f_locals['key']
            slot = slots.setdefault(id(key), (threading.Event(), threading.Event()))
            if slot[0].is_set():
                return
            slot[0].set()
            if not slot[1].wait(20):
                errors.append('dispatcher did not finish actual Future binding')

    with original_native_case(sdk_clients, tmp_path, token_cap=65000,
            model_name=MODEL, include_unrelated=True,
            before_runtime_configure=select_before_factory) as (runtime, config, ctx, bundle):
        sys.setprofile(observe)
        threading.setprofile(observe)
        try:
            with g._original_ordinary_g_candidate(config, runtime):
                with pytest.raises(KnowledgeCallRefused, match='ordinary_G_required_processing_ticket_unavailable') as caught:
                    invoke_actual_processor(runtime, config, bundle)
        finally:
            threading.setprofile(None)
            sys.setprofile(None)
        # The public invocation and candidate scope have both unwound. Drain
        # only the two actual submitted tasks outside semantic locks before
        # examining settlement; Future completion grants no publication.
        done, pending = wait(tuple(originals.values()), timeout=120)
        assert len(done) == 2 and not pending
        assert type(caught.value) is KnowledgeCallRefused
        assert caught.value.reason == 'ordinary_G_required_processing_ticket_unavailable'
        assert not errors and len(originals) == 2 and len(faults) == len(poisoned) == 1
        key, actual, other, before = faults[0]
        row = poisoned[0]
        assert row[0] is key and row[2][0] is actual and row[2][0] is not other
        assert row[2][5] is True and row[1] is before[1]
        assert all(row[2][i] is before[2][i] for i in (0, 1, 2, 3, 4, 6, 7))
        tb = BaseException.__traceback__.__get__(caught.value)
        result = None
        while tb is not None:
            if tb.tb_frame.f_code is invoke_actual_processor.__code__:
                result = tb.tb_frame.f_locals['result']
                break
            tb = tb.tb_next
        assert result is not None and result.outcomes == []
        assert result.reviewed == result.clean == result.errors == 0
        assert journal.require_complete_entries(config.out_dir) == []
        # The first genuine worker may already have reached its wire seam.
        # The poisoned second worker must never make that extra call. Every
        # actual call must settle; neither unused nor charged work may leak.
        assert len(bundle.state['requests']) in (0, 1)
        store = bundle.client._attempt_reservation_store
        reported = store.reported()
        actual_calls = [row for row in reported if row.get('outcome_event') == 'call']
        assert len(actual_calls) == len(bundle.state['requests'])
        assert all(row['tokens_in'] == row['tokens_out'] == 3 and row['tokens_total'] == 6 for row in actual_calls)
        assert not store.pending() and bundle.client.pending_usage_reservations == []
        assert bundle.client._prepared_resource_reservations == {}
        assert bundle.client.config.max_tokens_per_scan == 65000
        assert bundle.client.config.max_calls_per_scan == 8
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.reported_spend_usd == pytest.approx(sum(row['cost_usd'] for row in reported))
        runtime.close('genuine wrong-Future refusal complete')
        assert not runtime._active_units and not runtime._issued_unit_leases
