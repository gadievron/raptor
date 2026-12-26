"""Exercise the real dispatcher/worker Future binding interleaving."""
import sys
import threading

import pytest

from core.audit import orchestrator as orchestrator
from core.audit import original_panel_handoff as panel
from core.audit import ordinary_primary_publication as g
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_original_same_model_panel_sdk import MODEL, select_before_factory
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
def test_worker_row_survives_identical_dispatcher_future_binding(sdk_clients, tmp_path):
    # Hold the original dispatcher until its original worker has read the row.
    # Then publish the real submitted Future before the worker's final check.
    assert sys.getprofile() is None and threading.getprofile() is None
    slots = {}
    errors = []
    observations = []
    bind_code = panel.bind_original_panel_future.__code__
    current_code = panel.original_panel_task_current.__code__
    codes_code = panel._codes.__code__

    def observe(frame, event, value):
        if event == 'call' and frame.f_code is bind_code:
            key = frame.f_locals['key']
            slot = slots.setdefault(id(key), (threading.Event(), threading.Event(), []))
            if not slot[0].wait(20):
                errors.append('worker did not reach running-row check')
        elif event == 'return' and frame.f_code is bind_code:
            key = frame.f_locals['key']
            slot = slots[id(key)]
            slot[2].append(panel._SUBMISSION_PINS[id(key)])
            slot[1].set()
        elif (event == 'call' and frame.f_code is codes_code
                and frame.f_back is not None and frame.f_back.f_code is current_code):
            caller = frame.f_back
            key = caller.f_locals['key']
            row = caller.f_locals['row']
            slot = slots.setdefault(id(key), (threading.Event(), threading.Event(), []))
            # _codes is consulted for several frames in one stack scan.
            # Force and record the interleaving once for each real task.
            if slot[0].is_set():
                return
            slot[0].set()
            if not slot[1].wait(20):
                errors.append('dispatcher did not bind actual Future')
            observations.append((row, slot[2][0] if slot[2] else None))

    with original_native_case(sdk_clients, tmp_path, token_cap=65000,
            model_name=MODEL, include_unrelated=True,
            before_runtime_configure=select_before_factory) as (runtime, config, ctx, bundle):
        sys.setprofile(observe)
        threading.setprofile(observe)
        try:
            with g._original_ordinary_g_candidate(config, runtime):
                outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle)
                assert outcome.status == 'clean'
                assert result.errors == 0 and result.clean == 1
                assert g.require_original_completion_or_publication(outcome) is not None
                assert len(receipts) == 2
                assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
        finally:
            threading.setprofile(None)
            sys.setprofile(None)
        assert not errors
        assert len(observations) == 2
        assert all(before is after for before, after in observations)
        assert len(bundle.state['requests']) == 2
        assert bundle.client.pending_usage_reservations == []
        assert bundle.client._prepared_resource_reservations == {}
        runtime.close('actual Future row race complete')
