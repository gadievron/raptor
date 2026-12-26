"""Observe real primary-input owner checks without changing their authority."""
import sys
import threading

import pytest
from core.audit import primary_review_input as primary
from core.audit import ordinary_primary_publication as publication
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_original_same_model_panel_sdk import MODEL, select_before_factory
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients  # noqa: F401


@pytest.mark.slow
def test_original_owner_checks_do_not_hold_input_registry_lock(sdk_clients, tmp_path):
    seen = []
    owner_code = primary._original_owner_current.__code__
    scope_code = primary.primary_input_scope.__wrapped__.__code__
    dispatch_code = primary.PrimaryReviewInput.dispatch_current.__code__
    previous, previous_threads = sys.getprofile(), threading.getprofile()
    assert previous is None and previous_threads is None

    def observe(frame, event, arg):
        if event != 'call' or frame.f_code is not owner_code:
            return
        caller = frame.f_back
        while caller is not None:
            if caller.f_code is scope_code or caller.f_code is dispatch_code:
                seen.append((caller.f_code.co_name, primary._ISSUED_LOCK._is_owned()))
                break
            caller = caller.f_back

    with original_native_case(sdk_clients, tmp_path, token_cap=65000,
            model_name=MODEL, include_unrelated=True,
            before_runtime_configure=select_before_factory) as (runtime, config, ctx, bundle):
        sys.setprofile(observe)
        threading.setprofile(observe)
        try:
            with publication._original_ordinary_g_candidate(config, runtime):
                result = invoke_actual_processor(runtime, config, bundle)
                assert publication.require_original_completion_or_publication(result[0]) is not None
        finally:
            threading.setprofile(previous_threads)
            sys.setprofile(previous)
        assert result[0].status == "clean"
        assert result[1].errors == 0 and result[1].clean == 1
        assert len(result[3]) == 2
        assert len(bundle.state['requests']) == 2
        assert {'primary_input_scope', 'dispatch_current'} <= {name for name, _ in seen}
        assert all(not held for _, held in seen), seen
        assert bundle.client._attempt_reservation_store.pending() == []


def test_original_invalidation_wins_after_owner_check_before_final_cas(tmp_path):
    from core.audit.tests.test_original_primary_source_foundation import original_case
    seen = []

    def action(path, ctx, runtime):
        receipt = primary.native_primary_input(ctx)
        assert receipt is not None
        original = sys.getprofile()
        assert original is None
        code = primary.original_input_lifetime_current.__code__

        def invalidate(frame, event, result):
            if (event == 'return' and frame.f_code is code and result is True
                    and frame.f_locals.get('receipt') is receipt
                    and frame.f_back.f_code is primary.PrimaryReviewInput.dispatch_current.__code__):
                receipt.deliveries.invalidated.set()
                seen.append(receipt)

        sys.setprofile(invalidate)
        try:
            assert receipt.dispatch_current(ctx) is False
        finally:
            sys.setprofile(original)
        with pytest.raises(primary.SourceFoundationUnavailable):
            primary.native_primary_input(ctx)

    _, config, runtime, ctx, calls, original = original_case(tmp_path, action)
    result = runtime.wrap_primary_source_review(original)(ctx, config)
    assert result is not None and len(calls) == 1 and len(seen) == 1
    assert primary._primary_delivery_observation(seen[0])['invalidated'] is True


def test_original_owner_close_wins_at_final_dispatch_state_call(tmp_path):
    from core.audit.tests.test_original_primary_source_foundation import original_case
    seen = []

    def action(path, ctx, runtime):
        receipt = primary.native_primary_input(ctx)
        assert receipt is not None
        original = sys.getprofile()
        assert original is None
        ready = False

        def close_at_final_state(frame, event, result):
            nonlocal ready
            if (event == 'return' and frame.f_code is primary.original_input_lifetime_current.__code__
                    and result is True and frame.f_locals.get('receipt') is receipt
                    and frame.f_back.f_code is primary.PrimaryReviewInput.dispatch_current.__code__):
                ready = True
            if (ready and event == 'call' and frame.f_code is primary._dispatch_state.__code__
                    and frame.f_locals.get('receipt') is receipt
                    and frame.f_back.f_code is primary.PrimaryReviewInput.dispatch_current.__code__):
                ready = False
                receipt.owner.registry.close()
                seen.append(receipt)

        sys.setprofile(close_at_final_state)
        try:
            assert receipt.dispatch_current(ctx) is False
        finally:
            sys.setprofile(original)
        with pytest.raises(primary.SourceFoundationUnavailable):
            primary.native_primary_input(ctx)

    _, config, runtime, ctx, calls, original = original_case(tmp_path, action)
    result = runtime.wrap_primary_source_review(original)(ctx, config)
    assert result is not None and len(calls) == 1 and len(seen) == 1
    assert runtime._primary_source_observations == {}
