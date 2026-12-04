"""UNRUN original paid SDK proof: evidence layout drift never executes a getter.

The only fault is class metadata replacement after the original physical-current
return AFTER actual producer evidence exists. No owner, receipt, registry,
accounting floor, SDK delegate or completion predicate is fabricated/replaced.
"""
import sys

import pytest

from core.audit import ordinary_primary_native as native
from core.audit import primary_review_input as primary
from core.audit.assessment_publication import _RUN_OWNER_LOCK
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.knowledge_resume_runtime_hooks import original_controller
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor, closed_optional_metadata as closed_optional_metadata)
from core.coverage import journal
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
def test_actual_native_evidence_capture_property_is_refused_before_getter_or_G_ACK(
        sdk_clients, tmp_path, monkeypatch):
    injected, getters = [], []
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (
            runtime, config, _ctx, bundle):
        key = ('unit.py', 'caller', 3)
        controller = original_controller(runtime)
        assert controller is not None
        before = controller.state.floor(key)['calls']

        physical_code = primary.original_input_physical_current.__code__
        caller_code = native.original_primary_outcome_physical_current.__code__
        previous = sys.getprofile()

        def observe_original_physical(frame, event, returned):
            if previous is not None:
                previous(frame, event, returned)
            if (not injected and event == 'return' and returned is True
                    and frame.f_code is physical_code and frame.f_back is not None
                    and frame.f_back.f_code is caller_code):
                caller = frame.f_back
                evidence = caller.f_locals['evidence']
                receipt = caller.f_locals['receipt']
                assert type(evidence) is native._ProducerEvidence
                # Observe real original receipt custody BEFORE installing metadata.
                # Returning this exact capture makes the injected property
                # transparent to the old pointer-only evidence registry checks.
                original_capture = receipt.deliveries.native_capture
                assert receipt.runtime is runtime and receipt.config is config
                assert native._evidence_issued(evidence, receipt, caller.f_locals['outcome'])

                def capture_getter(value):
                    getters.append((
                        _RUN_OWNER_LOCK._is_owned(),
                        receipt.owner.registry.lock._is_owned(),
                        runtime._lock._is_owned(),
                    ))
                    return original_capture

                monkeypatch.setattr(native._ProducerEvidence, 'capture',
                    property(capture_getter), raising=False)
                injected.append((evidence, receipt, original_capture))
        # Observe the real original physical phase without replacing its
        # source reader, predicate, return value, or any producer authority.
        denied = None
        outcome = None
        sys.setprofile(observe_original_physical)
        try:
            try:
                outcome, _result, _gap, _receipts = invoke_actual_processor(runtime, config, bundle)
            except (KnowledgeCallRefused, ValueError) as error:
                # Both are existing guard-refusal classes. Arbitrary exceptions
                # (including getter faults) are not accepted as successful denial.
                denied = error
        finally:
            sys.setprofile(previous)
        assert sys.getprofile() is previous

        assert len(injected) == len(bundle.state['requests']) == 1
        assert bundle.client.reported_spend_usd > 0
        assert bundle.client._attempt_reservation_store.pending() == []
        assert controller.state.floor(key)['calls'] >= before + 1
        assert runtime._calls[key] == 1
        assert bundle.client.config.max_tokens_per_scan == 30000
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.primary_model.max_tokens == 16
        assert bundle.client.config.max_calls_per_scan == 8
        # This MUST fail on the old source even though the property returns
        # the exact authentic capture and does not throw or mutate any value.
        assert getters == [], ('evidence metadata getter executed', getters)
        assert denied is not None or outcome is not None and outcome.status == 'error'
        assert journal.load_entries(config.out_dir, fresh=True) == []
        assert not runtime._assessment_owners.primary_publications
        if outcome is not None:
            try:
                primary._require_completion_or_publication(outcome)
            except primary.SourceFoundationUnavailable:
                pass
            else:
                raise AssertionError('changed evidence layout acquired a G ACK')
