"""Actual cold original processor selection; no authored epoch/owner/ACK."""
import sys

import pytest
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit import ordinary_primary_publication as g, original_panel_handoff as panel
from core.audit.tests.test_original_same_model_panel_sdk import MODEL, select_before_factory
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor, actual_row, closed_optional_metadata as closed_optional_metadata)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
@pytest.mark.parametrize('passes', [1, 2])
def test_actual_cold_original_slot_selection_precedes_owner_issuance(sdk_clients, tmp_path, passes):
    configure = select_before_factory if passes == 2 else None
    with original_native_case(sdk_clients, tmp_path, token_cap=65000, model_name=MODEL,
            before_runtime_configure=configure) as (runtime, config, _ctx, bundle):
        assert '_assessment_publication_owners' not in vars(config)
        observed = []
        code = panel.claim_original_panel_slot.__code__
        previous = sys.getprofile()

        def observe(frame, event, value):
            if event == 'call' and frame.f_code is code and not observed:
                observed.append(('_assessment_publication_owners' in vars(config),
                                 len(bundle.state['requests'])))
                # Observe entry only: no global profiling during SDK/guards.
                sys.setprofile(previous)
            if previous is not None:
                previous(frame, event, value)

        try:
            sys.setprofile(observe)
            with g._original_ordinary_g_candidate(config, runtime):
                outcome, result, _gap, receipts = invoke_actual_processor(
                    runtime, config, bundle, reviewed_outcomes={'unrelated.py:unreviewed': None})
                assert outcome.status == 'clean' and result.outcomes == [outcome]
                assert g.require_original_completion_or_publication(outcome) is not None
                assert observed == [(False, 0)]
                assert len(bundle.state['requests']) == len(receipts) == passes
                assert '_assessment_publication_owners' in vars(config)
                assert all(receipt.owner.registry is runtime._assessment_owners
                           for receipt in receipts)
                for receipt in receipts:
                    current = runtime._assessment_owners.current[receipt.owner.occurrence]
                    assert config._assessment_publication_owners[receipt.owner.occurrence] is current
                    assert current.registry is runtime._assessment_owners and current.config is config
                assert actual_row(config) is not None
                assert bundle.client._attempt_reservation_store.pending() == []
                assert bundle.client.pending_usage_reservations == []
                assert bundle.client._prepared_resource_reservations == {}
                assert result.total_cost_usd == pytest.approx(bundle.client.reported_spend_usd)
        finally:
            sys.setprofile(previous)
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
