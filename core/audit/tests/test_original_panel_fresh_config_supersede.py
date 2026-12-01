"""A run's first forced review precedes every assessment-owner claim.

``AssessmentOwners.begin`` creates the config's owners map lazily, so a
forced review scheduled before any owner has begun reaches the panel-slot
claim with the field absent. The claim declines — there is no slot to claim
yet — and the review proceeds through the plain supersede path instead of
dying in the strict layout read.
"""
from core.audit import orchestrator as orch
from core.audit.tests import test_ordinary_primary_durable_G as fixture
from core.audit.tests.test_ordinary_primary_durable_G import (
    closed_optional_metadata as closed_optional_metadata,
)
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def test_first_forced_review_before_any_owner_claim(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (
            runtime, config, _, bundle):
        assert '_assessment_publication_owners' not in vars(config)
        unrelated = orch.ReviewOutcome(
            file='other.py', function='elsewhere', line=7, status='clean',
            body='Same-run assessment at another site.')
        reviewed = orch._LockedOutcomes()
        reviewed['other.py:elsewhere'] = unrelated
        outcome, result, _, receipts = fixture.invoke_actual_processor(
            runtime, config, bundle, reviewed_outcomes=reviewed)
        assert outcome.status == 'clean'
        assert len(bundle.state['requests']) == len(receipts) == 1
        assert result.outcomes == [outcome]
        fixture.actual_row(config)
        # The unrelated tracked site is untouched by the declined claim.
        assert reviewed['other.py:elsewhere'] is unrelated
