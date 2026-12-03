"""A superseded outcome's revision declines in post-loop gate resolution.

An enriched re-review begins its successor assessment owner before its own
call is admitted, retiring the prior outcome's G custody. When that attempt
then aborts (budget refusal, deadline) no successor outcome ever arrives,
and the retired outcome is still in the run result. The post-loop resolver
must decline that outcome's revision — it has no current G authority — not
fail the whole run inside the strict completion read.
"""

import pytest
from types import SimpleNamespace
from uuid import uuid4

from core.audit import orchestrator as orch
from core.audit.tests import test_ordinary_primary_durable_G as fixture
from core.audit.tests.test_ordinary_primary_durable_G import (
    closed_optional_metadata as closed_optional_metadata,
)
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
def test_superseded_outcome_declines_in_post_loop_resolution(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (
            runtime, config, _, bundle):
        outcome, result, gap, receipts = fixture.invoke_actual_processor(
            runtime, config, bundle)
        assert result.outcomes == [outcome]
        owner = receipts[0].owner
        # The replacement attempt claims the successor owner for the same
        # occurrence, then aborts before any successor outcome is produced.
        origin = SimpleNamespace(
            file=owner.occurrence[0], function=owner.occurrence[1],
            line_start=owner.occurrence[2], pass_id=owner.pass_id)
        successor = runtime._assessment_owners.begin(origin, uuid4().hex, config)
        assert successor is not None and successor is not owner
        assert runtime._assessment_owners.current[owner.occurrence] is successor
        # Post-loop resolution declines the retired outcome instead of raising.
        orch._resolve_gate_demoted(result, config)
        assert result.outcomes == [outcome]
        assert outcome.status == 'clean'
