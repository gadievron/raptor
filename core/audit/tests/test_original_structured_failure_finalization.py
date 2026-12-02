"""Real default-schema SDK failure plus successful sibling, no authored error DTO."""
import json
import sys
from time import monotonic

from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit import orchestrator as orch, ordinary_primary_publication as g
from core.audit import failed_review_recovery as recovery, primary_review_input as primary
from core.audit.llm_review import make_review_fn
from core.audit.shared_state import SharedState
from core.audit.tests.test_ordinary_primary_durable_G import (
    closed_optional_metadata as closed_optional_metadata)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
import pytest


@pytest.mark.slow
def test_actual_default_schema_three_missing_direction_failures_keep_sibling(sdk_clients, tmp_path):
    def three_attempts(**kwargs):
        return sdk_clients(**kwargs, retries=3)

    with original_native_case(three_attempts, tmp_path, token_cap=100000, model_name="gpt-4o-mini",
            include_unrelated=True) as (runtime, config, _ctx, bundle):
        for name in ('prefilter', 'triage', 'clean_check', 'sage_recall',
                     'sweep_validate_findings', 'immediate_verify', 'automatic_witnesses',
                     'dynamic_validation', 'propagate_constraints'):
            setattr(config, name, False)
        config.max_refinements = config.critique_interval = 0
        config.blind_first_pass = True
        config.failed_review_recovery_attempts = 0
        items = config.inventory['files'][0]['items']
        shared = SharedState(checklist=config.inventory)
        current = []
        previous_wire = bundle.state['handler']

        def wire(request):
            previous_wire(request)
            receipt = primary._active_primary.get()
            assert receipt is not None
            current.append(receipt.origin.function)

        def response(value):
            payload = {'status': 'clean', 'body': 'Original default schema control.',
                       'hypothesis': '', 'hypotheses': [], 'counter_hypothesis': '',
                       'cwe': '', 'verdict_rationale': 'No issue in this bounded control.'}
            if current[-1] == 'unrelated':
                payload['counter_direction'] = 'refutes_vuln'
            message = value['choices'][0]['message']
            if message.get('tool_calls'):
                message['tool_calls'][0]['function']['arguments'] = json.dumps(payload)
            else:
                message['content'] = json.dumps(payload)
            return value

        bundle.state['handler'] = wire
        bundle.state['transform'] = response
        reviewer = make_review_fn(bundle.client, escalate_clean=False)
        result = orch.OrchestratorResult()
        with g._original_ordinary_g_candidate(config, runtime):
            actual = runtime.wrap_unit(orch.review_one_function)
            for item in items:
                actual({'file': 'unit.py', **item, 'force_review': True}, shared,
                       config, reviewer, result, start_time=monotonic(), knowledge_runtime=runtime)
            failed, sibling = result.outcomes
            assert failed.status == 'error' and sibling.status == 'clean'
            assert current == ['caller', 'caller', 'caller', 'unrelated']
            assert result.errors == result.clean == 1
            assert g.require_original_completion_or_publication(sibling) is not None
            observed = []
            previous_profile = sys.getprofile()
            code = g.require_original_completion_or_publication.__code__

            def observe(frame, event, _value):
                if event == 'call' and frame.f_code is code:
                    candidate = frame.f_locals['outcome']
                    ticket = g._ticket(candidate)
                    observed.append({'status': candidate.status,
                        'stage': None if ticket is None else g._g_read(ticket, 'stage'),
                        'has_material': ticket is not None and g._g_read(ticket, 'material') is not None,
                        'failed_row': recovery._for_outcome(candidate) is not None})
                if previous_profile is not None:
                    previous_profile(frame, event, _value)

            try:
                sys.setprofile(observe)
                orch._resolve_gate_demoted(result, config)
            finally:
                sys.setprofile(previous_profile)
                # Primitive-only leaf evidence survives either pass or refusal.
                (config.out_dir / 'structured-error-resolver-leaf.json').write_text(
                    json.dumps({'require_calls': observed,
                        'failed_ticket': g._ticket(failed) is not None,
                        'failed_original_row': recovery._for_outcome(failed) is not None}, indent=2))
            assert result.outcomes == [failed, sibling]
            assert result.errors == result.clean == 1
            assert failed.status == 'error' and sibling.status == 'clean'
            assert g.require_original_completion_or_publication(sibling) is not None
            assert bundle.client._attempt_reservation_store.pending() == []
            assert bundle.client.pending_usage_reservations == []
