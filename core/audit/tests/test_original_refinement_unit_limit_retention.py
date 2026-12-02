"""UNRUN real SDK/native-G regression from persisted Java paid response DATA.

The recorded event omitted part of the body, so this is a controlled projection,
not full historical replay. Optional tool DATA is unconfirmed; original review,
refinement predicate, admission denial, failed-generation retention and G writer
remain genuine. No provider, authority guard, receipt or completed DTO is faked.
"""
from contextlib import ExitStack
import json
from pathlib import Path
import shutil

import pytest

from core.audit import orchestrator as orch, pipeline, primary_review_input as primary
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_ordinary_primary_durable_G import (
    closed_optional_metadata as closed_optional_metadata,
)
from core.coverage.journal import require_complete_entries
from core.coverage.ordinary_commit import descriptor, has_descriptor, row_admitted
from core.inventory import build_inventory, save_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run.metadata import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown


@pytest.mark.slow
def test_original_paid_assessment_survives_optional_refinement_unit_limit(
        sdk_clients, tmp_path, monkeypatch):
    data = Path(__file__).with_name('data')
    recorded = json.loads((data / 'java_paid_refinement_projection.json').read_text())
    assert recorded['state'] == 'PERSISTED_ACTUAL_PAID_RESPONSE_PROJECTION_NOT_COMPLETE_WIRE_REPLAY'
    projected = recorded['projection']
    assert projected['status'] == 'finding' and projected['body_omitted_chars'] > 0
    target, out = tmp_path / 'target', tmp_path / 'run'
    shutil.copytree(data / 'java_paid_refinement_target', target)
    file = 'src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00008.java'
    model = 'claude-haiku-4-5-20251001'
    inventory = build_inventory(str(target), str(out), parallel=False,
                                extensions={'.java'}, scope=[file])
    item, = [item for entry in inventory['files'] if entry['path'] == file
             for item in entry['items'] if item['name'] == 'doPost']
    assert (item['line_start'], item['line_end']) == (38, 66)
    save_checklist(out, inventory)
    save_json(out / 'audit-run-config.json', {'target_path': str(target.resolve()),
        'models': ['anthropic/' + model], 'unit_model_call_limit': 1})
    # Ancillary detector/sweep DATA only: no confirming evidence is supplied.
    # Actual should_refine sees a positive assessment without a tool receipt.
    monkeypatch.setattr(orch, '_run_mechanical_detectors', lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, '_resolve_joern_evidence_raw', lambda *a, **k: ({}, None))
    monkeypatch.setattr(orch, '_sweep_validate', lambda outcome, *a, **k: outcome)
    monkeypatch.setattr(orch, '_proactive_validate', lambda outcome, *a, **k: outcome)
    lock = acquire_run_lock(out, 'actual Java refinement unit-limit retention regression')
    assert lock is not None and lock.held
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out, 'audit', target=str(target.resolve())))
        bundle = sdk_clients('anthropic', run_dir=out, cap=2, max_calls=2,
            token_cap=300000, model_name=model, max_output_tokens=8192, retries=1)
        receipts = []
        def wire(request):
            receipt = primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            assert receipt.owner.occurrence == (file, 'doPost', 38)
            receipts.append(receipt)
        def transform(response):
            # Exact persisted fields plus explicit required-schema test fillers.
            payload = {key: projected[key] for key in (
                'status', 'body', 'hypothesis', 'hypotheses', 'reading_list',
                'language_reference_requests', 'caller_context_requests')}
            payload.update(counter_hypothesis='', counter_direction='refutes_vuln',
                cwe='CWE-89', verdict_rationale='Controlled response projection; no independent tool proof.')
            for block in response['content']:
                if block['type'] == 'tool_use':
                    block['input'] = payload
                elif block['type'] == 'text':
                    block['text'] = json.dumps(payload)
            return response
        bundle.state['handler'] = wire
        bundle.state['transform'] = transform
        # Established test-only SDK creation seam; original factory/review body
        # and native source/formatter/owner/admission/writer checks are intact.
        monkeypatch.setattr(pipeline, '_make_llm_client',
            lambda opts: (bundle.client, [model], model))
        opts = pipeline.AuditPipelineOpts(target_path=target, out_dir=out,
            inventory=inventory, scope=[file], functions=['doPost'], pins=[file + ':doPost'],
            budget=1, force=True, models=['anthropic/' + model], max_cost_usd=2,
            max_calls=2, max_tokens=300000, unit_model_call_limit=1,
            max_seconds=600, max_workers=1, review_passes=1, batch_sloc_threshold=0,
            dynamic_validation=False, automatic_witnesses=False, validate=False,
            no_binary_oracle=True, auto_siblings=False, joern_overrides={'enabled': False},
            no_study_libraries=True, study_concept_seeding=False, cross_entry='off',
            open_discovery=False, rank_gaps=False, verdict_reuse=False, iris=False,
            sage_recall=False, library_replay=False, cross_run_import=False,
            domain_model_import=False, annotations_read=False, triage=False,
            vendored_triage=False, prefilter_skip=False, pre_scan=False,
            on_demand_synthesis=False, immediate_verify=False)
        with isolated_audit_shutdown(orch):
            result = pipeline.run_audit_pipeline(opts)
        assert len(bundle.state['requests']) == len(receipts) == 1
        store = bundle.client._attempt_reservation_store
        paid, = store.reported()
        assert paid['call_class'] == 'review'
        assert store.pending() == [] and store.gap is None
        assert result.total_cost_usd == pytest.approx(paid['cost_usd'])
        outcome, = result.outcomes
        assert outcome.status in ('finding', 'suspicious', 'dark')
        assert outcome.review_result['status'] == 'finding'
        assert outcome.hypothesis == projected['hypothesis']
        assert projected['body'] in outcome.body
        rows = [row for row in require_complete_entries(out)
                if has_descriptor(row) and row_admitted(row, out_dir=out)]
        row, = rows
        assert row.file == file and row.function == 'doPost'
        packet = descriptor(row)
        assert packet['disposition'] == 'retained-prior-after-original-failed-generation'
        assert packet['accounting_complete'] is True
        assert len(packet['contributors']) == 2  # actual original plus denied child
        invoices = [invoice for contributor in packet['contributors']
                    for invoice in contributor['reported_attempts']]
        assert [invoice['attempt_id'] for invoice in invoices] == [paid['attempt_id']]
        assert all(contributor['unknown_holds'] == [] for contributor in packet['contributors'])
        events = json.loads((out / 'knowledge-results.json').read_text())['events']
        assert sum(event['event'] == 'review_assessment' for event in events) == 1
        assert sum(event['event'] == 'review_attempt' for event in events) == 2
        assert any(event['event'] == 'client_call_refused'
                   and event['reason'] == 'model_call_limit' for event in events)
        rejected = [item for event in events if event['event'] in (
            'requests_registered', 'caller_requests_registered') for item in event['rejected']]
        assert sum(item['reason'] == 'expected_array' for item in rejected) == 3
        exported = json.loads((out / 'findings-graded.json').read_text())
        finding, = [value for value in exported['findings']
                    if value['file'] == file and value['function'] == 'doPost']
        assert finding['status'] == outcome.status
        assert finding['hypothesis'] == projected['hypothesis'] and finding['cwe'] == 'CWE-89'
        assert bundle.client.config.max_calls_per_scan == 2
        assert opts.unit_model_call_limit == 1 and bundle.client.config.max_cost_per_scan == 2
