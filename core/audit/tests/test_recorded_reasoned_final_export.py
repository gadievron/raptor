"""Actual SDK publication through original final freeze/export and closed report."""
from contextlib import ExitStack
from copy import copy
from dataclasses import replace
import gc
import json
import sys
from time import monotonic
from weakref import ref

import pytest
from core.audit import orchestrator as orch, ordinary_primary_publication as publication
from core.audit import primary_review_input as primary
from core.audit import findings_export
from core.audit.llm_review import make_review_fn
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
from core.audit.tests._targeted_frame_observer import TargetedFrameObserver
from core.inventory import save_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.coverage import journal
from core.audit.run_lock import acquire_run_lock
from core.run import tracked_run, load_run_metadata


@pytest.mark.slow
@pytest.mark.parametrize('fault', [None, 'source-before-capture', 'material-after-capture', 'copy-after-capture'])
def test_actual_full_run_records_reasoned_advisory_after_final_freeze(
        sdk_clients, tmp_path, monkeypatch, fault):
    # Optional detector availability is a DATA seam only. The original loop,
    # factory, source capture, physical unit, G ACK, resolver, finalizer, export
    # and shutdown execute without substitution.
    monkeypatch.setattr(orch, '_run_mechanical_detectors', lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, '_resolve_joern_evidence_raw', lambda *a, **k: ({}, None))
    target, out = tmp_path / 'target', tmp_path / 'out'
    target.mkdir()
    path = target / 'unit.py'
    path.write_text('def caller():\n    return 0\n')
    inventory = {'target_path': str(target), 'files': [{'path': 'unit.py', 'language': 'python',
        'items': [{'kind': 'function', 'name': 'caller', 'line_start': 1, 'line_end': 2, 'sloc': 2}]}]}
    save_checklist(out, inventory)
    save_json(out / 'audit-run-config.json', {'target_path': str(target.resolve()),
        'checkpoint_io_timeout_s': 30.0})
    handle = acquire_run_lock(out, 'owned actual final export lifecycle')
    assert handle is not None and handle.held
    with ExitStack() as lifetime:
        lifetime.callback(handle.release)
        run_dir = lifetime.enter_context(tracked_run(out, 'audit', target=str(target.resolve())))
        assert run_dir == out
        running_metadata = load_run_metadata(out)
        assert running_metadata['status'] == 'running'
        original_reporting_identity = running_metadata['reporting_identity']
        bundle = sdk_clients(run_dir=out, max_calls=8, token_cap=30000)
        bound_identity = bundle.client._attempt_reservation_store.identity
        assert bound_identity and all(original_reporting_identity[key] == value
            for key, value in bound_identity.items())
        assert load_run_metadata(out)['reporting_identity'] == original_reporting_identity
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.primary_model.max_tokens == 16
        receipts = []
        def actual_wire(request):
            receipt = primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            receipts.append(receipt)
        bundle.state['handler'] = actual_wire
        def transform(response):
            payload = {'status': 'finding', 'body': 'Actual final report concern.',
                       'hypothesis': 'Unverified concern', 'reading_list': []}
            message = response['choices'][0]['message']
            if message.get('tool_calls'):
                message['tool_calls'][0]['function']['arguments'] = json.dumps(payload)
            else:
                message['content'] = json.dumps(payload)
            return response
        bundle.state['transform'] = transform
        schema = {**SOURCE_ONLY_REVIEW_SCHEMA, 'properties': {
            **SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'status': {'type': 'string', 'enum': ['clean', 'finding', 'suspicious']},
            'hypothesis': {'type': 'string'}}}
        review = make_review_fn(bundle.client, schema=schema,
            system_prompt='Inspect supplied source; return bounded source-test JSON.', escalate_clean=False)
        config = orch.OrchestratorConfig(target_path=target, out_dir=out, inventory=inventory,
            review_passes=1, max_workers=1, resume=False, batch_sloc_threshold=0,
            prefilter=False, prefilter_skip=False, triage=False, vendored_triage=False,
            validate=False, immediate_verify=False, sweep_validate_findings=False,
            deepen_suspicious=False, max_refinements=0, clean_check=False, adversarial=False,
            enable_session_context=False, propagate_constraints=False, on_demand_synthesis=False,
            open_discovery=False, joern_overrides={'enabled': False}, no_binary_oracle=True,
            iris=False, sage_recall=False, domain_model_import=False, dynamic_validation=False,
            library_replay=False, cross_run_import=False, annotations_read=False,
            llm_budget_client=bundle.client, max_seconds=120)
        config._knowledge_checkpoint_requirement = 'required'
        config._knowledge_checkpoint_policy = 'bc63-core-v1'
        config.run_deadline_monotonic = monotonic() + 120
        seen = {}
        previous = sys.getprofile()
        def observe_condition(value, expression):
            seen.setdefault('observer_conditions', []).append((expression, bool(value)))
        def observe_checked(frame, event, value):
            if previous is not None:
                previous(frame, event, value)
            if event == 'call' and frame.f_code is publication.capture_original_reasoned_export.__code__:
                result = frame.f_locals['result']
                outcome, = result.outcomes
                seen['outcome'] = outcome
                observe_condition(receipts[0].runtime._closed is False, 'capture precedes actual runtime retirement')
                observe_condition(outcome.status == 'suspicious', 'ordinary kept concern remains suspicious')
                observe_condition(not outcome.body.startswith(orch._GATE_DEMOTED_PREFIXES), 'ordinary no-Joern kept-concern branch')
                seen['before'] = (outcome.body, json.dumps(outcome.review_result, sort_keys=True), result.reviewed, result.suspicious, result.total_cost_usd, bundle.client.reported_spend_usd, len(journal.load_entries(out, fresh=True)))
                observe_condition(not config._verdicts_finalized, 'not config._verdicts_finalized')
                observe_condition(publication.current_reasoned_concern_view(outcome) is not None, 'publication.current_reasoned_concern_view(outcome) is not None')
                if fault == 'source-before-capture':
                    path.write_text(path.read_text() + '# source changed before recording\n')
            if event == 'call' and frame.f_code is findings_export.export_findings.__code__:
                carrier = frame.f_locals['recorded_reasoned_export']
                outcome = frame.f_locals['outcomes'][0]
                observe_condition(receipts[0].runtime._closed is True, 'actual final export follows runtime retirement')
                observe_condition(config._verdicts_finalized is True, 'config._verdicts_finalized is True')
                observe_condition(publication.current_reasoned_concern_view(outcome) is None, 'publication.current_reasoned_concern_view(outcome) is None')
                if fault == 'source-before-capture':
                    observe_condition(carrier is None, 'carrier is None')
                    return
                observe_condition(carrier is not None, 'carrier is not None')
                seen['carrier_ref'] = ref(carrier)
                view = publication.recorded_reasoned_concern_view(carrier, outcome)
                observe_condition(view['current'] is view['authoritative'] is view['mechanical_proof'] is False, "view['current'] is view['authoritative'] is view['mechanical_proof'] is False")
                observe_condition(publication.recorded_reasoned_concern_view(copy(carrier), outcome) is None, 'publication.recorded_reasoned_concern_view(copy(carrier), outcome) is None')
                observe_condition(publication.recorded_reasoned_concern_view(carrier, replace(outcome)) is None, 'publication.recorded_reasoned_concern_view(carrier, replace(outcome)) is None')
                observe_condition(publication.recorded_reasoned_concern_view(json.loads(json.dumps(view)), outcome) is None, 'publication.recorded_reasoned_concern_view(json.loads(json.dumps(view)), outcome) is None')
                observe_condition(publication.capture_original_reasoned_export(frame.f_back.f_locals['result'], config) is None, "publication.capture_original_reasoned_export(frame.f_back.f_locals['result'], config) is None")
                if fault == 'material-after-capture':
                    outcome.body += ' Changed after recorded snapshot.'
                elif fault == 'copy-after-capture':
                    frame.f_locals['outcomes'][0] = replace(outcome)
                else:
                    outcome.review_result = json.loads(json.dumps(outcome.review_result))
                    observe_condition(publication.recorded_reasoned_concern_view(carrier, outcome) == view, 'publication.recorded_reasoned_concern_view(carrier, outcome) == view')
        def observe(frame, event, value):
            # Observer failures must be asserted OUTSIDE the original core run;
            # the best-effort export handler must not swallow test assertions.
            try:
                observe_checked(frame, event, value)
            except BaseException as error:
                seen.setdefault('observer_errors', []).append((
                    type(error).__name__, str(error)[:320], frame.f_code.co_name))
        frame_observer = None
        if previous is None:
            frame_observer = TargetedFrameObserver(observe, (
                (publication.capture_original_reasoned_export.__code__, {'call'}),
                (findings_export.export_findings.__code__, {'call'}),
            )).start()
        else:
            # Keep the original all-event chaining semantics for a prior hook.
            sys.setprofile(observe)
        try:
            with isolated_audit_shutdown(orch):
                result = orch.run_orchestrator(config, review)
        finally:
            if frame_observer is None:
                sys.setprofile(previous)
            else:
                frame_observer.close()
        assert sys.getprofile() is previous
    assert not seen.get('observer_errors'), seen.get('observer_errors')
    assert seen.get('observer_conditions'), 'Original final capture/export observer did not run'
    assert all(value for _, value in seen['observer_conditions']), seen['observer_conditions']
    assert handle.held is False
    completed_metadata = load_run_metadata(out)
    assert completed_metadata['status'] == 'completed'
    assert completed_metadata['reporting_identity'] == original_reporting_identity
    assert len(receipts) == len(bundle.state['requests']) == 1
    assert receipts[0].runtime._closed is True
    assert publication.current_reasoned_concern_view(seen['outcome']) is None
    assert bundle.client._attempt_reservation_store.pending() == []
    graded = json.loads((out / 'findings-graded.json').read_text())
    finding, = graded['findings']
    if fault is None:
        assert result.outcomes[0] is seen['outcome']
        outcome = result.outcomes[0]
        assert seen['before'] == (outcome.body, json.dumps(outcome.review_result, sort_keys=True),
            result.reviewed, result.suspicious, result.total_cost_usd,
            bundle.client.reported_spend_usd, len(journal.load_entries(out, fresh=True)))
        recorded = finding['assessment_publication']
        assert recorded['scope'] == 'recorded_historical_advisory'
        assert recorded['current'] is recorded['mechanical_proof'] is recorded['authoritative'] is False
        assert recorded['commit_id'] and recorded['source_identity']['sha256']
        from core.audit.report import generate_report
        from core.audit.report_document import build_audit_document
        from core.reporting.renderers import get_renderer
        report = generate_report(out)
        advisory_summary = report['recorded_reasoned_advisories']
        assert advisory_summary['current'] is advisory_summary['authoritative'] is advisory_summary['mechanical_proof'] is False
        report_record, = advisory_summary['records']
        assert report_record['assessment_publication'] == recorded
        _, document = build_audit_document(report, out)
        rendered = get_renderer('markdown').render(document).content.decode()
        assert 'Reasoned review only' in rendered and 'no mechanical proof' in rendered
        # The persisted historical payload cannot issue live or recorded views.
        assert publication.recorded_reasoned_concern_view(recorded, outcome) is None
        from core.audit.assessment_basis_reporting import (
            recorded_reasoned_advisory_summary, recorded_reasoned_advisory_blocks)
        # Presentation does not authenticate JSON. A copied saved payload is
        # historical DATA only, and any claimed live/proof authority refuses.
        for key in ('current', 'authoritative', 'mechanical_proof'):
            forged = json.loads(json.dumps(graded))
            forged['findings'][0]['assessment_publication'][key] = True
            assert recorded_reasoned_advisory_summary(forged) is None
        assert publication.current_reasoned_concern_view(outcome) is None
        assert recorded_reasoned_advisory_blocks({'recorded_reasoned_advisories': {
            **advisory_summary, 'authoritative': True}}) == []
    else:
        assert 'assessment_publication' not in finding
    gc.collect()
    if 'carrier_ref' in seen:
        assert seen['carrier_ref']() is None
