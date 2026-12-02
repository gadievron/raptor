"""Issue1077: extracted Rust types reach original SDK/G/ACK and saved report.

Only SDK HTTP transport and optional mechanical DATA use existing hermetic
seams. Inventory, scheduling, native input, returned model body, processing,
signed collector/journal, durable ACK, accounting and rendering remain real.
"""
from contextlib import ExitStack
import json
import sys
import threading
from time import monotonic

import pytest

from core.audit import orchestrator as orch
from core.audit import ordinary_primary_publication as g
from core.audit import primary_review_input as primary
from core.audit.gaps import compute_gaps
from core.audit.llm_review import make_review_fn
from core.audit.report import generate_report, write_markdown_report, write_report
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
from core.audit.tests.test_original_same_model_panel_sdk import MODEL
from core.coverage import journal_mac
from core.coverage.journal import require_complete_entries
from core.coverage.ordinary_commit import descriptor, has_descriptor, row_admitted
from core.inventory import save_checklist
from core.inventory.extractors import _ts_parser_for, extract_items
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown


SOURCE = ('#[repr(C)]\npub struct Api {\n    pub count: usize,\n'
          '    pub data: *const u8,\n}\npub type Handle = *mut Api;\n'
          'pub fn plain(value: u8) -> u8 { value }\n')


@pytest.mark.slow
def test_extracted_rust_types_default_to_original_native_audit_and_report(
        tmp_path, monkeypatch, sdk_clients):
    parser = _ts_parser_for('rust')
    assert parser is not None, 'qualification requires the pinned Rust grammar layer'
    assert not parser.parse(SOURCE.encode()).root_node.has_error
    target = tmp_path / 'crate'
    target.mkdir()
    (target / 'api.rs').write_text(SOURCE)
    items = [item.to_dict() for item in extract_items('api.rs', 'rust', SOURCE)]
    by_name = {item['name']: item for item in items}
    assert set(by_name) == {'Api', 'Handle', 'plain'}
    assert by_name['Api']['kind'] == by_name['Handle']['kind'] == 'class'
    assert by_name['plain']['kind'] == 'function'
    assert (by_name['Api']['line_start'], by_name['Api']['line_end']) == (1, 5)
    checklist = {'target_path': str(target), 'files': [
        {'path': 'api.rs', 'language': 'rust', 'items': items}]}
    # No include_kinds override or force_review flag: this is Rust's default.
    initial = compute_gaps(checklist, [])
    assert {(gap['file'], gap['name']) for gap in initial} == {
        ('api.rs', name) for name in by_name}
    out = tmp_path / 'run'
    save_checklist(out, checklist)
    save_json(out / 'audit-run-config.json', {
        'target_path': str(target.resolve()), 'checkpoint_io_timeout_s': 30.0})
    monkeypatch.setattr(orch, '_run_mechanical_detectors', lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, '_resolve_joern_evidence_raw', lambda *a, **k: ({}, None))
    lock = acquire_run_lock(out, 'original extracted Rust type audit')
    assert lock is not None
    receipts = []
    acknowledged = {}
    local = threading.local()
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out, 'audit', target=str(target.resolve())))
        bundle = sdk_clients(run_dir=out, max_calls=8, token_cap=65000, model_name=MODEL)

        def wire(request):
            receipt = primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            file, name, line = receipt.owner.occurrence
            assert file == 'api.rs' and name in by_name
            assert line == by_name[name]['line_start']
            assert receipt.context['language'] == 'rust'
            assert receipt.source.file == file and receipt.source.root == target.resolve()
            text = '\n'.join(str(message.get('content', ''))
                for message in json.loads(request.content)['messages'])
            # assemble_context renders the actual selected span with source
            # line numbers; assert the full contiguous numbered material.
            expected = '\n'.join(f'{number:4d}  {source_line}'
                for number, source_line in enumerate(
                    SOURCE.splitlines()[line - 1:by_name[name]['line_end']], start=line))
            assert receipt.context['source'] == expected
            assert expected in text
            if name == 'Api':
                assert '#[repr(C)]' in text and 'pub data: *const u8' in text
            local.name = name
            receipts.append(receipt)
            pending = bundle.client._attempt_reservation_store.pending()
            assert len(pending) == 1
            assert 0 < pending[0]['reservation_tokens'] <= 65000
            assert 0 <= pending[0]['reservation_usd'] <= .12

        def transform(response):
            payload = {'status': 'clean', 'body': 'Original Rust assessment for ' + local.name,
                       'reading_list': []}
            message = response['choices'][0]['message']
            if message.get('tool_calls'):
                message['tool_calls'][0]['function']['arguments'] = json.dumps(payload)
            else:
                message['content'] = json.dumps(payload)
            return response

        bundle.state['handler'] = wire
        bundle.state['transform'] = transform
        config = orch.OrchestratorConfig(target_path=target, out_dir=out, inventory=checklist,
            models=[MODEL], multi_model=False, review_passes=1, profile='deployed',
            max_workers=1, resume=False, batch_sloc_threshold=0,
            prefilter=False, prefilter_skip=False, triage=False, vendored_triage=False,
            validate=False, immediate_verify=False, sweep_validate_findings=False,
            deepen_suspicious=False, max_refinements=0, clean_check=False, adversarial=False,
            enable_session_context=False, propagate_constraints=False, on_demand_synthesis=False,
            open_discovery=False, joern_overrides={'enabled': False}, no_binary_oracle=True,
            iris=False, sage_recall=False, domain_model_import=False, dynamic_validation=False,
            library_replay=False, cross_run_import=False, annotations_read=False,
            llm_budget_client=bundle.client, max_seconds=300)
        config._knowledge_checkpoint_requirement = 'required'
        config._knowledge_checkpoint_policy = 'bc63-core-v1'
        config.run_deadline_monotonic = monotonic() + 300
        review = make_review_fn(bundle.client, model_name=MODEL,
            schema=SOURCE_ONLY_REVIEW_SCHEMA, escalate_clean=False,
            system_prompt='Inspect supplied source; return bounded source-test JSON.')
        config.review_fns_by_model = {MODEL: review}
        ack_code = g.original_live_acknowledged.__code__
        previous_profile = sys.getprofile()
        previous_threads = threading.getprofile()

        def observe(frame, event, value):
            if frame.f_code is ack_code and event == 'return' and value is True:
                outcome = frame.f_locals['outcome']
                # Read genuine live G only after original ACK itself succeeded.
                publication = g.require_original_completion_or_publication(outcome)
                assert publication.pending.entry.body == outcome.body
                acknowledged[outcome.function] = outcome

        sys.setprofile(observe)
        threading.setprofile(observe)
        try:
            with isolated_audit_shutdown(orch):
                result = orch.run_orchestrator(config, review)
        finally:
            sys.setprofile(previous_profile)
            threading.setprofile(previous_threads)
        assert set(acknowledged) == set(by_name)
        assert {outcome.function for outcome in result.outcomes} == set(by_name)
        assert all(outcome.status == 'clean' and outcome.body ==
            'Original Rust assessment for ' + outcome.function for outcome in result.outcomes)
        assert len(bundle.state['requests']) == len(receipts) == 3
        assert {receipt.owner.occurrence[1] for receipt in receipts} == set(by_name)
        store = bundle.client._attempt_reservation_store
        invoices = store.reported()
        assert len(invoices) == 3 and not store.pending()
        assert store.known_spend_usd > 0
        assert result.total_cost_usd == pytest.approx(sum(row['cost_usd'] for row in invoices))
        assert bundle.client.reported_spend_usd == pytest.approx(store.known_spend_usd)
        rows = [row for row in require_complete_entries(out)
                if has_descriptor(row) and row_admitted(row, out_dir=out)]
        assert {row.function for row in rows} == set(by_name) and len(rows) == 3
        assert all(journal_mac.entry_provenance(row) == journal_mac.ROW_VERIFIED for row in rows)
        assert {attempt['attempt_id'] for row in rows for contributor in descriptor(row)['contributors']
                for attempt in contributor['reported_attempts']} == {row['attempt_id'] for row in invoices}
        assert all(descriptor(row)['accounting_complete'] is True for row in rows)
        assert all(row.body == 'Original Rust assessment for ' + row.function for row in rows)
        assert all(receipt.runtime._closed and receipt.unit_lease.closed.is_set() for receipt in receipts)
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.max_tokens_per_scan == 65000
        assert bundle.client.config.max_calls_per_scan == 8
        assert bundle.client.config.primary_model.max_tokens == 16
    report = generate_report(out, target_path=target)
    saved = json.loads(write_report(report, out).read_text())
    markdown = write_markdown_report(report, out).read_text()
    assert saved['stats']['reviewed'] == saved['stats']['clean'] == 3
    assert saved['gaps_remaining'] == 0
    # Initial source cleans retain their full signed journal bodies (checked
    # above). The advisory archive projects only actually issued contextual or
    # binary records; it must not fabricate primary-clean archive membership.
    from core.audit.assessment_record import ROLE
    returned = saved['returned_reviewer_assessments']
    assert returned['role'] == ROLE and returned['authoritative'] is False
    assert returned['records'] == [] and returned['omitted'] == 0
    assert returned['journal_complete'] is True
    assert 'native_sdk_attested' not in returned
    assert report['returned_reviewer_assessments'] == returned
    assert saved['findings_count'] == 0 and saved['findings'] == []
    assert '**Functions reviewed:** 3 of 3 (100.0%)' in markdown
    assert 'No findings.' in markdown
    assert not lock.held
