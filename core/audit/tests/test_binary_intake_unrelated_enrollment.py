"""Genuinely issued unrelated binary claims must not block source intake."""
from core.audit.tests._targeted_frame_observer import TargetedFrameObserver

import pytest

from core.audit import original_binary_archive as archive, assessment_record, record
from core.audit import ordinary_primary_publication as publication
from core.audit.tests import test_original_native_binary_pipeline as original
from core.audit.tests.test_assessment_record import (
    BODY, archive_case as archive_case, intake_and_publish,
)
from core.audit.tests.test_original_native_binary_pipeline import (
    caps, owned_executable_bytes as owned_executable_bytes,
)
from core.audit.tests.test_ordinary_primary_durable_G import (
    closed_optional_metadata as closed_optional_metadata,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
@pytest.mark.parametrize('source_fault', ['healthy', 'intake_write'])
def test_genuine_unrelated_original_binary_claim_allows_actual_source_intake(
        sdk_clients, tmp_path, owned_executable_bytes, archive_case, monkeypatch, source_fault):
    monkeypatch.setattr(original, 'SOURCE_ONLY_REVIEW_SCHEMA', {
        **original.SOURCE_ONLY_REVIEW_SCHEMA,
        'properties': {**original.SOURCE_ONLY_REVIEW_SCHEMA['properties'],
                       'status': {'type': 'string', 'enum': ['suspicious']},
                       'hypothesis': {'type': 'string'}},
    })
    emitted = []
    checks = []
    source_phase = []
    primitive_names = ('sorted', 'reversed', 'tuple', 'any', 'len', 'id', 'range',
                       'int', 'str', 'float', 'bool', 'list', 'ValueError')
    absent = object()
    prior_aliases = {name: vars(archive).get(name, absent) for name in primitive_names}
    injected = []
    active_injection = []
    foreign_calls = []
    access_code = archive._original_archive_issue.__code__
    def foreign_primitive(*args, **kwargs):
        foreign_calls.append(True)
        raise AssertionError('live primitive alias invoked during private enrollment traversal')
    def restore_aliases():
        for name, original_value in prior_aliases.items():
            if original_value is absent:
                if name in vars(archive):
                    delattr(archive, name)
            else:
                setattr(archive, name, original_value)
        active_injection.clear()
    claim_code = archive.record_original_binary_claim_revision.__code__
    check_code = archive._bindings_current.__code__
    intake_code = archive.record_original_binary_archive_intake.__code__
    def observe(frame, event, value):
        if (event == 'call' and frame.f_code is access_code and source_phase
                and frame.f_locals.get('kind') == 'intake-enrolled' and not injected):
            # AFTER the real retained getter and endpoint metadata barrier,
            # BEFORE the original private traversal. No predicate is replaced.
            injected.append(primitive_names)
            active_injection.append(id(frame))
            for name in primitive_names:
                setattr(archive, name, foreign_primitive)
        if (event == 'return' and frame.f_code is access_code and active_injection
                and active_injection[0] == id(frame)):
            restore_aliases()
        if event == 'return' and frame.f_code is claim_code:
            # Retain the ACTUAL original constructor object, not a DATA copy,
            # so its genuine unrelated private weak row remains present.
            emitted.append((frame.f_locals['revision'], frame.f_locals['outcome']))
        if (event == 'call' and frame.f_code is check_code and source_phase
                and frame.f_back is not None and frame.f_back.f_code is intake_code):
            checks.append(True)
    observer = TargetedFrameObserver(observe, ((access_code, ('call', 'return')),
        (claim_code, ('return',)), (check_code, ('call',))))
    observer.start()
    try:
        with original.binary_case(sdk_clients, tmp_path, owned_executable_bytes, abi='lp64') as native:
            runtime, config, bundle, gap, checklist, module, read = native
            config.immediate_verify = True
            outcome, result, receipts = original.invoke(runtime, config, bundle, gap, checklist,
                returned_payload={'status': 'suspicious', 'body': 'Original unrelated binary body. ' * 150,
                                  'hypothesis': 'An unestablished entry premise.', 'reading_list': []})
            assert len(emitted) == len(receipts) == len(bundle.state['requests']) == 1
            completion = publication.require_original_completion_or_publication(outcome)
            assert publication.original_live_acknowledged(outcome, completion.pending.entry, gap)
            cells = dict(zip(archive._original_archive_issue.__code__.co_freevars,
                             archive._original_archive_issue.__closure__))
            held = cells['claims'].cell_contents[id(emitted[0][0])]
            assert held[0]() is held[1][0]() is emitted[0][0]
            assert held[1][1]() is emitted[0][1] and len(held[1][3]) > 9
            paid, = bundle.client._attempt_reservation_store.reported()
            # Owner attempts identify review lifetimes; SDK attempts identify invoices.
            owner = receipts[0].owner
            assert paid['work_id'] == 'review:' + owner.pass_id
            assert paid['beneficiaries'] == [owner.pass_id]
            descriptor = completion.pending.entry.review_claims['ordinary_initial_publication']
            contributor, = descriptor['contributors']
            assert contributor['attempt_id'] == owner.attempt_id
            assert contributor['pass_id'] == owner.pass_id
            assert contributor['owner_generation'] == owner.generation
            assert contributor['occurrence'] == list(owner.occurrence)
            assert contributor['unknown_holds'] == []
            assert contributor['reported_attempts'] == [{key: paid[key] for key in (
                'attempt_id', 'call_id', 'provider', 'model', 'cost_usd',
                'tokens_in', 'tokens_out', 'tokens_total')}]
            # Stored attempt_id is the primary-owner association; the signed
            # invoice carries the client-minted accounting attempt id, joined
            # through the archive's reported_attempt_ids — never the same id.
            saved, omitted = archive.load_original_binary_archives(config.out_dir)
            assert omitted == 0 and len(saved) == 1
            assert saved[0]['attempt_id'] == receipts[0].owner.attempt_id
            assert saved[0]['reported_attempt_ids'] == [paid['attempt_id']]
            assert bundle.client._attempt_reservation_store.pending() == []
            assert result.total_cost_usd == pytest.approx(bundle.client.reported_spend_usd)
            assert bundle.client.reported_spend_usd > 0
            case = archive_case()
            actual_writer = record.append_audit_log
            attempted = []
            if source_fault == 'intake_write':
                def controlled_writer(path, event):
                    if path == case.out and event.get('action') == 'returned_assessment_intake':
                        attempted.append(True)
                        raise OSError('controlled source intake with real unrelated binary enrollment')
                    return actual_writer(path, event)
                monkeypatch.setattr(record, 'append_audit_log', controlled_writer)
            source_phase.append(True)
            try:
                intake_and_publish(case, monkeypatch)
            finally:
                source_phase.clear()
                monkeypatch.setattr(record, 'append_audit_log', actual_writer)
            assert checks == []
            assert injected == [primitive_names] and foreign_calls == []
            assert active_injection == []
            rows = assessment_record.load_assessment_records(case.out)['records']
            assert rows and all(row['authoritative'] is False for row in rows)
            if source_fault == 'healthy':
                saved, = [row for row in rows if row['state'] == 'recorded']
                assert saved['body'] == BODY and saved['claims']
                assert attempted == []
            else:
                assert attempted == [True]
                assert not any(row['state'] == 'recorded' and row.get('claims') for row in rows)
            assert module.current() and read.current()
            assert len(bundle.state['requests']) == 1
            caps(bundle)
    finally:
        observer.close()
        restore_aliases()
    assert not archive._RETURNS and not archive._COPIES
