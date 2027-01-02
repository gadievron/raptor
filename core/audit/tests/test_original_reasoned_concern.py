"""Genuine SDK/cold G controls for unchanged reasoned retention."""
from dataclasses import replace
import json

import pytest
from core.audit import orchestrator as orch
from core.audit import ordinary_primary_publication as publication
from core.audit import ordinary_primary_native as native
from core.audit.primary_review_input import SourceFoundationUnavailable
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor, closed_optional_metadata as closed_optional_metadata,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.coverage import journal


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('array_only', [False, True])
def test_actual_sdk_acknowledged_reasoned_concern_keeps_same_object(sdk_clients, tmp_path, array_only):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        payload = ({'hypothesis': '', 'hypotheses': [
            {'mechanism': 'Unverified concern', 'confidence': 'high'},
            {'mechanism': 'Second explicit concern', 'confidence': 'high'}]} if array_only else None)
        outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle,
            status='finding', payload_update=payload)
        assert outcome.status == 'suspicious'
        committed = publication.require_original_completion_or_publication(outcome)
        ticket = committed.pending.ticket
        assert native.original_affirmative_concern(ticket.evidence, ticket.receipt, ticket.native) == (
            'finding', ('Second explicit concern', 'Unverified concern') if array_only else ('Unverified concern',))
        before = (outcome.body, json.dumps(outcome.review_result, sort_keys=True),
                  result.reviewed, result.suspicious, result.total_cost_usd,
                  bundle.client.reported_spend_usd)
        assert publication.current_reasoned_concern_view(outcome) is None
        assert not publication.retain_original_reasoned_concern(result, config, outcome)
        orch._resolve_gate_demoted(result, config)
        assert result.outcomes[0] is outcome and outcome.status == 'suspicious'
        assert before == (outcome.body, json.dumps(outcome.review_result, sort_keys=True),
                          result.reviewed, result.suspicious, result.total_cost_usd,
                          bundle.client.reported_spend_usd)
        assert len(journal.load_entries(config.out_dir, fresh=True)) == 1
        assert publication.require_original_completion_or_publication(outcome) is committed
        assert publication.original_live_acknowledged(outcome, committed.pending.entry, gap)
        assert len(bundle.state['requests']) == len(receipts) == 1
        assert bundle.client._attempt_reservation_store.pending() == []
        view = publication.current_reasoned_concern_view(outcome)
        assert view['mechanical_proof'] is view['authoritative'] is False
        from core.audit.findings_export import export_findings, write_graded_findings
        exported = export_findings(result.outcomes)
        finding, = exported['findings']
        assert finding['assessment_publication'] == view
        assert not finding['discovery']['confirmed_by']
        write_graded_findings(exported, config.out_dir)
        (config.out_dir / 'findings.json').write_text(json.dumps(exported['findings']))
        from core.audit.report import generate_report
        from core.audit.report_document import build_audit_document
        from core.reporting.renderers import get_renderer
        report = generate_report(config.out_dir)
        _, document = build_audit_document(report, config.out_dir)
        rendered = get_renderer('markdown').render(document).content.decode()
        assert 'Reasoned review only' in rendered
        assert 'no mechanical proof' in rendered
        orch._resolve_gate_demoted(result, config)
        assert result.outcomes[0] is outcome and len(journal.load_entries(config.out_dir, fresh=True)) == 1
        copied = replace(outcome)
        copied.review_result = dict(outcome.review_result, assessment_publication=view)
        assert publication.current_reasoned_concern_view(copied) is None
        assert 'assessment_publication' not in export_findings([copied])['findings'][0]
        runtime._assessment_owners.close()
        assert publication.current_reasoned_concern_view(outcome) is None


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('fault', ['source', 'new_owner', 'copied', 'donor_config',
                                  'unknown', 'composition', 'retired', 'foreign_list',
                                  'foreign_lock', 'foreign_occurrence', 'duplicate',
                                  'unknown_storage', 'publication_storage', 'view_storage'])
def test_actual_sdk_reasoned_retention_refuses_changed_join(sdk_clients, tmp_path, fault):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle, status='finding')
        assert outcome.status == 'suspicious'
        committed = publication.require_original_completion_or_publication(outcome)
        owner = committed.pending.ticket.receipt.owner
        selected_config = config
        if fault == 'source':
            path = config.target_path / 'unit.py'
            path.write_text(path.read_text() + '# changed\n')
        elif fault == 'new_owner':
            assert runtime._assessment_owners.begin(receipts[0].origin, 'a' * 32, config,
                primary_input_required=True) is not None
        elif fault == 'copied':
            result.outcomes[0] = replace(outcome)
        elif fault == 'donor_config':
            selected_config = replace(config)
        elif fault == 'unknown':
            runtime._unknown_calls.add(owner.occurrence)
        elif fault == 'composition':
            outcome.review_result['from_composition'] = True
        elif fault == 'retired':
            runtime._assessment_owners.close()
        elif fault == 'foreign_list':
            class ForeignList(list):
                def __iter__(self):
                    raise AssertionError('foreign iteration must never execute')
            result.outcomes = ForeignList(result.outcomes)
        elif fault == 'foreign_lock':
            class ForeignLock:
                def acquire(self, **kwargs):
                    raise AssertionError('foreign lock must never execute')
            result._lock = ForeignLock()
        elif fault == 'foreign_occurrence':
            class ForeignOccurrence:
                def __eq__(self, other):
                    raise AssertionError('foreign occurrence equality must never execute')
            other = replace(outcome, file=ForeignOccurrence())
            result.outcomes.append(other)
        elif fault == 'duplicate':
            result.outcomes.append(replace(outcome))
        elif fault == 'unknown_storage':
            class ForeignSet(set):
                def __contains__(self, value):
                    raise AssertionError('foreign membership must never execute')
            runtime._unknown_calls = ForeignSet(runtime._unknown_calls)
        else:
            class ForeignDict(dict):
                def get(self, *args):
                    raise AssertionError('foreign mapping read must never execute')
            if fault == 'publication_storage':
                owner.registry.primary_publications = ForeignDict(owner.registry.primary_publications)
            else:
                owner.registry.published = ForeignDict(owner.registry.published)
        try:
            orch._resolve_gate_demoted(result, selected_config)
        except (SourceFoundationUnavailable, ValueError):
            pass  # Existing original G currentness fails before policy admission.
        assert publication.current_reasoned_concern_view(result.outcomes[0]) is None
        assert not owner.registry.published
        assert len(bundle.state['requests']) == 1


@pytest.mark.fresh_process
@pytest.mark.slow
def test_raw_clean_counter_is_not_affirmative_model_concern(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle,
            status='clean', escalate_clean=True, payload_update={
                'hypothesis': 'Machine lead after model clean',
                'counter_hypothesis': 'An attacker supplies an unbounded length that overflows the destination.'})
        committed = publication.require_original_completion_or_publication(outcome)
        ticket = committed.pending.ticket
        assert ticket.native.status == 'suspicious'
        assert ticket.native.review_result['counter_escalated'] is True
        # Genuine default-policy machine escalation may complete custody, but
        # it is not an affirmative model concern or model-judgment basis.
        history = ticket.native.review_result['review_claims']
        assert type(history['review']['origin']['source_identity']['version']) is list
        assert 'assessment_basis' not in history and 'assessment_basis' not in history['review']
        from core.audit.original_glance_members import _native_result_witness
        assert len(_native_result_witness(history)) == 64
        assert native.original_affirmative_concern(ticket.evidence, ticket.receipt, ticket.native) is None
        orch._resolve_gate_demoted(result, config)
        assert publication.current_reasoned_concern_view(result.outcomes[0]) is None
        assert not receipts[0].owner.registry.published
        assert len(bundle.state['requests']) == 1


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_refinement_current_fresh_affirmative_concern_can_retain(sdk_clients, tmp_path):
    from core.audit.tests.test_original_G_default_generations import refinement
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle,
            statuses=('suspicious', 'finding'), configure=refinement)
        assert outcome.status == 'suspicious' and len(receipts) == 2
        completion = publication.require_original_completion_or_publication(outcome)
        assert completion.pending.ticket.generation_projection is not None
        assert completion.pending.ticket.receipt is receipts[1]
        before = bundle.client.reported_spend_usd
        orch._resolve_gate_demoted(result, config)
        assert result.outcomes[0] is outcome
        assert publication.current_reasoned_concern_view(outcome)['mechanical_proof'] is False
        assert bundle.client.reported_spend_usd == before
        assert publication.require_original_completion_or_publication(outcome) is completion


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('payload', [
    {'hypothesis': '', 'body': 'An overflow is mentioned only in body text.'},
    {'status': 'clean', 'hypothesis': '', 'hypotheses': [
        {'mechanism': 'NoVuln model-clean theory', 'confidence': 'high'}]},
])
def test_actual_raw_negative_or_body_only_is_not_affirmative(sdk_clients, tmp_path, payload):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle,
            status='finding', payload_update=payload)
        completion = publication.require_original_completion_or_publication(outcome)
        ticket = completion.pending.ticket
        assert native.original_affirmative_concern(ticket.evidence, ticket.receipt, ticket.native) is None
        orch._resolve_gate_demoted(result, config)
        assert publication.current_reasoned_concern_view(result.outcomes[0]) is None
        assert not receipts[0].owner.registry.published
        assert len(bundle.state['requests']) == 1


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('where', ['epoch', 'carrier_values'])
def test_actual_sdk_callback_cannot_reenroll_rebased_storage(sdk_clients, tmp_path, where):
    from core.audit.knowledge_calls import KnowledgeCallRefused
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        result = orch.OrchestratorResult()
        substitutions = []
        def configure(config, shared, gap):
            previous = bundle.state['handler']
            def actual_wire(request):
                previous(request)
                epoch = publication._epoch()
                assert epoch is not None
                carrier = publication._g_read(epoch, 'reasoned_storage')
                registry = runtime._assessment_owners
                runtime._unknown_calls = set(runtime._unknown_calls)
                registry.primary_publications = dict(registry.primary_publications)
                registry.published = dict(registry.published)
                fresh = publication._capture_reasoned_storage(runtime)
                if where == 'epoch':
                    publication._g_write(epoch, 'reasoned_storage', fresh)
                else:
                    publication._g_write(carrier, 'values', publication._g_read(fresh, 'values'))
                assert not publication._reasoned_storage_current(epoch)
                substitutions.append(True)
            bundle.state['handler'] = actual_wire
        with pytest.raises((KnowledgeCallRefused, SourceFoundationUnavailable, ValueError)):
            invoke_actual_processor(runtime, config, bundle, status='finding',
                configure=configure, prior_result=result)
        assert substitutions == [True] and len(bundle.state['requests']) == 1
        assert not runtime._assessment_owners.published
        assert not runtime._assessment_owners.primary_publications
        assert all(publication.current_reasoned_concern_view(value) is None for value in result.outcomes)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('where', ['property', 'foreign_key'])
def test_actual_sdk_owner_occurrence_substitution_never_calls_foreign_code(
        sdk_clients, tmp_path, monkeypatch, where):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle, status='finding')
        completion = publication.require_original_completion_or_publication(outcome)
        owner = completion.pending.ticket.receipt.owner
        original_key = owner.occurrence
        assert publication.current_reasoned_concern_view(outcome) is None
        journal_before = {path.name: path.read_bytes()
                          for path in journal.journal_shard_paths(config.out_dir)}
        assert journal_before
        registered_before = tuple(runtime._assessment_owners.primary_publications.items())
        spend_before = bundle.client._attempt_reservation_store.known_spend_usd
        callbacks = []
        def foreign(*args):
            callbacks.append(True)
            raise AssertionError('owner getter/hash/equality must never execute')
        with monkeypatch.context() as patch:
            if where == 'property':
                patch.setattr(type(owner), 'occurrence', property(foreign), raising=False)
            else:
                class Foreign:
                    __hash__ = foreign
                    __eq__ = foreign
                object.__setattr__(owner, 'occurrence', (Foreign(), 'caller', 3))
            try:
                try:
                    orch._resolve_gate_demoted(result, config)
                except (SourceFoundationUnavailable, ValueError):
                    pass  # Early denial is allowed; safe unissued DATA is too.
                # The resolver's advisory policy need not throw. The actual
                # authority reader MUST refuse before any foreign owner read.
                with pytest.raises(SourceFoundationUnavailable) as unavailable:
                    publication.require_original_completion_or_publication(outcome)
                assert str(unavailable.value) == "original_ordinary_G_completion_or_publication_unavailable"
                assert publication.current_reasoned_concern_view(outcome) is None
                for resolved in result.outcomes:
                    assert publication.current_reasoned_concern_view(resolved) is None
                    assert resolved.status in ('suspicious', 'dark', 'dormant')
                    with pytest.raises(SourceFoundationUnavailable):
                        publication.require_original_completion_or_publication(resolved)
                registered = runtime._assessment_owners.primary_publications
                assert len(registered) == len(registered_before)
                assert all(dict.get(registered, key) is value
                           for key, value in registered_before)
                assert journal_before == {path.name: path.read_bytes()
                    for path in journal.journal_shard_paths(config.out_dir)}
                assert bundle.client._attempt_reservation_store.known_spend_usd == spend_before
                assert bundle.client._attempt_reservation_store.pending() == []
                assert callbacks == []
                assert not runtime._assessment_owners.published
            finally:
                if where == 'foreign_key':
                    object.__setattr__(owner, 'occurrence', original_key)
        # Restoring the genuine owner revives only the same paid original ACK,
        # never a new publication created by the hostile resolver invocation.
        assert publication.require_original_completion_or_publication(outcome) is completion
        assert len(bundle.state['requests']) == 1


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('primary', ['', 'Withdrawn concern', 'WITHDRAWN CONCERN '])
def test_actual_sdk_explicitly_refuted_mechanism_cannot_retain(sdk_clients, tmp_path, primary):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle,
            status='finding', payload_update={
                'hypothesis': primary,
                'hypotheses': [{'mechanism': 'Withdrawn concern', 'confidence': 'refuted'}]})
        completion = publication.require_original_completion_or_publication(outcome)
        ticket = completion.pending.ticket
        assert native.original_affirmative_concern(ticket.evidence, ticket.receipt, ticket.native) is None
        before = bundle.client.reported_spend_usd
        orch._resolve_gate_demoted(result, config)
        assert publication.current_reasoned_concern_view(result.outcomes[0]) is None
        assert not receipts[0].owner.registry.published
        assert len(bundle.state['requests']) == 1
        assert bundle.client.reported_spend_usd == before


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('where', ['runtime', 'registry'])
def test_actual_sdk_live_view_never_gets_a_lock_property_after_physical(
        sdk_clients, tmp_path, monkeypatch, where):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle, status='finding')
        orch._resolve_gate_demoted(result, config)
        assert publication.current_reasoned_concern_view(outcome) is not None
        target = config.target_path / 'unit.py'
        original_bytes = target.read_bytes()
        registry = runtime._assessment_owners
        saved_lock = runtime._lock if where == 'runtime' else registry.lock
        callbacks = []
        def transparent_lock(instance):
            callbacks.append(True)
            target.write_bytes(original_bytes + b'# forbidden lock getter mutation\n')
            return saved_lock
        original = publication._current_cold_reasoned
        with monkeypatch.context() as patch:
            def after_physical(*args, **kwargs):
                data = original(*args, **kwargs)
                if data is not None:
                    kind, name = (type(runtime), '_lock') if where == 'runtime' else (type(registry), 'lock')
                    patch.setattr(kind, name, property(transparent_lock), raising=False)
                return data
            patch.setattr(publication, '_current_cold_reasoned', after_physical)
            assert publication.current_reasoned_concern_view(outcome) is None
            assert callbacks == [] and target.read_bytes() == original_bytes
        assert len(bundle.state['requests']) == 1


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_sdk_strong_storage_stays_alive_until_unlocked_close_cleanup(sdk_clients, tmp_path):
    from weakref import ref
    from core.audit.assessment_publication import _RUN_OWNER_LOCK
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle, status='finding')
        completion = publication.require_original_completion_or_publication(outcome)
        epoch = completion.pending.ticket.epoch
        carrier = publication._g_read(epoch, 'reasoned_storage')
        record = publication._g_read(carrier, 'values')
        assert publication._identity_get(publication._EPOCHS, epoch)[5] is record
        runtime_lock, registry_lock = record[7], record[8]
        releases = []
        class Sentinel:
            def __del__(self):
                releases.append((publication._LOCK._is_owned(), _RUN_OWNER_LOCK._is_owned(),
                                 runtime_lock._is_owned(), registry_lock._is_owned()))
        sentinel = Sentinel()
        sentinel_ref = ref(sentinel)
        record[6][('held', 'sentinel', 0)] = sentinel
        runtime._assessment_owners.published = {}
        fresh = publication._capture_reasoned_storage(runtime)
        publication._g_write(epoch, 'reasoned_storage', fresh)
        del carrier, record, sentinel
        assert sentinel_ref() is not None  # Actual old container survives, not its ID.
        assert not publication._reasoned_storage_current(epoch)
        assert publication.current_reasoned_concern_view(outcome) is None
        before = bundle.client.reported_spend_usd
        runtime.close('strong-storage-lifecycle-test')
        assert publication._identity_get(publication._EPOCHS, epoch) is None
        assert sentinel_ref() is None and releases == [(False, False, False, False)]
        runtime.close('idempotent-strong-storage-lifecycle-test')
        assert len(bundle.state['requests']) == 1 and bundle.client.reported_spend_usd == before
        assert publication.current_reasoned_concern_view(outcome) is None


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_close_revokes_only_its_own_original_epoch(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path / 'first', token_cap=30000) as (first, first_config, _, first_bundle):
        first_outcome, _, _, _ = invoke_actual_processor(first, first_config, first_bundle)
        first_epoch = publication.require_original_completion_or_publication(first_outcome).pending.ticket.epoch
        with original_native_case(sdk_clients, tmp_path / 'second', token_cap=30000) as (second, second_config, _, second_bundle):
            second_outcome, _, _, _ = invoke_actual_processor(second, second_config, second_bundle)
            second_commit = publication.require_original_completion_or_publication(second_outcome)
            second_epoch = second_commit.pending.ticket.epoch
            first.close('own-epoch-cleanup')
            assert publication._identity_get(publication._EPOCHS, first_epoch) is None
            assert publication._identity_get(publication._EPOCHS, second_epoch) is not None
            assert publication.require_original_completion_or_publication(second_outcome) is second_commit
            assert len(first_bundle.state['requests']) == len(second_bundle.state['requests']) == 1
