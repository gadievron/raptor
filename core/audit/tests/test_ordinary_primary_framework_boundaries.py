"""UNRUN framework boundaries; no default-generation qualification."""
import gc
import sys
from weakref import ref
import pytest
from core.audit import ordinary_primary_publication as pub
from core.audit import primary_review_input as primary
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor
from core.audit.tests.test_ordinary_primary_native import _invoke
from core.audit.orchestrator import ReviewOutcome
from core.audit.assessment_publication import _RUN_OWNER_LOCK
from core.coverage import ordinary_commit as commit, journal
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.parametrize('kind', ['dict', 'list'])
def test_owned_pin_foreign_insert_never_invokes_comparison(kind):
    calls = []
    class Foreign:
        __hash__ = object.__hash__
        def __eq__(self, other):
            calls.append('eq')
            raise AssertionError('foreign equality')
        def __lt__(self, other):
            calls.append('lt')
            raise AssertionError('foreign ordering')
        __gt__ = __lt__
    value = {'safe': 1} if kind == 'dict' else ['safe']
    changed = []
    def trace(frame,event,arg):
        if (event == 'call' and frame.f_code.co_name == 'visit'
                and frame.f_globals is vars(commit) and frame.f_locals.get('item') is value and not changed):
            if kind == 'dict':
                value[Foreign()] = 1
            else:
                value.append(Foreign())
            changed.append(True)
        return trace
    previous = sys.gettrace()
    sys.settrace(trace)
    try:
        with pytest.raises(ValueError):
            commit._g_builtin_pin(value)
    finally:
        sys.settrace(previous)
    assert changed == [True] and calls == []


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_sdk_copy_never_uses_replaced_outcome_constructor(tmp_path,sdk_clients,monkeypatch):
    with original_native_case(sdk_clients,tmp_path) as (runtime,config,ctx,bundle):
        outcome,receipts,observations = _invoke(runtime,config,ctx,bundle)
        assert observations[0]['observed'] is True
        copied = pub._copy_outcome(outcome)
        assert copied is not outcome and pub._ticket(copied) is None
        assert pub._same_material(copied,pub._material(outcome))
        calls = []
        def foreign(self,*args,**kwargs):
            calls.append(_RUN_OWNER_LOCK._is_owned())
            raise AssertionError('foreign constructor')
        monkeypatch.setattr(ReviewOutcome,'__init__',foreign)
        with pytest.raises(ValueError):
            pub._copy_outcome(outcome)
        assert calls == [] and len(bundle.state['requests']) == 1
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('field', ['stage', 'equality'])
def test_original_private_ticket_layout_rejects_callbacks_on_int_registry(
        tmp_path,sdk_clients,monkeypatch,field):
    with original_native_case(sdk_clients,tmp_path, token_cap=30000) as (runtime,config,ctx,bundle):
        with pub._original_ordinary_g_candidate(config,runtime):
            outcome,_result,_gap,_receipts = invoke_actual_processor(runtime,config,bundle)
            publication = primary._require_completion_or_publication(outcome)
            ticket = publication.pending.ticket
            callbacks = []
            def foreign(*args):
                callbacks.append(_RUN_OWNER_LOCK._is_owned())
                raise AssertionError('foreign private ticket callback')
            if field == 'stage':
                monkeypatch.setattr(type(ticket),'stage',property(foreign))
            else:
                monkeypatch.setattr(type(ticket),'__eq__',foreign)
            with _RUN_OWNER_LOCK:
                with pytest.raises(ValueError):
                    pub._ticket(outcome)
            assert callbacks == [] and len(bundle.state['requests']) == 1
            assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_commit_graph_mutation_does_not_make_global_weak_custody_own_runtime(
        tmp_path,sdk_clients):
    watched = []
    def one_case():
        with original_native_case(sdk_clients,tmp_path, token_cap=30000) as (runtime,config,ctx,bundle):
            with pub._original_ordinary_g_candidate(config,runtime):
                outcome,_result,_gap,receipts = invoke_actual_processor(runtime,config,bundle)
                publication = primary._require_completion_or_publication(outcome)
                publication.raw['foreign'] = receipts[0]
                with pytest.raises(ValueError):
                    pub.original_commit_payload(publication)
                watched.extend((ref(runtime),ref(receipts[0]),ref(outcome),ref(publication),ref(publication.pending)))
                assert len(bundle.state['requests']) == 1 and bundle.client.reported_spend_usd > 0
                assert bundle.client.config.max_cost_per_scan == .12
                assert bundle.client._attempt_reservation_store.pending() == []
                bundle.state['handler'] = None
                bundle.state['transform'] = None
    one_case()
    gc.collect()
    assert len(watched) == 5 and all(pointer() is None for pointer in watched)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_g_commit_entry_property_is_refused_without_getter(
        tmp_path,sdk_clients,monkeypatch):
    with original_native_case(sdk_clients,tmp_path, token_cap=30000) as (runtime,config,ctx,bundle):
        with pub._original_ordinary_g_candidate(config,runtime):
            outcome,_result,_gap,_receipts = invoke_actual_processor(runtime,config,bundle)
            publication = primary._require_completion_or_publication(outcome)
            callbacks = []
            def foreign(self):
                callbacks.append(_RUN_OWNER_LOCK._is_owned())
                raise AssertionError('foreign journal getter')
            monkeypatch.setattr(journal.ReviewJournalEntry,'body',property(foreign),raising=False)
            with _RUN_OWNER_LOCK:
                with pytest.raises(ValueError):
                    pub._entry_pin(publication.pending.entry)
            assert not commit.row_admitted(publication.pending.entry,out_dir=config.out_dir)
            assert callbacks == [] and len(bundle.state['requests']) == 1
            assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('target', ['initializer', 'setter'])
def test_real_postwrite_cas_private_constructor_never_invokes_user_code(
        tmp_path,sdk_clients,monkeypatch,target):
    callbacks,changed = [],[]
    original = pub._processed_physical
    def after_actual_physical(ticket,outcome, *, pending=None):
        value = original(ticket,outcome,pending=pending)
        if value and pub._g_read(ticket,'stage') == 'writing' and not changed:
            assert not _RUN_OWNER_LOCK._is_owned()
            def foreign(*args):
                callbacks.append(_RUN_OWNER_LOCK._is_owned())
                raise AssertionError('private constructor/setter callback')
            if target == 'initializer':
                monkeypatch.setattr(pub._Committed,'__init__',foreign)
            else:
                monkeypatch.setattr(pub._Committed,'payload',property(lambda _: None,foreign))
            changed.append(True)
        return value
    monkeypatch.setattr(pub,'_processed_physical',after_actual_physical)
    with original_native_case(sdk_clients,tmp_path, token_cap=30000) as (runtime,config,ctx,bundle):
        with pub._original_ordinary_g_candidate(config,runtime):
            invoke_actual_processor(runtime,config,bundle)
            assert changed == [True] and callbacks == []
            assert not runtime._assessment_owners.primary_publications
            assert not list((config.out_dir/'ordinary-commits').glob('*.json'))
            loaded = journal.load_entries_checked(config.out_dir,fresh=True)
            assert not loaded.complete and loaded.ordinary_pending == 1
            assert len(bundle.state['requests']) == 1 and bundle.client.reported_spend_usd > 0
            assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.fresh_process
@pytest.mark.slow
def test_observed_g_row_cannot_erase_descriptor_to_become_legacy_reuse(
        tmp_path,sdk_clients):
    from core.audit.verdict_reuse import outcome_from_entry
    with original_native_case(sdk_clients,tmp_path, token_cap=30000) as (runtime,config,ctx,bundle):
        with pub._original_ordinary_g_candidate(config,runtime):
            outcome,_result,_gap,_receipts = invoke_actual_processor(runtime,config,bundle)
            row, = journal.load_entries(config.out_dir,fresh=True)
            assert commit.row_admitted(row,out_dir=config.out_dir)
            import copy
            signed_history = copy.deepcopy(row.review_claims)
            signed_integrity = row.integrity
            row.review_claims.pop(commit.KEY)
            assert commit.has_descriptor(row)  # Sticky denial only; no authority.
            assert not commit.row_admitted(row,out_dir=config.out_dir)
            assert not journal.is_function_grade(row)
            with pytest.raises(ValueError):
                outcome_from_entry(row)
            latest = journal.latest_entry(config.out_dir,row.key)
            assert latest is not row and latest is not None
            assert latest.review_claims == signed_history
            assert latest.integrity == signed_integrity
            assert commit.has_descriptor(latest)
            assert commit.row_admitted(latest, out_dir=config.out_dir)
            with pytest.raises(ValueError):
                outcome_from_entry(latest)
            assert not commit.row_admitted(row, out_dir=config.out_dir)
            assert len(bundle.state['requests']) == 1


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_acknowledged_display_passes_original_ticket_receipt(
        tmp_path, sdk_clients):
    from core.audit import orchestrator as orch

    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        observations = []
        copy_code = pub._copy_outcome.__code__
        display_code = orch._record_acknowledged_outcome.__code__
        previous = sys.getprofile()

        def observe(frame, event, value):
            if previous is not None:
                previous(frame, event, value)
            if (event == 'call' and frame.f_code is copy_code
                    and frame.f_back.f_code is display_code):
                ticket = frame.f_back.f_locals['ticket']
                observations.append((frame.f_locals['incoming'],
                    frame.f_locals['binary_receipt'], pub._g_read(ticket, 'receipt')))

        try:
            sys.setprofile(observe)
            with pub._original_ordinary_g_candidate(config, runtime):
                outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle)
                committed = primary._require_completion_or_publication(outcome)
                assert pub.original_live_acknowledged(outcome, committed.pending.entry, gap)
                assert result.outcomes == [outcome] and outcome.status == 'clean'
        finally:
            sys.setprofile(previous)
        assert len(observations) == 1
        incoming, supplied, original = observations[0]
        assert incoming is outcome and supplied is original and original is receipts[0]
        assert len(bundle.state['requests']) == 1
        assert bundle.client._attempt_reservation_store.pending() == []
        rows = journal.load_entries(config.out_dir, fresh=True)
        assert len(rows) == 1 and rows[0].body == outcome.body
        assert commit.row_admitted(rows[0], out_dir=config.out_dir)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('supplied', ['missing', 'source-receipt', 'foreign'])
def test_original_copy_still_refuses_unissued_binary_family_without_getters(
        tmp_path, sdk_clients, supplied):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        outcome, receipts, observations = _invoke(runtime, config, ctx, bundle)
        assert observations[0]['observed'] is True
        calls = []

        class Foreign:
            def __getattribute__(self, name):
                calls.append(name)
                raise AssertionError('foreign binary receipt getter')

        original_scope = outcome.binary_publication_scope
        marker = Foreign()
        receipt = None if supplied == 'missing' else receipts[0] if supplied == 'source-receipt' else marker
        try:
            # Corrupt only this genuine source result's family marker. It must
            # not be upgraded into a native binary result by any receipt input.
            object.__setattr__(outcome, 'binary_publication_scope', marker)
            with pytest.raises(ValueError, match='ordinary_G_unsupported_incoming_family'):
                pub._copy_outcome(outcome, binary_receipt=receipt)
        finally:
            object.__setattr__(outcome, 'binary_publication_scope', original_scope)
        assert calls == []
        assert len(bundle.state['requests']) == 1
        assert bundle.client._attempt_reservation_store.pending() == []
