"""UNRUN proposal: original source panel, real shared SDKMock/governors/G ACK.

No receipt/lease/owner construction, native guard replacement or funded second
SDK fixture is used. Root must run these after sequential canonical integration.
"""
import pytest
from threading import Barrier

from core.audit import ordinary_primary_publication as publication
from core.audit import original_panel_handoff as panel
from core.audit.llm_review import make_review_fn
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, SOURCE_ONLY_REVIEW_SCHEMA,
)
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor, actual_row, closed_optional_metadata as closed_optional_metadata,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def configure_panel_width(config):
    config.models = ['gpt-4o-mini', 'gpt-4.1-mini']
    config.multi_model = True
    config.adversarial = False
    config.profile = 'deployed'


def configure_panel(bundle, config, shared, gap):
    configure_panel_width(config)
    config.review_fns_by_model = {
        model: make_review_fn(bundle.client, model_name=model,
            system_prompt='Inspect supplied source; return bounded source-test JSON.',
            schema={**SOURCE_ONLY_REVIEW_SCHEMA, 'properties': {
                **SOURCE_ONLY_REVIEW_SCHEMA['properties'],
                'status': {'type':'string', 'enum':['clean','suspicious','finding']},
                'hypothesis': {'type':'string'}}}, escalate_clean=False)
        for model in config.models
    }


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_members_share_outer_unit_wallet_and_publish_one_G_ack(sdk_clients, tmp_path, monkeypatch):
    with original_native_case(sdk_clients, tmp_path, token_cap=65000,
                             model_name='gpt-4o-mini', include_unrelated=True,
                             before_runtime_configure=configure_panel_width, additional_model_names=('gpt-4.1-mini',)) as (runtime, config, ctx, bundle):
        observed = []
        quotes = []
        wire_barrier = Barrier(2)
        annotation_barrier = Barrier(2)
        from core.audit import ordinary_primary_native as native
        actual_annotation = native.begin_original_primary_annotation
        def concurrent_annotation(*args, **kwargs):
            # Observational barrier around, never a replacement for, the
            # actual maintained annotation producer and all its checks.
            annotation_barrier.wait(timeout=15)
            held = [m['observation'] for _,m in panel._MEMBERS.values() if 'observation' in m]
            assert len(held) == 2 and held[0][1] is not held[1][1]
            return actual_annotation(*args, **kwargs)
        monkeypatch.setattr(native, 'begin_original_primary_annotation', concurrent_annotation)
        prior = bundle.state['handler']
        def at_actual_wire(request):
            if prior is not None:
                prior(request)
            from core.audit.primary_review_input import _active_primary
            receipt = _active_primary.get()
            assert panel.original_panel_participant_current(receipt.owner)
            aggregate = runtime._assessment_owners.current[receipt.owner.occurrence]
            assert aggregate is config._assessment_publication_owners[receipt.owner.occurrence]
            assert aggregate is not receipt.owner
            observed.append((receipt, aggregate, receipt.unit_lease))
            pending = bundle.client._attempt_reservation_store.pending()
            assert pending and all(row['reservation_kind'] == 'prepared' for row in pending)
            assert sum(row['reservation_tokens'] for row in pending) <= 65000
            assert sum(row['reservation_usd'] for row in pending) <= 0.12
            quotes.append(tuple((row['attempt_id'],row['reservation_tokens'],row['reservation_usd']) for row in pending))
            from core.audit.knowledge_resume_runtime_hooks import original_controller
            controller = original_controller(runtime)
            gate = controller.metadata_gate(receipt.owner.occurrence)
            assert gate._is_owned() is False, 'unit WAL gate crossed into actual SDK wire'
            wire_barrier.wait(timeout=15)
            assert controller.state.floor(receipt.owner.occurrence)['calls'] == 2
            assert runtime._calls[receipt.owner.occurrence] == 2
        bundle.state['handler'] = at_actual_wire
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle,
                configure=lambda c, s, g: configure_panel(bundle, c, s, g))
            assert outcome.status == 'clean' and result.outcomes == [outcome]
            assert len(bundle.state['requests']) == len(observed) == len(receipts) == 2
            assert bundle.client._governed_calls == 2
            assert len(quotes) == 2
            assert len({attempt for group in quotes for attempt,_,_ in group}) == 2
            assert bundle.client.config.max_tokens_per_scan == 65000
            assert bundle.client.config.max_cost_per_scan == 0.12
            assert bundle.client.config.primary_model.max_tokens == 16
            assert bundle.client.config.max_calls_per_scan == 8
            assert all(bundle.client.config.config_for_model(m).max_tokens == 16 for m in config.models)
            assert observed[0][1] is observed[1][1]
            assert observed[0][2] is observed[1][2]
            assert observed[0][0].owner is not observed[1][0].owner
            assert observed[0][0].owner.attempt_id != observed[1][0].owner.attempt_id
            store = bundle.client._attempt_reservation_store
            assert not store.pending()
            settled = store.reported()
            assert len(settled) == 2 and all(row['outcome_event'] == 'call' for row in settled)
            assert store.known_spend_usd == pytest.approx(sum(row['cost_usd'] for row in settled))
            assert outcome.cost_usd == pytest.approx(sum(row['cost_usd'] for row in settled))
            row = actual_row(config)
            assert row.verdict == outcome.status
            from core.coverage.ordinary_commit import descriptor
            accounting = descriptor(row)
            assert accounting['disposition'] == 'actual-original-source-panel-completion'
            assert accounting['accounting_complete'] is True
            assert len(accounting['contributors']) == 2
            actual_ids = {r['attempt_id'] for r in settled}
            assert {r['attempt_id'] for c in accounting['contributors'] for r in c['reported_attempts']} == actual_ids
            with pytest.raises(ValueError, match='flow_original_native_member_ack_unavailable'):
                publication.capture_original_flow_member_ack(runtime,config,('unit.py','caller',3))
        # Processor has retired: genuine committed provenance stays readable,
        # while producer endpoints are sealed against replay.
        completion = publication.require_original_completion_or_publication(outcome)
        assert completion is not None
        assert all(state['sealed'] for _, state in panel._SESSIONS.values())


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('mode', ['copied_native', 'source_drift'])
def test_actual_paid_member_copy_or_stale_source_cannot_publish(sdk_clients, tmp_path,
                                                              monkeypatch, mode):
    with original_native_case(sdk_clients, tmp_path, token_cap=65000,
                             model_name='gpt-4o-mini', include_unrelated=True,
                             before_runtime_configure=configure_panel_width, additional_model_names=('gpt-4.1-mini',)) as (runtime, config, ctx, bundle):
        from core.audit import orchestrator as orch
        from core.audit.knowledge_calls import KnowledgeCallRefused
        original = orch._outcome_to_panel_result
        paid_native_returns = Barrier(2) if mode == 'source_drift' else None
        def corrupted(outcome, model_name, *, member=None):
            if mode == 'copied_native':
                from dataclasses import replace
                outcome = replace(outcome)
            else:
                # Both original member producers consumed their genuine paid
                # native returns before either source mutation. A sibling must
                # not still be validating input at its actual transport seam.
                paid_native_returns.wait(timeout=15)
                source = config.target_path / 'unit.py'
                source.write_text(source.read_text() + '\n# changed after paid native return\n')
            return original(outcome, model_name, member=member)
        monkeypatch.setattr(orch, '_outcome_to_panel_result', corrupted)
        with publication._original_ordinary_g_candidate(config, runtime):
            # Dispatcher may isolate refused members; actual processor must
            # retain a deferral or raise, and never admit a canonical G row.
            try:
                outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle,
                    configure=lambda c, s, g: configure_panel(bundle, c, s, g))
            except KnowledgeCallRefused:
                pass
            from core.coverage import journal
            assert not journal.load_entries(config.out_dir, fresh=True)
            assert bundle.state['requests'], 'negative must reach actual paid SDK'
            store = bundle.client._attempt_reservation_store
            assert len(store.reported()) == len(bundle.state['requests'])
            if mode == 'source_drift':
                assert len(store.reported()) == len(bundle.state['requests']) == 2
            assert not store.pending()


def test_foreign_owner_metadata_refuses_without_getter_callback():
    calls = []
    class Foreign:
        @property
        def registry(self):
            calls.append('getter')
            raise AssertionError('foreign owner getter ran')
    assert panel.original_assessment_owner_current(Foreign()) is False
    assert panel.original_panel_participant_current(Foreign()) is False
    assert calls == []


def test_original_panel_producer_is_in_required_source_fingerprint():
    from core.audit.knowledge_resume_normal import _CORE_REQUIRED_POLICY_NAMES
    assert 'core/audit/original_panel_handoff.py' in _CORE_REQUIRED_POLICY_NAMES
    assert 'core/audit/multi_review.py' in _CORE_REQUIRED_POLICY_NAMES
    assert 'core/llm/multi_model/dispatch.py' in _CORE_REQUIRED_POLICY_NAMES


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_suspicious_panel_final_resolution_rejournals_full_invoice_provenance(sdk_clients, tmp_path):
    from core.audit import orchestrator as orch
    from core.coverage import journal
    from core.coverage.ordinary_commit import descriptor, row_admitted
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,
            model_name='gpt-4o-mini',include_unrelated=True,
            before_runtime_configure=configure_panel_width, additional_model_names=('gpt-4.1-mini',)) as (runtime,config,ctx,bundle):
        with publication._original_ordinary_g_candidate(config,runtime):
            outcome,result,gap,receipts = invoke_actual_processor(runtime,config,bundle,
                status='suspicious',configure=lambda c,s,g:configure_panel(bundle,c,s,g))
            assert outcome.status == 'suspicious' and len(receipts) == 2
            original_invoices = {row['attempt_id'] for row in bundle.client._attempt_reservation_store.reported()}
            # Select the maintained final gate fallback branch, as in the
            # original target-only postprocessor control. Tool availability is
            # not a refutation: absent corroboration leaves this unresolved
            # panel dark while retaining both paid members and their provenance.
            orch._resolve_gate_demoted(result,config,available_tools={'joern':True})
            final = result.outcomes[0]
            assert final.status == 'dark'
            assert orch._rejournal_final_statuses(result,config) == 1
            assert publication.require_original_completion_or_publication(final) is not None
            entries = journal.load_entries(config.out_dir,fresh=True)
            assert len(entries) == 2 and entries[-1].verdict == 'dark'
            assert row_admitted(entries[-1],out_dir=config.out_dir)
            packet = descriptor(entries[-1])
            assert packet['accounting_complete'] is True and len(packet['contributors']) == 2
            assert packet['disposition'] == 'actual-original-source-panel-postloop-processing'
            assert packet['new_spend_usd'] == 0
            from core.audit.resume import journal_spend_usd
            actual_spend = bundle.client._attempt_reservation_store.known_spend_usd
            assert journal_spend_usd(config.out_dir) == pytest.approx(actual_spend)
            assert {r['attempt_id'] for c in packet['contributors'] for r in c['reported_attempts']} == original_invoices
            assert len(bundle.state['requests']) == bundle.client._governed_calls == 2
            assert not bundle.client._attempt_reservation_store.pending()
            from core.audit.report import generate_report
            from core.audit.report_document import build_audit_document
            report = generate_report(config.out_dir,target_path=config.target_path)
            context, document = build_audit_document(report,config.out_dir,target_path=config.target_path)
            assert report['findings_count'] == 0 and document.title == 'Audit Report'


@pytest.mark.slow
@pytest.mark.fresh_process
def test_panel_retirement_fault_cannot_leave_original_processor_epoch_active(sdk_clients,tmp_path,monkeypatch):
    import sys
    before = sys.getprofile()
    def original_fault(frame,event,arg):
        if before is not None:before(frame,event,arg)
        if frame.f_code is panel.retire_original_panel_epoch.__code__ and event == 'call':
            raise RuntimeError('injected panel retirement failure')
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,
            model_name='gpt-4o-mini',include_unrelated=True,
            before_runtime_configure=configure_panel_width,
            additional_model_names=('gpt-4.1-mini',)) as (runtime,config,ctx,bundle):
        with publication._original_ordinary_g_candidate(config,runtime):
            sys.setprofile(original_fault)
            try:
                with pytest.raises(RuntimeError,match='injected panel retirement failure'):
                    invoke_actual_processor(runtime,config,bundle,
                        configure=lambda c,s,g:configure_panel(bundle,c,s,g))
            finally:sys.setprofile(before)
        assert publication._EPOCH.get() is None
        assert runtime._unit_lease.get() is None
        assert len(bundle.state['requests']) == 2
        assert not bundle.client._attempt_reservation_store.pending()



def test_panel_metadata_fault_cannot_skip_original_runtime_close(sdk_clients,tmp_path,monkeypatch):
    import sys
    before = sys.getprofile()
    def original_fault(frame,event,arg):
        if before is not None:before(frame,event,arg)
        if frame.f_code is publication._PANEL_METADATA_CUSTODY[3][1] and event == 'call':
            raise RuntimeError('injected panel metadata cleanup failure')
    runtime = None
    sys.setprofile(original_fault)
    try:
        with pytest.raises(RuntimeError,match='injected panel metadata cleanup failure'):
            with original_native_case(sdk_clients,tmp_path) as (runtime,config,ctx,bundle):
                pass
    finally:sys.setprofile(before)
    assert runtime._closed is True
    assert runtime._issued_unit_leases == {}
    from core.audit.knowledge_resume_normal import original_normal_runtime
    assert original_normal_runtime(config) is None



@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('mutation',['closed','members','owner_pin','member_invoices'])
def test_paid_session_mutation_denies_without_foreign_callbacks_or_rebaseline(
        sdk_clients,tmp_path,monkeypatch,mutation):
    from core.audit import orchestrator as orch
    from core.audit.knowledge_calls import KnowledgeCallRefused
    from core.coverage import journal
    callbacks = []
    class Foreign:
        def __bool__(self):
            callbacks.append('bool')
            raise AssertionError('foreign bool executed')
        def __iter__(self):
            callbacks.append('iter')
            raise AssertionError('foreign iter executed')
        def __len__(self):
            callbacks.append('len')
            raise AssertionError('foreign len executed')
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,
            model_name='gpt-4o-mini',include_unrelated=True,
            before_runtime_configure=configure_panel_width,
            additional_model_names=('gpt-4.1-mini',)) as (runtime,config,ctx,bundle):
        barrier = Barrier(2)
        prior = bundle.state['handler']
        def both_paid(request):
            if prior is not None:
                prior(request)
            barrier.wait(timeout=15)
        bundle.state['handler'] = both_paid
        actual_converter = orch._outcome_to_panel_result
        def after_actual_native(outcome,model_name,*,member=None):
            # Real SDK, native receipt and annotation completed before this
            # observational fault point. No native producer/check is replaced.
            assert member is not None
            key, member_data = panel._MEMBERS[id(member)]
            session = member_data['session']
            state = panel._SESSIONS[id(session)][1]
            if mutation == 'member_invoices':
                prior_value = member_data['invoices']
                member_data['invoices'] = Foreign()
            else:
                prior_value = state[mutation]
                state[mutation] = Foreign()
            assert panel.original_panel_participant_current(member_data['owner']) is False
            assert callbacks == []
            # Restoring caller-visible DATA cannot refresh the independent
            # original custody pin or erase its permanent invalidation.
            if mutation == 'member_invoices':
                member_data['invoices'] = prior_value
            else:
                state[mutation] = prior_value
            assert panel.original_panel_participant_current(member_data['owner']) is False
            assert callbacks == []
            return actual_converter(outcome,model_name,member=member)
        monkeypatch.setattr(orch,'_outcome_to_panel_result',after_actual_native)
        with publication._original_ordinary_g_candidate(config,runtime):
            try:
                invoke_actual_processor(runtime,config,bundle,
                    configure=lambda c,s,g:configure_panel(bundle,c,s,g))
            except (KnowledgeCallRefused,ValueError):
                pass
        assert callbacks == []
        assert len(bundle.state['requests']) == 2
        store = bundle.client._attempt_reservation_store
        reported, pending = store.reported(),store.pending()
        assert len(reported) + len(pending) == 2
        assert all(row['reservation_tokens'] > 0 for row in pending)
        assert store.known_spend_usd == pytest.approx(sum(row['cost_usd'] for row in reported))
        assert not journal.load_entries(config.out_dir,fresh=True)


def test_panel_ticket_transition_has_separate_original_seal():
    assert publication._PANEL_TICKET_CODE is panel.bind_original_panel_outcome.__code__
    assert publication._PANEL_TICKET_CODE not in publication._TICKET_CODES
    assert publication._PANEL_TICKET_CODE not in publication._GENERATION_CODES
    def foreign_producer():
        pass
    with pytest.raises(ValueError,match='ordinary_G_panel_not_original_definition_epoch'):
        publication.seal_original_panel_ticket_producer(foreign_producer)


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize(('phase','mutation'),[
    ('physical','selected'),('physical','owner_pin'),('physical','members'),
    ('identity','member_invoices'),
])
def test_actual_last_native_checker_return_cannot_evade_final_custody_comparison(
        sdk_clients,tmp_path,monkeypatch,phase,mutation):
    import sys
    from core.audit import ordinary_primary_native as native
    from core.audit.knowledge_calls import KnowledgeCallRefused
    from core.coverage import journal
    from core.coverage.ordinary_commit import has_descriptor,row_admitted
    callbacks, triggered = [],[]
    class Foreign:
        def __bool__(self):
            callbacks.append('bool')
            raise AssertionError('foreign bool executed')
        def __iter__(self):
            callbacks.append('iter')
            raise AssertionError('foreign iter executed')
        def __len__(self):
            callbacks.append('len')
            raise AssertionError('foreign len executed')
    name = ('original_primary_outcome_physical_current' if phase == 'physical'
            else 'original_primary_outcome_identity_current')
    actual_checker = getattr(native,name)
    def after_actual_checker(*args,**kwargs):
        accepted = actual_checker(*args,**kwargs)
        caller = sys._getframe(1)
        if (accepted is True and not triggered
                and caller.f_code is panel.original_panel_decision_current.__code__):
            members = caller.f_locals['members']
            member = caller.f_locals['member']
            if member is members[-1][1]:
                # Genuine original checker already returned true for the LAST
                # accepted paid member. No check or currentness result is faked.
                state = caller.f_locals['state']
                triggered.append(True)
                if mutation == 'member_invoices':
                    member['invoices'] = Foreign()
                else:
                    state[mutation] = Foreign()
        return accepted
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,
            model_name='gpt-4o-mini',include_unrelated=True,
            before_runtime_configure=configure_panel_width,
            additional_model_names=('gpt-4.1-mini',)) as (runtime,config,ctx,bundle):
        monkeypatch.setattr(native,name,after_actual_checker)
        with publication._original_ordinary_g_candidate(config,runtime):
            try:
                invoke_actual_processor(runtime,config,bundle,
                    configure=lambda c,s,g:configure_panel(bundle,c,s,g))
            except (KnowledgeCallRefused,ValueError):
                pass
        assert triggered == [True] and callbacks == []
        assert len(bundle.state['requests']) == bundle.client._governed_calls == 2
        store = bundle.client._attempt_reservation_store
        assert len(store.reported()) == 2 and not store.pending()
        assert store.known_spend_usd == pytest.approx(sum(r['cost_usd'] for r in store.reported()))
        assert all(not has_descriptor(row) or not row_admitted(row,out_dir=config.out_dir)
                   for row in journal.load_entries(config.out_dir,fresh=True))


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault',['ordinary-stop','budget-stop','interrupt'])
def test_actual_post_WAL_abort_keeps_floor_releases_gate_and_refuses_copied_debit(
        sdk_clients,tmp_path,monkeypatch,fault):
    from copy import copy
    import threading
    from core.audit.knowledge_resume_journal import OriginalJournal,_PendingUnitDebit
    from core.audit.knowledge_calls import _Scope
    from core.audit.knowledge_resume_runtime_hooks import original_controller
    from core.llm.budget_errors import LLMBudgetExceededError
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,
            model_name='gpt-4o-mini',include_unrelated=True,
            before_runtime_configure=configure_panel_width,
            additional_model_names=('gpt-4.1-mini',)) as (runtime,config,ctx,bundle):
        controller = original_controller(runtime)
        key = ('unit.py','caller',3)
        gate = controller.metadata_gate(key)
        captured, stopped, failures = [],[],[]
        stop = (KeyboardInterrupt('post-WAL protected interrupt') if fault == 'interrupt'
            else LLMBudgetExceededError('post-WAL budget stop') if fault == 'budget-stop'
            else RuntimeError('post-WAL ordinary stop'))
        old = threading.getprofile()
        def observe(frame,event,arg):
            if old is not None:
                old(frame,event,arg)
            if (frame.f_code is OriginalJournal.prepare_unit_debit.__code__
                    and event == 'return' and type(arg) is _PendingUnitDebit and not captured):
                assert arg.controller is controller and arg.key == key
                assert gate._is_owned() is True
                assert controller.state.floor(key)['calls'] == 1
                assert runtime._calls.get(key,0) == 0
                clone = copy(arg)
                assert controller.commit_unit_debit(clone) is None
                controller.abandon_unit_debit(clone)
                assert controller._pending_unit_debits.get(id(arg)) is arg
                assert gate._is_owned() is True
                captured.append(arg)
            elif (captured and not stopped and frame.f_code is _Scope.validate.__code__
                    and event == 'return' and frame.f_locals.get('self') is captured[0].scope):
                assert arg is True and gate._is_owned() is True
                stopped.append(True)
                # The actual original pending debit and WAL already exist;
                # abort before its actual original counter CAS, without
                # constructing a lease/receipt or replacing an admission guard.
                raise stop
        threading.setprofile(observe)
        try:
            with publication._original_ordinary_g_candidate(config,runtime):
                try:
                    invoke_actual_processor(runtime,config,bundle,
                        configure=lambda c,s,g:configure_panel(bundle,c,s,g))
                except BaseException as error:
                    failures.append(error)
        finally:
            threading.setprofile(old)
        assert captured and stopped == [True]
        if fault == 'interrupt':
            assert failures and failures[0] is stop
        assert gate.acquire(timeout=5), 'post-WAL failure retained the unit gate'
        gate.release()
        assert runtime._calls.get(key,0) == 0
        assert controller.state.floor(key)['calls'] == 1
        assert key in runtime._unknown_calls
        assert controller._pending_unit_debits == {} and controller._committed_unit_debits == {}
        assert bundle.state['requests'] == []
        store = bundle.client._attempt_reservation_store
        assert store.reported() == [] and store.pending() == []
        assert store.known_spend_usd == 0


def _foreign_panel_reader(*args,**kwargs):
    import builtins
    builtins._raptor_panel_reader_calls.append('invoked')
    raise AssertionError('changed panel reader must never execute')


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('traffic',['ordinary','panel'])
@pytest.mark.parametrize('reader',[
    'original_panel_evidence_current','original_panel_ticket',
    'original_panel_material_witness','original_panel_accounting_packet',
    '_bound','_original_panel_bound',
])
@pytest.mark.parametrize('mutation',['replacement','code','kwdefaults'])
def test_actual_ACK_panel_reader_metadata_replacement_denied_before_callback(
        sdk_clients,tmp_path,monkeypatch,traffic,reader,mutation):
    import builtins
    from core.audit import ordinary_generation_transition as generation,ordinary_warm_cache as warm
    from core.audit.primary_review_input import SourceFoundationUnavailable
    from core.coverage import journal
    touched = []
    class ForeignFlag:
        def __bool__(self):
            touched.append('truth')
            raise AssertionError('foreign keyword default must not be coerced')
        def __eq__(self,other):
            touched.append('equality')
            raise AssertionError('foreign keyword default must not be compared')
    configure = configure_panel_width if traffic == 'panel' else None
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,
            model_name='gpt-4o-mini',include_unrelated=True,
            before_runtime_configure=configure,
            additional_model_names=('gpt-4.1-mini',)) as (runtime,config,ctx,bundle):
        with publication._original_ordinary_g_candidate(config,runtime):
            outcome,result,gap,receipts = invoke_actual_processor(runtime,config,bundle,
                configure=(lambda c,s,g:configure_panel(bundle,c,s,g)) if traffic == 'panel' else None)
            actual = publication.require_original_completion_or_publication(outcome)
            ticket = publication._g_read(publication._g_read(actual,'pending'),'ticket')
            expected = 2 if traffic == 'panel' else 1
            assert len(bundle.state['requests']) == expected and len(receipts) == expected
            store = bundle.client._attempt_reservation_store
            before_rows = tuple(journal.load_entries(config.out_dir,fresh=True))
            before_spend = store.known_spend_usd
            selected_module = publication if reader == '_original_panel_bound' else panel
            original = getattr(selected_module,reader)
            with monkeypatch.context() as local:
                local.setattr(builtins,'_raptor_panel_reader_calls',touched,raising=False)
                if mutation == 'replacement':
                    local.setattr(selected_module,reader,_foreign_panel_reader)
                elif mutation == 'code':
                    local.setattr(original,'__code__',_foreign_panel_reader.__code__)
                elif original.__kwdefaults__ is None:
                    local.setattr(original,'__kwdefaults__',{'unexpected':ForeignFlag()})
                else:
                    # Mutate the original dict in place: pointer equality alone
                    # is insufficient for the actual boolean declaration.
                    local.setitem(original.__kwdefaults__,'physical',ForeignFlag())
                assert publication._native_pure(ticket) is False
                assert publication._native_physical(ticket) is False
                with pytest.raises((ValueError,SourceFoundationUnavailable)):
                    if reader == 'original_panel_evidence_current':
                        publication.require_original_completion_or_publication(outcome)
                    elif reader == 'original_panel_ticket':
                        generation.disposition_role(ticket)
                    elif reader == 'original_panel_material_witness':
                        warm.original_ticket_material_witness(ticket)
                    elif reader == 'original_panel_accounting_packet':
                        generation.descriptor_accounting_packet(ticket)
                    else:
                        publication.require_original_completion_or_publication(outcome)
                assert touched == []
            # Definition metadata is restored before unrelated actual cleanup.
            # The existing signed history is never rewritten or billed again.
            assert publication.require_original_completion_or_publication(outcome) is actual
            assert len(journal.load_entries(config.out_dir,fresh=True)) == len(before_rows)
            assert len(bundle.state['requests']) == expected
            assert store.pending() == [] and store.known_spend_usd == before_spend


def test_original_panel_reader_declaration_keeps_required_None_keyword_metadata(monkeypatch):
    decision = panel.capture_original_panel_decision
    assert decision.__kwdefaults__ is None
    assert publication._original_panel_bound('capture_original_panel_decision') is decision
    evidence = panel.original_panel_evidence_current
    assert evidence.__kwdefaults__ == {'physical':False}
    with monkeypatch.context() as local:
        local.setattr(decision,'__kwdefaults__',{})
        with pytest.raises(ValueError,match='original_panel_reader_binding_changed'):
            publication._original_panel_bound('capture_original_panel_decision')


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('reader',['_bound','_original_panel_bound'])
@pytest.mark.parametrize('mutation',['replacement','code','kwdefaults'])
def test_actual_panel_close_drops_original_custody_while_reader_stays_invalid(
        sdk_clients,tmp_path,monkeypatch,reader,mutation):
    import builtins
    touched = []
    class ForeignFlag:
        def __bool__(self):
            touched.append('truth')
            raise AssertionError('cleanup must not coerce changed reader metadata')
        def __eq__(self,other):
            touched.append('equality')
            raise AssertionError('cleanup must not compare changed reader metadata')
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,
            model_name='gpt-4o-mini',include_unrelated=True,
            before_runtime_configure=configure_panel_width,
            additional_model_names=('gpt-4.1-mini',)) as (runtime,config,ctx,bundle):
        with publication._original_ordinary_g_candidate(config,runtime):
            outcome,result,gap,receipts = invoke_actual_processor(runtime,config,bundle,
                configure=lambda c,s,g:configure_panel(bundle,c,s,g))
            assert publication.require_original_completion_or_publication(outcome) is not None
        assert len(bundle.state['requests']) == len(receipts) == 2
        custody = publication._PANEL_METADATA_CUSTODY
        owned = custody[1]
        issued = tuple(pin for pin in owned[1].values() if pin[2][0] is runtime)
        assert len(issued) == 1 and issued[0][7] is True
        assert all(owned[index] for index in (0,1,2,3,5,6,7,8,9))
        selected = publication if reader == '_original_panel_bound' else panel
        original = getattr(selected,reader)
        with monkeypatch.context() as local:
            local.setattr(builtins,'_raptor_panel_reader_calls',touched,raising=False)
            if mutation == 'replacement':
                local.setattr(selected,reader,_foreign_panel_reader)
            elif mutation == 'code':
                local.setattr(original,'__code__',_foreign_panel_reader.__code__)
            else:
                local.setattr(original,'__kwdefaults__',{'unexpected':ForeignFlag()})
            # Keep the bad binding installed THROUGH actual real close.
            runtime.close('actual invalid-reader custody cleanup control')
            assert runtime._closed is True and runtime._assessment_owners.active is False
            assert all(mapping == {} for mapping in owned)
            assert issued[0][1]['closed'] is True
            assert touched == []
            store = bundle.client._attempt_reservation_store
            assert store.pending() == [] and len(store.reported()) == 2
            assert len(bundle.state['requests']) == 2
        # Context-manager close repeats only after real invalid-binding close
        # has already revoked both logical authority and strong original maps.


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_panel_result_finalizer_runs_after_original_custody_lock_release(
        sdk_clients,tmp_path,monkeypatch):
    import gc
    import weakref
    finalized = []
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,
            model_name='gpt-4o-mini',include_unrelated=True,
            before_runtime_configure=configure_panel_width,
            additional_model_names=('gpt-4.1-mini',)) as (runtime,config,ctx,bundle):
        with publication._original_ordinary_g_candidate(config,runtime):
            outcome,result,gap,receipts = invoke_actual_processor(runtime,config,bundle,
                configure=lambda c,s,g:configure_panel(bundle,c,s,g))
            assert publication.require_original_completion_or_publication(outcome) is not None
        assert len(bundle.state['requests']) == len(receipts) == 2
        custody = publication._PANEL_METADATA_CUSTODY
        actual_decisions = tuple(custody[1][6].values())
        assert len(actual_decisions) == 1
        original_result = actual_decisions[0][2]
        from core.llm.multi_model.types import MultiModelResult
        assert type(original_result) is MultiModelResult
        identity = id(original_result)
        retained = weakref.ref(original_result)
        def finalize_actual_result(self):
            if id(self) == identity:
                finalized.append(custody[0]._is_owned())
        # Install only after the real original SDK+ACK path. No synthetic
        # aggregate/result is substituted and no producer/check is replaced.
        monkeypatch.setattr(MultiModelResult,'__del__',finalize_actual_result,raising=False)
        del original_result,actual_decisions
        runtime.close('actual result finalizer lock control')
        gc.collect()
        assert finalized == [False]
        assert retained() is None
        assert all(mapping == {} for mapping in custody[1])
        assert runtime._closed is True


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_panel_poisoned_closed_finalizer_runs_outside_cleanup_lock(
        sdk_clients,tmp_path):
    import gc
    import weakref
    callbacks = []
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,
            model_name='gpt-4o-mini',include_unrelated=True,
            before_runtime_configure=configure_panel_width,
            additional_model_names=('gpt-4.1-mini',)) as (runtime,config,ctx,bundle):
        with publication._original_ordinary_g_candidate(config,runtime):
            outcome,result,gap,receipts = invoke_actual_processor(runtime,config,bundle,
                configure=lambda c,s,g:configure_panel(bundle,c,s,g))
            assert publication.require_original_completion_or_publication(outcome) is not None
        assert len(bundle.state['requests']) == len(receipts) == 2
        custody = publication._PANEL_METADATA_CUSTODY
        class ForeignClosed:
            def __bool__(self):
                callbacks.append('bool')
                raise AssertionError('cleanup coerced poisoned live state')
            def __eq__(self,other):
                callbacks.append('equality')
                raise AssertionError('cleanup compared poisoned live state')
            def __del__(self):
                callbacks.append(('finalized',custody[0]._is_owned()))
        states = tuple(custody[1][0].values())
        assert len(states) == 1
        state = states[0][1]
        foreign = ForeignClosed()
        retained = weakref.ref(foreign)
        # Poison the genuine published session only after real SDK+ACK.
        # Its descriptive stamp must not be needed to revoke owned custody.
        state['closed'] = foreign
        del foreign,state,states
        runtime.close('actual poisoned closed-value finalizer control')
        gc.collect()
        assert callbacks == [('finalized',False)]
        assert retained() is None
        assert all(mapping == {} for mapping in custody[1])
        assert runtime._closed is True and runtime._assessment_owners.active is False


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_concurrent_annotation_and_member_return_share_native_first_lock_order(
        sdk_clients,tmp_path):
    import threading
    from core.audit import ordinary_primary_native as native
    from core.audit.assessment_publication import _RUN_OWNER_LOCK
    # These observe genuine original frames; no producer/check or returned
    # identity is replaced. Every coordination wait is bounded.
    ready, native_held, attempting, entered_panel = (threading.Event() for _ in range(4))
    sampled = []
    old_profile,old_trace = threading.getprofile(),threading.gettrace()
    def actual_model():
        key = panel._WORKER.get()
        row = panel._MEMBERS.get(id(key))
        return row[1]['model'] if row is not None and row[0] is key else None
    def trace_original_return(frame,event,arg):
        if old_trace is not None:old_trace(frame,event,arg)
        if (frame.f_code is panel.capture_original_member_return.__code__ and event == 'line'
                and frame.f_locals.get('member',{}).get('model') == 'gpt-4o-mini'
                and 'material' in frame.f_locals and 'billing' in frame.f_locals):
            if not ready.is_set():
                assert panel._LOCK._is_owned() is False
                assert native._LOCK._is_owned() is False
                ready.set()
                assert native_held.wait(timeout=10), 'second original annotation did not reach native custody'
                attempting.set()
            elif panel._LOCK._is_owned():
                entered_panel.set()
        return trace_original_return
    def profile_original_annotation(frame,event,arg):
        if old_profile is not None:old_profile(frame,event,arg)
        model = actual_model()
        if (model == 'gpt-4.1-mini' and event == 'call'
                and frame.f_code is native.finish_original_primary_annotation.__code__):
            # Let A reach its genuine final member CAS while B has not yet
            # entered annotation locks. Both actual SDK invoices already exist.
            assert ready.wait(timeout=10), 'first original member did not reach final CAS'
        elif (model == 'gpt-4.1-mini' and event == 'call'
                and frame.f_code is panel.original_panel_observation_current.__code__
                and frame.f_back.f_code is native._original_annotation_observation_current.__code__
                and frame.f_back.f_back.f_code is native.finish_original_primary_annotation.__code__):
            runtime = frame.f_back.f_back.f_locals['runtime']
            assert _RUN_OWNER_LOCK._is_owned()
            assert runtime._assessment_owners.lock._is_owned() and runtime._lock._is_owned()
            assert native._LOCK._is_owned() and not panel._LOCK._is_owned()
            native_held.set()
            assert attempting.wait(timeout=10), 'first member did not attempt its original final CAS'
            # With the former panel->native order, A enters panel here while B
            # holds native, recreating the observed cycle. Fail before taking
            # the second edge so an old implementation cannot hang this test.
            crossed = entered_panel.wait(timeout=1)
            sampled.append(crossed)
            assert crossed is False, 'member return acquired panel before original native/owner locks'
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,
            model_name='gpt-4o-mini',include_unrelated=True,
            before_runtime_configure=configure_panel_width,
            additional_model_names=('gpt-4.1-mini',)) as (runtime,config,ctx,bundle):
        threading.setprofile(profile_original_annotation)
        threading.settrace(trace_original_return)
        try:
            with publication._original_ordinary_g_candidate(config,runtime):
                outcome,result,gap,receipts = invoke_actual_processor(runtime,config,bundle,
                    configure=lambda c,s,g:configure_panel(bundle,c,s,g))
                assert outcome.status == 'clean'
                assert publication.require_original_completion_or_publication(outcome) is not None
        finally:
            threading.setprofile(old_profile)
            threading.settrace(old_trace)
        assert sampled == [False] and entered_panel.is_set()
        assert len(bundle.state['requests']) == len(receipts) == bundle.client._governed_calls == 2
        assert receipts[0].unit_lease is receipts[1].unit_lease
        assert receipts[0].owner is not receipts[1].owner
        store = bundle.client._attempt_reservation_store
        reported = store.reported()
        assert len(reported) == 2 and store.pending() == []
        assert store.known_spend_usd == pytest.approx(sum(row['cost_usd'] for row in reported))
        from core.coverage.ordinary_commit import descriptor
        entry = actual_row(config)
        packet = descriptor(entry)
        assert packet['accounting_complete'] is True and len(packet['contributors']) == 2
        assert {row['attempt_id'] for row in reported} == {
            row['attempt_id'] for contributor in packet['contributors'] for row in contributor['reported_attempts']}


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('mode',[
    'self-consistency','adversarial','duplicate-models','width-four',
    'malformed-models','full-profile','malformed-factory-map','factory-code',
])
def test_actual_held_native_panel_modes_cannot_buy_legacy_fallback_or_submit(
        sdk_clients,tmp_path,monkeypatch,mode):
    import sys
    from core.audit import orchestrator as orch,collector as collectors
    from core.audit.knowledge_calls import KnowledgeCallRefused
    from core.audit.tests.test_initial_ordinary_original_oracles import _invoke
    from core.coverage import journal
    returned,submissions = [],[]
    original_submit = collectors.Collector.submit
    def observe_submit(self,*args,**kwargs):
        submissions.append(args[0])
        return original_submit(self,*args,**kwargs)
    monkeypatch.setattr(collectors.Collector,'submit',observe_submit)
    old = sys.getprofile()
    def observe_actual_panel(frame,event,arg):
        if old is not None:old(frame,event,arg)
        if frame.f_code is orch._multi_pass_review.__code__ and event == 'return':
            returned.append(arg)
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,
            model_name='gpt-4o-mini',before_runtime_configure=configure_panel_width,
            additional_model_names=('gpt-4.1-mini',)) as (runtime,config,ctx,bundle):
        collector = collectors.Collector(config.out_dir,config.target_path,config.out_dir.name)
        def select(config,shared,gap):
            configure_panel(bundle,config,shared,gap)
            config.review_passes = 2
            if mode == 'self-consistency':
                config.multi_model = False
                config.models = ['gpt-4o-mini']
            elif mode == 'adversarial':
                config.adversarial = True
            elif mode == 'duplicate-models':
                config.models = ['gpt-4o-mini','gpt-4o-mini']
            elif mode == 'width-four':
                config.models = ['gpt-4o-mini','gpt-4.1-mini','third','fourth']
            elif mode == 'malformed-models':
                config.models = 'gpt-4o-mini'
            elif mode == 'full-profile':
                config.profile = 'full'
            elif mode == 'malformed-factory-map':
                # Real malformed selection reaches original begin's .get and
                # raises AttributeError; it cannot trigger a legacy fallback.
                config.review_fns_by_model = [None]
            else:
                # Alter actual original factory code identity before admission.
                # Its maintained _original_review_closure raises ValueError;
                # the changed code is never invoked and issues no evidence.
                actual_factory = config.review_fns_by_model['gpt-4o-mini'].__wrapped__
                monkeypatch.setattr(actual_factory,'__code__',
                    actual_factory.__code__.replace(co_name='changed_actual_factory'))
        sys.setprofile(observe_actual_panel)
        try:
            with pytest.raises(KnowledgeCallRefused,
                    match='ordinary_G_required_processing_ticket_unavailable'):
                _invoke(runtime,config,bundle,configure=select,collector=collector)
        finally:
            sys.setprofile(old)
        assert len(returned) == 1 and returned[0].status == 'error'
        assert bundle.state['requests'] == [] and submissions == []
        assert journal.load_entries(config.out_dir,fresh=True) == []
        assert not runtime._assessment_owners.published
        assert not runtime._assessment_owners.primary_publications
        store = bundle.client._attempt_reservation_store
        assert store.reported() == [] and store.pending() == [] and store.known_spend_usd == 0
        assert bundle.client.reported_spend_usd == 0
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.max_tokens_per_scan == 30000
        assert bundle.client.config.primary_model.max_tokens == 16


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('mutation', [None, 'widen', 'reorder', 'replace', 'foreign-name', 'foreign-factory'])
def test_original_cross_model_selection_pins_default_width_and_names(
        sdk_clients, tmp_path, mutation):
    import json
    from core.audit.knowledge_calls import KnowledgeCallRefused
    from core.coverage import journal

    foreign_calls = []
    with original_native_case(sdk_clients, tmp_path, token_cap=65000,
            model_name='gpt-4o-mini', include_unrelated=True,
            before_runtime_configure=configure_panel_width,
            additional_model_names=('gpt-4.1-mini',)) as (runtime, config, _, bundle):
        assert config.review_passes == 1
        def select(config, shared, gap):
            configure_panel(bundle, config, shared, gap)
            if mutation == 'widen':
                config.models += ['third', 'fourth']
            elif mutation == 'reorder':
                config.models.reverse()
            elif mutation == 'replace':
                config.models[1] = 'replacement'
            elif mutation == 'foreign-name':
                class ForeignName(str):
                    def __eq__(self, other):
                        foreign_calls.append(True)
                        raise AssertionError('foreign name equality must never run')
                    def __hash__(self):
                        foreign_calls.append(True)
                        raise AssertionError('foreign name hash must never run')
                config.models[1] = ForeignName('gpt-4.1-mini')
            elif mutation == 'foreign-factory':
                def foreign(*args, **kwargs):
                    foreign_calls.append(True)
                    raise AssertionError('foreign factory must never run')
                config.review_fns_by_model[config.models[1]] = foreign
            if mutation in ('widen', 'reorder', 'replace', 'foreign-name'):
                assert not panel.original_cross_model_selected(runtime, config, len(config.models))
            else:
                assert panel.original_cross_model_selected(runtime, config, 2)
        with publication._original_ordinary_g_candidate(config, runtime):
            if mutation is None:
                outcome, result, _, receipts = invoke_actual_processor(
                    runtime, config, bundle, configure=select)
                assert outcome.status == 'clean' and result.outcomes == [outcome]
                assert len(bundle.state['requests']) == len(receipts) == 2
                assert {json.loads(request.content)['model'] for request in bundle.state['requests']} == {
                    'gpt-4o-mini', 'gpt-4.1-mini'}
                assert publication.require_original_completion_or_publication(outcome) is not None
                actual_row(config)
            else:
                reason = ('original_panel_selected_original_factory'
                          if mutation == 'foreign-factory'
                          else 'ordinary_G_required_processing_ticket_unavailable')
                with pytest.raises(KnowledgeCallRefused, match=reason):
                    invoke_actual_processor(runtime, config, bundle, configure=select)
                assert bundle.state['requests'] == []
                assert journal.load_entries(config.out_dir, fresh=True) == []
                assert not runtime._assessment_owners.published
        assert foreign_calls == []
        store = bundle.client._attempt_reservation_store
        assert store.pending() == []
        assert len(store.reported()) == (2 if mutation is None else 0)
        assert config.review_passes == 1
