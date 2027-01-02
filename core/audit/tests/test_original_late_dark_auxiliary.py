"""UNRUN real cold G owner -> actual auxiliary unit/SDK, no correction grant."""
import json
import sys
import pytest

from core.audit import orchestrator as orch, dark_verify
from core.audit import dark_review_ownership as dark
from core.audit import late_observation as late_storage
from core import atomic_fs
from core.audit.knowledge_calls import _current
from core.audit import knowledge_resume_journal as resume_journal
from core.audit import ordinary_primary_publication as g
from core.audit.tests import test_ordinary_primary_durable_G as fixture
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.knowledge_resume_runtime_hooks import original_controller
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.coverage import journal
from core.coverage.ordinary_commit import committed_snapshot
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


_FOREIGN_DARK_CALLS:list[str]=[]


def _foreign_dark_callback(*args,**kwargs):
    _FOREIGN_DARK_CALLS.append('foreign Dark callback')
    return True


_WAL_BINDING_FAULTS=('post_wal_helper_alias','post_wal_helper_code','post_wal_pure_code',
    'post_wal_admit_code','post_wal_physical_code','post_wal_observer_code',
    'post_wal_callback_endpoint','post_wal_erased_scope_code',
    'getter_return_helper_code','getter_return_callback_code',
    'getter_return_dark_pure_alias','getter_return_dark_pure_code',
    'getter_return_scope_fields_alias','getter_return_scope_fields_code',
    'getter_return_scope_proof_alias','getter_return_scope_proof_code',
    'getter_return_scope_closed_alias','getter_return_scope_closed_code',
    'snapshot_return_dark_pure_alias','snapshot_return_dark_pure_code')


_LATE_STORAGE_BINDING_FAULTS = tuple(
    'storage_' + seam + '_' + mutation
    for seam in ('reserve_return', 'paid_return', 'writer_return', 'directory_return')
    for mutation in ('alias', 'code', 'keywords')) + (
        'storage_paid_return_keyword_value', 'storage_writer_return_keyword_value',
        'storage_directory_return_keyword_value', 'storage_paid_return_joint_profiles',
        'storage_paid_return_foreign_key')


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('fault', ['healthy', 'post_wal_source', 'post_wal_active', 'copied_outcome',
    *_WAL_BINDING_FAULTS, *_LATE_STORAGE_BINDING_FAULTS])
def test_original_late_invalid_witness_has_real_unit_and_paid_SDK_without_execution(
        sdk_clients, tmp_path, monkeypatch, fault):
    # Supported schema override BEFORE factory; original native parser,
    # normalizers, owner, formatter, admission and publication remain intact.
    schema = {**fixture.SOURCE_ONLY_REVIEW_SCHEMA, 'properties':{
        **fixture.SOURCE_ONLY_REVIEW_SCHEMA['properties'], 'cwe':{'type':'string'}}}
    monkeypatch.setattr(fixture, 'SOURCE_ONLY_REVIEW_SCHEMA', schema)
    executed = []
    callbacks=[]
    monkeypatch.setattr(sys.modules[__name__],'_FOREIGN_DARK_CALLS',callbacks)
    monkeypatch.setattr(dark,'_FOREIGN_DARK_CALLS',callbacks,raising=False)
    getter_code=g._original_dark_bound.__code__
    snapshot_code=dark.committed_snapshot.__code__
    dependency_code=g._invoke_original_dark_dependency.__code__
    storage_directory_code = late_storage._directory.__code__
    storage_retain_code = late_storage.retain_late_observation.__code__
    storage_dispatch_code = dark.dark_dispatch_current.__code__
    monkeypatch.setattr(late_storage, '_FOREIGN_DARK_CALLS', callbacks, raising=False)
    monkeypatch.setattr(atomic_fs, '_FOREIGN_DARK_CALLS', callbacks, raising=False)
    def forbidden_execution(*args, **kwargs):
        executed.append(True)
        raise AssertionError('invalid witness must not enter sandbox execution')
    monkeypatch.setattr(dark_verify, 'execute_witness', forbidden_execution)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _, bundle):
        def add_cwe(config, shared, gap):
            # The shared initial-only fixture turns automatic witnesses off.
            # Select this feature BEFORE the original primary dispatch/ACK;
            # this changes no wallet, output, unit, unknown or oracle governor.
            config.automatic_witnesses = True
            original = bundle.state['transform']
            def transformed(response):
                response = original(response)
                message = response['choices'][0]['message']
                if message.get('tool_calls'):
                    function = message['tool_calls'][0]['function']
                    payload = json.loads(function['arguments']); payload['cwe'] = 'CWE-287'
                    function['arguments'] = json.dumps(payload)
                else:
                    payload = json.loads(message['content']); payload['cwe'] = 'CWE-287'
                    message['content'] = json.dumps(payload)
                return response
            bundle.state['transform'] = transformed
        outcome, result, gap, _ = fixture.invoke_actual_processor(runtime, config, bundle,
            status='suspicious', configure=add_cwe)
        assert outcome.review_result['cwe'] == 'CWE-287'
        assert outcome.status == 'suspicious'
        commit = g.require_original_completion_or_publication(outcome)
        row = fixture.actual_row(config)
        before_material = g._material(outcome)
        before_tally = (result.reviewed, result.suspicious, result.total_cost_usd)
        before_spend = bundle.client.reported_spend_usd
        key = ('unit.py', 'caller', 3)
        controller = original_controller(runtime)
        before_floor = controller.state.floor(key)['calls']
        late_wires, mutations, equality_calls = [], [], []
        bundle.state['transform'] = None  # Actual SDK returns bounded invalid witness JSON.
        def actual_auxiliary_wire(request):
            pending, = bundle.client._attempt_reservation_store.pending()
            assert pending['work_id'].startswith('dark:')
            assert 0 < pending['reservation_tokens'] <= 30000
            assert 0 <= pending['reservation_usd'] <= .12
            issued = runtime._resume_original_issued_unit(key)
            assert issued is not None and issued.entry_owner is commit.pending.ticket.receipt.owner
            late_wires.append(issued)
        bundle.state['handler'] = actual_auxiliary_wire
        if fault in ('post_wal_source', 'post_wal_active', *_WAL_BINDING_FAULTS):
            actual_append = resume_journal.OriginalJournal._append
            def after_actual_WAL(self, kind, body, deadline):
                value = actual_append(self, kind, body, deadline)
                if self is controller and kind == 'consumption_reserved' and not mutations:
                    if fault == 'post_wal_source':
                        path = config.target_path / 'unit.py'
                        path.write_text(path.read_text() + '# original dark source mutation\n')
                    elif fault == 'post_wal_active':
                        frame = sys._getframe(1)
                        while frame is not None and frame.f_code is not type(runtime)._admit_client_key.__code__:
                            frame = frame.f_back
                        assert frame is not None
                        actual_lease = frame.f_locals['current_dark']
                        assert actual_lease is not None
                        class ForeignActive:
                            def __eq__(self, other):
                                equality_calls.append(True)
                                return False
                        # Fault the actual current producer state; no owner,
                        # lease, Scope, registry or accounting row is minted.
                        object.__setattr__(actual_lease, 'active', ForeignActive())
                    elif fault=='post_wal_helper_alias':
                        monkeypatch.setattr(dark,'dark_dispatch_current',_foreign_dark_callback)
                    elif fault in ('post_wal_helper_code','post_wal_callback_endpoint'):
                        function=(dark.dark_dispatch_current if fault=='post_wal_helper_code'
                            else dark.invoke_original_dark_scope_callback)
                        monkeypatch.setattr(function,'__code__',_foreign_dark_callback.__code__)
                    elif fault=='post_wal_erased_scope_code':
                        scope=_current.get()
                        dict.pop(g._DARK_SCOPE_RECORDS_ORIGINAL,id(scope))
                        function=scope.validity
                        code=_foreign_dark_callback.__code__.replace(co_freevars=function.__code__.co_freevars)
                        monkeypatch.setattr(function,'__code__',code)
                    elif fault.startswith('post_wal_'):
                        scope=_current.get()
                        field={'post_wal_pure_code':'validity','post_wal_admit_code':'admit',
                            'post_wal_physical_code':'preparation_validity',
                            'post_wal_observer_code':'attempt_observer_factory'}[fault]
                        function=getattr(scope,field)
                        # Mutate the actual issued closure; keep its real cell
                        # count so executing this foreign body would be possible.
                        code=_foreign_dark_callback.__code__.replace(co_freevars=function.__code__.co_freevars)
                        monkeypatch.setattr(function,'__code__',code)
                    # Getter-return controls mark only the real WAL here; their
                    # code mutation happens AFTER the actual getter finishes.
                    mutations.append(True)
                return value
            monkeypatch.setattr(resume_journal.OriginalJournal, '_append', after_actual_WAL)
        if fault == 'copied_outcome':
            from dataclasses import replace
            result.outcomes[0] = replace(outcome)
        previous=sys.getprofile()
        returned_mutations=[]
        storage_patch = monkeypatch.context()
        storage_mutation = storage_patch.__enter__()
        def observe(frame,event,value):
            if previous is not None:previous(frame,event,value)
            if fault in _LATE_STORAGE_BINDING_FAULTS and not returned_mutations:
                before_reserve = (frame.f_code is getter_code and event == 'return'
                    and frame.f_locals.get('name') == 'original_late_probe')
                after_paid = (frame.f_code is storage_dispatch_code and event == 'return'
                    and frame.f_back is not None
                    and 'response' in frame.f_back.f_locals
                    and len(bundle.state['requests']) == 2)
                after_directory = (frame.f_code is storage_directory_code and event == 'return'
                    and frame.f_back is not None and frame.f_back.f_code is storage_retain_code
                    and len(bundle.state['requests']) == 2)
                selected = (before_reserve if 'reserve_return' in fault else
                            after_directory if 'directory_return' in fault else after_paid)
                if selected:
                    assert len(bundle.state['requests']) == (1 if before_reserve else 2)
                    target = ('reserve_late_observation' if 'reserve_return' in fault else
                              'retain_late_observation' if 'paid_return' in fault else
                              'write_text_atomically')
                    function = getattr(late_storage, target)
                    if fault.endswith('_foreign_key'):
                        class ForeignKey:
                            def __hash__(self):
                                return hash('_STORAGE_DEFINITIONS')
                            def __eq__(self, other):
                                equality_calls.append(True)
                                return False
                        original = late_storage._STORAGE_DEFINITIONS
                        storage_mutation.delitem(vars(late_storage), '_STORAGE_DEFINITIONS')
                        storage_mutation.setitem(vars(late_storage), ForeignKey(), original)
                    elif fault.endswith('_alias'):
                        storage_mutation.setattr(late_storage, target, _foreign_dark_callback)
                    elif fault.endswith('_code'):
                        storage_mutation.setattr(function, '__code__', _foreign_dark_callback.__code__)
                    elif fault.endswith('_joint_profiles'):
                        original = late_storage._STORAGE_DEFINITIONS
                        rows = tuple((row[:2] + (_foreign_dark_callback,
                            _foreign_dark_callback.__code__, _foreign_dark_callback.__globals__,
                            None, None, None, None, None, None)
                            if row[0] is vars(late_storage) and row[1] == target else row)
                            for row in original[1])
                        storage_mutation.setattr(late_storage, target, _foreign_dark_callback)
                        storage_mutation.setattr(late_storage, '_STORAGE_DEFINITIONS',
                            (original[0], rows, *original[2:]))
                    else:
                        class ForeignDefault:
                            def __eq__(self, other):
                                equality_calls.append(True)
                                return True
                            def __bool__(self):
                                equality_calls.append(True)
                                return True
                        if fault.endswith('_keyword_value'):
                            keyword = 'reservation' if target == 'retain_late_observation' else 'root'
                            storage_mutation.setitem(function.__kwdefaults__, keyword, ForeignDefault())
                        else:
                            storage_mutation.setattr(function, '__kwdefaults__', {'foreign': ForeignDefault()})
                    returned_mutations.append(True)
                return
            wanted=('dark_dispatch_current' if fault in ('getter_return_helper_code',
                'getter_return_dark_pure_alias','getter_return_dark_pure_code')
                else 'invoke_original_dark_scope_callback')
            getter_seam=(fault.startswith('getter_return_') and frame.f_code is getter_code
                and event=='return' and frame.f_locals['name']==wanted)
            snapshot_seam=(fault.startswith('snapshot_return_') and frame.f_code is snapshot_code
                and event=='return' and frame.f_back is not None
                and frame.f_back.f_code is dependency_code
                and frame.f_back.f_locals['name']=='committed_snapshot')
            if mutations and not returned_mutations and (getter_seam or snapshot_seam):
                if fault in ('getter_return_helper_code','getter_return_callback_code'):
                    assert type(value) is tuple and len(value)==6
                    monkeypatch.setattr(value[2],'__code__',_foreign_dark_callback.__code__)
                else:
                    # The selected endpoint stays byte/code-identical. Fault a
                    # DIFFERENT live local dependency at the exact actual return.
                    target=('_fields' if '_scope_fields_' in fault else
                        '_proof' if '_scope_proof_' in fault else
                        '_closed' if '_scope_closed_' in fault else '_dark_pure')
                    function=getattr(dark,target)
                    if fault.endswith('_alias'):monkeypatch.setattr(dark,target,_foreign_dark_callback)
                    else:monkeypatch.setattr(function,'__code__',_foreign_dark_callback.__code__)
                returned_mutations.append(True)
        sys.setprofile(observe)
        try:
            if fault=='healthy' or 'directory_return' in fault:
                orch._run_dark_verification(result, config, knowledge_runtime=runtime,
                    llm_client=None, include_diagnostics=True, max_workers=1)
            else:
                # The original selected native refusal is protected; the lexical
                # probe must not disguise it as an ordinary empty witness return.
                with pytest.raises(KnowledgeCallRefused):
                    orch._run_dark_verification(result, config, knowledge_runtime=runtime,
                        llm_client=None, include_diagnostics=True, max_workers=1)
        finally:
            sys.setprofile(previous)
            storage_patch.__exit__(None, None, None)
        if fault.startswith(('getter_return_','snapshot_return_', 'storage_')):assert returned_mutations==[True]
        assert executed == [] and equality_calls == [] and callbacks == []
        assert g._DARK_SCOPE_RECORDS=={} and dark._REGISTERED=={}
        assert g._DARK_ACTIVE_SCOPE_ORIGINAL.get() is None
        assert g._same_material(outcome, before_material)
        assert (result.reviewed, result.suspicious, result.total_cost_usd) == before_tally
        assert len(journal.load_entries(config.out_dir, fresh=True)) == 1
        assert committed_snapshot(row, out_dir=config.out_dir) is not None
        if fault in _LATE_STORAGE_BINDING_FAULTS:
            expected_calls = 1 if 'reserve_return' in fault else 2
            assert len(bundle.state['requests']) == expected_calls
            assert len(late_wires) == expected_calls - 1
            assert runtime._calls[key] == expected_calls
            if expected_calls == 2:
                assert bundle.client.reported_spend_usd > before_spend
                assert late_wires[0].retired.is_set() and late_wires[0].lease.closed.is_set()
            else:
                assert bundle.client.reported_spend_usd == before_spend
            assert list((config.out_dir / 'late-observations').glob('*/observation.json')) == []
        elif fault == 'healthy':
            observations = list((config.out_dir / 'late-observations').glob('*/observation.json'))
            assert len(observations) == 1
            retained = json.loads(observations[0].read_text())
            assert retained['identity']['occurrence'] == list(key)
            assert retained['identity']['material'] == before_material[0]
            assert retained['current_at_return'] is True
            assert retained['authoritative'] is False
            assert retained['billing_owner'] == 'original_runtime'
            assert retained['identity']['attempt_id_role'] == 'primary_owner_association_not_auxiliary_invoice'
            assert 'attempt_id' not in retained['identity']
            assert type(retained['content']) is str
            assert len(late_wires) == 1 and len(bundle.state['requests']) == 2
            assert bundle.client.reported_spend_usd > before_spend
            assert runtime._calls[key] == 2
            assert controller.state.floor(key)['calls'] >= before_floor + 1
            assert g.require_original_completion_or_publication(outcome) is commit
            assert late_wires[0].retired.is_set() and late_wires[0].lease.closed.is_set()
            # The original attempt is reserved before SDK dispatch. A repeated
            # late pass cannot buy another response or publish the DATA as G.
            retained_bytes = observations[0].read_bytes()
            orch._run_dark_verification(result, config, knowledge_runtime=runtime,
                llm_client=None, include_diagnostics=True, max_workers=1)
            assert len(bundle.state['requests']) == 2
            assert runtime._calls[key] == 2
            assert observations[0].read_bytes() == retained_bytes
            assert g._same_material(outcome, before_material)
            assert (result.reviewed, result.suspicious, result.total_cost_usd) == before_tally
            assert dark._REGISTERED == {} and g._DARK_SCOPE_RECORDS == {}
        else:
            assert late_wires == [] and len(bundle.state['requests']) == 1
            assert bundle.client.reported_spend_usd == before_spend
            assert runtime._calls[key] == 1
            if fault in ('post_wal_source', 'post_wal_active', *_WAL_BINDING_FAULTS):
                assert mutations == [True]
                assert controller.state.floor(key)['calls'] >= before_floor + 1
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.config.max_tokens_per_scan == 30000
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.primary_model.max_tokens == 16
        assert bundle.client.config.max_calls_per_scan == 8
