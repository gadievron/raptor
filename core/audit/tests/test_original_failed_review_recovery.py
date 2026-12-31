"""Original paid failure DATA to one fresh SDK/unit/G recovery, not DTO authority."""
from contextlib import ExitStack
from dataclasses import replace
import json
import sys
import threading
from time import monotonic
from types import FunctionType

import pytest
from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import ordinary_primary_publication as g, failed_review_recovery as recovery
from core.audit.llm_review import make_review_fn
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA, original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor
from core.coverage import journal, journal_mac
from core.coverage.ordinary_commit import descriptor, has_descriptor, row_admitted
from core.inventory import save_checklist
from core.json import save_json
from core.llm import telemetry
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.run import tracked_run


_FAILED_RECOVERY_TEST_CALLBACKS = []


def _foreign_failed_getter(name):
    _FAILED_RECOVERY_TEST_CALLBACKS.append(name)
    raise AssertionError('foreign failed getter executed')


# Genuine two-attempt SDK/owner recovery with passive adversarial profiling.
# Measured diagnostic cost exceeds the default 10-second unit-test tier.
@pytest.mark.slow
@pytest.mark.parametrize('fault', [None, 'source', 'copied-error', 'producer-defaults', 'new-owner',
                                  'unknown-usage', 'allowance-zero', 'clean-second', 'finding-second',
                                  'constructor-cost', 'constructor-history', 'append-history',
                                  'qualified-method', 'qualified-tamper',
                                  'getter-ordinary-replace', 'getter-ordinary-code', 'getter-ordinary-kwdefaults',
                                  'getter-recovery-replace', 'getter-recovery-code', 'getter-recovery-kwdefaults',
                                  'getter-ordinary-namespace','failed-delivery-rows','unrelated-pending',
                                  'c-reference','dependency-type_definitions','dependency-macro_definitions',
                                  'dependency-include_context','dependency-callees','interleaved'])
def test_original_paid_validation_error_ACK_fresh_unit_retry_G_and_slot(
        sdk_clients, tmp_path, monkeypatch, fault):
    # All limits/allowance are selected before constructing either factory.
    allowance = 0 if fault == 'allowance-zero' else 1
    selected_workers=2 if fault=='interleaved' else 1
    # Dual-thread chained profiling is diagnostic overhead, not a production SLA.
    fixture_seconds = 300 if fault == 'interleaved' else 120
    unrelated_entered=threading.Event()
    failed_settled=threading.Event()
    error_ACK_done=threading.Event()
    unrelated_ACK_done=threading.Event()
    wire_lock=threading.Lock()
    wire_local=threading.local()
    unit_calls={}
    target, out = tmp_path / 'target', tmp_path / 'out'
    target.mkdir()
    unit_file='unit.c' if fault=='c-reference' else 'unit.py'
    source = target / unit_file
    qualified_method = fault in ('qualified-method', 'qualified-tamper')
    source.write_text('class Unit:\n    def caller(self):\n        return 0\n'
        if qualified_method else 'int caller(void) { return 0; }\n' if fault=='c-reference'
        else 'def caller():\n    return 0\n\ndef unrelated():\n    return 0\n' if fault=='interleaved'
        else 'def caller():\n    return 0\n')
    inventory = {'target_path': str(target), 'files': [{'path': unit_file, 'language': 'c' if fault=='c-reference' else 'python',
        'items': [{'kind': 'function', 'name': 'caller', 'line_start': 2 if qualified_method else 1,
                   'line_end': 3 if qualified_method else 1 if fault=='c-reference' else 2, 'sloc': 2,
                   'metadata': {'class_name': 'Unit'} if qualified_method else {}}]}]}
    if fault=='interleaved':
        inventory['files'][0]['items'].append({'kind':'function','name':'unrelated',
            'line_start':4,'line_end':5,'sloc':2,'metadata':{}})
    save_checklist(out, inventory)
    save_json(out / 'audit-run-config.json', {'target_path': str(target.resolve()),
        'checkpoint_io_timeout_s': 30., 'failed_review_recovery_attempts': allowance})
    monkeypatch.setattr(orch, '_run_mechanical_detectors', lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, '_resolve_joern_evidence_raw', lambda *a, **k: ({}, None))
    seen, receipts, result = {}, [], None
    import core.audit.reference_foundation as foundation
    original_foundation=foundation.foundation_answers
    getter_callbacks = []
    monkeypatch.setattr(sys.modules[__name__], '_FAILED_RECOVERY_TEST_CALLBACKS', getter_callbacks)
    monkeypatch.setattr(g, '_FAILED_RECOVERY_TEST_CALLBACKS', getter_callbacks, raising=False)
    handle = acquire_run_lock(out, 'original failed recovery actual lifecycle')
    assert handle is not None and handle.held
    with ExitStack() as lifetime:
        lifetime.callback(handle.release)
        lifetime.enter_context(tracked_run(out, 'audit', target=str(target.resolve())))
        bundle = sdk_clients(run_dir=out, max_calls=8, token_cap=30000,
            usage='missing' if fault == 'unknown-usage' else 'known', retries=1)
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.primary_model.max_tokens == 16
        def wire(request):
            receipt = primary._active_primary.get()
            if fault=='interleaved':
                assert receipt is not None and receipt.client is bundle.client
                name=receipt.origin.function
                with wire_lock:
                    ordinal=unit_calls.get(name,0)+1
                    unit_calls[name]=ordinal
                    seen.setdefault('unit_wires',[]).append((name,ordinal,receipt))
                wire_local.unit=name
                wire_local.ordinal=ordinal
                deadline=max(0.,min(60.,config.run_deadline_monotonic-monotonic()))
                if name=='caller' and ordinal==1:
                    assert unrelated_entered.wait(deadline),'unrelated original unit did not enter'
                elif name=='unrelated':
                    assert failed_settled.is_set()
                    assert error_ACK_done.wait(deadline),'original known failure ERROR ACK unavailable'
                else:
                    assert name=='caller' and ordinal==2
                    assert error_ACK_done.is_set() and unrelated_ACK_done.is_set()
            seen.setdefault('wire_reference_pins',[]).append(
                recovery._context_snapshot(receipt.context.get('language_reference_answers',()))[1]
                if receipt is not None else None)
            serialized=request.content.decode('utf-8')
            seen.setdefault('wire_advisories',[]).append('This is one bounded recovery' in serialized)
            seen.setdefault('wire_source', []).append(receipt is not None
                and primary.native_primary_input(receipt.context) is receipt)
            if receipt is not None:
                receipts.append(receipt)
                if fault=='failed-delivery-rows':
                    receipt.deliveries.rows=(('f'*64,True),)
                    seen['failed_delivery_rows_mutated']=True
                if len(receipts)==1:
                    sample={'actual_context':receipt.context,'path_DATA':target/unit_file}
                    _,path_pin=recovery._context_snapshot(sample)
                    rebuilt=recovery._context_value(path_pin)
                    seen['context_path_roundtrip']=(recovery._context_snapshot(rebuilt)[1]==path_pin
                        and type(rebuilt['path_DATA']) is type(target)
                        and str(rebuilt['path_DATA'])==str(target/unit_file))
            getter_fault = type(fault) is str and fault.startswith('getter-')
            desired_wire = 2 if getter_fault and '-recovery-' in fault else 1
            if getter_fault and len(bundle.state['requests']) == desired_wire:
                original_getter = g._failed_recovery_function
                if fault.endswith('-replace'):
                    monkeypatch.setattr(g, '_failed_recovery_function', _foreign_failed_getter)
                elif fault.endswith('-namespace'):
                    namespace = vars(recovery)
                    original_items = tuple(dict.items(namespace))
                    name = 'original_failed_disposition'
                    original = dict.pop(namespace, name)
                    collision_hash = hash(name)
                    class ForeignModuleKey:
                        def __hash__(self):
                            getter_callbacks.append('foreign module key hash')
                            return collision_hash
                        def __eq__(self, other):
                            getter_callbacks.append('foreign module key equality')
                            return type(other) is str and other == name
                    key = ForeignModuleKey()
                    dict.__setitem__(namespace, key, original)
                    # Mutation itself necessarily invokes hashing. Only the
                    # subsequent real producer/reader path must call none.
                    getter_callbacks.clear()
                    seen['namespace_restore'] = (namespace, original_items, key)
                elif fault.endswith('-code'):

                    monkeypatch.setattr(original_getter, '__code__', _foreign_failed_getter.__code__)
                else:
                    class ForeignDefault:
                        def __bool__(self):
                            getter_callbacks.append('foreign default truth')
                            raise AssertionError('foreign default truth executed')
                        def __eq__(self, other):
                            getter_callbacks.append('foreign default equality')
                            raise AssertionError('foreign default equality executed')
                    monkeypatch.setattr(original_getter, '__kwdefaults__', {'foreign': ForeignDefault()})
                seen['getter_mutation'] = True
        bundle.state['handler'] = wire
        def response(value):
            message = value['choices'][0]['message']
            first_failure=(fault=='interleaved' and wire_local.unit=='caller' and wire_local.ordinal==1)
            if (first_failure or fault!='interleaved' and len(bundle.state['requests']) == 1
                    and not (type(fault) is str and fault.startswith('getter-ordinary-'))):
                # The original SDK parses this real response and retains its
                # real known usage; neither exception nor invoice is injected.
                message['tool_calls'][0]['function']['arguments'] = '{'
            else:
                status = 'clean' if fault == 'clean-second' else 'finding' if fault == 'finding-second' else 'suspicious'
                if fault=='interleaved' and wire_local.unit=='unrelated':
                    status='clean'
                payload = {'status': status, 'body': 'Fresh original source recovery.',
                    'hypothesis': 'Explicit original source concern', 'reading_list': []}
                message['tool_calls'][0]['function']['arguments'] = json.dumps(payload)
            return value
        bundle.state['transform'] = response
        schema = {**SOURCE_ONLY_REVIEW_SCHEMA, 'properties': {**SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'status': {'type': 'string', 'enum': ['clean', 'finding', 'suspicious']},
            'hypothesis': {'type': 'string'}}}
        reviewer = make_review_fn(bundle.client, schema=schema,
            system_prompt='Inspect supplied source; return bounded source-test JSON.', escalate_clean=False)
        config = orch.OrchestratorConfig(target_path=target, out_dir=out, inventory=inventory,
            failed_review_recovery_attempts=allowance, max_workers=selected_workers, review_passes=1, resume=False,
            batch_sloc_threshold=0, prefilter=False, prefilter_skip=False, triage=False,
            vendored_triage=False, validate=False, immediate_verify=False, sweep_validate_findings=False,
            deepen_suspicious=False, max_refinements=0, clean_check=False, adversarial=False,
            enable_session_context=False, propagate_constraints=False, on_demand_synthesis=False,
            open_discovery=False, joern_overrides={'enabled': False}, no_binary_oracle=True,
            iris=False, sage_recall=False, domain_model_import=False, dynamic_validation=False,
            library_replay=False, cross_run_import=False, annotations_read=False,
            llm_budget_client=bundle.client, max_seconds=fixture_seconds)
        config._knowledge_checkpoint_requirement = 'required'
        config._knowledge_checkpoint_policy = 'bc63-core-v1'
        config.run_deadline_monotonic = monotonic() + fixture_seconds
        # Freeze observation references before the actual SDK can poison its module.
        observed_recovery={name:getattr(recovery,name) for name in ('_SOURCE_NAMESPACE', '_SOURCE_PRODUCED_CODE', '_custody_pure', '_normal_factory_pins', '_original_functions', '_source_current', 'append_original_failed_DATA', 'before_original_failed_dispatch', 'original_failed_collector_entry', 'original_failed_processing_return', 'record_original_error_outcome', 'record_original_failed_terminal')}
        def primitive_namespace_name(namespace):
            if (type(namespace) is not dict or len(namespace)>16384
                    or any(type(key) is not str for key in tuple(dict.keys(namespace)))):
                return 'unavailable-nonclosed-namespace'
            name=dict.get(namespace,'__name__')
            return name if type(name) is str else None
        def original_function_metadata(function):
            if type(function) is not FunctionType:
                return {'type':type(function).__name__,'is_function':False}
            code=function.__code__
            cells=[]
            for name,cell in zip(code.co_freevars,function.__closure__ or ()):
                try:child=cell.cell_contents
                except ValueError:
                    cells.append({'name':name,'empty':True})
                    continue
                cell_value={'name':name,'type':type(child).__name__}
                if type(child) is FunctionType:
                    cell_value.update(code_name=child.__code__.co_name,
                        code_file=child.__code__.co_filename,
                        globals_name=primitive_namespace_name(child.__globals__))
                cells.append(cell_value)
            return {'is_function':True,'code_name':code.co_name,'code_file':code.co_filename,
                'first_line':code.co_firstlineno,
                'globals_name':primitive_namespace_name(function.__globals__),
                'is_original_native_namespace':function.__globals__ is observed_recovery['_SOURCE_NAMESPACE'],
                'is_original_native_produced_code':code is observed_recovery['_SOURCE_PRODUCED_CODE'],
                'closure':cells}
        def persist_primitive_failed_diagnostic():
            nodes=8192
            def primitive(value,depth=0):
                nonlocal nodes
                nodes-=1
                if nodes<0 or depth>24:
                    return 'diagnostic-bound'
                kind=type(value)
                if value is None or kind is bool or kind is int:
                    return value
                if kind is str:
                    return value[:4096]
                if kind is list or kind is tuple:
                    return [primitive(child,depth+1) for child in value[:256]]
                if kind is dict:
                    pairs=tuple(dict.items(value))
                    if len(pairs)>256 or any(type(key) is not str for key,_ in pairs):
                        return 'nonprimitive-diagnostic-map'
                    return {key:primitive(child,depth+1) for key,child in pairs}
                return 'nonprimitive-diagnostic-value'
            # No receipts, owners, error objects, raw model/source/body fields,
            # or arbitrary seen entries are persisted. Observer errors expose
            # only their primitive type label, never an exception payload.
            payload={
                'captures':seen.get('captures',[]),
                'context_role_inventory':seen.get('context_role_inventory'),
                'terminal':seen.get('terminal'),
                'observer_errors':[{'type':item[0]} for item in seen.get('observer_errors',[])
                    if type(item) in (tuple,list) and item and type(item[0]) is str],
                'diagnostic':seen.get('failed_capture_diagnostic',[])[:60]}
            destination=tmp_path/'failed-recovery-primitive-diagnostic.json'
            destination.write_text(json.dumps(primitive(payload),indent=2,allow_nan=False)+'\n',encoding='utf-8')
        previous = sys.getprofile()
        previous_threads=threading.getprofile()
        observer_thread=threading.get_ident()
        def observe(frame, event, value):
            try:
                prior_hook=(previous_threads if fault=='interleaved' and threading.get_ident()!=observer_thread else previous)
                if prior_hook is not None:
                    prior_hook(frame, event, value)
                # Forward every event before filtering this observer's own work.
                if event not in ('call', 'return'):
                    return
                if frame.f_code is original_foundation.__code__ and event=='call':
                    seen['foundation_calls']=seen.get('foundation_calls',0)+1
                if frame.f_code is observed_recovery['before_original_failed_dispatch'].__code__ and event=='call':
                    ctx=frame.f_locals['ctx']
                    if type(fault) is str and fault.startswith('dependency-'):
                        role=fault.removeprefix('dependency-')
                        # Real formatter schemas; unsupported recovery ownership
                        # must be tested AFTER a genuine known-paid initial call.
                        fixtures={
                            'type_definitions':[{'name':'UnownedType','file':'unowned.py','line':1,
                                'source':'class UnownedType: pass'}],
                            'macro_definitions':[('UNOWNED_MACRO','1')],
                            'include_context':{'role':'library','includers':[],
                                'includer_total':0,'direct_access_guard':False,
                                'qualifier':'Test include DATA; completeness and execution unknown.'},
                            'callees':[{'file':'unowned.py','name':'unowned','line_start':1,
                                'source_snippet':'def unowned(): pass'}]}
                        ctx[role]=fixtures[role]
                        seen['dependency_injected']=True
                    seen['context_role_inventory']={name:(value is None or type(value) in (str,list,tuple,dict) and len(value)==0)
                        for name,value in tuple(dict.items(ctx)) if type(name) is str}
                if frame.f_code is observed_recovery['original_failed_collector_entry'].__code__ and event == 'call':
                    if fault == 'constructor-cost':
                        frame.f_locals['values']['cost_usd'] = 1.0
                        seen['mutation'] = True
                    elif fault == 'qualified-tamper':
                        frame.f_locals['values']['function_qualified'] = 'Donor.caller'
                        seen['mutation'] = True
                    elif fault == 'constructor-history':
                        frame.f_locals['values']['review_claims'] = {'foreign': 'constructor mutation'}
                        seen['mutation'] = True
                if frame.f_code is journal.append_entry.__code__ and event == 'call' and fault == 'append-history':
                    entry = frame.f_locals['entry']
                    if entry.verdict == 'error':
                        entry.review_claims = {'foreign': 'actual append mutation'}
                        seen['mutation'] = True
                if (frame.f_code is journal._original_ordinary_pending_predecessor.__code__
                        and event=='call' and fault=='unrelated-pending'
                        and not seen.get('unrelated_pending_injected')):
                    pending=frame.f_locals['snapshot']
                    claims=json.loads(json.dumps(pending.entry.review_claims))
                    claims['ordinary_initial_publication']['commit_id']='f'*32
                    donor=replace(pending.entry,body=pending.entry.body+'\nUncommitted donor DATA',
                        review_claims=claims)
                    journal.append_entry(out,donor)
                    journal.flush_journal(out,strict=True)
                    seen['unrelated_pending_injected']=True
                watched=(observed_recovery['before_original_failed_dispatch'],observed_recovery['_normal_factory_pins'],
                    observed_recovery['_source_current'],observed_recovery['_custody_pure'],observed_recovery['_original_functions'],
                    observed_recovery['record_original_failed_terminal'],observed_recovery['record_original_error_outcome'],
                    observed_recovery['original_failed_processing_return'],observed_recovery['original_failed_collector_entry'],
                    observed_recovery['append_original_failed_DATA'],primary._primary_delivery_complete) if event == 'return' else ()
                if event=='return' and any(frame.f_code is function.__code__ for function in watched):
                    diagnostics=seen.setdefault('failed_capture_diagnostic',[])
                    if len(diagnostics)<60:
                        local=frame.f_locals
                        record={'function':frame.f_code.co_name,'return_line':frame.f_lineno,
                            'returned_none':value is None,
                            'returned_bool':value if type(value) is bool else None,
                            'local_names':sorted(name for name in local if type(name) is str)}
                        if frame.f_code in (observed_recovery['before_original_failed_dispatch'].__code__,observed_recovery['_normal_factory_pins'].__code__):
                            record['producer']=original_function_metadata(local.get('producer'))
                            record['receipt_present']=local.get('receipt') is not None
                            record['normal_pins_present']='normal_pins' in local
                            record['normal_pins_is_none']=local.get('normal_pins') is None
                            record['epoch_present']='epoch' in local
                            record['epoch_is_none']=local.get('epoch') is None
                            record['initial']=original_function_metadata(local.get('initial'))
                            record['source_excerpt_present']='source_excerpt' in local
                            if type(local.get('captured')) is dict:
                                record['factory_client_matches_receipt']=local.get('client') is dict.get(local['captured'],'client')
                            if type(local.get('cells')) is dict:
                                record['factory_single_matches_cell']=local.get('single') is dict.get(local['cells'],'single')
                                record['factory_client_matches_cell']=local.get('client') is dict.get(local['cells'],'client')
                        if frame.f_code is observed_recovery['_source_current'].__code__:
                            row=local.get('row')
                            if type(row) is dict and all(type(key) is str for key in tuple(dict.keys(row))):
                                excerpt=dict.get(row,'source_excerpt')
                                key=dict.get(row,'key')
                                record['source_excerpt_type']=type(excerpt).__name__
                                record['excerpt_has_numbered_prefix']=(type(excerpt) is str and type(key) is tuple
                                    and len(key)==3 and type(key[2]) is int
                                    and excerpt.startswith(f'{key[2]:4d}  '))
                                record['captured_source_is_original']=local.get('original') is dict.get(row,'source_identity')
                            record['physical_current_is_none']=local.get('current') is None
                        if frame.f_code is observed_recovery['_original_functions'].__code__ and type(local.get('fn')) is FunctionType:
                            fn=local['fn']
                            record.update(selected_name=local.get('name'),code_same=fn.__code__ is local.get('code'),
                                defaults_same=fn.__defaults__ is local.get('defaults'),
                                kwdefaults_same=fn.__kwdefaults__ is local.get('kwdefaults'))
                        row=local.get('row')
                        if type(row) is dict and all(type(key) is str for key in tuple(dict.keys(row))):
                            failure_class=dict.get(row,'failure_class')
                            complete=dict.get(row,'complete')
                            digest=dict.get(row,'entry_digest')
                            record['failure_state']={
                                'class':failure_class if type(failure_class) is str else None,
                                'known':complete if type(complete) is bool else None,
                                'error_present':dict.get(row,'error') is not None,
                                'prior_present':dict.get(row,'prior') is not None,
                                'material_present':dict.get(row,'material') is not None,
                                'entry_present':dict.get(row,'entry') is not None,
                                'entry_digest_type':type(digest).__name__,
                                'entry_digest_burned':digest is False}
                        if frame.f_code is observed_recovery['record_original_failed_terminal'].__code__:
                            classification=local.get('classification')
                            record['terminal_classification']=(classification if type(classification) is str else None)
                            record['terminal_complete']=(local.get('complete') if type(local.get('complete')) is bool else None)
                            record['terminal_row_present']=row is not None
                            record['terminal_error_type']=(type(local.get('error')).__name__ if local.get('error') is not None else None)
                            reported=local.get('reported')
                            pending=local.get('pending')
                            record['reported_count']=len(reported) if type(reported) in (tuple,list) else None
                            record['pending_count']=len(pending) if type(pending) in (tuple,list) else None
                        if frame.f_code in (observed_recovery['original_failed_collector_entry'].__code__,observed_recovery['append_original_failed_DATA'].__code__):
                            record['entry_local_present']=local.get('entry') is not None
                            record['supplied_values_present']=local.get('values') is not None
                            actual=local.get('actual')
                            record['readback_count']=len(actual) if type(actual) is list else None
                        diagnostics.append(record)
                if frame.f_code is observed_recovery['before_original_failed_dispatch'].__code__ and event == 'return':
                    seen.setdefault('captures', []).append(value is not None)
                    if fault=='interleaved' and frame.f_locals['ctx']['function']=='unrelated':
                        assert value is not None
                        seen['unrelated_original_scope_entered']=True
                        unrelated_entered.set()
                        deadline=max(0.,min(60.,config.run_deadline_monotonic-monotonic()))
                        assert failed_settled.wait(deadline),'original caller failure did not settle'
                if frame.f_code is observed_recovery['record_original_failed_terminal'].__code__ and event == 'return':
                    # Read only the original producer's already-computed local
                    # row. Never re-invoke issuer/currentness/DATA readers.
                    row=frame.f_locals.get('row')
                    if type(row) is dict and all(type(key) is str for key in tuple(dict.keys(row))):
                        accounting=dict.get(row,'accounting')
                        if fault=='interleaved' and dict.get(row,'key')==('unit.py','caller',1):
                            assert dict.get(row,'complete') is True
                            assert dict.get(row,'failure_class')=='json_parse'
                            failed_settled.set()
                        seen['terminal']={
                            'class':dict.get(row,'failure_class') if type(dict.get(row,'failure_class')) is str else None,
                            'known':dict.get(row,'complete') if type(dict.get(row,'complete')) is bool else None,
                            'reports':len(accounting[1]) if type(accounting) is tuple and len(accounting)==2
                                and type(accounting[1]) is tuple else None}
                    else:
                        seen['terminal']=None
                if frame.f_code is observed_recovery['record_original_error_outcome'].__code__ and event == 'return':
                    original_error=frame.f_locals.get('outcome')
                    if original_error is not None and frame.f_locals.get('row',{}).get('prior') is original_error:
                        seen['error']=original_error
                if frame.f_code is observed_recovery['append_original_failed_DATA'].__code__ and event == 'return' and value is True:
                    seen['error_ACK'] = frame.f_locals['entry']
                    seen['error'] = frame.f_locals['outcome']
                    if fault=='interleaved':
                        error_ACK_done.set()
                    if fault == 'source':
                        source.write_text(source.read_text() + '# after actual failed ACK\n')
                    elif fault == 'producer-defaults':
                        reviewer.__kwdefaults__ = {'foreign': True}
                    elif fault == 'new-owner':
                        old = receipts[0]
                        seen['new_owner'] = old.runtime._assessment_owners.begin(
                            old.origin, 'd' * 32, config, primary_input_required=True)
                if (fault=='interleaved' and frame.f_code is g.append_original_ordinary_publication.__code__
                        and event=='return' and value is True
                        and frame.f_locals['outcome'].function=='unrelated'):
                    caller_receipt=next(receipt for name,ordinal,receipt in seen['unit_wires']
                        if name=='caller' and ordinal==1)
                    owner=caller_receipt.owner
                    seen['failed_owner_survived_unrelated_ACK']=(owner.registry.current.get(owner.occurrence) is owner)
                    seen['unrelated_ACK']=frame.f_locals['entry']
                    unrelated_ACK_done.set()
                if frame.f_code is g._PROCESSOR_CODE and event == 'return' and value is seen.get('error') and fault == 'copied-error':
                    outcomes = frame.f_locals['result'].outcomes
                    index = next(i for i, item in enumerate(outcomes) if item is value)
                    outcomes[index] = replace(value)
            except BaseException as error:
                seen.setdefault('observer_errors', []).append((type(error).__name__, str(error)[:240]))
        sys.setprofile(observe)
        if fault=='interleaved':
            threading.setprofile(observe)
        try:
            with isolated_audit_shutdown(orch):
                result = orch.run_orchestrator(config, reviewer)
        finally:
            restoration = seen.get('namespace_restore')
            if restoration is not None:
                # Restore exact original string keys without foreign-key
                # hashing/equality, outside every runtime/owner/CAS lock.
                namespace, original_items, _key = restoration
                dict.clear(namespace)
                dict.update(namespace, original_items)
            if fault=='interleaved':
                threading.setprofile(previous_threads)
            sys.setprofile(previous)
            persist_primitive_failed_diagnostic()
    assert not seen.get('observer_errors'), seen
    assert seen['wire_source'] and all(seen['wire_source'])
    assert seen.get('context_path_roundtrip') is True,seen
    assert receipts[0].runtime._closed is True
    if fault=='interleaved':
        assert seen.get('unrelated_original_scope_entered') is True
        assert seen.get('failed_owner_survived_unrelated_ACK') is True,seen
        assert unit_calls=={'caller':2,'unrelated':1}
        assert len(bundle.state['requests'])==len(receipts)==3
        assert all(receipt.client is bundle.client for receipt in receipts)
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert bundle.client.reported_spend_usd>0
        assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        assert result.cost_tracker.total_spend_usd==pytest.approx(bundle.client.reported_spend_usd)
        assert result.reviewed==2 and result.clean==result.suspicious==1 and result.errors==0
        assert result.error_retries==result.error_retry_recovered==1
        caller,= [outcome for outcome in result.outcomes if outcome.function=='caller']
        unrelated,= [outcome for outcome in result.outcomes if outcome.function=='unrelated']
        assert caller.status=='suspicious' and unrelated.status=='clean'
        caller_first=next(receipt for name,ordinal,receipt in seen['unit_wires'] if name=='caller' and ordinal==1)
        caller_fresh=next(receipt for name,ordinal,receipt in seen['unit_wires'] if name=='caller' and ordinal==2)
        other=next(receipt for name,ordinal,receipt in seen['unit_wires'] if name=='unrelated')
        assert caller_fresh.owner is not caller_first.owner
        assert caller_fresh.owner.generation>caller_first.owner.generation
        assert len({id(receipt.unit_lease) for receipt in (caller_first,caller_fresh,other)})==3
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
        assert len({id(receipt.runtime) for receipt in receipts})==1
        assert seen['error'].cost_usd+caller.cost_usd+unrelated.cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        rows=journal.require_complete_entries(out)
        native_rows=[entry for entry in rows if has_descriptor(entry)]
        assert len(rows)==3 and len(native_rows)==2
        assert all(journal_mac.entry_provenance(entry)==journal_mac.ROW_VERIFIED for entry in rows)
        assert all(row_admitted(entry,out_dir=out) for entry in native_rows)
        recovered,=[entry for entry in native_rows if entry.function=='caller']
        assert descriptor(recovered)['disposition']=='actual-original-failed-review-recovery'
        assert seen['error_ACK'].verdict=='error' and not has_descriptor(seen['error_ACK'])
        assert seen['unrelated_ACK'].verdict=='clean'
        assert not any(fixed[recovery._FIXED.index('runtime')] is caller_first.runtime
            for fixed in recovery._ENROLLMENTS.values())
        return
    if type(fault) is str and fault.startswith('dependency-'):
        assert seen.get('dependency_injected') is True and seen.get('captures')==[False],seen
        assert len(bundle.state['requests'])==1 and not seen.get('error_ACK')
        assert result.error_retries==result.error_retry_recovered==0
        from core.audit.review_availability import review_deferral_reason
        deferred,=result.outcomes
        assert deferred.status=='deferred'
        expected_reason=review_deferral_reason('ordinary_G_required_processing_ticket_unavailable')
        assert deferred.body==expected_reason and expected_reason in result.processing_limitations
        assert g._ticket(deferred) is None
        assert bundle.client.reported_spend_usd>0
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert not any(has_descriptor(row) for row in journal.require_complete_entries(out))
        return
    if fault=='unrelated-pending':
        assert seen.get('unrelated_pending_injected') is True,seen
        assert len(bundle.state['requests'])==2 and seen.get('error_ACK') is not None
        assert bundle.client.reported_spend_usd>0
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert result.error_retries==1 and result.error_retry_recovered==0
        assert result.outcomes[0].status=='error'
        with pytest.raises(journal.JournalIncomplete,match='ordinary_commit_pending'):
            journal.require_complete_entries(out)
        return
    rows = journal.require_complete_entries(out)
    native_rows = [row for row in rows if has_descriptor(row)]
    if fault == 'unknown-usage':
        assert len(bundle.state['requests']) == 1
        assert bundle.client._attempt_reservation_store.pending()
        assert not native_rows and result.error_retry_recovered == 0
        return
    if type(fault) is str and fault.startswith('getter-'):
        assert seen.get('getter_mutation') is True and getter_callbacks == [], seen
        assert len(bundle.state['requests']) == (2 if '-recovery-' in fault else 1)
        assert bundle.client.reported_spend_usd > 0
        assert bundle.client._attempt_reservation_store.pending() == []
        assert not native_rows and result.error_retry_recovered == 0
        assert not any(fixed[recovery._FIXED.index('runtime')] is receipts[0].runtime
            for fixed in recovery._ENROLLMENTS.values())
        return
    if fault in ('constructor-cost', 'constructor-history', 'append-history', 'qualified-tamper'):
        assert seen.get('mutation') is True, seen
        assert not seen.get('error_ACK') and not native_rows
        assert len(bundle.state['requests']) == 1
        assert bundle.client.reported_spend_usd > 0
        assert bundle.client._attempt_reservation_store.pending() == []
        assert result.error_retry_recovered == 0 and result.error_retries == 0
        original=seen['error']
        assert original.status=='error' and original.error_class=='json_parse'
        assert original.review_result is None and g._ticket(original) is None
        assert original.cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        error, = result.outcomes
        assert error is not original
        assert error.status=='error' and error.error_class=='publication'
        assert error.body=='Review journal acknowledgement unavailable'
        assert error.cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        failure, = result.publication_failures
        assert failure['reason']=='initial_journal_acknowledgement_unavailable'
        assert failure['adjudication']=='unverified'
        assert failure['unpublished_assessment']['status']=='error'
        assert failure['unpublished_assessment']['body']==original.body
        assert error.review_result=={'publication_failure':failure}
        assert g._ticket(error) is None and result.errors==1
        assert not any(fixed[recovery._FIXED.index('runtime')] is receipts[0].runtime
            for fixed in recovery._ENROLLMENTS.values())
        return
    if fault=='failed-delivery-rows':
        assert seen.get('failed_delivery_rows_mutated') is True,seen
        assert len(bundle.state['requests'])==1 and not seen.get('error_ACK')
        assert not native_rows and result.error_retries==result.error_retry_recovered==0
        assert bundle.client.reported_spend_usd>0 or bundle.client._attempt_reservation_store.pending()
        return
    assert seen.get('error_ACK') is not None, seen
    error = seen['error']
    assert error.status == 'error' and error.error_class == 'json_parse'
    assert g._ticket(error) is None and not hasattr(error, '_primary_completion')
    assert not has_descriptor(seen['error_ACK'])
    assert journal_mac.entry_provenance(seen['error_ACK']) == journal_mac.ROW_VERIFIED
    assert bundle.client._attempt_reservation_store.pending() == []
    if fault in (None, 'qualified-method','c-reference'):
        assert len(bundle.state['requests']) == len(receipts) == 2
        assert seen['wire_advisories']==[False,True],seen
        assert g.original_failed_prompt_advisory(receipts[1].context)==''
        assert g.original_failed_prompt_advisory(dict(receipts[1].context))==''
        if fault=='c-reference':
            assert seen.get('foundation_calls')==1,seen
            assert seen['wire_reference_pins'][0]==seen['wire_reference_pins'][1]
            assert receipts[0].context['language_reference_answers']
            assert receipts[1].context['language_reference_answers']
        assert receipts[1].owner is not receipts[0].owner
        assert receipts[1].owner.generation > receipts[0].owner.generation
        assert receipts[0].unit_lease is not receipts[1].unit_lease
        assert receipts[0].unit_lease.closed.is_set() and receipts[1].unit_lease.closed.is_set()
        assert len(native_rows) == 1 and row_admitted(native_rows[0], out_dir=out)
        final, = result.outcomes
        assert final is not error and final.status == 'suspicious'
        assert result.error_retries == result.error_retry_recovered == 1
        assert result.errors == 0 and result.suspicious == 1 and result.reviewed == 1
        assert descriptor(native_rows[0])['disposition'] == 'actual-original-failed-review-recovery'
        dependency = native_rows[0].review_claims['failed_attempt_dependency']
        assert dependency['role'] == 'historical_failed_attempt_DATA_not_completion'
        assert dependency['error_class'] == 'json_parse' and dependency['accounting_complete'] is True
        assert dependency['reported_attempts']
        assert result.total_cost_usd == pytest.approx(bundle.client.reported_spend_usd)
        if qualified_method:
            assert error.function_qualified == final.function_qualified == 'Unit.caller'
            assert seen['error_ACK'].function_qualified == native_rows[0].function_qualified == 'Unit.caller'
        assert final.context_reduced is True
        assert final.cost_usd + error.cost_usd == pytest.approx(bundle.client.reported_spend_usd)
        assert final.evidence_tool == '' and not final.claim_refutations
        if fault is None:
            # Maintained historical DATA report path after real lifecycle close,
            # with no extra SDK dispatch or live authority reconstructed.
            from core.audit.report import generate_report
            from core.audit.report_document import build_audit_document
            from core.reporting.renderers import get_renderer
            report=generate_report(out)
            save_json(out/'report.json',report)
            saved=json.loads((out/'report.json').read_text())
            assert saved['stats']['reviewed']==saved['stats']['suspicious']==1
            assert saved['stats']['error']==saved['stats']['finding']==0
            residue=saved['unverified_residue']['llm_suspicious']
            assert residue['count']==1
            assert 'findings-graded.json' in residue['detail']
            assert 'review-journal.jsonl' in residue['detail']
            context,document=build_audit_document(saved,out)
            residue_block,=[block for block in document.blocks if block.title=='Unverified residue']
            assert any('LLM suspicious: 1' in child.text for child in residue_block.children)
            assert any('review-journal.jsonl' in line for line in context.diagnostics)
            markdown=get_renderer('markdown').render(document).content.decode('utf-8')
            assert 'LLM suspicious: 1' in markdown and 'review-journal.jsonl' in markdown
            # Raw suspicious prose belongs to the signed per-item record,
            # while the maintained summary renders count/artifact pointers.
            from core.coverage.ordinary_commit import signed_row_sha256, _raw_snapshot
            durable=journal.require_complete_entries(out)
            site=[entry for entry in durable if (entry.file,entry.function,entry.line_start)==
                (final.file,final.function,final.line)]
            latest=max(site,key=lambda entry:entry.ts)
            assert latest.verdict==final.status=='suspicious'
            assert latest.body==final.body and latest.model==final.model
            assert journal_mac.entry_provenance(latest)==journal_mac.ROW_VERIFIED
            assert row_admitted(latest,out_dir=out)
            assert signed_row_sha256(_raw_snapshot(latest))==signed_row_sha256(_raw_snapshot(native_rows[0]))
            assert len(bundle.state['requests'])==2
            assert receipts[0].runtime._closed is True
    else:
        expected = 2 if fault in ('clean-second', 'finding-second') else 1
        assert len(bundle.state['requests']) == expected
        assert not native_rows and result.error_retry_recovered == 0
        assert result.outcomes[0].status == 'error'
    assert not any(fixed[recovery._FIXED.index('runtime')] is receipts[0].runtime
        for fixed in recovery._ENROLLMENTS.values())


@pytest.mark.parametrize('stop_type', [KeyboardInterrupt, SystemExit])
def test_actual_paid_validation_protected_stop_never_creates_failed_retry_authority(
        sdk_clients, tmp_path, monkeypatch, stop_type):
    marker = stop_type('actual paid validation observer stop')
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        previous_handler = bundle.state['handler']
        def wire(request):
            previous_handler(request)
            def malformed(value):
                value['choices'][0]['message']['tool_calls'][0]['function']['arguments'] = '{'
                return value
            bundle.state['transform'] = malformed
        bundle.state['handler'] = wire
        original_emit = telemetry.emit
        def interrupted(**value):
            if value.get('event') == 'attempt_failed':
                raise marker
            return original_emit(**value)
        monkeypatch.setattr(telemetry, 'emit', interrupted)
        with pytest.raises(stop_type) as caught:
            invoke_actual_processor(runtime, config, bundle)
        assert caught.value is marker
        assert len(bundle.state['requests']) == 1
        assert bundle.client.reported_spend_usd > 0
        assert bundle.client._attempt_reservation_store.pending() == []
        assert not any(row['prior'] is not None for row in recovery._ROWS.values() if row['runtime'] is runtime)


def test_expired_original_bootstrap_cannot_enroll_error_DTO_or_dispatch(sdk_clients, tmp_path):
    from core.audit import knowledge_resume_normal as normal
    target, out = tmp_path / 'target', tmp_path / 'out'
    target.mkdir()
    (target / 'unit.py').write_text('def caller():\n    return 0\n')
    save_json(out / 'audit-run-config.json', {'target_path': str(target.resolve()),
        'checkpoint_io_timeout_s': 30., 'failed_review_recovery_attempts': 1})
    handle = acquire_run_lock(out, 'expired original failure recovery control')
    assert handle is not None and handle.held
    with ExitStack() as lifetime:
        lifetime.callback(handle.release)
        lifetime.enter_context(tracked_run(out, 'audit', target=str(target.resolve())))
        bundle = sdk_clients(run_dir=out, max_calls=8, token_cap=30000)
        expired = monotonic() - 1
        config = orch.OrchestratorConfig(target_path=target, out_dir=out,
            llm_budget_client=bundle.client, run_deadline_monotonic=expired,
            failed_review_recovery_attempts=1)
        config._knowledge_checkpoint_requirement = 'required'
        config._knowledge_checkpoint_policy = 'bc63-core-v1'
        with pytest.raises((TimeoutError, ValueError)):
            normal.initialize_original_normal_runtime(config, deadline_monotonic=expired)
        gap = {'file': 'unit.py', 'name': 'caller', 'line_start': 1, 'line_end': 2}
        dto = orch._error_outcome(gap, ValueError('caller-created failure DATA'), config)
        assert g._ticket(dto) is None and recovery._for_outcome(dto) is None
        assert not recovery.recover_original_failed_review(None, orch.OrchestratorResult(), config, None, None)
        assert bundle.state['requests'] == []
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.reported_spend_usd == 0


@pytest.mark.parametrize('invalid', [False, -1, 2, 1.0, float('nan'), float('inf')])
def test_failed_retry_allowance_refuses_non_exact_or_unbounded_configuration(invalid, tmp_path):
    config = orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / "out",
        failed_review_recovery_attempts=invalid)
    with pytest.raises(ValueError, match='zero_or_one'):
        recovery.recovery_allowance(config)


def test_original_path_DATA_rejects_foreign_subclass_without_protocol_calls():
    from pathlib import PosixPath
    calls=[]
    class ForeignPath(PosixPath):
        def __str__(self):
            calls.append('str')
            raise AssertionError('foreign Path str executed')
        def __fspath__(self):
            calls.append('fspath')
            raise AssertionError('foreign Path fspath executed')
    value=ForeignPath('/tmp/original-path-DATA-only')
    calls.clear()
    with pytest.raises(ValueError,match='failed_input_snapshot_foreign'):
        recovery._context_snapshot({'path':value})
    assert calls==[]


@pytest.mark.parametrize('mutation',['child-shadow','declaring-owner'])
def test_original_path_DATA_refuses_changed_descriptor_before_read(monkeypatch,mutation):
    from pathlib import Path
    value=Path('/tmp/original-path-DATA-only')
    _,before=recovery._context_snapshot({'path':value})
    cls,names,_mro,slots,_observed=recovery._CONTEXT_PATH_LAYOUT
    name,descriptor,_layout=slots[0]
    calls=[]
    def foreign_getter(instance):
        calls.append('foreign descriptor getter')
        raise AssertionError('foreign Path descriptor executed')
    owner=cls if mutation=='child-shadow' else descriptor.__objclass__
    with monkeypatch.context() as patch:
        patch.setattr(owner,name,property(foreign_getter),raising=False)
        with pytest.raises(ValueError,match='original_path_layout_changed|ordinary_G_original_layout_changed'):
            recovery._context_snapshot({'path':value})
        with pytest.raises(ValueError,match='original_path_layout_changed|ordinary_G_original_layout_changed'):
            recovery._context_value(before)
    assert calls==[]
    assert recovery._context_snapshot(recovery._context_value(before))[1]==before


def test_generic_original_record_layout_stays_strict_for_inherited_path_slots():
    from pathlib import PosixPath
    with pytest.raises(ValueError,match="ordinary_G_original_member_descriptor"):
        recovery._capture_g_layout(PosixPath,recovery._CONTEXT_PATH_LAYOUT[1])


def _foreign_failed_facade(*args,**kwargs):
    _FAILED_RECOVERY_TEST_CALLBACKS.append('foreign failed facade')
    raise AssertionError('foreign failed facade executed')


@pytest.mark.parametrize('facade',['original_failed_reference_input','original_failed_prompt_advisory'])
@pytest.mark.parametrize('mutation',['replace','code','defaults','kwdefaults','globals','namespace'])
def test_original_factory_failed_facade_metadata_refuses_before_callback_or_wire(
        sdk_clients,tmp_path,monkeypatch,facade,mutation):
    callbacks=[]
    monkeypatch.setattr(sys.modules[__name__],'_FAILED_RECOVERY_TEST_CALLBACKS',callbacks)
    monkeypatch.setattr(g,'_FAILED_RECOVERY_TEST_CALLBACKS',callbacks,raising=False)
    # Same real original normal factory/processor, with caps chosen first.
    # No failed transaction is active: ordinary traffic must be guarded too.
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        original=getattr(g,facade)
        restoration=None
        if mutation=='replace':
            monkeypatch.setattr(g,facade,_foreign_failed_facade)
        elif mutation=='code':
            monkeypatch.setattr(original,'__code__',_foreign_failed_facade.__code__)
        elif mutation=='defaults':
            class ForeignDefault:
                def __eq__(self,other):
                    callbacks.append('foreign default equality')
                    raise AssertionError('foreign facade default equality executed')
                def __bool__(self):
                    callbacks.append('foreign default truth')
                    raise AssertionError('foreign facade default truth executed')
            monkeypatch.setattr(original,'__defaults__',(ForeignDefault(),))
        elif mutation=='kwdefaults':
            monkeypatch.setattr(original,'__kwdefaults__',{'foreign':True})
        elif mutation=='globals':
            clone=FunctionType(original.__code__,dict(original.__globals__),original.__name__,
                original.__defaults__,original.__closure__)
            monkeypatch.setattr(g,facade,clone)
        else:
            # Preserve the original owned-epoch facade test. The caller-bound
            # facade check must pass BEFORE this original facade body enters;
            # poisoning earlier exercises a distinct new panel lookup guard.
            processor_code=g._PROCESSOR_CODE
            facade_code=original.__code__
            processor_epochs=[];facade_epochs=[]
            previous_profile=sys.getprofile()
            def observe_original_entry(frame,event,value):
                nonlocal restoration
                if previous_profile is not None:previous_profile(frame,event,value)
                if event!='call':return
                if frame.f_code is processor_code:
                    actual=g._EPOCH.get()
                    assert actual is not None and actual is not prior_epoch
                    assert frame.f_globals is vars(orch)
                    assert g._g_read(actual,'runtime') is runtime and g._g_read(actual,'config') is config
                    assert g._g_read(actual,'active') is True and g._g_read(actual,'required') is False
                    processor_epochs.append(id(actual))
                elif frame.f_code is facade_code and restoration is None:
                    actual=g._EPOCH.get()
                    assert len(processor_epochs)==1 and id(actual)==processor_epochs[0]
                    assert frame.f_globals is vars(g)
                    assert g._g_read(actual,'active') is True and g._g_read(actual,'required') is True
                    assert g._FAILED_RECOVERY_PRODUCERS is not None
                    namespace=vars(g)
                    restoration=tuple(dict.items(namespace))
                    original_value=dict.pop(namespace,facade)
                    collision_hash=hash(facade)
                    class ForeignKey:
                        def __hash__(self):
                            callbacks.append('foreign namespace hash')
                            return collision_hash
                        def __eq__(self,other):
                            callbacks.append('foreign namespace equality')
                            return type(other) is str and other==facade
                    dict.__setitem__(namespace,ForeignKey(),original_value)
                    callbacks.clear()  # Only subsequent original producer path counted.
                    facade_epochs.append(id(actual))
        result=orch.OrchestratorResult()
        prior_epoch=g._EPOCH.get()
        try:
            if mutation=='namespace':
                sys.setprofile(observe_original_entry)
                with pytest.raises(ValueError) as caught:
                    invoke_actual_processor(runtime,config,bundle,prior_result=result)
                assert type(caught.value) is ValueError
                assert str(caught.value)=='failed_recovery_G_original_getter_replaced'
                assert 'ordinary G owned cleanup failed' in getattr(caught.value,'__notes__',())
                assert len(processor_epochs)==len(facade_epochs)==1
                assert processor_epochs==facade_epochs and restoration is not None
            else:
                from core.audit.knowledge_calls import KnowledgeCallRefused
                with pytest.raises(KnowledgeCallRefused) as caught:
                    invoke_actual_processor(runtime,config,bundle,prior_result=result)
                assert caught.value.reason=='ordinary_G_required_processing_ticket_unavailable'
            assert callbacks==[]
            assert bundle.state['requests']==[]
            assert bundle.client.reported_spend_usd==0
            assert bundle.client._attempt_reservation_store.pending()==[]
            # The strict original processor stop precedes ACK and shared tally.
            assert result.outcomes==[] and result.reviewed==result.error_retries==result.error_retry_recovered==0
            assert not any(has_descriptor(entry) for entry in journal.require_complete_entries(config.out_dir))
            assert g._EPOCH.get() is prior_epoch
            epochs=[record[1][6] for record in tuple(g._EPOCHS.values())
                if type(record) is tuple and len(record)==2 and type(record[1]) is tuple
                and len(record[1])==7 and record[1][1]() is runtime]
            assert epochs and all(g._g_read(epoch,'active') is False for epoch in epochs)
            # Keep the bad facade/namespace present through ACTUAL close.
            # Revocation must not need public-reader restoration or create grants.
            runtime.close('actual failed facade poisoned metadata control')
            assert runtime._closed is True and runtime._assessment_owners.active is False
            assert not any(type(record) is tuple and len(record)==2
                and type(record[1]) is tuple and len(record[1])==7
                and record[1][1]() is runtime for record in tuple(g._EPOCHS.values()))
            assert not any(fixed[recovery._FIXED.index('runtime')] is runtime
                for fixed in tuple(recovery._ENROLLMENTS.values()))
            assert callbacks==[]
        finally:
            try:
                if mutation=='namespace' and runtime._closed is not True:
                    runtime.close('actual late facade namespace failure cleanup')
            finally:
                if mutation=='namespace':sys.setprofile(previous_profile)
                if restoration is not None:
                    dict.clear(vars(g))
                    dict.update(vars(g),restoration)


def test_original_reference_class_only_labels_roundtrip_as_closed_DATA():
    from core.language_reference import ReferenceAnswer
    answer=ReferenceAnswer('original-shape','unsupported')
    assert not {'representation','applicability_domain','correspondence_ids'} & set(vars(answer))
    _,pin=recovery._context_snapshot(answer)
    rebuilt=recovery._context_value(pin)
    assert type(rebuilt) is ReferenceAnswer
    assert recovery._context_snapshot(rebuilt)[1]==pin
    assert rebuilt.representation=='language-reference'
    assert rebuilt.applicability_domain=='source-language'
    assert rebuilt.correspondence_ids==()


@pytest.mark.parametrize('fault',['instance-foreign','class-descriptor','class-default'])
def test_original_reference_class_only_labels_refuse_override_without_callbacks(monkeypatch,fault):
    from core.language_reference import ReferenceAnswer
    callbacks=[]
    answer=ReferenceAnswer('original-label-refusal','unsupported')
    if fault=='instance-foreign':
        class ForeignLabel:
            def __eq__(self,other):
                callbacks.append('foreign label equality')
                raise AssertionError('foreign label equality executed')
        object.__setattr__(answer,'representation',ForeignLabel())
    elif fault=='class-descriptor':
        def foreign_getter(self):
            callbacks.append('foreign label getter')
            raise AssertionError('foreign label getter executed')
        monkeypatch.setattr(ReferenceAnswer,'representation',property(foreign_getter))
    else:
        monkeypatch.setattr(ReferenceAnswer,'representation','forged-applicability')
    with pytest.raises(ValueError):
        recovery._context_snapshot(answer)
    assert callbacks==[]


@pytest.mark.parametrize('fault',['missing-priority','missing-text','bool-priority','out-of-domain','nontext'])
def test_original_captured_fused_advisory_requires_complete_closed_pair(fault):
    context={'file':'unit.py','source':'original source DATA',
        'fused_evidence':'Captured original advisory DATA','fused_evidence_priority':1}
    if fault=='missing-priority':
        del context['fused_evidence_priority']
    elif fault=='missing-text':
        del context['fused_evidence']
    elif fault=='bool-priority':
        context['fused_evidence_priority']=True
    elif fault=='out-of-domain':
        context['fused_evidence_priority']=3
    else:
        context['fused_evidence']=['not rendered original text']
    closed,_=recovery._context_snapshot(context)
    assert recovery._supported_failed_context(closed) is False


def test_original_captured_fused_advisory_cannot_admit_unsupported_dependencies():
    for role in ('type_definitions','macro_definitions','include_context','callees'):
        context={'source':'original source DATA','fused_evidence':'Original captured advisory',
            'fused_evidence_priority':0,role:[{'unowned':'dependency'}]}
        closed,_=recovery._context_snapshot(context)
        assert recovery._supported_failed_context(closed) is False


@pytest.mark.parametrize('facade',['original_failed_reference_input','original_failed_prompt_advisory'])
def test_original_early_failed_facade_namespace_refuses_before_G_epoch(
        sdk_clients,tmp_path,monkeypatch,facade):
    """The earlier original panel namespace guard owns a separate boundary."""
    callbacks=[]
    monkeypatch.setattr(sys.modules[__name__],'_FAILED_RECOVERY_TEST_CALLBACKS',callbacks)
    monkeypatch.setattr(g,'_FAILED_RECOVERY_TEST_CALLBACKS',callbacks,raising=False)
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        processor_code=g._PROCESSOR_CODE
        entered=[];previous_profile=sys.getprofile()
        def observe_original_processor(frame,event,value):
            if previous_profile is not None:previous_profile(frame,event,value)
            if event=='call' and frame.f_code is processor_code:
                entered.append(id(g._EPOCH.get()))
        prior_epoch=g._EPOCH.get()
        before=[record for record in tuple(g._EPOCHS.values())
            if type(record) is tuple and len(record)==2 and type(record[1]) is tuple
            and len(record[1])==7 and record[1][1]() is runtime]
        assert before==[]
        namespace=vars(g);restoration=tuple(dict.items(namespace))
        original_value=dict.pop(namespace,facade);collision_hash=hash(facade)
        class ForeignKey:
            def __hash__(self):
                callbacks.append('foreign namespace hash');return collision_hash
            def __eq__(self,other):
                callbacks.append('foreign namespace equality')
                return type(other) is str and other==facade
        dict.__setitem__(namespace,ForeignKey(),original_value)
        callbacks.clear()
        result=orch.OrchestratorResult()
        sys.setprofile(observe_original_processor)
        try:
            with pytest.raises(ValueError) as caught:
                invoke_actual_processor(runtime,config,bundle,prior_result=result)
            assert type(caught.value) is ValueError
            assert str(caught.value)=='original_panel_lookup_binding_changed'
            assert entered==[] and g._EPOCH.get() is prior_epoch
            assert not any(type(record) is tuple and len(record)==2
                and type(record[1]) is tuple and len(record[1])==7
                and record[1][1]() is runtime for record in tuple(g._EPOCHS.values()))
            assert callbacks==[] and bundle.state['requests']==[]
            assert bundle.client.reported_spend_usd==0
            assert bundle.client._attempt_reservation_store.reported()==[]
            assert bundle.client._attempt_reservation_store.pending()==[]
            assert bundle.client.pending_usage_reservations==[]
            assert bundle.client._prepared_resource_reservations=={}
            assert result.outcomes==[] and result.reviewed==result.errors==0
            assert result.error_retries==result.error_retry_recovered==0
            assert not any(has_descriptor(entry) for entry in journal.require_complete_entries(config.out_dir))
            runtime.close('actual early namespace held through native close')
            assert runtime._closed is True and runtime._assessment_owners.active is False
            assert g._EPOCH.get() is prior_epoch and entered==[]
            assert not any(type(record) is tuple and len(record)==2
                and type(record[1]) is tuple and len(record[1])==7
                and record[1][1]() is runtime for record in tuple(g._EPOCHS.values()))
            assert not any(fixed[recovery._FIXED.index('runtime')] is runtime
                for fixed in tuple(recovery._ENROLLMENTS.values()))
            assert callbacks==[] and bundle.state['requests']==[]
        finally:
            try:
                if runtime._closed is not True:
                    runtime.close('actual early namespace failure cleanup')
            finally:
                sys.setprofile(previous_profile)
                dict.clear(namespace);dict.update(namespace,restoration)


def _graph_quality(tmp_path):
    """The record as the audit makes it, so that a new field is noticed here."""
    from core.audit.context import assemble_context
    (tmp_path / 'unit.py').write_text('def caller(value):\n    return value\n')
    return assemble_context(target_path=tmp_path, file_path='unit.py', function_name='caller',
                            line_start=1, line_end=2)['call_graph_quality']


@pytest.mark.parametrize('loss', [False, True])
def test_original_failed_context_retains_original_graph_quality_loss_DATA(tmp_path, loss):
    quality = _graph_quality(tmp_path)
    if loss:
        quality.update(caller_unresolved_files=['unknown.c'], callee_unresolved_files=['dependency.c'],
                       caller_query_failed=True, uncertain_callers=True, callee_method_dispatch=True,
                       uncertain_callee_mentions=['self.run'], uncertain_callee_mentions_omitted=3)
    context = {'source': 'original source DATA', 'call_graph_quality': quality}
    closed, pin = recovery._context_snapshot(context)
    assert recovery._supported_failed_context(closed) is True
    assert closed['call_graph_quality'] == quality
    assert closed['call_graph_quality'] is not quality
    assert recovery._context_value(pin) == closed
    assert closed['call_graph_quality']['caller_query_failed'] is loss
    closed['unknown_dependency_role'] = [{'not': 'original replay role'}]
    assert recovery._supported_failed_context(closed) is False


@pytest.mark.parametrize('fault', ['missing', 'extra', 'nonbool', 'nonlist', 'foreignpath',
                                   'negative', 'nonint', 'foreignmention'])
def test_original_failed_graph_quality_role_rejects_malformed_disclosures(tmp_path, fault):
    quality = _graph_quality(tmp_path)
    if fault == 'missing':
        del quality['caller_query_failed']
    elif fault == 'extra':
        quality['complete'] = True
    elif fault == 'nonbool':
        quality['callee_query_failed'] = 0
    elif fault == 'nonlist':
        quality['caller_unresolved_files'] = ()
    elif fault == 'negative':
        quality['uncertain_callee_mentions_omitted'] = -1
    elif fault == 'nonint':
        quality['uncertain_callee_mentions_omitted'] = False
    elif fault == 'foreignmention':
        quality['uncertain_callee_mentions'] = [1]
    else:
        quality['caller_unresolved_files'] = [False]
    closed, _ = recovery._context_snapshot({'call_graph_quality': quality})
    assert recovery._supported_failed_context(closed) is False


def test_original_failed_graph_quality_foreign_leaf_refuses_without_callbacks():
    callbacks = []
    class Foreign:
        def __eq__(self, other):
            callbacks.append('equality')
            raise AssertionError('foreign replay value')
        def __str__(self):
            callbacks.append('string')
            raise AssertionError('foreign replay value')
    with pytest.raises(ValueError):
        recovery._context_snapshot({'call_graph_quality': {
            'caller_unresolved_files': [Foreign()], 'callee_unresolved_files': [],
            'caller_query_failed': False, 'callee_query_failed': False}})
    assert callbacks == []
