"""UNRUN actual owned ELF/Ghidra/Mock SDK contextual binary controls.

The compiler output is imported, never executed. No producer/receipt/G is mocked.
"""
from contextlib import ExitStack
from copy import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import threading
from time import monotonic
from types import MemberDescriptorType

import pytest
from core.reporting.document import ReportDocument
from core.reporting.renderers import get_renderer
from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import original_callee_continuation as common
from core.audit import original_binary_callee_continuation as binary_callee
from core.audit import ordinary_primary_publication as publication
from core.audit.llm_review import make_review_fn
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.coverage import journal
from core.coverage.ordinary_commit import KEY, descriptor, row_admitted
from core.inventory import save_checklist
from core.inventory.binary_builder import build_binary_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown
from packages.ghidra.binary_pipeline import original_raw_binary_cache


_BINARY_BILLING_CALLBACKS=[]


class _ForeignBillingReceipt:
    def __getitem__(self,key):
        _BINARY_BILLING_CALLBACKS.append('foreign receipt indexing')
        return ()


class _ForeignBillingPins:
    def __iter__(self):
        _BINARY_BILLING_CALLBACKS.append('foreign material iteration')
        return iter(())


def _foreign_binary_dependency(*args,**kwargs):
    _BINARY_BILLING_CALLBACKS.append('foreign billing dependency executed')
    return None


def _foreign_binary_billing(value,outcome,result):
    _BINARY_BILLING_CALLBACKS.append('foreign billing executed')
    return (0.0,0.0)


@pytest.fixture(scope='module')
def contextual_executable(tmp_path_factory):
    assert Path('/usr/local/bin/analyzeHeadless').is_file(), 'actual pinned Ghidra prerequisite required'
    compiler=shutil.which('cc')
    assert compiler is not None, 'actual owned ELF compiler prerequisite required'
    root=tmp_path_factory.mktemp('binary-callee-compiler')
    source=root/'owned.c'
    source.write_text('__attribute__((noinline)) int owned_leaf(int n) { return n+7; }\n'
        '__attribute__((noinline)) int owned_caller(int n) { return owned_leaf(n); }\n'
        '__attribute__((noinline)) int owned_unrelated(int n) { return n*3; }\n'
        'int main(void) { return owned_caller(1)+owned_unrelated(2); }\n')
    target=root/'owned'
    # Only the Linux import-only ELF fixture omits unrelated CRT/libc code.
    # Other platform compiler/linker arguments retain their existing contract.
    command = [compiler, '-O0', '-g']
    if sys.platform == 'linux':
        command.extend(['-nostdlib', '-no-pie', '-Wl,-e,main'])
    command.extend(['-o', str(target), str(source)])
    subprocess.run(command, check=True, capture_output=True, timeout=30)
    data = target.read_bytes()
    if sys.platform == 'linux':
        assert data.startswith(b"\x7fELF"), "native import fixture requires ELF compiler output"
    return data


@pytest.mark.slow
@pytest.mark.parametrize('mode',['healthy','changed-assessment','copied-context','view-after-render','abi-after-render','context-owner-after-render','billing-getter-alias','billing-getter-code','billing-getter-defaults','billing-dependency-caller-alias','billing-dependency-caller-code','billing-dependency-read-alias','billing-dependency-read-code','billing-dependency-fresh-alias','billing-dependency-fresh-code','billing-receipt-copied-row','billing-receipt-copied-billing','billing-receipt-material','billing-receipt-layout','billing-private-container','billing-private-pins','billing-private-cost','billing-private-duration','billing-private-joint-input-row','billing-private-callback-code','billing-private-callback-closure','billing-private-joint-receipt','billing-private-joint-receipt-row','billing-private-nested-pair','round-copy-witness','round-unissued-witness','round-view-after-WAL','round-abi-after-WAL','round-namespace-after-WAL','round-context-slot-after-WAL','round-latest-after-WAL','round-writer-body-return','round-final-map-return','round-protected-after-WAL','healthy-no-deadline','round-written-body-foreign','round-cursor-return-retire','round-clock-calls','round-clock-active','round-clock-unknown','round-clock-busy','round-clock-unit-governor','round-clock-study-governor','round-primary-admission-cleanup-keyboard','round-primary-base-cleanup-budget','round-primary-ordinary-cleanup-budget'])
def test_original_binary_contextual_callee_actual_backend_SDK_ACK(
        sdk_clients,tmp_path,monkeypatch,contextual_executable,caplog,mode):
    target=tmp_path/'owned.bin';target.write_bytes(contextual_executable)
    out=tmp_path/'out'
    backend=Path('/usr/local/bin/analyzeHeadless')
    seen={};receipts=[];names=[];acks=[]
    callbacks=[]
    monkeypatch.setattr(sys.modules[__name__],'_BINARY_BILLING_CALLBACKS',callbacks)
    monkeypatch.setattr(common,'_BINARY_BILLING_CALLBACKS',callbacks,raising=False)
    with original_raw_binary_cache(target,out,backend_path=backend,timeout=600) as (_module,read):
        inventory=build_binary_checklist(read.database,binary_path=target,min_size=1,include_auto_named=True)
        selected=[]
        for entry in inventory['files']:
            items=[{**item,'force_review':True,'pinned':True} for item in entry['items']
                if item['name'] in ('owned_leaf','owned_caller')]
            if items:selected.append({**entry,'items':items})
        assert sorted(item['name'] for entry in selected for item in entry['items'])==['owned_caller','owned_leaf']
        inventory={**inventory,'files':selected}
        save_checklist(out,inventory)
        save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),
            'binary_native_backend_path':str(backend.resolve()),'checkpoint_io_timeout_s':30.})
        monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
        monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
        handle=acquire_run_lock(out,'actual contextual binary callee')
        assert handle is not None and handle.held
        with ExitStack() as lifetime:
            lifetime.callback(handle.release)
            lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))
            bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=30000,usage='known',retries=1)
            body='Actual native callee assessment remains advisory. END-CONTEXTUAL-BINARY'
            class _OwnedWireFailure(BaseException):
                """Surface controlled transport failures outside SDK retry wrapping."""
            wire_failures=[]
            def wire(request):
                receipt=primary._active_primary.get()
                assert receipt is not None, 'controlled wire has no active original primary receipt'
                assert primary.native_primary_input(receipt.context) is receipt, 'controlled wire original primary receipt is not current'
                assert receipt.origin.source_identity is None, 'controlled wire origin unexpectedly has source identity'
                assert receipt.origin.line_start==0, 'controlled wire binary origin has nonzero source line'
                receipts.append(receipt);names.append(receipt.origin.function)
                row,=bundle.client._attempt_reservation_store.pending()
                assert 0<row['reservation_tokens']<=30000 and 0<=row['reservation_usd']<=.12
                if len(receipts)==3:
                    assert receipt.context['binary_callee_assessment_context'] is not None
                    assert receipt.owner.generation>next(r.owner.generation for r in receipts[:2]
                        if r.origin.function=='owned_caller')
                    payload=json.loads(request.content)
                    user='\n'.join(item['content'] for item in payload['messages']
                        if item['role']=='user' and type(item['content']) is str)
                    assert 'owned_leaf' in user and 'not verification' in user.lower()
            def checked_wire(request):
                try:
                    return wire(request)
                except Exception as error:
                    wire_failures.append(error)
                    # Official SDK wrappers turn ordinary handler exceptions into
                    # APIConnectionError. Preserve this genuine fixture failure
                    # and stop its owner without waiting the scan's 600s clock.
                    # This changes no production owner/receipt or response data.
                    raise _OwnedWireFailure('controlled SDK transport invariant failed') from error
            bundle.state['handler']=checked_wire
            def response(value):
                name=names[-1]
                if len(names)<=2:
                    payload={'status':'suspicious' if name=='owned_leaf' else 'clean',
                        'body':'Leaf arithmetic precondition unresolved.' if name=='owned_leaf' else 'Caller assumes checked leaf.',
                        'hypothesis':'unresolved leaf arithmetic bound' if name=='owned_leaf' else '',
                        'reading_list':[]}
                    if name=='owned_caller':payload['relies_on']=[{'callee':'owned_leaf',
                        'file':receipts[-1].origin.file,'line_start':0,'assumption':'leaf validates n'}]
                else:
                    payload={'status':'suspicious' if mode=='changed-assessment' else 'clean',
                        'body':body,'hypothesis':'native caller depends on unresolved leaf bound' if mode=='changed-assessment' else '',
                        'reading_list':[],'caller_context_requests':[]}
                value['choices'][0]['message']['tool_calls'][0]['function']['arguments']=json.dumps(payload)
                return value
            bundle.state['transform']=response
            schema={**SOURCE_ONLY_REVIEW_SCHEMA,'properties':{**SOURCE_ONLY_REVIEW_SCHEMA['properties'],
                'status':{'type':'string','enum':['clean','suspicious','finding']},'hypothesis':{'type':'string'},
                'relies_on':{'type':'array','items':{'type':'object','properties':{
                    'callee':{'type':'string'},'file':{'type':'string'},'line_start':{'type':'integer'},
                    'assumption':{'type':'string'}},'required':['callee','file','line_start','assumption'],
                    'additionalProperties':False}},'caller_context_requests':{'type':'array','items':{'type':'object'}}}}
            reviewer=make_review_fn(bundle.client,schema=schema,
                system_prompt='Inspect supplied decompiled view and advisory assessments; return bounded JSON.',escalate_clean=False)
            config=orch.OrchestratorConfig(target_path=target,out_dir=out,inventory=inventory,
                max_workers=1,review_passes=1,resume=False,batch_sloc_threshold=0,prefilter=False,
                prefilter_skip=False,triage=False,vendored_triage=False,validate=False,immediate_verify=False,
                sweep_validate_findings=False,deepen_suspicious=False,max_refinements=0,clean_check=False,
                adversarial=False,enable_session_context=False,propagate_constraints=False,on_demand_synthesis=False,
                open_discovery=False,joern_overrides={'enabled':False},no_binary_oracle=True,iris=False,
                sage_recall=False,domain_model_import=False,dynamic_validation=False,library_replay=False,
                cross_run_import=False,annotations_read=False,llm_budget_client=bundle.client,max_seconds=600)
            config._knowledge_checkpoint_requirement='required';config._knowledge_checkpoint_policy='bc63-core-v1'
            config.run_deadline_monotonic=monotonic()+600
            if mode=='healthy-no-deadline':
                config.max_seconds=0;config.run_deadline_monotonic=None
            previous=sys.getprofile();previous_thread=threading.getprofile()
            previous_trace=sys.gettrace();previous_thread_trace=threading.gettrace()
            render_code=binary_callee.render_native_bundle.__code__
            controller_code=binary_callee.controller_bundle.__code__
            publish_code=common.publish_original_callee.__code__
            billing_getter_code=publication._original_callee_bound.__code__
            billing_reader_code=common.read_original_binary_callee_billing.__code__
            dependency_codes=(common._caller.__code__,common._read.__code__,common._fresh_accounting.__code__)
            dependency_code_ids=frozenset(map(id,dependency_codes))
            from core.audit import binary_endpoint_registry as round_registry
            from core.audit.knowledge_resume_journal import OriginalJournal
            round_getter_code=round_registry.get_original_endpoint.__code__
            round_writer_code=OriginalJournal._append.__code__
            round_body_code=binary_callee.prepare_original_binary_round_write.__code__
            round_install_code=binary_callee.install_original_binary_round.__code__
            round_stop=KeyboardInterrupt('actual binary round after durable WAL')
            def round_controller(frame):
                for _ in range(40):
                    if frame is None:break
                    if frame.f_code is orch._run_callee_continuations.__code__:return frame
                    frame=frame.f_back
                raise AssertionError('actual original binary controller frame unavailable')
            from core.llm.budget_errors import LLMCallAdmissionRefused,LLMBudgetExceededError
            class _OriginalRoundBaseStop(BaseException):pass
            primary_stop=(LLMCallAdmissionRefused('actual native round admission stop') if mode=='round-primary-admission-cleanup-keyboard'
                else _OriginalRoundBaseStop('actual native round base stop') if mode=='round-primary-base-cleanup-budget'
                else ValueError('actual native round ordinary stop'))
            secondary_stop=(KeyboardInterrupt('actual native cleanup stop') if mode=='round-primary-admission-cleanup-keyboard'
                else LLMBudgetExceededError('actual native cleanup budget'))
            def stop_at_real_WAL(frame,event,value):
                if (mode.startswith('round-primary-') and event=='return' and frame.f_code is round_writer_code
                        and frame.f_locals.get('kind')=='binary_round_reserved' and value is not None):
                    assert len(receipts)==2
                    seen['injected']=True;seen['primary_injected']=True
                    raise primary_stop
                return stop_at_real_WAL
            class _ForeignRoundEquality:
                def __eq__(self,other):
                    callbacks.append('foreign_round_equality');return False
            def runtime_exit_observer(frame,event,value):
                if (event=='exception' and frame.f_code is binary_callee._round_method.__code__
                        and frame.f_locals.get('function') is __import__('core.audit.knowledge_runtime',fromlist=['AuditKnowledgeRuntime']).AuditKnowledgeRuntime.reserve_original_binary_context):
                    seen['runtime_escaped']=value[1]
                return runtime_exit_observer
            # Retain exact code objects while filtering by integer identity:
            # hashing arbitrary CodeType can traverse foreign co_consts. Every
            # frame-specific branch below is represented here. The active
            # billing-reader window deliberately remains unfiltered because
            # its original dependency observer inspects all called frames.
            from core.audit.knowledge_runtime import AuditKnowledgeRuntime
            profile_interest_codes=(render_code,controller_code,publish_code,
                billing_getter_code,billing_reader_code,round_getter_code,
                round_writer_code,round_body_code,round_install_code,
                binary_callee._authority.__code__,binary_callee._round_fields.__code__,
                AuditKnowledgeRuntime.reserve_original_binary_context.__code__,
                *dependency_codes)
            profile_interest_ids=frozenset(id(code) for code in profile_interest_codes)
            def observe(frame,event,value):
                if previous is not None:previous(frame,event,value)
                if (not seen.get('billing_reader_active')
                        and id(frame.f_code) not in profile_interest_ids):
                    return
                if (mode=='healthy' and event=='return' and frame.f_code is render_code
                        and value and not seen.get('public_bundle_currentness_checked')):
                    # Observe the actual original issuer's bundle AFTER its
                    # successful rendering, then exercise the public currentness
                    # method through the real sealed endpoint registry. No
                    # constructor, endpoint, Runtime or issuance is substituted.
                    actual_bundle=frame.f_locals['bundle']
                    actual_context=frame.f_locals['ctx']
                    assert actual_context['binary_callee_assessment_context'] is actual_bundle
                    assert actual_bundle._current_outcomes is None
                    assert actual_bundle._owned_observation is None
                    assert actual_bundle.is_current(actual_context) is True
                    # Equal copied material cannot replace the original context.
                    assert actual_bundle.is_current(dict(actual_context)) is False
                    seen['public_bundle_currentness_checked']=True
                if (mode.startswith('round-primary-') and event=='c_call' and seen.get('primary_injected')
                        and frame.f_code is __import__('core.audit.knowledge_runtime',fromlist=['AuditKnowledgeRuntime']).AuditKnowledgeRuntime.reserve_original_binary_context.__code__
                        and frame.f_locals.get('primary') is primary_stop and not seen.get('secondary_injected')):
                    issued=frame.f_locals.get('issuance')
                    if type(issued) is tuple and type(issued[5]) is list and issued[5]==[('retired',)]:
                        seen['secondary_injected']=True
                        # Raising from profile disables profiling, while this
                        # separate observational trace sees the actual Runtime
                        # escape even if the outer executor consumes budget stops.
                        owner=frame
                        while owner is not None:
                            owner.f_trace=runtime_exit_observer;owner=owner.f_back
                        sys.settrace(runtime_exit_observer)
                        raise secondary_stop
                if frame.f_code is billing_reader_code:
                    if event=='call':seen['billing_reader_active']=True
                    elif event=='return':
                        seen['billing_reader_active']=False
                        if 'private_restore' in seen:
                            table,key,original_row,carrier,original_data,callback,original_code,original_cell,original_context=seen.pop('private_restore')
                            table[key]=original_row
                            carrier.data=original_data
                            callback.__code__=original_code
                            if original_cell is not None:original_cell.cell_contents=original_context
                            if 'private_joint_restore' in seen:
                                receipt_cell,original_receipt,handoff,original_common_row=seen.pop('private_joint_restore')
                                receipt_cell[0]=original_receipt
                                common._ISSUED[id(handoff)]=original_common_row
                        if seen.pop('restore_billing_layout',False):
                            assert callbacks==[] and value is None
                            type.__delattr__(common._Handoff,'__getattribute__')
                            seen['billing_layout_denied']=True
                        if type(value) is tuple and len(value)==2:
                            seen['incurred_fee']=value
                            seen['incurred_result']=frame.f_locals['result']
                if event=='call' and seen.get('billing_reader_active') and id(frame.f_code) in dependency_code_ids:
                    seen.setdefault('unexpected_billing_helpers',[]).append(frame.f_code.co_name)
                if (mode.startswith('round-clock-') and event=='c_return' and value is monotonic
                        and frame.f_code is binary_callee._authority.__code__
                        and frame.f_locals.get('kind')=='round-cycle-cas' and not seen.get('injected')):
                    runtime=frame.f_locals['runtime'];key=frame.f_locals['key']
                    assert len(receipts)==2 and seen.get('actual_round_rows')
                    original=(runtime._calls,runtime._active,set(runtime._unknown_calls),dict(runtime._busy),config.unit_model_call_limit,config.study_job_call_limit)
                    if mode=='round-clock-calls':runtime._calls=dict(runtime._calls)
                    elif mode=='round-clock-active':runtime._active=dict(runtime._active)
                    elif mode=='round-clock-unknown':runtime._unknown_calls.add(key)
                    elif mode=='round-clock-busy':runtime._busy[key]=1
                    elif mode=='round-clock-unit-governor':config.unit_model_call_limit+=1
                    else:config.study_job_call_limit=1 if config.study_job_call_limit is None else config.study_job_call_limit+1
                    seen['clock_restore']=(runtime,original);seen['injected']=True
                if (event=='return' and frame.f_code is binary_callee._authority.__code__
                        and frame.f_locals.get('kind')=='round-cycle-cas' and 'clock_restore' in seen):
                    assert value is None, 'real changed final Runtime custody must deny before packet CAS'
                    runtime,original=seen.pop('clock_restore')
                    runtime._calls,runtime._active=original[:2]
                    runtime._unknown_calls.clear();runtime._unknown_calls.update(original[2])
                    runtime._busy.clear();runtime._busy.update(original[3])
                    config.unit_model_call_limit,config.study_job_call_limit=original[4:]
                if (mode=='round-cursor-return-retire' and event=='return'
                        and frame.f_code is binary_callee._round_fields.__code__ and not seen.get('injected')):
                    parent=frame.f_back
                    if (parent is not None and parent.f_code is binary_callee._authority.__code__
                            and parent.f_locals.get('kind')=='round-written'
                            and frame.f_locals.get('value') is parent.f_locals.get('receipt')):
                        assert len(receipts)==2
                        parent.f_locals['issuance'][5][0]=('retired',);seen['injected']=True
                if event!='return':return
                if frame.f_code is round_writer_code and frame.f_locals.get('kind')=='binary_round_reserved' and value is not None:
                    seen.setdefault('actual_round_rows',[]).append((dict(frame.f_locals['body']),dict(frame.f_locals['self'].identity)))
                if mode.startswith('round-') and not seen.get('injected'):
                    if (mode in ('round-copy-witness','round-unissued-witness') and frame.f_code is round_getter_code
                            and frame.f_locals.get('module_name')=='core.audit.original_binary_callee_continuation'
                            and frame.f_locals.get('name')=='call_original_binary_runtime'):
                        original=round_controller(frame)
                        issued=original.f_locals['binary_round_issuance']
                        arguments=original.f_locals['_binary_call_args']
                        assert len(receipts)==2 and arguments[2] is issued and type(issued) is tuple
                        copied=tuple(list(issued)) if mode=='round-copy-witness' else (object(),*issued[1:])
                        assert copied is not issued
                        original.f_locals['_binary_call_args']=(arguments[0],arguments[1],copied,arguments[3])
                        assert original.f_locals['binary_round_issuance'] is issued
                        seen['injected']=True
                    elif (mode=='round-writer-body-return' and frame.f_code is round_body_code
                            and type(value) is tuple and len(value)==11):
                        assert len(receipts)==2
                        value[1]['packet_id']='0'*32
                        seen['injected']=True
                    elif (mode=='round-final-map-return' and frame.f_code is round_install_code
                            and type(value) is tuple and len(value)==7):
                        original=round_controller(frame);runtime=original.f_locals['runtime']
                        assert len(receipts)==2
                        runtime._active=dict(runtime._active)
                        seen['injected']=True
                    elif (frame.f_code is round_writer_code and frame.f_locals.get('kind')=='binary_round_reserved'
                            and value is not None):
                        original=round_controller(frame);issued=original.f_locals['binary_round_issuance']
                        runtime=original.f_locals['runtime'];ctx=original.f_locals['ctx']
                        assert len(receipts)==2 and type(issued) is tuple
                        seen['round_declaration']=dict(frame.f_locals['body'])
                        seen['round_floor']=dict(frame.f_locals['self'].state.floor(issued[3][0]))
                        if mode=='round-written-body-foreign':frame.f_locals['body']['packet_id']=_ForeignRoundEquality()
                        elif mode=='round-view-after-WAL':ctx['source']=str(ctx['source'])+'\n/* actual changed binary view */'
                        elif mode=='round-abi-after-WAL':
                            ctx['integer_abi_context']=dict(ctx['integer_abi_context']);ctx['integer_abi_context']['int_bits']=17
                        elif mode=='round-namespace-after-WAL':runtime._foundation_namespace='0'*32
                        elif mode=='round-context-slot-after-WAL':
                            key=(issued[3][0],issued[3][7][1]);runtime._context_deltas[key]=dict(runtime._context_deltas[key])
                        elif mode=='round-latest-after-WAL':
                            cycle=issued[1][5]();cycle._external_latest=dict(cycle._external_latest)
                        elif mode=='round-protected-after-WAL':
                            seen['injected']=True
                            raise round_stop
                        else:return
                        seen['injected']=True
                if (mode.startswith('billing-private-') and frame.f_code is billing_getter_code
                        and frame.f_locals.get('name')=='read_original_binary_callee_billing'
                        and not seen.get('injected')):
                    variables=dict(zip(binary_callee._authority.__code__.co_freevars,
                        (cell.cell_contents for cell in binary_callee._authority.__closure__)))
                    table=variables['inputs'];carrier=common._ADMISSION.get();key=id(carrier)
                    original_row=table[key];receipt=original_row[2]
                    assert type(original_row) is tuple and len(original_row)==3
                    callback=original_row[0].__callback__;original_code=callback.__code__
                    original_cell=None;original_context=None
                    original_data=carrier.data
                    handoff=frame.f_back.f_locals['callee_handoff']
                    fields=common._ISSUED[id(handoff)][1]
                    bill=fields[common._LAYOUT[1].index('billing')]
                    material=fields[common._LAYOUT[1].index('material')]
                    duration=next(pin for name,pin in material[4] if name=='duration_s')
                    seen['original_private_fee']=(bill[1],0 if duration[0] is type(None) else duration[1])
                    if mode=='billing-private-callback-code':
                        callback.__code__=original_code.replace(co_name='changed_original_input_weak_callback')
                    elif mode=='billing-private-callback-closure':
                        names=callback.__code__.co_freevars
                        original_cell=callback.__closure__[names.index('original_context')]
                        original_context=original_cell.cell_contents
                        original_cell.cell_contents=tuple(list(original_context))
                    elif type(receipt) is dict:
                        # This makes the pre-correction V3 underbooking/foreign
                        # invocation concrete instead of passing on an ABI error.
                        if mode=='billing-private-container':
                            table[key]=(original_row[0],original_row[1],_ForeignBillingReceipt())
                        elif mode=='billing-private-pins':receipt['material_pins']=_ForeignBillingPins()
                        elif mode=='billing-private-cost':receipt['cost']=0.0
                        elif mode=='billing-private-duration':receipt['duration']=0.0 if seen['original_private_fee'][1] else 1.0
                        else:
                            carrier.data=dict(original_data)
                            table[key]=(original_row[0],tuple(list(original_row[1])),dict(receipt,cost=0.0))
                    else:
                        assert type(receipt) is tuple and len(receipt)==13
                        replacement=list(receipt)
                        if mode=='billing-private-container':replacement=_ForeignBillingReceipt()
                        elif mode=='billing-private-pins':replacement[12]=_ForeignBillingPins()
                        elif mode=='billing-private-cost':
                            changed=list(replacement[10]);changed[1]=0.0;replacement[10]=tuple(changed)
                        elif mode=='billing-private-duration':
                            replacement[12]=tuple((name,(float,0.0 if seen['original_private_fee'][1] else 1.0))
                                if name=='duration_s' else (name,pin) for name,pin in replacement[12])
                        elif mode=='billing-private-joint-input-row':carrier.data=dict(original_data)
                        elif mode=='billing-private-nested-pair':
                            pins=list(replacement[12]);found=False
                            for index,(name,pin) in enumerate(pins):
                                if pin[0] is dict and pin[1]:
                                    child=list(pin[1]);child[0]=_ForeignBillingPins()
                                    pins[index]=(name,(dict,tuple(child)));found=True;break
                            assert found, 'actual native material must exercise nested dict pair shape'
                            replacement[12]=tuple(pins)
                        if mode.startswith('billing-private-joint-receipt'):
                            names=callback.__code__.co_freevars
                            context=callback.__closure__[names.index('original_context')].cell_contents
                            receipt_cell=context[2]
                            assert receipt_cell[0] is receipt
                            original_common_row=common._ISSUED[id(handoff)]
                            if mode=='billing-private-joint-receipt-row':
                                copied_row=(original_common_row[0],tuple(list(original_common_row[1])))
                                assert copied_row is not original_common_row
                                common._ISSUED[id(handoff)]=copied_row
                                replacement[8]=id(copied_row)
                            replacement=tuple(replacement)
                            assert replacement is not receipt
                            receipt_cell[0]=replacement
                            seen['private_joint_restore']=(receipt_cell,receipt,handoff,original_common_row)
                            # The new main-local pin must still be the actual
                            # original return despite both mutable mirrors.
                            assert frame.f_back.f_locals['original_native_return_pin'] is receipt
                        if type(replacement) is list:replacement=tuple(replacement)
                        table[key]=(original_row[0],tuple(list(original_row[1])) if mode.endswith('joint-input-row') else original_row[1],replacement)
                    seen['private_restore']=(table,key,original_row,carrier,original_data,callback,original_code,original_cell,original_context)
                    seen['injected']=True
                if (mode.startswith('billing-receipt-') and frame.f_code is billing_getter_code
                        and frame.f_locals.get('name')=='read_original_binary_callee_billing'
                        and not seen.get('injected')):
                    main=frame.f_back
                    handoff=main.f_locals['callee_handoff']
                    original=common._ISSUED[id(handoff)]
                    if mode=='billing-receipt-copied-row':
                        replacement=tuple(list(original))
                        assert replacement is not original
                        common._ISSUED[id(handoff)]=replacement
                    elif mode=='billing-receipt-copied-billing':
                        index=common._LAYOUT[1].index('billing')
                        billed=original[1][index];copied=tuple(list(billed))
                        assert copied==billed and copied is not billed
                        MemberDescriptorType.__set__(common._LAYOUT[4][index],handoff,copied)
                        fields=list(original[1]);fields[index]=copied
                        common._ISSUED[id(handoff)]=(original[0],tuple(fields))
                    elif mode=='billing-receipt-material':
                        main.f_locals['outcome'].body+=' changed after original fee capture'
                    else:
                        assert '__getattribute__' not in type.__getattribute__(common._Handoff,'__dict__')
                        type.__setattr__(common._Handoff,'__getattribute__',_foreign_binary_dependency)
                        seen['restore_billing_layout']=True
                    seen['injected']=True
                if (mode.startswith('billing-dependency-') and frame.f_code is billing_getter_code
                        and frame.f_locals.get('name')=='read_original_binary_callee_billing'
                        and not seen.get('injected')):
                    assert type(value) is tuple and len(value)==8
                    target={'caller':'_caller','read':'_read','fresh':'_fresh_accounting'}[mode.split('-')[2]]
                    function=getattr(common,target)
                    if mode.endswith('-alias'):monkeypatch.setattr(common,target,_foreign_binary_dependency)
                    else:monkeypatch.setattr(function,'__code__',_foreign_binary_dependency.__code__)
                    seen['injected']=True
                if (mode.startswith('billing-getter-') and frame.f_code is billing_getter_code
                        and frame.f_locals.get('name')=='read_original_binary_callee_billing'
                        and not seen.get('injected')):
                    assert type(value) is tuple and len(value)==8
                    function=value[2]
                    if mode=='billing-getter-alias':
                        monkeypatch.setattr(common,'read_original_binary_callee_billing',_foreign_binary_billing)
                    elif mode=='billing-getter-code':
                        monkeypatch.setattr(function,'__code__',_foreign_binary_billing.__code__)
                    else:monkeypatch.setattr(function,'__defaults__',(None,))
                    seen['injected']=True
                if frame.f_code is publish_code and value=='published':
                    outcome=frame.f_locals['candidate']
                    ack=frame.f_locals['acknowledgement'];gap=frame.f_locals['gap']
                    acks.append((outcome,publication.original_live_acknowledged(outcome,ack,gap),ack,gap))
                    fields=common._ISSUED[id(frame.f_locals['value'])][1]
                    seen['published_round_nonce']=fields[common._LAYOUT[1].index('reservation')].packet.pass_id
                if mode=='copied-context' and frame.f_code is controller_code and value is not None and not seen.get('injected'):
                    ctx=frame.f_locals['ctx'];original=ctx['binary_callee_assessment_context']
                    ctx['binary_callee_assessment_context']=copy(original)
                    assert ctx['binary_callee_assessment_context'] is not original
                    seen['injected']=True
                if (mode in ('view-after-render','abi-after-render','context-owner-after-render')
                        and frame.f_code is render_code and value and not seen.get('injected')):
                    receipt=primary._active_primary.get()
                    if receipt is None or receipt.origin.function!='owned_caller':return
                    ctx=frame.f_locals['ctx']
                    if mode=='view-after-render':ctx['source']=str(ctx['source'])+'\n/* changed actual delivered view */'
                    elif mode=='abi-after-render':
                        ctx['integer_abi_context']=dict(ctx['integer_abi_context'])
                        ctx['integer_abi_context']['int_bits']=17
                    else:ctx['binary_callee_assessment_context']=copy(ctx['binary_callee_assessment_context'])
                    seen['injected']=True
            monitoring_observer=None
            try:
                if mode=='healthy':
                    from core.audit.tests._healthy_binary_frame_observer import HealthyBinaryFrameObserver
                    from core.audit.tests._targeted_frame_observer import AllThreadMonitoringUnavailable
                    # Healthy has no c_call/c_return injection or line trace.
                    # Observe the actual selected frame call/return events;
                    # keep ALL called Python frames during active billing reads.
                    targets=[(code,{'call','return'}) for code in profile_interest_codes]
                    try:
                        monitoring_observer=HealthyBinaryFrameObserver(
                            observe,targets,billing_reader_code).start()
                    except AllThreadMonitoringUnavailable:
                        monitoring_observer=None
                if monitoring_observer is None:
                    sys.setprofile(observe);threading.setprofile(observe)
                if mode.startswith('round-primary-'):
                    sys.settrace(stop_at_real_WAL);threading.settrace(stop_at_real_WAL)
                with isolated_audit_shutdown(orch):
                    try:result=orch.run_orchestrator(config,reviewer)
                    except (LLMCallAdmissionRefused,_OriginalRoundBaseStop,KeyboardInterrupt,LLMBudgetExceededError) as failure:
                        if not mode.startswith('round-primary-'):
                            if failure is not round_stop:raise
                            assert mode=='round-protected-after-WAL' and seen.get('injected') and len(receipts)==2
                        else:
                            expected=secondary_stop if mode=='round-primary-ordinary-cleanup-budget' else primary_stop
                            assert failure is expected and seen.get('primary_injected') and seen.get('secondary_injected')
                            assert len(receipts)==2
                        seen['refusal']=True;result=None
                    except primary.SourceFoundationUnavailable as failure:
                        assert mode.startswith('round-') or mode in ('view-after-render','abi-after-render','context-owner-after-render') or mode.startswith(('billing-getter-','billing-dependency-','billing-receipt-','billing-private-'))
                        assert seen.get('injected') and len(receipts)==(3 if mode.startswith(('billing-getter-','billing-dependency-','billing-receipt-','billing-private-')) else 2)
                        assert str(failure)=='original_ordinary_G_completion_or_publication_unavailable'
                        seen['refusal']=True;result=None
                    except ValueError as failure:
                        if mode.startswith('round-'):
                            assert seen.get('injected') and len(receipts)==2
                            allowed={'original_binary_round_unissued_or_copied','original_binary_round_runtime_changed',
                                'original_binary_round_selected_tables_changed','original_binary_round_changed_after_install_return',
                                'original_binary_round_writer_declaration_changed','original_binary_round_changed_before_WAL',
                                'original_binary_round_written_body_shape','original_binary_round_written_relation'}
                            assert type(failure) is ValueError and str(failure) in allowed
                            trace=failure.__traceback__
                            while trace.tb_next is not None:trace=trace.tb_next
                            from core.audit.knowledge_runtime import AuditKnowledgeRuntime
                            assert trace.tb_frame.f_code in (binary_callee._authority.__code__,round_body_code,
                                __import__('core.audit.knowledge_resume_runtime_hooks',fromlist=['reserve_original_binary_round']).reserve_original_binary_round.__code__,
                                AuditKnowledgeRuntime.reserve_original_binary_context.__code__)
                            seen['refusal']=True;result=None
                        else:
                            assert mode.startswith(('billing-getter-','billing-dependency-','billing-receipt-','billing-private-')) and seen.get('injected') and len(receipts)==3
                            if mode.startswith('billing-dependency-'):
                                assert seen.get('incurred_fee') is not None
                                assert str(failure)=='original_callee_endpoint_changed'
                            elif mode.startswith('billing-private-'):
                                expected=('original_binary_callee_incurred_original_lookup_changed' if mode.endswith('joint-input-row')
                                    else 'original_binary_callee_incurred_original_pin_changed' if 'callback-' in mode
                                    else 'original_binary_callee_incurred_original_receipt_changed')
                                assert str(failure)==expected
                            elif mode.startswith('billing-receipt-'):
                                expected=('original_binary_callee_incurred_layout_changed' if mode.endswith('-layout')
                                    else 'original_binary_callee_incurred_material_changed' if mode.endswith('-material')
                                    else 'original_binary_callee_incurred_receipt_changed')
                                assert str(failure)==expected
                            else:
                                # The booking site's billing-specific refusal is contained
                                # per-unit (logged, reservation failed); the run-level
                                # refusal comes from the next custody checkpoint's
                                # full-policy lookup.
                                assert str(failure)=='original_callee_endpoint_changed'
                                contained=[record for record in caplog.records
                                    if 'callee continuation failed' in record.getMessage()
                                    and record.exc_info is not None and type(record.exc_info[1]) is ValueError
                                    and str(record.exc_info[1])=='original_binary_callee_billing_endpoint_changed']
                                assert contained
                            seen['refusal']=True;result=None
            finally:
                try:
                    if monitoring_observer is not None:monitoring_observer.close()
                finally:
                    sys.setprofile(previous);threading.setprofile(previous_thread)
                    sys.settrace(previous_trace);threading.settrace(previous_thread_trace)
    if wire_failures:
        raise wire_failures[0]
    assert sorted(names[:2])==['owned_caller','owned_leaf']
    if mode=='healthy':
        assert seen.get('public_bundle_currentness_checked') is True
    if mode=='healthy-no-deadline':
        assert config.max_seconds==0 and config.run_deadline_monotonic is None
    assert bundle.client.config.max_calls_per_scan==8 and bundle.client.config.max_tokens_per_scan==30000
    assert bundle.client.config.max_cost_per_scan==.12 and bundle.client.config.primary_model.max_tokens==16
    assert not bundle.client._attempt_reservation_store.pending()
    paid=bundle.client._attempt_reservation_store.reported()
    assert len(paid)==len(receipts) and bundle.client.reported_spend_usd>0
    # Stored attempt_id is the primary-owner association; the signed invoices
    # carry client-minted accounting attempt ids — one unique invoice per
    # dispatch, joined to owners through the archive's reported_attempt_ids.
    assert len({row['attempt_id'] for row in paid})==len(paid)
    assert all(receipt.runtime._closed for receipt in receipts)
    rows=journal.require_complete_entries(out)
    admitted=[row for row in rows if KEY in (row.review_claims or {}) and row_admitted(row,out_dir=out)]
    continuations=[row for row in admitted if descriptor(row)['disposition']=='actual-original-binary-callee-continuation']
    if mode in ('healthy','healthy-no-deadline','changed-assessment'):
        assert names[2:]==['owned_caller'] and len(receipts)==3
        assert len(admitted)==3 and len(continuations)==1
        assert len(acks)==1 and acks[0][1] is True
        assert len({id(receipt.unit_lease) for receipt in receipts})==3
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
        selected=next(item for item in result.outcomes if item.function=='owned_caller')
        assert selected.body==body and selected.status==('suspicious' if mode=='changed-assessment' else 'clean')
        assert selected.review_input_scope is None
        assert selected.binary_publication_scope.context_digest is not None
        assert continuations[0].source_hash.startswith('bin:ctxinputs1:') and ':inputs3:' in continuations[0].source_hash
        assert not publication.original_live_acknowledged(selected,acks[0][2],acks[0][3])
        from core.audit.original_binary_archive import load_original_binary_archives
        records,omitted=load_original_binary_archives(out)
        assert omitted==0 and len(records)==3
        assert sorted(record['attempt_id'] for record in records)==sorted(
            receipt.owner.attempt_id for receipt in receipts)
        assert {invoice for record in records for invoice in record['reported_attempt_ids']}=={
            row['attempt_id'] for row in paid}
        fresh=[record for record in records if record['attempt_id']==receipts[2].owner.attempt_id]
        assert len(fresh)==1 and fresh[0]['body']==body
        assert fresh[0]['authoritative'] is False and fresh[0]['native_sdk_attested'] is False
        assert fresh[0]['binary_initial_inputs']['delivered_binary_context'] is not None
        assert fresh[0]['source_inputs'] is None
        from core.audit.assessment_record import load_assessment_records,assessment_record_blocks
        report=load_assessment_records(out)
        assert any(record.get('body')==body for record in report['records'])
        blocks=assessment_record_blocks({'returned_reviewer_assessments':report})
        assert blocks and body in get_renderer('markdown').render(
            ReportDocument('Returned assessments', 'audit', 'archive', blocks=blocks)
        ).content.decode().replace('\n', '')
        assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        from core.audit.knowledge_resume_journal import replay,_key
        observed=seen['actual_round_rows']
        assert len(observed)==1
        declaration,identity=observed[0]
        nonce=declaration['packet_id']
        assert nonce==seen['published_round_nonce']
        recovered=replay(out,identity,deadline_monotonic=monotonic()+30)
        assert not recovered.issues
        assert recovered.state.items['b:'+nonce]==declaration
        assert recovered.state.items[_key('q',[declaration['unit'],declaration['round']])]==declaration
        floor=recovered.state.floor(declaration['unit'])
        assert floor['calls']>=declaration['calls'] and floor['rounds']>=declaration['round'] and floor['unknown'] is False
    elif mode.startswith('round-'):
        assert seen.get('injected') and len(receipts)==2 and callbacks==[]
        assert not continuations and not acks and len(admitted)==2
        assert len(paid)==2 and not bundle.client._attempt_reservation_store.pending()
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
        if 'round_declaration' in seen:
            declaration=seen['round_declaration'];floor=seen['round_floor']
            assert declaration['role']=='original_binary_callee_round_v1' and declaration['required_calls']==1
            assert floor['rounds']==declaration['round'] and floor['calls']==declaration['calls'] and floor['unknown'] is False
        if mode.startswith('round-primary-'):
            expected=secondary_stop if mode=='round-primary-ordinary-cleanup-budget' else primary_stop
            assert seen.get('runtime_escaped') is expected
            assert seen.get('primary_injected') and seen.get('secondary_injected')
            import traceback
            traceback.clear_frames(primary_stop.__traceback__)
            traceback.clear_frames(secondary_stop.__traceback__)
        if mode=='round-protected-after-WAL':
            assert seen.get('refusal') and round_stop.__traceback__ is not None
            frames=[];tb=round_stop.__traceback__
            while tb is not None:frames.append(tb.tb_frame.f_code);tb=tb.tb_next
            assert observe.__code__ in frames and round_writer_code in frames
            import traceback
            traceback.clear_frames(round_stop.__traceback__)

    elif mode.startswith('billing-private-'):
        assert seen.get('injected') and len(receipts)==3 and callbacks==[]
        assert seen.get('refusal') is True and not continuations and not acks and len(admitted)==2
        assert not seen.get('unexpected_billing_helpers')
        expected=seen['original_private_fee']
        assert expected[0]>0 and expected[1]>=0
        # Refusal grants no malformed fee result. Any returned value would have
        # to match the original immutable known invoice/duration exactly.
        assert seen.get('incurred_fee') is None or seen['incurred_fee']==expected
        assert len(paid)==3 and not bundle.client._attempt_reservation_store.pending()
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)

    elif mode.startswith('billing-receipt-'):
        assert seen.get('injected') and len(receipts)==3 and callbacks==[]
        assert not continuations and not acks and len(admitted)==2
        assert not seen.get('unexpected_billing_helpers')
        if mode.endswith('-layout'):assert seen.get('billing_layout_denied')
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
    elif mode.startswith('billing-dependency-'):
        assert seen.get('injected') and len(receipts)==3 and callbacks==[]
        assert seen.get('incurred_fee') is not None and seen['incurred_fee'][0]>0
        assert not seen.get('unexpected_billing_helpers')
        assert seen['incurred_result'].total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        assert not continuations and not acks and len(admitted)==2
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
    elif mode.startswith('billing-getter-'):
        assert seen.get('injected') and len(receipts)==3 and callbacks==[]
        assert not continuations and not acks and len(admitted)==2
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
    else:
        assert seen.get('injected') and len(receipts)==2 and not continuations and not acks
        assert len(admitted)==2


@pytest.mark.slow
def test_original_source_callee_never_looks_up_binary_billing(sdk_clients,tmp_path,monkeypatch):
    # Run all original healthy source callee/scalar assertions and genuine four
    # SDK requests unchanged; only observe whether the binary endpoint is asked.
    from core.audit.tests.test_original_source_callee_followup import (
        test_original_source_callee_ACK_then_fresh_scalar_caller_actual_outer_run as original_source_case,
        _start_callee_frame_observer)
    calls=[]
    previous=sys.getprofile();previous_thread=threading.getprofile()
    getter_code=publication._original_callee_bound.__code__
    def observe(frame,event,value):
        if previous is not None:previous(frame,event,value)
        if (event=='call' and frame.f_code is getter_code
                and frame.f_locals.get('name')=='read_original_binary_callee_billing'):
            calls.append(frame.f_locals['name'])
    # This negative observes the exact retained original getter, not an open
    # namespace/name family of arbitrary future binary billing functions.
    # With no prior profiler, use all-thread local events so the delegated
    # source case can keep its own maintained targeted observer as well.
    targeted = _start_callee_frame_observer(
        observe, [(getter_code, {'call'})], previous, previous_thread)
    try:
        original_source_case(sdk_clients,tmp_path,monkeypatch,None)
    finally:
        if targeted is None:
            sys.setprofile(previous);threading.setprofile(previous_thread)
        else:
            targeted.close()
    assert calls==[]


def _observation_custody():
    # Mirror of the custody tuple assembled in _definition(): the primitive C
    # accessors plus empty layout/policy tables — a nested-tuple graph only
    # exercises the primitive and sequence branches the node budget meters.
    import weakref
    from types import FunctionType, GetSetDescriptorType
    return (type,MemberDescriptorType,GetSetDescriptorType,weakref.ref,
        FunctionType,object(),(),((),None,None))


def test_original_binary_round_observation_budget_accepts_state_inflated_graph():
    # Two-direction pin for the 262144-node observation budget. Accept
    # direction: a 48621-node graph — well past the prior 32768 budget that
    # refused genuine state-inflated rounds under battery load — must observe
    # cleanly, one observation per visited node.
    graph=tuple(tuple(range(220)) for _ in range(220))
    observation=binary_callee._round_observation([(graph,0)],_observation_custody())
    assert observation[0]==('sequence',tuple,id(graph),220)
    assert len(observation)==1+220+220*220


def test_original_binary_round_observation_budget_refuses_runaway_graph():
    # Refuse direction: a runaway graph past the budget (270921 nodes) must
    # still hit the runaway guard, so the budget raise did not unbound the walk.
    graph=tuple(tuple(range(520)) for _ in range(520))
    with pytest.raises(ValueError,match='^original_binary_round_view_budget$'):
        binary_callee._round_observation([(graph,0)],_observation_custody())


def test_original_binary_round_dictionary_shared_tuple_key_dag_validates_once():
    # A shared-tuple DAG key doubles the unmetered pre-pass per nesting level
    # (depth 22 already measures 16777215 pops); the id-seen dedup validates
    # each distinct tuple once, so a depth-60 DAG (2**60 pops undeduplicated)
    # observes cleanly and the outer walk's own backref dedup pins it.
    key=('k','k')
    for _ in range(60):key=(key,key)
    table={key:1}
    observation=binary_callee._round_observation([(table,0)],_observation_custody())
    assert observation[0]==('dict',id(table),1)
    assert len(observation)==125


def test_original_binary_round_dictionary_key_depth_refuses_runaway_nesting():
    # The key pre-pass carries the outer walk's depth cap (96): a 97-deep
    # single-member chain refuses in key validation, not later (or never)
    # in the outer node walk.
    chain='k'
    for _ in range(97):chain=(chain,)
    with pytest.raises(ValueError,match='^original_binary_round_dictionary_key_budget$'):
        binary_callee._round_observation([({chain:1},0)],_observation_custody())


def test_original_binary_round_dictionary_key_budget_accepts_context_delta_tables():
    # Accept direction for the 589824-pop key budget: a genuine wide
    # context-delta table — ((file,function,index),context_id) keys — costs
    # six pops per key and must validate and observe cleanly.
    table={(('unit.py','caller',index),index):index for index in range(8192)}
    observation=binary_callee._round_observation([(table,0)],_observation_custody())
    assert observation[0]==('dict',id(table),8192)
    assert sum(1 for entry in observation if entry[0]=='dict')==1


def test_original_binary_round_dictionary_key_budget_refuses_runaway_width():
    # Refuse direction: 8100 distinct two-level 8x8 tuple keys cost 73 pops
    # each (591300 total), past the one-pop-per-key-plus-eight-per-expansion
    # ceiling a full-width flat tuple-keyed table can genuinely reach — the
    # pre-pass refuses before the outer walk resumes accounting.
    counter=iter(range(10**9))
    table={tuple(tuple(next(counter) for _ in range(8)) for _ in range(8)):1
        for _ in range(8100)}
    with pytest.raises(ValueError,match='^original_binary_round_dictionary_key_budget$'):
        binary_callee._round_observation([(table,0)],_observation_custody())


def test_original_binary_round_dictionary_key_type_verdict_unchanged():
    # The meters split the budget refusal from the type verdict: a foreign
    # key type still refuses with the original key error.
    with pytest.raises(ValueError,match='^original_binary_round_dictionary_key$'):
        binary_callee._round_observation([({1.5:1},0)],_observation_custody())
