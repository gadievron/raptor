"""Genuine original SDK/issuance controls, never fabricated reservation rows."""
import sys
import threading
import pytest
from core.audit import ordinary_primary_publication as g
from core.audit import original_caller_panel_continuation as caller
from core.audit.knowledge_runtime import AuditKnowledgeRuntime
from core.audit.tests.test_original_caller_generator_driver_ci import chain, exercise
from core.audit.tests.test_original_caller_generator_driver_ci import test_actual_original_driver_custody_and_cleanup as driver_case
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

@pytest.mark.slow
def test_original_family_alias_reaches_original_gate_after_raw_release(tmp_path,monkeypatch,sdk_clients):
    driver_case(tmp_path,monkeypatch,sdk_clients,'family')

@pytest.mark.slow
@pytest.mark.parametrize('poison',['copied-binding','stale-pair','foreign-key'])
def test_actual_release_poison_refuses_without_removing_original_pair(tmp_path,monkeypatch,sdk_clients,poison):
    state={}
    def inject(frame,event,arg,seen):
        if event!='call' or frame.f_code is not AuditKnowledgeRuntime._release.__code__ or state:return
        runtime,reservation=frame.f_locals['self'],frame.f_locals['reservation']
        binding=g._CALLER_PANEL_CLOSE_BINDING
        scheduled,pins=binding[11][0][1][:2];identity=id(reservation)
        with caller._LOCK:
            if identity not in pins:return
            row=pins[identity]
            assert scheduled[identity] is row and row[0]() is runtime and row[2]() is reservation
            state['injected']=True
            before=(dict(scheduled),dict(pins));foreign=[]
            class Key:
                def __hash__(self):foreign.append('hash');return 991
                def __eq__(self,other):foreign.append('eq');raise AssertionError('foreign equality')
            key=Key()
            try:
                if poison=='copied-binding':g._CALLER_PANEL_CLOSE_BINDING=tuple(list(binding))
                elif poison=='stale-pair':scheduled[identity]=tuple(list(row))
                else:scheduled[key]=row;foreign.clear()
                with pytest.raises(ValueError) as caught:AuditKnowledgeRuntime._release(runtime,reservation)
                expected={'copied-binding':'original_caller_release_close_issuance_changed',
                    'stale-pair':'original_caller_reservation_cleanup_pair_changed',
                    'foreign-key':'original_caller_reservation_cleanup_keys'}[poison]
                assert type(caught.value) is ValueError and caught.value.args==(expected,)
                assert not foreign and pins[identity] is row
            finally:
                g._CALLER_PANEL_CLOSE_BINDING=binding
                dict.clear(scheduled);dict.update(scheduled,before[0])
                dict.clear(pins);dict.update(pins,before[1])
            assert scheduled[identity] is pins[identity] is row
    with chain(monkeypatch,inject):exercise(tmp_path,monkeypatch,sdk_clients,None)
    assert state=={'injected':True}

@pytest.mark.slow
@pytest.mark.parametrize('fault',['protected-stop','retained-writer-poison-stop'])
def test_actual_primary_cleanup_oracles(tmp_path,monkeypatch,sdk_clients,fault):
    exercise(tmp_path,monkeypatch,sdk_clients,fault)

def _bounded_sdk_return_metadata(frame,ordinal):
    # DATA only, after the unchanged original method finally. No error text,
    # args, request, schema, response, billing or guard call is observed.
    from types import TracebackType,FrameType,CodeType
    try:
        namespace=frame.f_locals
        last=namespace.get('last_error')
        hold=namespace.get('prepared_hold')
        hold_valid=type(hold)is dict and all(type(k)is str for k in dict.keys(hold))
        outer=dict.get(hold,'outer_error')if hold_valid else None
        if not isinstance(last,BaseException) and not isinstance(outer,BaseException):return None
        prepared=namespace.get('prepared_mode')
        prepared=prepared if type(prepared)is bool else 'unavailable'
        cause_get=BaseException.__dict__['__cause__'].__get__
        context_get=BaseException.__dict__['__context__'].__get__
        traceback_get=BaseException.__dict__['__traceback__'].__get__
        def error_rows(error):
            if not isinstance(error,BaseException):return ('missing',)
            pending=[(error,None,None)];seen=[];rows=[]
            while pending and len(rows)<4:
                current,parent,edge=pending.pop(0)
                if any(current is old for old in seen):
                    rows.append(('cycle',parent,edge));continue
                seen.append(current)
                kind=type.__getattribute__(type(current),'__name__')
                kind=kind if type(kind)is str and len(kind)<=128 else 'unavailable'
                trace=traceback_get(current,BaseException);frames=[];steps=0
                while type(trace)is TracebackType and steps<64:
                    source=trace.tb_frame;code=source.f_code
                    if type(source)is not FrameType or type(code)is not CodeType:break
                    file=code.co_filename;function=code.co_name;line=trace.tb_lineno
                    if (type(file)is str and len(file)<=4096 and type(function)is str
                            and len(function)<=128 and type(line)is int and 0<line<100000):
                        frames.append((file.rsplit('/',1)[-1],function,line))
                        frames=frames[-4:]
                    trace=trace.tb_next;steps+=1
                index=len(rows);rows.append((kind,parent,edge,tuple(frames),trace is not None))
                cause=cause_get(current,BaseException);context=context_get(current,BaseException)
                if isinstance(cause,BaseException):pending.append((cause,index,'cause'))
                if isinstance(context,BaseException) and context is not cause:pending.append((context,index,'context'))
            return (tuple(rows),bool(pending))
        return ('OWNED_STRUCTURED_RETURN_CAUSES',ordinal,prepared,hold_valid,
                last is outer,error_rows(last),error_rows(outer))
    except Exception:
        return ('unavailable_sdk_return_metadata',ordinal)

def _bounded_primary_refusal_return(frame,event,arg,profiles,rows):
    # DATA only: observe existing RETURN values, never call a source guard.
    from types import FrameType
    try:
        if event!='return' or (arg is not False and arg is not None):return
        if type(frame)is not FrameType:return
        if type(rows)is not list or len(rows)>=32:return
        if type(profiles)is not tuple or not 1<=len(profiles)<=12:return
        selected=None
        for row in profiles:
            if (type(row)is not tuple or len(row)!=4 or type(row[0])is not str
                    or len(row[0])>80):return
            if (frame.f_code is row[1] and frame.f_globals is row[2]
                    and frame.f_builtins is row[3]):selected=row
        if selected is None:return
        root=profiles[0];ancestor=frame;steps=0
        while type(ancestor)is FrameType and steps<64:
            if (ancestor.f_code is root[1] and ancestor.f_globals is root[2]
                    and ancestor.f_builtins is root[3]):break
            ancestor=ancestor.f_back;steps+=1
        else:
            # Missing/over-bound ancestry is not an authenticated source row.
            return
        # The authenticated original optimized frame owns these fixed locals.
        # CPython3.14 exposes them through FrameLocalsProxy, not a dict.
        namespace=ancestor.f_locals
        if namespace['receipt']is None:return
        ctx=namespace['ctx']
        if (type(ctx)is not dict or len(ctx)>512 or not all(type(k)is str for k in dict.keys(ctx))):return
        name=dict.get(ctx,'function')
        name=name if type(name)is str and name in ('f','h')else 'unavailable'
        line=frame.f_lineno
        if type(line)is not int or not 0<line<100000:return
        list.append(rows,(selected[0],line,'false'if arg is False else'none',name))
    except Exception:
        if type(rows)is list and len(rows)<32:list.append(rows,('unavailable_primary_return_metadata',))

def _bounded_governor_return(frame,event,arg,profiles,owned_clients,rows):
    # DATA only, from the already-executed original reserved calculation.
    # Never invoke quote/admission/currentness/governor methods again.
    from types import FrameType
    try:
        if event!='return' or type(frame)is not FrameType or type(rows)is not list or len(rows)>=32:return
        if type(owned_clients)is not list or len(owned_clients)>8:return
        client_class,raw_get,acquire,reserved=profiles
        selected=None
        if (frame.f_code is acquire[0] and frame.f_globals is acquire[1]
                and frame.f_builtins is acquire[2]):selected='acquire_return'
        elif (frame.f_code is reserved[0] and frame.f_globals is reserved[1]
                and frame.f_builtins is reserved[2]):selected='reserved_return'
        else:return
        client=frame.f_locals['self']
        if type(client)is not client_class or not any(client is owned for owned in owned_clients):return
        line=frame.f_lineno
        if type(line)is not int or not 0<line<100000:return
        if selected=='acquire_return':
            list.append(rows,(selected,line,'none'if arg is None else'other'))
            return
        parent=frame.f_back
        if (type(parent)is not FrameType or parent.f_code is not acquire[0]
                or parent.f_globals is not acquire[1] or parent.f_builtins is not acquire[2]
                or parent.f_locals['self']is not client):return
        local=parent.f_locals
        maximum=local['maximum'];resource=local['resource']
        if type(arg)is not int or not 0<=arg<=10**12:return
        if type(maximum)is not int or not 0<maximum<=10**12:return
        if type(resource)is not dict or len(resource)>16 or not all(type(k)is str for k in dict.keys(resource)):return
        quote=dict.get(resource,'tokens')
        if type(quote)is not int or not 0<=quote<=10**12:return
        raw=raw_get(client,client_class)
        if type(raw)is not dict or len(raw)>1024 or not all(type(k)is str for k in dict.keys(raw)):return
        governed=dict.get(raw,'_governed_tokens')
        active=dict.get(raw,'_prepared_resource_reservations')
        pending=dict.get(raw,'_pending_usage_reservations')
        if type(governed)is not int or not 0<=governed<=10**12:return
        totals=[]
        for mapping,field in ((active,'tokens'),(pending,'reservation_tokens')):
            if (type(mapping)is not dict or len(mapping)>32
                    or not all(type(k)is str for k in dict.keys(mapping))):return
            total=0
            for row in dict.values(mapping):
                if type(row)is not dict or len(row)>64 or not all(type(k)is str for k in dict.keys(row)):return
                value=dict.get(row,field,0)
                if type(value)is not int or not 0<=value<=10**12:return
                total+=value
            if total>10**12:return
            totals.append(total)
        list.append(rows,(selected,line,maximum,quote,governed,arg,
                          totals[0],totals[1],arg==totals[0]+totals[1]))
    except Exception:
        if type(rows)is list and len(rows)<32:list.append(rows,('unavailable_governor_return_metadata',))

def _bounded_transport_metadata(state,counts,sdk_rows,primary_rows=(),governor_rows=(),chronology=()):
    from collections import Counter
    try:
        count_rows=[]
        if type(counts) is not Counter:return ('unavailable_control_metadata',)
        for key,value in dict.items(counts):
            if (type(key)is not tuple or len(key)!=2 or type(key[0])is not str
                    or key[0]not in ('f','h') or type(key[1])is not bool
                    or type(value)is not int or not 0<=value<=16):
                return ('unavailable_control_metadata',)
            count_rows.append((key,value))
        if type(state)is not dict:return ('unavailable_control_metadata',)
        errors=dict.get(state,'transport_errors')
        if type(errors)is not list:return ('unavailable_control_metadata',)
        rows=[]
        for row in errors[:4]:
            if type(row)is not dict:continue
            kind=dict.get(row,'type');frame=dict.get(row,'frame')
            if type(kind)is not str or len(kind)>128:continue
            if frame is None:rows.append((kind,None));continue
            if type(frame)is not dict:continue
            file,function,line=(dict.get(frame,'file'),dict.get(frame,'function'),dict.get(frame,'line'))
            if (type(file)is str and len(file)<=128 and type(function)is str and len(function)<=128
                    and type(line)is int and 0<line<100000):
                rows.append((kind,(file,function,line)))
        import json
        return json.dumps(('OWNED_CONTROL_TRANSPORT_FIRSTCAUSE',tuple(count_rows),tuple(rows),tuple(sdk_rows),tuple(primary_rows),tuple(governor_rows),tuple(chronology),
                           ('chronology-tail-bound',64,len(chronology)==64)),
                          ensure_ascii=True,separators=(',',':'))
    except Exception:
        return ('unavailable_control_metadata',)

# A separate actual two-function run supplies two same-runtime allocations;
# the original single-function helper and every one of its oracles stay intact.
def paired_run(root,sdk_clients,observe,on_later=None,block_h=None,owned_clients=None,sdk_rows=(),primary_rows=(),governor_rows=(),chronology=()):
    import json
    from collections import Counter
    from contextlib import ExitStack
    from time import monotonic
    from core.audit.tests import test_original_caller_panel_continuation_sdk as original
    orch=original.orch
    target=root/'target';out=root/'out';target.mkdir(parents=True)
    (target/'unit.py').write_text('def f(n):\n    return n+1\n\ndef h(n):\n    return n+2\n')
    (target/'caller.py').write_text('def f_caller(n):\n    return f(n)\n\ndef h_caller(n):\n    return h(n)\n')
    items=lambda suffix:[{'kind':'function','name':n+suffix,'line_start':line,'line_end':line+1,'sloc':2}for n,line in [('f',1),('h',4)]]
    initial={'target_path':str(target),'files':[{'path':'unit.py','language':'python','items':items('')}]}
    inventory={'target_path':str(target),'files':[*initial['files'],{'path':'caller.py','language':'python','items':items('_caller')}]}
    original.save_checklist(out,initial)
    original.save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),'checkpoint_io_timeout_s':30.0})
    lock=original.acquire_run_lock(out,'actual paired release custody');assert lock is not None and lock.held
    counts=Counter();receipts=[];local=threading.local();counter_lock=threading.Lock()
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(original.tracked_run(out,'audit',target=str(target.resolve())))
        bundle=sdk_clients(run_dir=out,max_calls=16,token_cap=65000,model_name=original.MODEL)
        if owned_clients is not None:
            assert type(owned_clients)is list
            owned_clients.append(bundle.client)
        def wire(request):
            receipt=original.primary._active_primary.get()
            assert receipt is not None and original.primary.native_primary_input(receipt.context) is receipt
            receipts.append(receipt)
            payload=json.loads(request.content)
            text='\n'.join(str(row.get('content',''))for row in payload['messages'])
            local.later='Requested caller-context code' in text
            local.name=receipt.owner.occurrence[1];assert local.name in ('f','h')
            with counter_lock:counts[(local.name,local.later)]+=1
        def transform(response):
            if local.later and local.name=='f' and on_later is not None:on_later()
            if local.later and local.name=='h' and block_h is not None:
                assert block_h.wait(60),'first real reservation did not retire'
            payload={'status':'clean'if local.later else'suspicious','body':'Inspect exact caller source.',
                'hypothesis':''if local.later else'Caller premise unresolved.','reading_list':[],
                'caller_context_requests':[]if local.later else[{'file':'caller.py','function':local.name+'_caller',
                    'line_start':1 if local.name=='f'else 4,'reason':'Inspect validation in this exact caller.'}]}
            message=response['choices'][0]['message']
            if message.get('tool_calls'):message['tool_calls'][0]['function']['arguments']=json.dumps(payload)
            else:message['content']=json.dumps(payload)
            return response
        bundle.state['handler']=wire;bundle.state['transform']=transform
        schema={**original.SOURCE_ONLY_REVIEW_SCHEMA,'properties':{**original.SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'status':{'type':'string','enum':['clean','suspicious']},'hypothesis':{'type':'string'},
            'caller_context_requests':original.REVIEW_SCHEMA['properties']['caller_context_requests']}}
        config=orch.OrchestratorConfig(target_path=target, out_dir=out, inventory=inventory, models=[original.MODEL], multi_model=False, review_passes=2, review_fns_by_model=None, profile='deployed', max_workers=1, resume=False, batch_sloc_threshold=0, prefilter=False, prefilter_skip=False, triage=False, vendored_triage=False, validate=False, immediate_verify=False, sweep_validate_findings=False, deepen_suspicious=False, max_refinements=0, clean_check=False, adversarial=False, enable_session_context=False, propagate_constraints=False, on_demand_synthesis=False, open_discovery=False, joern_overrides={'enabled': False}, no_binary_oracle=True, iris=False, sage_recall=False, domain_model_import=False, dynamic_validation=False, library_replay=False, cross_run_import=False, annotations_read=False, llm_budget_client=bundle.client, max_seconds=600)
        review=original.make_review_fn(bundle.client,model_name=original.MODEL,schema=schema,
            system_prompt='Inspect supplied source; return bounded source-test JSON.',escalate_clean=False,original_review_passes=2)
        config.review_fns_by_model={original.MODEL:review}
        config._knowledge_checkpoint_requirement='required';config._knowledge_checkpoint_policy='bc63-core-v1'
        config.run_deadline_monotonic=monotonic()+600
        previous=sys.getprofile()
        assert previous is None or previous is observe
        selected_primary=None
        try:
            sys.setprofile(observe)
            with original.isolated_audit_shutdown(orch):result=orch.run_orchestrator(config,review)
        except BaseException as error:
            selected_primary=error
            raise
        finally:
            current=sys.getprofile()
            if current is observe:
                if previous is None:sys.setprofile(None)
            elif selected_primary is None:
                # Never reinstall a hook disabled by its exception, and never
                # overwrite a foreign hook installed by another owner.
                raise AssertionError('owned release observation hook lost/replaced')
            else:
                try:BaseException.add_note(selected_primary,'Owned release observation hook lost/replaced')
                except BaseException:pass
        assert counts==Counter({('f',False):2,('f',True):2,('h',False):2,('h',True):2}), _bounded_transport_metadata(bundle.state,counts,sdk_rows,primary_rows,governor_rows,chronology)
        store=bundle.client._attempt_reservation_store
        assert store is not None
        reported=store.reported()
        assert len(receipts)==len(bundle.state['requests'])==len(reported)==8
        assert bundle.state['transport_entries']==bundle.state['transport_returns']==8
        assert bundle.state['transport_errors']==bundle.state['transport_failures']==[]
        assert store.pending()==[]
        # Actual store has admit(), not an invented admitted() query. Its
        # authenticated applied journal preserves every original admission.
        with store._lock:
            admissions=[row['attempt']['attempt_id'] for row in store._seen.values() if row.get('stage')=='admitted']
        assert len(admissions)==len(set(admissions))==8
        assert set(admissions)=={row['attempt_id'] for row in reported}
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
        # Completed caller context is not scoped refutation of prior claims.
        # Original healthy caller contract preserves suspicious assessment while
        # publishing an honest successor with both original source inputs.
        assert result.reviewed==2 and result.suspicious==2 and result.errors==0
        assert len(result.outcomes)==2 and {o.function for o in result.outcomes}=={'f','h'}
        from core.coverage.ordinary_commit import descriptor as read_descriptor,KEY
        for outcome in result.outcomes:
            assert outcome.status=='suspicious'
            assert outcome.body=='Inspect exact caller source.'
            assert outcome.hypothesis=='Caller premise unresolved.'
            claims=outcome.review_result['review_claims']
            assert {row['file']for row in claims['source_inputs']['sources']}=={'unit.py','caller.py'}
            selected=claims[KEY]
            assert selected['disposition']=='actual-original-caller-panel-continuation'
            raw={'file':outcome.file,'function':outcome.function,'line_start':outcome.line,
                 'review_claims':claims}
            assert read_descriptor(raw)==selected
        return result

@pytest.mark.slow
def test_two_actual_reservations_other_owner_and_ABA_pair(tmp_path,monkeypatch,sdk_clients):
    from core.audit.tests import test_original_caller_panel_continuation_sdk as original
    monkeypatch.setattr(original.orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(original.orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    assert sys.getprofile() is None and threading.getprofile() is None
    # One real audit supplies both genuine caller reservations. A separate
    # real Runtime is a revocation-only negative owner, never a caller issuer.
    first=[];checked=[];before={};aba=[];wrong_runtime=[];other_owners=[]
    code=AuditKnowledgeRuntime._release.__code__
    from core.llm.client import LLMClient
    structured=LLMClient.generate_structured
    structured_code=structured.__code__;structured_globals=structured.__globals__
    structured_builtins=structured.__builtins__
    from collections import deque
    owned_clients=[];sdk_rows=[];primary_rows=[];governor_rows=[];chronology=deque(maxlen=64)
    primary=original.primary
    primary_functions=(('native_primary_input',primary.native_primary_input),
        ('dispatch_current',primary.PrimaryReviewInput.dispatch_current),
        ('current',primary.PrimaryReviewInput.current),
        ('lifetime_current',primary.PrimaryReviewInput.lifetime_current),
        ('_dispatch_state',primary._dispatch_state),('_issued',primary._issued),
        ('original_input_physical_current',primary.original_input_physical_current),
        ('_original_owner_current',primary._original_owner_current),
        ('original_input_lifetime_current',primary.original_input_lifetime_current))
    primary_profiles=tuple((name,fn.__code__,fn.__globals__,fn.__builtins__)
                           for name,fn in primary_functions)
    from time import monotonic_ns
    observation_clock=monotonic_ns
    acquire=LLMClient._acquire_prepared_budget;reserved=LLMClient._reserved_tokens_locked
    governor_profiles=(LLMClient,LLMClient.__dict__['__dict__'].__get__,
        (acquire.__code__,acquire.__globals__,acquire.__builtins__),
        (reserved.__code__,reserved.__globals__,reserved.__builtins__))
    def observe(frame,event,arg):
        if (event=='return' and frame.f_globals is primary_profiles[0][2]
                and (arg is False or arg is None)):
            start=observation_clock();observed=[]
            _bounded_primary_refusal_return(frame,event,arg,primary_profiles,observed)
            end=observation_clock()
            if observed:chronology.append(('primary',observed[0],start,end))
        if (event=='return' and (frame.f_code is governor_profiles[2][0]
                or frame.f_code is governor_profiles[3][0])):
            start=observation_clock();observed=[]
            _bounded_governor_return(frame,event,arg,governor_profiles,owned_clients,observed)
            end=observation_clock()
            if observed:chronology.append(('governor',observed[0],start,end))
        if (event=='return' and frame.f_code is structured_code
                and frame.f_globals is structured_globals and frame.f_builtins is structured_builtins):
            current=frame.f_locals.get('self')
            ordinal=next((i for i,client in enumerate(owned_clients)if current is client),None)
            if ordinal is not None and len(sdk_rows)<8:
                metadata=_bounded_sdk_return_metadata(frame,ordinal)
                if metadata is not None:sdk_rows.append(metadata)
        if frame.f_code is not code:return
        runtime,reservation=frame.f_locals['self'],frame.f_locals['reservation']
        scheduled,pins=g._CALLER_PANEL_CLOSE_BINDING[11][0][1][:2]
        if event=='call':
            if not first:
                first.append((runtime,reservation))
                other=AuditKnowledgeRuntime(runtime.target_root,original.orch.StudyQueue(),
                    deadline=runtime.deadline,required_review_calls=runtime._required_calls,
                    accounting_config=runtime._accounting_config)
                primary=None
                try:
                    other_owners.append(other)
                    assert other is not runtime and other._assessment_owners is not runtime._assessment_owners
                    assert other._accounting_config is runtime._accounting_config
                    with caller._LOCK:
                        row=pins[id(reservation)]
                        assert scheduled[id(reservation)] is row
                        siblings={k:r for k,r in pins.items()if r[0]() is runtime and r[2]() is not reservation}
                        assert len(siblings)==1,'two genuine same-runtime reservations must coexist'
                        assert all(scheduled[k] is r for k,r in siblings.items())
                        saved_scheduled=tuple(dict.items(scheduled));saved_pins=tuple(dict.items(pins))
                        assert all(type(k)is int for k,_ in (*saved_scheduled,*saved_pins))
                        # Genuine wrong runtime, SAME original reservation. It
                        # cannot remove either original A row or mint a B row.
                        AuditKnowledgeRuntime._release(other,reservation)
                        assert len(scheduled)==len(saved_scheduled) and len(pins)==len(saved_pins)
                        assert all(dict.get(scheduled,k)is r for k,r in saved_scheduled)
                        assert all(dict.get(pins,k)is r for k,r in saved_pins)
                        wrong_runtime.append(True)
                        before[id(reservation)]=siblings
                        sibling=next(iter(siblings.values()))
                        # Only scheduled[F] changes. pins[F] retains genuine F,
                        # so original final pair CAS must reject before delete.
                        scheduled[id(reservation)]=sibling
                        try:
                            with pytest.raises(ValueError)as caught:AuditKnowledgeRuntime._release(runtime,reservation)
                            assert type(caught.value)is ValueError
                            assert caught.value.args==('original_caller_reservation_cleanup_pair_changed',)
                            assert scheduled[id(reservation)] is sibling and pins[id(reservation)] is row
                            assert all(scheduled[k] is r and pins[k] is r for k,r in siblings.items())
                            aba.append(True)
                        finally:scheduled[id(reservation)]=row
                except BaseException as error:
                    primary=error
                    raise
                finally:
                    try:other.close()
                    except BaseException:
                        if primary is None:raise
                        try:BaseException.add_note(primary,'Other runtime revocation cleanup failed')
                        except BaseException:pass
                assert other._closed is True and other._assessment_owners.active is False
                # Closing unrelated B is also revocation only: it preserves
                # the SAME still-live original scheduled/pins pair in A.
                with caller._LOCK:
                    assert len(scheduled)==len(saved_scheduled) and len(pins)==len(saved_pins)
                    assert all(dict.get(scheduled,k)is r for k,r in saved_scheduled)
                    assert all(dict.get(pins,k)is r for k,r in saved_pins)
            else:
                assert runtime is first[0][0] and reservation is not first[0][1]
        elif event=='return':
            with caller._LOCK:
                assert id(reservation) not in scheduled and id(reservation) not in pins
                if id(reservation) in before:
                    assert all(pins[k] is r and scheduled[k] is r for k,r in before[id(reservation)].items())
                checked.append((runtime,reservation))
    threading.setprofile(observe)
    outer_primary=None
    try:
        paired_run(tmp_path/'actual',sdk_clients,observe,
                   owned_clients=owned_clients,sdk_rows=sdk_rows,primary_rows=primary_rows,
                   governor_rows=governor_rows,chronology=chronology)
    except BaseException as error:
        outer_primary=error
        raise
    finally:
        # Original exact hook ownership/primary rule, with no reset of a
        # foreign hook or reinstallation of a callback disabled by its error.
        current=threading.getprofile()
        if current is observe:threading.setprofile(None)
        else:
            if outer_primary is None:raise AssertionError('owned default profile hook lost/replaced')
            try:BaseException.add_note(outer_primary,'Owned default profile hook lost/replaced')
            except BaseException:pass
    assert aba==wrong_runtime==[True]
    assert len(first)==1 and len(checked)==2 and len({id(reservation)for _,reservation in checked})==2
    assert all(runtime is first[0][0] and runtime._closed is True for runtime,_ in checked)
    assert len(other_owners)==1 and other_owners[0]._closed is True
    assert sys.getprofile() is None and threading.getprofile() is None
