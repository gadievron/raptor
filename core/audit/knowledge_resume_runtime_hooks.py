"""SOURCE CANDIDATE: original runtime journal hooks, never saved owner restore.

This module is not installed. Normal admission remains responsible for live
source/frame/accounting gates before and after metadata I/O. A durable floor is
conservative consumed allowance, not proof that a request reached a provider.
"""
from __future__ import annotations
from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from .binary_endpoint_registry import SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING

from time import monotonic



def checkpoint_io_budget_seconds(config):
    '''Cooperative checkpoint I/O only; no model, unit or run allowance.'''
    value = config.checkpoint_io_timeout_s
    if type(value) not in (int, float) or not 0 < value <= 300.0:
        raise ValueError('checkpoint_io_timeout_s must be finite and in (0, 300]')
    return float(value)


def checkpoint_io_deadline(runtime=None, *, config=None):
    '''Bound one metadata operation by every actual enclosing run deadline.'''
    import math
    import time
    from .knowledge_checkpoint import _check_commit_deadline
    if runtime is None and config is None:
        raise ValueError('checkpoint_io_configuration_unavailable')
    if config is None and runtime is not None:
        config = runtime._accounting_config
    # Legacy descriptive runtimes gain no durable issuer or accounting config.
    budget = 30.0 if config is None else checkpoint_io_budget_seconds(config)
    deadline = time.monotonic() + budget
    limits = []
    if runtime is not None:
        limits.append(runtime.deadline)
    if config is not None:
        limits.append(config.run_deadline_monotonic)
    for limit in limits:
        if limit is None:
            continue
        if type(limit) not in (int, float) or math.isnan(limit):
            raise ValueError('resume_run_deadline_invalid')
        deadline = min(deadline, limit)
    _check_commit_deadline(deadline)
    return deadline

def checkpoint_preflight_unlocked(runtime):
    """Restrictive local boundary, never a positive owner or admission grant."""
    from . import knowledge_resume_journal as journal
    # Pure original registry lookup: a legacy no-controller callback retains
    # its existing path and performs no new checkpoint I/O to validate this.
    with journal._REGISTRY_LOCK:
        controller=journal._CONTROLLERS.get(runtime)
    if controller is None:return
    from .knowledge_calls import KnowledgeCallRefused
    if controller._lock._is_owned():
        raise KnowledgeCallRefused("checkpoint_preparation_inherits_controller_lock")
    from .assessment_publication import _RUN_OWNER_LOCK
    from core.llm.prepared_admission import _original_admission_callback_active_here
    client=controller.config.llm_budget_client
    locks=[runtime._lock,runtime._assessment_owners.lock,_RUN_OWNER_LOCK,
           client._attempt_reservation_store._lock]
    stats=getattr(client,"_stats_lock",None)
    if stats is not None:locks.append(stats)
    for lock in locks:
        owned=getattr(lock,"_is_owned",None)
        if not callable(owned) or owned():
            raise KnowledgeCallRefused("checkpoint_preparation_inherits_semantic_lock")
    if _original_admission_callback_active_here():
        raise KnowledgeCallRefused("checkpoint_preparation_requires_original_pre_phase")


def selected_original_controller(runtime):
    """Pure identity lookup only; never sufficient for IO/admission itself."""
    from . import knowledge_resume_journal as journal
    with journal._REGISTRY_LOCK:controller=journal._CONTROLLERS.get(runtime)
    if controller is None:return None
    if (type(controller) is not journal.OriginalJournal or controller.runtime() is not runtime
            or runtime._accounting_config is not controller.config
            or runtime._foundation_namespace!=controller.namespace):
        raise ValueError("resume_original_controller_identity_mismatch")
    return controller


def original_controller(runtime):
    controller=selected_original_controller(runtime)
    if controller is not None and controller._current() is not runtime:
        raise ValueError("resume_original_controller_identity_mismatch")
    return controller


def consume_round_floor(runtime, key, cycle):
    """Before normal preparation, consume a previous uncertain reservation only.

    No active packet is modified. This cannot create a continuation or usable
    context. The following original reserve still checks source/round/call caps.
    """
    controller = original_controller(runtime)
    if controller is None:
        return
    floor = controller.state.floor(key)["rounds"]
    with runtime._lock:
        if runtime._cycles.get(key) is not cycle or runtime._closed:
            raise ValueError("resume_original_cycle_replaced")
    with cycle._lock:
        if cycle._active is not None:
            raise ValueError("resume_round_floor_active_packet")
        cycle.started = max(cycle.started, floor)


def reserve_round(runtime, key, cycle, next_round, *, deadline_monotonic):
    """Original cycle callback, after normal preparation; WAL before started++.

    Existing packet A remains valid if an unrelated later B journal write fails.
    Only this new admission consults storage uncertainty. Any durable reservation
    survives callback cancellation or the original selected-state CAS failure.
    """
    checkpoint_preflight_unlocked(runtime)
    controller = original_controller(runtime)
    if controller is None:
        return True  # Existing non-durable descriptive callers keep their path.
    gate = controller.metadata_gate(tuple(key))
    with gate:
        controller._current()
        with cycle._lock:
            if (type(next_round) is not int or next_round != cycle.started + 1
                    or next_round > cycle.max_continuations or cycle._active is not None
                    or cycle._retired or monotonic() >= cycle.deadline):
                return False
        with runtime._lock:
            floor = controller.state.floor(key)
            if (runtime._cycles.get(key) is not cycle or runtime._closed
                    or key in runtime._unknown_calls or floor["unknown"]
                    or next_round <= floor["rounds"] or monotonic() >= runtime.deadline):
                return False
            policy=runtime._policy
            policy_limit=policy["max_model_calls"]
            cycle_limits=(cycle.max_continuations,cycle.max_model_calls,cycle.deadline)
            count = runtime._calls.get(key, 0)
            if type(count) is not int or count < floor["calls"]:
                raise ValueError("resume_original_call_floor_not_consumed")
            effect = {"unit": list(key), "calls": count, "rounds": next_round, "unknown": False}
        store = controller.config.llm_budget_client._attempt_reservation_store
        if store.gap or store.pending():
            return False
        receipt = controller._append("consumption_reserved", {"units": [effect], "jobs": [],
            "work_id": None, "accounting_sequence": store._sequence}, deadline_monotonic)
        # Source/current-frame and chosen packet CAS are owned by original caller.
        # Do not check controller._poisoned here after this durable own receipt.
        controller._current()
        with runtime._lock:
            return (runtime._cycles.get(key) is cycle and not runtime._closed
                    and key not in runtime._unknown_calls
                    and type(runtime._calls.get(key,0)) is int and runtime._calls.get(key,0)>=0
                    and runtime._calls.get(key,0)==count
                    and runtime._policy is policy and runtime._policy["max_model_calls"]==policy_limit
                    and (cycle.max_continuations,cycle.max_model_calls,cycle.deadline)==cycle_limits
                    and next_round==cycle.started+1 and next_round<=cycle.max_continuations
                    and cycle._active is None and not cycle._retired and monotonic()<cycle.deadline
                    and monotonic() < runtime.deadline and receipt.sequence <= controller.cursor.sequence)




def reserve_original_binary_round(runtime,key,cycle,next_round,issuance,deadline_monotonic):
    """Original binary-cycle WAL edge; returned cursor is never live authority.

    The private issuer authenticates the actual controller/runtime/cycle frames,
    one-shot nonce and immutable declaration before selecting this original
    append definition. No source consumption_reserved record is repurposed.
    """
    # Expanded to the retained original accessor/final endpoint barrier when
    # this WIP is composed. The private authority owns both phase contracts.
    controller,body,profile,roots,custody,expected,aliases,method_aliases,function_profiles,class_namespaces,state_pin=((_binary_call_args:=(runtime,key,cycle,next_round,issuance,deadline_monotonic)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','prepare_original_binary_round_write') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and all([type(_binary_ik) is str for _binary_ik in dict.keys(_binary_ib[2])]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and all([type(_binary_ik) is str for _binary_ik in dict.keys(_binary_ib[7])]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and all([type(_binary_ik) is str for _binary_ik in dict.keys(dict.copy(_binary_ib[8]))]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and all([type(_binary_pk) is str for _binary_pk in dict.keys(_binary_pr[4])]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and all([type(_binary_pk) is str for _binary_pk in dict.keys(_binary_pr[0])]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and all([type(_binary_pk) is str for _binary_pk in dict.keys(_binary_pr[6])]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and all([type(_binary_pk) is str for _binary_pk in dict.keys(_binary_pr[2].__dict__)]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
    CType,CMember,CDictionary,CRef,FunctionType,absent,original_layouts,policy_roles=custody
    layouts={id(layout[0]):layout for layout in original_layouts}
    deadline_classes,semantic_layout,physical_layout=policy_roles
    for cls,mro,names in class_namespaces:
        if type.__getattribute__(cls,'__mro__') is not mro or tuple(type.__getattribute__(cls,'__dict__'))!=names:
            raise ValueError('original_binary_round_writer_class_changed')
    for cls,name,member in method_aliases:
        if type.__getattribute__(cls,'__dict__').get(name,absent) is not member:
            raise ValueError('original_binary_round_writer_member_changed')
    for namespace,name,original in aliases:
        if CType(namespace) is not dict or any(CType(k) is not str for k in dict.keys(namespace)) or dict.get(namespace,name,absent) is not original:
            raise ValueError('original_binary_round_writer_dependency_changed')
    for fn,code,namespace,defaults,keywords,items,closure,cells,name in function_profiles:
        if (CType(fn) is not FunctionType or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords or fn.__closure__ is not closure
                or keywords is not None and (CType(keywords) is not dict or len(keywords)!=len(items)
                    or any(CType(k) is not str for k in dict.keys(keywords))
                    or any(dict.get(keywords,k) is not value for k,value in items))
                or closure is not None and (len(closure)!=len(cells)
                    or any(cell.cell_contents is not value for cell,value in zip(closure,cells)))):
            raise ValueError('original_binary_round_writer_code_changed')
    # Original C/primitive observations only. All application references are
    # temporary; the resulting immutable pin contains identities and DATA.
    pending=list(reversed(roots));seen=set();observed=[];retained=[];remaining=32768
    while pending:
        current,depth=pending.pop();retained.append(current);remaining-=1
        if remaining<0 or depth>48:raise ValueError('original_binary_round_view_budget')
        observed_kind=CType(current)
        if current is None or observed_kind is bool or observed_kind is int or observed_kind is str:
            if observed_kind is str and len(current)>2*1024*1024:raise ValueError('original_binary_round_view_text')
            observed.append(('primitive',observed_kind,current));continue
        if observed_kind is float:
            if current-current!=0:raise ValueError('original_binary_round_view_nonfinite')
            observed.append(('primitive',observed_kind,current));continue
        if id(current) in seen:
            observed.append(('backref',id(observed_kind),id(current)));continue
        seen.add(id(current))
        if observed_kind is CRef:
            child=current();callback=current.__callback__
            observed.append(('weak',id(current),id(child),id(callback)))
            if child is not None:pending.append((child,depth+1))
            continue
        if observed_kind is FunctionType:
            closure=current.__closure__;keywords=current.__kwdefaults__
            if (keywords is not None and (CType(keywords) is not dict or len(keywords)>256
                    or any(CType(key) is not str for key in dict.keys(keywords)))):
                raise ValueError('original_binary_round_function_keywords')
            observed.append(('function',id(current),id(current.__code__),id(current.__globals__),
                id(current.__defaults__),id(keywords),id(closure),
                tuple((key,id(child)) for key,child in dict.items(keywords)) if keywords is not None else (),
                tuple(id(cell.cell_contents) for cell in closure) if closure is not None else ()))
            continue
        if observed_kind is dict:
            if len(current)>65536:raise ValueError('original_binary_round_dictionary_budget')
            entries=tuple(dict.items(current));keys=[key for key,_ in entries];key_work=list(keys)
            while key_work:
                key=key_work.pop();key_type=CType(key)
                if key_type is str or key_type is int or key_type is bool or key is None:continue
                if key_type is tuple and len(key)<=8:
                    if any(CType(child) is not str and CType(child) is not int for child in key):
                        raise ValueError('original_binary_round_dictionary_key')
                    continue
                if key_type is CRef:continue
                raise ValueError('original_binary_round_dictionary_key')
            observed.append(('dict',id(current),len(entries)))
            for key,child in reversed(entries):
                pending.append((child,depth+1));pending.append((key,depth+1))
            continue
        if observed_kind is tuple or observed_kind is list:
            if len(current)>65536:raise ValueError('original_binary_round_sequence_budget')
            observed.append(('sequence',observed_kind,id(current),len(current)))
            pending.extend((child,depth+1) for child in reversed(current));continue
        if observed_kind is set or observed_kind is frozenset:
            if len(current)>65536:raise ValueError('original_binary_round_set_budget')
            children=tuple(current)
            for child in children:
                child_type=CType(child)
                if child_type is str or child_type is int:continue
                if child_type is tuple and len(child)<=8 and all(CType(part) is str or CType(part) is int for part in child):continue
                raise ValueError('original_binary_round_set_member')
            # Different primitive kinds are never compared against each other.
            closed=tuple(sorted((('str',child) if CType(child) is str else ('int',child)
                if CType(child) is int else ('tuple',child)) for child in children))
            observed.append(('set',observed_kind,id(current),closed));continue
        layout=dict.get(layouts,id(observed_kind))
        if layout is None:
            # Opaque SDK/client/lock/code handles carry identity only and never
            # become receipts. Every protocol owner/input class has a layout.
            observed.append(('opaque',id(observed_kind),id(current)));continue
        cls,names,mro,dictionary,slots,namespace_fields=layout
        if (observed_kind is not cls or type.__getattribute__(cls,'__mro__') is not mro
                or (dictionary is not None and ((layout is not semantic_layout and (type(dictionary) is not CDictionary or dictionary.__name__!='__dict__'
                    or not any(base is dictionary.__objclass__ for base in mro)
                    or type.__getattribute__(dictionary.__objclass__,'__dict__').get('__dict__') is not dictionary))
                or (layout is semantic_layout and (type.__getattribute__(cls,'__dict__').get('__dict__') is not None
                    or type.__getattribute__(semantic_layout[2][1],'__dict__').get('__dict__') is not dictionary))))
                or any(type.__getattribute__(base,'__dict__').get(name,absent) is not original
                    for base,name,original in namespace_fields)):
            raise ValueError('original_binary_round_record_layout')
        values=[]
        if dictionary is not None:
            raw=CDictionary.__get__(dictionary,current,cls)
            if (CType(raw) is not dict or len(raw)>512 or any(CType(key) is not str for key in dict.keys(raw))):
                raise ValueError('original_binary_round_record_dictionary')
            values=[dict.__getitem__(raw,name) for name in names]
        else:
            for slot in slots:
                try:values.append(CMember.__get__(slot,current,cls))
                except AttributeError:values.append(absent)
        observed.append(('record',id(cls),id(current),tuple(id(value) for value in values)))
        for field_name,child in reversed(tuple(zip(names,values))):
            if (field_name=='deadline' and any(cls is original for original in deadline_classes)
                    and CType(child) is float and child-child!=0):
                if child>0:
                    observed.append(('policy-deadline-positive-infinity',id(cls),field_name));continue
                raise ValueError('original_binary_round_view_nonfinite')
            pending.append((child,depth+1))
    original_observation=tuple(observed)
    if original_observation!=expected or issuance[5][0] is not state_pin:
        raise ValueError('original_binary_round_changed_before_WAL')
    # Validate all leaves BEFORE equality; no foreign mapping/eq/iterator can
    # run when a real getter-return observer poisons the actual append body.
    work=[body];remaining=1024
    while work:
        item=work.pop();remaining-=1;kind=CType(item)
        if remaining<0:raise ValueError('original_binary_round_writer_body_bound')
        if kind is dict:
            if len(item)>32 or any(CType(k) is not str for k in dict.keys(item)):
                raise ValueError('original_binary_round_writer_body_shape')
            work.extend(dict.values(item))
        elif kind is list:
            if len(item)>16:raise ValueError('original_binary_round_writer_body_shape')
            work.extend(item)
        elif item is None or kind is str or kind is int:pass
        else:raise ValueError('original_binary_round_writer_body_shape')
    unit,namespace,configuration,nonce,number,calls,identity,context,sequence=issuance[3]
    measured=dict(zip(('module_sha256','module_version','address','size','representation','view_sha256',
        'analysis_sha256','threat_model_sha256','integer_abi_sha256'),identity))
    measured['module_version']=list(measured['module_version'])
    declared={'schema_version':1,'role':'original_binary_callee_round_v1','unit':list(unit),'namespace':namespace,
        'configuration':configuration,'packet_id':nonce,'round':number,'calls':calls,'required_calls':1,
        'binary_input':measured,'contexts':[dict(zip(('kind','id','version','rendered_sha256'),context))],
        'accounting_sequence':sequence}
    if body!=declared:raise ValueError('original_binary_round_writer_declaration_changed')
    cls,name,function,code,namespace,defaults,keywords,closure,cells,keyword_items=profile
    if (type(function) is not _BinaryFunctionType
            or type.__getattribute__(cls,'__dict__').get(name) is not function
            or function.__code__ is not code or function.__globals__ is not namespace
            or function.__defaults__ is not defaults or function.__kwdefaults__ is not keywords
            or function.__closure__ is not closure
            or type(namespace) is not dict or any(type(key) is not str for key in dict.keys(namespace))
            or (keywords is not None and (type(keywords) is not dict
                or len(keywords)!=len(keyword_items) or any(type(key) is not str for key in dict.keys(keywords))
                or any(dict.get(keywords,key) is not value for key,value in keyword_items)))
            or (closure is not None and (len(closure)!=len(cells)
                or any(cell.cell_contents is not value for cell,value in zip(closure,cells))))):
        raise ValueError('original_binary_round_writer_definition_changed')
    receipt=function(controller,'binary_round_reserved',body,deadline_monotonic)
    return ((_binary_call_args:=(runtime,key,cycle,next_round,issuance,body,receipt)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','finish_original_binary_round_write') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and all([type(_binary_ik) is str for _binary_ik in dict.keys(_binary_ib[2])]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and all([type(_binary_ik) is str for _binary_ik in dict.keys(_binary_ib[7])]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and all([type(_binary_ik) is str for _binary_ik in dict.keys(dict.copy(_binary_ib[8]))]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and all([type(_binary_pk) is str for _binary_pk in dict.keys(_binary_pr[4])]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and all([type(_binary_pk) is str for _binary_pk in dict.keys(_binary_pr[0])]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and all([type(_binary_pk) is str for _binary_pk in dict.keys(_binary_pr[6])]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and all([type(_binary_pk) is str for _binary_pk in dict.keys(_binary_pr[2].__dict__)]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]


def _original_study_ownership_predicate(runtime, controller):
    """Select an ORIGINAL producer predicate before taking semantic locks.

    Domain choice grants nothing: CORE requires the genuine ordinary packet
    issuer's pure current token/packet/request/owner/ledger predicate. FULL
    retains its original separate ownership gate; no kind-string fallback.
    """
    domain = controller._policy_domain
    if domain == "bc63-core-v1":
        actual = runtime.original_source_study_dispatch_current
    elif domain == "full-v1":
        from .full_member_requests import full_source_requests_owned  # type: ignore[import-not-found]  # Optional FULL unsupported/not admitted; CORE requires absence.
        def actual(requests, token):
            return full_source_requests_owned(runtime, requests)
    else:
        raise ValueError("resume_checkpoint_policy_domain_unavailable")
    def current(requests, token):
        value = getattr(controller.config, "_knowledge_checkpoint_policy", "full-v1")
        if type(value) is not str or value != domain:
            return False
        return actual(requests, token)
    return current

def reserve_study(runtime, requests, dispatch_lease, *, deadline_monotonic):
    """One original shared dispatch charges every unit/lineage exactly once.

    The original entrypoint runs its normal full-source, throttle, review-reserve
    and lease preflights first. All metadata gates here are dedicated locks;
    neither original runtime nor study semantic lock spans filesystem I/O.
    """
    checkpoint_preflight_unlocked(runtime)
    from contextlib import ExitStack
    from .knowledge_calls import KnowledgeCallRefused
    from .refutation_source import capture_source_identity
    controller = original_controller(runtime)
    if controller is None:
        raise ValueError("resume_original_study_controller_missing")
    ownership = _original_study_ownership_predicate(runtime, controller)
    keys = tuple(sorted({runtime._key(request.origin) for request in requests}))
    from .knowledge_resume_normal import original_work_blocked
    if any(original_work_blocked(runtime,key) for key in keys):
        return False
    if not keys or len(keys) > 256:
        return False
    # Distinct requests can share one logical lineage. The genuine original
    # token holds the canonical distinct descriptors; never infer jobs from IDs.
    jobs = dispatch_lease.jobs if dispatch_lease is not None else ()
    lineages = tuple(sorted({descriptor.lineage for descriptor in jobs}))
    locks = [controller.metadata_gate(key) for key in keys]
    # Separate namespace, same deterministic unit-then-lineage acquisition.
    locks += [controller.metadata_gate(("@study-lineage",lineage)) for lineage in lineages]
    with ExitStack() as stack:
        for lock in locks:
            stack.enter_context(lock)
        controller._current()
        try:
            if runtime._study_jobs is not None or dispatch_lease is not None:
                runtime.source_dispatch_valid(dispatch_lease)
        except KnowledgeCallRefused:
            return False
        current = {r.origin.file:capture_source_identity(runtime.target_root,r.origin.file) for r in requests}
        with runtime._lock:
            ledger = runtime._dispatch_ledger(dispatch_lease)
            if (runtime._closed or runtime._sources_closed or monotonic() >= runtime.deadline
                    or not ownership(requests,dispatch_lease)
                    or any(runtime._requests.get(r.request_id) != r or r.origin.source_identity is None
                           or current[r.origin.file] != r.origin.source_identity for r in requests)
                    or set(keys) & runtime._unknown_calls):
                return False
            if ledger is not None and dispatch_lease is not None:
                from .knowledge_resume_journal import _key, _prefix
                for descriptor in dispatch_lease.jobs:
                    logical_key = _key("j",descriptor.lineage)
                    if _prefix(logical_key) in controller.state.coverage_unknown:
                        return False
                    historical = controller.state.items.get(logical_key)
                    job = ledger._jobs.get(descriptor.lineage)
                    if historical is not None:
                        if job is None:
                            return False
                        # Prior durable reservation may precede a failed private
                        # CAS. Consume it before checking this fresh lease; do
                        # not reuse allowance through a different unit/job generation.
                        job.spent = max(job.spent,historical["spent"])
                        job.accounting_unknown = job.accounting_unknown or historical["unknown"]
            if ledger is not None and (dispatch_lease is None
                    or runtime._source_dispatch_units.get(dispatch_lease.lease_id) != keys
                    or dispatch_lease.request_ids != tuple(r.request_id for r in requests)
                    or ledger.admission_rejection(dispatch_lease) is not None):
                return False
            before = {key:runtime._calls.get(key,0) for key in keys}
            units, job_effects, job_before = [], [], {}
            original_policy=runtime._policy
            policy_limit=original_policy["max_model_calls"]
            unit_policies={}
            for key in keys:
                floor = controller.state.floor(key)
                cycle = runtime._cycles.get(key)
                if (cycle is None or type(before[key]) is not int or before[key] < floor["calls"]
                        or floor["unknown"] or before[key] >= cycle.max_model_calls
                        or runtime._study_jobs is not None and before[key]+1+runtime._study_reserved_calls(key)>cycle.max_model_calls):
                    return False
                unit_policies[key]=(cycle,cycle.max_model_calls,cycle.max_continuations,cycle.deadline)
                units.append({"unit":list(key),"calls":before[key]+1,"rounds":floor["rounds"],"unknown":False})
            if ledger is not None:
                for descriptor in dispatch_lease.jobs:
                    job=ledger._jobs.get(descriptor.lineage)
                    if (job is None or job.generation!=descriptor.generation or job.accounting_unknown
                            or job.active_lease!=dispatch_lease.lease_id):
                        return False
                    job_before[descriptor.lineage]=(job,job.spent,job.generation,job.active_lease)
                    job_effects.append({"lineage":descriptor.lineage,"generation":descriptor.generation,
                                        "spent":job.spent+1,"unknown":False})
        store=controller.config.llm_budget_client._attempt_reservation_store
        if store.gap or store.pending():
            return False
        from .knowledge_calls import _current
        scope=_current.get()
        work=scope.work_id if scope is not None else None
        from .knowledge_resume_normal import record_dispatch_intent
        record_dispatch_intent(runtime,requests,dispatch_lease,work,deadline_monotonic=deadline_monotonic)
        completed = False
        try:
            admission_receipt=controller._append("consumption_reserved",{"units":units,"jobs":job_effects,
                "work_id":work,"accounting_sequence":store._sequence},deadline_monotonic)
            # Recheck the original live source owner and actual bytes after WAL,
            # not serialized dispatch/lease data. Own durable cap is never refunded.
            try:
                if ledger is not None:
                    runtime.source_dispatch_valid(dispatch_lease)
            except KnowledgeCallRefused:
                return False
            after = {r.origin.file:capture_source_identity(runtime.target_root,r.origin.file) for r in requests}
            with runtime._lock:
                stale = (runtime._closed or runtime._sources_closed or monotonic()>=runtime.deadline
                    or runtime._dispatch_ledger(dispatch_lease) is not ledger or not ownership(requests,dispatch_lease)
                    or any(type(runtime._calls.get(key,0)) is not int or runtime._calls.get(key,0)<0
                        or runtime._calls.get(key,0)!=before[key] for key in keys)
                    or runtime._policy is not original_policy or runtime._policy["max_model_calls"]!=policy_limit
                    or any(key in runtime._unknown_calls
                        or runtime._cycles.get(key) is not unit_policies[key][0]
                        or (unit_policies[key][0].max_model_calls,unit_policies[key][0].max_continuations,
                            unit_policies[key][0].deadline)!=unit_policies[key][1:]
                        or before[key]>=unit_policies[key][0].max_model_calls
                        or runtime._study_jobs is not None and before[key]+1+runtime._study_reserved_calls(key)>unit_policies[key][0].max_model_calls
                        for key in keys)
                    or any(runtime._requests.get(r.request_id)!=r or after[r.origin.file]!=r.origin.source_identity for r in requests))
                if ledger is not None:
                    stale = stale or (runtime._source_dispatch_units.get(dispatch_lease.lease_id)!=keys
                        or ledger.admission_rejection(dispatch_lease) is not None
                        or any(ledger._jobs.get(lineage) is not record[0]
                            or (record[0].spent,record[0].generation,record[0].active_lease)!=record[1:]
                            for lineage,record in job_before.items()))
                if stale:
                    return False
                if ledger is not None:
                    ledger.debit(dispatch_lease)
                for key in keys:
                    runtime._calls[key]=before[key]+1
                runtime._events.append({"event":"study_attempt","request_ids":[r.request_id for r in requests]})
            from .knowledge_resume_normal import remember_current_scope_admission
            remember_current_scope_admission(runtime,admission_receipt)
            completed = True
            return True
        finally:
            if not completed:
                import sys
                _retain_failed_shared_reservation(runtime, controller, ledger, keys,
                    before, job_before, primary=sys.exception())


def _retain_failed_shared_reservation(runtime, controller, ledger, keys, before, jobs, *, primary):
    """Uncertain own WAL consumes allowance; never evidence of provider usage.

    Independent barriers survive a failed retention action. Captured original
    job objects retain their own generation's floor; replacements are not
    reinterpreted as the old job. Controller poisoning prevents new admission.
    """
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    faults = []
    def unit_unknown():
        with runtime._lock:
            runtime._unknown_calls.update(keys)
    def unit_floor(key):
        with runtime._lock:
            current = runtime._calls.get(key, 0)
            if type(current) is not int or current < 0:
                current = 0
            # Capture +1 is conservative even if append acknowledgement failed.
            # The stage/append validator owns exact durable effect validation.
            runtime._calls[key] = max(current, before[key] + 1)
            runtime._calls[key] = max(runtime._calls[key], controller.state.floor(key)["calls"])
    def job_floor(lineage, record):
        from .knowledge_resume_journal import _key
        job, spent, generation, lease = record
        with runtime._lock:
            job.accounting_unknown = True
            if job.generation != generation:
                raise ValueError("resume_failed_study_original_job_generation_changed")
            current = job.spent
            if type(current) is not int or current < 0:
                current = 0
            job.spent = max(current, spent + 1)
            historical = controller.state.items.get(_key("j", lineage))
            floor = (historical["spent"] if historical is not None
                     and historical["generation"] == generation else 0)
            job.spent = max(job.spent, floor)
    def poison():
        with controller._lock:
            controller._poisoned = True
    actions = [unit_unknown]
    actions.extend(lambda key=key: unit_floor(key) for key in keys)
    actions.extend(lambda lineage=lineage, record=record: job_floor(lineage, record)
                   for lineage, record in jobs.items())
    actions.append(poison)
    for action in actions:
        try:
            action()
        except BaseException as error:
            faults.append((error, error.__traceback__))
    def protected(error):
        return (not isinstance(error, Exception)
                or isinstance(error, (LLMBudgetExceededError, LLMCallAdmissionRefused)))
    selected = (primary, primary.__traceback__) if primary is not None else None
    if primary is None or not protected(primary):
        selected = next((fault for fault in faults if protected(fault[0])),
                        selected or (faults[0] if faults else None))
    if selected is not None and selected[0] is not primary:
        raise BaseException.with_traceback(*selected) from primary


def reserve_unobserved_review(runtime,key,*,deadline_monotonic):
    """Conservative opaque review reservation, never provider usage evidence."""
    checkpoint_preflight_unlocked(runtime)
    controller=original_controller(runtime)
    if controller is None:
        return True
    from .knowledge_resume_normal import original_work_blocked
    if original_work_blocked(runtime,key):
        return False
    gate=controller.metadata_gate(tuple(key))
    with gate:
        if not controller.reserve_unit(key,deadline_monotonic=deadline_monotonic):
            return False
        floor=controller.state.floor(key)
        store=controller.config.llm_budget_client._attempt_reservation_store
        controller._append("consumption_reserved",{"units":[{"unit":list(key),"calls":floor["calls"],
            "rounds":floor["rounds"],"unknown":True}],"jobs":[],"work_id":None,
            "accounting_sequence":store._sequence},deadline_monotonic)
        # If opaque outcome later appears, this is still not an actual known
        # count, response, billing settlement, source proof or native result.
        with runtime._lock:
            runtime._unknown_calls.add(key)
        return True


def maintain_original_checkpoint(runtime,*,deadline_monotonic):
    """Periodic original-writer dirty snapshot, never native/counter issuance.

    Called only at normal unit entry and post-return request registration, not
    from SDK attempt admission or result observers. Existing compaction uses
    amortized item/byte thresholds; no event/row/byte cap is raised.
    """
    from . import knowledge_resume_journal as journal
    with journal._REGISTRY_LOCK:controller=journal._CONTROLLERS.get(runtime)
    if controller is None:return None
    if type(controller) is not journal.OriginalJournal or controller.runtime() is not runtime:
        raise ValueError("resume_maintenance_original_writer_unavailable")
    from .assessment_publication import _RUN_OWNER_LOCK
    client=controller.config.llm_budget_client
    locks=(runtime._lock,runtime._assessment_owners.lock,_RUN_OWNER_LOCK,
           client._stats_lock,client._attempt_reservation_store._lock)
    for lock in locks:
        owned=getattr(lock,"_is_owned",None)
        if not callable(owned) or owned():
            raise ValueError("resume_maintenance_requires_unlocked_normal_boundary")
    from core.llm.prepared_admission import _checkpoint_maintenance_blocked_here
    if _checkpoint_maintenance_blocked_here():
        raise ValueError("resume_maintenance_inside_prepared_owner_gate")
    try:
        return controller.compact(deadline_monotonic=deadline_monotonic)
    except BaseException:
        # Future metadata admission stops; already admitted unrelated native A
        # remains subject only to its original normal publication/owner rails.
        with controller._lock:controller._poisoned=True
        raise

from .binary_endpoint_registry import seal_endpoints as _seal_binary_round_endpoints
_ORIGINAL_BINARY_ENDPOINT_BINDINGS=_seal_binary_round_endpoints(("reserve_original_binary_round",))
