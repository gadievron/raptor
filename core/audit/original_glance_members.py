"""Proposed original batch member issuer; no publication/confirmation authority.

Only the selected batch callsite enters this factory. Member tokens bind the
actual original context, source reader, owner generation and returned occurrence.
The journal companion is deliberately separate from ordinary study ownership.
"""

from core.schema_constants import AuditStatus as _AuditStatus
_AUDIT_STATUS_CLEAN = _AuditStatus.CLEAN.value
_AUDIT_STATUS_SUSPICIOUS = _AuditStatus.SUSPICIOUS.value

from contextlib import contextmanager
from dataclasses import dataclass, replace
from hashlib import sha256
import json
from threading import Event, RLock
from uuid import uuid4
from weakref import WeakKeyDictionary

_LOCK = RLock()
_ISSUED = WeakKeyDictionary()  # type: WeakKeyDictionary[_IssuedBatch, tuple[object, ...]]
_RESULTS = {}  # type: dict[int, _ReturnedMember]
_SEAL = object()


@dataclass(frozen=True, eq=False)
class _OriginalMember:
    key: tuple
    context: dict
    origin: object
    owner: object
    input: object
    lease: object


@dataclass(frozen=True, eq=False)
class _MemberLease:
    key: tuple
    closed: Event


class _IssuedBatch:
    def __init__(self, seal, runtime, config, client, members):
        if seal is not _SEAL:
            raise TypeError("original batch factory required")
        self.runtime, self.config, self.client = runtime, config, client
        self.store = client._attempt_reservation_store
        self.members = tuple(members)
        self.keys = tuple(sorted(m.key for m in members))
        self.work_id = "glance:" + uuid4().hex
        self.closed = Event()
        self.scope = None
        self.observer = None
        self.prompt = None
        self.returned = None

    def _capture_original_receipt(self, receipt):
        if _issued_batch_current(self.runtime, self) is not self or self.observer is None:
            raise ValueError("original_batch_receipt_without_observer")
        with _LOCK:
            pin=_ISSUED.get(self)
            if pin is None:
                raise ValueError("original_batch_receipt_retired")
            _ISSUED[self]=(*pin[:15],pin[15]+((receipt.sequence,receipt.digest),),*pin[16:])
        self.observer.capture_original_receipt(receipt)


def _issued_batch_current(runtime, batch):
    """Pure original-object/current-generation check; never measures paths."""
    from .primary_review_input import original_input_lifetime_current
    if type(batch) is not _IssuedBatch:
        return None
    with _LOCK:
        pin = _ISSUED.get(batch)
        if (pin is None or pin[0] is not runtime or batch.runtime is not runtime
                or batch.closed is not pin[10] or batch.closed.is_set() or batch.members is not pin[1]
                or type(batch.keys) is not tuple
                or any(type(key) is not tuple or len(key)!=3 or type(key[0]) is not str
                    or type(key[1]) is not str or type(key[2]) is not int for key in batch.keys)
                or batch.keys != tuple(sorted(m.key for m in batch.members))
                or batch.observer is not pin[11]
                or batch.config is not pin[2] or batch.client is not pin[3]
                or batch.store is not pin[4] or type(batch.work_id) is not str or batch.work_id != pin[5]
                or runtime._closed or not runtime._assessment_owners.active):
            return None
        if any(m is not original or m.lease.closed.is_set()
               or m.key != m.owner.occurrence or m.input.owner is not m.owner
               or m.input.unit_lease is not m.lease
               or runtime._assessment_owners.current.get(m.key) is not m.owner
               or not original_input_lifetime_current(m.input, m.context)
               for m, original in zip(batch.members, pin[6])):
            return None
        if batch.scope is not pin[8] or batch.prompt is not pin[9]:
            return None
        if batch.scope is not None:
            from .knowledge_calls import _current, _Scope
            scope = batch.scope
            if (type(scope) is not _Scope or _current.get() is not scope
                    or type(scope.work_id) is not str or type(scope.invocation_id) is not str
                    or type(scope.beneficiaries) is not tuple
                    or any(type(value) is not str for value in scope.beneficiaries)
                    or scope.closed is not pin[12]
                    or scope.invocation_id != pin[13] or scope.closed.is_set()
                    or scope.work_id != batch.work_id
                    or tuple(scope.beneficiaries) != tuple(m.origin.pass_id for m in batch.members)
                    or pin[7] is None
                    or any(value is not original for value,original in zip(
                        (scope.admit,scope.validity,scope.preparation_validity),pin[7]))
                    or _Scope.preparation_current(scope) is not True):
                return None
        return batch


def _measure_batch(runtime, batch):
    if _issued_batch_current(runtime, batch) is None:
        return None
    if any(not member.input.current(member.context) for member in batch.members):
        return None
    return _issued_batch_current(runtime, batch)


def _batch_journal_members(runtime, batch):
    if _issued_batch_current(runtime, batch) is None:
        raise ValueError("original_batch_members_unavailable")
    return tuple({
        "unit":list(m.key), "pass_id":m.origin.pass_id,
        "owner_generation":m.owner.generation,
        "producer_attempt_id":m.owner.attempt_id,
        "material_digest":sha256(json.dumps(m.input.material,ensure_ascii=False,
            separators=(",",":"),allow_nan=False).encode()).hexdigest(),
        "source_digest":m.input.source.source_identity.sha256,
        "source_version":list(m.input.source.source_identity.version),
    } for m in batch.members)


def _record_batch_prompt(batch, contexts, prompt, system_prompt):
    """Only called after the original formatter, before actual SDK dispatch."""
    if (type(contexts) is not list or len(contexts)!=len(batch.members)
            or any(c is not m.context for c,m in zip(contexts,batch.members))
            or type(prompt) is not str or type(system_prompt) is not str
            or batch.prompt is not None or _measure_batch(batch.runtime,batch) is None):
        raise ValueError("original_batch_formatting_unavailable")
    with _LOCK:
        pin=_ISSUED.get(batch)
        if pin is None or pin[9] is not None:
            raise ValueError("original_batch_formatter_reused")
        batch.prompt = (prompt,system_prompt)
        _ISSUED[batch]=(*pin[:9],batch.prompt,*pin[10:])


@contextmanager
def original_batch_invocation(runtime, contexts, config, client):
    """Actual selected callsite factory; no DTO can enroll an issued batch."""
    from .knowledge_resume_runtime_hooks import original_controller
    from .knowledge_runtime import AuditKnowledgeRuntime
    from .orchestrator import OrchestratorConfig
    from core.llm.client import LLMClient
    from .primary_review_input import capture_primary_review_input, _material
    from .assessment_publication import _RUN_OWNER_LOCK
    if (type(runtime) is not AuditKnowledgeRuntime or type(config) is not OrchestratorConfig
            or type(client) is not LLMClient
            or runtime._accounting_config is not config or config.llm_budget_client is not client
            or original_controller(runtime) is None or type(contexts) is not list
            or not 1 <= len(contexts) <= 256 or any(type(c) is not dict for c in contexts)):
        raise ValueError("original_batch_configuration_unavailable")
    members=[]
    batch=None
    try:
        for ctx in contexts:
            if _material(ctx) is None:
                raise ValueError("original_batch_material_invalid")
            origin=runtime._origin(ctx)
            key=runtime._key(origin)
            if origin.source_identity is None or any(m.key==key for m in members):
                raise ValueError("original_batch_duplicate_or_unmeasured_member")
            owner=runtime._assessment_owners.begin(origin,uuid4().hex,config,
                primary_input_required=False)
            if owner is None:
                raise ValueError("original_batch_owner_unavailable")
            lease=_MemberLease(key,Event())
            token=runtime._unit_lease.set(lease)
            try:
                receipt=capture_primary_review_input(runtime,config,ctx,origin,owner)
            finally:
                runtime._unit_lease.reset(token)
            if receipt is None:
                lease.closed.set()
                raise ValueError("original_batch_input_unavailable")
            members.append(_OriginalMember(key,ctx,origin,owner,receipt,lease))
        batch=_IssuedBatch(_SEAL,runtime,config,client,members)
        with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock,_LOCK:
            if runtime._closed or any(runtime._assessment_owners.current.get(m.key) is not m.owner
                    for m in members):
                raise ValueError("original_batch_owners_changed")
            if len(_ISSUED)>=4096:
                raise ValueError("original_batch_registry_budget")
            _ISSUED[batch]=(runtime,batch.members,config,client,batch.store,batch.work_id,
                            tuple(members),None,None,None,batch.closed,None,None,None,Event(),(),None)
            for m in members:
                runtime._busy[m.key]=runtime._busy.get(m.key,0)+1
        yield batch
    finally:
        if batch is not None:
            batch.closed.set()
        for member in members:
            member.lease.closed.set()
        if batch is not None:
            with runtime._lock,_LOCK:
                original=_ISSUED.pop(batch,None)
                if original is not None:
                    for m in members:
                        runtime._busy[m.key]-=1
                        if not runtime._busy[m.key]:runtime._busy.pop(m.key)


@contextmanager
def original_batch_scope(batch):
    from .knowledge_calls import owned_call_scope, _current
    from .original_member_admission import reserve_original_members
    from .knowledge_resume_batch_attempts import make_original_batch_observer
    from time import monotonic
    runtime=batch.runtime
    def validity():
        with runtime._assessment_owners.lock,runtime._lock:
            return batch.prompt is not None and _issued_batch_current(runtime,batch) is batch
    def preparation():
        return batch.prompt is not None and _measure_batch(runtime,batch) is batch
    def admit(purpose,method):
        if not preparation():return False
        return reserve_original_members(runtime,batch,
            deadline_monotonic=min(runtime.deadline,monotonic()+5))
    def observer(client,scope):
        if client is not batch.client or scope is not batch.scope:
            raise ValueError("original_batch_observer_scope_mismatch")
        value=make_original_batch_observer(runtime,batch,client,scope)
        with _LOCK:
            pin=_ISSUED.get(batch)
            if pin is None or pin[11] is not None:
                raise ValueError("original_batch_observer_already_issued")
            batch.observer=value
            _ISSUED[batch]=(*pin[:11],value,*pin[12:])
        return value
    with owned_call_scope(admit,work_id=batch.work_id,
            beneficiaries=tuple(m.origin.pass_id for m in batch.members),
            validity=validity,preparation_validity=preparation,
            attempt_observer_factory=observer,
            on_unobserved_attempts=lambda:_mark_batch_unknown(runtime,batch)):
        batch.scope=_current.get()
        with _LOCK:
            pin=_ISSUED.get(batch)
            if pin is None:raise ValueError("original_batch_scope_retired")
            _ISSUED[batch]=(*pin[:7],(admit,validity,preparation),batch.scope,pin[9],
                pin[10],pin[11],batch.scope.closed,batch.scope.invocation_id,*pin[14:])
        original_keys=tuple(member.key for member in pin[6])
        active_token=_ACTIVE_BATCH.set(batch)
        try:
            yield batch
        finally:
            try:_finish_original_batch_accounting(runtime,batch,original_keys)
            finally:_ACTIVE_BATCH.reset(active_token)

@dataclass(frozen=True, eq=False)
class _ReturnedMember:
    member: _OriginalMember
    batch: _IssuedBatch
    result_ref: object
    returned_response: object
    position: int
    material: tuple
    claimed: Event
    result_values: tuple


def _record_batch_return(batch, response, outcomes, contexts, parsed_rows, raw_text):
    """Lexical original generate/parse return join, never an SDK DTO equality join.

    This function is called by the actual batch callsite while the actual
    original Scope is live. The observer's immutable response observation is
    only an additional guard, never a substitute for the retained response.
    """
    from weakref import ref
    from .orchestrator import ReviewOutcome
    if (_measure_batch(batch.runtime,batch) is not batch or batch.returned is not None
            or batch.observer is None or batch.observer.original_response_attempt_data() is None
            or type(outcomes) is not list or len(outcomes)!=len(batch.members)
            or type(parsed_rows) is not list or len(parsed_rows)>len(batch.members)
            or len(contexts)!=len(batch.members)
            or any(ctx is not m.context for ctx,m in zip(contexts,batch.members))):
        raise ValueError("original_batch_return_unavailable")
    with _LOCK:
        pin=_ISSUED.get(batch)
        native=None if pin is None or pin[16] is None else pin[16][0]
    if (native is None or native.response is not response or native.method!='generate'
            or not native.valid or type(raw_text) is not str
            or sha256(raw_text.encode()).hexdigest()!=native.witness):
        raise ValueError('original_batch_text_replaced_after_native_return')
    original=tuple(outcomes)
    if any(type(value) is not ReviewOutcome for value in original):
        raise ValueError("original_batch_return_type")
    from .assessment_publication import _RUN_OWNER_LOCK
    with _RUN_OWNER_LOCK,batch.runtime._assessment_owners.lock,batch.runtime._lock,_LOCK:
        pin=_ISSUED.get(batch)
        if (pin is None or _issued_batch_current(batch.runtime,batch) is not batch
                or pin[14].is_set()):
            raise ValueError("original_batch_return_retired_or_reused")
        pin[14].set()
        batch.returned=(response,tuple(ref(value) for value in original))
        if len(_RESULTS)+len(original)>16384:
            raise ValueError("original_batch_result_budget")
        for index,(member,outcome) in enumerate(zip(batch.members,original)):
            # Error fallback rows are not an accepted member response.
            if outcome.status not in (_AUDIT_STATUS_CLEAN,_AUDIT_STATUS_SUSPICIOUS):
                continue
            matches=[row for row in parsed_rows if type(row) is dict
                and row.get("file")==member.context["file"]
                and row.get("function")==member.context["function"]
                and type(row.get("line_start")) is int
                and row["line_start"]==member.context["line_start"]]
            if len(matches)!=1:
                continue
            key=id(outcome)
            def gone(reference, key=key):
                with _LOCK:
                    prior=_RESULTS.get(key)
                    if prior is not None and prior.result_ref is reference:
                        _RESULTS.pop(key,None)
            ticket=_ReturnedMember(member,batch,ref(outcome,gone),response,index,
                member.input.material,Event(),_result_values(outcome))
            _RESULTS[key]=ticket


def _result_values(outcome):
    return tuple(getattr(outcome,name) for name in ("file","function","status","body",
        "cost_usd","model","duration_s","evidence_tool"))




def _wrap_original_full_review(runtime, review_fn):
    """Standalone original-unit composition; normal executor uses same route."""
    from functools import wraps
    selected=runtime.wrap_primary_source_review(review_fn)
    @wraps(review_fn)
    def full(outcome,ctx,config):
        with _LOCK:
            ticket=_RESULTS.get(id(outcome))
            if ticket is None or ticket.result_ref() is not outcome:
                raise ValueError("original_full_member_unavailable")
        gap={"file":ticket.member.origin.file,"name":ticket.member.origin.function,
             "line_start":ticket.member.origin.line_start}
        with original_full_member_route(config,outcome,ticket.member.context,gap):
            return runtime.wrap_unit(lambda original_gap:selected(ctx,config))(gap)
    return full


# Original Full return registration is a separate family. The active factory
# context can tag only its genuine decoder-produced requests before any queue
# consumer can mistake them for ordinary requests.
from contextvars import ContextVar
_FULL_INVOCATION = ContextVar("original_full_member_invocation",default=None)
_FULL_TAGS = {}  # type: dict[int, tuple[object, ...]]
_FULL_UNIONS = WeakKeyDictionary()  # type: WeakKeyDictionary[OriginalFullQuestionUnion, tuple[object, ...]]
# Weak original-outcome DENIAL records: a failed return/union join must not
# silently re-enter legacy publication. These records never issue permission.
_FULL_NATIVE_OUTCOMES = {}  # type: dict[int, tuple[object, ...]]


def _tag_original_full_requests(runtime, origin, ctx, requests):
    from weakref import ref
    from .primary_review_input import original_input_lifetime_current
    state=_FULL_INVOCATION.get()
    if state is None or state[0] is not runtime or state[2] is not ctx:
        return False
    ticket=state[1]
    key=ticket.member.key
    with runtime._assessment_owners.lock,runtime._lock,_LOCK:
        observed=runtime._primary_source_observations.get(key)
        if (observed is None or observed[0] is ticket.member.owner
                or observed[0].generation!=ticket.member.owner.generation+1
                or observed[0].pass_id!=origin.pass_id
                or observed[1].origin is not origin
                or not original_input_lifetime_current(observed[1],ctx)
                or runtime._resume_original_issued_unit(key) is None):
            raise ValueError("original_full_request_owner_unavailable")
        if len(_FULL_TAGS)+len(requests)>65536:
            raise ValueError("original_full_request_budget")
        for request in requests:
            if request.origin is not origin:
                raise ValueError("original_full_request_origin_mismatch")
            # Registry keys are the exact actual frozen request objects;
            # dataclass equality/copies do not establish membership.
            key=id(request)
            def gone(reference,key=key):
                with _LOCK:
                    previous=_FULL_TAGS.get(key)
                    if previous is not None and previous[0] is reference:
                        _FULL_TAGS.pop(key,None)
            _FULL_TAGS[key]=(ref(request,gone),ref(runtime),ref(ticket),
                ref(observed[1]),request.request_id)
        state[3].extend(requests)
        state[4]=observed
    return True


def original_full_request_pending(runtime, request):
    # Exact original tags establish family. Looking up its registered ID here
    # is DENIAL ONLY: copying a Full request must not make it ordinary.
    with runtime._lock:
        registered=runtime._requests.get(request.request_id)
        with _LOCK:
            for candidate in (request,registered):
                if candidate is None:continue
                tag=_FULL_TAGS.get(id(candidate))
                if tag is not None and tag[0]() is candidate and tag[1]() is runtime:
                    return True
    return False


@dataclass(frozen=True, eq=False)
class OriginalFullQuestionUnion:
    origin: object
    requests: tuple
    raw_fields_json: tuple
    caller_inputs: tuple
    _native_return: object
    _producer_material: object
    @property
    def publication_state(self):
        from .original_full_publication import _original_union_publication_state
        return _original_union_publication_state(self)

    @property
    def authority(self):
        return False

    @property
    def source_verified(self):
        return False


def _capture_full_union(runtime, ticket, ctx, outcome, state):
    from .primary_review_input import original_input_lifetime_current
    if state[5]["failed"] or state[5]["outcome"] is not outcome or state[5]["normalized"] is not outcome.review_result:
        first=state[5].get('first_failure')
        if first is not None:
            raise ValueError("original_full_return_not_native_producer_issued:"+first[0]) from first[1]
        raise ValueError("original_full_return_not_native_producer_issued")
    observed=state[4]
    if observed is None or observed[2] is not outcome or type(outcome.review_result) is not dict:
        raise ValueError("original_full_return_not_observed")
    receipt=observed[1]
    if not receipt.current(ctx):
        raise ValueError("original_full_return_input_changed")
    raw=_original_question_fields(outcome.review_result)
    original_pin=state[5]["outcome_pin"]
    if (type(original_pin) is not tuple or len(original_pin)!=3
            or original_pin[:2]!=(id(outcome),raw)
            or type(original_pin[2]) is not _NormalizedOutcomeMaterial
            or not _normalized_outcome_material_current(outcome,original_pin[2])):
        raise ValueError("original_full_return_normalized_material_mutated")
    producer_material=original_pin[2]  # Retain the actual producer's witness object.
    with runtime._assessment_owners.lock,runtime._lock:
        if (runtime._primary_source_observations.get(ticket.member.key) is not observed
                or not original_input_lifetime_current(receipt,ctx)
                or any(runtime._requests.get(r.request_id) is not r
                    and runtime._caller_requests.get(r.request_id) is not r for r in state[3])):
            raise ValueError("original_full_question_identity_changed")
        callers=tuple(runtime._caller_answers[r.request_id] for r in state[3]
                      if r.request_id in runtime._caller_answers)
        native_returns=tuple(value for value in state[5]['native_returns']
            if value.response is state[5]['sdk'][-1][0] and value.valid
                and value.metadata is state[5]['sdk'][-1][6])
        if len(native_returns)!=1:
            raise ValueError("original_full_native_metadata_return_ambiguous")
        native=native_returns[0]
        if not _normalized_outcome_material_current(outcome,producer_material):
            raise ValueError("original_full_return_material_changed_after_source_measurement")
        union=OriginalFullQuestionUnion(receipt.origin,tuple(state[3]),raw,callers,native,producer_material)
        from weakref import ref
        with _LOCK:
            _FULL_UNIONS[union]=(ref(runtime),ref(ticket),ref(receipt),ref(outcome),
                union.origin,union.requests,union.raw_fields_json,union.caller_inputs,
                native.metadata,ref(native),ref(producer_material))
        runtime._original_full_question_unions[receipt.origin.pass_id]=(ticket,receipt,outcome,union)
    return union


def extend_original_full_source_context(runtime, requests, plan):
    """Add the exact retained caller-source union to each original Full question.

    This is preparation DATA only. It does not publish or schedule a Full
    request; the ordinary producer explicitly rejects this family.
    """
    from .caller_review_context import validate_caller_context
    from core.concepts.subject_study import SubjectMaterial
    from .refutation_source import capture_source_identity
    for request in requests:
        if not original_full_request_pending(runtime,request):
            continue
        with runtime._lock:
            record=_original_full_union_record(runtime,request)
            if record is None:
                raise ValueError("original_full_question_union_unavailable")
            union=record[3]
        if capture_source_identity(runtime.target_root,request.origin.file)!=request.origin.source_identity:
            raise ValueError("original_full_question_source_changed")
        fragments=list(plan.request_context.get(request.request_id,()))
        # Preserve caller requests, IDs, kinds and statuses in union.requests;
        # only actually measured ready/partial material enters source text.
        for answer in union.caller_inputs:
            material=answer.material
            if material is None:
                continue
            admitted,_=validate_caller_context(answer,runtime.target_root)
            if not admitted:
                raise ValueError("original_full_caller_input_changed")
            identity=material.source_identity
            material_id="full-caller:"+answer.request_id
            text=material.source
            fragment=SubjectMaterial(material_id,material.file,material.line_start,
                material.function,text,material.truncated,source_root="target")
            # Never key a question by its text or subject. Two caller request
            # IDs retain distinct fragments even for identical source bytes.
            fragments.append(fragment)
            plan.expected[material_id]=identity
        with runtime._lock:
            if runtime._original_full_question_unions.get(request.origin.pass_id) is not record:
                raise ValueError("original_full_union_replaced")
        plan.request_context[request.request_id]=tuple(fragments)


def _mark_batch_unknown(runtime,batch):
    with runtime._lock:
        runtime._unknown_calls.update(tuple(m.key for m in batch.members))

_FULL_ROUTE = ContextVar("original_glance_full_route",default=None)


@contextmanager
def original_full_member_route(config, outcome, original_context, gap):
    """Exact executor escalation seam, before its original unit wrapper."""
    with _LOCK:
        ticket=_RESULTS.get(id(outcome))
        if (ticket is None or ticket.result_ref() is not outcome
                or ticket.member.context is not original_context
                or ticket.batch.config is not config):
            raise ValueError("original_full_route_not_issued")
    member=ticket.member
    if (type(gap) is not dict or (gap.get("file"),gap.get("name"),gap.get("line_start",0))!=member.key):
        raise ValueError("original_full_route_task_mismatch")
    token=_FULL_ROUTE.set((ticket,config,gap,Event()))
    try:
        yield
    finally:
        _FULL_ROUTE.reset(token)


@contextmanager
def original_full_selected_invocation(runtime,ctx,config):
    """Join the actual original worker context to the actual escalation task."""
    route=_FULL_ROUTE.get()
    if route is None:
        from .original_full_publication import original_full_continuation_ticket
        ticket=original_full_continuation_ticket(runtime,ctx,config)
        if ticket is None:
            yield
            return
        state=[runtime,ticket,ctx,[],None,{"observers":[],"sdk":[],
            "normalizing":None,"normalized":None,"outcome":None,"outcome_pin":None,"failed":False,"native_returns":[]}]
        token=_FULL_INVOCATION.set(state)
        try:
            yield
        finally:
            _FULL_INVOCATION.reset(token)
        return
    ticket,original_config,gap,used=route
    from .accounting_readiness import continuation_accounting_refusal
    from .knowledge_calls import KnowledgeCallRefused
    accounting_reason=continuation_accounting_refusal(config)
    if accounting_reason:
        raise KnowledgeCallRefused(accounting_reason)
    from .primary_review_input import _material
    from .refutation_source import capture_source_identity
    from .assessment_publication import _RUN_OWNER_LOCK
    if (ticket.batch.runtime is not runtime or config is not original_config
            or _material(ctx)!=ticket.material
            or capture_source_identity(runtime.target_root,ticket.member.origin.file)
                !=ticket.member.origin.source_identity):
        raise ValueError("original_full_selected_source_changed")
    with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock,_LOCK:
        issued=runtime._resume_original_issued_unit(ticket.member.key)
        outcome=ticket.result_ref()
        if (used.is_set() or ticket.claimed.is_set() or outcome is None
                or _RESULTS.get(id(outcome)) is not ticket
                or _result_values(outcome)!=ticket.result_values
                or issued is None or issued.lease.key!=ticket.member.key
                or ticket.member.key in runtime._unknown_calls
                or runtime._assessment_owners.current.get(ticket.member.key) is not ticket.member.owner
                or runtime._accounting_config is not config
                or _material(ctx)!=ticket.material):
            raise ValueError("original_full_selected_unit_unavailable")
        used.set()
        ticket.claimed.set()
    state=[runtime,ticket,ctx,[],None,{"observers":[],"sdk":[],
        "normalizing":None,"normalized":None,"outcome":None,"outcome_pin":None,"failed":False,"native_returns":[]}]
    token=_FULL_INVOCATION.set(state)
    try:
        yield
    finally:
        _FULL_INVOCATION.reset(token)


def capture_original_full_selected_return(runtime,ctx,outcome):
    state=_FULL_INVOCATION.get()
    if state is not None and state[0] is runtime and state[2] is ctx:
        return _capture_full_union(runtime,state[1],ctx,outcome,state)
    return None

_INVENTORY_CAPTURE = ContextVar("original_post_inventory_capture",default=None)


def attach_original_run_inventory(runtime, config, inventory):
    """Called by the original post-inventory orchestrator producer only."""
    from .knowledge_resume_normal import original_normal_runtime
    from .knowledge_resume_runtime_hooks import original_controller
    if (type(inventory) is not dict or original_normal_runtime(config) is not runtime
            or runtime._accounting_config is not config or original_controller(runtime) is None):
        raise ValueError("original_run_inventory_producer_unavailable")
    capture=object()
    token=_INVENTORY_CAPTURE.set((capture,runtime,config,inventory))
    try:
        return runtime.install_original_caller_inventory(config,inventory,_capture=capture)
    finally:
        _INVENTORY_CAPTURE.reset(token)


def _original_inventory_capture_current(runtime, config, inventory, capture):
    current=_INVENTORY_CAPTURE.get()
    return (current is not None and current[0] is capture and current[1] is runtime
            and current[2] is config and current[3] is inventory)


def original_full_focus_files(runtime, request):
    """Actual measured caller files, not filename hints from model rows."""
    if not original_full_request_pending(runtime,request):
        return ()
    from .caller_review_context import validate_caller_context
    from .refutation_source import capture_source_identity
    with runtime._lock:
        record=_original_full_union_record(runtime,request)
        if record is None:
            raise ValueError("original_full_focus_union_missing")
        answers=record[3].caller_inputs
    if capture_source_identity(runtime.target_root,request.origin.file)!=request.origin.source_identity:
        raise ValueError("original_full_focus_origin_changed")
    result=[]
    for answer in answers:
        if answer.material is None:continue
        admitted,_=validate_caller_context(answer,runtime.target_root)
        if not admitted:raise ValueError("original_full_focus_caller_changed")
        result.append(runtime.target_root/answer.material.file)
    with runtime._lock:
        if runtime._original_full_question_unions.get(request.origin.pass_id) is not record:
            raise ValueError("original_full_focus_union_replaced")
    return tuple(dict.fromkeys(result))


def _original_full_union_identity_record(runtime,union):
    if type(union) is not OriginalFullQuestionUnion:
        return None
    # Caller holds the original runtime lock. All checks are pure identities;
    # physical caller/origin measurements occur after this function returns.
    record=runtime._original_full_question_unions.get(union.origin.pass_id)
    if (type(record) is not tuple or len(record)!=4 or type(record[3]) is not OriginalFullQuestionUnion
            or record[3] is not union):
        return None
    with _LOCK:
        pin=_FULL_UNIONS.get(union)
        if (pin is None or pin[0]() is not runtime or pin[1]() is not record[0]
                or pin[2]() is not record[1] or pin[3]() is not record[2]
                or union.origin is not pin[4] or union.requests is not pin[5]
                or union.raw_fields_json is not pin[6] or union.caller_inputs is not pin[7]
                or pin[10]() is None or union._producer_material is not pin[10]()
                or not _normalized_outcome_material_current(record[2],pin[10]())
                or runtime._closed or runtime._assessment_owners.current.get(record[0].member.key)
                    is not record[1].owner
                or pin[9]() is None or union._native_return is not pin[9]()
                or pin[9]().metadata is not pin[8]
                or _native_metadata(pin[9]().response)!=pin[8]
                or type(record[2].cost_usd) is not float or record[2].cost_usd!=pin[8][0]
                or type(record[2].model) is not str or record[2].model!=pin[8][1]
                or any(runtime._caller_answers.get(answer.request_id) is not answer
                       for answer in union.caller_inputs)):
            return None
    return record


def _original_full_union_record(runtime,request):
    record=runtime._original_full_question_unions.get(request.origin.pass_id)
    if type(record) is not tuple or len(record)!=4:
        return None
    current=_original_full_union_identity_record(runtime,record[3])
    return current if current is record and any(value is request for value in record[3].requests) else None


def remember_original_full_unit_observer(runtime,key,client,scope,observer):
    state=_FULL_INVOCATION.get()
    if state is None or state[0] is not runtime:
        return
    from .knowledge_calls import _current
    from .knowledge_resume_auxiliary import _OriginalAuxiliaryObservation
    if (key!=state[1].member.key or _current.get() is not scope
            or type(observer) is not _OriginalAuxiliaryObservation
            or observer.runtime is not runtime or observer.scope is not scope
            or observer.client is not client):
        raise ValueError("original_full_unit_observer_mismatch")
    capture=state[5]
    capture['observers'].append(observer)
    if len(capture['observers'])>16:
        raise ValueError("original_full_observer_budget")


def record_original_full_sdk_return(client,response,result,*,cost,model):
    """Lexical maintained _single_pass join, NOT an SDK DTO identity claim."""
    state=_FULL_INVOCATION.get()
    if state is None:return
    runtime,ticket,ctx=state[:3]
    from .knowledge_calls import _current
    from .primary_review_input import native_primary_input
    scope=_current.get()
    receipt=native_primary_input(ctx)  # Actual physical read outside SDK gate.
    capture=state[5]
    returns=[value for value in capture['native_returns'] if value.response is response
        and value.client is client and value.scope is scope and value.method=='generate_structured'
        and value.valid and not value.consumed.is_set()]
    if (receipt is None or client is not runtime._accounting_config.llm_budget_client
            or len(returns)!=1 or runtime._resume_original_issued_unit(ticket.member.key) is None):
        raise ValueError("original_full_sdk_return_owner_missing")
    native=returns[0]
    native.consumed.set()
    if native.result is not result or _native_result_witness(result)!=native.witness:
        raise ValueError('original_full_sdk_coerce_replaced_result')
    from core.llm.budget_errors import LLMCallAdmissionRefused
    try:
        current_metadata=_native_metadata(response)
    except (ValueError,OverflowError) as error:
        raise LLMCallAdmissionRefused('original_full_sdk_native_metadata_invalid') from error
    if (native.metadata is None or current_metadata!=native.metadata
            or type(cost) is not float or cost!=native.metadata[0]
            or type(model) is not str or model!=native.metadata[1]):
        from core.llm.budget_errors import LLMCallAdmissionRefused
        raise LLMCallAdmissionRefused('original_full_sdk_coerce_replaced_native_metadata')
    observer=native.observer
    if not any(value is observer for value in capture['observers']):
        raise ValueError('original_full_sdk_observer_not_issued')
    observer._current()
    with observer._lock:
        returned=tuple((dict(value['identity']),value['receipt']) for value in observer._accepted.values()
                       if value['returned'] and not value['pending'])
    if not returned:
        raise ValueError("original_full_sdk_return_without_actual_response")
    if len(capture['sdk'])>=16:
        raise ValueError("original_full_sdk_return_budget")
    capture['sdk'].append((response,result,receipt,scope,observer,returned,native.metadata))


def original_full_normalizing(result):
    state=_FULL_INVOCATION.get()
    if state is None:return
    capture=state[5]
    if not capture['sdk'] or capture['sdk'][-1][1] is not result:
        raise ValueError("original_full_normalization_not_original_result")
    capture['normalizing']=result


def original_full_normalized(result):
    state=_FULL_INVOCATION.get()
    if state is None:return
    capture=state[5]
    if (not capture['sdk'] or capture['normalizing'] is not capture['sdk'][-1][1]
            or type(result) is not dict):
        raise ValueError("original_full_normalized_result_unavailable")
    capture['normalized']=result


def record_original_full_outcome(ctx,config,result,outcome):
    state=_FULL_INVOCATION.get()
    if state is None:return
    from .primary_review_input import native_primary_input
    _remember_original_full_outcome_denial(state[0],ctx,config,outcome,state)
    capture=state[5]
    if (state[2] is not ctx or state[0]._accounting_config is not config
            or capture['normalized'] is not result or outcome.review_result is not result
            or not capture['sdk'] or native_primary_input(ctx) is not capture['sdk'][-1][2]):
        raise ValueError("original_full_outcome_not_original_native_return")
    metadata=capture['sdk'][-1][6]
    from core.llm.budget_errors import LLMCallAdmissionRefused
    try:
        current_metadata=_native_metadata(capture['sdk'][-1][0])
    except (ValueError,OverflowError) as error:
        raise LLMCallAdmissionRefused('original_full_outcome_native_metadata_invalid') from error
    if (type(outcome.cost_usd) is not float or outcome.cost_usd!=metadata[0]
            or type(outcome.model) is not str or outcome.model!=metadata[1]
            or current_metadata!=metadata):
        from core.llm.budget_errors import LLMCallAdmissionRefused
        raise LLMCallAdmissionRefused("original_full_outcome_native_metadata_changed")
    producer_material=_normalized_outcome_material(outcome)
    pin=(id(outcome),_original_question_fields(result),producer_material)
    if capture['outcome'] is not None:
        raise ValueError("original_full_outcome_already_returned")
    capture['outcome_pin']=pin
    capture['outcome']=outcome


def _contained_full_observation(operation):
    from functools import wraps
    @wraps(operation)
    def observed(*args,**kwargs):
        state=_FULL_INVOCATION.get()
        if state is None:return None
        from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
        try:
            return operation(*args,**kwargs)
        except (LLMBudgetExceededError,LLMCallAdmissionRefused):
            raise
        except Exception as error:
            # Retain the first ORIGINAL private refusal and fixed operation
            # name for exception chaining only. Never serialize response data,
            # keys, headers or arbitrary error repr into a public result.
            if state[5].get('first_failure') is None:
                state[5]['first_failure']=(operation.__name__,error)
            state[5]['failed']=True
            return None
    return observed

remember_original_full_unit_observer=_contained_full_observation(remember_original_full_unit_observer)
record_original_full_sdk_return=_contained_full_observation(record_original_full_sdk_return)
original_full_normalizing=_contained_full_observation(original_full_normalizing)
original_full_normalized=_contained_full_observation(original_full_normalized)
record_original_full_outcome=_contained_full_observation(record_original_full_outcome)


def _original_question_fields(result):
    if type(result) is not dict:
        raise ValueError("original_full_question_result_type")
    rows=[]
    for field in ("reading_list","language_reference_requests","caller_context_requests"):
        data=json.dumps(result.get(field,[]),ensure_ascii=False,separators=(",",":"),allow_nan=False)
        if len(data.encode())>256*1024:
            raise ValueError("original_full_question_field_budget")
        rows.append((field,data))
    return tuple(rows)


def record_original_batch_sdk_return(batch,response):
    """Actual lexical SDK return DATA; no source/member result authority."""
    from .knowledge_calls import _current
    with _LOCK:
        pin=_ISSUED.get(batch)
        if (pin is None or batch.runtime is not pin[0] or batch.client is not pin[3]
                or batch.store is not pin[4] or batch.scope is not pin[8]
                or _current.get() is not pin[8] or pin[8].closed.is_set()
                or pin[16] is None or pin[16][0].response is not response
                or pin[16][0].method!='generate' or not pin[16][0].valid):
            raise ValueError("original_batch_sdk_return_not_original_invocation")


def _finish_original_batch_accounting(runtime,batch,original_keys):
    """Keep ALL native units unknown when original work remains unsettled.

    This independent DATA check never turns known fees into a model response.
    It requires the lexical actual SDK return AND every exact attempt response.
    """
    import sys
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    primary=sys.exception()
    try:
        with _LOCK:
            pin=_ISSUED.get(batch)
            if pin is None:return
            receipts=pin[15]
            if not receipts:return
            observer=pin[11]
            store=pin[4]
            keys=tuple(member.key for member in pin[6])
            known=pin[16] is not None and observer is not None
        if known:
            with observer._lock:
                attempts=tuple((key,dict(value['identity']),value['pending'],value['returned'])
                               for key,value in observer._accepted.items())
            known=(len(attempts)==len(receipts) and all(not pending and returned
                   for _,_,pending,returned in attempts))
            with store._lock:
                known=known and not store.gap and all(
                    attempt_id in store._rows and store._rows[attempt_id]['billing_state']=='reported'
                    and store._rows[attempt_id]['work_id']==pin[5]
                    and tuple(store._rows[attempt_id]['beneficiaries'])==tuple(identity['beneficiaries'])
                    for attempt_id,identity,_,_ in attempts)
        if not known:
            with runtime._lock:runtime._unknown_calls.update(keys)
    except BaseException as error:
        # Independent best-effort denial and exact original/first-terminal
        # priority. A second cleanup stop must not replace an existing stop.
        errors=[(error,error.__traceback__)]
        try:
            with runtime._lock:runtime._unknown_calls.update(original_keys)
        except BaseException as secondary:
            errors.append((secondary,secondary.__traceback__))
        def terminal(value):
            return not isinstance(value,Exception) or isinstance(value,(LLMBudgetExceededError,LLMCallAdmissionRefused))
        if primary is not None and terminal(primary):
            selected=None
        else:
            selected=next((item for item in errors if terminal(item[0])),None)
        if primary is not None:
            try:BaseException.add_note(primary,"Original batch accounting cleanup was uncertain")
            except BaseException:pass
        if selected is not None:
            raise BaseException.with_traceback(selected[0],selected[1]) from primary
        # Ordinary bookkeeping faults preserve the already returned original
        # result, but the selected beneficiaries remain unknown where writable.

_ACTIVE_BATCH = ContextVar('original_native_batch_scope',default=None)
_NATIVE_DELEGATES = {}  # type: dict[int, tuple[object, ...]]


@dataclass(frozen=True,eq=False)
class _NativeReturn:
    client: object
    store: object
    scope: object
    observer: object
    delegate: object
    method: str
    response: object
    result: object
    witness: str | None
    consumed: Event
    valid: bool
    metadata: tuple | None = None


def original_member_native_delegate(client,scope,method):
    """Retain a real SDK method ONLY for an actually issued native family."""
    batch=_ACTIVE_BATCH.get()
    state=_FULL_INVOCATION.get()
    if batch is None and state is None:
        from .knowledge_study import _original_full_source_native_delegate
        return _original_full_source_native_delegate(client,scope,method)
        # Unowned/custom-client behavior remains unchanged when no private
        # original Full-question source occurrence is active.
    from .knowledge_calls import _current
    from core.llm.client import _original_native_generation_delegate
    if _current.get() is not scope:
        raise ValueError('original_native_delegate_scope_missing')
    if batch is not None:
        if (_issued_batch_current(batch.runtime,batch) is not batch
                or batch.scope is not scope or batch.client is not client):
            raise ValueError('original_native_batch_delegate_unavailable')
        runtime=batch.runtime;family=batch
    else:
        from .primary_review_input import native_primary_input
        runtime=state[0];family=state[1]
        receipt=native_primary_input(state[2])
        if (receipt is None or runtime._resume_original_issued_unit(family.member.key) is None
                or runtime._accounting_config.llm_budget_client is not client):
            raise ValueError('original_native_full_delegate_unavailable')
    # This closure was made by the actual SDK module loader. It rejects both
    # public instance wrappers and changed class methods BEFORE native debit.
    bound=_original_native_generation_delegate(client,method)
    claim=object()
    def invoke(*args,**kwargs):
        # The private closure performs the real call itself; there is no
        # caller-set "called" flag or public report accepted as invocation.
        observer=kwargs.get('accounting_attempt_observer')
        if batch is not None:
            with _LOCK:
                original=_ISSUED.get(batch)
                issued_observer=original is not None and original[11] is observer
        else:
            issued_observer=any(value is observer for value in state[5]['observers'])
        if (observer is None or not issued_observer
                or observer.scope is not scope or observer.client is not client):
            from .knowledge_calls import KnowledgeCallRefused
            keys=tuple(member.key for member in batch.members) if batch is not None else (family.member.key,)
            with runtime._lock:runtime._unknown_calls.update(keys)
            raise KnowledgeCallRefused('original_native_observer_missing')
        response=bound(*args,**kwargs)
        _record_original_member_native_return(client,scope,method,invoke,observer,response,_claim=claim)
        return response
    from weakref import ref
    key=id(invoke)
    def gone(reference):
        with _LOCK:
            previous=_NATIVE_DELEGATES.get(key)
            if previous is not None and previous[0] is reference:
                _NATIVE_DELEGATES.pop(key,None)
    with _LOCK:
        _NATIVE_DELEGATES[key]=(ref(invoke,gone),ref(client),ref(scope),method,
            bound.__func__,ref(runtime),ref(family),Event(),claim,bound)
    return invoke


def _native_result_witness(result):
    # Exact builtin bounded JSON before hashing/encoding: no custom protocols.
    import math
    pending=[(result,0)];nodes=chars=0
    while pending:
        value,depth=pending.pop();nodes+=1
        if nodes>20000 or depth>16:raise ValueError('original_native_result_tree_budget')
        kind=type(value)
        if kind is str:
            chars+=len(value)
            if chars>2*1024*1024:raise ValueError('original_native_result_text_budget')
        elif kind is dict:
            if len(value)>20000 or any(type(key) is not str for key in value):
                raise ValueError('original_native_result_mapping')
            if len(pending)+nodes+2*len(value)>20000:raise ValueError('original_native_result_allocation_budget')
            pending.extend((item,depth+1) for pair in value.items() for item in pair)
        elif kind is list:
            if len(value)>20000:raise ValueError('original_native_result_sequence')
            if len(pending)+nodes+len(value)>20000:raise ValueError('original_native_result_allocation_budget')
            pending.extend((item,depth+1) for item in value)
        elif kind is int:
            if value.bit_length()>127:raise ValueError('original_native_result_integer')
        elif kind is float:
            if not math.isfinite(value):raise ValueError('original_native_result_float')
        elif value is not None and kind is not bool:
            raise ValueError('original_native_result_non_json')
    digest=sha256();size=0
    for piece in json.JSONEncoder(ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).iterencode(result):
        data=piece.encode();size+=len(data)
        if size>2*1024*1024:raise ValueError('original_native_result_byte_budget')
        digest.update(data)
    return digest.hexdigest()


def _record_original_member_native_return(client,scope,method,delegate,observer,response,*,_claim=None):
    """Same actual retained-delegate return, before any caller coercion."""
    from .knowledge_calls import _current,KnowledgeCallRefused
    from core.llm.client import _original_native_generation_delegate
    from core.llm.providers import LLMResponse,StructuredResponse
    batch=_ACTIVE_BATCH.get();state=_FULL_INVOCATION.get()
    with _LOCK:
        pin=_NATIVE_DELEGATES.get(id(delegate))
        if (pin is None or pin[0]() is not delegate or pin[1]() is not client
                or pin[2]() is not scope or pin[3]!=method or pin[8] is not _claim
                or _current.get() is not scope or pin[7].is_set()):
            raise KnowledgeCallRefused('original_native_return_delegate_not_issued')
        pin[7].set()  # Never hand the same private return out twice.
    runtime=pin[5]()
    family=pin[6]()
    valid=True;witness=None;result=None;metadata=None
    try:
        metadata=_native_metadata(response)
        if method=='generate_structured':
            if type(response) is not StructuredResponse:
                raise ValueError('original_native_structured_return_type')
            result=object.__getattribute__(response,'result')
            if type(result) is not dict:raise ValueError('original_native_result_type')
            witness=_native_result_witness(result)
        else:
            if type(response) is not LLMResponse or type(response.content) is not str:
                raise ValueError('original_native_text_return_type')
            result=response.content
            witness=sha256(result.encode()).hexdigest()
        current=_original_native_generation_delegate(client,method)
        if current.__func__ is not pin[4] or current.__self__ is not client:
            raise ValueError('original_native_delegate_changed_after_return')
    except Exception:
        valid=False
    record=_NativeReturn(client,client._attempt_reservation_store,scope,observer,pin[9],
        method,response,result,witness,Event(),valid,metadata)
    if batch is not None and family is batch:
        with _LOCK:
            original=_ISSUED.get(batch)
            if original is not None:_ISSUED[batch]=(*original[:16],(record,))
    elif state is not None and state[1] is family and state[0] is runtime:
        state[5]['native_returns'].append(record)
    else:
        valid=False
    if not valid:
        if runtime is not None:
            keys=tuple(member.key for member in batch.members) if batch is not None else (family.member.key,)
            with runtime._lock:runtime._unknown_calls.update(keys)
        refused=KnowledgeCallRefused('original_native_return_binding_changed')
        refused._original_native_return=record  # Retained DATA, never a publication grant.
        raise refused


def _original_full_publication_candidate(outcome):
    """Exact original native outcome only; copying fields never selects Full."""
    with _LOCK:
        candidates=tuple(_FULL_UNIONS.items())
    for union,pin in candidates:
        if pin[3]() is not outcome:
            continue
        runtime=pin[0]()
        if runtime is None:
            raise ValueError("original_full_native_publication_runtime_retired")
        with runtime._lock:
            record=runtime._original_full_question_unions.get(union.origin.pass_id)
            if record is None or record[3] is not union or record[2] is not outcome:
                raise ValueError("original_full_native_publication_record_changed")
            if _original_full_union_identity_record(runtime,union) is not record:
                raise ValueError("original_full_native_publication_identity_changed")
            return runtime,record
    with _LOCK:
        known=_FULL_NATIVE_OUTCOMES.get(id(outcome))
        if known is not None and known[0]() is outcome:
            raise ValueError("original_full_native_outcome_not_issued_for_publication")
    return None


def _native_metadata(response):
    """Immutable original builtin metadata, measured at actual SDK return."""
    import math
    from core.llm.providers import LLMResponse,StructuredResponse
    if type(response) not in (LLMResponse,StructuredResponse):
        raise ValueError("original_native_metadata_response_type")
    cost=object.__getattribute__(response,'cost')
    model=object.__getattribute__(response,'model')
    provider=object.__getattribute__(response,'provider')
    if (type(cost) not in (int,float) or not math.isfinite(cost) or cost<0
            or type(model) is not str or len(model)>1024
            or type(provider) is not str or len(provider)>1024):
        raise ValueError("original_native_metadata_shape")
    return (float(cost),model,provider)


@dataclass(frozen=True,eq=False)
class _NormalizedOutcomeMaterial:
    witness: str
    opaque: tuple
    fields_witness: str
    result_witness: str
    without_runtime_history: str
    result: object
    normalized_original: object = None
    runtime_annotation: object = None


def _normalized_outcome_material(outcome):
    """Immutable witness of actual producer output AFTER legitimate normalization.

    Capture occurs once at the maintained ReviewOutcome construction hook.
    Presentation-only line/function_qualified stamping remains source/gap-bound
    at the canonical collector; it cannot change normalized semantic material.
    No publication-time snapshot can replace this original witness.
    """
    from .orchestrator import ReviewOutcome
    if type(outcome) is not ReviewOutcome:
        raise ValueError("original_full_normalized_outcome_type")
    fields=("file","function","status","body","hypothesis","hypotheses", 
        "evidence_tool","cost_usd","model","duration_s","tokens_in","tokens_out",
        "cache_read_tokens","cache_write_tokens","error_class","context_reduced",
        "reused","reused_from_run","reused_source_anchor","provisional","verification_tier",
        "clean_basis","semantic_confidence","provenance_all_trusted","caller_attributed",
        "attributed_caller")
    values={name:object.__getattribute__(outcome,name) for name in fields}
    for name in ("tools_dispatched","tools_errored","tools_skipped","tools_inconclusive"):
        value=object.__getattribute__(outcome,name)
        if value is None:
            values[name]=None
        elif type(value) in (set,frozenset) and len(value)<=256 and all(type(item) is str for item in value):
            values[name]=sorted(value)
        else:
            raise ValueError("original_full_normalized_tool_material_type")
    opaque=object.__getattribute__(outcome,"claim_refutations")
    if type(opaque) is not tuple or len(opaque)>256:
        raise ValueError("original_full_normalized_provenance_container_type")
    # Denial-only identity pins; opaque verifier objects are never inspected,
    # generated, or treated as authority by this source producer.
    values["claim_refutation_count"]=len(opaque)
    # Witness normalized source fields independently of the original normalized
    # result so body/hypothesis copies are not encoded twice in one capped
    # envelope. Every value and result retains the existing exact-builtin,
    # depth/node/byte limits; the final fixed-size digest vector adds no input
    # size allowance, output budget or authority.
    field_witnesses={name:_native_result_witness({name:value}) for name,value in values.items()}
    result=object.__getattribute__(outcome,"review_result")
    result_witness=_native_result_witness(result)
    if type(result) is not dict:
        raise ValueError("original_full_normalized_result_type")
    without_runtime_history=_native_result_witness({key:value for key,value in result.items() if key!="review_claims"})
    return _NormalizedOutcomeMaterial(
        _native_result_witness({"fields":field_witnesses,"normalized_result":result_witness}),opaque,
        _native_result_witness(field_witnesses),result_witness,without_runtime_history,result)


def _normalized_outcome_material_current(outcome,original):
    if type(original) is not _NormalizedOutcomeMaterial:
        return False
    current=_normalized_outcome_material(outcome)
    # No equality/custom protocol on opaque original verifier objects. Retain
    # the actual tuple strongly in the union-owned snapshot; global pins remain
    # weak and object IDs are never treated as an authority/replay substitute.
    return (current.witness==original.witness and current.opaque is original.opaque
        and current.result is original.result
        and (original.runtime_annotation is None or (
            type(original.runtime_annotation) is _OriginalRuntimeAnnotation
            and original.normalized_original is original.runtime_annotation.original_material
            and original.runtime_annotation.completed.is_set()
            and original.runtime_annotation.outcome is outcome
            and original.runtime_annotation.outgoing_result is current.result
            and current.result.get('review_claims') is original.runtime_annotation.history)))


def _remember_original_full_outcome_denial(runtime,ctx,config,outcome,state):
    from weakref import ref
    from .orchestrator import ReviewOutcome
    if (state is not _FULL_INVOCATION.get() or state[0] is not runtime
            or state[2] is not ctx or runtime._accounting_config is not config
            or type(outcome) is not ReviewOutcome):
        return
    key=id(outcome)
    def gone(original):
        with _LOCK:
            previous=_FULL_NATIVE_OUTCOMES.get(key)
            if previous is not None and previous[0] is original:
                _FULL_NATIVE_OUTCOMES.pop(key,None)
    with _LOCK:
        previous=_FULL_NATIVE_OUTCOMES.get(key)
        if previous is not None and previous[0]() is outcome:
            return
        _FULL_NATIVE_OUTCOMES[key]=(ref(outcome,gone),ref(runtime))


@dataclass(frozen=True,eq=False)
class _OriginalRuntimeAnnotation:
    runtime: object
    context: object
    config: object
    outcome: object
    origin: object
    attempt_id: str
    receipt: object
    observation: object
    original_material: object
    incoming_result: object
    completed: object
    outgoing_result: object = None
    history: object = None


def begin_original_full_runtime_annotation(runtime,ctx,config,outcome,origin,attempt_id):
    """Actual wrap_review before its fixed copy/history producer, never a DTO."""
    state=_FULL_INVOCATION.get()
    if state is None or state[0] is not runtime or state[2] is not ctx:
        return None
    capture=state[5]
    pin=capture['outcome_pin']
    from .primary_review_input import original_input_lifetime_current
    from .assessment_publication import _RUN_OWNER_LOCK
    if (capture['failed'] or capture['outcome'] is not outcome
            or type(pin) is not tuple or len(pin)!=3
            or capture['normalized'] is not outcome.review_result
            or not _normalized_outcome_material_current(outcome,pin[2])):
        raise ValueError('original_full_runtime_annotation_incoming_not_producer')
    with runtime._lock:
        observed=runtime._primary_source_observations.get(state[1].member.key)
    if (observed is None or observed[2] is not outcome or observed[1].origin is not origin
            or observed[0].attempt_id!=attempt_id or not observed[1].current(ctx)):
        raise ValueError('original_full_runtime_annotation_original_input_unavailable')
    event=_OriginalRuntimeAnnotation(runtime,ctx,config,outcome,origin,attempt_id,
        observed[1],observed,pin[2],outcome.review_result,Event())
    with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock,_LOCK:
        if (state is not _FULL_INVOCATION.get() or capture.get('runtime_annotation') is not None
                or runtime._accounting_config is not config
                or runtime._primary_source_observations.get(state[1].member.key) is not observed
                or not original_input_lifetime_current(event.receipt,ctx)
                or runtime._resume_original_issued_unit(state[1].member.key) is None
                or not _normalized_outcome_material_current(outcome,event.original_material)):
            raise ValueError('original_full_runtime_annotation_original_lifetime_changed')
        capture['runtime_annotation']=event
    return event


def finish_original_full_runtime_annotation(runtime,ctx,config,outcome,origin,attempt_id,event,history):
    if event is None:return
    state=_FULL_INVOCATION.get()
    from .primary_review_input import original_input_lifetime_current
    from .assessment_publication import _RUN_OWNER_LOCK
    if (type(event) is not _OriginalRuntimeAnnotation or state is None or state[0] is not runtime
            or state[2] is not ctx or state[5].get('runtime_annotation') is not event
            or event.runtime is not runtime or event.context is not ctx or event.config is not config
            or event.outcome is not outcome or event.origin is not origin or event.attempt_id!=attempt_id
            or event.completed.is_set() or type(history) is not dict
            or type(outcome.review_result) is not dict or outcome.review_result is event.incoming_result
            or outcome.review_result.get('review_claims') is not history
            or history is event.incoming_result.get('review_claims')):
        raise ValueError('original_full_runtime_annotation_not_original_transition')
    # ONLY the actual Runtime's new descriptive review_claims field may differ.
    # All original outcome values, model material, and native metadata remain
    # fixed. Original incoming model/preexisting history cannot issue this event.
    after=_normalized_outcome_material(outcome)
    original=event.original_material
    if (after.fields_witness!=original.fields_witness or after.opaque is not original.opaque
            or after.without_runtime_history!=original.without_runtime_history
            or _native_result_witness(event.incoming_result)!=original.result_witness):
        raise ValueError('original_full_runtime_annotation_changed_model_material')
    _native_result_witness(history)  # Closed DATA bounds, never proof authority.
    if not event.receipt.current(ctx):
        raise ValueError('original_full_runtime_annotation_source_changed')
    with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock,_LOCK:
        if (state is not _FULL_INVOCATION.get() or state[5].get('runtime_annotation') is not event
                or event.completed.is_set() or runtime._accounting_config is not config
                or runtime._primary_source_observations.get(state[1].member.key) is not event.observation
                or not original_input_lifetime_current(event.receipt,ctx)
                or runtime._resume_original_issued_unit(state[1].member.key) is None
                or not _normalized_outcome_material_current(outcome,after)
                or outcome.review_result.get('review_claims') is not history
                or _native_result_witness(event.incoming_result)!=original.result_witness):
            raise ValueError('original_full_runtime_annotation_final_correspondence_changed')
        event.completed.set()
        object.__setattr__(event,'outgoing_result',outcome.review_result)
        object.__setattr__(event,'history',history)
        processed=replace(after,normalized_original=original,runtime_annotation=event)
        state[5]['normalized']=outcome.review_result
        state[5]['outcome_pin']=(id(outcome),_original_question_fields(outcome.review_result),processed)

begin_original_full_runtime_annotation=_contained_full_observation(begin_original_full_runtime_annotation)
finish_original_full_runtime_annotation=_contained_full_observation(finish_original_full_runtime_annotation)
