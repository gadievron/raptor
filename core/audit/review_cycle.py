"""One owner's bounded knowledge-continuation decisions for a review unit.

The caller retains shared model admission, attempt accounting and outcome
publication. Reserving a packet neither removes an earlier finding nor
turns language/source explanations into evidence. Legacy review stages are
not counted or controlled here until their adapters supply those events.
"""

from __future__ import annotations
from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from .binary_endpoint_registry import SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING

import math
from collections.abc import Callable
from dataclasses import asdict, dataclass
from threading import RLock, Lock
from time import monotonic
from types import MappingProxyType
from uuid import uuid4

from core.concepts.subject_study import SubjectExplanation
from core.language_reference import ReferenceAnswer

from .caller_review_context import CallerContextAnswer, CallerContextRequest
from .binary_review_scope import BinaryInputIdentity, BinaryKnowledgeOrigin, same_review_snapshot
from .knowledge_requests import KnowledgeBatch, KnowledgeOrigin
from .refutation_source import SourceIdentity


@dataclass(frozen=True)
class KnowledgeContinuation:
    pass_id: str
    references: tuple[ReferenceAnswer, ...]
    explanations: tuple[SubjectExplanation, ...]
    delta_ids: tuple[str, ...]
    pending_ids: tuple[str, ...]
    caller_contexts: tuple[CallerContextAnswer, ...] = ()
    external_context_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class KnowledgeCycleEvent:
    event: str
    request_ids: tuple[str, ...] = ()
    reason: str = ""
    pass_id: str = ""


class KnowledgeCycle:
    """Coalesce information without a model router or another model thread.

    Ready data may arrive from study threads, but only the coordinator calls
    ``reserve`` and ``complete``. The absolute coalescing window never moves
    on a duplicate result or a heartbeat. A failed dispatch consumes its
    reserved continuation; it cannot reset counters by asking again.
    """

    def __init__(
        self, origin: KnowledgeOrigin, batch: KnowledgeBatch, *, deadline: float,
        admit_study: Callable[[SubjectExplanation], tuple[bool, str]],
        window: float = 10.0, max_continuations: int = 2, max_model_calls: int = 6,
        admit_caller_context: Callable[[CallerContextAnswer], tuple[bool, str]] | None = None,
    ):
        if any(request.origin != origin for request in batch.accepted):
            raise ValueError("request origin differs from the reviewed snapshot")
        if len({r.request_id for r in batch.accepted}) != len(batch.accepted):
            raise ValueError("duplicate request identity")
        if (not math.isfinite(window) or window < 0 or math.isnan(deadline)
                or type(max_continuations) is not int or max_continuations < 0
                or type(max_model_calls) is not int or max_model_calls < 1):
            raise ValueError("invalid continuation policy")
        self.origin = origin
        self.requests = MappingProxyType({r.request_id: r for r in batch.accepted})
        self.deadline = deadline
        self.window = window
        self.max_continuations = max_continuations
        self.max_model_calls = max_model_calls
        self.started = 0
        self._admit_study = admit_study
        self._admit_caller_context = admit_caller_context
        self.caller_requests: MappingProxyType[str, CallerContextRequest] = MappingProxyType({})
        self._caller_answers: dict[str, CallerContextAnswer] = {}
        self._lock = RLock()
        self._durable_reservation_gate = Lock()
        self._references: dict[str, ReferenceAnswer] = {}
        self._explanations: dict[str, list[SubjectExplanation]] = {}
        self._terminal: set[str] = set()
        self._delta: set[str] = set()
        self._first_ready: float | None = None
        self._active: KnowledgeContinuation | None = None
        self._completed: dict[str, tuple[str, tuple[str, ...], str]] = {}
        self._events: list[KnowledgeCycleEvent] = []
        self._deferred: set[str] = set()
        self._retired = False
        self._external_context: set[str] = set()
        self._external_latest: dict[str, str] = {}

    def _changed(self, request_id: str, now: float) -> None:
        self._delta.add(request_id)
        if self._first_ready is None:
            self._first_ready = now

    def add_requests(self, batch: KnowledgeBatch) -> bool:
        """Attach follow-up requests without renewing a unit's allowance.

        Pass identities remain on individual requests. A different occurrence
        or source snapshot belongs to another review, never this live cycle.
        Admission is atomic so a mixed batch cannot partially change ownership.
        """
        with self._lock:
            origin = self.origin
            for request in batch.accepted:
                candidate = request.origin
                if (self._retired or
                        not same_review_snapshot(candidate, origin)):
                    self._events.append(KnowledgeCycleEvent(
                        "rejected_requests", reason="different_review_snapshot"))
                    return False
            additions = {r.request_id: r for r in batch.accepted}
            if len(additions) != len(batch.accepted) or set(additions) & set(self.caller_requests) or any(
                key in self.requests and self.requests[key] != request
                for key, request in additions.items()
            ):
                self._events.append(KnowledgeCycleEvent(
                    "rejected_requests", reason="conflicting_request_identity"))
                return False
            new_ids = tuple(sorted(set(additions) - set(self.requests)))
            self.requests = MappingProxyType({**self.requests, **additions})
            if new_ids:
                self._events.append(KnowledgeCycleEvent("requests_added", new_ids))
            return True

    def context_delta(self, context_id: str, *, now: float, kind: str = "") -> bool:
        """Offer pipeline-owned context once; never confer evidence authority."""
        if not context_id or not math.isfinite(now):
            raise ValueError("invalid context delta")
        with self._lock:
            if self._retired:
                return False
            if context_id in self._external_context:
                return False
            self._external_context.add(context_id)
            if kind:
                previous = self._external_latest.get(kind)
                if previous is not None:
                    self._delta.discard(previous)
                self._external_latest[kind] = context_id
            self._changed(context_id, now)
            self._events.append(KnowledgeCycleEvent("context_delta", (context_id,)))
            return True

    def _request_ids(self) -> set[str]:
        return set(self.requests) | set(self.caller_requests)

    def add_caller_requests(self, requests: tuple[CallerContextRequest, ...]) -> bool:
        """Share round ownership without treating code requests as knowledge."""
        with self._lock:
            origin = self.origin
            if self._retired or any(
                not same_review_snapshot(r.origin, origin) for r in requests
            ):
                self._events.append(KnowledgeCycleEvent("rejected_caller_requests", reason="different_review_snapshot"))
                return False
            additions = {r.request_id: r for r in requests}
            if (len(additions) != len(requests) or set(additions) & set(self.requests)
                    or any(key in self.caller_requests and self.caller_requests[key] != request
                           for key, request in additions.items())):
                self._events.append(KnowledgeCycleEvent("rejected_caller_requests", reason="conflicting_request_identity"))
                return False
            new_ids = tuple(sorted(set(additions) - set(self.caller_requests)))
            self.caller_requests = MappingProxyType({**self.caller_requests, **additions})
            if new_ids:
                self._events.append(KnowledgeCycleEvent("caller_requests_added", new_ids))
            return True

    def caller_context(self, answer: CallerContextAnswer, *, now: float, changed: bool = True) -> bool:
        """Accept locally supplied code as context, never a review verdict."""
        if not math.isfinite(now):
            raise ValueError("invalid coordinator clock")
        with self._lock:
            request = self.caller_requests.get(answer.request_id)
            if request is None or answer.origin != request.origin:
                self._events.append(KnowledgeCycleEvent("rejected_caller_context", reason="unknown_or_wrong_origin"))
                return False
            if (answer.material is not None
                    and (answer.material.file, answer.material.function, answer.material.line_start) !=
                    (request.caller_file, request.caller_function, request.caller_line)):
                self._events.append(KnowledgeCycleEvent("rejected_caller_context", reason="requested_endpoint_mismatch"))
                return False
            self._terminal.add(answer.request_id)
            previous = self._caller_answers.get(answer.request_id)
            self._caller_answers[answer.request_id] = answer
            if answer.status in ("ready", "partial") and answer.material is not None:
                if self._admit_caller_context is None:
                    self._events.append(KnowledgeCycleEvent(
                        "rejected_caller_context", (answer.request_id,), "caller_context_admission_unavailable"))
                    return False
                admitted, reason = self._admit_caller_context(answer)
                if not admitted:
                    self._events.append(KnowledgeCycleEvent("rejected_caller_context", (answer.request_id,), reason))
                    return False
                if changed and answer != previous:
                    self._changed(answer.request_id, now)
            return True

    def reference(self, answer: ReferenceAnswer, *, now: float) -> bool:
        if not math.isfinite(now):
            raise ValueError("invalid coordinator clock")
        with self._lock:
            request = self.requests.get(answer.request_id)
            if request is None or request.kind != "language_reference":
                self._events.append(KnowledgeCycleEvent("rejected_reference", reason="unknown_or_wrong_kind"))
                return False
            previous = self._references.get(answer.request_id)
            self._references[answer.request_id] = answer
            self._terminal.add(answer.request_id)
            if answer.entries and answer != previous:
                self._changed(answer.request_id, now)
            elif not answer.entries:
                # A withdrawn answer cannot leave useful-work credit behind.
                self._delta.discard(answer.request_id)
                if not self._delta:
                    self._first_ready = None
            return True

    def explanation(self, answer: SubjectExplanation, *, now: float) -> bool:
        if not math.isfinite(now):
            raise ValueError("invalid coordinator clock")
        with self._lock:
            request = self.requests.get(answer.request_id)
            if request is None or request.kind != "target_study":
                self._events.append(KnowledgeCycleEvent("rejected_explanation", reason="unknown_or_wrong_kind"))
                return False
            prior = self._explanations.setdefault(answer.request_id, [])
            if answer in prior:
                return True
            prior.append(answer)
            if answer.status in ("answered", "partial") and answer.explanation and answer.materials:
                admitted, reason = self._admit_study(answer)
                if not admitted:
                    self._events.append(KnowledgeCycleEvent("rejected_explanation", (answer.request_id,), reason))
                    return False
                self._changed(answer.request_id, now)
            return True

    def finished(self, request_id: str) -> bool:
        with self._lock:
            if request_id not in self._request_ids():
                self._events.append(KnowledgeCycleEvent("rejected_completion", reason="unknown_request"))
                return False
            self._terminal.add(request_id)
            return True

    def _defer(self, reason: str) -> None:
        if reason not in self._deferred:
            self._deferred.add(reason)
            self._events.append(KnowledgeCycleEvent("continuation_deferred", tuple(sorted(self._delta)), reason))

    def reserve(self,*,now,current_source,admission,all_model_calls,required_calls=1,
                required_context_ids=(),current_binary=None,before_round_commit=None):
        if before_round_commit is None:
            return self._reserve_legacy(now=now,current_source=current_source,
                admission=admission,all_model_calls=all_model_calls,required_calls=required_calls,
                required_context_ids=required_context_ids,current_binary=current_binary)
        if not callable(before_round_commit):raise TypeError("original round callback required")
        if not self._durable_reservation_gate.acquire(blocking=False):return None
        try:
            return self._reserve_native(now,current_source,admission,all_model_calls,
                required_calls,required_context_ids,current_binary,before_round_commit)
        finally:self._durable_reservation_gate.release()

    def _native_reservation_pin(self):
        return (id(self.origin),self.started,self.deadline,self.window,
            self.max_continuations,self.max_model_calls,self._active,self._retired,self._first_ready,
            tuple(sorted(self._delta)),tuple(sorted(self._terminal)),
            tuple((k,id(v)) for k,v in self._references.items()),
            tuple((k,tuple(id(v) for v in values)) for k,values in self._explanations.items()),
            tuple((k,id(v)) for k,v in self._caller_answers.items()),
            tuple((k,id(v)) for k,v in self.requests.items()),
            tuple((k,id(v)) for k,v in self.caller_requests.items()),
            id(self._admit_study),id(self._admit_caller_context))

    def _reserve_original_binary(self,runtime,ctx,issuance,admission):
        """Finite original binary family; never the nonaccounted legacy path."""
        gate=((_binary_call_args:=(self,runtime,ctx,issuance)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','begin_original_binary_cycle') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id, map(type, dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id, map(type, dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        if not gate.acquire(blocking=False):return None
        try:
            return ((_binary_call_args:=(self,runtime,ctx,issuance,admission)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','reserve_original_binary_cycle') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id, map(type, dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id, map(type, dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id, map(type, dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        finally:
            gate.release()

    def _reserve_native(self,now,current_source,admission,all_model_calls,
                        required_calls,required_context_ids,current_binary,before_round_commit):
        if type(required_calls) is not int or required_calls<1:
            raise ValueError("invalid required call count")
        with self._lock:
            # This initial durable source-only migration does not fabricate
            # native binary identity/closure. Original legacy binary stays intact.
            if isinstance(self.origin,BinaryKnowledgeOrigin) or current_binary is not None:
                return None
            if (not set(required_context_ids)<=(self._delta & self._external_context)
                    or self._active is not None or not self._delta or self._retired):return None
            if not math.isfinite(now):raise ValueError("invalid coordinator clock")
            if now>=self.deadline:self._defer("deadline");return None
            if self.started>=self.max_continuations:self._defer("continuation_limit");return None
            if type(all_model_calls) is not int or all_model_calls<0:
                self._defer("attempt_count_unavailable");return None
            if max(all_model_calls,1+self.started)+required_calls>self.max_model_calls:
                self._defer("model_call_limit");return None
            if self.origin.source_identity is None or current_source!=self.origin.source_identity:
                self._defer("source_identity_unavailable");return None
            first=self._first_ready
            if first is None:return None
            pending=tuple(sorted(self._request_ids()-self._terminal))
            if pending and now<first+self.window:return None
            pin=self._native_reservation_pin()
            delta=set(self._delta)
            refs=tuple(self._references.values())
            answers=tuple((key,tuple(values)) for key,values in self._explanations.items())
            callers=tuple(self._caller_answers.items())
            admit_study=self._admit_study
            admit_caller=self._admit_caller_context
            next_round=self.started+1
        # All source/binding/shared admission/WAL callbacks are outside _lock.
        explanations=[];caller_contexts=[];events=[]
        for request_id,values in answers:
            valid=[]
            for answer in values:
                if answer.status not in ("answered","partial") or not answer.explanation or not answer.materials:continue
                accepted,reason=admit_study(answer)
                if accepted:valid.append(answer)
                else:events.append(KnowledgeCycleEvent("rejected_explanation",(request_id,),reason))
            if not valid:delta.discard(request_id)
            explanations.extend(valid)
        for request_id,answer in callers:
            if answer.status not in ("ready","partial") or answer.material is None:continue
            if admit_caller is None:delta.discard(request_id);continue
            accepted,reason=admit_caller(answer)
            if accepted:caller_contexts.append(answer)
            else:
                delta.discard(request_id)
                events.append(KnowledgeCycleEvent("rejected_caller_context",(request_id,),reason))
        if not delta:
            with self._lock:
                if self._native_reservation_pin()==pin:
                    self._delta.clear()
                    self._first_ready=None
                    self._events.extend(events)
            return None
        if admission() is not True:
            with self._lock:
                if self._native_reservation_pin()==pin:self._defer("shared_admission")
            return None
        if before_round_commit(next_round) is not True:
            with self._lock:
                if self._native_reservation_pin()==pin:self._defer("durable_admission")
            return None
        with self._lock:
            if (self._native_reservation_pin()!=pin or monotonic()>=self.deadline
                    or self.started>=self.max_continuations
                    or max(all_model_calls,1+self.started)+required_calls>self.max_model_calls):
                return None  # WAL allowance remains consumed; never rewind.
            packet=KnowledgeContinuation(uuid4().hex,refs,tuple(explanations),tuple(sorted(delta)),
                pending,tuple(caller_contexts),tuple(sorted(delta & self._external_context)))
            self.started+=1
            self._active=packet
            self._delta.clear()
            self._first_ready=None
            self._events.extend(events)
            self._events.append(KnowledgeCycleEvent("continuation_reserved",packet.delta_ids,pass_id=packet.pass_id))
            return packet

    def _reserve_legacy(
        self, *, now: float, current_source: SourceIdentity | None,
        admission: Callable[[], bool], all_model_calls: int | None, required_calls: int = 1,
        required_context_ids: tuple[str, ...] = (),
        current_binary: BinaryInputIdentity | None = None,
    ) -> KnowledgeContinuation | None:
        if type(required_calls) is not int or required_calls < 1:
            raise ValueError("invalid required call count")
        with self._lock:
            if not set(required_context_ids) <= (self._delta & self._external_context):
                return None
            if self._active is not None or not self._delta or self._retired:
                return None
            if not math.isfinite(now):
                raise ValueError("invalid coordinator clock")
            if now >= self.deadline:
                self._defer("deadline")
                return None
            if self.started >= self.max_continuations:
                self._defer("continuation_limit")
                return None
            if type(all_model_calls) is not int or all_model_calls < 0:
                self._defer("attempt_count_unavailable")
                return None
            if max(all_model_calls, 1 + self.started) + required_calls > self.max_model_calls:
                self._defer("model_call_limit")
                return None
            if isinstance(self.origin, BinaryKnowledgeOrigin):
                # This layer compares typed observations only. Runtime must
                # retain and recheck the original live module/view capability;
                # persisted binary identity data cannot recreate that owner.
                if current_source is not None or not isinstance(current_binary, BinaryInputIdentity):
                    self._defer("binary_identity_unavailable")
                    return None
                if current_binary != self.origin.binary_identity:
                    self._events.append(KnowledgeCycleEvent("binary_input_changed", tuple(sorted(self._delta))))
                    self._retired = True
                    return None
                advisory = {self._external_latest[kind] for kind in
                            ("disagreement", "binary_target_semantics", "binary_callers", "binary_callee_assessments") if kind in self._external_latest}
                if (self.requests or self.caller_requests or self._references or self._explanations
                        or not advisory or not self._delta <= advisory):
                    self._defer("binary_external_context_unavailable")
                    return None
            else:
                if current_binary is not None:
                    self._defer("review_input_domain_mismatch")
                    return None
                if self.origin.source_identity is None:
                    self._defer("source_identity_unavailable")
                    return None
                if current_source != self.origin.source_identity:
                    self._events.append(KnowledgeCycleEvent("source_changed", tuple(sorted(self._delta))))
                    self._retired = True
                    return None
            first_ready = self._first_ready
            if first_ready is None:
                return None
            pending = tuple(sorted(self._request_ids() - self._terminal))
            if pending and now < first_ready + self.window:
                return None
            explanations = []
            for request_id, answers in self._explanations.items():
                valid = []
                for answer in answers:
                    if answer.status not in ("answered", "partial") or not answer.explanation or not answer.materials:
                        continue
                    admitted, reason = self._admit_study(answer)
                    if admitted:
                        valid.append(answer)
                    else:
                        self._events.append(KnowledgeCycleEvent("rejected_explanation", (request_id,), reason))
                if not valid:
                    self._delta.discard(request_id)
                explanations.extend(valid)
            caller_contexts: list[CallerContextAnswer] = []
            for request_id, caller_answer in self._caller_answers.items():
                if caller_answer.status not in ("ready", "partial") or caller_answer.material is None:
                    continue
                if self._admit_caller_context is None:
                    self._delta.discard(request_id)
                    continue
                admitted, reason = self._admit_caller_context(caller_answer)
                if admitted:
                    caller_contexts.append(caller_answer)
                else:
                    self._delta.discard(request_id)
                    self._events.append(KnowledgeCycleEvent("rejected_caller_context", (request_id,), reason))
            if not self._delta:
                self._first_ready = None
                return None
            if not admission():
                self._defer("shared_admission")
                return None
            packet = KnowledgeContinuation(
                uuid4().hex, tuple(self._references.values()),
                tuple(explanations), tuple(sorted(self._delta)), pending, tuple(caller_contexts),
                tuple(sorted(self._delta & self._external_context)),
            )
            self.started += 1
            self._active = packet
            self._delta.clear()
            self._first_ready = None
            self._events.append(KnowledgeCycleEvent("continuation_reserved", packet.delta_ids, pass_id=packet.pass_id))
            return packet

    def complete(self, pass_id: str, delivered_request_ids: tuple[str, ...]) -> bool:
        """Record prompt delivery, not an assertion that the model used it."""
        delivered = tuple(sorted(set(delivered_request_ids)))
        with self._lock:
            if pass_id in self._completed:
                if self._completed[pass_id] == ("completed", delivered, ""):
                    return True
                self._events.append(KnowledgeCycleEvent("rejected_completion", reason="conflicting_replay", pass_id=pass_id))
                return False
            if self._active is None or self._active.pass_id != pass_id:
                self._events.append(KnowledgeCycleEvent("rejected_completion", reason="inactive_pass", pass_id=pass_id))
                return False
            candidates = ({a.request_id for a in self._active.references if a.entries}
                          | {a.request_id for a in self._active.explanations}
                          | {a.request_id for a in self._active.caller_contexts}
                          | set(self._active.external_context_ids))
            if not set(delivered) <= candidates:
                self._events.append(KnowledgeCycleEvent("rejected_completion", reason="unknown_information", pass_id=pass_id))
                return False
            self._events.append(KnowledgeCycleEvent("prompt_delivered", delivered, pass_id=pass_id))
            omitted = tuple(sorted(candidates - set(delivered)))
            if omitted:
                self._events.append(KnowledgeCycleEvent("prompt_omitted", omitted, pass_id=pass_id))
            self._completed[pass_id] = ("completed", delivered, "")
            self._active = None
            return True

    def failed(self, pass_id: str, *, reason: str = "review_failed") -> bool:
        """Finish a failed reservation without calling it a prompt omission.

        Failure still consumes the reserved round. Retry requires a separately
        admitted information delta; a queue tick cannot buy the same call again.
        """
        disposition = ("failed", (), reason)
        with self._lock:
            if pass_id in self._completed:
                if self._completed[pass_id] == disposition:
                    return True
                self._events.append(KnowledgeCycleEvent("rejected_completion", reason="conflicting_replay", pass_id=pass_id))
                return False
            if self._active is None or self._active.pass_id != pass_id:
                self._events.append(KnowledgeCycleEvent("rejected_completion", reason="inactive_pass", pass_id=pass_id))
                return False
            self._events.append(KnowledgeCycleEvent("continuation_failed", self._active.delta_ids, reason, pass_id))
            self._completed[pass_id] = disposition
            self._active = None
            return True

    def events(self) -> tuple[KnowledgeCycleEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def wake_after(self, *, now: float, all_model_calls: int | None, required_calls: int = 1) -> float | None:
        with self._lock:
            if (self._retired or self._active or not self._delta or now >= self.deadline
                    or self.started >= self.max_continuations
                    or type(all_model_calls) is not int
                    or max(all_model_calls, 1 + self.started) + required_calls > self.max_model_calls):
                return None
            first_ready = self._first_ready
            if first_ready is None:
                return None
            pending = self._request_ids() - self._terminal
            return max(0.05, min(1.0, first_ready + self.window - now)) if pending else 0.05

    def state_record(self) -> dict:
        with self._lock:
            return {"origin": asdict(self.origin), "started": self.started,
                    "deadline": self.deadline if math.isfinite(self.deadline) else None,
                    "max_continuations": self.max_continuations, "max_model_calls": self.max_model_calls,
                    "pending_ids": sorted(self._request_ids() - self._terminal),
                    "delta_ids": sorted(self._delta), "retired": self._retired,
                    "caller_request_ids": sorted(self.caller_requests),
                    "active_pass_id": self._active.pass_id if self._active else None,
                    "events": [asdict(event) for event in self._events]}
