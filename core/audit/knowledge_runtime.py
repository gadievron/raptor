"""Normal-review request capture and ownership for the knowledge loop.

The orchestrator owns dispatch and verdict publication. This adapter retains
pre-call origins, local reference answers and typed source requests; none of
these objects supplies confirmation or refutation authority.
"""

from __future__ import annotations
from .binary_endpoint_registry import (SEALED_CHECKER as _BINARY_CHECKER_BINDING, PEERS as _BINARY_ENDPOINT_PEERS)
from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from .binary_endpoint_registry import SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING


from types import FunctionType as _DarkFunctionType

from types import FunctionType as _CalleeFunctionType

from .knowledge_resume_runtime_hooks import checkpoint_io_deadline

from collections.abc import Callable
from copy import deepcopy
from contextvars import ContextVar
from dataclasses import asdict, dataclass, replace
from functools import wraps
import json
import logging
from pathlib import Path
from threading import Event, Lock, RLock
from time import monotonic
from uuid import UUID, uuid4, uuid5
from typing import TYPE_CHECKING, TypedDict

from core.concepts.subject_study import StudySubjects, SubjectExplanation, SubjectPacket, SubjectMaterial
from core.language_reference import ReferenceAnswer, ReferenceContext, lookup
from core.source.lines import split_lines

from .caller_review_context import (CallerContextAnswer, CallerContextRequest, register_caller_context_requests,
                                    resolve_caller_context, validate_caller_context)
from .knowledge_requests import KnowledgeBatch, KnowledgeOrigin, KnowledgeRequest, register_requests
from .study_job_ledger import SourceDispatchLedger, SemanticStudyJobLedger, StudyDispatchLease, StudyJobDescriptor
from .binary_review_scope import (BinaryKnowledgeOrigin, BinaryModuleSnapshot, BinaryReviewPublicationScope,
                                  capture_binary_input_identity, capture_binary_publication_scope,
                                  origin_input_identity, same_review_snapshot)
from .refutation_source import capture_source_identity
from .review_input_scope import CapturedReviewInput, ReviewInputScope
from .review_cycle import KnowledgeContinuation, KnowledgeCycle
from .study_inputs import StudyInputBindings


class _CyclePolicy(TypedDict):
    window: float
    max_continuations: int
    max_model_calls: int


@dataclass(frozen=True)
class KnowledgeReservation:
    origin: KnowledgeOrigin
    packet: KnowledgeContinuation


@dataclass(frozen=True)
class _OwnedUnitLease:
    key: tuple[str, str, int]
    closed: Event


@dataclass(frozen=True)
class _IssuedUnitLease:
    lease: _OwnedUnitLease
    runtime: object
    namespace: str
    registry: object
    entry_owner: object
    entry_generation: int
    retired: Event


_NATIVE_UNIT_WRAPPERS={}  # type: dict[int, tuple]
_NATIVE_UNIT_WRAPPER_LOCK=RLock()


@dataclass(frozen=True)
class _DeferredSourceDispatch:
    requests: tuple[KnowledgeRequest, ...]
    packet: SubjectPacket
    jobs: tuple[StudyJobDescriptor, ...]
    replay_context: object


class AuditKnowledgeRuntime:
    """One audit's knowledge ownership, using its existing study queue.

    Call counts cover owned review dispatch attempts. Unknown custom review
    producers remain explicitly unknown; these are not counts of hidden
    provider retries or unmigrated verification calls. The shared budget client
    still owns all paid spend and transport retry admission.
    """

    if TYPE_CHECKING:
        _release: Callable[[KnowledgeReservation], None]

    def __init__(self, target_root: Path, study_queue, *, deadline: float, window: float = 10.0,
                 max_continuations: int = 2, max_model_calls: int = 6, caller_inventory: dict | None = None,
                 study_job_call_limit: int | None = None, required_review_calls: int = 1,
                 accounting_config=None):
        self.target_root = Path(target_root)
        self._accounting_config=accounting_config
        self.study_queue = study_queue
        self.deadline = deadline
        self.bindings = StudyInputBindings(self.target_root)
        self._lock = RLock()
        self._foundation_namespace = uuid4().hex
        self._write_lock = Lock()
        self._wakeup = Event()
        if type(required_review_calls) is not int or required_review_calls < 1:
            raise ValueError("review reservation requires a positive known dispatch count")
        self._required_calls = (required_review_calls
                                if accounting_config is not None or type(study_job_call_limit) is int and study_job_call_limit > 0 else 1)
        self._initial_review_required_calls = self._required_calls
        self._policy: _CyclePolicy = dict(window=window, max_continuations=max_continuations, max_model_calls=max_model_calls)
        self._busy: dict[tuple[str, str, int], int] = {}
        self._unit_lease: ContextVar[_OwnedUnitLease | None] = ContextVar(
            "audit_owned_unit_lease", default=None)
        self._issued_unit_leases={}  # type: dict[int, _IssuedUnitLease]
        self._issued_unit_pins={}  # type: dict[int, tuple]
        self._unit_invocation=ContextVar("audit_original_unit_invocation",default=None)
        self._resumed_round_floors={}  # type: dict[tuple[str, str, int], int]
        if accounting_config is not None:
            from .assessment_publication import AssessmentOwners
            self._assessment_owners=AssessmentOwners()
            self._primary_source_observations={}  # type: dict[tuple[str, str, int], tuple]
        self._pending_sources: set[str] = set()
        self._request_status: dict[str, dict] = {}
        self._semantic_requests: dict[tuple, str] = {}
        self._binary_initial_guarded: set[str] = set()
        self._binary_subject_pending: dict[tuple[str, str, int], object] = {}
        self._binary_subject_locks: dict[tuple[str, str, int], Lock] = {}
        self._binary_caller_pending: dict[tuple[str, str, int], object] = {}
        self._binary_caller_locks: dict[tuple[str, str, int], Lock] = {}
        self._source_answers: dict[str, list[SubjectExplanation]] = {}
        self._scalar_reference_resolutions: dict[int, tuple[object, ...]] = {}
        self._active: dict[str, KnowledgeReservation] = {}
        self._active_units: dict[tuple[str, str, int], KnowledgeReservation] = {}
        self._reserving: set[tuple[str, str, int]] = set()
        self._context_deltas: dict[tuple, dict] = {}
        self._binary_external_payloads: dict[tuple, tuple[str, object]] = {}
        self._binary_dispatch_contexts: dict[tuple, dict] = {}
        self._external_deliveries: dict[str, list[list[dict]]] = {}
        self._conditional_payloads: dict[tuple, object] = {}
        self._conditional_dispatched: dict[str, object] = {}
        self._knowledge_deliveries: dict[str, list[dict[str, list[dict]]]] = {}
        self._caller_deliveries: dict[str, list[list[dict]]] = {}
        self._live_input_sets: dict[str, list[tuple[CapturedReviewInput, ...]]] = {}
        self._live_input_errors: set[str] = set()
        self._binary_review_scopes: dict[tuple[str, str], tuple[BinaryReviewPublicationScope, BinaryKnowledgeOrigin]] = {}
        self._source_review_scopes: dict[tuple[str, str], ReviewInputScope] = {}
        self._binary_cycle_scopes: dict[tuple[str, str, int], tuple[BinaryReviewPublicationScope, BinaryKnowledgeOrigin]] = {}
        self._binary_context_records: dict[str, list[dict]] = {}
        self._binary_context_origins: dict[str, BinaryKnowledgeOrigin] = {}
        self._publication_rejections: set[tuple[str, str]] = set()
        self._sources_closed = False
        self._written_events: dict[str, int] = {}
        self._requests: dict[str, KnowledgeRequest] = {}
        self._cycles: dict[tuple[str, str, int], KnowledgeCycle] = {}
        self._calls: dict[tuple[str, str, int], int] = {}
        self._unknown_calls: set[tuple[str, str, int]] = set()
        self._events: list[dict] = []
        self._source_jobs: list[StudySubjects] = []
        self._closed = False
        self._caller_inventory = caller_inventory
        self._caller_requests: dict[str, CallerContextRequest] = {}
        self._original_full_question_unions = {}  # type: dict[str, tuple]
        self._original_caller_inventory_pin = None
        self._caller_answers: dict[str, CallerContextAnswer] = {}
        self._caller_semantic: dict[tuple, str] = {}
        self._study_jobs = (SemanticStudyJobLedger(study_job_call_limit)
                            if type(study_job_call_limit) is int and study_job_call_limit > 0 else None)
        self._ordinary_dispatch_custody = SourceDispatchLedger()
        self._source_dispatch_ledgers = {}  # type: dict[str, tuple]
        self._source_job_owners: dict[int, tuple[StudySubjects, str]] = {}
        self._source_dispatch_units: dict[str, tuple[tuple[str, str, int], ...]] = {}
        self._source_dispatch_inputs: dict[str, tuple[SubjectMaterial, ...]] = {}
        self._source_dispatch_packets: dict[str, SubjectPacket] = {}
        self._source_dispatch_tokens: dict[str, StudyDispatchLease] = {}
        self._source_dispatch_retired: set[str] = set()
        self._deferred_source_dispatches: dict[tuple[str, ...], _DeferredSourceDispatch] = {}
        self._deferred_source_dispatch_states: dict[tuple[str, ...], str] = {}
        self._transient_source_refusal_ids: set[str] = set()
        self._study_review_credits: dict[tuple[str, str, int], set[str]] = {}
        self._study_review_finished: set[tuple[str, str, int]] = set()
        self._study_review_touched: set[tuple[str, str, int]] = set()
        self._study_review_reservations: dict[tuple[str, str, int], tuple[int, frozenset[str]]] = {}

    @property
    def study_jobs_enabled(self) -> bool:
        return self._study_jobs is not None

    def source_job_owner(self, subjects: StudySubjects) -> str:
        with self._lock:
            record = self._source_job_owners.get(id(subjects))
            if record is None:
                record = (subjects, uuid4().hex)
                self._source_job_owners[id(subjects)] = record
            return record[1]

    def _study_review_credit(self, key: tuple[str, str, int], attempt_id: str) -> None:
        if self._study_jobs is not None:
            self._study_review_credits.setdefault(key, set()).add(attempt_id)

    def _study_review_returned(self, key: tuple[str, str, int], attempt_id: str, *, success: bool) -> None:
        if self._study_jobs is None:
            return
        with self._lock:
            if success or attempt_id in self._study_review_credits.get(key, ()):
                self._study_review_touched.add(key)
                if not self._busy.get(key):
                    self._study_review_finished.add(key)

    def _study_reserved_calls(self, key: tuple[str, str, int]) -> int:
        credits = self._study_review_credits.get(key, set())
        first = (max(0, self._initial_review_required_calls - len(credits))
                 if key not in self._study_review_finished else 0)
        active = self._study_review_reservations.get(key)
        remaining = max(0, active[0] - len(credits - active[1])) if active else 0
        # An initial context reservation and its first-review reservation may
        # name the same planned calls. Do not reserve those calls twice.
        return max(first, remaining)

    def begin_source_dispatch(self, *, requests: tuple[KnowledgeRequest, ...], packet: SubjectPacket,
                              jobs: tuple[StudyJobDescriptor, ...], owner_id: str
                              ) -> tuple[StudyDispatchLease | None, str]:
        return self._begin_source_dispatch(requests=requests, packet=packet, jobs=jobs,
                                           owner_id=owner_id, ledger=self._study_jobs)

    def _dispatch_ledger(self, token):
        if type(token) is not StudyDispatchLease or self._source_dispatch_tokens.get(token.lease_id) is not token:
            return None
        record = self._source_dispatch_ledgers.get(token.lease_id)
        if type(record) is not tuple or len(record) != 2:
            return None
        ledger, family = record
        if family == "semantic":
            return ledger if (type(ledger) is SemanticStudyJobLedger
                              and ledger is self._study_jobs) else None
        if family == "ordinary":
            return ledger if (type(ledger) is SourceDispatchLedger
                              and self._study_jobs is None
                              and ledger is self._ordinary_dispatch_custody) else None
        return None

    def _begin_source_dispatch(self, *, requests, packet, jobs, owner_id, ledger):
        if not isinstance(packet, SubjectPacket):
            return None, "unowned_study_packet"
        if ledger is not None:
            admitted, reason = self.bindings.admit_inputs(packet.materials)
            if not admitted:
                return None, reason
        with self._lock:
            if (type(ledger) is SemanticStudyJobLedger and ledger is self._study_jobs):
                family = "semantic"
            elif (type(ledger) is SourceDispatchLedger and self._study_jobs is None
                  and ledger is self._ordinary_dispatch_custody):
                family = "ordinary"
            else:
                return None, "study_job_policy_unavailable"
            if self._closed or self._sources_closed or monotonic() >= self.deadline:
                return None, "source_study_stopped"
            if (not requests or not isinstance(packet, SubjectPacket)
                    or len({r.request_id for r in requests}) != len(requests)
                    or tuple(s.request_id for s in packet.subjects) != tuple(r.request_id for r in requests)
                    or type(packet.extra_context_excluded) is not bool
                    or any((subject.subject, subject.context, subject.resolution, subject.source_file)
                           != (request.subject, request.context, request.resolution, request.origin.file)
                           for subject, request in zip(packet.subjects, requests))
                    or any(self._requests.get(r.request_id) != r for r in requests)):
                return None, "unowned_study_packet"
            keys = tuple(sorted({self._key(r.origin) for r in requests}))
            if any(key not in self._cycles for key in keys):
                return None, "unowned_study_unit"
            token, reason = ledger.begin(
                owner_id=owner_id, jobs=jobs, request_ids=tuple(r.request_id for r in requests),
                input_binding_ids=tuple(m.binding_id for m in packet.materials),
                unit_caps=tuple(self._cycles[key].max_model_calls for key in keys),
            )
            if token is not None:
                self._source_dispatch_units[token.lease_id] = keys
                self._source_dispatch_inputs[token.lease_id] = packet.materials
                self._source_dispatch_packets[token.lease_id] = packet
                self._source_dispatch_tokens[token.lease_id] = token
                self._source_dispatch_ledgers[token.lease_id] = (ledger, family)
                self._events.append({"event": "semantic_study_dispatch", "lease_id": token.lease_id,
                                     "request_ids": list(token.request_ids)})
            return token, reason

    def begin_original_ordinary_source_dispatch(self,*,subjects,requests,packet,jobs,owner_id):
        from .knowledge_study import _original_ordinary_source_descriptor,_packet_job_descriptors
        descriptor=_original_ordinary_source_descriptor(self,subjects,requests)
        if descriptor is None or subjects.current_packet() is not packet:
            return None,"original_ordinary_study_factory_unavailable"
        expected_jobs=_packet_job_descriptors(descriptor.plan,requests,packet)
        if expected_jobs is None or tuple(jobs)!=tuple(expected_jobs):
            return None,"original_ordinary_study_jobs_changed"
        job_pin=tuple((job.lineage,job.generation) for job in expected_jobs)
        with self._lock:
            record=self._source_job_owners.get(id(subjects))
            if (record is None or record[0] is not subjects or record[1]!=owner_id
                    or not any(value is subjects for value in self._source_jobs)):
                return None,"original_ordinary_study_owner_unavailable"
        token,reason=self._begin_source_dispatch(requests=requests,packet=packet,jobs=jobs,owner_id=owner_id,
            ledger=self._study_jobs if self._study_jobs is not None else self._ordinary_dispatch_custody)
        if token is None:return token,reason
        contextvar=subjects._dispatch_packet
        with self._lock:
            if not hasattr(self,"_ordinary_source_leases"):self._ordinary_source_leases={}
            self._ordinary_source_leases[id(token)]=(token,descriptor,subjects,packet,tuple(requests),
                contextvar,self._source_dispatch_units.get(token.lease_id),
                self._source_dispatch_inputs.get(token.lease_id),record,job_pin)
        if not self.original_ordinary_study_dispatch_current(requests,token):
            self.finish_source_dispatch(token)
            return None,"original_ordinary_study_source_changed"
        return token,reason

    def begin_original_full_source_dispatch(self,*,subjects,requests,packet,jobs,owner_id):
        from .knowledge_study import _original_full_source_descriptor,_packet_job_descriptors
        descriptor=_original_full_source_descriptor(self,subjects,requests)
        if descriptor is None or subjects.current_packet() is not packet:
            return None,"original_full_study_factory_unavailable"
        expected_jobs=_packet_job_descriptors(descriptor.plan,requests,packet)
        if expected_jobs is None or tuple(jobs)!=tuple(expected_jobs):
            return None,"original_full_study_jobs_changed"
        job_pin=tuple((job.lineage,job.generation) for job in expected_jobs)
        with self._lock:
            record=self._source_job_owners.get(id(subjects))
            if (record is None or record[0] is not subjects or record[1]!=owner_id
                    or not any(value is subjects for value in self._source_jobs)):
                return None,"original_full_study_owner_unavailable"
        token,reason=self._begin_source_dispatch(requests=requests,packet=packet,jobs=jobs,owner_id=owner_id,
            ledger=self._study_jobs if self._study_jobs is not None else self._ordinary_dispatch_custody)
        if token is None:return token,reason
        contextvar=subjects._dispatch_packet
        with self._lock:
            if not hasattr(self,"_full_source_leases"):self._full_source_leases={}
            self._full_source_leases[id(token)]=(token,descriptor,subjects,packet,tuple(requests),
                contextvar,self._source_dispatch_units.get(token.lease_id),
                self._source_dispatch_inputs.get(token.lease_id),record,job_pin)
        if not self.original_full_study_dispatch_current(requests,token):
            self.finish_source_dispatch(token)
            return None,"original_full_study_source_changed"
        return token,reason

    @staticmethod
    def _ordinary_source_request_pin(request):
        origin=request.origin;identity=origin.source_identity
        return (request.request_id,request.kind,request.subject,request.context,request.resolution,
            origin.pass_id,origin.file,origin.function,origin.line_start,origin.line_end,
            None if identity is None else (identity.sha256,tuple(identity.version)))

    def original_ordinary_study_dispatch_current(self,requests,token):
        # Pure final owner/currentness check. Caller retains runtime lock for
        # final native debit CAS; source recapture/WAL belong outside it.
        from contextvars import ContextVar
        with self._lock:
            value=getattr(self,"_ordinary_source_leases",{}).get(id(token))
            if value is None or value[0] is not token or type(token) is not StudyDispatchLease:return False
            _,descriptor,subjects,packet,original,contextvar,units,inputs,owner_record,job_pin=value
            if (type(contextvar) is not ContextVar or subjects._dispatch_packet is not contextvar
                    or ContextVar.get(contextvar) is not packet
                    or len(requests)!=len(original)
                    or any(a is not b for a,b in zip(requests,original))
                    or descriptor.runtime is not self or descriptor.subjects is not subjects
                    or any(not any(value is declared for declared in descriptor.requests) for value in original)
                    or tuple(self._ordinary_source_request_pin(request) for request in descriptor.requests)!=descriptor.request_pins
                    or tuple((job.lineage,job.generation) for job in token.jobs)!=job_pin
                    or self._closed or self._sources_closed or monotonic()>=self.deadline
                    or self._source_job_owners.get(id(subjects)) is not owner_record
                    or owner_record[0] is not subjects or owner_record[1]!=token.owner_id
                    or not any(value is subjects for value in self._source_jobs)
                    or self._source_dispatch_tokens.get(token.lease_id) is not token
                    or self._source_dispatch_packets.get(token.lease_id) is not packet
                    or self._source_dispatch_units.get(token.lease_id) is not units
                    or self._source_dispatch_inputs.get(token.lease_id) is not inputs
                    or tuple(subject.request_id for subject in packet.subjects)!=token.request_ids
                    or tuple(request.request_id for request in original)!=token.request_ids
                    or any(self._requests.get(request.request_id) is not request for request in original)
                    or self._dispatch_ledger(token) is None or self._dispatch_ledger(token).validity_rejection(token) is not None):return False
            return True

    def original_full_study_dispatch_current(self,requests,token):
        # Pure final owner/currentness check. Caller retains runtime lock for
        # final native debit CAS; source recapture/WAL belong outside it.
        from contextvars import ContextVar
        from .knowledge_study import _original_full_source_descriptor
        with self._lock:
            value=getattr(self,"_full_source_leases",{}).get(id(token))
            if value is None or value[0] is not token or type(token) is not StudyDispatchLease:return False
            _,descriptor,subjects,packet,original,contextvar,units,inputs,owner_record,job_pin=value
            if (type(contextvar) is not ContextVar or subjects._dispatch_packet is not contextvar
                    or ContextVar.get(contextvar) is not packet
                    or len(requests)!=len(original)
                    or any(a is not b for a,b in zip(requests,original))
                    or descriptor.runtime is not self or descriptor.subjects is not subjects
                    or any(not any(value is declared for declared in descriptor.requests) for value in original)
                    or tuple(self._ordinary_source_request_pin(request) for request in descriptor.requests)!=descriptor.request_pins
                    or tuple((job.lineage,job.generation) for job in token.jobs)!=job_pin
                    or self._closed or self._sources_closed or monotonic()>=self.deadline
                    or self._source_job_owners.get(id(subjects)) is not owner_record
                    or owner_record[0] is not subjects or owner_record[1]!=token.owner_id
                    or not any(value is subjects for value in self._source_jobs)
                    or self._source_dispatch_tokens.get(token.lease_id) is not token
                    or self._source_dispatch_packets.get(token.lease_id) is not packet
                    or self._source_dispatch_units.get(token.lease_id) is not units
                    or self._source_dispatch_inputs.get(token.lease_id) is not inputs
                    or tuple(subject.request_id for subject in packet.subjects)!=token.request_ids
                    or tuple(request.request_id for request in original)!=token.request_ids
                    or any(self._requests.get(request.request_id) is not request for request in original)
                    or (ledger:=self._dispatch_ledger(token)) is None
                    or ledger.validity_rejection(token) is not None):return False
            return _original_full_source_descriptor(self,subjects,original) is descriptor

    def original_source_study_dispatch_current(self,requests,token):
        # Fixed original issuers only. A generic token/request kind/domain cannot
        # select either family, and one token cannot belong to both registries.
        with self._lock:
            ordinary=getattr(self,"_ordinary_source_leases",{}).get(id(token))
            full=getattr(self,"_full_source_leases",{}).get(id(token))
            if (ordinary is None)==(full is None):
                return False
            return (self.original_full_study_dispatch_current(requests,token) if full is not None
                    else self.original_ordinary_study_dispatch_current(requests,token))

    def source_dispatch_valid(self, token: StudyDispatchLease | None) -> None:
        from .knowledge_calls import KnowledgeCallRefused

        if type(token) is not StudyDispatchLease:
            raise KnowledgeCallRefused("study_job_lease_unavailable")
        with self._lock:
            reason = ("source_study_stopped" if self._closed or self._sources_closed
                      or monotonic() >= self.deadline else
                      self._dispatch_ledger(token).validity_rejection(token) if self._dispatch_ledger(token) is not None
                      else "study_job_policy_unavailable")
            inputs = self._source_dispatch_inputs.get(token.lease_id, ())
        if reason:
            raise KnowledgeCallRefused(reason)
        admitted, reason = self.bindings.admit_inputs(inputs)
        if not admitted:
            raise KnowledgeCallRefused(reason)
        with self._lock:
            full=getattr(self,"_full_source_leases",{}).get(id(token))
        if full is not None:
            from .original_full_publication import original_full_publication_current
            descriptor=full[1]
            for request,publication in zip(descriptor.requests,descriptor.publications):
                if original_full_publication_current(self,request) is not publication:
                    raise KnowledgeCallRefused("original_full_published_source_changed")
        with self._lock:
            reason = self._dispatch_ledger(token).validity_rejection(token) if self._dispatch_ledger(token) is not None else "study_job_policy_unavailable"
            if self._closed or self._sources_closed or monotonic() >= self.deadline:
                reason = "source_study_stopped"
            if reason:
                raise KnowledgeCallRefused(reason)

    def mark_source_dispatch_unknown(self, token: StudyDispatchLease) -> None:
        with self._lock:
            ledger = self._dispatch_ledger(token)
            if ledger is not None:
                ledger.mark_unknown(token, "opaque_study_client_attempts")

    def finish_source_dispatch(self, token: StudyDispatchLease) -> None:
        """Only the actual synchronous invocation's finally retires its lease."""
        if type(token) is not StudyDispatchLease:
            return
        with self._lock:
            ordinary=getattr(self,"_ordinary_source_leases",None)
            if ordinary is not None:ordinary.pop(id(token),None)
            full=getattr(self,"_full_source_leases",None)
            if full is not None:full.pop(id(token),None)
            ledger = self._dispatch_ledger(token)
            if (ledger is not None
                    and self._source_dispatch_tokens.get(token.lease_id) is token
                    and token.lease_id not in self._source_dispatch_retired):
                keys = self._source_dispatch_units.get(token.lease_id, ())
                ledger.retire(token, accounting_known=bool(keys) and not any(
                    key in self._unknown_calls for key in keys))
                self._source_dispatch_retired.add(token.lease_id)
                self._events.append({"event": "semantic_study_dispatch_retired", "lease_id": token.lease_id})
        self._queue_retired_source_dispatches()

    def defer_live_source_dispatch(self, *, requests: tuple[KnowledgeRequest, ...], packet: SubjectPacket,
                                   jobs: tuple[StudyJobDescriptor, ...], replay_context: object) -> bool:
        """Keep one original packet pending; it cannot borrow another attempt's answer."""
        copied_context = deepcopy(replay_context)
        request_ids = tuple(request.request_id for request in requests)
        with self._lock:
            if (self._study_jobs is None or self._closed or self._sources_closed
                    or not request_ids or len(set(request_ids)) != len(request_ids)
                    or not jobs or any(type(job) is not StudyJobDescriptor for job in jobs)
                    or tuple(subject.request_id for subject in packet.subjects) != request_ids
                    or any(self._requests.get(request.request_id) != request
                           or request.request_id not in self._pending_sources for request in requests)):
                return False
            prior = self._deferred_source_dispatches.get(request_ids)
            if prior is not None and (prior.requests != requests or prior.packet != packet or prior.jobs != jobs):
                return False
            if any(set(request_ids) & set(other) for other in self._deferred_source_dispatches
                   if other != request_ids):
                return False
            self._deferred_source_dispatches[request_ids] = prior or _DeferredSourceDispatch(
                requests, packet, jobs, copied_context)
            self._deferred_source_dispatch_states[request_ids] = "pending"
            # The refusing phase may drain after retirement has already
            # settled or replayed this packet. Its stale transient refusal
            # must not replace that later owner decision or explanation.
            self._transient_source_refusal_ids.update(request_ids)
            for request_id in request_ids:
                self._request_status[request_id] = {"state": "queued", "reason": "study_job_dispatch_live"}
            self._events.append({"event": "semantic_study_dispatch_pending", "request_ids": list(request_ids),
                                 "reason": "study_job_dispatch_live"})
        # The previous physical call can retire between begin's refusal and
        # this registration. Recheck after retaining the original packet.
        self._queue_retired_source_dispatches()
        self.notify()
        return True

    def transient_source_request_ids(self) -> frozenset[str]:
        with self._lock:
            return frozenset(request_id for ids, state in self._deferred_source_dispatch_states.items()
                             if state in {"pending", "queued"} for request_id in ids)

    def source_dispatch_replays(self, requests: tuple[KnowledgeRequest, ...]):
        """Expand a queued subset to its original packet and consume it only once."""
        with self._lock:
            if self._study_jobs is None:
                return (), requests
            selected_ids = {request.request_id for request in requests}
            replays = []
            deferred_ids: set[str] = set()
            for ids, pending in self._deferred_source_dispatches.items():
                deferred_ids.update(ids)
                if not selected_ids.intersection(ids):
                    continue
                if (self._deferred_source_dispatch_states.get(ids) == "queued"
                        and all(request_id in self._pending_sources for request_id in ids)):
                    self._deferred_source_dispatch_states[ids] = "replaying"
                    replays.append((pending.requests, pending.packet, pending.replay_context))
            live_ids = {request_id for token in self._source_dispatch_tokens.values()
                        if token.lease_id not in self._source_dispatch_retired for request_id in token.request_ids}
            fresh = tuple(request for request in requests if request.request_id in self._pending_sources
                          and request.request_id not in deferred_ids and request.request_id not in live_ids)
            return tuple(replays), fresh

    def _pending_dispatch_rejection(self, pending: _DeferredSourceDispatch, jobs: dict) -> str:
        # Called under the Runtime lock; no source reads or foreign callbacks.
        if self._closed or self._sources_closed or monotonic() >= self.deadline:
            return "source_study_stopped"
        rows: list[dict] = []
        for job in pending.jobs:
            row = jobs.get(job.lineage)
            if row is None:
                return "study_job_inputs_unavailable"
            rows.append(row)
        if not rows:
            return "study_job_inputs_unavailable"
        if any(row["active_lease"] is not None for row in rows):
            return "study_job_dispatch_live"
        if any(row["accounting_unknown"] for row in rows):
            return "study_job_accounting_unknown"
        if any(row["generation"] != job.generation for row, job in zip(rows, pending.jobs)):
            return "study_job_generation_changed"
        assert self._study_jobs is not None
        if any(row["spent"] >= self._study_jobs.job_call_limit for row in rows):
            return "study_job_call_limit"
        keys = {self._key(request.origin) for request in pending.requests}
        if any(key in self._unknown_calls for key in keys):
            return "model_call_count_unavailable"
        if any(key not in self._cycles for key in keys):
            return "unowned_study_unit"
        if any(self._calls.get(key, 0) + 1 + self._study_reserved_calls(key)
               > self._cycles[key].max_model_calls for key in keys):
            return "model_call_limit"
        return ""

    def _queue_retired_source_dispatches(self) -> None:
        queued, refused = [], []
        with self._lock:
            if self._study_jobs is None:
                return
            jobs = {row["lineage"]: row for row in self._study_jobs.snapshot()["jobs"]}
            for ids, pending in tuple(self._deferred_source_dispatches.items()):
                if self._deferred_source_dispatch_states.get(ids) != "pending":
                    continue
                if not all(request_id in self._pending_sources for request_id in ids):
                    del self._deferred_source_dispatches[ids]
                    self._deferred_source_dispatch_states.pop(ids, None)
                    continue
                reason = self._pending_dispatch_rejection(pending, jobs)
                if reason == "study_job_dispatch_live":
                    continue
                if reason:
                    del self._deferred_source_dispatches[ids]
                    self._deferred_source_dispatch_states.pop(ids, None)
                    refused.append((pending, reason))
                else:
                    self._deferred_source_dispatch_states[ids] = "queued"
                    queued.append((ids, pending))
        # Queue and cycle callbacks run outside the Runtime lock. The queue's
        # batch operation retains the original request group atomically.
        for ids, pending in queued:
            enqueue = getattr(self.study_queue, "enqueue_knowledge_batch", None)
            try:
                accepted = callable(enqueue) and enqueue(pending.requests) is True
            except Exception:
                accepted = False
            if not accepted:
                with self._lock:
                    if self._deferred_source_dispatches.get(ids) is pending:
                        self._deferred_source_dispatches.pop(ids, None)
                        self._deferred_source_dispatch_states.pop(ids, None)
                refused.append((pending, "study_queue_closed"))
        for pending, reason in refused:
            for request in pending.requests:
                with self._lock:
                    cycle = (self._cycles.get(self._key(request.origin))
                             if request.request_id in self._pending_sources else None)
                if cycle is not None:
                    self._defer_source(request, cycle, reason)
        if queued or refused:
            self.notify()

    def _study_answer_scope_owned(self, answer: SubjectExplanation) -> bool:
        if self._study_jobs is None and self._accounting_config is None:
            return True
        from .original_glance_members import original_full_request_pending
        original=self._requests.get(answer.request_id)
        full_binding=None
        if original is not None and original_full_request_pending(self,original):
            from .knowledge_resume_normal import original_answer_dispatch
            full_binding=original_answer_dispatch(self,answer)
            if full_binding is None:
                return False  # Equal/copied answer fields do not issue a Full return.
        for lease_id, packet in self._source_dispatch_packets.items():
            token = self._source_dispatch_tokens[lease_id]
            if ((full_binding is None or full_binding['job']['lease'] is token)
                    and answer.inputs == packet.materials
                    and answer.excluded_inputs == packet.excluded_materials
                    and answer.extra_context_excluded is packet.extra_context_excluded
                    and self._dispatch_ledger(token) is not None
                    and self._dispatch_ledger(token).permits_answer(
                        answer.request_id, tuple(material.binding_id for material in answer.inputs), token=token)):
                return True
        return False

    @staticmethod
    def _key(origin: KnowledgeOrigin) -> tuple[str, str, int]:
        return origin.file, origin.function, origin.line_start

    @staticmethod
    def _gap_key(gap: dict) -> tuple[str, str, int]:
        # Match the existing origin factory's unknown-line representation.
        start = gap.get("line_start", 0)
        if type(start) is not int or start < 1:
            start = 0
        return gap.get("file", ""), gap.get("name", gap.get("function", "")), start

    def notify(self) -> None:
        self._wakeup.set()

    def wait_for_update(self, timeout: float) -> bool:
        import math
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("knowledge wait must be finite and non-negative")
        return self._wakeup.wait(timeout)

    def wrap_unit(self, review_one_fn: Callable) -> Callable:
        if self._accounting_config is None:
            return self._wrap_unit_legacy(review_one_fn)
        from weakref import ref
        with _NATIVE_UNIT_WRAPPER_LOCK:
            registered=_NATIVE_UNIT_WRAPPERS.get(id(review_one_fn))
            if registered is not None and registered[0]() is review_one_fn and registered[1]() is self:
                return review_one_fn

        @wraps(review_one_fn)
        def unit(gap,*args,**kwargs):
            from .knowledge_resume_runtime_hooks import original_controller,maintain_original_checkpoint
            if original_controller(self) is None:
                raise ValueError("selected_original_checkpoint_controller_missing")
            maintain_original_checkpoint(self,deadline_monotonic=checkpoint_io_deadline(self))
            key=self._gap_key(gap)
            from .assessment_publication import _RUN_OWNER_LOCK
            lease=_OwnedUnitLease(key,Event())
            with _RUN_OWNER_LOCK,self._assessment_owners.lock,self._lock:
                if self._closed or not self._assessment_owners.active:
                    raise ValueError("original_native_unit_runtime_closed")
                entry=self._assessment_owners.current.get(key)
                issued=_IssuedUnitLease(lease,self,self._foundation_namespace,
                    self._assessment_owners,entry,entry.generation if entry is not None else 0,Event())
                self._issued_unit_leases[id(lease)]=issued
                self._issued_unit_pins[id(lease)]=(lease,key,self._foundation_namespace,
                    self._assessment_owners,entry,issued.entry_generation,issued.retired)
                self._busy[key]=self._busy.get(key,0)+1
            lease_token=invocation_token=None
            try:
                lease_token=self._unit_lease.set(lease)
                invocation_token=self._unit_invocation.set(issued)
                from .knowledge_calls import owned_call_scope
                from .knowledge_resume_auxiliary import make_original_auxiliary_observer
                with owned_call_scope(lambda purpose,method:self._admit_client_key(key,purpose,method),
                        validity=self.client_lifetime_valid,
                        attempt_observer_factory=lambda client,scope:make_original_auxiliary_observer(
                            self,key,lease,client,scope),
                        on_unobserved_attempts=lambda:self._mark_call_key_unknown(key,"opaque_client_attempts")):
                    return review_one_fn(gap,*args,**kwargs)
            finally:
                self._retire_original_unit(issued,lease_token,invocation_token)

        # No marker/serialized DTO enrolls a wrapper in this private factory.
        key=id(unit)
        def retire_wrapper(original):
            with _NATIVE_UNIT_WRAPPER_LOCK:
                value=_NATIVE_UNIT_WRAPPERS.get(key)
                if value is not None and value[0] is original:
                    _NATIVE_UNIT_WRAPPERS.pop(key,None)
        with _NATIVE_UNIT_WRAPPER_LOCK:
            _NATIVE_UNIT_WRAPPERS[key]=(ref(unit,retire_wrapper),ref(self))
        setattr(unit,"_knowledge_unit_owner",self)  # compatibility only
        return unit

    def _retire_original_unit(self,issued,lease_token,invocation_token):
        import sys
        from core.llm.budget_errors import LLMBudgetExceededError
        CReadTraceback=BaseException.__traceback__.__get__
        CGetType=type;CSubclass=issubclass
        CReadTypeName=type.__dict__['__name__'].__get__
        primary=sys.exception()
        faults=[]
        actions=[issued.retired.set,issued.lease.closed.set]
        if invocation_token is not None:
            actions.append(lambda:self._unit_invocation.reset(invocation_token))
        if lease_token is not None:
            actions.append(lambda:self._unit_lease.reset(lease_token))
        def retire_registry():
            with self._lock:
                if self._issued_unit_leases.get(id(issued.lease)) is issued:
                    self._issued_unit_leases.pop(id(issued.lease))
                    self._issued_unit_pins.pop(id(issued.lease),None)
                    key=issued.lease.key
                    self._busy[key]-=1
                    if not self._busy[key]:self._busy.pop(key)
                    if self._study_jobs is not None and key in self._study_review_touched:
                        self._study_review_finished.add(key)
        actions.extend([retire_registry,self.notify])
        for action in actions:
            try:action()
            except BaseException as error:faults.append((error,CReadTraceback(error)))
        # A pending token can only originate in the exact original main
        # exception path. The endpoint consumes it once AFTER retirement and
        # lease closure. It performs no model/review dispatch or live G entry.
        try:
            from . import ordinary_primary_publication as study_g
            if study_g._STUDY_FAILURE_CUSTODY is not None:
                lookup=study_g._CALLER_PANEL_LOOKUP_BINDING
                if not study_g._original_scalar_function_binding_current(lookup,None):
                    raise ValueError('original_study_deferred_lookup_changed')
                endpoint=lookup[2]('_original_study_failure_bound')(
                    'finalize_original_study_failure_after_unit')
                if not study_g._original_scalar_function_binding_current(endpoint,None):
                    raise ValueError('original_study_deferred_endpoint_changed')
                endpoint[2](self,issued)
        except BaseException as error:
            faults.append((error,CReadTraceback(error)))
        if not faults:return
        selected=(primary,CReadTraceback(primary)) if primary is not None else None
        if selected is None or (CSubclass(CGetType(primary),Exception) and not CSubclass(CGetType(primary),LLMBudgetExceededError)):
            selected=next((x for x in faults if not CSubclass(CGetType(x[0]),Exception)),selected or faults[0])
        # A required-source denial raised by the real post-retirement
        # historical reader can replace only an exact task-local admission
        # refusal. Original Budget/raw primaries keep their existing priority.
        from core.llm.budget_errors import LLMCallAdmissionRefused
        if CGetType(primary) is LLMCallAdmissionRefused and selected[0] is primary:
            from .original_study_failure_data import _RequiredStudySourceFailure
            source_fault=next((fault for fault in faults
                if CGetType(fault[0]) is _RequiredStudySourceFailure),None)
            if source_fault is not None:
                selected=source_fault
        for error,_ in faults:  # type: ignore[misc]  # Valid Python except-target reuse; retain the reflected local.
            try:BaseException.add_note(selected[0],"Original unit cleanup failure: "+CReadTypeName(CGetType(error)))
            except BaseException:pass
        if selected[0] is not primary:
            raise BaseException.with_traceback(selected[0],selected[1]) from primary

    def _make_original_unit_observer(self,key,client,scope):
        from .knowledge_resume_auxiliary import make_original_auxiliary_observer
        observer=make_original_auxiliary_observer(self,key,self._unit_lease.get(),client,scope)
        from .original_glance_members import remember_original_full_unit_observer
        remember_original_full_unit_observer(self,key,client,scope,observer)
        from .ordinary_primary_native import remember_original_primary_observer
        remember_original_primary_observer(self,key,client,scope,observer)
        return observer

    def _resume_original_issued_unit(self,key):
        issued=self._unit_invocation.get()
        with self._lock:
            pin=self._issued_unit_pins.get(id(issued.lease)) if type(issued) is _IssuedUnitLease else None
            if (type(issued) is not _IssuedUnitLease or pin is None
                    or pin[0] is not issued.lease or pin[1]!=key or issued.lease.key!=pin[1]
                    or pin[2]!=issued.namespace or pin[3] is not issued.registry
                    or pin[4] is not issued.entry_owner or pin[5]!=issued.entry_generation
                    or pin[6] is not issued.retired
                    or self._issued_unit_leases.get(id(issued.lease)) is not issued
                    or issued.runtime is not self or issued.namespace!=self._foundation_namespace
                    or issued.registry is not getattr(self,"_assessment_owners",None)
                    or not issued.registry.active or self._unit_lease.get() is not issued.lease
                    or issued.lease.key!=key or issued.retired.is_set()
                    or issued.lease.closed.is_set() or self._closed):
                return None
            return issued

    def _current_issued_unit(self,key):
        issued=self._resume_original_issued_unit(key)
        if issued is None:return None
        with self._lock:
            if (issued.registry.current.get(key) is not issued.entry_owner
                    or (issued.entry_owner.generation if issued.entry_owner is not None else 0)!=issued.entry_generation):
                return None
            return issued

    def _wrap_unit_legacy(self, review_one_fn: Callable) -> Callable:
        """A unit stays busy through verification, commit and tracking."""
        if getattr(review_one_fn, "_knowledge_unit_owner", None) is self:
            return review_one_fn

        @wraps(review_one_fn)
        def unit(gap, *args, **kwargs):
            key = self._gap_key(gap)
            with self._lock:
                self._busy[key] = self._busy.get(key, 0) + 1
            lease = _OwnedUnitLease(key, Event())
            unit_token = self._unit_lease.set(lease)
            try:
                from .knowledge_calls import owned_call_scope
                with owned_call_scope(lambda purpose, method: self._admit_client_key(key, purpose, method),
                                      validity=self.client_lifetime_valid,
                                      on_unobserved_attempts=lambda: self._mark_call_key_unknown(
                                          key, "opaque_client_attempts")):
                    return review_one_fn(gap, *args, **kwargs)
            finally:
                lease.closed.set()
                self._unit_lease.reset(unit_token)
                with self._lock:
                    self._busy[key] -= 1
                    if not self._busy[key]:
                        del self._busy[key]
                    if self._study_jobs is not None and key in self._study_review_touched:
                        self._study_review_finished.add(key)
                self.notify()

        setattr(unit, "_knowledge_unit_owner", self)
        return unit

    def mark_call_count_unknown(self, gap: dict, reason: str = "unowned_model_helper") -> None:
        self._mark_call_key_unknown(self._gap_key(gap), reason)

    def _mark_call_key_unknown(self, key: tuple[str, str, int], reason: str) -> None:
        with self._lock:
            self._unknown_calls.add(key)
            self._events.append({"event": "attempt_count_unknown", "unit": list(key), "reason": reason})
        self.notify()

    @staticmethod
    def _same_snapshot(left: KnowledgeOrigin, right: KnowledgeOrigin) -> bool:
        return same_review_snapshot(left, right)

    def _origin(self, ctx: dict) -> KnowledgeOrigin:
        # Reuse the exact inverse of the normal numbered review view. A stale
        # or unrecognised view cannot acquire a fresh whole-file identity.
        from .orchestrator import _raw_ihv_review_source

        from core.inventory.binary_builder import BINARY_PATH_PREFIX

        file_path = ctx.get("file")
        if ctx.get("is_binary") is True or isinstance(file_path, str) and file_path.startswith(BINARY_PATH_PREFIX):
            module = ctx.get("_binary_module_snapshot")
            scope = capture_binary_publication_scope(ctx, module) if isinstance(module, BinaryModuleSnapshot) else None
            binary = (capture_binary_input_identity(ctx, scope)
                      if scope is not None and scope.current(self.target_root) else None)
            if binary is not None:
                return BinaryKnowledgeOrigin(uuid4().hex, ctx["file"], ctx["function"], 0, 0, None,
                                             binary_identity=binary)
            return KnowledgeOrigin(uuid4().hex, ctx["file"], ctx["function"], 0, 0, None)
        start = ctx.get("line_start", 0)
        if type(start) is not int or start < 1:
            start = 0
        raw = _raw_ihv_review_source(ctx.get("source"), start)
        end = start + len(split_lines(raw)) - 1 if isinstance(raw, str) and raw else start
        identity = None
        if start and isinstance(raw, str) and raw:
            identity = capture_source_identity(
                self.target_root, ctx["file"], excerpt=raw, line_start=start,
            )
        return KnowledgeOrigin(uuid4().hex, ctx["file"], ctx["function"], start, end, identity)

    def wrap_primary_source_review(self, review_fn: Callable) -> Callable:
        """Explicit source-only producer hook; no completion/publication grant.

        The ordinary wrap_review path remains unselected. Native source input
        is captured at that original wrapper's actual pass/attempt boundary.
        No cost, request, retry, owner scope or paid allowance is reconstructed.
        """
        from . import primary_review_input as primary
        from .assessment_publication import AssessmentOwners
        with self._lock:
            if self._closed:
                raise ValueError("source_foundation_runtime_closed")
            if getattr(self, "_assessment_owners", None) is None:
                self._assessment_owners = AssessmentOwners()
                self._primary_source_observations = {}
            self._primary_source_module = primary
        original = self.wrap_review(review_fn)
        @wraps(original)
        def selected(ctx, config):
            from .original_glance_members import (original_full_selected_invocation,
                capture_original_full_selected_return)
            with original_full_selected_invocation(self,ctx,config):
                with primary.selected_original_source_runtime(self,original,ctx):
                    outcome=original(ctx,config)
                try:
                    capture_original_full_selected_return(self,ctx,outcome)
                except Exception as error:
                    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
                    if isinstance(error,(LLMBudgetExceededError,LLMCallAdmissionRefused)):
                        raise
                    logging.getLogger(__name__).warning("original Full question observation unavailable",exc_info=True)
                return outcome
        return selected

    def wrap_review(self, review_fn: Callable) -> Callable:
        """Capture source before a call; keep proposals separate from publication."""
        if getattr(review_fn, "_knowledge_review_owner", None) is self:
            return review_fn

        @wraps(review_fn)
        def review(ctx, config):
            primary=getattr(self,"_primary_source_module",None)
            source_selected=(primary is not None
                and primary.claim_selected_original_source_runtime(self,review,ctx))
            if self._accounting_config is not None and not source_selected:
                # A native CORE run cannot silently dispatch a legacy renderer
                # without the original source/owner/formatter transaction.
                from .knowledge_calls import KnowledgeCallRefused
                raise KnowledgeCallRefused("original_native_review_producer_unselected")
            from .binary_review_scope import BinaryModuleSnapshot
            from .review_availability import require_binary_implementation

            require_binary_implementation(ctx)
            supplied_binary = ctx.get("_binary_module_snapshot")
            binary_snapshot = supplied_binary if isinstance(supplied_binary, BinaryModuleSnapshot) else None
            binary_target = ctx.get("target_path")
            from .binary_review_scope import capture_binary_publication_scope
            binary_scope = (capture_binary_publication_scope(ctx, binary_snapshot)
                            if binary_snapshot is not None else None)
            if binary_snapshot is not None and binary_scope is None:
                from .knowledge_calls import KnowledgeCallRefused
                raise KnowledgeCallRefused("binary_occurrence_unavailable")
            captured = self._origin(ctx)
            if binary_scope is not None and not isinstance(captured, BinaryKnowledgeOrigin):
                from .knowledge_calls import KnowledgeCallRefused
                raise KnowledgeCallRefused("binary_view_identity_unavailable")
            key = self._key(captured)
            lease = self._unit_lease.get()
            refusal = ("unit_scope_closed" if lease is not None and lease.closed.is_set()
                       else "review_unit_identity_mismatch" if lease is not None and key != lease.key
                       else None)
            if refusal is not None and lease is not None:
                from .knowledge_calls import KnowledgeCallRefused
                with self._lock:
                    self._events.append({"event": "review_unit_refused", "unit": list(lease.key),
                                         "requested_unit": list(key),
                                         "reason": refusal})
                raise KnowledgeCallRefused(refusal)
            with self._lock:
                reservation = self._active_units.get(key)
            if reservation is not None:
                if not self._same_snapshot(captured, reservation.origin) or not self.can_publish(reservation):
                    raise ValueError("knowledge continuation source changed before review")
                origin = replace(captured, pass_id=reservation.packet.pass_id)
            else:
                origin = captured
            conditional_input = None
            requested_conditional_specs = [spec for spec in ctx.get("continuation_context_inputs", ())
                if isinstance(spec, dict) and spec.get("kind") == "conditional_source_model"]
            selected_conditional_ids = ([cid for cid in reservation.packet.external_context_ids
                if cid.startswith("context:conditional_source_model:")] if reservation is not None else [])
            if requested_conditional_specs and (len(selected_conditional_ids) != 1
                    or len(requested_conditional_specs) != 1
                    or requested_conditional_specs[0].get("context_id") != selected_conditional_ids[0]):
                from .knowledge_calls import KnowledgeCallRefused
                raise KnowledgeCallRefused("conditional_context_not_selected")
            if reservation is not None:
                from .conditional_review_context import ConditionalResultContext
                selected = [cid for cid in reservation.packet.external_context_ids
                            if cid.startswith("context:conditional_source_model:")]
                if selected:
                    conditional_input = ctx.get("conditional_result_context")
                    with self._lock:
                        retained = self._conditional_payloads.get((key, selected[0]))
                    with self._lock:
                        already_dispatched = self._conditional_dispatched.get(reservation.packet.pass_id)
                    if (len(selected) != 1 or type(conditional_input) is not ConditionalResultContext
                            or conditional_input is not retained or not conditional_input.current(ctx)):
                        raise ValueError("owned conditional context unavailable before review")
                    if already_dispatched is None and not conditional_input.pending_current(ctx):
                        # Another member of this same owned panel may have
                        # admitted and returned while currentness was read.
                        with self._lock:
                            admitted = self._conditional_dispatched.get(reservation.packet.pass_id)
                        if admitted is not conditional_input or not conditional_input.current(ctx):
                            raise ValueError("owned conditional context unavailable before review")
                    with self._lock:
                        previous = self._conditional_dispatched.setdefault(reservation.packet.pass_id, conditional_input)
                    if previous is not conditional_input:
                        raise ValueError("conditional context changed within review pass")
            from .binary_initial_type_delivery import capture_initial_type_inventory
            initial_type_inventory = (capture_initial_type_inventory(ctx, origin=origin)
                                      if isinstance(origin, BinaryKnowledgeOrigin) else None)
            from .reference_foundation import foundation_answers, foundation_required_for_file
            owned_references = reservation.packet.references if reservation is not None else ()
            initial_answers: tuple[ReferenceAnswer, ...] = ()
            from .ordinary_primary_publication import (
                _FAILED_REFERENCE_INPUT_BINDING, _original_scalar_function_binding_current)
            if not _original_scalar_function_binding_current(_FAILED_REFERENCE_INPUT_BINDING,None):
                raise ValueError('failed_recovery_reference_facade_binding_changed')
            captured_failed_references = _FAILED_REFERENCE_INPUT_BINDING[2](self,config,ctx,origin)
            if captured_failed_references is not None:
                if type(owned_references) is not tuple or len(owned_references)!=0:
                    raise ValueError('failed_recovery_additional_references_unavailable')
                initial_answers = captured_failed_references
                owned_references = (*owned_references, *initial_answers)
            elif origin.source_identity is not None and foundation_required_for_file(origin.file):
                foundation_id = "foundation:" + uuid5(UUID(self._foundation_namespace),
                    repr((self._key(origin), origin.source_identity))).hex
                from .orchestrator import _raw_ihv_review_source
                initial_answers = foundation_answers(ctx.get("language"), request_id=foundation_id,
                    source=_raw_ihv_review_source(ctx.get("source"), origin.line_start), file=origin.file)
                owned_references = (*owned_references, *initial_answers)
            # These immutable answers have stable identities across the unit's
            # panel. Shared compatibility fields never establish delivery.
            ctx["language_reference_answers"] = owned_references
            attempt_id = uuid4().hex
            primary_receipt = primary_owner = None
            panel_required = False
            if source_selected:
                # Actual original attempt identity, before original worker.
                from .ordinary_primary_publication import original_capture_required
                from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
                if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                    raise ValueError('original_panel_lookup_binding_changed')
                panel_required = _PANEL_LOOKUP_BINDING[2]('original_panel_capture_required')(self,config,ctx,origin)
                from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
                if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                    raise ValueError('original_panel_lookup_binding_changed')
                primary_owner = (_PANEL_LOOKUP_BINDING[2]('original_panel_member_owner')(self,config,ctx,origin,attempt_id)
                    if panel_required else self._assessment_owners.begin(origin, attempt_id, config,
                        primary_input_required=original_capture_required(self,config,ctx,origin)))
                if primary_owner is None:
                    raise ValueError("source_foundation_original_owner_unavailable")
                primary_receipt = primary.capture_primary_review_input(
                    self, config, ctx, origin, primary_owner)
                if primary_receipt is None:
                    raise ValueError("source_foundation_original_input_unavailable")
                if binary_scope is not None:
                    from .original_binary_input import bind_original_binary_receipt as bind_original_binary_receipt
                    if not ((_binary_call_args:=(primary_receipt,binary_scope,origin)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','bind_original_binary_receipt') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[2])) if type(_k) is not str]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[7])) if type(_k) is not str]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[8])) if type(_k) is not str]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[4])) if type(_k) is not str]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[0])) if type(_k) is not str]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and (not [_k for _k in list(dict.keys(_binary_pr[6])) if type(_k) is not str]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and (not [_k for _k in list(dict.keys(_binary_pr[2].__dict__)) if type(_k) is not str]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]:
                        raise ValueError("binary_foundation_original_receipt_unavailable")
            opaque=getattr(review_fn,"_knowledge_observed_client_contract",None) is not True
            if opaque and self._accounting_config is not None:
                from .knowledge_resume_runtime_hooks import original_controller,reserve_unobserved_review
                if original_controller(self) is None or not reserve_unobserved_review(self,key,
                        deadline_monotonic=checkpoint_io_deadline(self)):
                    raise ValueError("original_opaque_review_floor_unavailable")
            with self._lock:
                if opaque and self._accounting_config is None:
                    self._calls[key] = self._calls.get(key, 0) + 1
                    self._study_review_credit(key, attempt_id)
                if getattr(review_fn, "_knowledge_observed_client_contract", None) is not True:
                    self._unknown_calls.add(key)
                self._events.append({"event": "review_attempt", "attempt_id": attempt_id, "origin": asdict(origin)})
                # Retain resolved material even if fitting omits it or the
                # callback fails. This is not a prompt-delivery receipt.
                for answer in initial_answers:
                    self._events.append({"event": "initial_reference_answer", "attempt_id": attempt_id,
                                         "origin": asdict(origin), "answer": asdict(answer)})
            binary_archive_capture = (_begin_original_binary_archive_return(
                self, ctx, config, origin, binary_scope, attempt_id)
                if reservation is not None and binary_scope is not None
                    and self._accounting_config is None else None)
            from .ordinary_generation_transition import begin_original_child_attempt
            replacement_member=False
            if panel_required:
                from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
                if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                    raise ValueError('original_panel_lookup_binding_changed')
                replacement_member=_PANEL_LOOKUP_BINDING[2]('original_panel_replacement_attempt')(
                    self,config,ctx,origin,attempt_id,primary_owner,primary_receipt)
            # Actual issued panel members consume their own native A-F below.
            # The parent caller generation is not a scalar singleton declaration
            # for either member's maintained copied context/participant receipt.
            if not replacement_member and not panel_required:
                begin_original_child_attempt(self,config,ctx,origin,attempt_id,primary_owner,primary_receipt)
            from .failed_review_recovery import (before_original_failed_dispatch,
                record_original_failed_terminal, discard_original_successful_capture)
            try:
                failed_input = before_original_failed_dispatch(self,config,ctx,origin,primary_owner,primary_receipt)
            except Exception as failure_capture_error:
                from .ordinary_primary_publication import _protected
                if _protected(failure_capture_error):
                    raise
                failed_input = None
            try:
                from .knowledge_calls import owned_call_scope
                def review_admit(purpose, method):
                    if self._accounting_config is not None:
                        return self._admit_client_key(key,purpose,method,review_attempt_id=attempt_id,
                            current_assessment=primary_owner,current_input=primary_receipt,
                            current_context=ctx,current_admission=review_admit,
                            current_conditional=conditional_input,conditional_reservation=reservation)
                    if self._study_jobs is not None:
                        return self._admit_client_key(key, purpose, method, review_attempt_id=attempt_id,
                            current_assessment=primary_owner)
                    return self.admit_client_call(
                        {"file": origin.file, "name": origin.function, "line_start": origin.line_start},
                        purpose, method)

                def review_validity():
                    if not self.client_lifetime_valid():
                        return False
                    if primary_receipt is None:
                        return self._accounting_config is None
                    # SDK may invoke this under PreparedAttempt's owner lock.
                    # No Path.resolve, source read, WAL, formatter, or callback.
                    from .assessment_publication import _RUN_OWNER_LOCK
                    with _RUN_OWNER_LOCK,self._assessment_owners.lock,self._lock:
                        if not (primary.original_primary_admission_current(primary_receipt,ctx)
                                and self._conditional_dispatch_current(conditional_input,reservation,ctx,physical=False)):
                            return False
                        from .ordinary_primary_publication import (_CALLEE_LOOKUP_BINDING,_CALLEE_ORIGINAL_BINDING,
                            _original_scalar_function_binding_current)
                        if (_CALLEE_LOOKUP_BINDING is not _CALLEE_ORIGINAL_BINDING
                                or not _original_scalar_function_binding_current(_CALLEE_LOOKUP_BINDING,None)):
                            raise ValueError('original_callee_lookup_changed')
                        callee_dispatch_binding=_CALLEE_LOOKUP_BINDING[2]('original_callee_dispatch_current')
                        if (type(callee_dispatch_binding) is not tuple or len(callee_dispatch_binding)!=8
                                or type(callee_dispatch_binding[0]) is not dict
                                or not (not [_k for _k in list(dict.keys(callee_dispatch_binding[0])) if type(_k) is not str])
                                or type(callee_dispatch_binding[1]) is not str
                                or callee_dispatch_binding[1]!='original_callee_dispatch_current'
                                or type(callee_dispatch_binding[2]) is not _CalleeFunctionType
                                or dict.get(callee_dispatch_binding[0],callee_dispatch_binding[1]) is not callee_dispatch_binding[2]
                                or callee_dispatch_binding[2].__code__ is not callee_dispatch_binding[3]
                                or callee_dispatch_binding[2].__globals__ is not callee_dispatch_binding[0]
                                or callee_dispatch_binding[2].__defaults__ is not None
                                or callee_dispatch_binding[2].__kwdefaults__ is not None):
                            raise ValueError('original_callee_endpoint_changed_after_lookup')
                        callee_current=callee_dispatch_binding[2](self,reservation,ctx,physical=False)
                        return callee_current is None or callee_current is True

                def review_preparation_validity():
                    # Called only from original SDK PRE, outside SDK owner lock.
                    if not ((primary_receipt.dispatch_current(ctx) if primary_receipt is not None
                            else self._accounting_config is None)
                            and self._conditional_dispatch_current(conditional_input,reservation,ctx,physical=True)):
                        return False
                    from .ordinary_primary_publication import (_CALLEE_LOOKUP_BINDING,_CALLEE_ORIGINAL_BINDING,
                        _original_scalar_function_binding_current)
                    if (_CALLEE_LOOKUP_BINDING is not _CALLEE_ORIGINAL_BINDING
                            or not _original_scalar_function_binding_current(_CALLEE_LOOKUP_BINDING,None)):
                        raise ValueError('original_callee_lookup_changed')
                    callee_dispatch_binding=_CALLEE_LOOKUP_BINDING[2]('original_callee_dispatch_current')
                    if (type(callee_dispatch_binding) is not tuple or len(callee_dispatch_binding)!=8
                            or type(callee_dispatch_binding[0]) is not dict
                            or not (not [_k for _k in list(dict.keys(callee_dispatch_binding[0])) if type(_k) is not str])
                            or type(callee_dispatch_binding[1]) is not str
                            or callee_dispatch_binding[1]!='original_callee_dispatch_current'
                            or type(callee_dispatch_binding[2]) is not _CalleeFunctionType
                            or dict.get(callee_dispatch_binding[0],callee_dispatch_binding[1]) is not callee_dispatch_binding[2]
                            or callee_dispatch_binding[2].__code__ is not callee_dispatch_binding[3]
                            or callee_dispatch_binding[2].__globals__ is not callee_dispatch_binding[0]
                            or callee_dispatch_binding[2].__defaults__ is not None
                            or callee_dispatch_binding[2].__kwdefaults__ is not None):
                        raise ValueError('original_callee_endpoint_changed_after_lookup')
                    callee_current=callee_dispatch_binding[2](self,reservation,ctx,physical=True)
                    return callee_current is None or callee_current is True

                with owned_call_scope(review_admit,
                        work_id="review:" + origin.pass_id, beneficiaries=(origin.pass_id,),
                        validity=(review_validity if primary_receipt is not None else self.client_lifetime_valid),
                        preparation_validity=(review_preparation_validity if primary_receipt is not None else None),
                        attempt_observer_factory=(None if self._accounting_config is None else
                            lambda actual_client,scope:self._make_original_unit_observer(key,actual_client,scope)),
                        on_unobserved_attempts=lambda: self._mark_call_key_unknown(
                            key, "opaque_client_attempts")):
                    if primary_receipt is None:
                        if primary is None:
                            outcome=review_fn(ctx,config)
                        else:
                            # Default nested invocation does not inherit outer
                            # selected source/formatter ownership.
                            with primary.suspend_primary_input():
                                outcome=review_fn(ctx,config)
                    else:
                        with primary.primary_input_scope(primary_receipt):
                            outcome = review_fn(ctx, config)
                        # Pending source-only observation. No native result/
                        # completion/ACK authority is inferred or published.
                        # An optional observation fault cannot rerun/suppress
                        # the already returned original worker result.
                        from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
                        try:
                            current_input = primary_receipt.current(ctx)
                            from .assessment_publication import _RUN_OWNER_LOCK
                            with _RUN_OWNER_LOCK, self._assessment_owners.lock, self._lock:
                                if (not self._closed and current_input
                                        and primary.original_input_lifetime_current(primary_receipt,ctx)
                                        and primary._original_owner_current(primary_owner)):
                                    from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
                                    if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                                        raise ValueError('original_panel_lookup_binding_changed')
                                    if not _PANEL_LOOKUP_BINDING[2]('remember_original_panel_observation')(self,primary_owner,primary_receipt,outcome):
                                        self._primary_source_observations[primary_owner.occurrence] = (
                                            primary_owner, primary_receipt, outcome)
                        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
                            raise  # Genuine typed owner stops are not optional diagnostics.
                        except Exception:
                            pass
            except BaseException as original_review_error:
                from .ordinary_primary_publication import (_CALLER_PANEL_LOOKUP_BINDING,
                    _CALLER_PANEL_PRODUCERS,_original_scalar_function_binding_current)
                if _CALLER_PANEL_PRODUCERS is not None:
                    if not _original_scalar_function_binding_current(_CALLER_PANEL_LOOKUP_BINDING,None):
                        raise ValueError('original_study_panel_terminal_lookup_changed')
                    _CALLER_PANEL_LOOKUP_BINDING[2]('record_original_context_panel_terminal')(
                        self,config,ctx,origin,attempt_id,primary_owner,primary_receipt,original_review_error)
                from .ordinary_primary_publication import _protected
                try:
                    record_original_failed_terminal(failed_input, original_review_error)
                except BaseException as failure_observation_error:
                    if _protected(failure_observation_error) and not _protected(original_review_error):
                        raise
                    BaseException.add_note(original_review_error, 'Original failed-input observation unavailable')
                self._study_review_returned(key, attempt_id, success=False)
                with self._lock:
                    self._events.append({"event": "review_failed", "attempt_id": attempt_id,
                                         "pass_id": origin.pass_id})
                self.notify()
                from .ordinary_generation_transition import record_original_child_failure
                from .ordinary_primary_publication import _protected
                try:
                    replacement_failure=False
                    if replacement_member:
                        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
                        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                            raise ValueError('original_panel_lookup_binding_changed')
                        replacement_failure=_PANEL_LOOKUP_BINDING[2]('original_panel_replacement_failure')(
                            self,config,ctx,origin,attempt_id,primary_owner,primary_receipt,original_review_error)
                    if not replacement_failure:
                        record_original_child_failure(self,config,ctx,origin,attempt_id,
                            primary_owner,primary_receipt,original_review_error)
                except BaseException as generation_error:
                    if _protected(generation_error) and not _protected(original_review_error):
                        raise
                    try:
                        BaseException.add_note(original_review_error,"ordinary failed-generation observation unavailable")
                    except BaseException:
                        pass
                raise
            _finish_original_binary_archive_return(binary_archive_capture, outcome)
            self._study_review_returned(key, attempt_id, success=True)
            from .review_claims import begin_review
            # Pipeline-owned: a model cannot supply the original source stamp.
            from .original_glance_members import begin_original_full_runtime_annotation,finish_original_full_runtime_annotation
            original_full_annotation=begin_original_full_runtime_annotation(self,ctx,config,outcome,origin,attempt_id)
            from .ordinary_primary_native import begin_original_primary_annotation, finish_original_primary_annotation
            ordinary_primary_annotation=begin_original_primary_annotation(self,ctx,config,outcome,origin,attempt_id)
            from .ordinary_warm_cache import begin_original_warm_annotation,finish_original_warm_annotation
            warm_annotation=begin_original_warm_annotation(self,ctx,config,outcome,origin,attempt_id)
            outcome.review_result = dict(outcome.review_result or {})
            history = begin_review(origin, attempt_id)
            from .source_review_only import retain
            history = retain(history, outcome.review_result)
            if binary_scope is not None:
                outcome.binary_publication_scope = binary_scope
                from .original_binary_input import is_binary_source as is_binary_source, binary_runtime_record as binary_runtime_record
                outcome.review_result["binary_review_binding"] = (((_binary_call_args:=(primary_receipt,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_runtime_record') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[2])) if type(_k) is not str]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[7])) if type(_k) is not str]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[8])) if type(_k) is not str]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[4])) if type(_k) is not str]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[0])) if type(_k) is not str]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and (not [_k for _k in list(dict.keys(_binary_pr[6])) if type(_k) is not str]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and (not [_k for _k in list(dict.keys(_binary_pr[2].__dict__)) if type(_k) is not str]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                    if primary_receipt is not None and ((_binary_call_args:=(primary_receipt.source,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','is_binary_source') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[2])) if type(_k) is not str]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[7])) if type(_k) is not str]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[8])) if type(_k) is not str]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[4])) if type(_k) is not str]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[0])) if type(_k) is not str]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and (not [_k for _k in list(dict.keys(_binary_pr[6])) if type(_k) is not str]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and (not [_k for _k in list(dict.keys(_binary_pr[2].__dict__)) if type(_k) is not str]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                    else binary_scope.record())
                with self._lock:
                    assert isinstance(origin, BinaryKnowledgeOrigin)
                    self._binary_review_scopes[(origin.pass_id, attempt_id)] = (binary_scope, origin)
            # This is descriptive attribution to the actual completed
            # renderer invocation, never proof authority or current freshness.
            if (getattr(review_fn, "_knowledge_observed_client_contract", None) is True
                    and outcome.review_result.get("status") == outcome.status
                    and outcome.review_result.get("counter_escalated") is not True):
                from .assessment_basis import record_assessment_basis
                recorded = record_assessment_basis(history, origin=origin,
                    attempt_id=attempt_id, status=outcome.status)
                if recorded is not None:
                    history = recorded
            callee_only = (reservation is not None
                and len(reservation.packet.external_context_ids)==1
                and reservation.packet.external_context_ids[0].startswith('context:callee_contract:'))
            if "caller_context_delivery" in outcome.review_result and not callee_only:
                from .review_context_inputs import context_inputs_from_delivery
                dependencies = context_inputs_from_delivery(outcome.review_result["caller_context_delivery"], origin)
                if dependencies is not None:
                    history["source_inputs"] = dependencies
            from .review_context_inputs import context_inputs_from_sources, merge_context_inputs
            from .reference_inputs import reference_inputs_from_delivery
            study_manifest, live_inputs, live_valid = self._capture_delivered_inputs(
                origin, reservation, outcome.review_result, conditional_input=conditional_input)
            reference_manifest = reference_inputs_from_delivery(
                outcome.review_result.get("language_reference_delivery"),
                owned_references)
            if reference_manifest is not None:
                history["reference_inputs"] = reference_manifest
                from .reference_foundation import SELECTION_FIELD, delivered_selection
                selection = delivered_selection(owned_references, reference_manifest)
                if selection is not None:
                    history[SELECTION_FIELD] = selection
                # Reference-only assessments still bind their original target,
                # and use root-qualified source records under the ctx3 contract.
                primary_manifest = context_inputs_from_sources(
                    [("target", origin.file, origin.source_identity.sha256)]
                    if origin.source_identity is not None else [],
                    complete=origin.source_identity is not None)
                study_manifest = merge_context_inputs(study_manifest, primary_manifest)
            if ctx.get("synthesis_review_context") is not None:
                from .synthesis_review_context import SynthesisReviewContext
                if isinstance(ctx["synthesis_review_context"], SynthesisReviewContext):
                    # The match's producer/source correspondence is not a
                    # separately validated source dependency. Retain that loss.
                    study_manifest = merge_context_inputs(study_manifest, context_inputs_from_sources(
                        [("target", origin.file, origin.source_identity.sha256)]
                        if origin.source_identity is not None else [], complete=False))
            if callee_only:
                # The language rules that this runtime adds to every review of such
                # a file are its own input; only requested ones would be foreign.
                if history.get('source_inputs') is not None or reservation.packet.references:
                    raise ValueError('original_callee_input_capture_mixed_annotation')
                dependencies = study_manifest
            else:
                dependencies = merge_context_inputs(history.get("source_inputs"), study_manifest)
            if dependencies is not None:
                history["source_inputs"] = dependencies
            outcome.review_result["review_claims"] = history
            if dependencies is not None and live_valid:
                from .review_context_inputs import context_inputs_record_digest
                record_digest = context_inputs_record_digest(dependencies)
                if record_digest is not None:
                    from .function_assessment import capture_completed_assessment
                    decision = (capture_completed_assessment(outcome, origin=origin, attempt_id=attempt_id)
                                if getattr(review_fn, "_knowledge_observed_client_contract", None) is True else None)
                    outcome.review_input_scope = ReviewInputScope(origin, record_digest, live_inputs, decision)
            if reservation is not None:
                with self._lock:
                    self._live_input_sets.setdefault(reservation.packet.pass_id, []).append(live_inputs)
                    if not live_valid:
                        self._live_input_errors.add(reservation.packet.pass_id)
                        self._events.append({"event": "review_inputs_unbound", "attempt_id": attempt_id,
                            "pass_id": reservation.packet.pass_id, "reason": "delivered_input_binding_unavailable"})
            current = capture_source_identity(self.target_root, origin.file)
            if reservation is not None:
                knowledge_delivery = {field: deepcopy(outcome.review_result[field])
                    for field in ("language_reference_delivery", "source_study_delivery")
                    if isinstance(outcome.review_result.get(field), list)}
                if knowledge_delivery:
                    with self._lock:
                        self._knowledge_deliveries.setdefault(reservation.packet.pass_id, []).append(knowledge_delivery)
                delivered = outcome.review_result.get("caller_context_delivery")
                if isinstance(delivered, list):
                    with self._lock:
                        self._caller_deliveries.setdefault(reservation.packet.pass_id, []).append(deepcopy(delivered))
                external = outcome.review_result.get("external_context_delivery")
                if (isinstance(external, list)
                        and getattr(review_fn, "_knowledge_observed_client_contract", None) is True):
                    with self._lock:
                        self._external_deliveries.setdefault(reservation.packet.pass_id, []).append(deepcopy(external))
            if reservation is not None and isinstance(origin, BinaryKnowledgeOrigin):
                from .binary_context_inputs import capture_binary_context_inputs, binary_context_record_digest
                external = outcome.review_result.get("external_context_delivery")
                if self._accounting_config is not None:
                    from .original_binary_callee_continuation import capture_context_record as capture_context_record
                    record=((_binary_call_args:=(ctx,origin,external)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','capture_context_record') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[2])) if type(_k) is not str]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[7])) if type(_k) is not str]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[8])) if type(_k) is not str]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[4])) if type(_k) is not str]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[0])) if type(_k) is not str]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and (not [_k for _k in list(dict.keys(_binary_pr[6])) if type(_k) is not str]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and (not [_k for _k in list(dict.keys(_binary_pr[2].__dict__)) if type(_k) is not str]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                else:
                    record = (capture_binary_context_inputs(ctx, origin, external)
                              if getattr(review_fn, "_knowledge_observed_client_contract", None) is True else None)
                if self._accounting_config is not None:
                    from .original_binary_callee_continuation import context_record_digest as context_record_digest
                    digest=((_binary_call_args:=(record,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','context_record_digest') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[2])) if type(_k) is not str]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[7])) if type(_k) is not str]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[8])) if type(_k) is not str]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[4])) if type(_k) is not str]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[0])) if type(_k) is not str]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and (not [_k for _k in list(dict.keys(_binary_pr[6])) if type(_k) is not str]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and (not [_k for _k in list(dict.keys(_binary_pr[2].__dict__)) if type(_k) is not str]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                else:
                    digest = binary_context_record_digest(record)
                expected = set(reservation.packet.external_context_ids)
                retained = {row["context_id"] for row in record["contexts"]} if record is not None else set()
                if record is None or digest is None or retained != expected or binary_scope is None:
                    with self._lock:
                        self._live_input_errors.add(reservation.packet.pass_id)
                        self._binary_review_scopes.pop((origin.pass_id, attempt_id), None)
                    # Missing required context cannot downgrade this attempted
                    # continuation into a publishable plain binary review.
                    outcome.binary_publication_scope = None
                    outcome.review_result["binary_review_binding"] = None
                else:
                    history["binary_inputs"] = record
                    outcome.review_result["review_claims"] = history
                    bound = replace(binary_scope, context_digest=digest)
                    if self._accounting_config is not None:
                        from .original_binary_callee_continuation import context_transition as context_transition
                        record=((_binary_call_args:=(primary_receipt,binary_scope,bound,origin,outcome,record,reservation)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','context_transition') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[2])) if type(_k) is not str]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[7])) if type(_k) is not str]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[8])) if type(_k) is not str]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[4])) if type(_k) is not str]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[0])) if type(_k) is not str]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and (not [_k for _k in list(dict.keys(_binary_pr[6])) if type(_k) is not str]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and (not [_k for _k in list(dict.keys(_binary_pr[2].__dict__)) if type(_k) is not str]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                        history['binary_inputs']=record
                        from .original_binary_input import bind_original_binary_context_receipt as bind_original_binary_context_receipt
                        ((_binary_call_args:=(primary_receipt,bound,origin)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','bind_original_binary_context_receipt') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[2])) if type(_k) is not str]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[7])) if type(_k) is not str]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[8])) if type(_k) is not str]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[4])) if type(_k) is not str]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[0])) if type(_k) is not str]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and (not [_k for _k in list(dict.keys(_binary_pr[6])) if type(_k) is not str]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and (not [_k for _k in list(dict.keys(_binary_pr[2].__dict__)) if type(_k) is not str]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                    outcome.binary_publication_scope = bound
                    outcome.review_result["binary_review_binding"] = bound.record()
                    with self._lock:
                        self._binary_review_scopes[(origin.pass_id, attempt_id)] = (bound, origin)
                        self._binary_context_records.setdefault(origin.pass_id, []).append(deepcopy(record))
                        self._binary_context_origins[origin.pass_id] = origin
            # Retain this invocation's fitting, including explicit omissions.
            # This is disclosure only; continuation credit uses owned receipts.
            reference_fitting = outcome.review_result.get("language_reference_delivery")
            # Retain the original pre-call binding. A callback cannot refresh
            # changed bytes by replacing its context's transient snapshot.
            binary_current = binary_snapshot is None or (
                ctx.get("_binary_module_snapshot") is binary_snapshot
                and ctx.get("target_path") == binary_target and binary_snapshot.current())
            binary_view_current = True
            if binary_snapshot is not None:
                try:
                    binary_view_current = self._same_snapshot(self._origin(ctx), origin)
                except (KeyError, TypeError, ValueError, UnicodeError):
                    binary_view_current = False
            initial_binary_types = None
            if (isinstance(origin, BinaryKnowledgeOrigin) and binary_current and binary_view_current
                    and getattr(review_fn, "_knowledge_observed_client_contract", None) is True):
                from .binary_initial_type_delivery import capture_initial_type_delivery
                initial_binary_types = capture_initial_type_delivery(
                    outcome.review_result.get("binary_initial_type_delivery"), origin=origin, ctx=ctx,
                    inventory=initial_type_inventory)
            if initial_binary_types is not None:
                outcome.review_result["binary_initial_type_delivery"] = initial_binary_types.records()
            else:
                outcome.review_result.pop("binary_initial_type_delivery", None)
            assessment_record = None
            if reservation is not None:
                from .assessment_record import ROLE, retain_assessment
                from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
                try:
                    assessment_record = retain_assessment(config.out_dir, outcome, origin=origin,
                        attempt_id=attempt_id, history=history, inputs=live_inputs if live_valid else (),
                        observed=getattr(review_fn, "_knowledge_observed_client_contract", None) is True,
                        binary_runtime=(self if self._accounting_config is None else None),
                        binary_return=binary_archive_capture,
                        binary_scope=(bound if isinstance(origin, BinaryKnowledgeOrigin)
                            and record is not None and digest is not None and retained == expected
                            and binary_scope is not None and binary_current and binary_view_current
                            and live_valid else None), binary_target=binary_target)
                except (LLMBudgetExceededError, LLMCallAdmissionRefused):
                    raise  # Preserve the exact original typed owner stop and traceback.
                except Exception:
                    # Optional diagnostic retention cannot repeat or suppress an
                    # already returned callback. It supplies no SDK authority.
                    assessment_record = {"state": "unavailable", "role": ROLE,
                                         "reason": "assessment-retention-unavailable"}
                if isinstance(history.get("review"), dict):
                    history["review"]["assessment_record"] = assessment_record
            # Configured native binary archive is separate from legacy IHV retention.
            # It observes only an actual still-open original annotation.
            try:
                _bc=_BINARY_CHECKER_BINDING
                _bf=_bc[0]
                if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
                        or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
                        or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
                        or type(_bc[2]) is not dict or not (not [_k for _k in list(dict.keys(_bc[2])) if type(_k) is not str])
                        or dict.get(_bc[2],'binding_current') is not _bf
                        or type(_bc[5]) is not _BinaryModuleType
                        or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
                        or type(_bc[7]) is not dict or not (not [_k for _k in list(dict.keys(_bc[7])) if type(_k) is not str])
                        or dict.get(_bc[7],'modules') is not _bc[8]
                        or type(_bc[8]) is not dict or not (not [_k for _k in list(dict.keys(_bc[8])) if type(_k) is not str])
                        or dict.get(_bc[8],_bc[6]) is not _bc[5]
                        or type(_BINARY_ENDPOINT_PEERS) is not dict
                        or not (not [_k for _k in list(dict.keys(_BINARY_ENDPOINT_PEERS)) if type(_k) is not str])):
                    raise ValueError('original_binary_endpoint_checker_changed')
                if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_archive'),
                        ('archive_original_binary_return','_bindings_current')):
                    raise ValueError('binary_archive_endpoint_changed')
                binary_assessment_record=((_binary_call_args:=(self,config,ctx,outcome,origin,attempt_id,ordinary_primary_annotation,history,primary_receipt)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_archive','archive_original_binary_return') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[2])) if type(_k) is not str]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[7])) if type(_k) is not str]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[8])) if type(_k) is not str]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[4])) if type(_k) is not str]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[0])) if type(_k) is not str]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and (not [_k for _k in list(dict.keys(_binary_pr[6])) if type(_k) is not str]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and (not [_k for _k in list(dict.keys(_binary_pr[2].__dict__)) if type(_k) is not str]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
                if binary_assessment_record is not None and type(history.get('review')) is dict:
                    assessment_record=binary_assessment_record
                    history['review']['assessment_record']=assessment_record
            except Exception as archive_error:
                from .ordinary_primary_publication import _protected
                if _protected(archive_error):raise
                pass  # Existing legacy unavailable/recorded DATA remains unchanged.
            with self._lock:
                self._events.append({"event": "review_assessment", "attempt_id": attempt_id,
                    "pass_id": origin.pass_id, "status": outcome.status,
                    "body": (outcome.body or "")[:4000],
                    "body_omitted_chars": max(0, len(outcome.body or "") - 4000),
                    **({"assessment_record": assessment_record} if assessment_record is not None else {}),
                    "hypothesis": outcome.hypothesis, "hypotheses": deepcopy(outcome.hypotheses),
                    "model": outcome.model, "cost_usd": outcome.cost_usd,
                    **({"language_reference_delivery": deepcopy(reference_fitting)}
                       if isinstance(reference_fitting, list) else {}),
                    **({"binary_initial_type_delivery": initial_binary_types.records()}
                       if initial_binary_types is not None else {}),
                    "source_unchanged_after_call": origin.source_identity is not None and current == origin.source_identity,
                    **({"binary_module_unchanged_after_call": binary_current,
                        "binary_view_unchanged_after_call": binary_view_current} if binary_snapshot is not None else {})})
            if not binary_current or not binary_view_current:
                from .knowledge_calls import KnowledgeCallRefused

                reason = "binary_module_changed_or_unavailable" if not binary_current else "binary_view_changed_or_unavailable"
                with self._lock:
                    # Paid attribution survives in events, but a failed call
                    # must never become a scheduling owner after view restore.
                    self._binary_review_scopes.pop((origin.pass_id, attempt_id), None)
                    if reservation is not None:
                        self._live_input_errors.add(reservation.packet.pass_id)
                        self._binary_context_records.pop(reservation.packet.pass_id, None)
                        self._binary_context_origins.pop(reservation.packet.pass_id, None)
                    self._events.append({"event": "review_input_invalidated", "attempt_id": attempt_id,
                        "pass_id": origin.pass_id, "domain": "binary", "phase": "post_call", "reason": reason})
                self.notify()
                raise KnowledgeCallRefused(reason)
            finish_original_full_runtime_annotation(self,ctx,config,outcome,origin,attempt_id,
                original_full_annotation,history)
            finish_original_primary_annotation(self,ctx,config,outcome,origin,attempt_id,
                ordinary_primary_annotation,history)
            finish_original_warm_annotation(self,ctx,config,outcome,origin,attempt_id,
                warm_annotation,history)
            self._register(origin, ctx, outcome.review_result, delivered_references=reference_manifest,
                           initial_binary_types=initial_binary_types, initial_type_inventory=initial_type_inventory)
            self._register_caller_requests(origin, outcome.review_result, ctx=ctx)
            if isinstance(outcome.review_input_scope, ReviewInputScope):
                with self._lock:
                    self._source_review_scopes[(origin.pass_id, attempt_id)] = outcome.review_input_scope
            # Actual G copy producer runs while the genuine unit is active and
            # BEFORE original conditional binder captures exact outcome identity.
            # Original SDK/native outcome and dictionaries remain unchanged.
            from .ordinary_primary_publication import original_derived_outcome
            try:
                from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
                if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                    raise ValueError('original_panel_lookup_binding_changed')
                if not _PANEL_LOOKUP_BINDING[2]('capture_original_member_return')(self,config,ctx,outcome,primary_receipt):
                    outcome = original_derived_outcome(self,config,ctx,outcome,primary_receipt)
            except BaseException as original_completion_error:
                # A returned error DTO is not an actual native completion.
                # The actual original failure producer may retain known prior
                # DATA, while preserving this exact binding failure/stop.
                from .ordinary_generation_transition import record_original_child_failure
                from .ordinary_primary_publication import _protected
                try:
                    record_original_child_failure(self,config,ctx,origin,attempt_id,
                        primary_owner,primary_receipt,original_completion_error)
                except BaseException as failure_observation_error:
                    if _protected(failure_observation_error) and not _protected(original_completion_error):
                        raise
                    try:
                        BaseException.add_note(original_completion_error,
                            "ordinary failed-native-binding disposition observation unavailable")
                    except BaseException:
                        pass
                raise
            # The run-private conditional grant exists only after a real review
            # return. Persisted history/model fields cannot recreate this grant.
            from .prepared_claim_pipeline import PreparedClaimPipeline
            conditional_pipeline = getattr(config, "prepared_claim_pipeline", None)
            if type(conditional_pipeline) is PreparedClaimPipeline:
                from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
                try:
                    conditional_pipeline.bind_conditional_live_review(outcome, origin)
                except (LLMBudgetExceededError, LLMCallAdmissionRefused):
                    raise
                except Exception:
                    try:
                        logging.getLogger(__name__).warning(
                            "conditional live review binding unavailable", exc_info=True)
                    except (LLMBudgetExceededError, LLMCallAdmissionRefused):
                        raise
                    except Exception:
                        pass  # Optional warning cannot replace optional binding failure.
            discard_original_successful_capture(failed_input)
            self.notify()
            return outcome

        setattr(review, "_knowledge_review_owner", self)
        return review

    def _capture_delivered_inputs(self, origin: KnowledgeOrigin, reservation: KnowledgeReservation | None,
                                  review: dict, *, conditional_input=None) -> tuple[dict | None, tuple[CapturedReviewInput, ...], bool]:
        """Use owned supplied material bindings, never model dependency guesses."""
        from .review_context_inputs import context_inputs_from_sources

        from .ordinary_primary_publication import (_CALLEE_LOOKUP_BINDING,_CALLEE_ORIGINAL_BINDING,
            _original_scalar_function_binding_current)
        if (_CALLEE_LOOKUP_BINDING is not _CALLEE_ORIGINAL_BINDING
                or not _original_scalar_function_binding_current(_CALLEE_LOOKUP_BINDING,None)):
            raise ValueError('original_callee_lookup_changed')
        callee_endpoint_binding=_CALLEE_LOOKUP_BINDING[2]('capture_original_callee_inputs')  # type: tuple | None
        # No Python delegate returns between this C metadata repeat and the call.
        if (type(callee_endpoint_binding) is not tuple or len(callee_endpoint_binding)!=8
                or type(callee_endpoint_binding[0]) is not dict
                or not (not [_k for _k in list(dict.keys(callee_endpoint_binding[0])) if type(_k) is not str])
                or type(callee_endpoint_binding[1]) is not str or callee_endpoint_binding[1]!='capture_original_callee_inputs'
                or type(callee_endpoint_binding[2]) is not _CalleeFunctionType
                or dict.get(callee_endpoint_binding[0],callee_endpoint_binding[1]) is not callee_endpoint_binding[2]
                or callee_endpoint_binding[2].__code__ is not callee_endpoint_binding[3]  # type: ignore[union-attr]  # Slot[2] exact FunctionType is guarded above and repeated.
                or callee_endpoint_binding[2].__globals__ is not callee_endpoint_binding[0]  # type: ignore[union-attr]  # Slot[2] exact FunctionType is guarded above and repeated.
                or callee_endpoint_binding[2].__defaults__ is not callee_endpoint_binding[4]  # type: ignore[union-attr]  # Slot[2] exact FunctionType is guarded above and repeated.
                or callee_endpoint_binding[4] is not None
                or callee_endpoint_binding[2].__kwdefaults__ is not callee_endpoint_binding[5]  # type: ignore[union-attr]  # Slot[2] exact FunctionType is guarded above and repeated.
                or callee_endpoint_binding[5] is not None):
            raise ValueError('original_callee_endpoint_changed_after_lookup')
        callee_capture=callee_endpoint_binding[2](self,origin,reservation,review)  # type: ignore[misc]  # Slot[2] exact FunctionType is guarded above and repeated.
        # No Python delegate returns between this C metadata repeat and the call.
        if (type(callee_endpoint_binding) is not tuple or len(callee_endpoint_binding)!=8
                or type(callee_endpoint_binding[0]) is not dict
                or not (not [_k for _k in list(dict.keys(callee_endpoint_binding[0])) if type(_k) is not str])
                or type(callee_endpoint_binding[1]) is not str or callee_endpoint_binding[1]!='capture_original_callee_inputs'
                or type(callee_endpoint_binding[2]) is not _CalleeFunctionType
                or dict.get(callee_endpoint_binding[0],callee_endpoint_binding[1]) is not callee_endpoint_binding[2]
                or callee_endpoint_binding[2].__code__ is not callee_endpoint_binding[3]  # type: ignore[union-attr]  # Slot[2] exact FunctionType is guarded above and repeated.
                or callee_endpoint_binding[2].__globals__ is not callee_endpoint_binding[0]  # type: ignore[union-attr]  # Slot[2] exact FunctionType is guarded above and repeated.
                or callee_endpoint_binding[2].__defaults__ is not callee_endpoint_binding[4]  # type: ignore[union-attr]  # Slot[2] exact FunctionType is guarded above and repeated.
                or callee_endpoint_binding[4] is not None
                or callee_endpoint_binding[2].__kwdefaults__ is not callee_endpoint_binding[5]  # type: ignore[union-attr]  # Slot[2] exact FunctionType is guarded above and repeated.
                or callee_endpoint_binding[5] is not None):
            raise ValueError('original_callee_endpoint_changed_after_lookup')
        if callee_capture is not None:
            # The binary family carries no source study manifest — it returns
            # the full (None, inputs, True) triple rather than fabricating
            # source stamps; only that exact honest shape passes through.
            if (type(callee_capture) is tuple and len(callee_capture)==3
                    and callee_capture[0] is None and type(callee_capture[1]) is tuple
                    and callee_capture[2] is True):
                return callee_capture
            if (type(callee_capture) is not tuple or len(callee_capture)!=2
                    or type(callee_capture[0]) is not dict or type(callee_capture[1]) is not tuple):
                raise ValueError('original_callee_input_capture_shape')
            # The selected original family validates inherited delivery against
            # prior receipt identity before any generic source constructor.
            return callee_capture[0],callee_capture[1],True
        captured: list[CapturedReviewInput] = []
        study_seen = False
        valid = True
        explanations = reservation.packet.explanations if reservation is not None else ()
        caller_answers = {answer.request_id: answer for answer in
                          (reservation.packet.caller_contexts if reservation is not None else ())}
        if explanations and "source_study_delivery" not in review:
            study_seen = True
            valid = False
        study_rows = review.get("source_study_delivery", [])
        if not isinstance(study_rows, list):
            study_seen = True
            valid = False
            study_rows = []
        for row in study_rows:
            if not isinstance(row, dict) or type(row.get("delivered")) is not bool:
                study_seen = True
                valid = False
                continue
            if row["delivered"] is not True:
                continue
            study_seen = True
            linked = [answer for answer in explanations if answer.request_id == row.get("request_id")]
            materials = tuple(material for answer in linked for material in answer.inputs)
            expected_ids = list(dict.fromkeys(material.binding_id for material in materials))
            if not linked or not materials or row.get("input_binding_ids") != expected_ids:
                valid = False
                continue
            exported = self.bindings.snapshot_inputs(materials)
            if exported is None:
                valid = False
            else:
                captured.extend(exported)
        if caller_answers and "caller_context_delivery" not in review:
            valid = False
        caller_rows = review.get("caller_context_delivery", [])
        if not isinstance(caller_rows, list):
            valid = False
            caller_rows = []
        for row in caller_rows:
            if not isinstance(row, dict) or type(row.get("delivered")) is not bool:
                valid = False
                continue
            if row["delivered"] is not True:
                continue
            request_id = row.get("request_id")
            if not isinstance(request_id, str):
                valid = False
                continue
            answer = caller_answers.get(request_id)
            material = answer.material if answer is not None else None
            supplied = row.get("source_materials")
            if (material is None or not isinstance(supplied, list) or len(supplied) != 1
                    or not isinstance(supplied[0], dict)
                    or supplied[0].get("file") != material.file
                    or supplied[0].get("sha256") != material.source_identity.sha256
                    or supplied[0].get("source_version") != list(material.source_identity.version)):
                valid = False
                continue
            captured.append(CapturedReviewInput("target", self.target_root.resolve(),
                                               material.file, material.source_identity))
        conditional_selected = (reservation is not None and any(cid.startswith("context:conditional_source_model:")
                                for cid in reservation.packet.external_context_ids))
        if conditional_selected:
            from .conditional_review_context import ConditionalResultContext
            study_seen = True
            expected = (conditional_input.delivery_metadata() if type(conditional_input) is ConditionalResultContext else None)
            rows = review.get("external_context_delivery", [])
            if (expected is None or not conditional_input.current(self.target_root)
                    or not isinstance(rows, list) or not any(isinstance(row, dict)
                        and row.get("kind") == "conditional_source_model" and row.get("delivered") is True
                        and all(row.get(key) == value for key, value in expected.items()) for row in rows)):
                valid = False
            else:
                captured.extend(conditional_input.source_inputs())
        manifest = None
        if study_seen or not valid:
            sources = [(source.root_label, source.file, source.source_identity.sha256) for source in captured]
            if origin.source_identity is None:
                valid = False
            else:
                sources.append(("target", origin.file, origin.source_identity.sha256))
            manifest = context_inputs_from_sources(sources, complete=valid)
        return manifest, tuple(dict.fromkeys(captured)), valid

    def publication_input_scope(self, reservation: KnowledgeReservation, candidate) -> ReviewInputScope | None:
        """Bind fresh contributing inputs to the candidate's exact durable set."""
        from .review_claims import read_history
        from .review_context_inputs import context_inputs_record_digest

        if not self._owned_reservation(reservation):
            return None
        history = read_history((candidate.review_result or {}).get("review_claims"))
        if history is None or "source_inputs" not in history:
            return None
        digest = context_inputs_record_digest(history["source_inputs"])
        if digest is None:
            return None
        with self._lock:
            if reservation.packet.pass_id in self._live_input_errors:
                return None
            sources = tuple(dict.fromkeys(
                source for group in self._live_input_sets.get(reservation.packet.pass_id, ())
                for source in group))
        review = history.get("review")
        origin = review.get("origin") if isinstance(review, dict) else None
        pass_id = origin.get("pass_id") if isinstance(origin, dict) else None
        attempt_id = review.get("attempt_id") if isinstance(review, dict) else None
        owned = None
        if isinstance(pass_id, str) and isinstance(attempt_id, str):
            with self._lock:
                owned = self._source_review_scopes.get((pass_id, attempt_id))
        # A continuation has a fresh pass ID but the same original physical
        # input snapshot. Preserve only its actually captured, owner-held origin.
        if (owned is not None and owned.origin.pass_id == reservation.packet.pass_id
                and self._same_snapshot(owned.origin, reservation.origin)):
            return ReviewInputScope(owned.origin, digest, sources, owned.assessment)
        return ReviewInputScope(reservation.origin, digest, sources)

    def bind_review_input_scope(self, outcome, *, members=None) -> None:
        """Attach the combined pass scope after panel reconstruction."""
        from .review_claims import read_history

        from core.inventory.binary_builder import BINARY_PATH_PREFIX
        if outcome.file.startswith(BINARY_PATH_PREFIX):
            self._bind_binary_publication_scope(outcome)
            return
        if members is not None:
            outcome.review_input_scope = None
        line = outcome.line or 0
        if type(line) is not int or line <= 0:
            history = read_history((outcome.review_result or {}).get("review_claims"))
            review = history.get("review") if history is not None else None
            origin = review.get("origin") if isinstance(review, dict) else None
            if (not isinstance(origin, dict)
                    or (origin.get("file"), origin.get("function")) != (outcome.file, outcome.function)):
                return
            line = origin.get("line_start")
        if type(line) is not int or line <= 0:
            return
        with self._lock:
            reservation = self._active_units.get((outcome.file, outcome.function, line))
        if reservation is not None:
            outcome.review_input_scope = self.publication_input_scope(reservation, outcome)
        else:
            from .source_panel_scope import combine_source_panel_scope

            # Explicit initial-member admission must never retain an earlier
            # attached scope when one contributor or the aggregate is invalid.
            outcome.review_input_scope = None
            def owned(key):
                with self._lock:
                    return self._source_review_scopes.get(key)

            outcome.review_input_scope = combine_source_panel_scope(
                outcome, members=members, owned=owned, target_root=self.target_root)

    def _bind_binary_publication_scope(self, outcome) -> None:
        """Restore only original owner-held scopes after panel reconstruction."""
        from .review_claims import read_history

        review_result = dict(outcome.review_result or {})
        history = read_history(review_result.get("review_claims"))
        reviews = []
        if history is not None:
            if isinstance(history.get("review"), dict):
                reviews.append(history["review"])
            reviews.extend(intake["review"] for intake in history["intakes"]
                           if isinstance(intake.get("review"), dict))
        scopes: list[BinaryReviewPublicationScope] = []
        with self._lock:
            for review in reviews:
                origin = review.get("origin")
                if (not isinstance(origin, dict) or (origin.get("file"), origin.get("function"))
                        != (outcome.file, outcome.function)):
                    scopes = []
                    break
                pass_id, attempt_id = origin.get("pass_id"), review.get("attempt_id")
                if (not isinstance(pass_id, str) or not pass_id
                        or not isinstance(attempt_id, str) or not attempt_id
                        or type(origin.get("line_start")) is not int or origin.get("line_start") != 0
                        or origin.get("source_identity") is not None):
                    scopes = []
                    break
                owned = self._binary_review_scopes.get((pass_id, attempt_id))
                if pass_id in self._live_input_errors or owned is None:
                    scopes = []
                    break
                scope, owned_origin = owned
                expected_origin = asdict(owned_origin)
                # Canonical JSON normalizes tuple/list transport while keeping
                # numeric types distinct (a float/bool is not an input stamp).
                if json.dumps(origin, sort_keys=True, allow_nan=False) != json.dumps(
                        expected_origin, sort_keys=True, allow_nan=False):
                    scopes = []
                    break
                scopes.append(scope)
        admitted = bool(scopes) and all(scope == scopes[0] and scope.current(self.target_root) for scope in scopes)
        outcome.binary_publication_scope = scopes[0] if admitted else None
        review_result["binary_review_binding"] = scopes[0].record() if admitted else None
        outcome.review_result = review_result

    def source_roots(self) -> dict[str, Path]:
        return self.bindings.registered_roots()

    @staticmethod
    def _reference_context(origin: KnowledgeOrigin, ctx: dict) -> ReferenceContext:
        """Select source reading from the owned file's canonical language.

        The prefilter's coarse language table is not a reference catalogue.
        Keep extensionless producer metadata as before; a recognised suffix
        takes precedence. An unresolved .inc remains ambiguous, never C/PHP
        or assembly merely because one pack could answer its topic.
        """
        if type(origin) is not KnowledgeOrigin:
            return ReferenceContext("binary")
        from core.inventory.languages import detect_language
        canonical = detect_language(origin.file)
        supplied = ctx.get("language")
        return ReferenceContext(canonical if canonical is not None else
                                supplied if isinstance(supplied, str) else "")

    def _signature(self, request: KnowledgeRequest, ctx: dict) -> tuple:
        language = self._reference_context(request.origin, ctx).language
        return (self._key(request.origin), origin_input_identity(request.origin), request.kind, request.subject,
                request.context, request.resolution, request.entry_id, request.source_line,
                language if request.kind == "language_reference" else "")

    def _duplicate_is_reusable(self, request_id: str) -> bool:
        with self._lock:
            answers = tuple(self._source_answers.get(request_id, ()))
        # A changed dependency may make a previously answered subject useful
        # again, without renewing the unit's round/model-call allowance.
        return (not answers or not any(a.materials for a in answers)
                or any(self.bindings.admit(a)[0] for a in answers if a.materials))

    def binary_assessment_observation(self, outcome) -> tuple[BinaryReviewPublicationScope, BinaryKnowledgeOrigin] | None:
        """Return an original live observation owned by this Runtime only.

        Historical JSON and a supplied scope cannot authenticate a prior review.
        This read path reuses the panel reconstruction registry checks; it does
        not admit another call or confer verification authority.
        """
        from .review_claims import read_history

        if type(getattr(outcome, "line", None)) is not int or outcome.line != 0:
            return None
        self.bind_review_input_scope(outcome)
        scope = getattr(outcome, "binary_publication_scope", None)
        if (not isinstance(scope, BinaryReviewPublicationScope)
                or scope.view_identity is None or scope.view_identity.analysis_sha256 is None):
            return None
        result = getattr(outcome, "review_result", None)
        history = read_history(result.get("review_claims")) if isinstance(result, dict) else None
        review = history.get("review") if history is not None else None
        if not isinstance(review, dict):
            return None
        origin = review.get("origin")
        if not isinstance(origin, dict):
            return None
        pass_id, attempt_id = origin.get("pass_id"), review.get("attempt_id")
        if not isinstance(pass_id, str) or not isinstance(attempt_id, str):
            return None
        with self._lock:
            if self._closed:
                return None
            owned = self._binary_review_scopes.get((pass_id, attempt_id))
            if (owned is None or owned[0] is not scope
                    or owned[1].pass_id in self._live_input_errors):
                return None
        return owned if scope.current(self.target_root) else None

    def _register_binary_subjects(self, origin: BinaryKnowledgeOrigin, ctx: dict,
                                  batch: KnowledgeBatch, *, initial_delivery=None, initial_inventory=None) -> None:
        """Keep recovered metadata out of source-study requests and receipts."""
        from .binary_subjects import (BinarySubjectContext, coalesce_binary_subject_contexts,
                                      resolve_binary_subjects)
        from .continuation_context import context_version

        key = self._key(origin)
        accepted = []
        # Fitting progress is local metadata availability, not a restarted
        # study/producer job. Compute material checks outside the runtime lock.
        from .binary_initial_type_delivery import InitialBinaryTypeDelivery, InitialBinaryTypeInventory
        omitted, prefiltered = set(), set()
        if isinstance(initial_inventory, InitialBinaryTypeInventory) and initial_inventory.origin == origin:
            delivery = (initial_delivery if isinstance(initial_delivery, InitialBinaryTypeDelivery)
                        and initial_delivery.origin == origin else None)
            rows = delivery.records() if delivery is not None else []
            for request in batch.accepted:
                if request.kind != "target_study" or not initial_inventory.contains(request.subject):
                    continue
                if delivery is not None and delivery.permits_omission(request.subject, ctx, origin):
                    omitted.add(request.request_id)
                if not any(row["subject"] == request.subject and row["status"] == "omitted" for row in rows):
                    prefiltered.add(request.request_id)
        with self._lock:
            self._events.append({"event": "requests_registered", "origin": asdict(origin),
                                 "accepted": [asdict(r) for r in batch.accepted],
                                 "rejected": [asdict(r) for r in batch.rejected]})
            for request in batch.accepted:
                signature = self._signature(request, ctx)
                duplicate = self._semantic_requests.get(signature)
                self._requests[request.request_id] = request
                if request.request_id in prefiltered:
                    self._binary_initial_guarded.add(request.request_id)
                prior_status = self._request_status.get(duplicate, {}) if duplicate is not None else {}
                if (duplicate is not None and request.request_id in omitted
                        and (duplicate in self._binary_initial_guarded
                             or prior_status.get("state") == "unavailable"
                             and prior_status.get("reason") == "initial_type_delivery_unmeasured")):
                    # No producer lookup ran for the earlier prefilter refusal.
                    # Keep its request/status and every consumed model credit.
                    duplicate = None
                if duplicate is not None:
                    self._request_status[request.request_id] = {"state": "duplicate", "duplicate_of": duplicate}
                    self._events.append({"event": "request_duplicate", "request_id": request.request_id,
                                         "duplicate_of": duplicate, "pass_id": origin.pass_id})
                else:
                    self._semantic_requests[signature] = request.request_id
                    accepted.append(request)
            owned = next((scope for scope, original in self._binary_review_scopes.values()
                          if original == origin), None)
            refusal = ("runtime_closed" if self._closed else
                       "deadline" if monotonic() >= self.deadline else
                       "model_call_count_unavailable" if key in self._unknown_calls else "")
        targets = []
        for request in accepted:
            from .original_glance_members import original_full_request_pending
            if original_full_request_pending(self,request):
                with self._lock:
                    self._pending_sources.add(request.request_id)
                    self._request_status[request.request_id]={"state":"pending_original_private_publication"}
                continue
            if request.kind == "language_reference":
                answer = lookup(request.request_id, request.subject, ReferenceContext("binary"),
                                entry_id=request.entry_id)
                with self._lock:
                    self._request_status[request.request_id] = {
                        "state": "unavailable" if answer.status == "unsupported" else "deferred",
                        "reason": answer.reason if answer.status == "unsupported" else
                                  "binary_reference_continuation_unavailable"}
                    self._events.append({"event": "reference_answer", "answer": asdict(answer),
                                         "origin": asdict(origin)})
            else:
                targets.append(request)
        if not targets:
            return
        if refusal or owned is None or not owned.current(self.target_root):
            with self._lock:
                for request in targets:
                    self._request_status[request.request_id] = {
                        "state": "deferred", "reason": refusal or "binary_original_input_unavailable"}
            return
        resolved = resolve_binary_subjects(tuple(targets), ctx, owned, initial_delivery=initial_delivery,
                                          initial_inventory=initial_inventory)
        if resolved is None:
            with self._lock:
                for request in targets:
                    self._request_status[request.request_id] = {
                        "state": "deferred", "reason": "binary_original_input_unavailable"}
            return
        with self._lock:
            for subject_answer in resolved.answers:
                self._request_status[subject_answer.request_id] = {
                    "state": "resolved_partial" if subject_answer.status == "partial" else "unavailable",
                    "reason": subject_answer.reason}
                self._events.append({"event": "binary_subject_answer", "origin": asdict(origin),
                    "request_id": subject_answer.request_id, "subject": subject_answer.subject, "status": subject_answer.status,
                    "reason": subject_answer.reason, "material": subject_answer.material,
                    "role": "recovered_binary_type_context_not_evidence"})
        with self._lock:
            subject_lock = self._binary_subject_locks.setdefault(key, Lock())
        # Resolve outside this lock, but serialize union and offer per unit.
        # An older thread must not overwrite a newer accumulated version.
        # Currentness callbacks never run under the Runtime-wide lock.
        with subject_lock:
            previous = self._binary_subject_pending.get(key, ctx.get("binary_subject_context"))
            if isinstance(previous, BinarySubjectContext) and previous.current(ctx):
                merged, why = coalesce_binary_subject_contexts(previous, resolved, ctx)
                if merged is None:
                    with self._lock:
                        for request in targets:
                            self._request_status[request.request_id] = {"state": "deferred", "reason": why}
                            self._events.append({"event": "binary_subject_context_deferred",
                                "request_id": request.request_id, "origin": asdict(origin), "reason": why})
                    return
                resolved = merged
            rendered = resolved.render()
            if not rendered or not resolved.current(ctx):
                return
            self._binary_subject_pending[key] = resolved
            version = context_version(rendered)
            # Initial contexts remain untouched; only the reserved continuation
            # receives the union of original, still-current observations.
            offered_ctx = dict(ctx)
            offered_ctx["binary_subject_context"] = resolved
            self.offer_context_delta(offered_ctx, kind="binary_target_semantics", version=version)

    def _cycle_with_consumed_floor(self,origin,batch):
        floor=self._resumed_round_floors.get(self._key(origin),0)
        if type(floor) is not int or not 0<=floor<=(1<<31)-1:
            raise ValueError("resume_private_round_floor_invalid")
        cycle=KnowledgeCycle(origin,batch,deadline=self.deadline,
            admit_study=self.bindings.admit,admit_caller_context=self._admit_caller_context,**self._policy)
        cycle.started=floor
        return cycle

    def _register(self, origin: KnowledgeOrigin, ctx: dict, review_result, *, delivered_references=None,
                  initial_binary_types=None, initial_type_inventory=None) -> None:
        batch = register_requests(review_result, origin)
        from .original_glance_members import _tag_original_full_requests
        original_full=_tag_original_full_requests(self,origin,ctx,batch.accepted)
        if isinstance(origin, BinaryKnowledgeOrigin):
            self._register_binary_subjects(origin, ctx, batch, initial_delivery=initial_binary_types,
                                            initial_inventory=initial_type_inventory)
            return
        key = self._key(origin)
        current = capture_source_identity(self.target_root, origin.file)
        accepted = []
        for request in batch.accepted:
            signature = self._signature(request, ctx)
            with self._lock:
                duplicate = self._semantic_requests.get(signature)
            # Original Full questions retain their exact occurrence/ID even
            # when text collides with another member or question kind.
            reusable = not original_full and duplicate is not None and self._duplicate_is_reusable(duplicate)
            with self._lock:
                self._requests[request.request_id] = request
                if reusable:
                    self._request_status[request.request_id] = {"state": "duplicate", "duplicate_of": duplicate}
                    self._events.append({"event": "request_duplicate", "request_id": request.request_id,
                                         "duplicate_of": duplicate, "pass_id": origin.pass_id})
                else:
                    if not original_full:
                        self._semantic_requests[signature] = request.request_id
                    accepted.append(request)
                    self._request_status[request.request_id] = {"state": "registered"}
        # A repeated question about text this exact invocation already saw
        # is not materially new information and must not buy another pass.
        if (not original_full and delivered_references is not None and origin.source_identity is not None
                and current == origin.source_identity):
            from .reference_inputs import reference_answer_already_delivered
            unresolved = []
            reference_context = self._reference_context(origin, ctx)
            for request in accepted:
                if request.kind == "language_reference":
                    answer = lookup(request.request_id, request.subject, reference_context, entry_id=request.entry_id)
                    if reference_answer_already_delivered(answer, delivered_references):
                        with self._lock:
                            self._request_status[request.request_id] = {"state": "already_delivered",
                                "reason": "identical_reference_entries_already_in_this_prompt"}
                            self._events.append({"event": "reference_already_delivered",
                                "request_id": request.request_id, "pass_id": origin.pass_id,
                                "entries": [entry.entry_id for entry in answer.entries]})
                        continue
                unresolved.append(request)
            accepted = unresolved
        if self._accounting_config is not None and accepted:
            from .knowledge_resume_normal import record_original_requests
            record_original_requests(self,tuple(accepted),
                deadline_monotonic=checkpoint_io_deadline(self))
        active_batch = KnowledgeBatch(tuple(accepted), batch.rejected)
        with self._lock:
            self._events.append({"event": "requests_registered", "origin": asdict(origin),
                                 "accepted": [asdict(r) for r in batch.accepted],
                                 "rejected": [asdict(r) for r in batch.rejected]})
            if not accepted:
                return
            cycle = self._cycles.get(key)
            if cycle is None:
                cycle = self._cycle_with_consumed_floor(origin,active_batch)
                self._cycles[key] = cycle
                created = True
            else:
                created = False
            closed = self._closed
            source_closed = self._sources_closed
            unknown_calls = key in self._unknown_calls
        # Never hold the runtime lock across cycle/binding callbacks.
        if not created and not cycle.add_requests(active_batch):
            for request in accepted:
                self._defer_source(request, cycle, "different_review_snapshot")
            return
        reason = ("runtime_closed" if closed else
                  "source_identity_unavailable" if origin.source_identity is None else
                  "source_changed_during_review" if current != origin.source_identity else
                  "model_call_count_unavailable" if unknown_calls else
                  "study_consumer_closed" if source_closed else "")
        context = self._reference_context(origin, ctx)
        for request in accepted:
            if original_full:
                # Keep the genuine original decoder objects but do not expose
                # any Full source/reference task before canonical publication.
                with self._lock:
                    self._pending_sources.add(request.request_id)
                    self._request_status[request.request_id]={"state":"pending_original_private_publication"}
                continue
            if request.kind == "language_reference":
                from .ordinary_primary_publication import _original_scalar_reference_endpoint
                original_lookup=_original_scalar_reference_endpoint('lookup_original_scalar_reference')
                handled,answer=original_lookup(self,request,cycle,origin,context,ctx,current)
                if not handled:
                    answer = lookup(request.request_id, request.subject, context, entry_id=request.entry_id)
                    cycle.reference(answer, now=monotonic())
                with self._lock:
                    self._request_status[request.request_id] = {"state": "context_available" if answer.entries else "unavailable",
                                                               "answer_status": answer.status, "reason": answer.reason}
                    self._events.append({"event": "reference_answer", "answer": asdict(answer)})
            elif reason:
                self._defer_source(request, cycle, reason)
            else:
                # Register before enqueue: the consumer may finish immediately.
                with self._lock:
                    self._pending_sources.add(request.request_id)
                    self._request_status[request.request_id] = {"state": "queued"}
                if not self.study_queue.enqueue_knowledge(request):
                    self._defer_source(request, cycle, "study_queue_closed")
        self.notify()

    def _admit_caller_context(self, answer: CallerContextAnswer) -> tuple[bool, str]:
        with self._lock:
            request = self._caller_requests.get(answer.request_id)
            owned = self._caller_answers.get(answer.request_id)
        material = answer.material
        if (request is None or owned is not answer or answer.origin != request.origin
                or material is None or (material.file, material.function, material.line_start) !=
                (request.caller_file, request.caller_function, request.caller_line)):
            return False, "caller_context_request_mismatch"
        try:
            return validate_caller_context(answer, self.target_root)
        except Exception:
            return False, "caller_context_validation_error"

    def _register_binary_callers(self, origin: BinaryKnowledgeOrigin, ctx: dict | None, batch) -> None:
        """Resolve recorded binary related code without source caller packets."""
        from .binary_callers import BinaryCallerContext, resolve_binary_callers
        from .continuation_context import context_version

        key = self._key(origin)
        with self._lock:
            self._events.append({"event": "caller_requests_registered", "origin": asdict(origin),
                                 "accepted": [asdict(r) for r in batch.accepted],
                                 "rejected": [asdict(r) for r in batch.rejected]})
            for request in batch.accepted:
                self._caller_requests[request.request_id] = request
            owned = next((scope for scope, original in self._binary_review_scopes.values()
                          if original == origin), None)
            refusal = ("runtime_closed" if self._closed else
                       "deadline" if monotonic() >= self.deadline else
                       "model_call_count_unavailable" if key in self._unknown_calls else "")
        addressed = []
        for request in batch.accepted:
            reason = ("binary_context_binding_unavailable" if request.caller_address is None else
                      refusal or ("binary_original_input_unavailable" if ctx is None or owned is None
                                  or not owned.current(self.target_root) else ""))
            if reason:
                answer = CallerContextAnswer(request.request_id, origin, None, "deferred", reason)
                with self._lock:
                    self._caller_answers[request.request_id] = answer
                    self._request_status[request.request_id] = {"state": "deferred", "reason": reason}
                    self._events.append({"event": "caller_context_answer", "answer": asdict(answer),
                                         "changed_information": False})
            else:
                addressed.append(request)
        if not addressed or ctx is None or owned is None:
            return
        resolved = resolve_binary_callers(tuple(addressed), ctx, owned)
        if resolved is None:
            with self._lock:
                for request in addressed:
                    self._request_status[request.request_id] = {
                        "state": "deferred", "reason": "binary_original_input_unavailable"}
            return
        with self._lock:
            for binary_answer in resolved.answers:
                self._request_status[binary_answer.request_id] = {
                    "state": "resolved_partial" if binary_answer.status == "partial" else "unavailable",
                    "reason": binary_answer.reason}
                request = self._caller_requests[binary_answer.request_id]
                self._events.append({"event": "binary_caller_answer", "origin": asdict(request.origin),
                    "request_id": binary_answer.request_id, "status": binary_answer.status, "reason": binary_answer.reason,
                    "material": binary_answer.material, "role": "binary_related_code_context_not_evidence"})
            caller_lock = self._binary_caller_locks.setdefault(key, Lock())

        def defer_union(why: str) -> None:
            with self._lock:
                for request in addressed:
                    self._request_status[request.request_id] = {"state": "deferred", "reason": why}
                    self._events.append({"event": "binary_caller_context_deferred",
                        "request_id": request.request_id, "origin": asdict(request.origin), "reason": why})

        # Keep fresh initial contexts untouched while retaining all ready views.
        # Serializing union plus offer prevents a slower earlier registration
        # from replacing a newer packet. No global lock covers read callbacks.
        with caller_lock:
            previous = self._binary_caller_pending.get(key, ctx.get("binary_caller_context"))
            if isinstance(previous, BinaryCallerContext) and previous.current(ctx):
                requests = {request.request_id: request for request in previous.requests}
                answers = {answer.request_id: answer for answer in previous.answers}
                for request in resolved.requests:
                    if request.request_id in requests and requests[request.request_id] != request:
                        defer_union("binary_caller_observation_conflict")
                        return
                    requests[request.request_id] = request
                for binary_answer in resolved.answers:
                    if binary_answer.request_id in answers and answers[binary_answer.request_id] != binary_answer:
                        defer_union("binary_caller_observation_conflict")
                        return
                    answers[binary_answer.request_id] = binary_answer
                combined = BinaryCallerContext(origin, owned, tuple(requests.values()), tuple(answers.values()))
                if not combined.render():
                    defer_union("binary_caller_context_budget")
                    return
                merged = resolve_binary_callers(combined.requests, ctx, owned)
                if merged is None:
                    defer_union("binary_caller_context_changed")
                    return
                resolved = merged
            rendered = resolved.render()
            if not rendered or not resolved.current(ctx):
                return
            self._binary_caller_pending[key] = resolved
            offered = dict(ctx)
            offered["binary_caller_context"] = resolved
            self.offer_context_delta(offered, kind="binary_callers", version=context_version(rendered))

    def install_original_caller_inventory(self,config,inventory,*,_capture):
        from .original_glance_members import _original_inventory_capture_current
        from .knowledge_resume_runtime_hooks import original_controller,selected_original_controller
        if (type(inventory) is not dict or self._accounting_config is not config
                or not _original_inventory_capture_current(self,config,inventory,_capture)):
            raise ValueError("original_caller_inventory_capture_missing")
        controller=original_controller(self)
        if controller is None:
            raise ValueError("original_caller_inventory_controller_missing")
        target_value=config.target_path
        out_value=config.out_dir
        target=Path(target_value).resolve()
        out=Path(out_value).resolve()
        if target!=self.target_root.resolve() or out!=controller.owner.lock_path.parent.resolve():
            raise ValueError("original_caller_inventory_roots_changed")
        with self._assessment_owners.lock,self._lock:
            if (self._closed or not self._assessment_owners.active
                    or monotonic()>=self.deadline or controller._poisoned
                    or selected_original_controller(self) is not controller
                    or self._accounting_config is not config
                    or config.target_path is not target_value or config.out_dir is not out_value
                    or not _original_inventory_capture_current(self,config,inventory,_capture)):
                raise ValueError("original_caller_inventory_lifetime_changed")
            pin=self._original_caller_inventory_pin
            if pin is not None:
                if (self._caller_inventory is inventory and pin[0] is config
                        and pin[1] is inventory and pin[2] is controller
                        and pin[3]==self._foundation_namespace):
                    return inventory
                raise ValueError("original_caller_inventory_replacement")
            if self._caller_inventory is not None:
                raise ValueError("original_caller_inventory_not_originally_empty")
            self._caller_inventory=inventory
            self._original_caller_inventory_pin=(config,inventory,controller,
                self._foundation_namespace,target_value,out_value,target,out)
            return inventory

    def _original_caller_inventory_current(self):
        from .knowledge_resume_runtime_hooks import selected_original_controller
        with self._lock:
            pin=self._original_caller_inventory_pin
            return (pin is not None and not self._closed and pin[0] is self._accounting_config
                and pin[1] is self._caller_inventory and pin[2] is selected_original_controller(self)
                and not pin[2]._poisoned and pin[3]==self._foundation_namespace
                and pin[0].target_path is pin[4] and pin[0].out_dir is pin[5])

    def _register_caller_requests(self, origin: KnowledgeOrigin, review_result, *, ctx: dict | None = None) -> None:
        batch = register_caller_context_requests(review_result, origin)
        from .ordinary_primary_publication import (_CALLEE_LOOKUP_BINDING,_CALLEE_ORIGINAL_BINDING,
            _original_scalar_function_binding_current)
        if (_CALLEE_LOOKUP_BINDING is not _CALLEE_ORIGINAL_BINDING
                or not _original_scalar_function_binding_current(_CALLEE_LOOKUP_BINDING,None)):
            raise ValueError('original_callee_lookup_changed')
        callee_endpoint_binding=_CALLEE_LOOKUP_BINDING[2]('original_callee_requests_registered')  # type: tuple | None
        # No Python delegate returns between this C metadata repeat and the call.
        if (type(callee_endpoint_binding) is not tuple or len(callee_endpoint_binding)!=8
                or type(callee_endpoint_binding[0]) is not dict
                or not (not [_k for _k in list(dict.keys(callee_endpoint_binding[0])) if type(_k) is not str])
                or type(callee_endpoint_binding[1]) is not str or callee_endpoint_binding[1]!='original_callee_requests_registered'
                or type(callee_endpoint_binding[2]) is not _CalleeFunctionType
                or dict.get(callee_endpoint_binding[0],callee_endpoint_binding[1]) is not callee_endpoint_binding[2]
                or callee_endpoint_binding[2].__code__ is not callee_endpoint_binding[3]  # type: ignore[union-attr]  # Slot[2] exact FunctionType is guarded above and repeated.
                or callee_endpoint_binding[2].__globals__ is not callee_endpoint_binding[0]  # type: ignore[union-attr]  # Slot[2] exact FunctionType is guarded above and repeated.
                or callee_endpoint_binding[2].__defaults__ is not callee_endpoint_binding[4]  # type: ignore[union-attr]  # Slot[2] exact FunctionType is guarded above and repeated.
                or callee_endpoint_binding[4] is not None
                or callee_endpoint_binding[2].__kwdefaults__ is not callee_endpoint_binding[5]  # type: ignore[union-attr]  # Slot[2] exact FunctionType is guarded above and repeated.
                or callee_endpoint_binding[5] is not None):
            raise ValueError('original_callee_endpoint_changed_after_lookup')
        callee_endpoint_binding[2](self,origin,batch)  # type: ignore[misc]  # Slot[2] exact FunctionType is guarded above and repeated.
        if ctx is not None:
            from .original_glance_members import _tag_original_full_requests
            _tag_original_full_requests(self,origin,ctx,batch.accepted)
        if not batch.accepted and not batch.rejected:
            return
        if isinstance(origin, BinaryKnowledgeOrigin):
            self._register_binary_callers(origin, ctx, batch)
            return
        key = self._key(origin)
        with self._lock:
            self._events.append({"event": "caller_requests_registered", "origin": asdict(origin),
                                 "accepted": [asdict(r) for r in batch.accepted],
                                 "rejected": [asdict(r) for r in batch.rejected]})
            for request in batch.accepted:
                self._caller_requests[request.request_id] = request
            if not batch.accepted:
                return
            cycle = self._cycles.get(key)
            if cycle is None:
                cycle = self._cycle_with_consumed_floor(origin,KnowledgeBatch((),()))
                self._cycles[key] = cycle
            closed = self._closed
            unknown_calls = key in self._unknown_calls
            calls = self._calls.get(key, 0)
        if not cycle.add_caller_requests(batch.accepted):
            with self._lock:
                for request in batch.accepted:
                    self._request_status[request.request_id] = {
                        "state": "deferred", "reason": "different_review_snapshot"}
            return
        current = capture_source_identity(self.target_root, origin.file)
        for request in batch.accepted:
            reason = ("runtime_closed" if closed else
                      "binary_context_binding_unavailable" if origin.file.startswith("binary:")
                      or request.caller_file.startswith("binary:") else
                      "original_caller_inventory_unavailable" if self._accounting_config is not None
                      and not self._original_caller_inventory_current() else
                      "source_identity_unavailable" if origin.source_identity is None else
                      "source_changed_during_review" if current != origin.source_identity else
                      "model_call_count_unavailable" if unknown_calls else
                      "deadline" if monotonic() >= self.deadline else
                      "continuation_limit" if cycle.started >= cycle.max_continuations else
                      "model_call_limit" if calls >= cycle.max_model_calls else "")
            try:
                answer = (CallerContextAnswer(request.request_id, request.origin, None, "deferred", reason)
                          if reason else resolve_caller_context(request, self.target_root, self._caller_inventory))
            except Exception:
                answer = CallerContextAnswer(request.request_id, request.origin, None, "deferred",
                                             "caller_context_resolution_error")
            signature = (key, origin_input_identity(origin), request.caller_file,
                         request.caller_function, request.caller_line)
            with self._lock:
                prior_id = self._caller_semantic.get(signature)
                prior = self._caller_answers.get(prior_id) if prior_id else None
                unchanged = (prior is not None and prior.material == answer.material
                             and prior.status == answer.status and prior.reason == answer.reason)
                self._caller_semantic[signature] = request.request_id
                self._caller_answers[request.request_id] = answer
                self._request_status[request.request_id] = {
                    "state": "duplicate" if unchanged else "context_available"
                    if answer.material is not None else "deferred" if answer.status == "deferred" else "unavailable",
                    "answer_status": answer.status, "reason": answer.reason,
                    **({"duplicate_of": prior_id} if unchanged else {}),
                }
                self._events.append({"event": "caller_context_answer", "answer": asdict(answer),
                                     "changed_information": not unchanged})
            cycle.caller_context(answer, now=monotonic(), changed=not unchanged)
        self.notify()

    def _defer_source(self, request: KnowledgeRequest, cycle: KnowledgeCycle, reason: str) -> None:
        cycle.finished(request.request_id)
        with self._lock:
            self._pending_sources.discard(request.request_id)
            self._request_status[request.request_id] = {"state": "deferred", "reason": reason}
            self._events.append({"event": "study_deferred", "request_id": request.request_id, "reason": reason})

    def admit_source_attempt(self, requests: tuple[KnowledgeRequest, ...], *,
                             dispatch_lease: StudyDispatchLease | None = None) -> bool:
        """Count an owned structured dispatch, after the shared throttle admits it.

        Hidden provider retries remain the budget client's responsibility. A
        shared call contributes once to every unit whose request it contains.
        """
        native=self._accounting_config is not None
        if native:
            from .knowledge_resume_runtime_hooks import original_controller
            if original_controller(self) is None:
                raise ValueError("selected_original_checkpoint_controller_missing")
            from .accounting_readiness import continuation_accounting_refusal
            packet_reason=continuation_accounting_refusal(self._accounting_config) or ""
        else:packet_reason=""
        if self._study_jobs is not None or dispatch_lease is not None:
            from .knowledge_calls import KnowledgeCallRefused
            try:
                self.source_dispatch_valid(dispatch_lease)
            except KnowledgeCallRefused as error:
                packet_reason = error.reason
        current = {r.origin.file: capture_source_identity(self.target_root, r.origin.file)
                   for r in requests}
        keys = {(r.origin.file, r.origin.function, r.origin.line_start) for r in requests}
        with self._lock:
            reason = ("runtime_closed" if self._closed or self._sources_closed else
                      "empty_study_packet" if not requests else
                      "deadline" if monotonic() >= self.deadline else
                      "unowned_study_request" if any(self._requests.get(r.request_id) != r for r in requests) else
                      "source_changed_before_study" if any(
                          r.origin.source_identity is None or current[r.origin.file] != r.origin.source_identity
                          for r in requests) else
                      packet_reason if packet_reason else
                      "study_dispatch_participants_mismatch" if (self._study_jobs is not None or dispatch_lease is not None) and (
                          type(dispatch_lease) is not StudyDispatchLease
                          or dispatch_lease.request_ids != tuple(r.request_id for r in requests)
                          or self._source_dispatch_units.get(dispatch_lease.lease_id) != tuple(sorted(keys))) else
                      "model_call_count_unavailable" if keys & self._unknown_calls or native and any(
                          type(self._calls.get(key,0)) is not int or self._calls.get(key,0)<0 for key in keys) else
                      "model_call_policy_unavailable" if native and any(key in self._cycles and (
                          type(self._cycles[key].max_model_calls) is not int or self._cycles[key].max_model_calls<0)
                          for key in keys) else
                      "model_call_limit" if any(
                          key not in self._cycles or self._calls.get(key, 0) >= self._cycles[key].max_model_calls
                          for key in keys) else
                      "review_call_reserve" if self._study_jobs is not None and any(
                          self._calls.get(key, 0) + 1 + self._study_reserved_calls(key)
                          > self._cycles[key].max_model_calls for key in keys) else "")
            ledger = self._dispatch_ledger(dispatch_lease)
            if not reason and (self._study_jobs is not None or dispatch_lease is not None):
                reason = (ledger.admission_rejection(dispatch_lease)
                          if ledger is not None else "study_job_lease_unavailable") or ""
            if reason:
                self._events.append({"event": "study_dispatch_refused", "reason": reason,
                                     "request_ids": [r.request_id for r in requests]})
                return False
            if native:
                if not self.original_source_study_dispatch_current(requests,dispatch_lease):
                    return False
            else:
                if self._study_jobs is not None:
                    assert dispatch_lease is not None
                    self._study_jobs.debit(dispatch_lease)
                for key in keys:
                    self._calls[key]=self._calls.get(key,0)+1
                self._events.append({"event":"study_attempt","request_ids":[r.request_id for r in requests]})
                return True
        from .knowledge_resume_runtime_hooks import reserve_study
        return reserve_study(self,requests,dispatch_lease,
            deadline_monotonic=checkpoint_io_deadline(self))

    def track_source_job(self, subjects: StudySubjects) -> None:
        """Expose the existing phase's result stream to the owner thread."""
        with self._lock:
            self._source_jobs.append(subjects)
        self.notify()

    def poll_source_updates(self) -> None:
        # Clear before reading: concurrent writes either enter this drain or
        # leave a wake-up set, never disappear between drain and clear.
        self._wakeup.clear()
        with self._lock:
            jobs = tuple(self._source_jobs)
        for subjects in jobs:
            self.record_source_answers(subjects.drain_updates())
        self._queue_retired_source_dispatches()

    def finish_source_job(self, subjects: StudySubjects) -> None:
        self.record_source_answers(subjects.drain_updates())
        with self._lock:
            owner = self._source_job_owners.get(id(subjects))
            if owner is not None:
                self._ordinary_dispatch_custody.owner_finished(owner[1])
                if self._study_jobs is not None:
                    self._study_jobs.owner_finished(owner[1])
            if subjects in self._source_jobs:
                self._source_jobs.remove(subjects)
        self.notify()

    def record_source_answers(self, answers: tuple[SubjectExplanation, ...]) -> None:
        """Retain explanations as context and notify their existing unit cycle."""
        for answer in answers:
            rejected = False
            cycle = None
            from .original_glance_members import original_full_request_pending
            from .original_full_publication import original_full_publication_current,original_full_publication_identity_current
            with self._lock:
                candidate=self._requests.get(answer.request_id)
                full_answer=(candidate is not None and original_full_request_pending(self,candidate)
                             and answer.status in {'answered','partial'})
            # Physical source/caller recapture is outside Runtime/owner locks.
            published=original_full_publication_current(self,candidate) if full_answer else None
            with self._lock:
                request = self._requests.get(answer.request_id)
                if request is None or request.kind != "target_study":
                    self._events.append({"event": "source_answer_rejected", "reason": "unknown_request"})
                    continue
                key = (request.origin.file, request.origin.function, request.origin.line_start)
                if (self._study_jobs is not None and answer.reason == "study_job_dispatch_live"
                        and answer.status == "unavailable" and answer.producer == "pipeline"
                        and answer.request_id in self._transient_source_refusal_ids):
                    # The attempted packet never entered a provider. Keep the
                    # original request and cycle pending for its own replay.
                    self._events.append({"event": "semantic_study_dispatch_still_pending",
                                         "request_id": answer.request_id, "reason": answer.reason})
                    continue
                if (full_answer and (request is not candidate or published is None
                        or not original_full_publication_identity_current(self,published,request))
                        or (self._study_jobs is not None or self._accounting_config is not None)
                        and answer.status in {"answered", "partial"}
                        and not self._study_answer_scope_owned(answer)):
                    reason = "semantic_study_attempt_scope_unavailable"
                    self._events.append({"event": "source_answer_rejected", "request_id": answer.request_id,
                                         "reason": reason})
                    if answer.request_id in self._pending_sources:
                        self._pending_sources.discard(answer.request_id)
                        self._request_status[answer.request_id] = {"state": "deferred", "reason": reason}
                        cycle = self._cycles.get(key)
                    rejected = True
                else:
                    cycle = self._cycles.get(key)
                    prior = self._source_answers.setdefault(answer.request_id, [])
                    if answer in prior:
                        continue
                    prior.append(answer)
                    self._pending_sources.discard(answer.request_id)
                    self._request_status[answer.request_id] = {
                        "state": "context_available" if answer.status in ("answered", "partial") else "unavailable",
                        "answer_status": answer.status, "reason": answer.reason}
                    self._events.append({"event": "source_answer", "answer": asdict(answer)})
                for ids in tuple(self._deferred_source_dispatches):
                    if not any(request_id in self._pending_sources for request_id in ids):
                        self._deferred_source_dispatches.pop(ids, None)
                        self._deferred_source_dispatch_states.pop(ids, None)
            if cycle is not None:
                if not rejected:
                    cycle.explanation(answer, now=monotonic())
                cycle.finished(answer.request_id)
        if answers:
            if self._accounting_config is not None:
                from .knowledge_resume_normal import record_admitted_source_answers
                record_admitted_source_answers(self,answers,
                    deadline_monotonic=checkpoint_io_deadline(self))
            self.notify()

    def requests(self) -> tuple[KnowledgeRequest, ...]:
        with self._lock:
            return tuple(self._requests.values())

    def caller_requests(self) -> tuple[CallerContextRequest, ...]:
        with self._lock:
            return tuple(self._caller_requests.values())

    def events(self) -> tuple[dict, ...]:
        with self._lock:
            return tuple(deepcopy(self._events))

    def ready_continuations(self, *, admission: Callable[[], bool], now: float | None = None,
                            required_calls: int = 1, eligible_keys: frozenset | None = None) -> tuple[KnowledgeReservation, ...]:
        if type(required_calls) is not int or required_calls < 1:
            raise ValueError("a continuation requires a positive known dispatch count")
        if eligible_keys is not None and (type(eligible_keys) is not frozenset
                or any(type(key) is not tuple or len(key)!=3 or type(key[0]) is not str
                       or type(key[1]) is not str or type(key[2]) is not int for key in eligible_keys)):
            raise ValueError('original_continuation_eligible_keys_changed')
        self.poll_source_updates()
        now = monotonic() if now is None else now
        with self._lock:
            if self._closed:
                return ()
            self._required_calls = required_calls
            candidates = tuple((key, cycle, self._calls.get(key, 0) if key not in self._unknown_calls else None)
                               for key, cycle in self._cycles.items()
                               if (eligible_keys is None or key in eligible_keys)
                               and key not in self._busy and key not in self._active_units and key not in self._reserving)
        ready = []
        for key, cycle, calls in candidates:
            reservation = self._reserve_cycle(key, cycle, calls, now=now,
                                              admission=admission, required_calls=required_calls)
            if reservation is not None:
                ready.append(reservation)
        return tuple(ready)

    def _current_binary_cycle_input(self, origin: BinaryKnowledgeOrigin):
        with self._lock:
            owned = self._binary_cycle_scopes.get(self._key(origin))
        if owned is None:
            return None
        scope, original = owned
        return (origin.binary_identity if self._same_snapshot(origin, original)
                and scope.current(self.target_root) else None)

    def publication_binary_scope(self, reservation: KnowledgeReservation, outcome):
        """Bind exact historical contributors only to their original live owner."""
        from .binary_context_inputs import binary_context_record_digest
        from .review_claims import read_history
        from core.json import dumps_canonical

        if not isinstance(reservation.origin, BinaryKnowledgeOrigin) or not self.can_publish(reservation):
            return None
        history = read_history((outcome.review_result or {}).get("review_claims"))
        record = history.get("binary_inputs") if history is not None else None
        digest = binary_context_record_digest(record)
        if digest is None or not isinstance(record, dict):
            return None
        if "inputs" in record:
            if record.get("complete") is not True:
                return None
            members = record["inputs"]
        else:
            members = [record]
        with self._lock:
            owned = self._binary_cycle_scopes.get(self._key(reservation.origin))
            allowed = {dumps_canonical(row) for pass_id, rows in self._binary_context_records.items()
                       if pass_id in self._binary_context_origins
                       and self._same_snapshot(self._binary_context_origins[pass_id], reservation.origin)
                       for row in rows}
            fresh = {dumps_canonical(row) for row in self._binary_context_records.get(reservation.packet.pass_id, ())}
            fresh_scopes = [scope for (pass_id, _attempt), (scope, original) in self._binary_review_scopes.items()
                            if pass_id == reservation.packet.pass_id
                            and self._same_snapshot(original, reservation.origin)]
        encoded = {dumps_canonical(row) for row in members}
        if (owned is None or not encoded or not encoded <= allowed or not fresh or not fresh <= encoded
                or not fresh_scopes or not all(scope.current(self.target_root) for scope in fresh_scopes)):
            return None
        scope, original = owned
        if not self._same_snapshot(original, reservation.origin) or not scope.current(self.target_root):
            return None
        return replace(fresh_scopes[0], context_digest=digest)

    def offer_context_delta(self, ctx: dict, *, kind: str, version: str) -> bool:
        """Offer an exact pipeline-owned rendered-input version, not a claim."""
        from .continuation_context import context_spec

        spec = context_spec(ctx, kind=kind, version=version)
        if spec is None:
            return False
        origin = self._origin(ctx)
        key = self._key(origin)
        binary_owned = None
        external_payload: tuple[str, object] | None = None
        if isinstance(origin, BinaryKnowledgeOrigin):
            if kind not in ("disagreement", "binary_target_semantics", "binary_callers", "binary_callee_assessments"):
                return False
            with self._lock:
                binary_owned = next(((scope, original) for scope, original in self._binary_review_scopes.values()
                    if self._same_snapshot(origin, original)), None)
            if binary_owned is None or not binary_owned[0].current(self.target_root):
                return False
            # Empty-request initial passes still need their original owned
            # observation. Never create a fresh binary epoch on a late offer.
            origin = binary_owned[1]
            field = spec["context_key"]
            if kind == "binary_target_semantics":
                from .binary_subjects import BinarySubjectContext
                value = ctx.get(field)
                if not isinstance(value, BinarySubjectContext) or not value.current(ctx):
                    return False
                payload: object = value
            elif kind == "binary_callee_assessments":
                from .binary_callee_assessments import BinaryCalleeAssessmentContext
                value = ctx.get(field)
                if not isinstance(value, BinaryCalleeAssessmentContext) or not value.current(ctx):
                    return False
                payload = value
            elif kind == "binary_callers":
                from .binary_callers import BinaryCallerContext
                value = ctx.get(field)
                if not isinstance(value, BinaryCallerContext) or not value.current(ctx):
                    return False
                payload = value
            else:
                value = ctx.get(field)
                if not isinstance(value, dict):
                    return False
                # Retain only the renderer's validated primitive inputs, not
                # arbitrary producer metadata or aliases to a shared panel dict.
                payload = {"resolution": value.get("resolution", ""),
                           "mechanical_reachable": value.get("mechanical_reachable"),
                           "mechanical_has_flow": value.get("mechanical_has_flow")}
            if ctx.get(field) is not payload:
                # Only reduced payloads need the re-render proof; when the
                # retained payload is the ctx's own object the copy changes
                # nothing, and a copied ctx breaks native identity-pinned
                # context currency.
                captured_ctx = dict(ctx)
                captured_ctx[field] = payload
                if context_spec(captured_ctx, kind=kind, version=version) != spec:
                    return False
            external_payload = field, payload
        elif origin.source_identity is None:
            return False
        conditional_payload = None
        if kind == "conditional_source_model":
            from .conditional_review_context import ConditionalResultContext
            value = ctx.get("conditional_result_context")
            if (type(value) is not ConditionalResultContext or not value.owned_by_runtime(self)
                    or not value.acknowledged()
                    or not value.pending_current(ctx) or not value.pending_current(self.target_root)):
                return False
            conditional_payload = value
        with self._lock:
            if self._closed:
                return False
            cycle = self._cycles.get(key)
            if cycle is None:
                cycle = self._cycle_with_consumed_floor(origin,KnowledgeBatch((),()))
                self._cycles[key] = cycle
            if not self._same_snapshot(origin, cycle.origin):
                return False
            if binary_owned is not None:
                self._binary_cycle_scopes.setdefault(key, binary_owned)
            if conditional_payload is not None:
                payload_key = (key, spec["context_id"])
                self._conditional_payloads.setdefault(payload_key, conditional_payload)
                self._context_deltas.setdefault(payload_key, spec)
            else:
                self._context_deltas[(key, spec["context_id"])] = spec
            if external_payload is not None:
                # Install the original input before notifying the coordinator.
                self._binary_external_payloads[(key, spec["context_id"])] = external_payload
        offered = cycle.context_delta(spec["context_id"], now=monotonic(), kind=kind)
        if offered:
            with self._lock:
                self._events.append({"event": "context_delta_offered", "origin": asdict(origin), **spec})
            self.notify()
        return offered

    def reserve_context_continuation(self, ctx: dict, *, admission: Callable[[], bool],
                                     required_calls: int = 1,
                                     required_context_id: str | None = None) -> KnowledgeReservation | None:
        """Use the same round, call and source gates as knowledge continuations."""
        origin = self._origin(ctx)
        key = self._key(origin)
        with self._lock:
            cycle = self._cycles.get(key)
            if cycle is None or not self._same_snapshot(origin, cycle.origin):
                return None
            calls = self._calls.get(key, 0) if key not in self._unknown_calls else None
            spec = self._context_deltas.get((key, required_context_id)) if required_context_id is not None else None
            spec = dict(spec) if spec is not None else None
        if required_context_id is not None:
            from .continuation_context import context_spec

            # Rendering can consult original observation/canonical-owner
            # callbacks. Never invoke those while holding the Runtime lock.
            if spec is None or context_spec(ctx, kind=spec["kind"], version=spec["version"]) != spec:
                return None
            with self._lock:
                if (self._cycles.get(key) is not cycle
                        or self._context_deltas.get((key, required_context_id)) != spec):
                    return None
                calls = self._calls.get(key, 0) if key not in self._unknown_calls else None
        return self._reserve_cycle(key, cycle, calls, now=monotonic(),
                                   admission=admission, required_calls=required_calls,
                                   required_context_ids=(() if required_context_id is None else (required_context_id,)))

    def _reserve_cycle(self, key, cycle, calls, *, now, admission, required_calls, required_context_ids=()):
        with self._lock:
            if self._closed or key in self._busy or key in self._active_units or key in self._reserving:
                return None
            self._reserving.add(key)
        reservation = None
        previous_pass_id = None
        previous_pass_known = False
        try:
            durable_round=None
            if self._accounting_config is not None:
                from .knowledge_resume_runtime_hooks import original_controller,consume_round_floor,reserve_round
                if original_controller(self) is None:
                    raise ValueError("selected_original_checkpoint_controller_missing")
                consume_round_floor(self,key,cycle)
                io_deadline = checkpoint_io_deadline(self)
                durable_round=lambda next_round:reserve_round(self,key,cycle,next_round,
                    deadline_monotonic=io_deadline)
            original_origin=cycle.origin
            original_policy=(cycle.deadline,cycle.max_continuations,cycle.max_model_calls,self.deadline)
            previous_pass_id = cycle.state_record()["active_pass_id"]
            previous_pass_known = True
            packet = cycle.reserve(now=now, current_source=capture_source_identity(self.target_root, key[0]),
                                   current_binary=(self._current_binary_cycle_input(cycle.origin)
                                       if isinstance(cycle.origin, BinaryKnowledgeOrigin) else None),
                                   admission=admission, all_model_calls=calls, required_calls=required_calls,
                                   required_context_ids=required_context_ids,
                                   before_round_commit=durable_round)
            if packet is None:
                return None
            if durable_round is not None:
                current_source=capture_source_identity(self.target_root,key[0])
                with self._lock:
                    unchanged=(self._cycles.get(key) is cycle and cycle.origin is original_origin
                        and (cycle.deadline,cycle.max_continuations,cycle.max_model_calls,self.deadline)==original_policy
                        and not self._closed and key not in self._unknown_calls
                        and self._calls.get(key,0)==calls
                        and current_source==original_origin.source_identity)
                if not unchanged:
                    cycle.failed(packet.pass_id,reason="original_state_changed_after_durable_round")
                    return None
            reservation = KnowledgeReservation(cycle.origin, packet)
            if self._accounting_config is not None:
                from .ordinary_primary_publication import (_CALLER_PANEL_LOOKUP_BINDING,
                    _CALLER_PANEL_PRODUCERS,_original_scalar_function_binding_current)
                if _CALLER_PANEL_PRODUCERS is not None:
                    if not _original_scalar_function_binding_current(_CALLER_PANEL_LOOKUP_BINDING,None):
                        raise ValueError('original_caller_panel_lookup_changed')
                    _CALLER_PANEL_LOOKUP_BINDING[2]('capture_original_caller_reservation')(
                        self,reservation,required_calls)
            with self._lock:
                closed = self._closed
                if not closed:
                    self._active[packet.pass_id] = reservation
                    self._active_units[key] = reservation
                    if self._study_jobs is not None:
                        self._study_review_reservations[key] = (
                            required_calls, frozenset(self._study_review_credits.get(key, ())))
                    self._events.append({"event": "continuation_reserved", "origin": asdict(cycle.origin),
                                         "pass_id": packet.pass_id, "delta_ids": list(packet.delta_ids),
                                         "pending_ids": list(packet.pending_ids), "required_calls": required_calls})
            if closed:
                try:
                    cycle.failed(packet.pass_id, reason="runtime_closed")
                finally:
                    self._release(reservation)
                return None
            return reservation
        except BaseException as error:
            try:
                try:
                    if previous_pass_known:
                        active_pass_id = cycle.state_record()["active_pass_id"]
                        if active_pass_id is not None and active_pass_id != previous_pass_id:
                            cycle.failed(active_pass_id, reason="reservation_install_interrupted")
                finally:
                    if reservation is not None:
                        self._release(reservation)
            except BaseException as cleanup_error:
                error.add_note("Reservation cleanup also failed: " + type(cleanup_error).__name__)
            raise
        finally:
            with self._lock:
                self._reserving.discard(key)

    def _owned_reservation(self, reservation: KnowledgeReservation) -> bool:
        with self._lock:
            return self._active.get(reservation.packet.pass_id) is reservation

    def enrich_context(self, ctx: dict, reservation: KnowledgeReservation) -> bool:
        if not self._owned_reservation(reservation):
            return False
        if (not self._same_snapshot(self._origin(ctx), reservation.origin)
                or not self.can_publish(reservation, dispatch_ctx=ctx)):
            return False
        with self._lock:
            cycle = self._cycles[self._key(reservation.origin)]
        with self._lock:
            ctx["continuation_context_inputs"] = tuple(deepcopy(self._context_deltas[(self._key(reservation.origin), cid)])
                for cid in reservation.packet.external_context_ids
                if (self._key(reservation.origin), cid) in self._context_deltas)
        from .continuation_context import context_spec
        if not any(spec.get("kind") == "conditional_source_model" for spec in ctx["continuation_context_inputs"]):
            ctx.pop("conditional_result_context", None)
        for spec in ctx["continuation_context_inputs"]:
            if spec["kind"] == "conditional_source_model":
                from .conditional_review_context import ConditionalResultContext
                with self._lock:
                    payload = self._conditional_payloads.get((self._key(reservation.origin), spec["context_id"]))
                if type(payload) is not ConditionalResultContext or not payload.current(ctx):
                    return False
                ctx[spec["context_key"]] = payload
            if isinstance(reservation.origin, BinaryKnowledgeOrigin):
                from .binary_subjects import BinarySubjectContext
                with self._lock:
                    retained = self._binary_external_payloads.get(
                        (self._key(reservation.origin), spec["context_id"]))
                if retained is None or retained[0] != spec["context_key"]:
                    return False
                field, payload = retained
                if spec["kind"] == "binary_target_semantics":
                    if not isinstance(payload, BinarySubjectContext) or not payload.current(ctx):
                        return False
                    ctx[field] = payload
                    # Native currency is identity-pinned to this ctx; record it
                    # so ctx-less can_publish callers can recheck the payload.
                    with self._lock:
                        self._binary_dispatch_contexts[(self._key(reservation.origin), spec["context_id"])] = ctx
                elif spec["kind"] == "binary_callee_assessments":
                    from .binary_callee_assessments import BinaryCalleeAssessmentContext
                    if not isinstance(payload, BinaryCalleeAssessmentContext) or not payload.current(ctx):
                        return False
                    ctx[field] = payload
                    with self._lock:
                        self._binary_dispatch_contexts[(self._key(reservation.origin), spec["context_id"])] = ctx
                elif spec["kind"] == "binary_callers":
                    from .binary_callers import BinaryCallerContext
                    if not isinstance(payload, BinaryCallerContext) or not payload.current(ctx):
                        return False
                    ctx[field] = payload
                elif spec["kind"] == "disagreement" and type(payload) is dict:
                    ctx[field] = dict(payload)
                else:
                    return False
            if context_spec(ctx, kind=spec["kind"], version=spec["version"]) != spec:
                return False
        ctx["knowledge_requests"] = tuple(cycle.requests.values())
        ctx["language_reference_answers"] = reservation.packet.references
        ctx["study_explanations"] = reservation.packet.explanations
        caller_requests = tuple(cycle.caller_requests.values())
        admitted_ids = {answer.request_id for answer in reservation.packet.caller_contexts}
        missing_answers = []
        with self._lock:
            for request in caller_requests:
                if request.request_id in admitted_ids:
                    continue
                answer = self._caller_answers.get(request.request_id)
                if answer is None or answer.material is not None:
                    answer = CallerContextAnswer(request.request_id, request.origin, None, "deferred",
                                                 "caller_context_not_admitted_to_this_pass")
                missing_answers.append(answer)
        ctx["caller_context_requests"] = caller_requests
        ctx["caller_context_answers"] = (*reservation.packet.caller_contexts, *missing_answers)
        if self._accounting_config is not None:
            from .original_full_publication import record_original_full_continuation_context
            record_original_full_continuation_context(self,ctx,reservation)
        return True

    def _binary_selected_payloads_current(self, reservation: KnowledgeReservation,
                                      fresh_scopes: list[BinaryReviewPublicationScope],
                                      dispatch_ctx: dict | None = None) -> bool:
        """Recheck original advisory contributors, including after journal append.

        Post-dispatch checks use the invocation's retained payload, not a later
        same-version offer. Callbacks run outside the Runtime lock.
        """
        from .binary_callee_assessments import BinaryCalleeAssessmentContext
        from .binary_subjects import BinarySubjectContext
        from .continuation_context import context_spec

        key = self._key(reservation.origin)
        with self._lock:
            selected = []
            for context_id in reservation.packet.external_context_ids:
                spec = self._context_deltas.get((key, context_id))
                if spec is not None and spec["kind"] in ("binary_callee_assessments", "binary_target_semantics"):
                    selected.append((dict(spec), self._binary_external_payloads.get((key, context_id))))
            cycle_input = self._binary_cycle_scopes.get(key)
        if not selected:
            return True
        if cycle_input is None:
            return False
        for spec, retained in selected:
            if retained is None or retained[0] != spec["context_key"]:
                return False
            for scope in fresh_scopes or [cycle_input[0]]:
                original_ctx = scope.view_context
                if not isinstance(original_ctx, dict):
                    return False
                payload = original_ctx.get(spec["context_key"]) if fresh_scopes else retained[1]
                payload_type = (BinaryCalleeAssessmentContext if spec["kind"] == "binary_callee_assessments"
                                else BinarySubjectContext)
                if not isinstance(payload, payload_type):
                    return False
                # A copied ctx breaks native identity-pinned context
                # currency; when the payload is already the view's own
                # object the install is a no-op — validate the view itself.
                # Pre-dispatch there is no scope for this pass yet and the
                # cycle-input view is an earlier phase's ctx; the retained
                # payload is pinned to the ctx it was enriched into, so
                # validate that ctx — the caller's when it holds it, else
                # the enrich-time record (ctx-less callers such as the
                # re-review prepare gate cannot thread the dispatch ctx).
                if fresh_scopes:
                    recorded = None
                else:
                    with self._lock:
                        recorded = self._binary_dispatch_contexts.get((key, spec["context_id"]))
                ctx = (dispatch_ctx if not fresh_scopes and isinstance(dispatch_ctx, dict)
                       and dispatch_ctx.get(spec["context_key"]) is payload
                       else recorded if isinstance(recorded, dict)
                       and recorded.get(spec["context_key"]) is payload
                       else original_ctx if original_ctx.get(spec["context_key"]) is payload
                       else {**original_ctx, spec["context_key"]: payload})
                if (not payload.current(ctx)
                        or context_spec(ctx, kind=spec["kind"], version=spec["version"]) != spec):
                    return False
        return True

    def can_publish(self, reservation: KnowledgeReservation, dispatch_ctx: dict | None = None) -> bool:
        if not self._owned_reservation(reservation):
            return False
        origin = reservation.origin
        if isinstance(origin, BinaryKnowledgeOrigin):
            with self._lock:
                invalid = reservation.packet.pass_id in self._live_input_errors
                fresh_scopes = [scope for (pass_id, _attempt), (scope, original) in self._binary_review_scopes.items()
                                if pass_id == reservation.packet.pass_id and self._same_snapshot(original, origin)]
            return (not invalid and self._current_binary_cycle_input(origin) is not None
                    and self._binary_selected_payloads_current(reservation, fresh_scopes, dispatch_ctx)
                    and all(scope.current(self.target_root) for scope in fresh_scopes)
                    and not reservation.packet.references and not reservation.packet.explanations
                    and not reservation.packet.caller_contexts and bool(reservation.packet.external_context_ids))
        current = capture_source_identity(self.target_root, origin.file)
        reason = ""
        from .conditional_review_context import ConditionalResultContext
        conditional_ids = [cid for cid in reservation.packet.external_context_ids
                           if cid.startswith("context:conditional_source_model:")]
        if conditional_ids:
            with self._lock:
                payload = self._conditional_dispatched.get(reservation.packet.pass_id)
                if payload is None:
                    payload = self._conditional_payloads.get((self._key(origin), conditional_ids[0]))
            if (len(conditional_ids) != 1 or type(payload) is not ConditionalResultContext
                    or not payload.owned_by_runtime(self) or payload.occurrence != self._key(origin)
                    or not payload.current(self.target_root)):
                reason = "conditional_context_source_or_retention_changed"
        if origin.source_identity is None or current != origin.source_identity:
            reason = "review_source_changed"
        elif not reason:
            for answer in reservation.packet.explanations:
                admitted, why = self.bindings.admit(answer)
                if not admitted:
                    reason = why
                    break
            if not reason:
                for caller_answer in reservation.packet.caller_contexts:
                    admitted, why = self._admit_caller_context(caller_answer)
                    if not admitted:
                        reason = why
                        break
            if not reason and reservation.packet.explanations:
                # Re-admit the union after all explanation/caller callbacks.
                # A later explanation's check must not leave an earlier
                # explanation stale while the primary source is unchanged.
                admitted, why = self.bindings.admit_inputs(tuple(
                    material for answer in reservation.packet.explanations for material in answer.inputs))
                if not admitted:
                    reason = why
            if not reason:
                for caller_answer in reservation.packet.caller_contexts:
                    material = caller_answer.material
                    if material is None or capture_source_identity(self.target_root, material.file) != material.source_identity:
                        reason = "caller_source_changed_after_admission"
                        break
            if not reason and conditional_ids and (type(payload) is not ConditionalResultContext
                    or not payload.current(self.target_root)):
                reason = "conditional_context_changed_after_admission"
            if not reason and capture_source_identity(self.target_root, origin.file) != current:
                reason = "review_source_changed"
        if reason:
            with self._lock:
                key = (reservation.packet.pass_id, reason)
                if key not in self._publication_rejections:
                    self._publication_rejections.add(key)
                    self._events.append({"event": "continuation_publication_refused", "pass_id": key[0], "reason": reason})
            return False
        return True

    def _delivery(self, reservation: KnowledgeReservation, ctx: dict | None) -> tuple[str, ...]:
        # Only records frozen from completed owned invocations count. Shared
        # context fields may belong to another renderer or a later re-entry.
        with self._lock:
            assessments = deepcopy(self._knowledge_deliveries.get(reservation.packet.pass_id, ()))
        allowed = ({a.request_id for a in reservation.packet.references}
                   | {a.request_id for a in reservation.packet.explanations}
                   | {a.request_id for a in reservation.packet.caller_contexts})
        delivered = set()
        rows = []
        for assessment in assessments:
            for field, records in assessment.items():
                for row in records:
                    if isinstance(row, dict) and row.get("request_id") in allowed:
                        rows.append({"field": field, **row})
                        if row.get("delivered") is True:
                            delivered.add(row["request_id"])
        with self._lock:
            caller_deliveries = deepcopy(self._caller_deliveries.get(reservation.packet.pass_id, ()))
        for caller_assessment in caller_deliveries:
            for row in caller_assessment:
                if isinstance(row, dict) and row.get("request_id") in allowed:
                    rows.append({"field": "caller_context_delivery", **row})
                    if row.get("delivered") is True:
                        delivered.add(row["request_id"])
        with self._lock:
            external_deliveries = deepcopy(self._external_deliveries.get(reservation.packet.pass_id, ()))
        for external_assessment in external_deliveries:
            for external_row in external_assessment:
                if isinstance(external_row, dict) and external_row.get("context_id") in reservation.packet.external_context_ids:
                    rows.append({"field": "external_context_delivery", **external_row})
                    if external_row.get("delivered") is True:
                        delivered.add(external_row["context_id"])
        with self._lock:
            self._events.append({"event": "review_prompt_context", "pass_id": reservation.packet.pass_id,
                                 "records": rows, "renderer_observed": bool(rows),
                                 "meaning": "fitted into review prompt; not provider acknowledgement or model use"})
        return tuple(sorted(delivered))

    def context_was_delivered(self, reservation: KnowledgeReservation) -> bool:
        """Require completed, owned renderer receipts for external context."""
        if not self._owned_reservation(reservation) or not reservation.packet.external_context_ids:
            return False
        return set(reservation.packet.external_context_ids) <= set(self._delivery(reservation, None))


    def complete(self, reservation: KnowledgeReservation, ctx: dict, *, published_status: str = "",
                 reason: str = "completed") -> bool:
        if not self._owned_reservation(reservation):
            return False
        if not self.can_publish(reservation):
            return self.fail(reservation, reason="source_changed", ctx=ctx)
        delivered = self._delivery(reservation, ctx)
        with self._lock:
            cycle = self._cycles[self._key(reservation.origin)]
        try:
            if not cycle.complete(reservation.packet.pass_id, delivered):
                return False
            with self._lock:
                for answer in reservation.packet.caller_contexts:
                    self._request_status[answer.request_id] = {
                        "state": "review_completed" if answer.request_id in delivered else "deferred",
                        "reason": "context_delivered_for_review" if answer.request_id in delivered else "context_not_delivered",
                        "adjudication": "unverified", "pass_id": reservation.packet.pass_id,
                    }
                self._events.append({"event": "continuation_completed", "pass_id": reservation.packet.pass_id,
                                     "published_status": published_status, "reason": reason,
                                     "delivered_request_ids": list(delivered)})
            return True
        finally:
            # A cancellation may arrive after the cycle commits its terminal
            # state but before the call returns. Retire only that finished owner.
            if cycle.state_record()["active_pass_id"] != reservation.packet.pass_id:
                self._release(reservation)

    def fail(self, reservation: KnowledgeReservation, reason: str = "review_failed", ctx: dict | None = None) -> bool:
        if not self._owned_reservation(reservation):
            return False
        self._delivery(reservation, ctx)
        with self._lock:
            cycle = self._cycles[self._key(reservation.origin)]
        try:
            if not cycle.failed(reservation.packet.pass_id, reason=reason):
                return False
            with self._lock:
                for answer in reservation.packet.caller_contexts:
                    self._request_status[answer.request_id] = {
                        "state": "deferred", "reason": reason, "adjudication": "unverified",
                    }
                self._events.append({"event": "continuation_failed", "pass_id": reservation.packet.pass_id,
                                     "reason": reason, "published_status": ""})
            return True
        finally:
            if cycle.state_record()["active_pass_id"] != reservation.packet.pass_id:
                self._release(reservation)

    def wake_interval(self) -> float | None:
        with self._lock:
            if self._closed:
                return None
            idle = [(key, cycle, None if key in self._unknown_calls else self._calls.get(key, 0))
                    for key, cycle in self._cycles.items()
                    if key not in self._busy and key not in self._active_units]
            pending = any(self._key(self._requests[r].origin) not in self._busy
                          and self._key(self._requests[r].origin) not in self._active_units
                          for r in self._pending_sources)
        delays = [delay for _, cycle, calls in idle
                  if (delay := cycle.wake_after(now=monotonic(), all_model_calls=calls, required_calls=self._required_calls)) is not None]
        if pending:
            delays.append(0.25)
        return min(delays) if delays else None

    def has_pending_work(self) -> bool:
        with self._lock:
            if self._pending_sources or self._source_jobs or self._active:
                return True
        return self.wake_interval() is not None

    def close_sources(self, reason: str = "source_worker_closed") -> None:
        with self._lock:
            self._sources_closed = True
            self._ordinary_dispatch_custody.close()
            if self._study_jobs is not None:
                self._study_jobs.close()
            self._deferred_source_dispatches.clear()
            self._deferred_source_dispatch_states.clear()
            pending = tuple(self._pending_sources)
        self.record_source_answers(tuple(SubjectExplanation(
            request_id, "unavailable", "", reason, (), producer="pipeline") for request_id in pending))
        self.notify()


    def _close_original_runtime(self, reason: str = "audit_finished") -> None:
        owners = getattr(self, "_assessment_owners", None)
        if owners is not None:
            owners.close()  # Owner lock is never acquired under runtime lock.
        self.close_sources(reason)
        with self._lock:
            if self._closed:
                return
            self._closed = True
            active = tuple(self._active.values())
            self._events.append({"event": "runtime_closed", "reason": reason})
        for reservation in active:
            self.fail(reservation, reason)
        self.notify()

    def write_artifacts(self, out_dir: Path) -> None:
        from core.json import dumps_canonical, save_json
        from .record import append_audit_log

        out_dir = Path(out_dir)
        with self._write_lock:
            with self._lock:
                events = deepcopy(self._events)
                requests = [{**asdict(r), "processing": deepcopy(self._request_status.get(r.request_id, {}))}
                            for r in self._requests.values()]
                caller_requests = [{**asdict(r), "processing": deepcopy(self._request_status.get(r.request_id, {}))}
                                   for r in self._caller_requests.values()]
                cycles = tuple(self._cycles.items())
                counts = dict(self._calls)
                unknown = set(self._unknown_calls)
                study_jobs = self._study_jobs.snapshot() if self._study_jobs is not None else None
                if study_jobs is not None:
                    study_jobs["dispatch_scopes"] = [
                        {"lease_id": lease_id, "subjects": [asdict(subject) for subject in packet.subjects],
                         "input_binding_ids": [material.binding_id for material in packet.materials],
                         "excluded_inputs": [asdict(material) for material in packet.excluded_materials],
                         "extra_context_excluded": packet.extra_context_excluded}
                        for lease_id, packet in self._source_dispatch_packets.items()]
            materials = {}
            for event in events:
                answer = event.get("answer")
                if event.get("event") != "source_answer" or not isinstance(answer, dict):
                    continue
                for field in ("materials", "inputs", "excluded_inputs"):
                    refs = []
                    for material in answer.get(field, ()):
                        import hashlib
                        material_id = material.get("binding_id") or hashlib.sha256(
                            dumps_canonical(material).encode("utf-8")).hexdigest()
                        materials[material_id] = material
                        refs.append(material_id)
                    answer[field] = refs
            payload = {"schema_version": 1, "role": "context_provenance_not_verification_evidence",
                       "requests": requests, "caller_context_requests": caller_requests,
                       "events": events, "materials": materials,
                       "bindings": self.bindings.records(),
                       "units": [{"unit": list(key), "owned_dispatch_attempts": counts.get(key, 0),
                                  "all_model_calls": None if key in unknown else counts.get(key, 0),
                                  "cycle": cycle.state_record()} for key, cycle in cycles]}
            if study_jobs is not None:
                payload["shared_study_jobs"] = study_jobs
            save_json(out_dir / "knowledge-results.json", payload)
            path_key = str(out_dir.resolve())
            for index in range(self._written_events.get(path_key, 0), len(events)):
                append_audit_log(out_dir, {"action": "audit_knowledge", "sequence": index,
                                          "role": payload["role"], "knowledge_event": events[index]})
                self._written_events[path_key] = index + 1

    def client_lifetime_valid(self) -> bool:
        """Observe existing runtime lifetime; no counters, events or source admission."""
        with self._lock:
            return not self._closed and monotonic() < self.deadline

    def has_owned_model_attempts(self, gap: dict) -> bool:
        """Routing hint only; existing atomic admission still owns dispatch.

        Unknown or malformed state never becomes an unattempted first review.
        No registry scan, source read, counter reset or evidence is produced.
        """
        key = self._gap_key(gap)
        if (not isinstance(key[0], str) or not key[0]
                or not isinstance(key[1], str) or not key[1]
                or type(gap.get("line_start")) is not int or gap["line_start"] < 1):
            return True
        with self._lock:
            calls = self._calls.get(key, 0)
            return (key in self._unknown_calls or type(calls) is not int or calls != 0
                    or key in self._busy or key in self._active_units or key in self._reserving)

    def admit_client_call(self, gap: dict, purpose: str, method: str) -> bool:
        return self._admit_client_key(self._gap_key(gap), purpose, method)

    def _prepare_client_debit(self,key,purpose,method):
        from .knowledge_resume_runtime_hooks import original_controller,checkpoint_preflight_unlocked
        checkpoint_preflight_unlocked(self)
        controller=original_controller(self)
        if controller is None:return None
        from .knowledge_resume_normal import original_work_blocked,record_review_dispatch_intent
        if original_work_blocked(self,key):return None
        if purpose=="review":
            record_review_dispatch_intent(self,key,deadline_monotonic=checkpoint_io_deadline(self))
        return controller.prepare_unit_debit(key,deadline_monotonic=checkpoint_io_deadline(self),
            purpose=purpose,method=method)

    def _commit_client_debit(self,pending,purpose,method,review_attempt_id=None):
        from .knowledge_resume_journal import _PendingUnitDebit,OriginalJournal
        if (type(pending) is not _PendingUnitDebit or type(pending.controller) is not OriginalJournal
                or pending.purpose!=purpose or pending.method!=method):return None
        receipt=pending.controller.commit_unit_debit(pending)
        if receipt is None:return None
        with self._lock:
            if purpose=="review" and review_attempt_id is not None:
                self._study_review_credit(pending.key,review_attempt_id)
            self._events.append({"event":"client_call_attempt","unit":list(pending.key),
                "purpose":purpose,"method":method})
        return receipt

    def _finish_client_debit(self,pending,receipt):
        from .knowledge_resume_journal import _PendingUnitDebit,OriginalJournal
        if (receipt is None or type(pending) is not _PendingUnitDebit
                or type(pending.controller) is not OriginalJournal
                or not pending.controller.consume_unit_receipt(pending,receipt)):return False
        from .knowledge_resume_normal import remember_current_scope_admission
        remember_current_scope_admission(self,receipt)
        return True

    def _retire_client_debit(self,pending):
        import sys
        from core.llm.budget_errors import LLMBudgetExceededError
        primary=sys.exception()
        try:pending.controller.abandon_unit_debit(pending)
        except BaseException as error:
            if primary is None:raise
            preserve=isinstance(primary,LLMBudgetExceededError) or not isinstance(primary,Exception) or isinstance(error,Exception)
            selected=primary if preserve else error
            try:BaseException.add_note(selected,"Pending original debit cleanup failed")
            except BaseException:pass
            if selected is not primary:raise

    def _conditional_dispatch_current(self, value, reservation, ctx, *, physical):
        """Compose advisory dependencies with existing native admission custody.

        Physical calls belong only to PRE or outside-lock debit pre/post WAL.
        The final original CAS repeats only private owner/registry identity.
        """
        if value is None:
            return True
        from .conditional_review_context import ConditionalResultContext
        if (type(value) is not ConditionalResultContext or not isinstance(ctx, dict)
                or ctx.get("conditional_result_context") is not value
                or type(reservation) is not KnowledgeReservation):
            return False
        selected = tuple(cid for cid in reservation.packet.external_context_ids
                         if cid.startswith("context:conditional_source_model:"))
        if len(selected) != 1:
            return False
        key = self._key(reservation.origin)
        with self._lock:
            selected_here = (self._active.get(reservation.packet.pass_id) is reservation
                and self._active_units.get(key) is reservation
                and self._conditional_dispatched.get(reservation.packet.pass_id) is value
                and self._conditional_payloads.get((key,selected[0])) is value)
        if not selected_here or not value.dispatch_identity_current(self):
            return False
        if not physical:
            return True
        return (value.current(ctx) and value.current(self.target_root)
            and value.acknowledged() and value.dispatch_identity_current(self))

    def _admit_client_key(self,key,purpose,method,*,review_attempt_id=None,current_assessment=None,
                          current_input=None,current_context=None,current_admission=None,
                          current_conditional=None,conditional_reservation=None,current_dark=None):
        if self._accounting_config is None:
            return self._admit_client_key_legacy(key,purpose,method,review_attempt_id=review_attempt_id)
        from .knowledge_resume_runtime_hooks import selected_original_controller,checkpoint_preflight_unlocked
        controller=selected_original_controller(self)
        if controller is None:
            raise ValueError("selected_original_checkpoint_controller_missing")
        checkpoint_preflight_unlocked(self)
        from .knowledge_resume_normal import original_work_blocked
        if original_work_blocked(self,key):return False
        with self._lock:
            cycle=self._cycles.get(key)
            limit=cycle.max_model_calls if cycle is not None else self._policy["max_model_calls"]
            count=self._calls.get(key,0)
            reason=("runtime_closed" if self._closed else "deadline" if monotonic()>=self.deadline
                else "model_call_count_unavailable" if key in self._unknown_calls or type(count) is not int or count<0
                else "model_call_policy_unavailable" if type(limit) is not int or limit<0
                else "model_call_limit" if count>=limit else "")
            if reason:
                self._events.append({"event":"client_call_refused","unit":list(key),
                    "purpose":purpose,"method":method,"reason":reason})
                if reason == "model_call_limit":
                    # Preserve the original native admission classification.
                    # Returning False would collapse this proven unit limit
                    # into generic unit_admission at the observed client seam.
                    # No credit/reservation has been consumed by this refusal.
                    from .knowledge_calls import KnowledgeCallRefused
                    raise KnowledgeCallRefused(reason)
                return False
        original_scope=None
        if current_assessment is not None:
            from . import primary_review_input as primary
            from .knowledge_calls import _current
            original_scope=_current.get()
            if (type(current_input) is not primary.PrimaryReviewInput
                    or current_input.runtime is not self or current_input.owner is not current_assessment
                    or current_input.context is not current_context
                    or original_scope is None or original_scope.admit is not current_admission
                    or not current_input.dispatch_current(current_context)):
                return False
        if not self._conditional_dispatch_current(current_conditional,conditional_reservation,
                current_context,physical=True):
            return False
        from .ordinary_primary_publication import (_CALLEE_LOOKUP_BINDING,_CALLEE_ORIGINAL_BINDING,
            _original_scalar_function_binding_current)
        if (_CALLEE_LOOKUP_BINDING is not _CALLEE_ORIGINAL_BINDING
                or not _original_scalar_function_binding_current(_CALLEE_LOOKUP_BINDING,None)):
            raise ValueError('original_callee_lookup_changed')
        callee_debit_binding=_CALLEE_LOOKUP_BINDING[2]('original_callee_dispatch_current')
        if (type(callee_debit_binding) is not tuple or len(callee_debit_binding)!=8
                or type(callee_debit_binding[0]) is not dict
                or not (not [_k for _k in list(dict.keys(callee_debit_binding[0])) if type(_k) is not str])
                or type(callee_debit_binding[1]) is not str
                or callee_debit_binding[1]!='original_callee_dispatch_current'
                or type(callee_debit_binding[2]) is not _CalleeFunctionType
                or dict.get(callee_debit_binding[0],callee_debit_binding[1]) is not callee_debit_binding[2]
                or callee_debit_binding[2].__code__ is not callee_debit_binding[3]
                or callee_debit_binding[2].__globals__ is not callee_debit_binding[0]
                or callee_debit_binding[2].__defaults__ is not None
                or callee_debit_binding[2].__kwdefaults__ is not None):
            raise ValueError('original_callee_endpoint_changed_after_lookup')
        callee_current=callee_debit_binding[2](self,conditional_reservation,current_context,physical=True)
        if callee_current is not None and callee_current is not True:return False
        if current_dark is not None:
            from .ordinary_primary_publication import (_DARK_LOOKUP_BINDING,_DARK_ORIGINAL_BINDING,
                _original_scalar_function_binding_current)
            if (_DARK_LOOKUP_BINDING is not _DARK_ORIGINAL_BINDING
                    or not _original_scalar_function_binding_current(_DARK_LOOKUP_BINDING,None)):
                raise ValueError('original_dark_lookup_changed')
            dark_endpoint=_DARK_LOOKUP_BINDING[2]('dark_dispatch_current')
            # Retained immutable binding, checked AFTER the last getter return.
            if (type(dark_endpoint) is not tuple or len(dark_endpoint)!=6
                    or type(dark_endpoint[0]) is not dict
                    or not (not [_k for _k in list(dict.keys(dark_endpoint[0])) if type(_k) is not str])
                    or type(dark_endpoint[1]) is not str or dark_endpoint[1]!='dark_dispatch_current'
                    or type(dark_endpoint[2]) is not _DarkFunctionType
                    or dict.get(dark_endpoint[0],dark_endpoint[1]) is not dark_endpoint[2]
                    or dark_endpoint[2].__code__ is not dark_endpoint[3]
                    or dark_endpoint[2].__globals__ is not dark_endpoint[0]
                    or dark_endpoint[2].__defaults__ is not dark_endpoint[4] or dark_endpoint[4] is not None
                    or dark_endpoint[2].__kwdefaults__ is not dark_endpoint[5] or dark_endpoint[5] is not None):
                raise ValueError('original_dark_endpoint_changed_after_lookup')
            if not dark_endpoint[2](current_dark,self,key,physical=True):return False
        # The existing per-unit WAL gate covers its original counter CAS too.
        # Waiting occurs before semantic owner locks; release precedes SDK wire.
        # A pending debit carries no lock/release token and cannot transfer it.
        with controller.metadata_gate(key):
            # This exact owner predicate is repeated in the final CAS below.
            # A known pre-existing mismatch cannot dispatch any SDK attempt;
            # refuse BEFORE reserving a durable debit, rather than abandoning
            # a reservation and falsely poisoning this unit's measured count.
            # Drift AFTER reservation still keeps the existing unknown floor.
            if current_assessment is None and self._current_issued_unit(key) is None:
                return False
            pending=self._prepare_client_debit(key,purpose,method)
            if pending is None:return False
            try:
                # Actual pending Scope and source are remeasured AFTER durable WAL,
                # outside all owner/runtime locks. A failed final CAS consumes the
                # original WAL floor; it never refunds/retries the original call.
                pending.scope.validate()
                if current_assessment is not None:
                    if (pending.scope is not original_scope or _current.get() is not original_scope
                            or not current_input.dispatch_current(current_context)):
                        return False
                if not self._conditional_dispatch_current(current_conditional,conditional_reservation,
                        current_context,physical=True):
                    return False
                from .ordinary_primary_publication import (_CALLEE_LOOKUP_BINDING,_CALLEE_ORIGINAL_BINDING,
                    _original_scalar_function_binding_current)
                if (_CALLEE_LOOKUP_BINDING is not _CALLEE_ORIGINAL_BINDING
                        or not _original_scalar_function_binding_current(_CALLEE_LOOKUP_BINDING,None)):
                    raise ValueError('original_callee_lookup_changed')
                callee_debit_binding=_CALLEE_LOOKUP_BINDING[2]('original_callee_dispatch_current')
                if (type(callee_debit_binding) is not tuple or len(callee_debit_binding)!=8
                        or type(callee_debit_binding[0]) is not dict
                        or not (not [_k for _k in list(dict.keys(callee_debit_binding[0])) if type(_k) is not str])
                        or type(callee_debit_binding[1]) is not str
                        or callee_debit_binding[1]!='original_callee_dispatch_current'
                        or type(callee_debit_binding[2]) is not _CalleeFunctionType
                        or dict.get(callee_debit_binding[0],callee_debit_binding[1]) is not callee_debit_binding[2]
                        or callee_debit_binding[2].__code__ is not callee_debit_binding[3]
                        or callee_debit_binding[2].__globals__ is not callee_debit_binding[0]
                        or callee_debit_binding[2].__defaults__ is not None
                        or callee_debit_binding[2].__kwdefaults__ is not None):
                    raise ValueError('original_callee_endpoint_changed_after_lookup')
                callee_current=callee_debit_binding[2](self,conditional_reservation,current_context,physical=True)
                if callee_current is not None and callee_current is not True:return False
                if current_dark is not None:
                    from .ordinary_primary_publication import (_DARK_LOOKUP_BINDING,_DARK_ORIGINAL_BINDING,
                        _original_scalar_function_binding_current)
                    if (_DARK_LOOKUP_BINDING is not _DARK_ORIGINAL_BINDING
                            or not _original_scalar_function_binding_current(_DARK_LOOKUP_BINDING,None)):
                        raise ValueError('original_dark_lookup_changed')
                    dark_endpoint=_DARK_LOOKUP_BINDING[2]('dark_dispatch_current')
                    # Retained immutable binding, checked AFTER the last getter return.
                    if (type(dark_endpoint) is not tuple or len(dark_endpoint)!=6
                            or type(dark_endpoint[0]) is not dict
                            or not (not [_k for _k in list(dict.keys(dark_endpoint[0])) if type(_k) is not str])
                            or type(dark_endpoint[1]) is not str or dark_endpoint[1]!='dark_dispatch_current'
                            or type(dark_endpoint[2]) is not _DarkFunctionType
                            or dict.get(dark_endpoint[0],dark_endpoint[1]) is not dark_endpoint[2]
                            or dark_endpoint[2].__code__ is not dark_endpoint[3]
                            or dark_endpoint[2].__globals__ is not dark_endpoint[0]
                            or dark_endpoint[2].__defaults__ is not dark_endpoint[4] or dark_endpoint[4] is not None
                            or dark_endpoint[2].__kwdefaults__ is not dark_endpoint[5] or dark_endpoint[5] is not None):
                        raise ValueError('original_dark_endpoint_changed_after_lookup')
                    if not dark_endpoint[2](current_dark,self,key,physical=True):return False
                from .assessment_publication import _RUN_OWNER_LOCK,AssessmentOwner
                with _RUN_OWNER_LOCK,self._assessment_owners.lock,self._lock:
                    if current_dark is not None:
                        from .ordinary_primary_publication import (_DARK_LOOKUP_BINDING,_DARK_ORIGINAL_BINDING,
                            _original_scalar_function_binding_current)
                        if (_DARK_LOOKUP_BINDING is not _DARK_ORIGINAL_BINDING
                                or not _original_scalar_function_binding_current(_DARK_LOOKUP_BINDING,None)):
                            raise ValueError('original_dark_lookup_changed')
                        dark_endpoint=_DARK_LOOKUP_BINDING[2]('dark_dispatch_current')
                        # Retained immutable binding, checked AFTER the last getter return.
                        if (type(dark_endpoint) is not tuple or len(dark_endpoint)!=6
                                or type(dark_endpoint[0]) is not dict
                                or not (not [_k for _k in list(dict.keys(dark_endpoint[0])) if type(_k) is not str])
                                or type(dark_endpoint[1]) is not str or dark_endpoint[1]!='dark_dispatch_current'
                                or type(dark_endpoint[2]) is not _DarkFunctionType
                                or dict.get(dark_endpoint[0],dark_endpoint[1]) is not dark_endpoint[2]
                                or dark_endpoint[2].__code__ is not dark_endpoint[3]
                                or dark_endpoint[2].__globals__ is not dark_endpoint[0]
                                or dark_endpoint[2].__defaults__ is not dark_endpoint[4] or dark_endpoint[4] is not None
                                or dark_endpoint[2].__kwdefaults__ is not dark_endpoint[5] or dark_endpoint[5] is not None):
                            raise ValueError('original_dark_endpoint_changed_after_lookup')
                        if not dark_endpoint[2](current_dark,self,key,physical=False):return False
                    from .ordinary_primary_publication import (_CALLEE_LOOKUP_BINDING,_CALLEE_ORIGINAL_BINDING,
                        _original_scalar_function_binding_current)
                    if (_CALLEE_LOOKUP_BINDING is not _CALLEE_ORIGINAL_BINDING
                            or not _original_scalar_function_binding_current(_CALLEE_LOOKUP_BINDING,None)):
                        raise ValueError('original_callee_lookup_changed')
                    callee_debit_binding=_CALLEE_LOOKUP_BINDING[2]('original_callee_dispatch_current')
                    if (type(callee_debit_binding) is not tuple or len(callee_debit_binding)!=8
                            or type(callee_debit_binding[0]) is not dict
                            or not (not [_k for _k in list(dict.keys(callee_debit_binding[0])) if type(_k) is not str])
                            or type(callee_debit_binding[1]) is not str
                            or callee_debit_binding[1]!='original_callee_dispatch_current'
                            or type(callee_debit_binding[2]) is not _CalleeFunctionType
                            or dict.get(callee_debit_binding[0],callee_debit_binding[1]) is not callee_debit_binding[2]
                            or callee_debit_binding[2].__code__ is not callee_debit_binding[3]
                            or callee_debit_binding[2].__globals__ is not callee_debit_binding[0]
                            or callee_debit_binding[2].__defaults__ is not None
                            or callee_debit_binding[2].__kwdefaults__ is not None):
                        raise ValueError('original_callee_endpoint_changed_after_lookup')
                    callee_current=callee_debit_binding[2](self,conditional_reservation,current_context,physical=False)
                    if callee_current is not None and callee_current is not True:return False
                    if not self._conditional_dispatch_current(current_conditional,conditional_reservation,
                            current_context,physical=False):
                        return False
                    if current_assessment is None:
                        if self._current_issued_unit(key) is not pending.issued:return False
                    elif (type(current_assessment) is not AssessmentOwner
                            or pending.scope is not original_scope or _current.get() is not original_scope
                            or original_scope.admit is not current_admission
                            or current_input.owner is not current_assessment
                            or not primary.original_primary_admission_current(current_input,current_context)
                            or current_assessment.registry is not self._assessment_owners
                            or not self._assessment_owners.active
                            or not primary._original_owner_current(current_assessment)
                            or current_assessment.attempt_id!=review_attempt_id):
                        return False
                    receipt=self._commit_client_debit(pending,purpose,method,review_attempt_id)
                return self._finish_client_debit(pending,receipt)
            finally:self._retire_client_debit(pending)

    def _admit_client_key_legacy(self, key: tuple[str, str, int], purpose: str, method: str, *,
                          review_attempt_id: str | None = None) -> bool:
        # Ownership and admission use the same scheduled key throughout the
        # unit lifetime, even when helpers annotate the mutable gap object.
        with self._lock:
            cycle = self._cycles.get(key)
            limit = cycle.max_model_calls if cycle else self._policy["max_model_calls"]
            reason = ("runtime_closed" if self._closed else "deadline" if monotonic() >= self.deadline
                      else "model_call_limit" if self._calls.get(key, 0) >= limit else "")
            if reason:
                self._events.append({"event": "client_call_refused", "unit": list(key),
                                     "purpose": purpose, "method": method, "reason": reason})
                return False
            self._calls[key] = self._calls.get(key, 0) + 1
            if purpose == "review" and review_attempt_id is not None:
                self._study_review_credit(key, review_attempt_id)
            self._events.append({"event": "client_call_attempt", "unit": list(key),
                                 "purpose": purpose, "method": method})
            return True


def _schedule_original_full_publication(runtime,publication):
    # Only privately issued canonical publication selects its retained exact
    # original requests. Queue failures consume scheduling, never fake an ACK.
    from .original_full_publication import original_full_publication_current,original_full_publication_identity_current
    requests=publication.union.requests
    originals=tuple(request for request in requests if type(request) is KnowledgeRequest)
    if not originals:
        return
    for request in originals:
        if original_full_publication_current(runtime,request) is not publication:
            raise ValueError("original_full_schedule_source_changed")
    with runtime._lock:
        if any(not original_full_publication_identity_current(runtime,publication,request) for request in originals):
            raise ValueError("original_full_schedule_currentness_changed")
        scheduled=getattr(runtime,"_original_full_scheduled",None)
        if scheduled is None:
            scheduled=runtime._original_full_scheduled=set()
        if publication in scheduled:
            raise ValueError("original_full_schedule_repeated")
        key=runtime._key(publication.union.origin)
        cycle=runtime._cycles.get(key)
        if cycle is None or any(runtime._requests.get(request.request_id) is not request for request in originals):
            raise ValueError("original_full_schedule_original_cycle_unavailable")
        scheduled.add(publication)
    for request in originals:
        if request.kind=="language_reference":
            answer=lookup(request.request_id,request.subject,
                runtime._reference_context(request.origin,publication.original_input.context),entry_id=request.entry_id)
            # Source can change during resolver IO; do not deliver stale data.
            if original_full_publication_current(runtime,request) is not publication:
                raise ValueError("original_full_reference_source_changed")
            cycle.reference(answer,now=monotonic())
            with runtime._lock:
                runtime._pending_sources.discard(request.request_id)
                runtime._request_status[request.request_id]={"state":"context_available" if answer.entries else "unavailable",
                    "answer_status":answer.status,"reason":answer.reason}
                runtime._events.append({"event":"reference_answer","answer":asdict(answer)})
        else:
            with runtime._lock:
                if not original_full_publication_identity_current(runtime,publication,request):
                    raise ValueError("original_full_enqueue_currentness_changed")
                runtime._request_status[request.request_id]={"state":"queued"}
            if not runtime.study_queue.enqueue_knowledge(request):
                runtime._defer_source(request,cycle,"study_queue_closed")
    runtime.notify()


def _bind_original_binary_archive_return_producer():
    """Loader-private legacy callback attribution, never native authority."""
    from dataclasses import dataclass, fields
    from types import CodeType, MemberDescriptorType
    from weakref import ref
    from pathlib import Path
    import sys
    from core.json import dumps_canonical
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    wrap = AuditKnowledgeRuntime.wrap_review
    wrap_code = wrap.__code__
    review_code = next(value for value in wrap_code.co_consts
                       if type(value) is CodeType and value.co_name == "review")
    registry = {}
    lock = RLock()

    @dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
    class Return:
        runtime: object
        ctx: object
        config: object
        origin: object
        scope: object
        attempt_id: str

    names = ("runtime", "ctx", "config", "origin", "scope", "attempt_id")
    descriptors = tuple(type.__getattribute__(Return, "__dict__")[name] for name in names)
    original_mro = type.__getattribute__(Return, "__mro__")
    absent = object()
    layout_names = (*names, "__eq__", "__hash__", "__getattribute__", "__getattr__")
    original_layout = tuple((base, name, type.__getattribute__(base, "__dict__").get(name, absent))
        for base in original_mro for name in layout_names)

    def values(ticket):
        if (type(ticket) is not Return or type.__getattribute__(Return, "__mro__") is not original_mro
                or any(type.__getattribute__(base, "__dict__").get(name, absent) is not original
                       for base, name, original in original_layout)):
            raise ValueError("binary_archive_original_return_layout_changed")
        # Retained original C slot descriptors, never ordinary class/instance
        # attribute lookup, Python properties, hash or referent equality.
        return tuple(MemberDescriptorType.__get__(descriptor, ticket, Return) for descriptor in descriptors)

    def lookup(ticket):
        if type(ticket) is not Return:
            return None
        with lock:
            registered = registry.get(id(ticket))
            return registered[1] if registered is not None and registered[0]() is ticket else None

    def register(ticket, row):
        key = id(ticket)
        def gone(original):
            with lock:
                current = registry.get(key)
                if current is not None and current[0] is original:
                    registry.pop(key, None)
        registry[key] = (ref(ticket, gone), row)

    def plain(value, depth=0):
        if depth > 8:
            raise ValueError("binary_archive_primitive_depth")
        kind = type(value)
        if value is None:
            return ("null",)
        if kind in (str, bool, int):
            return (kind.__name__, value)
        if kind is tuple and len(value) <= 32:
            return ("tuple", tuple(plain(item,depth+1) for item in value))
        raise ValueError("binary_archive_nonprimitive_input")

    def input_pin(scope, origin, ctx):
        from .binary_review_scope import (BinaryReviewPublicationScope, BinaryKnowledgeOrigin,
            BinaryModuleSnapshot, BinaryInputIdentity)
        if (type(scope) is not BinaryReviewPublicationScope or type(origin) is not BinaryKnowledgeOrigin
                or type(scope.module) is not BinaryModuleSnapshot
                or type(scope.view_identity) is not BinaryInputIdentity
                or type(origin.binary_identity) is not BinaryInputIdentity
                or scope.view_context is not ctx or type(ctx) is not dict):
            raise ValueError("binary_archive_original_input_unavailable")
        module = scope.module
        if type(module.path) is not type(Path()) or type(module.resolved_path) is not type(Path()):
            raise ValueError("binary_archive_original_path_unavailable")
        identity = lambda value: tuple(plain(object.__getattribute__(value, field.name))
                                        for field in fields(BinaryInputIdentity))
        return ((str(module.path), str(module.resolved_path), plain(module.sha256), plain(module.version)),
                identity(scope.view_identity), identity(origin.binary_identity),
                tuple(plain(getattr(scope, key)) for key in ("file", "function", "address", "size")),
                tuple(plain(getattr(origin, key)) for key in
                      ("pass_id", "file", "function", "line_start", "line_end", "source_identity")))

    def real_frame(frame, runtime, ctx, config, origin, scope, attempt):
        values = frame.f_locals
        return (AuditKnowledgeRuntime.wrap_review is wrap and wrap.__code__ is wrap_code
            and frame.f_code is review_code and frame.f_globals is globals()
            and values.get("self") is runtime and values.get("ctx") is ctx
            and values.get("config") is config and values.get("origin") is origin
            and values.get("binary_scope") is scope and values.get("attempt_id") == attempt)

    def path_text(value):
        if type(value) is str or type(value) is type(Path()):
            return str(value)
        raise ValueError("binary_archive_original_path_shape")

    def stable(ticket, row, scope):
        runtime,ctx,config,origin,original_scope,attempt = values(ticket)
        return (tuple(id(value) for value in (runtime,ctx,config,origin,original_scope)) == row["ids"]
            and type(attempt) is str and attempt == row["attempt"]
            and tuple(path_text(value) for value in (config.target_path,
                config.out_dir,runtime.target_root)) == row["config_paths"]
            and runtime._accounting_config is None and not runtime._closed
            and id(original_scope.module) == row["module_id"]
            and id(original_scope.view_identity) == row["view_id"]
            and id(origin.binary_identity) == row["origin_view_id"]
            and scope.module is original_scope.module and scope.view_identity is original_scope.view_identity
            and input_pin(original_scope,origin,ctx) == row["pin"]
            and input_pin(scope,origin,ctx) == row["pin"])

    def model_fields(outcome):
        from .orchestrator import ReviewOutcome
        if type(outcome) is not ReviewOutcome or type(outcome.review_result) is not dict:
            raise ValueError("binary_archive_actual_outcome_unavailable")
        result = outcome.review_result
        length = len(result)
        if length > 1024:
            raise ValueError("binary_archive_model_keys_bound")
        rows = tuple(dict.items(result))
        if len(rows) != length or any(type(key) is not str for key, _ in rows):
            raise ValueError("binary_archive_model_keys_shape")
        return {key:value for key,value in rows if key not in
            ("review_claims", "binary_review_binding", "binary_initial_type_delivery")}

    def material(outcome, keys):
        from .assessment_record import _bounded_plain
        from .orchestrator import ReviewOutcome
        if type(outcome) is not ReviewOutcome or type(outcome.review_result) is not dict:
            raise ValueError("binary_archive_actual_outcome_unavailable")
        captured = model_fields(outcome)
        if tuple(sorted(captured)) != keys:
            raise ValueError("binary_archive_original_model_keyset_changed")
        value = {key:getattr(outcome,key) for key in
                 ("file","function","line","status","body","hypothesis","hypotheses","cost_usd","model")}
        value["model_fields"] = captured
        if not _bounded_plain(value):
            raise ValueError("binary_archive_outcome_shape")
        return dumps_canonical(value)

    def begin(runtime,ctx,config,origin,scope,attempt):
        try:
            if not real_frame(sys._getframe(1),runtime,ctx,config,origin,scope,attempt):
                return None
            ticket = Return(runtime,ctx,config,origin,scope,attempt)
            row = {"ids":tuple(id(value) for value in (runtime,ctx,config,origin,scope)),
                "attempt":attempt,"pin":input_pin(scope,origin,ctx),
                "config_paths":tuple(path_text(value) for value in
                    (config.target_path,config.out_dir,runtime.target_root)),
                "module_id":id(scope.module),"view_id":id(scope.view_identity),
                "origin_view_id":id(origin.binary_identity),"outcome":None,"consumer":None}
            with lock:
                register(ticket, row)
            return ticket
        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
            raise
        except Exception:
            return None

    def identity(ticket,row):
        actual = values(ticket)
        return (tuple(id(value) for value in actual[:5]) == row["ids"]
            and type(actual[5]) is str and actual[5] == row["attempt"])

    def finish(ticket,outcome):
        if type(ticket) is not Return:
            return
        try:
            runtime,ctx,config,origin,scope,attempt = values(ticket)
            frame = sys._getframe(1)
            if (not real_frame(frame,runtime,ctx,config,origin,scope,attempt)
                    or frame.f_locals.get("outcome") is not outcome
                    or frame.f_locals.get("binary_archive_capture") is not ticket):
                return
            with lock:
                row = lookup(ticket)
            if row is None or row["outcome"] is not None or not stable(ticket,row,scope):
                return
            keys = tuple(sorted(model_fields(outcome)))
            snapshot = material(outcome,keys)
            with lock:
                if (lookup(ticket) is not row or not identity(ticket,row)
                        or row["outcome"] is not None):
                    return
                row.update(outcome=ref(outcome), keys=keys, material=snapshot)
        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
            raise
        except Exception:
            return

    def consume(ticket, runtime, scope, origin, outcome, attempt, history, consumer):
        try:
            original_runtime,_ctx,_config,original_origin,_original_scope,original_attempt = values(ticket)
            with lock:
                row = lookup(ticket)
            # Every serializer/source/input check runs outside this private
            # bookkeeping lock. These are DATA attribution checkpoints, not a
            # claim that mutable source became atomically immutable.
            if (row is None or row["consumer"] is not None or row["outcome"] is None
                    or row["outcome"]() is not outcome or original_runtime is not runtime
                    or original_origin is not origin or original_attempt != attempt
                    or history.get("review",{}).get("attempt_id") != attempt
                    or dumps_canonical(history.get("review",{}).get("origin")) != dumps_canonical(asdict(origin))
                    or dumps_canonical(history.get("binary_inputs",{}).get("origin")) != dumps_canonical(asdict(origin))
                    or not stable(ticket,row,scope)
                    or material(outcome,row["keys"]) != row["material"]):
                return False
            with lock:
                if (lookup(ticket) is not row or not identity(ticket,row)
                        or row["consumer"] is not None or row["outcome"]() is not outcome):
                    return False
                row["consumer"] = ref(consumer)
                return True
        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
            raise
        except Exception:
            return False

    def current(ticket,scope,origin,outcome,consumer):
        try:
            _runtime,_ctx,_config,original_origin,_original_scope,_attempt = values(ticket)
            with lock:
                row = lookup(ticket)
            if (row is None or row["outcome"] is None
                    or row["outcome"]() is not outcome or original_origin is not origin
                    or row["consumer"] is None or row["consumer"]() is not consumer
                    or not stable(ticket,row,scope)
                    or material(outcome,row["keys"]) != row["material"]):
                return False
            with lock:
                return (lookup(ticket) is row and identity(ticket,row)
                    and row["outcome"]() is outcome and row["consumer"]() is consumer)
        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
            raise
        except Exception:
            return False
    return begin,finish,consume,current


(_begin_original_binary_archive_return, _finish_original_binary_archive_return,
 _consume_original_binary_archive_return, _original_binary_archive_return_current) = (
    _bind_original_binary_archive_return_producer())
del _bind_original_binary_archive_return_producer
# Definition-epoch original lexical review code, no callback/DTO admission.
from .ordinary_primary_publication import seal_original_runtime_review as _seal_G_runtime_review
AuditKnowledgeRuntime.wrap_review = _seal_G_runtime_review(AuditKnowledgeRuntime.wrap_review)  # type: ignore[method-assign]  # Original definition-epoch method seal.


def _original_caller_close_definition():
    """Define the original close with a private, one-shot revocation cell.

    The same public close signature/body is retained; every other module seal
    observes this actual method at import time. This cell grants no completion,
    reservation, publication or billing authority.
    """
    caller_cleanup_custody=None
    caller_cleanup_selected=False
    caller_cleanup_issuer_namespace=None
    callee_cleanup_custody=None
    study_failure_cleanup_custody=None
    study_failure_issuer_namespace=None
    import sys
    study_failure_frame_reader=sys._getframe
    scalar_reference_runtime=AuditKnowledgeRuntime
    from types import GetSetDescriptorType
    scalar_reference_storage=type.__getattribute__(scalar_reference_runtime,'__dict__')['__dict__']
    def _release(self, reservation: KnowledgeReservation) -> None:
        with self._lock:
            current = self._active.get(reservation.packet.pass_id)
            if current is not None and current is not reservation:
                return
            self._active.pop(reservation.packet.pass_id, None)
            key = self._key(reservation.origin)
            if self._active_units.get(key) is reservation:
                self._active_units.pop(key, None)
                self._study_review_reservations.pop(key, None)
            self._knowledge_deliveries.pop(reservation.packet.pass_id, None)
            self._external_deliveries.pop(reservation.packet.pass_id, None)
            self._conditional_dispatched.pop(reservation.packet.pass_id, None)
            self._caller_deliveries.pop(reservation.packet.pass_id, None)
            self._live_input_sets.pop(reservation.packet.pass_id, None)
            self._live_input_errors.discard(reservation.packet.pass_id)
        if self._accounting_config is not None:
            # Revocation only. Never fetch an authority endpoint after callbacks.
            issuer=caller_cleanup_issuer_namespace
            if issuer is None and caller_cleanup_selected is False:
                pass  # The original never-enrolled legacy case.
            else:
                original_binding: object = None
                panel_binding: object = None
                if type(issuer) is dict:
                    for key,value in dict.items(issuer):
                        if type(key) is str:
                            if key=='_CALLER_PANEL_CLOSE_BINDING':original_binding=value
                            elif key=='_PANEL_CLOSE_BINDING':panel_binding=value
                if (type(original_binding) is not tuple or len(original_binding)!=12
                        or panel_binding is not original_binding
                        or original_binding[1] is not close_function
                        or original_binding[2] is not close_code
                        or original_binding[3] is not close_globals
                        or close_function.__code__ is not close_code
                        or close_function.__globals__ is not close_globals
                        or type(original_binding[11]) is not tuple
                        or len(original_binding[11])!=1
                        or original_binding[11][0] is not original_binding[10]):
                    raise ValueError('original_caller_release_close_issuance_changed')
                custody=original_binding[11][0]
                if (type(custody) is not tuple or len(custody)!=7
                        or type(custody[0]) is not release_lock_type
                        or type(custody[1]) is not tuple or len(custody[1])!=9
                        or any(type(mapping) is not dict for mapping in custody[1])
                        or type(self) is not custody[2]
                        or custody[3] is not close_code or custody[4] is not close_globals
                        or type(custody[5]) is not int or type(custody[6]) is not int
                        or not 0<=custody[5]<custody[6]<=32
                        or reservation is None):
                    raise ValueError('original_caller_release_custody_changed')
                scheduled,pins=custody[1][:2]
                removed=[]
                try:
                    with custody[0]:
                        if (any(type(key) is not int for key in dict.keys(scheduled))
                                or any(type(key) is not int for key in dict.keys(pins))):
                            raise ValueError('original_caller_reservation_cleanup_keys')
                        for identity,row in tuple(dict.items(pins)):
                            if (type(row) is tuple and len(row)==10
                                    and type(row[0]) is release_ref and row[0]() is self
                                    and type(row[2]) is release_ref and row[2]() is reservation):
                                # Keep the actual removed row alive before the last
                                # pair join. Exactdict/int bytecodes below expose no
                                # Python/C-call profile seam between join and del.
                                removed.append(row)
                                if (identity not in scheduled or identity not in pins
                                        or scheduled[identity] is not row or pins[identity] is not row):
                                    raise ValueError('original_caller_reservation_cleanup_pair_changed')
                                del scheduled[identity]
                                del pins[identity]
                finally:
                    removed.clear()  # Original weak rows survive until unlock.
        self.notify()

    def close(self,reason="audit_finished"):
        if self._accounting_config is None:
            return self._close_original_runtime(reason)
        from core.llm.budget_errors import LLMBudgetExceededError
        primary=None;faults=[]
        try:
            self._close_original_runtime(reason)
        except BaseException as error:
            primary=error
            raise
        finally:
            # New native admissions stop even if an original source callback
            # interrupted close. No actual SDK charge/counter is erased.
            with self._lock:
                self._closed=True
                issued=tuple(self._issued_unit_leases.values())
            actions=[]
            def retire_scalar_reference_metadata():
                if type(self) is not scalar_reference_runtime:
                    raise ValueError('original_scalar_reference_cleanup_runtime')
                raw=GetSetDescriptorType.__get__(scalar_reference_storage,self,scalar_reference_runtime)
                records=dict.get(raw,'_scalar_reference_resolutions')
                if type(records) is not dict:
                    raise ValueError('original_scalar_reference_cleanup_registry')
                # Drop the retained rows outside the semantic lock. Clearing
                # cannot execute a source-issued weakref callback under it.
                with self._lock:
                    retained=tuple(dict.values(records))
                    dict.clear(records)
                del retained
            actions.append(retire_scalar_reference_metadata)
            for item in issued:actions.extend([item.retired.set,item.lease.closed.set])
            def retire_callee_metadata():
                # Original definition-issued revocation; no live callee module,
                # reader, ContextVar, class facade, helper or lock alias is used.
                original=callee_cleanup_custody
                if original is None:return None
                import sys
                from types import GetSetDescriptorType
                if (type(original) is not tuple or len(original)!=7
                        or type(self) is not original[2]
                        or sys._getframe().f_back.f_code is not original[5]
                        or sys._getframe().f_globals is not original[6]):
                    raise ValueError('original_callee_close_custody_changed')
                lock,maps,cls,descriptor,runtime_index,_,_=original
                raw=GetSetDescriptorType.__get__(descriptor,self,cls)
                closed=False
                for key,child in dict.items(raw):
                    if type(key) is str and key=='_closed':closed=child is True;break
                if not closed:raise ValueError('original_callee_close_requires_closed_runtime')
                bundles,phases,gaps,fronts,inputs,published,handoffs=maps
                retained=[]
                with lock:
                    # Snapshot retains every key/value before clearing. Never
                    # hash or compare a foreign key, even to pop a VALID id:
                    # colliding foreign keys can run __eq__ on that valid pop.
                    snapshots=tuple(tuple(dict.items(mapping)) for mapping in maps)
                    retained.extend(snapshots)
                    for mapping in maps:dict.clear(mapping)
                    own_inputs=set();own_phases=set()
                    for key,row in snapshots[4]:
                        if type(row) is tuple and len(row)==3 and type(row[1]) is dict:
                            for name,child in dict.items(row[1]):
                                if type(name) is str and name=='runtime' and child is self:
                                    set.add(own_inputs,id(row[0]));break
                    for key,row in snapshots[1]:
                        if type(row) is tuple and len(row)==9 and row[1] is self:
                            set.add(own_phases,id(row[0]))
                    for family,(mapping,rows) in enumerate(zip(maps,snapshots)):
                        for key,row in rows:
                            # Malformed keys cannot have original id custody.
                            # Drop them without __hash__/__eq__, releasing their
                            # last references only after ALL semantic locks exit.
                            if type(key) is not int:continue
                            owned=False
                            if family==0:
                                owned=type(row) is tuple and len(row)==8 and row[1] is self
                            elif family==1:
                                owned=type(row) is tuple and len(row)==9 and row[1] is self
                            elif family==2:
                                owned=type(row) is tuple and len(row)==5 and id(row[0]) in own_phases
                            elif family==3:
                                owned=(key in own_inputs or type(row) is tuple and len(row)==2
                                    and id(row[0]) in own_inputs)
                            elif family==4:
                                owned=(key in own_inputs or type(row) is tuple and len(row)==3
                                    and id(row[0]) in own_inputs)
                            elif family==5:
                                owned=type(row) is tuple and len(row)==7 and row[1] is self
                            elif family==6:
                                owned=(type(row) is tuple and len(row)==2 and type(row[1]) is tuple
                                    and len(row[1])>runtime_index and row[1][runtime_index] is self)
                            if not owned:dict.__setitem__(mapping,key,row)
                retained.clear()  # Snapshots/loop references also die outside lock.
            actions.append(retire_callee_metadata)
            def retire_metadata():
                from .knowledge_resume_normal import retire_original_normal_metadata
                retire_original_normal_metadata(self)
            actions.append(retire_metadata)
            def retire_binary_archive_metadata():
                # Revocation-only cleanup uses original captured maps; no live
                # archive helper or callback is retrieved under semantic locks.
                import sys
                from types import ModuleType,CodeType
                from weakref import ref
                from threading import RLock
                modules=sys.modules
                if type(modules) is not dict:raise ValueError('binary_archive_cleanup_modules_changed')
                module=next((value for key,value in dict.items(dict.copy(modules))
                    if type(key) is str and key=='core.audit.original_binary_archive'),None)
                if type(module) is not ModuleType:raise ValueError('binary_archive_cleanup_module_changed')
                namespace=ModuleType.__getattribute__(module,'__dict__')
                if type(namespace) is not dict:raise ValueError('binary_archive_cleanup_namespace_changed')
                custody=next((value for key,value in dict.items(namespace)
                    if type(key) is str and key=='_BINARY_ARCHIVE_CLEANUP'),None)
                frame=sys._getframe()
                if (type(custody) is not tuple or len(custody)!=5 or type(custody[0]) is not type(RLock())
                        or type(custody[1]) is not tuple or len(custody[1])!=2
                        or any(type(mapping) is not dict for mapping in custody[1])
                        or type(self) is not custody[2] or type(custody[3]) is not tuple
                        or len(custody[3])!=2 or any(type(code) is not CodeType for code in custody[3])
                        or frame.f_code is not custody[3][1] or frame.f_globals is not custody[4]):
                    raise ValueError('binary_archive_cleanup_not_original_close')
                del frame
                removed=[]
                with custody[0]:
                    for mapping in custody[1]:
                        snapshot=tuple(dict.items(mapping))
                        if any(type(key) is not int for key,_ in snapshot):
                            # Original owned metadata only: discard forged keys
                            # without hashing/equality, retain genuine other runtimes.
                            dict.clear(mapping)
                            for key,row in snapshot:
                                if (type(key) is int and type(row) is tuple and row
                                        and type(row[-1]) is ref and row[-1]() is not self):
                                    dict.__setitem__(mapping,key,row)
                            removed.append(snapshot)
                        else:
                            for key,row in snapshot:
                                if (type(row) is tuple and row and type(row[-1]) is ref and row[-1]() is self):
                                    removed.append(dict.pop(mapping,key))
                removed.clear()  # Never release retained values under locks.
            actions.append(retire_binary_archive_metadata)
            def retire_study_failure_metadata():
                # Revocation follows independent original definition custody,
                # never a changed selected cell or a newly supplied capsule.
                issuer=study_failure_issuer_namespace
                custody=None
                if type(issuer) is dict:
                    for name,value in dict.items(issuer):
                        if type(name) is str and name=='_STUDY_FAILURE_CUSTODY':
                            if type(value) is tuple and len(value)==13:custody=value[12]
                if custody is None:
                    # A removed G namespace key cannot strand original strong
                    # records; the original method's independent issued tuple
                    # must still identify the exact definition-captured cell.
                    from types import FunctionType,GetSetDescriptorType
                    descriptor=type.__getattribute__(FunctionType,'__dict__')['__dict__']
                    raw=GetSetDescriptorType.__get__(descriptor,close_function,FunctionType)
                    issued=None
                    for name,value in dict.items(raw):
                        if type(name) is str and name=='original_study_failure_cleanup_issued':issued=value
                    if (type(issued) is tuple and len(issued)==1
                            and issued[0] is study_failure_cleanup_custody):custody=issued[0]
                if custody is None and issuer is None:return
                from weakref import ref
                if (type(custody) is not tuple or len(custody)!=8
                        or type(custody[0]) is not type(RLock())
                        or any(type(mapping) is not dict for mapping in custody[1:5])
                        or type(self) is not custody[5] or frame_code is not custody[6]
                        or close_namespace is not custody[7]):
                    raise ValueError('original_study_failure_close_custody_changed')
                removed=[]
                with custody[0]:
                    for mapping in custody[1:5]:
                        if any(type(key) is not int for key in dict.keys(mapping)):
                            # Closed private tables are not recovered from
                            # foreign hash/equality-bearing caller aliases.
                            original_rows=tuple(dict.items(mapping))
                            removed.extend(original_rows)
                            dict.clear(mapping)
                            for identity,row in original_rows:
                                if type(identity) is not int or type(row) is not tuple:continue
                                original=(row if mapping is custody[1] else row[0] if row else None)
                                if (type(original) is tuple and len(original)==15
                                        and type(original[4]) is ref and original[4]() is not self):
                                    dict.__setitem__(mapping,identity,row)
                            del original_rows
                    for key,row in tuple(dict.items(custody[1])):
                        if (type(row) is tuple and len(row)==15 and type(row[4]) is ref and row[4]() is self):
                            removed.append(dict.pop(custody[1],key,None))
                            removed.append(dict.pop(custody[2],key,None))
                    for mapping in custody[3:5]:
                        for key,row in tuple(dict.items(mapping)):
                            if (type(row) is tuple and len(row)==7 and type(row[0]) is tuple
                                    and len(row[0])==15 and type(row[0][4]) is ref and row[0][4]() is self):
                                removed.append(dict.pop(mapping,key,None))
                removed.clear()
            actual_study_close_frame=study_failure_frame_reader()
            frame_code=actual_study_close_frame.f_code
            close_namespace=actual_study_close_frame.f_globals
            del actual_study_close_frame
            actions.append(retire_study_failure_metadata)
            def retire_caller_panel_metadata():
                from types import CodeType
                from weakref import ref
                import sys
                # Original definition-time custody survives poisoned/removed G
                # namespace keys. No import/get/hash/equality of that namespace.
                frame=sys._getframe()
                original_close_code=frame.f_back.f_code
                original_module_globals=frame.f_globals
                del frame  # Do not create a self-retaining cleanup-frame cycle.
                # Read the ORIGINAL definition-captured G dictionary through C
                # dict iteration, never a live module getter or string lookup.
                # Foreign keys (including a removed custody key's replacement)
                # are ignored without hashing/equality. Both independently
                # enrolled strong method bindings must still identify the exact
                # original issuance and custody before any supplied lock/map.
                issuer=caller_cleanup_issuer_namespace
                # The never-enrolled legacy case has no issuer dictionary.
                # A changed selected cell cannot bypass actual issued cleanup.
                if issuer is None and caller_cleanup_selected is False:return None
                original_binding=None;panel_binding=None
                if type(issuer) is dict:
                    for key,value in dict.items(issuer):
                        if type(key) is str:
                            if key=='_CALLER_PANEL_CLOSE_BINDING':original_binding=value
                            elif key=='_PANEL_CLOSE_BINDING':panel_binding=value
                if (type(original_binding) is not tuple or len(original_binding)!=12
                        or panel_binding is not original_binding
                        or original_binding[1] is not close_function
                        or original_binding[2] is not original_close_code
                        or original_binding[3] is not original_module_globals
                        or type(original_binding[11]) is not tuple
                        or len(original_binding[11])!=1
                        or original_binding[11][0] is not original_binding[10]):
                    raise ValueError('original_caller_panel_original_close_issuance_changed')
                # Actual close reads the independently retained ORIGINAL record,
                # rather than trusting changed selected cells/named metadata.
                issued=original_binding[11]
                # Only independently issued identity may reach a lock or map.
                for custody in issued:
                    if (type(custody) is not tuple or len(custody)!=7
                            or type(custody[0]) is not type(RLock())
                            or type(custody[1]) is not tuple or len(custody[1])!=9
                            or any(type(mapping) is not dict for mapping in custody[1])
                            or type(self) is not custody[2] or type(custody[3]) is not CodeType
                            or original_close_code is not custody[3] or original_module_globals is not custody[4]
                            or type(custody[5]) is not int or type(custody[6]) is not int
                            or not 0<=custody[5]<custody[6]<=32):
                        raise ValueError('original_caller_panel_close_not_original')
                    scheduled,pins,sessions,session_pins,handoffs,handoff_pins,histories,history_pins,retained_receipts=custody[1]
                    removed=[]
                    with custody[0]:
                        # This ORIGINAL ninth table is independently captured in
                        # issued close custody, never found through live aliases.
                        # Revoke its strong original record/fixed/ACK objects
                        # BEFORE hostile history/key validation can fail cleanup.
                        # Keep removals alive until after the lock is released.
                        receipt_rows=tuple(dict.items(retained_receipts))
                        if any(type(identity) is not int for identity,_ in receipt_rows):
                            # Never hash/compare foreign colliding ledger keys.
                            # Clear in C, then preserve only plain-key receipts
                            # belonging to other runtimes; release outside lock.
                            removed.extend(receipt_rows)
                            dict.clear(retained_receipts)
                            for identity,receipt in receipt_rows:
                                if (type(identity) is int and type(receipt) is tuple and len(receipt)==7
                                        and type(receipt[4]) is ref and receipt[4]() is not self):
                                    dict.__setitem__(retained_receipts,identity,receipt)
                        else:
                            for identity,receipt in receipt_rows:
                                if (type(receipt) is tuple and len(receipt)==7
                                        and type(receipt[4]) is ref and receipt[4]() is self):
                                    removed.append(dict.pop(retained_receipts,identity,None))
                        del receipt_rows
                        if any(any(type(key) is not int for key in dict.keys(mapping)) for mapping in custody[1][:6]):
                            raise ValueError('original_caller_panel_close_keys')
                        for identity,row in tuple(dict.items(pins)):
                            if type(row) is tuple and len(row)==10 and type(row[0]) is ref and row[0]() is self:
                                removed.append(dict.pop(scheduled,identity,None))
                                removed.append(dict.pop(pins,identity,None))
                        for identity,row in tuple(dict.items(session_pins)):
                            if type(row) is tuple and len(row)==5 and type(row[4]) is ref and row[4]() is self:
                                removed.append(dict.pop(sessions,identity,None))
                                removed.append(dict.pop(session_pins,identity,None))
                        for identity,row in tuple(dict.items(handoff_pins)):
                            if (type(row) is tuple and len(row)==2 and type(row[0]) is ref
                                    and type(row[1]) is tuple and len(row[1])==custody[6]
                                    and row[1][custody[5]] is self):
                                removed.append(dict.pop(handoffs,identity,None))
                                removed.append(dict.pop(handoff_pins,identity,None))
                        for mapping in (histories,history_pins):
                            if any(type(key) is not tuple or len(key)!=4 or type(key[0]) is not int
                                    or type(key[1]) is not str or type(key[2]) is not str or type(key[3]) is not int
                                    for key in dict.keys(mapping)):
                                # Invalid live keys cannot strand owned strong
                                # DATA or trigger foreign hash/equality. Preserve
                                # only closed rows of other runtimes by C clear
                                # and primitive-key reinsertion.
                                history_rows=tuple(dict.items(mapping))
                                removed.extend(history_rows)
                                dict.clear(mapping)
                                for identity,row in history_rows:
                                    if (type(identity) is tuple and len(identity)==4
                                            and type(identity[0]) is int and type(identity[1]) is str
                                            and type(identity[2]) is str and type(identity[3]) is int
                                            and type(row) is tuple and len(row)==6
                                            and type(row[5]) is ref and row[5]() is not self):
                                        dict.__setitem__(mapping,identity,row)
                                del history_rows
                        for identity,row in tuple(dict.items(history_pins)):
                            if type(row) is tuple and len(row)==6 and type(row[5]) is ref and row[5]() is self:
                                removed.append(dict.pop(histories,identity,None))
                                removed.append(dict.pop(history_pins,identity,None))
                    removed.clear()
            actions.append(retire_caller_panel_metadata)
            def retire_full_publication_metadata():
                from .original_full_publication import retire_original_full_publications
                retire_original_full_publications(self)
            actions.append(retire_full_publication_metadata)
            def retire_panel_metadata():
                # Authority is already revoked above. Drop retained metadata
                # using original C custody even if a public reader/getter changed.
                # No changed helper is retrieved or invoked on this path.
                import sys
                from types import CodeType
                from threading import RLock
                from .ordinary_primary_publication import _PANEL_METADATA_CUSTODY
                custody = _PANEL_METADATA_CUSTODY
                frame = sys._getframe()
                if (type(custody) is not tuple or len(custody) != 5
                        or type(custody[0]) is not type(RLock())
                        or type(custody[1]) is not tuple or len(custody[1]) != 14
                        or any(type(mapping) is not dict for mapping in custody[1])
                        or type(self) is not custody[2]
                        or type(custody[3]) is not tuple or len(custody[3]) != 2
                        or any(type(code) is not CodeType for code in custody[3])
                        or frame.f_code is not custody[3][1] or frame.f_globals is not custody[4]):
                    raise ValueError('original_panel_metadata_close_not_original')
                sessions,pins,members,member_pins,rows,participants,decisions,decision_pins,aggregates,aggregate_pins,sc_bootstraps,handle_sets,handle_pins,adapter_pins = custody[1]
                removed = []
                with custody[0]:
                    # Original pin namespace starts with the actual runtime.
                    # Never read mutable state or call its getters/equality.
                    if any(any(type(key) is not int for key in dict.keys(mapping)) for mapping in custody[1]):
                        raise ValueError('original_panel_metadata_cleanup_keys')
                    for identity,pin in tuple(dict.items(pins)):
                        if (type(pin) is not tuple or len(pin) != 11
                                or type(pin[2]) is not tuple or len(pin[2]) != 13
                                or pin[2][0] is not self):
                            continue
                        if identity != id(pin[0]) or type(pin[4]) is not tuple or len(pin[4]) > 16:
                            raise ValueError('original_panel_metadata_cleanup_pin')
                        member_ids = tuple(id(key) for key in pin[4])
                        for key,row in tuple(dict.items(rows)):
                            if type(row) is tuple and len(row) == 2 and id(row[1]) in member_ids:
                                removed.append(dict.pop(rows,key,None))
                        for key,row in tuple(dict.items(participants)):
                            if type(row) is tuple and len(row) == 4 and id(row[1]) in member_ids:
                                removed.append(dict.pop(participants,key,None))
                        for key in member_ids:
                            removed.append(dict.pop(members,key,None))
                            removed.append(dict.pop(member_pins,key,None))
                        if pin[5] is not None:
                            key = id(pin[5])
                            for mapping in (decisions,decision_pins,aggregates,aggregate_pins):
                                removed.append(dict.pop(mapping,key,None))
                        # The live state is descriptive, never cleanup
                        # authority. Do not overwrite a foreign value/key while
                        # locked: its finalizer/equality could execute here.
                        if (type(pin[1]) is dict and len(pin[1]) <= 17  # len(_SESSION_KEYS)
                                and (not [_k for _k in list(dict.keys(pin[1])) if type(_k) is not str])
                                and type(dict.get(pin[1],'closed')) is bool):
                            dict.__setitem__(pin[1],'closed',True)
                        for key,row in tuple(dict.items(handle_pins)):
                            if type(row) is tuple and len(row) == 6 and row[1] is pin[0]:
                                removed.append(dict.pop(handle_pins,key,None))
                        removed.append(dict.pop(handle_sets,identity,None))
                        removed.append(dict.pop(sessions,identity,None))
                        removed.append(dict.pop(pins,identity,None))
                    # Failed/late sessions may already be retired. Original
                    # handle pins keep runtime custody until this real close.
                    for key,row in tuple(dict.items(handle_pins)):
                        if type(row) is tuple and len(row) == 6 and row[5] is self:
                            removed.append(dict.pop(handle_pins,key,None))
                    for key,row in tuple(dict.items(handle_sets)):
                        if type(row) is tuple and len(row) == 5 and row[4] is self:
                            removed.append(dict.pop(handle_sets,key,None))
                    for key,row in tuple(dict.items(adapter_pins)):
                        if type(row) is tuple and len(row) == 7 and row[5] is self:
                            removed.append(dict.pop(adapter_pins,key,None))
                    removed.append(dict.pop(sc_bootstraps,id(self),None))
                # Removing the last reference may finalize an original result.
                # Retain every popped value through the entire critical section;
                # callbacks/finalizers can run only after original lock release.
                removed.clear()
            actions.append(retire_panel_metadata)
            def retire_panel_lifetime_metadata():
                # Native/source authority was revoked above. This original C
                # custody path does not retrieve any changed public reader.
                from .ordinary_primary_publication import _PANEL_LIFETIME_METADATA_CUSTODY
                import sys
                original=_PANEL_LIFETIME_METADATA_CUSTODY
                if (type(original) is not tuple or len(original)!=7
                        or type(self) is not original[3]
                        or sys._getframe().f_code is not original[4]
                        or sys._getframe().f_globals is not original[5]):
                    raise ValueError('original_panel_lifetime_close_not_original')
                lock,maps,index=original[:3]
                children,child_pins,parents,parent_pins,quiet_children,quiet_sessions=maps
                removed_lifetimes=[]
                with lock:
                    if any(type(mapping) is not dict or len(mapping)>4096
                            or any(type(key) is not int for key in dict.keys(mapping)) for mapping in maps):
                        raise ValueError('original_panel_lifetime_close_namespace')
                    for identity,pin in tuple(dict.items(child_pins)):
                        if (type(pin) is not tuple or len(pin)!=3
                                or type(pin[1]) is not tuple or len(pin[1])!=17
                                or pin[1][1] is not self or identity!=id(pin[0])
                                or type(pin[2]) is not tuple or len(pin[2])!=8):
                            continue
                        state=pin[2]
                        live=dict.get(children,identity)
                        removed_lifetimes.extend((live,pin))
                        # Physical resources remain retained until actual task
                        # exit AND original WorkItem terminal publication. An
                        # external early Future result never upgrades this row.
                        revoked=(pin[0],pin[1],(*state[:5],
                            state[5] is not False or live is not pin,True,state[7]))
                        dict.__setitem__(children,identity,revoked)
                        dict.__setitem__(child_pins,identity,revoked)
                    for identity,row in tuple(dict.items(quiet_sessions)):
                        if (type(row) is not tuple or len(row)!=4
                                or type(row[2]) is not int or row[2]!=id(self)
                                or type(row[1]) is not tuple or len(row[1])>16):
                            continue
                        for key in row[1]:
                            removed_lifetimes.append(dict.pop(quiet_children,id(key),None))
                        removed_lifetimes.append(dict.pop(quiet_sessions,identity,None))
                # No user finalizer can run while the original panel lock is
                # held; pending rows retain actual resources, not authority.
                removed_lifetimes.clear()
                # Physical weak destruction drain uses a retained original
                # definition, independent of a changed public panel getter.
                binding=original[6]
                from .ordinary_primary_publication import _original_scalar_function_binding_current
                if not _original_scalar_function_binding_current(binding,None):
                    raise ValueError('original_panel_workitem_retirement_definition_changed')
                binding[2](self)
            actions.append(retire_panel_lifetime_metadata)
            for action in actions:
                try:action()
                except BaseException as error:faults.append((error,error.__traceback__))
            if faults:
                selected=(primary,primary.__traceback__) if primary is not None else None
                if selected is None or (isinstance(primary,Exception) and not isinstance(primary,LLMBudgetExceededError)):
                    selected=next((item for item in faults if not isinstance(item[0],Exception)),selected or faults[0])
                for error,_ in faults:  # type: ignore[misc]  # Valid Python except-target reuse; retain the reflected local.
                    try:BaseException.add_note(selected[0],"Original native metadata close failure: "+type(error).__name__)
                    except BaseException:pass
                if selected[0] is not primary:
                    raise BaseException.with_traceback(selected[0],selected[1]) from primary


    def bind(custody):
        nonlocal caller_cleanup_custody,caller_cleanup_selected,caller_cleanup_issuer_namespace
        import sys
        from .original_caller_panel_continuation import seal_original_caller_panel
        frame=sys._getframe(1)
        parent=frame.f_back
        if (caller_cleanup_custody is not None
                or frame.f_code is not seal_original_caller_panel.__code__
                or frame.f_globals is not seal_original_caller_panel.__globals__
                or parent is None or parent.f_code.co_name!='<module>'
                or parent.f_globals.get('_re_review_study_enriched') is not frame.f_locals.get('original')
                or type(custody) is not tuple or len(custody)!=7
                or custody[2] is not AuditKnowledgeRuntime or custody[3] is not close.__code__
                or custody[4] is not close.__globals__):
            raise ValueError('original_caller_close_binding_not_definition')
        from types import ModuleType
        g_module=dict.get(frame.f_globals,'g')
        if type(g_module) is not ModuleType:
            raise ValueError('original_caller_close_issuer_not_module')
        issuer_namespace=ModuleType.__getattribute__(g_module,'__dict__')
        if type(issuer_namespace) is not dict:
            raise ValueError('original_caller_close_issuer_not_dict')
        caller_cleanup_issuer_namespace=issuer_namespace
        caller_cleanup_custody=custody
        caller_cleanup_selected=(custody,)
        from types import FunctionType,GetSetDescriptorType
        descriptor=type.__getattribute__(FunctionType,'__dict__')['__dict__']
        raw=GetSetDescriptorType.__get__(descriptor,close,FunctionType)
        if type(raw) is not dict or raw:
            raise ValueError('original_caller_close_function_metadata_not_empty')
        dict.__setitem__(raw,'original_caller_cleanup_custody',custody)
        dict.__setitem__(raw,'original_caller_cleanup_issued',caller_cleanup_selected)
        return None

    def bind_study_failure(custody):
        nonlocal study_failure_cleanup_custody,study_failure_issuer_namespace
        import sys
        from types import FunctionType
        frame=sys._getframe(1);parent=frame.f_back
        function=frame.f_globals.get('seal_original_study_failure_data')
        if (study_failure_cleanup_custody is not None or type(function) is not FunctionType
                or frame.f_code is not function.__code__ or frame.f_globals is not function.__globals__
                or frame.f_globals.get('__name__')!='core.audit.original_study_failure_data'
                or parent is None or parent.f_code.co_name!='seal_original_caller_panel'
                or parent.f_globals.get('__name__')!='core.audit.original_caller_panel_continuation'
                or type(custody) is not tuple or len(custody)!=8
                or custody[5] is not AuditKnowledgeRuntime or custody[6] is not close.__code__
                or custody[7] is not close.__globals__):
            raise ValueError('original_study_failure_close_not_definition')
        from types import ModuleType,GetSetDescriptorType
        original_g=frame.f_globals.get('g')
        if type(original_g) is not ModuleType:
            raise ValueError('original_study_failure_close_issuer_changed')
        study_failure_issuer_namespace=ModuleType.__getattribute__(original_g,'__dict__')
        study_failure_cleanup_custody=custody
        descriptor=type.__getattribute__(FunctionType,'__dict__')['__dict__']
        raw=GetSetDescriptorType.__get__(descriptor,close,FunctionType)
        if (type(raw) is not dict or not (not [_k for _k in list(dict.keys(raw)) if type(_k) is not str])
                or len(raw)!=2 or 'original_caller_cleanup_issued' not in raw
                or 'original_caller_cleanup_custody' not in raw):
            raise ValueError('original_study_failure_close_method_custody_changed')
        dict.__setitem__(raw,'original_study_failure_cleanup_custody',custody)
        dict.__setitem__(raw,'original_study_failure_cleanup_issued',(custody,))
        return None

    def bind_callee(custody):
        nonlocal callee_cleanup_custody
        import sys
        from types import FunctionType
        from . import ordinary_primary_publication as g
        frame=sys._getframe(1);parent=frame.f_back
        original=frame.f_globals.get('seal_original_callee')
        old=g._CALLER_PANEL_CLOSE_BINDING
        if (callee_cleanup_custody is not None or type(original) is not FunctionType
                or frame.f_code is not original.__code__ or frame.f_globals is not original.__globals__
                or frame.f_globals.get('__name__')!='core.audit.original_callee_continuation'
                or parent is None or parent.f_code.co_name!='<module>'
                or parent.f_globals.get('_re_review_study_enriched') is not frame.f_locals.get('original')
                or type(custody) is not tuple or len(custody)!=7
                or custody[2] is not AuditKnowledgeRuntime or custody[5] is not close.__code__
                or custody[6] is not close.__globals__ or type(old) is not tuple or len(old)!=12
                or g._PANEL_CLOSE_BINDING is not old or old[1] is not close
                or old[2] is not close.__code__ or old[6] is not close.__closure__
                or any(cell.cell_contents is not value for cell,value in zip(old[6],old[7]))):
            raise ValueError('original_callee_close_binding_not_definition')
        callee_cleanup_custody=custody
        # Definition-epoch only: enroll the new immutable revocation cell before
        # any run can begin. Every preexisting caller-close witness stays exact.
        current=(*old[:7],tuple(cell.cell_contents for cell in old[6]),*old[8:])
        g._CALLER_PANEL_CLOSE_BINDING=current
        g._PANEL_CLOSE_BINDING=current
        return None

    close_function=close
    close_code,close_globals=close.__code__,close.__globals__
    from threading import RLock
    from weakref import ref as release_ref
    release_lock_type=type(RLock())
    _release.__qualname__='AuditKnowledgeRuntime._release'
    close.__qualname__='AuditKnowledgeRuntime.close'
    return close,bind,bind_callee,bind_study_failure,_release


AuditKnowledgeRuntime.close,_bind_original_caller_cleanup,_bind_original_callee_cleanup,_bind_original_study_failure_cleanup,AuditKnowledgeRuntime._release=_original_caller_close_definition()  # type: ignore[attr-defined]  # Original definition-epoch class installation.
del _original_caller_close_definition


def _runtime_binary_round_definition():
    from types import GetSetDescriptorType
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    CBaseException=BaseException;CException=Exception;CIsInstance=isinstance
    CProtected=(LLMBudgetExceededError,LLMCallAdmissionRefused)
    CType=type;CDict=dict;CSet=set;CList=list;CGet=GetSetDescriptorType
    def reserve_original_binary_context(self,ctx,issuance,admission):
        """Exact native binary branch; source and legacy reserve ABI unchanged."""
        primary=None;successful=False;begun=False;cleanup_context=None;packet=None;installed=None
        try:
            prepared=((_binary_call_args:=(self,ctx,issuance,admission)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','begin_original_binary_round') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[2])) if type(_k) is not str]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[7])) if type(_k) is not str]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[8])) if type(_k) is not str]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[4])) if type(_k) is not str]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[0])) if type(_k) is not str]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and (not [_k for _k in list(dict.keys(_binary_pr[6])) if type(_k) is not str]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and (not [_k for _k in list(dict.keys(_binary_pr[2].__dict__)) if type(_k) is not str]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
            if prepared is None:return None
            cycle,cleanup_context=prepared
            begun=True
            packet=((_binary_call_args:=(cycle,self,ctx,issuance,admission)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','call_original_binary_cycle') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[2])) if type(_k) is not str]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[7])) if type(_k) is not str]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[8])) if type(_k) is not str]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[4])) if type(_k) is not str]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[0])) if type(_k) is not str]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and (not [_k for _k in list(dict.keys(_binary_pr[6])) if type(_k) is not str]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and (not [_k for _k in list(dict.keys(_binary_pr[2].__dict__)) if type(_k) is not str]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
            if packet is None:return None
            installed=((_binary_call_args:=(self,ctx,issuance,packet)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','install_original_binary_round') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[2])) if type(_k) is not str]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[7])) if type(_k) is not str]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[8])) if type(_k) is not str]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[4])) if type(_k) is not str]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[0])) if type(_k) is not str]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and (not [_k for _k in list(dict.keys(_binary_pr[6])) if type(_k) is not str]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and (not [_k for _k in list(dict.keys(_binary_pr[2].__dict__)) if type(_k) is not str]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
            if installed is None:return None
            reservation,roots,custody,expected,aliases,method_aliases,state_pin=installed
            CMember,CDictionary,CRef,FunctionType,absent,original_layouts,policy_roles=custody[1:]
            for namespace,name,original in aliases:
                if (CType(namespace) is not dict or any(CType(key) is not str for key in dict.keys(namespace))
                        or dict.get(namespace,name,absent) is not original):
                    raise ValueError('original_binary_round_final_dependency_changed')
            for cls,name,function in method_aliases:
                if type.__getattribute__(cls,'__dict__').get(name) is not function:
                    raise ValueError('original_binary_round_final_method_changed')
            original_observation=((_binary_call_args:=(roots,custody)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_callee_continuation','_round_observation') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[2])) if type(_k) is not str]) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[7])) if type(_k) is not str]) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and (not [_k for _k in list(dict.keys(_binary_ib[8])) if type(_k) is not str]) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[4])) if type(_k) is not str]) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and (not [_k for _k in list(dict.keys(_binary_pr[0])) if type(_k) is not str]) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and (not [_k for _k in list(dict.keys(_binary_pr[6])) if type(_k) is not str]) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and (not [_k for _k in list(dict.keys(_binary_pr[2].__dict__)) if type(_k) is not str]) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
            if original_observation!=expected or issuance[5][0] is not state_pin:
                raise ValueError('original_binary_round_changed_after_install_return')
            successful=True
            return reservation
        except CBaseException as error:
            primary=error
            raise
        finally:
            try:
                if begun and not successful:
                    # Original active-frame custody precedes every live alias,
                    # selected cell, class namespace and helper validation.
                    cell=issuance[5]
                    removed_state=tuple(CList.__iter__(cell))
                    CList.clear(cell);CList.append(cell,('retired',))
                    original_lock,cycle_lock,reserving,active,units,cycle_raw,origin,packet_layout,reservation_layout=cleanup_context
                    removed=[]
                    with original_lock,cycle_lock:
                        if CType(reserving) is CSet and all(CType(k) is tuple and len(k)==3 and CType(k[0]) is str
                                and CType(k[1]) is str and CType(k[2]) is int for k in reserving):
                            CSet.discard(reserving,issuance[3][0])
                        nonce=issuance[3][3];key=issuance[3][0]
                        selected=None
                        expected_reservation=installed[0] if CType(installed) is tuple and len(installed)==7 else None
                        expected_packet=packet
                        if CType(active) is CDict and all(CType(k) is str for k in CDict.keys(active)):
                            candidate=CDict.get(active,nonce)
                            if CType(candidate) is reservation_layout[0] and (expected_reservation is None or candidate is expected_reservation):
                                raw=CGet.__get__(reservation_layout[3],candidate,reservation_layout[0])
                                if CType(raw) is CDict and all(CType(k) is str for k in CDict.keys(raw)) and CDict.get(raw,'origin') is origin:
                                    packet=CDict.get(raw,'packet')
                                    if CType(packet) is packet_layout[0]:
                                        packet_raw=CGet.__get__(packet_layout[3],packet,packet_layout[0])
                                        if CType(packet_raw) is CDict and all(CType(k) is str for k in CDict.keys(packet_raw)) and CType(CDict.get(packet_raw,'pass_id')) is str and CDict.get(packet_raw,'pass_id')==nonce:
                                            selected=candidate
                                            removed.append(CDict.pop(active,nonce))
                        if selected is not None and CType(units) is CDict and all(CType(k) is tuple and len(k)==3
                                and CType(k[0]) is str and CType(k[1]) is str and CType(k[2]) is int for k in CDict.keys(units)):
                            if CDict.get(units,key) is selected:removed.append(CDict.pop(units,key))
                        if CType(cycle_raw) is CDict and all(CType(k) is str for k in CDict.keys(cycle_raw)):
                            candidate=CDict.get(cycle_raw,'_active')
                            if CType(candidate) is packet_layout[0] and (expected_packet is None or candidate is expected_packet):
                                packet_raw=CGet.__get__(packet_layout[3],candidate,packet_layout[0])
                                if (CType(packet_raw) is CDict and all(CType(k) is str for k in CDict.keys(packet_raw))
                                        and CType(CDict.get(packet_raw,'pass_id')) is str and CDict.get(packet_raw,'pass_id')==nonce):
                                    removed.append(candidate);CDict.__setitem__(cycle_raw,'_active',None)
                    del removed,removed_state

            except CBaseException as cleanup_error:
                if primary is None or ((not CIsInstance(cleanup_error,CException) or CIsInstance(cleanup_error,CProtected))
                        and (CIsInstance(primary,CException) and not CIsInstance(primary,CProtected))):
                    raise
                try:CBaseException.add_note(primary,'original binary reservation cleanup also failed')
                except CBaseException:pass
    return reserve_original_binary_context

AuditKnowledgeRuntime.reserve_original_binary_context=_runtime_binary_round_definition()  # type: ignore[attr-defined]  # Original definition-epoch class installation.
del _runtime_binary_round_definition
