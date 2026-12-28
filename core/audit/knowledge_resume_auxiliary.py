"""SOURCE CANDIDATE: original auxiliary SDK attempt DATA association only.

No IDs are minted here. Accepted identity comes from the actual SDK after its
real accounting commit. Existing Scope and original unit issuance remain live
requirements; saved rows cannot reconstruct this observer or any owner.
"""

from .knowledge_resume_runtime_hooks import checkpoint_io_deadline

from contextlib import contextmanager

from contextvars import ContextVar

from threading import RLock


_ACTIVE_OBSERVER=ContextVar("audit_resume_original_auxiliary_observer",default=None)

_SEAL=object()

_ACTION="knowledge_resume_auxiliary_attempt"
_SOURCE_ACTION="knowledge_resume_source_attempt"

_MAX_PREPARED_ASSOCIATIONS=256

def make_original_auxiliary_observer(runtime,key,lease,client,scope):
    from core.llm.client import LLMClient
    from .knowledge_calls import _Scope,_current
    from .knowledge_resume_runtime_hooks import original_controller
    if original_controller(runtime) is None:
        return None
    issued=runtime._resume_original_issued_unit(key)
    if (type(client) is not LLMClient or type(scope) is not _Scope or _current.get() is not scope
            or issued is None or issued.lease is not lease or scope.closed.is_set()
            or client is not runtime._accounting_config.llm_budget_client):
        raise ValueError("resume_auxiliary_original_issuer_unavailable")
    return _OriginalAuxiliaryObservation(_SEAL,runtime,tuple(key),issued,client,scope)

class _OriginalAuxiliaryObservation:
    """Private callback DATA collector, not a native owner or admission credit."""
    def __init__(self,seal,runtime,key,issued,client,scope):
        if seal is not _SEAL:raise TypeError("original auxiliary factory required")
        self.runtime,self.key,self.issued,self.client,self.scope=runtime,key,issued,client,scope
        self.store=client._attempt_reservation_store
        self.work=scope.work_id;self.beneficiaries=tuple(scope.beneficiaries)
        self.admission=scope.admit;self.validity=scope.validity
        self.preparation=scope.preparation_validity
        self._lock=RLock()
        self._initial_receipt=None
        self._active_receipt=None
        self._initial_used=False
        self._accepted={}
        self._preparing=False
        self._prepared=None

    def _current(self):
        from .knowledge_resume_runtime_hooks import original_controller
        controller=original_controller(self.runtime)
        if (controller is None or self.scope.closed.is_set()
                or self.scope.preparation_validity is not self.preparation
                or self.scope.preparation_current() is not True
                or self.runtime._resume_original_issued_unit(self.key) is not self.issued
                or self.client is not self.runtime._accounting_config.llm_budget_client
                or self.client._attempt_reservation_store is not self.store
                or self.scope.work_id!=self.work or tuple(self.scope.beneficiaries)!=self.beneficiaries
                or self.scope.admit is not self.admission or self.scope.validity is not self.validity):
            raise ValueError("resume_auxiliary_original_lifetime_changed")
        controller._current()
        return controller

    @contextmanager
    def capture_admission(self,*,initial=False):
        self._current()
        token=_ACTIVE_OBSERVER.set(self)
        try:yield
        finally:_ACTIVE_OBSERVER.reset(token)
        # This line is reached only on successful original admission.
        with self._lock:
            if initial:self._initial_receipt=self._active_receipt

    def capture_original_receipt(self,receipt):
        from .knowledge_resume_event_storage import Cursor
        controller=self._current()
        with controller._lock:
            if (type(receipt) is not Cursor
                    or type(receipt.sequence) is not int or not 1<=receipt.sequence<=controller.cursor.sequence
                    or receipt.digest is None):
                raise ValueError("resume_auxiliary_original_receipt_unavailable")
            value=(controller.namespace,receipt.sequence,receipt.digest)
        with self._lock:self._active_receipt=value

    def prepare_actual_attempt(self,client,identity,first,admit):
        """Outside Prepared gate: first receipt reused, retry freshly admitted."""
        if client is not self.client:raise ValueError("resume_auxiliary_preparation_client")
        self._current()
        required={"call_id","attempt_id","work_id","beneficiaries","call_class","provider","model"}
        if set(identity)!=required:raise ValueError("resume_auxiliary_preparation_identity")
        expected_work=str(self.work) if self.work else identity["call_id"]
        expected_beneficiaries=tuple(dict.fromkeys(str(item) for item in self.beneficiaries)) if self.work else ()
        if identity["work_id"]!=expected_work or tuple(identity["beneficiaries"])!=expected_beneficiaries:
            raise ValueError("resume_auxiliary_preparation_scope_mismatch")
        with self._lock:
            if self._preparing or self._prepared is not None:
                raise ValueError("resume_auxiliary_preparation_reentry")
            if len(self._accepted)>=_MAX_PREPARED_ASSOCIATIONS:
                raise ValueError("resume_auxiliary_attempt_association_budget")
            self._preparing=True  # Permanent claim during callback; never restore a receipt.
            self._active_receipt=None
            if first:
                if self._initial_used or self._initial_receipt is None:
                    raise ValueError("resume_auxiliary_initial_admission_unavailable")
                self._initial_used=True
                self._active_receipt=self._initial_receipt
        try:
            if not first:
                with self.capture_admission():
                    if admit() is not True:raise ValueError("resume_auxiliary_retry_admission_refused")
            self._current()
            with self._lock:
                if self._active_receipt is None:raise ValueError("resume_auxiliary_preparation_no_receipt")
                self._prepared={"identity":dict(identity),"receipt":self._active_receipt,"consumed":False}
        except BaseException:
            # Unknown/consumed original reservations remain. Failure cannot
            # cause the next actual retry to borrow this initial receipt.
            with self._lock:self._active_receipt=None
            raise
        finally:
            with self._lock:self._preparing=False

    def consume_prepared_attempt(self):
        # Called by the original per-invocation SDK admission closure only.
        # No filesystem, journal, controller or semantic-lock callback here.
        with self._lock:
            if (self.scope.preparation_validity is not self.preparation
                    or self.scope.preparation_current() is not True
                    or self._preparing or self._prepared is None or self._prepared["consumed"]
                    or self.scope.closed.is_set()):return False
            self._prepared["consumed"]=True
            return True

    def __call__(self,event,client,identity,response):
        from .attempt_reservations import AttemptReservations
        from . import knowledge_resume_journal as journal
        from core.coverage import journal_mac
        if event not in {"accepted","response"} or client is not self.client:
            raise ValueError("resume_auxiliary_original_sdk_unavailable")
        controller=self._current()
        store=getattr(client,"_attempt_reservation_store",None)
        if (type(store) is not AttemptReservations or store is not self.store or store.gap
                or store.out_dir!=controller.config.out_dir
                or store.identity!=journal._identity(controller.identity)):
            raise ValueError("resume_auxiliary_current_store_unavailable")
        required={"call_id","attempt_id","work_id","beneficiaries","call_class","provider","model"}
        if set(identity)!=required:raise ValueError("resume_auxiliary_original_attempt_shape")
        # Snapshot under the real store lock; no metadata I/O while holding it.
        with store._lock:
            original=store._rows.get(identity["attempt_id"])
            if original is None or any(original.get(k)!=identity[k] for k in required if k!="beneficiaries"):
                raise ValueError("resume_auxiliary_original_attempt_mismatch")
            if tuple(original["beneficiaries"])!=tuple(identity["beneficiaries"]):
                raise ValueError("resume_auxiliary_original_beneficiaries_mismatch")
        with self._lock:
            if event=="accepted":
                prepared=self._prepared
                receipt=self._active_receipt
                if (prepared is None or not prepared["consumed"] or prepared["identity"]!=dict(identity)
                        or receipt is None or prepared["receipt"]!=receipt or response is not None
                        or identity["attempt_id"] in self._accepted):
                    raise ValueError("resume_auxiliary_accepted_attempt_duplicate_or_unbound")
                prior={"identity":dict(identity),"receipt":receipt,"digest":None,"returned":False,"pending":True}
                self._accepted[identity["attempt_id"]]=prior
                self._active_receipt=None  # Permanent burn BEFORE callbacks/I/O.
                self._prepared=None
            else:
                prior=self._accepted.get(identity["attempt_id"])
                if prior is None or prior["pending"] or prior["identity"]!=dict(identity) or response is None:
                    raise ValueError("resume_auxiliary_response_without_original_acceptance")
                receipt=prior["receipt"]
                if prior["returned"]:raise ValueError("resume_auxiliary_response_duplicate")
                prior["returned"]=True  # No repeat/reentry after attempted write.
        row={"action":_ACTION,"schema_version":1,"identity":journal._identity(controller.identity),
            "run_binding":journal_mac.audit_log_run_binding(controller.config.out_dir),
            "event":event,"original_sdk_attempt":dict(identity),"unit":list(self.key),
            "scope_occurrence":self.scope.invocation_id,"admission_receipt":list(receipt),
            "accepted_digest":None if event=="accepted" else prior["digest"],
            "authority":False,"source_verified":False}
        # Serialize callbacks within this one actual SDK invocation, not across
        # unrelated native A/B or the SDK/store semantic locks.
        with self._lock,controller._lock:
            self._current()  # Takes other locks, so it stays outside the write turn.
            io_deadline = checkpoint_io_deadline(self.runtime)
            try:
                with controller.write_turn(io_deadline) as io_deadline:
                    journal._append_anchor(controller.config.out_dir,row,io_deadline)
                self._current()
            except BaseException:
                # Future metadata admissions stop; already admitted unrelated
                # native A receipts are not retroactively revoked or refunded.
                controller._poisoned=True
                raise
            if event=="accepted":
                prior["digest"]=journal._digest(row)
                prior["pending"]=False

def completed_original_auxiliary_receipts(out,identity,store,*,deadline_monotonic):
    """Authenticated DATA + exact genuine attempt settlement, no restored owner.

    A returned response does not imply known billing. Known billing does not
    imply a returned response. Missing/unverified associations remain unknown.
    The caller still verifies the original WAL row/complete frontier, source,
    current run/budget and fresh original owner before any new work.
    """
    import os
    from pathlib import Path
    from . import knowledge_resume_journal as journal
    from . import knowledge_resume_event_storage as storage
    from . import record
    from core.coverage import journal_mac
    from core.source import open_regular_beneath
    from .attempt_reservations import AttemptReservations
    if type(store) is not AttemptReservations or store.gap or store.identity!=journal._identity(identity):
        raise ValueError("resume_auxiliary_genuine_accounting_unavailable")
    with store._lock:
        if len(store._rows)>262144:raise ValueError("resume_auxiliary_accounting_index_budget")
        sequence=store._sequence
        actual={key:{name:value.get(name) for name in ("call_id","attempt_id","work_id","beneficiaries",
            "call_class","provider","model","billing_state","outcome_event")} for key,value in store._rows.items()}
    accepted={};receipts={};returned=set();total=count=0
    binding=journal_mac.audit_log_run_binding(out)
    paths=record.audit_log_paths(Path(out))
    if len(paths)>256:raise ValueError("resume_auxiliary_journal_path_budget")
    for path in paths:
        stream=open_regular_beneath(out,path.name,"rb")
        if stream is None:raise ValueError("resume_auxiliary_journal_unavailable")
        with storage._owned_close(stream,lambda value:value.close()):
            before=os.fstat(stream.fileno());remaining=before.st_size;total+=remaining
            if total>512*1024*1024:raise ValueError("resume_auxiliary_journal_byte_budget")
            while remaining:
                storage._deadline(deadline_monotonic)
                raw=stream.readline(min(remaining,record._AUDIT_LOG_MAX_LINE_BYTES+1))
                if not raw or not raw.endswith(b"\n") or len(raw)>record._AUDIT_LOG_MAX_LINE_BYTES:
                    raise ValueError("resume_auxiliary_journal_partial")
                remaining-=len(raw);count+=1
                if count>1000000:raise ValueError("resume_auxiliary_journal_row_budget")
                row=journal._json(raw,record._AUDIT_LOG_MAX_LINE_BYTES)
                if type(row) is not dict:raise ValueError("resume_auxiliary_journal_row_shape")
                if row.get("action")!=_ACTION:continue
                if not journal_mac.verify_audit_log_row(row,row.get(journal_mac.TOKEN_KEY),binding):
                    raise ValueError("resume_auxiliary_journal_unverified")
                if row.get("identity")!=journal._identity(identity):continue
                required={"action","schema_version","identity","run_binding","event","original_sdk_attempt",
                    "unit","scope_occurrence","admission_receipt","accepted_digest","authority","source_verified",
                    journal_mac.TOKEN_KEY}
                if (set(row)!=required or type(row["schema_version"]) is not int or row["schema_version"]!=1
                        or row["run_binding"]!=binding or row["authority"] is not False or row["source_verified"] is not False
                        or row["event"] not in {"accepted","response"}):
                    raise ValueError("resume_auxiliary_journal_contract")
                unit=journal._unit(row["unit"]);occurrence=row["scope_occurrence"];receipt=row["admission_receipt"]
                if (not isinstance(occurrence,str) or len(occurrence)!=32 or any(c not in "0123456789abcdef" for c in occurrence)
                        or type(receipt) is not list or len(receipt)!=3
                        or type(receipt[0]) is not str or len(receipt[0])!=32 or any(c not in "0123456789abcdef" for c in receipt[0])
                        or type(receipt[1]) is not int or receipt[1]<1 or not journal.bounded._hex(receipt[2])):
                    raise ValueError("resume_auxiliary_occurrence_receipt_shape")
                attempt=row["original_sdk_attempt"]
                names={"call_id","attempt_id","work_id","beneficiaries","call_class","provider","model"}
                if (type(attempt) is not dict or set(attempt)!=names or type(attempt["beneficiaries"]) is not list
                        or len(attempt["beneficiaries"])>256
                        or any(not journal.bounded._text(attempt[name],512) for name in names-{"beneficiaries"})
                        or any(not journal.bounded._text(value,128) for value in attempt["beneficiaries"])):
                    raise ValueError("resume_auxiliary_sdk_identity_shape")
                key=attempt["attempt_id"];pair=(unit,*receipt)
                unsigned={k:v for k,v in row.items() if k!=journal_mac.TOKEN_KEY}
                if row["event"]=="accepted":
                    if (row["accepted_digest"] is not None or key in accepted or pair in receipts
                            or len(accepted)>=262144):
                        raise ValueError("resume_auxiliary_duplicate_or_overbudget_acceptance")
                    accepted[key]=(attempt,unit,occurrence,receipt,journal._digest(unsigned))
                    receipts[pair]=key
                else:
                    prior=accepted.get(key)
                    if (prior is None or prior[:4]!=(attempt,unit,occurrence,receipt)
                            or row["accepted_digest"]!=prior[4] or key in returned):
                        raise ValueError("resume_auxiliary_response_wrong_original_acceptance")
                    returned.add(key)
            after=os.fstat(stream.fileno())
        named=open_regular_beneath(out,path.name,"rb")
        if named is None:raise ValueError("resume_auxiliary_journal_name_changed")
        with storage._owned_close(named,lambda value:value.close()):
            if storage._version(before)!=storage._version(after) or storage._version(os.fstat(named.fileno()))!=storage._version(after):
                raise ValueError("resume_auxiliary_journal_changed")
    complete=set()
    for pair,key in receipts.items():
        attempt=accepted[key][0];current=actual.get(key)
        if (key in returned and current is not None and current["billing_state"]=="reported"
                and current["outcome_event"]=="call"
                and all(current[name]==attempt[name] for name in names-{"beneficiaries"})
                and tuple(current["beneficiaries"])==tuple(attempt["beneficiaries"])):
            complete.add(pair)
    with store._lock:
        if store.gap or store._sequence!=sequence:
            raise ValueError("resume_auxiliary_accounting_changed_during_recovery")
    return frozenset(complete)



def _completed_original_source_receipts(out,identity,store,*,deadline_monotonic):
    """Authenticated DATA + exact genuine attempt settlement, no restored owner.

    A returned response does not imply known billing. Known billing does not
    imply a returned response. Missing/unverified associations remain unknown.
    The caller still verifies the original WAL row/complete frontier, source,
    current run/budget and fresh original owner before any new work.
    """
    import os
    from pathlib import Path
    from . import knowledge_resume_journal as journal
    from . import knowledge_resume_event_storage as storage
    from . import record
    from core.coverage import journal_mac
    from core.source import open_regular_beneath
    from .attempt_reservations import AttemptReservations
    if type(store) is not AttemptReservations or store.gap or store.identity!=journal._identity(identity) or store.out_dir!=Path(out).resolve():
        raise ValueError("resume_source_genuine_accounting_unavailable")
    with store._lock:
        if len(store._rows)>262144:raise ValueError("resume_source_accounting_index_budget")
        sequence=store._sequence
        actual={key:{name:value.get(name) for name in ("call_id","attempt_id","work_id","beneficiaries",
            "call_class","provider","model","billing_state","outcome_event")} for key,value in store._rows.items()}
    accepted={};receipts={};returned=set();total=count=0;versions={}
    binding=journal_mac.audit_log_run_binding(out)
    paths=record.audit_log_paths(Path(out))
    if len(paths)>256:raise ValueError("resume_source_journal_path_budget")
    for path in paths:
        stream=open_regular_beneath(out,path.name,"rb")
        if stream is None:raise ValueError("resume_source_journal_unavailable")
        with storage._owned_close(stream,lambda value:value.close()):
            before=os.fstat(stream.fileno());remaining=before.st_size;total+=remaining
            if total>512*1024*1024:raise ValueError("resume_source_journal_byte_budget")
            while remaining:
                storage._deadline(deadline_monotonic)
                raw=stream.readline(min(remaining,record._AUDIT_LOG_MAX_LINE_BYTES+1))
                if not raw or not raw.endswith(b"\n") or len(raw)>record._AUDIT_LOG_MAX_LINE_BYTES:
                    raise ValueError("resume_source_journal_partial")
                remaining-=len(raw);count+=1
                if count>1000000:raise ValueError("resume_source_journal_row_budget")
                row=journal._json(raw,record._AUDIT_LOG_MAX_LINE_BYTES)
                if type(row) is not dict:raise ValueError("resume_source_journal_row_shape")
                if row.get("action")!=_SOURCE_ACTION:continue
                if not journal_mac.verify_audit_log_row(row,row.get(journal_mac.TOKEN_KEY),binding):
                    raise ValueError("resume_source_journal_unverified")
                if row.get("identity")!=journal._identity(identity):continue
                required={"action","schema_version","identity","run_binding","event","original_sdk_attempt",
                    "scope_occurrence","admission_receipt","accepted_digest","authority","source_verified",
                    journal_mac.TOKEN_KEY}
                if (set(row)!=required or type(row["schema_version"]) is not int or row["schema_version"]!=1
                        or row["run_binding"]!=binding or row["authority"] is not False or row["source_verified"] is not False
                        or row["event"] not in {"accepted","response"}):
                    raise ValueError("resume_source_journal_contract")
                occurrence=row["scope_occurrence"];receipt=row["admission_receipt"]
                if (type(occurrence) is not str or len(occurrence)!=32 or any(c not in "0123456789abcdef" for c in occurrence)
                        or type(receipt) is not list or len(receipt)!=3
                        or type(receipt[0]) is not str or len(receipt[0])!=32 or any(c not in "0123456789abcdef" for c in receipt[0])
                        or type(receipt[1]) is not int or receipt[1]<1 or not journal.bounded._hex(receipt[2])):
                    raise ValueError("resume_source_occurrence_receipt_shape")
                attempt=row["original_sdk_attempt"]
                names={"call_id","attempt_id","work_id","beneficiaries","call_class","provider","model"}
                if (type(attempt) is not dict or set(attempt)!=names or type(attempt["beneficiaries"]) is not list
                        or len(attempt["beneficiaries"])>256
                        or any(not journal.bounded._text(attempt[name],512) for name in names-{"beneficiaries"})
                        or any(not journal.bounded._text(value,128) for value in attempt["beneficiaries"])):
                    raise ValueError("resume_source_sdk_identity_shape")
                key=attempt["attempt_id"];pair=(occurrence,*receipt)
                unsigned={k:v for k,v in row.items() if k!=journal_mac.TOKEN_KEY}
                if row["event"]=="accepted":
                    if (row["accepted_digest"] is not None or key in accepted or pair in receipts
                            or len(accepted)>=262144):
                        raise ValueError("resume_source_duplicate_or_overbudget_acceptance")
                    accepted[key]=(attempt,occurrence,receipt,journal._digest(unsigned))
                    receipts[pair]=key
                else:
                    prior=accepted.get(key)
                    if (prior is None or prior[:3]!=(attempt,occurrence,receipt)
                            or row["accepted_digest"]!=prior[3] or key in returned):
                        raise ValueError("resume_source_response_wrong_original_acceptance")
                    returned.add(key)
            after=os.fstat(stream.fileno())
        versions[path.name]=storage._version(after)
        named=open_regular_beneath(out,path.name,"rb")
        if named is None:raise ValueError("resume_source_journal_name_changed")
        with storage._owned_close(named,lambda value:value.close()):
            if storage._version(before)!=storage._version(after) or storage._version(os.fstat(named.fileno()))!=storage._version(after):
                raise ValueError("resume_source_journal_changed")
    if tuple(record.audit_log_paths(Path(out)))!=tuple(paths):
        raise ValueError("resume_source_journal_paths_changed")
    for name,version in versions.items():
        named=open_regular_beneath(out,name,"rb")
        if named is None:raise ValueError("resume_source_journal_name_changed")
        with storage._owned_close(named,lambda value:value.close()):
            if storage._version(os.fstat(named.fileno()))!=version:
                raise ValueError("resume_source_journal_changed_after_read")
    complete=set()
    for pair,key in receipts.items():
        attempt=accepted[key][0];current=actual.get(key)
        if (key in returned and current is not None and current["billing_state"]=="reported"
                and current["outcome_event"]=="call"
                and all(current[name]==attempt[name] for name in names-{"beneficiaries"})
                and tuple(current["beneficiaries"])==tuple(attempt["beneficiaries"])):
            complete.add(pair)
    with store._lock:
        if store.gap or store._sequence!=sequence:
            raise ValueError("resume_source_accounting_changed_during_recovery")
    return frozenset(complete)


def capture_original_auxiliary_admission(runtime, receipt):
    """Capture the exact actual auxiliary/shared observer's acknowledged receipt.

    CORE shared dispatch requires the original ordinary issuer; FULL retains
    its separate mandatory owner gate. No saved DTO or callable is accepted.
    """
    from .knowledge_resume_batch_attempts import capture_original_batch_admission
    if capture_original_batch_admission(runtime, receipt):
        return
    value = _ACTIVE_OBSERVER.get()
    if type(value) in (_OriginalAuxiliaryObservation, _OriginalSourcePreparation) and value.runtime is runtime:
        value.capture_original_receipt(receipt)


def make_original_source_preparation(runtime,requests,packet,lease,client,scope):
    from core.llm.client import LLMClient
    from .knowledge_calls import _Scope,_current
    from .knowledge_resume_runtime_hooks import original_controller
    from .study_job_ledger import StudyDispatchLease
    if original_controller(runtime) is None:return None
    if (type(client) is not LLMClient or client is not runtime._accounting_config.llm_budget_client
            or type(scope) is not _Scope or _current.get() is not scope or scope.closed.is_set()
            or type(requests) is not tuple or not requests):
        raise ValueError("resume_original_source_preparation_unavailable")
    if lease is not None:
        if (type(lease) is not StudyDispatchLease or scope.work_id!=lease.lease_id
                or runtime._source_dispatch_tokens.get(lease.lease_id) is not lease
                or lease.request_ids!=tuple(r.request_id for r in requests)):
            raise ValueError("resume_original_source_preparation_lease")
    elif runtime._study_jobs is not None:
        raise ValueError("resume_original_source_preparation_missing_required_lease")
    value=_OriginalSourcePreparation(_SEAL,runtime,requests,packet,lease,client,scope)
    value._current()
    return value

class _OriginalSourcePreparation(_OriginalAuxiliaryObservation):
    """Actual shared-study dispatch metadata; never masquerades as one unit."""
    def __init__(self,seal,runtime,requests,packet,lease,client,scope):
        super().__init__(seal,runtime,None,None,client,scope)
        self.requests=requests;self.packet=packet;self.lease=lease
        self.work=scope.work_id

    def _current(self):
        from .knowledge_calls import _current
        from .knowledge_resume_runtime_hooks import original_controller
        from .knowledge_resume_runtime_hooks import _original_study_ownership_predicate
        controller=original_controller(self.runtime)
        if (controller is None or self.scope.closed.is_set() or _current.get() is not self.scope
                or self.scope.preparation_validity is not self.preparation
                or self.scope.preparation_current() is not True
                or self.scope.work_id!=self.work
                or self.client is not self.runtime._accounting_config.llm_budget_client
                or self.client._attempt_reservation_store is not self.store
                or self.scope.work_id!=self.work or tuple(self.scope.beneficiaries)!=self.beneficiaries
                or self.scope.admit is not self.admission or self.scope.validity is not self.validity):
            raise ValueError("resume_original_source_preparation_retired")
        ownership = _original_study_ownership_predicate(self.runtime, controller)
        if controller._policy_domain == "bc63-core-v1" and self.lease is None:
            raise ValueError("resume_original_ordinary_source_requires_real_lease")
        if self.lease is not None:
            if self.runtime._source_dispatch_tokens.get(self.lease.lease_id) is not self.lease:
                raise ValueError("resume_original_source_preparation_lease_changed")
            self.runtime.source_dispatch_valid(self.lease)
            with self.runtime._lock:
                if (self.runtime._source_dispatch_packets.get(self.lease.lease_id) is not self.packet
                        or not ownership(self.requests, self.lease)):
                    raise ValueError("resume_original_source_packet_issuer_changed")
        else:
            with self.runtime._lock:
                if (self.runtime._closed or self.runtime._sources_closed or self.runtime._study_jobs is not None
                        or any(self.runtime._requests.get(r.request_id) is not r for r in self.requests)
                        or not ownership(self.requests, None)):
                    raise ValueError("resume_original_uncapped_source_request_changed")
            accepted,reason=self.runtime.bindings.admit_inputs(self.packet.materials)
            if not accepted:raise ValueError("resume_original_uncapped_source_material:"+str(reason))
        return controller

    def __call__(self,event,client,identity,response):
        from . import knowledge_resume_journal as journal
        from .attempt_reservations import AttemptReservations
        from core.coverage import journal_mac
        from core.llm.client import _AttemptResponseObservation
        if client is not self.client or event not in {"accepted","response"}:
            raise ValueError("resume_original_source_sdk_callback")
        controller=self._current()
        if identity["work_id"]!=self.work:
            raise ValueError("resume_original_source_sdk_work")
        if (type(self.store) is not AttemptReservations or self.store.gap
                or self.store.out_dir!=controller.config.out_dir
                or self.store.identity!=journal._identity(controller.identity)):
            raise ValueError("resume_original_source_store_binding")
        with self.store._lock:
            row=self.store._rows.get(identity["attempt_id"])
            if (row is None or any(row.get(k)!=identity[k] for k in identity if k!="beneficiaries")
                    or tuple(row["beneficiaries"])!=tuple(identity["beneficiaries"])):
                raise ValueError("resume_original_source_sdk_attempt")
        with self._lock:
            if event=="accepted":
                prepared=self._prepared
                receipt=self._active_receipt
                if (prepared is None or not prepared["consumed"] or prepared["identity"]!=dict(identity)
                        or prepared["receipt"]!=receipt or receipt is None
                        or receipt[0]!=controller.namespace or response is not None
                        or identity["attempt_id"] in self._accepted):
                    raise ValueError("resume_original_source_sdk_preparation_missing")
                prior={"identity":dict(identity),"receipt":receipt,"digest":None,
                       "returned":False,"pending":True}
                self._accepted[identity["attempt_id"]]=prior
                self._prepared=None;self._active_receipt=None
            else:
                prior=self._accepted.get(identity["attempt_id"])
                if (prior is None or prior["pending"] or prior["identity"]!=dict(identity)
                        or prior["returned"] or type(response) is not _AttemptResponseObservation):
                    raise ValueError("resume_original_source_sdk_response_unpaired")
                receipt=prior["receipt"]
                prior["returned"]=True  # Burn before I/O; no retry/refund on uncertainty.
        try:
            row={"action":_SOURCE_ACTION,"schema_version":1,"identity":journal._identity(controller.identity),
                "run_binding":journal_mac.audit_log_run_binding(controller.config.out_dir),
                "event":event,"original_sdk_attempt":dict(identity),
                "scope_occurrence":self.scope.invocation_id,"admission_receipt":list(receipt),
                "accepted_digest":None if event=="accepted" else prior["digest"],
                "authority":False,"source_verified":False}
            # Original source/owner checks outside collector/runtime/store locks.
            self._current()
            io_deadline = checkpoint_io_deadline(self.runtime)
            with controller.write_turn(io_deadline) as io_deadline:
                controller._current()
                journal._append_anchor(controller.config.out_dir,row,
                    io_deadline)
            self._current()
            if event=="accepted":
                with self._lock:
                    if self._accepted.get(identity["attempt_id"]) is not prior:
                        raise ValueError("resume_original_source_acceptance_replaced")
                    prior["digest"]=journal._digest(row)
                    prior["pending"]=False
        except BaseException:
            controller._poisoned=True  # Future admissions only, real usage retained.
            raise
