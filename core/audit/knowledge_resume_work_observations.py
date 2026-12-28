"""Data-only original work outcome observations; never source/native proof.

Complete signed consumption is joined to genuine current accounting and actual
original response observations. Known money alone never makes a result known.
All scans are streaming bounded startup work; none run per admitted batch.
"""

from dataclasses import dataclass

import hashlib

import os

from pathlib import Path

from . import knowledge_resume_journal as journal

from . import knowledge_resume_event_storage as storage

_ACTION="knowledge_resume_response"

def _responses(out_dir,identity,deadline):
    from core.audit import record
    from core.coverage import journal_mac
    from core.source import open_regular_beneath
    expected=journal._identity(identity);binding=journal_mac.audit_log_run_binding(out_dir)
    result,issuer_results={},{};total=count=0
    for path in record.audit_log_paths(out_dir):
        stream=open_regular_beneath(out_dir,path.name,"rb")
        if stream is None:raise ValueError("resume_response_trail_unavailable")
        with storage._owned_close(stream,lambda value:value.close()):
            before=os.fstat(stream.fileno());remaining=before.st_size;total+=remaining
            if total>512*1024*1024 or remaining>record._AUDIT_LOG_MAX_BYTES:
                raise ValueError("resume_response_trail_budget")
            while remaining:
                storage._deadline(deadline)
                raw=stream.readline(min(remaining,record._AUDIT_LOG_MAX_LINE_BYTES+1))
                if not raw or not raw.endswith(b"\n") or len(raw)>record._AUDIT_LOG_MAX_LINE_BYTES:
                    raise ValueError("resume_response_trail_partial")
                remaining-=len(raw)
                if not raw.strip():continue
                count+=1
                if count>journal.MAX_ROWS:raise ValueError("resume_response_row_budget")
                row=journal._json(raw,record._AUDIT_LOG_MAX_LINE_BYTES)
                if type(row) is not dict:raise ValueError("resume_response_row_shape")
                if row.get("action")!=_ACTION:continue
                if (set(row)!={"action","schema_version","identity","run_binding","work_id","units",
                    "through_sequence","producer_attempt_id","issuers","authority","source_verified",journal_mac.TOKEN_KEY}
                    or type(row["schema_version"]) is not int or row["schema_version"]!=1
                    or row["run_binding"]!=binding or row["authority"] is not False or row["source_verified"] is not False
                    or not journal_mac.verify_audit_log_row(row,row[journal_mac.TOKEN_KEY],binding)):
                    raise ValueError("resume_response_row_unverified")
                if row["identity"]!=expected:continue
                if (not journal.bounded._text(row["work_id"],512)
                    or not journal.bounded._text(row["producer_attempt_id"],128)
                    or type(row["through_sequence"]) is not int or row["through_sequence"]<1
                    or type(row["units"]) is not list or not 1<=len(row["units"])<=256):
                    raise ValueError("resume_response_row_identity")
                keys=[journal._unit(key) for key in row["units"]]
                if len(set(keys))!=len(keys):raise ValueError("resume_response_row_duplicate")
                for key in keys:
                    pair=(row["work_id"],key)
                    if pair not in result and len(result)>=262144:
                        raise ValueError("resume_response_index_budget")
                    result[pair]=max(result.get(pair,0),row["through_sequence"])
                issuers=row["issuers"]
                if type(issuers) is not list or len(issuers)>32:
                    raise ValueError("resume_response_issuer_budget")
                unique=set()
                for value in issuers:
                    if (type(value) is not dict or set(value)!={"intent_id","request_id","pass_id","registration_occurrence","dispatch_occurrence","unit"}
                        or not journal.bounded._hex(value["intent_id"])
                        or not journal.bounded._text(value["request_id"],128)
                        or not journal.bounded._text(value["pass_id"],128)
                        or type(value["registration_occurrence"]) is not list or len(value["registration_occurrence"])!=2
                        or type(value["registration_occurrence"][0]) is not str or len(value["registration_occurrence"][0])!=32
                        or type(value["registration_occurrence"][1]) is not int or value["registration_occurrence"][1]<1
                        or type(value["dispatch_occurrence"]) is not str or len(value["dispatch_occurrence"])!=32):
                        raise ValueError("resume_response_issuer_shape")
                    key=journal._unit(value["unit"])
                    issuer=(row["work_id"],value["intent_id"],value["request_id"],value["pass_id"],
                            tuple(value["registration_occurrence"]),value["dispatch_occurrence"],key)
                    if key not in keys or issuer in unique:
                        raise ValueError("resume_response_issuer_membership")
                    unique.add(issuer)
                    if issuer not in issuer_results and len(issuer_results)>=262144:
                        raise ValueError("resume_response_issuer_index_budget")
                    issuer_results[issuer]=max(issuer_results.get(issuer,0),row["through_sequence"])
            after=os.fstat(stream.fileno())
        named=open_regular_beneath(out_dir,path.name,"rb")
        if named is None:raise ValueError("resume_response_named_trail_missing")
        with storage._owned_close(named,lambda value:value.close()):
            if storage._version(before)!=storage._version(after) or storage._version(os.fstat(named.fileno()))!=storage._version(after):
                raise ValueError("resume_response_trail_changed")
    return result,issuer_results

@dataclass(frozen=True)
class WorkRecovery:
    blocked: frozenset
    known_issuers: frozenset
    unresolved_issuers: frozenset

def unresolved_original_work(config,identity,*,deadline_monotonic):
    """Return only refusal data: genuine consumption without a known result.

    There is no boolean-authority callback, zero-cost inference, old attempt
    reconstruction or new dispatch permission. Complete known results merely
    remove this one uncertainty barrier; all current normal owner/source/cost
    admission remains mandatory.
    """
    from .attempt_reservations import AttemptReservations
    from core.coverage import journal_mac
    from core.source import open_regular_beneath
    out=Path(config.out_dir);store=config.llm_budget_client._attempt_reservation_store
    if (type(store) is not AttemptReservations or store.gap or store.identity!=journal._identity(identity)
            or store.out_dir!=out.resolve()):
        raise ValueError("resume_genuine_current_accounting_unavailable")
    # On a resume that owns the run, every earlier call has ended and is counted,
    # by its cost or its full reservation. An interrupted unit may then be reviewed
    # again: its call count stays, and only a unit whose own count is unknown blocks.
    accounted=store.every_earlier_call_accounted()
    with store._lock:
        accounting_sequence=store._sequence
        known={}
        if len(store._rows)>journal.MAX_ROWS:raise ValueError("resume_accounting_row_budget")
        for row in store._rows.values():
            work=row["work_id"]
            settled=(row["billing_state"]=="reported" and row.get("outcome_event")=="call")
            known[work]=known.get(work,True) and settled
    before_frontier=journal._latest_frontier(out,identity,deadline_monotonic)
    if before_frontier is None:return WorkRecovery(frozenset(),frozenset(),frozenset())
    responses,issuer_responses=_responses(out,identity,deadline_monotonic)
    from .knowledge_resume_auxiliary import completed_original_auxiliary_receipts
    auxiliary_complete=completed_original_auxiliary_receipts(out,identity,store,deadline_monotonic=deadline_monotonic)
    from .knowledge_resume_batch_attempts import completed_original_batch_receipts,matching_batch_consumption,is_batch_work,_unit_effect,apply_batch_attempt_data
    batch_recovery=completed_original_batch_receipts(out,identity,store,deadline_monotonic=deadline_monotonic)
    batch_seen=set();segment_configuration=None;unit_effects={}
    _,custody=journal._root_anchors(out,identity,deadline_monotonic)
    names=journal._names(out,identity["attempt_id"],custody)
    binding=journal_mac.audit_log_run_binding(out)
    sequence,digest,total=0,None,0;blocked=set();count_unknown=set();last_work={};heads={};unresolved={};unit_calls={}
    for number,name in sorted(names.items()):
        stream=open_regular_beneath(out,name,"rb");archived=stream is None;ref=custody.get(name)
        if archived:
            if ref is None:raise ValueError("resume_work_shard_missing")
            stream=journal._open_verified_archive(out,ref,identity,deadline_monotonic)
        with storage._owned_close(stream,lambda value:value.close()):
            before=os.fstat(stream.fileno());remaining=ref["source_bytes"] if archived else before.st_size
            total+=remaining
            if total>1024*1024*1024:raise ValueError("resume_work_history_byte_budget")
            while remaining:
                storage._deadline(deadline_monotonic)
                raw=stream.readline(min(remaining,storage.MAX_EVENT_BYTES+1))
                if not raw or not raw.endswith(b"\n") or len(raw)>storage.MAX_EVENT_BYTES:
                    raise ValueError("resume_work_history_partial")
                remaining-=len(raw);row=journal._json(raw,storage.MAX_EVENT_BYTES)
                if (row.get("identity")!=journal._identity(identity) or row.get("sequence")!=sequence+1
                    or row.get("parent_digest")!=digest or row.get("action")!="knowledge_resume_event"
                    or not journal_mac.verify_audit_log_row(row,row.get(journal_mac.TOKEN_KEY),binding)):
                    raise ValueError("resume_work_history_unverified")
                sequence,digest=row["sequence"],hashlib.sha256(raw).hexdigest()
                if sequence>journal.MAX_ROWS:raise ValueError("resume_work_history_row_budget")
                if row["kind"]=="segment_started":
                    segment_configuration=row["body"]["configuration"]
                if row["kind"]=="intent_registered":
                    for request in row["body"]["requests"]:
                        intent=request["intent_id"]
                        if (intent,request["request_id"],request["pass_id"],tuple(request["registration_occurrence"])) not in heads and len(heads)>=196608:
                            blocked.add((request["file"],request["function"],request["line_start"]))
                            continue
                        issuer=(intent,request["request_id"],request["pass_id"],tuple(request["registration_occurrence"]))
                        heads[issuer]=(request["file"],request["function"],request["line_start"])
                elif row["kind"] in {"intent_unavailable","intent_answered","intent_delivered","intent_dispatch_intent"}:
                    body=row["body"]
                    if body["outcome_unknown"] or body["billing_unknown"]:
                        original=(body["intent_id"],body["request_id"],body["pass_id"],tuple(body["registration_occurrence"]))
                        unit=heads.get(original)
                        if unit is None:
                            raise ValueError("resume_unresolved_original_issuer_coverage_unknown")
                        issuer=(*original,body["dispatch_occurrence"],body["work_id"])
                        if issuer not in unresolved and len(unresolved)>=262144:
                            blocked.add(unit)
                        else:
                            unresolved[issuer]=unit
                if row["kind"]=="consumption_reserved":
                    work=row["body"]["work_id"]
                    matching_batch_consumption(batch_recovery,row,sequence,digest,
                                               segment_configuration,unit_effects)
                    for effect in row["body"]["units"]:
                        key=_unit_effect(effect)
                        previous=unit_effects.get(key)
                        if previous is not None and (
                                effect["calls"]<previous["calls"] or effect["rounds"]<previous["rounds"]
                                or previous["unknown"] and not effect["unknown"]):
                            raise ValueError("resume_unit_effect_history_decreased")
                        previous_calls=unit_calls.get(key,0)
                        unit_calls[key]=max(previous_calls,effect["calls"])
                        unit_effects[key]={**effect,"unit":list(key)}
                        if effect["unknown"]:
                            blocked.add(key)  # Sticky original floor, before any completed-batch shortcut.
                            count_unknown.add(key)
                        # A metadata-only ROUND need not carry work. However an
                        # actual auxiliary call may still have legacy work=None;
                        # known money cannot join its outcome to an occurrence.
                        # Keep that unit unresolved rather than treating absent
                        # provenance as proof that no wire could have occurred.
                        # One original batch accepted attempt maps ALL members
                        # to one receipt. Unknown member/result/billing cannot be
                        # cleared by an ordinary work-level response from elsewhere.
                        batch_pair=(key,row["namespace"],sequence,digest)
                        if batch_pair in batch_recovery.covered:
                            if batch_recovery.configurations[tuple(batch_pair[1:])]!=segment_configuration:
                                raise ValueError("resume_batch_receipt_configuration_mismatch")
                            apply_batch_attempt_data(batch_recovery,batch_pair,blocked,batch_seen,
                                                     work_known=known.get(work,False))
                            continue
                        if is_batch_work(work):
                            # A lost/failed accepted metadata append does NOT
                            # turn a real multi-member debit into known outcome.
                            # Prefix classifies refusal only; never grants owner.
                            blocked.add(key)
                            continue
                        if work is None and effect["calls"]>previous_calls:
                            # Exact original SDK accepted attempt + returned
                            # response + actual known billing may reconcile this
                            # one original receipt, never latest unit/work.
                            original_receipt=(key,row["namespace"],sequence,digest)
                            if original_receipt not in auxiliary_complete:
                                blocked.add(key)
                        if work is not None:
                            pair=(work,key)
                            if pair not in last_work and len(last_work)>=262144:
                                blocked.add(key)  # Explicit bounded refusal, never missing==known.
                            else:
                                last_work[pair]=sequence
                            if not known.get(work,False) or responses.get(pair,0)<sequence:
                                blocked.add(key)
            after=os.fstat(stream.fileno())
        named=open_regular_beneath(out,ref["archive_name"] if archived else name,"rb")
        if named is None:raise ValueError("resume_work_named_shard_missing")
        with storage._owned_close(named,lambda value:value.close()):
            if storage._version(before)!=storage._version(after) or storage._version(os.fstat(named.fileno()))!=storage._version(after):
                raise ValueError("resume_work_shard_changed")
    if batch_seen!=batch_recovery.covered:
        raise ValueError("resume_batch_receipt_not_in_complete_wal")
    latest=journal._latest_frontier(out,identity,deadline_monotonic)
    with store._lock:
        if (latest is None or latest["tip"]!=[sequence,digest] or latest["tip"]!=before_frontier["tip"]
                or store._sequence!=accounting_sequence):
            raise ValueError("resume_work_frontier_or_accounting_changed")
    known_issuers=set()
    for (work,intent,request_id,pass_id,registration,occurrence,key),through in issuer_responses.items():
        if (through<=sequence and (work,key) in last_work and through>=last_work[(work,key)]
                and known.get(work,False)):
            known_issuers.add((intent,request_id,pass_id,registration,occurrence,work))
    remaining=set(unresolved)-known_issuers
    blocked.update(unresolved[issuer] for issuer in remaining)
    if accounted:
        blocked=count_unknown
    return WorkRecovery(frozenset(blocked),frozenset(known_issuers),frozenset(remaining))


def _append_response(runtime,work_id,units,producer_attempt_id,*,through_sequence,request_issuers=(),deadline_monotonic):
    """Internal original producer seam only; saved JSON cannot invoke this path."""
    from .knowledge_resume_runtime_hooks import original_controller
    from .knowledge_checkpoint import _text
    from core.coverage import journal_mac
    controller=original_controller(runtime)
    if controller is None:
        return
    if not _text(work_id,512) or not _text(producer_attempt_id,128) or type(units) is not tuple or not 1<=len(units)<=256:
        raise ValueError("resume_actual_response_identity_unavailable")
    keys=tuple(journal._unit(key) for key in units)
    if len(set(keys))!=len(keys):
        raise ValueError("resume_actual_response_duplicate_unit")
    if type(request_issuers) is not tuple or len(request_issuers)>32:
        raise ValueError("resume_actual_response_issuer_budget")
    issuers=[]
    for value in request_issuers:
        if (type(value) is not dict or set(value)!={"intent_id","request_id","pass_id","registration_occurrence","dispatch_occurrence","unit"}
            or not journal.bounded._hex(value["intent_id"])
            or not _text(value["request_id"],128) or not _text(value["pass_id"],128)
            or journal._unit(value["unit"]) not in keys
            or type(value["registration_occurrence"]) is not list or len(value["registration_occurrence"])!=2
            or type(value["registration_occurrence"][0]) is not str or len(value["registration_occurrence"][0])!=32
            or type(value["registration_occurrence"][1]) is not int or value["registration_occurrence"][1]<1
            or type(value["dispatch_occurrence"]) is not str or len(value["dispatch_occurrence"])!=32):
            raise ValueError("resume_actual_response_issuer_identity")
        issuers.append(value)
    if len({(r["intent_id"],r["request_id"],r["pass_id"],tuple(r["registration_occurrence"]),r["dispatch_occurrence"]) for r in issuers})!=len(issuers):
        raise ValueError("resume_actual_response_duplicate_issuer")
    with controller.write_turn(deadline_monotonic) as deadline_monotonic:
        controller._current()
        if type(through_sequence) is not int or not 1<=through_sequence<=controller.cursor.sequence:
            raise ValueError("resume_actual_response_admission_cursor_missing")
        row={"action":_ACTION,"schema_version":1,"identity":journal._identity(controller.identity),
            "run_binding":journal_mac.audit_log_run_binding(Path(controller.config.out_dir)),
            "work_id":work_id,"units":[list(key) for key in keys],"through_sequence":through_sequence,
            "producer_attempt_id":producer_attempt_id,"issuers":issuers,"authority":False,"source_verified":False}
        try:
            journal._append_anchor(Path(controller.config.out_dir),row,deadline_monotonic)
            controller._current()
        except BaseException:
            controller._poisoned=True  # Future metadata only, never revoke admitted A.
            raise

def record_genuine_study_response(runtime,answer,work,job,binding,*,deadline_monotonic):
    from core.concepts.subject_study import SubjectExplanation
    from .knowledge_resume_normal import original_answer_dispatch,_original_registration
    if original_answer_dispatch(runtime,answer) is not binding or binding["job"] is not job:
        return False
    if type(answer) is not SubjectExplanation or answer.status not in {"answered","partial"}:
        return False
    with runtime._lock:
        request=runtime._requests.get(answer.request_id)
        if (request is None or not any(r is request for r in job["requests"])
            or not any(saved is answer for saved in runtime._source_answers.get(answer.request_id,()))
            or runtime._study_jobs is not None and (job["lease"] is None or not runtime._study_jobs.permits_answer(
                answer.request_id,tuple(material.binding_id for material in answer.inputs),token=job["lease"]))):
            return False
        key=runtime._key(request.origin)
    issuer={"intent_id":job["intents"][request.request_id],"request_id":request.request_id,
        "pass_id":request.origin.pass_id,"registration_occurrence":_original_registration(runtime,request),
        "dispatch_occurrence":binding["occurrence"],"unit":list(key)}
    _append_response(runtime,work,(key,),request.origin.pass_id,through_sequence=binding["sequence"],request_issuers=(issuer,),deadline_monotonic=deadline_monotonic)
    return True
