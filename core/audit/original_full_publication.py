"""Original Full publication producer; source proposal, no native truth grant.

Only the exact native-return union selects this route. A journal entry, copied
outcome, MAC, publication flag or acknowledged field match is not a capability.
"""
from dataclasses import dataclass
from threading import RLock
from weakref import WeakKeyDictionary
from pathlib import Path
from contextvars import ContextVar
from functools import wraps

_COLLECTOR_CALL=ContextVar("original_full_canonical_collector_call",default=None)

def original_full_collector_invocation(original):
    import sys
    module=sys.modules.get("core.audit.collector")
    if module is None or vars(module).get("append_journal_for_outcome") is not original:
        raise ValueError("original_full_collector_factory_not_original_module_binding")
    # Applied only to the unchanged actual canonical collector implementation.
    # The caller cannot create this occurrence by supplying a DTO/receipt.
    @wraps(original)
    def invoke(*args,**kwargs):
        from .original_glance_members import _original_full_publication_candidate
        outcome=kwargs.get("outcome")
        selected=_original_full_publication_candidate(outcome)
        if selected is None:
            return original(*args,**kwargs)
        original_input=selected[1][1]
        gap=kwargs.get("gap")
        if (Path(kwargs.get("target_path")).resolve()!=original_input.source.root
                or Path(kwargs.get("out_dir")).resolve()!=original_input.owner.out_dir
                or type(gap) is not dict
                or (gap.get("file"),gap.get("name"),gap.get("line_start",0))!=original_input.owner.occurrence
                or kwargs.get("run_id")!=original_input.owner.out_dir.name):
            raise ValueError("original_full_canonical_publication_namespace_mismatch")
        state=(object(),selected[0],selected[1],outcome,kwargs.get("out_dir"))
        token=_COLLECTOR_CALL.set(state)
        try:
            return original(*args,**kwargs)
        finally:
            _COLLECTOR_CALL.reset(token)
    return invoke

_LOCK=RLock()
_PUBLICATIONS=WeakKeyDictionary()  # type: WeakKeyDictionary
_INFLIGHT=WeakKeyDictionary()  # type: WeakKeyDictionary

@dataclass(frozen=True,eq=False)
class _OriginalPublication:
    runtime: object
    owner: object
    original_input: object
    outcome: object
    union: object
    entry: object
    material: object
    entry_values: str


def _material_current(outcome,original):
    from .original_glance_members import _normalized_outcome_material_current
    return _normalized_outcome_material_current(outcome,original)


def _measure(runtime,record):
    from .primary_review_input import original_published_input_identity_current
    from .refutation_source import capture_source_identity
    receipt=record[1]
    # IO is deliberately outside all Runtime/owner/registry locks. Never refresh
    # the source baseline to the just-read bytes.
    if (Path(receipt.config.target_path).resolve()!=receipt.source.root
            or Path(receipt.config.out_dir).resolve()!=receipt.owner.out_dir
            or capture_source_identity(receipt.source.root,receipt.source.file)
                !=receipt.source.source_identity):
        return False
    if receipt.constructor_context is not None and not receipt.constructor_context.current(receipt.context,receipt.source.root):
        return False
    from .caller_review_context import validate_caller_context
    for answer in record[3].caller_inputs:
        if answer.material is not None:
            admitted,_=validate_caller_context(answer,runtime.target_root)
            if not admitted:return False
    return original_published_input_identity_current(receipt,receipt.context)


def _pure(runtime,record,material):
    from .original_glance_members import _original_full_union_identity_record
    from .primary_review_input import original_published_input_identity_current
    receipt=record[1]
    return (runtime._original_full_question_unions.get(receipt.origin.pass_id) is record
        and _original_full_union_identity_record(runtime,record[3]) is record
        and original_published_input_identity_current(receipt,receipt.context)
        and _material_current(record[2],material))


def append_original_full_publication(out_dir,entry,outcome):
    """Return False for an unowned legacy outcome; otherwise perform real IO.

    The canonical collector invokes this after constructing its actual hardened
    entry. An unsuccessful protected route raises; it never falls back to an
    unprotected append and never creates a receipt on an uncertain write.
    """
    from .original_glance_members import _original_full_publication_candidate
    from .assessment_publication import _RUN_OWNER_LOCK
    from core.coverage.journal import _original_full_publication_write
    from core.coverage import journal_mac
    from core.json import dumps_canonical
    selected=_original_full_publication_candidate(outcome)
    if selected is None:
        return False
    runtime,record=selected
    occurrence_state=_COLLECTOR_CALL.get()
    if (occurrence_state is None or occurrence_state[1] is not runtime
            or occurrence_state[2] is not record or occurrence_state[3] is not outcome
            or occurrence_state[4] is not out_dir):
        raise ValueError("original_full_publication_not_canonical_collector_occurrence")
    original=record[1]
    if Path(out_dir).resolve()!=original.owner.out_dir or not _measure(runtime,record):
        raise ValueError("original_full_publication_source_changed")
    material=record[3]._producer_material  # Original producer witness, never a fresh baseline.
    if not _material_current(outcome,material):
        raise ValueError("original_full_publication_original_material_changed")
    native=record[3]._native_return.metadata
    # Preserve the canonical collector's existing zero/empty -> None encoding.
    # This check alone grants nothing; original occurrence/writer/identity CAS
    # remain mandatory and the exact native provider stays in the private join.
    expected_cost=native[0] if native[0]!=0.0 else None
    expected_model=native[1] if native[1] else None
    if ((entry.cost_usd is not None if expected_cost is None else
            type(entry.cost_usd) is not float or entry.cost_usd!=expected_cost)
            or (entry.model is not None if expected_model is None else
                type(entry.model) is not str or entry.model!=expected_model)):
        raise ValueError("original_full_canonical_entry_native_metadata_mismatch")
    occurrence=object()
    with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock,_LOCK:
        if (not _pure(runtime,record,material) or record[3] in _INFLIGHT
                or record[3] in _PUBLICATIONS):
            raise ValueError("original_full_publication_not_current_or_repeated")
        _INFLIGHT[record[3]]=occurrence
    # Keep reservation after every failure, including an acknowledged durable
    # write followed by IO/cancel/currentness failure: no retry or fake no-write.
    _original_full_publication_write(out_dir,entry)
    row=entry.to_dict()
    token=row.pop("integrity",None)
    if type(token) is not str or not journal_mac.verify_row(row,token):
        raise ValueError("original_full_publication_requires_actual_signed_entry")
    serialized=dumps_canonical(entry.to_dict())
    if not _measure(runtime,record):
        raise ValueError("original_full_publication_source_changed_after_append")
    with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock,_LOCK:
        if (_COLLECTOR_CALL.get() is not occurrence_state
                or _INFLIGHT.get(record[3]) is not occurrence
                or not _pure(runtime,record,material)
                or dumps_canonical(entry.to_dict())!=serialized):
            raise ValueError("original_full_publication_lost_currentness")
        receipt=_OriginalPublication(runtime,original.owner,original,outcome,
            record[3],entry,material,serialized)
        _PUBLICATIONS[record[3]]=receipt
        runtime._assessment_owners.primary_publications[original.owner.occurrence]=receipt
    _schedule_original_full_questions(runtime,receipt)
    return True


def original_full_publication_current(runtime,request):
    """Outside-lock physical measurement plus final pure private receipt CAS."""
    from .original_glance_members import _original_full_union_record
    from .assessment_publication import _RUN_OWNER_LOCK
    with runtime._lock,_LOCK:
        record=_original_full_union_record(runtime,request)
        publication=None if record is None else _PUBLICATIONS.get(record[3])
    if publication is None or not _measure(runtime,record):
        return None
    with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock,_LOCK:
        if (_PUBLICATIONS.get(record[3]) is not publication
                or runtime._assessment_owners.primary_publications.get(publication.owner.occurrence) is not publication
                or not _pure(runtime,record,publication.material)):
            return None
        return publication


def original_full_publication_identity_current(runtime,publication,request):
    """Pure exact private registry reader; absence/fields never grant."""
    from .original_glance_members import _original_full_union_record
    with runtime._lock,_LOCK:
        record=_original_full_union_record(runtime,request)
        return (record is not None and type(publication) is _OriginalPublication
            and publication.runtime is runtime and publication.union is record[3]
            and _PUBLICATIONS.get(record[3]) is publication
            and runtime._assessment_owners.primary_publications.get(publication.owner.occurrence) is publication
            and _pure(runtime,record,publication.material))


def _schedule_original_full_questions(runtime,publication):
    """Canonical publication emits original retained requests once, no ACK DTO."""
    from .knowledge_runtime import _schedule_original_full_publication
    with runtime._lock,_LOCK:
        if (type(publication) is not _OriginalPublication or publication.runtime is not runtime
                or _PUBLICATIONS.get(publication.union) is not publication):
            raise ValueError("original_full_schedule_not_issued")
    return _schedule_original_full_publication(runtime,publication)


def _original_union_publication_state(union):
    # Descriptive only: consumers must validate the actual private receipt.
    with _LOCK:
        return ("ORIGINAL_CANONICAL_PUBLICATION_RECORDED" if union in _PUBLICATIONS
                else "PENDING_ORIGINAL_PRIVATE_PUBLICATION")


@dataclass(frozen=True,eq=False)
class _FullAnswerContinuation:
    runtime: object
    reservation: object
    context: dict
    publication: object
    member: object
    material: tuple
    claimed: object

_CONTINUATIONS=WeakKeyDictionary()  # type: WeakKeyDictionary


def record_original_full_continuation_context(runtime,ctx,reservation):
    """Called by genuine enrich_context after binding its actual answer packet."""
    from .original_glance_members import _OriginalMember
    from .primary_review_input import _material as input_material
    from threading import Event
    with runtime._lock:
        key=runtime._key(reservation.origin)
        current_owner=runtime._assessment_owners.current.get(key)
        records=tuple(record for record in runtime._original_full_question_unions.values()
            if record[1].owner is current_owner and runtime._key(record[3].origin)==key)
        if not records:
            return
        if len(records)!=1:
            raise ValueError("original_full_continuation_parent_ambiguous")
        record=records[0]
        cycle=runtime._cycles.get(key)
        requests=tuple(value for value in record[3].requests
            if runtime._requests.get(value.request_id) is value
                and cycle is not None and cycle.requests.get(value.request_id) is value)
    if not requests:
        return
    publication=original_full_publication_current(runtime,requests[0])
    if (publication is None or publication.union is not record[3]
            or not runtime._owned_reservation(reservation) or not runtime.can_publish(reservation)):
        raise ValueError("original_full_continuation_parent_changed")
    material=input_material(ctx)
    if material is None:
        raise ValueError("original_full_continuation_material_unavailable")
    member=_OriginalMember(runtime._key(reservation.origin),ctx,reservation.origin,
        publication.owner,publication.original_input,None)
    ticket=_FullAnswerContinuation(runtime,reservation,ctx,publication,member,material,Event())
    with runtime._lock,_LOCK:
        if (not runtime._owned_reservation(reservation)
                or not original_full_publication_identity_current(runtime,publication,requests[0])
                or input_material(ctx)!=material or reservation in _CONTINUATIONS):
            raise ValueError("original_full_continuation_not_original_or_repeated")
        _CONTINUATIONS[reservation]=ticket


def original_full_continuation_ticket(runtime,ctx,config):
    """Physical preparation then pure one-use selection of the genuine packet."""
    from .primary_review_input import _material as input_material
    from .refutation_source import capture_source_identity
    with runtime._lock,_LOCK:
        tickets=tuple(value for value in _CONTINUATIONS.values()
            if value.runtime is runtime and value.context is ctx)
    if not tickets:
        return None
    if len(tickets)!=1:
        raise ValueError("original_full_continuation_context_ambiguous")
    ticket=tickets[0]
    original=ticket.publication.original_input
    if (config is not original.config or not _measure(runtime,(
            None,original,ticket.publication.outcome,ticket.publication.union))
            or not runtime.can_publish(ticket.reservation)
            or capture_source_identity(runtime.target_root,ticket.member.origin.file)
                !=ticket.member.origin.source_identity):
        raise ValueError("original_full_continuation_source_changed")
    from .assessment_publication import _RUN_OWNER_LOCK
    with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock,_LOCK:
        issued=runtime._resume_original_issued_unit(ticket.member.key)
        if (_CONTINUATIONS.get(ticket.reservation) is not ticket or ticket.claimed.is_set()
                or runtime._active_units.get(ticket.member.key) is not ticket.reservation
                or issued is None or issued.lease.key!=ticket.member.key
                or runtime._assessment_owners.current.get(ticket.member.key) is not ticket.member.owner
                or input_material(ctx)!=ticket.material
                or not runtime._owned_reservation(ticket.reservation)):
            raise ValueError("original_full_continuation_lifetime_changed")
        ticket.claimed.set()
    return ticket


def retire_original_full_publications(runtime):
    """Independent original close action; no counters, fees or history erased."""
    with _LOCK:
        for union,publication in tuple(_PUBLICATIONS.items()):
            if publication.runtime is runtime:
                _PUBLICATIONS.pop(union,None)
                _INFLIGHT.pop(union,None)
        for reservation,ticket in tuple(_CONTINUATIONS.items()):
            if ticket.runtime is runtime:
                _CONTINUATIONS.pop(reservation,None)


def _original_full_outcome_publication_current(runtime,outcome):
    """Exact original union/outcome phase reader, including zero questions."""
    from .original_glance_members import _original_full_publication_candidate
    from .assessment_publication import _RUN_OWNER_LOCK
    selected=_original_full_publication_candidate(outcome)
    if selected is None or selected[0] is not runtime:
        return None
    record=selected[1]
    with _LOCK:
        publication=_PUBLICATIONS.get(record[3])
    if publication is None or not _measure(runtime,record):
        return None
    with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock,_LOCK:
        return (publication if _PUBLICATIONS.get(record[3]) is publication
            and runtime._assessment_owners.primary_publications.get(publication.owner.occurrence) is publication
            and _pure(runtime,record,publication.material) else None)
