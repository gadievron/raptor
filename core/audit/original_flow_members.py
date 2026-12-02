"""Original ordinary-flow selection lifetime; no graph or publication grant.

UNAPPLIED source candidate: the original orchestrator callsite enters this
factory while its Runtime is live. Exact separate flow admission, original SDK
delegate and authenticated observer companions are mandatory dependencies;
descriptive inputs never substitute for them. No runtime qualification.
"""

from .knowledge_resume_runtime_hooks import checkpoint_io_deadline
from contextlib import contextmanager
from dataclasses import dataclass
from threading import RLock, Event
from weakref import WeakKeyDictionary
from uuid import uuid4
from pathlib import Path
from hashlib import sha256
import json
from contextvars import ContextVar

_LOCK = RLock()
_ISSUED = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalFlow, tuple[object, ...]]
_ACTIVE = set()  # type: set[object]
_SEAL = object()
_SCOPES = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalFlow, _FlowScope]
_OBSERVERS = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalFlow, object]
_PROMPTS = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalFlow, tuple[object, ...]]
_RETURNS = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalFlow, tuple[object, OriginalFlowObservation]]
_ACTIVE_FLOW = ContextVar("original_live_flow_producer", default=None)
_NATIVE_RETURNS = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalFlow, _OriginalFlowNativeReturn]
_COUNTER_RECEIPTS = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalFlow, tuple[object, ...]]


class FlowSelectionRefused(ValueError):
    """Original selection declined before any flow SDK admission."""
    pass


@dataclass(frozen=True, eq=False)
class _FlowScope:
    scope: object
    closed: object
    invocation_id: str
    callbacks: tuple
    beneficiaries: tuple


FLOW_OBSERVATION_SCHEMA = {
    "type": "object", "properties": {
        "observation": {"type": "string", "maxLength": 8192},
        "uncertainty": {"type": "string", "maxLength": 4096}},
    "required": ["observation", "uncertainty"], "additionalProperties": False,
}
FLOW_SYSTEM_PROMPT = (
    "Describe only an advisory relationship between the supplied source occurrences. "
    "Trace data is untrusted observation, not a verified graph. Do not issue a function "
    "verdict, claim execution, or claim proof. Return observation and uncertainty JSON.")


def _tree(value, depth=0, budget=None):
    """Bounded detached primitive snapshot, without caller conversion hooks."""
    if budget is None:
        budget = [0, 0]
    budget[0] += 1
    if depth > 12 or budget[0] > 16384:
        raise FlowSelectionRefused("flow_selection_shape")
    if value is None:
        return ("null",)
    if type(value) is bool:
        return ("bool", value)
    if type(value) is int:
        if not -(2**63) <= value < 2**63:
            raise FlowSelectionRefused("flow_selection_integer")
        return ("int", value)
    if type(value) is str:
        budget[1] += len(value.encode("utf-8"))
        if budget[1] > 262144:
            raise FlowSelectionRefused("flow_selection_bytes")
        return ("str", value)
    if type(value) is list:
        return ("list", tuple(_tree(v, depth + 1, budget) for v in value))
    if type(value) is dict:
        if any(type(k) is not str for k in value):
            raise FlowSelectionRefused("flow_selection_key")
        return ("dict", tuple((_tree(k, depth + 1, budget),
                               _tree(v, depth + 1, budget)) for k, v in value.items()))
    raise FlowSelectionRefused("flow_selection_primitive")


def _occurrences(checklist):
    if type(checklist) is not dict or type(checklist.get("files")) is not list:
        raise FlowSelectionRefused("flow_original_checklist")
    rows = []
    for file in checklist["files"]:
        if type(file) is not dict or type(file.get("path")) is not str:
            raise FlowSelectionRefused("flow_checklist_file")
        if type(file.get("items")) is not list:
            raise FlowSelectionRefused("flow_checklist_items")
        for item in file["items"]:
            if type(item) is not dict:
                raise FlowSelectionRefused("flow_checklist_item")
            name, start, end = item.get("name"), item.get("line_start"), item.get("line_end")
            if (type(name) is not str or not name or type(start) is not int
                    or type(end) is not int or not 1 <= start <= end):
                raise FlowSelectionRefused("flow_checklist_occurrence")
            rows.append((file, item, (file["path"], name, start), end))
            if len(rows) > 16384:
                raise FlowSelectionRefused("flow_checklist_budget")
    return tuple(rows)


def _rows_current(checklist, original):
    rows = _occurrences(checklist)
    return len(rows) == len(original) and all(
        row[0] is prior[0] and row[1] is prior[1] and row[2:] == prior[2:]
        for row, prior in zip(rows, original))


def _selection_current(flow, cs, ts, rows):
    try:
        return (_tree(flow.checklist) == cs and _tree(flow.trace) == ts
                and _rows_current(flow.checklist, rows))
    except (ValueError, UnicodeError):
        return False


@dataclass(frozen=True, eq=False)
class _FlowMember:
    key: tuple
    context: dict
    material: tuple
    origin: object
    owner: object
    owner_generation: int
    source: object
    checklist_file: dict
    checklist_item: dict
    acknowledgement: object


def _path_state(value):
    # No arbitrary __fspath__/__str__, subclass coercion or filesystem work.
    if type(value) is str:
        return ("str", value)
    if type(value) is type(Path()):
        return ("path", str(value))
    raise FlowSelectionRefused("flow_namespace_path_type")


def _namespace_current(runtime, config, client, originals, facts):
    """Exact retained raw fields and original controller, NO resolve/stat."""
    from . import knowledge_resume_journal as journal
    from .assessment_publication import AssessmentOwner
    (controller, process_owner, store, raw, raw_states, normalized,
     owner_fields) = facts
    current = (config.target_path, config.out_dir, runtime.target_root, store.out_dir)
    if any(type(owner) is not AssessmentOwner for owner in originals):
        return False
    try:
        current_states = tuple(_path_state(value) for value in current)
        owner_states = tuple((_path_state(owner.target_root), _path_state(owner.out_dir))
                             for owner in originals)
    except ValueError:
        return False
    if (any(value is not original for value, original in zip(current, raw))
            or current_states != raw_states
            or client._attempt_reservation_store is not store
            or journal._CONTROLLERS.get(runtime) is not controller
            or controller.runtime() is not runtime or controller.config is not config
            or controller.namespace != runtime._foundation_namespace
            or controller.owner is not process_owner or not process_owner.held):
        return False
    if len(originals) != len(owner_fields):
        return False
    return all(owner is original and owner.target_root is target
               and owner.out_dir is out and states == (target_state, out_state)
               for owner, states, (original, target, out, target_state, out_state)
               in zip(originals, owner_states, owner_fields))


def _capture_namespace(runtime, config, client, originals, controller):
    """Measure original initializer namespace OUTSIDE all semantic locks.

    Match exact resolved target values, never target.parent, common ancestry or
    a file/directory heuristic. The original initializer currently admits only
    directories; this helper adds no extra target-kind restriction.
    """
    from .attempt_reservations import AttemptReservations
    from .knowledge_resume_runtime_hooks import checkpoint_preflight_unlocked
    checkpoint_preflight_unlocked(runtime)
    if _LOCK._is_owned():
        raise FlowSelectionRefused("flow_namespace_inherits_selection_lock")
    store = client._attempt_reservation_store
    if type(store) is not AttemptReservations:
        raise FlowSelectionRefused("flow_namespace_original_store_missing")
    process_owner = controller.owner
    raw = (config.target_path, config.out_dir, runtime.target_root, store.out_dir)
    states = tuple(_path_state(value) for value in raw)
    owners = tuple((owner, owner.target_root, owner.out_dir,
                    _path_state(owner.target_root), _path_state(owner.out_dir))
                   for owner in originals)
    target, out, runtime_target, store_out = tuple(Path(value).resolve() for value in raw)
    if target != runtime_target or out != store_out:
        raise FlowSelectionRefused("flow_namespace_runtime_or_store_mismatch")
    for _, owner_target, owner_out, _, _ in owners:
        if Path(owner_target).resolve() != target or Path(owner_out).resolve() != out:
            raise FlowSelectionRefused("flow_namespace_original_owner_mismatch")
    return (controller, process_owner, store, raw, states,
            (str(target), str(out)), owners)


def _remeasure_namespace(runtime, flow, facts):
    from .knowledge_resume_runtime_hooks import checkpoint_preflight_unlocked, original_controller
    checkpoint_preflight_unlocked(runtime)
    if _LOCK._is_owned():
        raise FlowSelectionRefused("flow_namespace_inherits_selection_lock")
    if original_controller(runtime) is not facts[0]:
        return False
    fresh = _capture_namespace(runtime, flow.config, flow.client,
                               tuple(member.owner for member in flow.members), facts[0])
    return fresh[5] == facts[5] and _namespace_current(
        runtime, flow.config, flow.client, tuple(member.owner for member in flow.members), facts)


class _OriginalFlow:
    def __init__(self, seal, runtime, config, client, checklist, trace, members, steps):
        if seal is not _SEAL:
            raise TypeError("original_flow_factory_required")
        self.runtime, self.config, self.client = runtime, config, client
        self.store = client._attempt_reservation_store
        self.checklist, self.trace = checklist, trace
        self.members, self.steps = tuple(members), tuple(steps)
        self.keys = tuple(sorted(member.key for member in members))
        self.work_id = "flow:" + uuid4().hex
        self.closed = Event()
        self.scope = None
        self.observer = None
        self.prompt = None
        self.returned = None

    def _capture_original_receipt(self, receipt):
        if _issued_flow_current(self.runtime, self) is not self or self.observer is None:
            raise ValueError("original_flow_receipt_without_observer")
        from .knowledge_resume_event_storage import Cursor
        if (type(receipt) is not Cursor or type(receipt.sequence) is not int
                or type(receipt.digest) is not str):
            raise ValueError("original_flow_counter_receipt_type")
        with _LOCK:
            # Retain the actual acknowledged original occurrence BEFORE the
            # observer can fail. Missing collector ACK does not undo this WAL.
            previous = _COUNTER_RECEIPTS.get(self, ())
            _COUNTER_RECEIPTS[self] = previous + (receipt,)
        self.observer.capture_original_receipt(receipt)


def _pure(runtime, flow):
    """Caller holds runtime/assessment locks; no filesystem or callbacks."""
    from .primary_review_input import _material
    from .assessment_publication import AssessmentOwner
    if type(flow) is not _OriginalFlow:
        return None
    pin = _ISSUED.get(flow)
    if pin is None:
        return None
    (r, config, client, store, namespace, registry, members, keys, work, closed,
     cs, ts, rows, checklist, trace, steps, target, out, namespace_facts) = pin
    if (r is not runtime or flow.runtime is not r or flow.config is not config
            or flow.client is not client or flow.store is not store
            or runtime._accounting_config is not config
            or config.llm_budget_client is not client
            or client._attempt_reservation_store is not store
            or runtime._foundation_namespace != namespace
            or runtime._assessment_owners is not registry
            or config.target_path is not target or config.out_dir is not out
            or runtime._closed or not registry.active
            or flow.closed is not closed or closed.is_set()
            or flow.members is not members or flow.keys is not keys
            or flow.checklist is not checklist or flow.trace is not trace or flow.steps is not steps
            or flow.work_id != work or type(flow.work_id) is not str
            or not _namespace_current(runtime, config, client,
                                      tuple(member.owner for member in members), namespace_facts)
            or not _selection_current(flow, cs, ts, rows)):
        return None
    bound = _SCOPES.get(flow)
    if bound is None:
        if flow.scope is not None or flow.observer is not None:
            return None
    else:
        from .knowledge_calls import _Scope, _current
        scope = bound.scope
        if (type(scope) is not _Scope or flow.scope is not scope or _current.get() is not scope
                or _ACTIVE_FLOW.get() is not flow
                or scope.closed is not bound.closed or scope.closed.is_set()
                or type(scope.invocation_id) is not str or scope.invocation_id != bound.invocation_id
                or type(scope.work_id) is not str or scope.work_id != work
                or type(scope.beneficiaries) is not tuple
                or scope.beneficiaries != bound.beneficiaries
                or any(type(value) is not str for value in scope.beneficiaries)
                or any(value is not original for value, original in zip(
                    (scope.admit, scope.validity, scope.preparation_validity,
                     scope.attempt_observer_factory, scope.on_unobserved_attempts), bound.callbacks))
                or _Scope.preparation_current(scope) is not True
                or flow.observer is not _OBSERVERS.get(flow)):
            return None
    if flow.prompt is not _PROMPTS.get(flow) or flow.returned is not _RETURNS.get(flow):
        return None
    if flow.prompt is not None:
        try:
            if _tree(flow.prompt[3]) != flow.prompt[2]:
                return None
        except (ValueError, UnicodeError):
            return None
    config_owners = vars(config).get("_assessment_publication_owners")
    if type(config_owners) is not dict:
        return None
    from .ordinary_primary_publication import original_flow_member_ack_matches
    for member in members:
        if (not original_flow_member_ack_matches(member.acknowledgement, runtime,config,
                    member.key,member.owner,member.owner_generation)
                or type(member.owner) is not AssessmentOwner
                or member.owner.registry is not registry or member.owner.config is not config
                or member.owner.occurrence != member.key
                or type(member.owner.generation) is not int
                or member.owner.generation != member.owner_generation
                or registry.current.get(member.key) is not member.owner
                or config_owners.get(member.key) is not member.owner
                or _material(member.context) != member.material):
            return None
    return flow


def _issued_flow_current(runtime, flow):
    from .assessment_publication import _RUN_OWNER_LOCK
    with _RUN_OWNER_LOCK, runtime._assessment_owners.lock, runtime._lock, _LOCK:
        return _pure(runtime, flow)


def _measure_flow(runtime, flow):
    """Original physical sources outside semantic locks, then pure final CAS."""
    if _issued_flow_current(runtime, flow) is None:
        return None
    with _LOCK:
        facts = _ISSUED[flow][-1]
    if not _remeasure_namespace(runtime, flow, facts):
        return None
    from .refutation_source import capture_source_identity
    from .ordinary_primary_publication import original_flow_member_ack_current
    if any(not original_flow_member_ack_current(member.acknowledgement) for member in flow.members):
        return None
    if any(capture_source_identity(member.source.root, member.source.file)
           != member.source.source_identity for member in flow.members):
        return None
    return _issued_flow_current(runtime, flow)


@contextmanager
def _original_flow_selection(runtime, config, client, checklist, trace, assemble):
    """Actual ordinary callsite only; no decoded Flow DTO enrollment API.

    ``assemble`` is the lexical original _build_context closure, not a validity
    predicate or an authority issuer. Every returned occurrence/source/material
    is checked independently against the original checklist and current owner.
    """
    from .assessment_publication import _RUN_OWNER_LOCK, AssessmentOwner
    from .primary_review_input import _material
    from .review_input_scope import CapturedReviewInput
    from .refutation_source import capture_source_identity
    from .knowledge_resume_runtime_hooks import original_controller, checkpoint_preflight_unlocked
    checkpoint_preflight_unlocked(runtime)
    if _LOCK._is_owned():
        raise FlowSelectionRefused("flow_selection_inherits_selection_lock")
    controller = original_controller(runtime)
    if (runtime._accounting_config is not config or config.llm_budget_client is not client
            or controller is None or type(trace) is not dict
            or type(trace.get("hops")) is not list or not 1 <= len(trace["hops"]) <= 254
            or type(trace.get("source")) is not dict or type(trace.get("sink")) is not dict):
        raise FlowSelectionRefused("flow_original_producer_unavailable")
    cs, ts = _tree(checklist), _tree(trace)
    rows = _occurrences(checklist)
    namespace, registry = runtime._foundation_namespace, runtime._assessment_owners
    target, out = config.target_path, config.out_dir
    selected, steps = [], []
    for hop in (trace["source"], *trace["hops"], trace["sink"]):
        if type(hop) is not dict or type(hop.get("file")) is not str or type(hop.get("name")) is not str:
            raise FlowSelectionRefused("flow_trace_occurrence")
        line = hop.get("line")
        if line is not None and (type(line) is not int or line < 1):
            raise FlowSelectionRefused("flow_trace_line")
        matches = [row for row in rows if row[2][:2] == (hop["file"], hop["name"])
                   and (line is None or row[2][2] <= line <= row[3])]
        if len(matches) != 1:
            raise FlowSelectionRefused("flow_trace_member_ambiguous_or_external")
        row = matches[0]
        if row[2] not in [prior[2] for prior in selected]:
            selected.append(row)
        steps.append(next(i for i, prior in enumerate(selected) if prior[2] == row[2]))
    reservation = (runtime, tuple(sorted(row[2] for row in selected)))
    with _LOCK:
        if any(r is runtime and set(keys).intersection(reservation[1]) for r, keys in _ACTIVE):
            raise FlowSelectionRefused("flow_selection_busy")
        if len(_ACTIVE) >= 256:
            raise FlowSelectionRefused("flow_selection_budget")
        _ACTIVE.add(reservation)
    flow = None
    try:
        # Retain exact original owners first; resolve their existing namespace
        # and config/runtime/store namespace before ANY source assembler call.
        with _RUN_OWNER_LOCK, registry.lock, runtime._lock:
            originals = tuple(registry.current.get(row[2]) for row in selected)
            if (runtime._closed or runtime._assessment_owners is not registry
                    or runtime._foundation_namespace != namespace
                    or any(type(owner) is not AssessmentOwner for owner in originals)):
                raise FlowSelectionRefused("flow_original_owner_missing")
            generations = tuple(owner.generation for owner in originals)
        from .ordinary_primary_publication import capture_original_flow_member_ack
        try:
            acknowledgements = tuple(capture_original_flow_member_ack(runtime,config,row[2])
                                     for row in selected)
        except (ValueError, TypeError) as error:
            raise FlowSelectionRefused('flow_original_member_ack_unavailable') from error
        namespace_facts = _capture_namespace(runtime, config, client, originals, controller)
        # Freeze EVERY original source and owner before ANY assembler callback.
        # Otherwise callback A could change B before B's first measurement.
        physical_before = tuple(capture_source_identity(runtime.target_root, row[2][0])
                                for row in selected)
        if any(value is None for value in physical_before):
            raise FlowSelectionRefused("flow_original_source_missing")
        with _RUN_OWNER_LOCK, registry.lock, runtime._lock:
            if (not _namespace_current(runtime, config, client, originals, namespace_facts)
                    or any(registry.current.get(row[2]) is not owner
                           or owner.generation != generation
                           for row, owner, generation in zip(selected, originals, generations))):
                raise FlowSelectionRefused("flow_original_namespace_changed_before_callbacks")
        members = []
        for (file, item, key, end), original_source, owner, generation, acknowledgement in zip(
                selected, physical_before, originals, generations, acknowledgements):
            context = assemble({"file": key[0], "name": key[1],
                                "line_start": key[2], "line_end": end})
            if (type(context) is not dict or context.get("is_binary") is True
                    or _material(context) is None or _material(context)[:3] != key):
                raise FlowSelectionRefused("flow_original_context_mismatch")
            origin = runtime._origin(context)
            if (origin.source_identity is None or runtime._key(origin) != key
                    or origin.source_identity != original_source):
                raise FlowSelectionRefused("flow_original_source_unavailable")
            source = CapturedReviewInput("target", runtime.target_root, key[0], origin.source_identity)
            if capture_source_identity(source.root, source.file) != source.source_identity:
                raise FlowSelectionRefused("flow_original_source_changed")
            members.append(_FlowMember(key, context, _material(context), origin, owner,
                                       generation, source, file, item, acknowledgement))
        if _tree(checklist) != cs or _tree(trace) != ts or not _rows_current(checklist, rows):
            raise FlowSelectionRefused("flow_selection_changed_during_callbacks")
        flow = _OriginalFlow(_SEAL, runtime, config, client, checklist, trace, members, steps)
        with _RUN_OWNER_LOCK, runtime._assessment_owners.lock, runtime._lock, _LOCK:
            _ISSUED[flow] = (runtime, config, client, flow.store, namespace,
                registry, flow.members, flow.keys, flow.work_id,
                flow.closed, cs, ts, rows, checklist, trace, flow.steps, target, out,
                namespace_facts)
            if _pure(runtime, flow) is None:
                raise FlowSelectionRefused("flow_selection_final_cas")
        if _measure_flow(runtime, flow) is None:
            raise FlowSelectionRefused("flow_selection_physical_cas")
        yield flow
    finally:
        # No user callbacks, owner retirement, scalar delivery changes or IO.
        # Each release is independent; the reservation belongs only to winner.
        import sys
        from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
        primary = sys.exception()
        faults = []
        def release_registry():
            with _LOCK:
                if flow is not None:
                    _ISSUED.pop(flow, None)
        def release_map(mapping):
            with _LOCK:
                if flow is not None:
                    mapping.pop(flow, None)
        def release_reservation():
            with _LOCK:
                _ACTIVE.discard(reservation)
        from .original_flow_publication import retire_original_flow_publication
        actions = ([flow.closed.set, lambda: retire_original_flow_publication(flow)]
                   if flow is not None else [])
        maps = (_SCOPES, _OBSERVERS, _PROMPTS, _RETURNS, _NATIVE_RETURNS, _COUNTER_RECEIPTS)
        releases = tuple(lambda mapping=mapping: release_map(mapping) for mapping in maps)
        for action in (*actions, release_registry, *releases, release_reservation):
            try:
                action()
            except BaseException as error:
                faults.append((error, error.__traceback__))
        protected = primary is not None and (
            not isinstance(primary, Exception)
            or isinstance(primary, (LLMBudgetExceededError, LLMCallAdmissionRefused)))
        selected_error = (primary, primary.__traceback__) if primary is not None else None
        if not protected:
            selected_error = next((fault for fault in faults
                if not isinstance(fault[0], Exception)
                or isinstance(fault[0], (LLMBudgetExceededError, LLMCallAdmissionRefused))),
                selected_error or (faults[0] if faults else None))
        if selected_error is not None and selected_error[0] is not primary:
            raise BaseException.with_traceback(*selected_error) from primary


def _flow_journal_members(runtime, flow):
    """Pure retained original member projection; DATA, never a capability."""
    if _issued_flow_current(runtime, flow) is not flow:
        raise ValueError("original_flow_journal_members_unavailable")
    return tuple({
        "unit": list(member.key), "pass_id": member.owner.pass_id,
        "owner_generation": member.owner_generation,
        "producer_attempt_id": member.owner.attempt_id,
        "material_digest": sha256(json.dumps(member.material, ensure_ascii=False,
            separators=(",", ":"), allow_nan=False).encode()).hexdigest(),
        "source_digest": member.source.source_identity.sha256,
        "source_version": list(member.source.source_identity.version),
    } for member in flow.members)


def _mark_flow_unknown(runtime, flow):
    # Native admission owns exact durable floors; missing SDK observations
    # cannot manufacture known-zero usage or refund any beneficiary.
    with runtime._lock:
        runtime._unknown_calls.update(flow.keys)


def _cleanup_with_primary(actions, primary):
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    faults = []
    for action in actions:
        try:
            action()
        except BaseException as error:
            faults.append((error, error.__traceback__))
    protected = primary is not None and (not isinstance(primary, Exception)
        or isinstance(primary, (LLMBudgetExceededError, LLMCallAdmissionRefused)))
    selected = (primary, primary.__traceback__) if primary is not None else None
    if not protected:
        selected = next((item for item in faults if not isinstance(item[0], Exception)
            or isinstance(item[0], (LLMBudgetExceededError, LLMCallAdmissionRefused))),
            selected or (faults[0] if faults else None))
    if selected is not None and selected[0] is not primary:
        raise BaseException.with_traceback(*selected) from primary


def _finish_original_flow_accounting(flow, primary):
    """Whole original work/receipt/attempt/store join before scope retirement.

    DATA can retain uncertainty, never create a native return or usable credit.
    Both inspection and unknown retention are attempted before context reset.
    """
    state = {"known": False}
    def inspect():
        with _LOCK:
            receipts = _COUNTER_RECEIPTS.get(flow, ())
            observer = _OBSERVERS.get(flow)
            native = _NATIVE_RETURNS.get(flow)
            result = _RETURNS.get(flow)
        if not receipts:
            # Before the first real native reservation, refusal is not exposure.
            state["known"] = native is None and result is None
            return
        if observer is None or native is None or result is None or not native.consumed.is_set():
            return
        with observer._lock:
            attempts = tuple((key, dict(value["identity"]), value["receipt"],
                              value["pending"], value["returned"])
                             for key, value in observer._accepted.items())
        controller = _ISSUED[flow][-1][0]
        actual_receipts = tuple((controller.namespace, receipt.sequence, receipt.digest)
                                for receipt in receipts)
        if (len(attempts) != len(actual_receipts) or len(set(actual_receipts)) != len(actual_receipts)
                or any(type(pending) is not bool or pending or type(returned) is not bool or not returned
                       for _, _, _, pending, returned in attempts)
                or {receipt for _, _, receipt, _, _ in attempts} != set(actual_receipts)):
            return
        beneficiaries = tuple(member.owner.pass_id for member in flow.members)
        with flow.store._lock:
            work_rows = {key: value for key, value in flow.store._rows.items()
                         if value.get("work_id") == flow.work_id}
            if flow.store.gap or set(work_rows) != {key for key, _, _, _, _ in attempts}:
                return
            for key, identity, _, _, _ in attempts:
                actual = work_rows[key]
                if (identity.get("attempt_id") != key or identity.get("work_id") != flow.work_id
                        or tuple(identity.get("beneficiaries", ())) != beneficiaries
                        or actual.get("billing_state") != "reported"
                        or tuple(actual.get("beneficiaries", ())) != beneficiaries
                        or any(actual.get(field) != identity.get(field) for field in (
                            "call_id", "attempt_id", "work_id", "call_class", "provider", "model"))):
                    return
        state["known"] = True
    def retain():
        if not state["known"]:
            _mark_flow_unknown(flow.runtime, flow)
    _cleanup_with_primary((inspect, retain), primary)


@contextmanager
def _original_flow_scope(flow):
    from .knowledge_calls import owned_call_scope, _current
    from .original_flow_admission import reserve_original_flow_members
    from .knowledge_resume_batch_attempts import make_original_flow_observer
    runtime = flow.runtime
    if _measure_flow(runtime, flow) is not flow or flow.prompt is None:
        raise ValueError("original_flow_scope_unavailable")
    beneficiaries = tuple(member.owner.pass_id for member in flow.members)
    def validity():
        return _issued_flow_current(runtime, flow) is flow
    def preparation():
        return _measure_flow(runtime, flow) is flow
    io_deadline = checkpoint_io_deadline(runtime)
    def admit(purpose, method):
        if purpose != "flow_relation" or method != "generate_structured" or not preparation():
            return False
        return reserve_original_flow_members(runtime, flow,
            deadline_monotonic=io_deadline)
    def observer(client, scope):
        if client is not flow.client or scope is not flow.scope:
            raise ValueError("original_flow_observer_scope_mismatch")
        # Factory may perform original RunLock validation. No semantic/private
        # issuer lock is held across this call.
        value = make_original_flow_observer(runtime, flow, client, scope)
        with _LOCK:
            if _SCOPES.get(flow) is None or _OBSERVERS.get(flow) is not None:
                raise ValueError("original_flow_observer_reused")
            _OBSERVERS[flow] = value
            flow.observer = value
        return value
    def unobserved():
        _mark_flow_unknown(runtime, flow)
    with owned_call_scope(admit, work_id=flow.work_id, beneficiaries=beneficiaries,
            validity=validity, preparation_validity=preparation,
            attempt_observer_factory=observer, on_unobserved_attempts=unobserved):
        scope = _current.get()
        with _LOCK:
            if _SCOPES.get(flow) is not None:
                raise ValueError("original_flow_scope_reused")
            flow.scope = scope
            _SCOPES[flow] = _FlowScope(scope, scope.closed, scope.invocation_id,
                (admit, validity, preparation, observer, unobserved), beneficiaries)
        token = _ACTIVE_FLOW.set(flow)
        try:
            yield flow
        finally:
            import sys
            primary = sys.exception()
            _cleanup_with_primary((lambda: _finish_original_flow_accounting(flow, primary),
                                   lambda: _ACTIVE_FLOW.reset(token)), primary)


@dataclass(frozen=True, eq=False)
class _OriginalFlowNativeReturn:
    client: object
    store: object
    scope: object
    observer: object
    bound_function: object
    native: object
    result: dict
    snapshot: tuple
    cost: float
    model: str
    provider: str
    consumed: object


def original_flow_native_delegate(client, scope, method):
    """Fixed common-hook entry: actually invoke the original SDK function.

    The central common hook must reject simultaneous Full/glance contexts
    before choosing this route. A public method wrapper is never delegated.
    """
    flow = _ACTIVE_FLOW.get()
    if flow is None:
        return None
    from .knowledge_calls import KnowledgeCallRefused
    from core.llm.client import _original_native_generation_delegate
    if (method != "generate_structured" or flow.client is not client
            or flow.scope is not scope or _issued_flow_current(flow.runtime, flow) is not flow):
        raise KnowledgeCallRefused("original_flow_native_delegate_unavailable")
    bound = _original_native_generation_delegate(client, method)
    called = Event()
    def invoke(*args, **kwargs):
        observer = kwargs.get("accounting_attempt_observer")
        with _LOCK:
            if (called.is_set() or _ACTIVE_FLOW.get() is not flow
                    or observer is None or observer is not _OBSERVERS.get(flow)
                    or observer.scope is not scope or observer.client is not client):
                raise KnowledgeCallRefused("original_flow_native_delegate_reused_or_unbound")
            called.set()
        # This is the original SDK loader's retained bound function. No caller
        # report or wrapper return is accepted as proof that it ran.
        try:
            native = bound(*args, **kwargs)
            from core.llm.providers import StructuredResponse
            if type(native) is not StructuredResponse:
                raise ValueError("original_flow_native_response_type")
            value = object.__getattribute__(native, "result")
            if type(value) is not dict:
                raise ValueError("original_flow_native_response_result")
            snapshot = _tree(value)
            cost = object.__getattribute__(native, "cost")
            model = object.__getattribute__(native, "model")
            provider = object.__getattribute__(native, "provider")
            from math import isfinite
            if (type(cost) not in (int, float) or not isfinite(cost) or cost < 0
                    or type(model) is not str or type(provider) is not str):
                raise ValueError("original_flow_native_return_metadata")
            current = _original_native_generation_delegate(client, method)
            if (current.__func__ is not bound.__func__ or current.__self__ is not client
                    or _issued_flow_current(flow.runtime, flow) is not flow):
                raise ValueError("original_flow_native_binding_changed_after_return")
            record = _OriginalFlowNativeReturn(client, flow.store, scope, observer,
                bound.__func__, native, value, snapshot, float(cost), model, provider, Event())
            with _LOCK:
                if flow in _NATIVE_RETURNS:
                    raise ValueError("original_flow_native_return_reused")
                _NATIVE_RETURNS[flow] = record
        except BaseException:
            # Actual SDK completion remains billed. Refusal cannot erase its
            # consumed native reservation or grant a replacement attempt.
            import sys
            _cleanup_with_primary((lambda: _mark_flow_unknown(flow.runtime, flow),), sys.exception())
            raise
        return native
    return invoke


def _consume_original_flow_native_return(flow, native):
    from .knowledge_calls import KnowledgeCallRefused
    from core.llm.client import _original_native_generation_delegate
    with _LOCK:
        record = _NATIVE_RETURNS.get(flow)
        if (record is None or record.native is not native or record.consumed.is_set()
                or record.client is not flow.client or record.store is not flow.store
                or record.scope is not flow.scope or record.observer is not flow.observer):
            refused = KnowledgeCallRefused("original_flow_return_not_original_sdk")
        else:
            refused = None
            record.consumed.set()
    if refused is not None:
        _cleanup_with_primary((lambda: _mark_flow_unknown(flow.runtime, flow),), refused)
        raise refused
    try:
        current = _original_native_generation_delegate(flow.client, "generate_structured")
        if (current.__func__ is not record.bound_function or current.__self__ is not flow.client
                or object.__getattribute__(native, "result") is not record.result
                or _tree(record.result) != record.snapshot
                or _issued_flow_current(flow.runtime, flow) is not flow):
            raise KnowledgeCallRefused("original_flow_native_return_changed")
    except BaseException:
        import sys
        _cleanup_with_primary((lambda: _mark_flow_unknown(flow.runtime, flow),), sys.exception())
        raise
    return record


def _original_flow_prompt(flow):
    if _measure_flow(flow.runtime, flow) is not flow:
        raise ValueError("original_flow_formatter_unavailable")
    if sum(len(member.material[3]) for member in flow.members) > 262144:
        raise ValueError("original_flow_prompt_characters")
    payload = {"members": [{"file": member.key[0], "function": member.key[1],
                "line_start": member.key[2], "source": member.material[3]}
                for member in flow.members],
               "trace_steps": list(flow.steps), "trace_observations": flow.trace}
    prompt = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if len(prompt.encode()) > 262144:
        raise ValueError("original_flow_prompt_bytes")
    schema_snapshot = _tree(FLOW_OBSERVATION_SCHEMA)
    schema = json.loads(json.dumps(FLOW_OBSERVATION_SCHEMA, allow_nan=False))
    original = (prompt, FLOW_SYSTEM_PROMPT, schema_snapshot, schema)
    with _LOCK:
        if flow in _PROMPTS:
            raise ValueError("original_flow_formatter_reused")
        flow.prompt = original
        _PROMPTS[flow] = original
    if _measure_flow(flow.runtime, flow) is not flow:
        raise ValueError("original_flow_formatter_changed")
    return prompt


@dataclass(frozen=True, eq=False)
class OriginalFlowObservation:
    """Advisory result only; never a function verdict or owner receipt."""
    work_id: str
    members: tuple
    observation: str
    uncertainty: str
    cost: float
    model: str
    provider: str


def dispatch_original_flow(flow):
    """One original structured SDK invocation, governed for every member."""
    from .knowledge_calls import observed_client, KnowledgeCallRefused
    from core.llm.structured_call import unwrap_structured_response
    prompt = _original_flow_prompt(flow)
    with _original_flow_scope(flow):
        # Lexical native return is retained directly. Observer response DTO is
        # additional accounting DATA, never a substitute for this actual value.
        native = observed_client(flow.client, purpose="flow_relation").generate_structured(
            prompt, flow.prompt[3], system_prompt=flow.prompt[1], task_type="audit")
        original_return = _consume_original_flow_native_return(flow, native)
        if (_measure_flow(flow.runtime, flow) is not flow or flow.observer is None
                or flow.observer.original_response_attempt_data() is None):
            raise ValueError("original_flow_native_return_unavailable")
        try:
            call = unwrap_structured_response(native, empty_result=None)
            value = call.result
            if (value is not original_return.result or _tree(value) != original_return.snapshot
                    or type(call.cost) is not float or call.cost != original_return.cost
                    or type(call.model) is not str or call.model != original_return.model
                    or object.__getattribute__(native, "provider") != original_return.provider
                    or type(object.__getattribute__(native, "provider")) is not str):
                raise ValueError("original_flow_coercion_changed_original_result")
        except BaseException:
            import sys
            _cleanup_with_primary((lambda: _mark_flow_unknown(flow.runtime, flow),), sys.exception())
            raise
        if (type(value) is not dict or set(value) != {"observation", "uncertainty"}
                or type(value["observation"]) is not str or len(value["observation"]) > 8192
                or type(value["uncertainty"]) is not str or len(value["uncertainty"]) > 4096
                or type(call.cost) not in (int, float) or type(call.model) is not str):
            raise ValueError("original_flow_native_response_shape")
        from math import isfinite
        if not isfinite(call.cost) or call.cost < 0:
            raise ValueError("original_flow_native_response_cost")
        if _measure_flow(flow.runtime, flow) is not flow:
            refused = KnowledgeCallRefused("original_flow_source_changed_after_coercion")
            _cleanup_with_primary((lambda: _mark_flow_unknown(flow.runtime, flow),), refused)
            raise refused
        with flow.store._lock:
            billed = tuple(row for row in flow.store._rows.values()
                           if row.get("work_id") == flow.work_id)
            settled = bool(billed) and not flow.store.gap and all(
                row.get("billing_state") == "reported" for row in billed)
        if not settled:
            refused = KnowledgeCallRefused("original_flow_usage_unsettled")
            _cleanup_with_primary((lambda: _mark_flow_unknown(flow.runtime, flow),), refused)
            raise refused
        result = OriginalFlowObservation(flow.work_id, flow.keys,
            value["observation"], value["uncertainty"], original_return.cost,
            original_return.model, original_return.provider)
        with _LOCK:
            if flow in _RETURNS:
                raise ValueError("original_flow_native_return_reused")
            flow.returned = (native, result)
            _RETURNS[flow] = flow.returned
        if _issued_flow_current(flow.runtime, flow) is not flow:
            raise ValueError("original_flow_native_return_retired")
        from .original_flow_publication import capture_original_flow_dispatch
        capture_original_flow_dispatch(flow, result)
        return result


def review_original_flow_relations(result, config, checklist, context_map,
        evidence_index, discovered_evidence, runtime, audit_log, start_time):
    """Original ordinary flow callsite, while the real Runtime is still LIVE.

    Advisory observations never enter scalar grading/refutation/tally paths.
    The caller retains its original Runtime/source close and resource finally.
    """
    from contextlib import ExitStack
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    from .orchestrator import (_build_context, _make_dispatch_gate,
        _environment_stop_booked, _check_budget, load_json,
        _MAX_ARTIFACT_BYTES, append_audit_log, logger)
    if runtime._closed:
        raise ValueError("original_flow_runtime_already_closed")
    if not config.out_dir:
        return ()
    gate = _make_dispatch_gate(config,
        stop_check=lambda: _environment_stop_booked(config, result))
    observations = []
    for path in sorted(config.out_dir.glob("flow-trace-*.json"))[:10]:
        if (gate is not None and gate()) or (start_time and _check_budget(config, start_time, result)):
            break
        trace = load_json(path, max_bytes=_MAX_ARTIFACT_BYTES)
        def assemble(gap):
            return _build_context(config, gap, checklist, context_map, evidence_index,
                                  discovered_evidence=discovered_evidence)
        with ExitStack() as stack:
            try:
                flow = stack.enter_context(_original_flow_selection(runtime, config,
                    config.llm_budget_client, checklist, trace, assemble))
            except FlowSelectionRefused:
                # Only this pre-SDK selection decline is optional. Typed budget,
                # original controller failures and all dispatch errors propagate.
                continue
            observation = dispatch_original_flow(flow)
            observations.append(observation)
            try:
                retain_original_flow_observation(flow, observation)
            except (LLMBudgetExceededError, LLMCallAdmissionRefused):
                raise
            except Exception:
                try:
                    logger.warning("Could not retain advisory flow report projection", exc_info=True)
                except (LLMBudgetExceededError, LLMCallAdmissionRefused):
                    raise
                except Exception:
                    pass
            event = {"action": "flow_relation_observed", "adjudication": "unverified",
                "work_id": observation.work_id,
                "members": [list(key) for key in observation.members],
                "observation": observation.observation,
                "uncertainty": observation.uncertainty,
                "cost_usd": observation.cost, "model": observation.model,
                "provider": observation.provider}
            # SDK/store owns the one actual price. This advisory association is
            # not duplicated into per-member outcome prices or review counts.
            if type(audit_log) is list:
                audit_log.append(event)
            try:
                append_audit_log(config.out_dir, event)
            except (LLMBudgetExceededError, LLMCallAdmissionRefused):
                raise
            except Exception:
                try:
                    logger.warning("Could not retain advisory flow observation", exc_info=True)
                except (LLMBudgetExceededError, LLMCallAdmissionRefused):
                    raise
                except Exception:
                    pass
    return tuple(observations)


# Report projections are frozen DATA from a completed original producer. They
# never re-enrol a live flow, restore an owner, grant a scalar verdict, or assert
# canonical member review ACK. The CORE unsupported-family policy is unchanged.
_FLOW_REPORT_MAX_BYTES = 512 * 1024


def _flow_report_tree(value):
    """Validate report DATA, permitting only its explicit top-level cost float.

    The original issuer/native primitive validator stays float-free. This does
    not make report data into source, owner, SDK or publication authority.
    """
    import math
    if type(value) is not dict:
        raise ValueError("original_flow_report_object")
    if value.get("action") != "original_flow_observation":
        return _tree(value)
    cost = value.get("cost_usd")
    if type(cost) not in (int, float) or cost < 0:
        raise ValueError("original_flow_report_cost")
    if type(cost) is float and not math.isfinite(cost):
        raise ValueError("original_flow_report_cost")
    # All remaining fields, including nested values and MAC data, retain the
    # original bounds and exact primitive policy. Integer cost bounds do too.
    if type(cost) is int:
        _tree(cost)
    detached = dict(value)
    detached["cost_usd"] = None
    return _tree(detached)


def _original_flow_report_data(flow, observation):
    """Freeze one exact retained producer observation, not a decoded receipt.

    dispatch_original_flow already retired its SDK Scope. Do not weaken the
    active-scope reader or reopen that Scope just to write a report. The enclosing
    original selection must still retain its exact original objects.
    """
    with _LOCK:
        pin = _ISSUED.get(flow)
        returned = _RETURNS.get(flow)
        native = _NATIVE_RETURNS.get(flow)
        prompt = _PROMPTS.get(flow)
        if (type(flow) is not _OriginalFlow or pin is None
                or flow.closed.is_set() or flow.returned is not returned
                or type(returned) is not tuple or len(returned) != 2
                or returned[1] is not observation
                or type(observation) is not OriginalFlowObservation
                or native is None or returned[0] is not native.native
                or not native.consumed.is_set() or prompt is None
                or flow.prompt is not prompt
                or flow.runtime is not pin[0] or flow.config is not pin[1]
                or flow.client is not pin[2] or flow.store is not pin[3]
                or flow.members is not pin[6] or flow.keys is not pin[7]
                or flow.work_id != pin[8] or observation.work_id != pin[8]
                or observation.members is not flow.keys
                or flow.runtime._closed
                or any(key in flow.runtime._unknown_calls for key in flow.keys)):
            raise ValueError("original_flow_report_not_retained_producer")
        if (type(native.result) is not dict or _tree(native.result) != native.snapshot
                or native.result.get("observation") != observation.observation
                or native.result.get("uncertainty") != observation.uncertainty
                or (observation.cost, observation.model, observation.provider)
                    != (native.cost, native.model, native.provider)):
            raise ValueError("original_flow_report_producer_material_changed")
        members = [{"occurrence": list(member.key),
            "owner_generation": member.owner_generation,
            "pass_id": member.owner.pass_id, "attempt_id": member.owner.attempt_id,
            "source_sha256": member.source.source_identity.sha256,
            "source_version": list(member.source.source_identity.version),
            "canonical_member_ack": "not_established_by_this_protocol"}
            for member in flow.members]
        payload = {"schema_version": 1, "action": "original_flow_observation",
            "role": "advisory_relation_not_function_verdict", "authoritative": False,
            "mechanical_proof": False, "work_id": observation.work_id,
            "members": members, "trace_member_indices": list(flow.steps),
            "rendered_prompt_sha256": sha256(prompt[0].encode()).hexdigest(),
            "model_response": {"observation": observation.observation,
                               "uncertainty": observation.uncertainty},
            "cost_usd": observation.cost, "model": observation.model,
            "provider": observation.provider,
            "source_currentness": "measured_by_original_dispatch_not_rechecked_at_retention",
            "publication_state": "not_a_function_publication"}
    _flow_report_tree(payload)
    encoded = (json.dumps(payload, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n").encode()
    if len(encoded) > _FLOW_REPORT_MAX_BYTES:
        raise ValueError("original_flow_report_byte_limit")
    return payload, encoded


def retain_original_flow_observation(flow, observation):
    """Retain integrity-linked DATA and issue a separate live advisory ACK.

    All three write-once files must exist and match for a report projection.
    Failure after a write leaves honest partial retention; no call is repeated,
    no charge is refunded, and no original runtime capability is serialized.
    """
    from core.atomic_fs import write_bytes_atomically
    from core.coverage import journal_mac
    from .record import stamp_audit_log_row
    from .original_flow_publication import (begin_original_flow_publication,
        prepare_original_flow_publication, finish_original_flow_publication)
    publication = begin_original_flow_publication(flow, observation)
    payload, raw = _original_flow_report_data(flow, observation)
    identity = observation.work_id.removeprefix("flow:")
    if len(identity) != 32 or any(char not in "0123456789abcdef" for char in identity):
        raise ValueError("original_flow_report_identity")
    root = flow.config.out_dir
    source = "flow-observations/" + identity + ".json"
    relative = "flow-relations/" + identity + ".json"
    commit = "flow-commits/" + identity + ".json"
    row = stamp_audit_log_row({**payload, "retained_observation": source,
        "observation_sha256": sha256(raw).hexdigest()}, root)
    encoded = (json.dumps(row, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n").encode()
    receipt = stamp_audit_log_row({"schema_version": 1,
        "action": "original_flow_retention_complete",
        "role": "advisory_retention_integrity_only", "authoritative": False,
        "work_id": observation.work_id, "record_sha256": sha256(encoded).hexdigest(),
        "observation_sha256": sha256(raw).hexdigest()}, root)
    receipt_bytes = (json.dumps(receipt, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n").encode()
    binding = journal_mac.audit_log_run_binding(root)
    if (not journal_mac.verify_audit_log_row(row, row.get(journal_mac.TOKEN_KEY), binding)
            or not journal_mac.verify_audit_log_row(receipt, receipt.get(journal_mac.TOKEN_KEY), binding)):
        raise ValueError("original_flow_report_integrity_unavailable")
    files = prepare_original_flow_publication(publication,
        ((source, raw), (relative, encoded), (commit, receipt_bytes)))
    for relative_path, data in files:
        if len(data) > _FLOW_REPORT_MAX_BYTES:
            raise ValueError("original_flow_report_byte_limit")
        write_bytes_atomically(Path(root) / relative_path, data,
                               root=root, replace=False, mode=0o600)
    finish_original_flow_publication(publication, files)
    return row


def load_original_flow_observations(out_dir, *, diagnostics=None):
    """Read bounded linked DATA only. No source/current owner/ACK is restored."""
    import os
    import stat
    from core.coverage import journal_mac
    from core.source import open_regular_beneath
    diagnostics = [] if diagnostics is None else diagnostics
    root = Path(out_dir)
    def identities(directory):
        found = set()
        path = root / directory
        try:
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError("original_flow_report_directory_type")
            with os.scandir(path) as entries:
                for count, item in enumerate(entries):
                    if count >= 4096 or len(found) >= 10:
                        diagnostics.append("original_flow_report_record_limit")
                        break
                    name = item.name
                    if name.endswith(".json"):
                        stem = name[:-5]
                        if len(stem) == 32 and all(c in "0123456789abcdef" for c in stem):
                            found.add(stem)
            after = path.lstat()
            if (info.st_dev, info.st_ino, info.st_mode) != (after.st_dev, after.st_ino, after.st_mode):
                raise ValueError("original_flow_report_directory_changed")
        except FileNotFoundError:
            return set()
        except (OSError, ValueError):
            diagnostics.append("original_flow_report_directory_unavailable")
            return set()
        return found
    def read(relative):
        stream = open_regular_beneath(root, relative, "rb")
        if stream is None:
            raise ValueError("original_flow_report_unreadable")
        with stream:
            raw = stream.read(_FLOW_REPORT_MAX_BYTES + 1)
        if len(raw) > _FLOW_REPORT_MAX_BYTES:
            raise ValueError("original_flow_report_oversized")
        value = json.loads(raw)
        _flow_report_tree(value)
        return value, raw
    observations, relations, commits = (identities(name) for name in
        ("flow-observations", "flow-relations", "flow-commits"))
    if observations != relations or relations != commits:
        diagnostics.append("original_flow_report_retention_incomplete")
    binding = journal_mac.audit_log_run_binding(root)
    result = []
    for identity in sorted(observations & relations & commits):
        try:
            original, raw = read("flow-observations/" + identity + ".json")
            row, encoded = read("flow-relations/" + identity + ".json")
            commit, _ = read("flow-commits/" + identity + ".json")
            work_id = "flow:" + identity
            if (type(original) is not dict or original.get("action") != "original_flow_observation"
                    or original.get("work_id") != work_id
                    or original.get("role") != "advisory_relation_not_function_verdict"
                    or original.get("authoritative") is not False
                    or original.get("mechanical_proof") is not False
                    or original.get("publication_state") != "not_a_function_publication"
                    or type(row) is not dict or type(commit) is not dict
                    or row.get("work_id") != work_id or commit.get("work_id") != work_id
                    or row.get("retained_observation") != "flow-observations/" + identity + ".json"
                    or row.get("observation_sha256") != sha256(raw).hexdigest()
                    or any(row.get(key) != value for key, value in original.items())
                    or commit.get("action") != "original_flow_retention_complete"
                    or commit.get("role") != "advisory_retention_integrity_only"
                    or commit.get("authoritative") is not False
                    or commit.get("record_sha256") != sha256(encoded).hexdigest()
                    or commit.get("observation_sha256") != sha256(raw).hexdigest()
                    or not journal_mac.verify_audit_log_row(row, row.get(journal_mac.TOKEN_KEY), binding)
                    or not journal_mac.verify_audit_log_row(commit, commit.get(journal_mac.TOKEN_KEY), binding)):
                raise ValueError("original_flow_report_correspondence_invalid")
            result.append(row)
        except (OSError, ValueError, TypeError, RecursionError, OverflowError):
            diagnostics.append("original_flow_report_record_unavailable")
    return result


# Definition-epoch original post-dispatch advisory publication producer.
from .original_flow_publication import bind_original_flow_publication as _bind_advisory_publication
import sys as _advisory_sys
_bind_advisory_publication(_advisory_sys.modules[__name__])
