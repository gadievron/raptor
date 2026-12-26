from types import FunctionType as _DifferentialFunctionType, ModuleType as _DifferentialModuleType
"""Distinct original differential proposal custody; no proposal execution authority."""
from contextlib import contextmanager
from dataclasses import dataclass
from threading import RLock, Event
from weakref import WeakKeyDictionary, ref
from uuid import uuid4
from pathlib import Path
from hashlib import sha256
from contextvars import ContextVar
import json
from .knowledge_resume_runtime_hooks import checkpoint_io_deadline
_LOCK = RLock()
_ISSUED = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalDifferential, tuple[object, ...]]
_SEAL = object()
_SCOPES = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalDifferential, _DifferentialScope]
_OBSERVERS = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalDifferential, object]
_PROMPTS = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalDifferential, tuple[object, ...]]
_COUNTER_RECEIPTS = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalDifferential, tuple[object, ...]]
_ACTIVE_DIFFERENTIAL = ContextVar("original_differential_proposal", default=None)
class DifferentialSelectionRefused(ValueError):
    """Original selection declined before any differential SDK admission."""
    pass


@dataclass(frozen=True, eq=False)
class _DifferentialScope:
    scope: object
    closed: object
    invocation_id: str
    callbacks: tuple
    beneficiaries: tuple


def _tree(value, depth=0, budget=None, *, byte_limit=262144):
    """Bounded detached primitive snapshot, without caller conversion hooks."""
    if budget is None:
        budget = [0, 0]
    budget[0] += 1
    if depth > 12 or budget[0] > 16384:
        raise DifferentialSelectionRefused("differential_selection_shape")
    if value is None:
        return ("null",)
    if type(value) is bool:
        return ("bool", value)
    if type(value) is int:
        if not -(2**63) <= value < 2**63:
            raise DifferentialSelectionRefused("differential_selection_integer")
        return ("int", value)
    if type(value) is float:
        from math import isfinite
        if not isfinite(value):
            raise DifferentialSelectionRefused("differential_selection_float")
        return ("float", value.hex())
    if type(value) is str:
        budget[1] += len(value.encode("utf-8"))
        if budget[1] > byte_limit:
            raise DifferentialSelectionRefused("differential_selection_bytes")
        return ("str", value)
    if type(value) is list:
        return ("list", tuple(_tree(v, depth + 1, budget, byte_limit=byte_limit) for v in value))
    if type(value) is dict:
        if any(type(k) is not str for k in value):
            raise DifferentialSelectionRefused("differential_selection_key")
        return ("dict", tuple((_tree(k, depth + 1, budget, byte_limit=byte_limit),
                               _tree(v, depth + 1, budget, byte_limit=byte_limit)) for k, v in value.items()))
    raise DifferentialSelectionRefused("differential_selection_primitive")


def _occurrences(checklist):
    if type(checklist) is not dict or type(checklist.get("files")) is not list:
        raise DifferentialSelectionRefused("differential_original_checklist")
    if len(checklist["files"]) > 65536:
        raise DifferentialSelectionRefused("differential_checklist_budget")
    rows = []
    for file in checklist["files"]:
        if type(file) is not dict or type(file.get("path")) is not str:
            raise DifferentialSelectionRefused("differential_checklist_file")
        if type(file.get("items")) is not list:
            raise DifferentialSelectionRefused("differential_checklist_items")
        for item in file["items"]:
            if type(item) is not dict:
                raise DifferentialSelectionRefused("differential_checklist_item")
            name, start, end = item.get("name"), item.get("line_start"), item.get("line_end")
            if (type(name) is not str or not name or type(start) is not int
                    or type(end) is not int or not 1 <= start <= end):
                raise DifferentialSelectionRefused("differential_checklist_occurrence")
            rows.append((file, item, (file["path"], name, start), end, checklist["files"], file["items"], item.get("kind")))
            if len(rows) > 65536:
                raise DifferentialSelectionRefused("differential_checklist_budget")
    return tuple(rows)


def _rows_current(checklist, original):
    rows = _occurrences(checklist)
    return all(type(prior[6]) is str and prior[6] in ('function','method')
               and checklist['files'] is prior[4] and prior[0]['items'] is prior[5]
               and sum(row[0] is prior[0] and row[1] is prior[1]
                   and row[2] == prior[2] and row[3] == prior[3]
                   and row[4] is prior[4] and row[5] is prior[5]
                   and type(row[6]) is str and row[6] == prior[6]
                   for row in rows) == 1
               and sum(row[2][:2] == prior[2][:2] for row in rows) == 1
               for prior in original)


def _selection_current(family, cs, ts, rows):
    try:
        return (family.config.inventory is family.checklist
                and _tree(family.trace) == ts and _rows_current(family.checklist, rows))
    except (ValueError, UnicodeError):
        return False


@dataclass(frozen=True, eq=False)
class _DifferentialMember:
    key: tuple
    context: dict
    material: tuple
    origin: object
    owner: object
    owner_generation: int
    source: object
    acknowledgement: object


def _path_state(value):
    # No arbitrary __fspath__/__str__, subclass coercion or filesystem work.
    if type(value) is str:
        return ("str", value)
    if type(value) is type(Path()):
        return ("path", str(value))
    raise DifferentialSelectionRefused("differential_namespace_path_type")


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
        raise DifferentialSelectionRefused("differential_namespace_inherits_selection_lock")
    store = client._attempt_reservation_store
    if type(store) is not AttemptReservations:
        raise DifferentialSelectionRefused("differential_namespace_original_store_missing")
    process_owner = controller.owner
    raw = (config.target_path, config.out_dir, runtime.target_root, store.out_dir)
    states = tuple(_path_state(value) for value in raw)
    owners = tuple((owner, owner.target_root, owner.out_dir,
                    _path_state(owner.target_root), _path_state(owner.out_dir))
                   for owner in originals)
    target, out, runtime_target, store_out = tuple(Path(value).resolve() for value in raw)
    if target != runtime_target or out != store_out:
        raise DifferentialSelectionRefused("differential_namespace_runtime_or_store_mismatch")
    for _, owner_target, owner_out, _, _ in owners:
        if Path(owner_target).resolve() != target or Path(owner_out).resolve() != out:
            raise DifferentialSelectionRefused("differential_namespace_original_owner_mismatch")
    return (controller, process_owner, store, raw, states,
            (str(target), str(out)), owners)


def _remeasure_namespace(runtime, flow, facts):
    from .knowledge_resume_runtime_hooks import checkpoint_preflight_unlocked, original_controller
    checkpoint_preflight_unlocked(runtime)
    if _LOCK._is_owned():
        raise DifferentialSelectionRefused("differential_namespace_inherits_selection_lock")
    if original_controller(runtime) is not facts[0]:
        return False
    fresh = _capture_namespace(runtime, flow.config, flow.client,
                               tuple(member.owner for member in flow.members), facts[0])
    return fresh[5] == facts[5] and _namespace_current(
        runtime, flow.config, flow.client, tuple(member.owner for member in flow.members), facts)


class _OriginalDifferential:
    def __init__(self, seal, runtime, config, client, checklist, trace, members, steps):
        if seal is not _SEAL:
            raise TypeError("original_differential_factory_required")
        self.runtime, self.config, self.client = runtime, config, client
        self.store = client._attempt_reservation_store
        self.checklist, self.trace = checklist, trace
        self.members, self.steps = tuple(members), tuple(steps)
        self.keys = tuple(sorted(member.key for member in members))
        self.work_id = "differential:" + uuid4().hex
        self.closed = Event()
        self.scope = None
        self.observer = None
        self.prompt = None

    def _capture_original_receipt(self, receipt):
        if _issued_differential_current(self.runtime, self) is not self or self.observer is None:
            raise ValueError("original_differential_receipt_without_observer")
        from .knowledge_resume_event_storage import Cursor
        if (type(receipt) is not Cursor or type(receipt.sequence) is not int
                or type(receipt.digest) is not str):
            raise ValueError("original_differential_counter_receipt_type")
        with _LOCK:
            # Retain the actual acknowledged original occurrence BEFORE the
            # observer can fail. Missing collector ACK does not undo this WAL.
            previous = _COUNTER_RECEIPTS.get(self, ())
            _COUNTER_RECEIPTS[self] = previous + (receipt,)
        self.observer.capture_original_receipt(receipt)


def _policy_values(runtime, config):
    return _tree({'runtime':runtime._policy, 'unit':config.unit_model_call_limit,
        'study':config.study_job_call_limit, 'max_cost_usd':config.max_cost_usd,
        'max_seconds':config.max_seconds, 'sdk_tokens':config.llm_budget_client.config.max_tokens_per_scan,
        'sdk_usd':config.llm_budget_client.config.max_cost_per_scan,
        'model_tokens':config.llm_budget_client.config.primary_model.max_tokens})


def _policy_current(family):
    state = _POLICIES.get(family)
    if type(state) is not tuple or len(state) != 5:
        return False
    runtime = family.runtime
    policy, values, deadline_type, deadline, cycles = state
    if (runtime._policy is not policy or _policy_values(runtime,family.config) != values
            or type(runtime.deadline) is not deadline_type or runtime.deadline != deadline):
        return False
    for key, pointer, calls, rounds, time_type, time_value in cycles:
        cycle = pointer() if pointer is not None else None
        if pointer is not None and cycle is None:
            return False
        if runtime._cycles.get(key) is not cycle:
            return False
        if cycle is not None and (type(cycle.max_model_calls) is not int or cycle.max_model_calls != calls
                or type(cycle.max_continuations) is not int or cycle.max_continuations != rounds
                or type(cycle.deadline) is not time_type or cycle.deadline != time_value):
            return False
    return True


def _pure(runtime, flow):
    """Caller holds runtime/assessment locks; no filesystem or callbacks."""
    from . import ordinary_primary_publication as g
    if not ((_dg_arguments:=()),(_dg_keywords:={}),(_dg_namespace:=(_DifferentialModuleType.__getattribute__(g,'__dict__') if type(g) is _DifferentialModuleType else (_ for _ in ()).throw(ValueError('differential_original_G_module_changed')))),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_G_HELPERS),(_dg_profiles[6][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5]:
        return None
    from .primary_review_input import _material
    from .assessment_publication import AssessmentOwner
    if type(flow) is not _OriginalDifferential:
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
            or not _selection_current(flow, cs, ts, rows)
            or not _policy_current(flow)):
        return None
    bound = _SCOPES.get(flow)
    if bound is None:
        if flow.scope is not None or flow.observer is not None:
            return None
    else:
        from .knowledge_calls import _Scope, _current
        scope = bound.scope
        if (type(scope) is not _Scope or flow.scope is not scope or _current.get() is not scope
                or type(_ACTIVE_DIFFERENTIAL) is not ContextVar or _ACTIVE_DIFFERENTIAL.get() is not flow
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
    result_pin = _RESULT_PINS.get(flow)
    if type(result_pin) is not tuple or len(result_pin) != 3:
        return None
    result, original_list, original_outcomes = result_pin
    if (flow.result is not result or flow.original_result_list is not original_list
            or result.outcomes is not original_list
            or type(original_list) is not list
            or any(sum(value is original for value in original_list) != 1
                   for original in original_outcomes)):
        return None
    if flow.prompt is not _PROMPTS.get(flow):
        return None
    if flow.prompt is not None:
        try:
            if _tree(flow.prompt[3], byte_limit=512*1024+32) != flow.prompt[2]:
                return None
        except (ValueError, UnicodeError):
            return None
    config_owners = vars(config).get("_assessment_publication_owners")
    if type(config_owners) is not dict:
        return None
    from . import ordinary_primary_publication as g
    for member in members:
        if (not ((_dg_arguments:=(member.acknowledgement,runtime,config,member.key,member.owner,member.owner_generation,)),(_dg_keywords:={}),(_dg_namespace:=(_DifferentialModuleType.__getattribute__(g,'__dict__') if type(g) is _DifferentialModuleType else (_ for _ in ()).throw(ValueError('differential_original_G_module_changed')))),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_G_HELPERS),(_dg_profiles[4][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5]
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


def _issued_differential_current(runtime, flow):
    from .assessment_publication import _RUN_OWNER_LOCK
    with _RUN_OWNER_LOCK, runtime._assessment_owners.lock, runtime._lock, _LOCK:
        return _pure(runtime, flow)


def _measure_differential(runtime, flow):
    """Original physical sources outside semantic locks, then pure final CAS."""
    if _issued_differential_current(runtime, flow) is None:
        return None
    with _LOCK:
        facts = _ISSUED[flow][-1]
    if not _remeasure_namespace(runtime, flow, facts):
        return None
    from .refutation_source import capture_source_identity
    from . import ordinary_primary_publication as g
    if any(not ((_dg_arguments:=(member.acknowledgement,)),(_dg_keywords:={}),(_dg_namespace:=(_DifferentialModuleType.__getattribute__(g,'__dict__') if type(g) is _DifferentialModuleType else (_ for _ in ()).throw(ValueError('differential_original_G_module_changed')))),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_G_HELPERS),(_dg_profiles[2][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5] for member in flow.members):
        return None
    if any(capture_source_identity(member.source.root, member.source.file)
           != member.source.source_identity for member in flow.members):
        return None
    return _issued_differential_current(runtime, flow)


def _differential_journal_members(runtime, flow):
    """Pure retained original member projection; DATA, never a capability."""
    if _issued_differential_current(runtime, flow) is not flow:
        raise ValueError("original_differential_journal_members_unavailable")
    return tuple({
        "unit": list(member.key), "pass_id": member.owner.pass_id,
        "owner_generation": member.owner_generation,
        "producer_attempt_id": member.owner.attempt_id,
        "material_digest": sha256(json.dumps(member.material, ensure_ascii=False,
            separators=(",", ":"), allow_nan=False).encode()).hexdigest(),
        "source_digest": member.source.source_identity.sha256,
        "source_version": list(member.source.source_identity.version),
    } for member in flow.members)


def _mark_differential_unknown(runtime, flow):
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


@contextmanager
def _original_differential_scope(flow):
    import sys
    from types import FunctionType
    caller = sys._getframe(2)  # contextlib.__enter__ drives this original generator.
    if (not _definitions_current() or type(propose_original_differential) is not FunctionType
            or caller.f_code is not propose_original_differential.__code__
            or caller.f_globals is not globals() or caller.f_locals.get('family') is not flow):
        raise ValueError('differential_scope_not_original_proposal_frame')
    from .knowledge_calls import owned_call_scope, _current
    from .original_differential_admission import reserve_original_differential_members
    from .knowledge_resume_batch_attempts import make_original_differential_observer
    runtime = flow.runtime
    if _measure_differential(runtime, flow) is not flow or flow.prompt is None:
        raise ValueError("original_differential_scope_unavailable")
    beneficiaries = tuple(member.owner.pass_id for member in flow.members)
    def validity():
        return _issued_differential_current(runtime, flow) is flow
    def preparation():
        return _measure_differential(runtime, flow) is flow
    io_deadline = checkpoint_io_deadline(runtime)
    def admit(purpose, method):
        if purpose != "differential_proposal" or method != "generate" or not preparation():
            return False
        return reserve_original_differential_members(runtime, flow,
            deadline_monotonic=io_deadline)
    def observer(client, scope):
        if client is not flow.client or scope is not flow.scope:
            raise ValueError("original_differential_observer_scope_mismatch")
        # Factory may perform original RunLock validation. No semantic/private
        # issuer lock is held across this call.
        value = make_original_differential_observer(runtime, flow, client, scope)
        with _LOCK:
            if _SCOPES.get(flow) is None or _OBSERVERS.get(flow) is not None:
                raise ValueError("original_differential_observer_reused")
            _OBSERVERS[flow] = value
            flow.observer = value
        return value
    def unobserved():
        _mark_differential_unknown(runtime, flow)
    with owned_call_scope(admit, work_id=flow.work_id, beneficiaries=beneficiaries,
            validity=validity, preparation_validity=preparation,
            attempt_observer_factory=observer, on_unobserved_attempts=unobserved):
        scope = _current.get()
        with _LOCK:
            if _SCOPES.get(flow) is not None:
                raise ValueError("original_differential_scope_reused")
            flow.scope = scope
            _SCOPES[flow] = _DifferentialScope(scope, scope.closed, scope.invocation_id,
                (admit, validity, preparation, observer, unobserved), beneficiaries)
        token = _ACTIVE_DIFFERENTIAL.set(flow)
        try:
            yield flow
        finally:
            import sys
            primary = sys.exception()
            _cleanup_with_primary((lambda: _book_original_differential_known_fees(flow),
                                   lambda: _finish_original_differential_accounting(flow, primary),
                                   lambda: _ACTIVE_DIFFERENTIAL.reset(token)), primary)


# Definition-issued frame bindings; never loaded from saved proposal DATA.
_ORIGINAL_RUN = None
_ORIGINAL_CODES = None
_FUNCTION_PINS = None
_PROPOSALS = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalDifferential, tuple[str, bytes, str]]
_WITNESSES = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalDifferential, tuple[tuple[object, ...], ...]]
_PROOFS = WeakKeyDictionary()  # type: WeakKeyDictionary[_Promotion, tuple[object, ...]]
_RESULT_PINS = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalDifferential, tuple[object, ...]]
_DIFFERENTIAL_IMPLEMENTATION_CLASSES = None
_EXECUTIONS = WeakKeyDictionary()  # type: WeakKeyDictionary[_Execution, tuple[object, ...]]
_EXECUTION_PINS = WeakKeyDictionary()  # type: WeakKeyDictionary[_Execution, tuple[object, ...]]
_EXECUTOR_STATE = None
_RELATION_PRIORS = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalDifferential, ref[_OriginalDifferential]]
_POLICIES = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalDifferential, tuple[object, ...]]
_BOOKED = WeakKeyDictionary()  # type: WeakKeyDictionary[_OriginalDifferential, frozenset[str]]
_WITNESS_TYPES = None
_G_HELPERS = None
_PRIMARY_INPUT_READER = None
_MATERIAL_CUSTODY = None
_COPY_CACHE_CUSTODY = None


def _initialize_original_copy_caches(classes):
    """Original cold CPython metadata initialization, never runtime admission."""
    import copyreg
    import sys
    from types import FunctionType
    if (sys._getframe(1).f_code is not bind_original_differential.__code__
            or sys._getframe(1).f_globals is not globals()
            or _COPY_CACHE_CUSTODY is not None or type(classes) is not tuple or len(classes)>128):
        raise ValueError('differential_copy_cache_not_original_cold_epoch')
    namespace=vars(copyreg)
    reader=dict.get(namespace,'_slotnames')
    if type(reader) is not FunctionType or reader.__globals__ is not namespace:
        raise ValueError('differential_copy_cache_original_reader')
    code,defaults,keywords,closure=reader.__code__,reader.__defaults__,reader.__kwdefaults__,reader.__closure__
    rows=[];seen=set()
    for cls in classes:
        if type(cls) is not type:raise ValueError('differential_copy_cache_original_class')
        label=type.__getattribute__(cls,'__module__')
        if type(label) is not str or not label.startswith('core.audit.'):
            raise ValueError('differential_copy_cache_unowned_class')
        if id(cls) in seen:continue
        seen.add(id(cls))
        mro=type.__getattribute__(cls,'__mro__');expected=[]
        if type(mro) is not tuple or len(mro)>32 or any(type(base) is not type for base in mro):
            raise ValueError('differential_copy_cache_original_mro')
        for base in mro:
            data=type.__getattribute__(base,'__dict__')
            if '__slots__' not in data:continue
            slots=data['__slots__']
            if type(slots) is str:slots=(slots,)
            if (type(slots) is not tuple and type(slots) is not list) or len(slots)>256 or any(type(name) is not str for name in slots):
                raise ValueError('differential_copy_cache_original_slots')
            for name in slots:
                if name in ('__dict__','__weakref__'):continue
                if name.startswith('__') and not name.endswith('__'):
                    stem=type.__getattribute__(base,'__name__').lstrip('_')
                    name='_'+stem+name if stem else name
                expected.append(name)
                if len(expected)>256:raise ValueError('differential_copy_cache_slot_bound')
        expected=tuple(expected)
        data=type.__getattribute__(cls,'__dict__')
        if '__slotnames__' in data:
            existing=data['__slotnames__']
            if (type(existing) is not list or len(existing)!=len(expected)
                    or any(type(name) is not str for name in existing) or tuple(existing)!=expected):
                raise ValueError('differential_copy_cache_existing_changed')
        if (dict.get(namespace,'_slotnames') is not reader or reader.__code__ is not code
                or reader.__globals__ is not namespace or reader.__defaults__ is not defaults
                or reader.__kwdefaults__ is not keywords or reader.__closure__ is not closure):
            raise ValueError('differential_copy_cache_original_reader_changed')
        cache=reader(cls)
        if (dict.get(namespace,'_slotnames') is not reader or reader.__code__ is not code
                or reader.__globals__ is not namespace or reader.__defaults__ is not defaults
                or reader.__kwdefaults__ is not keywords or reader.__closure__ is not closure
                or type(cache) is not list or len(cache)!=len(expected)
                or any(type(name) is not str for name in cache) or tuple(cache)!=expected
                or type.__getattribute__(cls,'__dict__').get('__slotnames__') is not cache
                or type.__getattribute__(cls,'__mro__') is not mro):
            raise ValueError('differential_copy_cache_original_result_changed')
        rows.append((cls,mro,cache,expected))
    return tuple(rows)


def bind_original_differential(original):
    global _ORIGINAL_RUN, _ORIGINAL_CODES, _FUNCTION_PINS, _DIFFERENTIAL_IMPLEMENTATION_CLASSES, _EXECUTOR_STATE, _WITNESS_TYPES, _G_HELPERS, _PRIMARY_INPUT_READER, _MATERIAL_CUSTODY, _COPY_CACHE_CUSTODY
    from types import FunctionType, ModuleType
    import sys
    module = sys.modules.get('core.audit.orchestrator')
    if (_ORIGINAL_RUN is not None or type(original) is not FunctionType
            or type(module) is not ModuleType or original.__globals__ is not vars(module)
            or vars(module).get('_run_differential_verification') is not original):
        raise ValueError('differential_original_definition_epoch')
    _ORIGINAL_RUN = (original, original.__code__, original.__globals__)
    _ORIGINAL_CODES = {code.co_name: code for code in original.__code__.co_consts
                       if type(code) is type(original.__code__)}
    from . import differential, dark_verify, consistency_stats
    functions = [(differential, name) for name in (
        'classify_lead', 'classify_relation', 'classify_vector', 'observation_from_result',
        'parse_relation_response', 'parse_vector_response', 'validate_relation_on_family',
        'build_member_spec', 'build_vector_prompt', 'build_relation_prompt', 'usable_family')]
    functions.extend((consistency_stats, name) for name in ('floor_overrides_from_run_config', 'resolve_floors'))
    functions.append((dark_verify, 'execute_witness'))
    from .dark_verify import _execute as execution
    execution._bind_original_differential_return(sys.modules[__name__])
    functions.extend((execution, name) for name, value in vars(execution).items()
                     if type(value) is FunctionType and value.__globals__ is vars(execution))
    _EXECUTOR_STATE = (execution, vars(execution), execution._EXECUTORS,
        tuple(execution._EXECUTORS.items()), execution._ORIGINAL_DIFFERENTIAL_RETURN,
        execution.execute_witness, execution.execute_witness.__code__,
        execution._original_differential_return, execution._original_differential_return.__code__,
        execution._ORIGINAL_DIFFERENTIAL_BINDING)

    from . import original_differential_admission as admission
    from . import knowledge_resume_batch_attempts as attempts
    from . import knowledge_resume_auxiliary as auxiliary
    functions.append((attempts, 'make_original_differential_observer'))
    functions.extend((admission, name) for name, value in vars(admission).items()
                     if type(value) is FunctionType and value.__globals__ is vars(admission))
    from .dark_verify import _types as witness_types
    if (dark_verify.DarkWitnessSpec is not witness_types.DarkWitnessSpec
            or dark_verify.DarkVerifyResult is not witness_types.DarkVerifyResult):
        raise ValueError('differential_original_witness_type_epoch')
    from . import knowledge_runtime, review_cycle, primary_review_input
    _DIFFERENTIAL_IMPLEMENTATION_CLASSES = tuple(
        (vars(mod), name, vars(mod)[name]) for mod, name in (
            (primary_review_input, 'PrimaryReviewInput'),
            (knowledge_runtime, 'AuditKnowledgeRuntime'),
            (review_cycle, 'KnowledgeCycle'),
            (module, 'OrchestratorConfig'),
            (module, 'OrchestratorResult'),
            (module, 'ReviewOutcome'),
            (admission, '_PendingDifferential'),
            (dark_verify, 'DarkWitnessSpec'),
            (dark_verify, 'DarkVerifyResult'),
            (witness_types, 'DarkWitnessSpec'),
            (witness_types, 'DarkVerifyResult'),
            (attempts, '_OriginalDifferentialObservation'),
            (attempts, '_OriginalBatchObservation'),
            (auxiliary, '_OriginalAuxiliaryObservation')))
    _COPY_CACHE_CUSTODY=_initialize_original_copy_caches(
        tuple(row[2] for row in _DIFFERENTIAL_IMPLEMENTATION_CLASSES)
        +tuple(value for value in tuple(dict.values(globals())) if type(value) is type
            and type(type.__getattribute__(value,'__module__')) is str
            and type.__getattribute__(value,'__module__')==__name__))
    _WITNESS_TYPES = tuple((cls, names, tuple(type.__getattribute__(cls, '__dict__').items()))
        for cls, names in ((witness_types.DarkWitnessSpec,
            ('finding_key','file','function','language','module_path','args','kwargs','expected_return',
             'expected_exception','expected_crash','expected_sanitizer','lang_config','rationale')),
            (witness_types.DarkVerifyResult,
            ('finding_key','verdict','language','actual_return','actual_exception','match_detail',
             'oracle_reliability','observed_status','violation_observed'))))
    from . import ordinary_primary_publication as g
    from core.coverage import ordinary_commit
    from dataclasses import fields
    primary_layout = g._capture_g_layout(primary_review_input.PrimaryReviewInput,
        tuple(field.name for field in fields(primary_review_input.PrimaryReviewInput)))
    reader = g._read_g_fields
    if reader is not ordinary_commit._read_g_fields:
        raise ValueError('differential_original_primary_reader_epoch')
    _PRIMARY_INPUT_READER = (primary_layout, vars(g), reader, reader.__code__, reader.__globals__,
                             reader.__defaults__, reader.__kwdefaults__, reader.__closure__, ordinary_commit._ABSENT)
    functions.extend(((g,'_read_g_fields'),(ordinary_commit,'_read_g_fields')))
    from . import ordinary_primary_publication as original_g
    from types import MemberDescriptorType, GetSetDescriptorType
    _MATERIAL_CUSTODY=(vars(original_g),original_g._TICKETS,original_g._DERIVED,
        original_g._LAYOUTS[original_g._Processing],original_g._LAYOUTS[original_g._TicketPin],
        original_g._LAYOUTS[original_g._OUTCOME_TYPE],MemberDescriptorType,GetSetDescriptorType)
    functions.extend((original_g,name) for name in (
        'original_processing_return','original_collector_fields','_ticket'))
    _FUNCTION_PINS = tuple((vars(mod), name, vars(mod)[name], vars(mod)[name].__code__,
                            vars(mod)[name].__globals__, vars(mod)[name].__defaults__,
                            vars(mod)[name].__kwdefaults__, vars(mod)[name].__closure__)
                           for mod, name in functions)
    from . import ordinary_primary_publication as g
    import sys
    _G_HELPERS = g._DIFFERENTIAL_READERS
    g.bind_original_differential_definition(sys.modules[__name__])
    return original


def _original_frame(name):
    import sys
    frame = sys._getframe(2)
    from . import ordinary_primary_publication as g
    run, codes = _ORIGINAL_RUN, _ORIGINAL_CODES
    if not ((_dg_arguments:=()),(_dg_keywords:={}),(_dg_namespace:=(_DifferentialModuleType.__getattribute__(g,'__dict__') if type(g) is _DifferentialModuleType else (_ for _ in ()).throw(ValueError('differential_original_G_module_changed')))),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_G_HELPERS),(_dg_profiles[6][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5] or run is not _ORIGINAL_RUN or codes is not _ORIGINAL_CODES:
        raise ValueError('differential_original_definition_changed')
    if (_ORIGINAL_RUN is None or _ORIGINAL_RUN[0].__code__ is not _ORIGINAL_RUN[1]
            or frame.f_globals is not _ORIGINAL_RUN[2]
            or frame.f_code is not (_ORIGINAL_RUN[1] if name == 'run' else _ORIGINAL_CODES[name])):
        raise ValueError('differential_not_original_frame')
    return frame


def _definitions_current():
    from . import ordinary_primary_publication as g
    state = _EXECUTOR_STATE
    from types import ModuleType, FunctionType
    if type(state) is not tuple or len(state) != 10:
        return False
    module, namespace, executors, entries, selected, producer, producer_code, returned, return_code, return_binding = state
    if (type(module) is not ModuleType or type(namespace) is not dict
            or any(type(key) is not str for key in dict.keys(namespace))
            or ModuleType.__getattribute__(module, '__dict__') is not namespace
            or dict.get(namespace, '_EXECUTORS') is not executors or type(executors) is not dict
            or len(executors) != len(entries) or any(type(key) is not str for key in dict.keys(executors))
            or any(dict.get(executors, key) is not value for key, value in entries)
            or dict.get(namespace, '_ORIGINAL_DIFFERENTIAL_RETURN') is not selected
            or dict.get(namespace, '_ORIGINAL_DIFFERENTIAL_BINDING') is not return_binding
            or type(producer) is not FunctionType or dict.get(namespace, 'execute_witness') is not producer
            or producer.__code__ is not producer_code or producer.__globals__ is not namespace
            or type(returned) is not FunctionType or dict.get(namespace, '_original_differential_return') is not returned
            or returned.__code__ is not return_code or returned.__globals__ is not namespace):
        return False
    return (((_dg_arguments:=()),(_dg_keywords:={}),(_dg_namespace:=(_DifferentialModuleType.__getattribute__(g,'__dict__') if type(g) is _DifferentialModuleType else (_ for _ in ()).throw(ValueError('differential_original_G_module_changed')))),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_G_HELPERS),(_dg_profiles[6][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5] and _ORIGINAL_RUN is not None and _ORIGINAL_RUN[0].__code__ is _ORIGINAL_RUN[1]
            and all(type(namespace) is dict and all(type(key) is str for key in dict.keys(namespace))
                    and dict.get(namespace, name) is function
                    and function.__code__ is code and function.__globals__ is original_globals
                    and function.__defaults__ is defaults and function.__kwdefaults__ is keywords
                    and function.__closure__ is closure
                    for namespace, name, function, code, original_globals, defaults, keywords, closure in _FUNCTION_PINS))


def capture_original_differential(runtime, result, config, lead, selected_members):
    frame = _original_frame('run')
    if (frame.f_locals.get('result') is not result or frame.f_locals.get('config') is not config
            or frame.f_locals.get('lead') is not lead
            or frame.f_locals.get('executed_members') is not selected_members):
        raise DifferentialSelectionRefused('differential_original_selection_arguments_changed')
    if not _definitions_current():
        raise DifferentialSelectionRefused('differential_original_definition_changed')
    return _selection(runtime, result, config, config.inventory, lead, selected_members)


@contextmanager
def _selection(runtime, result, config, checklist, lead, selected_members):
    from .knowledge_resume_runtime_hooks import original_controller, checkpoint_preflight_unlocked
    from .assessment_publication import _RUN_OWNER_LOCK
    from . import ordinary_primary_publication as g
    from .primary_review_input import _material
    from .refutation_source import capture_source_identity
    checkpoint_preflight_unlocked(runtime)
    controller = original_controller(runtime)
    client = config.llm_budget_client
    if (controller is None or runtime._accounting_config is not config
            or type(lead) is not dict or type(selected_members) is not list
            or not 1 <= len(selected_members) <= 8 or not _definitions_current()):
        raise DifferentialSelectionRefused('differential_original_family_unavailable')
    trace = {'lead': lead, 'members': selected_members}
    cs, ts, rows = None, _tree(trace), _occurrences(checklist)
    selected = []
    for descriptor in (lead, *selected_members):
        if type(descriptor) is not dict:
            raise DifferentialSelectionRefused('differential_member_shape')
        file, name, line = descriptor.get('file'), descriptor.get('function'), descriptor.get('line')
        if type(file) is not str or type(name) is not str or type(line) is not int or line < 1:
            raise DifferentialSelectionRefused('differential_member_occurrence')
        matches = [row for row in rows if row[2][:2] == (file, name)
                   and type(row[6]) is str and row[6] in ('function', 'method')]
        if len(matches) != 1 or not matches[0][2][2] <= line <= matches[0][3]:
            raise DifferentialSelectionRefused('differential_member_ambiguous')
        selected.append(matches[0])
    if len({row[2] for row in selected}) != len(selected):
        raise DifferentialSelectionRefused('differential_duplicate_member')
    acknowledgements = tuple(((_dg_arguments:=(runtime,config,row[2],)),(_dg_keywords:={}),(_dg_namespace:=(_DifferentialModuleType.__getattribute__(g,'__dict__') if type(g) is _DifferentialModuleType else (_ for _ in ()).throw(ValueError('differential_original_G_module_changed')))),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_G_HELPERS),(_dg_profiles[5][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5]
                             for row in selected)
    originals = tuple(g._g_read(ack, 'owner') for ack in acknowledgements)
    generations = tuple(owner.generation for owner in originals)
    facts = _capture_namespace(runtime, config, client, originals, controller)
    members = []
    from .orchestrator import OrchestratorResult
    if type(result) is not OrchestratorResult or type(result.outcomes) is not list:
        raise DifferentialSelectionRefused('differential_original_result_type')
    with result._lock:
        result_list = result.outcomes
        for row, ack, owner, generation in zip(selected, acknowledgements, originals, generations):
            outcome = g._g_read(ack, 'outcome')
            matches = [value for value in result_list if value is outcome]
            if len(matches) != 1 or matches[0] is not outcome:
                raise DifferentialSelectionRefused('differential_actual_result_missing_or_copied')
            receipt = g._g_read(g._g_read(ack, 'ticket'), 'receipt')
            # This is a PrimaryReviewInput, not a G-owned record. Its class
            # and exact C storage are captured once at original enrollment;
            # no global G layout registration or retired-scope revival.
            binding = _PRIMARY_INPUT_READER
            if (not _definitions_current() or binding is not _PRIMARY_INPUT_READER
                    or type(binding) is not tuple or len(binding) != 9):
                raise ValueError('differential_original_primary_reader_changed')
            layout, namespace, reader, code, reader_globals, defaults, keywords, closure, absent = binding
            if (type(namespace) is not dict or any(type(key) is not str for key in dict.keys(namespace))
                    or type(reader) is not _DifferentialFunctionType
                    or dict.get(namespace,'_read_g_fields') is not reader
                    or reader.__code__ is not code or reader.__globals__ is not reader_globals
                    or reader.__defaults__ is not defaults or reader.__kwdefaults__ is not keywords
                    or reader.__closure__ is not closure):
                raise ValueError('differential_original_primary_reader_changed')
            projected = reader(receipt,layout)
            # Repeat original layout/custody after the last delegated reader.
            # Snapshot corruption may not mint a different context/source; a
            # changed class property must be refused before any getter runs.
            from types import GetSetDescriptorType
            if (not _definitions_current() or binding is not _PRIMARY_INPUT_READER
                    or type(layout) is not tuple or len(layout) != 6):
                raise ValueError('differential_original_primary_reader_changed')
            cls, names, mro, descriptor, slots, observed = layout
            if (type(receipt) is not cls or type.__getattribute__(cls,'__mro__') is not mro
                    or slots is not None or type(descriptor) is not GetSetDescriptorType
                    or descriptor.__name__ != '__dict__'
                    or not any(base is descriptor.__objclass__ for base in mro)):
                raise ValueError('differential_original_primary_storage_changed')
            for declaring, name, original in observed:
                dictionary = type.__getattribute__(declaring,'__dict__')
                if (any(type(key) is not str for key in dictionary)
                        or (name in dictionary and dictionary[name] is not original)
                        or (name not in dictionary and original is not absent)):
                    raise ValueError('differential_original_primary_storage_changed')
            if (type(projected) is not dict or len(projected) != len(names)
                    or any(type(key) is not str for key in dict.keys(projected))
                    or any(not dict.__contains__(projected,name) for name in names)):
                raise ValueError('differential_original_primary_projection_changed')
            actual = GetSetDescriptorType.__get__(descriptor,receipt,cls)
            if type(actual) is not dict or len(actual)>512:
                raise ValueError('differential_original_primary_storage_changed')
            pairs = tuple(dict.items(actual))
            if len(pairs)>512 or any(type(key) is not str for key,value in pairs):
                raise ValueError('differential_original_primary_storage_changed')
            captured = dict(pairs)
            if (any(not dict.__contains__(captured,name) for name in names)
                    or any(dict.__getitem__(captured,name) is not dict.__getitem__(projected,name) for name in names)):
                raise ValueError('differential_original_primary_projection_changed')
            context, origin, source = (dict.__getitem__(captured,name) for name in ('context','origin','source'))
            if (origin.line_end != row[3] or source.source_identity is None
                    or capture_source_identity(source.root, source.file) != source.source_identity
                    or dict.__getitem__(captured,'runtime') is not runtime
                    or dict.__getitem__(captured,'config') is not config
                    or dict.__getitem__(captured,'owner') is not owner):
                raise DifferentialSelectionRefused('differential_original_source_unavailable')
            members.append(_DifferentialMember(row[2], context, _material(context), origin,
                owner, generation, source, ack))
    physical = tuple((member.source.source_identity.version[:2], member.key[2], row[3])
                     for member, row in zip(members, selected))
    if len(set(physical)) != len(physical):
        raise DifferentialSelectionRefused('differential_duplicate_physical_member')
    family = _OriginalDifferential(_SEAL, runtime, config, client, checklist, trace, members,
                                   tuple(range(len(members))))
    family.result = result
    family.original_result_list = result_list
    with _RUN_OWNER_LOCK, runtime._assessment_owners.lock, runtime._lock, _LOCK:
        _POLICIES[family] = (runtime._policy, _policy_values(runtime,config), type(runtime.deadline), runtime.deadline,
            tuple((member.key, ref(cycle) if cycle is not None else None, cycle.max_model_calls if cycle is not None else None,
                cycle.max_continuations if cycle is not None else None,
                type(cycle.deadline) if cycle is not None else None,
                cycle.deadline if cycle is not None else None) for member in members
                for cycle in (runtime._cycles.get(member.key),)))
        _RESULT_PINS[family] = (result, result_list,
            tuple(g._g_read(member.acknowledgement, 'outcome') for member in members))
        _ISSUED[family] = (runtime, config, client, family.store, runtime._foundation_namespace,
            runtime._assessment_owners, family.members, family.keys, family.work_id,
            family.closed, cs, ts, tuple(selected), checklist, trace, family.steps,
            config.target_path, config.out_dir, facts)
        if _pure(runtime, family) is None:
            raise DifferentialSelectionRefused('differential_final_selection_changed')
    try:
        if _measure_differential(runtime, family) is not family:
            raise DifferentialSelectionRefused('differential_source_selection_changed')
        yield family
    finally:
        import sys
        primary = sys.exception()
        def retire():
            family.closed.set()
            with _LOCK:
                for pointer in tuple(_BOOKED.data):
                    if type(pointer) is ref and pointer() is family:
                        _BOOKED.data.pop(pointer,None)
                for mapping in (_ISSUED, _SCOPES, _OBSERVERS, _PROMPTS, _COUNTER_RECEIPTS, _RESULT_PINS):
                    mapping.pop(family, None)
        _cleanup_with_primary((retire,), primary)


def _book_original_differential_known_fees(family):
    """Book incurred reported SDK spend once, even on subsequent refusal.

    Unreported/unknown usage is never treated as zero or as settled spend.
    The SDK store remains authoritative; this is the existing result/phase
    projection, not another debit or a per-beneficiary price multiplication.
    """
    from math import isfinite
    from .attempt_reservations import AttemptReservations
    if (type(family) is not _OriginalDifferential or type(_ISSUED) is not WeakKeyDictionary
            or type(_RESULT_PINS) is not WeakKeyDictionary or type(_BOOKED) is not WeakKeyDictionary):
        raise ValueError('differential_known_fee_original_definition_changed')
    issued_rows = [(pointer,value) for pointer,value in _ISSUED.data.items()
                   if type(pointer) is ref and pointer() is family]
    result_rows = [value for pointer,value in _RESULT_PINS.data.items()
                   if type(pointer) is ref and pointer() is family]
    if len(issued_rows) != 1 or len(result_rows) != 1:
        raise ValueError('differential_known_fee_issuance_missing')
    pointer, issued = issued_rows[0]
    result_pin = result_rows[0]
    if type(issued) is not tuple or len(issued) != 19 or type(result_pin) is not tuple or len(result_pin) != 3:
        raise ValueError('differential_known_fee_issuance_missing')
    store, work = issued[3], issued[8]
    if type(store) is not AttemptReservations or type(work) is not str:
        raise ValueError('differential_known_fee_store_changed')
    with store._lock:
        reported = []
        for row in store._rows.values():
            if type(row) is not dict or type(row.get('work_id')) is not str:
                raise ValueError('differential_known_fee_store_shape')
            if row['work_id'] != work or row.get('billing_state') != 'reported':
                continue
            attempt, cost = row.get('attempt_id'), row.get('cost_usd')
            tokens_in, tokens_out = row.get('tokens_in'), row.get('tokens_out')
            if (type(attempt) is not str or type(cost) not in (int,float) or not isfinite(cost) or cost < 0
                    or type(tokens_in) is not int or tokens_in < 0
                    or type(tokens_out) is not int or tokens_out < 0):
                raise ValueError('differential_known_fee_receipt_shape')
            reported.append((attempt,cost,tokens_in,tokens_out))
    result = result_pin[0]
    for attempt, cost, tokens_in, tokens_out in reported:
        with _LOCK, result._lock:
            booked = _BOOKED.data.get(pointer, frozenset())
            if type(booked) is not frozenset or any(type(value) is not str for value in booked):
                raise ValueError('differential_known_fee_projection_shape')
            if attempt in booked:
                continue
            # Burn projection ownership before its optional phase callback.
            # A failed callback cannot authorize a retry/double fee booking.
            _BOOKED.data[pointer] = booked | {attempt}
            previous = result.total_cost_usd
            if type(previous) not in (int,float) or not isfinite(previous) or previous < 0:
                raise ValueError('differential_known_fee_result_shape')
            result.total_cost_usd = previous + cost
        from .cost_tracker import PhaseCostLedger
        if type(result.cost_tracker) is not PhaseCostLedger:
            raise ValueError('differential_known_fee_ledger_type')
        result.cost_tracker.record_call('differential', cost_usd=cost,
                                       tokens_in=tokens_in, tokens_out=tokens_out)


def _finish_original_differential_accounting(family, primary):
    def check():
        with _LOCK:
            receipts = _COUNTER_RECEIPTS.get(family, ())
            observer = _OBSERVERS.get(family)
        if not receipts:
            return
        if observer is None:
            raise ValueError('differential_unobserved_reservation')
        with observer._lock:
            attempts = tuple((key, dict(value['identity']), value['receipt'],
                              value['pending'], value['returned'])
                             for key, value in observer._accepted.items())
        controller = _ISSUED[family][-1][0]
        actual = {(controller.namespace, row.sequence, row.digest) for row in receipts}
        if (len(actual) != len(receipts) or len(attempts) != len(receipts)
                or {row[2] for row in attempts} != actual
                or any(row[3] or not row[4] for row in attempts)):
            raise ValueError('differential_attempt_association_unknown')
        with family.store._lock:
            work = {key: value for key, value in family.store._rows.items()
                    if value.get('work_id') == family.work_id}
            if (family.store.gap or set(work) != {row[0] for row in attempts}
                    or any(value.get('billing_state') != 'reported' for value in work.values())):
                raise ValueError('differential_attempt_billing_unknown')
    try:
        check()
    except BaseException:
        _mark_differential_unknown(family.runtime, family)
        raise


def propose_original_differential(family, prompt, system):
    frame = _original_frame('run')
    if frame.f_locals.get('_family') is not family:
        raise ValueError('differential_proposal_not_original_selected_family')
    from .knowledge_calls import observed_client, KnowledgeCallRefused
    from core.atomic_fs import write_bytes_atomically
    if (type(prompt) is not str or type(system) not in (str, type(None))
            or len(prompt.encode()) + len((system or '').encode()) > 512 * 1024
            or _measure_differential(family.runtime, family) is not family
            or family in _PROPOSALS or not _definitions_current()):
        raise KnowledgeCallRefused('differential_proposal_dispatch_refused')
    material = {'prompt': prompt, 'system': system or ''}
    family.prompt = (prompt, system, _tree(material, byte_limit=512*1024+32), material)
    _PROMPTS[family] = family.prompt
    try:
        with _original_differential_scope(family):
            response = observed_client(family.client, purpose='differential_proposal').generate(
                prompt, system_prompt=system or None)
            text = response.content
            if type(text) is not str or len(text.encode()) > 256 * 1024:
                raise KnowledgeCallRefused('differential_proposal_body_unavailable')
    finally:
        # The completed proposal is DATA. Retire its actual SDK scope without
        # reusing it for relation retry or publication; family source pins live
        # only until the enclosing original differential pass exits.
        with _LOCK:
            _SCOPES.pop(family, None)
            _OBSERVERS.pop(family, None)
            family.scope = None
            family.observer = None

    # Actual SDK/store retains one price; these rows never duplicate per-member spend.
    payload = {'schema_version': 1, 'role': 'differential_proposal_not_witness_authority',
        'authoritative': False, 'source_verified': False, 'work_id': family.work_id,
        'members': list(_differential_journal_members(family.runtime, family)),
        'request': material, 'response': text}
    raw = (json.dumps(payload, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False) + '\n').encode()
    if len(raw) > 2 * 1024 * 1024:
        raise KnowledgeCallRefused('differential_proposal_retention_limit')
    relative = 'differential-proposals/' + family.work_id[13:] + '.json'
    write_bytes_atomically(Path(family.config.out_dir) / relative, raw,
                           root=family.config.out_dir, replace=False, mode=0o600)
    from core.source import open_regular_beneath
    stream = open_regular_beneath(family.config.out_dir, relative, 'rb')
    if stream is None:
        raise KnowledgeCallRefused('differential_proposal_readback_unavailable')
    with stream:
        if stream.read(len(raw) + 1) != raw:
            raise KnowledgeCallRefused('differential_proposal_readback_changed')
    if _measure_differential(family.runtime, family) is not family or not _definitions_current():
        raise KnowledgeCallRefused('differential_family_changed_after_proposal')
    _PROPOSALS[family] = (relative, raw, text)
    return text


def original_differential_execution_current(family, spec):
    from .dark_verify import DarkWitnessSpec
    if type(family) is not _OriginalDifferential or type(spec) is not DarkWitnessSpec:
        return False
    return (family in _PROPOSALS and _definitions_current()
            and _measure_differential(family.runtime, family) is family
            and sum(member.key[:2] == (spec.file, spec.function) for member in family.members) == 1)


@dataclass(frozen=True, eq=False)
class _Execution:
    family: object
    spec: object
    spec_pin: tuple
    frame: object


def _witness_fields(value, cls):
    # Original declaring class/dictionary metadata is captured at enrollment.
    # Read a C dictionary snapshot, never dynamic dataclass Field objects or
    # a caller-supplied class/property, and reject foreign keys before lookup.
    from types import GetSetDescriptorType
    row = next((row for row in _WITNESS_TYPES if cls is row[0]), None)
    if row is None or type(value) is not cls:
        raise ValueError('differential_not_original_witness_type')
    _, names, original = row
    dictionary = type.__getattribute__(cls, '__dict__')
    if (len(dictionary) != len(original)
            or any(dictionary.get(name) is not held for name, held in original)
            or type(dictionary.get('__dict__')) is not GetSetDescriptorType):
        raise ValueError('differential_original_witness_storage_changed')
    source = GetSetDescriptorType.__get__(dictionary['__dict__'], value, cls)
    if type(source) is not dict:
        raise ValueError('differential_original_witness_storage_changed')
    snapshot = dict.copy(source)
    if (len(snapshot) != len(names) or any(type(key) is not str for key in dict.keys(snapshot))
            or any(not dict.__contains__(snapshot,name) for name in names)):
        raise ValueError('differential_original_witness_field_shape')
    result = {name:dict.__getitem__(snapshot,name) for name in names}
    return result, _tree(result, byte_limit=2*1024*1024)


def begin_original_differential_execution(family, spec):
    frame = _original_frame('_observe')
    from .dark_verify import DarkWitnessSpec
    if (not original_differential_execution_current(family, spec)
            or frame.f_locals.get('spec') is not spec):
        raise ValueError('differential_original_execution_inputs_changed')
    _, pin = _witness_fields(spec, DarkWitnessSpec)
    gate = _Execution(family, spec, pin, frame)
    return _execution_scope(gate)


@contextmanager
def _execution_scope(gate):
    # The actual observation frame is retained only for this synchronous call;
    # neither saved DATA nor any persistent receipt retains a frame/runtime.
    selected = _EXECUTOR_STATE[4]
    if selected.get() is not None:
        raise ValueError('differential_nested_witness_execution')
    _EXECUTIONS[gate] = (gate.family, gate.spec, gate.spec_pin, gate.frame)
    token = selected.set(gate)
    try:
        yield gate
    finally:
        import sys
        primary = sys.exception()
        _cleanup_with_primary((lambda: selected.reset(token),
                               lambda: _EXECUTIONS.pop(gate, None),
                               lambda: _EXECUTION_PINS.pop(gate, None)), primary)


def capture_original_differential_witness_return(gate, value):
    import sys
    from .dark_verify import DarkWitnessSpec, DarkVerifyResult
    from types import FrameType
    state = _EXECUTOR_STATE
    held = (_EXECUTIONS.get(gate) if type(gate) is _Execution
            and type(_EXECUTIONS) is WeakKeyDictionary else None)
    if (not _definitions_current() or type(held) is not tuple or len(held) != 4
            or held[0] is not gate.family or held[1] is not gate.spec
            or held[2] is not gate.spec_pin or held[3] is not gate.frame
            or state[4].get() is not gate or gate in _EXECUTION_PINS
            or type(gate.frame) is not FrameType
            or sys._getframe(1).f_code is not state[8]
            or sys._getframe(1).f_globals is not state[1]
            or sys._getframe(2).f_code is not state[6]
            or sys._getframe(2).f_globals is not state[1]
            or sys._getframe(2).f_back is not gate.frame
            or gate.frame.f_code is not _ORIGINAL_CODES['_observe']
            or gate.frame.f_globals is not _ORIGINAL_RUN[2]
            or sys._getframe(2).f_locals.get('spec') is not gate.spec):
        raise ValueError('differential_not_original_witness_return')
    _, spec_pin = _witness_fields(gate.spec, DarkWitnessSpec)
    data, pin = _witness_fields(value, DarkVerifyResult)
    if spec_pin != gate.spec_pin or not original_differential_execution_current(gate.family, gate.spec):
        raise ValueError('differential_original_witness_source_changed')
    # Record the original producer object BEFORE its RETURN callback. No
    # DTO/JSON reload, copy or later mutation may issue the observation.
    _EXECUTION_PINS[gate] = (value, pin, data)


def retain_original_differential_witness(family, spec, witness, *, gate, member, file):
    _original_frame('_observe')
    from .dark_verify import DarkVerifyResult, DarkWitnessSpec
    from core.atomic_fs import write_bytes_atomically
    if (type(spec) is not DarkWitnessSpec or type(witness) is not DarkVerifyResult
            or not original_differential_execution_current(family, spec)
            or (file, member) != (spec.file, spec.function)):
        raise ValueError('differential_original_witness_unavailable')
    held = (_EXECUTION_PINS.get(gate) if type(gate) is _Execution
            and type(_EXECUTION_PINS) is WeakKeyDictionary else None)
    if (type(held) is not tuple or len(held) != 3 or held[0] is not witness
            or gate.family is not family or gate.spec is not spec
            or _EXECUTOR_STATE[4].get() is not gate
            or gate.frame is not __import__('sys')._getframe(1)
            or _witness_fields(spec, DarkWitnessSpec)[1] != gate.spec_pin
            or _witness_fields(witness, DarkVerifyResult)[1] != held[1]):
        raise ValueError('differential_original_witness_return_changed')
    rows = _WITNESSES.get(family, ())
    if len(rows) >= 128:
        raise ValueError('differential_witness_retention_limit')
    spec_data, _ = _witness_fields(spec,DarkWitnessSpec)
    data, _ = _witness_fields(witness,DarkVerifyResult)
    projection = next(row for row in _differential_journal_members(family.runtime, family)
                      if tuple(row['unit'][:2]) == (file, member))
    material = {'schema_version': 1, 'role': 'differential_witness_observation_not_authority',
        'authoritative': False, 'source_verified': False, 'work_id': family.work_id,
        'execution': len(rows), 'member': projection, 'spec': spec_data, 'witness': data}
    _tree(material, byte_limit=2*1024*1024)
    raw = (json.dumps(material, sort_keys=True, ensure_ascii=False,
                      separators=(',', ':'), allow_nan=False) + '\n').encode()
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError('differential_witness_retention_limit')
    relative = 'differential-witnesses/' + family.work_id[13:] + '/' + str(len(rows)) + '.json'
    write_bytes_atomically(Path(family.config.out_dir) / relative, raw,
                           root=family.config.out_dir, replace=False, mode=0o600)
    from core.source import open_regular_beneath
    stream = open_regular_beneath(family.config.out_dir, relative, 'rb')
    if stream is None:
        raise ValueError('differential_witness_readback_unavailable')
    with stream:
        if stream.read(len(raw) + 1) != raw:
            raise ValueError('differential_witness_readback_changed')
    if not original_differential_execution_current(family, spec):
        raise ValueError('differential_family_changed_after_witness')
    if (_EXECUTION_PINS.get(gate) is not held
            or _witness_fields(spec, DarkWitnessSpec)[1] != gate.spec_pin
            or _witness_fields(witness, DarkVerifyResult)[1] != held[1]
            or not _definitions_current()):
        raise ValueError('differential_witness_changed_after_retention')
    _WITNESSES[family] = rows + ((relative, raw, gate.spec_pin, held[1], spec, witness),)
    return witness


def inherit_original_differential_observations(family, prior):
    _original_frame('run')
    if (_measure_differential(family.runtime, family) is not family
            or _measure_differential(prior.runtime, prior) is not prior
            or family.keys != prior.keys or family.result is not prior.result):
        raise ValueError('differential_relation_family_changed')
    _WITNESSES[family] = _WITNESSES.get(prior, ())
    _RELATION_PRIORS[family] = ref(prior)


def _produced_rows_current(rows):
    from .dark_verify import DarkWitnessSpec, DarkVerifyResult
    return (type(rows) is tuple and len(rows) <= 128
        and all(type(row) is tuple and len(row) == 6
            and type(row[0]) is str and type(row[1]) is bytes
            and _witness_fields(row[4], DarkWitnessSpec)[1] == row[2]
            and _witness_fields(row[5], DarkVerifyResult)[1] == row[3]
            for row in rows))


def _independent_directional_evidence(family, stamp):
    """Repeat directional rules using only genuine closed producer leaves.

    Parsed proposals/new specs are comparison DATA. Every consumed observation
    must match an independently retained actual execution object and pin. A
    mutable LeadVerdict/MetamorphicVerdict is never publication permission.
    """
    from . import differential
    from .consistency_stats import floor_overrides_from_run_config, resolve_floors
    from .dark_verify import DarkWitnessSpec, DarkVerifyResult, language_for_file
    proposal = _PROPOSALS.get(family)
    rows = _WITNESSES.get(family, ())
    if not _definitions_current() or proposal is None or not _produced_rows_current(rows):
        return False
    try:
        floors = resolve_floors(floor_overrides_from_run_config(family.config.out_dir))
    except ValueError:
        floors = resolve_floors(None)
    floor = floors.value(differential.DIMENSION_FLOOR_KEY[family.trace['lead']['dimension']])
    if type(floor) is not int or floor < 1:
        return False
    used = set()
    unbuilt = object()

    def observe(member, vector):
        spec = differential.build_member_spec(
            finding_key=f"{member.key[0]}:{member.key[1]}", file=member.key[0],
            function=member.key[1], language=language_for_file(member.key[0]) or '',
            vector=vector, target_root=family.config.target_path)
        if spec is None:
            return unbuilt
        if type(spec) is not DarkWitnessSpec:
            return None
        pin = _witness_fields(spec, DarkWitnessSpec)[1]
        matches = [index for index, row in enumerate(rows) if index not in used and row[2] == pin]
        if not matches:
            return None
        index = matches[0]
        used.add(index)
        data, current = _witness_fields(rows[index][5], DarkVerifyResult)
        if current != rows[index][3]:
            return None
        status = data['observed_status']
        if type(status) is not str or status not in ('returned', 'exception'):
            return None
        value = data['actual_return'] if status == 'returned' else data['actual_exception']
        return (status, value) if type(value) is str else None

    def family_verdict(text):
        parsed = differential.parse_vector_response(text)
        if parsed is None:
            return 'inconclusive'
        contract, vectors = parsed
        verdicts = []
        for vector in vectors:
            deviant = observe(family.members[0], vector)
            peers = [value for member in family.members[1:]
                     if (value := observe(member, vector)) is not unbuilt]
            if deviant is None or deviant is unbuilt or any(peer is None for peer in peers) or len(peers) < differential.MIN_CONFORMING_EXECUTED:
                verdicts.append(('inconclusive', 0))
                continue
            if contract == 'return-equivalence':
                same = all(peer == deviant for peer in peers)
                verdicts.append(('agrees' if same or all(peer[0] == 'exception' for peer in peers)
                                 and deviant[0] == 'exception' else 'nondirectional', len(peers)))
            elif contract in ('accept-reject-equivalence', 'exception-parity'):
                if deviant[0] == 'returned' and all(peer[0] == 'exception' for peer in peers):
                    verdicts.append(('confirmed', len(peers)))
                elif all(peer[0] == deviant[0] for peer in peers):
                    verdicts.append(('agrees', len(peers)))
                else:
                    verdicts.append(('nondirectional', len(peers)))
            else:
                return 'inconclusive'
        # Original fold uses the FIRST confirming vector's own executed set;
        # a later larger vector cannot lend its peers to an earlier decision.
        confirming = next((count for verdict, count in verdicts if verdict == 'confirmed'), None)
        if confirming is not None:
            return 'confirmed' if confirming >= floor else 'below-floor'
        if any(verdict == 'nondirectional' for verdict, count in verdicts):
            return 'nondirectional'
        if any(verdict == 'agrees' for verdict, count in verdicts):
            return 'agrees'
        return 'inconclusive'

    if stamp == 'differential:confirmed':
        allowed = family_verdict(proposal[2]) == 'confirmed'
    elif stamp == 'differential:relation-violation':
        prior_pointer = _RELATION_PRIORS.get(family)
        prior = prior_pointer() if type(prior_pointer) is ref else None
        if prior is None or _measure_differential(prior.runtime, prior) is not prior:
            return False
        prior_proposal = _PROPOSALS.get(prior)
        if prior_proposal is None or family_verdict(prior_proposal[2]) not in ('agrees', 'nondirectional'):
            return False
        relation = differential.parse_relation_response(proposal[2])
        if relation is None or relation.differ is None:
            return False
        plan = [relation.pairs[0][0], relation.pairs[0][0], *relation.differ]
        for pair in relation.pairs:
            plan.extend(pair)
        observations = [observe(family.members[0], vector) for vector in plan]
        if (any(value is None or value is unbuilt for value in observations)
                or observations[0] != observations[1] or observations[2] == observations[3]):
            return False
        index = next((index for index in range(len(relation.pairs))
                      if observations[4+2*index] != observations[5+2*index]), None)
        if index is None:
            return False
        deciding = relation.pairs[index]
        pairs = [(observe(member, deciding[0]), observe(member, deciding[1])) for member in family.members[1:]]
        pairs = [pair for pair in pairs if pair[0] is not unbuilt and pair[1] is not unbuilt]
        # A retained peer execution error poisons the relation, as does one
        # disagreeing peer. Missing/unexecuted specs cannot supply quorum.
        allowed = (len(pairs) >= differential.MIN_CONFORMING_EXECUTED
                   and all(left is not None and right is not None and left == right for left, right in pairs))
    else:
        return False
    return (allowed and _definitions_current() and _produced_rows_current(rows)
            and _WITNESSES.get(family) is rows and _PROPOSALS.get(family) is proposal
            and _measure_differential(family.runtime, family) is family)


@dataclass(frozen=True, eq=False)
class _Promotion:
    family: object
    before: object
    after: object
    material: object
    sources: tuple
    files: tuple
    scope: object
    foundation: tuple
    stamp: str


def stage_original_differential_promotion(family, outcome, stamp, checked_by):
    frame = _original_frame('_promote')
    from . import ordinary_primary_publication as g
    from .review_input_scope import ReviewInputScope, MAX_LIVE_INPUTS
    from .review_context_inputs import _snapshot, merge_context_inputs, context_inputs_record_digest
    if (type(family) is not _OriginalDifferential or family not in _PROPOSALS
            or not _WITNESSES.get(family) or not _definitions_current()
            or _measure_differential(family.runtime, family) is not family
            or frame.f_locals.get('lead') is not family.trace['lead']
            or stamp not in ('differential:confirmed', 'differential:relation-violation')
            or (stamp, checked_by) not in (('differential:confirmed', 'differential:family'),
                                           ('differential:relation-violation', 'differential:metamorphic'))
            or not _independent_directional_evidence(family, stamp)):
        raise ValueError('differential_not_actual_directional_publication')
    deviant = family.members[0]
    if outcome is not g._g_read(deviant.acknowledgement, 'outcome'):
        raise ValueError('differential_copied_or_unacknowledged_deviant')
    before_material = g._material(outcome)
    after = g._copy_outcome(outcome)
    previous = g._g_read(outcome,'evidence_tool') or ''
    from .evidence_grade import is_tool_evidence
    expected_evidence = (previous if stamp in previous else
        previous + '+' + stamp if previous and is_tool_evidence(previous) else stamp)
    after.evidence_tool = expected_evidence
    after.status = 'finding'
    inputs = []
    manifests = []
    for member in family.members:
        original = g._g_read(member.acknowledgement, 'outcome')
        scope = original.review_input_scope
        if scope is not None:
            if type(scope) is not ReviewInputScope:
                raise ValueError('differential_original_input_scope_unavailable')
            inputs.extend(scope.inputs)
        inputs.append(member.source)
        manifests.append((original.review_result.get('review_claims') or {}).get('source_inputs'))
    unique = {}
    for source in inputs:
        key = (source.root_label, source.root, source.file)
        if key in unique and unique[key].source_identity != source.source_identity:
            raise ValueError('differential_conflicting_source_inputs')
        unique[key] = source
    inputs = tuple(unique.values())
    if len(inputs) > MAX_LIVE_INPUTS:
        raise ValueError('differential_source_input_budget')
    target_manifest = _snapshot({(source.root_label, source.file, source.source_identity.sha256)
                                 for source in inputs}, True, version=2)
    manifest = merge_context_inputs(*manifests, target_manifest)
    digest = context_inputs_record_digest(manifest)
    if digest is None:
        raise ValueError('differential_source_manifest_unavailable')
    scope = ReviewInputScope(deviant.origin, digest, inputs, assessment=None)
    original_review = g._g_read(outcome,'review_result')
    history = {**(original_review.get('review_claims') or {}), 'source_inputs': manifest}
    expected_review = {**original_review, 'review_claims': history}
    expected_review_pin = g._g_builtin_pin(expected_review)
    after.review_input_scope = scope
    after.review_result = expected_review
    files = tuple((Path(family.config.out_dir), row[0], row[1]) for row in _WITNESSES[family])
    proposal = _PROPOSALS[family]
    files += ((Path(family.config.out_dir), proposal[0], proposal[1]),)
    prior_pointer = _RELATION_PRIORS.get(family)
    prior_family = prior_pointer() if type(prior_pointer) is ref else None
    if stamp == 'differential:relation-violation':
        prior_proposal = _PROPOSALS.get(prior_family) if prior_family is not None else None
        if prior_proposal is None:
            raise ValueError('differential_original_relation_proposal_missing')
        files += ((Path(family.config.out_dir), prior_proposal[0], prior_proposal[1]),)
    foundation = (_ISSUED[family][-1], family.runtime._policy,
        family.config.unit_model_call_limit, family.config.study_job_call_limit,
        type(family.runtime.deadline), family.runtime.deadline)
    from core.coverage.ordinary_commit import KEY
    installed_review = {**expected_review, 'review_claims':{name:value for name,value in history.items() if name != KEY}}
    installed_review_pin = g._g_builtin_pin(installed_review)
    after_material = g._material(after)
    prior_fields, next_fields = dict(before_material[4]), dict(after_material[4])
    allowed = {'status','evidence_tool','review_result'}
    if (set(prior_fields) != set(next_fields)
            or any(prior_fields[name] != next_fields[name] for name in prior_fields if name not in allowed)
            or next_fields['status'] != g._g_builtin_pin('finding')
            or next_fields['evidence_tool'] != g._g_builtin_pin(expected_evidence)
            or next_fields['review_result'] != expected_review_pin
            or after_material[1] is not scope or after_material[2] is not before_material[2]
            or after_material[3] is not before_material[3]):
        raise ValueError('differential_original_projection_changed')
    proof = _Promotion(family, outcome, after, before_material, family.members, files,
                       scope, foundation, stamp)
    _PROOFS[proof] = (id(family), id(outcome), id(after), before_material, files, scope,
                      after_material, None, foundation, _WITNESSES[family], proposal, installed_review_pin)
    if not original_differential_promotion_current(proof, None, physical=True):
        raise ValueError('differential_promotion_final_source_changed')
    return proof


def _installed_projection_current(ticket, material):
    from . import ordinary_primary_publication as g
    from core.coverage.ordinary_commit import KEY
    from types import FunctionType
    import sys
    value = g._g_read(ticket,'outcome')
    if g._same_material(value,material):
        return True
    current = g._material(value)
    expected_fields, current_fields = dict(material[4]), dict(current[4])
    if (set(expected_fields) != set(current_fields)
            or current[1] is not material[1] or current[2] is not material[2]
            or current[3] is not material[3]):
        return False
    # Original maps and C descriptors are cold-captured independently of the
    # reader's mutable globals. Capture every consumed occurrence BEFORE it.
    material_custody=_MATERIAL_CUSTODY
    original_state=g._DIFFERENTIAL_STATE_CUSTODY
    if (type(material_custody) is not tuple or len(material_custody)!=8
            or type(original_state) is not tuple or len(original_state)!=8
            or original_state[7] is not _G_HELPERS or type(original_state[2]) is not tuple
            or any(type(row) is not tuple or len(row)!=2 or type(row[0]) is not str for row in original_state[2])
            or not any(row[0]=='_MATERIAL_CUSTODY' and row[1] is material_custody for row in original_state[2])):
        return False
    namespace,tickets,derived,ticket_layout,pin_layout,outcome_layout,member_type,dictionary_type=material_custody
    if (type(namespace) is not dict or any(type(key) is not str for key in dict.keys(dict.copy(namespace)))
            or dict.get(namespace,'_TICKETS') is not tickets or dict.get(namespace,'_DERIVED') is not derived
            or type(tickets) is not dict or type(derived) is not dict
            or len(tickets)>65536 or len(derived)>65536
            or any(type(key) is not int for key in dict.keys(dict.copy(tickets)))
            or any(type(key) is not int for key in dict.keys(dict.copy(derived)))
            or type(ticket) is not ticket_layout[0] or type(value) is not outcome_layout[0]):
        return False
    ticket_before=tuple(member_type.__get__(slot,ticket,ticket_layout[0]) for slot in ticket_layout[4])
    ticket_pin=ticket_before[ticket_layout[1].index('_pin')]
    if type(ticket_pin) is not pin_layout[0]:return False
    pin_before=tuple(member_type.__get__(slot,ticket_pin,pin_layout[0]) for slot in pin_layout[4])
    ticket_entry=dict.get(tickets,id(ticket));derived_entry=dict.get(derived,id(value))
    if (type(ticket_entry) is not tuple or len(ticket_entry)!=2
            or type(ticket_entry[0]) is not ref or ticket_entry[0]() is not ticket
            or type(ticket_entry[1]) is not tuple or len(ticket_entry[1])!=4
            or type(ticket_entry[1][0]) is not ref or ticket_entry[1][0]() is not ticket_pin
            or type(ticket_entry[1][1]) is not tuple or len(ticket_entry[1][1])!=9
            or any(type(item) is not int for item in ticket_entry[1][1])
            or type(ticket_entry[1][2]) is not tuple or len(ticket_entry[1][2])!=3
            or any(type(item) is not int for item in ticket_entry[1][2])
            or type(derived_entry) is not tuple or len(derived_entry)!=2
            or type(derived_entry[0]) is not ref or derived_entry[0]() is not value
            or type(derived_entry[1]) is not ref or derived_entry[1]() is not ticket):
        return False
    nodes=65536
    def closed(item,depth=0):
        nonlocal nodes
        nodes-=1
        if nodes<0 or depth>80:return False
        kind=type(item)
        if kind is tuple:return len(item)<=8192 and all(closed(child,depth+1) for child in item)
        if kind is type:return any(item is known for known in (str,int,float,bool,tuple,list,dict,type(None)))
        if kind is str:return len(item)<=1024*1024
        if kind is int:return -2**256<item<2**256
        if kind is float:return item==item and item!=float('inf') and item!=-float('inf')
        return kind is bool or item is None
    if not closed(ticket_entry[1][3]):return False
    raw=dictionary_type.__get__(outcome_layout[3],value,outcome_layout[0])
    if type(raw) is not dict or len(raw)>512 or any(type(key) is not str for key in dict.keys(dict.copy(raw))):
        return False
    raw_before=tuple(dict.items(raw))
    descriptor_before=ticket_before[ticket_layout[1].index('descriptor')]
    descriptor_pin=g._g_builtin_pin(descriptor_before)
    def final():
        # Pure type/primitive/C-field repeats after ALL original delegates.
        # No new live snapshot becomes an independent authorization baseline.
        if (_MATERIAL_CUSTODY is not material_custody
                or type(namespace) is not dict or any(type(key) is not str for key in dict.keys(dict.copy(namespace)))
                or dict.get(namespace,'_TICKETS') is not tickets or dict.get(namespace,'_DERIVED') is not derived
                or type(tickets) is not dict or type(derived) is not dict or len(tickets)>65536 or len(derived)>65536
                or any(type(key) is not int for key in dict.keys(dict.copy(tickets)))
                or any(type(key) is not int for key in dict.keys(dict.copy(derived)))
                or dict.get(tickets,id(ticket)) is not ticket_entry or dict.get(derived,id(value)) is not derived_entry
                or not all(member_type.__get__(slot,ticket,ticket_layout[0]) is item for slot,item in zip(ticket_layout[4],ticket_before))
                or not all(member_type.__get__(slot,ticket_pin,pin_layout[0]) is item for slot,item in zip(pin_layout[4],pin_before))
                or dictionary_type.__get__(outcome_layout[3],value,outcome_layout[0]) is not raw
                or len(raw)!=len(raw_before) or any(type(key) is not str for key in dict.keys(dict.copy(raw)))
                or any(dict.get(raw,name) is not item for name,item in raw_before)):
            return False
        for layout in (ticket_layout,pin_layout,outcome_layout):
            kind=layout[0]
            if type.__getattribute__(kind,'__mro__') is not layout[2]:return False
            if layout[3] is None:
                if any(type.__getattribute__(kind,'__dict__').get(name) is not slot for name,slot in zip(layout[1],layout[4])):return False
            elif (type.__getattribute__(layout[3].__objclass__,'__dict__').get('__dict__') is not layout[3]
                    and not (type(layout[3]) is dictionary_type and layout[3].__name__=='__dict__'
                        and layout[3].__objclass__ is object
                        and any(type.__getattribute__(base,'__dict__').get('__dict__') is layout[3] for base in layout[2]))):return False
        budget=65536
        def same(item,pin,depth=0):
            nonlocal budget
            budget-=1
            if budget<0 or depth>64 or type(pin) is not tuple or len(pin)!=2:return False
            kind,expected=pin
            if type(item) is not kind:return False
            if kind is dict:
                if type(expected) is not tuple or len(item)!=len(expected) or any(type(key) is not str for key in dict.keys(dict.copy(item))):return False
                return all(type(key) is str and dict.__contains__(item,key) and same(dict.__getitem__(item,key),child,depth+1) for key,child in expected)
            if kind is tuple or kind is list:
                return type(expected) is tuple and len(item)==len(expected) and all(same(child,pin,depth+1) for child,pin in zip(item,expected))
            if kind is str or kind is int or kind is float or kind is bool or kind is type(None):
                return type(expected) is kind and item==expected
            return False
        if not same(descriptor_before,descriptor_pin):return False
        for name,pin in current[4]:
            item=dict.get(raw,name)
            if type(item) is set or type(item) is frozenset:
                if len(item)>256 or any(type(child) is not str for child in item):return False
                item=sorted(item)
            if not same(item,pin):return False
        return True
    # Definition-captured original G readers/producers, never live callbacks.
    custody=g._DIFFERENTIAL_STATE_CUSTODY
    if (type(custody) is not tuple or len(custody) != 8 or custody[7] is not _G_HELPERS
            or type(custody[2]) is not tuple
            or any(type(row) is not tuple or len(row) != 2 or type(row[0]) is not str for row in custody[2])
            or not any(row[0] == '_FUNCTION_PINS' and row[1] is _FUNCTION_PINS for row in custody[2])
            or not any(row[0] == '_MATERIAL_CUSTODY' and row[1] is material_custody for row in custody[2])
            or type(_FUNCTION_PINS) is not tuple
            or any(type(row) is not tuple or len(row) != 8 or type(row[1]) is not str for row in _FUNCTION_PINS)):
        return False
    profiles = tuple(row for row in _FUNCTION_PINS
        if row[0] is vars(g) and row[1] in (
            'original_processing_return','original_collector_fields','_ticket'))
    if len(profiles) != 3:
        return False
    if not all(type(row[2]) is FunctionType and type(row[0]) is dict
            and all(type(key) is str for key in dict.keys(row[0]))
            and dict.get(row[0],row[1]) is row[2] and row[2].__code__ is row[3]
            and row[2].__globals__ is row[4] and row[2].__defaults__ is row[5]
            and row[2].__kwdefaults__ is row[6] and row[2].__closure__ is row[7]
            for row in profiles):
        return False
    reader = profiles[2]
    if reader[1] != '_ticket':
        return False
    issued = reader[2](value)
    if not all(type(row[2]) is FunctionType and type(row[0]) is dict
            and all(type(key) is str for key in dict.keys(row[0]))
            and dict.get(row[0],row[1]) is row[2] and row[2].__code__ is row[3]
            and row[2].__globals__ is row[4] and row[2].__defaults__ is row[5]
            and row[2].__kwdefaults__ is row[6] and row[2].__closure__ is row[7]
            for row in profiles):
        return False
    if issued is not ticket:
        return False
    # Parse only the already closed immutable pin. A candidate descriptor is
    # removed from this comparison only after its actual original G issuer is
    # established below; no arbitrary live history field is ignored.
    review = current_fields['review_result']
    if type(review) is not tuple or len(review) != 2 or review[0] is not dict:
        return False
    stripped=[];found=False
    for name, child in review[1]:
        if name == 'review_claims':
            if type(child) is not tuple or len(child) != 2 or child[0] is not dict:
                return False
            rows=[]
            for key,item in child[1]:
                if key == KEY:
                    found=True
                else:
                    rows.append((key,item))
            child=(dict,tuple(rows))
        stripped.append((name,child))
    if not found or (dict,tuple(stripped)) != expected_fields['review_result']:
        return False
    review_value=g._g_read(value,'review_result')
    if (type(review_value) is not dict or len(review_value)>1024
            or any(type(key) is not str for key in dict.keys(dict.copy(review_value)))):
        return False
    history=dict.get(review_value,'review_claims')
    if (type(history) is not dict or len(history)>1024
            or any(type(key) is not str for key in dict.keys(dict.copy(history)))):
        return False
    descriptor=dict.get(history,KEY)
    if type(descriptor) is not dict:
        return False
    g._g_builtin_pin(descriptor)
    descriptor_fields=dict.copy(descriptor)
    if any(type(key) is not str for key in dict.keys(descriptor_fields)):
        return False
    stage=g._g_read(ticket,'stage')
    if type(stage) is not str:
        return False
    # The existing G ticket pin authenticates completed producer transitions.
    # This is checked only after preserving all independent semantic fields.
    if (stage in ('processed','writing','committed','acknowledged')
            and descriptor is g._g_read(ticket,'descriptor')
            and g._same_material(value,g._g_read(ticket,'material'))
            and all(expected_fields[name] == current_fields[name] for name in expected_fields
                if name not in ('review_result','function_qualified','weaknesses','verification_tier'))):
        return all(type(row[2]) is FunctionType and type(row[0]) is dict and all(type(key) is str for key in dict.keys(row[0])) and dict.get(row[0],row[1]) is row[2] and row[2].__code__ is row[3] and row[2].__globals__ is row[4] and row[2].__defaults__ is row[5] and row[2].__kwdefaults__ is row[6] and row[2].__closure__ is row[7] for row in profiles) and final()
    # Before the G CAS, the candidate is not yet in the authenticated ticket.
    # Require the exact live original producer and its independently captured
    # pre/post material, including the exact candidate descriptor object.
    frame=sys._getframe(1)
    for _ in range(16):
        if frame is None:
            break
        selected=next((row for row in profiles[:2]
            if frame.f_code is row[3] and frame.f_globals is row[4]),None)
        if selected is not None:
            local=frame.f_locals
            if local.get('ticket') is not ticket or local.get('outcome') is not value:
                return False
            if selected[1] == 'original_processing_return':
                entry=local.get('entry_material');complete=local.get('complete')
                return (stage == 'processing' and descriptor is local.get('value')
                    and g._g_builtin_pin(dict.get(descriptor_fields,'processed_material')) == g._g_builtin_pin(material[0])
                    and type(entry) is tuple and len(entry) == 5
                    and entry[1] is material[1] and entry[2] is material[2] and entry[3] is material[3]
                    and g._pin_tree(entry[4]) == g._pin_tree(material[4])
                    and type(complete) is tuple and len(complete) == 5
                    and g._same_material(value,complete)
                    and all(expected_fields[name] == current_fields[name]
                        for name in expected_fields if name != 'review_result')
                    and all(type(row[2]) is FunctionType and type(row[0]) is dict and all(type(key) is str for key in dict.keys(row[0])) and dict.get(row[0],row[1]) is row[2] and row[2].__code__ is row[3] and row[2].__globals__ is row[4] and row[2].__defaults__ is row[5] and row[2].__kwdefaults__ is row[6] and row[2].__closure__ is row[7] for row in profiles) and final())
            if stage != 'processed':
                return False
            prior=g._g_read(ticket,'material')
            prior_fields=dict(prior[4])
            candidate=local.get('value')
            actual=local.get('material') if candidate is descriptor else local.get('after')
            expected_qualification=local.get('expected_qualification')
            expected_weaknesses=local.get('expected_weaknesses')
            return ((descriptor is g._g_read(ticket,'descriptor') or descriptor is candidate)
                and type(actual) is tuple and len(actual) == 5 and g._same_material(value,actual)
                and current_fields['function_qualified'] == g._g_builtin_pin(expected_qualification)
                and (current_fields['weaknesses'] == prior_fields['weaknesses']
                    if expected_weaknesses is None else current_fields['weaknesses'] == g._g_builtin_pin(expected_weaknesses))
                and all(expected_fields[name] == current_fields[name] for name in expected_fields
                    if name not in ('review_result','function_qualified','weaknesses'))
                and all(type(row[2]) is FunctionType and type(row[0]) is dict and all(type(key) is str for key in dict.keys(row[0])) and dict.get(row[0],row[1]) is row[2] and row[2].__code__ is row[3] and row[2].__globals__ is row[4] and row[2].__defaults__ is row[5] and row[2].__kwdefaults__ is row[6] and row[2].__closure__ is row[7] for row in profiles) and final())
        frame=frame.f_back
    return False


def original_differential_promotion_current(proof, ticket, *, physical):
    from . import ordinary_primary_publication as g
    if type(proof) is not _Promotion:
        return False
    state = _PROOFS.get(proof)
    if (type(state) is not tuple or len(state) not in (12,13)
            or state[0] != id(proof.family) or state[1] != id(proof.before)
            or state[2] != id(proof.after) or state[4] is not proof.files
            or state[5] is not proof.scope or state[8] is not proof.foundation
            or not _definitions_current()
            or not _policy_current(proof.family)
            or not g._same_material(proof.after, state[6])
            or _WITNESSES.get(proof.family) is not state[9]
            or _PROPOSALS.get(proof.family) is not state[10]
            or not _produced_rows_current(state[9])):
        return False
    family = proof.family
    foundation = proof.foundation
    if (type(foundation) is not tuple or len(foundation) != 6
            or family.runtime._policy is not foundation[1]
            or type(family.config.unit_model_call_limit) is not int
            or family.config.unit_model_call_limit != foundation[2]
            or type(family.config.study_job_call_limit) is not type(foundation[3])
            or family.config.study_job_call_limit != foundation[3]
            or type(family.runtime.deadline) is not foundation[4]
            or family.runtime.deadline != foundation[5]
            or type(family.runtime._unknown_calls) is not set
            or any(member.key in family.runtime._unknown_calls for member in proof.sources)
            or not _namespace_current(family.runtime, family.config, family.client,
                tuple(member.owner for member in proof.sources), foundation[0])):
        return False
    if (family.runtime._closed or family.runtime._accounting_config is not family.config
            or family.config._verdicts_finalized or not family.runtime._assessment_owners.active
            or any(member.owner.registry is not family.runtime._assessment_owners
                   or member.owner.config is not family.config
                   or member.owner.generation != member.owner_generation
                   or member.owner.registry.current.get(member.key) is not member.owner
                   for member in proof.sources)):
        return False
    if ticket is None:
        if (state[7] is not None or not g._same_material(proof.before, state[3])
                or not ((_dg_arguments:=(proof.sources[0].acknowledgement,)),(_dg_keywords:={}),(_dg_namespace:=(_DifferentialModuleType.__getattribute__(g,'__dict__') if type(g) is _DifferentialModuleType else (_ for _ in ()).throw(ValueError('differential_original_G_module_changed')))),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_G_HELPERS),(_dg_profiles[1][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5]):
            return False
    elif (len(state) != 13 or type(state[7]) is not ref or state[7]() is not ticket
            or not _installed_projection_current(ticket,state[12])):
        return False
    # Peers must keep their exact original current G ACK. The deviant is the
    # one original predecessor replaced by THIS bound synchronous transition.
    if any(not ((_dg_arguments:=(member.acknowledgement,)),(_dg_keywords:={}),(_dg_namespace:=(_DifferentialModuleType.__getattribute__(g,'__dict__') if type(g) is _DifferentialModuleType else (_ for _ in ()).throw(ValueError('differential_original_G_module_changed')))),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_G_HELPERS),(_dg_profiles[1][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5]
           for member in proof.sources[1:]):
        return False
    if physical:
        if not _remeasure_namespace(family.runtime, family, foundation[0]):
            return False
        if not proof.scope.current(family.config.target_path):
            return False
        from core.source import open_regular_beneath
        for root, relative, raw in proof.files:
            stream = open_regular_beneath(root, relative, 'rb')
            if stream is None:
                return False
            with stream:
                if stream.read(len(raw) + 1) != raw:
                    return False
        if any(not ((_dg_arguments:=(member.acknowledgement,)),(_dg_keywords:={}),(_dg_namespace:=(_DifferentialModuleType.__getattribute__(g,'__dict__') if type(g) is _DifferentialModuleType else (_ for _ in ()).throw(ValueError('differential_original_G_module_changed')))),(_dg_custody:=(dict.get(_dg_namespace,'_DIFFERENTIAL_STATE_CUSTODY') if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace))) else (_ for _ in ()).throw(ValueError('differential_original_G_namespace_changed')))),(_dg_profiles:=_G_HELPERS),(_dg_profiles[2][2](*_dg_arguments,**_dg_keywords) if (type(_dg_namespace) is dict and all(type(_dg_key) is str for _dg_key in dict.keys(_dg_namespace)) and type(_dg_custody) is tuple and len(_dg_custody)==8 and type(_dg_profiles) is tuple and len(_dg_profiles)==7 and _dg_profiles is _dg_custody[7] and dict.get(_dg_namespace,'_DIFFERENTIAL_READERS') is _dg_profiles and all(type(_dg_row) is tuple and len(_dg_row)==8 and _dg_row[0] is _dg_namespace and type(_dg_row[1]) is str and type(_dg_row[2]) is _DifferentialFunctionType and dict.get(_dg_namespace,_dg_row[1]) is _dg_row[2] and _dg_row[2].__code__ is _dg_row[3] and _dg_row[2].__globals__ is _dg_namespace and _dg_row[2].__defaults__ is _dg_row[4] and _dg_row[2].__kwdefaults__ is _dg_row[5] and _dg_row[2].__closure__ is _dg_row[6] and (_dg_row[6] is None or (len(_dg_row[6])==len(_dg_row[7]) and all(_dg_cell.cell_contents is _dg_value for _dg_cell,_dg_value in zip(_dg_row[6],_dg_row[7])))) for _dg_row in _dg_profiles)) else (_ for _ in ()).throw(ValueError('differential_original_G_reader_changed'))))[5]
               for member in proof.sources[1:]):
            return False
        return original_differential_promotion_current(proof, ticket, physical=False)
    return True


def bind_original_differential_transition(proof, ticket):
    import sys
    from . import ordinary_generation_transition as generations
    if (sys._getframe(1).f_code is not generations._install_original_postprocessing.__code__
            or not original_differential_promotion_current(proof, None, physical=True)):
        raise ValueError('differential_transition_not_original_installer')
    from . import ordinary_primary_publication as g
    state = _PROOFS[proof]
    value = g._g_read(ticket,'outcome')
    actual = g._material(value)
    expected, fields = dict(state[6][4]), dict(actual[4])
    if (set(expected) != set(fields)
            or any(fields[name] != expected[name] for name in expected if name != 'review_result')
            or fields['review_result'] != state[11]
            or actual[1] is not proof.scope or actual[2] is not state[6][2]
            or actual[3] is not state[6][3]):
        raise ValueError('differential_original_installed_projection_changed')
    _PROOFS[proof] = (*state[:7], ref(ticket), *state[8:], actual)


def publish_original_differential_promotion(proof):
    _original_frame('_retain_and_apply')
    if not original_differential_promotion_current(proof, None, physical=True):
        raise ValueError('differential_prepublication_changed')
    from .ordinary_generation_transition import install_original_differential_postprocessing
    result = proof.family.result
    value = install_original_differential_postprocessing(proof)
    # Original installer writes a genuine signed successor ACK before exposing
    # the new result. No copied saved row or proposal can create this return.
    from . import ordinary_primary_publication as g
    committed = g.require_original_completion_or_publication(value)
    from .assessment_publication import _RUN_OWNER_LOCK
    runtime = proof.family.runtime
    owner = proof.sources[0].owner
    ticket = g._ticket(value)
    with _RUN_OWNER_LOCK, owner.registry.lock, runtime._lock, g._LOCK, _LOCK, result._lock:
        if (not original_differential_promotion_current(proof, ticket, physical=False)
                or not g._processed_pure(ticket, value)
                or result.outcomes is not proof.family.original_result_list
                or owner.registry.primary_publications.get(owner.occurrence) is not committed):
            raise ValueError('differential_final_publication_changed')
        matches = [index for index, outcome in enumerate(result.outcomes) if outcome is proof.before]
        if len(matches) != 1:
            raise ValueError('differential_actual_result_changed_before_publication')
        result.outcomes[matches[0]] = value
        if proof.before.status != 'finding':
            result.findings += 1
            field = {'dark': 'dormant', 'dormant': 'dormant', 'suspicious': 'suspicious',
                     'clean': 'clean', 'error': 'errors'}.get(proof.before.status)
            if field is not None:
                setattr(result, field, getattr(result, field) - 1)
    return value


def require_original_differential_publisher(proof):
    import sys
    from . import ordinary_generation_transition as generations
    if (sys._getframe(1).f_code is not generations.install_original_differential_postprocessing.__code__
            or type(proof) is not _Promotion or proof not in _PROOFS):
        raise ValueError('differential_original_publisher_required')
    caller = sys._getframe(2)
    if caller.f_code is not publish_original_differential_promotion.__code__:
        raise ValueError('differential_original_publication_callsite_required')
