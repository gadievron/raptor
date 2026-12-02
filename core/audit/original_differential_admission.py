"""Original differential all-member reservation; proposed, unimported and unqualified.

Only the companion's genuine private differential registry supplies members. Physical
source/namespace measurements never run while a metadata gate is held. Journal
storage performs its own original-writer custody checks under its owned lock.
"""
from contextlib import ExitStack
from contextvars import ContextVar
from dataclasses import dataclass
from math import isfinite
from threading import RLock
from time import monotonic
from weakref import WeakKeyDictionary


@dataclass(frozen=True, eq=False)
class _PendingDifferential:
    # The weak runtime registry's VALUE must not retain that runtime through
    # flow.runtime or controller.config if an interrupted release leaves a
    # conservative in-flight barrier. Ticket identity and exact keys suffice.
    keys: tuple


_PENDING = WeakKeyDictionary()  # type: WeakKeyDictionary
_PENDING_LOCK = RLock()


def _time_value(value):
    return ((type(value) is int and value.bit_length() <= 63)
            or (type(value) is float and isfinite(value)))


def _original_deadline(value):
    # Only the retained original Runtime/Cycle deadline fields use +inf.
    return _time_value(value) or (type(value) is float and value == float('inf'))


def _cycle_policy(cycle):
    if cycle is None:
        return None
    calls, rounds, deadline = cycle.max_model_calls, cycle.max_continuations, cycle.deadline
    if (type(calls) is not int or calls < 0 or type(rounds) is not int or rounds < 0
            or not _original_deadline(deadline)):
        raise ValueError("original_differential_cycle_policy_invalid")
    return (calls, rounds, type(deadline), deadline)


def _claim(runtime, ticket):
    # Caller holds Runtime lock. This is an in-flight exclusion, not authority.
    with _PENDING_LOCK:
        current = _PENDING.setdefault(runtime, {})
        if any(key in current for key in ticket.keys):
            return False
        for key in ticket.keys:
            current[key] = ticket
        return True


def _owns(runtime, ticket):
    with _PENDING_LOCK:
        current = _PENDING.get(runtime, {})
        return all(current.get(key) is ticket for key in ticket.keys)


def _release(runtime, ticket):
    with _PENDING_LOCK:
        current = _PENDING.get(runtime)
        if current is not None:
            for key in ticket.keys:
                if current.get(key) is ticket:
                    del current[key]
            if not current:
                _PENDING.pop(runtime, None)


def _retain_unknown(runtime, controller, keys, before):
    """Retain lower bounds only; caller holds Runtime lock, no filesystem IO."""
    runtime._unknown_calls.update(keys)
    for key in keys:
        floor = controller.state.floor(key)["calls"]
        current = runtime._calls.get(key, 0)
        if type(current) is not int or current < 0:
            current = 0
        runtime._calls[key] = max(current, before[key] + 1, floor)


def _cleanup(runtime, controller, ticket, before, *, attempted, committed, claimed, primary):
    """Attempt every release; first original terminal beats cleanup failures."""
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    faults = []
    def retain():
        with runtime._lock:
            _retain_unknown(runtime, controller, ticket.keys, before)
    def unknown():
        with runtime._lock:
            runtime._unknown_calls.update(ticket.keys)
    def release():
        with runtime._lock:
            _release(runtime, ticket)
    actions = ([retain, unknown] if attempted and not committed else [])
    if claimed:
        actions.append(release)
    for action in actions:
        try:
            action()
        except BaseException as error:
            faults.append((error, error.__traceback__))
    if faults and attempted:
        # Even an after-CAS ticket-release failure cannot be reported as a
        # known successful admission. Independently attempt this final barrier.
        try:
            unknown()
        except BaseException as error:
            faults.append((error, error.__traceback__))
    def terminal(error):
        return (not isinstance(error, Exception)
                or isinstance(error, (LLMBudgetExceededError, LLMCallAdmissionRefused)))
    selected = (primary, primary.__traceback__) if primary is not None else None
    if primary is None or not terminal(primary):
        selected = next((fault for fault in faults if terminal(fault[0])),
                        selected or (faults[0] if faults else None))
    if selected is not None and selected[0] is not primary:
        raise BaseException.with_traceback(*selected) from primary


def reserve_original_differential_members(runtime, flow, *, deadline_monotonic):
    from .original_differential_ownership import (_OriginalDifferential, _issued_differential_current,
        _measure_differential, _ACTIVE_DIFFERENTIAL)
    from .knowledge_resume_runtime_hooks import (
        checkpoint_preflight_unlocked, original_controller,
        selected_original_controller,
    )
    from .knowledge_resume_normal import original_work_blocked
    from .assessment_publication import _RUN_OWNER_LOCK

    if (type(flow) is not _OriginalDifferential or type(_ACTIVE_DIFFERENTIAL) is not ContextVar
            or _ACTIVE_DIFFERENTIAL.get() is not flow):
        return False
    if not _time_value(deadline_monotonic) or monotonic() >= deadline_monotonic:
        return False
    checkpoint_preflight_unlocked(runtime)
    controller = original_controller(runtime)  # Physical owner check OUTSIDE gates.
    if controller is None or _issued_differential_current(runtime, flow) is not flow:
        return False
    keys = flow.keys
    if (type(keys) is not tuple or not 1 <= len(keys) <= 256
            or any(type(key) is not tuple or len(key) != 3
                   or type(key[0]) is not str or type(key[1]) is not str
                   or type(key[2]) is not int or key[2] < 1 for key in keys)
            or keys != tuple(sorted(set(keys)))
            or any(original_work_blocked(runtime, key) for key in keys)):
        return False
    if _measure_differential(runtime, flow) is not flow:
        return False
    ticket = _PendingDifferential(keys)
    before = {}
    policies = {}
    floors = {}
    attempted = False
    claimed = False
    committed = False
    try:
        # No source/namespace callbacks in this gate interval. The append is
        # only the selected journal's owned authenticated persistence protocol.
        with ExitStack() as gates:
            for key in keys:
                gates.enter_context(controller.metadata_gate(key))
            with _RUN_OWNER_LOCK, runtime._assessment_owners.lock, runtime._lock:
                if (selected_original_controller(runtime) is not controller
                        or _issued_differential_current(runtime, flow) is not flow
                        or runtime._closed or controller._poisoned
                        or not _original_deadline(runtime.deadline)
                        or monotonic() >= min(runtime.deadline, deadline_monotonic)):
                    return False
                config_fields = vars(flow.config)
                configured_calls = dict.get(config_fields, 'unit_model_call_limit')
                configured_study = dict.get(config_fields, 'study_job_call_limit')
                if (type(configured_calls) is not int or configured_calls < 1
                        or configured_study is not None and
                        (type(configured_study) is not int or configured_study < 1)):
                    return False
                original_policy = runtime._policy
                if type(original_policy) is not dict:
                    return False
                policy_limit = original_policy["max_model_calls"]
                if type(policy_limit) is not int or policy_limit < 0 or policy_limit != configured_calls:
                    return False
                runtime_deadline = (type(runtime.deadline), runtime.deadline)
                units = []
                for key in keys:
                    floor = controller.state.floor(key)
                    cycle = runtime._cycles.get(key)
                    count = runtime._calls.get(key, 0)
                    limit = cycle.max_model_calls if cycle is not None else policy_limit
                    if (type(count) is not int or count < floor["calls"]
                            or type(limit) is not int or limit < 0 or floor["unknown"]
                            or key in runtime._unknown_calls
                            or count + 1 + runtime._study_reserved_calls(key) > limit):
                        return False
                    before[key] = count
                    floors[key] = floor["rounds"]
                    policies[key] = (cycle, limit, _cycle_policy(cycle))
                    units.append({"unit": list(key), "calls": count + 1,
                                  "rounds": floor["rounds"], "unknown": False})
                if not _claim(runtime, ticket):
                    return False
                claimed = True
            store = flow.store
            if store.gap or store.pending():
                return False
            attempted = True  # Lost append ACK cannot prove no durable effect.
            receipt = controller._append("consumption_reserved", {
                "units": units, "jobs": [], "work_id": flow.work_id,
                "accounting_sequence": store._sequence,
            }, deadline_monotonic)

        # Explicitly outside ALL metadata gates and semantic locks. The actual
        # durable floors and private in-flight ticket remain visible meanwhile.
        physical = _measure_differential(runtime, flow)
        with ExitStack() as gates:
            for key in keys:
                gates.enter_context(controller.metadata_gate(key))
            with _RUN_OWNER_LOCK, runtime._assessment_owners.lock, runtime._lock:
                stale = (physical is not flow or not _owns(runtime, ticket)
                    or selected_original_controller(runtime) is not controller
                    or _issued_differential_current(runtime, flow) is not flow
                    or runtime._closed or controller._poisoned
                    or not _original_deadline(runtime.deadline)
                    or (type(runtime.deadline), runtime.deadline) != runtime_deadline
                    or monotonic() >= min(runtime.deadline, deadline_monotonic)
                    or runtime._policy is not original_policy
                    or type(runtime._policy["max_model_calls"]) is not int
                    or runtime._policy["max_model_calls"] != policy_limit)
                for key in keys:
                    floor = controller.state.floor(key)
                    cycle, limit, policy = policies[key]
                    stale |= (type(runtime._calls.get(key, 0)) is not int
                        or runtime._calls.get(key, 0) != before[key]
                        or floor["calls"] != before[key] + 1
                        or floor["rounds"] != floors[key] or floor["unknown"]
                        or key in runtime._unknown_calls or runtime._cycles.get(key) is not cycle
                        or _cycle_policy(cycle) != policy
                        or before[key] + 1 + runtime._study_reserved_calls(key) > limit)
                stale |= (vars(flow.config) is not config_fields
                    or type(dict.get(config_fields, 'unit_model_call_limit')) is not int
                    or dict.get(config_fields, 'unit_model_call_limit') != configured_calls
                    or type(dict.get(config_fields, 'study_job_call_limit')) is not type(configured_study)
                    or dict.get(config_fields, 'study_job_call_limit') != configured_study
                    or _issued_differential_current(runtime, flow) is not flow)
                if stale:
                    _retain_unknown(runtime, controller, keys, before)
                    return False
                for key in keys:
                    runtime._calls[key] = before[key] + 1
        # The observer verifies original journal/RunLock custody physically.
        # Finish BOTH gate intervals before invoking this owned-storage check.
        _OriginalDifferential._capture_original_receipt(flow, receipt)
        committed = True
        return True
    finally:
        import sys
        _cleanup(runtime, controller, ticket, before, attempted=attempted,
                 committed=committed, claimed=claimed, primary=sys.exception())
