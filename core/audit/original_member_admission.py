"""Proposed original shared-member transaction; no installation or qualification.

The producer argument is accepted only by the original private issuer in the
companion module. DTOs/ordinary study tokens are never an admission route.
"""
from contextlib import ExitStack
from time import monotonic


def reserve_original_members(runtime, producer, *, deadline_monotonic):
    from .original_glance_members import _issued_batch_current, _measure_batch
    from .knowledge_resume_runtime_hooks import (
        checkpoint_preflight_unlocked, original_controller,
    )
    from .knowledge_resume_normal import original_work_blocked
    from .assessment_publication import _RUN_OWNER_LOCK
    checkpoint_preflight_unlocked(runtime)
    controller = original_controller(runtime)
    if controller is None:
        raise ValueError("original_member_controller_unavailable")
    # No unverified descriptive unit list selects locks or the durable row.
    snapshot = _issued_batch_current(runtime, producer)
    if snapshot is None:
        return False
    keys = snapshot.keys
    if not keys or len(keys) > 256 or any(original_work_blocked(runtime,k) for k in keys):
        return False
    with ExitStack() as stack:
        for key in sorted(keys):
            stack.enter_context(controller.metadata_gate(key))
        controller._current()
        physical = _measure_batch(runtime, producer)
        with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock:
            if physical is not snapshot or _issued_batch_current(runtime,producer) is not snapshot:
                return False
            if runtime._closed or monotonic() >= runtime.deadline:
                return False
            before = {}
            policies = {}
            units = []
            for key in keys:
                floor = controller.state.floor(key)
                cycle = runtime._cycles.get(key)
                count = runtime._calls.get(key,0)
                limit = cycle.max_model_calls if cycle is not None else runtime._policy["max_model_calls"]
                if (type(limit) is not int or limit < 0 or type(count) is not int or count < floor["calls"]
                        or floor["unknown"] or key in runtime._unknown_calls
                        or count + 1 + runtime._study_reserved_calls(key) > limit):
                    return False
                before[key] = count
                policies[key] = (cycle,limit,None if cycle is None else cycle.max_continuations,
                                 None if cycle is None else cycle.deadline)
                units.append({"unit":list(key),"calls":count+1,
                              "rounds":floor["rounds"],"unknown":False})
            original_policy = runtime._policy
            policy_limit = original_policy["max_model_calls"]
        store = controller.config.llm_budget_client._attempt_reservation_store
        if store.gap or store.pending():
            return False
        # Producer-owned original Scope/SDK identity and intent are recorded by
        # the companion before this one all-member reservation, never per-unit.
        try:
            receipt = controller._append("consumption_reserved", {
                "units":units,"jobs":[],"work_id":snapshot.work_id,
                "accounting_sequence":store._sequence,
            }, deadline_monotonic)
        except BaseException as primary:
            # Neither lower-bound retention nor writer poisoning may prevent
            # the other independent denial, or mask an original terminal.
            _failed_reservation_cleanup(runtime,controller,keys,before,primary,
                                        poison=True)
            raise
        try:
            physical = _measure_batch(runtime, producer)
            with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock:
                stale = (physical is not snapshot
                    or _issued_batch_current(runtime,producer) is not snapshot
                    or runtime._closed or monotonic() >= runtime.deadline
                    or runtime._policy is not original_policy
                    or runtime._policy["max_model_calls"] != policy_limit
                    or any(runtime._calls.get(key,0) != before[key]
                        or type(runtime._calls.get(key,0)) is not int
                        or key in runtime._unknown_calls
                        or runtime._cycles.get(key) is not policies[key][0]
                        or ((policies[key][0].max_model_calls,policies[key][0].max_continuations,
                            policies[key][0].deadline) != policies[key][1:] if policies[key][0] is not None
                            else runtime._policy["max_model_calls"] != policies[key][1])
                        or before[key]+1+runtime._study_reserved_calls(key)>policies[key][1]
                        for key in keys))
                if stale:
                    # A durable reservation is consumed even when the private CAS
                    # cannot complete. All beneficiaries become unknown together.
                    _retain_consumed_unknown(runtime,controller,keys,before)
                    return False
                for key in keys:
                    runtime._calls[key] = before[key]+1
            # Exact receipt is retained by the original batch observer, not copied
            # into caller JSON or converted to publication/answer authority.
            producer._capture_original_receipt(receipt)
            return True
        except BaseException as primary:
            _failed_reservation_cleanup(runtime,controller,keys,before,primary,
                                        poison=False)
            raise



def _retain_consumed_unknown(runtime,controller,keys,before):
    """Caller holds Runtime lock; retain lower bounds, never invent exact usage."""
    runtime._unknown_calls.update(keys)
    for key in keys:
        floor=controller.state.floor(key)["calls"]
        current=runtime._calls.get(key,0)
        # An invalid current count is still UNKNOWN; the durable reservation
        # supplies a lower bound, never a repaired exact-count authority.
        if type(current) is not int or current<0:
            current=0
        runtime._calls[key]=max(current,before[key]+1,floor)


def _failed_reservation_cleanup(runtime,controller,keys,before,primary,*,poison):
    """Attempt independent denials; preserve original protected interruption.

    This does not refund an uncertain durable reservation. An ordinary primary
    yields only to the first protected cleanup terminal, never diagnostics.
    """
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    errors=[]
    try:
        with runtime._lock:
            _retain_consumed_unknown(runtime,controller,keys,before)
    except BaseException as error:
        errors.append((error,BaseException.__traceback__.__get__(error)))
    if poison:
        try:
            with controller._lock:
                controller._poisoned=True
        except BaseException as error:
            errors.append((error,BaseException.__traceback__.__get__(error)))
    def protected(error):
        return not isinstance(error,Exception) or isinstance(error,
            (LLMBudgetExceededError,LLMCallAdmissionRefused))
    for error,_ in errors:  # type: ignore[misc]  # CPython permits rebinding this cleared except-local.
        try:
            BaseException.add_note(primary,
                "Independent original member reservation cleanup was uncertain")
        except BaseException:
            pass
    if not protected(primary):
        selected=next((item for item in errors if protected(item[0])),None)
        if selected is not None:
            raise BaseException.with_traceback(selected[0],selected[1]) from primary
