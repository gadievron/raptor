"""Substrate dispatch loop.

run_multi_model() is the only function consumers call. Everything else
in this module is private machinery.

Pipeline:
    1. Validate inputs (non-empty models, no duplicate model_name).
    2. Run task(model) in parallel via ThreadPoolExecutor.
    3. Collect raw outputs; classify model failures.
    4. Filter error entries (dicts with "error" key) before adapter sees them.
    5. adapter.merge() folds per-model results into a single item list.
    6. adapter.correlate() computes agreement signals over the merged list.
    7. Reviewers run in registration order, replacing items by id.
       ConditionalReviewer instances filter via should_review() first.
    8. Aggregator runs once over (merged, correlation), if configured.
    9. Cost gating: each reviewer/aggregator's cutoff_ratio is checked
       against cost_gate.budget_ratio() before invocation.

Cost-gate failure semantics (W36.B / F090):

  - **Transient failure** (``budget_ratio()`` raises an exception):
    gating is *suspended* for ``_GATE_RETRY_SECONDS`` (60s by default)
    then re-probed automatically. Subsequent invocations during the
    cooldown skip the gate (return ``False, None``). Recovery is
    announced via:

        logger.info("cost_gate: retrying budget_ratio() after %.0fs "
                    "transient-failure cooldown", ...)

    Operators monitoring cost-gate health should grep run logs for
    this string to detect cost-gate flapping.

  - **Permanent failure** (``budget_ratio()`` returns a non-numeric
    value — type-contract violation): gating is disabled for the rest
    of the run with a single ``logger.warning`` at the moment of
    disable. A wrong return type is a code bug, not a network
    hiccup, so automatic retry would not help.

  Transient exceptions are recoverable (network glitch, transient DB
  error in a backing CostGate impl); type-contract violations are
  not. The distinction lives at ``over_budget()`` below.
"""

import logging
import time
from collections import Counter
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeoutError
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING is True:
    from core.audit.original_panel_handoff import _PanelDispatchCleanup

from core.llm.multi_model.types import (
    Aggregator,
    ConditionalReviewer,
    CostGate,
    ItemAdapter,
    ModelHandle,
    MultiModelResult,
    Reviewer,
    TaskFn,
)

logger = logging.getLogger(__name__)

_GATE_RETRY_SECONDS = 60.0


def run_multi_model(
    task: TaskFn,
    models: Iterable[ModelHandle],
    adapter: ItemAdapter,
    *,
    reviewers: Iterable[Reviewer] | None = (),
    aggregator: Aggregator | None = None,
    cost_gate: CostGate | None = None,
    max_parallel: int = 3,
    # Panel wall-clock budget (seconds). 600 covers the observed worst
    # honest panel member (deep-reasoning models on large findings run
    # several minutes); raising it lets slower tasks finish instead of
    # being discarded while their threads keep billing, but stretches
    # how long one hung provider can stall the whole panel — lowering
    # it bounds the stall but discards slow-yet-live results. Consumers
    # with known-long tasks should size it per call.
    timeout: float = 600.0,
    original_panel_session=None,
) -> MultiModelResult:
    """Run a task across N models in parallel and merge results.

    Args:
        task: Callable that takes one model and returns its result list.
            Closure-captured by the consumer; substrate doesn't know what
            "running the task" means. Must be thread-safe.
        models: Non-empty sequence of ModelHandles. Each model_name must
            be unique — duplicates raise.
        adapter: ItemAdapter (typically VerdictAdapter or SetAdapter)
            describing how to merge and correlate the per-model outputs.
        reviewers: Optional ordered sequence of Reviewers run after merge,
            in the order given. ConditionalReviewers are filtered via
            should_review() before review() is called.
        aggregator: Optional final synthesizer. Runs once over (merged,
            correlation) and produces a free-form dict (or None).
        cost_gate: Optional cost tracker. When provided, reviewers and
            the aggregator are skipped if budget_ratio() exceeds their
            cutoff_ratio. None disables cost gating entirely.
        max_parallel: Thread pool size for the per-model dispatch.
        timeout: Panel wall-clock budget in seconds — models that have
            not completed when it expires are marked failed (their
            worker threads are abandoned, not joined).

    Returns:
        MultiModelResult with merged items, correlation, optional
        aggregation, raw per-model outputs, and any failed model names.

    Raises:
        ValueError: empty models list; duplicate model_name; empty
            model_name on any model; or adapter returned items with
            duplicate item_id.
        TypeError: task is not callable; adapter, any reviewer, the
            aggregator, or cost_gate doesn't implement its protocol;
            any model element doesn't implement ModelHandle; any
            cutoff_ratio is non-numeric; adapter.merge() returned
            non-list, .correlate() returned non-dict, or .item_id()
            returned non-str.

    Exception handling at runtime:
        - adapter.merge() / .correlate() exceptions propagate unchanged
          (adapter bugs should surface).
        - reviewer.review() / .should_review() exceptions are caught,
          logged with traceback, and skipped — the reviewer contributes
          no annotations but the run continues.
        - aggregator.aggregate() exceptions are caught, logged, and
          produce aggregation={} per the documented tri-state.
        - cost_gate.budget_ratio() exceptions are caught and suspend
          gating for a cooldown (then re-probe automatically); a
          non-numeric return permanently disables gating for the run.
    """
    # Materialize models to list once — defends against generators that
    # would be consumed by validation and leave dispatch with nothing.
    models = list(models)
    reviewers = list(reviewers or ())
    original_dispatch_keys = None
    if original_panel_session is not None:
        from core.audit.ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        original_dispatch_keys = _PANEL_LOOKUP_BINDING[2]('original_panel_dispatch_keys')(original_panel_session,models)
    _validate_inputs(task,models,adapter,reviewers,aggregator,cost_gate,
        original_dispatch_keys=original_dispatch_keys)

    if original_panel_session is None:
        # Preserve the maintained legacy private call shape and timeout seam.
        per_model_raw,failed_models=_dispatch_parallel(task,models,max_parallel,timeout=timeout)
    else:
        per_model_raw, failed_models = _dispatch_parallel(
            task,models,max_parallel,timeout=timeout,original_dispatch_keys=original_dispatch_keys,
        original_panel_session=original_panel_session,
        )
    if original_panel_session is not None:
        from core.audit.ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        if _PANEL_LOOKUP_BINDING[2]('original_panel_adapter_current')(original_panel_session,adapter) is not True:
            raise ValueError('original_panel_adapter_instance_changed')
    # Sort for deterministic adapter input regardless of completion order.
    per_model_raw = dict(sorted(per_model_raw.items()))
    failed_models = sorted(failed_models)
    per_model_filtered = _filter_errors(
        per_model_raw, exclude=frozenset(failed_models),
    )

    if failed_models and len(failed_models) == len(models):
        logger.warning(
            "All %s model(s) failed: %s. Adapter will receive empty per-model results.", len(models), failed_models
        )

    if original_panel_session is not None:
        from core.audit.ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        if _PANEL_LOOKUP_BINDING[2]('original_panel_adapter_current')(original_panel_session,adapter) is not True:
            raise ValueError('original_panel_adapter_instance_changed')
    merged = adapter.merge(per_model_filtered)
    if not isinstance(merged, list):
        msg = (
            f"adapter.merge() must return a list; got "
            f"{type(merged).__name__}. Adapter is buggy."
        )
        raise TypeError(msg)
    if original_panel_session is not None:
        from core.audit.ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        if _PANEL_LOOKUP_BINDING[2]('original_panel_adapter_current')(original_panel_session,adapter) is not True:
            raise ValueError('original_panel_adapter_instance_changed')
    if original_panel_session is None:
        _check_unique_ids(merged,adapter)
    else:
        # Keep the original unique-id contract in the native frame, without
        # invoking a replaceable dispatch helper between validation/call.
        ids = []
        for idx,item in enumerate(merged):
            if original_panel_session is not None:
                from core.audit.ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
                if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                    raise ValueError('original_panel_lookup_binding_changed')
                if _PANEL_LOOKUP_BINDING[2]('original_panel_adapter_current')(original_panel_session,adapter) is not True:
                    raise ValueError('original_panel_adapter_instance_changed')
            item_id = adapter.item_id(item)
            if not isinstance(item_id,str) or not item_id:
                raise TypeError('adapter.item_id() must return a non-empty str')
            ids.append(item_id)
        counts = Counter(ids)
        dupes = sorted(value for value,count in counts.items() if count > 1)
        if dupes:
            raise ValueError('adapter.merge() returned duplicate item_id(s)')
    if original_panel_session is not None:
        from core.audit.ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        if _PANEL_LOOKUP_BINDING[2]('original_panel_adapter_current')(original_panel_session,adapter) is not True:
            raise ValueError('original_panel_adapter_instance_changed')
    correlation = adapter.correlate(merged, per_model_filtered)
    if not isinstance(correlation, dict):
        msg = (
            f"adapter.correlate() must return a dict; got "
            f"{type(correlation).__name__}. Adapter is buggy."
        )
        raise TypeError(msg)

    # Local gate state — never mutate the external cost_gate.
    # Transient exceptions from budget_ratio() suspend gating for
    # _GATE_RETRY_SECONDS, then re-probe automatically (circuit-breaker).
    # Type-contract violations (non-float return) permanently disable
    # gating for the run — a wrong return type is a code bug, not a
    # network hiccup, and recovery would not help.
    _gate_permanent_off = [cost_gate is None]
    _gate_disabled_at: list = [None]  # None or monotonic timestamp of last transient fail

    def over_budget(cutoff_ratio: float) -> tuple[bool, float | None]:
        """Return (skip, current_ratio). ratio is None when gating is off."""
        if _gate_permanent_off[0]:
            return False, None
        if cutoff_ratio >= 1.0:
            return False, None
        if _gate_disabled_at[0] is not None:
            elapsed = time.monotonic() - _gate_disabled_at[0]
            if elapsed < _GATE_RETRY_SECONDS:
                return False, None
            _gate_disabled_at[0] = None
            logger.info(
                "cost_gate: retrying budget_ratio() after %.0fs transient-failure cooldown",
                elapsed,
            )
        try:
            ratio = cost_gate.budget_ratio()  # type: ignore[union-attr]
        except Exception as exc:
            logger.warning(
                "cost_gate.budget_ratio() raised %s: %s — "
                "suspending cost gating for %.0fs",
                type(exc).__name__,
                exc,
                _GATE_RETRY_SECONDS,
                exc_info=True,
            )
            _gate_disabled_at[0] = time.monotonic()
            return False, None
        # Defensive: protocol says budget_ratio returns float, but
        # @runtime_checkable doesn't enforce return types. A non-numeric
        # value would crash the comparison below with a confusing error.
        # Type-contract violation → permanent disable (not transient).
        if isinstance(ratio, bool) or not isinstance(ratio, (int, float)):
            logger.warning(
                "cost_gate.budget_ratio() returned %s (%r), expected float — permanently disabling cost gating for the rest of this run", type(ratio).__name__, ratio
            )
            _gate_permanent_off[0] = True
            return False, None
        return ratio >= cutoff_ratio, ratio

    for reviewer in reviewers:
        skip, spend = over_budget(reviewer.cutoff_ratio)
        if skip:
            logger.info(
                "Skipping reviewer %r — over budget "
                "(spend=%.2f, cutoff=%.2f)",
                reviewer.name,
                spend,
                reviewer.cutoff_ratio,
            )
            continue
        merged = _apply_reviewer(merged, reviewer, adapter)

    # aggregation tri-state:
    #   None  — aggregator not configured OR skipped for budget (see logs)
    #   {}    — aggregator ran but produced no usable output (errored or empty)
    #   {...} — aggregator succeeded
    aggregation: dict[str, Any] | None = None
    if aggregator is not None:
        skip, spend = over_budget(aggregator.cutoff_ratio)
        if skip:
            logger.info(
                "Skipping aggregator — over budget "
                "(spend=%.2f, cutoff=%.2f)",
                spend,
                aggregator.cutoff_ratio,
            )
        else:
            try:
                aggregator_result = aggregator.aggregate(merged, correlation)
            except Exception as exc:
                logger.warning(
                    "Aggregator raised %s: %s", type(exc).__name__, exc,
                    exc_info=True,
                )
                aggregation = {}
            else:
                if aggregator_result is None:
                    aggregation = {}
                elif not isinstance(aggregator_result, dict):
                    logger.warning(
                        "Aggregator returned %s, expected dict — treating as empty per the documented contract", type(aggregator_result).__name__)
                    aggregation = {}
                else:
                    aggregation = aggregator_result

    result = MultiModelResult(
        items=merged,
        correlation=correlation,
        aggregation=aggregation,
        per_model_raw=per_model_raw,
        failed_models=failed_models,
    )
    if original_panel_session is not None:
        from core.audit.ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        _PANEL_LOOKUP_BINDING[2]('capture_original_panel_decision')(original_panel_session, per_model_filtered,
            failed_models, merged, correlation, result, reviewers=reviewers, aggregator=aggregator)
    return result


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------


def _warn_same_weights(names: Sequence[str]) -> None:
    """Warn when two panel entries peel to the same underlying model.

    Distinct model_name values can be the SAME weights reached over
    two transports — a bare Bedrock id (``anthropic.claude-x``), its
    regionally-prefixed form (``us.anthropic.claude-x``) and the
    direct-API name (``claude-x``) all resolve to one model.  The
    duplicate-name check above can't see that, and treating the pair
    as independent opinions silently inflates consensus confidence.
    Warning, not error: same-weights panels are legitimate for
    transport A/B comparisons — the operator just shouldn't read the
    agreement as diversity.
    """
    try:
        from core.security.llm_family import bare_model_id
    except Exception:  # noqa: BLE001 — advisory only
        return
    peeled: dict[str, list[str]] = {}
    for name in names:
        try:
            bare = bare_model_id(name)
        except Exception:  # noqa: BLE001 — advisory only
            continue
        if bare:
            peeled.setdefault(bare, []).append(name)
    for bare, group in sorted(peeled.items()):
        if len(group) > 1:
            logger.warning(
                "multi-model panel: %s all resolve to the same "
                "underlying model (%s) — their agreement is transport "
                "consistency, not independent consensus",
                group, bare,
            )


def _validate_inputs(
    task: TaskFn,
    models: Sequence[ModelHandle],
    adapter: ItemAdapter,
    reviewers: Sequence[Reviewer],
    aggregator: Aggregator | None,
    cost_gate: CostGate | None,
    *, original_dispatch_keys=None,
) -> None:
    if not callable(task):
        msg = f"task must be callable; got {type(task).__name__}"
        raise TypeError(msg)
    if not isinstance(adapter, ItemAdapter):
        msg = (
            f"adapter must implement ItemAdapter (item_id, merge, correlate); "
            f"got {type(adapter).__name__}"
        )
        raise TypeError(msg)
    if not models:
        msg = "models must be non-empty"
        raise ValueError(msg)
    if original_dispatch_keys is None:
        for i, m in enumerate(models):
            if not hasattr(m, "model_name") or not isinstance(m.model_name, str):
                msg = (
                    f"models[{i}] does not implement ModelHandle "
                    f"(needs str-typed model_name); got {type(m).__name__}"
                )
                raise TypeError(msg)
            if not m.model_name:
                msg = f"models[{i}].model_name must be non-empty"
                raise ValueError(msg)
        names = [m.model_name for m in models]
        counts = Counter(names)
        dupes = sorted(name for name, c in counts.items() if c > 1)
        if dupes:
            msg = f"duplicate model_name(s): {dupes}"
            raise ValueError(msg)
        _warn_same_weights(names)
    elif (type(original_dispatch_keys) is not tuple or len(original_dispatch_keys) != len(models)
            or any(type(key) is not str or not key for key in original_dispatch_keys)
            or len(set(original_dispatch_keys)) != len(original_dispatch_keys)):
        raise ValueError('original panel dispatch namespace unavailable')
    for i, r in enumerate(reviewers):
        if not isinstance(r, Reviewer):
            msg = (
                f"reviewers[{i}] does not implement Reviewer "
                f"(needs name, cutoff_ratio, review); got {type(r).__name__}"
            )
            raise TypeError(msg)
        _check_cutoff_ratio(r.cutoff_ratio, f"reviewers[{i}].cutoff_ratio")
    if aggregator is not None:
        if not isinstance(aggregator, Aggregator):
            msg = (
                f"aggregator does not implement Aggregator "
                f"(needs cutoff_ratio, aggregate); got {type(aggregator).__name__}"
            )
            raise TypeError(msg)
        _check_cutoff_ratio(aggregator.cutoff_ratio, "aggregator.cutoff_ratio")
    if cost_gate is not None and not isinstance(cost_gate, CostGate):
        msg = (
            f"cost_gate does not implement CostGate "
            f"(needs budget_ratio); got {type(cost_gate).__name__}"
        )
        raise TypeError(msg)


def _check_cutoff_ratio(value: Any, label: str) -> None:
    """Reviewer.cutoff_ratio and Aggregator.cutoff_ratio are documented as
    floats. runtime_checkable Protocol only checks attribute presence, not
    type — so do an explicit numeric check at the boundary."""
    # bool is a subclass of int; exclude it explicitly.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        msg = f"{label} must be int/float; got {type(value).__name__}"
        raise TypeError(msg)


def _check_unique_ids(
    merged: list[dict[str, Any]], adapter: ItemAdapter,
) -> None:
    """Validate adapter.merge() output: ids must be unique non-empty strings.

    Duplicate ids would silently corrupt reviewer dispatch (later items
    overwrite earlier in the by-id dict). Non-string ids would break
    by-id lookups. Raise to surface the adapter bug at the boundary
    instead of letting it propagate.
    """
    ids: list[str] = []
    for idx, item in enumerate(merged):
        item_id = adapter.item_id(item)
        if not isinstance(item_id, str) or not item_id:
            msg = (
                f"adapter.item_id() returned {type(item_id).__name__!r} "
                f"({item_id!r}) for merged[{idx}]; expected non-empty str"
            )
            raise TypeError(msg)
        ids.append(item_id)
    counts = Counter(ids)
    dupes = sorted(i for i, c in counts.items() if c > 1)
    if dupes:
        msg = (
            f"adapter.merge() returned duplicate item_id(s): {dupes}. "
            f"Adapter is buggy."
        )
        raise ValueError(msg)


def _dispatch_parallel(
    task: TaskFn,
    models: Sequence[ModelHandle],
    max_parallel: int,
    timeout: float = 600.0,
    original_dispatch_keys=None,
    original_panel_session=None,
) -> tuple[dict[str, list[dict[str, Any]]], list[str]]:
    """Run task in parallel across models. Returns (per_model_raw, failed).

    A model is "failed" if task() raised, OR if every entry in its result
    list is an error dict. Empty result lists are NOT failures (the model
    just had nothing to say).

    On timeout the incomplete models are marked failed and this
    function RETURNS — it deliberately does not join hung workers
    (``shutdown(wait=False, cancel_futures=True)``): queued tasks are
    cancelled, but a worker thread blocked inside ``task()`` may
    linger until its underlying call unblocks or the process exits.
    Pre-fix the executor context manager's ``__exit__`` re-joined
    those hung workers, so the caller stayed blocked for as long as
    the very hang the timeout had just recorded.
    """
    per_model_raw: dict[str, list[dict[str, Any]]] = {}
    dispatch_keys = (tuple(model.model_name for model in models)
        if original_dispatch_keys is None else original_dispatch_keys)
    names = {id(model):name for model,name in zip(models,dispatch_keys)}
    failed: list[str] = []
    _original_private_failure = None

    def _ingest_done_future(name: str, future: Any) -> None:
        """Record one COMPLETED future's outcome (the future must be
        done — ``result(timeout=0)`` never blocks). Shared by the
        happy-path yield loop and the timeout branch's harvest."""
        nonlocal _original_private_failure
        try:
            results = future.result(timeout=0)
        except Exception as exc:
            # The selected original session supplied these protected classes
            # before enqueue. Preserve the actual Future's primary stop; the
            # existing outer finally still retires dispatcher/task custody.
            if original_panel_session is not None:
                if isinstance(exc, dispatch_cleanup[4]):
                    raise
                if type(exc) is dispatch_cleanup[6]:
                    # Keep the SAME first private denial while the existing
                    # bounded completion/timeout harvest observes stronger stops.
                    if _original_private_failure is None:
                        _original_private_failure = exc
                    per_model_raw[name] = []
                    failed.append(name)
                    return
            logger.warning(
                "Model %r task raised: %s", name, exc,
                exc_info=True,
            )
            per_model_raw[name] = []
            failed.append(name)
            return

        if not isinstance(results, list):
            logger.warning(
                "Model %r task returned %s, expected list — treating as failure", name, type(results).__name__)
            per_model_raw[name] = []
            failed.append(name)
            return

        non_dict = [
            type(r).__name__
            for r in results
            if not isinstance(r, dict)
        ]
        if non_dict:
            logger.warning(
                "Model %r task returned non-dict items (%s%s) — treating as failure. Item contract is List[Dict[str, Any]].", name, non_dict[:3], ('...' if len(non_dict) > 3 else '')
            )
            per_model_raw[name] = []
            failed.append(name)
            return

        per_model_raw[name] = results
        if results and all(_is_error(r) for r in results):
            failed.append(name)

    dispatch_cleanup: _PanelDispatchCleanup | Any  = None
    _original_panel_deadline=None
    if original_panel_session is not None:
        import math
        if type(timeout) not in (int,float) or not math.isfinite(timeout) or timeout<0:
            raise ValueError('original_panel_dispatch_deadline_shape')
        _original_panel_deadline=time.monotonic()+timeout; _PANEL_LOOKUP_BINDING: Any
    if original_panel_session is not None:
        from core.audit.ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        if _PANEL_LOOKUP_BINDING[2]('original_panel_executor_current')() is not True:
            raise ValueError('original_panel_executor_definition_changed')
    if original_panel_session is not None:
        dispatch_cleanup=_PANEL_LOOKUP_BINDING[2]('original_panel_dispatch_cleanup')(original_panel_session)
    workers = max(1, min(max_parallel, len(models)))
    ex = ThreadPoolExecutor(max_workers=workers)
    try:
        from contextvars import copy_context
        # Each worker receives its own Context while retaining the genuine
        # original outer unit/lease; no fabricated participant units.
        if original_panel_session is None:
            futures = {ex.submit(copy_context().run,task,m):m for m in models}
        else:
            futures={}
            for m in models:
                if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                    raise ValueError('original_panel_lookup_binding_changed')
                copied=copy_context();runner=copied.run
                submitted=_PANEL_LOOKUP_BINDING[2]('capture_original_panel_submission')(
                    original_panel_session,task,m,copied,runner)
                _PANEL_LOOKUP_BINDING[2]('bind_original_panel_dispatch_submission')(original_panel_session,submitted)
                future=ex.submit(runner,task,m)
                _PANEL_LOOKUP_BINDING[2]('bind_original_panel_future')(submitted,future)
                futures[future]=m
        try:
            completed = as_completed(futures, timeout=timeout)
            for future in completed:
                _ingest_done_future(names[id(futures[future])],future)
        except (TimeoutError, FuturesTimeoutError):
            # Both classes: ``as_completed`` raises
            # ``concurrent.futures.TimeoutError``, which only became an
            # alias of the builtin in Python 3.11 — on the 3.10 floor a
            # bare ``except TimeoutError`` misses it and the whole panel
            # crashes instead of isolating the straggler.
            #
            # Harvest first, then mark: a future that COMPLETED
            # between as_completed's last yield and the expiry is a
            # paid-for result — discarding it both lost the result
            # and mis-labelled a healthy member failed. Only models
            # whose future is genuinely not done (the hung workers
            # the documented abandonment targets) are marked failed.
            for future, model in futures.items():
                name = names[id(model)]
                if name in per_model_raw:
                    continue
                if future.done():
                    _ingest_done_future(name, future)
                    continue
                logger.warning(
                    "Model %r timed out after %.0fs", name, timeout,
                )
                per_model_raw[name] = []
                failed.append(name)
        if _original_private_failure is not None:
            raise _original_private_failure
    finally:
        # Never wait on hung workers (see docstring) — cancel what's
        # still queued and return; on the happy path everything has
        # already completed so this is a no-op.
        if original_panel_session is None:
            ex.shutdown(wait=False,cancel_futures=True)
        else:
            # Keep the original operation/exception, and mark actual dispatcher
            # return even when a finalization substrate became unavailable.
            lock,states,pins,exception,protected_types,physical_cleanup,_private_source=dispatch_cleanup
            primary=exception()
            removed=[]
            try:
                # Definition validation is mandatory before invoking the
                # original concrete executor shutdown; no fallback executor.
                if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                    raise ValueError('original_panel_lookup_binding_changed')
                if _PANEL_LOOKUP_BINDING[2]('original_panel_executor_current')() is not True:
                    raise ValueError('original_panel_executor_definition_changed')
                ex.shutdown(wait=False,cancel_futures=True)
            except BaseException as cleanup_error:
                if primary is None:
                    raise
                cleanup_protected=(not isinstance(cleanup_error,Exception)
                    or isinstance(cleanup_error,protected_types))
                primary_protected=(not isinstance(primary,Exception)
                    or isinstance(primary,protected_types))
                if cleanup_protected and not primary_protected:
                    raise
                try:
                    BaseException.add_note(primary,'Original panel dispatcher cleanup failed')
                except BaseException:
                    pass
            finally:
                # The original C containers are captured BEFORE enqueue. A
                # changed live getter cannot leave a fake still-running parent.
                with lock:
                    pin=dict.get(pins,id(original_panel_session))
                    live=dict.get(states,id(original_panel_session))
                    removed.append(live)
                    if (type(pin) is tuple and len(pin)==3 and pin[0] is original_panel_session
                            and type(pin[1]) is tuple and len(pin[1])==4
                            and type(pin[2]) is tuple and len(pin[2])==4
                            and type(pin[2][0]) is tuple
                            and all(type(flag) is bool for flag in pin[2][1:])):
                        tokens,returned,revoked,poisoned=pin[2]
                        updated=(original_panel_session,pin[1],(tokens,True,revoked,
                            poisoned or live is not pin))
                        dict.__setitem__(states,id(original_panel_session),updated)
                        dict.__setitem__(pins,id(original_panel_session),updated)
                # Inline original cleanup. Caller supplies retained tuple physical_cleanup
                # and original_panel_session; no live module helper/lookup is invoked.
                lock,states,pins,children,child_pins,quiet_children,quiet_sessions,lifetime_index,physical_lock_type,physical_setters=physical_cleanup
                removed_physical: list[object] = []
                with lock:
                    physical_namespaces=(states,pins,children,child_pins,quiet_children,quiet_sessions)
                    physical_maps_ok=all(type(mapping) is dict and len(mapping)<=4096
                        and all(type(k) is int for k in dict.keys(mapping)) for mapping in physical_namespaces)
                    physical_index_ok=(type(lifetime_index) is dict and len(lifetime_index)<=4096
                        and all(type(k) is tuple and len(k)==4 and type(k[0]) is int
                            and type(k[1]) is str and type(k[2]) is str and type(k[3]) is int
                            for k in dict.keys(lifetime_index)))
                    physical_parent=dict.get(pins,id(original_panel_session)) if physical_maps_ok else None  # type: Any
                    physical_live=dict.get(states,id(original_panel_session)) if physical_maps_ok else None
                    physical_snapshot=[]
                    physical_valid=(physical_maps_ok and physical_index_ok and type(physical_parent) is tuple and len(physical_parent)==3
                        and physical_parent is physical_live and physical_parent[0] is original_panel_session  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                        and type(physical_parent[1]) is tuple and len(physical_parent[1])==4  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                        and type(physical_parent[1][2]) is tuple and len(physical_parent[1][2])==3  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                        and type(physical_parent[1][2][0]) is str and type(physical_parent[1][2][1]) is str  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                        and type(physical_parent[1][2][2]) is int  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                        and type(physical_parent[2]) is tuple and len(physical_parent[2])==4  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                        and physical_parent[2][1] is True and type(physical_parent[2][0]) is tuple  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                        and 0<len(physical_parent[2][0])<=3)  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                    if physical_valid:
                        for physical_token in physical_parent[2][0]:
                            physical_child=dict.get(child_pins,id(physical_token))  # type: Any
                            if (type(physical_child) is not tuple or len(physical_child)!=3
                                    or physical_child is not dict.get(children,id(physical_token))
                                    or physical_child[0] is not physical_token  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                                    or type(physical_child[1]) is not tuple or len(physical_child[1])!=17  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                                    or physical_child[1][0] is not original_panel_session  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                                    or type(physical_child[2]) is not tuple or len(physical_child[2])!=8  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                                    or (physical_child[2][3] is not True and physical_child[2][1] is not None)  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                                    or type(physical_child[2][7]) is not tuple or len(physical_child[2][7])!=4  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                                    or physical_child[2][7][0] is not physical_child[2][0]  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                                    or type(physical_child[2][7][2]) is not physical_lock_type):  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                                physical_valid=False
                                break
                            physical_snapshot.append(physical_child)
                # Never acquire a Future condition while holding semantic owners. The actual
                # C dictionary and original lock were retained before worker dispatch.
                if physical_valid:
                    for physical_child in physical_snapshot:
                        physical_state=physical_child[2]
                        physical_metadata=physical_state[7]
                        physical_witness=physical_state[4]
                        physical_observed=(type(physical_witness) is tuple and len(physical_witness)==3
                            and physical_witness[0] is physical_state[0] and type(physical_witness[1]) is int
                            and (physical_witness[2] is physical_setters[0] or physical_witness[2] is physical_setters[1]))
                        with physical_metadata[2]:
                            physical_raw=physical_metadata[3]
                            if (type(physical_raw) is not dict or len(physical_raw)>32
                                    or any(type(k) is not str for k in dict.keys(physical_raw))
                                    or dict.get(physical_raw,'_condition') is not physical_metadata[1]
                                    or type(dict.get(physical_raw,'_state')) is not str
                                    or dict.get(physical_raw,'_state') not in ('FINISHED','CANCELLED','CANCELLED_AND_NOTIFIED')
                                    or (not physical_observed and not (physical_state[1] is None
                                        and dict.get(physical_raw,'_state') in ('CANCELLED','CANCELLED_AND_NOTIFIED')))):
                                physical_valid=False
                                break
                if physical_valid:
                    with lock:
                        if (dict.get(pins,id(original_panel_session)) is physical_parent
                                and dict.get(states,id(original_panel_session)) is physical_parent
                                and all(dict.get(child_pins,id(row[0])) is row  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                                    and dict.get(children,id(row[0])) is row for row in physical_snapshot)):  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                            for physical_child in physical_snapshot:
                                physical_token=physical_child[0]
                                physical_state=physical_child[2]
                                closed=(physical_token,(id(original_panel_session),id(physical_child[1][1]),physical_child[1][3]),
                                    (True,True,physical_state[5] is True,physical_state[6] is True,physical_observed))
                                dict.__setitem__(quiet_children,id(physical_token),closed)
                                removed_physical.extend((dict.pop(children,id(physical_token),None),
                                    dict.pop(child_pins,id(physical_token),None)))
                            physical_runtime=physical_parent[1][0]  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                            dict.__setitem__(quiet_sessions,id(original_panel_session),
                                (original_panel_session,physical_parent[2][0],id(physical_runtime),  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                                    all(row[2][5] is False and type(row[2][4]) is tuple for row in physical_snapshot)))  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                            removed_physical.extend((dict.pop(states,id(original_panel_session),None),
                                dict.pop(pins,id(original_panel_session),None)))
                            physical_runtime=physical_parent[1][0]  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                            physical_occurrence=physical_parent[1][2]  # type: ignore[index]  # physical_valid retains original exact tuple/slot guards.
                            physical_index=(id(physical_runtime),*physical_occurrence)
                            if dict.get(lifetime_index,physical_index) is original_panel_session:
                                removed_physical.append(dict.pop(lifetime_index,physical_index,None))
                removed_physical.clear()
                removed.clear()

    return per_model_raw, failed


def _filter_errors(
    per_model_raw: dict[str, list[dict[str, Any]]],
    *,
    exclude: frozenset[str] = frozenset(),
) -> dict[str, list[dict[str, Any]]]:
    """Strip error entries — and drop ``exclude``d (failed) models
    entirely — before passing to adapter.merge / .correlate.

    Dispatch is the one layer that can tell a FAILED member (task
    raised / timed out / returned garbage) from a live member that
    legitimately returned an empty list ("looked, found nothing").
    Keeping failed members as empty-list keys made set-style
    correlate count them in its recall denominator — a dead member
    silently demoted every item one bucket (``all_models`` became
    unreachable for the whole run) and the summary listed it as a
    looker. Failed members stay visible via ``per_model_raw`` and
    ``failed_models`` on the result."""
    return {
        name: [r for r in results if not _is_error(r)]
        for name, results in per_model_raw.items()
        if name not in exclude
    }


def _is_error(item: Any) -> bool:
    """Substrate convention: any dict with a top-level 'error' key."""
    return isinstance(item, dict) and "error" in item


def _apply_reviewer(
    merged: list[dict[str, Any]],
    reviewer: Reviewer,
    adapter: ItemAdapter,
) -> list[dict[str, Any]]:
    """Run a reviewer and replace items by id.

    Items omitted from the reviewer's return keep their prior version.
    Items returned with ids that didn't exist in the input are ignored —
    reviewers cannot inject new items.

    Reviewer exceptions and bad return types are caught: the reviewer's
    contribution is dropped (no annotations) but the run continues.
    """
    # For ConditionalReviewer, the substrate restricts replacement to ids
    # that passed should_review. A buggy/malicious reviewer cannot sneak
    # changes onto items the condition rejected.
    allowed_ids: set[str] | None = None
    try:
        if isinstance(reviewer, ConditionalReviewer):
            applicable = [item for item in merged if reviewer.should_review(item)]
            if not applicable:
                return merged
            allowed_ids = {adapter.item_id(item) for item in applicable}
            reviewed = reviewer.review(applicable)
        else:
            reviewed = reviewer.review(merged)
    except Exception as exc:
        logger.warning(
            "Reviewer %r raised %s: %s — skipping this reviewer's annotations", reviewer.name, type(exc).__name__, exc,
            exc_info=True,
        )
        return merged

    if not isinstance(reviewed, list):
        logger.warning(
            "Reviewer %r returned %s, expected list — skipping this reviewer's annotations", reviewer.name, type(reviewed).__name__)
        return merged

    by_id: dict[str, dict[str, Any]] = {
        adapter.item_id(item): item for item in merged
    }
    for new_item in reviewed:
        if not isinstance(new_item, dict):
            logger.debug(
                "Reviewer %r returned non-dict item (%s) — ignored", reviewer.name, type(new_item).__name__)
            continue
        try:
            new_id = adapter.item_id(new_item)
        except Exception as exc:  # noqa: BLE001 — reviewer output is untrusted
            # Adapters implement item_id as plain dict-field access, so
            # a reviewer item missing the id field raises KeyError.
            # Per the docstring's contract, bad reviewer return shapes
            # drop that item — they must not crash the run (matches
            # the non-dict handling above).
            logger.debug(
                "Reviewer %r returned item without a usable id (%s) — ignored", reviewer.name, type(exc).__name__)
            continue
        if allowed_ids is not None and new_id not in allowed_ids:
            logger.debug(
                "ConditionalReviewer %r returned item %r that wasn't in its applicable set — ignored (reviewers cannot widen their own scope)", reviewer.name, new_id
            )
            continue
        if new_id in by_id:
            by_id[new_id] = new_item
        else:
            logger.debug(
                "Reviewer %r returned item with unknown id %r — ignored", reviewer.name, new_id)

    # Preserve original input order.
    return [by_id[adapter.item_id(orig)] for orig in merged]


# over_budget is now inlined inside run_multi_model() to capture
# per-run gate state without mutating the external cost_gate object.
