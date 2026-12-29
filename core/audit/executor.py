"""Bounded-concurrency executor for /audit review tasks.

Drives ``review_one_function()`` through a ``TaskGraph``, running up to
``max_workers`` reviews concurrently.  Taint summaries are published
after each completion, unlocking dependent tasks automatically.

When ``max_workers=1`` the execution is serial and deterministic — the
same order as the current loop.  Higher values enable LLM-call overlap
at the cost of non-deterministic observation ordering.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
import threading
import time
from dataclasses import dataclass
from typing import Any, TYPE_CHECKING

from core.llm.budget_errors import is_budget_exceeded_error
from core.llm.concurrency import read_throttle_cooldown_s
from core.schema_constants import POSITIVE_STATUSES

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger(__name__)


# ── Review-work inflight accounting ──────────────────────────────────
#
# Process-global count of review tasks EXECUTING right now (an LLM
# review, a glance batch, a re-review phase item) across the serial
# loop, the async workers, and the orchestrator's phase pools. The
# journal checkpoint's precondition guard reads it
# (core.coverage.journal_checkpoint._assert_quiesced): the checkpoint
# must be impossible to enter while review work is in flight — an
# enforced assertion, not a call-site convention. Counting the WORK
# (not executor entry) is what lets the quiesced mid-pass checkpoint
# run inside run_executor_sync's own dispatch loop: the executor is
# on the stack, but its workers are provably drained.

_review_work_lock = threading.Lock()
_review_work_count = 0


def _install_review_executor(
    loop: asyncio.AbstractEventLoop, max_workers: int,
) -> ThreadPoolExecutor:
    """Size the loop's default executor to the review ceiling.

    The async path dispatches every blocking review call through
    ``run_in_executor(None, ...)``, which uses the loop's DEFAULT
    executor — capped by the stdlib at ``min(32, cpu + 4)`` threads.
    On a small-CPU host that hidden cap silently under-runs a larger
    configured ``max_workers`` while the throttle happily admits that
    many tasks. Pin the pool to the configured ceiling so the
    throttle is the only concurrency limit.
    """
    from concurrent.futures import ThreadPoolExecutor
    pool = ThreadPoolExecutor(
        max_workers=max_workers, thread_name_prefix="audit-review",
    )
    loop.set_default_executor(pool)
    return pool


@contextlib.contextmanager
def _review_work_active() -> Iterator[None]:
    """Scope one executing review-work item (see the section note)."""
    global _review_work_count
    with _review_work_lock:
        _review_work_count += 1
    try:
        yield
    finally:
        with _review_work_lock:
            _review_work_count -= 1


def review_work_inflight() -> int:
    """Review-work items executing in this process right now."""
    with _review_work_lock:
        return _review_work_count


def counted_review_call(fn: Callable) -> Callable:
    """Wrap *fn* so every call scopes :func:`review_work_active` —
    the one seam the executor paths and the orchestrator's phase
    pools share for inflight accounting."""
    @functools.wraps(fn)
    def inner(*args: Any, **kwargs: Any) -> Any:
        with _review_work_active():
            return fn(*args, **kwargs)
    return inner


@dataclass
class ExecutorConfig:
    max_workers: int = 1


_PROGRESS_CHECKPOINT_INTERVAL = 60.0

#: How long the async executor's all-work-held branch waits for a
#: study-progress wakeup before re-evaluating the held set. Module
#: constant (was an inline literal) so the stall watchdog's tests can
#: shrink the cycle instead of sleeping wall-clock seconds.
_ALL_HELD_WAIT_S = 30.0

#: Consecutive all-work-held wait cycles with an UNCHANGED held set
#: and an idle/finished study consumer before the stall watchdog
#: force-releases the held tasks. Trade-off, both directions: too low
#: and a slow-but-live consumer wakeup (mark_studied racing the cycle
#: boundary) gets force-released a cycle early — harmless, the tasks
#: just review without the study context, but it forfeits enrichment;
#: too high and a genuine hold/release livelock (the wedge this
#: breaker exists for) burns that many more silent 30s cycles before
#: the run makes progress again. Three cycles ≈ 90s of provable
#: no-progress is decisive either way.
_ALL_HELD_STALL_CYCLES = 3


@dataclass
class ExecutorStats:
    dispatched: int = 0
    completed: int = 0
    repass_completed: int = 0
    #: Tasks whose review raised an unexpected exception. They are
    #: recorded as ``error`` outcomes and marked complete (so
    #: dependents unblock); ``completed`` includes them.
    failed: int = 0
    budget_stopped: bool = False
    wall_time_s: float = 0.0

    def to_dict(self) -> dict:
        return {
            "dispatched": self.dispatched,
            "completed": self.completed,
            "repass_completed": self.repass_completed,
            "failed": self.failed,
            "budget_stopped": self.budget_stopped,
            "wall_time_s": round(self.wall_time_s, 1),
        }


def _is_required_study_source_failure(exc: BaseException) -> bool:
    # This private denial family is produced only by the original study
    # billing-reader binding guards. Other SourceFoundationUnavailable cases
    # retain their existing per-task policy. RuntimeError governors and raw
    # cancellation never import additional source machinery on this path.
    if not issubclass(type(exc), ValueError):
        return False
    from .original_study_failure_data import _RequiredStudySourceFailure
    return type(exc) is _RequiredStudySourceFailure


def _is_budget_stop(exc: Exception) -> bool:
    return isinstance(exc, RuntimeError) and is_budget_exceeded_error(exc)


def _commit_error_outcome(
    task: Any,
    exc: Exception,
    config: Any,
    result: Any,
    collector: Any,
) -> None:
    """Commit + tally an ``error`` outcome for a review that raised.

    The ``error`` verdict is a still-a-gap status: ``reviewed_set``
    and the journal fold both exclude it, so the function is retried
    next run rather than silently counted reviewed. Shared by
    ``_record_task_failure`` and the glance escalation/fallback
    failure paths (whose callers mark the task complete regardless,
    so without a committed outcome the failure left no trace in the
    journal, tallies, or error stats).
    """
    from .environment import note_dispatch_failure
    from .orchestrator import ReviewOutcome, _commit_outcome, _tally_outcome

    file = task.gap.get("file", "")
    function = task.gap.get("name", "")
    # Terminal for this function — let the breaker correlate it with
    # other functions' failures.
    note_dispatch_failure(config, f"{file}:{function}", exc)
    # Both classes are deliberately NOT in the end-of-run recoverable
    # set: a deterministic bug in the review path would re-fail on
    # immediate re-dispatch, and an environmental failure would
    # re-dispatch into the same faulted environment. The next run
    # (which excludes error verdicts from its reviewed set) retries
    # the function. ``environment`` is machine-readably distinct so
    # journal readers can tell the environment failed, not the review
    # — marked only for disk/fd/memory errnos, or any systemic class
    # once the breaker has concluded (sub-threshold network/auth
    # blips keep the per-function class; they fed the window above).
    from .environment import marks_row_environment
    error_class = (
        "environment" if marks_row_environment(
            exc, getattr(config, "environment_guard_state", None),
        )
        else "task_exception"
    )
    outcome = ReviewOutcome(
        file=file,
        function=function,
        status="error",
        body=f"review failed: {type(exc).__name__}: {exc}",
        line=task.gap.get("line_start", 0),
        error_class=error_class,
    )
    try:
        if collector is not None:
            collector.submit(outcome, task.gap)
        else:
            _commit_outcome(config, outcome, task.gap, batch=True)
    except Exception:
        logger.warning(
            "error-outcome commit failed for %s:%s",
            file, function, exc_info=True,
        )
    try:
        _tally_outcome(result, outcome)
    except Exception:
        logger.debug("error-outcome tally failed", exc_info=True)


def _record_task_failure(
    task: Any,
    exc: Exception,
    config: Any,
    result: Any,
    collector: Any,
    graph: Any,
    stats: ExecutorStats,
) -> None:
    """Record an unexpected review exception as an ``error`` outcome.

    Pre-fix a raised exception stranded the task's dependents (the
    task was never marked complete) and — on the async path — the run
    then reported success with the pending work silently dropped.
    The failure is journalled as an ``error`` verdict instead
    (``reviewed_set`` excludes error verdicts, so the function is
    retried next run), the graph node completes so dependents
    proceed, and the failure counts into the stats. This aligns the
    serial and async paths on one per-task failure semantic.
    """
    logger.warning(
        "review task failed for %s:%s (%s: %s) — recording error "
        "outcome and unblocking dependents",
        task.gap.get("file", "") or "?",
        task.gap.get("name", "") or "?",
        type(exc).__name__, exc,
        exc_info=exc,
    )
    _commit_error_outcome(task, exc, config, result, collector)
    graph.mark_complete(task.key)
    stats.failed += 1
    stats.completed += 1


def _check_drain_complete(graph: Any, stats: ExecutorStats) -> None:
    """Loud discrepancy check at loop exit.

    A clean (non-stopped) exit with pending tasks means a dependency
    deadlock or a dropped completion — previously silent, and the run
    reported success.
    """
    if not stats.budget_stopped and graph.pending > 0:
        logger.error(
            "executor: exited with %d task(s) still pending — "
            "dependency deadlock or dropped completion; the remaining "
            "tasks stay unreviewed gaps",
            graph.pending,
        )


def run_executor_sync(
    graph: Any,
    review_fn: Callable,
    shared: Any,
    config: Any,
    result: Any,
    executor_config: ExecutorConfig | None = None,
    *,
    joern_server: Any | None = None,
    audit_log: list[dict[str, Any]] | None = None,
    workqueue: list[dict[str, Any]] | None = None,
    reviewed_set: set[str] | None = None,
    start_time: float = 0.0,
    layer_disagreements: list[Any] | None = None,
    on_progress: Callable | None = None,
    collector: Any | None = None,
    budget_check: Callable[[], bool] | None = None,
    review_one_fn: Callable | None = None,
    on_tick: Callable[[dict[str, Any]], None] | None = None,
    on_idle: Callable[[], float | None] | None = None,
    reviewed_outcomes: dict[str, Any] | None = None,
    throttle: Any | None = None,
    study_queue: Any | None = None,
    concept_index_ref: list | None = None,
    quiescer: Any | None = None,
) -> ExecutorStats:
    """Executor entry point — drop-in replacement for the old ``for gap`` loop.

    With ``max_workers == 1`` (default) tasks are consumed from *graph*
    in topological order one at a time, serially and deterministically.
    When ``executor_config.max_workers > 1`` this transparently
    dispatches to the bounded-concurrency async path (``_run_async``)
    on a private event loop.

    *on_tick* is called once per iteration with the current gap, before
    the review function runs.  The orchestrator uses it for Joern
    future draining and ``reviewed_before_joern`` bookkeeping.

    *on_idle* drives information delivery on the parallel coordinator thread
    while reviews are in flight. It returns a positive interval for the next
    wake-up only while such work is pending; ``None`` preserves the ordinary
    completion wait. It must obey the same run admission and stop rails.

    *quiescer* (``core.audit.journal_quiesce``) adds mid-pass journal
    checkpoint quiesce points: the trigger is polled at dispatch
    points, and when it fires the loop stops issuing reviews, drains
    inflight work (bounded), runs the checkpoint synchronously on
    THIS thread, and resumes dispatch — the run pauses instead of
    paying a drain/resume cycle. ``None`` keeps the loops
    byte-equivalent to the pre-quiesce behaviour.
    """
    if review_one_fn is None:
        from .orchestrator import review_one_function
        review_one_fn = review_one_function
    # One wrap covers the serial loop, the repass, and every async
    # worker: review_one_fn is the single entry all of them call.
    review_one_fn = counted_review_call(review_one_fn)

    ec = executor_config or ExecutorConfig()
    stats = ExecutorStats()
    wall_start = time.monotonic()
    review_idx = 0
    total = len(graph)

    if ec.max_workers > 1:
        logger.info(
            "parallel executor: max_workers=%d (async path)",
            ec.max_workers,
        )
        loop = asyncio.new_event_loop()
        review_pool = _install_review_executor(loop, ec.max_workers)
        primary_error = None
        try:
            stats = loop.run_until_complete(
                _run_async(
                    graph, review_fn, shared, config, result,
                    ec,
                    joern_server=joern_server,
                    audit_log=audit_log,
                    workqueue=workqueue,
                    reviewed_set=reviewed_set,
                    start_time=start_time,
                    layer_disagreements=layer_disagreements,
                    on_progress=on_progress,
                    collector=collector,
                    budget_check=budget_check,
                    review_one_fn=review_one_fn,
                    on_tick=on_tick,
                    on_idle=on_idle,
                    reviewed_outcomes=reviewed_outcomes,
                    throttle=throttle,
                    study_queue=study_queue,
                    concept_index_ref=concept_index_ref,
                    quiescer=quiescer,
                ),
            )
        except BaseException as exc:
            primary_error = exc
            raise
        finally:
            cleanup_error = None
            try:
                loop.close()
            except BaseException as exc:
                cleanup_error = exc
            try:
                # Preserve the existing non-waiting shutdown: cancellation
                # must not turn into a join of stuck review threads.
                review_pool.shutdown(wait=False)
            except BaseException as exc:
                if cleanup_error is None:
                    cleanup_error = exc
            if primary_error is None and cleanup_error is not None:
                raise cleanup_error
        return stats

    glance_batch: list[Any] = []
    batch_review_fn = _get_batch_review_fn(shared, config)

    def _flush_glance_batch() -> bool:
        """Flush queued glance tasks.  Returns True when the batch hit
        budget exhaustion — the caller must stop the run gracefully
        (the same handling direct review calls get) instead of letting
        the RuntimeError abort before ``collector.flush()``."""
        nonlocal review_idx
        if not glance_batch or batch_review_fn is None:
            return False
        # The flush is a dispatch site like any other: tick once per
        # batch (the batch is one LLM call) so a glance-heavy serial
        # run still drives the environment guard's pause/probe, then
        # re-check the stop rails — a tick that concluded the run must
        # not pay for the batch dispatch. Dropped tasks were never
        # marked complete, so they stay unreviewed gaps.
        if on_tick:
            on_tick(glance_batch[0].gap)
            if budget_check and budget_check():
                stats.budget_stopped = True
                glance_batch.clear()
                return True
        committed: set = set()
        try:
            with throttle.acquire_sync() if throttle is not None else contextlib.nullcontext():
                _process_glance_batch(
                    glance_batch, batch_review_fn, shared, config,
                    result, review_one_fn, review_fn,
                    joern_server=joern_server,
                    audit_log=audit_log,
                    workqueue=workqueue,
                    reviewed_set=reviewed_set,
                    start_time=start_time,
                    layer_disagreements=layer_disagreements,
                    on_progress=on_progress,
                    review_idx=review_idx,
                    total=total,
                    collector=collector,
                    graph=graph,
                    reviewed_outcomes=reviewed_outcomes,
                    committed_keys=committed,
                )
        except Exception as exc:  # noqa: BLE001 — budget stop or per-task error record
            if _is_budget_stop(exc):
                stats.budget_stopped = True
                result.terminated_by = "llm_budget_exceeded"
                glance_batch.clear()
                return True
            if _is_required_study_source_failure(exc):
                raise
            # Unexpected batch failure (e.g. a raise from
            # _build_context before the per-item guards): record the
            # uncommitted members as per-task error outcomes exactly
            # like the async path — pre-fix the raise propagated out
            # of the serial loop and one malformed entry cost the
            # whole run's remaining reviews. Members committed before
            # a mid-batch raise only need completion bookkeeping
            # (error-recording them again would double-commit).
            for t in glance_batch:
                if t.key in committed:
                    graph.mark_complete(t.key)
                    stats.completed += 1
                    review_idx += 1
                    continue
                _record_task_failure(
                    t, exc, config, result, collector, graph, stats,
                )
                review_idx += 1
            glance_batch.clear()
            return False
        for t in glance_batch:
            graph.mark_complete(t.key)
            stats.completed += 1
            review_idx += 1
        glance_batch.clear()
        return False

    from .orchestrator import _update_run_progress, is_shutdown_requested
    last_checkpoint = time.monotonic()

    while graph.pending > 0:
        if on_idle is not None:
            on_idle()
        if budget_check and budget_check():
            # Stop path: do NOT dispatch a fresh glance LLM batch
            # after the budget stop — queued glance tasks are dropped
            # and stay unreviewed gaps (they were never marked
            # complete), matching the async stop path.
            glance_batch.clear()
            stats.budget_stopped = True
            break

        if is_shutdown_requested():
            glance_batch.clear()
            stats.budget_stopped = True
            break

        if quiescer is not None:
            # Serial loop = permanently quiesced between reviews:
            # inflight is zero right here, so the checkpoint (rate-
            # limited trigger poll inside) runs synchronously on this
            # thread with no drain step. Queued glance tasks are not
            # inflight work — they hold no fds and no locks.
            quiescer.maybe_run_quiesced()

        tasks = graph.pop_ready(1)
        if not tasks:
            flushed_any = bool(glance_batch)
            if _flush_glance_batch():
                break  # budget stop mid-flush (stats already set)
            if flushed_any and graph.pending > 0:
                # The flush just completed queued glance tasks, which
                # can unlock their dependents — re-poll instead of
                # breaking, which stranded the whole dependent subtree
                # unreviewed.  A genuine dependency cycle still exits:
                # its retry iteration flushes nothing and falls
                # through to the break below.
                continue
            if graph.pending > 0:
                logger.warning(
                    "executor: no ready tasks but %d pending — cycle?",
                    graph.pending,
                )
            break

        task = tasks[0]
        stats.dispatched += 1

        if (
            batch_review_fn
            and _is_source_glance(task, shared)
            and not task.gap.get("force_review")
        ):
            glance_batch.append(task)
            if (
                len(glance_batch) >= _GLANCE_BATCH_SIZE
                and _flush_glance_batch()
            ):
                break
            continue

        if _flush_glance_batch():
            break

        if on_tick:
            on_tick(task.gap)
            # The tick can pause for a long time and may conclude the
            # run (resource watchdog / systemic-fault breaker) — re-
            # check the stop rails before paying for a dispatch into a
            # faulted environment. The popped task stays incomplete,
            # i.e. an unreviewed gap.
            if budget_check and budget_check():
                stats.budget_stopped = True
                break

        try:
            with throttle.acquire_sync() if throttle is not None else contextlib.nullcontext():
                review_one_fn(
                    task.gap, shared, config, review_fn, result,
                    joern_server=joern_server,
                    audit_log=audit_log,
                    workqueue=workqueue,
                    reviewed_set=reviewed_set,
                    start_time=start_time,
                    layer_disagreements=layer_disagreements,
                    on_progress=on_progress,
                    review_idx=review_idx,
                    total=total,
                    collector=collector,
                    graph=graph,
                    reviewed_outcomes=reviewed_outcomes,
                )
        except Exception as exc:  # noqa: BLE001 — budget stop or per-task error record
            if _is_budget_stop(exc):
                stats.budget_stopped = True
                result.terminated_by = "llm_budget_exceeded"
                break
            if _is_required_study_source_failure(exc):
                raise
            _record_task_failure(
                task, exc, config, result, collector, graph, stats,
            )
            review_idx += 1
            continue

        graph.mark_complete(task.key)
        stats.completed += 1
        review_idx += 1

        now = time.monotonic()
        if now - last_checkpoint >= _PROGRESS_CHECKPOINT_INTERVAL:
            _update_run_progress(config.out_dir, result)
            last_checkpoint = now

    if stats.budget_stopped:
        # Budget stop from inside the loop (direct review raised the
        # budget error) — same policy as the pre-loop checks: no fresh
        # LLM batch after the stop.
        glance_batch.clear()
    else:
        _flush_glance_batch()

    repass = graph.repass_tasks()
    if repass and not stats.budget_stopped:
        logger.info(
            "cycle repass: re-reviewing %d functions with full callee context",
            len(repass),
        )
        for task in repass:
            if is_shutdown_requested():
                stats.budget_stopped = True
                break
            if budget_check and budget_check():
                stats.budget_stopped = True
                break
            if on_tick:
                on_tick(task.gap)
                # Same post-tick re-check as the main loop: the tick
                # may have concluded the run while it paused.
                if budget_check and budget_check():
                    stats.budget_stopped = True
                    break
            try:
                with throttle.acquire_sync() if throttle is not None else contextlib.nullcontext():
                    review_one_fn(
                        task.gap, shared, config, review_fn, result,
                        joern_server=joern_server,
                        audit_log=audit_log,
                        workqueue=workqueue,
                        reviewed_set=reviewed_set,
                        start_time=start_time,
                        layer_disagreements=layer_disagreements,
                        on_progress=on_progress,
                        review_idx=review_idx,
                        total=total,
                        collector=collector,
                        graph=graph,
                        reviewed_outcomes=reviewed_outcomes,
                    )
            except Exception as exc:  # noqa: BLE001 — budget stop or logged per-task failure
                if _is_budget_stop(exc):
                    stats.budget_stopped = True
                    result.terminated_by = "llm_budget_exceeded"
                    break
                if _is_required_study_source_failure(exc):
                    raise
                # Repass tasks are already complete in the graph —
                # nothing to unblock; log and move on.
                logger.warning(
                    "repass review failed for %s:%s (%s: %s)",
                    task.gap.get("file", "?"), task.gap.get("name", "?"),
                    type(exc).__name__, exc, exc_info=exc,
                )
                stats.failed += 1
                review_idx += 1
                continue
            stats.repass_completed += 1
            review_idx += 1

    _check_drain_complete(graph, stats)
    stats.wall_time_s = time.monotonic() - wall_start
    return stats


async def _run_async(
    graph: Any,
    review_fn: Callable,
    shared: Any,
    config: Any,
    result: Any,
    ec: ExecutorConfig,
    *,
    joern_server: Any | None = None,
    audit_log: list[dict[str, Any]] | None = None,
    workqueue: list[dict[str, Any]] | None = None,
    reviewed_set: set[str] | None = None,
    start_time: float = 0.0,
    layer_disagreements: list[Any] | None = None,
    on_progress: Callable | None = None,
    collector: Any | None = None,
    budget_check: Callable[[], bool] | None = None,
    review_one_fn: Callable | None = None,
    on_tick: Callable[[dict[str, Any]], None] | None = None,
    on_idle: Callable[[], float | None] | None = None,
    reviewed_outcomes: dict[str, Any] | None = None,
    throttle: Any | None = None,
    study_queue: Any | None = None,
    concept_index_ref: list | None = None,
    quiescer: Any | None = None,
) -> ExecutorStats:
    """Async executor with bounded concurrency via throttle.

    Glance-tier tasks are accumulated and submitted in batches of
    ``_GLANCE_BATCH_SIZE`` — each batch is a single LLM call covering
    multiple functions.  Non-glance tasks get individual LLM calls.
    Both kinds run concurrently, bounded by the throttle.

    When *throttle* is provided externally (shared with other
    consumers like the study thread), it is used as-is and NOT
    closed on exit — the caller owns its lifecycle.
    """
    if review_one_fn is None:
        from .orchestrator import review_one_function
        review_one_fn = review_one_function

    from core.llm.throttle import AdaptiveThrottle

    owns_throttle = throttle is None
    if owns_throttle:
        cooldown = read_throttle_cooldown_s()
        throttle = AdaptiveThrottle(ec.max_workers, cooldown_s=cooldown)
    primary_error = None
    try:
        return await _run_async_body(
            graph, review_fn, shared, config, result, ec, throttle,
            joern_server=joern_server,
            audit_log=audit_log,
            workqueue=workqueue,
            reviewed_set=reviewed_set,
            start_time=start_time,
            layer_disagreements=layer_disagreements,
            on_progress=on_progress,
            collector=collector,
            budget_check=budget_check,
            review_one_fn=review_one_fn,
            on_tick=on_tick,
            on_idle=on_idle,
            reviewed_outcomes=reviewed_outcomes,
            study_queue=study_queue,
            concept_index_ref=concept_index_ref,
            quiescer=quiescer,
        )
    except BaseException as exc:
        primary_error = exc
        raise
    finally:
        try:
            try:
                if throttle is not None and throttle.signal_count:
                    logger.info(
                        "throttle stats: %d 429 signals, final effective=%d/%d",
                        throttle.signal_count, throttle.effective_workers,
                        throttle.max_workers,
                    )
            finally:
                if owns_throttle and throttle is not None:
                    throttle.close()
        except BaseException:
            if primary_error is None:
                raise


async def _run_async_body(
    graph: Any,
    review_fn: Callable,
    shared: Any,
    config: Any,
    result: Any,
    ec: ExecutorConfig,
    throttle: Any,
    *,
    joern_server: Any | None = None,
    audit_log: list[dict[str, Any]] | None = None,
    workqueue: list[dict[str, Any]] | None = None,
    reviewed_set: set[str] | None = None,
    start_time: float = 0.0,
    layer_disagreements: list[Any] | None = None,
    on_progress: Callable | None = None,
    collector: Any | None = None,
    budget_check: Callable[[], bool] | None = None,
    review_one_fn: Callable | None = None,
    on_tick: Callable[[dict[str, Any]], None] | None = None,
    on_idle: Callable[[], float | None] | None = None,
    reviewed_outcomes: dict[str, Any] | None = None,
    study_queue: Any | None = None,
    concept_index_ref: list | None = None,
    quiescer: Any | None = None,
) -> ExecutorStats:
    """Inner body of the async executor, separated so _run_async can
    wrap it in try/finally for throttle cleanup."""
    from .orchestrator import _update_run_progress, is_shutdown_requested

    stats = ExecutorStats()
    wall_start = time.monotonic()
    last_checkpoint = wall_start
    total = len(graph)
    review_idx_lock = asyncio.Lock()
    review_idx_box = [0]
    inflight: set[asyncio.Task] = set()
    stopping = False
    # Journal-checkpoint quiesce state: while a quiesce drain is in
    # progress, completions must NOT dispatch new work — the drain is
    # waiting for inflight to reach zero, and _after_completion is the
    # only post-completion dispatcher. The loop re-primes from the
    # graph after the checkpoint.
    quiesce_state = {"draining": False}

    batch_review_fn = _get_batch_review_fn(shared, config)
    glance_pending: list[Any] = []

    # Suppression gate state
    hold_set: dict[str, set[str]] = {}
    held_tasks: dict[str, Any] = {}
    study_event: asyncio.Event | None = None
    if study_queue is not None:
        study_event = asyncio.Event()
        loop = asyncio.get_event_loop()
        study_queue.set_event_loop(loop, study_event)

    def _should_stop() -> bool:
        nonlocal stopping
        if stopping:
            return True
        if is_shutdown_requested():
            stopping = True
            stats.budget_stopped = True
            return True
        if budget_check and budget_check():
            stopping = True
            stats.budget_stopped = True
            return True
        return False

    def _check_suppression(task: Any) -> bool:
        """Return True if task should be held (suppressed)."""
        if study_queue is None or concept_index_ref is None:
            return False
        if getattr(study_queue, "consumer_done", False):
            # The study consumer has exited — no pending concept can
            # ever be studied again, so holding work for one is a
            # provable no-progress state. Pre-fix, a review completing
            # AFTER the consumer's exit could re-populate the pending
            # set (a reading-list re-ask nobody would ever consume) and
            # this check then re-held every task `_release_held`'s
            # consumer-done branch had just released — a silent
            # release/re-hold livelock at the all-work-held wait
            # (observed live: zero CPU, one coroutine ticking every
            # wait interval, forever).
            return False
        ci = concept_index_ref[0] if concept_index_ref else None
        if ci is None:
            return False
        if graph.has_dependents(task.key):
            return False
        concepts = ci.concepts_for(
            task.gap.get("file", ""), task.gap.get("name", ""),
        )
        if not concepts:
            return False
        pending = study_queue.pending_concepts()
        blocked_by = concepts & pending
        if blocked_by:
            hold_set[task.key] = blocked_by
            held_tasks[task.key] = task
            return True
        return False

    def _release_held() -> list[Any]:
        """Release tasks whose blocking concepts are now studied."""
        if not hold_set:
            return []
        if study_queue is not None and study_queue.consumer_done:
            released = list(held_tasks.values())
            hold_set.clear()
            held_tasks.clear()
            return released
        pending = (
            study_queue.pending_concepts()
            if study_queue is not None
            else frozenset()
        )
        released = []
        for key in list(hold_set):
            if not (hold_set[key] & pending):
                hold_set.pop(key)
                released.append(held_tasks.pop(key))
        return released

    fair_review_admission = getattr(graph, "review_fairness_enabled", False)

    def _dispatch_ready(tasks: list[Any], *, suppress: bool = True) -> None:
        """Route ready tasks: glance-tier into batch queue, others individual.

        ``suppress=False`` skips the study-suppression hold — the
        stall watchdog's force-release path, where holding again is
        exactly the failure being broken.
        """
        for task in tasks:
            # The governed graph owns per-unit coalescing. Global study
            # activity must not hold initial review opportunities.
            if suppress and not fair_review_admission and _check_suppression(task):
                continue
            if (
                batch_review_fn
                and _is_source_glance(task, shared)
                and not task.gap.get("force_review")
            ):
                glance_pending.append(task)
                stats.dispatched += 1
            else:
                stats.dispatched += 1
                child = asyncio.create_task(_run_task(task))
                inflight.add(child)
        while len(glance_pending) >= _GLANCE_BATCH_SIZE:
            batch = glance_pending[:_GLANCE_BATCH_SIZE]
            del glance_pending[:_GLANCE_BATCH_SIZE]
            child = asyncio.create_task(_run_batch(batch))
            inflight.add(child)

    async def _after_completion() -> None:
        """Shared post-review work: checkpoint + dispatch newly ready."""
        nonlocal last_checkpoint
        now = time.monotonic()
        if now - last_checkpoint >= _PROGRESS_CHECKPOINT_INTERVAL:
            _update_run_progress(config.out_dir, result)
            last_checkpoint = now
        if quiesce_state["draining"]:
            # Journal-checkpoint quiesce: no new dispatch while the
            # drain waits for inflight → 0. Newly-ready tasks stay in
            # the graph; the loop re-primes after the checkpoint (or
            # after a drain timeout).
            return
        if _should_stop():
            return
        if fair_review_admission:
            # Let the owner refill only genuinely free slots. Popping a
            # worker-sized batch after every completion pre-admits a hidden
            # throttle backlog and defeats later continuation opportunities.
            return
        newly_ready = graph.pop_ready(ec.max_workers)
        _dispatch_ready(newly_ready)

    async def _run_batch(batch_tasks: list[Any]) -> None:
        """Process a group of glance tasks in one LLM call."""
        if _should_stop():
            return
        async with throttle.acquire():
            if _should_stop():
                return
            for task in batch_tasks:
                if on_tick:
                    on_tick(task.gap)
            # The tick can pause and may conclude the run — re-check
            # before dispatching the batch into a faulted environment.
            if on_tick and _should_stop():
                return
            async with review_idx_lock:
                idx = review_idx_box[0]
                review_idx_box[0] += len(batch_tasks)
            loop = asyncio.get_event_loop()
            committed: set = set()
            try:
                await loop.run_in_executor(
                    None,
                    lambda bt=batch_tasks, ri=idx: _process_glance_batch(  # type: ignore[misc]
                        bt, batch_review_fn, shared, config,
                        result, review_one_fn, review_fn,  # type: ignore[arg-type]
                        joern_server=joern_server,
                        audit_log=audit_log,
                        workqueue=workqueue,
                        reviewed_set=reviewed_set,
                        start_time=start_time,
                        layer_disagreements=layer_disagreements,
                        on_progress=on_progress,
                        review_idx=ri,
                        total=total,
                        collector=collector,
                        graph=graph,
                        reviewed_outcomes=reviewed_outcomes,
                        committed_keys=committed,
                    ),
                )
            except Exception as exc:  # noqa: BLE001 — budget stop or per-task error record
                if _is_budget_stop(exc):
                    stats.budget_stopped = True
                    result.terminated_by = "llm_budget_exceeded"
                    return
                if _is_required_study_source_failure(exc):
                    raise
                # Unexpected batch failure (per-item fallbacks are
                # handled inside _process_glance_batch): record the
                # remaining members as errors so dependents unblock
                # instead of stranding. Members committed before a
                # MID-batch raise already have their outcome in the
                # journal/tallies — error-recording them again
                # double-committed and double-tallied the function;
                # they only need completion bookkeeping.
                for t in batch_tasks:
                    if t.key in committed:
                        graph.mark_complete(t.key)
                        async with review_idx_lock:
                            stats.completed += 1
                        continue
                    _record_task_failure(
                        t, exc, config, result, collector, graph, stats,
                    )
                await _after_completion()
                return
            for t in batch_tasks:
                graph.mark_complete(t.key)
                async with review_idx_lock:
                    stats.completed += 1
            await _after_completion()

    async def _run_task(task: Any) -> None:
        if _should_stop():
            return
        async with throttle.acquire():
            if _should_stop():
                return

            if on_tick:
                on_tick(task.gap)
                # The tick can pause and may conclude the run — re-
                # check before dispatching into a faulted environment.
                if _should_stop():
                    return

            async with review_idx_lock:
                idx = review_idx_box[0]
                review_idx_box[0] += 1

            loop = asyncio.get_event_loop()
            try:
                await loop.run_in_executor(
                    None,
                    lambda t=task, i=idx: review_one_fn(  # type: ignore[misc]
                        t.gap, shared, config, review_fn, result,
                        joern_server=joern_server,
                        audit_log=audit_log,
                        workqueue=workqueue,
                        reviewed_set=reviewed_set,
                        start_time=start_time,
                        layer_disagreements=layer_disagreements,
                        on_progress=on_progress,
                        review_idx=i,
                        total=total,
                        collector=collector,
                        graph=graph,
                        reviewed_outcomes=reviewed_outcomes,
                    ),
                )
            except Exception as exc:  # noqa: BLE001 — budget stop or per-task error record
                if _is_budget_stop(exc):
                    stats.budget_stopped = True
                    result.terminated_by = "llm_budget_exceeded"
                    return
                if _is_required_study_source_failure(exc):
                    raise
                _record_task_failure(
                    task, exc, config, result, collector, graph, stats,
                )
                await _after_completion()
                return

            graph.mark_complete(task.key)
            async with review_idx_lock:
                stats.completed += 1
            await _after_completion()

    # ── All-work-held stall watchdog ─────────────────────────────────
    # Livelock breaker for the hold/release cycle: when every wait
    # cycle re-evaluates an IDENTICAL held set while the study
    # consumer is provably making no progress (exited, or idle on an
    # empty queue), waiting longer cannot change anything — after
    # _ALL_HELD_STALL_CYCLES such cycles the held tasks are
    # force-released past the suppression gate (fail toward progress:
    # they review without the study context, exactly what an
    # unsuppressed task does). One loud line when it fires; with the
    # consumer-done guards upstream it should never fire — it exists
    # for the livelock variants those guards don't know about yet.
    held_stall = {"snap": None, "count": 0}

    def _consumer_stall_fingerprint() -> tuple | None:
        """A hashable "the consumer cannot make progress" state, or
        None while progress is still possible (mid-batch, queued work,
        or a queue implementation this cannot introspect)."""
        if study_queue is None:
            return ("no-consumer",)
        if getattr(study_queue, "consumer_done", False):
            return ("done",)
        drain_state = getattr(study_queue, "drain_state", None)
        if drain_state is None:
            return None
        try:
            progress, queue_empty, working = drain_state()
        except Exception:  # noqa: BLE001 — watchdog must never break the loop
            return None
        if working or not queue_empty:
            return None
        return ("idle", progress)

    def _held_stall_tick() -> bool:
        """Count consecutive no-progress wait cycles; True = break the
        stall now."""
        consumer = _consumer_stall_fingerprint()
        if consumer is None:
            held_stall["snap"] = None
            held_stall["count"] = 0
            return False
        snap = (
            tuple(sorted(
                (key, frozenset(blocked))
                for key, blocked in hold_set.items()
            )),
            consumer,
        )
        if snap == held_stall["snap"]:
            held_stall["count"] += 1  # type: ignore[operator]
        else:
            held_stall["snap"] = snap  # type: ignore[assignment]
            held_stall["count"] = 0
        return held_stall["count"] >= _ALL_HELD_STALL_CYCLES  # type: ignore[operator]

    def _force_release_held() -> None:
        blocking = sorted({c for s in hold_set.values() for c in s})
        logger.error(
            "executor: %d task(s) held for study of concept(s) %s "
            "across %d wait cycles with no study progress possible "
            "(consumer %s) — force-releasing them for review without "
            "the study context",
            len(held_tasks), ", ".join(blocking) or "?",
            held_stall["count"],
            "exited" if getattr(study_queue, "consumer_done", False)
            else "idle",
        )
        released = list(held_tasks.values())
        hold_set.clear()
        held_tasks.clear()
        held_stall["snap"] = None
        held_stall["count"] = 0
        _dispatch_ready(released, suppress=False)

    async def _quiesce_checkpoint() -> None:
        """Journal-checkpoint quiesce: stop issuing reviews, wait for
        inflight → 0 (bounded by the quiescer's drain bound), run the
        checkpoint SYNCHRONOUSLY on this thread, resume dispatch.

        Blocking the event loop for the checkpoint is the design: the
        loop has nothing inflight by construction when the call runs,
        and the checkpoint must never be submitted to the executor or
        wait on executor-produced state (the studywedge self-deadlock
        class). A drain that cannot reach zero within the bound
        aborts the attempt — the quiescer notes a retry cooldown and
        dispatch resumes immediately.
        """
        if quiescer is None:  # loop-head guard already excludes this
            return
        quiesce_state["draining"] = True
        try:
            deadline = quiescer.drain_deadline()
            while inflight:
                if _should_stop():
                    return
                timeout = deadline - time.monotonic()
                if timeout <= 0:
                    quiescer.note_drain_timeout(len(inflight))
                    return
                done, _p = await asyncio.wait(
                    inflight,
                    return_when=asyncio.FIRST_COMPLETED,
                    timeout=timeout,
                )
                inflight.difference_update(done)
                for completed in done:
                    if not completed.cancelled():
                        completed_error = completed.exception()
                        if isinstance(completed_error, BaseException) and not isinstance(completed_error, Exception):
                            raise completed_error
                for t in done:
                    if not t.cancelled() and t.exception() is not None:
                        task_error = t.exception()
                        if task_error is not None and (isinstance(task_error, BaseException) and not isinstance(task_error, Exception)
                                or _is_required_study_source_failure(task_error)):
                            raise task_error
                        logger.warning(
                            "unhandled task exception: %s",
                            t.exception(), exc_info=t.exception(),
                        )
                if _should_stop():
                    return  # the loop head's stop path takes over
            # inflight is empty; queued glance tasks are not running
            # work (no fds, no locks). The quiescer parks the study
            # consumer itself before the checkpoint core runs.
            quiescer.run_quiesced()
        finally:
            quiesce_state["draining"] = False

    def _idle_timeout() -> float | None:
        # The owner drives ready information on this existing coordinator
        # thread. None keeps the ordinary completion wait unchanged; only
        # outstanding knowledge work requests another bounded wake-up.
        if on_idle is None or _should_stop():
            return None
        timeout = on_idle()
        if timeout is None:
            return None
        if type(timeout) not in (int, float) or not 0 < timeout < float("inf"):
            raise ValueError("idle callback must return a finite positive timeout")
        return max(0.05, timeout)

    initial = graph.pop_ready(ec.max_workers)
    _dispatch_ready(initial)

    while (inflight or glance_pending or hold_set
           or (fair_review_admission and graph.pending > 0 and not _should_stop())):
        if (quiescer is not None and not _should_stop()
                and quiescer.should_attempt()):
            await _quiesce_checkpoint()
            if not _should_stop():
                # Re-prime: completions during the drain deliberately
                # skipped dispatch, so newly-ready work sits in the
                # graph.
                _dispatch_ready(graph.pop_ready(ec.max_workers))

        idle_timeout = _idle_timeout()
        if (on_idle is not None or fair_review_admission) and not _should_stop():
            # The owner callback may inject a newly useful continuation while
            # unrelated reviews are still running. Dispatch into free slots
            # here instead of waiting for an unrelated completion to drain it.
            # Calls still acquire the existing async throttle in _run_task.
            available = max(0, ec.max_workers - sum(not task.done() for task in inflight))
            if available:
                _dispatch_ready(graph.pop_ready(available))
        if _should_stop():
            # Stop requested: drop queued glance batches and held
            # tasks — they stay unreviewed gaps.  Without this the
            # loop reached ``asyncio.wait()`` with an empty inflight
            # set (ValueError) whenever a stop fired while glance
            # tasks were queued and nothing was in flight.
            glance_pending.clear()
            hold_set.clear()
            held_tasks.clear()
            if not inflight:
                break
        else:
            # Hold-release BEFORE the glance flush: a released
            # glance-tier task lands in glance_pending, so releasing
            # after the flush left the batch queued while the loop
            # fell through to ``asyncio.wait()`` on an EMPTY inflight
            # set — ValueError, run aborted — whenever only released
            # glance work remained.  Flushing last keeps this
            # iteration's wait set non-empty by construction.
            released = _release_held()
            if released:
                _dispatch_ready(released)
            if glance_pending:
                batch = list(glance_pending)
                glance_pending.clear()
                child = asyncio.create_task(_run_batch(batch))
                inflight.add(child)

        if not inflight:
            # glance_pending is empty here on both branches (flushed
            # above, or cleared by the stop path).
            if not hold_set:
                break
            # All work is held — wait for study to complete. The
            # stall watchdog bounds this: an unchanged held set with a
            # consumer that can no longer make progress force-releases
            # instead of waiting forever (see _held_stall_tick).
            if _held_stall_tick():
                _force_release_held()
                continue
            if study_event is not None:
                study_event.clear()
                try:
                    await asyncio.wait_for(
                        study_event.wait(), timeout=(
                            min(_ALL_HELD_WAIT_S, idle_timeout)
                            if idle_timeout is not None else _ALL_HELD_WAIT_S
                        ),
                    )
                except asyncio.TimeoutError:
                    pass
                continue
            break

        done, _pending = await asyncio.wait(
            inflight, return_when=asyncio.FIRST_COMPLETED, timeout=idle_timeout,
        )
        inflight -= done
        for completed in done:
            if not completed.cancelled():
                completed_error = completed.exception()
                if isinstance(completed_error, BaseException) and not isinstance(completed_error, Exception):
                    raise completed_error
        for t in done:
            if not t.cancelled() and t.exception() is not None:
                task_error = t.exception()
                if task_error is not None and (isinstance(task_error, BaseException) and not isinstance(task_error, Exception)
                        or _is_required_study_source_failure(task_error)):
                    raise task_error
                # Backstop only: _run_task/_run_batch record per-task
                # failures internally, so anything landing here is a
                # bug in the executor scaffolding itself.
                logger.warning(
                    "unhandled task exception: %s",
                    t.exception(), exc_info=t.exception(),
                )

    _check_drain_complete(graph, stats)

    repass = graph.repass_tasks()
    if repass and not _should_stop():
        logger.info(
            "cycle repass: re-reviewing %d functions with full callee context",
            len(repass),
        )

        async def _run_repass(task: Any) -> None:
            if _should_stop():
                return
            async with throttle.acquire():
                if _should_stop():
                    return
                if on_tick:
                    on_tick(task.gap)
                    # Post-tick stop re-check (see _run_task).
                    if _should_stop():
                        return
                async with review_idx_lock:
                    idx = review_idx_box[0]
                    review_idx_box[0] += 1
                loop = asyncio.get_event_loop()
                try:
                    await loop.run_in_executor(
                        None,
                        lambda t=task, i=idx: review_one_fn(  # type: ignore[misc]
                            t.gap, shared, config, review_fn, result,
                            joern_server=joern_server,
                            audit_log=audit_log,
                            workqueue=workqueue,
                            reviewed_set=reviewed_set,
                            start_time=start_time,
                            layer_disagreements=layer_disagreements,
                            on_progress=on_progress,
                            review_idx=i,
                            total=total,
                            collector=collector,
                            graph=graph,
                            reviewed_outcomes=reviewed_outcomes,
                        ),
                    )
                except Exception as exc:  # noqa: BLE001 — budget stop or logged per-task failure
                    if _is_budget_stop(exc):
                        stats.budget_stopped = True
                        result.terminated_by = "llm_budget_exceeded"
                        return
                    if _is_required_study_source_failure(exc):
                        raise
                    logger.warning(
                        "repass review failed for %s:%s (%s: %s)",
                        task.gap.get("file", "?"),
                        task.gap.get("name", "?"),
                        type(exc).__name__, exc, exc_info=exc,
                    )
                    async with review_idx_lock:
                        stats.failed += 1
                    return
                async with review_idx_lock:
                    stats.repass_completed += 1

        repass_inflight: set[asyncio.Task] = set()
        for task in repass:
            if _should_stop():
                break
            t = asyncio.create_task(_run_repass(task))
            repass_inflight.add(t)
        while repass_inflight:
            done, _rp = await asyncio.wait(
                repass_inflight, return_when=asyncio.FIRST_COMPLETED,
                timeout=_idle_timeout(),
            )
            repass_inflight -= done
            for completed in done:
                if not completed.cancelled():
                    completed_error = completed.exception()
                    if isinstance(completed_error, BaseException) and not isinstance(completed_error, Exception):
                        raise completed_error
            for t in done:
                if not t.cancelled() and t.exception() is not None:
                    task_error = t.exception()
                    if task_error is not None and (isinstance(task_error, BaseException) and not isinstance(task_error, Exception)
                            or _is_required_study_source_failure(task_error)):
                        raise task_error
                    logger.warning(
                        "unhandled repass exception: %s",
                        t.exception(), exc_info=t.exception(),
                    )

    stats.wall_time_s = time.monotonic() - wall_start
    return stats


# ── GLANCE batching helpers ───────────────────────────────────────────

_GLANCE_BATCH_SIZE = 10

# Per-run cap on glance-suspicious escalations to full individual
# review, derived from run size:
#
#   cap = clamp(_GLANCE_ESCALATION_FLOOR,
#               checklist_functions // _GLANCE_ESCALATION_DIVISOR,
#               _GLANCE_ESCALATION_CEILING)
#
# Cost model: every escalation converts a ~500-token glance guess into
# one full-priced individual review (full context budget — orders of
# magnitude more tokens than the glance itself), so the cap defends
# real dollars. The glance prompt biases toward clean, so honest
# suspicious rates are low; the divisor (1 escalation per 50 checklist
# functions, 2%) sits above the observed honest rate while bounding a
# model that flags everything. Both directions: LOWER (the old fixed
# 20) silently commits the cheap glance guess as the FINAL verdict for
# ≥99.8% of glance-suspicious functions on a kernel-scale checklist
# (~125k functions) — a silent depth downgrade on a verdict-carrying
# path; HIGHER buys full reviews with real money on a signal the
# glance tier exists to keep cheap, and the checklist size that drives
# the derivation is TARGET-derived — a hostile tree inflating its
# function count must not be able to buy unbounded escalation spend,
# hence the absolute ceiling (2,000 full reviews is already a large
# spend at typical per-review cost, itself still inside the run's LLM
# budget guard, which remains
# the hard backstop). Exhaustion is disclosed loudly: one warning plus
# a per-function suppressions.jsonl record (dropped=false) so coverage
# accounting can see which verdicts committed at glance depth.
_GLANCE_ESCALATION_FLOOR = 20
_GLANCE_ESCALATION_DIVISOR = 50
_GLANCE_ESCALATION_CEILING = 2000

# Derived-cap memo: (checklist-object, cap) pairs keyed on object
# identity (the stored strong reference pins the id) — same discipline
# as refutation.py's checklist caches. Small FIFO bound so long-lived
# processes don't accumulate dead checklists.
_GLANCE_CAP_MEMO_MAX = 4
_glance_cap_memo: list[tuple[Any, int]] = []


def _glance_escalation_cap(shared: Any) -> int:
    """Per-run glance-escalation cap for this run's checklist size.

    Falls back to the floor when the shared state carries no usable
    checklist (tests, degraded runs) — the pre-derivation behaviour.
    """
    checklist = getattr(shared, "checklist", None)
    if not isinstance(checklist, dict):
        return _GLANCE_ESCALATION_FLOOR
    files = checklist.get("files")
    if not isinstance(files, list) or not files:
        return _GLANCE_ESCALATION_FLOOR
    for obj, cap in _glance_cap_memo:
        if obj is checklist:
            return cap
    n_functions = 0
    for fentry in files:
        if isinstance(fentry, dict):
            items = fentry.get("items")
            if isinstance(items, list):
                n_functions += len(items)
    cap = max(
        _GLANCE_ESCALATION_FLOOR,
        min(n_functions // _GLANCE_ESCALATION_DIVISOR,
            _GLANCE_ESCALATION_CEILING),
    )
    _glance_cap_memo.append((checklist, cap))
    if len(_glance_cap_memo) > _GLANCE_CAP_MEMO_MAX:
        _glance_cap_memo.pop(0)
    return cap


def _escalate_glance_suspicious(task: Any, shared: Any, result: Any) -> bool:
    """Reserve a full individual review for a glance-suspicious function.

    A batch-glance "suspicious" is a ~500-token guess — the model's own
    "this looks wrong" signal — that previously committed directly and
    was never investigated (deepen requires a review body, sweeps fire
    on findings). Escalation upgrades the function's triage bucket to
    INVESTIGATE (so the re-review gets a full context budget), marks
    the gap ``force_review``, and counts against the per-run cap.

    Returns True when the caller should run the full review instead of
    committing the glance outcome; False when the cap is exhausted
    (the glance outcome then commits as before — but the depth
    downgrade is DISCLOSED: one warning on first exhaustion here, and
    a per-function suppressions.jsonl record written by the caller).
    """
    cap = _glance_escalation_cap(shared)
    with result._lock:
        if result.glance_escalated >= cap:
            result.glance_escalation_capped += 1
            first_denial = result.glance_escalation_capped == 1
            if first_denial:
                # Once per run, not per function: at kernel scale the
                # denials number in the thousands and a per-function
                # warning would bury the log. Per-function records go
                # to suppressions.jsonl via the caller.
                logger.warning(
                    "glance escalation cap exhausted (%d escalations, "
                    "cap derived from checklist size): further "
                    "glance-suspicious functions commit their ~500-token "
                    "glance verdict WITHOUT a full individual review — "
                    "per-function records in suppressions.jsonl "
                    "(verdict=glance_escalation_capped)",
                    cap,
                )
            return False
        result.glance_escalated += 1

    try:
        from .triage import TOKEN_BUDGETS, TriageBucket, TriageResult

        triage_results = getattr(shared, "triage_results", None)
        if triage_results is not None:
            prior = triage_results.get(task.key)
            reasons = tuple(getattr(prior, "reasons", ()) or ())
            triage_results[task.key] = TriageResult(
                bucket=TriageBucket.INVESTIGATE,
                reasons=reasons + (
                    "glance flagged suspicious — escalated to full review",
                ),
                token_budget=TOKEN_BUDGETS[TriageBucket.INVESTIGATE],
                priority_score=getattr(prior, "priority_score", 0.0),
            )
    except Exception:
        logger.debug(
            "triage upgrade failed for %s", task.key, exc_info=True,
        )
    task.gap["force_review"] = True
    return True


def _record_glance_cap_disclosure(
    config: Any, task: Any, outcome: Any,
) -> None:
    """suppressions.jsonl record for a glance verdict that would have
    escalated to a full review but hit the per-run cap.

    Coverage-visible disclosure through the house single-writer
    chokepoint (``core.analysis.reach_chokepoint.record_suppression``,
    same channel as the vendored/oracle triage decisions).
    ``dropped=False`` — nothing was suppressed; the record marks a
    review-DEPTH downgrade so downstream readers can distinguish
    "reviewed in full" from "committed at glance depth because the
    escalation budget ran out". Best-effort like every suppressions
    write — a failure here never blocks the commit path.
    """
    out_dir = getattr(config, "out_dir", None)
    if not out_dir:
        return
    try:
        from pathlib import Path

        from core.analysis.reach_chokepoint import record_suppression
    except ImportError:
        return
    file_path = task.gap.get("file", "") or ""
    function = task.gap.get("name", "") or ""
    line = task.gap.get("line_start", 0) or 0
    record_suppression(
        Path(out_dir),
        finding={
            "finding_id": f"audit-glance-cap:{file_path}:{function}:{line}",
            "rule_id": "audit:glance-escalation-cap",
            "file_path": file_path,
            "line": line,
            "function": function,
        },
        verdict="glance_escalation_capped",
        reason=(
            "glance flagged suspicious but the per-run escalation cap "
            "was exhausted — the ~500-token glance verdict committed "
            "without a full individual review"
        ),
        dropped=False,
        extra={"stage": "glance-escalation",
               "glance_status": str(outcome.status)},
    )


def _toolchain_screened(task: Any, shared: Any) -> bool:
    """True when triage routed this task on a TOOLCHAIN verdict —
    statically-linked C++ stdlib/runtime code identified by name
    provenance (core.audit.vendored_detector.SIGNAL_TOOLCHAIN).

    Keys on the structured ``vendor_signal`` field, never prose.
    Pinned / force-review rows never carry a vendor verdict (the
    triage lookup is gated), so an operator pin always keeps its
    escalation. Fail direction: no triage state, no verdict, or any
    other signal → False — the row competes for escalation as before.
    """
    triage_results = getattr(shared, "triage_results", None)
    if not triage_results:
        return False
    tr = triage_results.get(task.key)
    if tr is None:
        return False
    try:
        from .vendored_detector import SIGNAL_TOOLCHAIN
    except ImportError:
        return False
    return getattr(tr, "vendor_signal", None) == SIGNAL_TOOLCHAIN


def _record_toolchain_screen_disclosure(
    config: Any, task: Any, outcome: Any,
) -> None:
    """suppressions.jsonl record for a glance-suspicious verdict that
    committed WITHOUT competing for an escalation because the row is
    toolchain-screened.

    Same channel and shape as the cap disclosure: ``dropped=False``
    (nothing suppressed — the glance verdict committed, and a finding
    still passes the refutation gates); the record marks that the
    depth stopped at glance BY DESIGN so downstream readers can
    distinguish it from a cap exhaustion. Best-effort — a failure
    here never blocks the commit path.
    """
    out_dir = getattr(config, "out_dir", None)
    if not out_dir:
        return
    try:
        from pathlib import Path

        from core.analysis.reach_chokepoint import record_suppression
    except ImportError:
        return
    file_path = task.gap.get("file", "") or ""
    function = task.gap.get("name", "") or ""
    line = task.gap.get("line_start", 0) or 0
    record_suppression(
        Path(out_dir),
        finding={
            "finding_id": f"audit-toolchain-screen:{file_path}:{function}:{line}",
            "rule_id": "audit:toolchain-screen",
            "file_path": file_path,
            "line": line,
            "function": function,
        },
        verdict="toolchain_glance_screened",
        reason=(
            "glance flagged suspicious but the function is "
            "toolchain-screened (statically-linked C++ stdlib/runtime "
            "code, name-provenance gated) — the glance verdict "
            "committed without burning a paid escalation"
        ),
        dropped=False,
        extra={"stage": "glance-escalation",
               "glance_status": str(outcome.status)},
    )


def _is_glance(task: Any, shared: Any) -> bool:
    """True when the task may join a glance BATCH: classified GLANCE by
    the triage pass AND measurable as a batch member. Binary checklist
    units carry no source identity, so batch issuance
    (original_glance_members.original_batch_invocation) refuses them by
    design — they must take the individual review path instead.
    """
    from core.inventory.binary_builder import BINARY_PATH_PREFIX
    if str(task.gap.get("file", "")).startswith(BINARY_PATH_PREFIX):
        return False
    triage_results = getattr(shared, "triage_results", None)
    if not triage_results:
        return False
    tr = triage_results.get(task.key)
    return tr is not None and tr.bucket.value == "glance"


def _is_source_glance(task: Any, shared: Any) -> bool:
    """The shared batch issuer measures source members, not binary identities."""
    from core.inventory.binary_builder import is_binary_item

    return (
        _is_glance(task, shared)
        and type(task.gap.get("file")) is str
        and task.gap.get("is_binary") is not True
        and not is_binary_item(task.gap)
    )


def _get_batch_review_fn(shared: Any, config: Any) -> Any:
    """Try to build a batch review function from the LLM client."""
    try:
        llm_client = getattr(config, "llm_client", None)
        if llm_client is None:
            return None
        from .batch_glance import make_batch_review_fn
        models = getattr(config, "models", None)
        model_name = models[0] if models else None
        # The "default" sentinel means "no explicit model" — passing
        # it through would fail config_for_model resolution and log a
        # spurious warning on every run.
        if model_name == "default":
            model_name = None
        from .knowledge_resume_normal import original_normal_runtime
        runtime=original_normal_runtime(config)
        if runtime is None and getattr(config,"_knowledge_checkpoint_requirement",None)=="required":
            raise ValueError("original_batch_native_runtime_missing")
        return make_batch_review_fn(llm_client, model_name=model_name, original_runtime=runtime)
    except Exception:
        logger.debug("batch glance init failed", exc_info=True)
        return None


def _process_glance_batch(
    tasks: list[Any],
    batch_review_fn: Callable,
    shared: Any,
    config: Any,
    result: Any,
    review_one_fn: Callable,
    review_fn: Callable,
    *,
    joern_server: Any = None,
    audit_log: list | None = None,
    workqueue: list | None = None,
    reviewed_set: set | None = None,
    start_time: float = 0.0,
    layer_disagreements: list | None = None,
    on_progress: Callable | None = None,
    review_idx: int = 0,
    total: int = 0,
    collector: Any = None,
    graph: Any = None,
    reviewed_outcomes: dict[str, Any] | None = None,
    committed_keys: set | None = None,
) -> None:
    """Process a batch of GLANCE tasks in a single LLM call.

    On batch failure or per-function parse errors, falls back to
    individual ``review_one_fn`` calls for those functions.

    ``committed_keys`` (when a set is passed) accumulates the
    ``task.key`` of every member whose outcome — real or error — has
    been committed, INCLUDING members handled before a mid-batch
    raise. The async caller's except path consults it so already-
    committed members are not error-recorded a second time
    (double-commit + double-tally).

    The whole batch scopes :func:`review_work_active` — a glance
    batch is review work for the journal checkpoint's inflight guard
    exactly like an individual review (its escalation/fallback calls
    nest their own scopes harmlessly; the guard reads a count).
    """
    with _review_work_active():
        _process_glance_batch_inner(
            tasks, batch_review_fn, shared, config, result,
            review_one_fn, review_fn,
            joern_server=joern_server, audit_log=audit_log,
            workqueue=workqueue, reviewed_set=reviewed_set,
            start_time=start_time,
            layer_disagreements=layer_disagreements,
            on_progress=on_progress, review_idx=review_idx,
            total=total, collector=collector, graph=graph,
            reviewed_outcomes=reviewed_outcomes,
            committed_keys=committed_keys,
        )


def _process_glance_batch_inner(
    tasks: list[Any],
    batch_review_fn: Callable,
    shared: Any,
    config: Any,
    result: Any,
    review_one_fn: Callable,
    review_fn: Callable,
    *,
    joern_server: Any = None,
    audit_log: list | None = None,
    workqueue: list | None = None,
    reviewed_set: set | None = None,
    start_time: float = 0.0,
    layer_disagreements: list | None = None,
    on_progress: Callable | None = None,
    review_idx: int = 0,
    total: int = 0,
    collector: Any = None,
    graph: Any = None,
    reviewed_outcomes: dict[str, Any] | None = None,
    committed_keys: set | None = None,
) -> None:
    """Body of :func:`_process_glance_batch` (split so the inflight
    scope wraps it without re-indenting the batch logic)."""
    from .orchestrator import _build_context, _commit_outcome, _tally_outcome

    if committed_keys is None:
        committed_keys = set()

    from .knowledge_calls import KnowledgeCallRefused
    from .listed_source import listed_source_current, note_reviewed_file
    from .refutation_source import capture_source_identity

    # A function that is refused here stays out of the request. The individual
    # path below refuses it as well, and records why.
    contexts: list[Any] = []
    files_before = {task.gap["file"]: capture_source_identity(config.target_path, task.gap["file"])
                    for task in tasks}
    for task in tasks:
        try:
            contexts.append(_build_context(
                config, task.gap,
                shared.checklist, shared.context_map,
                shared.evidence_index,
            ))
        except KnowledgeCallRefused:
            contexts.append(None)

    asked = [ctx for ctx in contexts if ctx is not None]
    try:
        answers = iter(batch_review_fn(asked, config) if asked else ())
        outcomes = [None if ctx is None else next(answers, None) for ctx in contexts]
    except Exception as exc:  # noqa: BLE001 — ordinary batch failure falls back to individual reviews
        if _is_required_study_source_failure(exc):
            raise
        logger.warning("batch glance failed, falling back: %s", exc)
        outcomes = None

    for i, task in enumerate(tasks):
        outcome = outcomes[i] if outcomes else None
        if (outcome is not None and outcome.status != "error"
                and (not listed_source_current(shared.checklist, config.target_path, task.gap)
                     or capture_source_identity(config.target_path, task.gap["file"])
                     != files_before[task.gap["file"]])):
            # Written while the model had it. The answer is paid, but not a verdict.
            with result._lock:
                result.total_cost_usd += outcome.cost_usd or 0.0
            outcome = None
        if outcome is not None and outcome.status != "error":
            note_reviewed_file(result, config.target_path, task.gap["file"])
            outcome.line = task.gap.get("line_start", 0)

            # ── Glance-suspicious escalation ──────────────────────
            # The model's "this looks wrong" from a 500-token glance is
            # a lead, not a verdict — route it through a FULL
            # individual review instead of committing the guess. The
            # glance outcome is discarded (its verdict is replaced by
            # the full review) but its LLM spend stays on the ledger.
            # Past the cap the guess commits as before, but never
            # silently: the depth downgrade is disclosed per function.
            # Toolchain-screened rows (triage's structured toolchain
            # verdict: statically-linked stdlib/runtime code) never
            # enter the cap race — their suspicious guesses commit at
            # glance depth by design, disclosed per function, so
            # first-party rows keep the paid escalations.
            glance_escalates = False
            if outcome.status == "suspicious":
                if _toolchain_screened(task, shared):
                    _record_toolchain_screen_disclosure(
                        config, task, outcome,
                    )
                else:
                    glance_escalates = _escalate_glance_suspicious(
                        task, shared, result,
                    )
                    if not glance_escalates:
                        _record_glance_cap_disclosure(config, task, outcome)
            if glance_escalates:
                if outcome.cost_usd:
                    with result._lock:
                        result.total_cost_usd += outcome.cost_usd
                logger.info(
                    "glance flagged %s:%s suspicious — escalating to "
                    "full individual review",
                    outcome.file, outcome.function,
                )
                try:
                    from contextlib import nullcontext
                    from .knowledge_resume_normal import original_normal_runtime
                    native_runtime=original_normal_runtime(config)
                    route=nullcontext()  # type: contextlib.AbstractContextManager[object]
                    if native_runtime is not None:
                        from .original_glance_members import original_full_member_route
                        route=original_full_member_route(config,outcome,contexts[i],task.gap)
                    with route:
                        review_one_fn(
                            task.gap, shared, config, review_fn, result,
                            joern_server=joern_server,
                            audit_log=audit_log,
                            workqueue=workqueue,
                            reviewed_set=reviewed_set,
                            start_time=start_time,
                            layer_disagreements=layer_disagreements,
                            on_progress=on_progress,
                            review_idx=review_idx + i,
                            total=total,
                            collector=collector,
                            graph=graph,
                            reviewed_outcomes=reviewed_outcomes,
                        )
                except Exception as exc:
                    if isinstance(exc, RuntimeError) and is_budget_exceeded_error(exc):
                        raise
                    if _is_required_study_source_failure(exc):
                        raise
                    logger.warning(
                        "glance escalation review failed for %s:%s",
                        task.gap.get("file", "?"),
                        task.gap.get("name", "?"),
                        exc_info=True,
                    )
                    # The caller marks this task complete regardless —
                    # commit an error outcome (a still-a-gap status)
                    # so the failed escalation is not silently counted
                    # as reviewed with no journal row anywhere.
                    _commit_error_outcome(
                        task, exc, config, result, collector,
                    )
                committed_keys.add(task.key)
                continue

            # ── Refutation gates (glance batch) ───────────────────
            if outcome.status in POSITIVE_STATUSES:
                try:
                    from .refutation import refute_hypothesis

                    rv = refute_hypothesis(
                        outcome,
                        domain_model=getattr(shared, "domain_model", None),
                        checklist=shared.checklist,
                        config=config,
                        # Glance-batch refutations tally into the same
                        # run-level tier counters as the main review
                        # loop — omitting this left the disasm_xcheck
                        # stanza all-zero on runs whose only binary
                        # verdicts came through the glance batch.
                        tier_counters=result.tier_counters,
                    )
                    if rv is not None:
                        from .orchestrator import append_audit_log

                        append_audit_log(config.out_dir, {
                            "action": "refutation_gate",
                            "gate": rv.gate,
                            "key": f"{outcome.file}:{outcome.function}:{task.gap.get('line_start', 0)}",
                            "file": outcome.file,
                            "function": outcome.function,
                            "reason": rv.reason,
                            "demote_to": rv.demote_to,
                            "original_status": outcome.status,
                            "applied": True,
                            "batch": True,
                        })
                        from .orchestrator import _demote_outcome

                        outcome = _demote_outcome(
                            outcome, f"[{rv.gate}: {rv.reason}]",
                        )
                        outcome.status = rv.demote_to
                except Exception:
                    logger.debug(
                        "refutation gate error for %s:%s (glance batch)",
                        task.gap.get("file"), task.gap.get("name"),
                        exc_info=True,
                    )

            if collector is not None:
                collector.submit(outcome, task.gap)
            else:
                try:
                    _commit_outcome(config, outcome, task.gap, batch=True)
                except Exception:
                    logger.warning(
                        "commit failed for batch item %s:%s",
                        task.gap["file"], task.gap["name"], exc_info=True,
                    )
            committed_keys.add(task.key)
            if outcome.source_changed is True:
                outcome.status = "error"
            _tally_outcome(result, outcome)
            if on_progress:
                on_progress(review_idx + i, total, outcome)
        else:
            try:
                review_one_fn(
                    task.gap, shared, config, review_fn, result,
                    joern_server=joern_server,
                    audit_log=audit_log,
                    workqueue=workqueue,
                    reviewed_set=reviewed_set,
                    start_time=start_time,
                    layer_disagreements=layer_disagreements,
                    on_progress=on_progress,
                    review_idx=review_idx + i,
                    total=total,
                    collector=collector,
                    graph=graph,
                    reviewed_outcomes=reviewed_outcomes,
                )
            except Exception as exc:
                if isinstance(exc, RuntimeError) and is_budget_exceeded_error(exc):
                    raise
                if _is_required_study_source_failure(exc):
                    raise
                logger.warning(
                    "glance fallback failed for %s:%s",
                    task.gap.get("file", "?"),
                    task.gap.get("name", "?"),
                    exc_info=True,
                )
                # Same discipline as the escalation path: the caller
                # marks the task complete, so a swallowed fallback
                # failure needs an error outcome to stay a gap.
                _commit_error_outcome(
                    task, exc, config, result, collector,
                )
            committed_keys.add(task.key)

