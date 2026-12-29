"""Generic parallel dispatch for LLM tasks.

Provides DispatchTask base class and dispatch_task() function.
The dispatcher handles threading, progress, cost tracking, and error handling.
Task subclasses define semantics: what prompt, what schema, which model.
"""

import logging
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from typing import Any

# Error classification moved to the shared consumer-side envelope
# (core.llm.structured_call) — the word-boundary regexes this module
# introduced are now the ONE classifier, extended with audit's
# provider phrasings ("model refused", content_filter, "blocked by").
# The aliased names below stay as thin aliases: they are this
# package's documented seam (tests and callers import them from here).
from core.llm.structured_call import (
    classify_error_text as _classify_error,
)
from core.llm.structured_call import (
    is_auth_error_text as _is_auth_error,
)
from core.reporting.steps import ends_run
from core.run.finding_status import read_verdict
from core.sandbox.errors import SandboxSetupError
from core.security.log_sanitisation import escape_nonprintable

logger = logging.getLogger(__name__)

# Serializes progress-line emission across concurrently-draining
# dispatch stages (the orchestrator overlaps the independent
# post-judge stages on threads). ``print()`` issues two stream
# writes — text, then the newline — which can interleave mid-line
# between threads; a single locked write keeps every operator
# progress line whole. Module-level so concurrent dispatch_task
# calls serialize against EACH OTHER, not just within one call.
_EMIT_LOCK = threading.Lock()


def _emit(line: str, *, err: bool = False) -> None:
    """Write one whole progress line atomically to stdout or stderr."""
    stream = sys.stderr if err else sys.stdout
    with _EMIT_LOCK:
        stream.write(line + "\n")
        stream.flush()

# Corpora checked by dispatch preflight.  Excludes "structural_injection"
# because the assembled prompt contains RAPTOR's own JSON fields
# ("ruling": "false_positive", "is_exploitable": false) which those
# patterns legitimately match.
_DISPATCH_CORPORA = (
    "english",
    "role_injection",
    "unicode_smuggling",
    "encoding_evasion",
)


class _ModelCircuitOpen(Exception):
    """Signal from a worker that its model was already circuit-broken.

    Every (model, item) future is pre-submitted before the drain loop
    starts, so "stopping dispatch to this model" needs an execution-time
    check: a queued future whose model has since been declared dead
    raises this instead of spending another API call on it. Carries the
    model key as its message.
    """


class _ErrorDictResult(Exception):
    """A dispatch_fn returned a DispatchResult whose payload is an
    error envelope (``{"error": ...}``) instead of raising.

    Non-raising dispatch paths (the CC subprocess adapter, external
    clients that wrap failures) report every failure this way. The
    drain loop raises this internally so those failures flow through
    the SAME except-branch as raised exceptions — per-model
    circuit breaker, auth abort, error classification, and failure
    telemetry all fire. Without the re-route, a persistently dead
    transport masquerades as an endless stream of successes: the
    consecutive-failure counter is RESET on each error envelope and
    the run burns one full timeout per finding with no early stop.

    Carries the model name the dispatch path attributed the failure
    to (``""`` when the path didn't know).
    """

    def __init__(self, message: str, model_name: str = "") -> None:
        super().__init__(message)
        self.model_name = model_name


class DispatchResult:
    """Normalised result from any dispatch path (external LLM or CC)."""

    def __init__(self, result: dict[str, Any], cost: float = 0.0,
                 tokens: int = 0, model: str = "", duration: float = 0.0,
                 quality: float = 1.0, resolved_model: str | None = None,
                 thinking_tokens: int = 0) -> None:
        self.result = result
        self.cost = cost
        self.tokens = tokens
        self.model = model
        self.duration = duration
        self.quality = quality
        # Provider-reported thinking-token usage (0 when the provider
        # doesn't surface it). Funnelled into CostTracker.add_cost so
        # the run summary's thinking-token telemetry can fire.
        self.thinking_tokens = thinking_tokens
        # Provider-served snapshot behind the (possibly floating) `model`
        # alias, when the SDK exposed one. Carried into the per-finding result
        # dict so consensus/judge can record scorecard reliability against the
        # concrete model version, not the drifting alias.
        self.resolved_model = resolved_model


class DispatchTask:
    """Base class for parallel LLM dispatch tasks.

    Subclasses define what to dispatch (prompts, schemas, model selection).
    The generic dispatcher handles how (threading, progress, cost, errors).
    """

    name: str = "task"
    model_role: str = "analysis"
    temperature: float = 0.7
    budget_cutoff: float = 1.0  # 1.0 = never skip. 0.85 = skip at 85% budget

    def get_last_nonce(self) -> str:
        """Return the nonce from the most recent build_prompt call, if any.

        Subclasses that use PromptBundle should store bundle.nonce and
        return it here so the dispatcher can feed it to defense telemetry.
        """
        return ""

    def get_profile_name(self) -> str:
        """Return the defense profile name for telemetry."""
        return ""

    def select_items(self, items: list, prior_results: dict) -> list:
        """Select which items to process. Default: all items."""
        return items

    def get_models(self, role_resolution: dict) -> list:
        """Return list of models to dispatch to. Default: single model for this role."""
        model = role_resolution.get(f"{self.model_role}_model")
        return [model] if model else []

    def build_prompt(self, item: dict[str, Any]) -> str:
        """Build the prompt for one item. Must be implemented by subclass."""
        raise NotImplementedError

    def get_schema(self, _item: dict[str, Any]) -> dict | None:
        """Schema for structured output, or None for free-form generate()."""
        return None

    def get_system_prompt(self) -> str | None:
        """System prompt for this task."""
        return None

    def budget_tokens_for_model(self, model) -> int:
        """Context budget for user content (prompt) given a model.

        Returns 0 (no shedding) by default.  Subclasses that use
        prompt-budget shedding override this.
        """
        return 0

    def process_result(
        self, _item: dict[str, Any], result: DispatchResult,
    ) -> dict[str, Any]:
        """Post-process a single result. Default: return result dict with metadata."""
        out = dict(result.result)
        if result.cost > 0:
            out["cost_usd"] = result.cost
        if result.duration > 0:
            out["duration_seconds"] = round(result.duration, 1)
        if result.model:
            out["analysed_by"] = result.model
        if getattr(result, "resolved_model", None):
            # Concrete snapshot behind the alias — consumed by consensus/judge
            # scorecard recording (model_version) and available to coverage.
            out["resolved_model"] = result.resolved_model
        # Surface the validator quality score when the response was
        # incomplete. Lets downstream report consumers see *why* a
        # finding is unverdicted (gh #549) — `quality` defaults to 1.0
        # and only drops when `validate_structured_response` flags
        # missing required fields, so quietly omit it on the happy path.
        # Gate on the rounded value so a 0.999 score (which would
        # display as "1.00" anyway) doesn't pollute the output.
        quality_rounded = round(result.quality, 2)
        if quality_rounded < 1.0:
            out["quality"] = quality_rounded
        return out

    def finalize(self, results: list[dict], prior_results: dict) -> list[dict]:
        """Post-dispatch processing. Default: no-op.

        Override for consensus verdicts, etc.
        """
        return results

    def get_item_id(self, item: dict[str, Any]) -> str:
        """ID for result matching and progress display."""
        return item.get("finding_id", item.get("group_id", "unknown"))

    def get_item_display(self, item: dict[str, Any]) -> str:
        """Human-readable location for progress line."""
        fp = item.get("file_path", "")
        if fp:
            fp = fp.split("/")[-1]
            line = item.get("start_line", "")
            return f"{fp}:{line}" if line else fp
        return ""


def _format_elapsed(seconds: float) -> str:
    """Format elapsed seconds. Delegates to core.reporting.formatting."""
    from core.reporting.formatting import format_elapsed
    return format_elapsed(seconds)


# Consecutive-failure count at which even a PROVEN model (one with
# prior successes this run) is circuit-broken. Both-directions
# trade-off: lower and a transient burst (timeout storm, proxy blip —
# observed bursts run <= 5) kills a healthy model mid-run; higher and
# a model that succeeded once then died permanently (mid-run
# credential expiry, provider outage) burns one full timeout per
# remaining work item before anything stops it. The never-succeeded
# fast path stays at 3 — a model that has produced nothing but
# failures earns no patience.
_BREAKER_PROVEN_THRESHOLD = 10


def _breaker_should_open(consec: int, completed: int) -> bool:
    """Decide whether a model's circuit opens after its latest failure.

    ``consec`` is the model's current consecutive-failure streak;
    ``completed`` counts ALL of its drained completions this run
    (successes included). Two independent triggers:

    - Never-succeeded fast path: 3 consecutive failures from a model
      whose every completion so far was one of those failures
      (``completed == consec``) — a model that has produced nothing
      but failures earns no patience.
    - History-independent threshold: even a proven model (prior
      successes this run) opens after ``_BREAKER_PROVEN_THRESHOLD``
      consecutive failures — see the constant's both-directions
      rationale.
    """
    return ((consec >= 3 and completed == consec)
            or consec >= _BREAKER_PROVEN_THRESHOLD)


def dispatch_task(
    task: DispatchTask,
    items: list,
    dispatch_fn: Callable,
    role_resolution: dict,
    prior_results: dict,
    cost_tracker: Any,
    max_parallel: int = 3,
    prefilter_fn: Callable | None = None,
    refusals: list[SandboxSetupError] | None = None,
) -> list[dict[str, Any]]:
    """Generic parallel dispatcher.

    Handles threading, progress output, cost tracking, error handling,
    and auth abort. The task defines semantics (prompts, schemas, model
    selection). The dispatch_fn abstracts the LLM interaction.

    Args:
        task: DispatchTask subclass defining what to dispatch.
        items: Raw items (findings, groups, etc) — task.select_items filters them.
        dispatch_fn: Callable(prompt, schema, system_prompt,
            temperature, model) -> DispatchResult.
        role_resolution: Model role resolution dict from resolve_model_roles().
        prior_results: Results from earlier tasks, keyed by item ID.
        cost_tracker: CostTracker for budget enforcement.
        max_parallel: Maximum concurrent dispatches.
        prefilter_fn: Optional ``(item) -> Optional[result-dict]`` hook
            invoked before building the prompt and calling dispatch_fn.
            When it returns a dict the work item is short-circuited
            (no full ANALYSE call, no token/cost accounting beyond
            whatever the hook itself spent). Used by /agentic to wire
            in the scorecard prefilter; ``None`` for tasks that don't
            participate.
        refusals: When the sandbox refuses to start a program, no more
            items are started, and the answers that arrived are kept. With a
            list here the refusal is put into it and the rows are returned;
            without one it is raised after the answers are stored.

    Returns:
        List of result dicts, one per item dispatched. Failed items have "error" key.
    """
    selected = task.select_items(items, prior_results)
    if not selected:
        return []

    models = task.get_models(role_resolution)
    if not models:
        # CC path: no model resolution, dispatch_fn ignores model parameter
        models = [None]

    # Budget pre-check.
    #
    # Pre-fix this used `models[0].model_name` for the per-call
    # rate estimate. With multi-model dispatch (`--model
    # claude-opus --model gpt-4o`), the cost tracker estimated
    # the WHOLE phase as if every call used models[0]'s rate —
    # so a phase routing 50% of calls to a 10x-cheaper secondary
    # model still got estimated at the full primary rate.
    # Operators saw "skipped — budget" warnings on phases that
    # would actually have fit within budget.
    #
    # Use the MAXIMUM per-call rate across the model list. The
    # estimate is then conservative (over-, never under-), so
    # the budget gate fires at most where it should and never
    # silently skips a phase that would have fit.
    if task.budget_cutoff < 1.0:
        # Pick the most expensive model name as the pessimistic
        # estimator. cost_tracker.should_skip_phase indexes by
        # name to look up the rate; passing the priciest gives
        # the conservative ceiling. Fallback to "" if all None
        # (CC path) — should_skip_phase handles unknown.
        named_models = [m for m in models if m is not None]
        if named_models:
            try:
                model_name = max(
                    named_models,
                    key=lambda m: cost_tracker.estimate_cost(
                        1, model_name=m.model_name,
                    ),
                ).model_name
            except (AttributeError, TypeError):
                model_name = named_models[0].model_name
        else:
            model_name = ""
        total_calls = len(selected) * len(models)
        skip = cost_tracker.should_skip_phase(
            total_calls, model_name, task.budget_cutoff, task.name,
            # No named models ⇒ the CC subprocess path. Estimating CC
            # calls at the external-LLM default (~$0.03) under-gates
            # ~7x against the documented ~$0.20/finding observed rate.
            is_cc=not named_models,
        )
        if skip:
            _emit(f"\n  {task.name}: skipped ({len(selected)} items) — "
                  f"budget > {int(task.budget_cutoff * 100)}%"
                  f"; raise --max-cost to include")
            return []

    # Build work items: (model, item) pairs
    work: list[tuple[Any, Any]] = []
    for model in models:
        work.extend((model, item) for item in selected)

    _emit(f"\n  {task.name}: {len(selected)} items"
          + (f" x {len(models)} models" if len(models) > 1 else "")
          + f" (max {max_parallel} parallel)")

    start = time.monotonic()
    system_prompt = task.get_system_prompt()
    profile_name = task.get_profile_name()

    from core.llm.concurrency import read_throttle_cooldown_s
    from core.llm.throttle import AdaptiveThrottle
    _throttle = AdaptiveThrottle(
        max_parallel, cooldown_s=read_throttle_cooldown_s(),
    )

    try:  # guarantees _throttle.close() on any exit path
        return _dispatch_inner(
            task, work, selected, dispatch_fn, cost_tracker,
            max_parallel, prefilter_fn, prior_results, _throttle,
            start, system_prompt, profile_name, refusals,
        )
    finally:
        if _throttle.signal_count:
            logger.info(
                "dispatch throttle: %d 429 signals, effective=%d/%d",
                _throttle.signal_count, _throttle.effective_workers,
                _throttle.max_workers,
            )
        _throttle.close()


def _dispatch_inner(
    task, work, selected, dispatch_fn, cost_tracker,
    max_parallel, prefilter_fn, prior_results, _throttle,
    start, system_prompt, profile_name, refusals=None,
):
    from core.security.prompt_input_preflight import preflight
    from core.security.prompt_telemetry import defense_telemetry

    total = len(work)
    completed = 0
    running_cost = 0.0
    results = []
    abort = False
    abort_reason = "auth failure"
    refused: list[SandboxSetupError] = []
    _per_model_auth_fail: set = set()
    _per_model_dead: set = set()
    _per_model_state: dict[str, dict[str, int]] = {}

    # Guards _per_model_dead: the drain loop (main thread) adds dead
    # models while worker threads check membership in _do_one.
    _dead_lock = threading.Lock()
    # Key by (item_id, model_key) tuple — NOT just item_id. With N
    # models analysing the same item (multi-model orchestration),
    # all N writes land on the same `iid` key and last-writer-
    # wins, then the first completed future pops the entry and
    # the remaining N-1 model responses see an empty nonce →
    # `defense_telemetry.record_response` silently never fires
    # for them, defeating the entire prompt-injection / nonce-
    # leak detection layer (it can't detect leakage if it never
    # gets to compare the response against the nonce). Each
    # (item, model) pair must hold its own nonce to its own
    # completion.
    _nonces: dict[tuple, str] = {}
    _nonces_lock = threading.Lock()
    task._tls_budget = threading.local()

    def _model_key(m) -> str:
        """Stable hashable identity for a model object — same
        formula used for telemetry's `model_id` so the nonce
        lookup matches the recorded response."""
        return getattr(m, "model_name", None) or str(m)

    with ThreadPoolExecutor(max_workers=max_parallel) as executor:
        futures = {}
        for model, item in work:
            def _do_one(m=model, it=item):
                if refused:
                    raise refused[0]  # no more items are started
                try:
                    return _answer(m, it)
                except SandboxSetupError as refusal:
                    refused.append(refusal)
                    raise

            def _answer(m, it):
                # Circuit-breaker enforcement. All (model, item)
                # futures are pre-submitted before the drain loop
                # starts, so a model declared dead mid-run still has
                # queued work — short-circuit those futures here
                # instead of spending another API call on a model
                # that keeps failing.
                with _dead_lock:
                    if _model_key(m) in _per_model_dead:
                        raise _ModelCircuitOpen(_model_key(m))
                # Prefilter hook (fast-tier scorecard) — fires before
                # prompt build and full dispatch so we don't pay for
                # token-heavy work when the cheap-tier verdict is
                # trusted. Returning a dict here ends this work item
                # with that result; ``None`` proceeds to full dispatch.
                if prefilter_fn is not None:
                    sc_result = prefilter_fn(it)
                    if sc_result is not None:
                        model_name = m.model_name if m is not None else "prefilter"
                        return DispatchResult(
                            result=sc_result,
                            cost=0.0,
                            tokens=0,
                            model=model_name,
                            duration=0.0,
                            quality=1.0,
                        )
                task._tls_budget.tokens = task.budget_tokens_for_model(m)
                prompt = task.build_prompt(it)
                nonce = task.get_last_nonce()
                if nonce:
                    iid = task.get_item_id(it)
                    with _nonces_lock:
                        _nonces[(iid, _model_key(m))] = nonce
                pf = preflight(prompt, corpora=_DISPATCH_CORPORA, strict=True)
                defense_telemetry.record_preflight(hit=pf.has_injection_indicators)
                schema = task.get_schema(it)
                with _throttle.acquire_sync():
                    return dispatch_fn(prompt, schema, system_prompt, task.temperature, m)

            future = executor.submit(_do_one)
            futures[future] = (model, item)

        # Which futures the drain loop below actually consumed — the
        # post-abort straggler sweep needs the complement.
        drained_futures: set[Future] = set()

        for future in as_completed(futures):
            drained_futures.add(future)
            model, item = futures[future]
            item_id = task.get_item_id(item)
            model_key = _model_key(model)
            completed += 1
            elapsed = time.monotonic() - start

            try:
                dispatch_result = future.result()
                payload = getattr(dispatch_result, "result", None)
                # Key-presence check, per _ErrorDictResult's contract
                # (dicts with an ``error`` key): a truthiness check
                # let an ``{"error": ""}`` envelope ride the success
                # path and reset the circuit breaker.
                if isinstance(payload, dict) and "error" in payload:
                    # Error envelope from a non-raising dispatch path —
                    # book any cost the failed call still burned (a CC
                    # timeout can bill before dying), then route the
                    # failure through the except-branch below so the
                    # circuit breaker / auth abort / telemetry see it.
                    _err_cost = getattr(dispatch_result, "cost", 0) or 0
                    _err_tokens = getattr(dispatch_result, "tokens", 0) or 0
                    _err_model = getattr(dispatch_result, "model", "") or ""
                    if _err_cost > 0 or _err_tokens > 0:
                        cost_tracker.add_cost(
                            _err_model or "unknown", _err_cost,
                            tokens=_err_tokens,
                        )
                        running_cost += _err_cost
                    raise _ErrorDictResult(
                        str(payload.get("error")), model_name=_err_model,
                    )
                processed = task.process_result(item, dispatch_result)
                processed["finding_id"] = item_id
                processed["_quality"] = getattr(dispatch_result, "quality", 1.0)
                item_cost = processed.get("cost_usd", 0)
                running_cost += item_cost
                results.append(processed)
                # Reset this model's consecutive-failure counter
                # — successful response means we're not in a
                # death spiral for this model.
                pm = _per_model_state.setdefault(
                    model_key, {"consec": 0, "completed": 0},
                )
                pm["completed"] += 1
                pm["consec"] = 0

                # Record defense telemetry (nonce leakage, schema rejection)
                with _nonces_lock:
                    nonce = _nonces.pop((item_id, model_key), "")
                if nonce and profile_name:
                    raw = ""
                    has_dict = (
                        hasattr(dispatch_result, "result")
                        and isinstance(dispatch_result.result, dict)
                    )
                    if has_dict:
                        raw = dispatch_result.result.get("content", "")
                    raw_text = raw or str(dispatch_result.result)
                    defense_telemetry.record_response(
                        model_id=processed.get("analysed_by", "unknown"),
                        profile_name=profile_name,
                        nonce=nonce,
                        raw_response=raw_text,
                        schema_accepted=True,
                        schema_retried=False,
                    )
                    from core.security.prompt_envelope import nonce_leaked_in
                    if nonce_leaked_in(nonce, raw_text):
                        processed["_nonce_leaked"] = True

                # Feed costs AND tokens to tracker. Pre-fix only
                # `cost` was passed; the dispatch_result already
                # carried `tokens` (provider-reported usage from
                # external LLM clients, or _tokens parsed from CC
                # subprocess envelope). CostTracker stored token
                # totals (`_total_tokens`, `_thinking_tokens`)
                # but they stayed at 0 across every run because
                # this single call site was the funnel and it
                # dropped the kwarg. `get_summary()` then
                # reported `total_tokens: 0` regardless of actual
                # usage, breaking telemetry, cost-per-token
                # diagnostics, and the model-economy reports the
                # operator UI surfaces.
                # Pre-fix the gate was `if item_cost > 0:`,
                # which dropped CC zero-cost responses entirely
                # — neither the cost (0, fine) NOR the TOKEN
                # COUNT got recorded. CC subprocess invocations
                # (`claude -p`) are billed at the parent layer
                # but produce real token usage that the
                # downstream model-economy report needs to
                # surface.
                #
                # Run the gate as `cost > 0 OR tokens > 0`:
                # zero-cost responses with token usage still
                # contribute to token telemetry, while
                # truly-empty responses (no cost, no tokens —
                # error envelopes, immediate refusals) skip
                # cleanly.
                model_name = processed.get("analysed_by", "unknown")
                item_tokens = getattr(dispatch_result, "tokens", 0) or 0
                item_thinking = getattr(
                    dispatch_result, "thinking_tokens", 0,
                ) or 0
                if item_cost > 0 or item_tokens > 0 or item_thinking > 0:
                    cost_tracker.add_cost(
                        model_name, item_cost, tokens=item_tokens,
                        thinking_tokens=item_thinking,
                    )

                # Progress line. `display` derives from the scanned
                # (hostile) repo — file basenames, group criterion
                # values — and goes straight to the operator TTY:
                # escape non-printables so a crafted filename cannot
                # drive ANSI/OSC sequences (title changes, log-line
                # forgery) onto the terminal mid-run.
                display = escape_nonprintable(task.get_item_display(item))
                if "is_exploitable" in processed:
                    exploitable = read_verdict(processed, "is_exploitable")
                    score = processed.get("exploitability_score")
                    ruling = processed.get("ruling")
                    if exploitable is None:
                        # Response validation nulled the verdict —
                        # the model abstained. "not exploitable" on
                        # the progress line would show the operator
                        # a definitive ruling nobody made.
                        status = "no verdict"
                    else:
                        try:
                            if exploitable:
                                status = f"exploitable ({float(score):.2f})"
                            else:
                                status = "not exploitable"
                        except (ValueError, TypeError):
                            status = ("exploitable" if exploitable
                                      else "not exploitable")
                        # Show short ruling labels (enum values), not
                        # long-form text
                        valid_rulings = {
                            "false_positive", "unreachable",
                            "test_code", "dead_code", "mitigated",
                        }
                        if (ruling and ruling in valid_rulings
                                and not exploitable):
                            status = ruling.replace("_", " ")
                else:
                    status = "done"
                cost = processed.get("cost_usd")
                try:
                    cost_str = f"  ${float(cost):.2f}" if cost else ""
                except (ValueError, TypeError):
                    cost_str = ""
                # Task name in the bracket: concurrent post-judge
                # stages interleave their per-item lines on one
                # stream — unlabeled counters would be ambiguous.
                prefix = (
                    f"  [{task.name} {completed}/{total} "
                    f"{_format_elapsed(elapsed)} "
                    f"${running_cost:.2f}]"
                )
                _emit(f"{prefix} {display} {status}{cost_str}")

            except _ModelCircuitOpen:
                # The worker short-circuited a pre-submitted future
                # for an already-dead model: no API call was made, no
                # nonce was stored, and this is not a fresh failure —
                # record the skip without touching the per-model
                # consecutive-failure counters or telemetry.
                model_name = model.model_name if model is not None else "?"
                results.append({
                    "finding_id": item_id,
                    "error": "skipped (model circuit-broken)",
                    "error_type": "circuit_breaker",
                    "analysed_by": model_name,
                })
                display = escape_nonprintable(task.get_item_display(item))
                prefix = (
                    f"  [{task.name} {completed}/{total} "
                    f"{_format_elapsed(elapsed)} "
                    f"${running_cost:.2f}]"
                )
                _emit(f"{prefix} {display} skipped — model circuit-broken")

            except SandboxSetupError as e:
                results.append({
                    "finding_id": item_id, "error": str(e), "error_type": "sandbox",
                    "analysed_by": model.model_name if model is not None else "claude-code"})
                abort = True
                abort_reason = "the sandbox refused to start a program"
                executor.shutdown(wait=False, cancel_futures=True)
                break

            except Exception as e:  # noqa: BLE001 — per-item isolation: one failed dispatch must not sink the batch
                err_str = str(e)
                error_type = _classify_error(err_str)
                model_name = model.model_name if model is not None else "?"
                if isinstance(e, _ErrorDictResult) and e.model_name:
                    # The error envelope carried its own attribution
                    # (e.g. "claude-code") — better than the "?" bucket
                    # the CC path (model=None) would otherwise land in.
                    model_name = e.model_name
                results.append({"finding_id": item_id, "error": err_str,
                                "error_type": error_type,
                                "analysed_by": model_name})
                display = escape_nonprintable(task.get_item_display(item))
                prefix = (
                    f"  [{task.name} {completed}/{total} "
                    f"{_format_elapsed(elapsed)} "
                    f"${running_cost:.2f}]"
                )
                # err_str can embed response excerpts on the external
                # LLM path (the CC path pre-escapes; this one is the
                # chokepoint for everything else).
                _emit(f"{prefix} {display} FAILED — {escape_nonprintable(err_str)}")

                # Record schema failure telemetry (skip auth/network errors)
                if error_type not in ("auth", "timeout") and profile_name:
                    with _nonces_lock:
                        nonce = _nonces.pop((item_id, model_key), "")
                    if nonce:
                        # When dispatching via CC (model=None,
                        # cc_dispatch.invoke_cc_simple), `model` is
                        # None and pre-fix `getattr(None,
                        # "model_name", str(None))` produced the
                        # literal string "None" as the telemetry
                        # model_id. Per-model telemetry counters
                        # then attributed every CC schema failure
                        # to a phantom model called "None" instead
                        # of "claude-code". Coerce the CC case to
                        # the canonical "claude-code" string so
                        # failure telemetry matches the success
                        # path's `analysed_by` attribution
                        # (cc_dispatch.py sets it to "claude-code").
                        if model is None:
                            model_id = "claude-code"
                        else:
                            model_id = getattr(model, "model_name", str(model))
                        defense_telemetry.record_response(
                            model_id=model_id,
                            profile_name=profile_name,
                            nonce=nonce,
                            raw_response=err_str,
                            schema_accepted=False,
                            schema_retried=False,
                        )

                # Per-model auth-failure tracking. Pre-fix any
                # single auth error from ANY model aborted the
                # WHOLE dispatch — so with multi-model dispatch
                # (M models × N findings) a single bad credential
                # on one model killed work in progress on every
                # other valid model. Track per (model_key, "auth")
                # and only abort when ALL models active for this
                # task have hit auth errors.
                if _is_auth_error(err_str):
                    _per_model_auth_fail.add(model_key)
                    distinct_models = {_model_key(m) for m, _ in work}
                    if _per_model_auth_fail >= distinct_models:
                        _emit(
                            "\n  All models hit auth/billing"
                            " errors — aborting remaining",
                            err=True,
                        )
                        abort = True
                        abort_reason = "auth failure"
                        executor.shutdown(wait=False, cancel_futures=True)
                        break
                    # Single-model auth failure — keep dispatching
                    # to other models. Surface the per-model
                    # failure but don't kill peers.
                    _emit(
                        f"  (model {model_key} auth-failed;"
                        " continuing with other models)",
                        err=True,
                    )

                # Per-model consecutive_errors. Pre-fix the global
                # counter triggered "3 consecutive failures" abort
                # when one bad model's failures interleaved with
                # other models' successes — with M models the
                # round-robin scheduler frequently hit
                # fail/fail/fail-from-same-model bursts that the
                # GLOBAL counter saw as universal failure even
                # when other models had succeeded between them.
                # Open/stay-closed logic lives in
                # _breaker_should_open; a model whose circuit opens
                # gets its remaining futures short-circuited by the
                # dead-check in _do_one.
                pm = _per_model_state.setdefault(
                    model_key, {"consec": 0, "completed": 0},
                )
                pm["completed"] += 1
                pm["consec"] += 1
                if _breaker_should_open(pm["consec"], pm["completed"]):
                    _emit(
                        f"\n  Model {model_key}:"
                        f" {pm['consec']} consecutive"
                        " failures — stopping dispatch"
                        " to this model (others continue)",
                        err=True,
                    )
                    with _dead_lock:
                        _per_model_dead.add(model_key)
                    distinct_models = {_model_key(m) for m, _ in work}
                    if _per_model_dead >= distinct_models:
                        _emit(
                            "\n  All models circuit-broken —"
                            " aborting remaining",
                            err=True,
                        )
                        abort = True
                        abort_reason = "all models circuit-broken"
                        executor.shutdown(wait=False, cancel_futures=True)
                        break

    if abort:
        # Straggler sweep. The executor context-exit above ran
        # shutdown(wait=True), so every future is now drained,
        # cancelled, or done-but-undrained. The undrained ones are
        # stragglers: futures whose dead-check beat the dead-add, so a
        # REAL API call ran to completion after the drain loop's abort
        # break. Without this sweep a straggler's telemetry event was
        # LOST and the backfill below rewrote its real outcome as
        # "aborted (...)" — a paid-for result (or a real failure that
        # telemetry must count) mislabelled as an abort casualty.
        for future, (model, item) in futures.items():
            if (future in drained_futures or future.cancelled()
                    or not future.done()):
                continue
            item_id = task.get_item_id(item)
            model_key = _model_key(model)
            model_name = model.model_name if model is not None else "?"
            err_str = None
            dispatch_result = None
            exc = future.exception()
            if isinstance(exc, _ModelCircuitOpen):
                # Short-circuited before dispatch: no API call, no
                # fresh failure — same skip row as the drain loop.
                results.append({
                    "finding_id": item_id,
                    "error": "skipped (model circuit-broken)",
                    "error_type": "circuit_breaker",
                    "analysed_by": model_name,
                })
                continue
            if exc is not None:
                err_str = str(exc)
            else:
                dispatch_result = future.result()
                payload = getattr(dispatch_result, "result", None)
                # Key-presence check, per _ErrorDictResult's contract
                # (mirrors the drain loop's envelope handling).
                if isinstance(payload, dict) and "error" in payload:
                    err_str = str(payload.get("error"))
                    _err_cost = getattr(dispatch_result, "cost", 0) or 0
                    _err_tokens = getattr(
                        dispatch_result, "tokens", 0) or 0
                    _err_model = getattr(
                        dispatch_result, "model", "") or ""
                    if _err_cost > 0 or _err_tokens > 0:
                        cost_tracker.add_cost(
                            _err_model or "unknown", _err_cost,
                            tokens=_err_tokens,
                        )
                    if _err_model:
                        model_name = _err_model
            if err_str is None:
                try:
                    processed = task.process_result(item, dispatch_result)
                except Exception as e:  # noqa: BLE001 — per-item isolation, as in the drain loop
                    err_str = str(e)
                else:
                    processed["finding_id"] = item_id
                    processed["_quality"] = getattr(
                        dispatch_result, "quality", 1.0)
                    item_cost = processed.get("cost_usd", 0)
                    item_tokens = getattr(
                        dispatch_result, "tokens", 0) or 0
                    item_thinking = getattr(
                        dispatch_result, "thinking_tokens", 0) or 0
                    if (item_cost > 0 or item_tokens > 0
                            or item_thinking > 0):
                        cost_tracker.add_cost(
                            processed.get("analysed_by", "unknown"),
                            item_cost, tokens=item_tokens,
                            thinking_tokens=item_thinking,
                        )
                    # Nonce-leak check, mirroring the drain's success
                    # path: the leak flag still has consumers after an
                    # abort — the defense summary merged into run
                    # output, and the cross-family recheck's item
                    # selection (whose checker model can be healthy
                    # even when every model here died). The recheck
                    # skips rows carrying an "error" key, so the old
                    # "aborted" mislabel accidentally quarantined a
                    # leaking straggler; sweeping it in unflagged
                    # would PROMOTE it instead.
                    with _nonces_lock:
                        nonce = _nonces.pop((item_id, model_key), "")
                    if nonce and profile_name:
                        raw = ""
                        has_dict = (
                            hasattr(dispatch_result, "result")
                            and isinstance(dispatch_result.result, dict)
                        )
                        if has_dict:
                            raw = dispatch_result.result.get("content", "")
                        raw_text = raw or str(dispatch_result.result)
                        defense_telemetry.record_response(
                            model_id=processed.get(
                                "analysed_by", "unknown"),
                            profile_name=profile_name,
                            nonce=nonce,
                            raw_response=raw_text,
                            schema_accepted=True,
                            schema_retried=False,
                        )
                        from core.security.prompt_envelope import (
                            nonce_leaked_in,
                        )
                        if nonce_leaked_in(nonce, raw_text):
                            processed["_nonce_leaked"] = True
                    results.append(processed)
                    continue
            error_type = _classify_error(err_str)
            results.append({"finding_id": item_id, "error": err_str,
                            "error_type": error_type,
                            "analysed_by": model_name})
            # Record the straggler's failure telemetry exactly like
            # the drain loop would have (skip auth/network errors).
            if error_type not in ("auth", "timeout") and profile_name:
                with _nonces_lock:
                    nonce = _nonces.pop((item_id, model_key), "")
                if nonce:
                    if model is None:
                        model_id = "claude-code"
                    else:
                        model_id = getattr(model, "model_name", str(model))
                    defense_telemetry.record_response(
                        model_id=model_id,
                        profile_name=profile_name,
                        nonce=nonce,
                        raw_response=err_str,
                        schema_accepted=False,
                        schema_retried=False,
                    )

        completed_ids = {r.get("finding_id") for r in results}
        for item in selected:
            item_id = task.get_item_id(item)
            if item_id not in completed_ids:
                # Pre-fix this hardcoded "aborted (auth failure)" even
                # when the abort came from the all-models-circuit-broken
                # branch — mislabelling non-auth death spirals in the
                # per-item error records. Carry the actual reason.
                results.append({
                    "finding_id": item_id,
                    "error": f"aborted ({abort_reason})",
                })

    # Finalize (e.g. consensus verdict rules)
    final = task.finalize(results, prior_results)
    if refused:
        # One that ends the run counts more than one that ends this task.
        gravest = next(filter(ends_run, refused), refused[0])
        if refusals is None:
            raise gravest
        refusals.append(gravest)
    return final
