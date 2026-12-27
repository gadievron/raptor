"""LLM concurrency primitives.

Provides ``derive_max_workers()`` for any component that needs to
choose a safe concurrency level for LLM calls, ``run_parallel()``
for fan-out of synchronous LLM work across threads with adaptive
rate-limit backoff, and tuning readers for ``tuning.json`` knobs.

``derive_max_workers`` and the tuning readers previously lived in
``core.audit.executor`` — moved here so non-audit consumers (IRIS,
concepts, dataflow, threat model) can import without a layering
violation.
"""

from __future__ import annotations

import json
import logging
import math
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, TypeVar

logger = logging.getLogger(__name__)

T = TypeVar("T")

MAX_WORKERS_CAP = 32

# Concurrency ceiling when the primary model is served by the
# claudecode transport. RPM-derived counts assume an API connection
# per worker; here every worker is a full ``claude`` CLI subprocess
# (multi-second boot, hundreds of MB RSS), and N parallel first
# requests with an identical prompt prefix race the server-side
# prompt cache — each pays the full cache WRITE instead of one
# writing and N-1 reading (measured ~19k tokens per miss — an
# order-of-magnitude cost multiple over a hit). A small pool keeps the pipeline parallel while the
# cache warms after call one. ``RAPTOR_CC_MAX_WORKERS`` overrides;
# ``tuning.json``'s ``max_llm_workers`` still beats both.
CC_MAX_WORKERS_DEFAULT = 4


def _claudecode_worker_cap() -> int:
    import os
    raw = os.environ.get("RAPTOR_CC_MAX_WORKERS", "")
    try:
        cap = int(raw) if raw else CC_MAX_WORKERS_DEFAULT
    except ValueError:
        logger.warning(
            "RAPTOR_CC_MAX_WORKERS=%r is not an integer — using %d",
            raw, CC_MAX_WORKERS_DEFAULT,
        )
        cap = CC_MAX_WORKERS_DEFAULT
    return max(1, min(cap, MAX_WORKERS_CAP))


# Concurrency ceiling when the primary model routes via Bedrock.
# RPM-derived counts assume the account's quota belongs to this run;
# on Bedrock the quota is per-account-per-region and SHARED — most
# visibly with the operator's own interactive Claude Code session on
# the same account, which a 32-worker analysis burst can 429-starve.
# ``RAPTOR_BEDROCK_MAX_WORKERS`` overrides; ``tuning.json``'s
# ``max_llm_workers`` still beats both. This is the fair-share value
# under the default ``llm_account_posture=shared``.
BEDROCK_MAX_WORKERS_DEFAULT = 8

# Bedrock ceiling under ``llm_account_posture=solo`` — the operator
# asserts the per-account-per-region quota belongs to this host's
# runs, so the fair-share ceiling would leave a latency-bound run
# slow for nobody's benefit. Still a ceiling, not the 32-worker cap:
# too HIGH churns 429s even on a solo account (a burst past the
# quota's token-rate makes the adaptive throttle oscillate instead of
# stream, and every retry re-pays prompt tokens); too LOW leaves
# latency-bound runs serialised behind a limit whose protective
# rationale the posture just revoked. 16 doubles fair-share while
# staying under the burst size observed to trip account-level 429
# storms at 32.
BEDROCK_MAX_WORKERS_SOLO = 16


def _bedrock_worker_cap(posture: str = "shared") -> int:
    import os
    default = (BEDROCK_MAX_WORKERS_SOLO if posture == "solo"
               else BEDROCK_MAX_WORKERS_DEFAULT)
    raw = os.environ.get("RAPTOR_BEDROCK_MAX_WORKERS", "")
    try:
        # The env override beats posture in BOTH directions — it is
        # the more specific operator statement.
        cap = int(raw) if raw else default
    except ValueError:
        logger.warning(
            "RAPTOR_BEDROCK_MAX_WORKERS=%r is not an integer — using %d",
            raw, default,
        )
        cap = default
    return max(1, min(cap, MAX_WORKERS_CAP))


def _is_bedrock_primary(model: str) -> bool:
    """True when *model* is served by the Bedrock provider — same
    detection shape as :func:`_is_claudecode_primary`."""
    try:
        from core.llm.config import _get_default_primary_model
        mc = _get_default_primary_model()
    except Exception:  # noqa: BLE001 — config probing is best-effort
        return False
    if mc is None or mc.provider != "bedrock":
        return False
    return model in ("default", mc.model_name)


# Concurrency ceiling when the primary model is served by a single local
# inference server (Ollama, or any OpenAI-compatible endpoint on a
# loopback host such as vLLM / LM Studio / llama.cpp). Unlike a cloud
# API, one local server shares a single GPU/weight/KV-cache pool — N
# concurrent requests contend for it and either queue, thrash, or OOM the
# box. The adaptive 429 throttle can't help (local servers don't emit
# 429s under load), so the cap must be set a priori. Conservative default
# of 2; ``RAPTOR_LOCAL_MAX_WORKERS`` overrides. Unlike the CC/Bedrock
# caps, the local cap also clamps the ``tuning.json`` override — a stale
# ``max_llm_workers`` left over from a cloud run must not flood a single
# GPU (cloud providers have backpressure via 429s; a local server OOMs).
LOCAL_MAX_WORKERS_DEFAULT = 2


def _local_worker_cap() -> int:
    import os
    raw = os.environ.get("RAPTOR_LOCAL_MAX_WORKERS", "")
    try:
        cap = int(raw) if raw else LOCAL_MAX_WORKERS_DEFAULT
    except ValueError:
        logger.warning(
            "RAPTOR_LOCAL_MAX_WORKERS=%r is not an integer — using %d",
            raw, LOCAL_MAX_WORKERS_DEFAULT,
        )
        cap = LOCAL_MAX_WORKERS_DEFAULT
    return max(1, min(cap, MAX_WORKERS_CAP))


def _is_local_primary(model: str) -> bool:
    """True when *model* is served by a single local inference server.

    Delegates to ``core.llm.egress.is_local_inference`` for the
    provider/api_base detection, then verifies *model* actually names
    the configured primary (not a cloud fallback dispatched alongside).
    """
    try:
        from core.llm.config import _get_default_primary_model
        mc = _get_default_primary_model()
    except Exception:  # noqa: BLE001 — config probing is best-effort
        return False
    if mc is None:
        return False
    try:
        from core.llm.egress import is_local_inference
        if not is_local_inference(mc.provider, getattr(mc, "api_base", None)):
            return False
    except Exception:  # noqa: BLE001 — detection is best-effort
        return False
    return model in ("default", mc.model_name)


def _is_claudecode_primary(model: str) -> bool:
    """True when *model* is served by the claudecode transport.

    The pinned model name is a real backend id (indistinguishable
    from an API-served one), so the transport is detected via the
    configured primary provider — same import ``resolve_model_name``
    already uses for ``"default"``.
    """
    try:
        from core.llm.config import _get_default_primary_model
        mc = _get_default_primary_model()
    except Exception:  # noqa: BLE001 — config probing is best-effort
        return False
    if mc is None or mc.provider != "claudecode":
        return False
    return model in ("default", "session-default", mc.model_name)


def derive_max_workers(model: str) -> int:
    """Derive a safe ``max_workers`` from the model's RPM limit.

    If ``max_llm_workers`` in ``tuning.json`` is set to a number,
    that value is used (still clamped to [1, 32]).  Otherwise
    returns ``rpm // 2`` (headroom for retries) clamped to [1, 32]
    — and additionally clamped to the claudecode subprocess ceiling
    when the primary model is served by the CLI transport.
    Falls back to 1 when RPM is unknown.

    The account-contention ceiling (Bedrock) is posture-aware:
    ``llm_account_posture=shared`` (the default) keeps the fair-share
    cap, ``solo`` uses the solo cap. The claudecode ceiling is
    deliberately NOT posture-routed — it bounds subprocess RSS and the
    server-side prompt-cache write race, costs a solo account pays
    exactly like a shared one.

    ``"default"`` is resolved to the actual primary model inside
    ``rpm_for`` so callers need not resolve it themselves.
    """
    override = _read_tuning_max_llm_workers()
    if override is not None:
        cap = max(1, min(override, MAX_WORKERS_CAP))
        # Local-only clamp: a stale max_llm_workers from a cloud run
        # must not flood a single GPU. CC/Bedrock can absorb the
        # excess (429s / subprocess cost); a local server just OOMs.
        if _is_local_primary(model):
            local = _local_worker_cap()
            if cap > local:
                logger.warning(
                    "max_llm_workers=%d clamped to local cap %d for "
                    "single-GPU server — raise with "
                    "RAPTOR_LOCAL_MAX_WORKERS",
                    cap, local,
                )
                cap = local
        return cap

    from core.llm.model_data import rpm_for

    rpm = rpm_for(model)
    if rpm <= 0:
        # RPM unknown. For the claudecode transport this is the COMMON
        # case, not the exception: the session-default sentinel (and any
        # backend id the limits table doesn't know) resolves to rpm=0,
        # and the old blanket "fall back to 1" serialized the entire
        # review loop even though the transport comfortably sustains
        # its subprocess ceiling. Use the claudecode worker cap as the
        # floor there; every other unknown model keeps the conservative
        # serial fallback.
        if _is_claudecode_primary(model):
            return _claudecode_worker_cap()
        # A local inference server lands here too (local models carry no
        # RPM). Serial-by-accident was the only thing protecting it; make
        # the small cap intentional so a single GPU box isn't flooded —
        # and so raising it is a deliberate, documented env override.
        if _is_local_primary(model):
            return _local_worker_cap()
        return 1
    workers = max(1, min(rpm // 2, MAX_WORKERS_CAP))
    if _is_claudecode_primary(model):
        workers = min(workers, _claudecode_worker_cap())
    if _is_bedrock_primary(model):
        # Bedrock quota is per-account-per-region and shared (most
        # visibly with the operator's live Claude Code session) —
        # RPM headroom alone over-provisions. Under the solo posture
        # the operator revokes that assumption and the higher solo
        # ceiling applies.
        workers = min(
            workers,
            _bedrock_worker_cap(read_tuning_llm_account_posture()),
        )
    if _is_local_primary(model):
        # Rare: a local model with a known RPM. One server, one GPU
        # pool — clamp to the local cap regardless of RPM headroom.
        workers = min(workers, _local_worker_cap())
    return workers


def derive_cc_max_workers() -> int:
    """Derive ``max_workers`` for Claude Code CLI dispatch.

    The CC dispatch path has no analysis model name to feed
    :func:`derive_max_workers`, so callers historically fell back to a
    hardcoded worker count that silently diverged from the claudecode
    subprocess ceiling (and ignored tuning). This applies the same
    precedence as :func:`derive_max_workers`: ``max_llm_workers`` from
    ``tuning.json`` wins (clamped to [1, 32]), otherwise the claudecode
    worker cap (``RAPTOR_CC_MAX_WORKERS`` / ``CC_MAX_WORKERS_DEFAULT``).
    """
    override = _read_tuning_max_llm_workers()
    if override is not None:
        return max(1, min(override, MAX_WORKERS_CAP))
    return _claudecode_worker_cap()


def warm_claudecode_probe() -> str | None:
    """Warm the cc-probe cache at run start (best-effort, non-fatal).

    ``derive_max_workers`` and model pinning both key on the
    backend-resolved model identity, which is only knowable from a
    real ``claude -p`` call (``probe_cc_session_model``). When the
    probe cache is cold, every consumer falls back to the
    session-default sentinel for the whole run. One tiny probe call
    here (disk-cached for 24h, so usually a no-op) resolves it
    before any workers are derived or dispatched.

    Guards:

    * skipped under pytest (``PYTEST_CURRENT_TEST``) — tests must
      never trigger a live LLM call;
    * skipped when ``RAPTOR_CC_PROBE_WARM=0`` (operator opt-out);
    * skipped when the primary model is not served by the claudecode
      transport (nothing to probe);
    * any failure is swallowed and logged at DEBUG — a dead probe
      must not fail the run (the transport's own error paths report
      real dispatch failures).

    Returns the resolved model id, or ``None`` when skipped/failed.
    """
    import os
    if "PYTEST_CURRENT_TEST" in os.environ:
        return None
    if os.environ.get("RAPTOR_CC_PROBE_WARM", "") == "0":
        return None
    try:
        if not _is_claudecode_primary("default"):
            return None
        from core.llm.cc_probe import probe_cc_session_model
        model = probe_cc_session_model()
        if model:
            logger.debug("cc-probe warm: resolved model %s", model)
        return model
    except Exception:  # warm is strictly best-effort
        logger.debug("cc-probe warm failed", exc_info=True)
        return None


def _tuning_path() -> Path:
    return Path(__file__).resolve().parents[2] / "tuning.json"


def _strip_json_line_comments(text: str) -> str:
    """Strip ``//`` line comments while respecting double-quoted strings."""
    lines = []
    for line in text.split("\n"):  # line-model: RAPTOR-owned tuning.json, universal-newline read
        in_str = False
        i = 0
        while i < len(line):
            c = line[i]
            if c == "\\" and in_str:
                i += 2
                continue
            if c == '"':
                in_str = not in_str
            elif c == "/" and not in_str and i + 1 < len(line) and line[i + 1] == "/":
                line = line[:i]
                break
            i += 1
        lines.append(line)
    return "\n".join(lines)


def _read_tuning() -> dict:
    try:
        text = _tuning_path().read_text()
        clean = _strip_json_line_comments(text)
        return json.loads(clean)
    except Exception:  # noqa: BLE001 — tuning.json is optional
        return {}


#: Recognised ``llm_account_posture`` values. ``shared`` = the LLM
#: account has other consumers (sibling runs, other hosts, the
#: operator's interactive session) — keep the fair-share ceilings.
#: ``solo`` = the operator asserts the account's quota belongs to this
#: host's runs — auto derivation may use the solo ceiling.
LLM_ACCOUNT_POSTURES = ("shared", "solo")

# Once-per-process memo for the junk-posture warning: the reader runs
# on every derivation (fan-out loops call it per batch), and a typo'd
# tuning.json would otherwise repeat the same warning dozens of times
# per run.
_posture_warning_emitted = False


def read_tuning_llm_account_posture() -> str:
    """Read ``llm_account_posture`` from tuning.json.

    Returns ``"shared"`` or ``"solo"``. Absent, non-string, or
    unrecognised values read as ``"shared"`` (with a once-per-process
    warning for the unrecognised case) — the conservative direction: a
    typo must never silently over-provision a quota other consumers
    depend on.
    """
    global _posture_warning_emitted
    val = _read_tuning().get("llm_account_posture", "shared")
    if val in LLM_ACCOUNT_POSTURES:
        return val
    if val != "shared" and not _posture_warning_emitted:
        _posture_warning_emitted = True
        logger.warning(
            'tuning.json: "llm_account_posture" must be one of %s — '
            'using "shared"', "/".join(LLM_ACCOUNT_POSTURES),
        )
    return "shared"


def _read_tuning_max_llm_workers() -> int | None:
    """Read ``max_llm_workers`` from tuning.json.  Returns None for
    ``"auto"`` or when the key is absent/unparseable."""
    val = _read_tuning().get("max_llm_workers", "auto")
    if val == "auto":
        return None
    try:
        return int(val)
    except (ValueError, TypeError):
        return None


def read_default_max_cost_usd() -> float | None:
    """Read ``default_max_cost_usd`` from tuning.json — the standing
    per-run LLM cost ceiling applied when a run configures no cap at
    all (see ``LLMClient._ensure_cost_ceiling``). A CLI/programmatic
    cap always wins; this only fills the documented-uncapped case.

    Returns ``None`` (no default ceiling) when the key is absent,
    ``"auto"``, non-numeric, non-finite, or not positive — a typo in
    tuning.json must surface as "still uncapped" (with the loud
    banner), never as a surprise cap of 0 that refuses every call.
    """
    val = _read_tuning().get("default_max_cost_usd", "auto")
    if val == "auto" or isinstance(val, bool):
        return None
    try:
        cap = float(val)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(cap) or cap <= 0:
        return None
    return cap


def read_throttle_cooldown_s() -> float:
    """Read ``throttle_cooldown_s`` from tuning.json.  Defaults to 30."""
    try:
        return float(_read_tuning().get("throttle_cooldown_s", 30))
    except (ValueError, TypeError, OverflowError):
        return 30.0


def run_parallel(
    items: list[Any],
    fn: Any,
    *,
    max_workers: int | None = None,
    model: str = "",
    label: str = "llm",
    on_error: Any | None = None,
) -> list[T]:
    """Fan out *fn* across *items* on a ThreadPoolExecutor with
    adaptive rate-limit backoff.

    Parameters
    ----------
    items:
        Work units.  Each is passed as the sole argument to *fn*.
    fn:
        ``fn(item) -> T``.  Called from a worker thread — must be
        thread-safe (``LLMClient.generate`` already is).
    max_workers:
        Explicit concurrency cap.  When ``None``, derived from *model*
        via ``derive_max_workers()``.
    model:
        Used to derive ``max_workers`` when not given explicitly.
    label:
        Thread-name prefix for debugging.
    on_error:
        Factory ``on_error(item, exception) -> T | None`` called when
        *fn* raises.  Defaults to ``None`` (the slot is filled with
        ``None``).  Returning a value inserts that value in the result
        list at the item's position.

    Returns
    -------
    list[T]:
        One result per item, positionally matched.  Failed items are
        ``None`` (or whatever *on_error* returned).

    Exception contract
    ------------------
    EVERY exception from *fn* is converted into the item's *on_error*
    result by the worker. An explicit typed budget/admission stop escaping
    that worker/on_error handler propagates from Future.result just as it
    already does in the serial route. That is not automatic classification of
    fn errors: a typed stop caught and converted to an on_error result remains
    that result. The terminal ``LLMBudgetExceededError`` contract says loop
    dispatchers must stop when they see it: a caller that needs
    budget-stop semantics must classify it inside *fn* or *on_error*
    (the way ``core/iris/synthesise.py`` does; ``core/llm/ranking.py``
    instead deliberately ABSORBS every batch failure — a dropped
    observation — and relies on its trial-level abort for budget
    stops). Post-exhaustion items refuse cheaply at ``_check_budget``,
    so the damage of not classifying is bounded to per-item results
    that cannot distinguish "budget stop" from "analysis failed".
    """
    if not items:
        return []

    if max_workers is None:
        max_workers = derive_max_workers(model) if model else 1
    max_workers = max(1, min(max_workers, len(items), MAX_WORKERS_CAP))

    if max_workers <= 1:
        results: list[Any] = []
        for item in items:
            try:
                results.append(fn(item))
            except Exception as exc:
                logger.debug("%s: item failed: %s", label, exc, exc_info=True)
                results.append(on_error(item, exc) if on_error else None)
        return results

    from core.llm.throttle import AdaptiveThrottle

    cooldown = read_throttle_cooldown_s()
    throttle = AdaptiveThrottle(max_workers, cooldown_s=cooldown)

    def _do(idx_item: tuple[int, Any]) -> Any:
        idx, item = idx_item
        with throttle.acquire_sync():
            try:
                return fn(item)
            except Exception as exc:
                logger.debug(
                    "%s: item %d failed: %s", label, idx, exc,
                    exc_info=True,
                )
                return on_error(item, exc) if on_error else None

    from concurrent.futures import as_completed

    result: list[Any] = [None] * len(items)
    harvest_failures = 0
    primary=None
    primary_tb=None
    try:
        with ThreadPoolExecutor(max_workers=max_workers,
                                thread_name_prefix=label) as pool:
            idx_to_future: dict = {}
            try:
                for idx, item in enumerate(items):
                    idx_to_future[pool.submit(_do, (idx, item))] = idx
            except RuntimeError:
                # Interpreter shutdown between submit calls — harvest
                # whatever was already submitted (same pattern as
                # _collect_reviews_until_budget in orchestrator.py).
                pass
            for fut in as_completed(idx_to_future):
                idx = idx_to_future[fut]
                try:
                    result[idx] = fut.result()
                except BaseException as error:
                    from .budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
                    if (not isinstance(error,Exception)
                            or isinstance(error,(LLMBudgetExceededError,LLMCallAdmissionRefused))):
                        primary=error
                        primary_tb=BaseException.__traceback__.__get__(error)  # type: ignore[union-attr]  # Native traceback getset; typeshed models instance value.
                        raise  # Same actual Future payload; no retry or replacement.
                    # ``_do`` already converts *fn* failures through
                    # *on_error*, so a raise HERE means the error path
                    # itself failed (an *on_error* raise, a throttle
                    # failure). The serial lane surfaces this class by
                    # propagation; swallowing it silently made a
                    # parallel run return fewer lane results than
                    # --sequential with zero signal — the bug only
                    # reproduced sequentially.
                    harvest_failures += 1
                    logger.warning(
                        "%s: item %d result LOST in parallel harvest "
                        "(%s: %s) — slot left None",
                        label, idx, type(error).__name__, error,
                    )
                    logger.debug(
                        "%s: item %d harvest failure", label, idx,
                        exc_info=True,
                    )
    except BaseException as error:
        if primary is not None and error is not primary:
            # Pool shutdown still ran; its failure cannot replace the already
            # selected original protected Future payload or change its cause.
            try:BaseException.add_note(primary,'Parallel pool shutdown also failed')
            except BaseException:pass
            raise BaseException.with_traceback(primary,primary_tb)
        primary=error
        raise
    finally:
        # Preserve an escaping protected stop while independently completing
        # the original metrics/unregister obligations after pool shutdown.
        from .budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
        faults=[]
        try:final_effective=throttle.effective_workers
        except BaseException as error:faults.append((error,BaseException.__traceback__.__get__(error)))  # type: ignore[union-attr]  # Native traceback getset; typeshed models instance value.
        try:final_signals=throttle.signal_count
        except BaseException as error:faults.append((error,BaseException.__traceback__.__get__(error)))  # type: ignore[union-attr]  # Native traceback getset; typeshed models instance value.
        try:throttle.close()
        except BaseException as error:faults.append((error,BaseException.__traceback__.__get__(error)))  # type: ignore[union-attr]  # Native traceback getset; typeshed models instance value.
        def protected(value):
            return not isinstance(value,Exception) or isinstance(value,(LLMBudgetExceededError,LLMCallAdmissionRefused))
        if faults:
            selected=None if primary is not None and protected(primary) else next(
                (item for item in faults if protected(item[0])),None)
            if selected is None and primary is None:selected=faults[0]
            if selected is not None:
                raise BaseException.with_traceback(selected[0],selected[1]) from primary
            for error,_ in faults:  # type: ignore[misc]  # Legal Python rebinding; mypy retains DeletedType from except target.
                try:BaseException.add_note(primary,'Parallel throttle cleanup was also uncertain')  # type: ignore[arg-type]  # Nonempty faults+primary None forces selected fault raise above.
                except BaseException:pass

    logger.info(
        "%s: %d/%d non-null (throttle: %d signals, concurrency %d→%d%s)",
        label,
        sum(1 for r in result if r is not None),
        len(items),
        final_signals,
        throttle.max_workers,
        final_effective,
        f", {harvest_failures} result(s) lost" if harvest_failures else "",
    )
    return result


# ---------------------------------------------------------------------------
# Sibling-run observation (account-contention startup heuristic)
# ---------------------------------------------------------------------------

#: Command names (as recorded in run metadata by ``start_run``) that
#: hold LLM quota while running — an ALLOWLIST, not a closed census of
#: everything on the ledger. ``scan`` (pattern scanners) and ``fuzz``
#: (AFL) dispatch no LLM calls mid-run and would only inflate the
#: count. ``analyze``/``exploit``/``patch``/``crash-analysis`` cannot
#: appear on the ledger today (they run under other commands' records
#: or agent pipelines with no lifecycle record of their own) — kept as
#: forward-compat so future lifecycle wiring is observed without
#: touching this classifier; a name that never occurs can never
#: miscount. Unknown command names are NOT counted: the observation
#: feeds a banner heuristic, and undercounting merely forgoes a hint
#: while overcounting cries wolf on every co-located non-LLM run.
LLM_RUN_COMMANDS = frozenset({
    "agentic", "analyze", "audit", "codeql", "crash-analysis",
    "exploit", "openant", "patch",
    # /sca records command "sca" (libexec/raptor-sca-run start_run)
    # and runs LLM review/triage of dependency findings by default.
    "sca",
    "understand", "validate", "web",
})


class LLMSiblingObservation:
    """Box-wide LLM-consuming sibling runs observed at startup.

    ``count is None`` means the session run ledger could not be read
    (fail-open: callers keep current behavior and note the blind
    spot). ``commands`` holds one entry per counted sibling — always
    drawn from :data:`LLM_RUN_COMMANDS`, never raw metadata text.
    """

    __slots__ = ("count", "commands")

    def __init__(self, count: int | None,
                 commands: tuple[str, ...] = ()) -> None:
        self.count = count
        self.commands = tuple(commands)


def _observe_llm_sibling_runs(
        self_run_dir: str | Path | None = None) -> LLMSiblingObservation:
    """Count LIVE LLM-consuming runs on this box via the session run
    ledger (``~/.local/share/raptor/sessions.d/<pid>.run`` — the one
    ledger the coverage hook and project discovery already read).

    A HEURISTIC for a startup banner and default selection only —
    never a gate, and never blocks a run. A record counts only while
    (a) its session entry verifies live (identity stamp / kill-0 —
    see ``ledger_running_runs_all_sessions``), (b) the run dir's own
    ``.raptor-run.json`` still says ``running``, and (c) the recorded
    command is in :data:`LLM_RUN_COMMANDS`. Staleness tolerance: the
    metadata re-vet in (b) filters runs that finalised without a
    ledger finish, but a run that crashed leaving ``status=running``
    IN ITS METADATA is over-counted until its owning session exits
    (the ledger's session-liveness gate) or the project's
    ``_cleanup_abandoned`` sweep corrects the metadata — bounded, and
    the cost is one conservative banner line, not a blocked run.
    Fail-open: any read failure returns ``count=None``.

    ``self_run_dir`` excludes the calling run's own ledger record.
    """
    try:
        from core.project.sessions import ledger_running_runs_all_sessions
        records = ledger_running_runs_all_sessions()
    except Exception:  # noqa: BLE001 — observation is best-effort
        logger.debug("llm sibling observation unavailable", exc_info=True)
        return LLMSiblingObservation(count=None)
    self_resolved = None
    if self_run_dir is not None:
        try:
            self_resolved = str(Path(self_run_dir).resolve())
        except OSError:
            self_resolved = str(self_run_dir)
    seen: set[str] = set()
    commands: list[str] = []
    for rec in records:
        run_dir = rec.get("run_dir")
        if not isinstance(run_dir, str) or run_dir in seen:
            continue  # dedup: a resume can leave one run in two ledgers
        seen.add(run_dir)
        if self_resolved is not None and run_dir == self_resolved:
            continue
        try:
            from core.run.metadata import load_run_metadata
            meta = load_run_metadata(Path(run_dir))
        except Exception:  # noqa: BLE001 — sibling dirs may be hostile
            continue
        if not isinstance(meta, dict) or meta.get("status") != "running":
            continue  # ledger line outlived the run — stale, not counted
        command = meta.get("command")
        # isinstance BEFORE the frozenset probe: the metadata file is
        # sandbox-writable, and hashing a planted list/dict command
        # raises TypeError (same reason sessions.py keeps
        # _RUN_STATUSES a tuple — tuple membership compares, set
        # membership hashes).
        if isinstance(command, str) and command in LLM_RUN_COMMANDS:
            commands.append(command)
    commands.sort()
    return LLMSiblingObservation(count=len(commands),
                                 commands=tuple(commands))


def _format_llm_sibling_banner(obs: LLMSiblingObservation, posture: str,
                              workers: int) -> str:
    """One startup banner line naming what the ledger observation saw
    and which auto ceiling this run holds. Counted command names are
    frozenset constants, but they originated in sibling run metadata
    (a file other workspace users can write) — terminal-sanitised
    anyway as belt-and-braces before they reach the operator's
    terminal.
    """
    hold = ("using solo ceiling" if posture == "solo"
            else "holding fair-share concurrency")
    if obs.count is None:
        return ("llm siblings: run ledger unreadable — assuming none; "
                f"posture={posture}, {hold} {workers}")
    if obs.count == 0:
        return (f"llm siblings: none observed — posture={posture}, "
                f"{hold} {workers}")
    from collections import Counter

    from core.security.log_sanitisation import sanitise_for_terminal
    parts = ", ".join(
        f"{name} x{n}" if n > 1 else name
        for name, n in sorted(Counter(obs.commands).items()))
    parts = sanitise_for_terminal(parts, max_len=128)
    plural = "s" if obs.count != 1 else ""
    return (f"llm siblings: {obs.count} live LLM run{plural} ({parts}) "
            f"share this account — posture={posture}, {hold} {workers}")


def emit_llm_sibling_banner(posture: str, workers: int,
                            self_run_dir: str | Path | None = None,
                            log: logging.Logger | None = None) -> None:
    """Observe siblings and log the banner — CONTAINED end to end.

    The single consumer chokepoint for the observation: both banner
    sites (audit orchestrator, agentic analysis fan-out) call this
    instead of wiring observe/format themselves, so the fail-open
    contract holds at the consumers too — a poisoned sibling run dir
    or any unexpected observation failure degrades to a quiet debug
    note, never an aborted LLM startup. The banner is a heuristic;
    nothing downstream depends on it.
    """
    target = log or logger
    try:
        target.info("%s", _format_llm_sibling_banner(
            _observe_llm_sibling_runs(self_run_dir=self_run_dir),
            posture, workers))
    except Exception:  # noqa: BLE001 — banner must never break startup
        target.debug("llm sibling banner suppressed", exc_info=True)
