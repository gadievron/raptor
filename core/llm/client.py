"""
LLM Client with Automatic Fallback and Cost Tracking

Manages multiple LLM providers with:
- Automatic fallback on failure
- Retry logic with exponential backoff
- Cost tracking and budget limits
- Response caching
- Task-specific model selection
"""

import json

# Import for type-based error detection (optional SDKs)
# DEBUG log on import failure so operators can diagnose partial-
# install issues via --verbose. See core/llm/detection.py for the
# canonical probe sites.
import logging as _logging
import math
import os
import re
import sys
import threading
import time
from collections import OrderedDict
from copy import deepcopy
from dataclasses import asdict, replace
from typing import Any, Literal, NamedTuple, overload
from uuid import uuid4

from core.hash import sha256_string
from core.json import dumps_display
from core.logging import get_logger

from .config import DEFAULT_CACHE_MAX_ENTRIES, LLMConfig, ModelConfig
from .catalog import PublicCatalog, model_config_from_catalog
from .egress import (
    is_local_main_model,
    is_local_model,
    may_take_over,
    missing_key_note,
    name_with_server,
    why_not_moved,
)
from .providers import LLMProvider, LLMResponse, StructuredResponse, create_provider
from .response_validation import SchemaUnknownFieldError, unknown_response_fields
from .budget_errors import (
    LLMCallAdmissionRefused,
    LLMBudgetExceededError as LLMBudgetExceededError,
    LLMDegradedModeError as LLMDegradedModeError,
    LLMGovernorExceededError as LLMGovernorExceededError,
    _exception_chain,
    is_budget_exceeded_error as is_budget_exceeded_error,
)

_client_log = _logging.getLogger(__name__)

_CLIENT_SDK_IMPORTS = {
    "_OPENAI_AVAILABLE": ("openai", "_openai_module"),
    "_ANTHROPIC_AVAILABLE": ("anthropic", "_anthropic_module"),
}
_CLIENT_SDK_LOCK = threading.RLock()


def _client_sdk_for_use(name):
    module_name, binding = _CLIENT_SDK_IMPORTS[name]
    with _CLIENT_SDK_LOCK:
        if binding not in globals():
            import importlib
            globals()[binding] = importlib.import_module(module_name)
        return globals()[binding]


def _client_sdk_available(name):
    with _CLIENT_SDK_LOCK:
        if name in globals():
            value = globals()[name]
            if value:
                _client_sdk_for_use(name)
            return value
        try:
            _client_sdk_for_use(name)
        except ImportError as error:
            _client_log.debug("%s SDK probe failed (client.py): %s", _CLIENT_SDK_IMPORTS[name][0], error)
            value = False
        else:
            value = True
        globals()[name] = value
        return value


def __getattr__(name):
    if name in _CLIENT_SDK_IMPORTS:
        return _client_sdk_available(name)
    for flag, (_, binding) in _CLIENT_SDK_IMPORTS.items():
        if name == binding and _client_sdk_available(flag):
            return _client_sdk_for_use(flag)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | set(_CLIENT_SDK_IMPORTS))

logger = get_logger()

_STRUCTURED_FORMAT_RETRY_REMINDER = (
    "[Structured output format retry]\n"
    "Return a complete response matching the declared output schema. "
    "Include every required field and no undeclared fields. "
    "Do not change or infer source facts to repair the output format."
)

def _structured_required_field_names(schema: object) -> str:
    """Bounded names from the caller's schema, never model/error text.

    Capture once before dispatch so a failed completion cannot introduce or
    refresh repair instructions. Only short ASCII identifiers are admitted;
    descriptions, values and provider validation diagnostics are never copied.
    """
    if type(schema) is not dict or len(schema) > 256:
        return ""
    owned = dict.copy(schema)
    if len(owned) > 256 or any(type(key) is not str for key in owned):
        return ""
    required = owned.get("required")
    properties = owned.get("properties")
    if (type(required) is not list or not 1 <= len(required) <= 64
            or type(properties) is not dict or len(properties) > 256):
        return ""
    names = tuple(list.copy(required))
    property_snapshot = dict.copy(properties)
    property_keys = tuple(property_snapshot)
    if not 1 <= len(names) <= 64 or len(property_snapshot) > 256 or any(type(key) is not str for key in property_keys):
        return ""
    if (any(type(name) is not str or not 1 <= len(name) <= 64
            or not name.isascii() or not name.isidentifier() for name in names)
            or len(set(names)) != len(names) or any(name not in property_keys for name in names)):
        return ""
    return "\nRequired top-level fields (names only): " + dumps_display(names, indent=None).replace('","', '", "') + "."


_MODEL_BANNER_SHOWN = False


def _model_banner_shown() -> bool:
    """Return True (and set flag) if the model banner was already logged."""
    global _MODEL_BANNER_SHOWN
    if _MODEL_BANNER_SHOWN:
        return True
    _MODEL_BANNER_SHOWN = True
    return False


_TRANSPORT_BANNER_SHOWN = False


def _transport_banner_shown() -> bool:
    """Return True (and set flag) if the no-external-LLM transport
    banner was already logged. The claude-CLI transport constructs a
    client per call, so an unguarded banner printed once per worker
    call — 12 copies on one observed run."""
    global _TRANSPORT_BANNER_SHOWN
    if _TRANSPORT_BANNER_SHOWN:
        return True
    _TRANSPORT_BANNER_SHOWN = True
    return False


_UNCAPPED_BANNER_SHOWN = False


def _uncapped_banner_shown() -> bool:
    """Return True (and set flag) if the uncapped-run banner was
    already logged. Once per PROCESS, like the transport banner —
    per-call-client transports (claude CLI) would otherwise repeat
    it on every worker call."""
    global _UNCAPPED_BANNER_SHOWN
    if _UNCAPPED_BANNER_SHOWN:
        return True
    _UNCAPPED_BANNER_SHOWN = True
    return False


_DEFAULT_CEILING_LOG_SHOWN = False


def _default_ceiling_log_shown() -> bool:
    """Return True (and set flag) if the applied-default-ceiling line
    was already logged (the ceiling itself is applied per client;
    only the log line is deduplicated)."""
    global _DEFAULT_CEILING_LOG_SHOWN
    if _DEFAULT_CEILING_LOG_SHOWN:
        return True
    _DEFAULT_CEILING_LOG_SHOWN = True
    return False


# After this many consecutive cache write failures, auto-disable
# caching for the rest of the run. Tuned for "transient blip vs
# durable problem" — three retries lets a momentary EBUSY recover,
# but a real disk-full / read-only-FS / permission flip stops
# spamming the log after a few thousand subsequent writes.
_CACHE_WRITE_FAILURE_THRESHOLD = 3

# One constant for the per-dispatch local-model precision caveat, shared
# by the ``generate`` and ``generate_structured`` fallback lanes so the
# two sites cannot drift apart and the content pin
# (test_ollama_warning.py) covers both. The longer constructor-time
# warning stays bespoke — it carries the scorecard pointer prose.
_OLLAMA_PRECISION_WARNING = (
    "Local model — exploit-PoC reliability varies by model "
    "size/quantization; see /scorecard"
)

# Floor for the per-call budget reservation. Acquired before each
# provider call to close the check-then-act window that lets concurrent
# dispatchers individually pass the cap and collectively overshoot.
# Reconciled to the actual response cost on success; released on
# exception. The actual reservation is sized per call class from
# observed history (see ``LLMClient._estimate_call_cost``); this floor
# only guards against degenerate near-zero estimates.
_BUDGET_RESERVATION = 0.10

# Conservative per-call cost estimate used before any completed call of
# a class has been observed (locally or in the run's telemetry sink).
# Sized for the expensive end of real call classes (full-context review
# calls are the priciest observed class; most classes are far cheaper
# and their history takes over after the first completion). When
# recalibrating, read the band off the scorecard/telemetry call-class
# history — the living record of per-class costs — rather than any
# figure quoted here. A too-small
# default recreates the overshoot this machinery exists to prevent:
# with N workers, N in-flight calls that each reserved only the flat
# _BUDGET_RESERVATION while actually costing a large multiple of it
# land ~N full calls past the cap.
_DEFAULT_CALL_COST_ESTIMATE = 2.00

# The DEFAULT (no-history) estimate never exceeds this fraction of the
# cap: a conservative constant must not brick runs whose whole budget
# is smaller than one estimated call, and a refused reservation raises
# the TERMINAL budget error — a fresh class's first concurrent burst
# must not kill workers on a guess. History-derived estimates are
# evidence, so they get the looser _RESERVATION_CAP_MAX_FRACTION
# clamp (which only guarantees a fresh client can admit its first
# call).
_RESERVATION_CAP_FRACTION = 0.20
_RESERVATION_CAP_MAX_FRACTION = 0.95


def _budget_remedy(cap: float) -> str:
    """Operator-facing remedy for a tripped LLM spend cap.

    Names the surfaces an operator can actually act on — the CLI
    caps and the tuning.json standing default, the same trio the
    uncapped-run banner in ``_ensure_cost_ceiling`` names — never
    the ``LLMConfig`` constructor spelling, which only a code
    caller can use.
    """
    # Floor at one cent, render two decimals: both named CLI surfaces
    # treat a 0 cap as "no cap" (fail-open), so the copy-pasteable
    # suggestion must never round a tiny cap down to 0.0 — and two
    # decimals alone still print 0.00 for caps below half a cent.
    suggested = max(cap * 2, 0.01)
    return (
        f"Raise the cap to continue: --max-cost-usd {suggested:.2f} "
        f"(raptor.py pipelines) / --max-cost {suggested:.2f} (/audit, "
        f'study CLIs), or set "default_max_cost_usd" in tuning.json.'
    )


class _AttemptResponseObservation(NamedTuple):
    """Detached bounded response metadata; never the native result or content."""

    response_kind: str
    tokens_used: int | None
    cost: float | None


def _attempt_response_observation(response, response_kind: str) -> _AttemptResponseObservation:
    tokens = response.tokens_used
    cost = response.cost
    # Provider content, parsed objects, metadata and native handles are omitted.
    # Invalid optional metadata is unavailable rather than coerced by callbacks.
    bounded_tokens = tokens if type(tokens) is int and 0 <= tokens <= (1 << 63) - 1 else None
    bounded_cost = cost if type(cost) in (int, float) and math.isfinite(cost) and 0 <= cost <= 1e12 else None
    return _AttemptResponseObservation(response_kind, bounded_tokens, bounded_cost)


class MidResponseDeathError(RuntimeError):
    """Transport death AFTER the upstream response started — the
    upstream fully processed (and billed) the generation before the
    wire failed, so a re-send is a second purchase of the same
    generation, not a recovery.

    Raised (as the model's terminal attempt error) by the retry gate
    when the credential-isolation dispatcher stamped the failed
    attempt's response head ``response-started`` and the failure is
    transport-class. Measurable with
    ``core/llm/scripts/transport-churn-measure``: under blind retry a
    mid-response death multiplies upstream-processed generations by
    attempts per call; the spend-aware gate holds it at one. Carries
    the original transport error on ``__cause__``. Operators who
    prefer paying to failing on a flaky provider can re-enable the
    blind retry with ``RAPTOR_LLM_RETRY_CONSUMED=1``.
    """


class LLMAuthPersistentError(RuntimeError):
    """Persistent auth-layer refusal — TERMINAL for the consuming phase.

    Raised by phase drivers (via :class:`AuthFailureTracker`) when the
    LLM transport keeps refusing with auth errors: N consecutive
    401/403-class failures, or a single dispatcher-authoritative
    token-death signal ("token expired" / "unknown token" from the
    RAPTOR LLM dispatcher). At that point "the LLM said nothing" and
    "the auth layer refused" have provably diverged: every further
    call is a guaranteed refusal, and converting the refusals into
    empty results reports garbage as success (observed: a >12 h audit
    whose token expired mid-run had iris-assumptions "succeed" with
    0/6 batches and iris.synthesise report 0 assumptions across 690
    straight 401s).

    Callers must ABORT the phase loudly and record the abort in run
    state — never return an empty result set for it. Carries the
    phase name on ``.phase`` for run-state recording.
    """

    def __init__(self, phase: str, message: str) -> None:
        super().__init__(message)
        self.phase = phase


# Dispatcher-authoritative token-death signals: the 401 bodies emitted
# by core/llm/dispatcher/server._validate_token, ANCHORED to the
# error-field shape they actually ride in
# (``{'error': 'token expired (age ...s, ttl ...s)'}`` /
# ``{"error": "unknown token"}``) — never matched as bare substrings,
# because exception text can quote model/target-controlled content
# (a schema-violation message embeds model-chosen field names). One
# anchored sighting is definitive: the dispatcher itself declared the
# credential dead, so there is no transient interpretation to wait out.
_TOKEN_DEATH_RE = re.compile(
    r"error['\"]?\s*[:=]\s*['\"]\s*"
    r"(?:token expired \(age |unknown token['\"])",
    re.IGNORECASE,
)


def is_auth_refusal(exc: BaseException) -> bool:
    """True when *exc* signals an auth-layer refusal (401/403 class).

    Classification prefers STRUCTURAL signals over message text, in
    causal-chain order (this client's wrapped ``RuntimeError`` carries
    the original failure on ``__cause__``):

    1. Response-shape failures (schema violations, JSON decode errors)
       are NEVER auth — their messages quote model-chosen content
       and decode coordinates ("line 2 column 401"), which must not
       be able to impersonate a credential failure.
    2. Typed SDK auth errors and a transport-layer ``status_code`` of
       401/403 are auth.
    3. Only when no structural signal exists does the word-boundary,
       status-context-anchored text classifier run — the STRICT auth
       subset (``is_auth_status_text``), not the auth/billing union:
       quota bursts and billing caps have their own handling and must
       not read as credential death.
    """
    if isinstance(exc, LLMAuthPersistentError):
        return True
    if not isinstance(exc, Exception):
        return False
    for e in _exception_chain(exc):
        if isinstance(e, (SchemaUnknownFieldError, json.JSONDecodeError)):
            return False
        if _client_sdk_available("_OPENAI_AVAILABLE"):
            try:
                if isinstance(e, _client_sdk_for_use("_OPENAI_AVAILABLE").AuthenticationError):
                    return True
            except AttributeError:
                pass
        if _client_sdk_available("_ANTHROPIC_AVAILABLE"):
            try:
                if isinstance(e, _client_sdk_for_use("_ANTHROPIC_AVAILABLE").AuthenticationError):
                    return True
            except AttributeError:
                pass
        # ``status_code`` covers the openai/anthropic/httpx shapes;
        # ``code`` covers google-genai's APIError (and urllib's
        # HTTPError), which carries the HTTP status there instead.
        for attr in ("status_code", "code"):
            status = getattr(e, attr, None)
            if (
                isinstance(status, int)
                and not isinstance(status, bool)
                and status in (401, 403)
            ):
                return True
    from core.llm.structured_call import is_auth_status_text
    return is_auth_status_text(str(exc))


class AuthFailureTracker:
    """Consecutive-auth-failure counter with phase-abort semantics.

    Phase drivers feed every LLM-call outcome through
    :meth:`note_success` / :meth:`note_failure`. The tracker trips
    terminal when ``threshold`` CONSECUTIVE auth-classified failures
    accumulate (any success or non-auth failure resets the streak),
    or immediately when a failure carries an explicit dispatcher
    token-death signal. Once tripped it stays tripped;
    :meth:`raise_if_tripped` converts the state into a phase-named
    :class:`LLMAuthPersistentError`.

    Thread-safe — batch drivers fan calls out via ``run_parallel``.
    """

    def __init__(self, phase: str, threshold: int = 3) -> None:
        self.phase = phase
        self.threshold = max(1, int(threshold))
        self._consecutive = 0
        self._tripped = False
        self._last: str = ""
        self._lock = threading.Lock()

    @property
    def tripped(self) -> bool:
        # Lock-free read is sound: ``_tripped`` is monotonic (False→True
        # only, set under the lock), so the worst case is one transiently
        # stale False — the next locked check observes the trip.
        return self._tripped

    def note_success(self) -> None:
        with self._lock:
            self._consecutive = 0

    def note_failure(self, exc: BaseException) -> bool:
        """Record one failed call; returns the (possibly new) tripped
        state. Non-auth failures reset the consecutive-401 streak —
        they show the auth layer still admits calls. The instant-trip
        arm requires the dispatcher's anchored error-field shape
        (``_TOKEN_DEATH_RE``) on an already-auth-classified failure,
        never a bare substring over arbitrary exception text."""
        if not is_auth_refusal(exc):
            with self._lock:
                self._consecutive = 0
                return self._tripped
        msg = str(exc)
        explicit = bool(_TOKEN_DEATH_RE.search(msg))
        with self._lock:
            self._consecutive += 1
            self._last = msg
            if explicit or self._consecutive >= self.threshold:
                self._tripped = True
            return self._tripped

    def raise_if_tripped(self) -> None:
        if not self._tripped:
            return
        with self._lock:
            last = _sanitize_log_message(self._last)[:500]
            n = self._consecutive
        raise LLMAuthPersistentError(
            self.phase,
            f"{self.phase}: aborting after {n} consecutive auth "
            f"failure(s) — the LLM auth layer is refusing every call "
            f"(last error: {last}). Refusing to report empty results "
            f"as phase success.",
        )


# ── Process-level scorecard flush aggregation ─────────────────────────
#
# Each LLMClient used to register its own atexit flush, and each flush
# printed its own "scorecard: N calls ..." stderr line. Transports that
# spawn a client per call (claude-CLI) made a single run print 16 such
# lines at exit. Clients now register here; ONE atexit handler flushes
# every registered client (each still writes its own window to the
# scorecard — no data loss) and prints a single summed line.

_SCORECARD_FLUSH_LOCK = threading.Lock()
_SCORECARD_FLUSH_CLIENTS: list = []
_SCORECARD_ATEXIT_ARMED = False


def _register_scorecard_flush(client: Any) -> None:
    """Enroll *client* in the process-level run-end scorecard flush."""
    global _SCORECARD_ATEXIT_ARMED
    with _SCORECARD_FLUSH_LOCK:
        _SCORECARD_FLUSH_CLIENTS.append(client)
        if not _SCORECARD_ATEXIT_ARMED:
            import atexit
            atexit.register(_atexit_flush_scorecards)
            _SCORECARD_ATEXIT_ARMED = True


def _scorecard_atexit_suppressed() -> bool:
    """True when the process-exit scorecard flush must not run.

    Under pytest, per-test scorecard isolation (monkeypatched flush
    methods, tmp scorecard paths) is torn down at test teardown —
    BEFORE interpreter exit — so the atexit flush would write every
    registered test client's mock usage window into the real
    ``out/llm_scorecard.json``, corrupting the reliability data that
    ``/scorecard`` and the calibrated cross-model merge weights
    consume, a little more on every dev pytest run.

    ``"pytest" in sys.modules`` rather than ``PYTEST_CURRENT_TEST``:
    atexit handlers run at interpreter shutdown, after pytest has
    already unset the per-test env var (same reasoning as the
    zero-cost summary suppression in :func:`_print_scorecard_summary`).

    ``RAPTOR_SCORECARD_TEST_FLUSH=1`` opts back in — for tests that
    exercise the atexit path end-to-end against an isolated
    ``RAPTOR_SCORECARD_PATH``.
    """
    import os as _os
    import sys as _sys

    if _os.environ.get("RAPTOR_SCORECARD_TEST_FLUSH"):
        return False
    return "pytest" in _sys.modules


def _atexit_flush_scorecards() -> None:
    """Process-exit entrypoint: honour the pytest suppression guard,
    then delegate to :func:`_flush_all_scorecards`. Direct callers
    (manual flushes, tests) use ``_flush_all_scorecards`` and are
    unaffected by the guard.

    When suppressed, the usage windows are read WITHOUT writing to the
    scorecard, and the live-API-leak diagnostic is preserved: a paid
    call recorded during a pytest session means an unstubbed test hit
    a real provider, so the operator still gets the summary line plus
    the offending test names even though the leaked window itself
    never reaches ``out/llm_scorecard.json``."""
    if not _scorecard_atexit_suppressed():
        _flush_all_scorecards()
        return
    with _SCORECARD_FLUSH_LOCK:
        clients = list(_SCORECARD_FLUSH_CLIENTS)
        _SCORECARD_FLUSH_CLIENTS.clear()
    total: dict[str, Any] = {
        "calls": 0, "cost_usd": 0.0, "stub_cost_usd": 0.0,
        "latency_ms_sum": 0, "models": {},
        "paid_test_ctxs": set(),
    }
    for client in clients:
        try:
            with client._stats_lock:
                fired = dict(getattr(client, "_fired_models", {}) or {})
                usage = {
                    k: dict(v)
                    for k, v in (
                        getattr(client, "_fired_usage", {}) or {}
                    ).items()
                }
            ctxs = set(getattr(client, "_paid_test_ctxs", None) or ())
        except Exception as exc:  # noqa: BLE001 — atexit best-effort
            logger.debug("suppressed scorecard summary read failed: %s", exc)
            continue
        for (_prov, alias, _resolved, _role), n in fired.items():
            if not alias:
                continue
            total["calls"] += int(n or 0)
            total["models"][alias] = (
                total["models"].get(alias, 0) + int(n or 0)
            )
        for alias, metrics in usage.items():
            cost = float(metrics.get("cost_usd") or 0.0)
            total["cost_usd"] += cost
            if str(alias).endswith("-stub"):
                total["stub_cost_usd"] += cost
            total["latency_ms_sum"] += int(
                metrics.get("latency_ms_sum") or 0)
        total["paid_test_ctxs"].update(ctxs)
    if total["cost_usd"] > 0.0:
        _print_scorecard_summary(total)


def _flush_all_scorecards() -> None:
    """Run-end aggregator: flush every registered client's usage into
    the scorecard, then print ONE summed summary line. Best-effort;
    never raises (runs inside atexit)."""
    with _SCORECARD_FLUSH_LOCK:
        clients = list(_SCORECARD_FLUSH_CLIENTS)
        _SCORECARD_FLUSH_CLIENTS.clear()
    total: dict[str, Any] = {
        "calls": 0, "cost_usd": 0.0, "stub_cost_usd": 0.0,
        "latency_ms_sum": 0, "models": {},
        "paid_test_ctxs": set(),
    }
    flushed_any = False
    for client in clients:
        try:
            stats = client.flush_usage_to_scorecard(emit_summary=False)
        except TypeError:
            # Monkeypatched / legacy signature without emit_summary
            # (some tests stub the method with ``lambda self: None``).
            try:
                stats = client.flush_usage_to_scorecard()
            except Exception:  # noqa: BLE001
                stats = None
        except Exception:  # noqa: BLE001
            stats = None
        if not stats:
            continue
        flushed_any = True
        total["calls"] += int(stats.get("calls") or 0)
        total["cost_usd"] += float(stats.get("cost_usd") or 0.0)
        total["stub_cost_usd"] += float(stats.get("stub_cost_usd") or 0.0)
        total["latency_ms_sum"] += int(stats.get("latency_ms_sum") or 0)
        for alias, calls in (stats.get("models") or {}).items():
            total["models"][alias] = (
                total["models"].get(alias, 0) + int(calls or 0)
            )
        total["paid_test_ctxs"].update(stats.get("paid_test_ctxs") or ())
    if flushed_any:
        _print_scorecard_summary(total)


def _print_scorecard_summary(stats: dict[str, Any]) -> None:
    """Per-run scorecard delta — the discoverability lever. One line at
    process end so every command's user sees the scorecard active and
    learns the command exists. Best-effort print to stderr."""
    try:
        import os as _os
        import sys as _sys

        tot_calls = int(stats.get("calls") or 0)
        tot_cost = float(stats.get("cost_usd") or 0.0)
        tot_lat_ms = int(stats.get("latency_ms_sum") or 0)
        models: dict[str, int] = stats.get("models") or {}
        # Test-run noise suppression: under pytest, a scorecard
        # line for a zero-cost run (stub providers, cache-only
        # replay) is pure noise — hundreds of $0.0000 lines
        # per test session with no actionable signal. Skip
        # emission in that case. Operator runs (pytest not in
        # sys.modules) still see zero-cost lines so a cache-
        # only replay is visibly distinct from a non-firing
        # command. Paid calls under pytest STILL emit — they
        # indicate a live-API leak the operator wants to see
        # (e.g. an unstubbed pipeline test hitting Gemini).
        #
        # ``"pytest" in sys.modules`` (not
        # ``PYTEST_CURRENT_TEST``) because most of these flushes
        # run in ``atexit`` handlers at interpreter shutdown,
        # after pytest has already unset the per-test env var.
        # sys.modules entry persists for the process lifetime.
        # ``*-stub`` alias costs are deliberately fake (cost-plumbing
        # tests) — excluded from the leak gate so a suite exercising
        # budget accounting doesn't read as live-API spend.  Real paid
        # calls can't hide behind this: the paid-ctx capture in
        # ``_record_usage`` skips ``*-stub`` aliases with the same
        # convention, so any non-stub cost keeps the line (and the
        # culprit-test attribution below) fully loud.
        stub_cost = float(stats.get("stub_cost_usd") or 0.0)
        if "pytest" in _sys.modules and (tot_cost - stub_cost) <= 0.0:
            return
        if _os.environ.get("RAPTOR_LLM_QUIET"):
            return
        avg_ms = (tot_lat_ms // tot_calls) if tot_calls else 0
        # Four-decimal format always: preserves sub-penny
        # detail for small runs (cache-heavy / cheap-tier
        # short-circuit) so a "$0.0042" run is visibly
        # distinct from a truly-zero "$0.0000" one. Trailing
        # zeros on larger numbers (``$3.4900``) read as
        # mild noise but the consistent shape wins for
        # log-grepping across runs.
        cost_s = f"${tot_cost:.4f}"
        models_s = ", ".join(
            f"{a} {models[a]}c"
            for a in sorted(models, key=lambda k: -models[k])
        )
        print(
            f"scorecard: {tot_calls} calls across {len(models)} model(s) "
            f"[{models_s}] · {cost_s} · avg {avg_ms}ms — "
            f"`raptor-llm-scorecard` for details",
            file=_sys.stderr,
        )
        # A paid call under pytest is a live-API leak from an unstubbed
        # test — name the tests so the operator can fix them instead of
        # bisecting suites.
        _ctxs = stats.get("paid_test_ctxs") or ()
        if _ctxs and "pytest" in _sys.modules:
            print(
                "scorecard: paid call(s) fired from test(s): "
                + "; ".join(sorted(_ctxs)),
                file=_sys.stderr,
            )
    except Exception as exc:  # noqa: BLE001
        logger.debug("scorecard summary print failed: %s", exc)


def _sanitize_log_message(msg: str) -> str:
    """
    SECURITY: API Key Sanitization for Application Logs

    Defense-in-depth protection against API key leakage in error messages.

    Searchable tags: #SECURITY #API_KEY_PROTECTION #LOG_SANITIZATION
    Related: Cursor Bot Bug #2, PR #32, defense-in-depth best practice

    Finishes with ``core.security.redaction.redact_secrets`` — the
    repo's broader, actively-maintained pattern set (the per-attempt
    logs a few lines above the terminal give-up messages already use
    it) — so pattern additions there automatically guard the
    highest-visibility message (the raised RuntimeError text that
    propagates into reports) instead of only the weaker local set.
    The local patterns run first and keep their triage-friendly
    ``[REDACTED-API-KEY]`` markers for the shapes they cover.
    """
    # Redact private key material before shorter generic patterns. If a log line
    # is truncated before the END marker, redact through the end of the message.
    msg = re.sub(
        r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)',
        '[REDACTED-PRIVATE-KEY]',
        msg,
        flags=re.DOTALL,
    )
    # Redact Anthropic API keys first (sk-ant-*) before general sk-* pattern
    msg = re.sub(r'sk-ant-[a-zA-Z0-9-_]{20,}', '[REDACTED-API-KEY]', msg)
    # Redact OpenAI-style API keys (sk-*, pk-*)
    msg = re.sub(r'sk-[a-zA-Z0-9-_]{20,}', '[REDACTED-API-KEY]', msg)
    msg = re.sub(r'pk-[a-zA-Z0-9-_]{20,}', '[REDACTED-API-KEY]', msg)
    # Redact Google API keys (AIza*)
    msg = re.sub(r'AIza[a-zA-Z0-9-_]{30,}', '[REDACTED-API-KEY]', msg)
    # Redact common authorization header schemes from SDK/tool errors.
    msg = re.sub(
        r'Bearer [a-zA-Z0-9._~+/-]{20,}={0,2}',
        'Bearer [REDACTED]',
        msg,
        flags=re.IGNORECASE,
    )
    msg = re.sub(
        r'Basic\s+[A-Za-z0-9+/]{8,}={0,2}',
        'Basic [REDACTED]',
        msg,
        flags=re.IGNORECASE,
    )
    # Redact GitHub tokens that may appear in git/gh subprocess output
    msg = re.sub(r'gh[oprsu]_[a-zA-Z0-9_]{36,}', '[REDACTED-API-KEY]', msg)
    msg = re.sub(r'github_pat_[a-zA-Z0-9_]{20,}', '[REDACTED-API-KEY]', msg)
    # Redact AWS access key IDs that commonly appear in tool output/traces
    msg = re.sub(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b', '[REDACTED-API-KEY]', msg)
    # Redact key/value or JSON-ish assignments such as API_KEY=*** or "token": "***".
    # Keep these field names intentionally bounded to avoid redacting metadata
    # such as PASSWORD_POLICY, SECRET_ROTATION_DAYS, or MAX_API_KEY_LENGTH.
    # NOTE: the shared redact_secrets final pass below additionally
    # redacts secret-SUFFIXED names by NAME (its long-standing URL
    # convention), so pagination-cursor VALUES ≥8 chars (page_token,
    # next_token) no longer survive this function even though the
    # local vocabulary here excludes them — pinned both ways in
    # test_pagination_cursor_boundary.
    secret_field = (
        r'(?:[A-Za-z0-9_-]*(?:API[_-]?KEY|PASSWORD|'
        r'SECRET[_-]?KEY|SECRET[_-]?ACCESS[_-]?KEY)'
        r'|(?:CLIENT|APP|SHARED|API|CONSUMER)[_-]?SECRET'
        r'|(?:ACCESS|AUTH|BEARER|ID|REFRESH|SESSION|SERVICE)[_-]?TOKEN)'
    )
    # Quoted values may be short or contain spaces/commas; the field name marks them sensitive.
    #
    # Pre-fix the value capture was unbounded `(.*?)` plus a
    # quote-backref `(\2)`. The combination is O(n²) on
    # adversarial input containing many quote-shaped chars:
    # the engine tries every position-pair where the leading
    # quote could close, with a lazy match in between, and
    # the backref forces re-checking. A 100KB log line full
    # of mismatched quotes pinned the regex engine for
    # seconds.
    #
    # Cap the value capture at 4096 chars. Real secrets
    # (API keys, passwords, tokens, JWTs) max out at
    # ~2048 chars in extreme cases (long JWT with many
    # claims); 4 KB leaves 2x headroom while bounding the
    # quadratic-shape backtracking. Any value longer than
    # 4 KB inside a quoted string in a log line is almost
    # certainly garbage, not a legitimate credential.
    msg = re.sub(
        rf'(\b{secret_field}\b["\']?\s*[:=]\s*)(["\'])(.{{0,4096}}?)(\2)',
        r'\1\2[REDACTED-API-KEY]\4',
        msg,
        flags=re.IGNORECASE,
    )
    # Unquoted values end at common log/JSON delimiters.
    msg = re.sub(
        rf'(\b{secret_field}\b\s*[:=]\s*)([^"\'\s,}}]+)',
        r'\1[REDACTED-API-KEY]',
        msg,
        flags=re.IGNORECASE,
    )
    # Final pass through the shared redactor (docstring rationale).
    from core.security.redaction import redact_secrets

    return redact_secrets(msg)


def _instructor_typed_causes(error: Exception) -> tuple[Exception, ...] | None:
    """Exclude completed model/validation text from transport classification.

    None means the original non-Instructor classifier still applies. A tuple
    (possibly empty) contains only genuine typed transport or terminal causes,
    never Instructor's rendered completion or Pydantic input-value diagnostics.
    """
    try:
        from instructor.core.exceptions import InstructorRetryException
    except ImportError:
        return None
    if not isinstance(error, InstructorRetryException):
        return None
    import subprocess
    import httpx

    causal_types = (OSError, subprocess.TimeoutExpired, httpx.HTTPError,
                    LLMBudgetExceededError, LLMCallAdmissionRefused)  # type: tuple[type[Exception], ...]
    if _client_sdk_available("_OPENAI_AVAILABLE"):
        causal_types += (_client_sdk_for_use("_OPENAI_AVAILABLE").APIError,
                         _client_sdk_for_use("_OPENAI_AVAILABLE").ContentFilterFinishReasonError)
    if _client_sdk_available("_ANTHROPIC_AVAILABLE"):
        causal_types += (_client_sdk_for_use("_ANTHROPIC_AVAILABLE").APIError,)
    return tuple(item for item in _exception_chain(error)
                 if item is not error and isinstance(item, causal_types))


def _is_auth_error(error: Exception) -> bool:
    """
    Detect authentication/authorization errors from LLM providers.

    Checks both OpenAI and Anthropic SDK exception types, with a
    string-based fallback for edge cases. The fallback uses the
    boundary/context-anchored ``AUTH_STATUS_RE`` from
    :mod:`core.llm.structured_call` — a bare ``"401"``/``"403"``
    substring match classified stack-trace line numbers and
    model-echoed content as auth failures, mislabelling fatal errors.

    Args:
        error: Exception from provider SDK

    Returns:
        True if error appears to be an auth/key error
    """
    causes = _instructor_typed_causes(error)
    if causes is not None:
        return any(_is_auth_error(cause) for cause in causes)

    if _client_sdk_available("_OPENAI_AVAILABLE"):
        try:
            if isinstance(error, _client_sdk_for_use("_OPENAI_AVAILABLE").AuthenticationError):
                return True
        except AttributeError:
            pass

    if _client_sdk_available("_ANTHROPIC_AVAILABLE"):
        try:
            if isinstance(error, _client_sdk_for_use("_ANTHROPIC_AVAILABLE").AuthenticationError):
                return True
        except AttributeError:
            pass

    from core.llm.structured_call import is_auth_status_text
    return is_auth_status_text(str(error))


def _is_quota_error(error: Exception) -> bool:
    """
    Detect quota/rate limit errors using type-based + string-based detection.

    Checks both OpenAI and Anthropic SDK exception types.

    Args:
        error: Exception from provider SDK

    Returns:
        True if error appears to be quota/rate limit related
    """
    causes = _instructor_typed_causes(error)
    if causes is not None:
        if any(isinstance(cause, (LLMBudgetExceededError, LLMCallAdmissionRefused))
               for cause in causes):
            return False
        return any(_is_quota_error(cause) for cause in causes)

    if _client_sdk_available("_OPENAI_AVAILABLE"):
        try:
            if isinstance(error, _client_sdk_for_use("_OPENAI_AVAILABLE").RateLimitError):
                return True
        except AttributeError:
            pass

    if _client_sdk_available("_ANTHROPIC_AVAILABLE"):
        try:
            if isinstance(error, _client_sdk_for_use("_ANTHROPIC_AVAILABLE").RateLimitError):
                return True
        except AttributeError:
            pass

    # "429" / "rate limit" via the boundary/context-anchored RE from
    # core.llm.structured_call — the previous bare '"429" in str'
    # matched stack-trace line numbers, byte offsets, and model-echoed
    # content on fatal errors, burning the full retry budget on
    # hopeless calls and mislabelling telemetry dispositions.
    from core.llm.structured_call import RATE_LIMIT_KEYWORDS_RE
    error_str = str(error).lower()
    matched = any((
        bool(RATE_LIMIT_KEYWORDS_RE.search(error_str)),
        "quota exceeded" in error_str,
        "quota" in error_str and "exceeded" in error_str,
        "generate_content_free_tier" in error_str,  # Gemini-specific
    ))
    if not matched:
        return False
    # The word-shaped arms above need transport corroboration: quota
    # exhaustion is a statement the PROVIDER makes via its error
    # envelope (typed SDK exception, status_code), never something
    # model output can assert. Validation/shape exceptions quote raw
    # model output — e.g. the strict schema floor's
    # SchemaUnknownFieldError quotes MODEL-CHOSEN field names — so an
    # ungated match lets one hostile key in a response steer retry
    # policy and (via _is_daily_quota_error) latch the model out of
    # the whole session. Content-level matches without transport
    # corroboration are inert: logged, never classified.
    from core.llm.providers import is_api_transport_exception
    if not is_api_transport_exception(error):
        logger.debug(
            "Quota vocabulary in non-transport %s ignored "
            "(content-level match without transport corroboration)",
            type(error).__name__,
        )
        return False
    # A status-CARRYING exception that is not a 429 cannot be a quota
    # boundary: provider quota/rate-limit errors ride 429 (typed SDK
    # arms above cover them), while 400 error bodies can ECHO request
    # content — hostile prompt text containing quota vocabulary would
    # otherwise classify a plain bad-request as quota and, via the
    # daily markers, latch the model out of the session. Statusless
    # transport relays (CCTransportError, stream relays) stay eligible:
    # their envelopes carry no numeric status to corroborate against.
    status = getattr(error, "status_code", None)
    if status is not None and status != 429:
        logger.debug(
            "Quota vocabulary in %s with status %s ignored "
            "(quota boundaries ride 429)",
            type(error).__name__, status,
        )
        return False
    return True


def _is_daily_quota_error(error: Exception) -> bool:
    """Detect daily/long-horizon quota exhaustion vs transient rate limits.

    Daily quotas (e.g. Gemini's per_day limit) won't clear for hours.
    Retrying wastes API calls and wall-clock time.

    This verdict arms the session-wide ``_daily_quota_exhausted`` latch
    (the model is skipped for the remainder of the run), so it inherits
    ``_is_quota_error``'s transport gate: a non-transport exception —
    however quota-shaped its message — never latches.
    """
    causes = _instructor_typed_causes(error)
    if causes is not None:
        if any(isinstance(cause, (LLMBudgetExceededError, LLMCallAdmissionRefused))
               for cause in causes):
            return False
        return any(_is_daily_quota_error(cause) for cause in causes)

    error_str = str(error).lower()
    return _is_quota_error(error) and any(
        marker in error_str
        for marker in ("per_day", "per day", "daily", "retry in 6h", "retry in 5h",
                        "retry in 4h", "retry in 3h", "retry in 2h", "retry in 1h")
    )


# Timeout-class failures get at most ONE retry (the initial attempt
# plus one more). A timed-out call already consumed its full per-call
# timeout (600s on the claudecode transport); re-dispatching the same
# oversized prompt up to max_retries times mostly re-buys the same
# timeout at full wall-clock and token cost. Parse and 429 failures
# keep the standard max_retries budget — they are cheap and genuinely
# transient. The orchestrator layers ONE further reduced-context
# retry on top (see core.audit.orchestrator timeout recovery).
#
# Callers can tighten this per call via the ``timeout_retry_cap``
# kwarg on ``generate`` / ``generate_structured``. The audit review
# path passes 0: a review call that ran to the transport timeout has
# an oversized prompt, and its recovery path is the orchestrator's
# reduced-context retry — an identical client-level retry in between
# just re-buys the same timeout first. Short call classes (glance
# batches, taint summaries) keep the default single identical retry:
# their timeouts are far more likely transient than prompt-sized.
_TIMEOUT_RETRY_CAP = 1


def _resolve_timeout_retry_cap(raw: Any) -> int:
    """Sanitise a per-call ``timeout_retry_cap`` kwarg.

    ``None`` (kwarg absent) and anything non-coercible or negative
    fall back to the module default. ``0`` is a valid value: fail
    straight through to the caller's own recovery on first timeout.
    """
    if raw is None:
        return _TIMEOUT_RETRY_CAP
    try:
        cap = int(raw)
    except (TypeError, ValueError):
        return _TIMEOUT_RETRY_CAP
    return cap if cap >= 0 else _TIMEOUT_RETRY_CAP


_CACHE_KEY_TYPE_IMPL = type
_CACHE_KEY_STR_TYPE = str
_CACHE_KEY_LEN_IMPL = len


def _telemetry_cache_key(key: str) -> str | None:
    """Expose an already-computed cache digest, never prompt or adapter data."""
    if (_CACHE_KEY_TYPE_IMPL(key) is _CACHE_KEY_STR_TYPE
            and _CACHE_KEY_LEN_IMPL(key) == 64
            and not key.strip("0123456789abcdef")):
        return key
    return None


def _transport_http_version() -> str | None:
    """Most recent negotiated HTTP protocol (``h1``/``h2``) seen by
    this process's pooled LLM transports — attached to telemetry
    records so HTTP/2 service is provable from run artifacts. None
    when the transport lives in another process (remote dispatcher)
    or no response has been seen yet."""
    try:
        from core.llm.http_pool import last_http_version

        return last_http_version()
    except Exception:  # noqa: BLE001 — telemetry must never break a call
        return None


def _failure_disposition(error: Exception) -> str:
    """Telemetry label for a failed attempt: how the retry policy saw
    it. Ordering matters — quota beats the message-based timeout
    match, mirroring ``is_timeout_error``'s own exclusion. Blocked
    (content filter / model refusal) is checked before timeout so a
    refusal message never mislabels; it is non-retryable like fatal,
    but the distinct label keeps model-boundary failures separable
    from transport failures in the telemetry rollup."""
    causes = _instructor_typed_causes(error)
    if causes is not None:
        if any(isinstance(cause, LLMBudgetExceededError) for cause in causes):
            return "budget"
        if any(isinstance(cause, LLMCallAdmissionRefused) for cause in causes):
            return "fatal"
        dispositions = {_failure_disposition(cause) for cause in causes}
        for disposition in ("quota", "blocked", "auth", "budget", "timeout", "retryable"):
            if disposition in dispositions:
                return disposition
        return "fatal"

    if _is_quota_error(error):
        return "quota"
    from core.llm.structured_call import is_content_filter_error
    if is_content_filter_error(error):
        return "blocked"
    if _is_auth_error(error):
        return "auth"
    from core.llm.providers import is_credit_exhausted
    if is_credit_exhausted(error) or "error_max_budget_usd" in str(error):
        return "budget"
    if is_timeout_error(error):
        return "timeout"
    if _is_retryable_error(error):
        return "retryable"
    return "fatal"


def _reported_failure_cost(error: BaseException) -> float | None:
    """Validated attempt-local billing marker, including a reported zero."""
    for exc in _exception_chain(error):
        if getattr(exc, "_llm_usage_reported", None) is False:
            return None
        raw = getattr(exc, "billed_cost_usd", None)
        if raw is None or isinstance(raw, bool):
            continue
        try:
            amount = float(raw)
        except (TypeError, ValueError, OverflowError):
            continue
        if math.isfinite(amount) and amount >= 0:
            return amount
    return None


def _billed_failure_usage(error: BaseException) -> tuple[float, int, int]:
    """(cost_usd, tokens_in, tokens_out) a failed attempt already paid.

    Provider shape/truncation guards stamp ``billed_*`` attributes on
    the exception when the failure followed a completed, billed
    generation (see ``providers._attach_billed_usage``). Chain-walked
    because wrappers re-raise ``from`` the original. Returns zeros
    when no guard stamped anything — transport failures that never
    reached generation genuinely cost nothing (input-side billing on
    refused/errored requests is not surfaced by the SDKs)."""
    for e in _exception_chain(error):
        if getattr(e, "_llm_usage_reported", None) is False:
            return 0.0, 0, 0
        cost = getattr(e, "billed_cost_usd", None)
        if cost is not None:
            try:
                return (
                    float(cost or 0.0),
                    int(getattr(e, "billed_tokens_in", 0) or 0),
                    int(getattr(e, "billed_tokens_out", 0) or 0),
                )
            except (TypeError, ValueError):
                return 0.0, 0, 0
    return 0.0, 0, 0


def _is_governed_structured_shape_retry(error: Exception) -> bool:
    """A single completed Instructor sample failed typed response validation.

    Retry only through the outer attempt loop, with a new prepared owner,
    quote and durable accounting identity. Error text grants no retry scope.
    """
    try:
        from instructor.core.exceptions import (
            InstructorRetryException, ValidationError as InstructorValidationError,
        )
        from pydantic import ValidationError as PydanticValidationError
    except ImportError:
        return False
    if (not isinstance(error, InstructorRetryException)
            or type(error.n_attempts) is not int or error.n_attempts != 1
            or error.last_completion is None):
        return False
    chain = tuple(_exception_chain(error))
    if any(isinstance(item, (LLMBudgetExceededError, LLMCallAdmissionRefused))
           for item in chain):
        return False
    return any(isinstance(item, (PydanticValidationError,
                                 InstructorValidationError, json.JSONDecodeError))
               for item in chain)


def _is_completed_fallback_schema_failure(error: Exception) -> bool:
    """A JSON fallback response was received and failed typed validation.

    The fallback stamps completed response usage on its validation error.
    Require that stamp so unrelated Pydantic errors cannot authorize another
    model call.
    """
    try:
        from pydantic import ValidationError
    except ImportError:
        return False
    return (isinstance(error, ValidationError)
            and getattr(error, "billed_tokens_total", None) is not None)


def _is_response_shape_failure(error: Exception) -> bool:
    """True when a failed structured attempt points at the RESPONSE
    SHAPE (parse failure / schema mismatch / validation) — the only
    failure class that belongs in the schema-validity scorecard cell.

    Refusals (``blocked``), auth/billing errors, budget aborts,
    quota, and transport flakes each carry their own disposition and
    say nothing about the model's ability to emit schema-conformant
    output; counting them as schema failures corrupts the
    ``_structured`` decision class (Wilson bounds / calibrated merge
    weights drift toward a model that is merely being refused or
    rate-limited).
    """
    if isinstance(error, SchemaUnknownFieldError):
        # Retryable (a bad sample, like malformed JSON) but still a
        # response-shape failure — record it explicitly.
        return True
    if isinstance(error, json.JSONDecodeError):
        # Malformed JSON from the model is retryable AND a response-
        # shape failure; the disposition check below would otherwise
        # hide it behind the "retryable" label.
        return True
    if _failure_disposition(error) != "fatal":
        return False
    causes = _instructor_typed_causes(error)
    if causes is not None:
        # A genuine transport/terminal cause is not model schema evidence,
        # including a fatal HTTP 400 that carries a completed wrapper.
        if causes:
            return False
        # Instructor renders the model payload in its message. A completed,
        # typed validation failure is schema evidence even when that payload
        # discusses HTTP 400 or empty content in the reviewed program.
        if _is_governed_structured_shape_retry(error):
            return True
    err = str(error).lower()
    # A fatal HTTP 400 is a request/transport boundary outcome (bad
    # request parameters, oversized payload), not evidence about the
    # model's ability to emit schema-conformant output.
    if _HTTP_400_STATUS_RE.search(err):
        return False
    # Empty content is a model/transport boundary outcome (refusal
    # variants, output-budget exhaustion), not a shape problem.
    return "empty content" not in err and "empty response" not in err


# Status codes carried in error TEXT need boundary-anchored matching:
# a bare substring check on "500" would also hit unrelated numerics
# ("request 1500", stack-trace line numbers). Each pattern accepts the
# status either with an explicit context word ("code: 500"), at the
# start of the message (google-genai's "500 INTERNAL ..." shape), or
# followed by its canonical reason phrase. The gateway pattern also
# accepts a provenance tail ("503 from upstream") — a status-reporting
# shape word boundaries alone can't separate from incidental numerics
# ("line 503, in handler", "handled in 502 ms", "after 504.2s"), which
# a bare \b50[234]\b misclassified as retryable (burning paid retries
# on fatal errors) and as non-timeout (dodging the timeout retry cap).
_GATEWAY_STATUS_RE = re.compile(
    r"\b(?:https?|status|code|error|returned)\s*(?:[:(]\s*)?50[234]\b"
    r"|^\s*50[234]\b"
    r"|\b50[234]\s+from\b"
    r"|\b502\s+bad\s+gateway\b"
    r"|\b503\s+service\s+unavailable\b"
    r"|\b504\s+gateway\s+time\s*-?\s*out\b",
)
# 529 is the capacity-saturation status (Anthropic sends it with an
# "overloaded_error" body) — the canonical retry-with-backoff signal,
# same transient class as 502/503/504. Context-anchored like the 500
# pattern: word boundaries alone still match punctuation-adjacent
# numerics ("line 529, in ..." stack-trace line numbers, "(529)"), so
# the status must arrive with a context word, at the start of the
# message, or followed by its reason phrase.
_OVERLOADED_STATUS_RE = re.compile(
    r"\b(?:http|status|code)\s*(?::\s*)?529\b"
    r"|^\s*529\b"
    r"|\b529\s+overloaded\b",
)
# The optional colon gates its own trailing whitespace — the naive
# ``\s*:?\s*`` put two whitespace spans around it, quadratic on a
# status token followed by a whitespace run.
_HTTP_500_STATUS_RE = re.compile(
    r"\b(?:http|status|code)\s*(?::\s*)?500\b"
    r"|^\s*500\b"
    r"|\b500\s+internal\b",
)
_HTTP_400_STATUS_RE = re.compile(
    r"\b(?:http|status|code)\s*(?::\s*)?400\b"
    r"|^\s*400\b"
    r"|\b400\s+(?:bad request|invalid_argument)\b",
)


def _safe_counter(obj: Any, name: str) -> int:
    """Read an int counter attribute defensively (0 on anything that
    is not int-coercible — e.g. MagicMock providers in tests)."""
    try:
        return int(getattr(obj, name, 0) or 0)
    except (TypeError, ValueError):
        return 0


def is_timeout_error(error: Exception) -> bool:
    """Classify timeout-class failures distinctly from other
    retryables.

    Covers ``TimeoutError`` (and subclasses), SDK exception types
    carrying ``Timeout`` in their name (``APITimeoutError``,
    ``ReadTimeout``, ``subprocess.TimeoutExpired``), and message-based
    detection for wrapped errors (the claudecode transport raises
    ``RuntimeError("claude -p timed out after Ns")``).

    Quota/rate-limit errors are excluded — a 429 with "retry in ..."
    text is a quota signal, not a timeout, and keeps its own retry
    policy.
    """
    causes = _instructor_typed_causes(error)
    if causes is not None:
        if any(isinstance(cause, (LLMBudgetExceededError, LLMCallAdmissionRefused))
               for cause in causes):
            return False
        return not _is_quota_error(error) and any(is_timeout_error(cause) for cause in causes)

    if _is_quota_error(error):
        return False
    if isinstance(error, TimeoutError):
        return True
    if "Timeout" in type(error).__name__:
        return True
    error_str = str(error).lower()
    # A gateway status in the text ("502/503/504 Gateway Timeout") is a
    # fast server-side transient, not a client-side timeout — it must
    # ride the ordinary retryable path instead of burning the (possibly
    # zero) timeout retry cap. Genuine client-side timeouts arrive as
    # TimeoutError subclasses or *Timeout exception types (matched
    # above) or as wrapped "timed out" messages with no gateway status.
    if _GATEWAY_STATUS_RE.search(error_str):
        return False
    return "timed out" in error_str or "timeout" in error_str


def _is_retryable_error(error: Exception) -> bool:
    """Check if an error is transient and worth retrying.

    Retryable: rate limits, timeouts, server errors (5xx), connection errors.
    Non-retryable: schema validation, auth errors (401/403), bad request (400),
    Instructor failures, Pydantic validation errors.
    """
    causes = _instructor_typed_causes(error)
    if causes is not None:
        if any(isinstance(cause, (LLMBudgetExceededError, LLMCallAdmissionRefused))
               for cause in causes):
            return False
        return any(_is_retryable_error(cause) for cause in causes)

    # Credit exhaustion / billing cap — no amount of retrying will fix
    from core.llm.providers import is_credit_exhausted
    if is_credit_exhausted(error):
        return False

    # Daily quotas are NOT retryable — won't clear for hours
    if _is_daily_quota_error(error):
        return False

    # Per-minute rate limits are retryable (with backoff)
    if _is_quota_error(error):
        return True

    # Check exception types. "ServerError" also covers SDK 5xx types
    # that don't spell out "Internal" — google-genai raises a bare
    # ``ServerError`` for every 5xx (its 4xx counterpart is
    # ``ClientError``, which stays non-retryable).
    error_type = type(error).__name__
    retryable_types = ("Timeout", "ConnectionError", "APIConnectionError",
                       "ServerError", "ServiceUnavailableError")
    if any(t in error_type for t in retryable_types):
        return True

    # Check error message for retryable patterns. Gateway statuses go
    # through the boundary-anchored RE — bare "502"/"503"/"504"
    # substrings also matched unrelated numerics ("1502 tokens",
    # request ids), classifying fatal errors retryable and burning
    # max_retries paid attempts on a hopeless call (same class as the
    # anchored 429/401/500 classifiers).
    error_str = str(error).lower()
    # "overloaded" is the bare word, not just "overloaded_error": the
    # provider's error body spells the type "overloaded_error" while
    # the human-readable message is plain "Overloaded", and either can
    # arrive without the other through relaying transports.
    retryable_patterns = ("timeout", "timed out", "connection",
                          "internal server error", "service unavailable",
                          "overloaded")
    if any(p in error_str for p in retryable_patterns):
        return True
    if _GATEWAY_STATUS_RE.search(error_str):
        return True

    # HTTP 529 in the text is the capacity-saturation status — same
    # transient class as 502/503/504. The SDK surfaces it as a generic
    # status-error type none of the retryable type names above match,
    # so classification rides the message text.
    if _OVERLOADED_STATUS_RE.search(error_str):
        return True

    # HTTP 500 in the text ("500 INTERNAL", "code: 500") is the same
    # transient class as 502/503/504. Boundary-anchored — a bare "500"
    # substring would also match unrelated numerics like request ids.
    if _HTTP_500_STATUS_RE.search(error_str):
        return True

    # JSON parse failures from LLM output are retryable — the model
    # generated malformed JSON but may succeed on a different sample.
    if isinstance(error, json.JSONDecodeError):
        return True

    # Unknown-field schema violations are the same class of failure as
    # malformed JSON: a bad sample from the model, worth one more try.
    if isinstance(error, SchemaUnknownFieldError):
        return True
    json_parse_patterns = ("unterminated string", "expecting value",
                           "expecting property name", "invalid \\escape")
    # Anything else is non-retryable (schema errors, 400, 401, 403, 404,
    # Instructor failures, Pydantic validation, etc.).
    return any(p in error_str for p in json_parse_patterns)


# Exception types that mean "the WIRE failed", as opposed to a complete
# response with an error status (status-code retry policy) or a bad
# response shape (parse/validation — whose retries are deliberate
# new-sample purchases). Type-name tokens cover every SDK's wrapper
# without importing them: anthropic/openai ``APIConnectionError`` and
# ``APITimeoutError``, httpx ``RemoteProtocolError`` / ``ReadError`` /
# ``WriteError`` / ``ReadTimeout``, stdlib ``ConnectionError`` /
# ``TimeoutError`` / ``http.client.IncompleteRead``. ``ConnectError``
# is its own token — httpx's connect failure is neither a stdlib
# ``ConnectionError`` subclass nor a name the ``ConnectionError``
# token matches (harmless for the veto, whose stamp cannot be set on
# a connect failure, but the classifier should not lie about a wire
# death). ``SSLError`` covers mid-body TLS truncation surfaced
# unwrapped. Deliberately NOT message-based: a status error whose
# body text mentions "connection" must never classify as a wire
# death. Misses fail open — an unmatched wire death keeps today's
# retry behaviour, it never blocks a retry that would otherwise run.
_TRANSPORT_FAILURE_TYPE_TOKENS = (
    "ConnectionError", "Timeout", "ProtocolError", "ReadError",
    "WriteError", "NetworkError", "IncompleteRead", "ConnectError",
    "SSLError",
)


def _is_transport_failure(error: Exception) -> bool:
    """True when *error* is a wire-level failure (connection died,
    protocol violated, read/write timed out) rather than a complete
    response the server chose to send or a response-shape problem."""
    if isinstance(error, (ConnectionError, TimeoutError)):
        return True
    name = type(error).__name__
    return any(t in name for t in _TRANSPORT_FAILURE_TYPE_TOKENS)


def _retry_consumed_enabled() -> bool:
    """Operator opt-in: keep retrying attempts whose upstream
    generation is already processed and billed. Both directions of
    the default: ON trades money for availability — every retry of a
    mid-response death is a full re-purchase of a generation the
    worker never received (and the extra spend is invisible on the
    worker's own ledger, because the billed attempt returned no usage
    to book). OFF (the default) trades availability for money — a
    mid-stream wire death terminates this model's attempts and falls
    through to fallback models / the caller's own recovery, which is
    a visible failure instead of a silent double-bill. Read per
    failure (cheap, and honours mid-run env changes in tests)."""
    from core.config import env_flag
    return env_flag("RAPTOR_LLM_RETRY_CONSUMED", False)


def _clear_attempt_spend_signal() -> None:
    """Scope the dispatcher's response-started stamp to the attempt
    about to run — called at the top of every gated retry-loop
    attempt (here and in the providers' ``turn()`` loops). Without
    this, a dispatcher-routed SUCCESS leaves the stamp set and a later
    failure from a hookless transport on the same thread inherits it
    (see :func:`core.llm.dispatcher.client.clear_upstream_response_started`).
    Tolerant of the dispatcher client being unimportable — the signal
    cannot exist then either."""
    try:
        from core.llm.dispatcher.client import (
            clear_upstream_response_started,
        )
    except Exception:  # noqa: BLE001 — the reset must never break a call
        return
    clear_upstream_response_started()


def _consumed_attempt_veto(
    error: Exception, provider: str, model_name: str,
    *, response_started: bool | None = None,
) -> MidResponseDeathError | None:
    """Spend-aware retry gate: the replacement terminal error when the
    failed attempt must NOT be re-sent because its generation is
    already processed (and billed) upstream; ``None`` when ordinary
    retry policy applies.

    Fires only when BOTH hold:

    * the dispatcher stamped the attempt's response head
      ``response-started`` (read destructively via
      :func:`core.llm.dispatcher.client.take_upstream_response_started`
      so the signal can never leak into a later unrelated failure on
      this thread), and
    * the failure is transport-class (:func:`_is_transport_failure`).
      A COMPLETED response followed by a response-shape failure
      (malformed JSON, schema mismatch) keeps its deliberate
      retry-as-new-sample semantics — those re-buys are the feature.

    Exactly one operator-visible WARNING either way: the spend is
    named whether the gate blocks the retry or the
    ``RAPTOR_LLM_RETRY_CONSUMED`` escape hatch lets it proceed —
    the operator sees why a call failed (or what a retry costs)
    instead of silently re-buying.
    """
    if response_started is None:
        try:
            from core.llm.dispatcher.client import (
                take_upstream_response_started,
            )
            response_started = take_upstream_response_started()
        except Exception:  # noqa: BLE001 — the gate must never break retry
            return None
    if not response_started or not _is_transport_failure(error):
        return None
    from core.security.log_sanitisation import escape_nonprintable as _esc
    from core.security.redaction import redact_secrets as _redact
    safe_e = _esc(_redact(str(error)))[:200]
    if _retry_consumed_enabled():
        logger.warning(
            "%s/%s: transport died after the upstream response started "
            "— the generation was already processed (and billed) "
            "upstream; retrying anyway per RAPTOR_LLM_RETRY_CONSUMED=1 "
            "(each retry re-buys the generation): %s",
            _esc(provider), _esc(model_name), safe_e,
        )
        return None
    logger.warning(
        "%s/%s: transport died after the upstream response started — "
        "the generation was already processed (and billed) upstream; "
        "NOT re-sending (a retry would buy the same generation again; "
        "set RAPTOR_LLM_RETRY_CONSUMED=1 to retry anyway on a flaky "
        "provider): %s",
        _esc(provider), _esc(model_name), safe_e,
    )
    veto = MidResponseDeathError(
        f"mid-response transport death — the upstream generation was "
        f"already processed and billed; not re-sent "
        f"({type(error).__name__})",
    )
    # Manual chain (the caller records rather than raises this):
    # structural classifiers walk __cause__ for the typed SDK error.
    veto.__cause__ = error
    return veto


def _get_quota_guidance(model_name: str, provider: str) -> str:
    """
    Get simple, clear detection message for quota/rate limit errors.

    Args:
        model_name: Model that hit quota limit (for display only)
        provider: Provider name (anthropic, openai, gemini, google, ollama, etc.)

    Returns:
        Simple detection message indicating quota/rate limit error
    """
    provider_lower = provider.lower()

    if provider_lower in ("gemini", "google"):
        return "\n→ Google Gemini quota/rate limit exceeded"
    if provider_lower == "openai":
        return "\n→ OpenAI rate limit exceeded"
    if provider_lower == "anthropic":
        return "\n→ Anthropic rate limit exceeded"
    if provider_lower == "ollama":
        return "\n→ Ollama server limit exceeded"
    if provider_lower:
        return f"\n→ {provider.title()} rate limit exceeded"
    # Pre-fix the catch-all branch ran for empty-provider strings,
    # producing the cosmetically-broken `"\n→  rate limit exceeded"`
    # (double space, no provider name) that operators saw in
    # error logs as "what's empty? did the framework break?".
    # Empty provider is a real case for in-process tests and
    # for failures where the model_config wasn't yet wired up.
    # Surface a generic message that doesn't pretend to know the
    # provider.
    return "\n→ Rate limit exceeded (provider unspecified)"


def _ollama_check_url() -> str:
    """Return a /api/tags URL the operator can hit to verify Ollama.

    Respects ``RaptorConfig.OLLAMA_HOST``. For remote hosts (anything
    not localhost / 127.0.0.1) returns the literal ``[REMOTE-OLLAMA]/api/tags``
    so error messages don't disclose the operator's remote endpoint
    (CLAUDE.md rule: "never disclose remote OLLAMA server location"),
    matching the convention already used by ``core.llm.detection``.
    """
    from core.config import RaptorConfig
    from core.llm.detection import _host_is_local
    host = RaptorConfig.OLLAMA_HOST.rstrip("/")
    base = host if _host_is_local(host) else "[REMOTE-OLLAMA]"
    return f"{base}/api/tags"


def _pinned_llm_config(model_name: str, *, offline: bool = False) -> 'LLMConfig':
    """Build a minimal :class:`LLMConfig` for a caller-pinned model.

    Bypasses the auto-resolution path entirely — no thinking-model
    scoring, no fallback chain.  Calls the inferred provider's builder
    directly via ``_PROVIDER_BUILDERS``, so the resolver's lenient
    "fall through to whatever provider IS configured" behaviour can't
    substitute a different provider for the one the caller pinned.

    Provider inference: explicit ``provider/model`` syntax beats inference;
    then the provider that ``models.json`` lists for exactly this name;
    otherwise infer from the model-name prefix (``claude*`` -> anthropic,
    ``gpt*`` -> openai, anything containing ``gemini`` -> gemini; default
    anthropic).  When the inferred provider has no credentials configured,
    returns a bare uncredentialed ``ModelConfig`` — callers that
    authenticate by other means (e.g. Bedrock with AWS env credentials)
    can still construct a working request; pure-key-auth callers will
    hit the same auth error they would have at call time anyway.

    ``offline=True`` skips network-probing builders for pre-spend UI.
    It never constructs a provider or changes normal dispatch selection.
    """
    from dataclasses import replace

    from core.llm.config import (
        _PROVIDER_BUILDERS,
        _NETWORK_PROBING_PROVIDERS,
        ModelConfig,
        _get_configured_models,
    )

    if model_name in _PROVIDER_BUILDERS:
        # The pin names a provider, not a model ("claudecode",
        # "ollama"): use that provider builder's config verbatim — its
        # own model_name (e.g. the CC session sentinel) is the correct
        # pin. Without this the name falls through provider inference,
        # defaults to anthropic, and dies with a keyless-SDK auth error.
        base = (None if offline and model_name in _NETWORK_PROBING_PROVIDERS
                else _PROVIDER_BUILDERS[model_name]())
        if base is None:
            raise ValueError(
                f"pinned provider '{model_name}' is not available "
                f"(backend not installed or not running)"
            )
        return LLMConfig(primary_model=replace(base, role="code"),
                         fallback_models=[])

    if "/" in model_name:
        provider, model_name = model_name.split("/", 1)
    else:
        from core.security.llm_family import (
            provider_of as _provider_of,
        )
        from core.security.llm_family import (
            resolve_model_shorthand as _resolve_shorthand,
        )
        # isinstance guard: _read_config_models deliberately passes
        # non-dict entries through, and every sibling consumer
        # tolerates them — one stray string in the operator's
        # models.json must not turn every pinned-model construction
        # into an AttributeError.
        configured = [
            e.get("model", "")
            for e in _get_configured_models()
            if isinstance(e, dict) and e.get("model")
        ]
        resolved = _resolve_shorthand(model_name, configured)
        if resolved is not None:
            model_name = resolved
        inferred = _provider_of(model_name)
        # A name that models.json lists belongs to the provider listed there.
        listed = {e["provider"] for e in _get_configured_models()
                  if isinstance(e, dict) and e.get("model") == model_name
                  and isinstance(e.get("provider"), str) and e["provider"]}
        if inferred in listed or not listed:
            provider = inferred or "anthropic"
        elif len(listed) == 1:
            provider, = listed
        else:
            raise ValueError(
                f"model '{model_name}' is configured for several providers "
                f"({', '.join(sorted(listed))}); name one, as in "
                f"{sorted(listed)[0]}/{model_name}")

    # Credential discovery, in this order:
    #   1. env-var-based provider builder (covers the common case)
    #   2. operator's ``models.json`` — needed when keys aren't in env
    #      (the previous version silently skipped this path and produced
    #      auth failures when the operator's credentials lived only in
    #      the config file)
    from core.llm.model_data import resolve_model_limits
    limits = resolve_model_limits(model_name) or {}
    known_max_output = limits.get("max_output")
    max_tokens = known_max_output or 4096
    max_context = limits.get("max_context", 32000)

    # An exact configured model owns its transport and API surface. Do not
    # replace it with an ambient provider's endpoint or another row's key.
    from core.llm.config import _model_config_from_entry, ConfigError
    for entry in _get_configured_models():
        if (not isinstance(entry, dict) or entry.get("provider") != provider
                or entry.get("model") != model_name):
            continue
        configured_model = _model_config_from_entry(entry)
        output = configured_model.max_tokens
        if type(output) is not int or output <= 0:
            raise ConfigError("configured max_output must be a positive integer")
        if known_max_output is not None:
            output = min(output, known_max_output)
        return LLMConfig(primary_model=replace(configured_model, role="code", max_tokens=output),
                         fallback_models=[])

    builder = _PROVIDER_BUILDERS.get(provider)
    base = (builder() if builder is not None
            and not (offline and provider in _NETWORK_PROBING_PROVIDERS) else None)
    if base is None:
        for entry in _get_configured_models():
            # Same non-dict tolerance as the shorthand resolution above.
            if not isinstance(entry, dict):
                continue
            if entry.get("provider") == provider and entry.get("api_key"):
                base = ModelConfig(
                    provider=provider,
                    model_name=entry.get("model", model_name),
                    api_key=entry["api_key"],
                    api_base=entry.get("api_base"),
                    max_tokens=max_tokens,
                    max_context=max_context,
                )
                break
    if base is None:
        primary = ModelConfig(
            provider=provider, model_name=model_name, role="code",
            max_tokens=max_tokens, max_context=max_context,
        )
    else:
        # The pinned model's own published output cap wins over the
        # base config's value: ``max(base, pinned)`` sent the base
        # model's larger limit on every call to a smaller-cap pinned
        # model — a non-retryable 400, before the first retry. Only
        # when the pinned model has NO published limit do we keep the
        # old max() (the base's value was sized for this provider and
        # beats the blind 4096 floor).
        pinned_max = (
            known_max_output if known_max_output
            else max(base.max_tokens, max_tokens)
        )
        primary = replace(base, model_name=model_name, role="code",
                          max_tokens=pinned_max)
    return LLMConfig(primary_model=primary, fallback_models=[])


class _KeyLockHandle:
    """Context-manager hand-out for a per-cache-key dedupe lock.

    The lock registry evicts cold entries past a cap, and eviction
    must never drop a lock that a caller is about to acquire: between
    ``_key_lock`` returning and the caller entering ``with``, the lock
    is held by nobody, so a bare ``acquire(blocking=False)`` probe
    reads it as uncontended — evicting it there hands the next caller
    for the same key a FRESH lock and two provider calls run
    concurrently for one key. Every hand-out is therefore refcounted
    in the registry; the count drops only after release, and eviction
    skips keys with live hand-outs.
    """

    __slots__ = ("_client", "_key", "lock")

    def __init__(self, client: "LLMClient", key: str,
                 lock: threading.Lock) -> None:
        self._client = client
        self._key = key
        self.lock = lock

    def __enter__(self) -> "_KeyLockHandle":
        self.lock.acquire()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.lock.release()
        self._client._release_key_lock(self._key)


def _loaded_audit_reviews():
    """The part of the audit that owns stored answers of reviews, if it is loaded.

    A function review can only run after that part was loaded completely. Other
    commands need not load it, which takes long and could hold up their threads.
    """
    module = sys.modules.get("core.audit.ordinary_warm_cache")
    return module if getattr(module, "LOADED", False) else None


class LLMClient:
    """Unified LLM client with multi-provider support and fallback."""
    _attempt_accounting_protocol = 1
    _attempt_admission_protocol = 1
    _attempt_validity_protocol = 1
    _attempt_preparation_protocol = 1
    _run_deadline_protocol = 1


    # Lazily-created per-run accounting attributes (created on first use
    # by _record_usage / _record_schema_validity).
    _fired_usage: dict[str, dict[str, Any]]
    _paid_test_ctxs: set[str]
    _fired_schema: dict[str, dict[str, int]]

    # Transcript-seam construction marker. A PLAIN client constructed
    # while a RAPTOR_LLM_TRANSCRIPT session is active bypasses the
    # record/replay seam: record mode silently under-records, replay
    # mode dispatches live. __init__ therefore fences bare
    # constructions (see core.llm.transcript.
    # fence_bare_client_construction). The seam's own client
    # (TranscriptLLMClient) overrides this to True; every other
    # consumer constructs through core.llm.transcript.build_llm_client
    # or core.llm.factory.get_client.
    _transcript_seam_construction: bool = False
    _responses_route_constraint: tuple[ModelConfig, ...] | None = None
    _responses_route_cache_namespace: str | None = None
    _responses_fallback_policy: tuple[bool, tuple[ModelConfig, ...]] | None = None

    def __init__(self, config: LLMConfig | None = None,
                 *, pinned_model: str | None = None,
                 catalog: PublicCatalog | None = None) -> None:
        """Construct the LLM client.

        When ``pinned_model`` is set the caller commits to overriding the
        model on every call.  We then BUILD a minimal :class:`LLMConfig`
        targeted at the inferred provider — short-circuiting Step 1 of
        ``_get_default_primary_model`` (env-var probe for that provider)
        and skipping the thinking-model scoring path AND the fallback
        chain entirely.  The previous behaviour resolved both, then
        ignored them and logged a misleading "Primary model:
        gemini-2.5-pro" banner; this skips the resolution at the source.

        ``config`` takes precedence over ``pinned_model`` when both are
        passed (caller knows what they want).
        """
        self._catalog = catalog
        if catalog is not None:
            import os
            from .detection import _sdk_available

            if (type(catalog) is not PublicCatalog or config is None or pinned_model is not None
                    or config.primary_model is None or config.fallback_models
                    or config.specialized_models or config.enable_fallback
                    or not os.environ.get("RAPTOR_LLM_SOCKET")):
                raise ValueError("Catalog client requires an explicit single-route proxy configuration")
            self._catalog_socket = os.environ["RAPTOR_LLM_SOCKET"]
            self._validate_catalog_model(config.primary_model)
            sdk = {"anthropic": "ANTHROPIC_SDK_AVAILABLE", "gemini": "GENAI_SDK_AVAILABLE"}
            provider = config.primary_model.provider
            if provider not in sdk or not _sdk_available(sdk[provider]):
                raise ValueError("Catalog client requires the native Anthropic or Gemini SDK")

        # Transcript honesty fence FIRST — before any construction
        # side effect (egress proxy bring-up, transport banners): a
        # bare construction under an active RAPTOR_LLM_TRANSCRIPT
        # session bypasses the record/replay seam — record mode would
        # silently under-record this client's calls, replay mode
        # would dispatch live (network + cost) while the operator
        # believes the run is hermetic. Loud warning under record,
        # hard refusal under replay, no-op otherwise. The seam's own
        # client overrides _transcript_seam_construction; lazy import
        # because core.llm.transcript imports this module at its top.
        if not type(self)._transcript_seam_construction:
            from .transcript import fence_bare_client_construction
            caller = sys._getframe(1).f_globals.get("__name__", "<unknown>")
            fence_bare_client_construction(caller)

        # A replay client consumes a transcript before model resolution.
        # Select that mode from its actual client/session implementations,
        # not the seam marker alone or a caller-supplied skip-probe flag.
        from .transcript import _replay_client_construction
        replay_construction = _replay_client_construction(self)

        if config is not None:
            self.config = config
        elif pinned_model is not None:
            self.config = _pinned_llm_config(pinned_model)
        else:
            self.config = LLMConfig()
        self._pinned_model: str | None
        if pinned_model is not None and self.config.primary_model:
            self._pinned_model = self.config.primary_model.model_name
        else:
            self._pinned_model = pinned_model
        self.providers: dict[str, LLMProvider] = {}
        self.total_cost = 0.0
        self._inflight_budget_reserve = 0.0
        self._prepared_resource_reservations: dict[str, dict[str, Any]] = {}
        self._prepared_admission_enabled = False
        self._admission_started = False
        self._attempt_recovery_gap: str | None = None
        self._pending_usage_reservations: dict[str, dict[str, Any]] = {}
        self._settled_pending_usage: dict[str, tuple] = {}
        self.request_count = 0
        self.cache_hits = 0
        # Non-dollar resource governor state (see LLMConfig
        # max_seconds/max_calls/max_tokens_per_scan). ``request_count``
        # is bumped only on SUCCESS, so it can't gate a PRE-call count
        # cap — track a dedicated pre-call counter and token tally,
        # plus a run-start timestamp for the wall-clock deadline. All
        # guarded by _stats_lock.
        self._run_start: float | None = None
        self._bound_run_deadline: float | None = None
        self._governed_calls = 0
        self._governed_tokens = 0
        # Entries whose provenance token was PRESENT but invalid — a
        # genuine tamper signal (only editing a stamped entry produces
        # it; legacy/unstamped entries miss silently). Surfaced in
        # get_stats so a cache-corruption campaign (forcing full-price
        # re-generation) is operator-visible, not just DEBUG noise.
        self.cache_tamper_events = 0
        self.task_type_costs: dict[str, float] = {}  # task_type → cumulative cost
        # Distinct models actually invoked during this client's lifetime,
        # keyed by (provider, alias, resolved, role) → call count. Feeds the
        # run provenance manifest. Cache hits are NOT recorded — a cache hit
        # fired no provider call. Guarded by _stats_lock.
        self._fired_models: dict[tuple, int] = {}
        # Number of full ANALYSE calls avoided because the scorecard
        # trusted the cheap-tier verdict and the consumer short-
        # circuited. Bumped by consumers via ``record_short_circuit``;
        # surfaced in /codeql's summary so the scorecard's effect on
        # cost shows up as a concrete line.
        self.short_circuits = 0
        # Models whose daily quota is exhausted. Keyed by
        # (provider, model_name). Checked before each attempt
        # so we skip straight to fallback instead of burning
        # 3 retries on guaranteed 429s.
        self._daily_quota_exhausted: set[tuple[str, str]] = set()
        # Per-call-class completed-call cost history:
        # call_class → (count, total_cost). Feeds the reservation
        # estimate so in-flight calls pre-debit roughly what they will
        # actually cost instead of a token $0.10. Guarded by
        # _stats_lock.
        self._call_cost_history: dict[str, tuple[int, float]] = {}
        # First budget-exceeded refusal logs at INFO (a designed
        # stop, not a failure); the rest at DEBUG. Every post-
        # exhaustion dispatch attempt hits the budget check, so an
        # unconditional log printed the same line once per doomed
        # call (observed 3x+ per run). Guarded by _stats_lock.
        self._budget_exceeded_logged = False
        # Held-back slice of max_cost_per_scan that ordinary dispatch
        # may not spend (see hold_budget_reserve). Lets a late phase
        # (e.g. the audit deepen pass) guarantee itself headroom that
        # the discovery loop cannot exhaust first. Guarded by
        # _stats_lock.
        self._budget_reserve = 0.0
        # First-dispatch cost-ceiling resolution latch — see
        # _ensure_cost_ceiling. Guarded by _stats_lock.
        self._cost_ceiling_checked = False
        self._stats_lock = threading.RLock()
        self._prepared_budget_capacity = threading.Condition(self._stats_lock)
        # Per-cache-key locks. Two threads issuing the same cache key
        # serialise on its lock so only one calls the provider; the
        # second observes the first's freshly-written cache entry on
        # its own check. Held in an ``OrderedDict`` so we can evict
        # least-recently-used entries once the cap is hit — pre-fix a
        # long-running daemon process (cve-diff bench sweep at 50k+
        # distinct prompts) saw unbounded growth here. The ~80 B per
        # lock isn't dramatic but it's monotonic and the dict never
        # garbage-collects on its own; the cap turns it into a fixed
        # working-set ceiling. 4096 distinct in-flight keys is more
        # than any current consumer needs — even agentic at 1k
        # findings × full multi-pass chain doesn't sustain that many
        # CONCURRENT keys.
        self._key_locks: OrderedDict[str, threading.Lock] = OrderedDict()
        self._key_locks_guard = threading.Lock()
        self._key_locks_cap = 4096
        # Live hand-out counts per key — a handed-out lock must never
        # be evicted even before its holder acquires it (see _key_lock).
        self._key_lock_refs: dict[str, int] = {}
        # Lazy-built model scorecard. Stays None until a consumer
        # asks for it via the ``scorecard`` property; constructing
        # one is cheap but it does open a file handle and create
        # the parent dir, so we defer until needed.
        self._scorecard = None

        # Route in-process LLM SDK calls through the in-process
        # egress proxy (matches what cc_dispatch.py already does for
        # the CC subprocess). Idempotent across multiple LLMClient
        # constructions in the same process; no-op on Ollama-only or
        # autodetect-empty configs. See core/llm/egress.py for the
        # full rationale (chokepoint, hostname allowlist, corporate
        # proxy chain, subprocess-env separation).
        # Bring-up failure policy lives in the wrapper: fail open by
        # default (a proxy bring-up failure must not block LLM calls
        # entirely) with the degradation surfaced loudly — stderr +
        # telemetry, not just a quiet-mode-suppressible warning — and
        # a fail-closed abort when RAPTOR_LLM_EGRESS_STRICT is set.
        from .egress import enable_llm_egress_or_degrade
        if catalog is None and not replay_construction:
            enable_llm_egress_or_degrade(self.config)

        # HEALTH CHECK: Warn if no API keys configured. When the
        # claude CLI transport is the resolved primary (the claudecode
        # fallback), calls will NOT "likely fail" — warning so said
        # anyway and sent operators chasing API keys while dispatches
        # were succeeding through the CLI. Say what is actually true.
        from .detection import detect_llm_availability
        availability = (
            detect_llm_availability()
            if catalog is None and not replay_construction else None
        )
        # Once per PROCESS, not per client: transports that spawn a
        # client per call (claude CLI) otherwise print this banner on
        # every worker call.
        if availability is not None and not availability.external_llm and not _transport_banner_shown():
            primary = self.config.primary_model
            if primary is not None and primary.provider.startswith("claudecode"):
                # Say WHY the CLI transport won. "No external LLM
                # configured" is technically true even when a models
                # config file exists but yields nothing — which reads
                # as an intentional setup and hides the misconfig
                # (observed: a {"models": []} stub silently degraded a
                # run to the CLI transport). Name the file state and
                # its path so the operator can act on it.
                from core.security.log_sanitisation import (
                    escape_nonprintable,
                )

                from .detection import models_config_status
                status, cfg_path = models_config_status()
                cfg_display = escape_nonprintable(str(cfg_path))
                if status == "empty":
                    logger.warning(
                        "models config at %s lists no models — using "
                        "the claude CLI transport (provider %s). Add "
                        "model entries for direct API calls, or delete "
                        "the file if the CLI transport is intended.",
                        cfg_display, primary.provider,
                    )
                elif status == "unparseable":
                    logger.warning(
                        "models config at %s could not be parsed as a "
                        "models config (invalid JSON or wrong shape) — "
                        "using the claude CLI transport (provider %s). "
                        "Fix the file for direct API calls, or delete "
                        "it if the CLI transport is intended.",
                        cfg_display, primary.provider,
                    )
                elif status == "external":
                    logger.warning(
                        "models config at %s lists models but none are "
                        "usable in this environment (missing API keys, "
                        "credentials, or SDKs; unreachable services; "
                        "or malformed entries) — using the claude CLI "
                        "transport (provider %s).",
                        cfg_display, primary.provider,
                    )
                else:
                    # "absent" (nothing configured), "cli_only" (the
                    # config explicitly declares the CLI transport),
                    # or "other_schema" (an analysis-settings file —
                    # the config reader already logged a precise
                    # error naming it; repeating a vaguer message
                    # here would only contradict it).
                    logger.info(
                        "No external LLM configured — using the claude CLI "
                        "transport (provider %s). Slower than SDK access; "
                        "configure models.json for direct API calls.",
                        primary.provider,
                    )
            elif availability.claude_code:
                logger.info(
                    "No external LLM configured; Claude Code is available "
                    "and will do the reasoning for prep-only pipelines."
                )
            else:
                logger.warning(
                    "No external LLM available (no API keys, no config file, "
                    "no Ollama, no claude CLI). LLMClient constructed but "
                    "calls will likely fail. Configure at least one LLM "
                    "provider."
                )

        # Initialize cache
        if self.config.enable_caching:
            try:
                self.config.cache_dir.mkdir(parents=True, exist_ok=True)
            except OSError:
                self.config.enable_caching = False
                logger.warning("Cannot create cache dir %s — caching disabled", self.config.cache_dir)

        # Consecutive cache-write failure counter. Auto-disable
        # caching after `_CACHE_WRITE_FAILURE_THRESHOLD` in a row to
        # stop log-spamming when the cache dir runs out of space /
        # permission flips / filesystem goes read-only mid-run.
        self._cache_write_failures = 0

        logger.debug("LLM Client initialized")
        if not _model_banner_shown():
            if self._pinned_model:
                logger.info(
                    "Pinned model: %s (caller override; RAPTOR config defaults bypassed)",
                    self._pinned_model,
                )
            elif self.config.primary_model:
                logger.info("Primary model: %s/%s", self.config.primary_model.provider, self.config.primary_model.model_name)
                if self.config.enable_fallback:
                    logger.info("Fallback models: %d", len(self._models_to_try(self.config.primary_model)[0]) - 1)
            else:
                logger.warning("LLM Client initialized with no primary model — all calls will fail")

        # Warn if using Ollama for exploit generation
        if self.config.primary_model and self.config.primary_model.provider.lower() == "ollama":
            logger.warning(
                "Using local Ollama model for security analysis. "
                "Reliability for precision tasks (exploit PoCs, exact offsets/gadgets) "
                "tracks model scale and quantization, not the Ollama transport itself — "
                "check `/scorecard` (or `libexec/raptor-llm-scorecard list`) for this "
                "model's measured pass rate rather than assuming it from provider alone."
            )

    def _validate_catalog_model(self, model_config: ModelConfig) -> None:
        catalog = getattr(self, "_catalog", None)
        if catalog is not None:
            import os
            if os.environ.get("RAPTOR_LLM_SOCKET") != self._catalog_socket:
                raise ValueError("Catalog proxy route changed or disappeared")
            if not any(
                model_config.enabled
                and model_config == model_config_from_catalog(catalog, route.route_id)
                for route in catalog.routes
            ):
                raise ValueError("Model settings are outside the supplied public catalog")

    def _restrict_responses_routes(self, routes: tuple[ModelConfig, ...]) -> None:
        """Install construction-time routing limits, not custody authority."""
        with self._stats_lock:
            if self._responses_route_constraint is not None or getattr(self, "_admission_started", False):
                raise ValueError("Responses routes must be fixed before admission")
            snapshots = tuple(replace(route) for route in routes)
            from core.json import dumps_canonical
            policy = (self.config.enable_fallback,
                      tuple(replace(route) for route in self.config.fallback_models))
            namespace = sha256_string(dumps_canonical([
                [asdict(route) for route in snapshots], policy[0],
                [asdict(route) for route in policy[1]],
            ]))
            self._responses_route_constraint = snapshots
            self._responses_route_cache_namespace = namespace
            self._responses_fallback_policy = policy

    def _check_responses_route(self, model_config: ModelConfig) -> ModelConfig:
        routes = self._responses_route_constraint
        if routes is None:
            return model_config
        if routes is not None and self._responses_fallback_policy != (
            self.config.enable_fallback, tuple(self.config.fallback_models)
        ):
            raise LLMCallAdmissionRefused("Responses fallback policy changed after construction")
        for route in routes:
            if model_config == route:
                return replace(route)
        raise LLMCallAdmissionRefused("Responses experimental client cannot select another route")

    def _models_to_try(
        self, model: ModelConfig, exclude: Any = None,
    ) -> tuple[list[ModelConfig], list[ModelConfig]]:
        """*model* and those that may take over, then the cloud models kept back.

        *exclude* has the names that already answer in a parallel dispatch.
        """
        policy = self._responses_fallback_policy
        enabled, routes = (
            (self.config.enable_fallback, self.config.fallback_models) if policy is None else policy)
        main = self.config.primary_model
        local = is_local_main_model(main) or is_local_main_model(model)
        chosen, kept_back = [model], []
        for route in (routes or ()) if enabled else ():
            if (not route.enabled or route.model_name == model.model_name
                    or exclude and route.model_name in exclude):
                continue
            if may_take_over(route, model, main):
                chosen.append(route)
            elif local and not is_local_model(route):
                kept_back.append(route)
        return chosen, kept_back

    def _local_only_note(self, tried: list[ModelConfig], kept_back: list[ModelConfig]) -> str:
        """Which local models failed, and why no cloud model took over."""
        main = self.config.primary_model
        if not kept_back and not is_local_main_model(main):
            return ""
        local = main if main is not None and is_local_main_model(main) else tried[0]
        note = f"\nFailed: {', '.join(name_with_server(model) for model in tried)}."
        if kept_back:
            note += f" {why_not_moved(local, kept_back)}"
        return _sanitize_log_message(note)

    def _get_provider(self, model_config: ModelConfig) -> LLMProvider:
        """Get or create provider for model config.

        Thread-safe: the check-then-create pattern is wrapped under
        `_stats_lock` (already RLock) so concurrent calls with the
        same model can't both pass the membership check and end up
        constructing two provider instances — the earlier one would
        be silently leaked when the later write replaces it.
        Provider construction is cheap (no network) so holding the
        lock across `create_provider` is fine.
        """
        model_config = self._check_responses_route(model_config)
        self._validate_catalog_model(model_config)
        base_key = f"{model_config.provider}:{model_config.model_name}"
        socket = os.environ.get("RAPTOR_LLM_SOCKET")
        selected = replace(model_config)

        with self._stats_lock:
            settings = getattr(self, "_provider_settings", None)
            if settings is None:
                self._provider_settings: dict[str, tuple[ModelConfig, str | None]] = {}
                settings = self._provider_settings
            for key, provider in self.providers.items():
                snapshot = settings.get(key)
                if snapshot is None:
                    bound = getattr(provider, "config", None)
                    if isinstance(bound, ModelConfig):
                        snapshot = (replace(bound), socket)
                    elif key == base_key:
                        # Preserve explicitly injected legacy providers once;
                        # later settings still require this captured identity.
                        snapshot = (replace(selected), socket)
                    else:
                        continue
                    settings[key] = snapshot
                if snapshot == (selected, socket):
                    return provider
            key = base_key
            ordinal = 2
            while key in self.providers:
                key = f"{base_key}#settings-{ordinal}"
                ordinal += 1
            logger.debug("Creating provider: %s", key)
            provider = create_provider(selected)
            self.providers[key] = provider
            settings[key] = (replace(selected), socket)
            return provider

    @property
    def primary_provider(self) -> LLMProvider:
        """The :class:`LLMProvider` for the configured ``primary_model``.

        Exposed publicly so consumers that need direct provider access
        — typically for tool-use loops via :class:`core.llm.tool_use.ToolUseLoop` —
        can reach it without going through :meth:`generate`. Cached;
        the same instance is returned across calls.

        Raises ``RuntimeError`` if no primary model is configured (the
        client should normally not have been constructed in that
        case — :func:`packages.llm_analysis.get_client` returns
        ``None`` instead).
        """
        if self.config.primary_model is None:
            msg = (
                "LLMClient has no primary_model configured; cannot "
                "expose primary_provider. Use packages.llm_analysis."
                "get_client() which returns None when no provider is "
                "available, instead of constructing LLMClient directly."
            )
            raise RuntimeError(msg)
        return self._get_provider(self.config.primary_model)

    @property
    def model_name(self) -> str:
        """Primary model name, or ``""`` when unknown."""
        if self._pinned_model:
            return self._pinned_model
        pm = self.config.primary_model
        return pm.model_name if pm else ""

    @property
    def recommended_max_workers(self) -> int:
        """Safe concurrency cap derived from the primary model's RPM."""
        from core.llm.concurrency import derive_max_workers
        return derive_max_workers(self.model_name)

    @property
    def scorecard(self):
        """The :class:`~core.llm.scorecard.ModelScorecard` for this
        client's config, or ``None`` when scorecard is disabled.

        Lazy-built on first access — the constructor doesn't pay the
        directory-creation cost for clients that never consult the
        scorecard. Returns the same instance across calls so per-key
        flock contention is bounded by physical concurrency, not by
        accidental property re-evaluation.
        """
        if not self.config.scorecard_enabled:
            return None
        if self._scorecard is None:
            from .scorecard import ModelScorecard
            # Operator's currently-configured models. Auto-GC
            # preserves cells for these regardless of last_seen_at
            # age — an operator who steps away for a quarter and
            # comes back shouldn't lose Wilson-bound calibration
            # data on models still listed in their config. Only
            # cells for *deprecated* models age out. Includes
            # primary + every fallback so multi-tier configs are
            # fully covered.
            keep_models: set[str] = set()
            if self.config.primary_model is not None:
                keep_models.add(self.config.primary_model.model_name)
            for fb in (self.config.fallback_models or []):
                if fb is not None:
                    keep_models.add(fb.model_name)
            self._scorecard = ModelScorecard(
                self.config.scorecard_path,
                retain_samples=self.config.scorecard_retain_samples,
                shadow_rate=self.config.scorecard_shadow_rate,
                keep_models=keep_models or None,
                freshness_half_life_days=self.config.scorecard_freshness_half_life_days,
            )
        return self._scorecard

    def record_short_circuit(self) -> None:
        """Bump the avoided-full-call counter. Called by consumers
        (codeql's autonomous_analyzer and dataflow_validator) right
        after they take the scorecard-trusted short-circuit path so
        the saving shows up in the run summary."""
        with self._stats_lock:
            self.short_circuits += 1

    def _key_lock(self, cache_key: str) -> "_KeyLockHandle":
        """Return (creating if needed) a per-key lock hand-out used to
        dedupe concurrent calls with the same cache key. The guard lock
        is only held briefly to insert into the dict; the per-key lock
        itself is acquired by the caller (via the handle's ``with``)
        for the duration of the check-call-save sequence. Each hand-out
        is refcounted so eviction never drops a key whose lock has been
        handed out but not yet acquired (see ``_KeyLockHandle``)."""
        with self._key_locks_guard:
            # getattr: tests build clients via ``__new__`` and wire the
            # registry attributes by hand; the refcount table follows
            # the same lazy tolerance.
            refs = getattr(self, "_key_lock_refs", None)
            if refs is None:
                refs = self._key_lock_refs = {}
            lock = self._key_locks.get(cache_key)
            if lock is None:
                lock = threading.Lock()
                self._key_locks[cache_key] = lock
                # LRU evict the oldest entry if we've exceeded the
                # cap, BUT only when the candidate lock is currently
                # uncontended — try-acquiring it tells us whether
                # any thread is mid-cache-fill on that key. Pre-fix
                # we blindly popped the LRU entry; under pathological
                # working-set concurrency (>cap distinct in-flight
                # keys) we could evict a lock that another thread
                # was still holding. The next caller for the same
                # ``cache_key`` would then build a FRESH lock, two
                # threads run the provider call concurrently for the
                # same key, and the second writes a half-baked cache
                # entry over the first.
                #
                # ``acquire(blocking=False)`` probes without waiting:
                # success means no one's holding the lock so we can
                # safely drop it (lock goes out of scope after the
                # release, GC'd when the last reference clears);
                # failure means we leave the entry in place and
                # walk further back. If the whole dict is contended
                # (every entry held), we exit the loop and let the
                # cap silently exceed — better than dropping an
                # active lock. Bounded scan: walk at most
                # ``self._key_locks_cap`` candidates so an entirely
                # contended dict doesn't burn O(N) CPU per insert.
                evict_budget = self._key_locks_cap
                while len(self._key_locks) > self._key_locks_cap and evict_budget > 0:
                    candidate_key, candidate_lock = next(
                        iter(self._key_locks.items()),
                    )
                    # A live hand-out means a caller holds a handle to
                    # this exact lock object even if it hasn't acquired
                    # yet — the probe below would misread that gap as
                    # uncontended, so check the refcount first.
                    if refs.get(candidate_key, 0) > 0:
                        self._key_locks.move_to_end(candidate_key)
                    elif candidate_lock.acquire(blocking=False):
                        # No-one holds it — release and drop.
                        candidate_lock.release()
                        self._key_locks.pop(candidate_key, None)
                    else:
                        # In-flight; move to end and try the next
                        # LRU candidate.
                        self._key_locks.move_to_end(candidate_key)
                    evict_budget -= 1
            else:
                # Touch existing entries so the LRU eviction picks the
                # genuinely cold keys, not a still-active one.
                self._key_locks.move_to_end(cache_key)
            refs[cache_key] = refs.get(cache_key, 0) + 1
            return _KeyLockHandle(self, cache_key, lock)

    def _release_key_lock(self, cache_key: str) -> None:
        """Drop one hand-out reference for *cache_key* (called by
        ``_KeyLockHandle.__exit__`` after releasing the lock)."""
        with self._key_locks_guard:
            refs = getattr(self, "_key_lock_refs", None)
            if not refs:
                return
            remaining = refs.get(cache_key, 0) - 1
            if remaining > 0:
                refs[cache_key] = remaining
            else:
                refs.pop(cache_key, None)

    @staticmethod
    def _kwargs_for_cache_key(kwargs: dict[str, Any] | None) -> str:
        """Canonicalise generation kwargs (temperature, max_tokens, …)
        for inclusion in a cache key.

        Without this, two calls that share prompt + system_prompt + model
        but differ in temperature collide in the cache and the second
        caller silently gets the first caller's result. Sorted JSON
        keeps the digest order-independent; ``default=str`` swallows
        any non-serialisable values a future caller might pass."""
        if not kwargs:
            return ""
        try:
            return json.dumps(kwargs, sort_keys=True, default=str)
        except (TypeError, ValueError):
            # Schemas should always serialise; fall back to a stable
            # repr if a caller passes something weird.
            return repr(sorted(kwargs.items()))

    def _record_fired_model(self, provider: str, alias: str,
                            resolved: str | None, role: str) -> None:
        """Record that a provider call fired for (provider, alias, role).

        ``resolved`` is the provider-served snapshot when the SDK exposed one,
        else None (alias-only — never guessed). Deduped by the full key so the
        manifest stays compact; repeated calls bump the count.

        Never raises. This runs inside the generation try-block, and provenance
        bookkeeping must not be able to fail a real LLM call — including on a
        client built via ``__new__`` that skipped ``__init__`` (some test and
        dispatcher paths do this), where ``_fired_models`` / ``_stats_lock`` may
        be absent. Lazily initialises the map and swallows any error.
        """
        try:
            key = (provider, alias, resolved, role)
            with self._stats_lock:
                fired = getattr(self, "_fired_models", None)
                if fired is None:
                    fired = self._fired_models = {}
                fired[key] = fired.get(key, 0) + 1
            # Lazily arm the run-end usage flush — only on the FIRST real fire,
            # so mocked/cached clients that never call a provider never register
            # an atexit handler or write to the scorecard.
            self._arm_usage_flush()
        except Exception as exc:  # noqa: BLE001
            logger.debug("_record_fired_model failed: %s", exc)

    def _record_usage(
        self, alias: str, *, cost: float = 0.0, tokens: int = 0,
        input_tokens: int = 0, output_tokens: int = 0,
        duration_s: float = 0.0,
    ) -> None:
        """Accumulate per-alias cost / tokens / latency for the run-end flush
        into the scorecard. Cheap dict update under ``_stats_lock`` — zero new
        I/O on the hot path; the batched write happens once at lifecycle end.
        Never raises (best-effort, like ``_record_fired_model``)."""
        try:
            ms = int(max(0.0, duration_s) * 1000)
            with self._stats_lock:
                usage = getattr(self, "_fired_usage", None)
                if usage is None:
                    usage = self._fired_usage = {}
                cur = usage.setdefault(alias, {
                    "cost_usd": 0.0, "tokens": 0,
                    "input_tokens": 0, "output_tokens": 0,
                    "latency_ms_sum": 0, "latency_ms_max": 0,
                })
                # sanitize_cost: a NaN here survives into the scorecard
                # flush and poisons every aggregate it joins.
                from core.llm.cost import sanitize_cost
                cur["cost_usd"] += sanitize_cost(cost)
                cur["tokens"] += int(tokens or 0)
                cur["input_tokens"] += int(input_tokens or 0)
                cur["output_tokens"] += int(output_tokens or 0)
                cur["latency_ms_sum"] += ms
                cur["latency_ms_max"] = max(cur["latency_ms_max"], ms)
                # Live-API-leak attribution: a PAID call under pytest is
                # flagged by the run-end scorecard line, but the flag
                # alone cannot say WHICH test fired it (observed as an
                # unattributable one-shot paid session-default call
                # during a combined suite run; PYTEST_CURRENT_TEST is
                # unset by the time the atexit flush runs). Capture the
                # test id at record time; the aggregated flush prints
                # the culprits.
                # ``*-stub`` aliases are the repo convention for
                # deliberately mocked providers whose fake responses
                # carry nonzero cost because cost PLUMBING is what the
                # test exercises (telemetry, scorecard aggregation) —
                # those are stubbed by construction, not leaks. A real
                # paid model aliased "-stub" in models.json would be an
                # operator's own misdirection; the detector trusts the
                # operator's alias vocabulary.
                if (cost and float(cost) > 0.0
                        and not str(alias).endswith("-stub")):
                    import os as _os_mod
                    _test_ctx = _os_mod.environ.get("PYTEST_CURRENT_TEST")
                    if _test_ctx:
                        ctxs = getattr(self, "_paid_test_ctxs", None)
                        if ctxs is None:
                            ctxs = self._paid_test_ctxs = set()
                        ctxs.add(_test_ctx.split(" (")[0])
        except Exception as exc:  # noqa: BLE001
            logger.debug("_record_usage failed: %s", exc)

    def _record_schema_validity(self, alias: str, *, success: bool) -> None:
        """Accumulate per-alias schema-validation outcomes for the run-end
        flush — one ``correct`` per structured call whose response parsed and
        matched the schema, one ``incorrect`` per call that didn't.

        Recorded under the ``_structured`` decision_class at flush time so it
        becomes a universal "how reliably does this model follow the schema"
        signal across every ``generate_structured`` use. Cheap dict update
        under ``_stats_lock``; never raises."""
        try:
            with self._stats_lock:
                schema = getattr(self, "_fired_schema", None)
                if schema is None:
                    schema = self._fired_schema = {}
                cur = schema.setdefault(alias, {"pass": 0, "fail": 0})
                if success:
                    cur["pass"] += 1
                else:
                    cur["fail"] += 1
        except Exception as exc:  # noqa: BLE001
            logger.debug("_record_schema_validity failed: %s", exc)

    def _arm_usage_flush(self) -> None:
        """Register the run-end usage flush exactly once, the first time a real
        provider call fires. Guarded so it's a no-op when the scorecard is
        disabled."""
        if getattr(self, "_usage_flush_armed", False):
            return
        self._usage_flush_armed = True
        try:
            if not getattr(self.config, "scorecard_enabled", True):
                return
            # One PROCESS-level atexit aggregator instead of one atexit
            # per client instance. The claude-CLI transport spawns a
            # client per call, so a single run used to print 16
            # separate "scorecard: 1 calls ..." lines at exit; now each
            # client still writes its own window to the scorecard, but
            # the operator sees one summed line.
            _register_scorecard_flush(self)
        except Exception as exc:  # noqa: BLE001
            logger.debug("_arm_usage_flush failed: %s", exc)

    def _snapshot_and_clear_fired(self) -> tuple:
        """Atomically copy + clear ``_fired_models`` / ``_fired_usage`` /
        ``_fired_schema`` under a single ``_stats_lock``. Used by
        :meth:`flush_usage_to_scorecard` to (1) tighten the snapshot the
        adversarial review flagged — previously the flush re-acquired the lock
        between the three reads, allowing an in-flight ``_record_*`` to land in
        an inconsistent snapshot; and (2) let subsequent fires accumulate into a
        fresh window so a manual mid-run flush isn't a one-shot."""
        with self._stats_lock:
            fm = dict(getattr(self, "_fired_models", {}) or {})
            fu = {
                k: dict(v)
                for k, v in (getattr(self, "_fired_usage", {}) or {}).items()
            }
            fs = {
                k: dict(v)
                for k, v in (getattr(self, "_fired_schema", {}) or {}).items()
            }
            self._fired_models = {}
            self._fired_usage = {}
            self._fired_schema = {}
        return fm, fu, fs

    def flush_usage_to_scorecard(
        self, *, emit_summary: bool = True,
    ) -> dict[str, Any] | None:
        """Flush this run's per-model usage into the scorecard — at run end
        (armed lazily on first fire via :meth:`_arm_usage_flush`). Aggregates
        per-alias call counts + cost / tokens / latency + schema validity, and
        records them under the ``_usage`` (volume) and ``_structured`` (schema)
        decision classes so a model that was *used* but never *scored* against
        an oracle still appears in the scorecard.

        Uses :meth:`_snapshot_and_clear_fired` so repeated flushes (atexit +
        any explicit caller) each process a fresh window — no double-count, no
        lost data after the first flush. Best-effort; never raises.

        Returns the flushed window's stats
        (``{"calls", "cost_usd", "latency_ms_sum", "models": {alias: calls}}``)
        or None when nothing fired / the scorecard is disabled. With
        ``emit_summary=False`` the scorecard write still happens but the
        per-instance stderr line is suppressed — that's the process-level
        aggregator's mode (:func:`_flush_all_scorecards`), which prints ONE
        summed line instead of one per client instance."""
        try:
            if not getattr(self.config, "scorecard_enabled", True):
                return None
            fired_dict, usage_metrics, schema_dict = self._snapshot_and_clear_fired()
            if not fired_dict:
                return None
            # Build the same list shape get_fired_models() returns, from the
            # snapshot. (provider, alias, resolved, role) -> count.
            fired = [
                {"provider": p, "alias": a, "resolved": r,
                 "role": role, "calls": int(n)}
                for (p, a, r, role), n in fired_dict.items()
            ]
            agg: dict[str, dict[str, Any]] = {}
            for f in fired:
                alias = f.get("alias")
                if not alias:
                    continue
                cur = agg.setdefault(alias, {"calls": 0, "resolved": None})
                cur["calls"] += int(f.get("calls") or 0) or 1
                if f.get("resolved"):
                    cur["resolved"] = f["resolved"]
            uses = []
            tot_calls = 0
            tot_cost = 0.0
            stub_cost = 0.0
            tot_lat_ms = 0
            for a, v in agg.items():
                m = usage_metrics.get(a, {})
                calls = int(v["calls"])
                cost = float(m.get("cost_usd") or 0.0)
                lat_sum = int(m.get("latency_ms_sum") or 0)
                tot_calls += calls
                tot_cost += cost
                # ``*-stub`` aliases carry deliberately fake nonzero
                # costs (cost-plumbing tests) — tracked separately so
                # the pytest noise gate can treat them as zero without
                # hiding real spend.  Same convention as the
                # paid-test-ctx capture in ``_record_usage``.
                if str(a).endswith("-stub"):
                    stub_cost += cost
                tot_lat_ms += lat_sum
                uses.append({
                    "model": a, "decision_class": "_usage",
                    "calls": calls, "model_version": v["resolved"],
                    "cost_usd": cost,
                    "tokens": int(m.get("tokens") or 0),
                    "input_tokens": int(m.get("input_tokens") or 0),
                    "output_tokens": int(m.get("output_tokens") or 0),
                    "latency_ms_sum": lat_sum,
                    "latency_ms_max": int(m.get("latency_ms_max") or 0),
                })
            # Append _structured entries for schema-validity outcomes. Different
            # decision_class from _usage so the schema reliability signal is
            # cleanly separable in `list` views and consumes the standard
            # Wilson-over-events machinery on the schema_valid slot.
            for alias, counts in schema_dict.items():
                if not alias:
                    continue
                p = int(counts.get("pass") or 0)
                fail_count = int(counts.get("fail") or 0)
                if not (p or fail_count):
                    continue
                uses.append({
                    "model": alias, "decision_class": "_structured",
                    "calls": p + fail_count,
                    "schema_valid_pass": p, "schema_valid_fail": fail_count,
                })
            self.scorecard.register_uses(uses)
            stats: dict[str, Any] = {
                "calls": tot_calls,
                "cost_usd": tot_cost,
                "stub_cost_usd": stub_cost,
                "latency_ms_sum": tot_lat_ms,
                "models": {a: int(v["calls"]) for a, v in agg.items()},
                "paid_test_ctxs": sorted(
                    getattr(self, "_paid_test_ctxs", None) or ()),
            }
            if emit_summary:
                _print_scorecard_summary(stats)
            return stats
        except Exception as e:  # pragma: no cover - shutdown-path best effort  # noqa: BLE001
            logger.debug("scorecard usage flush failed: %s", e)
            return None

    def get_fired_models(self) -> list:
        """Distinct models invoked during this run (cache hits excluded).

        Each entry: ``{provider, alias, resolved, role, calls}``. ``resolved``
        is the served snapshot or None. Powers the provenance manifest's model
        attribution. Empty when no provider call fired (a fully cached re-run,
        or a non-LLM command) — which is the honest record, not a gap.
        """
        fired = getattr(self, "_fired_models", None)
        if not fired:
            return []
        with self._stats_lock:
            items = list(fired.items())
        return [
            {"provider": p, "alias": a, "resolved": r, "role": role, "calls": n}
            for (p, a, r, role), n in items
        ]

    # Bump when post-LLM analysis semantics change (gate policy,
    # resolution logic, evidence grading) so cached verdicts from the
    # prior interpretation are not replayed.  Same convention as
    # _STRUCTURED_CACHE_VERSION and the SCA/reach/binary-oracle caches.
    _CACHE_VERSION = 3  # Earlier text entries could contain truncated output.

    @staticmethod
    def _cache_request_identity(model_config: ModelConfig | None):
        if model_config is None:
            return None
        # Only the enclosing digest reaches the cache filename. Credentials
        # and socket locators must never appear in cache entries or logs.
        credential = model_config.api_key
        socket = os.environ.get("RAPTOR_LLM_SOCKET")
        return {
            "provider": model_config.provider,
            "endpoint": model_config.api_base,
            "credential": sha256_string(credential) if credential else None,
            "dispatcher": sha256_string(socket) if socket else None,
            "surface": getattr(model_config, "openai_api", "chat_completions"),
            "reasoning_effort": getattr(model_config, "reasoning_effort", None),
            "max_tokens": model_config.max_tokens,
            "temperature": model_config.temperature,
        }

    def _get_cache_key(
        self, prompt: str, system_prompt: str | None, model: str,
        kwargs: dict[str, Any] | None = None,
        *, model_config: ModelConfig | None = None,
        fallback_exclusions: set[str] | None = None,
    ) -> str:
        """Generate cache key for prompt.

        Components are JSON-list-encoded (every string quoted and
        escaped) instead of ``:``-joined: with a bare join,
        (system='A', prompt='B:C') and (system='A:B', prompt='C')
        produced the same digest, so the second caller replayed the
        first caller's cached response. Changing the key formula
        orphans existing cache entries — cost-only impact (one fresh
        generation per unique call), bounded by the 24h TTL that
        already expires them.
        """
        from core.json import dumps_canonical
        content = dumps_canonical(
            [f"v{self._CACHE_VERSION}", model, system_prompt or "",
             prompt, self._kwargs_for_cache_key(kwargs),
             self._cache_request_identity(model_config),
             *([] if self._responses_route_cache_namespace is None else
               [["responses-routes-v1", self._responses_route_cache_namespace]]),
             *([] if not fallback_exclusions else
               [["fallback-exclusions-v1", sorted(fallback_exclusions)]])],
        )
        return sha256_string(content)

    def _is_entry_stale(self, data: dict[str, Any]) -> bool:
        """Return True if a cache entry's ``timestamp`` is older than
        ``cache_ttl_seconds``. Entries without a timestamp are treated
        as fresh here — but only entries that passed the provenance
        gate (``cache_integrity.verify_entry``) reach this check, and
        this install's writer always stamps a timestamp, so the
        lenient branch is a belt-and-braces default, not a trust
        decision."""
        ttl = self.config.cache_ttl_seconds
        if not ttl:
            return False
        ts = data.get("timestamp")
        if not isinstance(ts, (int, float)):
            return False
        return (time.time() - ts) > ttl

    def _reject_cache_entry(self, cache_file, data, cache_key: str) -> None:
        """Handle a cache entry that failed the provenance gate.

        Two distinct classes, split for attribution:

        * unstamped (no token) — pre-MAC legacy or a naive plant;
          benign shape, DEBUG, plain miss (the refill overwrites it).
        * token present but INVALID — only produced by editing a
          stamped entry (or replaying another slot's): a genuine
          tamper signal. WARNING + ``cache_tamper_events`` counter
          (surfaced in get_stats), and the entry is QUARANTINED aside
          (``<name>.json.unverified``, scorecard precedent) so the
          honest refill does not destroy the evidence.

        An entry that could not be checked at all, because the launch guard
        refuses the key, is a plain miss and stays where it is.
        """
        from core.llm import cache_integrity
        if cache_integrity.extract_token(data) is None:
            logger.debug(
                "Cache entry unstamped — miss: %s", cache_key)
            return
        if cache_integrity.key_refused():
            logger.debug(
                "Cache entry could not be checked: its key is refused after "
                "a sandboxed launch — miss, entry kept: %s", cache_key)
            return
        with self._stats_lock:
            self.cache_tamper_events += 1
        import os
        quarantine = cache_file.with_name(cache_file.name + ".unverified")
        try:
            # Evidence budget: keep at most a handful of quarantined
            # entries — a corruption CAMPAIGN must not turn the
            # evidence trail into a disk-filler (the counter carries
            # the magnitude; the samples carry the forensics).
            existing = list(cache_file.parent.glob("*.unverified"))
            if len(existing) >= 8:
                os.unlink(cache_file)
                where = "evidence budget reached; entry removed"
            else:
                os.replace(cache_file, quarantine)
                where = str(quarantine)
        except OSError:
            where = "quarantine failed; entry left in place"
        logger.warning(
            "Cache entry failed provenance verification (stamped but "
            "invalid — tampered or foreign): %s. Entry quarantined "
            "(%s); response will be re-fetched.", cache_key, where,
        )

    @overload
    def _get_cached_response(self, cache_key: str, *, with_metadata: Literal[False] = False) -> str | None: ...

    @overload
    def _get_cached_response(self, cache_key: str, *, with_metadata: Literal[True]) -> LLMResponse | None: ...

    def _get_cached_response(self, cache_key: str, *, with_metadata: bool = False) -> str | LLMResponse | None:
        """Retrieve cached response if available."""
        if not self.config.enable_caching:
            return None

        from core.json import load_json
        cache_file = self.config.cache_dir / f"{cache_key}.json"
        # Non-strict: corrupt cache is silently skipped (regenerated on next call)
        data = load_json(cache_file)
        if data is None:
            return None
        # Provenance gate: cache entries replay into review verdicts,
        # and the cache dir is same-user-writable plain JSON — an
        # unstamped or tampered entry is a MISS (re-fetched, honest
        # result overwrites), never replayed. See core.llm.cache_integrity.
        from core.llm import cache_integrity
        if not cache_integrity.verify_entry(cache_file.stem, data):
            self._reject_cache_entry(cache_file, data, cache_key)
            return None
        if self._is_entry_stale(data):
            logger.debug("Cache stale (TTL): %s", cache_key)
            return None
        logger.debug("Cache hit: %s", cache_key)
        content = data.get("content")
        if not isinstance(content, str):
            return None
        if not with_metadata:
            return content
        model, provider, resolved = data.get("model"), data.get("provider"), data.get("resolved_model")
        return LLMResponse(
            content=content,
            model=model if isinstance(model, str) and model else "",
            provider=provider.strip().lower() if isinstance(provider, str) else "",
            resolved_model=resolved if isinstance(resolved, str) and resolved else None,
            tokens_used=0, cost=0.0, finish_reason="cached",
        )

    def _save_to_cache(self, cache_key: str, response: LLMResponse) -> None:
        """Save response to cache.

        Mode 0o600 — LLM responses can contain proprietary code, scan
        findings, vulnerability details, and other content the user
        wouldn't want world-readable. The default umask on most systems
        produces 0o644 (world-readable) which is wrong for this content.
        Same posture as `LLMConfig.to_file` and the migration helper.
        """
        if not self.config.enable_caching:
            return
        if response.finish_reason in {"length", "max_tokens", "content_filter"}:
            return

        from core.json import save_json
        from core.llm import cache_integrity
        cache_file = self.config.cache_dir / f"{cache_key}.json"
        try:
            save_json(cache_file, cache_integrity.stamp(cache_file.stem, {
                    "content": response.content,
                    "model": response.model,
                    "provider": response.provider,
                    "resolved_model": response.resolved_model,
                    "tokens_used": response.tokens_used,
                    "timestamp": time.time(),
                }), mode=0o600)
            # Reset failure counter on a successful write — recovery
            # from a transient EBUSY shouldn't carry the strike count
            # forward. _stats_lock protects against torn writes under
            # concurrent dispatch from ThreadPoolExecutor.
            with self._stats_lock:
                self._cache_write_failures = 0
        except Exception as e:  # noqa: BLE001
            # _stats_lock — `+= 1` decomposes to load/incr/store; under
            # ThreadPoolExecutor dispatch the counter can lose increments
            # without a lock, and the `enable_caching = False` flip would
            # be a torn write across threads.
            with self._stats_lock:
                self._cache_write_failures += 1
                failures = self._cache_write_failures
                if failures >= _CACHE_WRITE_FAILURE_THRESHOLD:
                    # Persistent problem (disk full, read-only FS,
                    # permission flip mid-run). Stop spamming the log
                    # and stop attempting subsequent writes.
                    self.config.enable_caching = False
            if failures >= _CACHE_WRITE_FAILURE_THRESHOLD:
                logger.warning(
                    "Cache write error #%s: %s. Caching disabled for the remainder of this run.", failures, e
                )
            else:
                logger.warning(
                    "Cache write error #%s: %s", failures, e
                )
            return
        self._maybe_evict_cache()

    def _maybe_evict_cache(self) -> None:
        """If ``cache_max_entries`` is configured, drop the oldest
        entries (by mtime) until at or under the cap. Called from the
        savers after a successful write. Walks both unstructured and
        ``structured-`` files in the same cache dir so the cap applies
        across the namespace as a whole — operators reason about a
        single budget, not two."""
        cap = self.config.cache_max_entries
        if cap is None or type(cap) is int and cap == 0:
            return
        if not isinstance(cap, int) or isinstance(cap, bool) or cap < 0:
            cap = DEFAULT_CACHE_MAX_ENTRIES
        from core.atomic_fs.cache_eviction import evict_oldest_files
        evict_oldest_files(self.config.cache_dir.glob("*.json"), cap)

    # Bump when schema-to-Pydantic conversion changes behaviour so
    # cached results validated under old rules are not replayed.
    _STRUCTURED_CACHE_VERSION = 4  # v4: effective request settings

    def _get_structured_cache_key(
        self, prompt: str, system_prompt: str | None,
        model: str, schema: dict[str, Any],
        kwargs: dict[str, Any] | None = None,
        *, model_config: ModelConfig | None = None,
        fallback_exclusions: set[str] | None = None,
    ) -> str:
        """Cache key for generate_structured. Includes schema so two callers
        who share a prompt but ask for different shapes don't collide,
        and includes generation kwargs so callers passing different
        temperatures (etc.) don't collide either — even though provider
        impls don't currently honour those kwargs, future plumbing is
        cache-correct from day one.

        Components are JSON-list-encoded, not ``:``-joined — see
        ``_get_cache_key`` for the delimiter-injection collision this
        closes and the (cost-only, TTL-bounded) cache invalidation the
        formula change implies."""
        # sort_keys → stable digest regardless of dict insertion order.
        # default=str → swallow non-serialisable schema embellishments.
        try:
            schema_json = json.dumps(schema, sort_keys=True, default=str)
        except (TypeError, ValueError):
            # Schemas should always serialise; if a caller passes something
            # weird, fall back to repr — still deterministic for that caller.
            schema_json = repr(schema)
        from core.json import dumps_canonical
        content = dumps_canonical(
            [f"v{self._STRUCTURED_CACHE_VERSION}", model,
             system_prompt or "", prompt, schema_json,
             self._kwargs_for_cache_key(kwargs),
             self._cache_request_identity(model_config),
             *([] if self._responses_route_cache_namespace is None else
               [["responses-routes-v1", self._responses_route_cache_namespace]]),
             *([] if not fallback_exclusions else
               [["fallback-exclusions-v1", sorted(fallback_exclusions)]])],
        )
        return sha256_string(content)

    def _get_cached_structured_response(
        self, cache_key: str,
    ) -> tuple[dict[str, Any], str, str | None, str | None] | None:
        """Retrieve cached result, raw text and serving model/provider.

        Serving identity describes the writer, including a fallback.
        Missing or malformed legacy identity fields return None.
        """
        if not self.config.enable_caching:
            return None

        from core.json import load_json
        cache_file = self.config.cache_dir / f"structured-{cache_key}.json"
        data = load_json(cache_file)
        if data is None:
            return None
        # Provenance gate — see _get_cached_response for the rationale.
        from core.llm import cache_integrity
        if not cache_integrity.verify_entry(cache_file.stem, data):
            self._reject_cache_entry(cache_file, data, cache_key)
            return None
        # Both fields are required for a usable replay; treat partial
        # entries (e.g. truncated by an interrupted writer) as a miss.
        if "result" not in data or "raw" not in data:
            return None
        if self._is_entry_stale(data):
            logger.debug("Structured cache stale (TTL): %s", cache_key)
            return None
        logger.debug("Structured cache hit: %s", cache_key)
        # "model" is the SERVING model recorded at write time (MAC-
        # covered like the rest of the entry). Tolerate its absence —
        # legacy entries predate the field.
        model = data.get("model")
        provider = data.get("provider")
        return data["result"], data["raw"], (
            model if isinstance(model, str) and model else None
        ), (provider if isinstance(provider, str) and provider else None)

    def _save_structured_to_cache(
        self, cache_key: str, response: "StructuredResponse",
    ) -> None:
        """Persist a successful structured response for later replay."""
        if not self.config.enable_caching:
            return

        from core.json import save_json
        from core.llm import cache_integrity
        cache_file = self.config.cache_dir / f"structured-{cache_key}.json"
        try:
            # mode=0o600 — structured LLM responses can contain proprietary
            # code, scan findings, and vulnerability details. Symmetric with
            # the unstructured _save_to_cache path at line 539.
            save_json(cache_file, cache_integrity.stamp(cache_file.stem, {
                "result": response.result,
                "raw": response.raw,
                "model": response.model,
                "provider": response.provider,
                "tokens_used": response.tokens_used,
                "timestamp": time.time(),
            }), mode=0o600)
        except Exception as e:  # noqa: BLE001
            # _stats_lock — see _save_to_cache above for the rationale.
            with self._stats_lock:
                self._cache_write_failures += 1
                failures = self._cache_write_failures
                if failures >= _CACHE_WRITE_FAILURE_THRESHOLD:
                    self.config.enable_caching = False
            if failures >= _CACHE_WRITE_FAILURE_THRESHOLD:
                logger.warning(
                    "Structured cache write error #%s: %s. Caching disabled for the remainder of this run.", failures, e
                )
            else:
                logger.warning(
                    "Structured cache write error #%s: %s", failures, e
                )
            return
        self._maybe_evict_cache()

    def _log_budget_exceeded_locked(self, estimated_cost: float) -> None:
        """Log a budget refusal — INFO the first time, DEBUG after.

        Callers hold ``_stats_lock``. Every post-exhaustion dispatch
        attempt hits the budget check, so an unconditional log printed
        the identical line once per doomed call. INFO, not ERROR: the
        refusal is the cost cap working as designed (the run continues
        to a successful exit and the loop driver prints the operator-
        facing stop summary) — an ERROR here made every clean budget
        stop read like a failure.
        """
        # getattr: tests build clients via ``__new__`` without the
        # constructor-initialised flag.
        budget_log = (
            logger.debug
            if getattr(self, "_budget_exceeded_logged", False)
            else logger.info
        )
        self._budget_exceeded_logged = True
        reserve = getattr(self, "_budget_reserve", 0.0) or 0.0
        if reserve:
            budget_log(
                "Budget exceeded: $%.2f + $%.2f > $%.2f "
                "($%.2f cap - $%.2f held in reserve)",
                self.total_cost, estimated_cost,
                self._effective_cap_locked(),
                self.config.max_cost_per_scan, reserve,
            )
        else:
            budget_log(
                "Budget exceeded: $%.2f + $%.2f > $%.2f",
                self.total_cost, estimated_cost,
                self.config.max_cost_per_scan,
            )

    def _effective_cap_locked(self) -> float:
        """The cap ordinary dispatch may spend up to: the configured
        per-scan cap minus any held reserve. Callers hold _stats_lock.
        getattr: tests build clients via ``__new__`` without the
        constructor-initialised reserve."""
        return (
            self.config.max_cost_per_scan
            - (getattr(self, "_budget_reserve", 0.0) or 0.0)
        )

    @property
    def reported_spend_usd(self) -> float:
        """Client-recorded usage excluding active admission pre-debits.

        Legacy provider estimates retain their existing precision; neither
        active nor unknown reservation holds become reported usage here.
        """
        with self._stats_lock:
            value = self.total_cost - getattr(self, "_inflight_budget_reserve", 0.0)
            return max(0.0, value) if math.isfinite(value) else value

    @property
    def provider_spend_usd(self) -> float:
        """Spend recorded on THIS client's own provider instances.

        Each provider's ``track_usage`` books every completed SDK call
        — including calls whose result was later discarded (JSON parse
        failures, schema violations, instructor retries). The client
        ledger (``total_cost``) books only attributable outcomes, so
        the provider ledger is the honest floor for "money actually
        gone". Budget enforcement gates on the max of the two (see
        ``_effective_spent_locked``)."""
        with self._stats_lock:
            providers = list(getattr(self, "providers", {}).values())
        total = 0.0
        for p in providers:
            try:
                total += float(getattr(p, "total_cost", 0.0) or 0.0)
            except (TypeError, ValueError):
                continue
        return total

    def _effective_spent_locked(self) -> float:
        """The spend figure budget checks gate on. Callers hold
        _stats_lock (RLock — the provider-ledger read re-enters it).

        ``total_cost`` carries attributable outcomes plus in-flight
        reservations; the provider ledger carries every completed SDK
        call including failed-attempt spend the client deliberately
        does not book per-call (per-call attribution from shared
        counters is impossible under parallel workers). The max of
        the two never double-counts and misses neither surface.

        Fails CLOSED on a non-finite ledger: every write is sanitised
        (``sanitize_cost``), but if a NaN/inf slips in anyway, spend
        the cap cannot reason about must refuse further dispatch —
        NaN comparisons are all False, which silently DISABLED
        ``max_cost_per_scan``. Both ledgers are checked individually
        because ``max()`` does not propagate NaN."""
        total = self.total_cost
        provider = self.provider_spend_usd
        if not (math.isfinite(total) and math.isfinite(provider)):
            if not getattr(self, "_nonfinite_spend_warned", False):
                self._nonfinite_spend_warned = True
                logger.warning(
                    "Budget ledger non-finite (total_cost=%r, "
                    "provider_spend=%r) — failing closed: refusing "
                    "further paid dispatch", total, provider,
                )
            return float("inf")
        pending = sum(
            row["reservation_usd"]
            for row in getattr(self, "_pending_usage_reservations", {}).values()
        )
        if getattr(self, "_prepared_admission_enabled", False):
            active = sum(row["usd"] for row in self._prepared_resource_reservations.values()
                         if row["tracking"])
            return max(total + active + pending, provider)
        return max(total, provider) + pending

    def _prepared_settled_spend_locked(self) -> float:
        """Reported spend plus unknown usage holds, excluding active quotes."""
        pending = sum(
            row["reservation_usd"]
            for row in getattr(self, "_pending_usage_reservations", {}).values()
        )
        settled = self.reported_spend_usd
        provider = self.provider_spend_usd
        if not all(math.isfinite(value) for value in (settled, provider, pending)):
            return float("inf")
        return max(settled + pending, provider)

    def hold_budget_reserve(self, amount: float) -> float:
        """Hold back ``amount`` of the per-scan cap from ordinary
        dispatch.

        Every budget check then gates against ``cap - reserve``, so a
        late phase that calls :meth:`release_budget_reserve` first is
        guaranteed that much headroom regardless of how hungry the
        earlier phases were. Replaces any previously-held reserve
        (idempotent under repeat holds). Returns the amount actually
        held (clamped to [0, cap])."""
        with self._stats_lock:
            cap = self.config.max_cost_per_scan
            held = max(0.0, min(float(amount), cap or 0.0))
            self._budget_reserve = held
            return held

    def release_budget_reserve(self) -> float:
        """Release any held reserve back to ordinary dispatch.
        Idempotent. Returns the amount released."""
        with self._stats_lock:
            held = getattr(self, "_budget_reserve", 0.0) or 0.0
            self._budget_reserve = 0.0
            # A released reserve re-opens headroom: allow the next
            # refusal to log loudly again instead of hiding at DEBUG.
            if held:
                self._budget_exceeded_logged = False
            return held

    def _ensure_cost_ceiling(self) -> None:
        """First-dispatch cost-ceiling resolution for uncapped runs.

        "Uncapped" means cost tracking is ON but ``max_cost_per_scan``
        is non-finite — consumers express "no cap" as ``float('inf')``
        (the audit pipeline without ``--max-cost``, /agentic's audit
        post-pass when no ``--max-cost-usd`` was given).
        ``enable_cost_tracking=False`` is a deliberate programmatic
        opt-out of ALL spend accounting (fakes, wired test clients)
        and is left untouched.

        Resolution:

        1. tuning.json's ``default_max_cost_usd``, when set, applies
           exactly as if the operator had passed it on the CLI — and
           only because nothing else set a cap, so a CLI/programmatic
           cap always wins (it is finite, so this path never runs).
        2. No knob → the run STAYS uncapped (imposing a hard default
           here would change documented behaviour for unattended
           runs); instead one prominent process-wide banner names the
           flags and the knob so the exposure is a choice, not an
           accident.

        Runs once per client at first dispatch rather than at
        construction: several entry points construct the client first
        and assign the operator's cap right after.
        """
        if getattr(self, "_cost_ceiling_checked", False):
            return
        with self._stats_lock:
            if getattr(self, "_cost_ceiling_checked", False):
                return
            self._cost_ceiling_checked = True
            if not self.config.enable_cost_tracking:
                return
            cap = self.config.max_cost_per_scan
            try:
                if math.isfinite(float(cap)):
                    return  # a real cap is configured — nothing to do
            except (TypeError, ValueError):
                pass  # a junk cap is as uncapped as inf
            try:
                from core.llm.concurrency import read_default_max_cost_usd
                default_cap = read_default_max_cost_usd()
            except Exception:  # noqa: BLE001 — tuning.json is optional
                logger.debug(
                    "default_max_cost_usd probe failed", exc_info=True,
                )
                default_cap = None
            if default_cap is not None:
                self.config.max_cost_per_scan = default_cap
                if not _default_ceiling_log_shown():
                    logger.info(
                        "No per-run LLM cost cap configured — applying "
                        "tuning.json default_max_cost_usd=$%.2f (a CLI "
                        "cap — --max-cost-usd / --max-cost — always "
                        "overrides this default)", default_cap,
                    )
                return
            if not _uncapped_banner_shown():
                logger.warning(
                    "LLM spend is UNCAPPED for this run — no cost "
                    "ceiling is configured anywhere. Set --max-cost-usd "
                    "(raptor.py pipelines) / --max-cost (/audit) for a "
                    "per-run cap, or set \"default_max_cost_usd\" in "
                    "tuning.json for a standing default ceiling.",
                )

    def _check_budget(self, estimated_cost: float = 0.1) -> bool:
        """Read-only budget check (thread-safe). Returns whether ``estimated_cost``
        would fit under the cap RIGHT NOW. A zero-cost check in prepared
        mode asks only whether settled spend has exhausted the run; the
        prepared admission path waits for active quotes to settle. Does
        not reserve — concurrent callers may all pass this check and then
        collectively overshoot the cap as their actual costs land. Use
        ``_acquire_budget`` for the atomic check-and-reserve required by
        parallel dispatch."""
        if getattr(self, "_attempt_recovery_gap", None):
            raise LLMBudgetExceededError("attempt accounting recovery incomplete: "
                                        + str(self._attempt_recovery_gap))
        if not self.config.enable_cost_tracking:
            return True

        with self._stats_lock:
            spent = (
                self._prepared_settled_spend_locked()
                if (getattr(self, "_prepared_admission_enabled", False)
                    and estimated_cost == 0.0)
                else self._effective_spent_locked()
            )
            if (
                spent + estimated_cost
                > self._effective_cap_locked()
            ):
                self._log_budget_exceeded_locked(estimated_cost)
                return False

        return True

    def is_budget_exhausted(self, estimated_cost: float | None = None) -> bool:
        """True when the next call (at ``estimated_cost``) would breach
        the cost cap. Read-only and quiet — unlike :meth:`_check_budget`
        it never logs, so loop drivers can poll it cheaply before doing
        expensive per-item prep work. With no estimate, use the historical
        .10 run-level probe and exclude temporary prepared quotes. Explicit
        positive estimates are headroom checks and include active quotes;
        an explicit zero remains a settled-spend probe. Always False when
        cost tracking is disabled."""
        run_level = estimated_cost is None or estimated_cost == 0.0
        if getattr(self, "_attempt_recovery_gap", None):
            return True
        if not self.config.enable_cost_tracking:
            return False
        if estimated_cost is None:
            # A cap below the probe must not stop a run that costs nothing.
            # Each request still needs its own quote to fit.
            estimated_cost = 0.0 if self._only_free_models() else 0.1
        with self._stats_lock:
            spent = (
                self._prepared_settled_spend_locked()
                if (getattr(self, "_prepared_admission_enabled", False)
                    and run_level)
                else self._effective_spent_locked()
            )
            return (
                spent + estimated_cost
                > self._effective_cap_locked()
            )

    def _only_free_models(self) -> bool:
        from .prepared_budget import bills_nothing
        # getattr: tests build clients with a plain namespace as config.
        listed = getattr(self.config, "_configured_models", None)
        models = listed() if listed is not None else []
        return bool(models) and all(bills_nothing(model) for model in models)

    def _estimate_call_cost(self, call_class: str) -> float:
        """Reservation size for one call of ``call_class``.

        Priority: this client's own completed-call mean for the class,
        then the run telemetry sink's cross-client mean, then the
        conservative ``_DEFAULT_CALL_COST_ESTIMATE``. The result is
        floored at ``_BUDGET_RESERVATION`` (degenerate near-zero
        estimates would reopen the concurrency window) and capped at
        ``_RESERVATION_CAP_FRACTION`` of the cap (a conservative
        default must not refuse every call on a small-cap run).

        Reserving the estimate before dispatch is what bounds budget
        overshoot to ONE call's estimate error instead of
        workers × call cost: each in-flight call's expected spend is
        visible to every other dispatcher via the pre-debit.
        """
        if not self.config.enable_cost_tracking:
            return 0.0
        estimate = 0.0
        with self._stats_lock:
            # getattr: tests build clients via ``__new__`` without the
            # constructor-initialised history dict.
            hist_map = getattr(self, "_call_cost_history", None)
            hist = hist_map.get(call_class) if hist_map else None
            if hist and hist[0] > 0:
                estimate = hist[1] / hist[0]
        if estimate <= 0.0:
            # No local history — the run-wide telemetry sink may have
            # observed this class through another client instance.
            try:
                from core.llm.telemetry import current_sink
                sink = current_sink()
                if sink is not None:
                    mean = sink.mean_call_cost(call_class)
                    if mean is not None and mean > 0.0:
                        estimate = mean
            except Exception:  # telemetry is advisory
                logger.debug(
                    "telemetry cost-estimate probe failed", exc_info=True,
                )
        from_history = estimate > 0.0
        if not from_history:
            estimate = _DEFAULT_CALL_COST_ESTIMATE
        cap = self.config.max_cost_per_scan
        if cap and cap > 0:
            fraction = (
                _RESERVATION_CAP_MAX_FRACTION if from_history
                else _RESERVATION_CAP_FRACTION
            )
            estimate = min(estimate, cap * fraction)
        return max(_BUDGET_RESERVATION, estimate)

    def _attempt_cost_reservation(self, call_class: str, provider: Any,
                                  kwargs: dict[str, Any]) -> float:
        """Keep the requested output allowance above a typical-call estimate.

        The provider's normal billing calculation also handles configured
        fallback rates. This floor is never clipped to a budget fraction:
        a permitted response can consume its entire output allowance.
        Input costs and unpriced/unspecified ceilings still require a
        prepared-request bound; this is not a whole-request cost ceiling.
        """
        reservation = self._estimate_call_cost(call_class)
        if not self.config.enable_cost_tracking or not isinstance(provider, LLMProvider):
            return reservation
        ceiling = kwargs.get("max_tokens", provider.config.max_tokens)
        if type(ceiling) is not int or ceiling <= 0:
            return reservation
        output_cost = provider._calculate_cost_split(0, ceiling)
        if not math.isfinite(output_cost) or output_cost < 0:
            raise LLMBudgetExceededError("permitted model output cost is unavailable")
        return max(reservation, output_cost)

    def _note_call_cost(self, call_class: str, cost: float) -> None:
        """Record one completed call's actual cost for ``call_class``
        so subsequent reservations track observed reality."""
        with self._stats_lock:
            hist_map = getattr(self, "_call_cost_history", None)
            if hist_map is None:
                # Clients built via ``__new__`` (test helpers) skip the
                # constructor — lazily create the history dict.
                hist_map = self._call_cost_history = {}
            n, total = hist_map.get(call_class, (0, 0.0))
            hist_map[call_class] = (
                n + 1, total + max(0.0, float(cost or 0.0)),
            )

    def _acquire_budget(self, reservation: float) -> bool:
        """Atomically check + pre-debit ``reservation`` against the budget.
        Returns True if the reservation was held, False if it would breach.

        Pre-debiting under the same lock prevents the check-then-act race
        that lets N concurrent callers each see (total_cost + estimate) < cap
        and then collectively spend N × actual. After this returns True,
        callers MUST eventually reconcile to the actual cost (by adding
        ``actual − reservation``) or release the reservation
        (``_release_budget(reservation)``) so the held amount doesn't
        strand on the running total.
        """
        if getattr(self, "_attempt_recovery_gap", None):
            return False
        if not self.config.enable_cost_tracking:
            return True

        with self._stats_lock:
            if (
                self._effective_spent_locked() + reservation
                > self._effective_cap_locked()
            ):
                self._log_budget_exceeded_locked(reservation)
                return False
            self.total_cost += reservation
            self._inflight_budget_reserve = getattr(self, "_inflight_budget_reserve", 0.0) + reservation
            return True

    def _release_budget(self, reservation: float) -> None:
        """Atomically undo a previously-held reservation. Call on the failure
        path so the held amount doesn't strand on the running total.
        Idempotent only in the sense that callers must not call it twice
        for the same acquire — that would under-count actual spend."""
        if not self.config.enable_cost_tracking:
            return
        with self._stats_lock:
            self.total_cost -= reservation
            self._inflight_budget_reserve = max(
                0.0, getattr(self, "_inflight_budget_reserve", 0.0) - reservation)

    @property
    def pending_usage_reservations(self) -> list[dict[str, Any]]:
        """Unknown completed attempts, separate from reported billed spend."""
        with self._stats_lock:
            return [deepcopy(row) for row in
                    getattr(self, "_pending_usage_reservations", {}).values()]

    def bind_attempt_reservations(self, store, *, prior_known_usd: float = 0.0) -> None:
        """Recover a pipeline-owned store without converting holds to spend."""
        with self._stats_lock:
            if getattr(self, "_attempt_reservation_store", None) is not None:
                raise ValueError("attempt reservation store already bound")
            self._attempt_reservation_store = store
            self._attempt_recovery_gap = store.gap
            if self._attempt_recovery_gap:
                return
            pending, reported = store.pending(), store.reported()
            self._pending_usage_reservations = {r["attempt_id"]: r for r in pending}
            # The resume CLI already deducted its known-spend floor. Only
            # recover a newer authenticated amount missing from that floor.
            self.total_cost += max(0.0, store.known_spend_usd - prior_known_usd)
            self._governed_calls += len(pending) + len(reported)
            self._governed_tokens += sum(r["tokens_total"] for r in reported)
            self._settled_pending_usage = {
                r["attempt_id"]: ((r["cost_usd"], r["tokens_in"], r["tokens_out"], r["tokens_total"]), r)
                for r in reported
            }

    def enable_prepared_admission(self) -> None:
        """Require a supported prepared envelope for this audit client."""
        with self._stats_lock:
            if getattr(self, "_admission_started", False):
                raise ValueError("prepared admission must be enabled before dispatch")
            if not hasattr(self, "_prepared_resource_reservations"):
                self._prepared_resource_reservations = {}
            self._prepared_admission_enabled = True
            if any(row.get("reservation_kind") != "prepared"
                   for row in getattr(self, "_pending_usage_reservations", {}).values()):
                self._attempt_recovery_gap = "prior_attempt_has_no_prepared_bound"

    def _reserved_tokens_locked(self) -> int:
        return sum(row["tokens"] for row in getattr(self, "_prepared_resource_reservations", {}).values()) + sum(
            row.get("reservation_tokens", 0)
            for row in getattr(self, "_pending_usage_reservations", {}).values())

    def _prepared_settled_tokens_locked(self) -> int:
        """Consumed tokens plus unknown usage holds, excluding active quotes."""
        return getattr(self, "_governed_tokens", 0) + sum(
            row.get("reservation_tokens", 0)
            for row in getattr(self, "_pending_usage_reservations", {}).values())

    def _persist_attempt_admission(self, reservation: float, *, rollback_budget: bool = True,
                                   **identity) -> None:
        store = getattr(self, "_attempt_reservation_store", None)
        if store is None:
            return
        try:
            if not store.admit({**identity, "reservation_usd": reservation,
                                "billing_state": "unknown"}):
                raise ValueError("attempt admission already exists")
        except Exception as error:
            if rollback_budget:
                self._release_budget(reservation)
            self._attempt_recovery_gap = "attempt_admission_not_committed"
            raise LLMBudgetExceededError("attempt accounting admission unavailable") from error

    def _persist_attempt_usage(self, attempt_id: str, *, cost_usd: float | None,
                               tokens_in: int = 0, tokens_out: int = 0,
                               tokens_total: int | None = None, outcome_event: str | None = None) -> None:
        store = getattr(self, "_attempt_reservation_store", None)
        if store is None:
            return
        try:
            with self._stats_lock:
                store.finish(attempt_id, cost_usd=cost_usd,
                             tokens_in=tokens_in, tokens_out=tokens_out, tokens_total=tokens_total,
                             outcome_event=outcome_event)
                if store.gap:
                    self._attempt_recovery_gap = store.gap
                if cost_usd is None and attempt_id not in self._settled_pending_usage:
                    row = next((r for r in store.pending() if r["attempt_id"] == attempt_id), None)
                    pending = getattr(self, "_pending_usage_reservations", None)
                    if pending is None:
                        pending = self._pending_usage_reservations = {}
                    if row is not None:
                        pending[attempt_id] = row
        except BaseException as error:
            # A completed producer keeps its outcome and booked usage, but
            # another dispatch cannot spend through incomplete durable state.
            self._attempt_recovery_gap = "attempt_usage_not_committed"
            if not isinstance(error, Exception):
                raise
            logger.warning("attempt accounting usage could not be committed", exc_info=True)

    def _fail_budget_attempt(
        self, reservation: float, error: Exception, *, call_id: str,
        attempt_id: str, call_class: str, provider: str, model: str,
        work_id: str, beneficiaries: tuple[str, ...],
    ) -> bool:
        """Release unused budget or retain response-started unknown usage.

        Transfer under the admission lock so another dispatcher never sees
        the reservation disappear between failure and pending accounting.
        Provider-wide counters cannot identify this attempt's usage.
        """
        try:
            from core.llm.dispatcher.client import take_upstream_response_started
            started = take_upstream_response_started()
        except Exception:  # the optional signal must not replace the failure
            started = False
        billed = _reported_failure_cost(error) is not None
        unknown = not billed and (getattr(self, "_attempt_reservation_store", None) is not None
                                 or started and _is_transport_failure(error))
        with self._stats_lock:
            if self.config.enable_cost_tracking:
                self.total_cost -= reservation
                self._inflight_budget_reserve = max(
                    0.0, getattr(self, "_inflight_budget_reserve", 0.0) - reservation)
            if unknown:
                pending = getattr(self, "_pending_usage_reservations", None)
                if pending is None:
                    pending = self._pending_usage_reservations = {}
                pending[attempt_id] = {
                    "call_id": call_id, "attempt_id": attempt_id,
                    "work_id": work_id, "beneficiaries": beneficiaries,
                    "call_class": call_class, "provider": provider,
                    "model": model, "billing_state": "unknown",
                    "reservation_usd": reservation if self.config.enable_cost_tracking else 0.0,
                }
        try:
            _, paid_in, paid_out = _billed_failure_usage(error)
            self._persist_attempt_usage(attempt_id, cost_usd=_reported_failure_cost(error),
                                        tokens_in=paid_in, tokens_out=paid_out)
        except BaseException:
            # Secondary recorder cancellation cannot replace a producer error.
            self._attempt_recovery_gap = "attempt_failure_not_committed"
        return started

    def _commit_identified_usage(self, row: dict[str, Any], receipt: tuple,
                                 hold: dict[str, Any] | None = None) -> bool:
        """Apply one receipt, restoring the complete in-memory view on cancellation."""
        with self._stats_lock:
            attempt_id = row["attempt_id"]
            old_settled = self._settled_pending_usage
            previous = old_settled.get(attempt_id)
            if previous is not None:
                if previous[0] != receipt:
                    raise ValueError("conflicting reported attempt usage")
                return False
            old_pending = self._pending_usage_reservations
            old_active = self._prepared_resource_reservations
            old_cost, old_tokens = self.total_cost, self._governed_tokens
            next_pending = dict(old_pending)
            next_pending.pop(attempt_id, None)
            next_settled = {**old_settled, attempt_id: (receipt, row)}
            next_active = dict(old_active)
            next_cost = old_cost + receipt[0]
            old_active_flag = hold.get("active") if hold is not None else None
            old_settled_flag = hold.get("settled") if hold is not None else None
            try:
                self._prepared_resource_reservations = next_active
                self.total_cost = next_cost
                self._record_governed_tokens(receipt[3])
                if hold is not None:
                    self._release_prepared_active(hold)
                else:
                    next_active.pop(attempt_id, None)
                    capacity = getattr(self, "_prepared_budget_capacity", None)
                    if capacity is not None:
                        capacity.notify_all()
                self._pending_usage_reservations = next_pending
                self._settled_pending_usage = next_settled
                if hold is not None:
                    hold["settled"] = True
            except BaseException:
                self.total_cost, self._governed_tokens = old_cost, old_tokens
                self._pending_usage_reservations = old_pending
                self._settled_pending_usage = old_settled
                self._prepared_resource_reservations = old_active
                if hold is not None:
                    hold["active"], hold["settled"] = old_active_flag, old_settled_flag
                raise
            return True

    def reconcile_pending_usage(self, attempt_id: str, *, cost_usd: float,
                                tokens_in: int = 0, tokens_out: int = 0,
                                tokens_total: int | None = None) -> bool:
        """Apply one trusted late usage receipt without recharging replay."""
        cost = float(cost_usd)
        if isinstance(cost_usd, bool) or not math.isfinite(cost) or cost < 0:
            raise ValueError("invalid reported attempt cost")
        if any(type(value) is not int or value < 0 for value in (tokens_in, tokens_out)):
            raise ValueError("invalid reported attempt tokens")
        total = tokens_in + tokens_out if tokens_total is None else tokens_total
        if type(total) is not int or total < tokens_in + tokens_out:
            raise ValueError("invalid reported attempt token total")
        receipt = (cost, tokens_in, tokens_out, total)
        with self._stats_lock:
            settled = getattr(self, "_settled_pending_usage", None)
            if settled is None:
                settled = self._settled_pending_usage = {}
            if attempt_id in settled:
                previous_receipt, row = settled[attempt_id]
                if row.get("reservation_kind") == "prepared" and tokens_total is None:
                    raise ValueError("prepared usage requires an explicit token total")
                if row.get("reservation_kind") != "prepared" and tokens_total is None and previous_receipt[:3] == receipt[:3]:
                    total = previous_receipt[3] if len(previous_receipt) > 3 else row.get("tokens_total", total)
                    receipt = (cost, tokens_in, tokens_out, total)
                    previous_receipt = (*previous_receipt[:3], total)
                if previous_receipt != receipt:
                    raise ValueError("conflicting reported attempt usage")
                applied = False
            else:
                pending = getattr(self, "_pending_usage_reservations", {})
                row = dict(pending[attempt_id])
                if row.get("reservation_kind") == "prepared" and tokens_total is None:
                    raise ValueError("prepared usage requires an explicit token total")
                store = getattr(self, "_attempt_reservation_store", None)
                if store is not None:
                    try:
                        store.finish(attempt_id, cost_usd=cost,
                                     tokens_in=tokens_in, tokens_out=tokens_out, tokens_total=total,
                                     outcome_event=row.get("outcome_event"))
                    except Exception:
                        if store.gap:
                            self._attempt_recovery_gap = store.gap
                        raise
                    if store.gap:
                        self._attempt_recovery_gap = store.gap
                applied = self._commit_identified_usage(row, receipt)
                if row.get("reservation_kind") == "prepared" and (
                    total > row["reservation_tokens"]
                    or row["reservation_usd"] > 0 and cost > row["reservation_usd"]
                ):
                    self._attempt_recovery_gap = "prepared_usage_exceeded_reservation"
        from core.llm.telemetry import current_sink, emit
        sink = current_sink()
        previous: dict[str, Any] = {}
        try:
            snapshot = getattr(sink, "attempt_projection", None)
            projection = snapshot() if callable(snapshot) else {}
            previous = next((item for item in projection.get("attempts", [])
                             if item.get("attempt_id") == attempt_id), {})
        except Exception:
            # Accounting is settled; an optional observer cannot undo it.
            # Replayed receipts retry publication without charging again.
            logger.debug("late usage projection unavailable", exc_info=True)
        emit(**{**previous, **row, "event": row.get("outcome_event", previous.get("event", "attempt_failed")),
                "billing_state": "reported", "reservation_usd": 0.0, "reservation_tokens": 0,
                "cost_usd": cost, "tokens_in": tokens_in, "tokens_out": tokens_out,
                "tokens_total": total,
                "usage_revision": 1})
        return applied

    def _release_prepared_active(self, hold: dict[str, Any]) -> None:
        with self._stats_lock:
            self._prepared_resource_reservations.pop(hold["identity"]["attempt_id"], None)
            hold["active"] = False
            capacity = getattr(self, "_prepared_budget_capacity", None)
            if capacity is not None:
                capacity.notify_all()

    def _acquire_prepared_budget(self, quote, identity: dict[str, Any], hold: dict[str, Any],
                                 *, attempt_validity=None) -> None:
        tracking = self.config.enable_cost_tracking
        hold.update(identity=identity, usd=quote.reservation_usd, tokens=quote.reservation_tokens,
                    tracking=tracking, active=False, committed=False)
        resource = {"usd": quote.reservation_usd, "tokens": quote.reservation_tokens, "tracking": tracking}
        while True:
            # Task callbacks can acquire owner locks. Never invoke one while
            # holding the accounting lock, including after a condition wakeup.
            if attempt_validity is not None and attempt_validity() is not True:
                raise LLMCallAdmissionRefused("owned model attempt validity refused")
            # Enforce permanent limits and start the wall clock while waiting,
            # without spending a call credit for an unadmitted request.
            self._check_governor(count_call=False)
            with self._stats_lock:
                if getattr(self, "_attempt_recovery_gap", None):
                    raise LLMBudgetExceededError("attempt accounting admission is incomplete")
                maximum = self.config.max_tokens_per_scan
                token_blocked = (maximum is not None and
                    self._governed_tokens + self._reserved_tokens_locked() + quote.reservation_tokens > maximum)
                if token_blocked and (self._prepared_settled_tokens_locked() + quote.reservation_tokens > maximum
                                      or not self._prepared_resource_reservations):
                    raise LLMGovernorExceededError("resource governor: permitted tokens exceed remaining token limit")
                dollar_blocked = (tracking and
                    self._effective_spent_locked() + quote.reservation_usd > self._effective_cap_locked())
                if not token_blocked and not dollar_blocked:
                    attempt_id = identity["attempt_id"]
                    if attempt_id in self._prepared_resource_reservations:
                        raise LLMCallAdmissionRefused("model attempt already has an admission hold")
                    # Count and reserve under the same lock: concurrent ready
                    # waiters cannot overshoot either the call or resource cap.
                    self._check_governor()
                    self._prepared_resource_reservations[attempt_id] = resource
                    hold["active"] = True
                    return
                # Active quotes are temporary. Wait for one to settle before
                # declaring the whole run out of budget or tokens.
                if dollar_blocked and (self._prepared_settled_spend_locked() + quote.reservation_usd
                        > self._effective_cap_locked()
                        or not self._prepared_resource_reservations):
                    raise LLMBudgetExceededError(
                        "LLM budget exceeded: permitted request cost exceeds remaining budget")
                capacity = getattr(self, "_prepared_budget_capacity", None)
                if capacity is None:
                    capacity = self._prepared_budget_capacity = threading.Condition(self._stats_lock)
                capacity.wait(timeout=0.25)

    def _pend_prepared_usage(self, hold: dict[str, Any], *, outcome_event: str = "attempt_failed") -> None:
        identity = hold["identity"]
        row = {**identity, "reservation_usd": hold["usd"], "reservation_tokens": hold["tokens"],
               "reservation_kind": "prepared", "billing_state": "unknown", "outcome_event": outcome_event}
        with self._stats_lock:
            self._pending_usage_reservations = getattr(self, "_pending_usage_reservations", {})
            self._pending_usage_reservations[identity["attempt_id"]] = row
            self._release_prepared_active(hold)
            hold["settled"] = True
        self._persist_attempt_usage(identity["attempt_id"], cost_usd=None, outcome_event=outcome_event)

    def _settle_prepared_usage(self, hold: dict[str, Any], *, cost: float,
                               tokens_in: int, tokens_out: int, tokens_total: int,
                               outcome_event: str = "call") -> None:
        identity = hold["identity"]
        row = {**identity, "reservation_usd": hold["usd"], "reservation_tokens": hold["tokens"],
               "reservation_kind": "prepared", "billing_state": "reported", "outcome_event": outcome_event}
        self._commit_identified_usage(row, (cost, tokens_in, tokens_out, tokens_total), hold)
        with self._stats_lock:
            if tokens_total > hold["tokens"] or hold["tracking"] and cost > hold["usd"]:
                self._attempt_recovery_gap = "prepared_usage_exceeded_reservation"
        self._persist_attempt_usage(identity["attempt_id"], cost_usd=cost,
            tokens_in=tokens_in, tokens_out=tokens_out, tokens_total=tokens_total, outcome_event=outcome_event)

    @staticmethod
    def _prepared_failure_usage(error: BaseException):
        for item in _exception_chain(error):
            reported = getattr(item, "_llm_usage_reported", None)
            if reported is False:
                return None
            if reported is True:
                cost = _reported_failure_cost(error)
                _, tin, tout = _billed_failure_usage(error)
                total = getattr(item, "billed_tokens_total", None)
                if cost is not None and type(total) is int and total >= tin + tout >= 0:
                    return cost, tin, tout, total
                return None
        return None

    def _fail_prepared_attempt(self, hold: dict[str, Any], error: BaseException) -> bool:
        hold["failure_handled"] = True
        state = hold.get("state")
        identity = hold.get("identity")
        if identity is None:
            return False
        with self._stats_lock:
            if identity["attempt_id"] not in self._prepared_resource_reservations:
                return False
        if state is None or not state.admitted:
            self._release_prepared_active(hold)
            if hold.get("committed"):
                self._persist_attempt_usage(hold["identity"]["attempt_id"], cost_usd=0,
                                            tokens_in=0, tokens_out=0, tokens_total=0)
            return False
        usage = self._prepared_failure_usage(error)
        if usage is None:
            self._pend_prepared_usage(hold)
        else:
            cost, tin, tout, total = usage
            self._settle_prepared_usage(hold, cost=cost, tokens_in=tin, tokens_out=tout, tokens_total=total,
                                        outcome_event="attempt_failed")
            hold["reported_failure_usage"] = usage
        try:
            from core.llm.dispatcher.client import take_upstream_response_started
            return take_upstream_response_started()
        except BaseException:
            self._attempt_recovery_gap = "prepared_failure_signal_unavailable"
            return False

    def bind_run_deadline(self, deadline_monotonic: float) -> None:
        """Tighten the process-local absolute deadline supplied by the run owner.

        The owner binds this before owned dispatch. Monotonic timestamps
        are not persisted across processes. This stops
        fresh attempts and bounds SDK phases, rather than promising hard
        elapsed-time cancellation of an operation already in flight.
        """
        if isinstance(deadline_monotonic, bool) or not isinstance(deadline_monotonic, (int, float)):
            raise ValueError("run deadline must be a finite monotonic timestamp")
        try:
            deadline = float(deadline_monotonic)
        except OverflowError:
            raise ValueError("run deadline must be a finite monotonic timestamp") from None
        if not math.isfinite(deadline):
            raise ValueError("run deadline must be a finite monotonic timestamp")
        with self._stats_lock:
            prior = getattr(self, "_bound_run_deadline", None)
            self._bound_run_deadline = deadline if prior is None else min(prior, deadline)

    def _clamp_prepared_timeout(self, request, stage_timeout=None) -> None:
        """Bound SDK phase timeouts; this is not a hard elapsed-time limit."""
        limits = []
        if stage_timeout is not None:
            if (isinstance(stage_timeout, bool) or not isinstance(stage_timeout, (int, float))
                    or not math.isfinite(stage_timeout) or stage_timeout <= 0):
                raise LLMCallAdmissionRefused("prepared request stage timeout is invalid")
            limits.append(float(stage_timeout))
        with self._stats_lock:
            deadline = getattr(self, "_bound_run_deadline", None)
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LLMGovernorExceededError("resource governor: run deadline reached before dispatch")
                limits.append(remaining)
            maximum, started = self.config.max_seconds_per_scan, self._run_start
            if maximum is not None and started is not None:
                remaining = maximum - (time.monotonic() - started)
                if math.isnan(remaining):
                    raise LLMCallAdmissionRefused("prepared request time allowance is invalid")
                if remaining <= 0:
                    raise LLMGovernorExceededError("resource governor: wall-clock limit reached before dispatch")
                if math.isfinite(remaining):
                    limits.append(remaining)
        if not limits:
            return
        bound = min(limits)
        phases = {"connect", "read", "write", "pool"}
        current = request.extensions.get("timeout")
        if current is None:
            current = {}
        if not isinstance(current, dict) or set(current) - phases:
            raise LLMCallAdmissionRefused("prepared request timeout policy is unsupported")
        bounded = {}
        for phase in phases:
            value = current.get(phase)
            if value is None or value == math.inf:
                bounded[phase] = bound
            elif (isinstance(value, bool) or not isinstance(value, (int, float))
                    or not math.isfinite(value) or value < 0):
                raise LLMCallAdmissionRefused("prepared request phase timeout is invalid")
            else:
                bounded[phase] = min(value, bound)
        request.extensions["timeout"] = bounded

    def _dispatch_prepared_attempt(self, provider, method: str, args: tuple,
                                    kwargs: dict[str, Any], identity: dict[str, Any],
                                    hold: dict[str, Any], attempt_admission=None, attempt_validity=None,
                                    attempt_observer=None, attempt_preparation=None):
        hold.update(active=False, settled=False, failure_handled=False, committed=False,
                    identity=identity, usd=0.0, tokens=0, tracking=False)
        if getattr(provider, "_prepared_wire_admission_protocol", None) != 1:
            raise LLMCallAdmissionRefused("prepared resource admission is unavailable for this provider")
        from .prepared_admission import prepared_attempt
        from .prepared_budget import quote_prepared_request

        def admit(request):
            try:
                # Task ownership can close while SDK preparation waits.
                # Check its admission at this boundary, once per attempt.
                if attempt_validity is not None and attempt_validity() is not True:
                    raise LLMCallAdmissionRefused("owned model attempt validity refused")
                if attempt_admission is not None and attempt_admission() is not True:
                    raise LLMCallAdmissionRefused("owned model attempt refused")
                # Preserve permanent-governor refusal before quote preparation,
                # but defer the call debit until capacity admission succeeds.
                self._check_governor(count_call=False)
                quote = quote_prepared_request(request, provider, track_cost=self.config.enable_cost_tracking)
                self._acquire_prepared_budget(quote, identity, hold,
                                              attempt_validity=attempt_validity)
                try:
                    self._persist_attempt_admission(hold["usd"], rollback_budget=False, **identity,
                        reservation_tokens=hold["tokens"], reservation_kind="prepared")
                    hold["committed"] = True
                except BaseException:
                    self._attempt_recovery_gap = "prepared_admission_not_committed"
                    try:
                        self._release_prepared_active(hold)
                    except BaseException:
                        pass
                    raise
                # Durable admission may itself wait. Recompute the remaining
                # window after it commits, before this hook permits transport.
                self._clamp_prepared_timeout(request, kwargs.get("timeout_s"))
                # The journal can wait after consuming admission. Recheck
                # lifetime without consuming or refunding another credit.
                if attempt_validity is not None and attempt_validity() is not True:
                    raise LLMCallAdmissionRefused("owned model attempt validity refused")
            except (LLMBudgetExceededError, LLMCallAdmissionRefused) as refusal:
                hold["refusal"] = refusal
                raise

        def before_admit(request):
            # Before original native counter/SDK accounting mutation, and
            # outside PreparedAttempt/registry locks. External code receives
            # actual accepted identity data, never mutable HTTPX request.
            from types import MappingProxyType
            try:
                if attempt_validity is not None and attempt_validity() is not True:
                    raise LLMCallAdmissionRefused("owned pre-admission validity refused")
                attempt_preparation(self, MappingProxyType(dict(identity)))
                self._clamp_prepared_timeout(request, kwargs.get("timeout_s"))
                if attempt_validity is not None and attempt_validity() is not True:
                    raise LLMCallAdmissionRefused("owned pre-admission validity changed")
            except Exception as error:
                if isinstance(error, (LLMBudgetExceededError, LLMCallAdmissionRefused)):
                    hold["refusal"] = error
                    raise
                refusal = LLMCallAdmissionRefused("owned pre-admission reservation not committed")
                hold["refusal"] = refusal
                raise refusal from error

        def after_admit(request):
            # Called by the prepared owner only AFTER its original admission
            # gate lock is released, before this exact HTTPX request proceeds.
            from types import MappingProxyType
            try:
                attempt_observer("accepted", self, MappingProxyType(dict(identity)), None)
                self._clamp_prepared_timeout(request, kwargs.get("timeout_s"))
                if attempt_validity is not None and attempt_validity() is not True:
                    raise LLMCallAdmissionRefused("owned model attempt validity refused after observation")
            except Exception as error:
                if isinstance(error, (LLMBudgetExceededError, LLMCallAdmissionRefused)):
                    hold["refusal"] = error
                    raise
                refusal = LLMCallAdmissionRefused("owned attempt observation not committed")
                hold["refusal"] = refusal
                raise refusal from error

        primary = None
        try:
            with prepared_attempt(admit,
                    before_admit=before_admit if attempt_preparation is not None else None,
                    after_admit=after_admit if attempt_observer is not None else None) as state:
                hold["state"] = state
                try:
                    result = getattr(provider, method)(*args, **{**kwargs, "_governed_wire_token": state.token})
                except BaseException as error:
                    primary = error
                    raise
                if not state.admitted:
                    self._attempt_recovery_gap = "prepared_admission_not_observed"
                    raise LLMBudgetExceededError("prepared resource admission was not observed")
        except BaseException as error:
            chosen = primary if primary is not None else error
            try:
                hold["response_started"] = self._fail_prepared_attempt(hold, chosen)
            except BaseException:
                self._attempt_recovery_gap = "prepared_failure_not_reconciled"
            refusal = hold.get("refusal")
            if refusal is None:
                for item in _exception_chain(chosen):
                    if isinstance(item, (LLMBudgetExceededError, LLMCallAdmissionRefused)):
                        refusal = item
                        break
                    if isinstance(item, (SchemaUnknownFieldError, json.JSONDecodeError)) or type(item).__name__ == "ValidationError":
                        break
            if refusal is not None:
                usage = hold.get("reported_failure_usage")
                if usage is not None:
                    # An internal SDK generation was denied after a paid
                    # response. The typed refusal skips the outer failure
                    # emitter, so publish that settled response exactly once.
                    try:
                        from core.llm.telemetry import emit
                        cost, tin, tout, total = usage
                        emit(**{**identity, "event": "attempt_failed", "disposition": "consumed",
                                "billing_state": "reported", "cost_usd": cost,
                                "tokens_in": tin, "tokens_out": tout, "tokens_total": total,
                                "duration_s": round(time.monotonic() - hold["attempt_start"], 3)})
                    except BaseException:
                        # Optional publication cannot replace the active
                        # refusal; the signed paid receipt remains intact.
                        pass
                raise refusal from None
            if chosen is not error:
                raise chosen from None
            raise
        return result, hold["usd"]

    @staticmethod
    def _prepared_token_total(response) -> int | None:
        values = [getattr(response, key, None) for key in ("tokens_used", "input_tokens", "output_tokens")]
        validated: list[int] = []
        for value in values:
            if type(value) is not int or value < 0:
                return None
            validated.append(value)
        return max(validated[0], validated[1] + validated[2])

    def _guard_prepared_failure(self, hold: dict[str, Any]) -> None:
        primary = sys.exc_info()[1] or hold.get("outer_error")
        identity = hold.get("identity")
        if primary is None or identity is None or hold.get("failure_handled"):
            return
        with self._stats_lock:
            active = identity["attempt_id"] in self._prepared_resource_reservations
        if active:
            try:
                self._fail_prepared_attempt(hold, primary)
            except BaseException:
                self._attempt_recovery_gap = "prepared_failure_not_reconciled"

    def _check_governor(self, *, count_call: bool = True) -> None:
        """Enforce the non-dollar resource caps (wall-clock deadline,
        total call count, aggregate tokens) just before a provider call.

        Deliberately NOT gated on ``enable_cost_tracking``: the whole
        point is to bound a free/local run, which commonly turns the
        dollar path off or leaves ``max_cost_per_scan`` at infinity.
        Bumps the pre-call counter under the lock so concurrent callers
        can't slip past the count cap. Raises
        :class:`LLMGovernorExceededError` (terminal, handled by every
        existing budget catch site) when any set limit is breached.
        Unset limits (``None``) never fire, so default runs are
        unaffected.

        **Call counting**: every provider *attempt* (including retries
        and fallback-walk attempts) increments the counter, so
        ``max_calls_per_scan`` bounds total provider round-trips, not
        logical caller-visible calls. Prepared capacity polling uses
        ``count_call=False``; a credit is consumed only when capacity is
        available and the attempt is admitted. The wall-clock deadline is the
        first line of defence against runaway retries on a flaky model;
        the call cap catches the rest.
        """
        if getattr(self, "_attempt_recovery_gap", None):
            raise LLMBudgetExceededError("attempt accounting recovery incomplete: "
                                        + str(self._attempt_recovery_gap))
        with self._stats_lock:
            self._admission_started = True
        cfg = self.config
        max_seconds = getattr(cfg, "max_seconds_per_scan", None)
        max_calls = getattr(cfg, "max_calls_per_scan", None)
        max_tokens = getattr(cfg, "max_tokens_per_scan", None)
        deadline = getattr(self, "_bound_run_deadline", None)
        if max_seconds is None and max_calls is None and max_tokens is None and deadline is None:
            return  # governor off — no overhead on the common path

        # getattr defaults: clients built via ``LLMClient.__new__`` (the
        # test harness make_test_client, and any future factory that
        # skips __init__) never ran the counter init. The governor must
        # not crash on them — it stays inert until a real run sets limits.
        with self._stats_lock:
            deadline = getattr(self, "_bound_run_deadline", None)
            if deadline is not None and time.monotonic() >= deadline:
                raise LLMGovernorExceededError("resource governor: run deadline reached before dispatch")
            if max_seconds is not None:
                run_start = getattr(self, "_run_start", None)
                if run_start is None:
                    run_start = self._run_start = time.monotonic()
                elapsed = time.monotonic() - run_start
                if elapsed >= max_seconds:
                    raise LLMGovernorExceededError(
                        f"resource governor: wall-clock limit reached "
                        f"({elapsed:.0f}s >= {max_seconds:.0f}s "
                        f"max_seconds_per_scan). Raise it with "
                        f"--max-seconds or LLMConfig(max_seconds_per_scan=…)."
                    )
            tokens_in_use = (self._prepared_settled_tokens_locked()
                             if getattr(self, "_prepared_admission_enabled", False)
                             else getattr(self, "_governed_tokens", 0) + self._reserved_tokens_locked())
            if max_tokens is not None and tokens_in_use >= max_tokens:
                raise LLMGovernorExceededError(
                    f"resource governor: token limit reached "
                    f"({getattr(self, '_governed_tokens', 0)} >= {max_tokens} "
                    f"max_tokens_per_scan). Raise it with --max-tokens."
                )
            if (max_calls is not None
                    and getattr(self, "_governed_calls", 0) >= max_calls):
                raise LLMGovernorExceededError(
                    f"resource governor: call limit reached "
                    f"({getattr(self, '_governed_calls', 0)} >= {max_calls} "
                    f"max_calls_per_scan). Raise it with --max-calls."
                )
            # Count admitted calls, never temporary capacity probes.
            if count_call:
                self._governed_calls = getattr(self, "_governed_calls", 0) + 1

    def _record_governed_tokens(self, tokens: int) -> None:
        """Add to the aggregate token tally the governor gates on.
        Called post-call with the response's total tokens. Defensive
        getattr: tolerates clients built via ``__new__`` that skipped
        the counter init (test harness, factories)."""
        if tokens <= 0:
            return
        with self._stats_lock:
            self._governed_tokens = getattr(self, "_governed_tokens", 0) + tokens

    def generate(self, prompt: str, system_prompt: str | None = None,
                 task_type: str | None = None, **kwargs) -> LLMResponse:
        """
        Generate completion with automatic fallback.

        Args:
            prompt: User prompt
            system_prompt: System prompt
            task_type: Task type for model selection
            **kwargs: Additional generation parameters
                model_config: Optional ModelConfig to override default model selection
                exclude_fallback_to: Optional set[str] of model names that
                    should NOT be selected as fallback targets, even if
                    configured globally as fallbacks. Used by multi-model
                    dispatch to prevent silent fallback into another active
                    model in the dispatch set (which would create duplicate
                    analysed_by entries in the model panel). Cross-family
                    fallbacks not in the set still work normally.

        Returns:
            LLMResponse with generated content

        Thread-safe: stats tracking uses _stats_lock for concurrent access.
        """
        # Resolve the run's cost ceiling once, at first dispatch: an
        # uncapped config picks up tuning.json's default_max_cost_usd,
        # or warns (once per process) that spend is uncapped.
        self._ensure_cost_ceiling()
        # Check budget BEFORE the cache lookup — deliberately. A cache
        # replay is free, but serving it from an exhausted client
        # would make post-exhaustion behaviour depend on what happens
        # to be cached: some calls succeed silently, others raise, and
        # loop drivers keep iterating instead of seeing the uniform
        # terminal LLMBudgetExceededError their stop contract keys on.
        # Exhaustion means STOP, not "limp through cache hits".
        if not self._check_budget(0.0 if getattr(self, "_prepared_admission_enabled", False) else 0.1):
            msg = (
                f"LLM budget exceeded: ${self.total_cost:.4f} spent > ${self.config.max_cost_per_scan:.4f} limit. "
                + _budget_remedy(self.config.max_cost_per_scan)
            )
            raise LLMBudgetExceededError(msg)

        # Degraded-mode breaker — same position and same terminal
        # contract as the budget check above (before the cache lookup,
        # so post-trip behaviour is uniform rather than dependent on
        # what happens to be cached). In-flight calls drain; every new
        # dispatch refuses with the typed run-terminal error.
        from .breaker import check_degraded_mode
        check_degraded_mode()

        # Get appropriate model for task (priority: explicit model_config > task_type > primary)
        model_config = kwargs.pop('model_config', None)
        # exclude_fallback_to: optional set[str] of model names that should
        # NOT be fallback targets even if configured globally. Used by
        # multi-model dispatch to prevent a primary's failure from silently
        # falling back into another model that's already in the active
        # dispatch set — which would create a duplicate (the same model
        # showing up under two slots in the model panel). Pop here so the
        # value doesn't propagate to providers via **kwargs.
        exclude_fallback_to: set[str] | None = kwargs.pop('exclude_fallback_to', None)
        if exclude_fallback_to is not None:
            exclude_fallback_to = set(exclude_fallback_to)
        # Per-call timeout retry budget — see _TIMEOUT_RETRY_CAP. Popped
        # before the cache key is computed so retry policy never splits
        # otherwise-identical prompts into separate cache entries.
        timeout_retry_cap = _resolve_timeout_retry_cap(
            kwargs.pop('timeout_retry_cap', None),
        )
        # Telemetry label — which call class spent the time/money.
        # Popped before cache-key computation (labels must not split
        # cache entries); defaults to the task_type when unset.
        call_class = str(
            kwargs.pop('call_class', None) or task_type or "unclassified",
        )
        accounting_call_id = uuid4().hex
        accounting_attempt_admission = kwargs.pop("accounting_attempt_admission", None)
        accounting_attempt_validity = kwargs.pop("accounting_attempt_validity", None)
        accounting_attempt_preparation = kwargs.pop("accounting_attempt_preparation", None)
        if accounting_attempt_preparation is not None and not callable(accounting_attempt_preparation):
            raise TypeError("attempt preparation must be callable")
        accounting_attempt_observer = kwargs.pop("accounting_attempt_observer", None)
        if accounting_attempt_observer is not None and not callable(accounting_attempt_observer):
            raise TypeError("attempt observer must be callable")
        kwargs.pop("_governed_wire_token", None)
        if accounting_attempt_admission is not None and not callable(accounting_attempt_admission):
            raise TypeError("attempt admission must be callable")
        if accounting_attempt_validity is not None and not callable(accounting_attempt_validity):
            raise TypeError("attempt validity must be callable")
        accounting_work_id = str(kwargs.pop("accounting_work_id", None) or accounting_call_id)
        accounting_beneficiaries = tuple(dict.fromkeys(
            str(item) for item in kwargs.pop("accounting_beneficiaries", ())
        ))
        if not model_config:
            if task_type:
                model_config = self.config.get_model_for_task(task_type)
            else:
                model_config = self.config.primary_model

        # Resolution may return None when:
        #   * primary_model is unconfigured AND no task_type-specific
        #     fallback registered (LLMClient was constructed bare —
        #     normally `packages.llm_analysis.get_client` returns None
        #     instead, but a direct `LLMClient(LLMConfig())` call hits
        #     this path).
        #   * task_type is supplied but `get_model_for_task` returns
        #     None (no model registered for that role).
        # Pre-fix the next line `model_config.max_context * 0.8` raised
        # AttributeError on `None.max_context`. Surface a structured
        # error instead — the caller has no way to recover from a
        # missing model except by configuring one, and an
        # AttributeError mid-stack is no help.
        if model_config is None:
            msg = (
                "LLMClient.generate: no model resolved "
                f"(task_type={task_type!r}, primary_model="
                f"{self.config.primary_model!r}). Construct via "
                "packages.llm_analysis.get_client (which returns None "
                "when no provider is available) or supply an explicit "
                "model_config= kwarg."
            )
            raise RuntimeError(msg)

        model_config = self._check_responses_route(model_config)

        # Warn if prompt likely exceeds context window (~4 chars per token)
        estimated_tokens = (len(prompt) + len(system_prompt or "")) // 4
        if estimated_tokens > model_config.max_context * 0.8:
            logger.warning(
                "Prompt ~%s tokens may exceed %s context window (%s)", estimated_tokens, model_config.model_name, model_config.max_context)

        # Check cache. Generation kwargs (temperature, max_tokens, …)
        # are part of the cache key — without that, two callers with
        # the same prompt but different temperatures would collide.
        cache_key = self._get_cache_key(
            prompt, system_prompt, model_config.model_name, kwargs, model_config=model_config,
            fallback_exclusions=exclude_fallback_to,
        )
        # Per-key lock dedupes concurrent identical calls: the first
        # arrival pays the provider round-trip; serial-ordered followers
        # observe its freshly-written cache entry on their own check
        # below. Without this, N concurrent threads on the same key all
        # miss the cache, all call the provider, and all write — burning
        # N× the cost for a result they'd have shared.
        with self._key_lock(cache_key):
            cached_response = self._get_cached_response(cache_key, with_metadata=True)
            if cached_response is not None:
                cached_response = replace(
                    cached_response,
                    model=cached_response.model or model_config.model_name,
                    provider=cached_response.provider or model_config.provider.lower(),
                )
                logger.debug("Using cached response for %s/%s", model_config.provider, model_config.model_name)
                with self._stats_lock:
                    self.request_count += 1
                    self.cache_hits += 1
                from core.llm.telemetry import emit as _t_emit
                _t_emit(
                    request_cache_key=_telemetry_cache_key(cache_key),
                    event="call",
                    disposition="cache_hit",
                    call_class=call_class,
                    provider=cached_response.provider,
                    model=cached_response.model,
                    cost_usd=0.0,
                    duration_s=0.0,
                )
                return cached_response

            # Try models in order with fallback (see egress.may_take_over)
            models_to_try, kept_back = self._models_to_try(model_config, exclude_fallback_to)

            last_error = None
            key_notes: dict[str, None] = {}
            attempts_count = 0
            for model_idx, model in enumerate(models_to_try):
                if not model.enabled:
                    continue

                model_key = (model.provider, model.model_name)
                if model_key in self._daily_quota_exhausted:
                    logger.debug(
                        "Skipping %s/%s — daily quota exhausted",
                        model.provider, model.model_name,
                    )
                    continue

                attempts_count += 1

                if model_idx == 0:
                    logger.debug("Using model: %s/%s", model.provider, model.model_name)
                else:
                    logger.warning("Falling back to: %s/%s", model.provider, model.model_name)
                if model.provider.lower() == "ollama":
                    logger.warning(_OLLAMA_PRECISION_WARNING)

                logger.debug("Trying model: %s/%s", model.provider, model.model_name)

                timeout_failures = 0
                last_safe_e = ""
                # ``max_retries`` counts TOTAL attempts here; clamp to
                # at least one so ``max_retries=0`` means "single
                # attempt, no retries" — matching the providers' own
                # ``range(max_retries + 1)`` convention (they pass 0
                # deliberately for exactly that) — instead of an empty
                # loop that left ``attempt`` unbound and raised
                # UnboundLocalError at the give-up log below.
                for attempt in range(max(self.config.max_retries, 1)):
                    attempt_start = time.monotonic()
                    accounting_attempt_id = uuid4().hex
                    attempt_response_started = None
                    # Attempt-local spend signal: a stale stamp from an
                    # earlier dispatcher-routed success must not veto
                    # THIS attempt's failure (hookless transports have
                    # no request-hook reset of their own).
                    _clear_attempt_spend_signal()
                    prepared_hold: dict[str, Any] = {"outer_error": None, "attempt_start": attempt_start}
                    try:
                        if attempt > 0:
                            # DEBUG, not INFO: the prior attempt's
                            # WARNING ("Attempt N/M failed ...") already
                            # signalled that a retry will follow. The
                            # next attempt either succeeds (silent) or
                            # fails (another WARNING) — operator infers
                            # the retry from either. Adding an INFO
                            # bookend produces operator log noise
                            # without new signal.
                            logger.debug("Retrying %s/%s (attempt %d/%d)", model.provider, model.model_name, attempt + 1, self.config.max_retries)

                        provider = self._get_provider(model)
                        # Acquire budget reservation immediately before the
                        # provider call. The pre-debit closes the
                        # check-then-act window so concurrent dispatchers
                        # see this one's pending spend instead of all
                        # reading the same baseline and individually
                        # passing the cap. Sized per call class from
                        # observed history so overshoot is bounded by
                        # one call's estimate error, not workers × call
                        # cost. Reconciled to actual cost below;
                        # released on exception.
                        # Non-dollar governor first — bounds time/calls/
                        # tokens even when the dollar path is off ($0 local
                        # models, max_cost=inf audit runs). Terminal, like
                        # the dollar budget; raised before any reservation.
                        prepared_mode = getattr(self, "_prepared_admission_enabled", False)
                        if (accounting_attempt_observer is not None or accounting_attempt_preparation is not None) and not prepared_mode:
                            raise LLMCallAdmissionRefused("original attempt observation requires prepared admission")
                        if not prepared_mode:
                            if accounting_attempt_validity is not None and accounting_attempt_validity() is not True:
                                raise LLMCallAdmissionRefused("owned model attempt validity refused")
                            if accounting_attempt_admission is not None and accounting_attempt_admission() is not True:
                                raise LLMCallAdmissionRefused("owned model attempt refused")
                            self._check_governor()
                        identity = dict(call_id=accounting_call_id, attempt_id=accounting_attempt_id,
                            work_id=accounting_work_id, beneficiaries=accounting_beneficiaries,
                            call_class=call_class, provider=model.provider, model=model.model_name)
                        # monotonic() — wall clock can jump under NTP/DST,
                        # producing negative durations or fake-fast calls.
                        t_start = time.monotonic()
                        if prepared_mode:
                            response, reservation = self._dispatch_prepared_attempt(provider, "generate",
                                (prompt, system_prompt), kwargs, identity, prepared_hold,
                                attempt_admission=accounting_attempt_admission,
                                attempt_validity=accounting_attempt_validity,
                                attempt_observer=accounting_attempt_observer,
                                attempt_preparation=accounting_attempt_preparation)
                        else:
                            reservation = self._attempt_cost_reservation(call_class, provider, kwargs)
                            if not self._acquire_budget(reservation):
                                msg = (
                                    f"LLM budget exceeded: ${self.total_cost:.4f} spent "
                                    f"+ ${reservation:.4f} estimated > "
                                    f"${self.config.max_cost_per_scan:.4f} limit. "
                                    + _budget_remedy(self.config.max_cost_per_scan))
                                raise LLMBudgetExceededError(msg)
                            self._persist_attempt_admission(reservation,
                                call_id=accounting_call_id, attempt_id=accounting_attempt_id,
                                work_id=accounting_work_id, beneficiaries=accounting_beneficiaries,
                                call_class=call_class, provider=model.provider, model=model.model_name)
                            try:
                                response = provider.generate(prompt, system_prompt, **kwargs)
                            except Exception as error:
                                attempt_response_started = self._fail_budget_attempt(reservation, error,
                                    call_id=accounting_call_id, attempt_id=accounting_attempt_id,
                                    work_id=accounting_work_id, beneficiaries=accounting_beneficiaries,
                                    call_class=call_class, provider=model.provider, model=model.model_name)
                                raise
                        duration = time.monotonic() - t_start
                        prepared_total = self._prepared_token_total(response) if prepared_mode else None
                        prepared_known = prepared_mode and response.usage_reported is True and prepared_total is not None
                        if prepared_mode and not prepared_known:
                            self._pend_prepared_usage(prepared_hold, outcome_event="call")
                            response = replace(response, cost=0.0, tokens_used=0, input_tokens=0,
                                               output_tokens=0, cache_read_tokens=0, cache_write_tokens=0,
                                               thinking_tokens=0, usage_reported=False)

                        # Reconcile: cancel the reservation pre-debit and
                        # add the actual cost. Net effect on total_cost
                        # is +response.cost. When cost-tracking is
                        # disabled, _acquire_budget was a no-op so the
                        # reservation cancellation must also be skipped —
                        # otherwise total_cost drifts negative by the
                        # reservation amount per call.
                        # sanitize_cost at the write: a non-finite cost
                        # figure booked here disables every budget
                        # comparison for the rest of the run.
                        from core.llm.cost import sanitize_cost
                        cost_actual = sanitize_cost(response.cost)
                        if prepared_known and prepared_total is not None:
                            self._settle_prepared_usage(prepared_hold, cost=cost_actual,
                                tokens_in=response.input_tokens, tokens_out=response.output_tokens,
                                tokens_total=prepared_total)
                        elif not prepared_mode:
                            self._record_governed_tokens(response.tokens_used)
                        with self._stats_lock:
                            if not prepared_mode and self.config.enable_cost_tracking:
                                self.total_cost += cost_actual - reservation
                                self._inflight_budget_reserve = max(
                                    0.0, getattr(self, "_inflight_budget_reserve", 0.0) - reservation)
                            elif not prepared_mode:
                                self.total_cost += cost_actual
                            self.request_count += 1
                            if task_type:
                                self.task_type_costs[task_type] = self.task_type_costs.get(task_type, 0.0) + cost_actual
                        if not prepared_mode or prepared_known:
                            self._note_call_cost(call_class, cost_actual)
                        if not prepared_mode:
                            self._persist_attempt_usage(accounting_attempt_id, cost_usd=cost_actual,
                                tokens_in=getattr(response, "input_tokens", 0),
                                tokens_out=getattr(response, "output_tokens", 0),
                                tokens_total=response.tokens_used)

                        # Cache response
                        self._save_to_cache(cache_key, response)

                        # Record provenance: this provider call fired. role is
                        # primary for the first model tried, fallback otherwise.
                        self._record_fired_model(
                            model.provider, model.model_name,
                            response.resolved_model,
                            "primary" if model_idx == 0 else "fallback",
                        )
                        if not prepared_mode or prepared_known:
                            self._record_usage(
                                model.model_name,
                                cost=response.cost,
                                tokens=response.tokens_used,
                                input_tokens=response.input_tokens,
                                output_tokens=response.output_tokens,
                                duration_s=duration,
                            )

                        from core.llm.telemetry import emit as _t_emit
                        _t_emit(
                            request_cache_key=_telemetry_cache_key(cache_key),
                            event="call",
                            billing_state="unknown" if prepared_mode and not prepared_known else "reported",
                            reservation_usd=reservation if prepared_mode and not prepared_known else 0.0,
                            reservation_tokens=prepared_hold.get("tokens", 0) if prepared_mode and not prepared_known else 0,
                            tokens_total=response.tokens_used,
                            disposition="ok",
                            call_class=call_class,
                            provider=model.provider.lower(),
                            model=model.model_name,
                            attempt=attempt + 1,
                            call_id=accounting_call_id,
                            attempt_id=accounting_attempt_id,
                            work_id=accounting_work_id,
                            beneficiaries=accounting_beneficiaries,
                            timeout_retries=timeout_failures,
                            duration_s=round(duration, 3),
                            cost_usd=response.cost,
                            http_version=_transport_http_version(),
                            tokens_in=getattr(response, "input_tokens", 0),
                            tokens_out=getattr(response, "output_tokens", 0),
                            cache_read_tokens=getattr(
                                response, "cache_read_tokens", 0),
                            cache_write_tokens=getattr(
                                response, "cache_write_tokens", 0),
                        )
                        # Degraded-mode breaker: successes dilute the
                        # window's failure fraction (cache hits are
                        # never fed — they fire no provider call).
                        from .breaker import note_llm_outcome
                        note_llm_outcome("ok")

                        logger.debug("Generation successful: %s/%s (tokens: %s, cost: $%.4f, duration: %.1fs)", model.provider, model.model_name, response.tokens_used, response.cost, duration)

                        if attempt > 0:
                            # One line per retry SEQUENCE: the per-
                            # attempt failures logged at DEBUG; a
                            # recovery states how many attempts the
                            # call actually burned.
                            logger.info(
                                "%s/%s recovered after %d attempt(s)",
                                model.provider, model.model_name,
                                attempt + 1,
                            )

                        if accounting_attempt_observer is not None:
                            from types import MappingProxyType
                            try:
                                accounting_attempt_observer("response", self, MappingProxyType(dict(identity)),
                                    _attempt_response_observation(response, "generation"))
                            except (LLMBudgetExceededError, LLMCallAdmissionRefused):
                                # Preserve the original typed stop after already-settled usage.
                                raise
                            except Exception:
                                # Native return/accounting already succeeded:
                                # optional DATA retention cannot trigger retry.
                                logger.debug("owned response observation unavailable", exc_info=True)
                        return response

                    except (LLMBudgetExceededError, LLMCallAdmissionRefused, LLMAuthPersistentError) as error:
                        prepared_hold["outer_error"] = error
                        # Budget exhaustion is TERMINAL for the run
                        # (see the class docstring): re-raise so
                        # callers catching by type actually see it.
                        # Letting the blanket handler below treat it
                        # as a per-attempt failure would iterate every
                        # fallback model (each failing the same budget
                        # check) and surface a generic "All models
                        # failed" RuntimeError, losing the typed
                        # contract.
                        raise
                    except Exception as e:  # noqa: BLE001
                        prepared_hold["outer_error"] = e
                        attempt_response_started = prepared_hold.get("response_started", attempt_response_started)
                        last_error = e
                        key_note = _sanitize_log_message(missing_key_note(model, e))
                        if key_note:
                            key_notes[key_note] = None

                        if getattr(e, "status_code", None) == 429:
                            from core.llm.throttle import broadcast_rate_limit
                            broadcast_rate_limit()

                        if _is_daily_quota_error(e):
                            self._daily_quota_exhausted.add(model_key)
                            from core.security.log_sanitisation import (
                                escape_nonprintable as _esc,
                            )
                            logger.warning(
                                "Daily quota exhausted for %s/%s — "
                                "skipping for remainder of session",
                                _esc(model.provider), _esc(model.model_name),
                            )
                            break
                        if _is_quota_error(e):
                            quota_guidance = _get_quota_guidance(model.model_name, model.provider)
                            # escape_nonprintable on provider/model
                            # — config-loaded strings, could carry
                            # ANSI/BIDI/control bytes from a hostile
                            # models.json edit. Defence in depth.
                            from core.security.log_sanitisation import (
                                escape_nonprintable as _esc,
                            )
                            logger.warning(
                                "Quota error for %s/%s:%s",
                                _esc(model.provider), _esc(model.model_name),
                                _esc(quota_guidance),
                            )

                        # Sanitisation is the BROADER of the two
                        # available paths: redact_secrets covers more
                        # patterns than _sanitize_log_message's API-key
                        # regex; escape_nonprintable defangs ANSI/control
                        # bytes; [:1024] caps the length. This was the
                        # sanitisation the (now-demoted) provider ERROR
                        # used; moving it to the surviving operator-
                        # visible line preserves the safety properties
                        # at the right level. See the retry-dedupe
                        # adversarial-review notes for rationale.
                        from core.security.log_sanitisation import (
                            escape_nonprintable as _esc_np,
                        )
                        from core.security.redaction import (
                            redact_secrets as _redact,
                        )
                        _safe_e = _esc_np(_redact(str(e)))[:1024]
                        last_safe_e = _safe_e
                        # Timeout-class failures log at WARNING: each
                        # one already burned the FULL per-request read
                        # budget (600s on the bedrock/claudecode
                        # transports), so during an upstream brownout
                        # the review loop stalls for tens of minutes
                        # (observed 50 min: client attempts plus the
                        # orchestrator's reduced-context retry, each
                        # re-buying the read budget) with nothing
                        # operator-visible until the terminal line.
                        # Unlike 429s, timeouts cannot storm — the
                        # read budget itself throttles them to a
                        # handful per hour per worker.
                        # Everything else stays DEBUG: intermediate
                        # attempts are noise — a 429 storm printed
                        # ~370 near-identical retry WARNINGs. The
                        # terminal per-model WARNING below carries the
                        # attempt count and last error; a recovery
                        # logs one INFO.
                        _attempt_log = (
                            logger.warning if is_timeout_error(e)
                            else logger.debug
                        )
                        _attempt_log(
                            "Attempt %d/%d failed for %s/%s after "
                            "%.0fs: %s",
                            # Denominator mirrors the loop's own
                            # max(..., 1) clamp — max_retries=0 means
                            # "single attempt", not "Attempt 1/0".
                            attempt + 1, max(self.config.max_retries, 1),
                            _esc_np(model.provider),
                            _esc_np(model.model_name),
                            time.monotonic() - attempt_start, _safe_e,
                        )

                        # Spend-aware gate BEFORE the generic retry
                        # policy: a mid-response death matches the
                        # retryable connection-error shapes below, but
                        # its generation is already billed upstream —
                        # re-sending buys it again. Decided before the
                        # telemetry emit so the attempt's disposition
                        # is honest — "consumed", not "retryable" —
                        # and the rollup counter exists for an
                        # operator to notice a flaky-provider day and
                        # weigh RAPTOR_LLM_RETRY_CONSUMED=1.
                        _veto = _consumed_attempt_veto(
                            e, model.provider, model.model_name,
                            response_started=attempt_response_started,
                        )
                        _disposition = (
                            "consumed" if _veto is not None
                            else _failure_disposition(e)
                        )

                        # Paid usage the raising guard stamped on the
                        # exception rides the row: without it a burn
                        # loop's rows all read $0 while the run bleeds
                        # full-price generations (the ledger booking
                        # happens provider-side; this is per-attempt
                        # attribution only).
                        _paid_cost, _paid_in, _paid_out = (
                            _billed_failure_usage(e)
                        )
                        if _paid_in + _paid_out > 0 and not prepared_hold.get("failure_handled") and not prepared_hold.get("settled"):
                            self._record_governed_tokens(_paid_in + _paid_out)
                        from core.llm.telemetry import emit as _t_emit
                        _t_emit(
                            request_cache_key=_telemetry_cache_key(cache_key),
                            event="attempt_failed",
                            billing_state=("unknown" if any(
                                row["attempt_id"] == accounting_attempt_id
                                for row in self.pending_usage_reservations
                            ) else "reported" if _reported_failure_cost(e) is not None else "unreported"),
                            reservation_usd=next((
                                row["reservation_usd"] for row in self.pending_usage_reservations
                                if row["attempt_id"] == accounting_attempt_id
                            ), 0.0),
                            disposition=_disposition,
                            call_class=call_class,
                            provider=model.provider.lower(),
                            model=model.model_name,
                            attempt=attempt + 1,
                            call_id=accounting_call_id,
                            attempt_id=accounting_attempt_id,
                            work_id=accounting_work_id,
                            beneficiaries=accounting_beneficiaries,
                            duration_s=round(
                                time.monotonic() - attempt_start, 3),
                            http_version=_transport_http_version(),
                            error=_safe_e[:200],
                            **(
                                {
                                    "cost_usd": _paid_cost,
                                    "tokens_in": _paid_in,
                                    "tokens_out": _paid_out,
                                }
                                if _paid_cost > 0 or _paid_out > 0
                                else {}
                            ),
                        )
                        # Degraded-mode breaker sees the same label
                        # telemetry recorded; it counts only transport-
                        # class dispositions toward its trip fraction
                        # (see core.llm.breaker.COUNTED_DISPOSITIONS).
                        from .breaker import note_llm_outcome
                        note_llm_outcome(_disposition)

                        from .openai_responses import ResponsesRefusalError
                        from .response_validation import _ModelRefusalError
                        if isinstance(e, (_ModelRefusalError, ResponsesRefusalError)):
                            raise
                        if _veto is not None:
                            last_error = _veto
                            break

                        if not _is_retryable_error(e):
                            logger.info("Non-retryable error — skipping remaining retries for %s/%s", model.provider, model.model_name)
                            break

                        if is_timeout_error(e):
                            timeout_failures += 1
                            if timeout_failures > timeout_retry_cap:
                                logger.info(
                                    "Timeout retry cap (%d) reached for "
                                    "%s/%s — skipping remaining retries",
                                    timeout_retry_cap,
                                    model.provider, model.model_name,
                                )
                                break

                        if attempt < self.config.max_retries - 1:
                            delay = min(self.config.retry_delay * (2 ** attempt), 30)
                            logger.debug("Retrying in %ss...", delay)
                            time.sleep(delay)
                    finally:
                        self._guard_prepared_failure(prepared_hold)

                logger.warning(
                    "%s/%s: giving up after %d failed attempt(s), "
                    "trying next model. Last error: %s%s",
                    model.provider, model.model_name, attempt + 1,
                    last_safe_e or "(not recorded)", "".join(key_notes),
                )

            # All models in tier failed
            _prov = model_config.provider.lower()
            if _prov == "ollama":
                tier = "local (Ollama)"
            elif _prov.startswith("claudecode"):
                tier = "claude CLI"
            elif is_local_main_model(model_config):
                tier = "local"
            else:
                tier = "cloud"
            error_msg = f"All {tier} models failed (tried {attempts_count} model(s))."

            # Check if last error was quota-related
            if last_error and _is_quota_error(last_error):
                error_msg += _get_quota_guidance(model_config.model_name, model_config.provider)
                error_msg += f"\nProvider message: {_sanitize_log_message(str(last_error))}"
            elif last_error:
                error_msg += f"\nLast error: {_sanitize_log_message(str(last_error))}"
                if tier == "local (Ollama)":
                    error_msg += f"\n→ Check Ollama server: {_ollama_check_url()}"
                elif tier == "claude CLI":
                    error_msg += (
                        "\n→ claude CLI transport — the cause is in the "
                        "error above (timeout / per-call budget / CLI "
                        "failure), not API keys. Verify `claude -p` works."
                    )
                else:
                    error_msg += "\n→ Inspect the reported cause and selected model configuration"
            else:
                error_msg += "\nNo enabled models available in this tier."
                if tier == "local (Ollama)":
                    error_msg += f"\n→ Check Ollama server: {_ollama_check_url()}"
                elif tier == "claude CLI":
                    error_msg += (
                        "\n→ claude CLI transport — the cause is in the "
                        "error above (timeout / per-call budget / CLI "
                        "failure), not API keys. Verify `claude -p` works."
                    )
                else:
                    error_msg += "\n→ Inspect the reported cause and selected model configuration"

            error_msg += "".join(key_notes)
            error_msg += self._local_only_note(models_to_try, kept_back)

            logger.error(error_msg)
            # ``from last_error`` preserves the causal chain: consumers
            # that classify failures structurally (the persistent-auth
            # phase-abort tracker walks __cause__ for typed SDK errors
            # and response-shape failures) must not be reduced to
            # substring-matching over a message that may quote
            # model/target-controlled text.
            raise RuntimeError(error_msg) from last_error

    def supports_prompt_caching_for(
        self, model_config: ModelConfig | None = None,
    ) -> bool:
        """True when cache-aligned prompt composition pays off on the
        provider serving ``model_config`` (default: the primary
        model) — i.e. placing run-stable material in the system
        prompt where the backend bills it at the cached-input rate.

        Consults ``prefers_stable_system_prefix()`` rather than the
        raw ``supports_prompt_caching()`` capability: the claudecode
        transport has no cache_control API, yet its backend
        prefix-caches byte-stable system prompts across subprocess
        calls, so composition-wise it behaves like a caching
        provider. For providers without the newer capability method,
        falls back to ``supports_prompt_caching()``."""
        cfg = model_config or self.config.primary_model
        if cfg is None:
            return False
        try:
            provider = self._get_provider(cfg)
            prefers = getattr(provider, "prefers_stable_system_prefix", None)
            if callable(prefers):
                return bool(prefers())
            return provider.supports_prompt_caching()
        except Exception:
            logger.debug(
                "supports_prompt_caching_for probe failed", exc_info=True,
            )
            return False

    def generate_structured(self, prompt: str, schema: dict[str, Any],
                           system_prompt: str | None = None,
                           task_type: str | None = None, **kwargs):
        """
        Generate structured JSON output with automatic fallback.

        Args:
            prompt: User prompt
            schema: JSON schema for expected output
            system_prompt: System prompt
            task_type: Task type for model selection
            **kwargs: Additional generation parameters
                model_config: Optional ModelConfig to override default model selection
                exclude_fallback_to: Optional set[str] of model names that
                    should NOT be selected as fallback targets. Same
                    semantics as ``generate``.

        Returns:
            StructuredResponse with result dict, raw content, cost, and metadata.
            For backwards compatibility, can be unpacked as a 2-tuple: result, raw = ...

        Thread-safe: stats tracking uses _stats_lock for concurrent access.
        """
        # Immutable repair metadata from THIS caller-owned schema, captured
        # before any provider attempt; never from a completed model response.
        format_retry_required_fields = _structured_required_field_names(schema)
        # Cost-ceiling resolution — same first-dispatch seam as
        # ``generate`` above.
        self._ensure_cost_ceiling()
        # Check budget BEFORE the cache lookup — deliberately. A cache
        # replay is free, but serving it from an exhausted client
        # would make post-exhaustion behaviour depend on what happens
        # to be cached: some calls succeed silently, others raise, and
        # loop drivers keep iterating instead of seeing the uniform
        # terminal LLMBudgetExceededError their stop contract keys on.
        # Exhaustion means STOP, not "limp through cache hits".
        if not self._check_budget(0.0 if getattr(self, "_prepared_admission_enabled", False) else 0.1):
            msg = (
                f"LLM budget exceeded: ${self.total_cost:.4f} spent > ${self.config.max_cost_per_scan:.4f} limit. "
                + _budget_remedy(self.config.max_cost_per_scan)
            )
            raise LLMBudgetExceededError(msg)

        # Degraded-mode breaker — same placement and rationale as in
        # ``generate`` above.
        from .breaker import check_degraded_mode
        check_degraded_mode()

        # Get appropriate model (priority: explicit model_config > task_type > primary)
        model_config = kwargs.pop('model_config', None)
        # See ``generate`` for the rationale on exclude_fallback_to.
        exclude_fallback_to: set[str] | None = kwargs.pop('exclude_fallback_to', None)
        if exclude_fallback_to is not None:
            exclude_fallback_to = set(exclude_fallback_to)
        # Per-call timeout retry budget — see ``generate``.
        timeout_retry_cap = _resolve_timeout_retry_cap(
            kwargs.pop('timeout_retry_cap', None),
        )
        # Telemetry label — see ``generate``.
        call_class = str(
            kwargs.pop('call_class', None) or task_type or "unclassified",
        )
        accounting_call_id = uuid4().hex
        accounting_attempt_admission = kwargs.pop("accounting_attempt_admission", None)
        accounting_attempt_validity = kwargs.pop("accounting_attempt_validity", None)
        accounting_attempt_preparation = kwargs.pop("accounting_attempt_preparation", None)
        if accounting_attempt_preparation is not None and not callable(accounting_attempt_preparation):
            raise TypeError("attempt preparation must be callable")
        accounting_attempt_observer = kwargs.pop("accounting_attempt_observer", None)
        if accounting_attempt_observer is not None and not callable(accounting_attempt_observer):
            raise TypeError("attempt observer must be callable")
        kwargs.pop("_governed_wire_token", None)
        if accounting_attempt_admission is not None and not callable(accounting_attempt_admission):
            raise TypeError("attempt admission must be callable")
        if accounting_attempt_validity is not None and not callable(accounting_attempt_validity):
            raise TypeError("attempt validity must be callable")
        accounting_work_id = str(kwargs.pop("accounting_work_id", None) or accounting_call_id)
        accounting_beneficiaries = tuple(dict.fromkeys(
            str(item) for item in kwargs.pop("accounting_beneficiaries", ())
        ))
        if not model_config:
            if task_type:
                model_config = self.config.get_model_for_task(task_type)
            else:
                model_config = self.config.primary_model

        # Same None-guard as `generate` — see comment there for the
        # full rationale. Without this, the next line crashes with
        # AttributeError on `None.max_context`.
        if model_config is None:
            msg = (
                "LLMClient.generate_structured: no model resolved "
                f"(task_type={task_type!r}, primary_model="
                f"{self.config.primary_model!r}). Construct via "
                "packages.llm_analysis.get_client (which returns None "
                "when no provider is available) or supply an explicit "
                "model_config= kwarg."
            )
            raise RuntimeError(msg)

        # Provider impls of generate_structured now accept **kwargs
        # (batch 331 — temperature plumbing). The previous warning
        # here always fired in production because every DispatchTask
        # passes `temperature=task.temperature`; downstream the kwarg
        # was dropped, so structured analysis ran at provider-default
        # temperature regardless of the task's declared value. We
        # forward kwargs to provider.generate_structured() below;
        # cache key already incorporates them via
        # `_get_structured_cache_key(... kwargs)` so two calls with
        # the same prompt + schema + model but different temperatures
        # don't collide.

        model_config = self._check_responses_route(model_config)

        # Warn if prompt likely exceeds context window (~4 chars per token)
        estimated_tokens = (len(prompt) + len(system_prompt or "")) // 4
        if estimated_tokens > model_config.max_context * 0.8:
            logger.warning(
                "Prompt ~%s tokens may exceed %s context window (%s)", estimated_tokens, model_config.model_name, model_config.max_context)

        # Check cache. Key includes schema so two callers who share a
        # prompt but ask for different output shapes don't collide.
        # Pinned to the configured first-choice model for lookup. Serving
        # identity remains in the authenticated entry for replay attribution.
        cache_key = self._get_structured_cache_key(
            prompt, system_prompt, model_config.model_name, schema, kwargs, model_config=model_config,
            fallback_exclusions=exclude_fallback_to,
        )
        # A client that records or replays the questions keeps no reviews.
        reviews = _loaded_audit_reviews() if type(self) is LLMClient else None
        if reviews is not None:
            cache_key = reviews.original_question_key(self, cache_key)
        # Per-key lock dedupes concurrent identical calls (see generate()
        # for full rationale).
        with self._key_lock(cache_key):
            cached = self._get_cached_structured_response(cache_key)
            cached_model: str | None = None
            cached_provider: str | None = None
            if cached is not None:
                # Tolerant unpack: the reader returns (result, raw,
                # serving_model, serving_provider); older stubs and
                # overrides may still return pairs or triples.
                cached_result, cached_raw = cached[0], cached[1]
                if len(cached) > 2:
                    cached_model = cached[2]
                if len(cached) > 3:
                    cached_provider = cached[3]
                # Strict schema floor applies to cache replays too —
                # entries written before the floor existed (or by an
                # older RAPTOR) may carry smuggled fields. Treat a
                # violating entry as a cache miss and regenerate.
                stale_unknown = unknown_response_fields(cached_result, schema)
                if stale_unknown:
                    logger.debug(
                        "Cached structured response rejected (unknown "
                        "fields %s) — regenerating", stale_unknown,
                    )
                    cached = None
            if (cached is not None and reviews is not None
                    and reviews.original_question_must_be_asked(self, cache_key)):
                # An audit can only use a stored answer that leads to a
                # finished review; without one the model is asked again.
                cached = None
            if cached is not None:
                serving_provider = (cached_provider or model_config.provider).lower()
                logger.debug(
                    "Using cached structured response for %s/%s", model_config.provider, model_config.model_name
                )
                with self._stats_lock:
                    self.request_count += 1
                    self.cache_hits += 1
                from core.llm.telemetry import emit as _t_emit
                _t_emit(
                    request_cache_key=_telemetry_cache_key(cache_key),
                    event="call",
                    disposition="cache_hit",
                    call_class=call_class,
                    provider=serving_provider,
                    model=cached_model or model_config.model_name,
                    structured=True,
                    cost_usd=0.0,
                    duration_s=0.0,
                )
                cached_response = StructuredResponse(
                    result=cached_result,
                    raw=cached_raw,
                    cost=0.0,
                    tokens_used=0,
                    # The SERVING model recorded at write time — a
                    # fallback-served entry must not replay as if the
                    # primary produced it. Legacy entries without the
                    # field keep the requested model's name.
                    model=cached_model or model_config.model_name,
                    # Lowercase — same normalisation as generate()'s
                    # cached path (see the comment there): a mixed-case
                    # LLMConfig provider would otherwise split
                    # cached/fresh responses into separate buckets for
                    # consumers grouping by provider.
                    provider=serving_provider,
                    duration=0.0,
                    cached=True,
                )
                # This hook can authenticate a prior original G commit, but
                # cannot infer a provider attempt from a cache hit. Unlinked
                # historical cache DATA remains ineligible; no forced replay.
                if reviews is not None:
                    reviews.original_cached_structured_return(self, cache_key, cached_response)
                return cached_response

            # Try models in order with fallback (see egress.may_take_over)
            models_to_try, kept_back = self._models_to_try(model_config, exclude_fallback_to)

            last_error = None
            key_notes: dict[str, None] = {}
            attempts_count = 0
            for model_idx, model in enumerate(models_to_try):
                if not model.enabled:
                    continue

                model_key = (model.provider, model.model_name)
                if model_key in self._daily_quota_exhausted:
                    logger.debug(
                        "Skipping %s/%s (structured) — daily quota exhausted",
                        model.provider, model.model_name,
                    )
                    continue

                attempts_count += 1

                if model_idx == 0:
                    logger.debug("Using model: %s/%s (structured)", model.provider, model.model_name)
                else:
                    logger.warning("Falling back to: %s/%s (structured)", model.provider, model.model_name)
                if model.provider.lower() == "ollama":
                    logger.warning(_OLLAMA_PRECISION_WARNING)

                timeout_failures = 0
                last_safe_e = ""
                format_retry_reminder = False
                # Clamp to at least one attempt — ``max_retries=0``
                # means "single attempt, no retries"; see ``generate``
                # above for the convention and the UnboundLocalError
                # this closes.
                for attempt in range(max(self.config.max_retries, 1)):
                    attempt_start = time.monotonic()
                    accounting_attempt_id = uuid4().hex
                    attempt_response_started = None
                    # Attempt-local spend signal: a stale stamp from an
                    # earlier dispatcher-routed success must not veto
                    # THIS attempt's failure (hookless transports have
                    # no request-hook reset of their own).
                    _clear_attempt_spend_signal()
                    prepared_hold: dict[str, Any] = {"outer_error": None, "attempt_start": attempt_start}
                    prepared_mode = getattr(self, "_prepared_admission_enabled", False)
                    try:
                        if attempt > 0:
                            # DEBUG, not INFO — see ``generate`` above
                            # for the same noise-vs-signal rationale.
                            logger.debug("Retrying %s/%s (attempt %d/%d)", model.provider, model.model_name, attempt + 1, self.config.max_retries)

                        provider = self._get_provider(model)

                        # See `generate` for the acquire/reconcile rationale —
                        # same race shape applies to structured calls.
                        # History-sized reservation: overshoot bounded
                        # by one call's estimate error.
                        # Non-dollar governor first (see generate()).
                        if (accounting_attempt_observer is not None or accounting_attempt_preparation is not None) and not prepared_mode:
                            raise LLMCallAdmissionRefused("original attempt observation requires prepared admission")
                        if not prepared_mode:
                            if accounting_attempt_validity is not None and accounting_attempt_validity() is not True:
                                raise LLMCallAdmissionRefused("owned model attempt validity refused")
                            if accounting_attempt_admission is not None and accounting_attempt_admission() is not True:
                                raise LLMCallAdmissionRefused("owned model attempt refused")
                            self._check_governor()
                        identity = dict(call_id=accounting_call_id, attempt_id=accounting_attempt_id,
                            work_id=accounting_work_id, beneficiaries=accounting_beneficiaries,
                            call_class=call_class, provider=model.provider, model=model.model_name)
                        reservation = 0.0 if prepared_mode else self._attempt_cost_reservation(call_class, provider, kwargs)
                        if not prepared_mode and not self._acquire_budget(reservation):
                            msg = (
                                f"LLM budget exceeded: ${self.total_cost:.4f} spent "
                                f"+ ${reservation:.4f} estimated > "
                                f"${self.config.max_cost_per_scan:.4f} limit. "
                                + _budget_remedy(self.config.max_cost_per_scan)
                            )
                            raise LLMBudgetExceededError(msg)

                        # Capture cost before call
                        cost_before = provider.total_cost
                        tokens_before = provider.total_tokens
                        # Token-split + prompt-cache counters, diffed
                        # after the call. Providers return a bare
                        # (result, raw) tuple on some paths, so the
                        # per-call usage has to come from the
                        # aggregate counters track_usage maintains.
                        in_before = _safe_counter(
                            provider, "total_input_tokens")
                        out_before = _safe_counter(
                            provider, "total_output_tokens")
                        cread_before = _safe_counter(
                            provider, "total_cache_read_tokens")
                        cwrite_before = _safe_counter(
                            provider, "total_cache_write_tokens")

                        # monotonic() — wall clock can jump under NTP/DST.
                        t_start = time.monotonic()
                        provider_kwargs = dict(kwargs)
                        attempt_system_prompt = system_prompt
                        if format_retry_reminder:
                            # Preserve the original formatter's USER prompt and
                            # source digest. Only fixed machine-owned format
                            # metadata enters SYSTEM; quote this actual body.
                            attempt_system_prompt = (
                                (system_prompt + "\n\n" if system_prompt else "")
                                + _STRUCTURED_FORMAT_RETRY_REMINDER
                                + format_retry_required_fields)
                        if isinstance(provider, LLMProvider):
                            provider_kwargs["_governed_single_attempt"] = True
                        if prepared_mode:
                            result_tuple, reservation = self._dispatch_prepared_attempt(provider, "generate_structured",
                                (prompt, schema, attempt_system_prompt), provider_kwargs, identity, prepared_hold,
                                attempt_admission=accounting_attempt_admission,
                                attempt_validity=accounting_attempt_validity,
                                attempt_observer=accounting_attempt_observer,
                                attempt_preparation=accounting_attempt_preparation)
                        else:
                            self._persist_attempt_admission(reservation,
                                call_id=accounting_call_id, attempt_id=accounting_attempt_id,
                                work_id=accounting_work_id, beneficiaries=accounting_beneficiaries,
                                call_class=call_class, provider=model.provider, model=model.model_name)
                            try:
                                result_tuple = provider.generate_structured(prompt, schema, attempt_system_prompt, **provider_kwargs)
                            except Exception as error:
                                attempt_response_started = self._fail_budget_attempt(reservation, error,
                                    call_id=accounting_call_id, attempt_id=accounting_attempt_id,
                                    work_id=accounting_work_id, beneficiaries=accounting_beneficiaries,
                                    call_class=call_class, provider=model.provider, model=model.model_name)
                                raise
                        duration = time.monotonic() - t_start

                        # Calculate cost delta
                        cost_delta = provider.total_cost - cost_before
                        tokens_delta = provider.total_tokens - tokens_before
                        in_delta = max(
                            0, _safe_counter(
                                provider, "total_input_tokens",
                            ) - in_before)
                        out_delta = max(
                            0, _safe_counter(
                                provider, "total_output_tokens",
                            ) - out_before)
                        cread_delta = max(
                            0, _safe_counter(
                                provider, "total_cache_read_tokens",
                            ) - cread_before)
                        cwrite_delta = max(
                            0, _safe_counter(
                                provider, "total_cache_write_tokens",
                            ) - cwrite_before)

                        # Exact per-call usage reported by the provider
                        # takes precedence over the aggregate-counter
                        # deltas above: the provider counters are SHARED
                        # across parallel workers, so a before/after
                        # diff swallows every concurrent call's spend
                        # and multiply-books the same money into this
                        # ledger (observed live: a run's real spend
                        # enforced as budget-exhausted, terminating it
                        # at 25/40 reviews with 62% of the cap
                        # unspent). Deltas remain the fallback for
                        # legacy providers that return no usage.
                        _pc_cost = float(
                            getattr(result_tuple, "cost", 0.0) or 0.0)
                        _pc_tokens = int(
                            getattr(result_tuple, "tokens_used", 0) or 0)
                        _pc_reported = getattr(result_tuple, "usage_reported", None) is True
                        prepared_total = self._prepared_token_total(result_tuple) if prepared_mode else None
                        prepared_known = prepared_mode and _pc_reported and prepared_total is not None
                        if _pc_reported or _pc_cost > 0 or _pc_tokens > 0:
                            cost_delta = _pc_cost
                            tokens_delta = _pc_tokens
                            in_delta = int(getattr(
                                result_tuple, "input_tokens", 0) or 0)
                            out_delta = int(getattr(
                                result_tuple, "output_tokens", 0) or 0)
                            cread_delta = int(getattr(
                                result_tuple, "cache_read_tokens", 0) or 0)
                            cwrite_delta = int(getattr(
                                result_tuple, "cache_write_tokens", 0) or 0)
                        if prepared_mode and not prepared_known:
                            cost_delta = 0.0
                            tokens_delta = in_delta = out_delta = cread_delta = cwrite_delta = 0
                            self._pend_prepared_usage(prepared_hold, outcome_event="call")
                        elif prepared_known and prepared_total is not None:
                            tokens_delta = prepared_total

                        # Govern the same per-call usage selected for accounting,
                        # not a shared counter delta from concurrent calls.
                        if not prepared_mode:
                            self._record_governed_tokens(tokens_delta)

                        # Reconcile reservation → actual. Skip the
                        # reservation cancel when cost-tracking is
                        # disabled (see ``generate`` for the rationale).
                        # sanitize_cost at the write — same non-finite
                        # ledger defence as ``generate``.
                        from core.llm.cost import sanitize_cost
                        cost_delta = sanitize_cost(cost_delta)
                        if prepared_known:
                            self._settle_prepared_usage(prepared_hold, cost=cost_delta,
                                tokens_in=in_delta, tokens_out=out_delta, tokens_total=tokens_delta)
                        with self._stats_lock:
                            if not prepared_mode and self.config.enable_cost_tracking:
                                self.total_cost += cost_delta - reservation
                                self._inflight_budget_reserve = max(
                                    0.0, getattr(self, "_inflight_budget_reserve", 0.0) - reservation)
                            elif not prepared_mode:
                                self.total_cost += cost_delta
                            self.request_count += 1
                            if task_type:
                                self.task_type_costs[task_type] = self.task_type_costs.get(task_type, 0.0) + cost_delta
                        if not prepared_mode or prepared_known:
                            self._note_call_cost(call_class, cost_delta)
                        if not prepared_mode:
                            self._persist_attempt_usage(accounting_attempt_id,
                                cost_usd=cost_delta if _pc_reported or _pc_cost > 0 or _pc_tokens > 0 else None,
                                tokens_in=in_delta, tokens_out=out_delta, tokens_total=tokens_delta)

                        logger.debug("Structured generation successful: %s/%s (tokens: %s, cost: $%.4f, duration: %.1fs)", model.provider, model.model_name, tokens_delta, cost_delta, duration)

                        result_dict, raw = result_tuple
                        # Strict schema floor — mandatory last hop for
                        # every structured response. Provider-side
                        # constrained decoding guarantees shape but not
                        # the rejection of smuggled extra fields; a
                        # hijacked model (or a provider silently
                        # ignoring the schema) could otherwise pass
                        # unrequested keys into downstream consumers.
                        # A violation is treated exactly like a
                        # malformed response: raised into the retry /
                        # fallback loop below, recorded against the
                        # model's schema-validity scorecard cell.
                        # Open-ended shapes must be exempted explicitly
                        # (``additionalProperties: true`` or
                        # ``_OPEN_SCHEMA_SIGNATURES`` in
                        # core.llm.response_validation).
                        unknown = unknown_response_fields(result_dict, schema)
                        if unknown:
                            msg = (
                                f"structured response carried fields "
                                f"outside the requested schema: {unknown}"
                            )
                            raise SchemaUnknownFieldError(msg)
                        # Lift the resolved snapshot the provider attached
                        # (StructuredResponse carries it; a bare-tuple return
                        # yields None — alias-only, never guessed).
                        resolved = getattr(result_tuple, "resolved_model", None)
                        structured_response = StructuredResponse(
                            result=result_dict,
                            raw=raw,
                            cost=cost_delta,
                            tokens_used=tokens_delta,
                            model=model.model_name,
                            # Lowercase — keeps cached and fresh
                            # structured responses in the same
                            # provider bucket (matches the providers'
                            # own ``config.provider.lower()``).
                            provider=model.provider.lower(),
                            duration=duration,
                            resolved_model=resolved,
                            input_tokens=in_delta,
                            output_tokens=out_delta,
                            cache_read_tokens=cread_delta,
                            cache_write_tokens=cwrite_delta,
                            usage_reported=prepared_known if prepared_mode else getattr(result_tuple, "usage_reported", None),
                        )
                        self._record_fired_model(
                            model.provider, model.model_name, resolved,
                            "primary" if model_idx == 0 else "fallback",
                        )
                        self._record_usage(
                            model.model_name,
                            cost=cost_delta,
                            tokens=tokens_delta,
                            input_tokens=in_delta,
                            output_tokens=out_delta,
                            duration_s=duration,
                        )
                        from core.llm.telemetry import emit as _t_emit
                        _t_emit(
                            request_cache_key=_telemetry_cache_key(cache_key),
                            event="call",
                            billing_state=("unknown" if prepared_mode and not prepared_known else
                                           "reported" if _pc_reported or _pc_cost > 0 or _pc_tokens > 0 else "estimated"),
                            reservation_usd=reservation if prepared_mode and not prepared_known else 0.0,
                            reservation_tokens=prepared_hold.get("tokens", 0) if prepared_mode and not prepared_known else 0,
                            tokens_total=tokens_delta,
                            disposition="ok",
                            call_class=call_class,
                            provider=model.provider.lower(),
                            model=model.model_name,
                            structured=True,
                            attempt=attempt + 1,
                            call_id=accounting_call_id,
                            attempt_id=accounting_attempt_id,
                            work_id=accounting_work_id,
                            beneficiaries=accounting_beneficiaries,
                            timeout_retries=timeout_failures,
                            duration_s=round(duration, 3),
                            cost_usd=cost_delta,
                            http_version=_transport_http_version(),
                            tokens_in=in_delta,
                            tokens_out=out_delta,
                            cache_read_tokens=cread_delta,
                            cache_write_tokens=cwrite_delta,
                        )
                        # Degraded-mode breaker — same seam as
                        # ``generate``: successes dilute the window.
                        from .breaker import note_llm_outcome
                        note_llm_outcome("ok")
                        # Schema reliability signal — the response parsed and
                        # matched the schema (otherwise we'd be in the except
                        # branch). Recorded under _structured at flush time.
                        self._record_schema_validity(model.model_name, success=True)
                        # Cache before returning so repeated identical calls
                        # short-circuit the provider entirely. Cache key is
                        # tied to model_config (the first-choice model), so
                        # a fallback's output is filed under the original
                        # request's identity — matches generate()'s behaviour.
                        try:
                            stored = reviews is not None and reviews.original_answer_stored(
                                self, cache_key, structured_response)
                        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
                            raise
                        except Exception as error:
                            # The answer is paid for: no fault here may repeat the call.
                            logger.debug("answer of a review not stored", exc_info=True)
                            if reviews is not None:
                                reviews.say_answer_not_kept(self, error)
                            stored = True
                        if not stored:
                            self._save_structured_to_cache(cache_key, structured_response)
                        try:
                            if reviews is not None:
                                reviews.original_uncached_cache_written(self, cache_key, structured_response)
                        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
                            raise
                        except Exception:
                            # Optional association DATA cannot retry an
                            # already-settled original SDK completion.
                            logger.debug("original cache association unavailable",exc_info=True)
                        if attempt > 0:
                            logger.info(
                                "%s/%s recovered after %d attempt(s) "
                                "(structured)",
                                model.provider, model.model_name,
                                attempt + 1,
                            )
                        if accounting_attempt_observer is not None:
                            from types import MappingProxyType
                            try:
                                accounting_attempt_observer("response", self, MappingProxyType(dict(identity)),
                                    _attempt_response_observation(structured_response, "structured"))
                            except (LLMBudgetExceededError, LLMCallAdmissionRefused):
                                # Preserve the original typed stop after already-settled usage.
                                raise
                            except Exception:
                                # Native return/accounting already succeeded:
                                # optional DATA retention cannot trigger retry.
                                logger.debug("owned response observation unavailable", exc_info=True)
                        return structured_response

                    except (LLMBudgetExceededError, LLMCallAdmissionRefused, LLMAuthPersistentError) as error:
                        prepared_hold["outer_error"] = error
                        # Terminal for the run — re-raise past the
                        # blanket handler so typed callers see it.
                        # See ``generate`` above for the rationale.
                        raise
                    except Exception as e:  # noqa: BLE001
                        prepared_hold["outer_error"] = e
                        attempt_response_started = prepared_hold.get("response_started", attempt_response_started)
                        last_error = e
                        key_note = _sanitize_log_message(missing_key_note(model, e))
                        if key_note:
                            key_notes[key_note] = None
                        # Schema reliability signal — only record the model as
                        # schema-failing when the error class points at a
                        # response-shape problem (parse / schema-mismatch /
                        # validation), not at infra (network 5xx, timeouts,
                        # quota) or model/account boundaries (refusals,
                        # auth, budget aborts, empty content — each keeps
                        # its own disposition). Otherwise we'd attribute
                        # those as this model's schema unreliability and
                        # the SCHEMA_VALID cell would drift to nonsense.
                        if _is_response_shape_failure(e):
                            self._record_schema_validity(model.model_name, success=False)

                        if getattr(e, "status_code", None) == 429:
                            from core.llm.throttle import broadcast_rate_limit
                            broadcast_rate_limit()

                        if _is_daily_quota_error(e):
                            self._daily_quota_exhausted.add(model_key)
                            from core.security.log_sanitisation import (
                                escape_nonprintable as _esc,
                            )
                            logger.warning(
                                "Daily quota exhausted for %s/%s — "
                                "skipping for remainder of session",
                                _esc(model.provider), _esc(model.model_name),
                            )
                            break
                        if _is_quota_error(e):
                            quota_guidance = _get_quota_guidance(model.model_name, model.provider)
                            # escape_nonprintable on provider/model
                            # — config-loaded strings, could carry
                            # ANSI/BIDI/control bytes from a hostile
                            # models.json edit. Defence in depth.
                            from core.security.log_sanitisation import (
                                escape_nonprintable as _esc,
                            )
                            logger.warning(
                                "Quota error for %s/%s:%s",
                                _esc(model.provider), _esc(model.model_name),
                                _esc(quota_guidance),
                            )

                        # Broader sanitisation — same rationale as the
                        # ``generate`` retry loop above.
                        from core.security.log_sanitisation import (
                            escape_nonprintable as _esc_np,
                        )
                        from core.security.redaction import (
                            redact_secrets as _redact,
                        )
                        _safe_e = _esc_np(_redact(str(e)))[:1024]
                        last_safe_e = _safe_e
                        # Same level selector as the ``generate`` retry
                        # loop above: timeout-class failures WARN per
                        # attempt (each burned the full read budget —
                        # the observed 50-minute silent stall was on
                        # THIS path: the review/audit calls that
                        # motivated the carve-out are structured
                        # calls); everything else stays DEBUG,
                        # collapsed to one WARNING per retry sequence.
                        _attempt_log = (
                            logger.warning if is_timeout_error(e)
                            else logger.debug
                        )
                        _attempt_log(
                            "Attempt %d/%d failed for %s/%s after "
                            "%.0fs: %s",
                            # Denominator mirrors the loop's own
                            # max(..., 1) clamp — max_retries=0 means
                            # "single attempt", not "Attempt 1/0".
                            attempt + 1, max(self.config.max_retries, 1),
                            _esc_np(model.provider),
                            _esc_np(model.model_name),
                            time.monotonic() - attempt_start, _safe_e,
                        )

                        # Spend-aware gate BEFORE the generic retry
                        # policy — same contract (and same honest
                        # "consumed" disposition on the telemetry row)
                        # as ``generate`` above.
                        _veto = _consumed_attempt_veto(
                            e, model.provider, model.model_name,
                            response_started=attempt_response_started,
                        )
                        _disposition = (
                            "consumed" if _veto is not None
                            else _failure_disposition(e)
                        )

                        # Same paid-usage attribution as the generate
                        # loop above — the structured path is where
                        # the observed burn shapes (truncation,
                        # thinking-only max_tokens) actually live.
                        _paid_cost, _paid_in, _paid_out = (
                            _billed_failure_usage(e)
                        )
                        if _paid_in + _paid_out > 0 and not prepared_hold.get("failure_handled") and not prepared_hold.get("settled"):
                            self._record_governed_tokens(_paid_in + _paid_out)
                        from core.llm.telemetry import emit as _t_emit
                        _t_emit(
                            request_cache_key=_telemetry_cache_key(cache_key),
                            event="attempt_failed",
                            billing_state=("unknown" if any(
                                row["attempt_id"] == accounting_attempt_id
                                for row in self.pending_usage_reservations
                            ) else "reported" if _reported_failure_cost(e) is not None else "unreported"),
                            reservation_usd=next((
                                row["reservation_usd"] for row in self.pending_usage_reservations
                                if row["attempt_id"] == accounting_attempt_id
                            ), 0.0),
                            disposition=_disposition,
                            call_class=call_class,
                            provider=model.provider.lower(),
                            model=model.model_name,
                            structured=True,
                            attempt=attempt + 1,
                            call_id=accounting_call_id,
                            attempt_id=accounting_attempt_id,
                            work_id=accounting_work_id,
                            beneficiaries=accounting_beneficiaries,
                            duration_s=round(
                                time.monotonic() - attempt_start, 3),
                            http_version=_transport_http_version(),
                            error=_safe_e[:200],
                            **(
                                {
                                    "cost_usd": _paid_cost,
                                    "tokens_in": _paid_in,
                                    "tokens_out": _paid_out,
                                }
                                if _paid_cost > 0 or _paid_out > 0
                                else {}
                            ),
                        )
                        # Degraded-mode breaker — same seam and same
                        # label discipline as the ``generate`` loop.
                        from .breaker import note_llm_outcome
                        note_llm_outcome(_disposition)

                        from .openai_responses import ResponsesRefusalError
                        from .response_validation import _ModelRefusalError
                        if isinstance(e, (_ModelRefusalError, ResponsesRefusalError)):
                            raise
                        if _veto is not None:
                            last_error = _veto
                            break

                        shape_retry = (prepared_mode and (
                            _is_governed_structured_shape_retry(e)
                            or _is_completed_fallback_schema_failure(e)))
                        if not (_is_retryable_error(e) or shape_retry):
                            logger.info("Non-retryable error — skipping remaining retries for %s/%s", model.provider, model.model_name)
                            break

                        if is_timeout_error(e):
                            timeout_failures += 1
                            if timeout_failures > timeout_retry_cap:
                                logger.info(
                                    "Timeout retry cap (%d) reached for "
                                    "%s/%s — skipping remaining retries",
                                    timeout_retry_cap,
                                    model.provider, model.model_name,
                                )
                                break

                        # A completed typed shape failure may buy only an
                        # already-governed next attempt, never an SDK re-ask.
                        # No completion, exception text or source field is copied.
                        format_retry_reminder = (
                            shape_retry
                            and _instructor_typed_causes(e) in (None, ())
                            and (system_prompt is None or type(system_prompt) is str))

                        if attempt < self.config.max_retries - 1:
                            delay = min(self.config.retry_delay * (2 ** attempt), 30)
                            logger.debug("Retrying in %ss...", delay)
                            time.sleep(delay)
                    finally:
                        self._guard_prepared_failure(prepared_hold)

                logger.warning(
                    "%s/%s: structured generation giving up after %d "
                    "failed attempt(s), trying next model. "
                    "Last error: %s%s",
                    model.provider, model.model_name, attempt + 1,
                    last_safe_e or "(not recorded)", "".join(key_notes),
                )

            # All models in tier failed
            _prov = model_config.provider.lower()
            if _prov == "ollama":
                tier = "local (Ollama)"
            elif _prov.startswith("claudecode"):
                tier = "claude CLI"
            elif is_local_main_model(model_config):
                tier = "local"
            else:
                tier = "cloud"
            error_msg = f"Structured generation failed for all {tier} models (tried {attempts_count} model(s))."

            if last_error and _is_quota_error(last_error):
                error_msg += _get_quota_guidance(model_config.model_name, model_config.provider)
                error_msg += f"\nProvider message: {_sanitize_log_message(str(last_error))}"
            elif last_error:
                error_msg += f"\nLast error: {_sanitize_log_message(str(last_error))}"
                if tier == "local (Ollama)":
                    error_msg += f"\n→ Check Ollama server: {_ollama_check_url()}"
                elif tier == "claude CLI":
                    error_msg += (
                        "\n→ claude CLI transport — the cause is in the "
                        "error above (timeout / per-call budget / CLI "
                        "failure), not API keys. Verify `claude -p` works."
                    )
                else:
                    error_msg += "\n→ Inspect the reported cause and selected model configuration"
            else:
                error_msg += "\nNo enabled models available in this tier."
                if tier == "local (Ollama)":
                    error_msg += f"\n→ Check Ollama server: {_ollama_check_url()}"
                elif tier == "claude CLI":
                    error_msg += (
                        "\n→ claude CLI transport — the cause is in the "
                        "error above (timeout / per-call budget / CLI "
                        "failure), not API keys. Verify `claude -p` works."
                    )
                else:
                    error_msg += "\n→ Inspect the reported cause and selected model configuration"

            error_msg += "".join(key_notes)
            error_msg += self._local_only_note(models_to_try, kept_back)

            logger.error(error_msg)
            # ``from last_error`` preserves the causal chain: consumers
            # that classify failures structurally (the persistent-auth
            # phase-abort tracker walks __cause__ for typed SDK errors
            # and response-shape failures) must not be reduced to
            # substring-matching over a message that may quote
            # model/target-controlled text.
            raise RuntimeError(error_msg) from last_error

    def get_stats(self) -> dict[str, Any]:
        """Get usage statistics with per-provider, per-task-type, and token split breakdowns."""
        provider_stats = {}
        # Snapshot under the lock: ``_get_provider`` inserts into
        # ``self.providers`` under ``_stats_lock`` from concurrent
        # dispatch threads, so iterating the live dict here can raise
        # RuntimeError("dictionary changed size during iteration")
        # when progress reporting polls stats mid-run.
        with self._stats_lock:
            providers_snapshot = list(self.providers.items())
        for key, provider in providers_snapshot:
            avg_duration = (provider.total_duration / provider.call_count
                           if provider.call_count > 0 else 0.0)
            pstat: dict[str, Any] = {
                "call_count": provider.call_count,
                "total_tokens": provider.total_tokens,
                "input_tokens": provider.total_input_tokens,
                "output_tokens": provider.total_output_tokens,
                "total_cost": provider.total_cost,
                "total_duration": round(provider.total_duration, 2),
                "avg_duration": round(avg_duration, 2),
            }
            if provider.total_cache_read_tokens or provider.total_cache_write_tokens:
                pstat["cache_read_tokens"] = provider.total_cache_read_tokens
                pstat["cache_write_tokens"] = provider.total_cache_write_tokens
            provider_stats[key] = pstat

        with self._stats_lock:
            stats = {
                "total_requests": self.request_count,
                "total_cost": self.total_cost,
                # Same figures enforcement gates on — cap minus any
                # held reserve, spend as max(client, provider ledger).
                # ``cap - total_cost`` overstated admissible headroom
                # whenever the provider ledger led or a reserve was
                # held.
                "budget_remaining": (
                    self._effective_cap_locked()
                    - self._effective_spent_locked()
                ),
                "providers": provider_stats,
                "task_type_costs": dict(self.task_type_costs),
                "prepared_resource_admission": {
                    "enabled": getattr(self, "_prepared_admission_enabled", False),
                    "usd_tracking": self.config.enable_cost_tracking,
                    "inflight_reserved_tokens": sum(row["tokens"] for row in
                        getattr(self, "_prepared_resource_reservations", {}).values()),
                    "pending_reserved_tokens": sum(row.get("reservation_tokens", 0) for row in
                        getattr(self, "_pending_usage_reservations", {}).values()),
                    "inflight_reserved_usd": sum(row["usd"] for row in
                        getattr(self, "_prepared_resource_reservations", {}).values() if row["tracking"]),
                    "pending_reserved_usd": sum(row["reservation_usd"] for row in
                        getattr(self, "_pending_usage_reservations", {}).values()),
                },
                "attempt_accounting_recovery": {
                    "status": ("incomplete" if getattr(self, "_attempt_recovery_gap", None)
                               else "ready" if getattr(self, "_attempt_reservation_store", None) is not None
                               else "unavailable"),
                    "reason": (getattr(self, "_attempt_recovery_gap", None)
                               or (None if getattr(self, "_attempt_reservation_store", None) is not None
                                   else "lifecycle_not_bound")),
                },
            }
            if self.cache_hits:
                stats["cache_hits"] = self.cache_hits
            if self.cache_tamper_events:
                stats["cache_tamper_events"] = self.cache_tamper_events
            return stats



def _capture_original_native_generation_delegates():
    # Captured by the actual SDK module loader, before user callbacks can
    # replace public instance/class methods. This is not a reflection sandbox.
    from types import MethodType
    native_class=LLMClient
    generate=native_class.generate
    structured=native_class.generate_structured
    structured_code=structured.__code__
    def original_structured_code():
        return structured_code
    def original_delegate(client,method):
        if type(client) is not native_class or type(method) is not str:
            raise LLMCallAdmissionRefused("original native SDK client unavailable")
        function=generate if method=="generate" else structured if method=="generate_structured" else None
        if function is None or native_class.__dict__.get(method) is not function:
            raise LLMCallAdmissionRefused("original native SDK class delegate changed")
        state=object.__getattribute__(client,"__dict__")
        if (type(state) is not dict or any(type(key) is not str for key in state)
                or method in state):
            raise LLMCallAdmissionRefused("original native SDK instance delegate changed")
        return MethodType(function,client)
    return original_delegate,original_structured_code

(_original_native_generation_delegate,
 _original_native_structured_generation_code)=_capture_original_native_generation_delegates()
del _capture_original_native_generation_delegates
