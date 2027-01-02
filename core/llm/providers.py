"""
LLM Provider Implementations — OpenAI SDK + Anthropic SDK + Gemini SDK + Instructor

Native SDKs where available: Anthropic SDK for Anthropic, google-genai
for Gemini (with OpenAI shim fallback), and OpenAI SDK for everything else.
Instructor is used for structured output when available, with a universal
JSON-in-prompt fallback for providers that lack native structured support.
"""

import hashlib
import json
import os
import random
import re
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from inspect import isclass
from typing import TYPE_CHECKING, Any, ClassVar

if TYPE_CHECKING:
    from pydantic import BaseModel

from core.json import dumps_canonical, dumps_display
from core.logging import get_logger

from .budget_errors import LLMCallAdmissionRefused
from .cc_adapter import strip_json_fences
from .config import ModelConfig, _openai_uses_dispatcher
from .response_validation import _llm_truncation_error as _llm_truncation_error
from .model_capabilities import (
    _CLAUDE_VERSION_RE as _CLAUDE_VERSION_RE,
    _TEMPERATURE_DEPRECATED_FROM as _TEMPERATURE_DEPRECATED_FROM,
    _THINKING_SHARES_OUTPUT_FROM as _THINKING_SHARES_OUTPUT_FROM,
    supports_temperature as supports_temperature,
    thinking_shares_output_budget as thinking_shares_output_budget,
)

# Wire-shape types for tool-use turn primitive. These live in
# ``core.llm.tool_use.types`` (zero dependencies on this module);
# importing them here doesn't create a cycle.
from .tool_use.types import (
    CacheControl,
    Message,
    StopReason,
    StreamChunk,
    TextBlock,
    ToolCall,
    ToolDef,
    ToolResult,
    TurnResponse,
)

# Shared default for ``turn()``-family signatures (B008): CacheControl
# is a frozen dataclass, so one instance is safe to share.
_DEFAULT_CACHE_CONTROL = CacheControl()

from .response_validation import _ModelRefusalError

logger = get_logger()

# Lock-guarded like the sibling warn-once latches in this module —
# an unlocked check-then-add only risks a duplicate warning, but the
# latch discipline should not vary by site.
_ZERO_PRICE_WARNED: set[str] = set()
_ZERO_PRICE_WARNED_LOCK = threading.Lock()

# Instructor resilience: allow this many consecutive failures before
# permanently disabling tool-use structured output for a provider.
# A single transient error (dispatcher startup race, network hiccup)
# won't kill Instructor for the rest of the session.
_INSTRUCTOR_MAX_CONSEC_FAILURES = 3


def _chat_refusal_error(completion: object) -> _ModelRefusalError | None:
    """Classify received Chat metadata without inspecting generated prose."""
    choices = getattr(completion, "choices", None)
    if not isinstance(choices, (list, tuple)) or not choices:
        return None
    choice = choices[0]
    message = getattr(choice, "message", None)
    if getattr(message, "refusal", None):
        return _ModelRefusalError("Model refused request", completion)
    if getattr(choice, "finish_reason", None) == "content_filter":
        return _ModelRefusalError("Response blocked by content filter", completion)
    return None

def _instructor_refusal_stop(exc: Exception) -> str | None:
    """Stop reason when an instructor failure is really a model refusal.

    A hard refusal on the tool-use leg surfaces as tool args missing
    every field: the API ends the turn with ``stop_reason="refusal"``
    and no tool call, instructor parses ``{}``, and the resulting
    exception reads like a schema-validation flake — so instructor
    burns its re-asks against a model boundary an identical retry
    cannot move (observed live: 4 attempts per call, all ``{}``, then
    the JSON fallback got the explicit refusal on the same content).
    The raw completions ride on ``InstructorRetryException``
    (``last_completion`` + ``failed_attempts[*].completion``); any of
    them carrying a refusal stop reason makes the whole call a model
    boundary, not a shape failure. ``getattr``-probed so non-instructor
    exceptions fall through untouched.
    """
    completions = [getattr(exc, "last_completion", None)]
    completions.extend(getattr(attempt, "completion", None) for attempt in getattr(exc, "failed_attempts", None) or ())
    for completion in completions:
        if getattr(completion, "stop_reason", None) == "refusal":
            return "refusal"
    return None



def _attach_billed_usage(
    err: BaseException,
    *,
    cost_usd: float,
    tokens_in: int,
    tokens_out: int,
    tokens_total: int | None = None,
    usage_reported: bool | None = None,
) -> None:
    """Stamp what a FAILED attempt already paid onto the exception.

    A response the shape guards reject (empty content, thinking-only,
    output truncation) is still a completed, billed generation. The
    provider ledger books that money (``track_usage`` at the guard),
    but per-attempt ATTRIBUTION — which call class, which telemetry
    row — only travels on the exception: the client's attempt-failure
    handler reads these attributes to put the paid token counts and
    cost on the ``attempt_failed`` record. Without them a burn loop
    (every call failing the same way) is invisible in the per-call
    ledger: each row reads $0 while the run bleeds full-price calls.
    Attribute names are read chain-walked, so wrappers that re-raise
    ``from`` the original keep the attribution.
    """
    if usage_reported is not None:
        err._llm_usage_reported = usage_reported  # type: ignore[attr-defined]
    if usage_reported is False:
        return
    total = int(tokens_in or 0) + int(tokens_out or 0) if tokens_total is None else tokens_total
    if type(total) is not int or total < int(tokens_in or 0) + int(tokens_out or 0):
        raise ValueError("invalid reported attempt token total")
    err.billed_cost_usd = float(cost_usd or 0.0)  # type: ignore[attr-defined]
    err.billed_tokens_in = int(tokens_in or 0)  # type: ignore[attr-defined]
    err.billed_tokens_out = int(tokens_out or 0)  # type: ignore[attr-defined]
    err.billed_tokens_total = total  # type: ignore[attr-defined]


def _protected_stream_failure(error: BaseException) -> BaseException | None:
    """Find original control-flow/budget failures masked by SDK cleanup.

    Inspect exception objects, never message text. Builtin descriptors retain
    causal context even when a cleanup error suppresses traceback rendering.
    The bounded walk is cycle-safe and does not read or alter resource state.
    """
    from .budget_errors import LLMBudgetExceededError, _exception_chain, is_budget_exceeded_error

    pending = [error]
    seen: set[int] = set()
    while pending and len(seen) < 32:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if not isinstance(current, Exception):
            return current
        for name in ("__cause__", "__context__"):
            linked = BaseException.__dict__[name].__get__(current, BaseException)
            if isinstance(linked, BaseException):
                pending.append(linked)
    # Budget stops obey the original visible chain and its task/shape barriers.
    # Require a typed candidate before consulting the legacy text fallback.
    for candidate in _exception_chain(error):
        if isinstance(candidate, LLMBudgetExceededError):
            return candidate if is_budget_exceeded_error(error) else None
    return None


def _instructor_truncation_stop(exc: Exception) -> str | None:
    """Stop reason when an instructor failure is really output truncation.

    Instructor raises ``IncompleteOutputException`` when the completion
    ends with ``stop_reason="max_tokens"``: the tool-use args were cut
    mid-JSON by the output token budget, not malformed by the model.
    Left in the generic funnel, that read as instructor unreliability —
    a strike toward the instructor-disable cap (three truncations in a
    row disabled instructor for the session) plus a JSON-fallback
    re-send of the same content at the SAME ``max_tokens``, which
    re-truncates deterministically: one more paid call whose failure
    then surfaced as a parse/validation error instead of the real
    condition. Same detection contract as
    :func:`_instructor_refusal_stop` — probe the raw completions riding
    the exception (``last_completion`` +
    ``failed_attempts[*].completion``) for a length-limit stop reason;
    ``getattr``-probed so non-instructor exceptions fall through
    untouched. The exception type itself is a definitional truncation
    signal, so it matches even when no completion is attached.
    """
    completions = [getattr(exc, "last_completion", None)]
    completions.extend(getattr(attempt, "completion", None) for attempt in getattr(exc, "failed_attempts", None) or ())
    for completion in completions:
        stop = getattr(completion, "stop_reason", None)
        if stop in ("max_tokens", "length"):
            return str(stop)
    if type(exc).__name__ == "IncompleteOutputException":
        return "max_tokens"
    return None


# Package roots whose exception classes come from an HTTP / SDK
# transport layer. Used to decide whether an exception MESSAGE is
# trustworthy evidence about the API's behaviour (status codes,
# rate-limit vocabulary) — see ``is_api_transport_exception``.
_TRANSPORT_EXC_MODULE_ROOTS: frozenset[str] = frozenset({
    "openai", "anthropic", "google", "httpx", "httpcore",
    "requests", "urllib3", "aiohttp", "ssl", "socket",
})


def is_api_transport_exception(exc: BaseException) -> bool:
    """Whether *exc* originates from an HTTP/SDK transport layer.

    Message sniffing for quota / rate-limit / auth vocabulary is only
    meaningful on transport errors. A validation/shape exception (e.g.
    pydantic ``ValidationError``) embeds the model's raw output in its
    message — a ``429`` or ``rate limit`` inside it describes the
    CONTENT of a completed, recoverable generation, not the API's
    status, and must not be routed as a quota boundary.

    Public: every classifier whose verdict can disable, demote, or
    latch-out a transport (retry kill, session-wide model skip,
    ``budget``/``quota`` dispositions) gates its message arms on this
    predicate so model-echoed content cannot steer model selection.
    """
    if getattr(exc, "status_code", None) is not None:
        return True
    if isinstance(exc, (ConnectionError, TimeoutError, OSError)):
        return True
    # Explicit opt-in for RAPTOR's own transport-boundary exception
    # types (e.g. ``cc_adapter.CCTransportError``, which relays the
    # claude CLI's error envelope): a class-level marker, set by code,
    # never derivable from message content.
    if getattr(exc, "is_api_transport", False) is True:
        return True
    module_root = (type(exc).__module__ or "").split(".")[0]
    return module_root in _TRANSPORT_EXC_MODULE_ROOTS


class TransportRelayError(RuntimeError):
    """RuntimeError shape whose message RELAYS a transport exception.

    Wrap sites that re-shape a raw SDK/socket exception into the
    ``RuntimeError`` convention (e.g. ``_convert_stream_failure``)
    would otherwise strip the transport provenance the message-based
    classifiers now require — a genuine mid-stream billing error would
    become inert. Raise this ONLY when the wrapped source passed
    ``is_api_transport_exception``; never for messages that embed
    model-generated content.
    """

    is_api_transport = True


def _safe_float(value: Any, *, default: float) -> float:
    """`float(value)` with all error paths collapsed to `default`.

    The CC subprocess envelope nominally returns numeric `cost_usd` /
    `_tokens`, but a future CC change or an upstream parser bug could
    surface a string like `"1.23abc"`, `"NaN"`, `True`, `None`, or
    even a dict. Pre-fix `float(parsed.get("cost_usd") or 0.0)`
    raised ValueError on the non-numeric-string case mid-stack and
    aborted the entire turn. Track the failure in debug logs so a
    real upstream regression is visible without crashing the run.

    Delegates to :func:`core.llm.coerce.to_float_safe` with a CC-
    envelope-specific ``on_error`` so the debug log line stays
    scoped to this producer.
    """
    from core.llm.coerce import to_float_safe

    def _log(v, d) -> None:
        logger.debug(
            "CC envelope: non-numeric cost/tokens value %r — using %r",
            v, d,
        )

    return to_float_safe(value, default=default, on_error=_log)


def _safe_int(value: Any, *, default: int) -> int:
    """Same as `_safe_float` for int conversion."""
    from core.llm.coerce import to_int_safe

    def _log(v, d) -> None:
        logger.debug(
            "CC envelope: non-int tokens value %r — using %r", v, d,
        )

    return to_int_safe(value, default=default, on_error=_log)


def _endpoint_display(api_base: str | None) -> str:
    """Loggable form of a provider ``api_base``.

    Loopback endpoints print verbatim (diagnostic, not sensitive);
    anything remote collapses to a placeholder so operator-private
    inference endpoints (e.g. a remote Ollama server selected via
    OLLAMA_HOST) never reach logs — the project invariant is that a
    remote endpoint location is never disclosed in code, comments,
    or logs.
    """
    if not api_base:
        return "default"
    from core.llm.egress import url_is_loopback
    return api_base if url_is_loopback(api_base) else "[REMOTE-ENDPOINT]"


def _redact_endpoint(text: str, api_base: str | None) -> str:
    """Strip a remote ``api_base``'s host from *text* before logging.

    SDK / httpx exception bodies routinely embed the request URL.
    For a loopback base that is harmless; for a remote base it would
    write the endpoint location into WARNING-level logs and
    ``error_message`` fields that flow into shareable reports (same
    invariant as :func:`_endpoint_display`). Replaces the netloc
    (host:port) first, then the bare hostname, so partial forms are
    caught too.
    """
    if not text or not api_base:
        return text
    from urllib.parse import urlsplit

    from core.llm.egress import url_is_loopback
    if url_is_loopback(api_base):
        return text
    try:
        parts = urlsplit(api_base if "://" in api_base else f"//{api_base}")
    except ValueError:
        return text
    for token in (parts.netloc, parts.hostname):
        if token:
            text = text.replace(token, "[REMOTE-ENDPOINT]")
    return text


# Snapshot already-known canonical selection separately from public overrides.
# Unresolved SDKs still undergo a real import, only at explicit feature demand.
from . import detection as _sdk_detection
_SDK_UNRESOLVED = object()
_SDK_CANONICAL = {
    name: vars(_sdk_detection).get(name, _sdk_detection._SDK_AVAILABILITY.get(name, _SDK_UNRESOLVED))
    for name in ("ANTHROPIC_SDK_AVAILABLE", "OPENAI_SDK_AVAILABLE")
}
_SDK_IMPORT_NAMES = {name: _sdk_detection._SDK_IMPORTS[name] for name in _SDK_CANONICAL}
_SDK_DEMAND_LOCK = threading.RLock()
_SDK_PUBLIC_EXPORT_POSITION = len([name for name in globals() if not name.startswith("_")])


def _canonical_sdk_available(name):
    with _SDK_DEMAND_LOCK:
        value = _SDK_CANONICAL[name]
        if value is _SDK_UNRESOLVED:
            import importlib
            try:
                importlib.import_module(_SDK_IMPORT_NAMES[name])
            except ImportError as error:
                _sdk_detection.logger.debug("%s SDK probe failed: %s", _SDK_IMPORT_NAMES[name], error)
                value = False
            else:
                value = True
            _SDK_CANONICAL[name] = value
        return value


def _provider_sdk_available(name):
    # False and None are intentional public overrides, not cache misses.
    if name not in globals():
        globals()[name] = _canonical_sdk_available(name)
    return globals()[name]


def _provider_sdk_object(name):
    with _SDK_DEMAND_LOCK:
        if name not in globals():
            flag = "OPENAI_SDK_AVAILABLE" if name == "OpenAI" else "ANTHROPIC_SDK_AVAILABLE"
            if name in ("OpenAI", "anthropic") and not _canonical_sdk_available(flag):
                raise NameError(f"name {name!r} is not defined")
            if name == "OpenAI":
                from openai import OpenAI as value
            elif name == "anthropic":
                import anthropic as value
            else:
                raise AttributeError(name)
            globals()[name] = value
        return globals()[name]


def _provider_compat_alias(name):
    with _SDK_DEMAND_LOCK:
        if name not in globals():
            if name == "ClaudeProvider":
                flag = "ANTHROPIC_SDK_AVAILABLE"
            elif name in ("OpenAIProvider", "OllamaProvider"):
                flag = "OPENAI_SDK_AVAILABLE"
            else:
                raise AttributeError(name)
            original = _SDK_PROVIDER_CLASSES[name]
            globals()[name] = original if _canonical_sdk_available(flag) else type(name, (), {})
        return globals()[name]


def _genai_available():
    if "GENAI_SDK_AVAILABLE" not in globals():
        globals()["GENAI_SDK_AVAILABLE"] = _sdk_detection._sdk_available("GENAI_SDK_AVAILABLE")
    return globals()["GENAI_SDK_AVAILABLE"]


def _genai_for_use():
    if "_genai_module" not in globals():
        from google import genai
        globals()["_genai_module"] = genai
    return globals()["_genai_module"]


def _instructor_for_use():
    if "instructor" not in globals():
        import instructor as module
        globals()["instructor"] = module
    return globals()["instructor"]


def _instructor_available():
    if "INSTRUCTOR_AVAILABLE" not in globals():
        try:
            _instructor_for_use()
        except ImportError:
            globals()["INSTRUCTOR_AVAILABLE"] = False
        else:
            globals()["INSTRUCTOR_AVAILABLE"] = True
    return globals()["INSTRUCTOR_AVAILABLE"]


def __getattr__(name):
    if name in _SDK_CANONICAL:
        return _provider_sdk_available(name)
    if name in ("ClaudeProvider", "OpenAIProvider", "OllamaProvider"):
        return _provider_compat_alias(name)
    if name in ("OpenAI", "anthropic"):
        flag = "OPENAI_SDK_AVAILABLE" if name == "OpenAI" else "ANTHROPIC_SDK_AVAILABLE"
        if _canonical_sdk_available(flag):
            return _provider_sdk_object(name)
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    if name == "GENAI_SDK_AVAILABLE":
        return _genai_available()
    if name == "_genai_module" and _genai_available():
        return _genai_for_use()
    if name == "__all__":
        _instructor_available()
        try:
            _instructor_for_use()
        except ImportError:
            pass
        names = list(_PUBLIC_EXPORTS)
        sdk_names = ["ANTHROPIC_SDK_AVAILABLE", "OPENAI_SDK_AVAILABLE"]
        if _canonical_sdk_available("OPENAI_SDK_AVAILABLE"):
            _provider_sdk_object("OpenAI")
            sdk_names.append("OpenAI")
        if _canonical_sdk_available("ANTHROPIC_SDK_AVAILABLE"):
            _provider_sdk_object("anthropic")
            sdk_names.append("anthropic")
        names[_SDK_PUBLIC_EXPORT_POSITION:_SDK_PUBLIC_EXPORT_POSITION] = sdk_names
        for alias in ("ClaudeProvider", "OpenAIProvider", "OllamaProvider"):
            _provider_compat_alias(alias)
            names.append(alias)
        position = names.index("LLMResponse")
        if "instructor" in globals():
            names.insert(position, "instructor")
            position += 1
        names.insert(position, "INSTRUCTOR_AVAILABLE")
        if "GENAI_SDK_AVAILABLE" not in names:
            names.append("GENAI_SDK_AVAILABLE")
        globals()["__all__"] = names
        return names
    if name == "INSTRUCTOR_AVAILABLE":
        return _instructor_available()
    if name == "instructor":
        try:
            return _instructor_for_use()
        except ImportError as error:
            raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from error
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | set(_SDK_CANONICAL) | {"ClaudeProvider", "OpenAIProvider", "OllamaProvider",
                                                     "GENAI_SDK_AVAILABLE", "INSTRUCTOR_AVAILABLE", "__all__"})

@dataclass
class LLMResponse:
    """Standardised LLM response."""
    content: str
    model: str
    provider: str
    tokens_used: int
    cost: float
    finish_reason: str
    input_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    duration: float = 0.0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    # The concrete model snapshot the provider actually served, lifted from
    # the SDK response when it exposes one (e.g. alias "gemini-2.5-pro" →
    # "gemini-2.5-pro-002"). None when the provider doesn't surface it — the
    # provenance manifest then records the alias only, never a guess.
    resolved_model: str | None = None
    usage_reported: bool | None = None


@dataclass
class StructuredResponse:
    """Response from generate_structured() with metadata.

    Iterable for backwards compatibility: result, raw = response
    """
    result: dict[str, Any]
    raw: str
    cost: float = 0.0
    tokens_used: int = 0
    model: str = ""
    provider: str = ""
    duration: float = 0.0
    cached: bool = False
    # Token split + prompt-cache counters. Populated by the provider
    # from the SDK response's per-call usage when available; the
    # LLMClient falls back to aggregate provider-counter deltas ONLY
    # when a provider returns no per-call figures (bare-tuple legacy
    # paths) — counter deltas are racy under parallel workers, so
    # they are best-effort: 0 when the provider surfaces no usage.
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    # Concrete model snapshot the provider served (see LLMResponse.resolved_model).
    resolved_model: str | None = None
    usage_reported: bool | None = None

    def __iter__(self):
        """Allow unpacking as 2-tuple for backwards compatibility."""
        return iter((self.result, self.raw))

    def as_pair(self) -> tuple[dict[str, Any], str]:
        """Explicit ``(result, raw)`` unwrap — the same pair the
        2-tuple compatibility unpack yields, without relying on
        ``__iter__`` at the call site."""
        return (self.result, self.raw)


def _prepared_wire_kwargs(kwargs: dict[str, Any]) -> dict[str, Any]:
    """Carry the owned attempt to its request hook, never in the body."""
    token = kwargs.get("_governed_wire_token")
    if token is None:
        return {}
    if not isinstance(token, str) or not token:
        raise TypeError("prepared model attempt token must be a nonempty string")
    from .prepared_admission import WIRE_HEADER
    return {"extra_headers": {WIRE_HEADER: token}}


def _sdk_usage_reported(usage: Any, input_field: str, output_field: str) -> bool:
    """Missing or malformed SDK usage is distinct from a reported zero."""
    if usage is None:
        return False
    try:
        raw_values = [getattr(usage, key, None) for key in (input_field, output_field)]
        values: list[int] = []
        for value in raw_values:
            if type(value) is not int or value < 0:
                return False
            values.append(value)
        for key in ("thinking_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"):
            value = getattr(usage, key, None)
            if value is not None and (type(value) is not int or value < 0):
                return False
        expected_total = sum(values)
        if input_field == "input_tokens":
            expected_total += sum(getattr(usage, key, 0) or 0 for key in (
                "thinking_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"))
        else:
            for details_name, count_name, bound in (
                ("prompt_tokens_details", "cached_tokens", values[0]),
                ("completion_tokens_details", "reasoning_tokens", values[1]),
            ):
                details = getattr(usage, details_name, None)
                count = getattr(details, count_name, None)
                if count is not None and (type(count) is not int or not 0 <= count <= bound):
                    return False
        total = getattr(usage, "total_tokens", None)
        if total is not None and (type(total) is not int or total < expected_total):
            return False
        for detail_key, count_key in (("completion_tokens_details", "reasoning_tokens"),
                                      ("prompt_tokens_details", "cached_tokens")):
            detail = getattr(usage, detail_key, None)
            value = getattr(detail, count_key, None)
            if value is not None and (type(value) is not int or value < 0):
                return False
        return True
    except Exception:
        return False


def _extract_resolved_model(raw: Any) -> str | None:
    """Best-effort: the concrete model id from a provider SDK response object.

    Providers are configured with floating aliases ("gemini-2.5-pro"); the SDK
    response usually echoes the snapshot the provider actually served
    ("gemini-2.5-pro-002"). That snapshot is the only honest record of *which*
    model ran, so we lift it when present. Returns None when the SDK doesn't
    surface it — callers then fall back to the alias and never fabricate a
    snapshot. Never raises; provenance must not break a generation.
    """
    if raw is None:
        return None
    # OpenAI / litellm / Anthropic SDK response objects expose `.model`;
    # Google genai exposes `.model_version`.
    for attr in ("model", "model_version"):
        try:
            value = getattr(raw, attr, None)
        except Exception:  # noqa: BLE001 — SDK response shims may raise anything
            value = None
        if isinstance(value, str) and value:
            return value
    return None


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""

    def __init__(self, config: ModelConfig) -> None:
        import threading
        self.config = config
        self.total_tokens = 0
        self.total_input_tokens = 0
        self.total_output_tokens = 0
        self.total_cost = 0.0
        self.call_count = 0
        self.total_duration = 0.0
        self.total_cache_read_tokens = 0
        self.total_cache_write_tokens = 0
        self._usage_lock = threading.Lock()

    @abstractmethod
    def generate(self, prompt: str, system_prompt: str | None = None,
                 **kwargs) -> LLMResponse:
        """Generate completion from the model."""

    @abstractmethod
    def generate_structured(self, prompt: str, schema: dict[str, Any],
                           system_prompt: str | None = None,
                           **kwargs) -> "StructuredResponse":
        """Generate structured output matching the provided schema.

        Returns a ``StructuredResponse`` (which unpacks as a ``(result, raw)``
        2-tuple via ``__iter__`` for backwards compatibility, and carries the
        resolved model snapshot).

        ``**kwargs`` accepts per-call generation overrides — most
        notably ``temperature``. Pre-fix the abstract signature did
        NOT accept kwargs, so callers passing
        ``provider.generate_structured(prompt, schema, sp,
        temperature=0.2)`` would TypeError, forcing
        ``LLMClient.generate_structured`` to drop the kwarg with a
        warning. The result: every task's `task.temperature` was
        silently ignored on the structured-output path while
        appearing to be honoured on the freeform path. Concrete
        impls should prefer
        ``kwargs.get("temperature", self.config.temperature)``.
        """

    # ------------------------------------------------------------------
    # Tool-use primitives — opt-in per provider.
    # ------------------------------------------------------------------
    #
    # Single-turn round-trip used by the agentic ``ToolUseLoop``
    # runner in :mod:`core.llm.tool_use.loop`. Providers that natively
    # support tool / function calling override :meth:`turn` and flip
    # :meth:`supports_tool_use` to ``True``. Providers that can't
    # (e.g., :class:`ClaudeCodeProvider`'s subprocess dispatcher) keep
    # the defaults — calling :meth:`turn` raises ``NotImplementedError``.
    #
    # This is the same shape the now-retired ``ToolUseProvider``
    # Protocol had; absorbing it onto :class:`LLMProvider` removes the
    # parallel hierarchy + duplicate Anthropic SDK wiring that
    # ``AnthropicToolUseProvider`` introduced.

    def supports_tool_use(self) -> bool:
        """``True`` when the bound model accepts tool/function-call
        schemas in requests AND emits structured calls in responses.
        Default ``False``; concrete providers override."""
        return False

    def supports_prompt_caching(self) -> bool:
        """``True`` for providers with a per-region cache breakpoint
        mechanism (Anthropic). The :class:`ToolUseLoop` only forwards
        :class:`CacheControl` when this returns True; other providers
        receive the struct but ignore it."""
        return False

    def prefers_stable_system_prefix(self) -> bool:
        """``True`` when composing run-stable material into the system
        prompt pays off on this transport.

        Distinct from :meth:`supports_prompt_caching`, which is about
        the *request API* (can the caller place cache_control
        breakpoints). A transport can lack that API yet still benefit
        from byte-stable system prompts because its backend does
        server-side prefix caching — the claudecode subprocess is the
        canonical case. Default: same answer as
        ``supports_prompt_caching`` (a cache-breakpoint API implies
        stable prefixes pay off)."""
        return self.supports_prompt_caching()

    def supports_parallel_tools(self) -> bool:
        """``True`` when the provider can return multiple
        :class:`ToolCall` blocks in one assistant turn AND the loop
        can dispatch them in parallel. The loop dispatches
        sequentially today regardless — informational flag for v1."""
        return False

    def context_window(self) -> int:
        """Total tokens the model accepts. Drives the loop's context-
        policy enforcement. Sourced from :mod:`core.llm.model_data`
        by default; raises ``KeyError`` on unknown models so
        misconfiguration surfaces immediately."""
        from .model_data import context_window_for
        return context_window_for(self.config.model_name)

    def estimate_tokens(self, text: str) -> int:
        """Cheap pre-flight token estimator. Default heuristic
        (4 chars/token) is good enough for the loop's context-policy
        gate; providers with a real tokenizer can override for
        accuracy."""
        return max(len(text) // 4, 1)

    def price_per_million(self) -> tuple[float, float]:
        """``(input_per_million_usd, output_per_million_usd)`` for the
        bound model. Cache-read / cache-write multipliers — when
        relevant — are applied inside :meth:`compute_cost`, not here."""
        from .model_data import price_for
        return price_for(self.config.model_name, default=(0.0, 0.0))

    def compute_cost(self, response: TurnResponse) -> float:
        """USD cost of ``response`` given the bound model's pricing.

        If ``response.cost_usd`` is already populated (some providers
        — e.g., Claude Code via the synthesis fallback — surface the
        exact envelope cost), that value is returned directly so the
        loop's budget tracking matches the provider's own ledger.
        Otherwise: standard input/output tokens at the model's per-M
        rates, ignoring cache fields. Anthropic overrides to add the
        documented 1.25× cache-write and 0.1× cache-read multipliers.
        """
        if response.cost_usd is not None:
            return response.cost_usd
        in_per_m, out_per_m = self.price_per_million()
        if (
            in_per_m == 0.0 and out_per_m == 0.0
            and (response.input_tokens or response.output_tokens)
        ):
            with _ZERO_PRICE_WARNED_LOCK:
                first = self.config.model_name not in _ZERO_PRICE_WARNED
                _ZERO_PRICE_WARNED.add(self.config.model_name)
            if first:
                logger.warning(
                    "no pricing for model %s — cost tracking disabled, "
                    "max_cost_usd budget cap will not trigger",
                    self.config.model_name,
                )
        return (
            response.input_tokens * in_per_m
            + response.output_tokens * out_per_m
        ) / 1_000_000.0

    def turn(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef],
        *,
        system: str | None = None,
        max_tokens: int = 4096,
        cache_control: CacheControl = _DEFAULT_CACHE_CONTROL,
        **provider_specific: Any,
    ) -> TurnResponse:
        """Send one round-trip with tool/function-call schemas.

        Default implementation raises ``NotImplementedError`` —
        providers that can do tool-use override this method. Callers
        that need to gate behaviour use :meth:`supports_tool_use`.
        """
        msg = (
            f"{type(self).__name__} does not support tool-use; "
            f"check ``supports_tool_use()`` before calling ``turn()``"
        )
        raise NotImplementedError(msg)

    def supports_streaming(self) -> bool:
        """``True`` when ``turn_stream()`` yields real-time chunks
        from the provider's API rather than wrapping ``turn()``."""
        return False

    def turn_stream(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef],
        *,
        system: str | None = None,
        max_tokens: int = 4096,
        cache_control: CacheControl = _DEFAULT_CACHE_CONTROL,
        **provider_specific: Any,
    ) -> Iterator[StreamChunk]:
        """Streaming variant of :meth:`turn`.

        Default implementation wraps ``turn()`` — all chunks arrive
        in one burst with no real-time benefit. Providers with native
        streaming override both this and :meth:`supports_streaming`.
        """
        response = self.turn(
            messages, tools, system=system,
            max_tokens=max_tokens, cache_control=cache_control,
            **provider_specific,
        )
        for block in response.content:
            if isinstance(block, TextBlock):
                yield StreamChunk(type="text_delta", text=block.text)
            elif isinstance(block, ToolCall):
                yield StreamChunk(
                    type="tool_call_start",
                    tool_call_id=block.id,
                    tool_call_name=block.name,
                )
                if block.input:
                    yield StreamChunk(
                        type="tool_call_delta",
                        tool_call_id=block.id,
                        tool_call_input_delta=json.dumps(block.input),
                    )
                yield StreamChunk(
                    type="tool_call_end", tool_call_id=block.id,
                )
        yield StreamChunk(
            type="usage",
            input_tokens=response.input_tokens,
            output_tokens=response.output_tokens,
            cache_read_tokens=response.cache_read_tokens,
            cache_write_tokens=response.cache_write_tokens,
        )
        yield StreamChunk(type="done", stop_reason=response.stop_reason)

    def _convert_stream_failure(self, exc: Exception) -> RuntimeError:
        """Convert a raw SDK/socket exception from a streaming turn
        into the ``RuntimeError`` shape the non-streaming paths raise.

        A mid-stream disconnect otherwise escapes the generator as a
        raw transport exception. The message is sanitised the same way
        the non-streaming error handlers sanitise theirs (SDK bodies
        can echo auth headers, the prompt, and the request URL, plus
        control bytes that forge log/terminal output) and keeps the
        original text so message-based classifiers (credit exhaustion,
        rate-limit vocabulary) still see it. When the source exception
        is transport-corroborated, the wrapper is a
        ``TransportRelayError`` so that corroboration survives the
        re-shaping — the classifiers' message arms are transport-gated.
        """
        primary = _protected_stream_failure(exc)
        if primary is not None:
            raise primary
        from core.security.log_sanitisation import sanitise_for_terminal
        from core.security.redaction import redact_secrets
        detail = sanitise_for_terminal(redact_secrets(_redact_endpoint(
            str(exc), getattr(self.config, "api_base", None),
        )), max_len=512)
        exc_cls = (
            TransportRelayError if is_api_transport_exception(exc)
            else RuntimeError
        )
        return exc_cls(
            f"stream failed mid-turn ({type(exc).__name__}): {detail}"
        )

    def track_usage(self, tokens: int, cost: float,
                    input_tokens: int = 0, output_tokens: int = 0,
                    duration: float = 0.0,
                    cache_read_tokens: int = 0,
                    cache_write_tokens: int = 0) -> None:
        """Track token usage, cost, and call duration (thread-safe).

        ``sanitize_cost`` at the write: this ledger is the budget
        enforcement floor (``max(total_cost, provider_spend)``), and a
        single NaN booked here makes every budget comparison False.
        """
        from core.llm.cost import sanitize_cost
        with self._usage_lock:
            self.total_tokens += tokens
            self.total_input_tokens += input_tokens
            self.total_output_tokens += output_tokens
            self.total_cache_read_tokens += cache_read_tokens
            self.total_cache_write_tokens += cache_write_tokens
            self.total_cost += sanitize_cost(cost)
            self.call_count += 1
            self.total_duration += duration
        logger.debug("LLM usage: %s tokens, $%.4f (total: %s tokens, $%.4f)", tokens, cost or 0.0, self.total_tokens, self.total_cost)

    def _calculate_cost_split(self, input_tokens: int, output_tokens: int,
                              thinking_tokens: int = 0,
                              cache_read_tokens: int = 0,
                              cache_write_tokens: int = 0) -> float:
        """Calculate cost using split input/output pricing.

        Thinking/reasoning tokens are billed at the output rate on all
        providers (OpenAI, Google, Anthropic).

        When ``cache_read_tokens`` or ``cache_write_tokens`` are non-zero,
        Anthropic cache multipliers (0.1x read, 1.25x write at the input
        rate) are applied. Non-Anthropic providers never pass these so
        the cost formula stays unchanged for them.

        Pre-fix the unknown-model fallback returned 0.0 silently when
        `cost_per_1k_tokens` was also 0 (the dataclass default). For
        a model name absent from `MODEL_COSTS` AND no caller-supplied
        rate, every call recorded $0 cost. Budget caps that depended
        on cumulative cost were silently defeated — the model burned
        tokens forever without tripping the cap. Operators saw
        "current cost: $0.00" and assumed nothing was being spent.

        Warn-once per model when the fallback rate is 0 so the
        operator gets ONE log line per unknown model, not a flood.
        Use a class-level set so the warn-once persists across
        instances of the same provider.
        """
        from .model_data import resolve_model_costs
        # Same four-step normalisation chain as ``context_window_for``:
        # exact -> dated alias -> bedrock strip -> both. Pre-fix the
        # bedrock steps were missing here, so a Bedrock-form id
        # (``anthropic.claude-fable-5``) resolved limits but NOT
        # rates and fell into the $0 unknown-model path — budget caps
        # silently unenforced for every Bedrock-routed model.
        rates = resolve_model_costs(self.config.model_name)
        if not rates:
            rate = self.config.cost_per_1k_tokens or 0.0
            # ``math.isclose`` with abs_tol collapses ±epsilon to
            # "zero" — pre-fix ``rate == 0.0`` missed the warning
            # when ``cost_per_1k_tokens`` was a computed near-zero
            # float (e.g. a tiny config value or arithmetic result
            # that didn't land exactly on the int representation).
            import math
            if math.isclose(rate, 0.0, abs_tol=1e-12):
                self._warn_unknown_model_once(self.config.model_name)
            return ((input_tokens + output_tokens + thinking_tokens) / 1000) * rate
        base = (
            (input_tokens / 1000) * rates["input"]
            + ((output_tokens + thinking_tokens) / 1000) * rates["output"]
        )
        if cache_read_tokens or cache_write_tokens:
            from .model_data import (
                ANTHROPIC_CACHE_READ_MULTIPLIER,
                ANTHROPIC_CACHE_WRITE_MULTIPLIER,
            )
            base += (cache_read_tokens / 1000) * rates["input"] * ANTHROPIC_CACHE_READ_MULTIPLIER
            base += (cache_write_tokens / 1000) * rates["input"] * ANTHROPIC_CACHE_WRITE_MULTIPLIER
        return base

    # Class-level (NOT instance-level) so we warn once per model name
    # across the whole process, even when callers create fresh
    # provider instances per request (a common pattern in the agentic
    # dispatch path).
    _warned_unknown_models: ClassVar[set] = set()
    _warned_unknown_models_lock = threading.Lock()

    @classmethod
    def _warn_unknown_model_once(cls, model_name: str) -> None:
        with cls._warned_unknown_models_lock:
            if model_name in cls._warned_unknown_models:
                return
            cls._warned_unknown_models.add(model_name)
        logger.warning(
            "cost tracking: model %r not in MODEL_COSTS and no cost_per_1k_tokens set — every call records $0. Budget caps based on cumulative cost are NOT enforced for this model. Add a rate to model_data.MODEL_COSTS or pass cost_per_1k_tokens to the LLMConfig.", model_name
        )

    def _init_instructor(self, make_client) -> None:
        """Shared Instructor wiring for SDK-backed providers.

        ``make_client`` builds the instructor-wrapped client when the
        library is installed; otherwise structured output uses the
        JSON-in-prompt fallback (warned once at construction).
        """
        self.instructor_client = None
        self._instructor_consec_failures = 0
        self._instructor_lock = threading.Lock()
        if _instructor_available():
            self.instructor_client = make_client()
        else:
            logger.warning(
                "Instructor not installed — structured output will use JSON-in-prompt fallback. "
                "For more reliable structured output: pip install instructor"
            )

    def _note_instructor_success(self) -> None:
        """Reset the consecutive-failure counter after a good call."""
        with self._instructor_lock:
            self._instructor_consec_failures = 0

    def _note_instructor_failure(self, exc: Exception) -> None:
        """Count a consecutive Instructor failure; disable at the cap.

        A single transient error (dispatcher startup race, network
        hiccup) must not kill Instructor for the session — only
        ``_INSTRUCTOR_MAX_CONSEC_FAILURES`` in a row do. The disable
        is permanent for this provider instance: callers fall back to
        JSON-in-prompt for the rest of the session (there is no
        re-enable/backoff mechanism).
        """
        with self._instructor_lock:
            self._instructor_consec_failures += 1
            consec = self._instructor_consec_failures
        # redact_secrets + endpoint scrub, not just escape: this
        # funnel catches bare SDK exceptions whose bodies can echo
        # Authorization / x-api-key headers, the prompt, and the
        # request URL — same treatment as the generate() handlers.
        from core.security.log_sanitisation import escape_nonprintable as _esc
        from core.security.redaction import redact_secrets as _redact
        detail = _esc(_redact(_redact_endpoint(
            str(exc), getattr(self.config, "api_base", None),
        )))[:512]
        logger.warning(
            "Instructor structured generation failed for %s/%s (%d/%d). "
            "Exception (%s): %s",
            self.config.provider, self.config.model_name,
            consec, _INSTRUCTOR_MAX_CONSEC_FAILURES,
            type(exc).__name__, detail,
        )
        if consec >= _INSTRUCTOR_MAX_CONSEC_FAILURES:
            logger.warning(
                "Instructor disabled for %s/%s after %d consecutive failures",
                self.config.provider, self.config.model_name,
                consec,
            )
            self.instructor_client = None

    @staticmethod
    def _instructor_exception_route(exc: Exception) -> str:
        """Route an instructor-funnel failure by the failure taxonomy.

        Returns ``"fallback"`` when the JSON-in-prompt fallback is a
        sensible next step (shape/library failures — a different
        sampling may succeed), or a boundary label (``"blocked"``,
        ``"auth"``, ``"quota"``) for failures where instantly
        re-sending the SAME payload is wasteful or harmful:

        - refusals / content-filter blocks: a model boundary — an
          identical re-send cannot change the outcome and burns money
        - auth errors (401/403): every re-send fails identically
        - rate limits (429): the client's retry loop applies backoff;
          an instant fallback re-send hammers the limiter with zero
          backoff

        Boundary failures re-raise to the client's retry policy and do
        NOT count toward the instructor-disable strike counter — they
        say nothing about instructor's reliability.
        """
        from core.llm.structured_call import (
            RATE_LIMIT_KEYWORDS_RE,
            is_auth_error_text,
            is_content_filter_text,
        )
        # SDKs can wrap a local prepared-admission refusal as a connection
        # error. It is neither a provider outage nor an Instructor strike.
        # Only causal exception types count; model-chosen text never does.
        from core.llm.budget_errors import (
            LLMBudgetExceededError, LLMCallAdmissionRefused, _exception_chain,
        )
        from core.llm.response_validation import SchemaUnknownFieldError
        for error in _exception_chain(exc):
            if isinstance(error, (LLMBudgetExceededError, LLMCallAdmissionRefused)):
                return "owner_stop"
            if (isinstance(error, (SchemaUnknownFieldError, json.JSONDecodeError))
                    or type(error).__name__ == "ValidationError"):
                break
        text = str(exc)
        if is_content_filter_text(text):
            return "blocked"
        type_name = type(exc).__name__
        lowered = text.lower()
        # Message sniffing is restricted to transport-layer exception
        # types. A pydantic ValidationError's message embeds the raw
        # model output — a "429" or "rate limit" in there is model
        # CONTENT from a completed generation (a recoverable shape
        # failure the JSON fallback can fix), not an API status;
        # routing it as a boundary skipped the fallback entirely.
        # Type-name and status-code checks stay unconditional — those
        # attributes only exist on real SDK exceptions.
        transport = is_api_transport_exception(exc)
        # Quota before auth: AUTH_KEYWORDS_RE deliberately covers
        # billing vocabulary ("quota", "rate limit"), so the
        # rate-limit check must win for the label to be honest.
        if (
            getattr(exc, "status_code", None) == 429
            or "RateLimitError" in type_name
            or (transport and (
                # Anchored 429 (RATE_LIMIT_KEYWORDS_RE) — even
                # transport messages embed unrelated numerics (ports,
                # byte counts, httpx-decoded body fragments), so a
                # bare "429" substring misroutes. The word-shaped
                # quota arms stay as-is.
                RATE_LIMIT_KEYWORDS_RE.search(text)
                or "rate limit" in lowered
                or ("quota" in lowered and "exceeded" in lowered)
            ))
        ):
            return "quota"
        if "AuthenticationError" in type_name or (
            transport and is_auth_error_text(text)
        ):
            return "auth"
        return "fallback"

    def _book_instructor_failure_usage(
        self, exc: Exception, duration: float,
    ) -> None:
        """Book the spend of a failed instructor call.

        A pydantic-validation failure happens AFTER a completed (paid)
        API generation; instructor attaches the last completion to its
        retry exceptions. Without this, the failed attempt's spend
        reached neither ledger — the client books nothing on failure
        and relies on the provider ledger as the failed-attempt floor.
        Handles both OpenAI- and Anthropic-shaped usage objects; never
        raises.
        """
        try:
            completion = getattr(exc, "last_completion", None)
            usage = getattr(completion, "usage", None)
            openai_usage = getattr(usage, "prompt_tokens", None) is not None
            input_field, output_field = (("prompt_tokens", "completion_tokens") if openai_usage
                                         else ("input_tokens", "output_tokens"))
            if not _sdk_usage_reported(usage, input_field, output_field):
                setattr(exc, "_llm_usage_reported", False)
                return
            input_tokens = getattr(usage, "prompt_tokens", None)
            if input_tokens is None:
                input_tokens = getattr(usage, "input_tokens", 0)
            output_tokens = getattr(usage, "completion_tokens", None)
            if output_tokens is None:
                output_tokens = getattr(usage, "output_tokens", 0)
            input_tokens = int(input_tokens or 0)
            output_tokens = int(output_tokens or 0)
            thinking_tokens = 0 if openai_usage else int(getattr(usage, "thinking_tokens", 0) or 0)
            cache_read = 0 if openai_usage else int(getattr(usage, "cache_read_input_tokens", 0) or 0)
            cache_write = 0 if openai_usage else int(getattr(usage, "cache_creation_input_tokens", 0) or 0)
            total = input_tokens + output_tokens + thinking_tokens + cache_read + cache_write
            if total <= 0:
                _attach_billed_usage(exc, cost_usd=0, tokens_in=0, tokens_out=0,
                                     tokens_total=0, usage_reported=True)
                return
            cost = self._calculate_cost_split(input_tokens, output_tokens, thinking_tokens,
                cache_read_tokens=cache_read, cache_write_tokens=cache_write)
            self.track_usage(
                total, cost,
                input_tokens, output_tokens, duration,
                cache_read_tokens=cache_read, cache_write_tokens=cache_write,
            )
            # Per-attempt attribution for the telemetry row — the
            # ledger booking above is aggregate-only and cannot say
            # WHICH call class paid (see _attach_billed_usage).
            _attach_billed_usage(
                exc, cost_usd=cost, tokens_in=input_tokens,
                tokens_out=output_tokens + thinking_tokens, tokens_total=total, usage_reported=True,
            )
        except Exception as book_exc:  # noqa: BLE001 — best-effort booking
            logger.debug(
                "instructor failure usage booking skipped: %s", book_exc,
            )

    def _structured_fallback(self, prompt: str, schema: dict[str, Any],
                             pydantic_model, system_prompt: str | None = None,
                             timeout_s: float | None = None,
                             max_tokens: int | None = None,
                             temperature: float | None = None,
                             _governed_wire_token: str | None = None,
                             ) -> StructuredResponse:
        """
        Universal fallback: ask for JSON in the prompt, validate
        with Pydantic. Works with any LLM that can produce JSON.
        Usage is tracked by self.generate() — no double counting.
        ``timeout_s`` is the caller's per-call ceiling, forwarded to
        ``generate`` (providers without per-request timeout support
        ignore it there). ``max_tokens`` / ``temperature`` are the
        caller's sizing parameters — forwarded so the fallback re-send
        runs at the caller's sizing, not the config defaults (a caller
        that raised ``max_tokens`` for a long structured response
        otherwise gets a fallback that truncates at the default).
        ``None`` means "not overridden" and leaves ``generate``'s own
        config-default resolution in effect.
        """
        schema_json = dumps_display(schema)
        schema_block = (
            f"\n\n## Output format\n"
            f"Respond with JSON matching this schema:\n"
            f"```json\n{schema_json}\n```\n"
            f"Return ONLY valid JSON, no other text."
        )
        augmented_system = (
            (system_prompt or "") + schema_block
        )
        gen_kwargs: dict[str, Any] = {"timeout_s": timeout_s}
        if max_tokens is not None:
            gen_kwargs["max_tokens"] = max_tokens
        if temperature is not None:
            gen_kwargs["temperature"] = temperature
        if _governed_wire_token is not None:
            gen_kwargs["_governed_wire_token"] = _governed_wire_token
        response = self.generate(prompt, augmented_system, **gen_kwargs)
        if response.finish_reason in ("max_tokens", "length"):
            # RuntimeError, not json.JSONDecodeError: the client's
            # retry loop treats JSON decode failures as retryable, but
            # an identical retry at the same max_tokens re-truncates
            # deterministically — up to max_retries paid calls for the
            # same guaranteed failure. Non-retryable, matching the
            # Gemini native structured truncation guard. The message
            # keeps the "truncated (output token limit" phrasing the
            # audit orchestrator's _classify_error keys on.
            msg = (
                "Response truncated (output token limit reached, "
                f"finish_reason={response.finish_reason})"
            )
            err = _llm_truncation_error(msg)
            # generate() completed and already booked this call on the
            # provider ledger — no re-track here; the stamp only
            # carries per-attempt attribution to the telemetry row.
            _attach_billed_usage(
                err,
                cost_usd=getattr(response, "cost", 0.0),
                tokens_in=getattr(response, "input_tokens", 0),
                tokens_out=(
                    (getattr(response, "output_tokens", 0) or 0)
                    + (getattr(response, "thinking_tokens", 0) or 0)
                ),
                usage_reported=getattr(response, "usage_reported", None),
                tokens_total=response.tokens_used,
            )
            raise err
        try:
            # Strip markdown fences via the shared hardened helper.
            # It prefers the LAST fenced JSON block, defeating
            # prepend-prefix injection where attacker-influenced
            # prompt content coaxes the model into echoing a fake
            # fenced block before its real answer — the inline copy
            # this replaces kept the weaker first-block behaviour
            # (see strip_json_fences' docstring).
            content = strip_json_fences(response.content.strip()).strip()
            parsed = json.loads(content)
            parsed = _coerce_to_schema(parsed, _normalize_schema(schema))
            validated = pydantic_model.model_validate(parsed)
            result_dict = validated.model_dump()
            # Carry the resolved model AND the per-call usage from the
            # underlying generate() call so the JSON-fallback path
            # attributes correctly too (usage was tracked by
            # self.generate() — surfacing it here adds no double
            # counting; the client stops diffing shared aggregate
            # counters when per-call figures are present).
            return StructuredResponse(
                result=result_dict,
                raw=json.dumps(result_dict, indent=2),
                cost=response.cost,
                tokens_used=response.tokens_used,
                duration=response.duration,
                input_tokens=response.input_tokens,
                output_tokens=response.output_tokens,
                cache_read_tokens=response.cache_read_tokens,
                cache_write_tokens=response.cache_write_tokens,
                resolved_model=response.resolved_model,
                usage_reported=getattr(response, "usage_reported", None),
            )
        except Exception as e:
            try:
                _attach_billed_usage(
                    e, cost_usd=response.cost, tokens_in=response.input_tokens,
                    tokens_out=response.output_tokens + response.thinking_tokens,
                    usage_reported=getattr(response, "usage_reported", None),
                    tokens_total=response.tokens_used,
                )
            except BaseException:
                # Secondary bookkeeping cannot replace the parse failure.
                pass
            # Pre-fix the logger interpolated `e` directly into the
            # log line. For `pydantic.ValidationError` (the typical
            # failure here), the exception message embeds the
            # offending input value — which IS the LLM's raw
            # content. That content can carry prompt-injection
            # markers, ANSI escape sequences, BIDI overrides, or
            # control bytes that — when the log line renders to an
            # operator's TTY or a downstream log aggregator — let
            # an attacker forge log entries / smuggle terminal
            # repaints / bypass audit displays.
            #
            # Defang the rendered exception text via
            # `sanitise_for_terminal` (escape, then clip with an
            # explicit elision marker) before logging. The exception
            # itself is still re-raised unchanged so caller error
            # handling sees the same type and propagated message.
            from core.security.log_sanitisation import sanitise_for_terminal
            _safe_msg = sanitise_for_terminal(str(e), max_len=1024)
            logger.error(
                "Structured fallback failed (JSON parse or validation): %s", _safe_msg
            )
            raise

    # ------------------------------------------------------------------
    # Tool-use fallback — JSON-in-prompt protocol over plain generate().
    # ------------------------------------------------------------------
    #
    # Synthesises a single tool-use turn for providers that can produce
    # text but lack native tool/function calling (e.g., the Claude Code
    # subprocess transport). Subclasses opt in by overriding ``turn`` to
    # delegate here and flipping ``supports_tool_use`` to True.
    #
    # Limitations vs. native:
    #   * one tool call per turn (parallel calls aren't reliably
    #     synthesisable — the prompt asks for one at a time)
    #   * ``CacheControl`` is ignored
    #   * token counts come from the underlying ``generate()`` response;
    #     cost flows through whatever ``track_usage`` records
    # The loop itself is unchanged — it sees the same ``TurnResponse``
    # shape native ``turn`` impls produce.

    def _tool_use_fallback(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef],
        *,
        system: str | None = None,
        max_tokens: int = 4096,
        cache_control: CacheControl = _DEFAULT_CACHE_CONTROL,
        **provider_specific: Any,
    ) -> TurnResponse:
        """Synthesise one tool-use round-trip via plain ``generate()``."""
        del cache_control, provider_specific  # unused by fallback
        tool_protocol = self._render_tool_protocol(tools) if tools else ""
        sys_combined = "\n\n".join(s for s in (system, tool_protocol) if s) or None
        rendered_prompt = self._render_messages_as_prompt(messages)

        response = self.generate(
            rendered_prompt,
            system_prompt=sys_combined,
            max_tokens=max_tokens,
        )

        text = response.content if response and response.content else ""
        block, stop_reason = self._parse_fallback_response(text, tools)

        # Surface the underlying generate() cost on the TurnResponse so
        # loop-side budget tracking reflects the actual provider charge,
        # not a token-derived estimate that may be 0 (e.g., when the CC
        # subprocess uses a model name absent from MODEL_COSTS).
        cost = getattr(response, "cost", None)
        return TurnResponse(
            content=[block],
            stop_reason=stop_reason,
            input_tokens=getattr(response, "input_tokens", 0) or 0,
            output_tokens=getattr(response, "output_tokens", 0) or 0,
            cost_usd=float(cost) if cost is not None else None,
        )

    @staticmethod
    def _render_tool_protocol(tools: Sequence[ToolDef]) -> str:
        """Render tool defs as a JSON-call protocol the model is asked
        to follow. The model is told to emit one JSON object per call;
        the parser tolerates ```json fences and surrounding whitespace
        but not interleaved prose."""
        lines = [
            "You have access to the following tools. To call a tool,",
            "respond with ONLY a JSON object in this exact shape:",
            "```json",
            '{"tool": "<tool_name>", "input": {...}}',
            "```",
            "Call only one tool per response. If you don't need a tool,",
            "respond with normal text and no JSON.",
            "",
            "Available tools:",
        ]
        for t in tools:
            schema_json = dumps_display(t.input_schema)
            lines.append(f"- name: {t.name}")
            lines.append(f"  description: {t.description}")
            lines.append(f"  input_schema: {schema_json}")
        return "\n".join(lines)

    @staticmethod
    def _render_messages_as_prompt(messages: Sequence[Message]) -> str:
        """Flatten conversation history into a single prompt string.

        Tool calls/results are rendered as tagged sections so the model
        can follow the protocol on subsequent turns. The role labels
        match what we ask for in :meth:`_render_tool_protocol`."""
        parts: list[str] = []
        for msg in messages:
            for block in msg.content:
                if isinstance(block, TextBlock):
                    parts.append(f"{msg.role}: {block.text}")
                elif isinstance(block, ToolCall):
                    parts.append(
                        f"assistant called tool {block.name!r} "
                        f"with input {dumps_display(block.input, indent=None)}"
                    )
                elif isinstance(block, ToolResult):
                    err = " [ERROR]" if block.is_error else ""
                    parts.append(
                        f"tool_result{err} for {block.tool_use_id}: "
                        f"{block.content}"
                    )
        return "\n\n".join(parts)

    @staticmethod
    def _parse_fallback_response(
        text: str, tools: Sequence[ToolDef],
    ) -> tuple[TextBlock | ToolCall, StopReason]:
        """Extract a tool call (if any) or fall back to a text block.

        Uses :func:`core.llm.cc_adapter.strip_json_fences` to find a
        JSON payload inside ```json fences anywhere in the response —
        not just at the start — so a model that adds short prose
        before/after the fenced JSON still has its call recognised.
        """
        if not text or not tools:
            return TextBlock(text=text or ""), StopReason.COMPLETE

        from .cc_adapter import strip_json_fences
        candidate = strip_json_fences(text).strip()
        try:
            parsed = json.loads(candidate)
        except (json.JSONDecodeError, ValueError):
            return TextBlock(text=text), StopReason.COMPLETE

        if not isinstance(parsed, dict):
            return TextBlock(text=text), StopReason.COMPLETE

        name = parsed.get("tool")
        inp = parsed.get("input")
        if not isinstance(name, str) or not isinstance(inp, dict):
            return TextBlock(text=text), StopReason.COMPLETE

        if not any(t.name == name for t in tools):
            # Model hallucinated a tool name — surface the raw text so
            # the loop can see what happened rather than dispatching a
            # bogus call.
            return TextBlock(text=text), StopReason.COMPLETE

        import uuid as _uuid
        call_id = f"call_{_uuid.uuid4().hex[:12]}"
        return ToolCall(id=call_id, name=name, input=inp), StopReason.NEEDS_TOOL_CALL


_RAW_AUDIT_COORDINATE = "x-raptor-preserve-raw-audit-coordinate"


def _coerce_to_schema(data: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    """Coerce LLM output values to match schema types before Pydantic validation.

    LLMs (especially via JSON-in-prompt fallback) often return wrong types:
    - "not_a_bool" or "true" instead of true for booleans
    - "0.85" instead of 0.85 for numbers
    - null instead of "" for strings

    This coercion step fixes common mismatches so Pydantic validation succeeds.
    """
    properties = schema.get("properties", {})
    if not properties:
        return data

    coerced = dict(data)
    for field_name, field_spec in properties.items():
        if field_name not in coerced:
            continue

        # Audit locations are observational coordinates, not numeric counts.
        # Keep malformed values intact for per-row rejection; never repair a
        # boolean/string/float into a different, apparently valid location.
        if (field_spec.get(_RAW_AUDIT_COORDINATE) is True
                and field_spec.get("type") == "integer"):
            continue
        value = coerced[field_name]
        raw_type = field_spec.get("type", "string")

        # Handle nullable types: ["string", "null"] or ["boolean", "null"]
        nullable = isinstance(raw_type, list) and "null" in raw_type
        if isinstance(raw_type, list):
            if value is None and nullable:
                continue  # null is valid
            # Use the non-null type for coercion
            field_type = next((t for t in raw_type if t != "null"), "string")
        else:
            field_type = raw_type

        if field_type == "boolean" and not isinstance(value, bool):
            if isinstance(value, str):
                coerced[field_name] = value.lower() in ("true", "yes", "1")
            elif isinstance(value, (int, float)):
                coerced[field_name] = bool(value)
            else:
                coerced[field_name] = False

        elif field_type == "number" and (
            not isinstance(value, (int, float))
            or isinstance(value, bool)
        ):
            try:
                coerced[field_name] = float(value)
            except (ValueError, TypeError):
                if nullable:
                    coerced[field_name] = None
                else:
                    logger.debug(
                        "_coerce_to_schema: unparseable number for "
                        "field %r, value %r — defaulting to 0.0",
                        field_name, value,
                    )
                    coerced[field_name] = 0.0

        elif field_type == "integer" and (
            # Pre-fix the check was just `not isinstance(value, int)`.
            # Python booleans ARE ints (`isinstance(True, int) == True`)
            # because `bool` is a subclass of `int`. An LLM
            # emitting `true` / `false` for an integer-typed
            # schema slot then bypassed coercion entirely, and
            # the boolean leaked into the consumer's "integer"
            # field. Pydantic validation accepts bool-as-int via
            # the same subclass relationship, so the bug only
            # surfaced when the consumer's downstream arithmetic
            # produced surprising results (`True + 1 == 2` but
            # `(True).bit_length() == 1`, etc.) or when the value
            # was JSON-serialised back out and the report showed
            # `"count": true` instead of `"count": 1`.
            #
            # Explicit `or isinstance(value, bool)` forces bool
            # values through the int(value) coercion path
            # (int(True) == 1, int(False) == 0) so the slot
            # ends up with a real int.
            not isinstance(value, int)
            or isinstance(value, bool)
        ):
            try:
                coerced[field_name] = int(value)
            except (ValueError, TypeError):
                if nullable:
                    coerced[field_name] = None
                else:
                    logger.debug(
                        "_coerce_to_schema: unparseable integer for "
                        "field %r, value %r — defaulting to 0",
                        field_name, value,
                    )
                    coerced[field_name] = 0

        elif field_type == "string" and value is None:
            coerced[field_name] = ""

        # Recurse into nested objects
        if field_type == "object" and "properties" in field_spec and isinstance(value, dict):
            coerced[field_name] = _coerce_to_schema(value, field_spec)

        # Recurse into array items that are objects
        if (
            field_type == "array"
            and isinstance(value, list)
            and "items" in field_spec
            and isinstance(field_spec["items"], dict)
            and "properties" in field_spec["items"]
        ):
            coerced[field_name] = [
                _coerce_to_schema(item, field_spec["items"])
                if isinstance(item, dict) else item
                for item in value
            ]

    return coerced


def _normalize_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Normalize simple format schema to JSON Schema format.

    Simple format: {"field": "type description"}
    JSON Schema format: {"properties": {...}, "required": [...]}

    Returns the schema unchanged if already in JSON Schema format.
    """
    if "properties" in schema:
        return schema  # Already JSON Schema

    type_aliases = {
        "bool": "boolean", "str": "string", "int": "integer",
        "float": "number", "list": "array", "dict": "object",
    }

    properties = {}
    for field_name, field_desc in schema.items():
        if isinstance(field_desc, dict):
            properties[field_name] = field_desc
            continue

        field_desc_str = str(field_desc)
        parts = field_desc_str.split()
        field_type = parts[0].strip() if parts else "string"
        field_type = type_aliases.get(field_type, field_type)

        desc_lower = field_desc_str.lower()
        # Detect nullable: "string or null", "float or null"
        if " or null" in desc_lower:
            prop = {"type": [field_type, "null"]}
        elif desc_lower.startswith("null or "):
            # "null or string" — the type is the token after "null or",
            # i.e. parts[2] (parts[1] is always the literal "or")
            actual = parts[2].strip() if len(parts) > 2 else "string"
            actual = type_aliases.get(actual, actual)
            prop = {"type": [actual, "null"]}
        else:
            prop = {"type": field_type}  # type: ignore[dict-item]

        # Arrays need an items definition for Gemini
        if field_type == "array":
            prop["items"] = {"type": "string"}  # type: ignore[assignment]

        # Extract description
        if " - " in field_desc_str:
            prop["description"] = field_desc_str.split(" - ", 1)[1].strip()  # type: ignore[assignment]
        elif "(" in field_desc_str:
            prop["description"] = field_desc_str[field_desc_str.find("("):].strip()  # type: ignore[assignment]

        properties[field_name] = prop

    required = []
    for field_name, field_desc in schema.items():
        if isinstance(field_desc, dict):
            required.append(field_name)
            continue
        desc_lower = str(field_desc).lower()
        if "optional" not in desc_lower and "or null" not in desc_lower:
            required.append(field_name)
    return {"properties": properties, "required": required}


def _schema_to_gemini(schema: dict[str, Any]) -> dict[str, Any]:
    """Convert JSON Schema to Gemini-compatible schema.

    The google-genai SDK rejects nullable union types like ["string", "null"].
    Gemini expects single type strings ("STRING") with a separate "nullable" flag.
    """
    TYPE_MAP = {
        "string": "STRING", "number": "NUMBER", "integer": "INTEGER",
        "boolean": "BOOLEAN", "array": "ARRAY", "object": "OBJECT", "null": "NULL",
    }

    def convert_property(prop: dict[str, Any]) -> dict[str, Any]:
        out = {}
        prop_type = prop.get("type")
        if isinstance(prop_type, list):
            # ["string", "null"] → type="STRING", nullable=True
            non_null = [t for t in prop_type if t != "null"]
            out["type"] = TYPE_MAP.get(non_null[0], non_null[0]) if non_null else "STRING"
            if "null" in prop_type:
                out["nullable"] = True
        elif prop_type:
            out["type"] = TYPE_MAP.get(prop_type, prop_type)

        if "description" in prop:
            out["description"] = prop["description"]
        if "enum" in prop:
            out["enum"] = prop["enum"]
        if "items" in prop:
            out["items"] = convert_property(prop["items"])
        if "properties" in prop:
            out["properties"] = {k: convert_property(v) for k, v in prop["properties"].items()}
            if "required" in prop:
                out["required"] = prop["required"]
        return out

    result = {"type": "OBJECT"}
    if "properties" in schema:
        result["properties"] = {k: convert_property(v) for k, v in schema["properties"].items()}  # type: ignore[assignment]
    if "required" in schema:
        result["required"] = schema["required"]
    return result


def _dict_schema_to_pydantic(schema: dict[str, Any] | type['BaseModel'], _model_name: str = 'DynamicSchema'):
    """
    Convert dict schema or Pydantic model to Pydantic model class.

    Supports hybrid approach:
    - If already Pydantic model class: return as-is
    - If dict: convert to dynamic Pydantic model

    Supports TWO dict formats:
    1. Simple format: {"field_name": "type description"}
       Example: {"is_exploitable": "boolean", "score": "float (0.0-1.0)"}

    2. JSON Schema format: {"properties": {...}, "required": [...]}
       Example: {"properties": {"is_exploitable": {"type": "boolean"}}, "required": ["is_exploitable"]}

    Args:
        schema: Either simple dict, JSON Schema dictionary, or Pydantic BaseModel class

    Returns:
        Pydantic BaseModel class

    Raises:
        ValueError: If schema is invalid or empty
    """
    from pydantic import BaseModel, Field, create_model

    # Check if already a Pydantic model class
    if isclass(schema) and issubclass(schema, BaseModel):
        return schema  # Already Pydantic, return as-is

    # Validate it's a dict if not Pydantic
    if not isinstance(schema, dict):
        msg = (
            f"Schema must be dict or Pydantic BaseModel class, "
            f"got {type(schema).__name__}"
        )
        raise ValueError(msg)  # noqa: TRY004 — callers catch ValueError; changing type breaks them

    # Normalize simple format to JSON Schema
    schema = _normalize_schema(schema)

    properties = schema.get("properties", {})
    required_fields = schema.get("required", [])
    has_required_key = "required" in schema

    # Type mapping from JSON Schema to Python types
    type_map = {
        "string": str,
        "integer": int,
        "number": float,
        "boolean": bool,
        "array": list,
        "object": dict,
        "null": type(None)
    }

    # Build field definitions for create_model
    field_definitions = {}

    for field_name, field_spec in properties.items():
        field_type = field_spec.get("type", "string")

        # Handle nullable types: ["string", "null"] → Optional[str]
        nullable = False
        if isinstance(field_type, list):
            nullable = "null" in field_type
            non_null = [t for t in field_type if t != "null"]
            field_type = non_null[0] if non_null else "string"

        enum_values = field_spec.get("enum")
        if (field_spec.get(_RAW_AUDIT_COORDINATE) is True
                and field_spec.get("type") == "integer"):
            from typing import Annotated
            from pydantic import WithJsonSchema

            # Provider instructions remain the original integer JSON Schema.
            # Local Any deliberately preserves ALL decoded JSON value types;
            # the original audit registrar owns type/range/identity rejection.
            # StrictInt would reject the whole payload and lose valid siblings.
            wire_spec = {key: value for key, value in field_spec.items()
                         if key != _RAW_AUDIT_COORDINATE}
            python_type = Annotated[Any, WithJsonSchema(wire_spec)]  # type: Any
        elif enum_values:
            from typing import Literal
            python_type = Literal[tuple(enum_values)]  # type: ignore[valid-type]
        elif field_type == "object" and "properties" in field_spec:
            nested_name = f"{_model_name}_{field_name.title().replace('_', '')}"
            python_type = _dict_schema_to_pydantic(field_spec, _model_name=nested_name)
        elif field_type == "array":
            items_spec = field_spec.get("items", {})
            if items_spec.get("type") == "object" and "properties" in items_spec:
                item_name = f"{_model_name}_{field_name.title().replace('_', '')}Item"
                item_type = _dict_schema_to_pydantic(items_spec, _model_name=item_name)
            elif items_spec.get("enum"):
                from typing import Literal
                item_type = Literal[tuple(items_spec["enum"])]
            else:
                item_type = type_map.get(items_spec.get("type", "string"), str)
            python_type = list[item_type]  # type: ignore[valid-type, assignment]
        else:
            python_type = type_map.get(field_type, str)  # type: ignore[assignment]

        if nullable:
            python_type = python_type | None

        # Get default value if present
        default_value = field_spec.get("default", ...)

        # Determine if field is required:
        # - If schema has "required" key: only those fields are required
        # - If no "required" key: all fields optional (JSON Schema default;
        #   LLMs routinely omit sub-fields of optional nested objects)
        is_required = has_required_key and (field_name in required_fields)

        # If field is not required and has no default, make it Optional
        if not is_required and default_value is ...:
            python_type = python_type | None
            default_value = None

        # Nullable + REQUIRED: keep `...` (no default) so Pydantic
        # enforces presence — the LLM must emit the field, even if the
        # value is `null`. The previous behaviour of forcing
        # `default_value = None` for every nullable field silently
        # accepted omission, defeating the schema's `required` set.
        # Nullable + NOT required: default to None (the omission case
        # is what "not required" means; LLMs habitually omit
        # null-valued non-required fields and we should accept that).
        if nullable and default_value is ... and not is_required:
            default_value = None

        # Instructor derives its wire schema from this model. Retain the
        # caller's field instructions without changing presence/default rules.
        description = field_spec.get("description")
        if isinstance(description, str):
            default_value = Field(default=default_value, description=description)
        field_definitions[field_name] = (python_type, default_value)

    # Create and return Pydantic model
    return create_model(_model_name, **field_definitions)  # type: ignore[call-overload]


# OpenAI reasoning-tier detection. Gated on the version *number*, not a
# literal name list, so gpt-6 / o5 are caught when they ship — mirrors
# ``supports_temperature``'s version-threshold approach. The whole o-series
# is reasoning; gpt is reasoning from major version 5.
_OPENAI_REASONING_GPT_FROM = 5
_OPENAI_GPT_VERSION_RE = re.compile(r"^gpt-(\d+)")
_OPENAI_OSERIES_RE = re.compile(r"^o\d")


def _is_openai_reasoning_model(model_name: str) -> bool:
    """True for OpenAI reasoning-tier models (gpt-5+ and the o-series).

    These models changed the chat.completions contract: they reject the
    legacy ``max_tokens`` param (require ``max_completion_tokens``) and only
    accept the default ``temperature`` (1) — passing ``temperature=0.7``
    returns HTTP 400.

    Future-proofed like ``supports_temperature``: we gate on the version
    *number*, not a literal name list, so gpt-6 / o5 are caught automatically
    when they ship. The whole o-series is reasoning; gpt is reasoning from
    major version >= 5 (gpt-4o / gpt-4.1 stay classic). Matched on the bare
    model name so aggregator/provider prefixes (``openai/gpt-5.5``) and date
    suffixes are tolerated. Non-OpenAI compat models (Ollama ``qwen3``,
    ``olmo``, ``claude-*`` via compat) do not match and keep the legacy params.
    """
    m = (model_name or "").lower().rsplit("/", 1)[-1]
    if _OPENAI_OSERIES_RE.match(m):
        return True
    gm = _OPENAI_GPT_VERSION_RE.match(m)
    return bool(gm) and int(gm.group(1)) >= _OPENAI_REASONING_GPT_FROM  # type: ignore[union-attr]


def _openai_sampling_kwargs(
    model_name: str,
    max_tokens: int,
    temperature: float | None = None,
    reasoning_effort: str | None = None,
) -> dict[str, Any]:
    """Return the correct token-limit (+ optional temperature) kwargs for an
    OpenAI chat.completions call, branching on the reasoning-model contract.

    Reasoning models → ``max_completion_tokens`` and NO temperature (default
    only). Classic models → ``max_tokens`` and the requested temperature.
    """
    if _is_openai_reasoning_model(model_name):
        result: dict[str, Any] = {"max_completion_tokens": max_tokens}
        if reasoning_effort is not None:
            result["reasoning_effort"] = reasoning_effort
        return result
    if reasoning_effort is not None:
        raise ValueError("reasoning_effort requires a supported OpenAI reasoning model")
    kw: dict[str, Any] = {"max_tokens": max_tokens}
    if temperature is not None:
        kw["temperature"] = temperature
    return kw


def _chat_native_tools_unavailable(config: ModelConfig) -> bool:
    # Exact documented model contracts only; do not infer capabilities for
    # arbitrary compatibility gateways or future model-name lookalikes.
    return config.provider == "openai" and (
        config.model_name == "gpt-6.1-sol"
        or (config.model_name in {"gpt-6-sol", "gpt-6-luna"}
            and config.reasoning_effort != "none")
    )


class OpenAICompatibleProvider(LLMProvider):
    """
    LLM provider using the OpenAI SDK.

    Works with any OpenAI-compatible API: OpenAI, Ollama, vLLM, LM Studio,
    Gemini (via OpenAI compat), Mistral, etc.
    """

    _prepared_wire_admission_protocol = 1

    def __init__(self, config: ModelConfig) -> None:
        super().__init__(config)
        if not _provider_sdk_available("OPENAI_SDK_AVAILABLE"):
            msg = "OpenAI SDK not installed. Run: pip install openai"
            raise ImportError(msg)

        # Use the same endpoint predicate as model availability. Explicit
        # public endpoints dispatch only when keyless; implicit endpoints
        # preserve legacy routing and custom gateways stay direct.
        use_dispatcher = _openai_uses_dispatcher(config)
        from core.llm.model_brokers import model_broker
        broker = model_broker(config.provider)
        if broker:
            if config.api_base and config.api_base.rstrip("/") != broker.api_base:
                raise ValueError(
                    f"Broker {broker.name!r} api_base conflicts with its registered endpoint"
                )
            from core.llm.dispatcher.client import make_broker_client
            self.client = make_broker_client(broker.name, timeout=config.timeout)
        elif use_dispatcher:
            from core.llm.dispatcher.client import make_openai_client
            self.client = make_openai_client(timeout=config.timeout)
            logger.debug("OpenAICompatibleProvider: routing via credential-isolation dispatcher")
        else:
            # Loopback gateways (Ollama, vLLM, LM Studio): the SDK's
            # default httpx client honours proxy env (trust_env), so
            # on mandatory-proxy hosts whose NO_PROXY lacks loopback,
            # every localhost call detours through the corporate
            # proxy and fails. Pin a trust_env=False transport for
            # loopback bases; remote bases keep proxy-env behaviour.
            # Both get the pooled transport (see core.llm.http_pool)
            # so idle keepalive outlives the inter-call gap.
            from core.llm.egress import url_is_loopback
            from core.llm.http_pool import sdk_http_client
            # A key without an endpoint goes to its own provider, not to the
            # SDK's default, which is OpenAI.
            base_url = config.api_base
            provider_name = config.provider.lower()
            if not base_url and provider_name != "openai":
                from core.llm.model_data import PROVIDER_ENDPOINTS
                base_url = PROVIDER_ENDPOINTS.get(provider_name)
                if not base_url and not os.environ.get("OPENAI_BASE_URL"):
                    raise ValueError(
                        f"RAPTOR does not know the address of provider {config.provider!r}. "
                        'Set "api_base" in its models.json entry.')
            _loopback = bool(base_url and url_is_loopback(base_url))
            self.client = _provider_sdk_object("OpenAI")(
                api_key=config.api_key or "unused",
                base_url=base_url,
                timeout=config.timeout,
                # RAPTOR's own retry loops (LLMClient.generate /
                # generate_structured, the provider turn() loops) are
                # the single retry authority. The SDK default
                # (max_retries=2) stacks multiplicatively under them —
                # up to 3x the attempts per logical call, each burning
                # a full read timeout during an upstream brownout.
                max_retries=0,
                http_client=sdk_http_client(
                    config.timeout, trust_env=not _loopback,
                ),
            )
            logger.debug(
                "OpenAICompatibleProvider: direct SDK (no dispatcher) provider=%s", config.provider
            )

        def instructor_client():
            instructor = _instructor_for_use()
            if _chat_native_tools_unavailable(config):
                return instructor.from_openai(self.client, mode=instructor.Mode.JSON_SCHEMA)
            return instructor.from_openai(self.client)
        self._init_instructor(instructor_client)

        # Flips on first detection that this provider's bound model
        # rejects function-calling (older Ollama models, smaller
        # Mistrals, custom finetunes, vLLM-served models without
        # tool support, etc.). Subsequent ``turn()`` calls then go
        # straight to the JSON-protocol synthesis fallback rather
        # than wasting another round-trip. Per-instance, not
        # persisted — a fresh process re-detects on first turn.
        self._tool_use_unsupported = False

        # _endpoint_display, never the raw api_base: with OLLAMA_HOST
        # pointed at a remote inference server, the raw value would
        # write that server's location into the debug log.
        logger.debug(
            "Initialized OpenAICompatibleProvider: %s (base_url=%s)",
            config.model_name, _endpoint_display(config.api_base),
        )

    def generate(self, prompt: str, system_prompt: str | None = None,
                 **kwargs) -> LLMResponse:
        """Generate completion using the OpenAI SDK."""
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        try:
            t_start = time.monotonic()
            response = self.client.chat.completions.create(
                **_prepared_wire_kwargs(kwargs),
                model=self.config.model_name,
                messages=messages,
                **_openai_sampling_kwargs(
                    self.config.model_name,
                    kwargs.get("max_tokens", self.config.max_tokens),
                    kwargs.get("temperature", self.config.temperature),
                    self.config.reasoning_effort,
                ),
            )
            duration = time.monotonic() - t_start

            if not response.choices:
                msg = "OpenAI returned empty choices"
                raise RuntimeError(msg)
            message = response.choices[0].message
            content = message.content or ""
            # Ollama thinking models (qwen3, etc.) put responses in reasoning_content
            if not content:
                content = getattr(message, 'reasoning_content', '') or ""
            finish_reason = response.choices[0].finish_reason or "complete"

            refusal_error = _chat_refusal_error(response)
            if refusal_error is not None:
                self._book_instructor_failure_usage(refusal_error, duration)
                raise refusal_error

            input_tokens = 0
            output_tokens = 0
            thinking_tokens = 0
            cache_read_tokens = 0
            if response.usage:
                input_tokens = response.usage.prompt_tokens or 0
                output_tokens = response.usage.completion_tokens or 0
                # Extract thinking/reasoning tokens (o3, o4-mini, etc.)
                details = getattr(response.usage, 'completion_tokens_details', None)
                if details:
                    thinking_tokens = getattr(details, 'reasoning_tokens', 0) or 0
                    # Reasoning tokens are included in completion_tokens — subtract
                    # to get actual output tokens for display, but bill both as output.
                    # Clamped at 0: some gateway shims report reasoning_tokens
                    # WITHOUT including them in completion_tokens, which would
                    # push this negative.
                    output_tokens = max(0, output_tokens - thinking_tokens)
                prompt_details = getattr(response.usage, 'prompt_tokens_details', None)
                if prompt_details:
                    cache_read_tokens = getattr(prompt_details, 'cached_tokens', 0) or 0

            tokens_used = input_tokens + output_tokens + thinking_tokens
            cost = self._calculate_cost_split(input_tokens, output_tokens, thinking_tokens)

            self.track_usage(
                tokens_used, cost, input_tokens, output_tokens, duration,
                cache_read_tokens=cache_read_tokens,
            )
            if self.config.provider == "openai" and finish_reason == "length":
                error = _llm_truncation_error(
                    "Response truncated (output token limit reached, finish_reason=length)"
                )
                _attach_billed_usage(
                    error, cost_usd=cost, tokens_in=input_tokens,
                    tokens_out=output_tokens + thinking_tokens, tokens_total=tokens_used,
                    usage_reported=_sdk_usage_reported(
                        response.usage, "prompt_tokens", "completion_tokens"),
                )
                raise error
            logger.debug("[OpenAI] model=%s, tokens=%s, cost=$%.4f, duration=%.2fs%s",
                         self.config.model_name, tokens_used, cost, duration,
                         f", thinking={thinking_tokens}" if thinking_tokens else "")

            return LLMResponse(
                content=content,
                model=self.config.model_name,
                provider=self.config.provider.lower(),
                tokens_used=tokens_used,
                cost=cost,
                finish_reason=finish_reason,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                thinking_tokens=thinking_tokens,
                duration=duration,
                cache_read_tokens=cache_read_tokens,
                resolved_model=_extract_resolved_model(response),
                usage_reported=_sdk_usage_reported(response.usage, "prompt_tokens", "completion_tokens"),
            )

        except Exception as e:
            # APIError exception bodies routinely include the request
            # body (which may carry the prompt) and on 400/401 may echo
            # Authorization / x-api-key headers in verbose-debug mode.
            # Also defang ANSI/BIDI/control bytes that could forge log
            # entries on operator TTYs.
            from core.security.log_sanitisation import sanitise_for_terminal
            from core.security.redaction import redact_secrets
            # DEBUG, not ERROR: the LLMClient retry loop catches this
            # exception and emits its own WARNING ("Attempt N/M failed
            # for openai/<model>: <reason>") with the same fact at
            # the operator-relevant abstraction layer. Logging both
            # produces a 3-line cluster per upstream failure — see
            # the log-noise commit history. DEBUG keeps the deep-
            # debugging detail (escaped + redacted exception body)
            # available with ``-v`` / RAPTOR_LOG_FILE_LEVEL=DEBUG without
            # spamming normal runs.
            logger.debug(
                "OpenAI completion failed: %s",
                sanitise_for_terminal(redact_secrets(_redact_endpoint(
                    str(e), self.config.api_base,
                )), max_len=1024),
            )
            raise

    def generate_structured(self, prompt: str, schema: dict[str, Any],
                           system_prompt: str | None = None,
                           **kwargs) -> StructuredResponse:
        """Generate structured output using Instructor (or JSON fallback)."""
        governed = kwargs.pop("_governed_single_attempt", False) is True
        pydantic_model = _dict_schema_to_pydantic(schema)
        # Honour caller-supplied temperature so DispatchTask's
        # `temperature = 0.2` (analysis), `0.3` (consensus), etc.
        # actually reach the API. Falls back to configured default.
        temperature = kwargs.get("temperature", self.config.temperature)

        # Try Instructor first (skip for Anthropic via OpenAI-compat — response_format is ignored)
        is_anthropic_compat = self.config.provider.lower() == "anthropic"
        if self.instructor_client is not None and not is_anthropic_compat:
            t_start = time.monotonic()
            received: list[object] = []
            try:
                messages = []
                if system_prompt:
                    messages.append({"role": "system", "content": system_prompt})
                messages.append({"role": "user", "content": prompt})

                # Instructor may discard a received completion when its own
                # refusal assertion escapes parsing. Keep only this call's last
                # response; per-call hooks compose with the existing hooks.
                from instructor.core.hooks import Hooks

                def remember_response(response: object) -> None:
                    received[:] = [response]

                response_hooks = Hooks()
                response_hooks.on("completion:response", remember_response)
                t_start = time.monotonic()
                result, completion = self.instructor_client.chat.completions.create_with_completion(
                    hooks=response_hooks,
                    **_prepared_wire_kwargs(kwargs),
                    # Instructor v2 counts retries AFTER the initial wire.
                    # The outer client owns each newly admitted generation.
                    **({"max_retries": 0} if governed else {}),
                    model=self.config.model_name,
                    response_model=pydantic_model,
                    messages=messages,
                    **_openai_sampling_kwargs(
                        self.config.model_name,
                        kwargs.get("max_tokens", self.config.max_tokens),
                        temperature,
                        self.config.reasoning_effort,
                    ),
                )
                duration = time.monotonic() - t_start

                refusal_error = _chat_refusal_error(completion)
                if refusal_error is not None:
                    raise refusal_error

                result_dict = result.model_dump()
                full_response = json.dumps(result_dict, indent=2)

                input_tokens = 0
                output_tokens = 0
                thinking_tokens = 0
                cache_read_tokens = 0
                if completion.usage:
                    input_tokens = completion.usage.prompt_tokens or 0
                    output_tokens = completion.usage.completion_tokens or 0
                    details = getattr(completion.usage, 'completion_tokens_details', None)
                    if details:
                        thinking_tokens = getattr(details, 'reasoning_tokens', 0) or 0
                        # Clamped at 0 — same gateway-shim caveat as generate().
                        output_tokens = max(0, output_tokens - thinking_tokens)
                    prompt_details = getattr(completion.usage, 'prompt_tokens_details', None)
                    if prompt_details:
                        cache_read_tokens = getattr(prompt_details, 'cached_tokens', 0) or 0

                tokens_used = input_tokens + output_tokens + thinking_tokens
                cost = self._calculate_cost_split(input_tokens, output_tokens, thinking_tokens)
                self.track_usage(
                    tokens_used, cost, input_tokens, output_tokens + thinking_tokens, duration,
                    cache_read_tokens=cache_read_tokens,
                )

                self._note_instructor_success()
                # Per-call usage rides on the response — the client's
                # aggregate-counter before/after diff multiply-books
                # concurrent calls' spend under parallel workers (see
                # the Anthropic provider's identical note).
                return StructuredResponse(
                    result=result_dict,
                    raw=full_response,
                    cost=cost,
                    tokens_used=tokens_used,
                    duration=duration,
                    input_tokens=input_tokens,
                    # StructuredResponse has no separate thinking field;
                    # retain every billed output token in its output split.
                    output_tokens=output_tokens + thinking_tokens,
                    cache_read_tokens=cache_read_tokens,
                    resolved_model=_extract_resolved_model(completion),
                    usage_reported=_sdk_usage_reported(completion.usage, "prompt_tokens", "completion_tokens"),
                )

            except Exception as e:
                # A completed-but-invalid generation still spent money.
                received_completion = getattr(e, "last_completion", None)
                if received_completion is None and received:
                    received_completion = received[-1]
                received_refusal = _chat_refusal_error(received_completion)
                usage_error = (e if isinstance(e, _ModelRefusalError)
                               or received_refusal is None else received_refusal)
                self._book_instructor_failure_usage(
                    usage_error, time.monotonic() - t_start)
                route = self._instructor_exception_route(e)
                if route != "owner_stop":
                    if isinstance(e, _ModelRefusalError):
                        raise
                    if received_refusal is not None:
                        raise received_refusal from e
                if route != "fallback":
                    # Boundary failure (blocked/auth/quota): re-sending
                    # the same payload via the JSON fallback is wasteful
                    # (auth/refusal fail identically; 429 needs the
                    # client's backoff, not an instant re-send). Not an
                    # instructor strike either.
                    logger.info(
                        "Instructor failure routed to caller (%s) for "
                        "%s/%s — skipping JSON fallback re-send",
                        route, self.config.provider, self.config.model_name,
                    )
                    raise
                self._note_instructor_failure(e)

                if governed:
                    # The outer client owns admission and a fresh attempt ID.
                    raise

        # Fallback: JSON-in-prompt
        return self._structured_fallback(
            prompt, schema, pydantic_model, system_prompt,
            timeout_s=kwargs.get("timeout_s"),
            max_tokens=kwargs.get("max_tokens"),
            temperature=kwargs.get("temperature"),
            **({"_governed_wire_token": kwargs["_governed_wire_token"]}
               if kwargs.get("_governed_wire_token") is not None else {}),
        )

    # ------------------------------------------------------------------
    # Tool-use turn primitive — OpenAI function-calling shape.
    # ------------------------------------------------------------------
    #
    # Covers OpenAI / Gemini (via /openai compat) / Ollama / Mistral
    # via the same SDK + base_url override that ``generate()`` uses.
    # Function-calling shape: ``tools=[{type:"function", function:{...}}]``,
    # response carries ``message.tool_calls = [{id, function:{name,arguments}}]``.
    # No prompt caching (capability flag returns False); ``CacheControl``
    # is silently ignored. Parallel tool calls are supported by OpenAI
    # but not exploited by the loop today.

    def supports_tool_use(self) -> bool:
        # Flips after a runtime-detected tool-rejection from the
        # bound model — see ``turn()``.
        return not self._tool_use_unsupported and not _chat_native_tools_unavailable(self.config)
    def supports_prompt_caching(self) -> bool: return False
    def supports_parallel_tools(self) -> bool: return True

    def turn(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef],
        *,
        system: str | None = None,
        max_tokens: int = 4096,
        cache_control: CacheControl = _DEFAULT_CACHE_CONTROL,
        max_retries: int = 3,
        backoff_factor: float = 2.0,
        **_unused: Any,
    ) -> TurnResponse:
        """Send one round-trip via OpenAI-compatible function calling.

        ``cache_control`` is accepted but ignored — OpenAI-compat
        endpoints don't expose a per-region cache mechanism. Caching
        on the actual OpenAI endpoint is automatic (server-side) and
        not driven by request fields.

        Auto-detects tool-use rejection: if the bound model returns a
        4xx error referencing tools/functions on the first attempt,
        flips :attr:`_tool_use_unsupported` and routes through
        :meth:`_tool_use_fallback` for this and all subsequent turns
        (per-instance state). Models that natively support function
        calling never hit this path.
        """
        if tools and _chat_native_tools_unavailable(self.config):
            raise LLMCallAdmissionRefused(
                "native tools with this model and reasoning effort require openai_api=responses")
        if _unused:
            logger.debug(
                "OpenAICompatibleProvider.turn: ignoring unrecognised kwargs: %s", sorted(_unused)
            )

        # Already detected this provider rejects tool/function calling.
        # Synthesise via the ABC's JSON-protocol fallback rather than
        # paying another wasted round-trip.
        if self._tool_use_unsupported and tools:
            return self._tool_use_fallback(
                messages, tools,
                system=system, max_tokens=max_tokens,
                cache_control=cache_control,
            )

        # ---- tools (function-calling shape) --------------------------
        tool_schemas: list[dict[str, Any]] = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.input_schema,
                },
            }
            for t in tools
        ]

        # ---- messages (OpenAI flat list with role markers) ----------
        wire_messages: list[dict[str, Any]] = []
        if system:
            wire_messages.append({"role": "system", "content": system})
        for m in messages:
            wire_messages.extend(_message_to_openai_wire(m))

        # ---- dispatch (with retry on transient errors) ---------------
        kwargs: dict[str, Any] = {
            "model": self.config.model_name,
            "messages": wire_messages,
            **_openai_sampling_kwargs(self.config.model_name, max_tokens,
                                     temperature=self.config.temperature,
                                     reasoning_effort=self.config.reasoning_effort),
        }
        if tool_schemas:
            kwargs["tools"] = tool_schemas

        from openai import (  # type: ignore[import-not-found]
            APIConnectionError,
            APIStatusError,
        )
        t_start = time.monotonic()
        for attempt in range(max_retries + 1):
            # Attempt-local spend signal — same contract as the
            # LLMClient loops: a stale response-started stamp from an
            # earlier dispatcher-routed success must not veto THIS
            # attempt's failure.
            from core.llm.client import _clear_attempt_spend_signal
            _clear_attempt_spend_signal()
            try:
                resp = self.client.chat.completions.create(**kwargs)
                break
            except (APIConnectionError, APIStatusError) as exc:
                # Bound model doesn't support tool/function calling?
                # Flip the per-instance flag and synthesise via the
                # JSON-protocol fallback rather than retrying or
                # giving up. Skips noise on the rest of the run.
                if (
                    tools
                    and isinstance(exc, APIStatusError)
                    and _is_tool_use_unsupported_error(exc)
                ):
                    # Same sanitisation as the terminal-error path
                    # below — this WARNING also interpolates a raw
                    # SDK exception body.
                    from core.security.log_sanitisation import (
                        escape_nonprintable as _esc,
                    )
                    from core.security.redaction import (
                        redact_secrets as _redact,
                    )
                    logger.warning(
                        "OpenAICompatibleProvider.turn: model %r rejected "
                        "tools — falling back to JSON-protocol synthesis "
                        "for this provider instance: %s",
                        self.config.model_name,
                        _esc(_redact(_redact_endpoint(
                            str(exc), self.config.api_base,
                        )))[:512],
                    )
                    self._tool_use_unsupported = True
                    return self._tool_use_fallback(
                        messages, tools,
                        system=system, max_tokens=max_tokens,
                        cache_control=cache_control,
                    )
                if is_credit_exhausted(exc):
                    raise  # let callers fail fast
                # Spend-aware gate before the transient policy: a
                # mid-response death classifies transient (connection
                # error) but its generation is already billed
                # upstream — terminal for the turn, never re-sent.
                # The veto already logged the spend warning.
                consumed_msg = _consumed_attempt_message(
                    exc, self.config.provider, self.config.model_name,
                )
                if consumed_msg is not None:
                    return TurnResponse(
                        content=[],
                        stop_reason=StopReason.ERROR,
                        input_tokens=0,
                        output_tokens=0,
                        error_message=consumed_msg,
                    )
                if _is_rate_limit(exc):
                    from core.llm.throttle import broadcast_rate_limit
                    broadcast_rate_limit()
                if not _is_transient_openai(exc) or attempt >= max_retries:
                    kind = "transient" if _is_transient_openai(exc) else "permanent"
                    # escape_nonprintable — exc is from the SDK and
                    # can carry ANSI / BIDI / control bytes that
                    # forge log entries on operator TTYs. Defang
                    # before the warning + the TurnResponse.error.
                    # redact_secrets + endpoint scrub too: APIError
                    # bodies may echo Authorization / x-api-key
                    # headers, the prompt, and the request URL —
                    # symmetric with the generate() handler.
                    from core.security.log_sanitisation import escape_nonprintable
                    from core.security.redaction import redact_secrets
                    err_msg = (
                        f"{kind} error after {attempt + 1} attempt(s): "
                        f"{escape_nonprintable(redact_secrets(_redact_endpoint(str(exc), self.config.api_base)))}"
                    )
                    from core.llm.egress import missing_key_note
                    note = missing_key_note(self.config, exc)
                    err_msg += escape_nonprintable(note.replace("\n", " "))
                    logger.warning("OpenAICompatibleProvider.turn: %s", err_msg)
                    return TurnResponse(
                        content=[],
                        stop_reason=StopReason.ERROR,
                        input_tokens=0,
                        output_tokens=0,
                        error_message=err_msg,
                    )
                delay = (backoff_factor ** attempt) * (0.5 + random.random())
                from core.security.log_sanitisation import sanitise_for_terminal
                from core.security.redaction import redact_secrets
                logger.info(
                    "OpenAICompatibleProvider.turn: transient error attempt "
                    "%d, retrying in %.1fs: %s",
                    attempt + 1, delay,
                    sanitise_for_terminal(redact_secrets(_redact_endpoint(
                        str(exc), self.config.api_base,
                    )), max_len=512),
                )
                time.sleep(delay)
        # No `else:` branch — the for/else here was dead. Every
        # exception path either returns early (permanent error,
        # tool-use unsupported, retries exhausted) or continues to
        # retry. Success path breaks. The for/else body would only
        # fire if the loop exhausted naturally without break, which
        # is unreachable: `attempt >= max_retries` in the except
        # triggers the early return before the loop would naturally
        # terminate.
        duration = time.monotonic() - t_start

        # ---- normalise response --------------------------------------
        if not resp.choices:
            return TurnResponse(
                content=[], stop_reason=StopReason.ERROR,
                input_tokens=0, output_tokens=0,
                error_message="empty choices in response",
            )
        choice = resp.choices[0]
        msg = choice.message
        stop = _OPENAI_FINISH_REASON_MAP.get(
            choice.finish_reason or "", StopReason.ERROR,
        )

        out_blocks: list = []
        if msg.content:
            out_blocks.append(TextBlock(text=msg.content))
        for tc in (msg.tool_calls or []):
            # Pre-fix `args = json.loads(tc.function.arguments)`
            # silently fell back to `args = {}` on JSON parse
            # failure. The downstream tool handler then received
            # an EMPTY argument dict and either:
            #   * failed schema validation with a confusing
            #     "missing required field" message that didn't
            #     hint at "the LLM emitted malformed JSON";
            #   * succeeded with default values and produced a
            #     wrong result that the LLM then doubled down
            #     on in subsequent turns.
            #
            # Log the parse failure with the raw arguments
            # snippet so operators see WHY the tool call
            # missed its arguments. Truncate the raw text to
            # avoid flooding logs with massive malformed
            # payloads.
            try:
                args = json.loads(tc.function.arguments)
                if not isinstance(args, dict):
                    # 'null', '[1,2]', '"str"' all parse cleanly but
                    # ToolCall.input is a dict — a non-dict would crash
                    # handler dispatch. Same treatment as a parse
                    # failure. Local name must not rebind the enclosing
                    # ``msg`` (the response message).
                    arg_err = (
                        f"tool arguments JSON is "
                        f"{type(args).__name__}, expected object"
                    )
                    raise ValueError(arg_err)
            except (TypeError, ValueError) as _arg_exc:
                _raw = str(getattr(tc.function, "arguments", ""))[:400]
                _name = getattr(tc.function, "name", "?")
                _tcid = getattr(tc, "id", "?")
                logger.warning(
                    "OpenAI-compat tool-call arguments unparseable for "
                    "tool=%r (id=%r): %s. Raw: %r",
                    _name, _tcid, _arg_exc, _raw,
                )
                args = {}
            out_blocks.append(ToolCall(
                id=tc.id, name=tc.function.name, input=args,
            ))

        usage = resp.usage
        turn_response = TurnResponse(
            content=out_blocks,
            stop_reason=stop,
            input_tokens=(getattr(usage, "prompt_tokens", 0) or 0) if usage else 0,
            output_tokens=(getattr(usage, "completion_tokens", 0) or 0) if usage else 0,
            # OpenAI-compat doesn't surface per-region cache tokens.
            cache_read_tokens=0,
            cache_write_tokens=0,
        )
        # Track usage so multi-turn loop spend rolls into provider
        # stats. Symmetric with ``generate()`` and the Anthropic
        # ``turn()`` impl. Without this, ``LLMClient.get_stats()``
        # reports 0 cost / 0 tokens for tool-use no matter how many
        # turns the loop ran for.
        cost = self.compute_cost(turn_response)
        self.track_usage(
            tokens=turn_response.input_tokens + turn_response.output_tokens,
            cost=cost,
            input_tokens=turn_response.input_tokens,
            output_tokens=turn_response.output_tokens,
            duration=duration,
        )
        return turn_response

    def supports_streaming(self) -> bool:
        return not self._tool_use_unsupported

    def turn_stream(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef],
        *,
        system: str | None = None,
        max_tokens: int = 4096,
        cache_control: CacheControl = _DEFAULT_CACHE_CONTROL,
        max_retries: int = 3,
        **_unused: Any,
    ) -> Iterator[StreamChunk]:
        """Streaming turn via OpenAI ``stream=True``."""
        if tools and _chat_native_tools_unavailable(self.config):
            raise LLMCallAdmissionRefused(
                "native tools with this model and reasoning effort require openai_api=responses")
        if _unused:
            logger.debug(
                "OpenAICompatibleProvider.turn_stream: ignoring "
                "unrecognised kwargs: %s", sorted(_unused),
            )

        if self._tool_use_unsupported and tools:
            yield from LLMProvider.turn_stream(
                self, messages, tools, system=system,
                max_tokens=max_tokens, cache_control=cache_control,
            )
            return

        # ---- tools (same as turn) ----------------------------------------
        tool_schemas: list[dict[str, Any]] = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.input_schema,
                },
            }
            for t in tools
        ]

        # ---- messages ----------------------------------------------------
        wire_messages: list[dict[str, Any]] = []
        if system:
            wire_messages.append({"role": "system", "content": system})
        for m in messages:
            wire_messages.extend(_message_to_openai_wire(m))

        # ---- dispatch with stream=True -----------------------------------
        kwargs: dict[str, Any] = {
            "model": self.config.model_name,
            "messages": wire_messages,
            "stream": True,
            **_openai_sampling_kwargs(self.config.model_name, max_tokens,
                                     temperature=self.config.temperature,
                                     reasoning_effort=self.config.reasoning_effort),
        }
        # Without include_usage the OpenAI streaming API sends NO
        # usage payload at all — every streamed turn recorded zero
        # tokens/cost. Providers that reject the option (older
        # vLLM/Ollama builds) get it dropped + retried below, and the
        # rejection is sticky per provider:model for the process — an
        # endpoint that always rejects it would otherwise burn one
        # paid attempt of every streamed call re-learning the same
        # answer.
        stream_route = _stream_options_route_key(self)
        if not _stream_options_known_unsupported(
            self.config.provider, self.config.model_name, stream_route,
        ):
            kwargs["stream_options"] = {"include_usage": True}
        if tool_schemas:
            kwargs["tools"] = tool_schemas

        from openai import (  # type: ignore[import-not-found]
            APIConnectionError,
            APIStatusError,
        )
        t_start = time.monotonic()
        resp = None
        for attempt in range(max_retries + 1):
            try:
                resp = self.client.chat.completions.create(**kwargs)
                break
            except TypeError as exc:
                # SDK old enough not to know ``stream_options`` —
                # drop it and retry; usage stays zero for this
                # provider (warned once).
                if "stream_options" in kwargs and _stream_options_rejected(exc):
                    kwargs.pop("stream_options")
                    _warn_stream_options_unsupported_once(
                        self.config.provider, self.config.model_name, stream_route,
                    )
                    continue
                raise
            except (APIConnectionError, APIStatusError) as exc:
                if (
                    "stream_options" in kwargs
                    and _stream_options_rejected(exc)
                ):
                    # Endpoint rejects include_usage (older
                    # vLLM/Ollama). Drop it and retry immediately —
                    # zero-usage streaming beats a dead stream; warn
                    # once per provider:model so the operator knows
                    # streamed cost is untracked there.
                    kwargs.pop("stream_options")
                    _warn_stream_options_unsupported_once(
                        self.config.provider, self.config.model_name, stream_route,
                    )
                    continue
                if (
                    tools
                    and isinstance(exc, APIStatusError)
                    and _is_tool_use_unsupported_error(exc)
                ):
                    self._tool_use_unsupported = True
                    yield from LLMProvider.turn_stream(
                        self, messages, tools, system=system,
                        max_tokens=max_tokens,
                        cache_control=cache_control,
                    )
                    return
                if is_credit_exhausted(exc):
                    raise  # let callers fail fast
                if _is_rate_limit(exc):
                    from core.llm.throttle import broadcast_rate_limit
                    broadcast_rate_limit()
                if not _is_transient_openai(exc) or attempt >= max_retries:
                    # redact_secrets + endpoint scrub, not just
                    # escape — same SDK exception class as turn()
                    # above (header/prompt/URL echo).
                    from core.security.log_sanitisation import (
                        sanitise_for_terminal,
                    )
                    from core.security.redaction import redact_secrets
                    # The SDK names the status only for JSON bodies; a
                    # proxy's HTML or a cut-off body would hide it here.
                    text = str(exc)
                    if (isinstance(exc, APIStatusError)
                            and f"Error code: {exc.status_code}" not in text):
                        text = f"Error code: {exc.status_code} - {text}"
                    logger.warning(
                        "OpenAICompatibleProvider.turn_stream: %s",
                        sanitise_for_terminal(redact_secrets(_redact_endpoint(
                            text, self.config.api_base,
                        )), max_len=512),
                    )
                    yield StreamChunk(
                        type="done", stop_reason=StopReason.ERROR,
                    )
                    return
                time.sleep(2.0 ** attempt)

        if resp is None:
            yield StreamChunk(type="done", stop_reason=StopReason.ERROR)
            return

        # ---- consume stream ----------------------------------------------
        tool_calls_seen: dict[int, str] = {}
        input_tokens = output_tokens = 0
        # Characters of output received so far — the mid-stream
        # failure path books an output estimate from this when the
        # final usage payload never arrived.
        approx_output_chars = 0
        stop = StopReason.ERROR

        try:
            for chunk in resp:
                # include_usage delivers usage on a final empty-choices
                # chunk; some compat servers attach it to the last
                # content chunk instead — read it wherever it appears.
                usage = getattr(chunk, "usage", None)
                if usage:
                    input_tokens = (
                        getattr(usage, "prompt_tokens", 0) or 0
                    )
                    output_tokens = (
                        getattr(usage, "completion_tokens", 0) or 0
                    )
                if not chunk.choices:
                    continue

                choice = chunk.choices[0]
                delta = choice.delta

                if delta and getattr(delta, "content", None):
                    approx_output_chars += len(delta.content)
                    yield StreamChunk(
                        type="text_delta", text=delta.content,
                    )

                if delta and getattr(delta, "tool_calls", None):
                    for tc in delta.tool_calls:
                        idx = tc.index
                        if tc.id:
                            tool_calls_seen[idx] = tc.id
                            yield StreamChunk(
                                type="tool_call_start",
                                tool_call_id=tc.id,
                                tool_call_name=(
                                    getattr(tc.function, "name", "") or ""
                                ),
                            )
                        if (
                            tc.function
                            and getattr(tc.function, "arguments", None)
                        ):
                            approx_output_chars += len(
                                tc.function.arguments,
                            )
                            yield StreamChunk(
                                type="tool_call_delta",
                                tool_call_id=tool_calls_seen.get(idx, ""),
                                tool_call_input_delta=tc.function.arguments,
                            )

                if choice.finish_reason:
                    stop = _OPENAI_FINISH_REASON_MAP.get(
                        choice.finish_reason, StopReason.ERROR,
                    )
                    for idx in sorted(tool_calls_seen):
                        yield StreamChunk(
                            type="tool_call_end",
                            tool_call_id=tool_calls_seen[idx],
                        )
        except Exception as exc:
            # Mid-stream disconnect: the usage chunk + track_usage
            # below never run, so tokens the API already billed would
            # go unbooked. Book what the received chunks reported —
            # the final usage payload usually never arrived, so fall
            # back to a 4-chars/token estimate over the delta text
            # received (same heuristic as ``estimate_tokens``, without
            # buffering the stream) — then raise the sanitised typed
            # error the non-streaming paths use.
            booked_out = output_tokens or approx_output_chars // 4
            if input_tokens or booked_out:
                try:
                    self.track_usage(
                        tokens=input_tokens + booked_out,
                        cost=self._calculate_cost_split(
                            input_tokens, booked_out,
                        ),
                        input_tokens=input_tokens,
                        output_tokens=booked_out,
                        duration=time.monotonic() - t_start,
                    )
                except Exception as book_exc:  # noqa: BLE001 — best-effort booking
                    logger.debug(
                        "stream failure usage booking skipped: %s",
                        book_exc,
                    )
            raise self._convert_stream_failure(exc) from exc
        finally:
            resp.close()

        duration = time.monotonic() - t_start

        yield StreamChunk(
            type="usage",
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )

        cost = self._calculate_cost_split(input_tokens, output_tokens)
        self.track_usage(
            tokens=input_tokens + output_tokens,
            cost=cost,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            duration=duration,
        )

        yield StreamChunk(type="done", stop_reason=stop)


# ---------------------------------------------------------------------------
# OpenAI tool-use helpers
# ---------------------------------------------------------------------------

# Warn once per connection and model when an OpenAI-compat endpoint rejects
# ``stream_options.include_usage`` — streamed turns there report zero
# usage, so the operator should know cost tracking has a hole rather
# than seeing a warning flood. The set doubles as the process-lifetime
# "known unsupported" registry consulted before sending the option
# again (an endpoint upgraded mid-process re-enables on restart — the
# same staleness window the warn-once already accepts).
_STREAM_OPTIONS_UNSUPPORTED_WARNED: set[str] = set()
_stream_options_warned_lock = threading.Lock()


def _stream_options_rejected(exc: BaseException) -> bool:
    """Learn only field-specific request or old-SDK keyword rejection."""
    from openai import APIStatusError

    text = str(exc)
    if not isinstance(exc, TypeError):
        if not isinstance(exc, APIStatusError) or exc.status_code not in (400, 422):
            return False
        from httpx import ResponseNotRead

        body = exc.body
        try:
            raw = exc.response.content
        except ResponseNotRead:
            return False
        # Re-read only the bounded, already buffered error envelope. The SDK
        # may select its inner error while retaining unrelated outer fields
        # in the exception display message.
        if len(raw) > 65536:
            return False
        if raw:
            try:
                body = exc.response.json()
            except (ValueError, UnicodeError, RecursionError):
                if not isinstance(body, str) or raw.lstrip().startswith((b"{", b"[")):
                    return False
        if isinstance(body, dict):
            for metadata in (body, body.get("error")):
                if not isinstance(metadata, dict):
                    continue
                error_type = metadata.get("type")
                if error_type is not None and (
                    not isinstance(error_type, str)
                    or error_type not in {"invalid_request_error", "validation_error"}
                ):
                    return False
            body = body.get("error", body)
            if not isinstance(body, (dict, str)):
                return False
        if isinstance(body, str):
            text = body
        elif body is None:
            if raw:
                return False
        elif not isinstance(body, dict):
            return False
        if isinstance(body, dict):
            param, code = body.get("param"), body.get("code")
            parameters = {"stream_options", "stream_options.include_usage"}
            codes = {"unsupported_parameter", "unknown_parameter", "unrecognized_parameter", "unsupported_value"}
            if (param is not None and not isinstance(param, str)) or (code is not None and not isinstance(code, str)):
                return False
            if (param is not None and param not in parameters) or (code is not None and code not in codes):
                return False
            if param in parameters and code in codes:
                return True
            text = body.get("message", "")
            if not isinstance(text, str):
                return False
    text = text.lower()
    if isinstance(exc, TypeError):
        return bool(re.search(r"\bunexpected keyword argument\s+['\"]stream_options['\"]", text))
    field = (
        r"(?:'stream_options(?:\.include_usage)?'|\"stream_options(?:\.include_usage)?\"|"
        r"\bstream_options(?:\.include_usage)?(?=$|[\s,;:)\]}]))"
    )
    return bool(re.search(
        r"\b(?:unsupported|unknown|unexpected|unrecognized|unrecognised)\s+"
        r"(?:parameter|field|(?:keyword\s+)?argument)(?:\s*[:=])?\s*" + field, text,
    ) or re.search(field + r"\s+(?:is\s+)?(?:not\s+supported|unsupported)\b", text))



def _stream_options_route_key(provider: OpenAICompatibleProvider) -> str:
    """Opaque identity for the actual SDK connection, not its mutable config."""
    client = provider.client
    endpoint = getattr(client, "base_url", None)
    credential = getattr(client, "api_key", None)
    if not isinstance(credential, str):
        credential = provider.config.api_key
    dispatcher = getattr(getattr(client, "_client", None), "_raptor_dispatcher_route_namespace", None)
    identity = [str(endpoint) if endpoint is not None else provider.config.api_base,
                credential, dispatcher if isinstance(dispatcher, str) else None]
    return hashlib.sha256(dumps_canonical(identity).encode("utf-8")).hexdigest()


def _stream_options_known_unsupported(provider: str, model: str, route: str) -> bool:
    """True once this connection and model rejected ``stream_options`` —
    callers then omit the option up front instead of burning one paid
    attempt per streamed call on an endpoint that always rejects it."""
    with _stream_options_warned_lock:
        return f"{provider}:{model}:{route}" in _STREAM_OPTIONS_UNSUPPORTED_WARNED


def _warn_stream_options_unsupported_once(provider: str, model: str, route: str) -> None:
    key = f"{provider}:{model}:{route}"
    with _stream_options_warned_lock:
        if key in _STREAM_OPTIONS_UNSUPPORTED_WARNED:
            return
        _STREAM_OPTIONS_UNSUPPORTED_WARNED.add(key)
    logger.warning(
        "%s rejects stream_options.include_usage — streamed turns for "
        "%s report zero usage (cost untracked on this transport)",
        provider, model,
    )


# OpenAI's native finish_reason → our enum.
_OPENAI_FINISH_REASON_MAP = {
    "stop": StopReason.COMPLETE,
    "tool_calls": StopReason.NEEDS_TOOL_CALL,
    "length": StopReason.MAX_TOKENS,
    "content_filter": StopReason.REFUSED,
    "function_call": StopReason.NEEDS_TOOL_CALL,            # legacy alias
}


def _consumed_attempt_message(
    exc: BaseException, provider: str, model_name: str,
) -> str | None:
    """Spend-aware veto for the ``turn()`` transient-retry loops — the
    sibling surface of ``LLMClient``'s attempt loops. Returns the
    terminal error message when the failed attempt's upstream
    generation is already processed (and billed) — the dispatcher
    stamped its response head ``response-started`` and the failure is
    wire-class — so a transient-class re-send would buy the same
    generation again; ``None`` when ordinary transient policy applies.

    Delegates to ``core.llm.client._consumed_attempt_veto`` so there
    is exactly ONE gate, one ``RAPTOR_LLM_RETRY_CONSUMED`` escape
    hatch, and one operator-warning shape across both retry surfaces
    (the veto logs the spend; callers only turn the returned message
    into their own terminal error value). Lazy import keeps the
    module graph acyclic. Only the non-streaming ``turn()`` loops
    need this: the ``turn_stream()`` retry loops wrap the stream OPEN
    alone (which completes at the response head, before any billed
    output is at stake), and mid-stream deaths there propagate to the
    tool-use loop's content-gated retry instead of being re-sent.
    """
    if not isinstance(exc, Exception):
        return None
    from core.llm.client import _consumed_attempt_veto
    veto = _consumed_attempt_veto(exc, provider, model_name)
    return str(veto) if veto is not None else None


def _is_transient_openai(exc: BaseException) -> bool:
    """Same shape as the Anthropic helper. 429 + 5xx retryable;
    permanent 4xx fails fast."""
    from openai import (  # type: ignore[import-not-found]
        APIConnectionError,
        APIStatusError,
    )
    if isinstance(exc, APIConnectionError):
        return True
    if isinstance(exc, APIStatusError):
        status = getattr(exc, "status_code", None)
        return status == 429 or (status is not None and 500 <= status < 600)
    return False


def _is_tool_use_unsupported_error(exc: BaseException) -> bool:
    """Heuristic: does ``exc`` look like a 4xx rejection from the
    bound model saying it doesn't support tool / function calling?

    Conservative by design — false positives make us synthesise when
    native would have worked (cheaper outcome — synthesis still
    produces correct results, just slower per turn). False negatives
    keep the existing fail-fast behaviour, which is what users see
    without this detection at all.

    Detects 4xx (not 429) responses whose error body mentions a
    tool/function keyword alongside an unsupported/not-supported
    phrase. Covers Ollama (``model 'X' does not support tools``),
    Mistral, vLLM, and similar shims. OpenAI and Anthropic models
    never produce this error class — every current model on those
    providers supports tool-use natively.
    """
    from openai import APIStatusError  # type: ignore[import-not-found]
    if not isinstance(exc, APIStatusError):
        return False
    status = getattr(exc, "status_code", None)
    if status is None or status >= 500 or status == 429:
        return False                                         # transient or server-side

    text = str(exc).lower()
    body = getattr(exc, "body", None)
    if isinstance(body, dict):
        err = body.get("error", body)
        if isinstance(err, dict):
            text += " " + str(err.get("message", "")).lower()
        elif isinstance(err, str):
            text += " " + err.lower()

    # Tighter heuristic — pre-fix `"does not" in text` matched
    # unrelated 4xx negations (`does not have permission`, `does not
    # include billing`, `does not match expected schema`) producing
    # false-positive synthesis fallback when native tool-use was
    # actually broken for an UNRELATED reason. Require a phrase that
    # actually links the negation to tool/function support.
    return any(
        phrase in text for phrase in (
            "does not support tools",
            "does not support tool",
            "does not support function",
            "doesn't support tools",
            "doesn't support tool",
            "doesn't support function",
            "no tool support",
            "no function support",
            "tools are not supported",
            "tool calls not supported",
            "tool calling not supported",
            "function calling not supported",
            "function calls not supported",
            "function calling is not supported",
            "function calls are not supported",
            "tools unsupported",
            "tool_use not supported",
        )
    )


def _message_to_openai_wire(m: Message) -> list[dict[str, Any]]:
    r"""One :class:`Message` → 1+ OpenAI wire dicts.

    OpenAI splits user messages with multiple :class:`ToolResult`\ s
    into N separate ``role:"tool"`` messages (each carrying its own
    ``tool_call_id``), unlike Anthropic which packs them in one user
    message's content array.

    Empty assistant turns (``content=[]``, which the loop can produce
    on ``StopReason.ERROR``) emit ``{"role": "assistant",
    "content": ""}`` — most OpenAI-compatible backends reject an
    assistant message with neither ``content`` nor ``tool_calls``,
    so the empty-string is the safe wire form.

    Genuinely-empty user turns (no text, no tool results) symmetrically
    emit ``{"role": "user", "content": ""}``. Pre-fix this returned
    `[]` — most backends rejected the request as malformed (the
    next assistant turn followed an absent user turn).

    User turns carrying both text and tool_results emit the tool
    messages first, then a trailing ``role:"user"`` text message —
    OpenAI requires tool messages to immediately follow the prior
    assistant's ``tool_calls`` (text in between breaks the link).
    """
    if m.provider_continuation is not None:
        raise ValueError("native Responses continuation cannot be converted to Chat Completions")
    if m.role == "assistant":
        text_parts: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        for b in m.content:
            if isinstance(b, TextBlock):
                text_parts.append(b.text)
            elif isinstance(b, ToolCall):
                tool_calls.append({
                    "id": b.id,
                    "type": "function",
                    "function": {
                        "name": b.name,
                        "arguments": json.dumps(b.input),
                    },
                })
        out: dict[str, Any] = {"role": "assistant"}
        if text_parts:
            out["content"] = "".join(text_parts)
        if tool_calls:
            out["tool_calls"] = tool_calls
        if not text_parts and not tool_calls:
            out["content"] = ""
        return [out]
    # user role
    out_msgs: list[dict[str, Any]] = []
    text_parts = []
    for b in m.content:
        if isinstance(b, TextBlock):
            text_parts.append(b.text)
        elif isinstance(b, ToolResult):
            out_msgs.append({
                "role": "tool",
                "tool_call_id": b.tool_use_id,
                "content": b.content,
            })
    if text_parts:
        out_msgs.append({"role": "user", "content": "".join(text_parts)})
    elif not out_msgs:
        # Genuinely empty user message — no text, no tool results.
        # Pre-fix returned `[]`, which produced a wire-shape with no
        # message for this turn at all. Most OpenAI-compat backends
        # then reject the request as malformed (assistant turn
        # without prior user). Symmetric with the assistant-role
        # branch above which also emits `{"content": ""}` for the
        # genuinely-empty case.
        out_msgs.append({"role": "user", "content": ""})
    return out_msgs


_STREAM_TRANSPORT_ENV = "RAPTOR_LLM_STREAM_TRANSPORT"


def _stream_transport_enabled() -> bool:
    """Opt-in: carry non-streaming Anthropic calls over the SDK's
    streaming transport (``messages.stream`` +
    ``get_final_message()`` — the identical ``Message`` object a
    plain ``create`` returns, so downstream parsing is unchanged).

    Why an operator would want it: a corporate proxy that applies an
    idle timer to relayed bytes kills tunnels that go quiet, and a
    thinking model is silent for minutes on a non-streamed call. SSE
    keeps bytes flowing for the whole generation, so the tunnel never
    looks idle — the fix TCP keepalive cannot provide (probes are not
    tunnel payload).

    Off by default, deliberately: flipping transports based on
    detected network topology would make proxied hosts silently
    exercise different code paths than direct hosts. The operator
    opts in per-deployment.
    """
    return os.environ.get(_STREAM_TRANSPORT_ENV, "").strip().lower() in (
        "1", "true", "yes", "on",
    )


# Per-call streaming opt-in (``generate_structured(..., stream=True)``).
# The env knob above is deliberately topology-neutral; this is the
# complementary CALLER-side justification — the caller knows its
# response is long (study batches, contract audits), which no amount
# of network sniffing can. Thread-local because the instructor path
# reaches the SDK through the rebound ``messages.create`` several
# frames below the call that opted in, and reviews run in parallel
# worker threads. Set/cleared around one synchronous provider call.
_STREAM_OVERRIDE = threading.local()


def _stream_override_active() -> bool:
    return bool(getattr(_STREAM_OVERRIDE, "on", False))


def _streamify_messages_create(client) -> None:
    """Extend the opt-in streaming transport to ``messages.create``
    callers on this client instance.

    ``generate()``/``turn()`` check ``_stream_transport_enabled()``
    themselves, but instructor's structured generation calls
    ``messages.create`` directly on the wrapped SDK client — the one
    call class large enough to hit upstream's non-streaming
    long-request abort (structured study batches on a thinking model
    generate for longer than the ~10-minute ceiling). Rebinding
    ``create`` here, BEFORE ``instructor.from_anthropic`` wraps it,
    carries that leg over ``messages.stream`` +
    ``get_final_message()`` — the identical ``Message`` object, so
    instructor's parsing/validation is unchanged.

    The env gate is evaluated per call, not at patch time, so the
    rebind is inert while the knob is off and long-lived clients
    honour knob changes. Never applied to SSE-incapable surfaces
    (Bedrock runtime/InvokeModel — see the construction-time warning).
    """
    messages = client.messages
    real_create = messages.create
    real_stream = messages.stream

    def _create_via_stream_transport(**kw):
        kw.pop("stream", None)
        if not (_stream_override_active() or _stream_transport_enabled()):
            return real_create(**kw)
        with real_stream(**kw) as _stream:
            return _stream.get_final_message()

    messages.create = _create_via_stream_transport


class AnthropicProvider(LLMProvider):
    """
    LLM provider using the Anthropic SDK.

    Native support for Claude models with proper system message handling
    and token counting.
    """

    _prepared_wire_admission_protocol = 1

    def __init__(self, config: ModelConfig) -> None:
        super().__init__(config)
        if not _provider_sdk_available("ANTHROPIC_SDK_AVAILABLE"):
            msg = "Anthropic SDK not installed. Run: pip install anthropic"
            raise ImportError(msg)

        # Phase B: route through the credential-isolation dispatcher when
        # the worker has been spawned with one in place. Tie-breaker:
        # ``RAPTOR_LLM_SOCKET`` wins over ``config.api_key`` so the
        # dispatcher path actually gets exercised in opt-in workflows.
        # The env-direct fallback stays in place until Phase C drops the
        # API-key passthrough entirely.
        if os.environ.get("RAPTOR_LLM_SOCKET"):
            from core.llm.dispatcher.client import make_anthropic_client
            self.client = make_anthropic_client(timeout=config.timeout)
            logger.debug("AnthropicProvider: routing via credential-isolation dispatcher")
        else:
            from core.llm.http_pool import sdk_http_client
            self.client = _provider_sdk_object("anthropic").Anthropic(
                api_key=config.api_key,
                timeout=config.timeout,
                # RAPTOR's own retry loops (LLMClient.generate /
                # generate_structured, turn()'s transient-error loop)
                # are the single retry authority. The SDK default
                # (max_retries=2) stacks multiplicatively under them —
                # up to 3x the attempts per logical call, each burning
                # a full read timeout during an upstream brownout.
                max_retries=0,
                # Pooled transport whose idle keepalive outlives the
                # inter-call gap — the SDK default expires idle
                # connections after 5s, forcing a reconnect (and,
                # behind chained proxies, CONNECT negotiation per
                # hop) on nearly every call. See core.llm.http_pool.
                http_client=sdk_http_client(config.timeout),
            )
            logger.debug("AnthropicProvider: direct SDK (no dispatcher)")

        # Repair instructor's reask assembly before first use: a
        # completion carrying PARALLEL tool_use blocks otherwise
        # retries with unpaired ids and dies on a 400 (see
        # core.llm.instructor_reask).
        from core.llm.instructor_reask import ensure_anthropic_reask_pairing
        ensure_anthropic_reask_pairing()
        # Must precede from_anthropic so instructor wraps the
        # transport-aware ``create``.
        _streamify_messages_create(self.client)
        from .anthropic_strict_tools import install_strict_tool_adapter
        install_strict_tool_adapter(self.client)
        self._init_instructor(lambda: _instructor_for_use().from_anthropic(self.client))

        # SSE capability for the per-call streaming opt-in. True for
        # the Anthropic API and the dispatcher's mantle route; the
        # Bedrock builder clears it on the runtime (InvokeModel)
        # surface, which has no SSE.
        self._stream_sse_ok = True

        # Per-instance flag: have we warned about silent cache-failure
        # for this model? Warns once per provider instance to avoid
        # spam, since the silent-failure is a model-level property
        # (claude-opus-4-5 and claude-opus-4-6 verified non-caching as
        # of 2026-05-04 — Anthropic accepts the cache_control marker
        # but doesn't honor it). See ``_maybe_warn_silent_cache_failure``.
        self._caching_warning_emitted = False

        logger.debug("Initialized AnthropicProvider: %s", config.model_name)

    def generate(self, prompt: str, system_prompt: str | None = None,
                 **kwargs) -> LLMResponse:
        """Generate completion using the Anthropic SDK."""
        messages = [{"role": "user", "content": prompt}]

        create_kwargs = {
            **_prepared_wire_kwargs(kwargs),
            "model": self.config.model_name,
            "messages": messages,
            "max_tokens": kwargs.get("max_tokens", self.config.max_tokens),
        }
        # Per-call timeout ceiling. Call classes plumb ``timeout_s``
        # (REVIEW_TIMEOUT_S=480 for reviews, SHORT_CALL_TIMEOUT_S=120
        # for summaries) — previously only the claudecode transport
        # honoured it, so SDK calls ran at the client-level default
        # (120s): every deep-dive review needing >120s died in
        # 3 SDK attempts x 120s walls while its class ceiling said
        # 480. The SDK accepts a per-request ``timeout`` override.
        _timeout_s = kwargs.get("timeout_s")
        if _timeout_s:
            try:
                create_kwargs["timeout"] = float(_timeout_s)
            except (TypeError, ValueError):
                pass
        # Opus 4.7+ deprecated `temperature` (400 if sent); omit it for those.
        if supports_temperature(self.config.model_name):
            create_kwargs["temperature"] = kwargs.get("temperature", self.config.temperature)
        if system_prompt:
            create_kwargs["system"] = [{
                "type": "text",
                "text": system_prompt,
                "cache_control": {"type": "ephemeral"},
            }]

        # Per-call opt-in (``stream=True`` kwarg or the structured
        # path's thread-local) is gated on SSE capability — pipeline
        # callers opt in blind to the deployment's surface. The env
        # knob stays ungated: an operator who set it on a
        # non-streaming surface gets the documented loud 400, not a
        # silent transport downgrade.
        _call_stream = (
            (kwargs.get("stream") or _stream_override_active())
            and getattr(self, "_stream_sse_ok", True)
        )
        try:
            t_start = time.monotonic()
            if _call_stream or _stream_transport_enabled():
                with self.client.messages.stream(**create_kwargs) as _stream:
                    response = _stream.get_final_message()
            else:
                response = self.client.messages.create(**create_kwargs)
            duration = time.monotonic() - t_start

            # Usage/cost first, THEN the shape guards: a response the
            # guards reject (empty content, thinking-only) is still a
            # completed, billed generation. Booking before raising
            # keeps the provider ledger — the budget-enforcement floor
            # (``max(total_cost, provider_spend_usd)``) — honest for
            # failed attempts; pre-fix a class-wide shape failure
            # (thinking consuming the whole shared output budget on a
            # reasoning-tier model) burned full-price calls that
            # reached neither ledger nor telemetry.
            input_tokens = 0
            output_tokens = 0
            thinking_tokens = 0
            cache_read_tokens = 0
            cache_write_tokens = 0
            if response.usage:
                input_tokens = response.usage.input_tokens or 0
                output_tokens = response.usage.output_tokens or 0
                thinking_tokens = getattr(response.usage, 'thinking_tokens', 0) or 0
                cache_read_tokens = getattr(response.usage, 'cache_read_input_tokens', 0) or 0
                cache_write_tokens = getattr(response.usage, 'cache_creation_input_tokens', 0) or 0
            tokens_used = input_tokens + output_tokens + thinking_tokens + cache_read_tokens + cache_write_tokens
            cost = self._calculate_cost_split(
                input_tokens, output_tokens, thinking_tokens,
                cache_read_tokens=cache_read_tokens,
                cache_write_tokens=cache_write_tokens,
            )

            def _raise_paid(err: BaseException) -> None:
                """Book the rejected response's spend, stamp the
                attribution attributes, raise. Booking is best-effort
                (same never-raises contract as the instructor booking
                twin) — a ledger exception must not replace the shape
                error the caller's classifiers key on."""
                try:
                    self.track_usage(
                        tokens_used, cost, input_tokens, output_tokens,
                        duration,
                        cache_read_tokens=cache_read_tokens,
                        cache_write_tokens=cache_write_tokens,
                    )
                except Exception:  # noqa: BLE001 — booking must not mask the shape error
                    logger.debug(
                        "shape-guard spend booking failed",
                        exc_info=True,
                    )
                _attach_billed_usage(
                    err, cost_usd=cost, tokens_in=input_tokens,
                    tokens_out=output_tokens + thinking_tokens,
                    tokens_total=tokens_used,
                    usage_reported=_sdk_usage_reported(response.usage, "input_tokens", "output_tokens"),
                )
                raise err

            # Extract text from response (guard against empty/non-text
            # content). Reasoning-tier models prepend thinking blocks —
            # the text block is not necessarily first, so take the
            # first block that HAS text rather than content[0].
            if not response.content:
                # Zero content blocks. The stop_reason says WHY, and
                # dropping it turned a diagnosable model boundary into
                # an opaque transport-looking failure (observed live:
                # a whole call class dying with "returned empty
                # content" while sibling classes succeeded on the
                # same route — no way to tell refusal from
                # truncation from the artifacts).
                stop = response.stop_reason or "unknown"
                if stop == "refusal":
                    # Hard refusal: the API ends the turn with
                    # stop_reason="refusal" and may return no content
                    # at all. Phrased with "model refused" so
                    # structured_call.classify_error_text buckets it
                    # 'blocked' and telemetry disposition reads
                    # "blocked" — a model boundary, not a transport
                    # failure; an identical retry cannot change it.
                    msg = (
                        "Anthropic model refused request "
                        "(stop_reason=refusal, empty content)"
                    )
                    _raise_paid(RuntimeError(msg))
                if stop == "max_tokens":
                    msg = (
                        "Anthropic returned empty content with "
                        "stop_reason=max_tokens — output budget "
                        "exhausted before the first content block "
                        "(on reasoning-tier models thinking can "
                        "consume the entire budget)"
                    )
                    _raise_paid(_llm_truncation_error(msg))
                msg = (
                    f"Anthropic returned empty content "
                    f"(stop_reason={stop})"
                )
                _raise_paid(RuntimeError(msg))
            text_block = next(
                (b for b in response.content if hasattr(b, 'text')), None,
            )
            if text_block is None:
                # `getattr` with default — pre-fix `first_block.type`
                # raised AttributeError mid-error-formatting if the
                # block lacked BOTH `text` AND `type` (a future SDK
                # shape change or unexpected response variant). The
                # AttributeError replaced the informative
                # "non-text content" message with a confusing
                # internal-state crash.
                block_types = ", ".join(
                    str(getattr(b, 'type', '<unknown>'))
                    for b in response.content
                )
                msg = (
                    f"Anthropic returned no text content block "
                    f"(got: {block_types}; stop_reason="
                    f"{response.stop_reason or 'unknown'})"
                )
                if (response.stop_reason or "") == "max_tokens":
                    # Thinking-only content ended by the output cap is
                    # the same condition as the empty-content
                    # max_tokens guard above — reasoning consumed the
                    # whole shared budget before the first text block —
                    # so it must carry the same typed truncation
                    # marker. Pre-fix it raised untyped: the study
                    # lane's split-retry/classification saw a generic
                    # provider failure, and one live run re-bought the
                    # identical full-price failure for hours.
                    _raise_paid(_llm_truncation_error(msg))
                _raise_paid(RuntimeError(msg))
            content = text_block.text  # type: ignore[union-attr]
            finish_reason = response.stop_reason or "complete"

            self.track_usage(
                tokens_used, cost, input_tokens, output_tokens, duration,
                cache_read_tokens=cache_read_tokens,
                cache_write_tokens=cache_write_tokens,
            )
            logger.debug("[Anthropic] model=%s, tokens=%s, cost=$%.4f, duration=%.2fs", self.config.model_name, tokens_used, cost, duration)

            return LLMResponse(
                content=content,
                model=self.config.model_name,
                provider=self.config.provider.lower(),
                tokens_used=tokens_used,
                cost=cost,
                finish_reason=finish_reason,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                thinking_tokens=thinking_tokens,
                duration=duration,
                cache_read_tokens=cache_read_tokens,
                cache_write_tokens=cache_write_tokens,
                resolved_model=_extract_resolved_model(response),
                usage_reported=_sdk_usage_reported(response.usage, "input_tokens", "output_tokens"),
            )

        except Exception as e:
            # Same hardening rationale as OpenAICompatibleProvider.generate
            # above — SDK exception bodies can include prompt + headers.
            from core.security.log_sanitisation import sanitise_for_terminal
            from core.security.redaction import redact_secrets
            # DEBUG, not ERROR — same rationale as OpenAI above:
            # the LLMClient retry loop emits an operator-visible
            # WARNING for the same failure.
            logger.debug("Anthropic completion failed: %s",
                         sanitise_for_terminal(redact_secrets(str(e)),
                                               max_len=1024))
            raise

    def generate_structured(self, prompt: str, schema: dict[str, Any],
                           system_prompt: str | None = None,
                           **kwargs) -> StructuredResponse:
        from .anthropic_strict_tools import (
            NativeStrictSchemaUnavailable, native_haiku_surface,
            project_strict_schema, strict_tool_scope,
        )
        kwargs.pop("_native_strict_selected", None)
        selected = (_provider_sdk_available("ANTHROPIC_SDK_AVAILABLE")
                    and native_haiku_surface(self, _provider_sdk_object("anthropic")))
        if not selected:
            return self._generate_structured_transport(
                prompt, schema, system_prompt=system_prompt, **kwargs)
        if self.instructor_client is None:
            return self._generate_structured_transport(
                prompt, schema, system_prompt=system_prompt, **kwargs)
        try:
            projection = project_strict_schema(schema)
        except NativeStrictSchemaUnavailable:
            # Select the original validation transport BEFORE any attempt.
            # Unsupported native grammar must not break an existing schema,
            # and must never trigger a second wire call after native dispatch.
            logger.debug("Native strict schema unavailable; retaining original validation transport")
            return self._generate_structured_transport(
                prompt, schema, system_prompt=system_prompt, **kwargs)
        logger.debug("Anthropic native structural projection original=%s wire=%s",
                     projection.original_sha256, projection.wire_sha256)
        protocol = (
            "Native tool transport: return the requested tool input, not its JSON schema. "
            "Follow its exact required keys and enums. Optional original fields use "
            "machine presence arrays: [] means omitted, [value] means present. "
            "Never put more than one value in a presence array. This encoding is "
            "transport metadata, not evidence or permission to invent source facts. "
            "Original required fields keep their declared values, not presence arrays."
        )
        if projection.json_optionals:
            protocol = (
                "Native audited review transport: return tool input, never its JSON schema. "
                "Original REQUIRED fields keep their normal types and enums. Each object's "
                "optional original fields go in __raptor_optional_json as one JSON-encoded "
                "OBJECT STRING; use {} when none are present. Do not repeat required fields "
                "or add foreign keys there. Preserve null versus omission only where allowed. "
                "Original local validators and source registrars remain authoritative; this "
                "transport is not evidence or permission to invent facts. Original field contract:\n"
                + projection.original_json)
        native_system = (system_prompt + "\n\n" if system_prompt else "") + protocol
        with strict_tool_scope(self.client, projection):
            return self._generate_structured_transport(
                prompt, schema, system_prompt=native_system,
                _native_strict_selected=True, **kwargs)

    def _generate_structured_transport(self, prompt: str, schema: dict[str, Any],
                                      system_prompt: str | None = None,
                                      **kwargs) -> StructuredResponse:
        """Generate structured output using Instructor (or JSON fallback).

        ``stream=True`` opts this one call onto the streaming
        transport (SSE-capable surfaces only): the caller knows its
        response is long — study batches on a thinking model exceed
        upstream's ~10-minute non-streaming abort — a justification
        the topology-neutral env knob cannot express. Scoped via a
        thread-local so both the instructor leg (which reaches the
        SDK through the rebound ``messages.create``) and the
        JSON-in-prompt fallback (which rides ``generate``) honour it.
        """
        _call_stream = (
            bool(kwargs.get("stream"))
            and getattr(self, "_stream_sse_ok", True)
        )
        if not _call_stream:
            return self._generate_structured_impl(
                prompt, schema, system_prompt=system_prompt, **kwargs)
        # Restore (not clear) on exit so a nested opted-in call cannot
        # switch the remainder of its outer call back to non-streaming.
        _prev = getattr(_STREAM_OVERRIDE, "on", False)
        _STREAM_OVERRIDE.on = True
        try:
            return self._generate_structured_impl(
                prompt, schema, system_prompt=system_prompt, **kwargs)
        finally:
            _STREAM_OVERRIDE.on = _prev

    def _generate_structured_impl(
            self, prompt: str, schema: dict[str, Any],
            system_prompt: str | None = None,
            **kwargs) -> StructuredResponse:
        native_strict = kwargs.pop("_native_strict_selected", False) is True
        governed = kwargs.pop("_governed_single_attempt", False) is True
        pydantic_model = _dict_schema_to_pydantic(schema)
        if native_strict:
            from .anthropic_strict_tools import project_strict_schema, wire_response_model
            pydantic_model = wire_response_model(pydantic_model, project_strict_schema(schema))
        # See OpenAI provider — caller-supplied temperature must
        # reach the API for DispatchTask's per-task temperatures
        # (analysis 0.2, consensus 0.3) to take effect.
        temperature = kwargs.get("temperature", self.config.temperature)

        # Try Instructor first
        if self.instructor_client is not None:
            t_start = time.monotonic()
            try:
                messages = [{"role": "user", "content": prompt}]

                create_kwargs = {
                    **_prepared_wire_kwargs(kwargs),
                    "model": self.config.model_name,
                    "response_model": pydantic_model,
                    "messages": messages,
                    # Per-call override honoured: callers cap
                    # structured generations (e.g. study batches) to
                    # stay inside non-streaming request limits — the
                    # config ceiling is the default, not a floor.
                    "max_tokens": kwargs.get(
                        "max_tokens", self.config.max_tokens),
                }
                # Per-call timeout ceiling (see ``generate``): without
                # it structured review calls ran at the client-level
                # default (120s) while their class ceiling said 480s —
                # the exact calls large enough to need instructor were
                # the ones the wall killed. Instructor forwards unknown
                # kwargs to the underlying SDK ``messages.create``.
                _timeout_s = kwargs.get("timeout_s")
                if _timeout_s:
                    try:
                        create_kwargs["timeout"] = float(_timeout_s)
                    except (TypeError, ValueError):
                        pass
                # Opus 4.7+ deprecated `temperature` (400 if sent); omit it for those.
                if supports_temperature(self.config.model_name):
                    create_kwargs["temperature"] = temperature
                if system_prompt:
                    create_kwargs["system"] = [{
                        "type": "text",
                        "text": system_prompt,
                        "cache_control": {"type": "ephemeral"},
                    }]

                t_start = time.monotonic()
                result, completion = self.instructor_client.messages.create_with_completion(
                    # Instructor v2 counts retries AFTER the initial wire.
                    # The outer client owns each newly admitted generation.
                    **({"max_retries": 0} if governed or native_strict else {}),
                    **create_kwargs,
                )
                duration = time.monotonic() - t_start

                result_dict = result.model_dump()
                full_response = json.dumps(result_dict, indent=2)

                input_tokens = 0
                output_tokens = 0
                thinking_tokens = 0
                cache_read_tokens = 0
                cache_write_tokens = 0
                if completion.usage:
                    input_tokens = completion.usage.input_tokens or 0
                    output_tokens = completion.usage.output_tokens or 0
                    thinking_tokens = getattr(completion.usage, 'thinking_tokens', 0) or 0
                    cache_read_tokens = getattr(completion.usage, 'cache_read_input_tokens', 0) or 0
                    cache_write_tokens = getattr(completion.usage, 'cache_creation_input_tokens', 0) or 0
                tokens_used = input_tokens + output_tokens + thinking_tokens + cache_read_tokens + cache_write_tokens
                cost = self._calculate_cost_split(
                    input_tokens, output_tokens, thinking_tokens,
                    cache_read_tokens=cache_read_tokens,
                    cache_write_tokens=cache_write_tokens,
                )
                self.track_usage(
                    tokens_used, cost, input_tokens, output_tokens, duration,
                    cache_read_tokens=cache_read_tokens,
                    cache_write_tokens=cache_write_tokens,
                )

                self._note_instructor_success()
                # Per-call usage rides on the response. The client
                # previously re-derived it by diffing the provider's
                # SHARED aggregate counters before/after the call —
                # under parallel workers that delta swallows every
                # concurrent call's spend and multiply-books the same
                # money (observed live: one run's spend enforced as
                # more than double actual and terminated at 25/40
                # reviews). The exact figures are
                # computed right here; return them.
                return StructuredResponse(
                    result=result_dict,
                    raw=full_response,
                    cost=cost,
                    tokens_used=tokens_used,
                    duration=duration,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cache_read_tokens=cache_read_tokens,
                    cache_write_tokens=cache_write_tokens,
                    resolved_model=_extract_resolved_model(completion),
                    usage_reported=_sdk_usage_reported(completion.usage, "input_tokens", "output_tokens"),
                )

            except Exception as e:
                # A completed-but-invalid generation still spent money.
                self._book_instructor_failure_usage(
                    e, time.monotonic() - t_start)
                if self._instructor_exception_route(e) == "owner_stop":
                    # Preserve prior completed-response usage above. The outer
                    # prepared client restores the exact original refusal.
                    raise
                refusal = _instructor_refusal_stop(e)
                if refusal is not None:
                    # Hard refusal surfaced through the tool-use leg as
                    # empty tool args. Not instructor unreliability —
                    # don't count it toward the instructor-disable cap —
                    # and not retryable — don't re-send the same content
                    # via the JSON fallback. Phrased with "model
                    # refused" so classify_error_text buckets it
                    # 'blocked' (same contract as generate()'s
                    # empty-content refusal path).
                    msg = (
                        "Anthropic model refused request "
                        f"(stop_reason={refusal}, instructor tool-use "
                        "leg — tool args empty)"
                    )
                    raise RuntimeError(msg) from e
                truncation = _instructor_truncation_stop(e)
                if truncation is not None:
                    # Output budget exhausted mid-tool-call. Not
                    # instructor unreliability — no strike toward the
                    # disable cap — and not worth the JSON fallback:
                    # an identical re-send at the same max_tokens
                    # re-truncates deterministically, buying a second
                    # paid call for a guaranteed failure. The message
                    # keeps the "truncated (output token limit"
                    # phrasing the audit orchestrator's _classify_error
                    # keys on (class "truncation" — retried there at
                    # reduced context), matching the Gemini native
                    # structured guard and the JSON fallback's own
                    # truncation guard.
                    logger.warning(
                        "Structured response truncated for %s/%s "
                        "(stop_reason=%s) — output token limit hit on "
                        "the instructor tool-use leg; skipping JSON "
                        "fallback re-send",
                        self.config.provider, self.config.model_name,
                        truncation,
                    )
                    msg = (
                        "Structured response truncated (output token "
                        f"limit reached, stop_reason={truncation}, "
                        "instructor tool-use leg)"
                    )
                    raise _llm_truncation_error(msg) from e
                route = self._instructor_exception_route(e)
                if route != "fallback":
                    # Boundary failure (blocked/auth/quota): see the
                    # OpenAI-shape funnel — no fallback re-send, no
                    # instructor strike.
                    logger.info(
                        "Instructor failure routed to caller (%s) for "
                        "%s/%s — skipping JSON fallback re-send",
                        route, self.config.provider, self.config.model_name,
                    )
                    raise
                # Selected native requests never silently resend through
                # the unconstrained JSON-in-prompt fallback. The original
                # outer governed retry retains sole attempt/accounting authority.
                if native_strict:
                    raise
                self._note_instructor_failure(e)

                if governed:
                    raise

        # Fallback: JSON-in-prompt
        return self._structured_fallback(
            prompt, schema, pydantic_model, system_prompt,
            timeout_s=kwargs.get("timeout_s"),
            max_tokens=kwargs.get("max_tokens"),
            temperature=kwargs.get("temperature"),
            **({"_governed_wire_token": kwargs["_governed_wire_token"]}
               if kwargs.get("_governed_wire_token") is not None else {}),
        )

    # ------------------------------------------------------------------
    # Tool-use turn primitive — Anthropic-native.
    # ------------------------------------------------------------------
    #
    # Honours all three Anthropic cache regions (system / tools /
    # history-through-index) via ``cache_control: {"type": "ephemeral"}``
    # markers. Cost computation accounts for ``cache_read`` (0.1x input
    # rate) and ``cache_creation`` (1.25x input rate) per Anthropic's
    # documented multipliers. Beta task-budget endpoint via
    # ``provider_specific={"anthropic_task_budget_beta": True,
    # "anthropic_task_budget_tokens": N}``.

    def supports_tool_use(self) -> bool: return True
    def supports_prompt_caching(self) -> bool: return True
    def supports_parallel_tools(self) -> bool: return True

    def compute_cost(self, response: TurnResponse) -> float:
        """Anthropic cost: standard input/output + cache_write (1.25x
        input) + cache_read (0.1x input) per Anthropic's pricing.

        ``response.cost_usd``, when set, takes precedence — same
        rationale as the ABC default.
        """
        if response.cost_usd is not None:
            return response.cost_usd
        from .model_data import (
            ANTHROPIC_CACHE_READ_MULTIPLIER,
            ANTHROPIC_CACHE_WRITE_MULTIPLIER,
        )
        in_per_m, out_per_m = self.price_per_million()
        return (
            response.input_tokens * in_per_m
            + response.output_tokens * out_per_m
            + response.cache_write_tokens * in_per_m * ANTHROPIC_CACHE_WRITE_MULTIPLIER
            + response.cache_read_tokens * in_per_m * ANTHROPIC_CACHE_READ_MULTIPLIER
        ) / 1_000_000.0

    def turn(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef],
        *,
        system: str | None = None,
        max_tokens: int = 4096,
        cache_control: CacheControl = _DEFAULT_CACHE_CONTROL,
        anthropic_task_budget_beta: bool = False,
        anthropic_task_budget_tokens: int | None = None,
        max_retries: int = 3,
        backoff_factor: float = 2.0,
        **_unused: Any,
    ) -> TurnResponse:
        """Send one round-trip to Anthropic.

        Provider-specific kwargs:
          * ``anthropic_task_budget_beta``: route via
            ``client.beta.messages.create`` (cost-cap beta endpoint).
            Activating the beta requires both this flag (sets the
            ``betas=["task-budgets-..."]`` header) AND
            ``anthropic_task_budget_tokens`` (sets the
            ``output_config.task_budget`` request body).
          * ``anthropic_task_budget_tokens``: total token budget
            communicated to the model via
            ``output_config: {task_budget: {type: "tokens", total: N}}``.
            Required when ``anthropic_task_budget_beta=True``.
          * ``max_retries`` / ``backoff_factor``: retry on transient
            errors (connection / 429 / 5xx). Permanent 4xx fails
            fast.
        """
        if anthropic_task_budget_beta and anthropic_task_budget_tokens is None:
            msg = (
                "anthropic_task_budget_beta=True requires "
                "anthropic_task_budget_tokens=N (total token budget the "
                "model self-regulates against). Without it the beta "
                "endpoint accepts the request but no budget is enforced."
            )
            raise ValueError(msg)
        if _unused:
            logger.debug(
                "AnthropicProvider.turn: ignoring unrecognised kwargs: %s", sorted(_unused)
            )

        # ---- system block --------------------------------------------
        # Anthropic accepts a string OR a content list. Use the list
        # form when caching the system prompt so the cache_control
        # marker can attach to it; otherwise the simpler string form.
        system_arg: str | list | None
        if system:
            if cache_control.system:
                system_arg = [{
                    "type": "text",
                    "text": system,
                    "cache_control": {"type": "ephemeral"},
                }]
            else:
                system_arg = system
        else:
            system_arg = None

        # ---- tools ---------------------------------------------------
        tool_schemas: list[dict[str, Any]] = [
            {
                "name": t.name,
                "description": t.description,
                "input_schema": t.input_schema,
            }
            for t in tools
        ]
        if cache_control.tools and tool_schemas:
            last = dict(tool_schemas[-1])
            last["cache_control"] = {"type": "ephemeral"}
            tool_schemas[-1] = last

        # ---- messages ------------------------------------------------
        wire_messages = [_message_to_anthropic_wire(m) for m in messages]
        if (
            cache_control.history_through_index is not None
            and 0 <= cache_control.history_through_index < len(wire_messages)
        ):
            _attach_anthropic_cache_marker(
                wire_messages[cache_control.history_through_index],
            )

        # ---- dispatch (with retry on transient errors) ---------------
        # Routing to ``client.beta.messages.create`` is necessary but
        # not sufficient — the beta only activates when the beta name
        # appears in the ``betas=[...]`` request parameter.
        create_fn = (
            self.client.beta.messages.create
            if anthropic_task_budget_beta
            else self.client.messages.create
        )
        kwargs: dict[str, Any] = {
            "model": self.config.model_name,
            "max_tokens": max_tokens,
            "messages": wire_messages,
            "tools": tool_schemas or None,
        }
        if anthropic_task_budget_beta:
            kwargs["betas"] = [_ANTHROPIC_TASK_BUDGET_BETA]
            kwargs["output_config"] = {
                "task_budget": {
                    "type": "tokens",
                    "total": anthropic_task_budget_tokens,
                },
            }
        if system_arg is not None:
            kwargs["system"] = system_arg
        send_kwargs = {k: v for k, v in kwargs.items() if v is not None}

        from anthropic import (  # type: ignore[import-not-found]
            APIConnectionError,
            APIError,
            APIStatusError,
        )
        # Stream-transport opt-in never applies to the task-budget
        # beta — the beta endpoint is create-only (see turn_stream's
        # docstring for the same constraint on real streaming).
        use_stream_transport = (
            _stream_transport_enabled() and not anthropic_task_budget_beta
        )
        t_start = time.monotonic()
        for attempt in range(max_retries + 1):
            # Attempt-local spend signal — same contract as the
            # LLMClient loops: a stale response-started stamp from an
            # earlier dispatcher-routed success must not veto THIS
            # attempt's failure.
            from core.llm.client import _clear_attempt_spend_signal
            _clear_attempt_spend_signal()
            try:
                if use_stream_transport:
                    with self.client.messages.stream(
                        **send_kwargs,
                    ) as _stream:
                        resp = _stream.get_final_message()
                else:
                    resp = create_fn(**send_kwargs)
                break
            except (APIConnectionError, APIStatusError, APIError) as exc:
                if is_credit_exhausted(exc):
                    raise  # let callers fail fast
                # Spend-aware gate before the transient policy — same
                # contract as the OpenAI turn() loop above: a
                # mid-response death's generation is already billed
                # upstream; the veto logged the spend warning.
                consumed_msg = _consumed_attempt_message(
                    exc, self.config.provider, self.config.model_name,
                )
                if consumed_msg is not None:
                    return TurnResponse(
                        content=[],
                        stop_reason=StopReason.ERROR,
                        input_tokens=0,
                        output_tokens=0,
                        error_message=consumed_msg,
                    )
                if _is_rate_limit(exc):
                    from core.llm.throttle import broadcast_rate_limit
                    broadcast_rate_limit()
                if not _is_transient_anthropic(exc) or attempt >= max_retries:
                    kind = "transient" if _is_transient_anthropic(exc) else "permanent"
                    # escape_nonprintable + redact_secrets — see
                    # OpenAICompatibleProvider.turn above for the
                    # rationale (APIError bodies may echo auth
                    # headers and the prompt).
                    from core.security.log_sanitisation import escape_nonprintable
                    from core.security.redaction import redact_secrets
                    err_msg = (
                        f"{kind} error after {attempt + 1} attempt(s): "
                        f"{escape_nonprintable(redact_secrets(_redact_endpoint(str(exc), self.config.api_base)))}"
                    )
                    logger.warning("AnthropicProvider.turn: %s", err_msg)
                    return TurnResponse(
                        content=[],
                        stop_reason=StopReason.ERROR,
                        input_tokens=0,
                        output_tokens=0,
                        error_message=err_msg,
                    )
                delay = (backoff_factor ** attempt) * (0.5 + random.random())
                from core.security.log_sanitisation import sanitise_for_terminal
                from core.security.redaction import redact_secrets
                # WARNING with cumulative elapsed, not INFO: during an
                # upstream brownout each attempt burns a full read
                # timeout, and at INFO the operator sees a silent stall
                # (observed: a 50-minute review-loop hang diagnosable
                # only by SIGTERM). Same level the OpenAI loop uses.
                logger.warning(
                    "AnthropicProvider.turn: transient error attempt "
                    "%d/%d (%.0fs elapsed), retrying in %.1fs: %s",
                    attempt + 1, max_retries + 1,
                    time.monotonic() - t_start, delay,
                    sanitise_for_terminal(redact_secrets(_redact_endpoint(
                        str(exc), self.config.api_base,
                    )), max_len=512),
                )
                time.sleep(delay)
        # No `else:` branch — the for/else here was dead. Every
        # exception path either returns early (permanent error,
        # tool-use unsupported, retries exhausted) or continues to
        # retry. Success path breaks. The for/else body would only
        # fire if the loop exhausted naturally without break, which
        # is unreachable: `attempt >= max_retries` in the except
        # triggers the early return before the loop would naturally
        # terminate.
        duration = time.monotonic() - t_start

        # ---- normalise response --------------------------------------
        stop = _ANTHROPIC_STOP_REASON_MAP.get(
            resp.stop_reason or "", StopReason.ERROR,
        )
        out_blocks: list = []
        for block in resp.content:
            block_type = getattr(block, "type", None)
            if block_type == "text":
                out_blocks.append(TextBlock(text=block.text))
            elif block_type == "tool_use":
                out_blocks.append(ToolCall(
                    id=block.id,
                    name=block.name,
                    input=dict(block.input) if block.input else {},
                ))

        usage = resp.usage
        turn_response = TurnResponse(
            content=out_blocks,
            stop_reason=stop,
            input_tokens=(getattr(usage, "input_tokens", 0) or 0) if usage else 0,
            output_tokens=(getattr(usage, "output_tokens", 0) or 0) if usage else 0,
            cache_read_tokens=(
                getattr(usage, "cache_read_input_tokens", 0) or 0
            ) if usage else 0,
            cache_write_tokens=(
                getattr(usage, "cache_creation_input_tokens", 0) or 0
            ) if usage else 0,
        )
        # Track usage so multi-turn loop spend shows up alongside
        # generate() in provider stats. Without this, ``LLMClient.
        # get_stats()`` reports 0 cost / 0 tokens for tool-use even
        # when the loop ran for many turns. Cost via ``compute_cost``
        # so cache multipliers (1.25x write, 0.1x read) apply.
        # ``tokens`` is cache-inclusive to match what ``generate()``
        # books into the aggregate total — summing only in+out here
        # made ``total_tokens`` undercount tool-use turns relative to
        # single-shot calls on the same traffic.
        cost = self.compute_cost(turn_response)
        self.track_usage(
            tokens=(turn_response.input_tokens + turn_response.output_tokens
                    + turn_response.cache_read_tokens
                    + turn_response.cache_write_tokens),
            cost=cost,
            input_tokens=turn_response.input_tokens,
            output_tokens=turn_response.output_tokens,
            duration=duration,
            cache_read_tokens=turn_response.cache_read_tokens,
            cache_write_tokens=turn_response.cache_write_tokens,
        )
        self._maybe_warn_silent_cache_failure(turn_response, cache_control)
        return turn_response

    def _maybe_warn_silent_cache_failure(
        self,
        response: TurnResponse,
        cache_control: CacheControl,
    ) -> None:
        """Detect when ``cache_control`` markers are silently no-op'd.

        Anthropic's published cacheable-region minimum is 1024 tokens
        (Opus / Sonnet) or 2048 (Haiku 3.5). Empirically (2026-05-04)
        some model versions enforce a higher de-facto minimum and
        return ``cache_creation_input_tokens=0,
        cache_read_input_tokens=0`` for cache_control opt-ins below
        that minimum, with no error — silent no-op. Consumers planning
        cost budgets around cache savings (cve-diff is the headline
        case) won't see the savings, with no signal until the bill
        comes in.

        Warn once per provider instance when all conditions hold:
          * ``cache_control`` was opt-in (caller asked for caching)
          * ``input_tokens >= 8192`` — well above any observed model's
            de-facto minimum, so a zero-cache outcome is a real signal,
            not a "your request was too small" false positive
          * ``cache_creation_input_tokens == 0`` AND
            ``cache_read_input_tokens == 0``

        The 8192 floor trades sensitivity for specificity: smaller
        cacheable regions that legitimately fall below a model's
        minimum won't trigger spurious warnings, but real silent-
        no-op cases on production-sized prompts (cve-diff: 5K+ tokens
        of system + tools) still surface.

        Scope: per-provider-instance. Each ``LLMClient`` builds its
        own provider via ``_get_provider``, and a fresh agentic run
        typically constructs a fresh client. Operators running the
        same setup repeatedly will see the warning once per run —
        loud enough to act on, not so loud as to hide in noise. A
        cross-process / cross-run dedup would need module-level
        state and isn't worth the complexity for a one-time signal.
        """
        if self._caching_warning_emitted:
            return
        requested = (
            cache_control.system
            or cache_control.tools
            or cache_control.history_through_index is not None
        )
        if not requested:
            return
        if response.input_tokens < 8192:
            return                                          # below threshold
        if response.cache_read_tokens > 0 or response.cache_write_tokens > 0:
            return                                          # caching is working
        logger.warning(
            "AnthropicProvider: model %r did not populate cache fields on a turn with cache_control opt-in and %s input tokens — cache savings won't apply for requests this size. Common causes: (1) this model's de-facto cacheable-region minimum is higher than the documented 1024 tokens; (2) the cacheable subset (system + tools when those are opted in) is below the model's minimum even though total input is above 8192. Try a different model (claude-opus-4-7, claude-sonnet-5-5) or increase the cacheable region size. This warning fires once per provider instance.", self.config.model_name, response.input_tokens
        )
        self._caching_warning_emitted = True

    def supports_streaming(self) -> bool:
        return True

    def turn_stream(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef],
        *,
        system: str | None = None,
        max_tokens: int = 4096,
        cache_control: CacheControl = _DEFAULT_CACHE_CONTROL,
        **_unused: Any,
    ) -> Iterator[StreamChunk]:
        """Streaming turn via ``client.messages.stream()``.

        Same argument construction as :meth:`turn` but yields
        :class:`StreamChunk` objects as the API response arrives.
        Does not support the task-budget beta endpoint (use
        non-streaming :meth:`turn` for that).
        """
        if _unused:
            logger.debug(
                "AnthropicProvider.turn_stream: ignoring unrecognised "
                "kwargs: %s", sorted(_unused),
            )

        # ---- system block (same as turn) --------------------------------
        system_arg: str | list | None
        if system:
            if cache_control.system:
                system_arg = [{
                    "type": "text",
                    "text": system,
                    "cache_control": {"type": "ephemeral"},
                }]
            else:
                system_arg = system
        else:
            system_arg = None

        # ---- tools -------------------------------------------------------
        tool_schemas: list[dict[str, Any]] = [
            {
                "name": t.name,
                "description": t.description,
                "input_schema": t.input_schema,
            }
            for t in tools
        ]
        if cache_control.tools and tool_schemas:
            last = dict(tool_schemas[-1])
            last["cache_control"] = {"type": "ephemeral"}
            tool_schemas[-1] = last

        # ---- messages ----------------------------------------------------
        wire_messages = [_message_to_anthropic_wire(m) for m in messages]
        if (
            cache_control.history_through_index is not None
            and 0 <= cache_control.history_through_index < len(wire_messages)
        ):
            _attach_anthropic_cache_marker(
                wire_messages[cache_control.history_through_index],
            )

        # ---- build send_kwargs -------------------------------------------
        kwargs: dict[str, Any] = {
            "model": self.config.model_name,
            "max_tokens": max_tokens,
            "messages": wire_messages,
            "tools": tool_schemas or None,
        }
        if system_arg is not None:
            kwargs["system"] = system_arg
        send_kwargs = {k: v for k, v in kwargs.items() if v is not None}

        # ---- stream ------------------------------------------------------
        t_start = time.monotonic()
        current_tool_id = ""
        input_tokens = output_tokens = cache_read = cache_write = 0
        # Characters of output received so far — the mid-stream
        # failure path books an output estimate from this when no
        # message_delta usage arrived before the disconnect.
        approx_output_chars = 0
        stop = StopReason.ERROR

        try:
            with self.client.messages.stream(**send_kwargs) as stream:
                for event in stream:
                    event_type = getattr(event, "type", "")

                    if event_type == "content_block_start":
                        cb = getattr(event, "content_block", None)
                        if cb and getattr(cb, "type", "") == "tool_use":
                            current_tool_id = getattr(cb, "id", "")
                            yield StreamChunk(
                                type="tool_call_start",
                                tool_call_id=current_tool_id,
                                tool_call_name=getattr(cb, "name", ""),
                            )
                    elif event_type == "text":
                        text = getattr(event, "text", "")
                        approx_output_chars += len(text)
                        yield StreamChunk(
                            type="text_delta",
                            text=text,
                        )
                    elif event_type == "input_json":
                        partial = getattr(event, "partial_json", "")
                        approx_output_chars += len(partial)
                        yield StreamChunk(
                            type="tool_call_delta",
                            tool_call_id=current_tool_id,
                            tool_call_input_delta=partial,
                        )
                    elif event_type == "content_block_stop":
                        if current_tool_id:
                            yield StreamChunk(
                                type="tool_call_end",
                                tool_call_id=current_tool_id,
                            )
                            current_tool_id = ""
                    elif event_type == "message_start":
                        msg = getattr(event, "message", None)
                        if msg:
                            u = getattr(msg, "usage", None)
                            if u:
                                input_tokens = (
                                    getattr(u, "input_tokens", 0) or 0
                                )
                                cache_read = (
                                    getattr(u, "cache_read_input_tokens", 0)
                                    or 0
                                )
                                cache_write = (
                                    getattr(u, "cache_creation_input_tokens", 0)
                                    or 0
                                )
                    elif event_type == "message_delta":
                        delta = getattr(event, "delta", None)
                        if delta:
                            sr = getattr(delta, "stop_reason", "")
                            stop = _ANTHROPIC_STOP_REASON_MAP.get(
                                sr or "", StopReason.ERROR,
                            )
                        u = getattr(event, "usage", None)
                        if u:
                            output_tokens = (
                                getattr(u, "output_tokens", 0) or 0
                            )
        except Exception as exc:
            # Mid-stream disconnect (or a failure opening the stream):
            # the usage chunk + track_usage below never run, so tokens
            # the API already billed would go unbooked. Book what the
            # received events reported — input/cache from
            # message_start; output from message_delta when it arrived,
            # else a 4-chars/token estimate over the delta text
            # received — then raise the sanitised typed error the
            # non-streaming paths use.
            booked_out = output_tokens or approx_output_chars // 4
            if input_tokens or booked_out or cache_read or cache_write:
                try:
                    cost = self.compute_cost(TurnResponse(
                        content=[], stop_reason=StopReason.ERROR,
                        input_tokens=input_tokens,
                        output_tokens=booked_out,
                        cache_read_tokens=cache_read,
                        cache_write_tokens=cache_write,
                    ))
                    self.track_usage(
                        tokens=(input_tokens + booked_out
                                + cache_read + cache_write),
                        cost=cost,
                        input_tokens=input_tokens,
                        output_tokens=booked_out,
                        duration=time.monotonic() - t_start,
                        cache_read_tokens=cache_read,
                        cache_write_tokens=cache_write,
                    )
                except Exception as book_exc:  # noqa: BLE001 — best-effort booking
                    logger.debug(
                        "stream failure usage booking skipped: %s",
                        book_exc,
                    )
            raise self._convert_stream_failure(exc) from exc

        duration = time.monotonic() - t_start

        yield StreamChunk(
            type="usage",
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cache_read_tokens=cache_read,
            cache_write_tokens=cache_write,
        )

        cost = self.compute_cost(TurnResponse(
            content=[], stop_reason=stop,
            input_tokens=input_tokens, output_tokens=output_tokens,
            cache_read_tokens=cache_read, cache_write_tokens=cache_write,
        ))
        # Cache-inclusive aggregate for the same reason as the
        # non-streaming ``turn()`` booking: ``generate()`` counts cache
        # tokens into ``total_tokens``, so the turn paths must too.
        self.track_usage(
            tokens=input_tokens + output_tokens + cache_read + cache_write,
            cost=cost,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            duration=duration,
            cache_read_tokens=cache_read,
            cache_write_tokens=cache_write,
        )

        yield StreamChunk(type="done", stop_reason=stop)


# ---------------------------------------------------------------------------
# Anthropic tool-use helpers (module-level — used by
# ``AnthropicProvider.turn``)
# ---------------------------------------------------------------------------

# Beta header name for Anthropic's task-budget endpoint. Activated by
# the ``anthropic_task_budget_beta=True`` provider-specific kwarg —
# routing to ``client.beta.messages.create`` is necessary BUT NOT
# SUFFICIENT; the ``betas=[...]`` parameter must also be passed for
# the server to actually honour the beta.
_ANTHROPIC_TASK_BUDGET_BETA = "task-budgets-2026-03-13"

# Anthropic's native stop_reason → our enum.
_ANTHROPIC_STOP_REASON_MAP = {
    "end_turn": StopReason.COMPLETE,
    "stop_sequence": StopReason.COMPLETE,
    "tool_use": StopReason.NEEDS_TOOL_CALL,
    "pause_turn": StopReason.PAUSE_TURN,
    "max_tokens": StopReason.MAX_TOKENS,
    "refusal": StopReason.REFUSED,
}


def _is_transient_anthropic(exc: BaseException) -> bool:
    """``True`` when ``exc`` is a connection / 429 / 5xx error worth
    retrying. Permanent 4xx (auth, schema, not-found) are False so
    callers fail fast instead of burning budget on hopeless retries."""
    from anthropic import (  # type: ignore[import-not-found]
        APIConnectionError,
        APIStatusError,
    )
    if isinstance(exc, APIConnectionError):
        return True
    if isinstance(exc, APIStatusError):
        status = getattr(exc, "status_code", None)
        return status == 429 or (status is not None and 500 <= status < 600)
    return False


def _is_rate_limit(exc: BaseException) -> bool:
    """``True`` when ``exc`` is specifically a 429 rate-limit error.

    Provider-agnostic: checks ``status_code`` attribute regardless of
    the SDK exception type.  Used to signal the adaptive throttle
    (halve concurrency) — distinct from ``_is_transient_*`` which
    also covers 5xx and connection errors.
    """
    return getattr(exc, "status_code", None) == 429


def is_credit_exhausted(exc: BaseException) -> bool:
    """``True`` when ``exc`` indicates the API account has run out of
    credit or has a billing problem that no amount of retrying will fix.

    Provider-agnostic: checks the exception message for credit/billing
    keywords across Anthropic (400 ``credit balance is too low``),
    OpenAI (429 ``exceeded your current quota``), and generic shims.

    The message/body arms require transport corroboration
    (``is_api_transport_exception``): billing exhaustion is a statement
    the PROVIDER makes via its error envelope, never something model
    output can assert. A validation/shape exception quoting model
    content that happens to contain billing vocabulary is inert —
    logged at DEBUG, never classified — because this verdict kills the
    retry policy and labels the telemetry disposition ``budget``.
    """
    status = getattr(exc, "status_code", None)
    # Only 400/401/402/403/429 carry billing errors — 5xx never does.
    if status is not None and status >= 500:
        return False
    text = str(exc).lower()
    body = getattr(exc, "body", None)
    if isinstance(body, dict):
        err = body.get("error", body)
        if isinstance(err, dict):
            text += " " + str(err.get("message", "")).lower()
        elif isinstance(err, str):
            text += " " + err.lower()
    matched = any(phrase in text for phrase in (
        "credit balance is too low",
        "exceeded your current quota",
        "insufficient_quota",
        "billing hard limit",
        "account has been deactivated",
        "billing not active",
        "reached your specified api usage limits",
    ))
    if not matched:
        return False
    if not is_api_transport_exception(exc):
        logger.debug(
            "Billing vocabulary in non-transport %s ignored "
            "(content-level match without transport corroboration)",
            type(exc).__name__,
        )
        return False
    return True


def _message_to_anthropic_wire(m: Message) -> dict[str, Any]:
    r"""Our :class:`Message` → Anthropic wire dict.

    Anthropic accepts mixed content lists per turn — text, tool_use,
    and tool_result blocks all live in the same ``content`` array;
    role determines which subset is valid (assistant: text + tool_use;
    user: text + tool_result).

    Empty :class:`Message`\ s (``content=[]``) — which the loop can
    produce when a turn returns ``StopReason.ERROR`` with no blocks —
    are emitted as ``[{"type": "text", "text": ""}]`` so the wire
    shape stays valid if a caller resumes from a failed run.
    """
    out_content: list[dict[str, Any]] = []
    for block in m.content:
        if isinstance(block, TextBlock):
            out_content.append({"type": "text", "text": block.text})
        elif isinstance(block, ToolCall):                  # assistant role only
            out_content.append({
                "type": "tool_use",
                "id": block.id,
                "name": block.name,
                "input": block.input,
            })
        elif isinstance(block, ToolResult):                # user role only
            out_content.append({
                "type": "tool_result",
                "tool_use_id": block.tool_use_id,
                "content": block.content,
                "is_error": block.is_error,
            })
    if not out_content:
        out_content.append({"type": "text", "text": ""})
    return {"role": m.role, "content": out_content}


def _attach_anthropic_cache_marker(message: dict[str, Any]) -> None:
    """Mutate ``message["content"][-1]`` in-place to carry a
    cache_control marker. Anthropic places the marker on the LAST
    block of a region to cache everything preceding it within that
    message."""
    if not message["content"]:
        return
    last = dict(message["content"][-1])
    last["cache_control"] = {"type": "ephemeral"}
    message["content"][-1] = last


def _pooled_gemini_http_options(timeout: float):
    """``HttpOptions`` carrying a pooled httpx client, or ``None``
    when this google-genai version has no ``httpx_client`` injection
    point.

    Feature-detected rather than version-pinned: ``httpx_client`` is
    the same field the dispatcher route relies on, but the direct
    route must keep working (with the SDK's own transport) on
    versions that predate it.
    """
    try:
        from google.genai.types import HttpOptions
    except ImportError:
        return None
    if "httpx_client" not in getattr(HttpOptions, "model_fields", {}):
        return None
    from core.llm.http_pool import sdk_http_client
    return HttpOptions(httpx_client=sdk_http_client(timeout))


class GeminiProvider(LLMProvider):
    """Native Google Gemini provider using the google-genai SDK.

    Advantages over the OpenAI-compatible shim:
    - Exposes thoughts_token_count for accurate cost tracking
    - Native schema-constrained JSON output (server-side grammar enforcement)
    - No dependency on Google's OpenAI compatibility layer

    Falls back to OpenAICompatibleProvider if google-genai is not installed.
    """

    def __init__(self, config: ModelConfig) -> None:
        super().__init__(config)
        if not _genai_available():
            msg = "google-genai SDK not installed: pip install google-genai"
            raise RuntimeError(msg)

        import threading
        self._clients_lock = threading.Lock()
        # {thread_id: Client} — bounded by live-thread reaping.
        self._clients: dict[int, Any] = {}
        logger.debug(
            "Initialized GeminiProvider: %s", config.model_name
        )

        # Pre-build safety settings once.  RAPTOR is a security research
        # tool — Gemini's default safety filter for "dangerous content"
        # blocks exploit code, ASan crash reports, and vulnerability
        # analysis prompts.  Disable that single category so the model
        # can reason about the same material a human analyst would read.
        from google.genai.types import SafetySetting
        self._safety_settings = [
            SafetySetting(
                category="HARM_CATEGORY_DANGEROUS_CONTENT",  # type: ignore[arg-type]
                threshold="BLOCK_NONE",  # type: ignore[arg-type]
            ),
        ]

    @property
    def client(self):
        """Per-thread client -- google-genai is not thread-safe."""
        import threading
        tid = threading.get_ident()
        with self._clients_lock:
            c = self._clients.get(tid)
            if c is not None:
                return c
            # Reap clients for dead threads to prevent leaks.
            alive = {t.ident for t in threading.enumerate()}
            dead = [k for k in self._clients if k not in alive]
            for k in dead:
                self._clients.pop(k, None)
        # Build client outside the lock (may do I/O).
        if os.environ.get("RAPTOR_LLM_SOCKET"):
            from google.genai.types import HttpOptions

            from core.llm.dispatcher.client import (
                make_gemini_base_url,
            )
            # Thread the configured per-model timeout through to the
            # worker→dispatcher httpx client — Gemini thinking calls
            # routinely exceed the 60s httpx default it was pinned to.
            base_url, http_client = make_gemini_base_url(
                timeout=self.config.timeout,
            )
            new_client = _genai_for_use().Client(
                api_key="dummy-not-used",
                http_options=HttpOptions(
                    base_url=base_url,
                    httpx_client=http_client,
                ),
            )
            logger.debug(
                "GeminiProvider: routing via "
                "credential-isolation dispatcher"
            )
        else:
            # Pooled transport whose idle keepalive outlives the
            # inter-call gap (see core.llm.http_pool); falls back to
            # the SDK's own transport when this google-genai version
            # has no httpx_client injection point.
            _http_options = _pooled_gemini_http_options(
                self.config.timeout,
            )
            if _http_options is not None:
                new_client = _genai_for_use().Client(
                    api_key=self.config.api_key,
                    http_options=_http_options,
                )
            else:
                new_client = _genai_for_use().Client(
                    api_key=self.config.api_key,
                )
            logger.debug(
                "GeminiProvider: direct SDK (no dispatcher)"
            )
        with self._clients_lock:
            # Another thread may have raced us for same tid (not
            # possible in CPython, but harmless to check).
            self._clients.setdefault(tid, new_client)
            return self._clients[tid]

    def generate(self, prompt: str, system_prompt: str | None = None,
                 **kwargs) -> LLMResponse:
        """Generate completion using the native Gemini SDK."""
        config_kwargs = {
            "temperature": kwargs.get("temperature", self.config.temperature),
            "max_output_tokens": kwargs.get("max_tokens", self.config.max_tokens),
        }

        contents = [{"role": "user", "parts": [{"text": prompt}]}]
        config_kwargs["safetySettings"] = self._safety_settings
        generate_kwargs = {
            "model": self.config.model_name,
            "contents": contents,
            "config": config_kwargs,
        }
        if system_prompt:
            generate_kwargs["config"]["system_instruction"] = system_prompt  # type: ignore[index]

        try:
            t_start = time.monotonic()
            response = self.client.models.generate_content(**generate_kwargs)
            duration = time.monotonic() - t_start

            if not response.text and not response.candidates:
                # Surface prompt_feedback when available — it explains
                # why Gemini returned nothing (safety block, etc.).
                pf = getattr(response, 'prompt_feedback', None)
                pf_reason = ""
                if pf:
                    br = getattr(pf, 'block_reason', None)
                    if br:
                        pf_reason = f" (blocked: {br})"
                msg = f"Gemini returned empty response{pf_reason}"
                raise RuntimeError(msg)

            content = response.text or ""
            finish_reason = "complete"
            if response.candidates and response.candidates[0].finish_reason:
                fr = response.candidates[0].finish_reason
                finish_reason = getattr(fr, 'name', str(fr)).lower()

            # Gemini safety filters block exploit/attack content — detect and raise
            # so the caller sees a clear error rather than empty content
            if not content and finish_reason in ('safety', 'recitation', 'blocked', 'other'):
                msg = (
                    f"Gemini blocked response (finish_reason={finish_reason}). "
                    f"This typically happens with exploit code or attack scenario prompts."
                )
                raise RuntimeError(msg)

            input_tokens = 0
            output_tokens = 0
            thinking_tokens = 0
            if response.usage_metadata:
                input_tokens = response.usage_metadata.prompt_token_count or 0
                output_tokens = response.usage_metadata.candidates_token_count or 0
                thinking_tokens = getattr(response.usage_metadata, 'thoughts_token_count', 0) or 0

            tokens_used = input_tokens + output_tokens + thinking_tokens
            cost = self._calculate_cost_split(input_tokens, output_tokens, thinking_tokens)

            self.track_usage(tokens_used, cost, input_tokens, output_tokens, duration)
            logger.debug("[Gemini] model=%s, tokens=%s, cost=$%.4f, duration=%.2fs, thinking=%s",
                         self.config.model_name, tokens_used, cost, duration, thinking_tokens)

            return LLMResponse(
                content=content,
                model=self.config.model_name,
                provider="gemini",
                tokens_used=tokens_used,
                cost=cost,
                finish_reason=finish_reason,
                resolved_model=_extract_resolved_model(response),
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                thinking_tokens=thinking_tokens,
                duration=duration,
            )

        except Exception as e:
            # Same hardening rationale as OpenAICompatibleProvider.generate.
            from core.security.log_sanitisation import sanitise_for_terminal
            from core.security.redaction import redact_secrets
            # DEBUG, not ERROR — same rationale as OpenAI above:
            # the LLMClient retry loop emits an operator-visible
            # WARNING for the same failure.
            logger.debug("Gemini completion failed: %s",
                         sanitise_for_terminal(redact_secrets(str(e)),
                                               max_len=1024))
            raise

    def generate_structured(self, prompt: str, schema: dict[str, Any],
                           system_prompt: str | None = None,
                           **kwargs) -> StructuredResponse:
        """Generate structured output using Gemini's native JSON mode."""
        governed = kwargs.pop("_governed_single_attempt", False) is True
        # Normalize simple schema to JSON Schema format so both pydantic and
        # Gemini schema conversion see the same structure
        normalized = _normalize_schema(schema)
        pydantic_model = _dict_schema_to_pydantic(normalized)

        max_out = kwargs.pop("max_tokens", None) or self.config.max_tokens
        config_kwargs = {
            "temperature": kwargs.get("temperature", self.config.temperature),
            "max_output_tokens": max_out,
            "response_mime_type": "application/json",
            "response_schema": _schema_to_gemini(normalized),
        }

        if max_out >= 16384:
            try:
                from google.genai.types import ThinkingConfig
                raw_budget = max_out - 16384
                if "flash" in self.config.model_name.lower():
                    budget = min(raw_budget, 24576)
                else:
                    budget = min(raw_budget, 32768)
                budget = max(budget, 128)
                config_kwargs["thinking_config"] = ThinkingConfig(
                    thinkingBudget=budget,  # type: ignore[call-arg]
                )
            except (ImportError, TypeError):
                pass

        contents = [{"role": "user", "parts": [{"text": prompt}]}]
        config_kwargs["safetySettings"] = self._safety_settings
        generate_kwargs = {
            "model": self.config.model_name,
            "contents": contents,
            "config": config_kwargs,
        }
        if system_prompt:
            generate_kwargs["config"]["system_instruction"] = system_prompt  # type: ignore[index]

        try:
            t_start = time.monotonic()
            response = self.client.models.generate_content(**generate_kwargs)
            duration = time.monotonic() - t_start

            input_tokens = 0
            output_tokens = 0
            thinking_tokens = 0
            if response.usage_metadata:
                input_tokens = response.usage_metadata.prompt_token_count or 0
                output_tokens = response.usage_metadata.candidates_token_count or 0
                thinking_tokens = getattr(response.usage_metadata, 'thoughts_token_count', 0) or 0

            tokens_used = input_tokens + output_tokens + thinking_tokens
            cost = self._calculate_cost_split(input_tokens, output_tokens, thinking_tokens)
            self.track_usage(tokens_used, cost, input_tokens, output_tokens, duration)

            logger.debug("[Gemini] structured model=%s, tokens=%s, cost=$%.4f, duration=%.2fs, thinking=%s",
                         self.config.model_name, tokens_used, cost, duration, thinking_tokens)

            finish_reason = "complete"
            if response.candidates and response.candidates[0].finish_reason:
                fr = response.candidates[0].finish_reason
                finish_reason = getattr(fr, 'name', str(fr)).lower()

            if finish_reason in ("max_tokens", "length"):
                msg = (
                    "Gemini native structured response truncated "
                    f"(finish_reason={finish_reason}, "
                    f"output_tokens={output_tokens})"
                )
                raise _llm_truncation_error(msg)

            # Safety/prohibited-content block: empty text with a
            # blocking finish_reason previously fell through to
            # json.loads("") → JSONDecodeError → silent JSON-in-prompt
            # fallback re-send of the same payload (which usually
            # blocks again — double spend). Raise with the "blocked
            # response" phrasing so the failure classifies as blocked
            # (non-retryable, own disposition), matching generate().
            _blocked_reasons = (
                "safety", "recitation", "blocked", "prohibited_content",
                "other",
            )
            if not (response.text or "").strip() and (
                finish_reason in _blocked_reasons
            ):
                msg = (
                    f"Gemini blocked response (finish_reason="
                    f"{finish_reason}). This typically happens with "
                    f"exploit code or attack scenario prompts."
                )
                raise RuntimeError(msg)

            # Shared hardened fence-stripping (last-block preference
            # — see _structured_fallback for the injection rationale).
            content = strip_json_fences((response.text or "").strip()).strip()
            parsed = json.loads(content)
            if not parsed:
                msg = "Gemini returned empty object in structured mode"
                raise ValueError(msg)
            parsed = _coerce_to_schema(parsed, normalized)
            validated = pydantic_model.model_validate(parsed)
            result_dict = validated.model_dump()
            full_response = json.dumps(result_dict, indent=2)

            # Per-call usage rides on the response — the client's
            # aggregate-counter before/after diff multiply-books
            # concurrent calls' spend under parallel workers (see the
            # Anthropic instructor leg's identical note).
            return StructuredResponse(
                result=result_dict,
                raw=full_response,
                cost=cost,
                tokens_used=tokens_used,
                duration=duration,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                resolved_model=_extract_resolved_model(response),
            )

        except (json.JSONDecodeError, ValueError, KeyError) as e:
            if governed:
                # Native generation already consumed usage. A format retry
                # requires its own outer admission and accounting identity.
                if "cost" in locals():
                    _attach_billed_usage(e, cost_usd=cost, tokens_in=input_tokens,
                                        tokens_out=output_tokens + thinking_tokens)
                raise
            # Schema/parsing error — native mode incompatible, fall back
            # to JSON-in-prompt. Sanitise before logging: the rendered
            # exception can embed the model's raw output (control
            # bytes / secret-shaped tokens) — same funnel class as the
            # _structured_fallback handler.
            from core.security.log_sanitisation import sanitise_for_terminal
            from core.security.redaction import redact_secrets
            logger.warning(
                "Gemini native structured generation failed (falling back): %s",
                sanitise_for_terminal(redact_secrets(str(e)), max_len=512),
            )
            return self._structured_fallback(
                prompt, schema, pydantic_model, system_prompt,
                timeout_s=kwargs.get("timeout_s"),
                # max_tokens was pop()'d into max_out above (config
                # default already merged) — forward the resolved value.
                max_tokens=max_out,
                temperature=kwargs.get("temperature"),
            )
        except Exception:
            # Auth, network, quota — don't waste a second call
            raise

    # ------------------------------------------------------------------
    # Tool-use via JSON-protocol synthesis.
    # ------------------------------------------------------------------
    #
    # The native google-genai SDK exposes Gemini's function-calling but
    # this provider doesn't wire that up — operators wanting native
    # function-calling install ``openai`` alongside ``google-genai`` and
    # the factory routes through :class:`OpenAICompatibleProvider`
    # against Gemini's OpenAI-compat endpoint.
    #
    # For users who installed ONLY the google-genai SDK (chosen for
    # accurate ``thoughts_token_count`` cost tracking, server-side
    # schema-constrained JSON), the synthesis fallback gives them
    # tool-use without forcing an additional SDK install. Same pattern
    # as :class:`ClaudeCodeLLMProvider`.

    def supports_tool_use(self) -> bool: return True
    def supports_prompt_caching(self) -> bool: return False
    def supports_parallel_tools(self) -> bool: return False

    def turn(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef],
        *,
        system: str | None = None,
        max_tokens: int = 4096,
        cache_control: CacheControl = _DEFAULT_CACHE_CONTROL,
        **provider_specific: Any,
    ) -> TurnResponse:
        """Tool-use via the ABC's JSON-protocol fallback."""
        return self._tool_use_fallback(
            messages, tools,
            system=system, max_tokens=max_tokens,
            cache_control=cache_control, **provider_specific,
        )


class ClaudeCodeProvider:
    """
    LLM provider stub that signals 'Claude Code will handle this.'

    Returns None from all generation methods. When the agentic pipeline
    runs inside Claude Code with no external LLM configured, this provider
    is used instead of LLMClient. The Python pipeline does mechanical prep
    work (SARIF parsing, code extraction, dataflow analysis) and returns
    structured findings for Claude Code to reason over.

    Callers handle None returns gracefully — the same code path used when
    an external LLM call fails.

    Not a subclass of LLMProvider (returns None instead of LLMResponse),
    but provides the same tracking attributes for stats compatibility.
    Use `is_stub_provider()` to distinguish from real providers.
    """

    is_stub = True  # Distinguishes from real providers

    def __init__(self) -> None:
        self.total_tokens = 0
        self.total_input_tokens = 0
        self.total_output_tokens = 0
        self.total_cost = 0.0
        self.call_count = 0
        self.total_duration = 0.0

    def generate(self, prompt: str, system_prompt: str | None = None,
                 **kwargs):
        """Returns None — Claude Code will do the reasoning."""
        return

    def generate_structured(self, prompt: str, schema: dict[str, Any],
                           system_prompt: str | None = None,
                           **kwargs):
        """Returns (None, None) — Claude Code will do the reasoning.

        Accepts and ignores ``**kwargs`` (notably ``temperature``):
        the `claude` CLI doesn't expose a temperature flag, so any
        per-call override is structurally a no-op here. Accepting
        kwargs prevents TypeError when callers route through the
        unified `LLMClient.generate_structured` plumbing.
        """
        return None, None

    def get_stats(self) -> dict[str, Any]:
        """Return zero stats."""
        return {
            "total_requests": 0,
            "total_cost": 0.0,
            "budget_remaining": 0.0,
            "providers": {},
        }


class ClaudeCodeLLMProvider(LLMProvider):
    """Claude Code subprocess transport as a real :class:`LLMProvider`.

    Wraps ``claude -p`` (via :mod:`core.llm.cc_adapter`) so consumers
    that hold a :class:`ModelConfig` can transparently use the Claude
    Code CLI when no SDK API key is configured. Supports tool-use via
    the ABC's :meth:`_tool_use_fallback` (JSON-in-prompt protocol over
    plain ``generate()``) — slower than native tool/function calling
    and one tool call per turn, but functional on any backend that
    just emits text.

    Distinct from the :class:`ClaudeCodeProvider` stub above: this is
    a real provider that does generation; the stub returns ``None`` to
    signal "the surrounding orchestrator handles reasoning" and is
    used by :mod:`packages.llm_analysis.agent` for prep-only mode.
    """

    is_stub = False

    def __init__(
        self,
        config: ModelConfig,
        *,
        claude_bin: str | None = None,
        # Per-CALL abort ceiling (claude -p --max-budget-usd), not a
        # run budget — orchestrators cap total spend via --max-cost.
        # Audit-sized structured reviews (system prompt + context
        # slice + schema) routinely measure around or above the old
        # "1.00" per-call default on Opus-class models; that default
        # aborted them mid-response
        # with subtype error_max_budget_usd. On pricier backends the
        # biggest call classes (Mode 2 checker synthesis: multi-KB
        # system prompt, no cross-process cache reuse) can exceed
        # "5.00" too — RAPTOR_CC_BUDGET_USD overrides the default
        # without touching call sites.
        budget_usd: str | None = None,
        timeout_s: int | None = None,
        resumable: bool = False,
    ) -> None:
        super().__init__(config)
        if claude_bin is None:
            # Resolve ONCE at construction via the realpath-pinning
            # helper. The old bare-"claude" default was re-resolved
            # against PATH by every Popen — each spawn carrying
            # backend credentials in its env — so an attacker-writable
            # PATH entry ahead of the real CLI substituted the binary.
            # Pinning here locks the spawn target in; run_cc_streaming
            # additionally refuses non-absolute argv[0] at spawn time.
            from .cc_adapter import resolve_claude_cli
            claude_bin = resolve_claude_cli()
        self._claude_bin = claude_bin or "claude"
        if budget_usd is None:
            budget_usd = os.environ.get("RAPTOR_CC_BUDGET_USD", "5.00")
            try:
                float(budget_usd)
            except ValueError:
                logger.warning(
                    "RAPTOR_CC_BUDGET_USD=%r is not a number — using 5.00",
                    budget_usd,
                )
                budget_usd = "5.00"
        self._budget_usd = budget_usd
        self._resumable = resumable
        self._session_id: str | None = None
        self._messages_seen: int = 0
        # Content blocks of the last turn THIS provider emitted in the
        # current resumable session — used to recognise (and skip) the
        # loop's echo of our own turn in the unseen message slice; the
        # CC session already holds that turn server-side.
        self._last_turn_content: list[TextBlock | ToolCall] | None = None
        # Per-call timeout: prefer explicit kwarg, then ModelConfig.timeout,
        # then a generous default (Claude Code subprocess + tool-use can
        # take several minutes on real workloads).
        #
        # `0` is the documented "no timeout" sentinel — operator
        # explicitly opting out of the cap (a long-running tool-use
        # session, an unattended overnight scan). Pre-fix the
        # `timeout_s or ...` chain treated 0 as falsy and overrode it
        # with the 600s default — silently re-enforcing the cap the
        # operator just disabled. Use explicit `is None` for kwarg
        # absence and `<= 0` to honour the no-timeout sentinel.
        if timeout_s is not None:
            self._timeout_s: float | None = None if timeout_s <= 0 else timeout_s
        elif config.timeout is not None:
            self._timeout_s = None if config.timeout <= 0 else config.timeout
        else:
            self._timeout_s = 600

    def reset_session(self) -> None:
        """Discard resume state so the next ``turn()`` starts fresh."""
        self._session_id = None
        self._messages_seen = 0
        self._last_turn_content = None

    def context_window(self) -> int:
        return self.config.max_context

    def _cli_model(self) -> str | None:
        """Model name to pass as ``claude -p --model``.

        ``None`` (omit the flag; the subprocess inherits the CLI
        session's own default model) when the config carries the
        claudecode fallback sentinel rather than an operator-chosen
        name — a hardcoded name breaks backends (Bedrock/Vertex)
        that don't serve bare Anthropic model IDs.
        """
        from .config import CLAUDECODE_SESSION_MODEL
        if self.config.model_name == CLAUDECODE_SESSION_MODEL:
            return None
        return self.config.model_name

    def _effective_timeout_s(
        self, override: int | None,
    ) -> float | None:
        """Resolve the timeout for one call.

        ``override`` is the per-call ``timeout_s`` kwarg — callers
        whose call class is known to outlive the provider default
        (e.g. checker synthesis: huge system prompt + JSON-schema
        output, measured >600s on Bedrock-backed CLIs) pass their
        own ceiling. Same ``<= 0`` = "no timeout" sentinel as
        ``__init__``; ``None`` means "not overridden".
        """
        if override is None:
            return self._timeout_s
        return None if override <= 0 else override

    def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        **kwargs: Any,
    ) -> LLMResponse:
        """Dispatch a prompt to ``claude -p`` via stream-json and parse
        the response."""
        import subprocess
        import time as _time

        from .cc_adapter import (
            CCDispatchConfig,
            CCTransportError,
            build_cc_command,
            run_cc_streaming,
            system_prompt_file_for,
        )

        call_timeout = self._effective_timeout_s(kwargs.pop("timeout_s", None))

        # Pass the user prompt as-is and route the system prompt
        # through CC's system-prompt channel (see CCDispatchConfig.system_prompt
        # comment for the prompt-injection rationale).
        cc_config = CCDispatchConfig(
            claude_bin=self._claude_bin,
            # Used as a pure-LLM substrate: disable CC's internal tools
            # (Read/Grep/Glob default) so the subprocess can't scan cwd
            # before answering. Tool-use happens at the loop layer above
            # us via _tool_use_fallback's JSON-protocol synthesis.
            tools="",
            budget_usd=self._budget_usd,
            timeout_s=call_timeout,  # type: ignore[arg-type]
            capture_json_envelope=False,
            stream_json=True,
            system_prompt=system_prompt,
            model=self._cli_model(),
        )

        # Sanitised baseline (get_safe_env strips shell-evaluated
        # vars a poisoned dotfile might set) + the backend env
        # families (CLAUDE_CODE_*/ANTHROPIC_*/AWS_*) the CLI needs
        # to reach its provider — a bare get_safe_env() left a
        # Bedrock-backed CLI child with no credentials/model
        # mapping, hanging every call until timeout. See
        # cc_subprocess_env's docstring.
        from .cc_adapter import cc_subprocess_env
        _cc_env = cc_subprocess_env()

        # monotonic() — wall clock can jump under NTP/DST, producing
        # negative durations on long CC calls.
        start = _time.monotonic()
        try:
            # System prompt rides a 0600 tempfile + --system-prompt-file
            # so it never appears in the child's world-readable
            # /proc/<pid>/cmdline (see build_cc_command's hygiene
            # contract). Spawn AND wait stay inside the CM: the file
            # must outlive the child.
            with system_prompt_file_for(cc_config) as _sys_prompt_path:
                cmd = build_cc_command(
                    cc_config, system_prompt_file=_sys_prompt_path,
                )
                sr = run_cc_streaming(
                    cmd, prompt, env=_cc_env, timeout_s=call_timeout,
                )
        except subprocess.TimeoutExpired as e:
            msg = f"claude -p timed out after {call_timeout}s"
            raise CCTransportError(msg) from e
        duration = _time.monotonic() - start

        # Book usage BEFORE the error check: a failed call (budget
        # abort, API refusal) still spent real money — up to the
        # per-call budget cap. The client books nothing on failure
        # and relies on this provider ledger as the failed-attempt
        # floor (``_effective_spent_locked`` reads
        # ``max(total_cost, provider_spend)``), so raising first
        # made the spend invisible to max-cost enforcement.
        total_tokens = sr.input_tokens + sr.output_tokens
        self.track_usage(
            tokens=total_tokens,
            cost=sr.cost_usd,
            input_tokens=sr.input_tokens,
            output_tokens=sr.output_tokens,
            cache_read_tokens=sr.cache_read_tokens,
            cache_write_tokens=sr.cache_creation_tokens,
            duration=duration,
        )

        if sr.error:
            raise CCTransportError(sr.error)

        # The claude-code harness reports the model it used in the
        # stream-json output; treat that as the resolved snapshot. But
        # CC may set it to a comma-joined list (main + tool-routing
        # helper) — that's not a single snapshot, so leave
        # resolved_model None rather than emit a bogus multi-value
        # "version" into the manifest/scorecard.
        resolved = sr.model if (sr.model and "," not in sr.model) else None

        return LLMResponse(
            content=sr.content,
            model=sr.model or self.config.model_name,
            provider="claudecode",
            tokens_used=total_tokens,
            cost=sr.cost_usd,
            finish_reason="stop",
            resolved_model=resolved,
            input_tokens=sr.input_tokens,
            output_tokens=sr.output_tokens,
            # Surface the per-call prompt-cache counters on the
            # response itself (not only the provider aggregate) so the
            # client's per-call telemetry can report cache hit rates.
            cache_read_tokens=sr.cache_read_tokens,
            cache_write_tokens=sr.cache_creation_tokens,
            duration=duration,
        )

    def generate_structured(
        self,
        prompt: str,
        schema: dict[str, Any],
        system_prompt: str | None = None,
        **kwargs,
    ) -> StructuredResponse:
        """Dispatch with ``--json-schema`` for structured output via
        stream-json.

        Honours ``timeout_s`` from ``**kwargs`` (popped below); the
        rest is accepted and ignored — `claude` CLI has no temperature
        flag (see ClaudeCodeProvider.generate_structured).
        """
        import subprocess
        import time as _time

        from .cc_adapter import (
            CCDispatchConfig,
            CCTransportError,
            build_cc_command,
            run_cc_streaming,
            system_prompt_file_for,
        )

        # Route system_prompt through CC's system-prompt channel instead
        # of concatenating into the user prompt. Pre-fix this path used
        # `f"{system_prompt}\n\n{prompt}"`, mixing the trusted system
        # message into the same channel as user content. The
        # generate() path above (the freeform sibling of this method)
        # already uses the system-prompt channel correctly. The
        # structured path's f-string concat:
        #
        #   * Drops the trust separation that CC's system-prompt flag
        #     gives us — operator system instructions and finding
        #     content arrive on the SAME channel from the model's
        #     perspective.
        #   * Loses CC's own role-separated rendering — the
        #     subprocess's prompt-injection defences (which key off
        #     the role boundary) treated the whole thing as user
        #     content.
        #
        # Bring this site in line with generate(): full_prompt is
        # the user content; system_prompt routes through
        # CCDispatchConfig.system_prompt (which build_cc_command
        # converts into a `--system-prompt-file` flag).
        call_timeout = self._effective_timeout_s(kwargs.pop("timeout_s", None))

        cc_config = CCDispatchConfig(
            claude_bin=self._claude_bin,
            tools="",                                # see generate() comment
            budget_usd=self._budget_usd,
            timeout_s=call_timeout,  # type: ignore[arg-type]
            json_schema=schema,
            capture_json_envelope=False,
            stream_json=True,
            system_prompt=system_prompt,
            model=self._cli_model(),
        )

        # Sanitised baseline (get_safe_env strips shell-evaluated
        # vars a poisoned dotfile might set) + the backend env
        # families (CLAUDE_CODE_*/ANTHROPIC_*/AWS_*) the CLI needs
        # to reach its provider — a bare get_safe_env() left a
        # Bedrock-backed CLI child with no credentials/model
        # mapping, hanging every call until timeout. See
        # cc_subprocess_env's docstring.
        from .cc_adapter import cc_subprocess_env
        _cc_env = cc_subprocess_env()

        start = _time.monotonic()
        try:
            # System prompt via 0600 tempfile + --system-prompt-file —
            # never in the child's world-readable /proc/<pid>/cmdline
            # (see build_cc_command's hygiene contract). Spawn AND
            # wait stay inside the CM.
            with system_prompt_file_for(cc_config) as _sys_prompt_path:
                cmd = build_cc_command(
                    cc_config, system_prompt_file=_sys_prompt_path,
                )
                sr = run_cc_streaming(
                    cmd, prompt, env=_cc_env, timeout_s=call_timeout,
                )
        except subprocess.TimeoutExpired as e:
            msg = f"claude -p timed out after {call_timeout}s"
            raise CCTransportError(msg) from e
        duration = _time.monotonic() - start

        # Book usage BEFORE the error/parse checks: a failed call
        # (budget abort, API refusal, unparseable output) still spent
        # real money. The client books nothing on failure and relies
        # on this provider ledger as the failed-attempt floor
        # (``_effective_spent_locked`` reads
        # ``max(total_cost, provider_spend)``), so raising first
        # made the spend invisible to max-cost enforcement.
        total_tokens = sr.input_tokens + sr.output_tokens
        self.track_usage(
            tokens=total_tokens,
            cost=sr.cost_usd,
            input_tokens=sr.input_tokens,
            output_tokens=sr.output_tokens,
            cache_read_tokens=sr.cache_read_tokens,
            cache_write_tokens=sr.cache_creation_tokens,
            duration=duration,
        )

        if sr.error:
            raise CCTransportError(sr.error)

        if sr.structured_output is not None:
            result = sr.structured_output
        else:
            result = self._parse_stream_content(sr.content)
            if isinstance(result, dict) and "error" in result and result["error"]:
                msg = f"claude -p structured parse failed: {result['error']}"
                raise RuntimeError(msg)

        return StructuredResponse(
            result=result,
            raw=json.dumps(result, indent=2),
            cost=sr.cost_usd,
            tokens_used=total_tokens,
            model=sr.model or self.config.model_name,
            provider="claudecode",
            duration=duration,
            input_tokens=sr.input_tokens,
            output_tokens=sr.output_tokens,
            cache_read_tokens=sr.cache_read_tokens,
            cache_write_tokens=sr.cache_creation_tokens,
        )

    def supports_tool_use(self) -> bool: return True

    def supports_prompt_caching(self) -> bool:
        """False: ``claude -p`` exposes no cache_control breakpoint
        API to this process — callers cannot mark cache regions."""
        return False

    def prefers_stable_system_prefix(self) -> bool:
        """True: the CLI's backend does server-side prefix caching
        across separate ``claude -p`` children when the prefix is
        byte-stable (measured on this transport: 19k cache-read
        tokens and ~13x input-cost drop on the second
        identical-prefix call — see cc_adapter.CCDispatchConfig).
        The system prompt travels via ``--system-prompt-file`` and the
        audit composes it once per run, so run-stable material moved
        into it bills at the cached-input rate from the second call
        on. Per-call cache-read/-write counters stream back in the
        usage events and flow through telemetry, so the realised hit
        rate is measurable on live runs."""
        return True

    def supports_parallel_tools(self) -> bool: return False

    # ------------------------------------------------------------------
    # Tool-use via ``--json-schema`` structured output.
    # ------------------------------------------------------------------
    #
    # The ABC's JSON-in-prompt synthesis (``_tool_use_fallback``) does
    # *not* work for Claude Code. CC has anti-prompt-injection training
    # that refuses to roleplay as a different agent system when a system
    # prompt says "you have these tools, emit JSON to call them" — that
    # framing is indistinguishable from an attacker injecting a fake
    # tool schema, and CC correctly refuses.
    #
    # The fix: reframe the task as *structured output* via CC's
    # ``--json-schema`` flag. Anti-injection guards roleplay, not
    # form-filling. We give CC a discriminated-union schema (either
    # ``tool_call`` or ``complete``) plus the tool catalog as
    # reference material, and CC fills in the form. Verified
    # empirically: CC honours the schema and produces valid tool
    # calls or final answers for typical agent flows.

    # Class-level latch for the provider_specific-ignored warning so
    # we don't log per-turn (one ToolUseLoop run can fire dozens of
    # turns with the same kwargs).
    _provider_specific_warned: bool = False

    def turn(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef],
        *,
        system: str | None = None,
        max_tokens: int = 4096,
        cache_control: CacheControl = _DEFAULT_CACHE_CONTROL,
        **provider_specific: Any,
    ) -> TurnResponse:
        """Tool-use via ``generate_structured`` with a discriminated
        schema. Each turn, CC chooses either to call a tool (returning
        name + input) or to finalise (returning text)."""
        # `del cache_control` — no caching at the CC layer (the
        # subprocess re-launches per turn).
        del cache_control
        # `provider_specific` — silently dropped pre-fix. A caller
        # passing `temperature=`, `top_p=`, `frequency_penalty=`, etc.
        # via the ToolUseLoop saw their values quietly ignored when
        # the bound provider was CC (CC's subprocess interface doesn't
        # expose those flags). Warn ONCE per process so the operator
        # can decide whether to switch providers or accept the gap.
        if provider_specific and not type(self)._provider_specific_warned:
            type(self)._provider_specific_warned = True
            _kwargs_list = sorted(provider_specific.keys())
            logger.warning(
                "ClaudeCodeLLMProvider.turn: ignoring provider_specific "
                "kwargs %s — CC's subprocess interface doesn't expose these. "
                "If you need per-turn control over temperature/top_p/etc., "
                "switch to AnthropicProvider (set ANTHROPIC_API_KEY).",
                _kwargs_list,
            )

        # No tools → plain text generation. Skip the schema overhead.
        if not tools:
            rendered = LLMProvider._render_messages_as_prompt(messages)
            response = self.generate(
                rendered,
                system_prompt=system,
                max_tokens=max_tokens,
            )
            cost = getattr(response, "cost", None)
            return TurnResponse(
                content=[TextBlock(text=(response.content if response else "") or "")],
                stop_reason=StopReason.COMPLETE,
                input_tokens=getattr(response, "input_tokens", 0) or 0,
                output_tokens=getattr(response, "output_tokens", 0) or 0,
                cost_usd=float(cost) if cost is not None else None,
            )

        if self._resumable:
            return self._turn_resumable(messages, tools, system=system)

        return self._turn_stateless(messages, tools, system=system)

    def _turn_stateless(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef],
        *,
        system: str | None = None,
    ) -> TurnResponse:
        """Original per-subprocess turn with no session state."""
        schema = self._build_turn_schema(tools)
        sys_combined = self._build_turn_system_prompt(tools, extra=system)
        rendered_history = self._render_history_for_cc(messages)

        try:
            response = self.generate_structured(
                prompt=rendered_history,
                schema=schema,
                system_prompt=sys_combined,
            )
        except RuntimeError as exc:
            # Redact + escape: the exception text can relay CC
            # subprocess stderr (model/CLI-authored bytes) into the
            # operator's console log and TurnResponse.error_message.
            from core.security.log_sanitisation import escape_nonprintable
            from core.security.redaction import redact_secrets
            err_msg = ("subprocess error: "
                       + escape_nonprintable(redact_secrets(str(exc)[:500])))
            logger.warning("ClaudeCodeLLMProvider.turn: %s", err_msg)
            return TurnResponse(
                content=[],
                stop_reason=StopReason.ERROR,
                input_tokens=0,
                output_tokens=0,
                error_message=err_msg,
            )

        if isinstance(response, StructuredResponse):
            result = response.result
            cost_usd = response.cost
            # Preserve the real input/output split —
            # generate_structured populates both fields, and
            # ToolUseLoop records per-turn (input, output) pairs plus
            # separate totals. Collapsing the sum into output_tokens
            # (as this path once did) skewed all of them.
            input_tokens = response.input_tokens
            output_tokens = response.output_tokens
        else:
            result, _ = response
            cost_usd = 0.0
            input_tokens = 0
            output_tokens = 0

        return self._parse_turn_structured_result(
            result,
            tools,
            cost_usd=cost_usd,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )

    def _turn_resumable(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef],
        *,
        system: str | None = None,
        _retry: bool = False,
    ) -> TurnResponse:
        """Resume-based turn: CC preserves conversation state across
        subprocess invocations via ``--resume <session_id>``.

        Turn 1 sends the full system prompt, tool catalogue, and message
        history. Subsequent turns send only the new messages (typically
        the tool result from the previous call). Prompt caching gives
        near-zero input cost on turn 2+.

        Uses ``--output-format stream-json`` for streaming responses
        and proper input/output token accounting.
        """
        import subprocess
        import time as _time

        from .cc_adapter import (
            CCDispatchConfig,
            build_cc_command,
            run_cc_streaming,
            system_prompt_file_for,
        )

        schema = self._build_turn_schema(tools)
        first_turn = self._session_id is None

        if first_turn:
            sys_combined = self._build_turn_system_prompt(tools, extra=system)
            prompt = self._render_history_for_cc(messages)
        else:
            sys_combined = None
            new_msgs = list(messages[self._messages_seen :])
            # The tool-use loop appends OUR previous turn back onto the
            # history as an assistant message, so it always leads the
            # unseen slice — but the CC session already holds that turn
            # server-side; re-rendering it into the prompt duplicates
            # the model's own output every resumed turn (token bloat
            # linear in turn count). Skip leading assistant messages
            # whose content matches exactly what this provider emitted
            # last turn; assistant messages injected by callers carry
            # different content and are preserved.
            while (
                new_msgs
                and new_msgs[0].role == "assistant"
                and self._last_turn_content is not None
                and list(new_msgs[0].content) == self._last_turn_content
            ):
                new_msgs = new_msgs[1:]
            prompt = self._render_history_for_cc(new_msgs) if new_msgs else ""

        cc_config = CCDispatchConfig(
            claude_bin=self._claude_bin,
            tools="",
            budget_usd=self._budget_usd,
            timeout_s=self._timeout_s,  # type: ignore[arg-type]
            json_schema=schema,
            capture_json_envelope=False,
            stream_json=True,
            system_prompt=sys_combined,
            model=self._cli_model(),
            session_id=self._session_id,
            persist_session=True,
        )

        from .cc_adapter import cc_subprocess_env

        _cc_env = cc_subprocess_env()

        start = _time.monotonic()
        try:
            # System prompt via 0600 tempfile + --system-prompt-file —
            # never in the child's world-readable /proc/<pid>/cmdline
            # (see build_cc_command's hygiene contract). Spawn AND
            # wait stay inside the CM.
            with system_prompt_file_for(cc_config) as _sys_prompt_path:
                cmd = build_cc_command(
                    cc_config, system_prompt_file=_sys_prompt_path,
                )
                sr = run_cc_streaming(
                    cmd, prompt, env=_cc_env, timeout_s=self._timeout_s,
                )
        except subprocess.TimeoutExpired:
            err_msg = f"claude -p timed out after {self._timeout_s}s"
            logger.warning("ClaudeCodeLLMProvider._turn_resumable: %s", err_msg)
            return TurnResponse(
                content=[],
                stop_reason=StopReason.ERROR,
                input_tokens=0,
                output_tokens=0,
                error_message=err_msg,
            )
        duration = _time.monotonic() - start

        # Book usage BEFORE the error/empty-content returns: a failed
        # turn (budget abort, refusal) still spent real money, and
        # budget enforcement reads this ledger as the failed-attempt
        # floor. The retry path below issues a SECOND call which books
        # its own spend — two calls, two bookings.
        self.track_usage(
            tokens=sr.input_tokens + sr.output_tokens,
            cost=sr.cost_usd,
            input_tokens=sr.input_tokens,
            output_tokens=sr.output_tokens,
            cache_read_tokens=sr.cache_read_tokens,
            cache_write_tokens=sr.cache_creation_tokens,
            duration=duration,
        )

        if sr.error:
            err_msg = sr.error
            # sr.error is sanitised at the stream-json producer;
            # escape again at the log site so this console emission
            # never depends on the producer contract (idempotent on
            # already-escaped text).
            from core.security.log_sanitisation import sanitise_for_terminal
            logger.warning("ClaudeCodeLLMProvider._turn_resumable: %s",
                           sanitise_for_terminal(err_msg, max_len=500))
            if first_turn and sr.session_id:
                self._session_id = sr.session_id
            if (
                not first_turn
                and not _retry
                and "deferred tool marker" in err_msg.lower()
            ):
                logger.info(
                    "CC resume marker stale — resetting session and "
                    "retrying as fresh turn",
                )
                self.reset_session()
                return self._turn_resumable(
                    messages, tools, system=system, _retry=True,
                )
            return TurnResponse(
                content=[],
                stop_reason=StopReason.ERROR,
                input_tokens=0,
                output_tokens=0,
                error_message=err_msg,
            )

        self._messages_seen = len(messages)

        if first_turn and sr.session_id:
            self._session_id = sr.session_id
            logger.info(
                "CC resume session established: %s", self._session_id,
            )

        content_text = sr.content
        if not content_text and sr.structured_output is None:
            return TurnResponse(
                content=[],
                stop_reason=StopReason.ERROR,
                input_tokens=sr.input_tokens,
                output_tokens=sr.output_tokens,
                error_message="empty response from stream-json",
            )

        if sr.structured_output is not None:
            result = sr.structured_output
        else:
            result = self._parse_stream_content(content_text)
            if isinstance(result, dict) and "error" in result and result["error"]:
                return TurnResponse(
                    content=[],
                    stop_reason=StopReason.ERROR,
                    input_tokens=sr.input_tokens,
                    output_tokens=sr.output_tokens,
                    error_message=f"structured parse: {result['error']}",
                )

        turn_resp = self._parse_turn_structured_result(
            result,
            tools,
            cost_usd=sr.cost_usd,
            input_tokens=sr.input_tokens,
            output_tokens=sr.output_tokens,
        )
        # Remember what this turn emitted so the next resumed turn can
        # recognise the loop's echo of it (see the unseen-slice skip).
        self._last_turn_content = list(turn_resp.content)
        return turn_resp

    @staticmethod
    def _parse_stream_content(text: str) -> dict[str, Any]:
        """Extract the structured JSON object from stream-json content text."""
        import json

        from .cc_adapter import strip_json_fences

        text = strip_json_fences(text.strip())
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
        try:
            decoder = json.JSONDecoder()
            idx = text.index("{")
            obj, _ = decoder.raw_decode(text, idx)
            if isinstance(obj, dict):
                return obj
        except (ValueError, json.JSONDecodeError):
            pass
        # Raw model output — redact + escape before it becomes an
        # error string that reaches warning logs and loop artifacts.
        from core.security.log_sanitisation import escape_nonprintable
        from core.security.redaction import redact_secrets
        return {"error": "unparseable stream content: "
                         + escape_nonprintable(redact_secrets(str(text)[:200]))}

    # ------------------------------------------------------------------
    # turn() helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _build_turn_schema(tools: Sequence[ToolDef]) -> dict[str, Any]:
        """Discriminated-union schema CC fills in for one turn.

        ``tool_name`` is constrained to the registered tool set so CC
        can't hallucinate a name. ``tool_input`` is left as a generic
        object — per-tool input validation happens at dispatch time
        in :class:`ToolUseLoop`."""
        return {
            "type": "object",
            "properties": {
                "type": {
                    "type": "string",
                    "enum": ["tool_call", "complete"],
                    "description": (
                        "tool_call to invoke a tool; complete to "
                        "deliver the final answer."
                    ),
                },
                "tool_name": {
                    "type": "string",
                    "enum": [t.name for t in tools],
                    "description": (
                        "Name of the tool to invoke (only when "
                        "type=tool_call)."
                    ),
                },
                "tool_input": {
                    "type": "object",
                    "description": (
                        "Arguments object for the tool, matching its "
                        "input_schema (only when type=tool_call)."
                    ),
                },
                "final_text": {
                    "type": "string",
                    "description": (
                        "Final answer text (only when type=complete)."
                    ),
                },
            },
            "required": ["type"],
        }

    @staticmethod
    def _build_turn_system_prompt(
        tools: Sequence[ToolDef],
        *,
        extra: str | None = None,
    ) -> str:
        # The "do not invent values" instruction is critical and
        # substrate-level (not consumer-specific): without it, the
        # model sometimes calls verification tools (e.g.
        # ``gh_commit_detail(slug=..., sha=...)``) with hallucinated
        # arguments before the discovery tool that produces those
        # values has been called. The mitigation costs nothing and
        # generalises across consumers; per-consumer guardrails
        # (cve-diff's verified-SHA gate, etc.) remain the
        # belt-and-braces second line.
        lines = [
            (
                "Decide the next action for an agentic tool-use loop. "
                "Either invoke a tool to gather more information or "
                "deliver a final answer. Output JSON matching the "
                "provided schema."
            ),
            "",
            "RULES:",
            (
                "1. When invoking a tool, the values you put in tool_input "
                "MUST come from either the conversation history or the "
                "user's request. Do not guess, invent, or recall from "
                "training data — even values that look plausible (slugs, "
                "SHAs, URLs, IDs, package names)."
            ),
            (
                "2. If you don't have a value the next tool needs, call "
                "a discovery tool first to obtain it."
            ),
            "3. Call only one tool per response.",
            "",
            "TOOL CATALOG:",
        ]
        for t in tools:
            lines.append(f"- {t.name}: {t.description}")
            lines.append(
                f"  input_schema: {dumps_display(t.input_schema, indent=None)}"
            )
        if extra:
            lines.extend(["", extra])
        return "\n".join(lines)

    @staticmethod
    def _render_history_for_cc(messages: Sequence[Message]) -> str:
        """Flatten conversation history into a prompt CC reads as
        reference material. Roles labelled; tool-call/result blocks
        rendered as descriptive text."""
        parts: list[str] = ["CONVERSATION HISTORY:"]
        for msg in messages:
            for block in msg.content:
                if isinstance(block, TextBlock):
                    parts.append(f"{msg.role}: {block.text}")
                elif isinstance(block, ToolCall):
                    parts.append(
                        f"assistant called tool {block.name!r} with "
                        f"input {dumps_display(block.input, indent=None)}"
                    )
                elif isinstance(block, ToolResult):
                    err = " [error]" if block.is_error else ""
                    parts.append(
                        f"tool_result{err} for {block.tool_use_id}: "
                        f"{block.content}"
                    )
        return "\n\n".join(parts)

    def _parse_turn_structured_result(
        self,
        result: dict[str, Any],
        tools: Sequence[ToolDef],
        *,
        cost_usd: float = 0.0,
        input_tokens: int = 0,
        output_tokens: int = 0,
    ) -> TurnResponse:
        """Translate CC's structured response into a
        :class:`TurnResponse`. Defensive against malformed output —
        falls back to a text block if the result doesn't fit either
        branch of the discriminated schema."""
        usd: float | None = float(cost_usd) if cost_usd is not None else None
        rtype = result.get("type")
        if rtype == "tool_call":
            name = result.get("tool_name")
            inp = result.get("tool_input")
            if (
                isinstance(name, str)
                and isinstance(inp, dict)
                and any(t.name == name for t in tools)
            ):
                import uuid as _uuid
                call_id = f"call_{_uuid.uuid4().hex[:12]}"
                return TurnResponse(
                    content=[ToolCall(id=call_id, name=name, input=inp)],
                    stop_reason=StopReason.NEEDS_TOOL_CALL,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cost_usd=usd,
                )
            # Malformed tool_call — surface the raw result as text so
            # callers can see what went wrong rather than silently
            # dropping it.
            return TurnResponse(
                content=[TextBlock(text=dumps_display(result, indent=None))],
                stop_reason=StopReason.COMPLETE,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cost_usd=usd,
            )
        # Default to "complete" for type="complete" and any other
        # unexpected discriminator value.
        text = result.get("final_text") or ""
        return TurnResponse(
            content=[TextBlock(text=text)],
            stop_reason=StopReason.COMPLETE,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=usd,
        )


class ModelTransportMismatchError(RuntimeError):
    """A model id is provider-shaped for a DIFFERENT transport than
    the one about to serve it (e.g. a Bedrock inference-profile id on
    the direct-API / claudecode path).

    Raised at provider CONSTRUCTION, before any request is built:
    shipping the id upstream yields a bare HTTP 400 with none of the
    routing context, and burns a billable call on backends that
    partially process the request.  Non-retryable by design (the
    message deliberately avoids the transient-error vocabulary
    ``_is_retryable_error`` matches on), so the fallback chain moves
    on immediately and the operator sees THIS message, not a generic
    400.
    """


def _guard_transport_model_shape(
    config: ModelConfig, *, transport: str,
) -> None:
    """Fail loud when ``config.model_name`` cannot be served by
    ``transport``.

    Covers the observed misroute: resolution falls back from a
    dispatcher-only Bedrock entry to the claudecode transport (or a
    direct-API entry borrows a Bedrock id), and ``claude -p --model
    us.anthropic...`` / the Anthropic SDK then hits the direct API --
    HTTP 400 with no hint that the id was Bedrock-shaped.

    Never trips on legitimate ids for the transport: bare catalog
    names, the ``session-default`` sentinel, aliases and Vertex ids
    are not Bedrock-shaped, and a Bedrock-backed claude CLI
    (``CLAUDE_CODE_USE_BEDROCK`` set -- the same signal
    ``cc_subprocess_env`` gates its AWS overlay on; settings.json-only
    Bedrock setups must export it, documented trade-off) serves
    Bedrock ids natively.  Custom ``api_base`` endpoints are the
    operator's own gateway contract and are exempt.
    """
    from core.llm.bedrock_prefixes import bedrock_shaped_model_id

    if not bedrock_shaped_model_id(config.model_name):
        return
    if transport == "claudecode":
        if os.environ.get("CLAUDE_CODE_USE_BEDROCK"):
            return
        msg = (
            f"model id {config.model_name!r} is Bedrock-shaped but is "
            "routed to the claudecode transport on a NON-Bedrock "
            "claude CLI (CLAUDE_CODE_USE_BEDROCK is unset) -- "
            "`claude -p --model` would send it to the direct Anthropic "
            "API, which rejects Bedrock ids with a bare HTTP 400. "
            "Remedies: add a models.json entry with \"provider\": "
            "\"bedrock\" so the RAPTOR dispatcher routes it (SigV4/"
            "bearer), or export CLAUDE_CODE_USE_BEDROCK=1 if the "
            "claude CLI really is Bedrock-backed (settings.json-only "
            "Bedrock installs must export it), or pin a direct-API "
            "model name instead."
        )
        raise ModelTransportMismatchError(msg)
    if transport == "anthropic":
        if config.api_base:
            # Operator-supplied gateway -- their endpoint, their
            # id vocabulary.
            return
        msg = (
            f"model id {config.model_name!r} is Bedrock-shaped but is "
            "configured on the direct Anthropic API path (provider "
            "\"anthropic\"), which serves bare claude-* ids only -- "
            "the request would fail upstream with a bare HTTP 400. "
            "Remedies: set \"provider\": \"bedrock\" on the "
            "models.json entry so the RAPTOR dispatcher routes it "
            "(SigV4/bearer), or use the direct-API model name."
        )
        raise ModelTransportMismatchError(msg)


def _refuse_an_invalid_address(config: ModelConfig) -> None:
    """Stop before an SDK reads the address: its own message can quote a password."""
    from urllib.parse import urlsplit

    from .egress import configured_address

    address, where = configured_address(config)
    if not address:
        return
    try:
        _ = urlsplit(address).port
        try:
            from httpx import URL
        except ImportError:
            return
        URL(address)
        return
    except Exception:  # noqa: BLE001, S110 — reported below, without its text
        pass
    raise ValueError(f"the address in {where} for {config.model_name} is not valid")


def create_provider(config: ModelConfig) -> LLMProvider:
    """
    Factory function to create appropriate provider.

    Uses native SDKs where available: AnthropicProvider for Anthropic,
    GeminiProvider for Gemini (with OpenAI shim fallback), and
    OpenAICompatibleProvider for everything else.

    Args:
        config: ModelConfig specifying provider and model

    Returns:
        LLMProvider instance
    """
    _refuse_an_invalid_address(config)
    from .egress import require_model_on_this_computer, require_valid_proxy_address
    require_model_on_this_computer(config)
    require_valid_proxy_address(config)
    provider = config.provider.lower()
    if provider == "openai" and config.openai_api == "responses":
        from .openai_responses import OpenAIResponsesProvider
        return OpenAIResponsesProvider(config)
    if provider in (
        "claudecode-resumable",
        "claude_code_resumable",
        "claude-code-resumable",
        "claudecode", "claude_code", "claude-code",
    ):
        _guard_transport_model_shape(config, transport="claudecode")
        return ClaudeCodeLLMProvider(
            config,
            resumable=provider.replace("_", "-").endswith("-resumable"),
        )
    if provider == "bedrock":
        # AWS Bedrock — routed via the dispatcher's bedrock rule.  Two
        # API surfaces are available; the operator chooses with
        # ``ModelConfig.bedrock_api`` (default = Mantle):
        #
        # * ``"mantle"`` — Bedrock Mantle's Anthropic-Messages endpoint
        #   (``bedrock-mantle.<region>.api.aws/anthropic/v1/messages``).
        #   Bare model IDs (``anthropic.claude-opus-4-8``), native SSE
        #   streaming, tool use, prompt caching.
        # * ``"runtime"`` — Legacy InvokeModel
        #   (``bedrock-runtime.<region>.amazonaws.com/model/<id>/
        #   invoke``).  Required for models not on Mantle or for
        #   cross-region inference profile IDs (``us.``/``eu.``/
        #   ``global.``).
        #
        # In both cases the worker speaks plain Anthropic Messages; the
        # dispatcher attaches AWS auth (bearer or SigV4) and rewrites
        # the request to match the chosen API's contract.
        if not _provider_sdk_available("ANTHROPIC_SDK_AVAILABLE"):
            msg = "Bedrock provider requires: pip install anthropic"
            raise RuntimeError(msg)
        if not os.environ.get("RAPTOR_LLM_SOCKET"):
            msg = (
                "Bedrock provider requires the RAPTOR LLM dispatcher "
                "(RAPTOR_LLM_SOCKET).  Workers do not hold AWS "
                "credentials; the dispatcher attaches them at the "
                "parent's trust boundary."
            )
            raise RuntimeError(msg)
        api = getattr(config, "bedrock_api", "mantle") or "mantle"
        if api not in ("mantle", "runtime"):
            msg = (
                f"Bedrock provider: unknown bedrock_api={api!r}; "
                "expected 'mantle' or 'runtime'"
            )
            raise RuntimeError(msg)
        # AnthropicProvider already wires through the dispatcher when
        # RAPTOR_LLM_SOCKET is set; we just swap its client for the
        # Bedrock-routed one so the request goes to
        # ``/bedrock/<api>/...`` not ``/anthropic/...`` in the
        # dispatcher.  Same Anthropic SDK shape everywhere — body +
        # response unchanged.
        from core.llm.dispatcher.client import make_bedrock_client
        provider_instance = AnthropicProvider(config)
        # __init__ built a dispatcher-routed Anthropic client
        # (RAPTOR_LLM_SOCKET is guaranteed set on this path); close it
        # when superseding, or every Bedrock provider construction
        # leaks that client's httpx transport + renewal-side client
        # (one fd each) until process exit.
        superseded = getattr(provider_instance, "client", None)
        provider_instance.client = make_bedrock_client(
            api=api, timeout=config.timeout,
        )
        if superseded is not None:
            try:
                superseded.close()
            except Exception:  # noqa: BLE001 — cleanup must not fail construction
                logger.debug(
                    "Bedrock provider: superseded client close failed",
                    exc_info=True,
                )
        if api == "mantle":
            # Mantle streams natively; runtime (InvokeModel) has no
            # SSE surface, so its instructor leg stays on plain
            # ``create`` (matching the construction-time warning).
            _streamify_messages_create(provider_instance.client)
        if _instructor_available():
            provider_instance.instructor_client = _instructor_for_use().from_anthropic(
                provider_instance.client,
            )
        if api == "runtime":
            # InvokeModel has no SSE surface; the dispatcher rejects
            # ``stream`` with a 400 mid-run. Surface the capability
            # limit at construction time so a streaming consumer's
            # failure isn't the first hint. Per-call stream opt-ins
            # (pipeline callers, blind to the surface) degrade to
            # plain create here rather than 400ing every study batch.
            provider_instance._stream_sse_ok = False
            logger.warning(
                "Bedrock runtime surface is non-streaming (InvokeModel)"
                " — streaming consumers will get a 400; use "
                "bedrock_api=mantle for SSE streaming",
            )
        logger.debug(
            "Bedrock provider: routing via dispatcher /bedrock/%s", api,
        )
        return provider_instance
    if provider == "anthropic":
        _guard_transport_model_shape(config, transport="anthropic")
        if _provider_sdk_available("ANTHROPIC_SDK_AVAILABLE"):
            return AnthropicProvider(config)
        if _provider_sdk_available("OPENAI_SDK_AVAILABLE"):
            logger.warning(
                "Anthropic SDK not installed — using OpenAI-compatible endpoint. "
                "Structured output will use Pydantic fallback (response_format is ignored by Anthropic). "
                "For best results: pip install anthropic"
            )
            from dataclasses import replace
            from core.llm.entry_endpoint import has_custom_endpoint
            compat_config = config if has_custom_endpoint(provider, config.api_base) else (
                replace(config, api_base="https://api.anthropic.com/v1"))
            return OpenAICompatibleProvider(compat_config)
        msg = "Anthropic provider requires: pip install anthropic (or) pip install openai"
        raise RuntimeError(msg)
    if provider == "gemini":
        if _genai_available():
            return GeminiProvider(config)
        if _provider_sdk_available("OPENAI_SDK_AVAILABLE"):
            logger.info("google-genai SDK not installed — using OpenAI-compatible endpoint for Gemini. "
                        "For accurate thinking token tracking: pip install google-genai")
            return OpenAICompatibleProvider(config)
        msg = "Gemini provider requires: pip install google-genai (or) pip install openai"
        raise RuntimeError(msg)
    if _provider_sdk_available("OPENAI_SDK_AVAILABLE"):
        return OpenAICompatibleProvider(config)
    msg = f"Provider '{provider}' requires: pip install openai"
    raise RuntimeError(msg)


# Backward compatibility
# Retain definition-time class identities independently of public rebinding.
_SDK_PROVIDER_CLASSES = {
    "ClaudeProvider": AnthropicProvider,
    "OpenAIProvider": OpenAICompatibleProvider,
    "OllamaProvider": OpenAICompatibleProvider,
}
# Compatibility aliases resolve against the private canonical snapshot on demand.


# Snapshot the public names at definition time. Resolving __all__ is explicit
# demand for Instructor's conditional module export, at its original position.
_PUBLIC_EXPORTS = [name for name in globals()
                   if not name.startswith("_")
                   and name not in {"instructor", "INSTRUCTOR_AVAILABLE", "ANTHROPIC_SDK_AVAILABLE",
                                    "OPENAI_SDK_AVAILABLE", "OpenAI", "anthropic",
                                    "ClaudeProvider", "OpenAIProvider", "OllamaProvider"}]
