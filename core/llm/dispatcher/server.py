"""Unix-domain HTTP dispatcher with credential-isolation security layers.

Five security layers, in the order an attacker must defeat them:

  L1. **Filesystem isolation.** Socket lives in a fresh 0700 directory
      created via ``tempfile.mkdtemp``; socket file is 0600. Other
      UIDs cannot traverse into the directory regardless of the
      socket file's mode.
  L2. **Peer-UID verification on every accept.** Linux uses
      ``SO_PEERCRED``, macOS uses ``LOCAL_PEERCRED``. Connections
      from a different UID are dropped before any HTTP parsing.
  L3. **Per-worker capability token, FD-passed.** Each spawned
      worker gets a fresh 32-byte token via inherited file descriptor
      (NOT env var — same-UID processes can read ``/proc/N/environ``
      on Linux). Worker presents the token in the ``X-Raptor-Token``
      header on its first request.
  L4. **Token bounded by request budget + TTL + explicit revocation.**
      Token can establish multiple connections within its budget +
      TTL — required so a worker process that spawns its own
      grandchildren (relayed via :func:`relay_for_grandchild`) can
      share the session without round-tripping the dispatcher for a
      fresh token. Connections after ``request_budget`` requests or
      ``ttl_s`` seconds are rejected; an explicit ``revoke`` flips
      the record to terminal state.

      **Renewal (worker tokens, worker UDS plane only):** a worker
      holding a still-valid token may POST ``/_token/renew`` to
      re-arm its TTL window from "now". The TTL therefore bounds
      *time since last renewal*, not total run length — a live worker
      on a >TTL run renews its way through (the worker-side client
      does this proactively, see ``client._TokenRenewalAuth``), while
      a stranded or leaked token still dies within one TTL of its
      holder going silent. Renewal never resurrects: expired /
      revoked / exhausted tokens fail validation before the renew
      handler is reachable, so a non-refreshing client hits the same
      hard 401 at TTL it always did. Scoped child tokens are NOT
      renewable — their short TTL is sized by the minting caller to
      the child's run length by design.

      **"UDS plane" is not "sandbox-unreachable":** credential-proxy
      sandboxes bridge an in-netns loopback port to a dispatcher
      socket (``core/sandbox/_proxy_bridge``), and the relay runs as
      the host UID — a bridged connection passes peer-UID
      verification. Sandbox bridges therefore MUST target
      ``child_socket_path`` (the second, child-plane UDS bound at
      init), whose handler carries the loopback-TCP surface: scoped
      child tokens only, no ``/_child/*`` management, no renewal.
      The full-capability worker plane (``socket_path``) is for
      trusted same-UID RAPTOR processes only and is never bridged.
  L5. **Audit log.** Every accept / reject / dispatch event lands
      in a JSONL log. Body content is intentionally never logged.

The dispatcher does NOT terminate TLS, MITM, or read prompt/response
content beyond what's needed to inject the auth header and forward
bytes upstream.
"""

from __future__ import annotations

import contextlib
import http.server
import json
import logging
import math
import os
import secrets
import select
import socket
import socketserver
import stat
import struct
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

import httpx

if TYPE_CHECKING:
    from core.llm.http_pool import ClientShards

from core.atomic_fs import rmtree_hardened
from core.json.jsonl import append_jsonl
from core.run.tmp_ownership import (
    sweep_dead_owner_dirs,
    write_owner_marker,
)
from core.security.log_sanitisation import escape_nonprintable

from .auth import (
    BedrockTransformError,
    CredentialStore,
    ProviderRule,
    build_rules,
)
from .usage_scan_jail import UsageScanJailUnavailable, get_usage_scan_jail

_logger = logging.getLogger(__name__)


# Audit event types whose terminal-visible log is duplicated by a
# higher-level layer's own visibility — demote to DEBUG so operator
# output isn't flooded. Consumed by ``_audit``; events not in this
# set stay at INFO. Audit log on disk records every event at full
# fidelity regardless.
#
# * ``request.dispatch`` (status="ok"): one per successful LLM call;
#   ~100+ per /agentic run. No operator action on success.
# * ``request.error`` (status="error"): one per upstream API
#   failure. The LLMClient retry loop catches the underlying
#   exception and emits its own WARNING ("Attempt N/M failed
#   for <provider>/<model>: <reason>") at the operator-relevant
#   abstraction layer. The dispatcher's INFO-level audit was a
#   third copy of the same fact, alongside the provider's own
#   error log — see the retry-dedupe commit for the full cluster.
# * ``request.retry`` (status="attempt"): a stale pooled upstream
#   connection died pre-response and a fresh-connection re-send is
#   about to fire. The row is written BEFORE the retry's outcome is
#   known (status "attempt", not "ok" — trail readers must not count
#   these as recoveries; the following request.dispatch/request.error
#   row carries the outcome). No operator action either way; the
#   on-disk row keeps the churn measurable.
_DEMOTED_AUDIT_EVENTS = frozenset({"request.dispatch", "request.retry"})


def _scrub(value: str | None) -> str | None:
    """Defang nonprintable + ANSI escapes in operator-visible
    fields (``worker_label``, ``reason``) before they hit the
    audit log or stdlib logger. Pre-fix a malicious model name
    or framework-supplied label could embed control sequences
    that corrupted terminal output / log-tail viewers — same
    threat model as ``core/security/prompt_output_sanitise``."""
    if value is None:
        return None
    return escape_nonprintable(value)


# ---------------------------------------------------------------------------
# Token bookkeeping
# ---------------------------------------------------------------------------


_TOKEN_DEFAULT_TTL_S = 8 * 60 * 60   # 8 hours — long-running /agentic
                                     # and /validate runs on large
                                     # codebases comfortably exceed
                                     # the original 1-hour cap.
_TOKEN_DEFAULT_BUDGET = 10_000       # requests per worker run — agentic
                                     # workflows over many findings can
                                     # easily clear 1k LLM calls.
_TOKEN_HEADER = "X-Raptor-Token"

# Scoped child tokens (CC CLI children) — defaults. TTL is short by
# design: the minting callsite passes its own run-length-derived TTL,
# and this floor only covers callers that don't.
_CHILD_DEFAULT_TTL_S = 30 * 60
_CHILD_DEFAULT_REQUEST_BUDGET = 1_000
# Providers a scoped child token may address. CC children speak the
# Anthropic Messages shape; the dispatcher fronts either the first-
# party API or Bedrock Mantle. Everything else is parent/worker-only.
_CHILD_ALLOWED_PROVIDERS = frozenset({"anthropic", "bedrock"})

# Upstream paths a scoped CHILD token may reach (post-provider-prefix,
# query string stripped, trailing slash normalised). Enumerated from
# the CC skill-pass child's actual needs (core/orchestration/
# skill_dispatch.py + cc_adapter.cc_subprocess_env): the Messages API
# and its token counter, on the plain Anthropic shape and on the
# Bedrock Mantle shape (proxy-mode Bedrock children are forced onto
# Mantle — CLAUDE_CODE_USE_MANTLE=1 with base .../bedrock/mantle — so
# their paths arrive as /mantle/v1/messages after the provider-prefix
# strip; the unprefixed /v1/... form is the same rule's legacy
# routing). The bedrock inference-profiles GET probe is answered
# canned pre-authorization. Deliberately NOT prefix-matched:
# /v1/messages/batches (deferred-cost — no usage frame, books $0
# against real spend), /v1/files, /v1/organizations/* and the rest of
# the upstream surface stay 403 for child tokens. The /runtime/*
# Bedrock surface is deliberately absent — proxy-mode children are
# Mantle-forced; extend explicitly if a runtime-only child ever
# becomes a supported shape.
_CHILD_ALLOWED_PATHS = frozenset({
    "/v1/messages",
    "/v1/messages/count_tokens",
    "/mantle/v1/messages",
    "/mantle/v1/messages/count_tokens",
})
# Child-token management endpoints — the parent/worker plane. Served
# on the UDS ONLY (peer-UID-verified, worker-token-gated); the TCP
# plane refuses them wholesale so a child holding only its scoped
# bearer token can never mint, revoke, or read other tokens.
_CHILD_ADMIN_PREFIX = "/_child/"
# Worker-token renewal endpoint — same UDS-only, worker-token-gated
# plane as /_child/*. POST with a still-valid worker token re-arms
# its TTL window (see the L4 docstring above). Renewal requests pass
# through the normal validation gate first, so a token that already
# expired gets the standard hard 401 — renewal extends live tokens,
# it never resurrects dead ones.
_TOKEN_RENEW_PATH = "/_token/renew"

_UPSTREAM_DEFAULT_TIMEOUT_S = 600    # read/write/pool timeout on the
                                     # dispatcher→provider leg. Must be
                                     # at least the largest worker-side
                                     # timeout (claudecode/audit models
                                     # configure up to 600s): a
                                     # non-streaming call sends no bytes
                                     # until generation completes, so a
                                     # smaller value here kills long
                                     # generations with ReadTimeout →
                                     # 502 regardless of what the worker
                                     # configured on its own leg.
_UPSTREAM_CONNECT_TIMEOUT_S = 10.0


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    """Read an int from the environment with a default + floor.

    Used to let an operator override the dispatcher TTL/budget
    without code edits. Out-of-range or non-numeric values fall
    back to ``default`` silently (with a debug-level log) so a
    typo doesn't break dispatcher startup.
    """
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        _logger.debug("llm-dispatcher: ignoring non-int %s=%r", name, raw)
        return default
    if value < minimum:
        _logger.debug(
            "llm-dispatcher: ignoring %s=%d below minimum %d",
            name, value, minimum,
        )
        return default
    return value


def _env_float(name: str, default: float, *, minimum: float = 0.0) -> float:
    """Float twin of :func:`_env_int` — same silent-fallback contract.

    Unlike the int twin (where ``int("nan")`` already raises),
    ``float()`` happily parses nan/inf, so finiteness is checked
    explicitly — non-finite values fall back like any other invalid
    value instead of bypassing the ``minimum`` floor.
    """
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        _logger.debug("llm-dispatcher: ignoring non-float %s=%r", name, raw)
        return default
    if not math.isfinite(value):
        # nan defeats the floor below (``nan < minimum`` is False, like
        # every nan comparison) and inf passes it outright — both would
        # ride into consumers as-is. The failure shapes are concrete:
        # ``Event.wait(nan)`` returns immediately, so a nan poll
        # interval busy-spins its watcher thread at 100% CPU, and an
        # inf interval never polls at all. Non-finite is invalid, same
        # fallback as the other invalid shapes.
        _logger.debug(
            "llm-dispatcher: ignoring non-finite %s=%r", name, raw,
        )
        return default
    if value < minimum:
        _logger.debug(
            "llm-dispatcher: ignoring %s=%s below minimum %s",
            name, value, minimum,
        )
        return default
    return value


def _finite_int_or_none(value: object) -> int | None:
    """Coerce an optional JSON numeric field to ``int``, else ``None``.

    ``json.loads`` accepts ``Infinity``/``NaN``, and ``int(inf)`` raises
    OverflowError — which escapes handlers whose except clauses cover
    only ``(ValueError, TypeError)`` and kills the connection with no
    HTTP response. Non-finite floats raise ValueError here instead, so
    the mint handler's existing except clause answers with a clean 400.
    Bools are JSON booleans, not numerics — treated as absent, matching
    the ``budget_usd`` arm's explicit bool exclusion.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"non-finite numeric field: {value!r}")
    return int(value)


# Request-body ceilings. Content-Length is peer-typed input even on the
# token-authenticated planes — the tokens authenticate WHO is calling
# (including prompt-injected sandboxed children, the exact boundary the
# dispatcher exists to contain), not that their arithmetic is honest. A
# huge declared length would otherwise allocate/block per handler
# thread (ThreadingMixIn spawns one per connection, unbounded), and a
# negative one turns ``rfile.read`` into read-until-EOF. 32 MiB
# comfortably clears the largest legitimate Messages payloads
# (multi-image requests); the child-admin plane carries tiny JSON
# control payloads and gets a much smaller cap.
_PROVIDER_MAX_BODY_BYTES_DEFAULT = 32 * 1024 * 1024
_CHILD_ADMIN_MAX_BODY_BYTES = 1024 * 1024


def _provider_max_body_bytes() -> int:
    return _env_int(
        "RAPTOR_LLM_DISPATCHER_MAX_BODY_BYTES",
        _PROVIDER_MAX_BODY_BYTES_DEFAULT,
    )


# Upstream-relay bounds. The relay loop drains ``iter_raw()`` to EOF
# with only PER-READ timeouts — without a cumulative byte cap and a
# total deadline, a drip-feeding or fire-hosing (mis)behaving upstream
# holds the handler thread and connection slot forever and can stream
# unbounded bytes through the process. Both limits are generous but
# finite: the largest legitimate LLM response is a few MiB and the
# longest legitimate generation minutes, not hours.
_RELAY_MAX_BYTES_DEFAULT = 256 * 1024 * 1024
_RELAY_DEADLINE_S_DEFAULT = 3600


def _relay_max_bytes() -> int:
    return _env_int(
        "RAPTOR_LLM_DISPATCHER_RELAY_MAX_BYTES", _RELAY_MAX_BYTES_DEFAULT,
    )


def _relay_deadline_s() -> int:
    return _env_int(
        "RAPTOR_LLM_DISPATCHER_RELAY_DEADLINE_S", _RELAY_DEADLINE_S_DEFAULT,
    )


# Pre-auth bounds. Until a request's headers have parsed and its token
# has cleared, the peer has proven nothing — so the header read gets a
# short bespoke deadline instead of the relay deadline (3600 s), and
# the TCP loopback plane (no peer-UID gate: any local UID connects)
# caps concurrent connections. Without both, tokenless slow-header
# clients pin one uncapped ThreadingMixIn thread each for up to an
# hour per recv, wedging the credential dispatcher — and with it every
# LLM call in the run. Ten seconds clears any legitimate client (a CLI
# child on loopback sends its header block in one write); the cap
# clears the largest legitimate CC child fan-out.
_PREAUTH_HEADER_DEADLINE_S_DEFAULT = 10
_TCP_MAX_CONNECTIONS_DEFAULT = 32


def _preauth_header_deadline_s() -> int:
    return _env_int(
        "RAPTOR_LLM_DISPATCHER_PREAUTH_DEADLINE_S",
        _PREAUTH_HEADER_DEADLINE_S_DEFAULT,
    )


def _tcp_max_connections() -> int:
    return _env_int(
        "RAPTOR_LLM_DISPATCHER_TCP_MAX_CONNECTIONS",
        _TCP_MAX_CONNECTIONS_DEFAULT,
    )


class RelayLimitExceeded(OSError):
    """Upstream response exceeded the relay byte cap or total deadline.

    An ``OSError`` subclass so the handler's existing mid-stream error
    path applies unchanged: partial usage is booked (aborted=True), a
    ``request.error`` audit row records the class name, and the
    connection is torn down.
    """


class WorkerDisconnected(OSError):
    """The worker-side connection died while the relay was blocked on
    the upstream — there is nobody left to receive the response.

    Raised by the relay thread at its liveness checkpoints once the
    orphan watcher has flagged the worker gone. An ``OSError``
    subclass for the same reason as :class:`RelayLimitExceeded`: the
    existing abort path books partial usage, writes the
    ``request.error`` row (naming this class), and tears down.
    """


# Worker-liveness poll cadence while a relay thread is blocked on the
# upstream (head dwell or an SSE inter-chunk gap). Both directions of
# this value: TOO LOW busy-polls — each tick is a select() + MSG_PEEK
# recv() per in-flight relay, and worker abandonment is a
# ~100-seconds-scale event (the worker SDK's client timeout), so
# sub-second sampling burns CPU for zero detection value; the ≥1s
# floor exists so no configuration can busy-poll. TOO HIGH erodes the
# point of the watcher — the orphaned upstream call keeps generating
# (and billing) for the whole interval after the worker left, and a
# value approaching the worker's own timeout would mean most orphans
# are only noticed at write time again (the pre-fix behaviour).
_ORPHAN_POLL_INTERVAL_DEFAULT_S = 2.0
_ORPHAN_POLL_INTERVAL_FLOOR_S = 1.0


def _orphan_poll_interval_s() -> float:
    """Env-tunable per relay (one lookup), same knob pattern as the
    upstream timeout. Values below the busy-poll floor fall back to
    the default (the ``_env_float`` contract).

    Test seam: the floor guards operator *configuration* against
    busy-polling; it is not a bound on test rigs. Tests that need a
    sub-second grace window inject one by monkeypatching THIS
    accessor (it is consulted at watcher construction, per relay) —
    never by widening the floor or the env parse. When nothing is
    patched the production path is bit-identical.
    """
    return _env_float(
        "RAPTOR_LLM_DISPATCHER_ORPHAN_POLL_S",
        _ORPHAN_POLL_INTERVAL_DEFAULT_S,
        minimum=_ORPHAN_POLL_INTERVAL_FLOOR_S,
    )


# Per-request budget reservation for scoped child tokens. The budget
# check and the post-response booking are separated by the whole
# upstream round-trip; without a reservation N concurrent requests all
# observe the pre-spend balance and the cap is overshot by concurrency
# × max-single-response cost. Authorization therefore RESERVES the
# request's derived worst-case cost (see
# :func:`_request_cost_ceiling_usd`) under the token lock — check and
# book are one atomic step, and admission is refused when the ceiling
# does not fit in the unreserved remainder, so the reservation is a
# CAP, not just a concurrency damper. The handler releases the exact
# captured amount when the request settles.
#
# The flat env-knob estimate below survives only as the fallback
# reservation for UNPRICED models, where no USD ceiling is derivable.
# Residual bound for that path: booked spend from an unpriced call is
# exactly $0 by the :func:`_usage_cost_usd` contract, so the token's
# USD ledger cannot be overrun through it — the real-world provider
# charge is not USD-enforceable (pre-existing unpriced-model
# behaviour, surfaced via ``unpriced_requests`` + a WARNING per call).
# One unpriced request is always admitted when nothing is in flight,
# so a budget smaller than the flat reserve serialises instead of
# deadlocking.
_CHILD_RESERVE_USD_DEFAULT = 0.25


def _child_request_reserve_usd() -> float:
    return _env_float(
        "RAPTOR_LLM_DISPATCHER_CHILD_RESERVE_USD",
        _CHILD_RESERVE_USD_DEFAULT,
        minimum=0.01,
    )


# Output-token ceiling used when a priced request declares no usable
# ``max_tokens``: sized to the largest output window a shipping
# Anthropic model exposes so the derived ceiling stays a true upper
# bound. The Messages API requires max_tokens, so this fallback only
# fires for malformed traffic — which then needs a budget generous
# enough to cover a full-window response to be admitted. Cost-free
# endpoints (count_tokens), which legitimately carry no max_tokens,
# are exempt from the reservation entirely (see
# ``_is_cost_free_endpoint``).
_CEILING_DEFAULT_MAX_OUTPUT_TOKENS = 128_000


def _request_cost_ceiling_usd(
    model: str, max_tokens: int | None, body_len: int,
) -> float | None:
    """Upper bound (USD) on what one request can BOOK against a child
    token's ledger, or ``None`` when the model has no pricing entry
    (an unpriced call books $0 by the :func:`_usage_cost_usd`
    contract, so no ceiling is derivable — or needed — for the
    ledger).

    Output side: the declared ``max_tokens`` × output rate — the
    provider enforces max_tokens, so reported output cannot exceed
    it. Input side: BPE tokens each consume at least one byte of
    request text, so prompt tokens (input + cache_read +
    cache_creation, which are disjoint slices of the prompt) are
    bounded by the body size; the cache-write multiplier is the
    highest rate :func:`_usage_cost_usd` books any input-side token
    at, so ``body_len × in_rate × write_multiplier`` bounds the
    input-side booking. Residual (documented, not enforced):
    server-side tool use can report input tokens that never rode the
    request body, and an upstream that violates its own max_tokens
    contract can exceed the output side — in both cases the
    admission-time exhaustion check still cuts off new admissions the
    moment booked spend reaches the budget, so overrun stays bounded
    by the in-flight set.
    """
    from core.llm.model_data import (
        ANTHROPIC_CACHE_WRITE_MULTIPLIER,
        price_for,
    )
    in_rate = out_rate = 0.0
    for form in _model_id_forms(model):
        rates = price_for(form)
        if rates != (0.0, 0.0):
            in_rate, out_rate = rates
            break
    if (in_rate, out_rate) == (0.0, 0.0):
        return None
    out_tokens = (
        max_tokens if max_tokens and max_tokens > 0
        else _CEILING_DEFAULT_MAX_OUTPUT_TOKENS
    )
    return (
        body_len * in_rate * ANTHROPIC_CACHE_WRITE_MULTIPLIER
        + out_tokens * out_rate
    ) / 1_000_000.0


def _is_cost_free_endpoint(upstream_path: str) -> bool:
    """True for provider endpoints that never book usage cost.

    ``/v1/messages/count_tokens`` (Anthropic API and the Bedrock
    Mantle surface) is free: no priced tokens are generated, so the
    per-request budget reservation has nothing to cap. Without the
    exemption, a count_tokens request — which legitimately carries no
    ``max_tokens`` — hits the full-output-window ceiling fallback and
    a small-budget scoped token gets a spurious 402 on an endpoint
    that costs nothing.

    Fail-closed on fragments: request targets containing ``#`` are
    rejected with a 400 before routing (RFC 7230 — no legitimate
    client sends one), but this classifier independently refuses them
    too so the exemption can never be steered by a fragment
    (``/v1/messages#/count_tokens`` reads cost-free as a string while
    the forwarding URL parser drops the fragment and targets the
    priced endpoint).
    """
    if "#" in upstream_path:
        return False
    path = upstream_path.partition("?")[0].rstrip("/")
    return path.endswith("/count_tokens")


# The conventional proxy-route family (same set core.llm.egress
# snapshots as _PROXY_VAR_NAMES) — the forwarding-leg client is keyed
# on these because httpx resolves proxy mounts at client construction.
_PROXY_ENV_VARS = (
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "no_proxy", "all_proxy",
)


def _upstream_timeout() -> httpx.Timeout:
    """Timeout for the dispatcher→provider forwarding leg.

    Read from ``RAPTOR_LLM_DISPATCHER_UPSTREAM_TIMEOUT_S`` per request
    (cheap — one env lookup) so operators can tune it without code
    edits, same pattern as the token TTL/budget knobs. The connect
    timeout stays fixed and short: a provider that can't complete the
    TCP/TLS handshake in 10s is down, and a long connect timeout only
    delays the worker's failover.
    """
    read_s = _env_int(
        "RAPTOR_LLM_DISPATCHER_UPSTREAM_TIMEOUT_S",
        _UPSTREAM_DEFAULT_TIMEOUT_S,
    )
    return httpx.Timeout(float(read_s), connect=_UPSTREAM_CONNECT_TIMEOUT_S)


# Stall watchdog for STREAMING relays — two-phase. A silently wedged
# tunnel (no FIN/RST — the reads just never complete) must trip well
# before the full upstream read timeout, but a stream's silence means
# different things before and after its first body byte:
#
# * PRE-first-event (request send → first upstream body byte,
#   response head included): nothing on the wire is NORMAL — reasoning
#   dwell and big-prompt prefill legitimately idle here far past any
#   sane inter-chunk window. This phase rides the request's native
#   per-read timeout, set to the generous first-event budget below.
#   (h1 pins this shape: httpcore captures the response-body read
#   timeout ONCE when the body generator is created, so the budget
#   must cover the head-to-first-byte span too — it cannot be
#   re-tightened after the request is sent.)
# * POST-first-event: healthy token-delta cadence keeps inter-chunk
#   gaps small, so the tight stall window below applies — enforced by
#   the per-relay _OrphanWatcher's stall arm (socket teardown on
#   HTTP/1.x), precisely because the native timeout can no longer be
#   tightened at that point.
#
# Non-streaming requests are left on the full timeout: their single
# body read legitimately spans the whole generation. Both directions
# of the stall default: TOO LOW and genuine generation pauses between
# SSE events (extended thinking, long tool deliberation) abort
# healthy streams mid-generation — unrecoverable, since a stream
# cannot be resumed mid-generation and timeouts are deliberately
# excluded from the transparent retry (double-billing); TOO HIGH and
# a wedged tunnel holds the relay, its worker, and the upstream slot
# toward the full read-timeout ceiling before anything notices. 120s
# sits well above observed healthy inter-event pauses while detecting
# a wedge five times faster than the 600s default ceiling.
_STREAM_STALL_DEFAULT_S = 120.0
# Values below the floor fall back to the DEFAULT (the _env_float
# contract): a sub-floor stall window is indistinguishable from
# normal event pacing and would abort every stream it watches.
_STREAM_STALL_FLOOR_S = 5.0

# Pre-first-event budget default, both directions: TOO LOW and a
# healthy stream that legitimately idles before its first byte
# (reasoning dwell, prefill on a large prompt) is aborted at the
# open and — timeouts being retry-excluded — the whole request
# fails; TOO HIGH and a stream that is dead BEFORE its first byte
# (wedged tunnel at the open) holds the relay toward the full
# read-timeout ceiling before anything notices. 300s admits the
# longest plausible pre-first-token dwell while still detecting a
# dead open at half the 600s ceiling.
_STREAM_FIRST_EVENT_DEFAULT_S = 300.0
# Same _env_float floor contract as the stall knob: a sub-floor
# first-event budget would abort every stream at the open before a
# provider could plausibly answer.
_STREAM_FIRST_EVENT_FLOOR_S = 5.0


def _stream_stall_s() -> float:
    return _env_float(
        "RAPTOR_LLM_DISPATCHER_STREAM_STALL_S",
        _STREAM_STALL_DEFAULT_S,
        minimum=_STREAM_STALL_FLOOR_S,
    )


def _stream_first_event_s() -> float:
    """The pre-first-event budget, clamped to at least the stall
    window. Both directions of the clamp: WITHOUT it, an operator
    value below the (possibly raised) stall window would police the
    stream OPEN more strictly than its steady state — recreating the
    slow-start exposure this knob removes; and the clamp must never
    LOWER a value above the stall window, or raising the stall knob
    alone could silently drag a deliberately generous first-event
    budget down. Tightening the open means tightening the stall
    window itself."""
    return max(
        _env_float(
            "RAPTOR_LLM_DISPATCHER_STREAM_FIRST_EVENT_S",
            _STREAM_FIRST_EVENT_DEFAULT_S,
            minimum=_STREAM_FIRST_EVENT_FLOOR_S,
        ),
        _stream_stall_s(),
    )


# URL-method streaming surfaces: provider APIs that select streaming
# by the request PATH and carry no JSON "stream" field — Gemini's
# models.streamGenerateContent method and Bedrock's
# InvokeModelWithResponseStream / ConverseStream actions. Exact
# method-name suffixes matched against the query-stripped path: a
# false positive here would TIGHTEN the read timeout on a
# non-streaming request whose single body read legitimately spans the
# whole generation, so nothing looser (substring scans, case folding)
# is acceptable. Body detection stays primary — this is a small seed
# for the URL-method surfaces the dispatcher fronts, not a registry
# of every provider's streaming spelling.
_STREAM_PATH_SUFFIXES = (
    ":streamGenerateContent",        # Gemini streaming generateContent
    "/invoke-with-response-stream",  # Bedrock InvokeModelWithResponseStream
    "/converse-stream",              # Bedrock ConverseStream
)


def _path_wants_stream(upstream_path: str) -> bool:
    """True when the request path names a URL-method streaming
    endpoint. Fail-closed on fragments, like ``_is_cost_free_endpoint``
    above: the router rejects ``#`` before routing, but this
    classifier independently refuses them so it can never be steered
    by one."""
    if not upstream_path or "#" in upstream_path:
        return False
    # Tolerate AT MOST one trailing slash: a single ".../method/" is a
    # routine client spelling of the same endpoint, so it keeps the
    # streaming classification; two or more trailing slashes are a
    # degenerate shape no provider publishes, so they refuse (safe
    # direction — an unclassified path keeps the full read timeout).
    path = upstream_path.partition("?")[0].removesuffix("/")
    return path.endswith(_STREAM_PATH_SUFFIXES)


def _request_wants_stream(body: bytes, upstream_path: str = "") -> bool:
    """True when the worker's request asks the provider for a
    streaming (SSE) response — JSON ``"stream": true`` on the
    body-marked provider surfaces, or a URL-method streaming path
    (see ``_STREAM_PATH_SUFFIXES``) on the surfaces that mark
    streaming in the URL instead. Fail-safe: anything unparseable,
    non-dict, or non-boolean reads as non-streaming, which keeps the
    FULL read timeout (the watchdog can only ever shorten, never
    abort a shape it did not positively identify)."""
    if _path_wants_stream(upstream_path):
        return True
    if not body or b'"stream"' not in body:
        return False
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return False
    return isinstance(payload, dict) and payload.get("stream") is True


def _upstream_timeout_for(
    body: bytes, upstream_path: str = "",
) -> httpx.Timeout:
    """Per-request forwarding-leg timeout: the pre-first-event budget
    for streaming requests, the full upstream timeout otherwise.

    The read bound set here carries the PRE-first-event phase only.
    On HTTP/1.x httpcore captures the response-body read timeout once
    at body-generator creation, so this single value necessarily
    spans request send → response head → first body byte; after the
    first byte the watcher's stall arm owns the tighter inter-chunk
    window. (On HTTP/2 the read timeout is re-fetched per read, so a
    post-first-event wedge is ALSO bounded by this budget natively —
    slower than the stall window, never slower than this.)

    The watchdog only ever TIGHTENS the read bound — if the operator
    set an upstream timeout at or below the first-event budget, the
    stricter upstream timeout stands."""
    base = _upstream_timeout()
    if not _request_wants_stream(body, upstream_path):
        return base
    first_event = _stream_first_event_s()
    if base.read is not None and first_event >= base.read:
        return base
    return httpx.Timeout(
        connect=base.connect, read=first_event,
        write=base.write, pool=base.pool,
    )


# Failure shapes eligible for the transparent pre-response retry —
# the stale keep-alive reuse signature: the far side (egress-proxy
# CONNECT tunnel or provider) idled out a pooled connection, and when
# the teardown is half-open (client side held open, no FIN delivered)
# the pool's readable-socket checkout guard cannot see it, so the
# death only surfaces when the next request is written into it —
# as RemoteProtocolError (FIN answers the write) or ReadError (RST
# answers it). Measured with core/llm/scripts/transport-churn-measure:
# settled closes are silently discarded at pool checkout (never seen
# here); half-open teardown fails EVERY reuse past the far side's
# idle threshold; and in those measured stale-reuse regimes none of
# the failed requests reached upstream request handling.
# Deliberately narrow: timeouts (the request may be mid-generation
# upstream — re-sending double-bills) and connect errors (fresh-
# connection failure means the provider is down; a retry only delays
# the worker's failover) are excluded. Large-body coverage rests on
# the current httpcore behaviour of surfacing write-side failures
# during request transmission under these read-class shapes rather
# than WriteError (version-dependent; pinned by the large-body test
# in test_upstream_stale_retry.py).
_STALE_REUSE_ERRORS = (httpx.RemoteProtocolError, httpx.ReadError)

# Transport-death shapes that indict the HELD SHARD's own
# connections and feed its consecutive-failure counter
# (ClientShards.report_failure): connection establishment failures,
# read-side deaths, protocol violations, and read-timeout trips (the
# stall watchdog surfaces a wedged tunnel as ReadTimeout). Distinct
# from _STALE_REUSE_ERRORS above — that tuple decides what may be
# transparently RETRIED (deliberately excluding timeouts and connect
# errors: double-billing / failover-delay), this one decides what
# counts as evidence the shard's client needs a drain-shaped rebuild.
# Counting is further gated at the relay: orphan-cancel aborts
# (the dispatcher shut the upstream socket because the WORKER left)
# are evidence about the worker, not the shard, so they stay neutral
# behind the worker_gone gate — while a stall-arm abort (the
# dispatcher shut the socket because the UPSTREAM went silent
# mid-stream) is exactly the wedged-tunnel evidence this tuple
# counts, so its ReadError/RemoteProtocolError deliberately passes
# the gate and strikes. Also, a
# relay that took the transparent stale retry strikes exactly once
# — at the retry (the stale death was the shard's), never again for
# the one-shot client's own outcome. Worker-side failures
# (WorkerDisconnected, RelayLimitExceeded, wfile OSErrors) are plain
# OSError shapes and never match this tuple.
_SHARD_HEALTH_ERRORS: tuple[type[Exception], ...] = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.ReadError,
    httpx.RemoteProtocolError,
    httpx.ReadTimeout,
)

# Retry-eligibility ceiling: a failed attempt is only retried when it
# died within this many seconds of the request being sent. The error
# CLASS alone cannot distinguish "stale pooled connection, request
# never read" from "upstream read the request, did billable work,
# then died before the response head" — both surface pre-response as
# the same exceptions. Elapsed time can: measured stale-reuse deaths
# complete within ~2 RTTs of the send (p50 3-40ms on loopback, well
# under a second even through a slow proxy chain), while a death that
# follows real generation work arrives seconds-to-minutes later.
# Both directions of this value: TOO LOW and a sluggish egress path
# (long CONNECT chains, congested RTTs) pushes genuine stale deaths
# past the ceiling — recovery is lost and churn bursts resurface as
# 502s. TOO HIGH re-admits the was-probably-mid-generation retry:
# a double-buy of upstream work, and a SigV4 signature whose age at
# re-send approaches the provider's clock-skew window (a stale
# X-Amz-Date turns a transient death into a terminal 403). The
# ceiling also bounds signature age at retry, which is what keeps the
# SigV4 re-send valid.
_STALE_RETRY_CEILING_DEFAULT_S = 2.0


def _stale_retry_ceiling_s() -> float:
    """Env-tunable per request (one lookup), same knob pattern as the
    upstream timeout."""
    return _env_float(
        "RAPTOR_LLM_DISPATCHER_STALE_RETRY_CEILING_S",
        _STALE_RETRY_CEILING_DEFAULT_S,
    )


@contextlib.contextmanager
def _upstream_stream_with_stale_retry(
    client: httpx.Client,
    fresh_client: Callable[[], httpx.Client],
    method: str,
    url: str,
    *,
    content: bytes,
    headers: dict[str, str],
    timeout: httpx.Timeout,
    on_retry: Callable[[Exception], None],
) -> Iterator[httpx.Response]:
    """Open the upstream response stream, retrying a stale-reuse death
    ONCE on a dedicated fresh connection.

    Only the stream OPEN is retried — ``httpx.Client.stream`` sends
    the request and reads the response head inside ``__enter__``, so a
    failure there guarantees ZERO BYTES WERE RELAYED to the worker (no
    headers seen). That is a relay-side guarantee, not an upstream
    one: a pre-response death can still follow upstream request
    handling (read the request, did billable work, died before the
    response head). The elapsed-time gate is what bounds that
    residual: a retry fires only when the attempt died within
    ``_stale_retry_ceiling_s()`` of the send — the window measured
    stale-reuse deaths live in (in those regimes the request provably
    never reached upstream handling) and far too early for real
    generation work to be at stake. Once the response has started, or
    the death arrives past the ceiling, failures propagate unchanged
    to the ordinary 502 + worker-retry path.

    Why exactly one retry, and why NOT through the shared pool: when
    the far side idles out its connections, it condemns the whole
    idle pool at once, so an immediate pooled retry frequently draws
    ANOTHER condemned connection — measured under 8 synchronized
    workers, two pooled retries still leaked ~10% of calls as 502s,
    while a single retry on a fresh one-shot connection recovered
    every stale-reuse failure. Fewer (zero) retries leaks every churn
    burst as spurious 502s that burn the worker retry loop's paid-
    attempt budget; more would only mask an upstream that genuinely
    dies pre-response on every attempt (each extra try is a full
    re-send against a broken provider and delays worker failover).
    The fresh connection costs one connection setup (through a proxy:
    a CONNECT chain + TLS) — paid only after an actual stale failure.

    SigV4 path: the retry re-sends the identical prepared bytes, and
    the ceiling bounds the signature's age at re-send to a couple of
    seconds — well inside the provider's clock-skew window. Without
    the gate, a death late in a long pre-response dwell would re-send
    an expired X-Amz-Date and turn a transient failure into a
    terminal 403.
    """
    oneshot: httpx.Client | None = None
    try:
        cm = client.stream(
            method, url, content=content, headers=headers, timeout=timeout,
        )
        sent_at = time.monotonic()
        try:
            up = cm.__enter__()
        except _STALE_REUSE_ERRORS as exc:
            if time.monotonic() - sent_at > _stale_retry_ceiling_s():
                # Died pre-response but slowly: the upstream plausibly
                # spent that time HANDLING the request, and a SigV4
                # signature has aged by the same amount. Not the
                # stale-reuse shape — no retry.
                raise
            on_retry(exc)
            oneshot = fresh_client()
            cm = oneshot.stream(
                method, url, content=content, headers=headers,
                timeout=timeout,
            )
            # A failure here propagates: the fresh connection rules
            # out connection-reuse artifacts, so this is genuine
            # upstream trouble for the ordinary 502 + worker-retry
            # path.
            up = cm.__enter__()
        try:
            yield up
        finally:
            cm.__exit__(None, None, None)
    finally:
        if oneshot is not None:
            oneshot.close()


def _worker_socket_dead(sock: socket.socket) -> bool:
    """Non-consuming liveness probe of the worker-side connection.

    During the upstream leg the worker has sent its full request and
    owes the relay nothing, so its socket polls unreadable while the
    worker lives. Readable therefore means one of:

    * a successful zero-byte peek — EOF, the worker closed (client
      timeout/abandon): DEAD.
    * peeked data — bytes after the request body are a protocol
      violation, but a live-and-misbehaving worker must never be
      cancelled on suspicion: treat as ALIVE and let the existing
      write-time failure own it.
    * a socket error on the probe — the connection is unusable: DEAD.

    MSG_PEEK never consumes, so the probe cannot race the handler's
    own reads (none are pending during the relay anyway).

    ``select.poll`` rather than ``select.select``: select() raises
    ValueError for any fd >= FD_SETSIZE (1024), which a loaded
    ThreadingMixIn server reaches — and this probe must never call a
    HEALTHY worker dead on a probe artifact.
    """
    try:
        poller = select.poll()
        poller.register(
            sock, select.POLLIN | select.POLLERR | select.POLLHUP,
        )
        events = poller.poll(0)
    except (OSError, ValueError):
        return True   # fd closed/invalid — the worker leg is gone
    if not events:
        return False
    try:
        data = sock.recv(
            1, socket.MSG_PEEK | getattr(socket, "MSG_DONTWAIT", 0),
        )
    except (BlockingIOError, InterruptedError):
        return False
    except OSError:
        return True
    return not data


class _OrphanWatcher:
    """Abandon the upstream call promptly when the worker is gone.

    Pre-fix, a worker that timed out client-side abandoned its
    dispatcher connection while the relay thread stayed blocked in the
    upstream dwell — the death only surfaced at the next write, often
    minutes later, and the abandoned upstream generation kept running
    (billed) with nobody to receive it.

    One watcher per relayed request, alive only for the upstream leg.
    It polls the worker-side socket every ``poll_interval_s`` (see
    ``_ORPHAN_POLL_INTERVAL_DEFAULT_S`` for the cadence rationale) and
    on death:

    * sets :attr:`worker_gone` — the relay thread checks it at its
      seams (after the response head arrives, and between streamed
      chunks) and raises :class:`WorkerDisconnected` into the
      existing abort path;
    * calls ``on_worker_gone(cancel)`` exactly once (the relay leg
      audits the abandonment from it);
    * when a response is attached and its connection is
      request-exclusive (HTTP/1.x), tears the upstream socket down
      with ``shutdown(SHUT_RDWR)`` — the one cross-thread action that
      reliably wakes a thread blocked in a socket read (closing the
      httpx response from another thread provably does NOT: the
      blocked read keeps running against the freed fd). The woken
      read surfaces as ``httpx.RemoteProtocolError``/``ReadError`` in
      the relay thread, which the existing handler books and audits.

    Second duty — the STALL ARM (streaming relays only,
    ``stream_stall_s`` non-None): after the first upstream body
    chunk, the relay stamps every chunk via
    :meth:`note_upstream_chunk`; when no chunk lands within the stall
    window the watcher sets :attr:`stall_fired` and reuses the same
    upstream teardown (HTTP/1.x; flag-only on HTTP/2, exactly like
    the orphan cancel). The arm exists because an inter-chunk window
    TIGHTER than the request's native read timeout cannot come from
    httpx itself: the per-read timeout is fixed for the request (on
    HTTP/1.1, httpcore captures the body-read timeout once, at the
    first body pull), and once a read has timed out the stream is
    unrecoverable — grace cannot be granted after the fact, so the
    tight window must interrupt the blocked read from outside. The
    arm never owns the pre-first-chunk phase: that dwell (response
    head included) is bounded by the request's own read timeout (see
    ``_upstream_timeout_for``) — which is also the only bound the
    watcher COULD offer there (head-dwell residual below). A stall
    fire is one-shot — never re-fires, never cancels twice — and a
    fire that actually tore the socket down retires the thread,
    mirroring the worker-gone arm. A FLAG-ONLY fire (HTTP/2, or
    teardown not possible) does NOT retire it: the relay stays
    blocked in its read until the native timeout, so the primary
    worker-gone duty keeps polling for an abandonment in that span.
    The relay's error row carries the fire as the ``stall_abort``
    flag.

    What it deliberately does NOT cancel:

    * the head dwell (no response object yet): the pooled connection
      serving the send cannot be identified from outside httpx, so
      the flag is set and the relay aborts the moment the head
      arrives. Long non-streaming dwells therefore still orphan
      until the head or the upstream timeout — an honest residual.
    * HTTP/2 responses: the socket is shared with multiplexed sibling
      streams; shutting it down would abort every relay on it.
      Flag-only, detected at the next chunk/write seam.

    Pool safety: :meth:`stop` and the cancel action are mutually
    excluded by the lock — once the relay declares the stream drained
    (calling ``stop()`` before the response leaves scope), a
    concurrent detection can no longer shut down a socket that may
    already be back in the shared connection pool.
    """

    def __init__(
        self,
        worker_sock: socket.socket,
        poll_interval_s: float,
        on_worker_gone: Callable[[str], None],
        *,
        stream_stall_s: float | None = None,
    ) -> None:
        self._sock = worker_sock
        self._interval = poll_interval_s
        self._on_worker_gone = on_worker_gone
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.worker_gone = threading.Event()
        self._response: httpx.Response | None = None
        # Stall arm (class doc). None = never arms: non-streaming
        # relays keep their single whole-generation body read.
        self.stream_stall_s = stream_stall_s
        self.stall_fired = threading.Event()
        self._last_chunk_at: float | None = None
        self._thread = threading.Thread(
            target=self._run,
            name="llm-dispatcher-orphan-watch",
            daemon=True,
        )
        self._thread.start()

    def attach_response(self, up: httpx.Response) -> None:
        """Register the opened upstream response so a later detection
        can tear its connection down (HTTP/1.x only, see class doc)."""
        with self._lock:
            self._response = up

    def stop(self) -> None:
        """Idempotent; taken under the lock so no cancel can fire
        after the relay declared the stream drained."""
        with self._lock:
            self._stop.set()

    def join(self) -> None:
        """Bounded: the poll loop wakes within one interval of
        ``stop()`` (Event.wait returns immediately once set); the
        timeout is belt-and-braces on top of the daemon flag."""
        self._thread.join(timeout=self._interval + 1.0)

    def note_upstream_chunk(self) -> None:
        """Stamp upstream body progress: the first call arms the stall
        deadline, every call refreshes it. Lock-free on purpose — the
        relay loop calls this once per relayed chunk (hot path), and a
        single float store is atomic under the GIL. The poll thread
        may read it one tick stale; the under-lock re-check in
        :meth:`_fire_stall` absorbs that race."""
        self._last_chunk_at = time.monotonic()

    def _stall_deadline_passed(self) -> bool:
        """True when the stall arm is armed (streaming relay, first
        body chunk seen) and no chunk has landed within the window.
        Never true before the first chunk — the pre-first-event dwell
        is the native request timeout's phase (class doc)."""
        stall = self.stream_stall_s
        stamp = self._last_chunk_at
        if stall is None or stamp is None:
            return False
        return (time.monotonic() - stamp) > stall

    def _fire_stall(self) -> str | None:
        """One-shot stall cancel; returns the cancel action taken
        (``upstream_shutdown`` / ``flag_only``) when the watcher
        fired, None when it did not (stopped, already fired, or the
        stream resumed). Callers pre-check
        :meth:`_stall_deadline_passed` cheaply outside the lock; this
        re-checks under it so a chunk that landed between the two
        checks — the stream resumed within the poll tick — is spared,
        shrinking the poll-granularity false-kill window to the lock
        handoff. ``stop()`` excludes a late fire the same way it
        excludes a late orphan cancel: never shut down a socket that
        may already be back in the shared pool."""
        with self._lock:
            if self._stop.is_set():
                return None
            if self.stall_fired.is_set():
                # One-shot: a flag-only fire leaves the thread
                # polling (worker-gone duty), and it must never
                # cancel again — a re-fire could tear down a
                # response attached after the first fire.
                return None
            if not self._stall_deadline_passed():
                return None
            self.stall_fired.set()
            return self._cancel_upstream_locked()

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            if (
                not self.stall_fired.is_set()
                and self._stall_deadline_passed()
                and self._fire_stall() == "upstream_shutdown"
            ):
                # HTTP/1.x teardown: the relay thread is being woken
                # by it — this relay is over, retire like the
                # worker-gone arm below. A FLAG-ONLY fire (HTTP/2
                # shared socket, teardown not possible) falls
                # through instead: the relay stays blocked in its
                # read until the native timeout, and the worker may
                # abandon it meanwhile — the PRIMARY orphan duty
                # keeps polling (stall_fired stays set: one-shot,
                # never re-cancel).
                return
            if not _worker_socket_dead(self._sock):
                continue
            with self._lock:
                if self._stop.is_set():
                    return
                self.worker_gone.set()
                cancel = self._cancel_upstream_locked()
            try:
                self._on_worker_gone(cancel)
            except Exception:  # noqa: BLE001 — observability only
                _logger.debug(
                    "llm-dispatcher: orphan-cancel audit failed",
                    exc_info=True,
                )
            return

    def _cancel_upstream_locked(self) -> str:
        """Best-effort upstream teardown; returns the action taken
        (``upstream_shutdown`` or ``flag_only``) for the audit row."""
        up = self._response
        if up is None:
            # Head dwell — nothing safely cancellable (class doc).
            return "flag_only"
        try:
            if not (up.http_version or "").upper().startswith("HTTP/1"):
                # h2: socket shared with sibling streams (class doc).
                return "flag_only"
            stream = up.extensions.get("network_stream")
            sock = (
                stream.get_extra_info("socket")
                if stream is not None else None
            )
            if sock is None:
                return "flag_only"
            sock.shutdown(socket.SHUT_RDWR)
            return "upstream_shutdown"
        except Exception:  # noqa: BLE001 — cancel is best-effort
            return "flag_only"


# Upstream attempt-state stamp toward the worker. The worker's retry
# loop cannot tell, from its exception alone, a transport death on a
# request the upstream never handled (safe to re-send) from one whose
# response had already STARTED — the upstream fully processed (and
# billed) the generation, so a blind re-send buys it a second time.
# The dispatcher is the one party that knows which case it saw, so it
# stamps the response heads it sends toward the worker:
#
#   * ``response-started`` — a relayed upstream head. Any transport
#     failure the worker sees AFTER this head is a mid-response death:
#     the attempt is consumed and re-sending double-bills.
#   * ``pre-response`` — the dispatcher's own 502 for a forward-leg
#     failure before any upstream response byte. Worker-side retry
#     stays eligible exactly as today (the slow-pre-response residual
#     is owned by the elapsed-time ceiling above, not by this stamp).
#
# Absence of the header = the response never involved the upstream
# forward leg (control planes, auth rejects) or predates the stamp;
# the worker-side gate treats absence as "no signal" and keeps its
# existing behaviour. The upstream's own copy of the header (never
# legitimately present) is stripped so the stamp stays
# dispatcher-authoritative.
_UPSTREAM_STATE_HEADER = "X-Raptor-Upstream-State"
_UPSTREAM_STATE_STARTED = "response-started"
_UPSTREAM_STATE_PRE = "pre-response"


# Socket-dir prefix shared by every construction route: run-scoped
# dispatchers (``raptor-llm-<run_id>-`` via dispatcher_for_run) and the
# in-process self-serve route (``raptor-llm-inproc-<hex8>-``) both mint
# under it, so one dead-owner sweep covers the whole family.
_SOCK_DIR_SWEEP_PREFIX = "raptor-llm-"
# Capture before target processing; never re-adopt a later ambient base.
_SERVICE_TMP_BASE = os.environ.get("_RAPTOR_SERVICE_TMP_BASE")

# Socket-path budget, in BYTES of the fsencoded path — the unit the
# kernel compares against sun_path (108 bytes on Linux including the
# trailing NUL; 104 on the BSD family). 100 keeps headroom under the
# tightest common cap. Higher (toward 107) admits dirs whose sockets
# fail bind() on smaller-sun_path platforms; lower needlessly selects
# an indirect address. Socket storage always stays in the caller's base. Measured against "llm-child.sock" — the longest
# socket name in the dir — so the budget covers its siblings too.
_SUN_PATH_BUDGET = 100


@dataclass
class _TokenRecord:
    value: str
    worker_label: str
    issued_at: float
    expires_at: float
    request_budget: int
    requests_made: int = 0
    status: str = "pending"   # pending → active → revoked|exhausted|expired
    # ---- scoping extension (kind="child") ----
    # One token concept, two transports: workers get the FD-passed
    # token and full provider access; CC CLI children get a SCOPED
    # token over HTTP bearer auth — spend-capped, model-allowlisted,
    # short-TTL. Scoping fields are inert for kind="worker".
    kind: str = "worker"                   # "worker" | "child"
    token_id: str = ""                     # public correlation id (child)
    budget_usd: float | None = None        # spend cap; None = uncapped
    spent_usd: float = 0.0                 # booked from upstream usage
    reserved_usd: float = 0.0              # in-flight request reservations
    model_allowlist: frozenset | None = None   # normalized ids; None = any
    unpriced_requests: int = 0             # usage seen but model unpriced
    last_model: str | None = None


@dataclass(frozen=True)
class AuditEvent:
    """One row in the audit log. Body content is intentionally absent."""
    ts: float
    event: str
    peer_pid: int | None
    peer_uid: int | None
    token_id: str | None   # 12-char prefix for correlation; never the full token
    worker_label: str | None
    status: str
    reason: str | None = None
    extra: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Cross-platform peer-UID
# ---------------------------------------------------------------------------


def _peer_uid(conn: socket.socket) -> int | None:
    """Return the connecting peer's UID, or None on platforms / failure
    where the lookup isn't supported. Caller should reject the
    connection if None on a platform we expect to support it."""
    if sys.platform == "linux":
        # ``struct ucred`` is pid_t/uid_t/gid_t — pid signed, uid/gid
        # UNSIGNED 32-bit. A signed unpack turned uids >= 2^31 (e.g.
        # nobody=4294967294 on some distros, container idmap offsets)
        # negative, so ``uid != os.getuid()`` rejected every peer on
        # such hosts — a total fail-closed dispatcher outage.
        try:
            data = conn.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"),
            )
            _pid, uid, _gid = struct.unpack("iII", data)
            return uid
        except (OSError, AttributeError):
            return None
    if sys.platform == "darwin":
        # ``LOCAL_PEERCRED`` returns ``struct xucred`` — version (uint32_t),
        # uid (uid_t = uint32_t), ngroups (short), groups (16 * uint32_t).
        # Only ``uid`` is interesting here.
        SOL_LOCAL = getattr(socket, "SOL_LOCAL", 0)
        LOCAL_PEERCRED = getattr(socket, "LOCAL_PEERCRED", 0x001)
        try:
            buf = conn.getsockopt(SOL_LOCAL, LOCAL_PEERCRED, 76)
            _version, uid = struct.unpack("II", buf[:8])
            return uid
        except (OSError, AttributeError):
            return None
    return None


# ---------------------------------------------------------------------------
# Child-token usage accounting
# ---------------------------------------------------------------------------


def _model_id_forms(model: str) -> frozenset:
    """All normalized spellings of *model* for allowlist comparison.

    A Bedrock install may pin ``us.anthropic.claude-x`` while the child
    requests the bare or Mantle form (or vice versa) — allowlist checks
    compare the union of forms on both sides so the operator's pin
    matches whatever spelling actually rides the request body.
    """
    forms = {model}
    try:
        from core.security.llm_family import bare_model_id
        forms.add(bare_model_id(model))
    except Exception:  # noqa: BLE001 — normalization is best-effort
        pass
    try:
        from core.llm.bedrock_prefixes import mantle_model_id
        forms.add(mantle_model_id(model))
    except Exception:  # noqa: BLE001
        pass
    return frozenset(f for f in forms if f)


class _UsageScanner:
    """Extract (model, token usage) from a forwarded response body.

    Fed the exact bytes relayed to the child (``Accept-Encoding:
    identity`` is forced on child-token requests so they are
    uncompressed). Keeps bounded head/tail windows — SSE streams put
    ``message_start`` (model + input/cache tokens) up front and the
    final ``message_delta`` usage frame at the end; JSON bodies carry
    ``model`` early and ``usage`` last. Never throws from ``feed``.

    SSE-vs-JSON classification comes from the response's Content-Type
    header (``set_content_type``, threaded in by the relay) — the
    scanned bytes include model-authored text, so a content substring
    must never pick the parser. Only when the upstream sent no
    Content-Type does a line-anchored structural check run instead.
    """

    # Head/tail window sizes. Larger → non-SSE bodies up to
    # head+tail parse whole (no tail-recovery needed) and more of a
    # giant SSE stream is scannable; smaller → less memory pinned
    # per in-flight relay (ThreadingMixIn is one unbounded thread
    # per connection, so the caps multiply by concurrency). The
    # trailing-``usage`` tail recovery below removes the booking
    # cliff for oversize non-SSE bodies, so the caps stay sized for
    # memory, not for correctness.
    _HEAD_CAP = 256 * 1024
    _TAIL_CAP = 256 * 1024

    def __init__(self) -> None:
        self._head = bytearray()
        self._tail = bytearray()
        self.truncated = False
        self._content_type: str | None = None

    def set_content_type(self, value: str | None) -> None:
        """Record the upstream response's Content-Type so ``extract``
        classifies SSE-vs-JSON from the header the relay already
        trusts for its own SSE handling, not from body content."""
        if value is not None:
            self._content_type = value

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        room = self._HEAD_CAP - len(self._head)
        if room > 0:
            self._head.extend(chunk[:room])
            chunk = chunk[room:]
        if chunk:
            self._tail.extend(chunk)
            if len(self._tail) > self._TAIL_CAP:
                del self._tail[:len(self._tail) - self._TAIL_CAP]
                self.truncated = True

    def extract(self) -> dict:
        """Return ``{model, input_tokens, output_tokens,
        cache_read_tokens, cache_creation_tokens}`` (zeros / None when
        the body carried no usage), plus ``scan_failed`` and
        ``usage_scan_tier`` for the booking path. This class only
        buffers — all interpretation of the retained bytes runs in the
        confined usage-scan worker (``usage_scan_jail``; the pure core
        in ``_usage_scan`` serves the in-process degradation tier),
        never in this credential-holding process while a jail tier is
        available."""
        return get_usage_scan_jail().scan(
            bytes(self._head), bytes(self._tail),
            truncated=self.truncated,
            content_type=self._content_type,
        )


def _usage_cost_usd(usage: dict) -> tuple[float, bool]:
    """Price a scanned usage record. Returns ``(cost_usd, priced)``.

    ``priced`` is False when the model is unknown to the pricing table
    — the cost is then 0 and the caller records the gap loudly (an
    unpriced model silently disables the USD budget for its calls).
    """
    model = usage.get("model") or ""
    from core.llm.model_data import (
        ANTHROPIC_CACHE_READ_MULTIPLIER,
        ANTHROPIC_CACHE_WRITE_MULTIPLIER,
        price_for,
    )
    in_rate, out_rate = price_for(model)
    if (in_rate, out_rate) == (0.0, 0.0):
        return 0.0, False
    cost = (
        usage["input_tokens"] * in_rate
        + usage["output_tokens"] * out_rate
        + usage["cache_read_tokens"] * in_rate
        * ANTHROPIC_CACHE_READ_MULTIPLIER
        + usage["cache_creation_tokens"] * in_rate
        * ANTHROPIC_CACHE_WRITE_MULTIPLIER
    ) / 1_000_000.0
    return cost, True


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


class LLMDispatcher:
    """Per-run dispatcher daemon.

    Lifecycle:
      1. ``LLMDispatcher(run_id=...)`` — sets up secrets, binds UDS,
         starts the server thread.
      2. ``allocate_worker(label)`` returns ``(socket_path, token_fd)``
         to pass to a child via env + ``pass_fds``.
      3. Child connects, sends token in first request header,
         dispatcher forwards to upstream with auth injected.
      4. ``shutdown()`` stops the server, closes sockets, removes
         the socket dir. Also wired to ``atexit``.
    """

    def __init__(
        self,
        run_id: str,
        *,
        audit_path: Path | None = None,
        token_ttl_s: int | None = None,
        token_budget: int | None = None,
        creds: CredentialStore | None = None,
        rules: dict[str, ProviderRule] | None = None,
        generation_routes: dict[str, str] | None = None,
    ) -> None:
        self.run_id = run_id
        # TTL/budget resolution order: explicit caller arg →
        # ``RAPTOR_LLM_DISPATCHER_TOKEN_TTL_S`` / ``..._BUDGET`` env →
        # module default. Operators on long kernel-scale runs can
        # bump TTL without code edits; tests can pass a tiny value
        # via the call site.
        self._token_ttl_s = (
            token_ttl_s
            if token_ttl_s is not None
            else _env_int(
                "RAPTOR_LLM_DISPATCHER_TOKEN_TTL_S",
                _TOKEN_DEFAULT_TTL_S,
            )
        )
        self._token_budget = (
            token_budget
            if token_budget is not None
            else _env_int(
                "RAPTOR_LLM_DISPATCHER_TOKEN_BUDGET",
                _TOKEN_DEFAULT_BUDGET,
            )
        )

        self._generation_routes = None
        if generation_routes is not None:
            if (rules is None or set(generation_routes) != set(rules) or not generation_routes
                    or any(name not in ("anthropic", "gemini")
                           or not isinstance(model, str) or not model or len(model) > 256
                           or not model[0].isascii() or not model[0].isalnum()
                           or any(not char.isascii() or not (char.isalnum() or char in "._-")
                                  for char in model)
                           for name, model in generation_routes.items())):
                raise ValueError("Generation routes require explicit native-provider rules and model identifiers")
            self._generation_routes = dict(generation_routes)
        self._rules: dict[str, ProviderRule]
        if rules is not None:
            if creds is not None or not rules or any(
                not isinstance(rule, ProviderRule) or name != rule.name
                for name, rule in rules.items()
            ):
                raise ValueError("Explicit dispatcher rules must be nonempty and cannot accompany credentials")
            # Trusted bootstrap supplies only the selected provider. Do not
            # discover or consume ambient credentials for unrelated providers.
            from dataclasses import replace
            self._creds = None
            self._rules = {name: replace(rule) for name, rule in rules.items()}
        else:
            self._creds = creds or CredentialStore()
            self._rules = build_rules(self._creds)

        # Pooled clients for the forwarding leg, shared by every
        # request (httpx.Client is thread-safe). Building a client
        # per request forced a fresh TCP + TLS handshake — and,
        # behind chained proxies, CONNECT negotiation per hop — on
        # every forwarded LLM call. A small shard pool rather than
        # one client: under HTTP/2 a single client multiplexes ALL
        # concurrent relays onto one connection, so one connection
        # loss aborts every in-flight stream at once (see
        # core.llm.http_pool.ClientShards). Built lazily and keyed on
        # the proxy env (see _upstream_client_shards): httpx
        # snapshots proxy routes at client construction, and the
        # egress chokepoint mutates HTTPS_PROXY in-process after the
        # dispatcher may already exist — a construction-time client
        # would bypass it.
        self._upstream_shards: ClientShards | None = None
        self._upstream_http_env: tuple | None = None
        self._upstream_http_lock = threading.Lock()

        self._tokens: dict[str, _TokenRecord] = {}
        self._tokens_lock = threading.Lock()

        # Optional loopback TCP plane for CLI children (see
        # enable_loopback_listener). Not started unless a caller asks.
        self._tcp_server = None
        self._tcp_port = 0
        self._tcp_thread = None
        self._loopback_lock = threading.Lock()

        # L1 — filesystem isolation.
        # Socket storage stays beneath the selected temporary base. Long
        # Linux paths use a pinned directory descriptor as their short address;
        # clients in this PID view can resolve the owning server's procfs path.
        # No writable system-global /tmp fallback is required.
        self._audit_path = audit_path
        self._audit_lock = threading.Lock()
        self._shutdown_lock = threading.RLock()
        self._shutdown_started = False
        self._shutdown_done = False
        self._cleanup_done: set[str] = set()
        self._socket_dirs: list[Path] = []
        self._socket_dir_finalizer = None
        self._tcp_ready = False
        try:
            sweep_dead_owner_dirs(_SOCK_DIR_SWEEP_PREFIX)
            sock_dir = Path(tempfile.mkdtemp(prefix=f"raptor-llm-{run_id[:40]}-"))
            self._socket_dirs.append(sock_dir)
            socket_parent = sock_dir
            self._socket_dir_finalizer = None
            if len(os.fsencode(sock_dir / "llm-child.sock")) > _SUN_PATH_BUDGET:
                if sys.platform == "linux":
                    import weakref
                    descriptor = os.open(sock_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                    try:
                        self._socket_dir_finalizer = weakref.finalize(self, os.close, descriptor)
                    except BaseException:
                        with contextlib.suppress(OSError):
                            os.close(descriptor)
                        raise
                    socket_parent = Path(f"/proc/{os.getpid()}/fd/{descriptor}")
                else:
                    # macOS lacks the Linux procfs address. The launcher's
                    # original selected base avoids the deep session suffix while
                    # respecting custom placement and the OS-private default.
                    base = Path(_SERVICE_TMP_BASE) if _SERVICE_TMP_BASE else sock_dir.parent
                    if not base.is_absolute():
                        sock_dir.rmdir()
                        raise OSError("dispatcher temporary base must be absolute")
                    info = base.stat()
                    if (info.st_uid not in {0, os.geteuid()}
                            or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
                        sock_dir.rmdir()
                        raise OSError("dispatcher temporary base must be owned by you or root, and private or sticky")
                    if base == sock_dir.parent:
                        sweep_dead_owner_dirs("rll-")
                    compact = Path(tempfile.mkdtemp(prefix="rll-", dir=base))
                    self._socket_dirs.append(compact)
                    sock_dir.rmdir()
                    sock_dir = socket_parent = compact
                    if len(os.fsencode(compact / "llm-child.sock")) > _SUN_PATH_BUDGET:
                        compact.rmdir()
                        raise OSError("dispatcher socket path too long; select a shorter temporary base")
            self._sock_dir = sock_dir
            # 0o700 = owner-only — the socket lives here and must not be
            # group/other-readable on a multi-user host.
            os.chmod(self._sock_dir, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions
            # Ownership marker: shutdown()/atexit remove this dir, but a
            # SIGTERM'd or SIGKILL'd owner skips both — the marker lets
            # the next dispatcher construction's dead-owner sweep (above)
            # reclaim the orphan instead of waiting on the 24 h age-based
            # reaper.
            write_owner_marker(self._sock_dir)
            self.socket_path = socket_parent / "llm.sock"
            # Child-plane UDS: same peer-UID gate, REDUCED surface (scoped
            # child tokens only — no worker tokens, no /_child/* admin, no
            # /_token/renew). This is the only dispatcher socket that may
            # be bridged into a sandbox (see the L4 docstring): the bridge
            # relay runs as the host UID, so anything it terminates on
            # passes peer-UID verification and must not carry admin
            # capability. Derivable from socket_path by name so worker-side
            # code (skill_dispatch) can find it without a second env var.
            self.child_socket_path = socket_parent / "llm-child.sock"
            self._init_server(run_id)
        except BaseException:
            # Construction transfers ownership only after all setup succeeds.
            # Preserve the original error even if secondary retirement fails.
            try:
                self.shutdown()
            except Exception:
                _logger.warning("llm-dispatcher: failed construction cleanup incomplete",
                                exc_info=True)
            raise

    def _init_server(self, run_id: str) -> None:
        # The body below was inlined in __init__ pre-cleanup-fix; lifted
        # here so the try/except wrapper can clean up the tempdir on
        # any partial-init failure.

        # Pass dispatcher self into the request handler via the server.
        # http.server's HTTPServer accepts a ``RequestHandlerClass`` so
        # we close over the dispatcher in a per-instance handler.
        dispatcher = self

        class _UnixThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            address_family = socket.AF_UNIX
            daemon_threads = True
            allow_reuse_address = True

            # Override server_bind to set socket file mode immediately
            # after bind (umask is also set via _setup_socket).
            def server_bind(self) -> None:
                old_umask = os.umask(0o077)
                try:
                    super().server_bind()
                finally:
                    os.umask(old_umask)
                # Belt + braces: explicit chmod after bind. Inside an
                # 0700 dir this is mostly cosmetic, but it bounds the
                # window between bind() and dir-mode enforcement.
                try:
                    os.chmod(str(self.server_address), 0o600)
                except OSError:
                    pass

            # L2 — peer-UID verification gate. The standard
            # ``verify_request`` hook runs after accept, before the
            # handler executes. Rejecting here closes the socket
            # without ever feeding bytes to the HTTP parser.
            def verify_request(self, request, client_address) -> bool:
                uid = _peer_uid(request)
                if uid is None or uid != os.getuid():
                    dispatcher._audit(AuditEvent(
                        ts=time.time(),
                        event="peer_uid.reject",
                        peer_pid=None,
                        peer_uid=uid,
                        token_id=None,
                        worker_label=None,
                        status="reject",
                        reason="peer uid mismatch" if uid is not None else "peer uid unavailable",
                    ))
                    return False
                return True

        handler_cls = _make_request_handler(dispatcher)
        self._server = _UnixThreadingHTTPServer(str(self.socket_path), handler_cls)  # type: ignore[arg-type]

        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name=f"raptor-llm-dispatcher-{run_id}",
            daemon=True,
        )
        self._thread.start()

        # Child-plane UDS — the reduced-surface socket sandbox bridges
        # terminate on. plane="child_uds" (any non-"uds" plane) refuses
        # worker tokens, /_child/* management, and /_token/renew; only
        # scoped child tokens dispatch. Same peer-UID gate as the
        # worker socket (the relay is same-UID; the gate still screens
        # other local users).
        child_handler_cls = _make_request_handler(
            dispatcher, plane="child_uds",
        )
        self._child_server = _UnixThreadingHTTPServer(
            str(self.child_socket_path), child_handler_cls,  # type: ignore[arg-type]
        )
        self._child_thread = threading.Thread(
            target=self._child_server.serve_forever,
            name=f"raptor-llm-dispatcher-child-{run_id}",
            daemon=True,
        )
        self._child_thread.start()

        # Quiet third-party loggers (httpx HTTP-request lines,
        # google.genai AFC banner, etc.) so operator output during
        # /agentic / /understand / /validate isn't drowned in
        # transport-layer chatter. WARNING and above still
        # surface so real failures aren't hidden.
        from core.llm.log_quiet import quiet_noisy_loggers
        quiet_noisy_loggers()

        self._audit(AuditEvent(
            ts=time.time(),
            event="server.start",
            peer_pid=None, peer_uid=None,
            token_id=None, worker_label=None,
            status="ok",
            extra={"socket": str(self.socket_path), "providers": sorted(self._rules)},
        ))

    # ---- public API ----

    def allocate_worker(self, label: str) -> tuple[str, int]:
        """Issue a token for one worker. Returns ``(socket_path, token_fd)``.

        The returned ``token_fd`` is a read-end of an OS pipe with the
        token already written and the write-end closed; the caller
        passes it via ``subprocess.Popen(pass_fds=[token_fd])`` and
        sets ``RAPTOR_LLM_TOKEN_FD=<n>`` in the worker's env. The
        worker reads the token from the FD at startup and closes it.
        """
        token = secrets.token_urlsafe(32)
        now = time.time()
        rec = _TokenRecord(
            value=token,
            worker_label=label,
            issued_at=now,
            expires_at=now + self._token_ttl_s,
            request_budget=self._token_budget,
        )
        with self._tokens_lock:
            self._tokens[token] = rec

        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, token.encode("ascii"))
        except OSError:
            # OS-level write failure (BrokenPipeError, ENOSPC,
            # EBADF after a fork-race). Close BOTH FDs to avoid
            # leaking the pipe — pre-fix only the success path
            # closed write_fd and the read_fd was returned to the
            # caller, so a failed write leaked both ends.
            try:
                os.close(write_fd)
            except OSError:
                pass
            try:
                os.close(read_fd)
            except OSError:
                pass
            raise
        os.close(write_fd)
        # Mark inheritable so subprocess.Popen(pass_fds=...) can
        # forward it to the child. By default Python sets CLOEXEC.
        os.set_inheritable(read_fd, True)

        self._audit(AuditEvent(
            ts=now, event="token.issue",
            peer_pid=None, peer_uid=None,
            token_id=_short(token), worker_label=label,
            status="ok",
        ))
        return str(self.socket_path), read_fd

    def allocate_child(
        self,
        label: str,
        *,
        budget_usd: float,
        models: list | tuple | None = None,
        ttl_s: int | None = None,
        request_budget: int | None = None,
    ) -> tuple[str, dict]:
        """Issue a SCOPED token for one CC CLI child.

        Same store and issuance plumbing as :meth:`allocate_worker`,
        with the scoping extension: a USD spend cap (booked from the
        upstream-reported usage of every forwarded call), an optional
        model allowlist (normalized — bare / Mantle / prefixed
        spellings all match), and a short TTL sized by the caller to
        its run length. The token value is returned to the CALLER
        (parent / worker process) which passes it to the child as its
        HTTP bearer credential; unlike worker tokens there is no FD
        hop — the child is a foreign CLI, not RAPTOR code.

        Returns ``(token, info)`` where ``info`` carries ``token_id``
        (public correlation id, safe to log), ``expires_at`` and the
        effective limits.
        """
        # Finiteness is part of the type check: JSON round-trips NaN /
        # Infinity (Python's parser accepts them), every budget
        # comparison against NaN is False, and an infinite budget is
        # uncapped — either way the token would PRESENT as capped
        # while enforcing nothing.
        if (
            not isinstance(budget_usd, (int, float))
            or isinstance(budget_usd, bool)
            or not math.isfinite(budget_usd)
            or budget_usd <= 0
        ):
            msg = f"budget_usd must be a finite number > 0, got {budget_usd!r}"
            raise ValueError(msg)
        # ``is None`` (not falsy) checks on ttl_s / request_budget: an
        # explicit 0 is a caller error and must be rejected, never
        # silently replaced with a default GRANTING more capability
        # than the 0 requested.
        ttl = int(ttl_s) if ttl_s is not None else _CHILD_DEFAULT_TTL_S
        if ttl <= 0:
            msg = f"ttl_s must be > 0, got {ttl_s!r}"
            raise ValueError(msg)
        req_budget = (
            int(request_budget) if request_budget is not None
            else _CHILD_DEFAULT_REQUEST_BUDGET
        )
        if req_budget <= 0:
            msg = f"request_budget must be > 0, got {request_budget!r}"
            raise ValueError(msg)
        # Model allowlist: ``None`` (key absent) means unrestricted by
        # contract; anything ELSE must produce a real allowlist. An
        # empty list or invalid entries used to silently collapse to
        # None — a caller passing a garbage pin list believed the
        # token was model-pinned and got an any-model token.
        allowlist: frozenset | None = None
        if models is not None:
            invalid = [m for m in models if not (isinstance(m, str) and m)]
            if invalid:
                msg = (
                    f"models contains invalid entries {invalid!r} "
                    f"(each must be a non-empty string)"
                )
                raise ValueError(msg)
            if not models:
                msg = (
                    "models=[] would allow any model; pass None for "
                    "unrestricted or name the permitted models"
                )
                raise ValueError(msg)
            forms: set = set()
            for m in models:
                forms |= _model_id_forms(m)
            allowlist = frozenset(forms)
        token = secrets.token_urlsafe(32)
        token_id = secrets.token_hex(8)
        now = time.time()
        rec = _TokenRecord(
            value=token,
            worker_label=label,
            issued_at=now,
            expires_at=now + ttl,
            request_budget=req_budget,
            kind="child",
            token_id=token_id,
            budget_usd=float(budget_usd),
            model_allowlist=allowlist,
        )
        with self._tokens_lock:
            self._tokens[token] = rec
        self._audit(AuditEvent(
            ts=now, event="child_token.issue",
            peer_pid=None, peer_uid=None,
            token_id=token_id, worker_label=label,
            status="ok",
            extra={
                "budget_usd": float(budget_usd),
                "ttl_s": ttl,
                "models": sorted(allowlist) if allowlist else None,
            },
        ))
        return token, {
            "token_id": token_id,
            "expires_at": rec.expires_at,
            "budget_usd": rec.budget_usd,
            "request_budget": rec.request_budget,
        }

    def renew_worker_token(self, rec: _TokenRecord) -> float:
        """Re-arm *rec*'s expiry window from now; return the new
        ``expires_at``.

        The L4 refresh contract: only reachable for a token that just
        PASSED validation (live, unexpired, unrevoked, within budget)
        on the peer-UID-verified UDS plane. The TTL keeps its teeth —
        it now bounds time-since-last-renewal, so a stranded or leaked
        token still dies within one TTL of its holder going silent,
        while a live worker on a run longer than the TTL renews its
        way through instead of 401-ing mid-run (the observed failure:
        an 8 h TTL decapitating hour 9+ of a >12 h audit segment).
        Renewal counts against the request budget like any other
        request — the budget bounds total token use and is not
        extended here.
        """
        now = time.time()
        with self._tokens_lock:
            rec.expires_at = now + self._token_ttl_s
            expires_at = rec.expires_at
        self._audit(AuditEvent(
            ts=now, event="token.renew",
            peer_pid=None, peer_uid=None,
            token_id=(rec.token_id or _short(rec.value)),
            worker_label=rec.worker_label,
            status="ok",
            extra={
                "ttl_s": self._token_ttl_s,
                "expires_at": expires_at,
                "age_s": round(now - rec.issued_at, 1),
            },
        ))
        return expires_at

    def revoke_child(self, token_id: str) -> bool:
        """Flip a child token to terminal ``revoked`` state.

        Keyed by the public ``token_id`` so callers never need to
        retain (or log) the secret. The record is RETAINED so its
        spend stays readable post-run; validation rejects it. Returns
        False when no child token matches.
        """
        with self._tokens_lock:
            rec = self._child_by_id_locked(token_id)
            if rec is None:
                return False
            rec.status = "revoked"
        self._audit(AuditEvent(
            ts=time.time(), event="child_token.revoke",
            peer_pid=None, peer_uid=None,
            token_id=token_id, worker_label=rec.worker_label,
            status="ok",
        ))
        return True

    def child_spend(self, token_id: str) -> dict | None:
        """Spend/limits snapshot for one child token (by public id)."""
        with self._tokens_lock:
            rec = self._child_by_id_locked(token_id)
            if rec is None:
                return None
            return {
                "token_id": rec.token_id,
                "label": rec.worker_label,
                "status": rec.status,
                "spent_usd": rec.spent_usd,
                "budget_usd": rec.budget_usd,
                "requests_made": rec.requests_made,
                "unpriced_requests": rec.unpriced_requests,
                "last_model": rec.last_model,
                "expires_at": rec.expires_at,
            }

    def _child_by_id_locked(self, token_id: str) -> _TokenRecord | None:
        """Find a child record by public id. Caller holds _tokens_lock."""
        if not token_id:
            return None
        for rec in self._tokens.values():
            if rec.kind == "child" and rec.token_id == token_id:
                return rec
        return None

    def _authorize_child_request(
        self, rec: _TokenRecord, provider_name: str, method: str,
        body: bytes, upstream_path: str = "",
    ) -> tuple[tuple[int, str] | None, float]:
        """Scoped-token enforcement before the forward leg.

        Returns ``(deny, reserved_usd)``: ``deny`` is
        ``(http_status, reason)`` to reject (nothing reserved), or
        None to allow. Order: provider scope → method shape → upstream
        path allowlist → model allowlist → budget. The budget check
        runs BEFORE the forward so an exhausted token never reaches
        the provider.

        The path allowlist (``_CHILD_ALLOWED_PATHS``) pins scoped
        child tokens to the two endpoints a CC skill-pass child
        legitimately needs — ``/v1/messages`` and
        ``/v1/messages/count_tokens`` (the Bedrock rule receives the
        same anthropic-shaped path and rewrites it in
        ``prepare_request``; its ``inference-profiles`` GET probe is
        answered canned before authorization). Everything else on the
        upstream surface is refused 403: batch creation
        (``/v1/messages/batches``) is DEFERRED-COST — the streamed
        response carries no usage frame, so ``_book_child_usage``
        booked $0 while the operator's key incurred real provider
        spend — and the files / admin APIs allow cross-run data
        persistence and org-level probing with the operator's real
        key. A prompt-injected child is the exact principal this
        plane exists to contain.

        Cost-free endpoints (see :func:`_is_cost_free_endpoint`) skip
        the per-request budget reservation — they book $0 by
        construction, so there is no worst-case cost to reserve and
        the ceiling fallback must not 402 them. Scope, shape, and
        model-allowlist enforcement apply unchanged, and a
        hard-exhausted token is still refused. The exemption composes
        BEHIND the path allowlist: only admitted paths can reach it,
        so a cost-free-looking path outside the allowlist
        (``/v1/foo/count_tokens``) is 403'd here and never skips
        reservation; fragment-bearing targets never reach either
        check (400 pre-routing, and the classifier refuses ``#``
        independently).

        On allow, ``reserved_usd`` — the request's derived worst-case
        cost for priced models, the flat env-knob estimate for
        unpriced ones — has been RESERVED against the token's budget
        under the lock (check-and-book is atomic — N concurrent
        requests no longer all observe the pre-spend balance, and a
        priced request whose ceiling exceeds the unreserved remainder
        is refused outright). The caller MUST pass exactly that
        captured amount to :meth:`_release_child_reservation` once
        the request settles, on every path.
        """
        if provider_name not in _CHILD_ALLOWED_PROVIDERS:
            return (403, (
                f"scoped token: provider '{provider_name}' not permitted"
            )), 0.0
        if method != "POST":
            return (
                405, "scoped token: only POST requests are permitted",
            ), 0.0
        path_only = (upstream_path or "").partition("?")[0].rstrip("/")
        if path_only not in _CHILD_ALLOWED_PATHS:
            return (403, (
                f"scoped token: upstream path '{path_only or '/'}' not "
                f"permitted (child tokens may reach only "
                f"{sorted(_CHILD_ALLOWED_PATHS)})"
            )), 0.0
        model = ""
        max_tokens: int | None = None
        try:
            payload = json.loads(body) if body else {}
            if isinstance(payload, dict):
                model = str(payload.get("model") or "")
                mt = payload.get("max_tokens")
                if isinstance(mt, int) and not isinstance(mt, bool):
                    max_tokens = mt
        except (json.JSONDecodeError, UnicodeDecodeError):
            model = ""
        if not model:
            return (
                400, "scoped token: request body carries no model",
            ), 0.0
        if rec.model_allowlist is not None and not (
            _model_id_forms(model) & rec.model_allowlist
        ):
            return (403, (
                f"scoped token: model '{model}' not in allowlist"
            )), 0.0
        reserve = 0.0
        with self._tokens_lock:
            rec.last_model = model
            if rec.budget_usd is not None:
                if rec.spent_usd >= rec.budget_usd:
                    rec.status = "exhausted"
                    return (402, (
                        f"scoped token budget exhausted: spent "
                        f"${rec.spent_usd:.4f} of ${rec.budget_usd:.4f}"
                    )), 0.0
                if _is_cost_free_endpoint(upstream_path):
                    # Free endpoint: nothing to reserve, no ceiling to
                    # derive. (count_tokens carries no max_tokens, so
                    # the priced-model ceiling below would price a
                    # full-window response and 402 small budgets.)
                    return None, 0.0
                ceiling = _request_cost_ceiling_usd(
                    model, max_tokens, len(body),
                )
                if ceiling is None:
                    # Unpriced model: booking is $0 by contract, so
                    # the ledger cannot be overrun through this call
                    # (residual bound documented at the knob above).
                    # Reserve the flat estimate purely as a
                    # concurrency damper; the ``reserved_usd > 0``
                    # guard keeps one request admissible when nothing
                    # is in flight, so a budget below the flat
                    # reserve serialises rather than deadlocks.
                    reserve = _child_request_reserve_usd()
                    if (
                        rec.reserved_usd > 0
                        and rec.spent_usd + rec.reserved_usd + reserve
                            > rec.budget_usd
                    ):
                        return (429, (
                            "scoped token budget fully reserved by "
                            "in-flight requests"
                        )), 0.0
                else:
                    # Priced model: the reservation is the request's
                    # worst-case bookable cost, so admission is a
                    # cap — the in-flight set's ceilings always fit
                    # within budget − spent, and total booked spend
                    # cannot exceed the budget while each response's
                    # actual cost stays within its ceiling.
                    reserve = ceiling
                    if (
                        rec.spent_usd + rec.reserved_usd + reserve
                            > rec.budget_usd
                    ):
                        if rec.reserved_usd > 0:
                            return (429, (
                                "scoped token budget fully reserved "
                                "by in-flight requests"
                            )), 0.0
                        return (402, (
                            f"scoped token: request cost ceiling "
                            f"${reserve:.4f} exceeds remaining budget "
                            f"${rec.budget_usd - rec.spent_usd:.4f}"
                        )), 0.0
                rec.reserved_usd += reserve
        return None, reserve

    def _release_child_reservation(
        self, rec: _TokenRecord, reserved_usd: float,
    ) -> None:
        """Release exactly the amount :meth:`_authorize_child_request`
        reserved for THIS request — the captured per-request value,
        never a re-read of the env knob, so a knob change mid-flight
        can neither leak reservation permanently (knob lowered) nor
        over-release and reopen the concurrency window (knob raised).
        Runs exactly once per admitted request (the handler's
        ``finally``); actual cost has by then been settled onto
        ``spent_usd`` by :meth:`_book_child_usage` where a response
        was seen."""
        with self._tokens_lock:
            rec.reserved_usd = max(0.0, rec.reserved_usd - reserved_usd)

    def _book_child_usage(
        self, rec: _TokenRecord, scanner: _UsageScanner,
        *, aborted: bool,
    ) -> None:
        """Book upstream-reported usage onto the token's spend ledger.

        Runs on success AND on abort — a partially-streamed response
        already cost real money; the ``message_start`` frame's input
        tokens are the floor of what the upstream reported. Nothing
        vanishes: the parent-side reconciliation reads this ledger as
        the failed-attempt floor (max-of-ledgers, matching the
        provider-ledger contract for failed CC calls).
        """
        usage = scanner.extract()
        # The jailed scan never raises into the relay: a worker that
        # died or deviated on these bytes yields the zeros verdict
        # with scan_failed=true, which books $0 — loudly, below.
        scan_failed = bool(usage.get("scan_failed"))
        cost, priced = _usage_cost_usd(usage)
        saw_usage = any(
            usage[k] for k in (
                "input_tokens", "output_tokens",
                "cache_read_tokens", "cache_creation_tokens",
            )
        )
        # Truncated body AND nothing recovered (not even the tail
        # ``usage`` fallback): the $0 booking is a scan failure, not
        # a free call — it must be loud, or an oversize response is a
        # silent spend-cap bypass.
        unscanned = scanner.truncated and not saw_usage
        with self._tokens_lock:
            if cost:
                rec.spent_usd += cost
            if saw_usage and not priced:
                rec.unpriced_requests += 1
            if usage.get("model"):
                rec.last_model = usage["model"]
        if saw_usage and not priced:
            _logger.warning(
                "llm-dispatcher: model %r absent from the pricing table "
                "— scoped-token spend for this call booked as $0 (USD "
                "budget not enforced for it)", usage.get("model"),
            )
        if unscanned:
            _logger.warning(
                "llm-dispatcher: response for scoped token %s exceeded "
                "the usage-scan window and no usage block could be "
                "recovered from the retained tail — this call books $0 "
                "against the USD budget (unscanned_response)",
                rec.token_id,
            )
        if scan_failed:
            _logger.warning(
                "llm-dispatcher: usage scan for scoped token %s failed "
                "(the confined scan worker died or deviated on this "
                "response) — this call books $0 against the USD budget "
                "(scan_failed)",
                rec.token_id,
            )
        self._audit(AuditEvent(
            ts=time.time(), event="child_token.spend",
            peer_pid=None, peer_uid=None,
            token_id=rec.token_id, worker_label=rec.worker_label,
            status="ok" if not aborted else "aborted",
            extra={
                "cost_usd": cost,
                "spent_usd": rec.spent_usd,
                "model": usage.get("model"),
                "input_tokens": usage["input_tokens"],
                "output_tokens": usage["output_tokens"],
                "priced": priced,
                "unscanned_response": unscanned,
                "scan_failed": scan_failed,
                "usage_scan_tier": usage.get("usage_scan_tier"),
            },
        ))

    def enable_loopback_listener(self) -> int:
        """Start (idempotently) the loopback TCP plane and return its port.

        The TCP plane exists for CLI children that cannot speak
        HTTP-over-UDS (``claude`` reads ``ANTHROPIC_BASE_URL`` — an
        http URL). It serves the SAME handler and token store with a
        reduced surface: only scoped child tokens authenticate
        (worker tokens are refused — the full-power capability never
        rides the plane that lacks peer-UID verification), and the
        ``/_child/*`` management endpoints are refused wholesale.
        Bound to 127.0.0.1 with an ephemeral port; non-loopback peers
        are dropped pre-parse.
        """
        with self._shutdown_lock, self._loopback_lock:
            if self._shutdown_started:
                raise RuntimeError("dispatcher is shutting down")
            if self._tcp_server is not None:
                if not self._tcp_ready:
                    raise RuntimeError("loopback listener cleanup is incomplete")
                return self._tcp_port
            dispatcher = self

            class _LoopbackHTTPServer(
                socketserver.ThreadingMixIn, http.server.HTTPServer,
            ):
                daemon_threads = True
                allow_reuse_address = True

                def server_activate(self) -> None:
                    # Concurrency cap for the TCP plane: unlike the
                    # UDS planes there is no peer-UID gate — any local
                    # UID connects — and ThreadingMixIn spawns one
                    # uncapped daemon thread per accepted connection,
                    # so tokenless idle connections could pin handler
                    # threads without ever authenticating. Sized at
                    # activation so the env knob applies per listener.
                    self._conn_slots = threading.BoundedSemaphore(
                        _tcp_max_connections())
                    super().server_activate()

                def verify_request(self, request, client_address) -> bool:
                    # Loopback-only peers. The bind address already
                    # guarantees this; the check defends against a
                    # surprising rebind and mirrors the UDS peer gate.
                    if client_address[0] != "127.0.0.1":
                        dispatcher._audit(AuditEvent(
                            ts=time.time(), event="peer.reject",
                            peer_pid=None, peer_uid=None,
                            token_id=None, worker_label=None,
                            status="reject",
                            reason=f"non-loopback peer {client_address[0]}",
                        ))
                        return False
                    return True

                def process_request(self, request, client_address) -> None:
                    # Over-cap connections are refused pre-thread —
                    # fail closed with an audit row rather than
                    # queueing an unbounded thread per socket.
                    if not self._conn_slots.acquire(blocking=False):
                        dispatcher._audit(AuditEvent(
                            ts=time.time(), event="peer.reject",
                            peer_pid=None, peer_uid=None,
                            token_id=None, worker_label=None,
                            status="reject",
                            reason=(
                                "tcp connection cap reached "
                                f"({_tcp_max_connections()})"
                            ),
                        ))
                        self.shutdown_request(request)
                        return
                    try:
                        super().process_request(request, client_address)
                    except BaseException:
                        self._conn_slots.release()
                        raise

                def process_request_thread(
                    self, request, client_address,
                ) -> None:
                    # The slot is held for the handler thread's whole
                    # life; ThreadingMixIn's finish/shutdown pairing
                    # runs inside this frame, so the finally is the
                    # one release point on the success path.
                    try:
                        super().process_request_thread(
                            request, client_address)
                    finally:
                        self._conn_slots.release()

            try:
                handler_cls = _make_request_handler(dispatcher, plane="tcp")
                self._tcp_server = _LoopbackHTTPServer(  # type: ignore[assignment]
                    ("127.0.0.1", 0), handler_cls,
                )
                self._tcp_port = self._tcp_server.server_address[1]  # type: ignore[attr-defined]
                self._tcp_thread = threading.Thread(  # type: ignore[assignment]
                    target=self._tcp_server.serve_forever,  # type: ignore[attr-defined]
                    name=f"raptor-llm-dispatcher-tcp-{self.run_id}",
                    daemon=True,
                )
                self._tcp_thread.start()  # type: ignore[attr-defined]
                self._audit(AuditEvent(
                    ts=time.time(), event="server.loopback_start",
                    peer_pid=None, peer_uid=None,
                    token_id=None, worker_label=None,
                    status="ok", extra={"port": self._tcp_port},
                ))
                self._tcp_ready = True
                return self._tcp_port
            except BaseException:
                errors: list[str] = []
                self._retire_listener("tcp", self._tcp_server, self._tcp_thread, errors)
                if "tcp" in self._cleanup_done:
                    self._tcp_server = self._tcp_thread = None
                    self._tcp_port = 0
                    self._tcp_ready = False
                    self._cleanup_done.discard("tcp")
                raise

    def _upstream_client_shards(self) -> ClientShards:
        """The pooled forwarding-leg clients, rebuilt on proxy-env
        change.

        A shard pool rather than one client: under HTTP/2 a single
        client funnels every concurrent relay onto one multiplexed
        connection, so one connection loss aborts all in-flight
        streams at once. Relays acquire the least-loaded shard for
        their full lifetime (see ``ClientShards``). With HTTP/2 off
        the pool degenerates to one shard — exactly the previous
        single-client behaviour.

        httpx resolves proxy routes when a client is CONSTRUCTED,
        not per request. The egress chokepoint
        (``core.llm.egress.enable_llm_egress``) points HTTPS_PROXY at
        the in-process proxy after startup, so the pool is keyed on
        a snapshot of the proxy env: same env → full connection
        reuse; env changed → rebuild once and reuse from there. The
        superseded pool RETIRES rather than closing: its idle shard
        clients close immediately, but a relay already holding a
        shard keeps its client (and its in-flight stream) until the
        relay's own release — a rebuild racing an in-flight relay
        (the egress chokepoint arming after a worker dispatched)
        no longer aborts that relay's stream mid-flight.
        """
        env = tuple(os.environ.get(v) for v in _PROXY_ENV_VARS)
        with self._upstream_http_lock:
            if self._shutdown_started:
                raise RuntimeError("dispatcher is shutting down")
            if self._upstream_shards is None or self._upstream_http_env != env:
                from core.llm.http_pool import (
                    ClientShards,
                    forwarding_client,
                    http2_enabled,
                    pool_limits,
                    response_event_hooks,
                    shard_failure_threshold,
                    shard_max_age_s,
                    upstream_shard_count,
                )

                def _build() -> httpx.Client:
                    # forwarding_client = plain client + TCP keepalive
                    # on both the direct and proxied routes, so an
                    # idle pooled connection whose far side silently
                    # died is reaped by the kernel between relays.
                    return forwarding_client(
                        timeout=_upstream_timeout(), limits=pool_limits(),
                        http2=http2_enabled(),
                        event_hooks=response_event_hooks(),
                    )

                old = self._upstream_shards
                self._upstream_shards = ClientShards(
                    _build, upstream_shard_count(),
                    # Shard lifecycle: consecutive transport failures
                    # drain-and-rebuild the sick shard (both HTTP
                    # modes); age-based rotation replaces long-lived
                    # HTTP/2 connections before a middlebox-imposed
                    # tunnel lifetime does (None = off under
                    # HTTP/1.1).
                    failure_threshold=shard_failure_threshold(),
                    max_age_s=shard_max_age_s(),
                )
                self._upstream_http_env = env
                if old is not None:
                    try:
                        old.retire()
                    except Exception:
                        _logger.debug(
                            "llm-dispatcher: superseded upstream client "
                            "retire failed", exc_info=True,
                        )
            return self._upstream_shards

    def _fresh_upstream_client(self) -> httpx.Client:
        """One-shot forwarding-leg client for the stale-reuse retry —
        a guaranteed fresh connection, never the shared pool, whose
        remaining idle connections may be condemned by the same
        far-side idle timeout that killed the first attempt (see
        :func:`_upstream_stream_with_stale_retry`). Same proxy-env
        behaviour and protocol observability as the pooled client;
        the retry helper closes it once the relayed response is
        drained."""
        from core.llm.http_pool import (
            forwarding_client,
            http2_enabled,
            response_event_hooks,
        )
        return forwarding_client(
            timeout=_upstream_timeout(),
            http2=http2_enabled(),
            event_hooks=response_event_hooks(),
        )

    def _retire_listener(self, label, listener, thread, errors) -> None:
        """Close every acquired listener, including one whose thread never started."""
        if listener is None or label in self._cleanup_done:
            return
        closed = True
        try:
            # BaseServer.shutdown waits forever if serve_forever never ran.
            if thread is not None and thread.is_alive():
                listener.shutdown()
        except Exception:
            _logger.warning("llm-dispatcher: %s shutdown failed", label, exc_info=True)
            errors.append(label + "_shutdown")
        try:
            listener.server_close()
        except Exception:
            closed = False
            _logger.warning("llm-dispatcher: %s close failed", label, exc_info=True)
            errors.append(label + "_close")
        try:
            if thread is not None and thread.ident is not None and thread is not threading.current_thread():
                # Allow several normal serve_forever poll intervals without
                # making teardown an unbounded wait on a stuck listener.
                thread.join(timeout=2.0)
        except Exception:
            _logger.warning("llm-dispatcher: %s join failed", label, exc_info=True)
            errors.append(label + "_join")
        alive = thread is not None and thread.is_alive()
        if alive:
            errors.append(label + "_thread_alive")
        if closed and not alive:
            self._cleanup_done.add(label)

    def shutdown(self) -> None:
        """Retire owned resources; completed shutdown is a no-op, failures retry.

        A partial constructor can own bound listeners without serving threads.
        Close them independently, retain unfinished cleanup obligations, and
        remove private socket storage only after all listeners have stopped.
        """
        with self._shutdown_lock:
            if self._shutdown_done:
                return
            self._shutdown_started = True
            errors: list[str] = []
            listeners = (
                ("tcp", getattr(self, "_tcp_server", None), getattr(self, "_tcp_thread", None)),
                ("worker", getattr(self, "_server", None), getattr(self, "_thread", None)),
                ("child", getattr(self, "_child_server", None), getattr(self, "_child_thread", None)),
            )
            for label, listener, thread in listeners:
                self._retire_listener(label, listener, thread, errors)
            if "upstream" not in self._cleanup_done:
                try:
                    with self._upstream_http_lock:
                        if self._upstream_shards is not None:
                            self._upstream_shards.close()
                    self._cleanup_done.add("upstream")
                except Exception:
                    _logger.warning("llm-dispatcher: upstream client close failed", exc_info=True)
                    errors.append("upstream_http_close")
            if all(listener is None or label in self._cleanup_done
                   for label, listener, thread in listeners):
                pending = []
                for directory in self._socket_dirs:
                    if not rmtree_hardened(directory):
                        pending.append(directory)
                        _logger.warning("llm-dispatcher: socket directory cleanup incomplete: %r", directory)
                        errors.append("sock_dir_cleanup")
                self._socket_dirs[:] = pending
                if not pending and "directory_pin" not in self._cleanup_done:
                    try:
                        if self._socket_dir_finalizer is not None:
                            self._socket_dir_finalizer()
                        self._cleanup_done.add("directory_pin")
                    except Exception:
                        _logger.warning("llm-dispatcher: directory pin close failed", exc_info=True)
                        errors.append("directory_pin_close")
            self._shutdown_done = not errors
            self._audit(AuditEvent(
                ts=time.time(), event="server.stop",
                peer_pid=None, peer_uid=None,
                token_id=None, worker_label=None,
                status="ok" if not errors else "partial",
                reason=",".join(errors) if errors else None,
            ))

    # ---- internal ----

    def _audit(self, ev: AuditEvent) -> None:
        # Defang nonprintable / ANSI escapes on operator-visible
        # fields. ``token_id`` is dispatcher-minted hex ONLY on the
        # issue path — on token.reject it is the first bytes of
        # whatever the CLIENT put in the auth header, so it gets the
        # same scrub (a no-op for minted ids). ``event`` / ``status``
        # are internally produced strings.
        safe_worker = _scrub(ev.worker_label)
        safe_reason = _scrub(ev.reason)
        safe_token = _scrub(ev.token_id)
        # Log level chosen by event type:
        # * Events in ``_DEMOTED_AUDIT_EVENTS`` → DEBUG. These are
        #   duplicated by a higher-level layer's own operator-
        #   visible logging (LLMClient retry loop) or fire on
        #   every LLM call without operator action (request.dispatch
        #   ok). See the constant's docstring for per-event
        #   rationale.
        # * Server lifecycle, token issuance, any unknown event
        #   type → INFO. Low-frequency, operator-actionable, or
        #   both.
        # Audit log on disk continues to record EVERY event at
        # full fidelity — this only affects the stdlib logger
        # that terminal output uses.
        level = logging.DEBUG if ev.event in _DEMOTED_AUDIT_EVENTS else logging.INFO
        # Always log via stdlib logger for terminal visibility.
        # ``ev.token_id`` is a 12-character correlation prefix (see
        # ``AuditEvent.token_id`` docstring) — explicitly NOT the
        # full token. Operator visibility for the auth flow needs
        # SOME identifier; the prefix gives correlation without
        # disclosure. On reject the prefix is caller-supplied bytes,
        # hence ``safe_token`` below.
        # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
        parts = [f"llm-dispatcher {ev.event} {ev.status}"]
        if ev.peer_pid is not None:
            parts.append(f"pid={ev.peer_pid}")
        if ev.peer_uid is not None:
            parts.append(f"uid={ev.peer_uid}")
        if safe_token:
            parts.append(f"token={safe_token}")
        if safe_worker:
            parts.append(f"label={safe_worker}")
        if safe_reason:
            parts.append(f"reason={safe_reason}")
        try:
            _logger.log(level, " ".join(parts))
        except OSError:
            pass
        if self._audit_path is None:
            return
        with self._audit_lock:
            try:
                # The one hardened trail appender: O_NOFOLLOW refuses a
                # symlink planted at the predictable audit path inside
                # a writable run dir, and the single os.write keeps
                # records line-atomic for cross-process readers. Mode
                # 0o600 — the log records worker labels, peer
                # UIDs/PIDs, token-id prefixes, and request paths; the
                # socket dir is already 0o700 / sockets 0o600, this
                # closes the symmetric gap.
                append_jsonl(
                    self._audit_path,
                    {
                        "ts": ev.ts,
                        "event": ev.event,
                        "peer_pid": ev.peer_pid,
                        "peer_uid": ev.peer_uid,
                        "token_id": safe_token,
                        "worker_label": safe_worker,
                        "status": ev.status,
                        "reason": safe_reason,
                        **ev.extra,
                    },
                    mode=0o600,
                )
            except (OSError, ValueError, TypeError) as e:
                # Audit failures must NEVER break the dispatcher (an
                # out-of-disk shouldn't crash an in-flight LLM
                # session; ValueError/TypeError cover a record
                # append_jsonl refuses — non-finite float or
                # unserialisable extra — which must not crash the
                # handler either). But silent swallow hid an entire
                # production incident: the audit log path was
                # unwritable for the whole run, every event was
                # dropped, and the operator only found out when
                # /project status reported empty audit metrics.
                # Surface ONCE via stdlib logger at WARNING — the
                # ``_audit_warned`` flag stops the per-event flood.
                if not getattr(self, "_audit_warned", False):
                    _logger.warning(
                        "llm-dispatcher: audit log write failed for %s "
                        "(further failures will be silent): %s",
                        self._audit_path, e,
                    )
                    self._audit_warned = True

    def _validate_token(self, raw: str | None) -> tuple[_TokenRecord | None, str | None]:
        """L3 + L4 — return (record, None) on success, (None, reason)
        on rejection. Increments ``requests_made`` and revokes if
        budget exhausted or TTL elapsed."""
        if not raw:
            return None, "missing token"
        with self._tokens_lock:
            rec = self._tokens.get(raw)
            if rec is None:
                return None, "unknown token"
            # Terminal-state handling: worker records are EVICTED to
            # prevent unbounded growth; child records are RETAINED so
            # their spend ledger stays readable post-run (the parent
            # reconciles token spend after the child exits, which may
            # be after expiry/revocation). The dispatcher is per-run
            # and child counts are small, so retention is bounded.
            evict = rec.kind != "child"
            if rec.status in ("revoked", "exhausted", "expired"):
                if evict:
                    self._tokens.pop(raw, None)
                return None, f"token {rec.status}"
            now = time.time()
            if now >= rec.expires_at:
                rec.status = "expired"
                if evict:
                    self._tokens.pop(raw, None)
                # Token age distinguishes "worker outlived its TTL"
                # from a clock/config anomaly without cross-referencing
                # the token.issue event.
                return None, (
                    f"token expired (age {now - rec.issued_at:.1f}s, "
                    f"ttl {int(rec.expires_at - rec.issued_at)}s)"
                )
            if rec.requests_made >= rec.request_budget:
                rec.status = "exhausted"
                if evict:
                    self._tokens.pop(raw, None)
                return None, "token budget exhausted"
            rec.status = "active"
            rec.requests_made += 1
            return rec, None

    def _provider(self, name: str) -> ProviderRule | None:
        return self._rules.get(name)


def _short(token: str) -> str:
    """Return a short prefix of a token for audit correlation. Never
    log the full token — it's a credential. On the reject path the
    input is caller-supplied header bytes, not a minted token; the
    prefix is display-scrubbed at the ``_audit`` chokepoint."""
    return token[:12]


# ---------------------------------------------------------------------------
# HTTP request handler
# ---------------------------------------------------------------------------


# Injected headers that HONOUR a caller-supplied value (setdefault
# semantics at the forward site). Only protocol-negotiation headers
# belong here — never credentials, which must always replace the
# worker's placeholders.
_CALLER_WINS_INJECT_HEADERS = frozenset({"anthropic-version"})

from core.llm.model_brokers import MODEL_BROKERS  # noqa: E402

_DIRECT_PATH_PREFIXES = {
    "/anthropic/":    "anthropic",
    "/gemini/":       "gemini",
    "/openai/":       "openai",
    "/mistral/":      "mistral",
    "/cohere/":       "cohere",
}

_AGGREGATOR_PATH_PREFIXES = {
    f"/{broker.name}/": broker.name for broker in MODEL_BROKERS
}

_CLOUD_PATH_PREFIXES = {
    "/azure_openai/": "azure_openai",
    "/bedrock/":      "bedrock",
}

_PROVIDER_FROM_PATH_PREFIX = {
    **_AGGREGATOR_PATH_PREFIXES,
    **_DIRECT_PATH_PREFIXES,
    **_CLOUD_PATH_PREFIXES,
}


def _make_request_handler(
    dispatcher: LLMDispatcher, plane: str = "uds",
) -> type:
    """Build a BaseHTTPRequestHandler subclass closed over the
    dispatcher instance. Factory so the dispatcher is plumbed in
    without mutable global state.

    ``plane`` selects the transport surface: ``"uds"`` (the peer-UID-
    verified worker Unix socket — workers, token renewal, and the
    parent/worker child-token management endpoints), ``"tcp"`` (the
    loopback listener for CLI children), or ``"child_uds"`` (the
    second Unix socket sandbox bridges terminate on). Every non-"uds"
    plane carries the reduced surface: scoped child tokens only,
    management and renewal refused.
    """

    class _Handler(http.server.BaseHTTPRequestHandler):

        def setup(self) -> None:
            # Client-leg socket timeout (StreamRequestHandler applies
            # ``self.timeout`` via ``connection.settimeout``, bounding
            # BOTH directions): without it rfile/wfile are fully
            # blocking, so a client that declares Content-Length N and
            # sends N-1 bytes — or stops reading its response — pins
            # the handler thread, its upstream pool connection, and
            # any child-token reservation forever.
            #
            # The bound is STAGED by authentication state. Until the
            # token clears, the peer gets the short pre-auth deadline
            # (``_preauth_header_deadline_s``) — with the relay
            # deadline here instead, a tokenless slow-header client
            # held the handler thread for up to 3600 s per recv.
            # ``_dispatch`` stretches the accepted connection to the
            # relay's total-deadline knob (``_relay_deadline_s``, read
            # per connection so env overrides apply without a
            # dispatcher rebuild): as a PER-IO cap it is generous — no
            # legitimate client-leg stall approaches the whole-relay
            # deadline — while a smaller value could cut streams whose
            # consumer lawfully pauses between reads. A timeout raises
            # ``TimeoutError``/``socket.timeout`` (an OSError), which
            # the relay's abort path handles exactly like
            # RelayLimitExceeded: aborted usage is booked and the
            # caller's ``finally`` releases the reservation.
            self.timeout = float(_preauth_header_deadline_s())  # type: ignore[misc]
            super().setup()

        def handle_one_request(self) -> None:
            # Re-arm the pre-auth deadline for EVERY request on the
            # connection: _dispatch stretches the socket to the relay
            # deadline once a token clears, and without the reset a
            # keep-alive peer could authenticate once and then
            # slow-header the NEXT request at the relay bound.
            try:
                self.connection.settimeout(
                    float(_preauth_header_deadline_s()))
            except OSError:
                pass
            super().handle_one_request()

        # Disable BaseHTTPRequestHandler's reverse DNS log spam — peer
        # is always the local socket on UDS anyway.
        def log_message(self, format, *args) -> None:
            return

        def _send_simple(
            self, status: int, reason: str,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps({"error": reason}).encode("utf-8")
            # Status line carries the STANDARD reason phrase only —
            # ``reason`` is caller-composed and can embed peer input
            # (e.g. the request body's model id): latin-1-unencodable
            # text raised out of send_response_only and CR/LF split
            # the status line. The detail rides exclusively in the
            # JSON body, where encoding escapes it.
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                # ``extra_headers`` values are dispatcher-composed
                # constants (the attempt-state stamp), never peer input.
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _send_json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _presented_token(self) -> str | None:
            """The credential the peer presented, wherever it rides.

            Workers use the ``X-Raptor-Token`` header; CC CLI children
            authenticate with ``ANTHROPIC_AUTH_TOKEN``, which the CLI
            sends as ``Authorization: Bearer <token>`` (and the
            Anthropic SDK may echo as ``x-api-key``). One token
            concept — the store decides what the value is scoped to.
            """
            token = self.headers.get(_TOKEN_HEADER)
            if token:
                return token
            auth = self.headers.get("Authorization") or ""
            if auth.startswith("Bearer "):
                return auth[len("Bearer "):].strip() or None
            return self.headers.get("x-api-key") or None

        def _read_body(self, max_bytes: int) -> bytes | None:
            """Validated request-body read.

            Returns the body bytes, or ``None`` after having sent the
            error response: 400 for a malformed or negative
            Content-Length (negative would turn ``rfile.read`` into
            read-until-EOF), 413 for a declared length over
            *max_bytes* (rejected BEFORE any read, so a lying header
            can't allocate or block the handler thread).
            """
            try:
                content_length = int(
                    self.headers.get("Content-Length", "0"),
                )
            except (ValueError, TypeError):
                self._send_simple(400, "invalid Content-Length")
                return None
            if content_length < 0:
                self._send_simple(400, "invalid Content-Length")
                return None
            if content_length > max_bytes:
                self._send_simple(
                    413,
                    f"request body exceeds {max_bytes}-byte limit",
                )
                return None
            return self.rfile.read(content_length) if content_length else b""

        def _dispatch(self) -> None:
            if dispatcher._generation_routes is not None:
                # Dedicated ask plane: no renewal, child minting, account API,
                # model discovery or alternate operation is reachable at all.
                allowed: set[str] = set()
                for provider, model in dispatcher._generation_routes.items():
                    base = ("/anthropic/v1/messages" if provider == "anthropic" else
                            f"/gemini/v1beta/models/{model}:generateContent")
                    allowed.update((base, base + "?alt=json", base + "?$alt=json"))
                if self.command != "POST" or self.path not in allowed:
                    self._send_simple(403, "operation is outside the configured generation route")
                    return
            # ---- L3+L4 — token check (pre-body: nothing is read
            # from the wire beyond headers until the token clears) ----
            token = self._presented_token()
            rec, reason = dispatcher._validate_token(token)
            if rec is not None and plane != "uds" and rec.kind != "child":
                # Full-power worker tokens authenticate ONLY on the
                # worker UDS plane: the TCP loopback lacks peer-UID
                # verification, and the child-plane UDS is bridged
                # into sandboxes (the relay's passing peer-UID says
                # nothing about the in-sandbox originator).
                rec, reason = None, "worker tokens are not accepted here"
            if rec is None:
                dispatcher._audit(AuditEvent(
                    ts=time.time(), event="token.reject",
                    peer_pid=None, peer_uid=None,
                    token_id=_short(token) if token else None,
                    worker_label=None, status="reject", reason=reason,
                ))
                self._send_simple(401, reason or "unauthorized")
                return

            # Token cleared — stretch the per-IO bound from the
            # pre-auth header deadline to the relay deadline for the
            # body read and response relay (see ``setup``).
            try:
                self.connection.settimeout(float(_relay_deadline_s()))
            except OSError:
                pass

            # ---- worker-token renewal (/_token/renew) ----
            if self.path.split("?", 1)[0] == _TOKEN_RENEW_PATH:
                if plane != "uds" or rec.kind != "worker":
                    # Same gate shape as /_child/*: the endpoint does
                    # not exist off the peer-UID-verified socket, and
                    # a scoped child token can never stretch the short
                    # TTL its minter sized to the child's run.
                    dispatcher._audit(AuditEvent(
                        ts=time.time(), event="token.renew",
                        peer_pid=None, peer_uid=None,
                        token_id=(rec.token_id or _short(rec.value)),
                        worker_label=rec.worker_label,
                        status="reject",
                        reason=f"plane={plane} kind={rec.kind}",
                    ))
                    self._send_simple(
                        403,
                        "token renewal requires a worker token on "
                        "the dispatcher socket",
                    )
                    return
                if self.command != "POST":
                    self._send_simple(405, "token renewal is POST-only")
                    return
                expires_at = dispatcher.renew_worker_token(rec)
                self._send_json(200, {
                    "expires_at": expires_at,
                    "ttl_s": dispatcher._token_ttl_s,
                })
                return

            # ---- child-token management plane (/_child/*) ----
            if self.path.startswith(_CHILD_ADMIN_PREFIX):
                if plane != "uds" or rec.kind != "worker":
                    # Scoped child tokens can never mint, revoke, or
                    # read other tokens — and the endpoints do not
                    # exist at all off the peer-UID-verified socket.
                    dispatcher._audit(AuditEvent(
                        ts=time.time(), event="child_admin.reject",
                        peer_pid=None, peer_uid=None,
                        token_id=(rec.token_id or _short(rec.value)),
                        worker_label=rec.worker_label,
                        status="reject",
                        reason=f"plane={plane} kind={rec.kind}",
                    ))
                    self._send_simple(
                        403,
                        "child-token management requires a worker token "
                        "on the dispatcher socket",
                    )
                    return
                self._child_admin(rec)
                return

            # ---- provider routing via path prefix ----
            # RFC 7230: a request-target never contains a fragment —
            # '#' can only arrive from a hand-crafted client. It is
            # also actively dangerous here: path classification (the
            # cost-free count_tokens exemption below) sees the raw
            # string while the forwarding leg's URL parser drops the
            # fragment, so '/v1/messages#/count_tokens' would classify
            # free and forward to the PRICED endpoint. Reject the
            # malformed target outright rather than trying to
            # normalise it.
            if "#" in self.path:
                dispatcher._audit(AuditEvent(
                    ts=time.time(), event="provider.reject",
                    peer_pid=None, peer_uid=None,
                    token_id=(rec.token_id or _short(rec.value)),
                    worker_label=rec.worker_label,
                    status="reject",
                    reason="fragment in request target",
                ))
                self._send_simple(
                    400, "request target must not contain a fragment",
                )
                return
            provider_name: str | None = None
            upstream_path = self.path
            for prefix, name in _PROVIDER_FROM_PATH_PREFIX.items():
                if self.path.startswith(prefix):
                    provider_name = name
                    upstream_path = self.path[len(prefix) - 1:]   # keep leading "/"
                    break
            if provider_name is None:
                dispatcher._audit(AuditEvent(
                    ts=time.time(), event="provider.reject",
                    peer_pid=None, peer_uid=None,
                    token_id=(rec.token_id or _short(rec.value)),
                    worker_label=rec.worker_label,
                    status="reject", reason=f"unknown path: {self.path}",
                ))
                self._send_simple(404, "unknown provider path")
                return
            # Scoped-child control-plane shim: Claude Code's Bedrock
            # client probes ``GET <bedrock-base>/inference-profiles``
            # (cross-region profile discovery) before its first model
            # call. A credential-proxy child has no business reading
            # the real AWS control plane — answer the probe with an
            # empty listing so the CLI proceeds on its configured
            # model, without granting any AWS reach.
            if (
                rec.kind == "child"
                and provider_name == "bedrock"
                and self.command == "GET"
                and upstream_path.partition("?")[0].rstrip("/")
                    .endswith("/inference-profiles")
            ):
                dispatcher._audit(AuditEvent(
                    ts=time.time(), event="child_token.control_plane",
                    peer_pid=None, peer_uid=None,
                    token_id=rec.token_id,
                    worker_label=rec.worker_label,
                    status="ok", reason="inference-profiles (canned)",
                ))
                self._send_json(200, {"inferenceProfileSummaries": []})
                return

            rule = dispatcher._provider(provider_name)
            # "Configured?" defaults to "has an injectable header", but a
            # rule may override it (Bedrock needs botocore + AWS creds +
            # region, not a single header).
            configured = (
                rule is not None
                and (
                    rule.is_configured() if rule.is_configured is not None
                    else bool(rule.inject_headers())
                )
            )
            if not configured:
                dispatcher._audit(AuditEvent(
                    ts=time.time(), event="provider.unconfigured",
                    peer_pid=None, peer_uid=None,
                    token_id=(rec.token_id or _short(rec.value)),
                    worker_label=rec.worker_label,
                    status="reject", reason=provider_name,
                ))
                self._send_simple(503, f"provider not configured: {provider_name}")
                return

            # ---- request body ----
            body = self._read_body(_provider_max_body_bytes())
            if body is None:
                return

            if dispatcher._generation_routes is not None:
                def unique_fields(pairs):
                    result = {}
                    for key, value in pairs:
                        if key in result:
                            raise ValueError("duplicate field")
                        result[key] = value
                    return result

                expected_model = dispatcher._generation_routes.get(provider_name)
                try:
                    payload = json.loads(body, object_pairs_hook=unique_fields)
                    if (type(payload) is not dict or expected_model is None
                            or provider_name == "anthropic" and payload.get("model") != expected_model
                            or "model" in payload and payload["model"] != expected_model):
                        raise ValueError("model mismatch")
                except (ValueError, TypeError, UnicodeError, RecursionError):
                    self._send_simple(403, "body is outside the configured generation route")
                    return

            method = self.command

            # ---- scoped-token enforcement (kind="child") ----
            reservation_held = False
            reserved_usd = 0.0
            if rec.kind == "child":
                deny, reserved_usd = dispatcher._authorize_child_request(
                    rec, provider_name, method, body, upstream_path,
                )
                if deny is not None:
                    status, why = deny
                    dispatcher._audit(AuditEvent(
                        ts=time.time(), event="child_token.reject",
                        peer_pid=None, peer_uid=None,
                        token_id=rec.token_id,
                        worker_label=rec.worker_label,
                        status="reject", reason=why,
                        extra={"http_status": status},
                    ))
                    self._send_simple(status, why)
                    return
                # Authorization reserved this request's budget
                # ceiling; _forward_upstream's caller-side finally
                # releases that exact captured amount on EVERY path
                # out of the forward leg.
                reservation_held = True

            try:
                self._forward_upstream(
                    rec, rule, provider_name, method, upstream_path,  # type: ignore[arg-type]
                    body,
                )
            finally:
                if reservation_held:
                    dispatcher._release_child_reservation(
                        rec, reserved_usd,
                    )

        def _forward_upstream(
            self,
            rec: _TokenRecord,
            rule: ProviderRule,
            provider_name: str,
            method: str,
            upstream_path: str,
            body: bytes,
        ) -> None:
            """Sign/rewrite one authorized request, forward it to the
            provider, and stream the response back. Extracted from
            :meth:`_dispatch` so the child-token budget reservation can
            be released in a single ``finally`` around the whole leg.
            """
            if rule.prepare_request is not None:
                # Provider with a non-static auth scheme (Bedrock SigV4):
                # the rule rewrites + signs the request and we forward
                # exactly what it returns. No further header rewriting —
                # any edit would invalidate the signature.
                try:
                    prepared = rule.prepare_request(
                        method, upstream_path, self.headers, body,  # type: ignore[arg-type]
                    )
                except BedrockTransformError as exc:
                    dispatcher._audit(AuditEvent(
                        ts=time.time(), event="provider.transform_reject",
                        peer_pid=None, peer_uid=None,
                        token_id=(rec.token_id or _short(rec.value)),
                        worker_label=rec.worker_label,
                        status="reject", reason=f"{provider_name}: {exc.message}",
                    ))
                    self._send_simple(exc.status, exc.message)
                    return
                except Exception as exc:  # noqa: BLE001
                    # Any OTHER exception from request preparation is an
                    # upstream-signing failure we can't turn into a request —
                    # most importantly a botocore credential refresh
                    # (SSO/IMDS token expiry mid-run) raising inside
                    # SigV4Auth.add_auth. Without this catch the exception
                    # escapes the handler thread: the worker sees a dropped
                    # connection with no HTTP status and no audit row. Map it
                    # to a 502 + audit so the failure is visible and the
                    # worker SDK surfaces a clean error. Log only the
                    # exception TYPE (botocore messages can embed request
                    # context) — never its rendered message.
                    dispatcher._audit(AuditEvent(
                        ts=time.time(), event="provider.transform_error",
                        peer_pid=None, peer_uid=None,
                        token_id=(rec.token_id or _short(rec.value)),
                        worker_label=rec.worker_label,
                        status="error", reason=f"{provider_name}: {type(exc).__name__}",
                    ))
                    self._send_simple(502, f"request signing failed: {type(exc).__name__}")
                    return
                method = prepared.method
                url = prepared.url
                body = prepared.body
                forwarded = dict(prepared.headers)
            else:
                # ---- header rewrite (static strip + inject) ----
                forwarded = {}
                for k, v in self.headers.items():
                    if k.lower() in rule.strip_request_headers:
                        continue
                    # transfer-encoding: _read_body consumes a
                    # Content-Length body only, so relaying the
                    # client's framing header would mislabel the
                    # re-framed body — the response side already
                    # strips its twin for the same reason.
                    if k.lower() in (
                        "host", "content-length", "transfer-encoding",
                        _TOKEN_HEADER.lower(),
                    ):
                        continue
                    forwarded[k] = v
                # Credential headers always overwrite the worker's
                # placeholders, but protocol-NEGOTIATION headers use
                # setdefault semantics: Claude Code negotiates
                # ``anthropic-version`` (and betas) per request, and
                # the Bedrock ``prepare_request`` leg already honours
                # the caller's value — a blanket update() silently
                # clobbered it on the static anthropic rule only.
                present = {k.lower() for k in forwarded}
                for k, v in rule.inject_headers().items():
                    if (
                        k.lower() in _CALLER_WINS_INJECT_HEADERS
                        and k.lower() in present
                    ):
                        continue
                    forwarded[k] = v
                url = rule.upstream_base_url + upstream_path

            # Scoped tokens are spend-capped from the upstream-reported
            # usage, which the dispatcher reads from the bytes it
            # relays — force identity encoding so the response is
            # parseable in flight (Anthropic gzips by default). Safe
            # for the SigV4 path: the header is added AFTER signing and
            # unsigned headers don't participate in verification.
            scanner: _UsageScanner | None = None
            if rec.kind == "child":
                # Spend-capped tokens exist to enforce budget, and the
                # booking scan runs in a confined worker — confirm a
                # scan path exists BEFORE any upstream byte is spent.
                # Raises only on the fail-closed arm (Landlock-capable
                # kernel whose worker cannot spawn+confine): relaying
                # unbooked would silently disable the cap, so refuse
                # pre-upstream; the next request retries the spawn
                # under backoff. Degraded hosts (no Landlock / no
                # worker at all) never raise — the jail's tier ladder
                # serves them. Worker-token relays (no scanner) are
                # unaffected.
                try:
                    get_usage_scan_jail().ensure_available()
                except UsageScanJailUnavailable as exc:
                    dispatcher._audit(AuditEvent(
                        ts=time.time(), event="usage_scan.unavailable",
                        peer_pid=None, peer_uid=None,
                        token_id=rec.token_id,
                        worker_label=rec.worker_label,
                        status="reject", reason=str(exc),
                    ))
                    self._send_simple(
                        503, "usage-scan worker unavailable",
                        extra_headers={
                            # No upstream byte was seen — the worker's
                            # retry policy stays in force.
                            _UPSTREAM_STATE_HEADER: _UPSTREAM_STATE_PRE,
                        },
                    )
                    return
                scanner = _UsageScanner()
                # REPLACE the client's accept-encoding, all case
                # variants — dict-assigning only the canonical
                # spelling left e.g. undici's lowercase
                # ``accept-encoding: gzip`` alongside it, httpx sent
                # both, and the upstream honoured gzip: compressed
                # bytes the scanner cannot parse booked as $0.
                for key in [
                    k for k in forwarded if k.lower() == "accept-encoding"
                ]:
                    del forwarded[key]
                forwarded["Accept-Encoding"] = "identity"

            # ---- forward to upstream + stream response back ----
            _up_http_version = None
            response_started = False
            response_is_sse = False
            # Booking is not idempotent — the abort handler must know
            # whether the ok-path already settled this scanner.
            _usage_booked = False
            # Provenance clock for the failure-path audit rows below:
            # ``elapsed_s`` records monotonic seconds since the
            # upstream send began, and ``response_started`` records
            # whether the worker-facing response had begun (the same
            # condition that selects the mid-stream abort path over
            # the stamped 502). Together they let trail readers
            # separate "relay belatedly noticing a worker that had
            # already left" (long elapsed, response never started)
            # from a genuine mid-response loss — flat rows made those
            # indistinguishable.
            upstream_sent_at = time.monotonic()
            # Shard-health provenance: the stale-reuse death that
            # triggers the transparent retry happened on the SHARD's
            # own client, so it is one strike toward the drain
            # threshold even when the retry recovers — a shard whose
            # idle pool keeps getting condemned within the retry
            # ceiling pays a one-shot fresh connection per relay and
            # needs the drain repair, not masking. From the retry on,
            # the response rides the one-shot client, so the retry's
            # OUTCOME stays neutral both ways: a success must not
            # reset the counter (falsely acquitting the shard whose
            # own open just failed) and a failure must not strike a
            # second time for one relay (see _SHARD_HEALTH_ERRORS).
            _stale_retried = False

            def _note_stale_retry(exc: Exception) -> None:
                nonlocal _stale_retried
                _stale_retried = True
                # The strike for the shard's own stale death. The
                # _stale_retried gates below keep the one-shot's
                # outcome from adding or erasing evidence on top.
                shards.report_failure(shard_index)
                # Written before the retry's outcome is known —
                # status "attempt", never "ok" (the next dispatch/
                # error row carries the outcome). The row keeps the
                # connection churn observable (how often the egress
                # path idles out pooled connections) without an
                # operator-facing error line.
                dispatcher._audit(AuditEvent(
                    ts=time.time(), event="request.retry",
                    peer_pid=None, peer_uid=None,
                    token_id=(rec.token_id or _short(rec.value)),
                    worker_label=rec.worker_label,
                    status="attempt",
                    reason=f"{type(exc).__name__} (fresh-connection retry)",
                    # Same provenance shape as request.error. A retry
                    # is pre-response by construction (the helper only
                    # retries stream-open failures), so
                    # response_started is always False here.
                    extra={
                        "response_started": False,
                        "elapsed_s": round(
                            time.monotonic() - upstream_sent_at, 3,
                        ),
                    },
                ))

            def _note_worker_gone(cancel: str) -> None:
                # Audit trail for the abandonment itself, distinct
                # from the request.error row the aborting relay
                # thread writes next: this row records WHEN the
                # worker was noticed gone and WHAT was done about the
                # upstream call (``cancel``: upstream_shutdown /
                # flag_only / pre-upstream). ``response_started`` /
                # ``elapsed_s`` are read at call time, so the row
                # carries the relay's state at detection.
                dispatcher._audit(AuditEvent(
                    ts=time.time(), event="request.orphan_cancel",
                    peer_pid=None, peer_uid=None,
                    token_id=(rec.token_id or _short(rec.value)),
                    worker_label=rec.worker_label,
                    status="ok",
                    reason=f"worker connection closed ({cancel})",
                    extra={
                        "response_started": response_started,
                        "elapsed_s": round(
                            time.monotonic() - upstream_sent_at, 3,
                        ),
                        "cancel": cancel,
                    },
                ))

            # A worker that died while the request was being read,
            # authorized, or signed must not launch an upstream call
            # at all — the cheapest orphan is the one never opened.
            if _worker_socket_dead(self.connection):
                _note_worker_gone("pre-upstream")
                self.close_connection = True
                return
            watcher = _OrphanWatcher(
                self.connection, _orphan_poll_interval_s(),
                _note_worker_gone,
                # Stall arm: positively-identified streaming relays
                # only (same classifier as the timeout selection —
                # fail-safe: ambiguity keeps the arm off). Non-
                # streaming relays must never arm it: their single
                # body read legitimately spans the whole generation.
                stream_stall_s=(
                    _stream_stall_s()
                    if _request_wants_stream(body, upstream_path)
                    else None
                ),
            )

            # Least-loaded shard, held for the relay's full lifetime
            # (open through drain) and released in the same finally
            # that retires the watcher. Under HTTP/2 this spreads
            # concurrent relays across independent connections so one
            # connection loss cannot abort every in-flight stream.
            try:
                shards = dispatcher._upstream_client_shards()
                shard_client, shard_index = shards.acquire()
            except BaseException:
                # The watcher thread is already polling, but the
                # relay's finally below is not armed yet — without
                # this stop a failed acquire (pool closed in a
                # shutdown race) leaks the watcher, which then reads
                # the handler's own connection close as a worker
                # abandonment and audits a spurious orphan cancel
                # for a relay that never opened an upstream. stop()
                # makes that row impossible rather than unlikely:
                # stop and the cancel action exclude each other
                # under the watcher's lock.
                watcher.stop()
                watcher.join()
                raise
            try:
                with _upstream_stream_with_stale_retry(
                    shard_client,
                    dispatcher._fresh_upstream_client,
                    method, url, content=body, headers=forwarded,
                    timeout=_upstream_timeout_for(body, upstream_path),
                    on_retry=_note_stale_retry,
                ) as up:
                    watcher.attach_response(up)
                    if watcher.worker_gone.is_set():
                        # The worker left during the head dwell. The
                        # watcher could not interrupt the blocked
                        # open (no response object existed yet — see
                        # _OrphanWatcher), but nothing has gone on
                        # the worker wire, so abandon before relaying
                        # a byte. OSError subclass → the ordinary
                        # abort path below books any scanned usage
                        # and writes the request.error row.
                        raise WorkerDisconnected(
                            "worker connection closed during "
                            "upstream head dwell"
                        )
                    try:
                        from core.llm.http_pool import (
                            _normalize_http_version,
                        )

                        _up_http_version = _normalize_http_version(
                            up.http_version,
                        )
                    except Exception:
                        _up_http_version = None
                    response_is_sse = "text/event-stream" in (
                        up.headers.get("content-type") or ""
                    )
                    if scanner is not None:
                        # SSE-vs-JSON classification for the usage
                        # scan comes from the same header the relay
                        # itself trusts — body content (which embeds
                        # model-authored text) must never pick the
                        # parser.
                        scanner.set_content_type(
                            up.headers.get("content-type"),
                        )
                    response_started = True
                    self.send_response(up.status_code)
                    # Attempt-state stamp: this head came FROM THE
                    # UPSTREAM — from here on, the generation is
                    # processed (and billed) upstream, and the
                    # worker's retry gate must treat any subsequent
                    # transport death as consumed spend. 2xx heads
                    # only: an error head (429/5xx) is never a billed
                    # generation, and rate-limit storms — exactly when
                    # retry matters most — are when its body read is
                    # likeliest to die on the wire; stamping it would
                    # turn that wire death into a false terminal veto
                    # with a false "billed" claim. Unstamped = "no
                    # signal", so the worker's status-code retry
                    # policy stays in force for relayed errors.
                    if 200 <= up.status_code < 300:
                        self.send_header(
                            _UPSTREAM_STATE_HEADER,
                            _UPSTREAM_STATE_STARTED,
                        )
                    for k, v in up.headers.items():
                        # Strip hop-by-hop headers only. ``content-
                        # encoding`` is response-scoped and MUST be
                        # preserved: ``iter_raw()`` below forwards
                        # the upstream's still-compressed bytes (it
                        # does not auto-decompress), so the worker
                        # needs the header to know to decompress.
                        # Stripping it ships gzipped bytes labelled
                        # as plain JSON — Anthropic always gzips,
                        # so worker SDK calls choke on the bytes.
                        # The attempt-state header is stripped too:
                        # only the dispatcher's own stamp above may
                        # speak for the relay.
                        if k.lower() in (
                            "transfer-encoding",
                            "connection",
                            _UPSTREAM_STATE_HEADER.lower(),
                        ):
                            continue
                        self.send_header(k, v)
                    self.end_headers()
                    relayed_bytes = 0
                    max_relay_bytes = _relay_max_bytes()
                    relay_deadline = (
                        time.monotonic() + _relay_deadline_s()
                    )
                    _prev_chunk: bytes | None = None
                    for chunk in up.iter_raw():
                        # Upstream liveness stamp — the first chunk
                        # arms the watcher's stall deadline, every
                        # chunk refreshes it.
                        watcher.note_upstream_chunk()
                        if watcher.worker_gone.is_set():
                            # Detection seam for the cases the
                            # watcher cannot interrupt (h2 shared
                            # socket, failed shutdown): abandon at
                            # the next chunk instead of writing to a
                            # dead worker. When the watcher DID shut
                            # the upstream socket down, iter_raw
                            # raises before this line and the same
                            # abort path runs.
                            raise WorkerDisconnected(
                                "worker connection closed mid-relay"
                            )
                        relayed_bytes += len(chunk)
                        if relayed_bytes > max_relay_bytes:
                            _logger.warning(
                                "llm-dispatcher: aborting relay for "
                                "%s — response exceeded %d bytes",
                                provider_name, max_relay_bytes,
                            )
                            raise RelayLimitExceeded(
                                "upstream response exceeded the "
                                f"{max_relay_bytes}-byte relay cap"
                            )
                        if time.monotonic() > relay_deadline:
                            _logger.warning(
                                "llm-dispatcher: aborting relay for "
                                "%s — total deadline (%ds) exceeded",
                                provider_name, _relay_deadline_s(),
                            )
                            raise RelayLimitExceeded(
                                "upstream relay exceeded the "
                                f"{_relay_deadline_s()}s total deadline"
                            )
                        if scanner is None and response_is_sse:
                            # Unscoped SSE: real-time delivery, each
                            # event out as it lands. No lookahead
                            # needed for the watcher ordering below —
                            # an SSE worker can only observe
                            # completion at connection close (no
                            # in-band length), which cannot precede
                            # stop() — and holding events one
                            # inter-event gap would break real-time
                            # consumers (inter-event timeouts,
                            # incremental display). Accepted residual:
                            # a worker that treats a terminal SSE
                            # event as completion and closes before
                            # transport EOF re-enters the poll window
                            # — transport-level completion is the only
                            # signal the relay can order against.
                            self.wfile.write(chunk)
                            continue
                        if scanner is not None:
                            scanner.feed(chunk)
                        # One-chunk lookahead: the final chunk is held
                        # until the post-drain bookkeeping below has
                        # run, so a worker can never observe a
                        # completed response while that bookkeeping is
                        # still pending. Two duties:
                        #  * watcher ordering (any token, non-SSE): a
                        #    Content-Length worker sees completion
                        #    in-band, and one that closes the instant
                        #    it has the full body is a HEALTHY close —
                        #    the relay stops the watcher before the
                        #    final chunk goes out, so that close can
                        #    never be polled as an abandonment.
                        #    Pre-fix, unscoped relays wrote every
                        #    chunk in-loop, and a relay descheduled
                        #    for one poll interval between its last
                        #    write and stop() had the worker's healthy
                        #    close audited as request.orphan_cancel;
                        #  * spend ordering (scoped tokens, SSE
                        #    included): the scanned usage is BOOKED
                        #    before the body ends, so a client
                        #    pipelining a follow-up request the
                        #    instant the response completes must meet
                        #    the updated ledger at admission.
                        #    Reservations bound the overrun only
                        #    while actual cost stays within the
                        #    admission ceiling; this ordering closes
                        #    the gap for responses that over-report
                        #    usage relative to the request.
                        # Cost: each chunk is delayed by one upstream
                        # inter-chunk gap.
                        if _prev_chunk is not None:
                            self.wfile.write(_prev_chunk)
                        _prev_chunk = chunk
                    # Stream drained: stop the watcher BEFORE the
                    # final chunk (and the response's scope exit)
                    # below. A worker that closes the instant it has
                    # the full body is a HEALTHY close — it can only
                    # observe completion after this line, so a
                    # detection can neither audit its close as an
                    # abandonment nor shut down an upstream socket
                    # already returned to the shared pool (stop() and
                    # the cancel action exclude each other under the
                    # watcher's lock).
                    watcher.stop()
                    if scanner is not None:
                        dispatcher._book_child_usage(
                            rec, scanner, aborted=False,
                        )
                        # Booking is not idempotent (spent_usd +=):
                        # a write failure below must not book the
                        # same scanner again in the abort handler.
                        _usage_booked = True
                    if _prev_chunk is not None:
                        self.wfile.write(_prev_chunk)
                    self.wfile.flush()
                if not _stale_retried:
                    # Clean drain on the shard's own client: reset
                    # its consecutive-failure counter. Skipped after
                    # a stale-reuse retry — that success rode the
                    # one-shot client and would erase the strike the
                    # retry just recorded, falsely acquitting a
                    # shard whose own open failed.
                    shards.report_success(shard_index)
                dispatcher._audit(AuditEvent(
                    ts=time.time(), event="request.dispatch",
                    peer_pid=None, peer_uid=None,
                    token_id=(rec.token_id or _short(rec.value)),
                    worker_label=rec.worker_label,
                    status="ok",
                    extra={
                        "provider": provider_name, "method": method,
                        "path": upstream_path,
                        # Negotiated protocol on the upstream leg
                        # (h1/h2) — makes HTTP/2 service provable
                        # from the dispatch audit trail.
                        "http_version": _up_http_version,
                    },
                ))
            except (httpx.HTTPError, OSError) as exc:
                if (
                    not _stale_retried
                    and not watcher.worker_gone.is_set()
                    and isinstance(exc, _SHARD_HEALTH_ERRORS)
                ):
                    # Transport death on the shard's own client (not
                    # the watcher shutting the socket down itself):
                    # one strike toward the drain-and-rebuild
                    # threshold. A stale-retried relay already struck
                    # at the retry, so its one-shot's failure adds
                    # nothing here.
                    shards.report_failure(shard_index)
                if scanner is not None and not _usage_booked:
                    # Aborted mid-stream — book what the upstream
                    # already reported (message_start input tokens at
                    # minimum). A failed call still spent real money;
                    # nothing vanishes from the token's ledger. When
                    # the ok-path booking already ran (the failure
                    # was the final client write), booking again
                    # would double the spend.
                    dispatcher._book_child_usage(
                        rec, scanner, aborted=True,
                    )
                dispatcher._audit(AuditEvent(
                    ts=time.time(), event="request.error",
                    peer_pid=None, peer_uid=None,
                    token_id=(rec.token_id or _short(rec.value)),
                    worker_label=rec.worker_label,
                    status="error", reason=type(exc).__name__,
                    # Extra keys only — consumers filter rows by the
                    # ``event`` field and tolerate additions (same
                    # contract as request.dispatch's http_version).
                    extra={
                        "response_started": response_started,
                        "elapsed_s": round(
                            time.monotonic() - upstream_sent_at, 3,
                        ),
                        # Ties the error row to the orphan_cancel row
                        # when the abort was watcher-induced: a
                        # shutdown-woken read surfaces as a plain
                        # httpx error whose class name alone cannot
                        # say the worker was already gone.
                        "worker_disconnected":
                            watcher.worker_gone.is_set(),
                        # Stall-arm provenance, a FLAG rather than a
                        # dedicated audit event: unlike an orphan
                        # cancel — worker-initiated, possibly with no
                        # request.error row at all — a stall cancel
                        # always co-occurs with exactly one
                        # request.error row, so a separate row would
                        # double-count wedge events in trail tooling.
                        "stall_abort": watcher.stall_fired.is_set(),
                    },
                ))
                if not response_started:
                    # Nothing on the wire yet — a clean HTTP error
                    # response is still possible. The ``pre-response``
                    # stamp tells the worker's retry gate no upstream
                    # response byte was seen for this attempt, so its
                    # existing retry policy stays in force.
                    try:
                        self._send_simple(
                            502,
                            f"upstream error: {type(exc).__name__}",
                            extra_headers={
                                _UPSTREAM_STATE_HEADER:
                                    _UPSTREAM_STATE_PRE,
                            },
                        )
                    except OSError:
                        pass
                    return
                # Headers (and possibly body bytes) already sent: a
                # second HTTP message here would land INSIDE the open
                # body — SSE consumers parsed the pre-fix
                # ``HTTP/1.0 502`` text as event data and saw silent
                # truncation dressed as a successful stream. For an
                # SSE response, terminate with a well-formed terminal
                # error event naming the abort reason so consumers
                # observe a typed failure; for anything else write
                # nothing — the short body / dropped connection IS
                # the transport error the consumer must see.
                if response_is_sse:
                    # RelayLimitExceeded messages are our own
                    # constants; other exception texts (httpx) can
                    # embed URLs/request context — name the type only.
                    detail = (
                        str(exc)
                        if isinstance(exc, RelayLimitExceeded)
                        else type(exc).__name__
                    )
                    if (
                        watcher.stall_fired.is_set()
                        and watcher.stream_stall_s is not None
                    ):
                        # A stall cancel surfaces as the transport
                        # class the teardown woke (ReadError /
                        # RemoteProtocolError) — that names the
                        # watcher's own socket shutdown, not the
                        # upstream wedge that caused it. Name the
                        # stall explicitly for SSE consumers.
                        detail = (
                            "stream stall: no upstream bytes for "
                            f"{watcher.stream_stall_s:g}s"
                        )
                    # Leading blank line closes whatever partial event
                    # (or partial ``data:`` line — iter_raw chunk
                    # boundaries are arbitrary) was already relayed,
                    # so the error frame always starts a fresh event
                    # block. Without it, an abort landing mid-line
                    # glued ``event: error`` onto the partial data and
                    # SSE parsers never surfaced a typed failure. At a
                    # clean boundary the extra blank line is an empty
                    # block, which parsers dispatch nothing for.
                    frame = (
                        b"\n\nevent: error\ndata: " + json.dumps({
                            "type": "error",
                            "error": {
                                "type": "relay_aborted",
                                "message": (
                                    f"dispatcher relay aborted: {detail}"
                                ),
                            },
                        }).encode("utf-8") + b"\n\n"
                    )
                    try:
                        self.wfile.write(frame)
                        self.wfile.flush()
                    except OSError:
                        pass
                self.close_connection = True
            finally:
                # Every exit — normal drain (already stopped above,
                # idempotent), abort, and the pre-response 502 return
                # — retires the watcher: bounded thread lifetime, no
                # polling of a connection the handler is done with.
                # The shard hold is returned on the same paths so the
                # least-loaded counter tracks live relays exactly.
                shards.release(shard_index)
                watcher.stop()
                watcher.join()

        def _child_admin(self, rec: _TokenRecord) -> None:
            """Handle /_child/{mint,revoke,spend} for a validated
            WORKER token on the UDS plane (gated by the caller)."""
            op = self.path[len(_CHILD_ADMIN_PREFIX):].split("?", 1)[0]
            payload: dict = {}
            raw = self._read_body(_CHILD_ADMIN_MAX_BODY_BYTES)
            if raw is None:
                return
            if raw:
                try:
                    parsed = json.loads(raw)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    self._send_simple(400, "body is not valid JSON")
                    return
                if not isinstance(parsed, dict):
                    self._send_simple(400, "body must be a JSON object")
                    return
                payload = parsed
            if op == "mint":
                budget = payload.get("budget_usd")
                models = payload.get("models")
                if models is not None and not isinstance(models, list):
                    self._send_simple(400, "models must be a list or null")
                    return
                try:
                    token, info = dispatcher.allocate_child(
                        str(payload.get("label") or rec.worker_label
                            or "cc-child"),
                        budget_usd=(
                            float(budget)
                            if isinstance(budget, (int, float))
                            and not isinstance(budget, bool) else 0.0
                        ),
                        models=models,
                        ttl_s=_finite_int_or_none(payload.get("ttl_s")),
                        request_budget=_finite_int_or_none(
                            payload.get("request_budget"),
                        ),
                    )
                except (ValueError, TypeError) as exc:
                    self._send_simple(400, f"mint rejected: {exc}")
                    return
                self._send_json(200, {"token": token, **info})
                return
            if op == "revoke":
                token_id = str(payload.get("token_id") or "")
                if not dispatcher.revoke_child(token_id):
                    self._send_simple(404, "unknown token_id")
                    return
                self._send_json(200, {"revoked": True, "token_id": token_id})
                return
            if op == "spend":
                token_id = str(payload.get("token_id") or "")
                if not token_id and "?" in self.path:
                    from urllib.parse import parse_qs, urlsplit
                    qs = parse_qs(urlsplit(self.path).query)
                    token_id = (qs.get("token_id") or [""])[0]
                snapshot = dispatcher.child_spend(token_id)
                if snapshot is None:
                    self._send_simple(404, "unknown token_id")
                    return
                self._send_json(200, snapshot)
                return
            if op == "loopback":
                # Enable (idempotently) the loopback TCP plane and
                # report its port. Same worker-plane-only gate as the
                # other ops (the caller already refused non-UDS planes
                # and child tokens before dispatching here). The op
                # exists for workers whose CLI/SDK children speak
                # plain HTTP to a base URL (``claude`` reads
                # ``ANTHROPIC_BASE_URL``; OpenAnt's anthropic provider
                # takes ``base_url``) but run in a DIFFERENT process
                # than the dispatcher, where
                # ``enable_loopback_listener()`` cannot be called on
                # the instance. Capability-neutral for the caller: the
                # plane it opens only ever authenticates scoped child
                # tokens (worker tokens are refused there), and a
                # worker can already mint those. One shared listener —
                # concurrent workers each get the same port and scope
                # their own tokens; the dispatcher's ``shutdown()``
                # owns the teardown.
                port = dispatcher.enable_loopback_listener()
                self._send_json(200, {"port": port})
                return
            self._send_simple(404, f"unknown child-admin op: {op!r}")

        # Wire all common methods to the dispatch path. Anthropic /
        # OpenAI / Gemini all use POST + GET.
        def do_POST(self) -> None:
            self._dispatch()

        def do_GET(self) -> None:
            self._dispatch()

    return _Handler
