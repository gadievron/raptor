"""Thin resilient LLM client — delegates to core.llm substrate.

Until 2026-05-04 this module called the Anthropic SDK directly. Now it
delegates to ``core.llm.providers.create_provider`` which handles
provider abstraction (Anthropic / OpenAI-compat / Gemini / Ollama /
Claude Code subprocess), retry, and cost calculation. This module
preserves the public surface that the analyzer and agent loop depend on:

  * ``ResilientLLMClient`` — ``.complete(model_id, prompt, ...)``
  * ``LLMResponse`` — frozen dataclass with text, model_id, tokens, cost
  * ``LLMCallFailed`` / ``CostBudgetExceeded`` — exception types
  * ``MODEL_PRICES`` — agent loop's cost accounting (cache-aware pricing
    lives in the provider; this table is the loop's fast-path fallback)
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from core.llm.config import ModelConfig
from core.llm.model_data import MODEL_CLASS_FALLBACK_PRICES_PER_MTOK
from core.llm.providers import LLMProvider, create_provider

# Bare-alias fallback ONLY — core.llm.model_data.price_for() is the
# authoritative per-model table and consumers must try it first (see
# agent/loop.py:_price). This table catches class tokens ("opus") that
# price_for can't resolve. A locally duplicated copy had drifted badly
# ("opus" said $15/$75 per M-token while every current Opus generation
# is $5/$25 — a 3x over-count that burned the loop's cost budget at
# triple speed), so the values now live beside MODEL_COSTS in
# core.llm.model_data; this name remains the package's public surface.
MODEL_PRICES: dict[str, tuple[float, float]] = MODEL_CLASS_FALLBACK_PRICES_PER_MTOK


@dataclass(frozen=True)
class LLMResponse:
    text: str
    model_id: str
    input_tokens: int
    output_tokens: int
    cost_usd: float


class LLMCallFailed(RuntimeError):
    pass


class CostBudgetExceeded(RuntimeError):
    """Raised when cumulative cost on a client instance hits ``max_cost_usd``."""


def _egress_extra_hosts() -> frozenset[str]:
    """Hostnames cve-diff's own direct (proxy-env-honouring) HTTP lanes
    contact.

    Enabling the LLM egress chokepoint points ``HTTPS_PROXY`` at the
    in-process proxy, which captures every env-honouring transport in
    the process — including this package's ``UrllibClient`` lanes (OSV
    / NVD lookups, GitHub API, distro security trackers, service-health
    probes). Those lanes fetch a fixed host set, derived here from the
    same constants the lanes use, so it joins the chokepoint allowlist
    when the env capture happens. The ``EgressClient`` lanes (forge
    patch/diff fetches) register their own hosts on construction and
    need no entry here.
    """
    from urllib.parse import urlsplit

    from packages.nvd.client import BASE_URL as _nvd_base
    from packages.osv.client import OSV_BASE_URL as _osv_base

    from cve_diff.discovery.distro_cache import (
        _DEBIAN_URL,
        _REDHAT_URL,
        _UBUNTU_URL,
    )
    from cve_diff.infra.github_client import _GITHUB_HOSTS

    hosts: set[str] = set(_GITHUB_HOSTS)
    # infra.service_health probes the Anthropic API directly via
    # UrllibClient (POST /v1/messages) — independent of which provider
    # the operator's --model resolves to.
    hosts.add("api.anthropic.com")
    for url in (_osv_base, _nvd_base, _DEBIAN_URL, _UBUNTU_URL, _REDHAT_URL):
        host = urlsplit(url).hostname
        if host:
            hosts.add(host)
    return frozenset(hosts)


def _provider_for_model(model_id: str, timeout_s: float) -> LLMProvider:
    """Build a provider from a model id string.

    Resolves provider from the model id — so ``--model gpt-5`` actually
    calls OpenAI, ``--model gemini-2.5-pro`` calls Gemini, etc. Auth
    layers are: ``RAPTOR_LLM_SOCKET`` (dispatcher route) → provider's
    env var → Claude Code OAuth fallback for Anthropic models. See
    :mod:`cve_diff.llm.auth` for the full resolution rules.
    """
    from .auth import resolve_auth

    decision = resolve_auth(model_id)
    config = ModelConfig(
        provider=decision.provider,
        model_name=model_id,
        api_key=decision.api_key,
        timeout=int(timeout_s),
    )
    if not decision.via_dispatcher:
        # Direct-SDK lane: route the provider's outbound through the
        # in-process LLM egress chokepoint, same as every LLMClient
        # consumer. The dispatcher route (RAPTOR_LLM_SOCKET) skips this
        # — UDS to the credential-isolation dispatcher is its own
        # chokepoint — and the claudecode fallback resolves to an empty
        # allowlist (subprocess transport; cc_dispatch proxies it
        # separately), so it degrades to a no-op naturally.
        from core.llm.egress import enable_llm_egress_for_model

        enable_llm_egress_for_model(config, extra_hosts=_egress_extra_hosts())
    return create_provider(config)


@dataclass
class ResilientLLMClient:
    max_retries: int = 3
    backoff_factor: float = 2.0
    timeout_s: float = 120.0
    max_cost_usd: float = 0.10
    # call_class labels this client's records in the run-local
    # llm-telemetry.jsonl (see core.llm.telemetry). Callers with a
    # distinct spend class set their own (the root-cause analyzer uses
    # "cve-diff:root-cause"); records are no-ops unless the
    # orchestrator installed a sink.
    call_class: str = "cve-diff:llm"
    cumulative_cost_usd: float = field(default=0.0, init=False)

    _provider_cache: dict[str, LLMProvider] = field(
        default_factory=dict, init=False, repr=False
    )
    _provider_names: dict[str, str] = field(
        default_factory=dict, init=False, repr=False
    )

    def _get_provider(self, model_id: str) -> LLMProvider:
        if model_id not in self._provider_cache:
            self._provider_cache[model_id] = _provider_for_model(
                model_id, self.timeout_s
            )
            # Telemetry label only — never let auth-resolution quirks
            # break the call path.
            try:
                from .auth import resolve_auth
                self._provider_names[model_id] = resolve_auth(model_id).provider
            except Exception:  # noqa: BLE001
                self._provider_names[model_id] = ""
        return self._provider_cache[model_id]

    def complete(
        self,
        model_id: str,
        prompt: str,
        system: str | None = None,
        max_tokens: int = 2048,
        temperature: float | None = None,
    ) -> LLMResponse:
        if self.cumulative_cost_usd >= self.max_cost_usd:
            msg = (
                f"cost budget ${self.max_cost_usd:.4f} reached "
                f"(cumulative ${self.cumulative_cost_usd:.4f}); aborting "
                "before next call"
            )
            raise CostBudgetExceeded(msg)

        provider = self._get_provider(model_id)
        kwargs: dict[str, object] = {"max_tokens": max_tokens}
        if temperature is not None:
            kwargs["temperature"] = temperature

        # Bounded retry — TRANSIENT failures only. The pre-fix loop
        # retried every exception blindly: hard auth failures (401/403),
        # billing caps, and content blocks burned all retries with
        # exponential sleeps and the real cause surfaced only after the
        # full backoff schedule. Classify first; non-retryable errors
        # raise immediately. (Classifier shared with core.llm's own
        # retry loop — same policy, one implementation.)
        from core.llm import telemetry
        from core.llm.client import _failure_disposition, _is_retryable_error
        from core.security.log_sanitisation import sanitise_for_terminal

        attempt = 0
        while True:
            attempt_start = time.monotonic()
            try:
                resp = provider.generate(prompt, system_prompt=system, **kwargs)
                break
            except Exception as exc:
                telemetry.emit(
                    event="attempt_failed",
                    disposition=_failure_disposition(exc),
                    call_class=self.call_class,
                    provider=self._provider_names.get(model_id, ""),
                    model=model_id,
                    attempt=attempt + 1,
                    duration_s=round(time.monotonic() - attempt_start, 3),
                    error=sanitise_for_terminal(str(exc), max_len=200),
                )
                if attempt >= self.max_retries or not _is_retryable_error(exc):
                    msg = (
                        f"LLM call ({model_id}) failed after "
                        f"{attempt + 1} attempt(s): {exc}"
                    )
                    raise LLMCallFailed(msg) from exc
                attempt += 1
                time.sleep(self.backoff_factor ** attempt)
                continue

        text = (resp.content or "").strip()
        in_t = resp.input_tokens
        out_t = resp.output_tokens
        cost = resp.cost
        self.cumulative_cost_usd += cost
        telemetry.emit(
            event="call",
            disposition="ok",
            call_class=self.call_class,
            provider=self._provider_names.get(model_id, ""),
            model=model_id,
            attempt=attempt + 1,
            duration_s=round(time.monotonic() - attempt_start, 3),
            cost_usd=cost,
            tokens_in=in_t,
            tokens_out=out_t,
        )
        return LLMResponse(
            text=text,
            model_id=model_id,
            input_tokens=in_t,
            output_tokens=out_t,
            cost_usd=cost,
        )
