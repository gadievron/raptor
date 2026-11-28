"""
Static model data — costs, limits, endpoints, defaults.

Pure data, no logic. Updated during development from provider
documentation. Changes at a different rate than code — when
providers update pricing or release new models, edit this file.

Last verified: 2026-10-31.

2026-10-31 — Anthropic refresh from platform.claude.com/docs/en/models/overview.
Added claude-fable-5-1, claude-mythos-5-1, claude-opus-5-5, claude-sonnet-5-5,
claude-haiku-5-5 (current lineup as of 2026-09-28). Removed claude-sonnet-4-5
(deprecated, retires 2026-11-30). Removed claude-opus-4-1, claude-sonnet-4-0,
claude-opus-4-0 (retired 2026-06-15). Previous "current" models reclassified
as legacy per Anthropic's overview page. All current-lineup models are 1M
context / 128K output. Haiku 5.5 pricing is $0.10/$0.50 per MTok (10× cheaper
than Haiku 4.5). Cache-read multiplier is model-specific on the 5.x lineup
(5% for Opus/Sonnet 5.5, 2.5% for Fable/Mythos 5.1) vs the flat 10%
tabulated here — conservative overcount, acceptable for now.

2026-10-31 — OpenAI refresh from platform.openai.com/docs/models. Added GPT-6
family (gpt-6-astra, gpt-6.1-sol, gpt-6.1-terra, gpt-6-sol, gpt-6-luna).
Updated gpt-5.6 pricing (dropped). Removed o1/o1-pro/o1-mini/o3-mini/o4-mini/
gpt-4.1-nano (shut down 2026-10-23). Deprecated: gpt-5.4-nano/5.3-codex/5.1
(shutdown 2027-04-01), gpt-4.1/4.1-mini/4o/4o-mini (shutdown 2027-01-14),
o3/o3-pro/gpt-5/5-mini/5-nano/5-pro (shutdown 2026-12-11).

2026-10-31 — Mistral refresh from mistral.ai/pricing. mistral-large-latest now
Mistral Large 4: $0.70/$2.10 per MTok (was $2.00/$6.00), context 1M (was
262K). Removed mistral-medium-latest (deprecated 2026-10-31).

2026-10-31 — Gemini refresh from ai.google.dev/gemini-api/docs/pricing. Added
gemini-4-argon (flagship, introductory pricing through 2026-12-01) and
gemini-3.8-flash (introductory through 2027-01-01). Removed gemini-3.7-flash
and gemini-3.5-flash (no longer listed). gemini-2.5-* now limited-access.

2026-08-15 — Gemini refresh from ai.google.dev/gemini-api/docs/pricing.
Added gemini-3.7-flash, gemini-3.6-flash, gemini-3.5-flash-lite,
gemini-3.1-pro-preview. Removed gemini-3-flash-preview (superseded by
3.5/3.6/3.7 stable releases). Updated gemini-3.5-flash pricing
(unchanged). Updated PROVIDER_DEFAULT_MODELS gemini to
gemini-2.5-pro (no change — 3.1-pro is still preview). Updated
PROVIDER_FAST_MODELS gemini to gemini-2.5-flash-lite (no change).
3.7/3.6 Flash have introductory pricing through 2026-12-31; tabulated
at introductory rate.

2026-07-13 — added RPM (requests per minute) to MODEL_LIMITS. Added new
models: claude-fable-5, claude-sonnet-5, gpt-5.6-{sol,terra,luna},
gpt-5.3-codex, gemini-3.5-flash, gemini-3.1-flash-lite,
gemini-3-flash-preview. Updated Mistral pricing and RPM.
Added MODEL_DATA_SOURCES provenance dict for auto-refresh.

2026-05-29 — added ``claude-opus-4-8`` (Anthropic pricing page: $5 / $25 per
MTok base input/output, same Opus tier as 4.5/4.6/4.7; full 1M-token context
at standard pricing). NOTE: Opus 4.7 and later use a new tokenizer that can
emit up to ~35% more tokens for the same text — that affects token *counts*
(and thus realised cost), not the per-token rates tabulated here.

Verification provenance for the 2026-05-03 refresh:

  * Anthropic: ``platform.claude.com/docs/en/docs/about-claude/models/overview``
    — all entries verified directly. Includes deprecated-but-still-
    available ``claude-sonnet-4-0`` / ``claude-opus-4-0`` (retire
    2026-06-15 per Anthropic's deprecation page).
  * OpenAI: ``platform.openai.com/docs/models`` model cards — every
    entry verified directly against the model card.
  * Gemini: ``ai.google.dev/gemini-api/docs/pricing`` — 2.5 family
    only. 3.x preview models deliberately not listed (preview-only
    IDs unstable across releases).
  * Mistral: ``mistral.ai/pricing`` + ``docs.mistral.ai/models/model-cards/*``
    — existing ``mistral-large-latest`` + ``mistral-small-latest``
    pricing confirmed unchanged. Added ``mistral-medium-latest``
    ($1.50/$7.50, Mistral Medium 3.5, 256K ctx) plus
    ``ministral-{3b,8b,14b}-latest`` (the Ministral 3 family, all
    256K ctx per their model cards). All Mistral entries verified.
"""

import re as _re

from .bedrock_prefixes import (
    BEDROCK_GLOBAL_PREFIX as _BEDROCK_GLOBAL_COST_PREFIX,
)
from .bedrock_prefixes import (
    BEDROCK_PROVIDER_SEGMENTS as _BEDROCK_PROVIDER_SEGMENTS,
)
from .bedrock_prefixes import (
    BEDROCK_REGIONAL_SURCHARGE_PREFIXES as _BEDROCK_REGIONAL_COST_PREFIXES,
)

# Provider API endpoints (Anthropic uses native SDK, no base_url needed)
PROVIDER_ENDPOINTS = {
    "openai":    "https://api.openai.com/v1",
    "gemini":    "https://generativelanguage.googleapis.com/v1beta/openai",
    "mistral":   "https://api.mistral.ai/v1",
    "ollama":    "http://localhost:11434/v1",
}

# Default model per provider (used when user specifies provider without model)
# Defaults to the most capable model — quality over cost for security analysis.
# ``claude-opus-4-6`` deliberately retained as the Anthropic default — Opus 4.7
# showed a measurably higher refusal rate on cve-diff-class workloads, and 4.8
# (newer still) hasn't been evidence-tested on those workloads yet, so 4.6
# stays the conservative default. Revisit when refusal-rate evidence on
# 4.7 / 4.8 improves.
PROVIDER_DEFAULT_MODELS = {
    "anthropic": "claude-opus-4-6",
    "openai":    "gpt-5.4",
    "gemini":    "gemini-2.5-pro",
    "mistral":   "mistral-large-latest",
}

# Fast/cheap-tier model per provider — used as the default for
# routing-light task types (binary verdicts, classification, severity
# triage) where a flagship model is overkill. Aim is "good enough"
# quality at ~10× cost reduction and ~3× latency reduction vs the
# flagship default.
#
# Cost-class ratio (input/output, per-1K, vs flagship default):
#   Anthropic:  Opus  $0.005/$0.025  →  Haiku   $0.001/$0.005   (~5×)
#   (Note: Sonnet 5/5.5 is $0.002/$0.010; Haiku 5.5 is $0.0001/$0.0005)
#   OpenAI:     5.4   $0.0025/$0.015 →  4o-mini $0.00015/$0.0006 (~25×)
#   Gemini:     Pro   $0.00125/$0.01 →  Flash-L $0.0001/$0.0004  (~25×)
#   Mistral:    Large $0.0007/$0.0021 → Small   $0.00015/$0.0006 (~5×)
#
# OpenAI mapping retains ``gpt-4o-mini`` (deprecated 2026-10-14, shutdown
# 2027-01-14) pending evidence testing of ``gpt-5.6-luna`` or ``gpt-6-luna``
# on structured-output reliability.  Switch before Jan 2027.
#
# Providers without a fast-model mapping (Ollama, Claude Code via
# subprocess) are intentionally absent — for Ollama the operator picks
# a small tagged model themselves; for Claude Code there's only one
# "model".
PROVIDER_FAST_MODELS = {
    "anthropic": "claude-haiku-4-5",
    "openai":    "gpt-4o-mini",
    "gemini":    "gemini-2.5-flash-lite",
    "mistral":   "mistral-small-latest",
}

# Per-1K-token costs (USD), split input/output.
# Thinking/reasoning tokens are billed at the output rate on all providers.
MODEL_COSTS = {
    # Anthropic — current lineup (platform.claude.com/docs/en/models/overview)
    "claude-fable-5-1":        {"input": 0.010,   "output": 0.050},
    "claude-mythos-5-1":       {"input": 0.010,   "output": 0.050},
    "claude-opus-5-5":         {"input": 0.004,   "output": 0.020},
    "claude-sonnet-5-5":       {"input": 0.002,   "output": 0.010},
    "claude-haiku-5-5":        {"input": 0.0001,  "output": 0.0005},
    # Anthropic — legacy (still served via API)
    "claude-fable-5":          {"input": 0.010,   "output": 0.050},
    "claude-mythos-5":         {"input": 0.010,   "output": 0.050},
    "claude-opus-5":           {"input": 0.005,   "output": 0.025},
    "claude-opus-4-8":         {"input": 0.005,   "output": 0.025},
    "claude-opus-4-7":         {"input": 0.005,   "output": 0.025},
    "claude-opus-4-6":         {"input": 0.005,   "output": 0.025},
    "claude-opus-4-5":         {"input": 0.005,   "output": 0.025},
    "claude-sonnet-5":         {"input": 0.002,   "output": 0.010},
    "claude-sonnet-4-6":       {"input": 0.003,   "output": 0.015},
    "claude-haiku-4-5":        {"input": 0.001,   "output": 0.005},
    # OpenAI — current (6.x / 5.6 / 5.5 / 5.4 active)
    "gpt-6-astra":             {"input": 0.010,   "output": 0.050},
    "gpt-6.1-sol":             {"input": 0.002,   "output": 0.010},
    "gpt-6.1-terra":           {"input": 0.001,   "output": 0.005},
    "gpt-6-sol":               {"input": 0.002,   "output": 0.010},
    "gpt-6-luna":              {"input": 0.0001,  "output": 0.0005},
    "gpt-5.6-sol":             {"input": 0.004,   "output": 0.020},
    "gpt-5.6-terra":           {"input": 0.002,   "output": 0.012},
    "gpt-5.6-luna":            {"input": 0.0002,  "output": 0.0012},
    "gpt-5.5":                 {"input": 0.005,   "output": 0.030},
    "gpt-5.5-pro":             {"input": 0.030,   "output": 0.180},
    "gpt-5.4":                 {"input": 0.0025,  "output": 0.015},
    "gpt-5.4-mini":            {"input": 0.00075, "output": 0.0045},
    "gpt-5.4-pro":             {"input": 0.030,   "output": 0.180},
    "gpt-5.2":                 {"input": 0.00175, "output": 0.014},
    "gpt-5.2-pro":             {"input": 0.021,   "output": 0.168},
    # OpenAI — deprecated (still serving; shutdown dates in changelog)
    "gpt-5.4-nano":            {"input": 0.0002,  "output": 0.00125},
    "gpt-5.3-codex":           {"input": 0.00175, "output": 0.014},
    "gpt-5.1":                 {"input": 0.00125, "output": 0.010},
    "gpt-5":                   {"input": 0.00125, "output": 0.010},
    "gpt-5-mini":              {"input": 0.00025, "output": 0.002},
    "gpt-5-nano":              {"input": 0.00005, "output": 0.0004},
    "gpt-5-pro":               {"input": 0.015,   "output": 0.120},
    "gpt-4.1":                 {"input": 0.002,   "output": 0.008},
    "gpt-4.1-mini":            {"input": 0.0004,  "output": 0.0016},
    "gpt-4o":                  {"input": 0.0025,  "output": 0.010},
    "gpt-4o-mini":             {"input": 0.00015, "output": 0.0006},
    "o3":                      {"input": 0.002,   "output": 0.008},
    "o3-pro":                  {"input": 0.020,   "output": 0.080},
    # Google Gemini (<=200K prompt tier for pro models)
    # gemini-4-argon: introductory pricing through 2026-12-01; post-intro
    # is 2× ($0.004/$0.020). gemini-3.8/3.6-flash: introductory pricing
    # through 2027-01-01; post-intro is 2× — update when periods end.
    "gemini-4-argon":          {"input": 0.002,   "output": 0.010},
    "gemini-3.8-flash":        {"input": 0.00075, "output": 0.00375},
    "gemini-3.6-flash":        {"input": 0.00075, "output": 0.00375},
    "gemini-3.5-flash-lite":   {"input": 0.0003,  "output": 0.0025},
    "gemini-3.1-pro-preview":  {"input": 0.002,   "output": 0.012},
    "gemini-3.1-flash-lite":   {"input": 0.00025, "output": 0.0015},
    # Google Gemini — limited access (existing users only)
    "gemini-2.5-pro":          {"input": 0.00125, "output": 0.010},
    "gemini-2.5-flash":        {"input": 0.0003,  "output": 0.0025},
    "gemini-2.5-flash-lite":   {"input": 0.0001,  "output": 0.0004},
    # Google Gemma (free tier only via Gemini API as of 2026-04, also runs locally via Ollama)
    "gemma-4-31b-it":          {"input": 0,       "output": 0},
    # Mistral
    "mistral-large-latest":    {"input": 0.0007,  "output": 0.0021},
    "mistral-small-latest":    {"input": 0.00015, "output": 0.0006},
    "ministral-14b-latest":    {"input": 0.0002,  "output": 0.0002},
    "ministral-8b-latest":     {"input": 0.00015, "output": 0.00015},
    "ministral-3b-latest":     {"input": 0.0001,  "output": 0.0001},
}

# Per-model context window, max output token, and rate limits.
# All context/output entries verified directly against provider model cards
# as of the verification date in the module docstring above.
#
# ``rpm`` — requests per minute. Conservative defaults from the lowest
# paid tier published by each provider (Anthropic Start, OpenAI Tier 1,
# Gemini Tier 1, Mistral Scale). Operators on higher tiers should
# override via config. A value of 0 means "no provider-enforced limit"
# (local / self-hosted models).
#
# RPM provenance (verified 2026-07-13):
#   Anthropic: platform.claude.com/docs/en/api/rate-limits — published
#              per-tier tables; Start tier (1,000 RPM all families).
#   OpenAI:    developers.openai.com/api/docs/models/<model-id> —
#              published per-tier tables; Tier 1 (most 500 — recorded
#              conservatively for most mini models too;
#              gpt-5.5-pro 50).
#   Gemini:    operator-observed defaults. Pro=1K, Flash=2K,
#              Flash-Lite=10K, Gemma=30.
#   Mistral:   operator-observed defaults (RPS × 60 → RPM).
#              Large=4, Small=50.
MODEL_LIMITS = {
    # Anthropic — current lineup
    "claude-fable-5-1":        {"max_context": 1000000, "max_output": 128000, "rpm": 1000},
    "claude-mythos-5-1":       {"max_context": 1000000, "max_output": 128000, "rpm": 1000},
    "claude-opus-5-5":         {"max_context": 1000000, "max_output": 128000, "rpm": 1000},
    "claude-sonnet-5-5":       {"max_context": 1000000, "max_output": 128000, "rpm": 1000},
    "claude-haiku-5-5":        {"max_context": 1000000, "max_output": 128000, "rpm": 1000},
    # Anthropic — legacy (still served via API)
    "claude-fable-5":          {"max_context": 1000000, "max_output": 128000, "rpm": 1000},
    "claude-mythos-5":         {"max_context": 1000000, "max_output": 128000, "rpm": 1000},
    "claude-opus-5":           {"max_context": 1000000, "max_output": 128000, "rpm": 1000},
    "claude-opus-4-8":         {"max_context": 1000000, "max_output": 128000, "rpm": 1000},
    "claude-opus-4-7":         {"max_context": 1000000, "max_output": 128000, "rpm": 1000},
    "claude-opus-4-6":         {"max_context": 1000000, "max_output": 128000, "rpm": 1000},
    "claude-opus-4-5":         {"max_context": 200000,  "max_output": 64000,  "rpm": 1000},
    "claude-sonnet-5":         {"max_context": 1000000, "max_output": 128000, "rpm": 1000},
    "claude-sonnet-4-6":       {"max_context": 1000000, "max_output": 64000,  "rpm": 1000},
    "claude-haiku-4-5":        {"max_context": 200000,  "max_output": 64000,  "rpm": 1000},
    # OpenAI — current
    "gpt-6-astra":             {"max_context": 1050000, "max_output": 128000, "rpm": 500},
    "gpt-6.1-sol":             {"max_context": 1050000, "max_output": 128000, "rpm": 500},
    "gpt-6.1-terra":           {"max_context": 1050000, "max_output": 128000, "rpm": 500},
    "gpt-6-sol":               {"max_context": 1050000, "max_output": 128000, "rpm": 500},
    "gpt-6-luna":              {"max_context": 1050000, "max_output": 128000, "rpm": 500},
    "gpt-5.6-sol":             {"max_context": 1050000, "max_output": 128000, "rpm": 500},
    "gpt-5.6-terra":           {"max_context": 1050000, "max_output": 128000, "rpm": 500},
    "gpt-5.6-luna":            {"max_context": 1050000, "max_output": 128000, "rpm": 500},
    "gpt-5.5":                 {"max_context": 1050000, "max_output": 128000, "rpm": 500},
    "gpt-5.5-pro":             {"max_context": 1050000, "max_output": 128000, "rpm": 50},
    "gpt-5.4":                 {"max_context": 1050000, "max_output": 128000, "rpm": 500},
    "gpt-5.4-mini":            {"max_context": 400000,  "max_output": 128000, "rpm": 500},
    "gpt-5.4-pro":             {"max_context": 1050000, "max_output": 128000, "rpm": 500},
    "gpt-5.2":                 {"max_context": 400000,  "max_output": 128000, "rpm": 500},
    "gpt-5.2-pro":             {"max_context": 400000,  "max_output": 128000, "rpm": 500},
    # OpenAI — deprecated (still serving; shutdown dates in changelog)
    "gpt-5.4-nano":            {"max_context": 400000,  "max_output": 128000, "rpm": 500},
    "gpt-5.3-codex":           {"max_context": 400000,  "max_output": 128000, "rpm": 500},
    "gpt-5.1":                 {"max_context": 400000,  "max_output": 128000, "rpm": 500},
    "gpt-5":                   {"max_context": 400000,  "max_output": 128000, "rpm": 500},
    "gpt-5-mini":              {"max_context": 400000,  "max_output": 128000, "rpm": 500},
    "gpt-5-nano":              {"max_context": 400000,  "max_output": 128000, "rpm": 500},
    "gpt-5-pro":               {"max_context": 400000,  "max_output": 272000, "rpm": 500},
    "gpt-4.1":                 {"max_context": 1047576, "max_output": 32768,  "rpm": 500},
    "gpt-4.1-mini":            {"max_context": 1047576, "max_output": 32768,  "rpm": 500},
    "gpt-4o":                  {"max_context": 128000,  "max_output": 16384,  "rpm": 500},
    "gpt-4o-mini":             {"max_context": 128000,  "max_output": 16384,  "rpm": 500},
    "o3":                      {"max_context": 200000,  "max_output": 100000, "rpm": 500},
    "o3-pro":                  {"max_context": 200000,  "max_output": 100000, "rpm": 500},
    # Google Gemini
    "gemini-4-argon":          {"max_context": 1048576, "max_output": 65536,  "rpm": 1000},
    "gemini-3.8-flash":        {"max_context": 1048576, "max_output": 65536,  "rpm": 2000},
    "gemini-3.6-flash":        {"max_context": 1048576, "max_output": 65536,  "rpm": 2000},
    "gemini-3.5-flash-lite":   {"max_context": 1048576, "max_output": 65536,  "rpm": 10000},
    "gemini-3.1-pro-preview":  {"max_context": 1048576, "max_output": 65536,  "rpm": 1000},
    "gemini-3.1-flash-lite":   {"max_context": 1048576, "max_output": 65536,  "rpm": 10000},
    # Google Gemini — limited access (existing users only)
    "gemini-2.5-pro":          {"max_context": 1048576, "max_output": 65536,  "rpm": 1000},
    "gemini-2.5-flash":        {"max_context": 1048576, "max_output": 65536,  "rpm": 2000},
    "gemini-2.5-flash-lite":   {"max_context": 1048576, "max_output": 65536,  "rpm": 10000},
    # Google Gemma (free tier only via Gemini API as of 2026-04, also runs locally via Ollama)
    "gemma-4-31b-it":          {"max_context": 262144,  "max_output": 32768,  "rpm": 30},
    # Mistral — max_output = max_context per Mistral convention
    # RPM derived from observed RPS (RPS × 60, floored).
    "mistral-large-latest":    {"max_context": 1000000, "max_output": 1000000, "rpm": 4},
    "mistral-small-latest":    {"max_context": 256000,  "max_output": 256000, "rpm": 50},
    "ministral-14b-latest":    {"max_context": 256000,  "max_output": 256000, "rpm": 30},
    "ministral-8b-latest":     {"max_context": 256000,  "max_output": 256000, "rpm": 188},
    "ministral-3b-latest":     {"max_context": 256000,  "max_output": 256000, "rpm": 750},
}

# Provider -> env var mapping for API key lookup
PROVIDER_ENV_KEYS = {
    "anthropic": "ANTHROPIC_API_KEY",
    "openai": "OPENAI_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "mistral": "MISTRAL_API_KEY",
}


# ---------------------------------------------------------------------------
# Lookup helpers
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Bedrock model-id support
# ---------------------------------------------------------------------------
#
# AWS Bedrock surfaces the same underlying Claude (et al.) models under
# region-prefixed inference-profile IDs: ``us.anthropic.claude-opus-4-7``,
# ``eu.anthropic.claude-sonnet-4-6``, ``global.anthropic.claude-haiku-4-5``,
# etc.  Limits are identical to the direct-API form (Bedrock just relays
# the same model); cost has TWO tiers per the AWS Bedrock pricing page:
#
#   * Global Cross-region Inference (``global.<provider>.<model>``) —
#     matches direct-API pricing exactly.
#   * Geo / In-region Cross-region (``us./eu./au./apac.<provider>.<model>``)
#     — approximately 10% surcharge.
#
# Per AWS docs the global-CRIS rollout is per-model: only specific Claude
# variants have a ``global.`` SKU at any moment.  For models that DON'T
# have a global counterpart, the geo price IS the base (no 1.10×).  We
# therefore allowlist the models for which we KNOW a global SKU exists
# (verified directly against the Bedrock pricing page on the date in
# the module docstring); for non-allowlisted models the multiplier
# stays at 1.0 and operators only see slight under-counting on the
# regional form when AWS later adds a global SKU we haven't picked up.
# The opposite direction (multiplying when no global exists) would
# overstate cost — worse for operator budgeting trust — so we err
# conservative.

# Bare model names with a confirmed ``global.<provider>.<bare>`` SKU on
# the AWS Bedrock pricing page.  When a regional prefix is paired with
# one of these, apply the 1.10× regional surcharge.  Extend as AWS
# adds global-CRIS coverage; non-listed models stay at 1.0×.
_BEDROCK_GLOBAL_CRIS_MODELS: frozenset[str] = frozenset({
    "claude-fable-5-1",
    "claude-fable-5",
    "claude-mythos-5-1",
    "claude-mythos-5",
    "claude-opus-5-5",
    "claude-opus-5",
    "claude-opus-4-8",
    "claude-opus-4-7",
    "claude-sonnet-5-5",
    "claude-sonnet-5",
    "claude-sonnet-4-6",
    "claude-haiku-5-5",
    "claude-haiku-4-5",
})
_BEDROCK_REGIONAL_SURCHARGE = 1.10


def _strip_bedrock_prefixes(model: str) -> str:
    """Strip ``<region>.`` then ``<provider>.`` from a Bedrock model
    id, returning the bare model name (eg ``claude-opus-4-7``).
    Returns the input unchanged when no Bedrock prefix is present."""
    needle = model.lower()
    for prefix in (
        *_BEDROCK_REGIONAL_COST_PREFIXES, _BEDROCK_GLOBAL_COST_PREFIX,
    ):
        if needle.startswith(prefix):
            return _strip_bedrock_provider(model[len(prefix):])
    return _strip_bedrock_provider(model)


def _strip_bedrock_provider(model: str) -> str:
    """Strip the Bedrock provider segment (``anthropic.``, ``meta.``,
    ...) leaving the bare model name."""
    for prefix in _BEDROCK_PROVIDER_SEGMENTS:
        if model.lower().startswith(prefix):
            return model[len(prefix):]
    return model


_DATED_ALIAS_RE = _re.compile(r"-\d{8}$")


def _resolve_model_entry(table: dict, model: str) -> dict | None:
    """Canonical table lookup: exact → dated alias → bedrock strip →
    both. EVERY consumer of ``MODEL_COSTS`` / ``MODEL_LIMITS`` that
    resolves an id from config or user input must route through this
    chain (or the helpers below); a direct ``table.get`` is legal only
    for a literal catalog key. Hand-rolled partial ladders have now
    caused three production-grade failures for Bedrock-form ids
    (``anthropic.claude-…``): $0 cost booking with unenforced budget
    caps, a 4096-token completion ceiling that truncated every
    thinking-model structured response, and a dated+prefixed id
    (``us.anthropic.claude-x-<date>``) missing every single-strip
    probe and running a 128K/1M catalog model at the 8K/32K fallback
    limits.
    """
    return (
        table.get(model)
        or table.get(_strip_dated_alias(model))
        or table.get(_strip_bedrock_prefixes(model))
        or table.get(_strip_dated_alias(_strip_bedrock_prefixes(model)))
    )


def resolve_model_limits(model: str) -> dict | None:
    """``MODEL_LIMITS`` entry for *model* in any id form, or None."""
    return _resolve_model_entry(MODEL_LIMITS, model)


def resolve_model_costs(model: str) -> dict | None:
    """``MODEL_COSTS`` entry for *model* in any id form (regional
    Bedrock cost multiplier applied), or None."""
    rates = _resolve_model_entry(MODEL_COSTS, model)
    if not rates:
        return None
    multiplier = _bedrock_cost_multiplier(model)
    if multiplier != 1.0:
        rates = {k: v * multiplier for k, v in rates.items()}
    return rates


def _strip_dated_alias(model: str) -> str:
    """Strip Anthropic dated-alias suffix (``-YYYYMMDD``) so
    ``claude-haiku-4-5-20251001`` resolves to ``claude-haiku-4-5``."""
    return _DATED_ALIAS_RE.sub("", model)


def _bedrock_cost_multiplier(model: str) -> float:
    """Multiplier applied to the bare-name price when ``model`` is a
    Bedrock id.  ``1.0`` when not Bedrock, when ``global.`` prefixed,
    or when the bare model has no known global-CRIS SKU.  ``1.10`` for
    regional prefixes paired with a model that HAS a global SKU."""
    lowered = model.lower()
    if lowered.startswith(_BEDROCK_GLOBAL_COST_PREFIX):
        return 1.0
    for prefix in _BEDROCK_REGIONAL_COST_PREFIXES:
        if not lowered.startswith(prefix):
            continue
        # Dated suffix stripped before the membership test — the
        # allowlist holds bare names, so a dated regional id
        # (``us.anthropic.claude-opus-4-7-20260115``) would otherwise
        # miss and book at 1.0× while its undated form books 1.10×.
        bare = _strip_dated_alias(_strip_bedrock_prefixes(model))
        if bare in _BEDROCK_GLOBAL_CRIS_MODELS:
            return _BEDROCK_REGIONAL_SURCHARGE
        return 1.0
    return 1.0


def context_window_for(model: str) -> int:
    """Total input tokens the model accepts in one request.

    Raises ``KeyError`` for unknown models — the tool-use loop's
    context-policy enforcement (truncate vs raise vs summarise) needs
    a definite number; an approximate fallback would silently mis-gate.

    Bedrock-prefixed identifiers (``us.anthropic.claude-opus-4-7``) are
    looked up by their bare name — context windows are identical to
    the direct-API form.
    """
    limits = resolve_model_limits(model)
    if limits is None:
        msg = f"context_window_for: unknown model {model!r}"
        raise KeyError(msg)
    return limits["max_context"]


def max_output_for(model: str) -> int:
    """Maximum tokens the model can emit in one response. Raises
    ``KeyError`` for unknown models — useful for capping ``max_tokens``
    request kwargs to a value the provider will accept.

    Bedrock-prefixed identifiers map to the bare name; output limits
    are identical to the direct-API form."""
    limits = resolve_model_limits(model)
    if limits is None:
        msg = f"max_output_for: unknown model {model!r}"
        raise KeyError(msg)
    return limits["max_output"]


def resolve_model_name(model: str) -> str:
    """Resolve ``"default"`` or a bare shorthand to the actual model name.

    Handles two cases:
      * ``"default"`` → the configured primary model name.
      * A bare tier-token like ``"haiku"`` / ``"opus"`` / ``"sonnet"`` →
        the full ``MODEL_LIMITS`` key whose hyphen-separated tokens
        contain the shorthand (unambiguous single-match only).

    Other model strings pass through unchanged.
    """
    if model == "default":
        try:
            from core.llm.config import _get_default_primary_model

            mc = _get_default_primary_model()
            if mc is not None and mc.model_name:
                return mc.model_name
        except (OSError, ValueError):
            # Unreadable / malformed models.json mid-resolution: the
            # literal "default" passes through to the caller's own
            # provider resolution.
            pass
        return model

    if MODEL_LIMITS.get(model) is not None:
        return model

    from core.security.llm_family import resolve_model_shorthand

    # No except here by design: resolve_model_shorthand raises
    # ValueError on an ambiguous shorthand ("haiku" matching two
    # configured models) so the operator can disambiguate, and
    # TypeError on a misrouted non-string — both are deliberate
    # fail-loud signals this wrapper used to swallow.
    resolved = resolve_model_shorthand(model, MODEL_LIMITS.keys())
    if resolved is not None:
        return resolved
    return model


def rpm_for(model: str, *, default: int = 0) -> int:
    """Requests-per-minute limit for *model*.

    Returns the conservative (lowest paid tier) RPM from ``MODEL_LIMITS``.
    ``0`` means no provider-enforced limit (local / self-hosted models,
    or unknown models when the caller passes ``default=0``).

    Bedrock-prefixed identifiers and dated aliases are normalised the
    same way as :func:`context_window_for`.  ``"default"`` is resolved
    to the actual primary model before lookup.
    """
    model = resolve_model_name(model)
    limits = resolve_model_limits(model)
    if limits is None:
        return default
    return limits.get("rpm", default)


def price_for(
    model: str,
    *,
    default: tuple[float, float] = (0.0, 0.0),
) -> tuple[float, float]:
    """Return ``(input_per_million_usd, output_per_million_usd)`` for ``model``.

    ``MODEL_COSTS`` is stored per-1K tokens for human readability; this
    helper converts to per-million which is the unit consumers (loop
    cost tracking, ``max_cost_usd`` enforcement) actually want.

    Bedrock-prefixed identifiers are looked up by their bare name via
    :func:`resolve_model_costs`, which applies the
    :func:`_bedrock_cost_multiplier` regional-CRIS ~10% surcharge over
    global / direct-API pricing.

    Unknown models return ``default`` rather than raising — the caller
    chooses between (a) soft warn + treat as $0 (cost tracking
    degrades cleanly, ``max_cost_usd`` cap effectively disabled) and
    (b) hard error by passing ``default=None`` and checking — but
    ``None`` isn't a valid tuple so callers wanting hard errors should
    test the return against ``(0.0, 0.0)`` and act accordingly.
    """
    cost = resolve_model_costs(model)
    if cost is None:
        return default
    return (
        cost["input"] * 1000.0,
        cost["output"] * 1000.0,
    )


# Catalog-miss fallback: the ONE per-1K-token average rate every config
# builder uses when a model id resolves to no ``MODEL_COSTS`` row.
# Config builders must not re-hardcode per-token prices — inline copies
# drifted into four contradictory values, one of them a stale legacy
# Opus rate ($15/$75 per MTok) that over-counted budgets 3×.
# Why not higher: the fallback only fires for catalog-miss models
# (typically a newly released mid-tier default); a frontier-priced
# fallback would spuriously trip ``max_cost_usd`` caps on cheap models.
# Why not lower: a near-zero fallback would book catalog-miss usage as
# almost free and effectively disable budget-cap enforcement.
FALLBACK_AVG_COST_PER_1K: float = 0.005


def avg_cost_per_1k(
    model: str,
    *,
    default_per_1k: float = FALLBACK_AVG_COST_PER_1K,
) -> float:
    """Average of the input/output per-1K USD rates for ``model``.

    The single source of truth for ``ModelConfig.cost_per_1k_tokens``
    construction. Resolution routes through :func:`resolve_model_costs`
    (canonical id-form chain, Bedrock regional surcharge). Catalog-miss
    models return ``default_per_1k`` — callers whose models are genuinely
    free (local Ollama) pass ``default_per_1k=0.0``; everything else keeps
    the shared :data:`FALLBACK_AVG_COST_PER_1K` so all providers price a
    catalog miss identically. A census test pins this: no other runtime
    module may hardcode per-token prices.
    """
    costs = resolve_model_costs(model)
    if not costs:
        return default_per_1k
    return (costs.get("input", 0.0) + costs.get("output", 0.0)) / 2.0


# Bare class-token fallback prices, USD per MILLION tokens (input, output).
# Class tokens ("opus") name a model family, not a catalog row, so
# ``price_for`` can't resolve them; consumers (cve-diff agent loop) try
# ``price_for`` first and fall back to this table for bare aliases.
# Single-homed here with ``MODEL_COSTS`` so a generation price change is
# one edit — a duplicated copy of this table once drifted to the legacy
# Opus $15/$75 rate and burned a cost budget at triple speed.
MODEL_CLASS_FALLBACK_PRICES_PER_MTOK: dict[str, tuple[float, float]] = {
    "opus": (5.0, 25.0),
    "sonnet": (3.0, 15.0),
    "haiku": (1.0, 5.0),
}


# Anthropic-specific cache pricing multipliers (vs base input rate).
# Two write durations exist: 5-minute (1.25×) and 1-hour (2×).
# Cache reads are 0.1× for legacy models; 0.05× for Opus/Sonnet 5.5,
# 0.025× for Fable/Mythos 5.1. The flat 0.1× below is conservative.
# Used by AnthropicToolUseProvider to compute cost when the response
# carries ``cache_creation_input_tokens`` / ``cache_read_input_tokens``.
ANTHROPIC_CACHE_WRITE_5M_MULTIPLIER = 1.25
ANTHROPIC_CACHE_WRITE_1H_MULTIPLIER = 2.0
ANTHROPIC_CACHE_READ_MULTIPLIER = 0.1
# Backward compat alias — most callers use the 5-minute default.
ANTHROPIC_CACHE_WRITE_MULTIPLIER = ANTHROPIC_CACHE_WRITE_5M_MULTIPLIER

# ---------------------------------------------------------------------------
# Data provenance — where MODEL_COSTS / MODEL_LIMITS values come from.
# Used by auto-refresh tooling to know which pages to scrape.
# ---------------------------------------------------------------------------
MODEL_DATA_SOURCES = {
    "anthropic": {
        "pricing": "https://platform.claude.com/docs/en/docs/about-claude/models/overview",
        "rate_limits": "https://platform.claude.com/docs/en/api/rate-limits",
        "rate_limit_tier": "Start",
    },
    "openai": {
        "pricing": "https://developers.openai.com/api/docs/models/all",
        "rate_limits": "https://developers.openai.com/api/docs/models/{model_id}",
        "rate_limit_tier": "Tier 1",
    },
    "gemini": {
        "pricing": "https://ai.google.dev/gemini-api/docs/pricing",
        "rate_limits": None,
        "rate_limit_tier": "operator-observed defaults",
    },
    "mistral": {
        "pricing": "https://mistral.ai/pricing/",
        "rate_limits": None,
        "rate_limit_tier": "operator-observed defaults",
    },
}
