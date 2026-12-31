#!/usr/bin/env python3
"""
RAPTOR Orchestrator — Phase 4 of the /agentic workflow.

Dispatches structured findings from Phase 3 for parallel vulnerability
analysis, exploit generation, patch creation, consensus, and retry.

Dispatch routing:
  - External LLM configured: parallel generate_structured() / generate()
  - No external LLM + claude on PATH: claude -p sub-agents (via cc_dispatch)
  - Neither: return None (manual review)

If external LLM fails entirely, falls back to CC dispatch automatically.
"""

import contextlib
import copy
import functools
import logging
import os
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from typing import Any

from core.reporting.formatting import format_elapsed as _format_elapsed
from core.reporting.outcome import Gap, failed_call, no_model_gap
from core.reporting.steps import RunSteps
from core.run.finding_status import read_verdict
from core.sandbox.errors import SandboxSetupError
from core.security.log_sanitisation import sanitise_for_terminal
from packages.llm_analysis.cc_dispatch import invoke_cc_simple
from packages.llm_analysis.finding_adapter import FindingAdapter

logger = logging.getLogger(__name__)

# Adaptive cutoff thresholds (percentage of max_cost_per_scan)
CUTOFF_SKIP_CONSENSUS = 0.70
CUTOFF_SKIP_EXPLOITS = 0.85
CUTOFF_SINGLE_MODEL = 0.95


class CostTracker:
    """Thread-safe cost tracking with adaptive budget cutoff.

    Aggregates costs from both LLMClient (external LLM) and CC subprocess
    results (claude -p envelope total_cost_usd). Provides budget-aware
    cutoff signals.
    """

    def __init__(self, max_cost: float = 0.0) -> None:
        self._lock = threading.RLock()  # Reentrant — get_summary calls _budget_ratio
        self._total_cost = 0.0
        self._total_tokens = 0
        self._thinking_tokens = 0
        self._max_cost = max_cost  # 0 = no limit
        self._per_model: dict[str, float] = {}

    def add_cost(self, model_name: str, cost: float, tokens: int = 0,
                 thinking_tokens: int = 0) -> None:
        """Record cost and tokens from any source (thread-safe)."""
        from core.llm.cost import sanitize_cost

        cost = sanitize_cost(cost)
        with self._lock:
            self._total_cost += cost
            self._total_tokens += tokens
            self._thinking_tokens += thinking_tokens
            self._per_model[model_name] = self._per_model.get(model_name, 0.0) + cost

    @property
    def total_cost(self) -> float:
        with self._lock:
            return self._total_cost

    @property
    def fraction_used(self) -> float:
        """Current spend as a fraction of the budget (0.0 when no
        budget is set).

        This is the surface duck-typed consumers probe —
        ``dataflow_validation._fraction_used`` gates skip-on-budget
        behaviour on it. Pre-fix CostTracker exposed only the private
        ``_max_cost`` and ``_budget_ratio``, so the probe found
        nothing, always computed 0.0, and the dataflow-validation
        budget gate never tripped.
        """
        return self._budget_ratio()

    def _budget_ratio(self) -> float:
        """Current spend as fraction of budget. 0 if no budget set."""
        if self._max_cost <= 0:
            return 0.0
        with self._lock:
            return self._total_cost / self._max_cost

    # ---- Deprecated budget-cutoff API ----
    #
    # These three predicates were the early per-phase cutoff
    # mechanism, replaced by `should_skip_phase` which lets each
    # caller specify its OWN cutoff via `task.budget_cutoff`. No
    # production code calls these methods anymore — only the
    # legacy tests in `test_orchestrator.py` still hit them.
    #
    # Pre-fix the methods sat undocumented in the class, looking
    # like usable API. New callers reading the class would have
    # adopted them and silently bypassed the per-task cutoff
    # configuration (CUTOFF_SKIP_CONSENSUS, CUTOFF_SKIP_EXPLOITS,
    # CUTOFF_SINGLE_MODEL are HARDCODED constants — non-
    # configurable, ignoring `--max-cost` percentages).
    #
    # Mark them deprecated via a DeprecationWarning so any future
    # surprise caller surfaces. Keep the implementations intact
    # for backwards-compat with the existing tests; remove in a
    # follow-up batch once the tests migrate to should_skip_phase.

    def should_skip_consensus(self) -> bool:
        import warnings
        warnings.warn(
            "should_skip_consensus is deprecated; use should_skip_phase "
            "with task.budget_cutoff instead",
            DeprecationWarning, stacklevel=2,
        )
        return self._budget_ratio() >= CUTOFF_SKIP_CONSENSUS

    def should_skip_exploits(self) -> bool:
        import warnings
        warnings.warn(
            "should_skip_exploits is deprecated; use should_skip_phase "
            "with task.budget_cutoff instead",
            DeprecationWarning, stacklevel=2,
        )
        return self._budget_ratio() >= CUTOFF_SKIP_EXPLOITS

    def should_single_model(self) -> bool:
        import warnings
        warnings.warn(
            "should_single_model is deprecated; use should_skip_phase "
            "with task.budget_cutoff instead",
            DeprecationWarning, stacklevel=2,
        )
        return self._budget_ratio() >= CUTOFF_SINGLE_MODEL

    def should_skip_phase(self, n_calls: int, model_name: str,
                          cutoff_ratio: float, phase_name: str,
                          is_cc: bool = False) -> bool:
        """Pre-check: would running this phase likely exceed the budget?

        Prevents starting a parallel dispatch that would be mostly cancelled
        by per-call cutoffs. Analysis dispatch never uses this (always runs).

        ``is_cc``: the phase dispatches via CC subprocess — estimate at
        the observed CC per-finding rate instead of an external-LLM
        token rate.
        """
        if self._max_cost <= 0:
            return False
        estimate = self.estimate_cost(n_calls, model_name=model_name,
                                      is_cc=is_cc)
        with self._lock:
            projected = self._total_cost + estimate
        if projected > self._max_cost * cutoff_ratio:
            logger.info("Skipping %s — estimated $%.2f "
                        "would push total to $%.2f (budget: $%.2f)",
                        phase_name, estimate, projected, self._max_cost)
            return True
        return False

    def estimate_cost(self, n_findings: int, n_consensus_models: int = 0,
                      model_name: str = "", is_cc: bool = False) -> float:
        """Estimate total cost before dispatch (informational).

        Uses MODEL_COSTS for external LLMs. CC agents are estimated at
        ~$0.20/finding based on observed costs (they read files and reason,
        consuming more tokens than a direct API call).
        """
        if is_cc:
            avg_cost = 0.20  # CC agents: observed ~$0.15-0.25/finding
        else:
            # Resolve through the canonical chain — a direct
            # MODEL_COSTS.get() misses dated-snapshot and Bedrock-form
            # ids and silently falls to the flat default, mis-driving
            # the budget phase gate in both directions.
            from core.llm.model_data import resolve_model_costs
            # Estimate ~2K input tokens + ~500 output tokens per analysis call
            rates = resolve_model_costs(model_name) if model_name else None
            if rates:
                # Catalog rows always carry both keys; the 0.0 defaults
                # only guard a malformed row — per-token prices are
                # single-homed in core.llm.model_data, never inlined here.
                avg_cost = (2.0 * rates.get("input", 0.0)) + (0.5 * rates.get("output", 0.0))
            else:
                avg_cost = 0.03  # Conservative default

        analysis_calls = n_findings
        consensus_calls = n_findings * n_consensus_models
        return (analysis_calls + consensus_calls) * avg_cost

    def get_summary(self) -> dict[str, Any]:
        with self._lock:
            summary = {
                "total_cost": round(self._total_cost, 4),
                "total_tokens": self._total_tokens,
                # An uncapped run uses +inf internally; JSON represents
                # its absent ceiling as null while enforcement stays unchanged.
                "max_cost": None if self._max_cost == float("inf") else self._max_cost,
                "budget_used_percent": round(self._budget_ratio() * 100, 1) if self._max_cost > 0 else 0,
                "cost_by_model": {k: round(v, 4) for k, v in self._per_model.items()},
            }
            if self._thinking_tokens > 0:
                summary["thinking_tokens"] = self._thinking_tokens
            return summary


def _snapshot_verdicts(
    results_by_id: dict[str, Any],
) -> dict[str, bool | None]:
    """Per-finding verdict snapshot for the reliability producers.

    Preserves abstention: a missing or ``None`` ``is_exploitable``
    (errored / refused / schema-nulled analysis) snapshots as ``None``
    so downstream producers exclude the non-vote — bool()-coercing at
    snapshot time silently wrote abstained primaries into the
    JUDGE_REVIEW / SELF_CONSISTENCY ledgers as "not exploitable"
    votes, poisoning outcomes against the judges who actually voted.
    Error records are excluded entirely (their verdict fields are
    never trusted).
    """
    from .tasks import primary_verdict_snapshot

    out: dict[str, bool | None] = {}
    for fid, r in results_by_id.items():
        if isinstance(r, dict) and "error" not in r:
            # Tri-state read of the analyst's OWN verdict: the
            # earliest override-stage snapshot when the cross-family
            # conservative override already mutated the field (this
            # helper runs AFTER that stage — reading the raw field
            # attributed the override to the primary analyst in the
            # JUDGE_REVIEW / SELF_CONSISTENCY ledgers), else
            # read_verdict — a junk shape snapshots as None too:
            # bool()-coercing it wrote a fabricated primary vote
            # into the ledgers (a phantom voter that could break a
            # genuine judge tie and mint a "correct" outcome for a
            # vote never cast).
            out[fid] = primary_verdict_snapshot(r)
    return out


def _cc_fallback_role_resolution(role_resolution: dict) -> dict:
    """Role resolution for the CC fallback dispatch.

    The CC dispatch_fn ignores the model parameter entirely, so the
    fallback must collapse the analysis-model list to the CC
    single-model shape — reusing the original resolution would fan out
    N duplicate ``claude -p`` subprocesses per finding (one per failed
    external model), each paying its own budget and timeout, and then
    spuriously trip the multi-model collapse warning.
    """
    return {
        **role_resolution,
        "analysis_models": [],
        "analysis_model": None,
    }


def _local_main_model(llm_config: Any | None, role_resolution: dict) -> Any | None:
    """The main or analysis model if it is a local one, else None."""
    from core.llm.egress import is_local_main_model

    for model in (getattr(llm_config, "primary_model", None),
                  role_resolution.get("analysis_model")):
        if is_local_main_model(model):
            return model
    return None


def _classify_absent_consensus(
    dispatch_records: list, spent_delta: float,
) -> tuple[bool, bool]:
    """Classify a consensus stage that produced no verdicts.

    Returns ``(budget_skipped, all_errored)``. The budget gate skips
    PRE-dispatch and returns ``[]`` with zero spend; any dispatch
    record at all (success, error, abort backfill) means calls were
    attempted, so the absence of consensus is all-errored. The spend
    delta alone under-detects: raised errors (bad key, provider
    outage) never book cost, so an all-raised stage leaves spend flat
    and would be mislabelled budget-skipped — telling the operator to
    raise the budget when the action is "fix the API failure".
    """
    if dispatch_records or spent_delta > 0:
        return False, True
    return True, False


def _panel_summary_parts(
    agreed: int, disputed: int, no_verdict: int,
    panel_verdict: int = 0,
) -> list[str]:
    """Human-readable parts for a review-panel (consensus / judge)
    summary line. The counts partition panels that RAN: an
    all-abstain panel resolves to "no-verdict" — neither agreed nor
    disputed — and omitting it made the printed line silently
    undercount panels that ran. A panel (consensus or judge) that
    voted on an abstained primary resolves to "panel-verdict" (there
    was no primary vote to agree with). Zero counts stay off the
    line."""
    parts: list[str] = []
    if agreed:
        parts.append(f"{agreed} agreed")
    if disputed:
        parts.append(f"{disputed} disputed")
    if no_verdict:
        parts.append(f"{no_verdict} no-verdict")
    if panel_verdict:
        parts.append(f"{panel_verdict} panel-verdict")
    return parts


def _count_panel_stamps(
    per_finding_results: list, field: str,
) -> dict[str, int]:
    """Count review-panel stage outcomes for one stamp field
    ("consensus" or "judge"). The four stamp values partition panels
    that RAN; both stages mint the same vocabulary, including
    "panel-verdict" for a panel that voted on an abstained primary,
    so one counter serves both summary lanes."""
    counts = {"agreed": 0, "disputed": 0,
              "no-verdict": 0, "panel-verdict": 0}
    for r in per_finding_results:
        stamp = r.get(field) if isinstance(r, dict) else None
        if stamp in counts:
            counts[stamp] += 1
    return counts


# Cost-prudent default when the primary is a metered cloud model and the
# operator did not specify --max-findings. Local primaries bypass this
# (free inference → analyse everything). Mirrors raptor_agentic.py's
# documented agentic default.
_CLOUD_DEFAULT_MAX_FINDINGS = 10


def _is_local_primary(llm_config: Any | None) -> bool:
    """True when the configured primary runs on a local inference server.

    Delegates to ``core.llm.egress.is_local_inference`` for the actual
    detection. Best-effort: any resolution failure returns False (keep
    the cost-prudent cloud default).
    """
    primary = getattr(llm_config, "primary_model", None)
    if primary is None:
        return False
    try:
        from core.llm.egress import is_local_inference
        return is_local_inference(
            getattr(primary, "provider", "") or "",
            getattr(primary, "api_base", None),
        )
    except Exception:  # noqa: BLE001 — detection is best-effort
        return False


def _resolve_auto_max_parallel(analysis_model_name: str) -> int:
    """Resolve ``max_parallel`` when the caller did not pin one.

    A named analysis model derives from its RPM/transport caps. The
    unnamed case is Claude Code CLI dispatch — every worker is a
    ``claude`` subprocess, so the claudecode worker ceiling applies
    (``tuning.json``'s ``max_llm_workers`` still wins), not a literal
    that silently drifts from the transport cap.
    """
    from core.llm.concurrency import derive_cc_max_workers, derive_max_workers
    if analysis_model_name:
        return derive_max_workers(analysis_model_name)
    return derive_cc_max_workers()


def resolve_max_findings(
    max_findings: int | None, llm_config: Any | None,
) -> int:
    """Turn the ``None`` / explicit-int from the CLI into a concrete cap.

    ``None`` (operator didn't specify) → provider-aware: local primary
    gets 0 (no cap, bound by the resource governor), cloud primary gets
    ``_CLOUD_DEFAULT_MAX_FINDINGS``. An explicit int passes through
    untouched.
    """
    if max_findings is not None:
        return max_findings
    if _is_local_primary(llm_config):
        return 0
    return _CLOUD_DEFAULT_MAX_FINDINGS


def _cap_findings(findings: list, max_findings: int) -> list:
    """Apply the max_findings cap, stamping the dropped tail with
    ``skipped_over_budget`` at skip time. The dicts are the prep
    report's own ``results`` entries, so the stamp survives into the
    merged report and readers see the specific reason instead of a
    generic post-hoc "skipped"."""
    if max_findings <= 0 or len(findings) <= max_findings:
        return findings
    from core.run.finding_status import SKIPPED_OVER_BUDGET, set_status
    for dropped in findings[max_findings:]:
        if isinstance(dropped, dict):
            set_status(
                dropped, SKIPPED_OVER_BUDGET,
                skip_reason="max_findings cap",
            )
    return findings[:max_findings]


def _finalize_results_for_emit(results: list) -> None:
    """Strip operator-internal fields + stamp explicit status on
    each per-finding record before it lands in
    ``orchestrated_report.json``. Mutates ``results`` in place.

    Two concerns:

    * ``repo_path`` is an absolute filesystem path on the operator's
      machine (``/home/alice/projects/my-target``,
      ``/tmp/raptor/foo``); stamping it onto each finding earlier in
      the pipeline (line ~303) is necessary for prompt builders,
      but leaking it into the persisted report exposes
      operator filesystem layout downstream (username, project
      naming, runner tmp-dir hierarchy). Strip AFTER all internal
      consumers have used it (judge, consensus, aggregation) and
      BEFORE save_json hits disk.
    * ``status`` is the QoL #19 canonical enum
      (``analysed`` / ``analysis_inconsistent`` / ``error`` /
      ``skipped_*``). Stamping it here lets on-disk readers
      (raptor_agentic summary, report renderers, future automation)
      consume positive status markers instead of detecting via
      null-fields. Derived from the per-finding shape via
      ``core.run.finding_status.derive_status`` — no fields
      invented; consumers that previously inferred from
      ``is_true_positive is None`` / ``self_contradictory`` /
      ``error`` keys now read ``status`` instead.

    Skipped variants (``skipped_over_budget``,
    ``skipped_duplicate``, etc.) are stamped by their respective
    producers (budget cap, dedup, binary-oracle) at skip time —
    this finaliser only handles the analysed / inconsistent /
    error cases that survive to the orchestrator emit.

    Extracted from the inline emit-time loop so it's unit-testable
    without driving the full orchestrate() dispatch path.

    Producer-stamped status (when a specific skip-reason or
    error-class producer set ``status`` explicitly upstream) is
    PRESERVED — derive's generic fallback would lose the
    specificity (``skipped_over_budget`` would become generic
    ``skipped``). Only stamp when status is absent or carries an
    unknown value (defensive against partial-write state from an
    older codebase variant).
    """
    from core.run.finding_status import ALL_STATUSES, derive_status
    for f in results:
        if isinstance(f, dict):
            f.pop("repo_path", None)
            existing = f.get("status")
            if existing not in ALL_STATUSES:
                f["status"] = derive_status(f)


def apply_run_limits(llm_config: Any, args: Any) -> None:
    """Set the limits for cost, time, calls and tokens that the user gave."""
    for option in ("max_cost_usd", "max_seconds", "max_calls", "max_tokens"):
        value = getattr(args, option, None)
        if value is not None:
            setattr(llm_config, option.removesuffix("_usd") + "_per_scan", value)


def build_llm_config_from_flags(
    *,
    models: list[str] | None = None,
    consensus: str | None = None,
    judge: str | None = None,
    aggregate: str | None = None,
    exploit: str | None = None,
    auto_detect: bool = True,
) -> Any | None:
    """Build an LLMConfig from CLI flags, shared by /agentic and /analyze.

    Args:
        models: List of analysis model names. Single entry = one primary.
            Multiple = multi-model mode (each independently analyses). When
            set, this is a GENERAL OVERRIDE: config-derived fallback / role
            defaults from models.json are suppressed, so only these models +
            any explicit --consensus/--judge/--aggregate are used (nothing
            cross-provider sneaks in from config).
        consensus: Blind second-opinion model name.
        judge: Non-blind review model name.
        aggregate: Final synthesis model name.
        exploit: Model for PoC/patch generation.
        auto_detect: Try env vars / models.json if no --model given.

    Returns LLMConfig or None if no model could be resolved.
    """
    from core.llm.config import (
        LLMConfig,
        _get_configured_models,
        _entry_auth_resolvable,
        _model_config_from_entry,
    )
    from core.llm.model_data import PROVIDER_ENV_KEYS
    from core.security.llm_family import (
        bare_model_id,
        provider_of,
        resolve_model_shorthand,
    )

    models = models or []
    llm_config = None

    def _resolve_model(name: str, role: str):
        # Operators may write any of ``--model claude-haiku-4-5``,
        # ``--model anthropic/claude-haiku-4-5``, or an aggregator
        # form like ``--model openrouter/anthropic/claude-haiku-4-5``;
        # ``models.json`` always stores the bare model under a
        # separate ``provider`` key. Compute provider via
        # ``provider_of`` (which peels aggregators) and bare model
        # via ``bare_model_id`` so all three forms collapse to the
        # same lookup. Leaving the prefix in the entry's ``model``
        # field would produce ``anthropic/anthropic/claude-haiku-4-5``
        # when downstream re-prepends the provider — the SDK ships
        # that to Anthropic which 404s as an unknown model.
        #
        # Shorthand pass first: bare tier tokens (``haiku`` / ``opus`` /
        # ``sonnet``) that don't parse as a real model id resolve to a
        # unique configured entry when possible, then re-enter the
        # provider-lookup path with the full name. Ambiguous shorthand
        # raises inside resolve_model_shorthand with the candidate
        # list. Missing shorthand returns None → falls through to the
        # existing loud-failure path unchanged.
        if provider_of(name) == "":
            # Pass only the canonical ``model`` field per configured
            # entry. The ``_configured_model`` alias is deliberately
            # excluded — including both would raise a false ambiguity
            # error when they're just two names for the same entry
            # (e.g. ``claude-haiku-4-5`` alias + ``claude-haiku-4-5-
            # 20251001`` canonical, both with token "haiku"). Operators
            # who want to select an entry by an alias-specific token
            # can pass the alias directly — the exact-match path below
            # handles that.
            configured_names = [
                cfg_entry.get("model") or ""
                for cfg_entry in _get_configured_models()
            ]
            resolved = resolve_model_shorthand(name, configured_names)
            if resolved is not None and resolved != name:
                # Substitute the resolved full name and continue. The
                # dated-snapshot lookup below still runs on the
                # resolved name, so an aggregator-hosted or Bedrock-
                # shaped configured model resolves correctly.
                name = resolved
        provider = provider_of(name)
        bare = bare_model_id(name)
        entry: dict[str, Any] = {"model": bare, "provider": provider, "role": role}
        matches = []
        for cfg_entry in _get_configured_models():
            # Match against either the resolved model name or the
            # operator's original alias. The Anthropic resolver
            # rewrites ``model`` to the dated snapshot and stashes
            # the alias in ``_configured_model``; without the alias
            # compare, an entry whose ``model`` is now
            # ``claude-haiku-4-5-20251001`` would miss ``--model
            # claude-haiku-4-5``. Gate by provider too so two
            # same-named entries under different providers don't
            # collide (e.g. ``ollama/llama-3`` vs ``openrouter/llama-3``).
            entry_provider = cfg_entry.get("provider") or provider_of(
                str(cfg_entry.get("model") or ""))
            if provider and entry_provider != provider:
                continue
            cfg_name = cfg_entry.get("model")
            cfg_alias = cfg_entry.get("_configured_model")
            if bare in (cfg_name, cfg_alias):
                matches.append(cfg_entry)
        # Key and endpoint always come from the same entry. When several
        # match, the first one that can authenticate wins.
        for match in matches or [{}]:
            pair = {field: match[field] for field in ("api_key", "api_base") if match.get(field)}
            mc = _model_config_from_entry(
                {**entry, "provider": provider or match.get("provider") or "", **pair})
            if _entry_auth_resolvable(mc):
                break
        if not _entry_auth_resolvable(mc):
            if not provider:
                # Unrecognizable name and no configured entry matched it by
                # name — fail loudly with the recognizable-id hint rather
                # than the unhelpful "Set ??? env var" path below.
                from core.security.llm_family import unknown_model_message
                print(f"\n  ✗ {unknown_model_message(name)}", file=sys.stderr)
                return None
            env_key = PROVIDER_ENV_KEYS.get(provider, "???")
            print(f"\n  ✗ No API key for --model {name}", file=sys.stderr)
            if any(match.get("api_base") for match in matches):
                print("  Its models.json entry has its own api_base. Add api_key to "
                      "that entry.", file=sys.stderr)
                return None
            print(f"  Set {env_key} or add the key to models.json", file=sys.stderr)
            return None
        return mc

    if models:
        primary_mc = _resolve_model(models[0], "analysis")
        if primary_mc:
            # Explicit --model is a GENERAL OVERRIDE over config-derived
            # defaults: construct with fallback_models=[] so the models.json /
            # env fallback + role models (e.g. a configured cross-provider
            # fallback, or a role="consensus" entry) do NOT load. Only the
            # explicit --model list (here) and explicit --consensus/--judge/
            # --aggregate flags (below) populate roles — nothing the operator
            # didn't ask for sneaks in, and an explicit single-provider --model
            # can never silently fall back cross-provider. Specialized
            # fast-tier models are still auto-seeded by __post_init__ from the
            # primary's OWN provider, so they stay same-provider (cheap).
            llm_config = LLMConfig(primary_model=primary_mc, fallback_models=[])
            # Pin the operator's --model process-wide so any sub-consumer
            # deep in the run that constructs ``LLMConfig()`` no-arg
            # honours the operator's choice instead of silently falling
            # through to a models.json-configured "thinking model".
            from core.llm.config import set_operator_primary_override
            set_operator_primary_override(primary_mc)
            for extra in models[1:]:
                mc = _resolve_model(extra, "analysis")
                if mc:
                    llm_config.fallback_models.append(mc)
    elif auto_detect:
        try:
            llm_config = LLMConfig()
        except Exception as exc:  # noqa: BLE001 — any other error means "no models"
            from core.llm.models_config_perm import WorldReadableModelsConfigError
            if isinstance(exc, (SystemExit, WorldReadableModelsConfigError)):
                raise  # The user's list of models is refused: Claude Code is no substitute.
            # Pre-fix this swallowed silently, leaving ``llm_config``
            # at its prior value (potentially None) and the next
            # code path crashed deeper without a breadcrumb. Log
            # the cause so operators can diagnose "missing models"
            # vs "malformed models.json" vs "init bug".
            from core.logging import get_logger as _get_logger
            _get_logger().warning(
                "LLMConfig auto-detect failed: %s — falling back "
                "to default (likely no models available)",
                exc,
                exc_info=True,
            )

    # Consensus auto-defaults are redundant with 3+ analysis models
    # — the analysis models already provide independent opinions.
    # Strip any auto-loaded consensus model from LLMConfig defaults
    # (models.json / env-var picks). The operator's EXPLICIT
    # --consensus flag is honored separately by the role-flag loop
    # below; an explicit flag means the operator wants that specific
    # model regardless of analysis-model count.
    n_analysis = len(models)
    if n_analysis >= 3 and llm_config and llm_config.fallback_models:
        llm_config.fallback_models = [
            m for m in llm_config.fallback_models if m.role != "consensus"
        ]

    role_flags = [
        ("consensus", consensus),
        ("judge", judge),
        ("aggregate", aggregate),
        ("exploit", exploit),
    ]
    has_role_flags = any(m for _, m in role_flags)
    if has_role_flags and not llm_config:
        print("\n  ⚠️  --consensus/--judge/--aggregate require a primary analysis model", file=sys.stderr)
        print("  Use --model MODEL, configure models.json, or set an API key env var", file=sys.stderr)
    if llm_config and has_role_flags:
        # Explicit operator role-flag overrides any auto-loaded model
        # for the same role. Without this strip, models.json /
        # provider-env defaults stack alongside the operator's
        # explicit pick (e.g. operator says `--consensus
        # claude-sonnet-4-6` but the auto-loader has already pinned
        # claude-haiku-4-5 as consensus → 2 consensus models in
        # fallback, neither cleanly attributable to operator intent).
        for role, model_name in role_flags:
            if not model_name:
                continue
            llm_config.fallback_models = [
                m for m in llm_config.fallback_models if m.role != role
            ]
            mc = _resolve_model(model_name, role)
            if mc:
                llm_config.fallback_models.append(mc)

    return llm_config


def build_sequential_llm_config(models: list[str], exploit: str | None) -> Any | None:
    """The LLMConfig for one finding after another, or None if a named model cannot be used."""
    from core.llm.task_types import TaskType

    config = build_llm_config_from_flags(models=models[:1], exploit=exploit)
    if config is None or not exploit:
        return config
    writers = [model for model in config.fallback_models if model.role == "exploit"]
    if not writers:
        return None
    # It writes code only and never stands in for the model that analyses.
    config.fallback_models = [model for model in config.fallback_models if model.role != "exploit"]
    config.specialized_models[TaskType.GENERATE_CODE] = writers[0]
    return config


def _attach_calibrated_aggregation(
    results_by_id: dict[str, Any],
) -> dict[str, Any]:
    """Run Dawid–Skene calibrated aggregation over the multi-model panel
    and attach the additive ``calibrated_aggregation`` field to each
    finding in ``results_by_id`` (Phase 3 of the calibrated-aggregation
    arc).

    Returns the run summary dict surfaced in
    ``orchestrated_report.json`` under
    ``orchestration.calibrated_aggregation``. Purely additive — it never
    alters ``is_exploitable`` or any existing field, and never raises:
    on any failure it returns ``{"failed": True, "error": ...}`` and
    logs a warning, so a broken D–S can't abort the orchestrator. The
    vote-based consensus pipeline (consensus.py) is unchanged; the
    posterior-weighted scorecard update is a deferred, measurement-gated
    follow-up.

    The conversion is atomic (review #4 on PR #793): all verdicts are
    serialised up front, so if ``verdict_to_json`` raises on one finding
    no finding is left half-written — the whole step fails cleanly.
    """
    calibrated_summary: dict[str, Any] = {"failed": False}
    try:
        from core.llm.multi_model.calibrated_aggregation import (
            calibrate_results,
            verdict_to_json,
        )
        verdicts = calibrate_results(results_by_id)
        n_ds = sum(
            1 for v in verdicts.values()
            if v.aggregation_method == "dawid_skene"
        )
        # Break the vote-fallback count down by reason rather than
        # reporting a bare total — an operator seeing "5 fell back"
        # can't tell single-model panels (expected) from
        # non-convergence (worth investigating).
        fallback_by_reason = Counter(
            v.aggregation_fallback_reason or "unspecified"
            for v in verdicts.values()
            if v.aggregation_method != "dawid_skene"
        )
        n_vote = sum(fallback_by_reason.values())
        # Convert ALL verdicts up front before mutating any finding. If
        # verdict_to_json raises on finding N, the comprehension aborts
        # before a single assignment, so no finding is left carrying the
        # field while its siblings don't. The second loop only does dict
        # assignment, which cannot raise.
        serialized = {
            fid: verdict_to_json(verdict)
            for fid, verdict in verdicts.items()
        }
        for fid, payload in serialized.items():
            primary = results_by_id.get(fid)
            if primary is not None:
                primary["calibrated_aggregation"] = payload
        breakdown = ", ".join(
            f"{n}× {reason}"
            for reason, n in sorted(fallback_by_reason.items())
        ) or "none"
        calibrated_summary.update({
            "dawid_skene": n_ds,
            "vote_fallback": n_vote,
            "fallback_by_reason": dict(fallback_by_reason),
            "total": len(verdicts),
        })
        logger.debug(
            "Calibrated aggregation: %d D–S, %d vote-fallback "
            "[%s] (%d total)",
            n_ds, n_vote, breakdown, len(verdicts),
        )
    except Exception as exc:
        # The feature is additive — if it fails for any reason we drop it
        # rather than abort the orchestrator. Record the failure in the
        # run summary (not just the log) so it is observable to operators
        # reading orchestrated_report.json.
        calibrated_summary = {
            "failed": True,
            "error": f"{type(exc).__name__}: {exc}",
        }
        logger.warning(
            "Calibrated aggregation failed; skipping: %s: %s",
            type(exc).__name__, exc, exc_info=True,
        )
    return calibrated_summary


def orchestrate(
    prep_report_path: Path,
    repo_path: Path,
    out_dir: Path,
    max_parallel: int = 0,
    max_findings: int | None = None,
    no_exploits: bool = False,
    no_patches: bool = False,
    llm_config: Any | None = None,
    block_cc_dispatch: bool = False,
    accept_weakened_defenses: bool = False,
    dataflow_validation_enabled: bool = True,
    deep_validate: bool = False,
    deep_validate_disabled: bool = False,
    deep_validate_budget: float = 0.60,
    allow_unreachable: bool = False,
    checklist: dict[str, Any] | None = None,
    rank_findings: bool = False,
    refusal: list[Gap] | None = None,
    steps: RunSteps | None = None,
) -> dict[str, Any] | None:
    """Orchestrate vulnerability analysis via external LLM or Claude Code.

    Called from raptor_agentic.py Phase 4. Dispatches findings for parallel
    analysis, runs structural grouping, and optionally runs consensus and
    group analysis.

    Dispatch routing:
    - llm_config provided (external LLM) -> parallel generate_structured()
    - llm_config None + claude on PATH -> claude -p sub-agents
    - Neither -> return None

    If external LLM dispatch fails entirely, falls back to CC dispatch.

    Args:
        prep_report_path: Path to autonomous_analysis_report.json from Phase 3.
        repo_path: Target repository path.
        out_dir: Output directory for orchestration results.
        max_parallel: Maximum concurrent agents (0 = auto from model RPM).
        max_findings: Cap on findings dispatched. An explicit int is
            honoured verbatim (> 0 caps; <= 0 = no cap). ``None`` (the
            default = "operator did not specify") resolves provider-aware:
            a LOCAL primary (ollama / loopback endpoint — free inference)
            gets NO cap (analyse everything, bound by the resource
            governor), a cloud primary keeps the cost-prudent default of 10.
        no_exploits: Skip exploit generation.
        no_patches: Skip patch generation.
        llm_config: LLMConfig for external LLM dispatch (None = CC only).
        block_cc_dispatch: If True and dispatch falls to the CC path
            (no external LLM), abort and return None instead of
            spawning claude -p sub-agents. Set when the target repo
            contains credential helpers in .claude/settings.json.
        accept_weakened_defenses: If True, allow PASSTHROUGH fallback when
            the model fails the envelope probe. If False (default), abort
            orchestration with a clear error instead of silently weakening.
        dataflow_validation_enabled: If True (default), run the
            dataflow validation pass after analysis, reconcile its
            downgrades after consensus/judge, and record its metrics in
            the merged report. If False, all three steps are skipped.
        deep_validate: Passed through to the validation pass —
            force-enable Tier 2/3 LLM-backed predicate generation
            (operator's --deep-validate).
        deep_validate_disabled: Passed through to the validation pass —
            hard opt-out from Tier 2/3 (--no-deep-validate); takes
            precedence over deep_validate.
        deep_validate_budget: Budget threshold for the validation pass:
            fraction of the total budget above which validation is
            skipped. Default 0.60.
        allow_unreachable: Operator's --allow-unreachable; threaded
            into AnalysisTask so the Stage C reachability text in the
            analysis prompt switches from "engagement required" to
            "informational only".
        checklist: Optional checklist dict; passed to the source_intel
            and flow-context pre-seed steps for per-finding prompt
            context. None ⇒ pre-seeding runs without checklist context.
        rank_findings: If True, reorder findings most-promising-first
            (listwise LLM ranking) before the max_findings cap and the
            budgeted analysis loop, so caps cut the least promising
            tail. The stage itself only reorders — but note that when
            a cap then truncates, ordering decides what the cap cuts,
            which is why the ranking prompt envelope treats finding
            text as untrusted (see core/llm/ranking.py).
        refusal: Receives the reason and the next step when no analysis
            could start, for the report of the caller.
        steps: Receives the steps that did not finish; the report is written
            with everything else. Without it the first failure is raised
            again after the report is written.

    Returns:
        Orchestrated report dict, or None if orchestration was skipped.
    """
    # Honesty fence for the LLM transcript seam: orchestrated dispatch
    # (external-LLM parallel AND the CC sub-agent path) constructs its
    # clients outside the record/replay seam. Under replay this
    # refuses (it would dispatch live+paid while the operator believes
    # the run is hermetic); under record it warns that the transcript
    # will under-record. Adoption requires per-task subject tags first
    # — positional replay is nondeterministic under parallel dispatch.
    from core.llm.transcript import fence_unadopted_dispatch
    fence_unadopted_dispatch(
        "orchestrated dispatch (packages/llm_analysis/orchestrator"
        ".orchestrate)",
    )

    # Load Phase 3 report
    from core.json import load_json
    try:
        report = load_json(prep_report_path, strict=True)
    except Exception as e:  # noqa: BLE001 — logged; any parse failure aborts Phase 4
        logger.error("Failed to read Phase 3 report: %s", e)
        print(f"\n  ✗ Failed to read analysis report: {sanitise_for_terminal(str(e), max_len=300)}", file=sys.stderr)
        return None
    if report is None:
        logger.error("Phase 3 report not found: %s", prep_report_path)
        print(f"\n  ✗ Phase 3 report not found: {prep_report_path}", file=sys.stderr)
        return None

    if report.get("mode") != "prep_only":
        logger.info("Phase 3 ran full analysis — orchestration not needed")
        return None

    def refuse(what: str, next_step: str, *, expected: bool = False) -> None:
        if refusal is not None:
            refusal.append(Gap(what, next_step, expected=expected))

    findings = report.get("results", [])
    # Chokepoint-suppressed prep records are RETAINED in the report
    # (explicit disqualifier with a stamped skip status, never a
    # silent drop) — but they are pre-refuted: dispatching them would
    # pay the LLM cost the chokepoint saved. Keep them out of the
    # dispatch set; they still reach the merged report via
    # _merge_results. Only an EXPLICIT stamped status counts here —
    # the derive fallback would misread every prep record as skipped.
    from core.run.finding_status import ALL_STATUSES, is_skipped
    findings = [
        f for f in findings
        if not (isinstance(f, dict)
                and f.get("status") in ALL_STATUSES
                and is_skipped(f))
    ]
    if not findings:
        print("\n  No findings to analyse")
        return None

    # Scorecard advisory — read-only surfacing of the per-model
    # reliability data the framework records on every run, at the
    # moment the resolved panel is about to spend. Never changes
    # routing; a fresh install (no sidecar / no history) prints
    # nothing. Best-effort by contract.
    if llm_config is not None:
        try:
            from core.llm.scorecard.advisory import (
                render_model_selection_advisory,
            )
            for _line in render_model_selection_advisory(llm_config):
                print(f"  {_line}")
        except Exception:  # noqa: BLE001 — advisory must never block dispatch
            logger.debug("scorecard advisory skipped", exc_info=True)

    # Reset the per-run defense telemetry singleton. The singleton
    # accumulates per-model counters (response shape, schema retries,
    # nonce-leak warnings) and is process-wide; without an explicit
    # reset here, a long-lived orchestrator (e.g. running back-to-back
    # via the supervisor or in test harnesses that re-invoke
    # orchestrate without process restart) would carry state from the
    # prior run into this one, mis-attributing counters and producing
    # one-shot warnings that wouldn't fire again until process restart.
    # Keep the call here (not at module import time) so callers that
    # construct their own DefenseTelemetry don't get clobbered.
    from core.security import prompt_telemetry as _pt
    _pt.defense_telemetry.reset()

    # Stamp repo_path so downstream prompt builders can resolve file paths.
    for f in findings:
        f.setdefault("repo_path", str(repo_path))

    # Phase D PR1: pre-seed source_intel for the target. One spatch
    # invocation now serves every memory-corruption finding's
    # evidence injection below (see source_intel_inject for
    # per-finding fan-out). Best-effort — failures collapse to
    # "no source_intel evidence this run" without affecting dispatch.
    def _preseed_source_intel() -> None:
        from packages.llm_analysis.source_intel_inject import (
            prepare_source_intel,
        )
        prepare_source_intel(repo_path, checklist=checklist)

    # Pre-seed flow traces (via the understand bridge's three-tier
    # discovery, anchored at this run's out_dir) + the checklist for
    # per-finding flow-trace / caller-call-site prompt context.
    def _preseed_flow_context() -> None:
        from packages.llm_analysis.flow_context_inject import (
            prepare_flow_context,
        )
        prepare_flow_context(
            repo_path, checklist=checklist, run_dir=out_dir,
        )

    # Pre-seed attached Ghidra databases (operator-registered .gpr
    # attachments on the active project) for per-finding RE context.
    # Cache-only on this auto path: the sandboxed import happened at
    # attach time, never unprompted at run start.
    def _preseed_ghidra() -> None:
        from packages.ghidra.context_inject import prepare_ghidra_context
        prepare_ghidra_context(repo_path, refresh=True)

    # The three pre-seeds are independent (disjoint lock-protected
    # caches: source-intel results, flow-trace bridge state, Ghidra
    # context) and only READ the shared checklist, so they run
    # concurrently instead of stacking their I/O/subprocess waits.
    # Worker count is structural — one per independent pre-seed, not a
    # tuning dimension: more workers would idle, fewer re-serializes
    # best-effort waits for no resource saving (each lane is one
    # mostly-blocking call).
    _preseed_lanes: tuple[tuple[str, Callable[[], None]], ...] = (
        ("source_intel", _preseed_source_intel),
        ("flow-context", _preseed_flow_context),
        ("ghidra", _preseed_ghidra),
    )
    with ThreadPoolExecutor(max_workers=len(_preseed_lanes)) as _preseed_pool:
        for _lane_name, _lane_fut in [
            (name, _preseed_pool.submit(fn)) for name, fn in _preseed_lanes
        ]:
            try:
                _lane_fut.result()
            except Exception as e:  # noqa: BLE001
                logger.debug("%s pre-seed failed (%s); continuing", _lane_name, e)

    # Optional rank-then-spend: reorder BEFORE the cap below so a
    # max_findings / max_cost truncation drops the least promising
    # tail rather than an arbitrary suffix of scan order.
    rank_cost = 0.0
    rank_model = ""
    if rank_findings:
        from packages.llm_analysis.rank_stage import (
            rank_findings_for_analysis,
        )
        findings, rank_cost, rank_model = rank_findings_for_analysis(
            findings, llm_config,
        )

    was_unspecified = max_findings is None
    max_findings = resolve_max_findings(max_findings, llm_config)
    if max_findings == 0 and was_unspecified:
        logger.info(
            "local primary: analysing all %d findings (no cap; bound by "
            "--max-seconds / --max-calls)", len(findings),
        )

    if max_findings > 0 and len(findings) > max_findings:
        logger.info("Capping at %d findings (of %d)", max_findings, len(findings))
        findings = _cap_findings(findings, max_findings)

    # Resolve model roles
    from core.llm.config import resolve_model_roles
    role_resolution: dict[str, Any] = {"analysis_model": None, "code_model": None,
                       "exploit_model": None, "consensus_models": [],
                       "judge_models": [], "aggregate_models": [],
                       "fallback_models": [], "analysis_models": []}
    if llm_config and llm_config.primary_model:
        role_resolution = resolve_model_roles(
            llm_config.primary_model,
            llm_config.fallback_models if hasattr(llm_config, 'fallback_models') else [],
        )

    # Cost tracking
    max_cost = getattr(llm_config, 'max_cost_per_scan', 0) if llm_config else 0
    cost_tracker = CostTracker(max_cost=max_cost or 0)
    if rank_cost:
        cost_tracker.add_cost(rank_model or "ranking", rank_cost)

    # Print dispatch info
    n_consensus = len(role_resolution.get("consensus_models", []))
    n_judge = len(role_resolution.get("judge_models", []))
    n_aggregate = len(role_resolution.get("aggregate_models", []))
    analysis_model = role_resolution.get("analysis_model")
    analysis_model_name = analysis_model.model_name if analysis_model else ""
    is_cc_dispatch = not (llm_config and llm_config.primary_model)

    if max_parallel <= 0:
        from core.llm.concurrency import (
            emit_llm_sibling_banner,
            read_tuning_llm_account_posture,
        )
        max_parallel = _resolve_auto_max_parallel(analysis_model_name)
        posture = read_tuning_llm_account_posture()
        logger.info(
            "auto workers: model=%s posture=%s → max_parallel=%d",
            analysis_model_name or "(cc)", posture, max_parallel,
        )
        # Sibling observation: an honest banner about who else is on
        # the account right now — a heuristic, never a gate, and
        # contained (a poisoned sibling must not abort startup).
        emit_llm_sibling_banner(posture, max_parallel,
                                self_run_dir=out_dir, log=logger)
    analysis_models_all = role_resolution.get("analysis_models", [])
    n_analysis = len(analysis_models_all)
    if n_analysis > 1:
        model_label = ", ".join(m.model_name for m in analysis_models_all)
    else:
        model_label = analysis_model_name or ("Claude Code" if is_cc_dispatch else "unknown")
    n = len(findings)
    extras = []
    if n_analysis > 1:
        extras.append(f"{n_analysis} models")
    if n_consensus:
        extras.append(f"{n_consensus} consensus")
    if n_judge:
        extras.append(f"{n_judge} judge")
    if n_aggregate:
        extras.append(f"{n_aggregate} aggregate")
    extra_str = f" ({', '.join(extras)})" if extras else ""
    print(f"\n  {n} finding{'s' if n != 1 else ''} → {model_label}{extra_str}")

    # Best-effort ETA line — estimate_from_scorecard returns None on
    # every internal failure (missing/corrupt scorecard, too little
    # history) and format_estimate maps None to "", so no suppression
    # is needed: anything raising here is a wiring bug that should
    # surface, not stall silently.
    from core.run.estimator import estimate_from_scorecard, format_estimate
    _sc_est = estimate_from_scorecard(
        analysis_model_name or "", n, max_parallel=max_parallel,
    )
    _sc_line = format_estimate(_sc_est)
    if _sc_line:
        print(f"  {_sc_line}")

    # --- Build dispatch callable ---
    from core.security.prompt_defense_profiles import (
        CONSERVATIVE,
        PASSTHROUGH,
        get_profile_for,
    )
    from core.security.prompt_telemetry import defense_telemetry
    from packages.llm_analysis.dispatch import DispatchResult, dispatch_task
    from packages.llm_analysis.tasks import (
        AggregationTask,
        AnalysisTask,
        ConsensusTask,
        CrossFamilyCheckTask,
        ExploitTask,
        GroupAnalysisTask,
        JudgeTask,
        PatchTask,
        RetryTask,
    )

    dispatch_mode = "none"
    dispatch_fn = None
    start_time = time.monotonic()

    # Bound across both dispatch modes so the merged-dict construction
    # below can read ``client.short_circuits`` without NameError on
    # the CC paths (where it stays None and the count is 0).
    client = None

    if llm_config and llm_config.primary_model:
        # External LLM: dispatch via generate_structured/generate
        from core.llm.client import LLMClient
        client = LLMClient(llm_config)
        if rank_cost:
            # Pre-charge the rank spend against this client's budget:
            # the LLMClient budget gate is instance-local, and without
            # this the operator's --max-cost would bound the ranking
            # client and the analysis client independently.
            client.total_cost += rank_cost

        # Multi-model duplicate guard: when a primary model fails and
        # the client silently falls back, the fallback target may
        # already be one of the OTHER active analysis models — and the
        # multi-model panel collapses to duplicate analysed_by entries
        # (e.g. ``[pro, flash]`` becomes ``[flash, flash]`` if pro
        # falls back to flash). Pass the names of all active analysis
        # models to the client so it skips them as fallback targets
        # for any one dispatch. Other fallback targets (cross-family
        # resilience) still work normally.
        _active_analysis_names = {
            m.model_name for m in role_resolution.get("analysis_models", [])
            if m and getattr(m, "model_name", None)
        }

        def dispatch_fn(prompt, schema, system_prompt, temperature, model):
            other_active = _active_analysis_names - {model.model_name}
            if schema:
                response = client.generate_structured(
                    prompt=prompt, schema=schema, system_prompt=system_prompt,
                    model_config=model, temperature=temperature,
                    exclude_fallback_to=other_active,
                )
                result = response.result
                quality = 1.0
                if isinstance(result, dict) and "error" not in result:
                    from core.llm.response_validation import (
                        validate_structured_response,
                    )
                    validated = validate_structured_response(result, schema)
                    result = validated.data
                    quality = validated.quality
                return DispatchResult(
                    result=result, cost=response.cost,
                    tokens=response.tokens_used, model=response.model,
                    duration=response.duration, quality=quality,
                    resolved_model=response.resolved_model,
                    # getattr: StructuredResponse doesn't carry the
                    # field yet — wired here so the tracker's
                    # thinking-token telemetry fires as soon as the
                    # provider layer surfaces it.
                    thinking_tokens=getattr(
                        response, "thinking_tokens", 0,
                    ) or 0,
                )
            response = client.generate(
                prompt=prompt, system_prompt=system_prompt,
                model_config=model, temperature=temperature,
                exclude_fallback_to=other_active,
            )
            return DispatchResult(
                result={"content": response.content}, cost=response.cost,
                tokens=response.tokens_used, model=response.model,
                duration=response.duration,
                resolved_model=response.resolved_model,
                thinking_tokens=getattr(
                    response, "thinking_tokens", 0,
                ) or 0,
            )

        dispatch_mode = "external_llm"
    else:
        # CC: dispatch via claude -p subprocess
        if block_cc_dispatch:
            print("\n  ✗ CC dispatch blocked — target repo contains credential helpers in .claude/settings.json", file=sys.stderr)
            print("  Use an external LLM (GEMINI_API_KEY, OPENAI_API_KEY) or remove the helpers to enable CC dispatch", file=sys.stderr)
            refuse("the project contains credential helpers in .claude/settings.json, "
                   "so Claude Code was not started in it.",
                   "Use a model with an API key (for example OPENAI_API_KEY), or remove the helpers "
                   "from the project, and run the command again.")
            return None

        from core.llm.cc_adapter import no_claude, resolve_claude_cli
        claude_bin = resolve_claude_cli()
        if not claude_bin:
            if os.getenv("CLAUDECODE") and not no_claude():
                # The session that started this run is the model: it reads the
                # prepared findings itself.
                print("\n  Findings are prepared for analysis in this Claude Code session.")
                refuse("prepared for analysis in this Claude Code session.",
                       f"Ask Claude to analyse the findings in {prep_report_path}.", expected=True)
                return None
            gap = no_model_gap()
            print(f"\n  ✗ The findings are not analysed: {gap.what}\n  {gap.next_step}", file=sys.stderr)
            refuse(gap.what, gap.next_step)
            return None

        def dispatch_fn(prompt, schema, system_prompt, temperature, model):
            # Route the system prompt through CC's dedicated
            # system-prompt channel (CCDispatchConfig.system_prompt).
            # Pre-fix it was folded into the user prompt via stdin,
            # regressing the documented trust separation — operator
            # instructions and finding-derived content arrived on the
            # SAME channel from the model's perspective.
            return invoke_cc_simple(prompt, schema, repo_path, claude_bin,
                                    out_dir, system_prompt=system_prompt)

        dispatch_mode = "cc_dispatch"

    # --- Canary probe: verify model handles the defense envelope ---
    # Multi-model: probe each analysis model; use strictest compatible profile.
    profile = CONSERVATIVE
    _models_to_probe = analysis_models_all if len(analysis_models_all) > 1 else (
        [analysis_model] if analysis_model else []
    )
    _probe_failed = False
    if dispatch_fn and _models_to_probe:  # type: ignore[truthy-function]
        from core.security.envelope_probe import probe_envelope_compatibility
        # Per-model profile collection. Pre-fix the outer `profile`
        # was set ONCE to the primary's profile and used unchanged
        # for all models; with `--analysis-models claude-opus,gpt-4`
        # the GPT-4 dispatches received an ANTHROPIC_CLAUDE-shaped
        # envelope (different `tag_style`, different defence
        # layers GPT-4 isn't validated against). Collect each
        # probed profile and intersect at the end so AnalysisTask
        # uses the common ground all models passed.
        _probed_profiles: list = []
        # Pre-fix the loop did `if not probe_result.compatible:
        # _probe_failed = True; break`. The break terminated the
        # probe walk on the FIRST failure, so any later models in
        # the list were never probed and never had their probe
        # result recorded in `defense_telemetry`.
        #
        # Two consequences:
        #
        #   (1) Telemetry shows N=1 probe failures attributable to
        #       the first-failed model, even though the SECOND
        #       and THIRD models might also be incompatible. The
        #       operator-facing scorecard then misattributes
        #       reliability across the model fleet.
        #
        #   (2) The intersection of compatible profiles
        #       (`_intersect_profiles(_probed_profiles)` below)
        #       only sees the models BEFORE the first failure. If
        #       the eventual decision is "accept weakened
        #       defences", the intersected profile reflects an
        #       incomplete picture of the model fleet's
        #       compatibility.
        #
        # Run all probes, record telemetry for every model.
        # `_probe_failed` flips True if ANY model fails (any-fail
        # gate, same semantics as before). Only successful probes
        # contribute to `_probed_profiles`.
        # Track which models specifically failed the probe so the
        # PASSTHROUGH override (if accepted) records the right
        # model names. Pre-fix `defense_telemetry.record_weakened_
        # override(analysis_model_name, ...)` always recorded
        # under the PRIMARY's name — even when the failing model
        # was a secondary (e.g. --model claude-opus,gpt-4 with
        # gpt-4 failing). Operators reading the scorecard saw
        # claude-opus credited with the override when claude-opus
        # actually probed clean.
        _failed_probe_models: list = []
        _failed_calls: list[str] = []  # no answer at all, so nothing is known about the defences

        def _run_probe(
            _pm: Any,
        ) -> tuple[str, Any, Any, RuntimeError | None]:
            _pn = _pm.model_name if hasattr(_pm, "model_name") else str(_pm)
            _pp = get_profile_for(_pn)
            try:
                _pr = probe_envelope_compatibility(
                    _pm, _pp, dispatch_fn, strict=True,
                )
            except RuntimeError as _pe:
                return _pn, _pp, None, _pe
            return _pn, _pp, _pr, None

        # The probes are independent LLM calls (one per model); run
        # them concurrently and fold the outcomes in ORIGINAL model
        # order so telemetry records and the profile intersection stay
        # identical to the serial walk. Ceiling: the already-resolved
        # max_parallel (this run's LLM concurrency ceiling) — a probe
        # is a real dispatch and must not exceed what analysis
        # dispatch itself is allowed.
        _probe_workers = max(1, min(len(_models_to_probe), max_parallel))
        with ThreadPoolExecutor(max_workers=_probe_workers) as _probe_pool:
            _probe_outcomes = list(
                _probe_pool.map(_run_probe, _models_to_probe),
            )
        for _pname, _pprofile, probe_result, _probe_err in _probe_outcomes:
            if _probe_err is not None:
                defense_telemetry.set_probe_result(_pname, False)
                _probe_failed = True
                _failed_probe_models.append((_pname, str(_probe_err)))
                if _probe_err.__cause__ is not None:
                    _failed_calls.append(str(_probe_err.__cause__) or type(_probe_err.__cause__).__name__)
                continue
            defense_telemetry.set_probe_result(_pname, probe_result.compatible)
            if not probe_result.compatible:
                _probe_failed = True
                _failed_probe_models.append((_pname, probe_result.error))
                # Every model keeps its own telemetry record even when
                # an earlier one already failed.
                continue
            _probed_profiles.append(_pprofile)
        # Intersect profiles for multi-model — AND every boolean
        # so any model that lacks a defence layer disables it
        # globally, matching the comment's "strictest COMPATIBLE
        # profile" semantics.
        if not _probe_failed and _probed_profiles:
            profile = _intersect_profiles(_probed_profiles)
        if _probe_failed:
            # `_failed_probe_models` is guaranteed non-empty here:
            # both code paths that set `_probe_failed=True` (the
            # `except RuntimeError` branch and the
            # `not probe_result.compatible` branch) also append to
            # this list. `probe_result` itself is None when a model
            # raised RuntimeError (the strict-mode path), so refer
            # to `_failed_probe_models` instead.
            # Probe error strings can quote provider/model-authored
            # bytes — escape + bound before the stderr banners below.
            _fail_summary = sanitise_for_terminal("; ".join(
                f"{_m}={_e}" for _m, _e in _failed_probe_models
            ), max_len=512)
            if not accept_weakened_defenses and len(_failed_calls) == len(_failed_probe_models):
                gap = failed_call(_failed_calls[0])
                names = sanitise_for_terminal(", ".join(str(name) for name, _ in _failed_probe_models), max_len=120)
                print(f"\n  ✗ {names}: {gap.what}", file=sys.stderr)
                refuse(f"{gap.what.removesuffix('.')}, for {names}.", gap.next_step)
                return None
            if not accept_weakened_defenses:
                print(f"\n  ✗ Envelope probe failed for {model_label}: {_fail_summary}", file=sys.stderr)
                print("  The model cannot honour the defence envelope — aborting.", file=sys.stderr)
                print("  To proceed with weakened defences, re-run with --accept-weakened-defenses", file=sys.stderr)
                refuse(f"the model {sanitise_for_terminal(model_label, max_len=120)} failed the check "
                       f"that it keeps project text apart from instructions ({_fail_summary[:200]}).",
                       "Try another model with --model. If the message names a connection or key fault, "
                       "correct that first.")
                return None
            from core.security.rule_of_two import (
                NonInteractiveError,
                require_interactive_for_weakened_defenses,
            )
            try:
                require_interactive_for_weakened_defenses()
            except NonInteractiveError as e:
                print(f"\n  ✗ {e}", file=sys.stderr)
                refuse(f"{e}.", "Run the command in a terminal, or try another model with --model.")
                return None
            profile = PASSTHROUGH
            # Record the override against EACH failing model with
            # ITS OWN error message — not the primary's name with
            # whatever happened to be the last probe_result.
            # Multi-model runs where a secondary failed now show
            # the secondary in the scorecard, matching reality.
            for _fmname, _ferr in _failed_probe_models:
                defense_telemetry.record_weakened_override(_fmname, _ferr)
                logger.warning(
                    "Operator accepted weakened defenses for %s (probe error: %s)",
                    _fmname, _ferr,
                )
            print(f"\n  ⚠️  Defence warning: envelope probe failed for {model_label}", file=sys.stderr)
            print("  Running with reduced defences (--accept-weakened-defenses)", file=sys.stderr)
            print(f"  Reason: {_fail_summary}", file=sys.stderr)
            print("  Model-independent floor still applies (autofetch redaction,"
                  " control-char sanitisation, role separation)\n", file=sys.stderr)

    # --- Per-finding analysis ---
    results_by_id: dict[str, Any] = {}
    # Fast-tier scorecard prefilter — only wires up on the external-LLM
    # path because the cheap call uses ``client.generate_structured``
    # which the CC-prep / CC-fallback paths don't drive. Returns a
    # short-circuit FP result on trusted cells so the full ANALYSE
    # call is skipped; bumps ``client.short_circuits`` so /agentic
    # surfaces the savings count.
    prefilter_fn = None
    pending_fp_claims: dict[str, dict] = {}
    if dispatch_mode == "external_llm":
        # Memoized per finding: dispatch fans out (model x finding)
        # work items, but the cheap FP check is model-independent —
        # see make_prefilter_fn for the dedupe contract.
        from packages.llm_analysis.prefilter import make_prefilter_fn
        # repo threads the ORCHESTRATOR-resolved target into the
        # scorecard's target-diversity gate — not the findings'
        # stamped repo_path field, which a prep report could carry
        # pre-filled (the setdefault stamp above keeps an existing
        # value, so that field is prep-report-controlled).
        prefilter_fn = make_prefilter_fn(
            client, pending_claims=pending_fp_claims, repo=repo_path,
        )

    own_steps = steps is None
    steps = steps or RunSteps()
    refusals: list[SandboxSetupError] = []
    analysis_results = dispatch_task(
        AnalysisTask(profile=profile, allow_unreachable=allow_unreachable),
        findings, dispatch_fn, role_resolution,
        results_by_id, cost_tracker, max_parallel,
        prefilter_fn=prefilter_fn, refusals=refusals,
    )

    # Adjudicate the fall-through cheap "clear_fp" claims against the
    # full verdicts so agentic:<rule_id> cells accumulate trust and
    # should_short_circuit can ever leave learning mode.
    if pending_fp_claims:
        try:
            from packages.llm_analysis.prefilter import (
                record_prefilter_outcomes,
            )
            record_prefilter_outcomes(
                client, pending_fp_claims, analysis_results,
                repo=repo_path,
            )
        except Exception:
            logger.debug("prefilter outcome recording failed",
                         exc_info=True)

    # Fallback: if external LLM failed entirely, try CC
    if (dispatch_mode == "external_llm"
            and not refusals
            and analysis_results
            and all("error" in r for r in analysis_results)):
        from core.llm.cc_adapter import resolve_claude_cli
        claude_bin = resolve_claude_cli()
        from core.llm.config import why_not_claude_code
        kept_local = why_not_claude_code(
            _local_main_model(llm_config, role_resolution)) if claude_bin else ""
        if kept_local:
            print(f"\n  ✗ The analysis failed. {kept_local}", file=sys.stderr)
        elif claude_bin:
            print("\n  ⚠️  All external LLM calls failed — falling back to Claude Code", file=sys.stderr)
            dispatch_mode = "cc_fallback"

            def dispatch_fn(prompt, schema, system_prompt, temperature, model):
                # Same dedicated system-prompt channel as the primary
                # CC dispatch path above — never fold into user content.
                return invoke_cc_simple(prompt, schema, repo_path, claude_bin,
                                        out_dir, system_prompt=system_prompt)

            # Carry the per-model intersected profile into the
            # CC-fallback AnalysisTask. Pre-fix `AnalysisTask()`
            # (no kwargs) used the default CONSERVATIVE profile,
            # silently losing the defences the prior probe phase
            # had validated for the actual model being dispatched.
            # Most CC sub-agents are Claude → ANTHROPIC_CLAUDE
            # (datamarking + base64_code enabled) so the fallback
            # path was running with weaker defences than the
            # primary path even though the same Claude model was
            # behind it.
            # Collapse the role resolution to the CC single-model
            # shape — see _cc_fallback_role_resolution.
            cc_role_resolution = _cc_fallback_role_resolution(
                role_resolution,
            )
            analysis_results = dispatch_task(
                AnalysisTask(profile=profile, allow_unreachable=allow_unreachable),
                findings, dispatch_fn, cc_role_resolution,
                results_by_id, cost_tracker, max_parallel, refusals=refusals,
            )
            # Downstream stages (multi-model correlation, collapse
            # detection) must see the single-contributor reality of
            # the fallback, not the external panel that never ran.
            role_resolution = cc_role_resolution

    for refused in refusals:
        steps.record("The analysis of the findings", refused,
                     effect="Findings without an answer are listed as not analysed.")

    steps.answers = results_by_id

    # Index results for downstream tasks
    # Multi-model: multiple results per finding — pick best as primary,
    # attach all per-model analyses for correlation.
    _multi_results: dict[str, list[dict]] = {}
    for r in analysis_results:
        fid = r.get("finding_id")
        if fid:
            _multi_results.setdefault(fid, []).append(r)

    n_analysis_models = len(role_resolution.get("analysis_models", []))
    findings_by_id = {f.get("finding_id"): f for f in findings if f.get("finding_id")}
    _finding_adapter = FindingAdapter()
    for fid, model_results in _multi_results.items():
        if len(model_results) == 1:
            primary = model_results[0]
        else:
            primary = _finding_adapter.select_primary_with_error_fallback(model_results)
            primary["multi_model_analyses"] = [
                _finding_adapter.extract_analysis_record(
                    r, r.get("analysed_by", "?"),
                )
                for r in model_results
            ]
        source = findings_by_id.get(fid, {})
        for key in ("rule_id", "file_path", "start_line", "message"):
            if key not in primary and source.get(key) is not None:
                primary[key] = source.get(key)
        results_by_id[fid] = primary

    # Calibrated aggregation (Dawid–Skene) — Phase 3. Attaches the
    # additive per-finding ``calibrated_aggregation`` field and returns
    # the run summary surfaced in orchestrated_report.json. Extracted to
    # a helper so the success and failure paths are unit-testable without
    # booting the full orchestrate() machinery (review #5 on PR #793).
    calibrated_summary = _attach_calibrated_aggregation(results_by_id)

    # Multi-model collapse detection. The exclude_fallback_to guard above
    # prevents most cases where a primary's failure routes silently into
    # another active analysis model. The corner case it doesn't catch:
    # multiple primaries failing concurrently and converging on the same
    # external fallback (e.g., both pro and flash falling back to haiku).
    # Surface that here so operators don't silently get a single-model
    # result labelled as multi-model.
    if n_analysis_models > 1:
        collapsed = _detect_multi_model_collapse(results_by_id, n_analysis_models)
        if collapsed:
            logger.warning(
                "Multi-model collapse: %s/%s finding(s) had fewer than %s distinct contributors. Likely caused by silent fallback during model failure. First few: %s", len(collapsed), len(results_by_id), n_analysis_models, collapsed[:3]
            )

    # --- IRIS-style dataflow validation (opt-in via --validate-dataflow) ---
    # For Semgrep findings where the LLM claimed a dataflow path but no
    # CodeQL evidence backs it, generate a CodeQL query via
    # hypothesis_validation and run it against the project's database.
    # Validation is NON-DESTRUCTIVE here — it records a recommendation
    # but does not mutate is_exploitable. The reconciliation step at the
    # end of orchestration applies the downgrade after consensus / judge
    # have had their say. This keeps consensus blind to validation's
    # signal and preserves the independence of multi-model voting.
    #
    # For correlated-error reasons, the helper prefers a different model
    # family from the analysis model (cross-family) when one is available.
    validation_metrics: dict[str, Any] | None = None
    if dataflow_validation_enabled:
        from packages.llm_analysis.dataflow_validation import run_validation_pass
        validation_metrics = steps.run("The data flow check", lambda: run_validation_pass(
            findings=findings,
            results_by_id=results_by_id,
            out_dir=out_dir,
            repo_path=repo_path,
            dispatch_fn=dispatch_fn,
            analysis_model=analysis_model,
            role_resolution=role_resolution,
            dispatch_mode=dispatch_mode,
            cost_tracker=cost_tracker,
            cross_family_resolver=partial(_resolve_cross_family_checker, llm_config=llm_config),
            budget_threshold=deep_validate_budget,
            deep_validate=deep_validate,
            deep_validate_disabled=deep_validate_disabled,
        ), effect="Findings it did not reach keep the answer of the analysis, unconfirmed.")
        if validation_metrics is None:
            logger.info("dataflow validation skipped: mode/db unavailable")
            print("\n  Dataflow validation skipped (no usable CodeQL DB)")
        elif validation_metrics.get("n_validated", 0):
            print(
                f"\n  Dataflow validation: "
                f"{validation_metrics['n_validated']} validated"
                + (
                    f", {validation_metrics['n_cache_hits']} cache hits"
                    if validation_metrics.get("n_cache_hits") else ""
                )
                + (
                    f", {validation_metrics['n_recommended_downgrades']} flagged for downgrade"
                    if validation_metrics.get("n_recommended_downgrades") else ""
                )
            )

    # --- Pipeline flow (maps to exploitation-validator stages) ---
    # Stage E (binary feasibility) runs in Phase 0 if --binary provided.
    # Its results are in finding["feasibility"] and included in the prompt.
    #
    # AnalysisTask (above)  → Stages A-D: is this real? how exploitable?
    # DataflowValidation    → IRIS: refute hallucinated dataflow claims
    # CrossFamilyCheckTask  → Re-check suspicious responses via different family
    # RetryTask             → Stage F: self-contradiction check + retry
    # ConsensusTask         → Second model votes (if configured)
    # ExploitTask/PatchTask → Generate code (only for final-verdict exploitable)
    # GroupAnalysisTask     → Cross-finding patterns

    # Multi-model correlation (pure Python, no LLM) — precompute
    # FIRST so downstream stages (cross-family check, retry,
    # consensus, judge) can SEE the multi-model agreement signal
    # when making their own decisions. Pre-fix correlation ran
    # AFTER all those stages, meaning their inputs reflected only
    # primary-model verdicts and they couldn't tell whether their
    # incoming finding was a unanimous-positive (high confidence,
    # less critique needed) vs disputed (high confidence, more
    # scrutiny warranted). Correlation is also re-applied as
    # confidence_signals onto results_by_id here so e.g.
    # CrossFamilyCheckTask.select_items can prefer disputed
    # findings when budgeting its picks.
    #
    # NOTE: correlation is recomputed at the end (line ~692) too,
    # because consensus/retry update the per-model verdicts and
    # the final report should reflect post-pipeline state. The
    # PRECOMPUTE here is for input to downstream stages; the
    # POST-COMPUTE is for output to operators.
    early_correlation = None
    if n_analysis_models > 1:
        from packages.llm_analysis.correlation import correlate_results
        early_correlation = correlate_results(results_by_id)
        for fid, signal in early_correlation.get("confidence_signals", {}).items():
            if fid in results_by_id:
                results_by_id[fid]["multi_model_confidence"] = signal

    # Cross-family re-check: suspicious responses (low quality / nonce leaked)
    # re-dispatched through a model from a different training lineage.
    if dispatch_mode == "external_llm" and analysis_model:
        checker_model = _resolve_cross_family_checker(
            analysis_model, role_resolution, llm_config,
        )
        if checker_model:
            checker_name = checker_model.model_name
            checker_profile = get_profile_for(checker_name)
            steps.run("The check by a model of another maker", lambda: dispatch_task(
                CrossFamilyCheckTask(
                    checker_model=checker_model,
                    results_by_id=results_by_id,
                    profile=checker_profile,
                ),
                findings, dispatch_fn, role_resolution,
                results_by_id, cost_tracker, max_parallel,
            ))
        else:
            # No cross-family checker could be resolved — commonly an
            # all-same-lineage roster (e.g. every model served through
            # one local provider). Say so rather than skipping silently:
            # the cross-family re-check is simply not running this pass.
            logger.warning(
                "Cross-family re-check skipped for primary %s — no "
                "different-lineage checker available among configured "
                "models or auto-detect. Suspicious responses will not get "
                "an independent-lineage second opinion this run.",
                analysis_model.model_name,
            )

    # Snapshot verdicts before Stage F so the self-contradiction
    # producer can detect flips (RetryTask overwrites in place).
    verdicts_pre_retry = _snapshot_verdicts(results_by_id)

    # Stage F: self-contradiction check + retry contradictions and low confidence
    steps.run("The second look at unclear answers", lambda: dispatch_task(
        RetryTask(results_by_id=results_by_id, profile=profile), findings,
        dispatch_fn, role_resolution, results_by_id, cost_tracker, max_parallel,
    ))

    # Snapshot original primary verdicts BEFORE the consensus
    # stage runs. ConsensusTask.finalize() mutates
    # `primary["is_exploitable"]` with the panel-conservative
    # max, overwriting the primary's reasoning verdict in place.
    # JudgeTask later reads `primary["is_exploitable"]` to know
    # what the primary said — but by then it sees the
    # consensus-overridden value, NOT the primary's actual
    # reasoning. So judge's "do you agree with primary?" prompt
    # asks about a verdict primary may not actually hold.
    #
    # Pre-fix this snapshot was taken AFTER consensus, BEFORE
    # judge — capturing the post-consensus value, which defeated
    # the snapshot's purpose. Take it here, before BOTH stages,
    # so judge can compare against the actual primary verdict.
    sc = getattr(client, "scorecard", None) if client is not None else None
    primary_verdicts_pre_consensus = _snapshot_verdicts(results_by_id)

    # Consensus (if configured)
    consensus_models = role_resolution.get("consensus_models", [])
    consensus_budget_skipped = False
    consensus_all_errored = False
    if consensus_models:
        consensus_task = ConsensusTask(profile=profile)
        eligible = consensus_task.select_items(findings, results_by_id)
        # Snapshot the cost tracker state BEFORE dispatch so we can
        # tell budget-skipped (no spend) from all-errored (spend
        # incurred but every call failed) afterwards.
        _ct_before = cost_tracker.total_cost if cost_tracker else 0.0
        consensus_dispatch_records = steps.run("The consensus of the models", lambda: dispatch_task(
            consensus_task, findings, dispatch_fn, role_resolution,
            results_by_id, cost_tracker, max_parallel,
        ))
        # Pre-fix the post-dispatch check was:
        #
        #   if eligible and not any(... r.get("consensus") ...):
        #       consensus_budget_skipped = True
        #
        # That branch fires for TWO distinct outcomes:
        #
        #   (1) Budget cap hit — dispatch never made any LLM calls
        #       for the eligible set (cost_tracker spend == 0
        #       across the consensus stage).
        #   (2) Every call ERRORED — dispatch made N LLM calls,
        #       all returned an error envelope, no `consensus`
        #       field landed on any finding.
        #
        # Both reach "no consensus on the findings" but the
        # operator's response is opposite: (1) means "raise the
        # consensus budget", (2) means "investigate the API
        # failures". Pre-fix both got reported as "budget skipped"
        # in the orchestration summary, masking errors.
        #
        # Distinguish via the dispatch records first, spend delta
        # second — see _classify_absent_consensus.
        if eligible and consensus_dispatch_records is not None and not any(
            isinstance(r, dict) and r.get("consensus")
            for r in results_by_id.values()
        ):
            _ct_after = cost_tracker.total_cost if cost_tracker else 0.0
            consensus_budget_skipped, consensus_all_errored = (
                _classify_absent_consensus(
                    consensus_dispatch_records, _ct_after - _ct_before,
                )
            )

    # Judge review (if configured) — sees primary reasoning, critiques it
    judge_models = role_resolution.get("judge_models", [])
    if judge_models:
        # Use the pre-consensus snapshot so JUDGE_REVIEW producer
        # sees the actual primary verdict, not the consensus-
        # overridden one. Falls back to the post-consensus state
        # for findings that didn't exist pre-consensus (shouldn't
        # happen in normal flow, but defensive).
        primary_verdicts_before_judge: dict[str, bool | None] = dict(
            primary_verdicts_pre_consensus
        )
        for fid, snap in _snapshot_verdicts(results_by_id).items():
            if fid not in primary_verdicts_before_judge:
                primary_verdicts_before_judge[fid] = snap
        steps.run("The review by the judge model", lambda: dispatch_task(
            JudgeTask(results_by_id=results_by_id, profile=profile),
            findings, dispatch_fn, role_resolution,
            results_by_id, cost_tracker, max_parallel,
        ))

        # Record JUDGE_REVIEW scorecard events for multi-judge
        # disputes. Single-judge disputes are skipped (the JudgeTask
        # keeps primary's verdict in that mode — no panel-majority
        # signal to attribute). Agreed findings skipped (no useful
        # per-model signal).
        if sc is not None:
            from core.llm.scorecard.judge import record_judge_outcomes
            try:
                record_judge_outcomes(
                    sc,
                    results_by_id=results_by_id,
                    primary_verdicts_before_judge=primary_verdicts_before_judge,
                )
            except Exception as e:                  # noqa: BLE001
                # WARNING (not DEBUG): family-wide convention.
                # See core/llm/scorecard/consensus.py for the
                # rationale on operator-visible producer failures.
                logger.warning("judge producer failed: %s", e)

    # Multi-model correlation (pure Python, no LLM)
    correlation = None
    if n_analysis_models > 1:
        from packages.llm_analysis.correlation import correlate_results
        correlation = correlate_results(results_by_id)
        # Apply confidence signals back to individual results
        for fid, signal in correlation.get("confidence_signals", {}).items():
            if fid in results_by_id:
                results_by_id[fid]["multi_model_confidence"] = signal
        # Per-finding reasoning-divergence metric, surfaced into the
        # operator report alongside multi_model_confidence. Computed
        # for every agreed finding (high / high-negative) where the
        # panel has enough usable reasoning text. The threshold that
        # gates the scorecard event is independent and applied inside
        # the producer below — operators see the raw metric here so
        # they can judge sub-threshold cases by eye.
        _attach_reasoning_divergence(
            results_by_id=results_by_id,
            multi_results=_multi_results,
            confidence_signals=correlation.get(
                "confidence_signals") or {},
        )
        corr_summary = correlation.get("summary", {})
        n_corr = corr_summary.get("total_correlated", 0)
        n_agreed = corr_summary.get("agreed", 0)
        n_disputed = corr_summary.get("disputed", 0)
        if n_corr:
            print(f"\n  Correlation: {n_corr} findings — {n_agreed} agreed, {n_disputed} disputed")

        # Record MULTI_MODEL_CONSENSUS scorecard events for disputed
        # findings: minority models → incorrect, majority → correct.
        # Agreed findings produce no signal (every model gets the
        # same bump → noise). Ties are skipped (no clear majority).
        # Per-cell auto-policy unaffected — this populates its own
        # event slot, distinct from the cheap-tier prefilter
        # counters that drive the gate.
        if sc is not None:
            # Pass ``_multi_results`` directly so the producer can
            # attribute each minority model's reasoning to the
            # right model. Decoupled from results_by_id to avoid
            # mutating records that get serialised into
            # orchestrated_report.json.
            from core.llm.scorecard.consensus import (
                record_consensus_outcomes,
            )
            try:
                record_consensus_outcomes(
                    sc,
                    correlation=correlation,
                    results_by_id=results_by_id,
                    per_finding_results=_multi_results,
                )
            except Exception as e:                  # noqa: BLE001
                # Never let scorecard wiring abort orchestration —
                # but log at WARNING so operators see regressions
                # without needing DEBUG enabled.
                logger.warning(
                    "consensus producer failed: %s", e,
                )
            # Sister producer covering the agreed-verdict case
            # the consensus producer skips: panel agreed on
            # is_exploitable but reasoning text diverged. See
            # core.llm.scorecard.reasoning_divergence.
            from core.llm.scorecard.reasoning_divergence import (
                record_reasoning_divergence,
            )
            try:
                record_reasoning_divergence(
                    sc,
                    correlation=correlation,
                    results_by_id=results_by_id,
                    per_finding_results=_multi_results,
                )
            except Exception as e:                  # noqa: BLE001
                # WARNING (not DEBUG): see consensus producer above.
                logger.warning(
                    "reasoning_divergence producer failed: %s", e,
                )

    # Cross-run stability: compare this run's verdicts against the most
    # recent prior agentic run on the same target.
    n_stability = 0
    if sc is not None and out_dir is not None:
        try:
            from core.llm.scorecard.stability import (
                record_cross_run_stability,
            )
            n_stability = record_cross_run_stability(
                sc, out_dir=out_dir, results_by_id=results_by_id,
            )
            if n_stability:
                logger.info(
                    "cross-run stability: %d events recorded", n_stability,
                )
        except Exception as e:  # noqa: BLE001
            logger.warning("cross-run stability producer failed: %s", e)

    # Cross-family check outcomes.
    if sc is not None:
        try:
            from core.llm.scorecard.cross_family import (
                record_cross_family_outcomes,
            )
            n_cf = record_cross_family_outcomes(
                sc, results_by_id=results_by_id,
            )
            if n_cf:
                logger.info("cross-family scorecard: %d events", n_cf)
        except Exception as e:  # noqa: BLE001
            logger.warning("cross-family producer failed: %s", e)

    # Self-consistency outcomes (Stage F retries).
    if sc is not None:
        try:
            from core.llm.scorecard.self_consistency import (
                record_self_consistency_outcomes,
            )
            n_sc = record_self_consistency_outcomes(
                sc,
                results_by_id=results_by_id,
                verdicts_pre_retry=verdicts_pre_retry,
            )
            if n_sc:
                logger.info("self-consistency scorecard: %d events", n_sc)
        except Exception as e:  # noqa: BLE001
            logger.warning("self-consistency producer failed: %s", e)

    # Dataflow validation outcomes.
    if sc is not None:
        try:
            from core.llm.scorecard.dataflow_validation import (
                record_dataflow_validation_outcomes,
            )
            n_dv = record_dataflow_validation_outcomes(
                sc, results_by_id=results_by_id,
            )
            if n_dv:
                logger.info("dataflow-validation scorecard: %d events", n_dv)
        except Exception as e:  # noqa: BLE001
            logger.warning("dataflow-validation producer failed: %s", e)

    # --- Post-judge tail: independent stages, overlapped ---
    # Aggregation, exploit generation, patch generation, and group
    # analysis all consume judge-finalized verdicts and never read
    # each other's output, so their four fan-out/join barriers can
    # overlap (tail latency becomes the slowest stage instead of the
    # sum). Independence, per stage:
    #   - aggregation reads a payload snapshot built BEFORE the tail
    #     spawns (a pure verdict projection — see
    #     _build_aggregation_payload) and returns a standalone
    #     artifact; nothing in the tail reads it back;
    #   - exploit writes exploit_code / has_exploit per finding; no
    #     tail stage reads those keys (the merge step does, after
    #     the join);
    #   - patch writes patch_code / has_patch / patch_gate; same;
    #   - group analysis reads is_exploitable / exploitability_score /
    #     reasoning — judge-finalized fields no tail stage mutates —
    #     and returns standalone group records.
    # Exploit and patch insert DISJOINT keys into the same per-finding
    # dicts; group analysis only does per-key .get() lookups (never
    # iterates the records), so concurrent insertion is safe.
    # Stages that mutate verdicts (dataflow-validation reconciliation)
    # or read the tail's output (merge) stay strictly after the join.
    #
    # Final LLM aggregation is distinct from consensus/judge: it
    # produces a downstream artifact instead of changing per-finding
    # verdicts.
    aggregate_models = role_resolution.get("aggregate_models", [])
    aggregation = None
    aggregate_payload: dict[str, Any] | None = None
    if aggregate_models:
        if n_analysis_models < 2:
            print("\n  Aggregate: skipped — requires at least two analysis models")
        else:
            aggregate_payload = _build_aggregation_payload(results_by_id, correlation)

    # --- Structural grouping (pure Python, no LLM) --- main thread,
    # before the tail spawns: cheap, and the group-analysis stage
    # needs its output as dispatch input.
    groups = _structural_grouping(findings)
    from core.understand_graph import agentic_graph_groups
    groups.extend(agentic_graph_groups(out_dir, str(repo_path), findings))
    if groups:
        n = len(groups)
        print(f"\n  Structural grouping: {n} group{'s' if n != 1 else ''} found")

    # checkers_dir lets the patch gate replay synthesized checkers
    # saved by checker synthesis into the run dir (best-effort —
    # absent dir just degrades detector resolution). Shared with the
    # merge step's inline-patch gate below.
    _checkers_dir = (out_dir / "checkers") if out_dir is not None else None
    # Finding ids whose patch was gated by PatchTask.finalize — the
    # merge step trusts those records' stored gate annotations and
    # gates everything else (inline CC-schema patches).
    _pre_gated_ids: set[str] = set()

    # Shared LLM-call gate across the tail stages. Each stage's own
    # dispatch still uses max_parallel workers, but every dispatch_fn
    # call acquires this semaphore first, so TOTAL in-flight LLM calls
    # across all overlapped stages stay at max_parallel — the same
    # operator tuning ceiling the serial order honored, no new
    # tunable. max(1, ...) because BoundedSemaphore(0) would deadlock
    # the first acquire; max_parallel < 1 never reaches here in
    # practice but the clamp keeps the gate total.
    _tail_gate = threading.BoundedSemaphore(max(1, max_parallel))
    _gated_dispatch = _gate_dispatch_fn(dispatch_fn, _tail_gate)

    _aggregate_results: list[dict[str, Any]] = []
    _group_results: list[dict[str, Any]] = []
    _patch_task: PatchTask | None = None
    _tail_stages: list[tuple[str, Callable[[], None]]] = []

    if aggregate_payload is not None:
        def _stage_aggregate() -> None:
            # Pass `findings` so AggregationTask can pull SI evidence
            # per memory-corruption finding for tie-breaking on
            # disputed cases (see AggregationTask.build_prompt).
            _aggregate_results.extend(dispatch_task(
                AggregationTask(profile=profile, findings=findings),
                [aggregate_payload], _gated_dispatch,
                role_resolution, results_by_id, cost_tracker, max_parallel,
            ))
        _tail_stages.append(("aggregate", _stage_aggregate))

    # Exploit/patch generation — after final verdict
    # CC analysis may produce exploits/patches inline via schema. ExploitTask/PatchTask
    # only select findings that are exploitable AND missing exploit_code/patch_code,
    # so this is a no-op when CC already generated them.
    if not no_exploits:
        def _stage_exploit() -> None:
            dispatch_task(
                ExploitTask(profile=profile), findings, _gated_dispatch,
                role_resolution, results_by_id, cost_tracker, max_parallel,
            )
        _tail_stages.append(("exploit", _stage_exploit))

    if not no_patches:
        _patch_task = PatchTask(profile=profile, checkers_dir=_checkers_dir)

        def _stage_patch(task: PatchTask = _patch_task) -> None:
            dispatch_task(
                task, findings, _gated_dispatch, role_resolution,
                results_by_id, cost_tracker, max_parallel,
            )
        _tail_stages.append(("patch", _stage_patch))

    # --- Group analysis ---
    # Pass `findings` so GroupAnalysisTask can call
    # evidence_blocks_for_finding per group member — surfaces shared-
    # hazard patterns to the cross-finding analysis (e.g. "all 3
    # group members hit strcpy in different functions"). Without
    # `findings`, only analysis results are available, which lack
    # repo_path + metadata.name needed by the SI cache lookup.
    group_task = GroupAnalysisTask(
        results_by_id=results_by_id, findings=findings, profile=profile,
    )

    def _stage_group() -> None:
        _group_results.extend(dispatch_task(
            group_task, groups, _gated_dispatch, role_resolution,
            results_by_id, cost_tracker, max_parallel,
        ))
    _tail_stages.append(("group_analysis", _stage_group))

    _tail_stages = [(name, functools.partial(steps.run, _TAIL_STEPS[name], stage))
                    for name, stage in _tail_stages]
    _run_concurrent_stages(_tail_stages)

    elapsed = time.monotonic() - start_time

    # Post-join consumption, in the original ship order.
    if aggregate_payload is not None:
        for r in _aggregate_results:
            if "error" not in r:
                aggregation = {k: v for k, v in r.items()
                               if not k.startswith("_") and k != "finding_id"}
                _drop_hallucinated_finding_ids(aggregation, results_by_id)
                break
    if _patch_task is not None:
        _pre_gated_ids = _patch_task.gated_ids
    group_analyses = {}
    for r in _group_results:
        gid = r.get("finding_id")  # group_id comes through as finding_id
        if gid and "error" not in r:
            group_analyses[gid] = r

    # --- Reconcile dataflow validation ---
    # All analysis-stage tasks (consensus, judge, retry, group) have run.
    # Apply downgrades from the validation pass that were deferred to
    # avoid biasing those tasks. Re-scoring CVSS happens inside
    # reconcile_dataflow_validation so the downgrade is consistent
    # across is_exploitable / cvss_score / severity.
    n_applied_downgrades = 0
    n_soft_downgrades = 0
    if dataflow_validation_enabled:
        from packages.llm_analysis.dataflow_validation import (
            reconcile_dataflow_validation,
        )
        recon = reconcile_dataflow_validation(results_by_id)
        n_applied_downgrades = recon.get("n_hard_downgrades", 0)
        n_soft_downgrades = recon.get("n_soft_downgrades", 0)
        if n_applied_downgrades or n_soft_downgrades:
            print(
                f"  Dataflow validation reconciliation: "
                f"{n_applied_downgrades} hard + {n_soft_downgrades} soft "
                f"after consensus/judge"
            )

    # --- Merge and write ---
    per_finding_results = list(results_by_id.values())
    merged = _merge_results(report, per_finding_results,
                            no_exploits=no_exploits, no_patches=no_patches,
                            checkers_dir=_checkers_dir,
                            pre_gated_ids=_pre_gated_ids)
    merged["cross_finding_groups"] = groups
    if dataflow_validation_enabled:
        merged["dataflow_validation"] = {
            **(validation_metrics or {}),
            "n_applied_downgrades": n_applied_downgrades,
            "n_soft_downgrades": n_soft_downgrades,
        }
    if group_analyses:
        merged["group_analyses"] = group_analyses
    if correlation:
        merged["correlation"] = correlation
    if aggregation:
        merged["aggregation"] = aggregation

    _cn_counts = _count_panel_stamps(per_finding_results, "consensus")
    consensus_agreed = _cn_counts["agreed"]
    consensus_disputes = _cn_counts["disputed"]
    consensus_no_verdict = _cn_counts["no-verdict"]
    consensus_panel_verdict = _cn_counts["panel-verdict"]
    _jg_counts = _count_panel_stamps(per_finding_results, "judge")
    judge_agreed = _jg_counts["agreed"]
    judge_disputes = _jg_counts["disputed"]
    judge_no_verdict = _jg_counts["no-verdict"]
    judge_panel_verdict = _jg_counts["panel-verdict"]
    cross_family_checked = sum(1 for r in per_finding_results
                               if r.get("cross_family_check"))
    cross_family_disputes = sum(1 for r in per_finding_results
                                if r.get("cross_family_disputed"))
    retries = sum(1 for r in per_finding_results if r.get("retried"))
    low_confidence = sum(1 for r in per_finding_results if r.get("low_confidence"))

    analysis_models_list = role_resolution.get("analysis_models", [])
    from core.reporting.outcome import ANALYSED, NOT_ANALYSED, SETTLED, count_states
    answers = count_states(per_finding_results)
    merged["orchestration"] = {
        "mode": dispatch_mode,
        "multi_model": len(analysis_models_list) > 1,
        "analysis_model": (role_resolution.get("analysis_model").model_name  # type: ignore[union-attr]
                          if role_resolution.get("analysis_model")
                          else ("Claude Code" if is_cc_dispatch else None)),
        "analysis_models": ([m.model_name for m in analysis_models_list]
                           or (["Claude Code"] if is_cc_dispatch else [])),
        "defense_profile": profile.name,
        "weakened_defenses": accept_weakened_defenses and profile.name == "passthrough",
        "consensus_models": [m.model_name for m in consensus_models],
        "consensus_agreed": consensus_agreed,
        "consensus_disputes": consensus_disputes,
        "consensus_no_verdict": consensus_no_verdict,
        # Consensus panels that voted on an abstained primary: the
        # panel verdict stood in for the missing primary vote —
        # neither "agreed" (nothing to agree with) nor "disputed".
        # Mirrors judge_panel_verdict below.
        "consensus_panel_verdict": consensus_panel_verdict,
        "consensus_budget_skipped": consensus_budget_skipped,
        # New: distinguish "budget capped before any LLM calls"
        # from "calls made but all errored". Operators reading the
        # report need to act differently on each — the existing
        # `consensus_budget_skipped` flag was conflating both.
        "consensus_all_errored": consensus_all_errored,
        "judge_models": [m.model_name for m in judge_models],
        "judge_agreed": judge_agreed,
        "judge_disputes": judge_disputes,
        "judge_no_verdict": judge_no_verdict,
        # Judge panels that voted on an abstained primary: the panel
        # verdict stood in for the missing primary vote — neither
        # "agreed" (nothing to agree with) nor "disputed".
        "judge_panel_verdict": judge_panel_verdict,
        "aggregate_models": [m.model_name for m in aggregate_models],
        "aggregated": aggregation is not None,
        "calibrated_aggregation": calibrated_summary,
        "findings_dispatched": len(findings),
        "findings_analysed": answers[ANALYSED] + answers[SETTLED],
        "findings_failed": sum(1 for r in per_finding_results if "error" in r),
        "failed_by_model": _per_model_failure_summary(analysis_results),
        "structural_groups": len(groups),
        "cross_family_checked": cross_family_checked,
        "cross_family_disputes": cross_family_disputes,
        "low_confidence_retries": retries,
        "low_confidence_remaining": low_confidence,
        "group_analyses": len(group_analyses),
        "correlation": correlation.get("summary") if correlation else None,
        "elapsed_seconds": round(elapsed, 1),
        "max_parallel": max_parallel,
        "cost": cost_tracker.get_summary(),
        # Number of full ANALYSE calls avoided because the fast-tier
        # scorecard trusted the cheap-tier "clear FP" verdict. Zero
        # on CC-prep / CC-fallback paths (no prefilter wiring).
        "fast_tier_short_circuits": (
            getattr(client, "short_circuits", 0) if client is not None else 0
        ),
        # Models that actually fired in-process during analysis, each with the
        # provider-served snapshot when the SDK exposed one (alias-only
        # otherwise). Feeds the run provenance manifest. Empty on CC-prep /
        # subprocess-dispatch paths (no in-process client calls) — alias-level
        # attribution still lives in `analysis_models` above.
        "fired_models": (
            client.get_fired_models() if client is not None else []
        ),
        "stability_events": n_stability,
        "steps_not_done": [gap.what for gap in steps.gaps],
    }

    if defense_telemetry.has_warnings:
        merged["orchestration"]["defense_telemetry"] = defense_telemetry.summary()

    # Finalize per-result records before save_json: strip
    # operator-internal fields + stamp explicit status. See
    # ``_finalize_results_for_emit`` for the rationale.
    _finalize_results_for_emit(merged.get("results", []))

    out_dir.mkdir(parents=True, exist_ok=True)
    from core.json import save_json
    if correlation:
        save_json(out_dir / "correlation.json", correlation)
    if aggregation:
        save_json(out_dir / "aggregation.json", aggregation)
    out_path = out_dir / "orchestrated_report.json"
    save_json(out_path, merged)
    logger.info("Orchestrated report saved to %s", out_path)

    # Summary
    orch = merged["orchestration"]
    cost_summary = orch["cost"]
    cost_total = cost_summary["total_cost"]
    model_name = orch.get("analysis_model") or ""
    model_str = f" ({model_name})" if model_name else ""

    parts = [f"{orch['findings_analysed']} analysed"]
    if orch['findings_failed'] > 0:
        # Break down failures by type
        blocked = sum(1 for r in per_finding_results if r.get("error_type") == "blocked")
        other_fails = orch['findings_failed'] - blocked
        if blocked and other_fails:
            parts.append(f"{blocked} blocked, {other_fails} failed")
        elif blocked:
            parts.append(f"{blocked} blocked")
        else:
            parts.append(f"{orch['findings_failed']} failed")
    if answers[NOT_ANALYSED]:
        parts.append(f"{answers[NOT_ANALYSED]} without a usable answer")
    parts.append(f"{_format_elapsed(orch['elapsed_seconds'])} elapsed")
    if cost_total > 0:
        parts.append(f"${cost_total:.2f}")

    print(f"\n  Orchestration complete{model_str}: {', '.join(parts)}")
    thinking = cost_summary.get("thinking_tokens", 0)
    if thinking > 0:
        print(f"  Thinking tokens: {thinking:,}")
    cn_parts = _panel_summary_parts(
        consensus_agreed, consensus_disputes, consensus_no_verdict,
        consensus_panel_verdict)
    if cn_parts:
        print(f"  Consensus: {', '.join(cn_parts)}")
    elif consensus_budget_skipped:
        print(f"  Consensus: skipped (budget > {int(ConsensusTask.budget_cutoff * 100)}%)")
    jg_parts = _panel_summary_parts(
        judge_agreed, judge_disputes, judge_no_verdict,
        judge_panel_verdict)
    if jg_parts:
        print(f"  Judge: {', '.join(jg_parts)}")
    if aggregation:
        aggregate_by = aggregation.get("analysed_by")
        suffix = f" ({aggregate_by})" if aggregate_by else ""
        print(f"  Aggregate: written{suffix}")
    if cross_family_checked:
        cf_parts = [f"{cross_family_checked} cross-family checked"]
        if cross_family_disputes:
            cf_parts.append(f"{cross_family_disputes} disputed")
        print(f"  {', '.join(cf_parts)}")
    if groups:
        print(f"  Cross-finding groups: {len(groups)}")
    if n_stability:
        # Best-effort summary line. Broad by design: the persisted
        # scorecard (out/llm_scorecard.json) is external mutable state
        # — an old-schema or hand-edited file legitimately surfaces as
        # KeyError/TypeError/AttributeError from get_stats()/the
        # events[] access, and shape drift must never fail the
        # merged-report write that follows.
        with contextlib.suppress(Exception):
            from core.llm.scorecard.scorecard import EventType
            _stats = sc.get_stats() if sc else []
            _s_correct = sum(
                s.events[EventType.CROSS_RUN_STABILITY].correct
                for s in _stats
                if EventType.CROSS_RUN_STABILITY in s.events
            )
            _s_incorrect = sum(
                s.events[EventType.CROSS_RUN_STABILITY].incorrect
                for s in _stats
                if EventType.CROSS_RUN_STABILITY in s.events
            )
            st_parts = [f"{_s_correct} consistent"]
            if _s_incorrect:
                st_parts.append(f"{_s_incorrect} flipped")
            print(f"  Stability: {', '.join(st_parts)} vs prior run")
    print(f"  Report: {out_path}")

    if own_steps and steps.first is not None:
        raise steps.first  # the caller asked for no list, so tell it this way
    return merged


def _attach_reasoning_divergence(
    *,
    results_by_id: dict[str, dict],
    multi_results: dict[str, list[dict]] | None,
    confidence_signals: dict[str, str],
) -> None:
    """Attach per-finding ``reasoning_divergence`` metric onto the
    primary result records.

    Walks every ``high`` / ``high-negative`` finding in
    ``confidence_signals``, pulls each model's reasoning out of
    ``multi_results``, computes Jaccard-based divergence over the
    panel via :mod:`core.llm.semantic_entropy`, and stuffs the
    result into ``results_by_id[fid]["reasoning_divergence"]`` so it
    flows through the orchestrated-report serialiser.

    Mutates ``results_by_id`` in place. No-op when ``multi_results``
    is empty / ``None`` (single-model run; nothing to compute over).
    Findings whose panel is too small / reasoning too short to
    measure are silently skipped — the math layer returns ``None``,
    callers must treat the absence of the field as "no signal", not
    "no divergence".

    Extracted from inline orchestrate() body so it can be unit-tested
    against synthetic correlation + multi_results inputs without
    standing up the full LLM-dispatch surface. See
    ``tests/test_orchestrator_reasoning_divergence.py``.
    """
    if not multi_results:
        return
    from core.llm.semantic_entropy import divergence
    for fid, signal in confidence_signals.items():
        if signal not in ("high", "high-negative"):
            continue
        records = multi_results.get(fid) or []
        reasonings: dict[str, str] = {}
        for r in records:
            name = str(r.get("analysed_by") or r.get("model") or "")
            text = r.get("reasoning") or ""
            if name and text:
                reasonings[name] = str(text)
        metric = divergence(reasonings)
        if metric is None or fid not in results_by_id:
            continue
        results_by_id[fid]["reasoning_divergence"] = {
            "mean_pairwise_distance": metric["mean_pairwise_distance"],
            "max_pairwise_distance": metric["max_pairwise_distance"],
            "outlier_model": metric["outlier_model"],
            "n_models": metric["n_models"],
        }


def _intersect_profiles(profiles: list) -> Any:
    """Return a defence profile compatible with every input profile.

    AND-together each boolean field — if ANY input has a layer
    disabled, the result also disables it. Tag style: keep the
    common one when all match; otherwise fall back to nonce-only
    (the safe baseline that every probed profile inherits via
    CONSERVATIVE). Single-input list short-circuits to the input.

    Used by orchestrate() so multi-model runs apply the defences
    common to all probed models, rather than the primary's
    defences applied uniformly to every dispatcher.
    """
    from core.security.prompt_defense_profiles import CONSERVATIVE
    from core.security.prompt_envelope import ModelDefenseProfile
    if not profiles:
        return CONSERVATIVE
    if len(profiles) == 1:
        return profiles[0]
    base = profiles[0]
    tag_styles = {p.tag_style for p in profiles}
    role_placements = {p.role_placement for p in profiles}
    return ModelDefenseProfile(
        name="multi-" + "+".join(sorted({p.name for p in profiles})),
        tag_style=base.tag_style if len(tag_styles) == 1 else "nonce-only",
        envelope_xml=all(p.envelope_xml for p in profiles),
        datamarking=all(p.datamarking for p in profiles),
        base64_code=all(p.base64_code for p in profiles),
        slot_discipline=all(p.slot_discipline for p in profiles),
        markdown_strip=all(p.markdown_strip for p in profiles),
        role_placement=base.role_placement if len(role_placements) == 1 else "user-only",
    )


def _resolve_cross_family_checker(
    analysis_model: Any,
    role_resolution: dict[str, Any],
    llm_config: Any | None = None,
) -> Any | None:
    """Pick a cross-family checker model from resolved roles or env auto-detect.

    Returns a ModelConfig from a different training lineage than the
    analysis model, or None if none is available.  Prefers models already
    in the role resolution (consensus / fallback); falls back to
    auto-detecting a cheap model from an env-var API key.
    """
    from core.security.llm_family import (
        family_of,
        select_cross_family_checker,
    )

    primary_name = analysis_model.model_name
    primary_family = family_of(primary_name)
    # A local main model is checked only by a model that the user named for
    # it, never by a provider known from a key in the environment.
    from core.llm.egress import may_take_over
    local_main = _local_main_model(llm_config, {"analysis_model": analysis_model})

    # Include `analysis_models[1:]` so the SECONDARY analysis
    # models from a multi-model run are eligible as cross-family
    # checkers. Pre-fix only consensus_models + fallback_models
    # were considered; an operator running
    # `--analysis-models claude-opus,gpt-4` (one each, no
    # consensus/fallback configured) got NO cross-family checker
    # candidates from resolved roles, falling through to env
    # auto-detect — which then required a SEPARATE provider env
    # var (PROVIDER_ENV_KEYS) and silently returned None when
    # only the two analysis-model keys were set. The user's
    # explicit second model was sitting right there in
    # role_resolution and would have been the obvious choice.
    candidates = (
        role_resolution.get("analysis_models", [])[1:]
        + role_resolution.get("consensus_models", [])
        + [model for model in role_resolution.get("fallback_models", [])
           if local_main is None or may_take_over(model, local_main, local_main)]
    )
    # One selector, one rule: llm_family.select_cross_family_checker
    # owns the cross-family semantics (unknown producer → None,
    # unknown candidates skipped — "Unprovable is not cross-family").
    # The private `not same_family(...)` loop this replaces applied a
    # WEAKER rule at the one consumer that wields conservative-
    # override authority: an unknown-family primary (a self-hosted or
    # rebadged id without a recognised stem) made every comparison
    # True, handing back the FIRST candidate unconditionally —
    # including a same-lineage variant of the primary.
    chosen = select_cross_family_checker(
        primary_name, [m.model_name for m in candidates],
    )
    if chosen is not None:
        for m in candidates:
            if m.model_name == chosen:
                logger.debug(
                    "Cross-family checker: %s (from resolved roles)",
                    m.model_name,
                )
                return m
    if primary_family == "unknown":
        # No provable cross-family relation exists for an unknown
        # producer — the env auto-detect below could only hand back
        # a model that CANNOT be proven independent of it.
        logger.info(
            "Cross-family check skipped: primary model %s has no "
            "recognised family (unprovable is not cross-family)",
            primary_name,
        )
        return None

    if local_main is not None:
        return None
    return _auto_detect_cross_family_checker(primary_family)


def _auto_detect_cross_family_checker(primary_family: str) -> Any | None:
    """Auto-detect a cheap cross-family model from environment API keys."""
    from core.llm.config import ModelConfig
    from core.llm.model_data import PROVIDER_ENV_KEYS

    _CHEAP_CHECKERS: dict[str, tuple[str, str]] = {
        "anthropic": ("anthropic", "claude-haiku-4-5-20251001"),
        "google": ("gemini", "gemini-2.5-flash"),
        "openai": ("openai", "gpt-4.1-mini"),
        "mistral": ("mistral", "mistral-small-latest"),
    }
    for family, (provider, model_name) in _CHEAP_CHECKERS.items():
        if family == primary_family:
            continue
        env_key = PROVIDER_ENV_KEYS.get(provider)
        if env_key and os.environ.get(env_key):
            logger.info(
                "Cross-family checker: %s (auto-detected from %s)",
                model_name, env_key,
            )
            return ModelConfig(
                provider=provider,
                model_name=model_name,
                api_key=os.environ.get(env_key),
            )
    return None


def _drop_hallucinated_finding_ids(
    aggregation: dict[str, Any],
    results_by_id: dict[str, dict],
) -> None:
    """Remove items whose finding_id doesn't match a real finding.

    The aggregate model occasionally invents finding IDs. We filter rather
    than fail so partial output is still useful.
    """
    valid_ids = set(results_by_id.keys())
    for key in ("highest_confidence_findings", "disputed_findings"):
        items = aggregation.get(key)
        if not isinstance(items, list):
            continue
        kept = [
            it for it in items
            if isinstance(it, dict) and it.get("finding_id") in valid_ids
        ]
        dropped = len(items) - len(kept)
        if dropped:
            logger.info(
                "Aggregate: dropped %s item%s with unknown finding_id from %s", dropped, ('s' if dropped != 1 else ''), key
            )
        aggregation[key] = kept


def _gate_dispatch_fn(
    dispatch_fn: Callable[..., Any],
    gate: threading.Semaphore,
) -> Callable[..., Any]:
    """Wrap ``dispatch_fn`` so every call holds the shared gate.

    The gate caps TOTAL in-flight LLM calls across concurrently
    running dispatch stages — each stage's executor still schedules
    up to its own max_parallel workers, but a worker blocks here
    until a slot frees, so the sum across stages never exceeds the
    gate's bound (the operator's existing concurrency ceiling).
    """
    def _gated(*args: Any, **kwargs: Any) -> Any:
        with gate:
            return dispatch_fn(*args, **kwargs)
    return _gated


_TAIL_STEPS = {
    "aggregate": "The summary over all models",
    "exploit": "Writing the exploits",
    "patch": "Writing the patches",
    "group_analysis": "The analysis of related findings",
}


def _run_concurrent_stages(
    stages: list[tuple[str, Callable[[], None]]],
) -> None:
    """Run independent post-judge stages on threads and join them all.

    Each stage is a zero-argument closure that performs its own
    ``dispatch_task`` fan-out and stores its results into caller-owned
    containers. Callers must only submit stages that are mutually
    independent — no stage may read another stage's output; the tail
    block in ``orchestrate`` carries the per-stage proof.

    Every stage runs to completion even when a sibling raises:
    ``dispatch_task`` already degrades per-item failures to error
    rows, so a raising stage is a wiring bug, and tearing down
    siblings mid-LLM-call would lose paid-for results. After the join
    the first failing stage's exception (in submission order)
    propagates so orchestration still fails loudly; additional
    failures are logged.

    A single stage runs inline on the calling thread — identical
    semantics with no thread overhead, and its exception keeps the
    original traceback.
    """
    if not stages:
        return
    if len(stages) == 1:
        stages[0][1]()
        return

    errors: list[BaseException | None] = [None] * len(stages)

    def _runner(idx: int, fn: Callable[[], None]) -> None:
        try:
            fn()
        except BaseException as exc:  # noqa: BLE001 — re-raised after the join below
            errors[idx] = exc

    threads = [
        threading.Thread(
            target=_runner, args=(i, fn), name=f"stage-{name}", daemon=True,
        )
        for i, (name, fn) in enumerate(stages)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    first: BaseException | None = None
    for (name, _fn), exc in zip(stages, errors):
        if exc is None:
            continue
        if first is None:
            first = exc
        else:
            logger.warning("concurrent stage %s also failed: %s", name, exc)
    if first is not None:
        raise first


def _build_aggregation_payload(
    results_by_id: dict[str, dict],
    correlation: dict[str, Any] | None,
) -> dict[str, Any]:
    """Build a compact, bounded payload for the aggregate model."""
    findings = []
    models_seen: set[str] = set()

    for fid, result in sorted(results_by_id.items()):
        if not isinstance(result, dict) or "error" in result:
            continue

        analyses = result.get("multi_model_analyses") or [{
            "model": result.get("analysed_by", "unknown"),
            "is_exploitable": result.get("is_exploitable"),
            "exploitability_score": result.get("exploitability_score"),
            "ruling": result.get("ruling"),
            "reasoning": result.get("reasoning", ""),
        }]
        compact_analyses = []
        for analysis in analyses:
            model = analysis.get("model", "unknown")
            models_seen.add(model)
            compact_analyses.append({
                "model": model,
                "is_exploitable": analysis.get("is_exploitable"),
                "exploitability_score": analysis.get("exploitability_score"),
                "ruling": analysis.get("ruling"),
                "reasoning": (analysis.get("reasoning") or "")[:600],
            })

        findings.append({
            "finding_id": fid,
            "rule_id": result.get("rule_id"),
            "file_path": result.get("file_path"),
            "start_line": result.get("start_line"),
            "selected_verdict": {
                "is_exploitable": result.get("is_exploitable"),
                "exploitability_score": result.get("exploitability_score"),
                "ruling": result.get("ruling"),
                "confidence": result.get("confidence"),
            },
            "multi_model_confidence": result.get("multi_model_confidence"),
            "reasoning_divergence": result.get("reasoning_divergence"),
            "analyses": compact_analyses,
        })

    return {
        "models": sorted(models_seen),
        "correlation_summary": (correlation or {}).get("summary", {}),
        "confidence_signals": (correlation or {}).get("confidence_signals", {}),
        "unique_insights": (correlation or {}).get("unique_insights", [])[:20],
        "findings": findings,
    }


def _per_model_failure_summary(
    analysis_results: list[dict],
) -> dict[str, dict[str, Any]]:
    """Aggregate per-model failures from a flat analysis_results list.

    /agentic dispatches analysis as (model × finding) work items. When
    a model fails on a finding, the result has an ``"error"`` key plus
    ``analysed_by`` identifying the model. Operators currently see only
    a flat ``findings_failed`` count — they can't tell whether one
    model failed on every finding or every model failed on one finding.

    Returns ``{model_name: {count: N, first_error: "..."}}``. Empty
    when no errors. ``first_error`` truncated to 200 chars to avoid
    bloating the JSON report.
    """
    by_model: dict[str, dict[str, Any]] = {}
    for r in analysis_results:
        if not isinstance(r, dict) or "error" not in r:
            continue
        model = r.get("analysed_by") or "?"
        entry = by_model.setdefault(model, {"count": 0, "first_error": None})
        entry["count"] += 1
        if entry["first_error"] is None:
            entry["first_error"] = str(r["error"])[:200]
    return by_model


def _detect_multi_model_collapse(
    results_by_id: dict[str, dict],
    n_analysis_models: int,
) -> list[tuple[str, list[str]]]:
    """Identify findings whose multi_model_analyses has fewer DISTINCT
    contributors than the requested model count.

    Returns a list of ``(finding_id, sorted_distinct_models)`` for each
    such finding. Empty if every multi-model finding has the expected
    number of contributors.

    Helps operators spot silent-fallback failures where multiple primary
    models converged on the same external fallback model.
    """
    collapsed: list[tuple[str, list[str]]] = []
    for fid, item in results_by_id.items():
        analyses = item.get("multi_model_analyses")
        if not isinstance(analyses, list) or not analyses:
            # ``multi_model_analyses`` is only attached when 2+ model
            # records survived. A finding with a single surviving
            # result in an N-model run is the WORST collapse (one
            # model succeeded, the others' work was lost, e.g.
            # cancelled by an abort) — skipping it would report the
            # run as clean multi-model. Errored findings are excluded:
            # they surface via findings_failed, not as collapse.
            if isinstance(item, dict) and "error" not in item:
                contributors = {item.get("analysed_by")} - {None, "?"}
                if len(contributors) < n_analysis_models:
                    collapsed.append((fid, sorted(contributors)))  # type: ignore[arg-type]
            continue
        distinct = {
            a.get("model") for a in analyses if isinstance(a, dict)
        }
        distinct.discard("?")
        distinct.discard(None)
        if len(distinct) < n_analysis_models:
            collapsed.append((fid, sorted(distinct)))  # type: ignore[arg-type]
    return collapsed


def _check_self_contradiction(results_by_id: dict[str, dict]) -> None:
    """Delegate to validation.check_self_contradiction."""
    from packages.llm_analysis.validation import check_self_contradiction
    check_self_contradiction(results_by_id)


def _gate_inline_patch(
    finding: dict[str, Any],
    checkers_dir: Path | None,
) -> dict[str, Any] | None:
    """Gate a ``patch_code`` that arrived inline on an analysis record.

    The claude -p dispatch schema (cc_dispatch.build_schema) lets the
    analysis response carry ``patch_code`` directly; PatchTask then
    skips those findings, so without this call the inline patches would
    reach reports without gate annotations. Mirrors
    ``PatchTask._gate_patch``: best-effort, annotate-only — a gate
    crash degrades to a warning and the patch is kept; missing repo /
    file / span context degrades to the gate's own honest ``skipped``
    annotations rather than a guessed anchor.

    Returns ``GateResult.to_dict()`` or None when the gate itself
    failed. Does not mutate ``finding``.
    """
    try:
        from packages.llm_analysis.patch_gate import run_patch_gate

        content = str(finding.get("patch_code") or "")
        repo_path = finding.get("repo_path") or ""
        file_path = finding.get("file_path") or ""
        try:
            start_line = int(finding.get("start_line") or 0)
        except (TypeError, ValueError):
            start_line = 0
        try:
            end_line = int(finding.get("end_line") or start_line)
        except (TypeError, ValueError):
            end_line = start_line
        if not repo_path:
            # No repo anchor at all — only the format check is
            # meaningful; run_patch_gate handles the empty file_path
            # case the same way.
            file_path = ""
            repo_path = "."
        gate = run_patch_gate(
            content,
            repo_path=Path(repo_path),
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            rule_id=finding.get("rule_id") or "",
            tool=finding.get("tool") or "",
            checkers_dir=Path(checkers_dir) if checkers_dir else None,
        )
        logger.info(
            "   · Patch gate (inline, %s): format=%s scope=%s "
            "detector=%s control=%s",
            finding.get("finding_id"),
            gate.format, gate.scope, gate.detector, gate.control,
        )
        return gate.to_dict()
    except Exception as e:  # noqa: BLE001 — gate is annotate-only
        logger.warning(
            "   · Patch gate skipped for inline patch %s: %s",
            finding.get("finding_id"), e,
        )
        return None


def _merge_results(
    prep_report: dict[str, Any],
    cc_results: list[dict[str, Any]],
    no_exploits: bool = False,
    no_patches: bool = False,
    *,
    checkers_dir: Path | None = None,
    pre_gated_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Merge CC sub-agent results back into the prep report.

    Matches by finding_id. CC results update analysis fields while
    preserving all prep data (code, dataflow, feasibility).

    ``patch_code`` / ``patch_gate`` are excluded from the generic key
    copy and handled explicitly: every patch that survives the merge
    must carry gate annotations from :func:`run_patch_gate`. Records
    whose finding_id is in ``pre_gated_ids`` were gated by
    ``PatchTask.finalize`` (side-channel set from the task instance,
    never the LLM-derived result dict) and keep their stored gate;
    anything else — the inline CC-schema ``patch_code`` route — is
    gated here, and any result-supplied ``patch_gate`` dict is dropped
    first so a response cannot fabricate its own gate annotations.
    """
    # Deep-copy the entire prep_report. Pre-fix `dict(prep_report)`
    # was a SHALLOW copy, leaving every nested dict (and the
    # `metadata`, `summary`, `tools`, etc. top-level dicts) shared
    # with the caller's prep_report object. Mutations to those
    # nested structures (the per-finding mutations below were
    # protected by a separate deepcopy on `results`, but
    # downstream code that grew to touch other top-level keys —
    # e.g. orchestration["defense_telemetry"] = ... in the
    # caller, or summary statistics added in this function —
    # leaked back into the caller's input). Doing one deepcopy
    # at the boundary is also less error-prone than maintaining
    # a per-key set of "things we copied" + "things we share".
    merged = copy.deepcopy(prep_report)
    merged["mode"] = "orchestrated"

    # Index CC results by finding_id
    cc_by_id = {}
    for r in cc_results:
        fid = r.get("finding_id")
        if fid:
            cc_by_id[fid] = r

    # `results` is already deep-copied via the top-level deepcopy
    # above; no need for the duplicate copy that pre-fix code did
    # (and which only protected `results`, not the rest of merged).
    results = merged.get("results", [])

    # Merge into findings
    analysed = 0
    exploitable = 0
    exploits_generated = 0
    patches_generated = 0

    from core.run.finding_status import SKIPPED, set_status
    for finding in results:
        fid = finding.get("finding_id")
        cc = cc_by_id.get(fid)
        if cc is None or "error" in cc:
            if cc is None:
                # Never dispatched (cap / dedup / chokepoint
                # suppression / dispatch loss) — an explicit skip,
                # not a crash. A producer-stamped specific status
                # (skipped_over_budget from the cap, skipped_dead_code
                # from the reachability chokepoint) is preserved; only
                # stamp the generic form when nothing more specific
                # exists.
                if finding.get("status") is None:
                    finding["cc_error"] = "not dispatched"
                    set_status(
                        finding, SKIPPED, skip_reason="not_dispatched",
                    )
            else:
                # Real per-finding analysis failure. The canonical
                # field is ``error`` (derive_status keys on it — the
                # status enum's "see the error field" promise);
                # ``cc_error`` is kept for existing report readers.
                finding["error"] = cc.get("error")
                finding["cc_error"] = cc.get("error")
                if cc.get("error_type"):
                    finding["error_type"] = cc["error_type"]
            if cc is not None and cc.get("cc_debug_file"):
                finding["cc_debug_file"] = cc["cc_debug_file"]
            continue

        analysed += 1

        # Copy non-internal keys from dispatch result to finding.
        # Underscore-prefixed keys are internal and stripped.
        # Keys already in finding (prep data) are NOT overwritten — defence
        # against prompt injection where LLM returns crafted field names.
        for k, v in cc.items():
            if k.startswith("_") or k == "finding_id":
                continue
            if k in ("patch_code", "patch_gate"):
                # Handled explicitly below so every surviving patch is
                # gated and a result-supplied gate dict never lands on
                # the report record unvetted.
                continue
            if k not in finding:
                finding[k] = v

        # Ensure standard fields are set.
        # Invariant: a finding that isn't a true positive cannot be
        # exploitable. The LLM sometimes contradicts itself (e.g.
        # is_true_positive=False but is_exploitable=True); enforce
        # the logical floor here so downstream consumers never see
        # an impossible verdict combination. Only an EXPLICIT False
        # fires the floor: response validation nulls a missing or
        # malformed ``is_true_positive`` (an abstention, not a
        # verdict), and a truthiness check read that None as "not a
        # true positive" — silently flipping a voted-exploitable
        # finding to not-exploitable at the final merge and dropping
        # its exploit/patch artifacts. Same no-vote rule as
        # ``tally_verdict_votes``: an abstained TP field casts no
        # vote either way. ``read_verdict`` is the shared tri-state
        # read: an abstained exploitability verdict stays None on the
        # report record rather than masquerading as an explicit False.
        _is_tp = read_verdict(cc, "is_true_positive")
        _is_exp = read_verdict(cc, "is_exploitable")
        if _is_tp is False and _is_exp:
            _is_exp = False
        finding["exploitable"] = _is_exp
        finding["is_exploitable"] = _is_exp
        finding["exploitability_score"] = cc.get("exploitability_score", 0)

        if finding["exploitable"]:
            exploitable += 1

        if finding["exploitable"] and not no_exploits and cc.get("exploit_code"):
            finding["has_exploit"] = True
            exploits_generated += 1
        else:
            finding.pop("exploit_code", None)
            finding["has_exploit"] = False

        if finding["exploitable"] and not no_patches and cc.get("patch_code"):
            if "patch_code" not in finding:
                finding["patch_code"] = cc["patch_code"]
            finding["has_patch"] = True
            patches_generated += 1
            if fid in (pre_gated_ids or ()):
                # PatchTask.finalize already gated this patch; the
                # stored annotations are its GateResult.to_dict().
                gate = cc.get("patch_gate")
                if isinstance(gate, dict) and "patch_gate" not in finding:
                    finding["patch_gate"] = gate
            else:
                # Inline CC-schema patch (produced mid-analysis) —
                # PatchTask skipped it, so gate it here. Same
                # annotate-only posture: a gate crash keeps the patch
                # and simply leaves it without annotations.
                finding.pop("patch_gate", None)
                gate = _gate_inline_patch(finding, checkers_dir)
                if gate is not None:
                    finding["patch_gate"] = gate
        else:
            finding.pop("patch_code", None)
            # Gate annotations describe the dropped patch — drop them
            # with it so no orphaned gate line reaches the report.
            finding.pop("patch_gate", None)
            finding["has_patch"] = False

    # Evidence tiering for the merged report — same labeling/ordering
    # the in-process agent applies, derived from the merged finding
    # dicts (receipts may sit top-level here rather than under
    # ``analysis``). Findings the cc dispatch never analysed stay
    # untiered and keep their relative order at the end.
    from packages.llm_analysis.verification_tier import (
        derive_verification_tier,
        sort_results_by_tier,
        tier_counts,
    )
    for finding in results:
        fid = finding.get("finding_id")
        if fid in cc_by_id and "error" not in (cc_by_id.get(fid) or {}):
            finding["verification_tier"] = derive_verification_tier(finding)
    results = sort_results_by_tier(results)

    merged["results"] = results
    merged["verification_tiers"] = tier_counts(results)
    merged["analyzed"] = analysed
    merged["exploitable"] = exploitable
    merged["exploits_generated"] = exploits_generated
    merged["patches_generated"] = patches_generated

    return merged


def _structural_grouping(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group related findings by structural similarity. Pure Python, no LLM.

    Direct grouping only — no transitive closure. A finding can appear in
    multiple overlapping groups. Each group has one specific shared criterion.

    Returns list of groups, each with:
        group_id, criterion, criterion_value, finding_ids
    Groups of size 1 are excluded.
    """
    groups = []
    group_counter = 0

    def _add_group(criterion: str, value: str, finding_ids: list[str]) -> None:
        nonlocal group_counter
        if len(finding_ids) >= 2:
            group_counter += 1
            groups.append({
                "group_id": f"GRP-{group_counter:03d}",
                "criterion": criterion,
                "criterion_value": value,
                "finding_ids": sorted(finding_ids),
            })

    # Index findings
    findings_by_id = {}
    for r in results:
        fid = r.get("finding_id")
        if fid:
            findings_by_id[fid] = r

    # Group by same file path
    by_file: dict[str, list[str]] = {}
    for fid, r in findings_by_id.items():
        fp = r.get("file_path", "")
        if fp:
            by_file.setdefault(fp, []).append(fid)
    for fp, fids in by_file.items():
        _add_group("file_path", fp, fids)

    # Group by same rule ID (skip rules that match >50% of findings — too generic)
    by_rule: dict[str, list[str]] = {}
    for fid, r in findings_by_id.items():
        rule = r.get("rule_id", "")
        if rule:
            by_rule.setdefault(rule, []).append(fid)
    half = len(findings_by_id) / 2
    by_rule = {r: fids for r, fids in by_rule.items() if len(fids) <= half}
    for rule, fids in by_rule.items():
        _add_group("rule_id", rule, fids)

    def _loc_key(d: dict[str, Any]) -> str | None:
        """Build a `file:line` key from a dataflow node dict, or
        return None if both fields are missing.

        Pre-fix every site used `f"{d.get('file','?')}:{d.get('line','?')}"`
        which produced the literal key `"?:?"` when both fields
        were absent. ALL findings missing dataflow data then
        clustered together under criterion_value=`?:?` — a
        noise group with no analytical value, frequently the
        biggest "structural" cluster in a scan because every
        finding lacking dataflow extraction (most non-codeql
        findings) landed there. Return None and let callers
        skip the entry.
        """
        fp = d.get("file")
        ln = d.get("line")
        if not fp and ln in (None, ""):
            return None
        return f"{fp or '?'}:{ln if ln not in (None, '') else '?'}"

    # Group by shared sanitiser location
    by_sanitiser: dict[str, list[str]] = {}
    for fid, r in findings_by_id.items():
        dataflow = r.get("dataflow") or {}
        for san in dataflow.get("sanitizers_found", []):
            if isinstance(san, dict):
                loc = _loc_key(san)
                if loc is None:
                    continue
            else:
                loc = str(san)
                if not loc.strip():
                    continue
            by_sanitiser.setdefault(loc, []).append(fid)
    for loc, fids in by_sanitiser.items():
        _add_group("sanitiser", loc, fids)

    # Group by same dataflow source
    by_source: dict[str, list[str]] = {}
    for fid, r in findings_by_id.items():
        dataflow = r.get("dataflow") or {}
        source = dataflow.get("source", {})
        if source:
            loc = _loc_key(source)
            if loc is None:
                continue
            by_source.setdefault(loc, []).append(fid)
    for loc, fids in by_source.items():
        _add_group("dataflow_source", loc, fids)

    # Group by shared dataflow references (any file:line in common)
    # Inverted index: ref -> set of finding_ids. O(N*R) instead of O(N²).
    ref_to_fids: dict[str, set] = {}
    for fid, r in findings_by_id.items():
        dataflow = r.get("dataflow") or {}
        source = dataflow.get("source", {})
        if source:
            ref = _loc_key(source)
            if ref is not None:
                ref_to_fids.setdefault(ref, set()).add(fid)
        for step in dataflow.get("steps", []):
            ref = _loc_key(step)
            if ref is not None:
                ref_to_fids.setdefault(ref, set()).add(fid)
        sink = dataflow.get("sink", {})
        if sink:
            ref = _loc_key(sink)
            if ref is not None:
                ref_to_fids.setdefault(ref, set()).add(fid)

    for ref, fids_set in ref_to_fids.items():
        _add_group("shared_dataflow_ref", ref, list(fids_set))

    # Group by shared SMT witness model. When two findings have
    # identical witness models (same variable=value assignment that
    # satisfies their path conditions), Z3 has effectively said
    # "the SAME concrete attacker input drives both findings". That
    # makes the pair a single attack vector rather than two
    # independent bugs — operator should test them together. The
    # fingerprint is a sorted-tuple of (variable, integer-value)
    # pairs derived from `smt_witness.model`. Skip witnesses where
    # ALL keys are `_anon_*` placeholders — those are over-
    # approximating (Z3 picked the smallest BV satisfying the
    # condition, not a meaningful attacker input), so the "shared
    # witness" signal becomes spurious. Anon vars with concrete
    # decoded names (via anon_var_map) DO count as named because
    # the witness then describes a real attacker-visible quantity
    # (e.g. strlen(argv[1])=32).
    by_witness: dict[tuple, list[str]] = {}
    for fid, r in findings_by_id.items():
        witness = r.get("smt_witness") or {}
        model = witness.get("model") or {}
        if not model:
            continue
        anon_map = witness.get("anon_var_map") or {}
        # Skip when EVERY model key is an undecoded _anon_N — pure
        # opaque-placeholder witnesses don't describe a real shared
        # attacker input.
        if model and all(
            k.startswith("_anon_") and k not in anon_map
            for k in model
        ):
            continue
        fingerprint = tuple(sorted(
            (k, v if not isinstance(v, int) else int(v))
            for k, v in model.items()
        ))
        by_witness.setdefault(fingerprint, []).append(fid)
    for fingerprint, fids in by_witness.items():
        # Render the fingerprint as a comma-separated `var=val`
        # string for the criterion_value field; truncate to keep
        # report lines readable.
        rendered = ", ".join(f"{k}={v}" for k, v in fingerprint)
        if len(rendered) > 80:
            rendered = rendered[:77] + "..."
        _add_group("smt_shared_witness", rendered, fids)

    return groups
