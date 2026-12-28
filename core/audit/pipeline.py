"""Shared audit pipeline entry point.

Both ``libexec/raptor-audit run`` and the corpus runner call
``run_audit_pipeline()`` so setup logic lives in one place and the
corpus runner can run in-process (no subprocess, no cold-start).
"""

from __future__ import annotations

import contextlib
import enum
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

from .integer_abi import IntegerABIInput
from core.schema_constants import POSITIVE_STATUSES

logger = logging.getLogger(__name__)


class ReviewMode(str, enum.Enum):
    SECURITY = "security"
    QUALITY = "quality"

    @property
    def is_defect_oriented(self) -> bool:
        return self == ReviewMode.QUALITY


class VerificationTier(str, enum.Enum):
    CONFIRMED = "confirmed"
    TOOL_BACKED = "tool_backed"
    LLM_ONLY = "llm_only"
    SPECULATIVE = "speculative"

    @property
    def max_severity(self) -> str:
        return _TIER_SEVERITY_CAP[self]


_TIER_SEVERITY_CAP = {
    VerificationTier.CONFIRMED: "critical",
    VerificationTier.TOOL_BACKED: "high",
    VerificationTier.LLM_ONLY: "medium",
    VerificationTier.SPECULATIVE: "low",
}


@dataclass
class AuditPipelineOpts:
    """Plain-data options for ``run_audit_pipeline``.

    Every field has a sensible default so callers only set what they need.
    """

    target_path: Path = field(default_factory=lambda: Path("."))
    out_dir: Path = field(default_factory=lambda: Path("out"))
    scope: list[str] | None = None
    scope_floor: bool = True
    # ``--pin file:function`` (repeatable): guaranteed review slots
    # hoisted ahead of the budget cut; never excludes other gaps.
    pins: list[str] | None = None
    functions: list[str] | None = None
    models: list[str] | None = None
    max_cost_usd: float | None = None
    max_seconds: float | None = None
    # Non-dollar resource governor (client-level; bounds free/local runs
    # where the USD cap is inert). Off unless set.
    max_calls: int | None = None
    max_tokens: int | None = None
    budget: int | None = None
    strategy_filter: str | None = None
    integer_abi: IntegerABIInput = None
    # Explicit raw-binary original producer selection; never external cache authority.
    binary_native_backend_path: str | None = None
    binary_native_initial_only: bool = False
    review_passes: int = 1
    batch_sloc_threshold: int | None = None
    include_kinds: set | None = None
    adversarial: bool = False
    # Opt-in LLM re-rank of the gap-queue head within priority tiers
    # (core.audit.gap_ranking) — forwarded to OrchestratorConfig.
    rank_gaps: bool = False
    max_propagation_depth: int | None = None
    subsystem_depth: int = 0
    validate: bool = True
    no_binary_oracle: bool = False
    binary_verdicts: dict[str, str] | None = None
    # Auto-siblings composition (--no-auto-siblings to disable):
    # binary targets only (``inventory['target_kind'] == 'binary'``;
    # source targets never enter the pass). When a mapped sibling
    # run exists for the audited binary, the sibling-consistency
    # engine runs and its sibling-hypotheses.json is captured into
    # the run dir for the normal hypothesis-seed intake. Failure
    # degrades loudly to an unseeded audit (core.audit.auto_siblings).
    auto_siblings: bool = True
    inventory: dict[str, Any] | None = None
    annotations_dir: Path | None = None
    codeql_db_path: str | None = None
    # Repeatable --codeql-db (one database per language).
    codeql_db_paths: list[str] | None = None
    # Background database build started by run-start provisioning;
    # the orchestrator joins it (bounded) before the CodeQL pre-sweep.
    codeql_db_future: Any | None = None
    threat_model: dict[str, Any] | None = None
    joern_overrides: dict[str, Any] | None = None
    joern_server: Any | None = None
    on_progress: Callable | None = None
    study_root: Path | None = None
    study_libraries: tuple[tuple[str, str], ...] = ()
    no_study_libraries: bool = False
    study_job_call_limit: int | None = field(default=None, kw_only=True)
    unit_model_call_limit: int = field(default=6, kw_only=True)
    study_concept_seeding: bool = True
    mode: ReviewMode = ReviewMode.SECURITY
    max_workers: int = 0
    # Tri-state: True/False = explicit per-run choice (--dynamic /
    # --no-dynamic); None = defer to the active project's 'dynamic'
    # trust marker, else off. Resolved via
    # core.project.trust.resolve_dynamic_validation at config build.
    dynamic_validation: bool | None = None
    automatic_witnesses: bool = True
    # Tri-state repo-trust assertion for trust-gated witnesses:
    # True/False = explicit programmatic choice; None = defer to the
    # active project's 'config' trust marker (the --trust-repo
    # umbrella), else off.  Resolved via
    # core.project.trust.resolve_repo_trust at config build.
    repo_trusted: bool | None = None
    # Cross-run verdict reuse (--no-verdict-reuse to disable): import
    # prior-run verdicts for functions whose source hash is unchanged
    # instead of silently suppressing them.
    verdict_reuse: bool = True
    cross_entry: str = "context"
    cross_entry_max_calls: int = 8
    cross_entry_max_files: int = 200
    cross_entry_root: Path | None = None
    cross_entry_include_dirs: list[Path] = field(default_factory=list)
    cross_entry_drain_index: bool = False
    cross_entry_max_slices: int = 40
    cross_entry_source_chars: int = 24_000
    cross_entry_input_tokens: int = 12_000
    cross_entry_index_batch_files: int = 200
    # Cross-function edge obligations (--edges): flag-gated review of
    # tier-1 edge contracts + tier-2 folded edge verdicts.
    edges: bool = False
    # Cross-scope discovery (contract perspective): post-structured-pass
    # analysis that finds contract mismatches across module boundaries.
    open_discovery: bool = True
    discovery_budget_fraction: float = 0.20
    # Mid-run journal checkpoint tri-state: True/False = explicit
    # per-run choice (--no-journal-checkpoint sets False); None =
    # defer to the active project's 'journal-checkpoint' setting
    # ('off' disables), else the default ON. Resolved via
    # _resolve_journal_checkpoint at config build.
    journal_checkpoint: bool | None = None
    # Ignore all prior review state — coverage records, the per-run
    # review journal, the project journal index, and recall caches —
    # so every scheduled function is re-reviewed. The corpus runner
    # sets this: a label pin must never be suppressed by state left
    # behind by an earlier run. Production default unchanged (off).
    force: bool = False
    # Prefilter skip_llm shortcut. False keeps the prefilter running
    # (hits still feed review context) but its skip verdict no longer
    # resolves a scheduled function clean without review. The corpus
    # runner defaults this off for the same reason as ``triage``:
    # labels encode deep-mechanism expectations that a mechanical skip
    # can never exercise. Production default unchanged (on).
    prefilter_skip: bool = True
    # Triage-classifier SKIP shortcut. False disables the skip so every
    # scheduled function receives a real review. The corpus runner
    # defaults this off: labels encode deep-mechanism expectations
    # that a classifier skip can never exercise. Production default
    # unchanged (on).
    triage: bool = True
    # Systemic-fault circuit breaker on the dispatch path
    # (--no-environment-breaker to disable; see
    # OrchestratorConfig.environment_breaker). Off is for
    # deliberately abnormal environments (fault-injection harnesses,
    # quota-testing rigs) where correlated failures are the point.
    environment_breaker: bool = True
    # Vendored/generated-code triage tier (--no-vendored-triage to
    # disable): corroborated generator provenance → skip tier;
    # uncorroborated banners / vendored paths / generated-shape
    # structure → glance tier. Every decision leaves a
    # suppressions.jsonl record; pinned gaps are exempt.
    vendored_triage: bool = True
    # ── Accumulated-knowledge gates (see OrchestratorConfig) ────────
    # All default ON — production behaviour unchanged. The corpus
    # runner's cold profile turns them off so a measurement run sees
    # what a first-time user with default flags and cold caches would
    # see. ``profile`` is the label stamped into the per-gate disable
    # log lines.
    profile: str = "deployed"
    # IRIS: spec synthesis, sink-store reads, refinement (incl.
    # prior_specs store reads), heuristic assumption passes.
    iris: bool = True
    # SAGE recall reads (hypothesis verdicts, prior-run observations,
    # proven-rule replay). Writes unaffected.
    sage_recall: bool = True
    # Graduated-rule library replay (find_replayable). In-run
    # on-demand synthesis and library writes stay on.
    library_replay: bool = True
    # Cross-run journal reads: verdict-reuse eligibility + sibling/
    # project journal sources for external synthesis seeds.
    cross_run_import: bool = True
    # Prior domain-model import (in-run study output still read).
    domain_model_import: bool = True
    # Operator annotation reads.
    annotations_read: bool = True
    # Opt-in (--pre-scan): bounded semgrep baseline pass when no scan
    # SARIF exists in this run or any fresh sibling run.
    pre_scan: bool = False
    # Caller-contract call-site digest in the review context
    # (--no-caller-contract-context to disable).
    caller_contract_context: bool = True
    # Post-review caller-contract confidence demotion
    # (--no-caller-contract-demotion to disable). Never suppresses.
    caller_contract_demotion: bool = True
    # Parallel review scheduling: "cost" = most-expensive-first
    # makespan packing (default), "priority" = time-to-first-finding.
    schedule: str = "cost"
    # On-demand Mode-2 checker synthesis for chain-less suspicious
    # hypotheses (--no-on-demand-synthesis to disable). Capped per run.
    on_demand_synthesis: bool = True
    # Inline hypothesis verification (--no-immediate-verify to disable):
    # verify hypotheses during review_one_function instead of deferring
    # to post-loop serial passes.
    immediate_verify: bool = True
    # Determine-value compile probes (--probe-determine-value):
    # bisection over static assertions for claim-less constant study
    # questions. Default off (up to ~66 sandboxed compiles/constant).
    probe_determine_value: bool = False
    # Slice of --max-cost held back for the deepen phase so announced
    # re-reviews can execute (None = orchestrator default).
    deepen_reserve_fraction: float | None = None
    # Slice of --max-cost held back from the pre-review bulk passes
    # so the review loop is guaranteed headroom (None = orchestrator
    # default, off). The corpus runner sets it per group.
    review_reserve_fraction: float | None = None
    # Same-run resume (raptor-audit resume): re-import this run's own
    # journal verdicts at $0 and re-review only the remaining gaps.
    same_run_reuse: bool = False
    # Prior segments' reconciled cost-breakdown.json contents; booked
    # into the run ledger at reconciliation so the rewritten ledger
    # covers all segments.
    prior_cost_breakdown: dict[str, Any] | None = None
    # RESOLVED whole-run prior-segment spend (core.audit.resume.
    # resolve_prior_spend): reconciled ledger, else journal floor,
    # raised to the incremental spend floor. Booked at reconciliation
    # even when no prior ledger exists — a hard-killed segment's
    # spend must survive into every later segment's rewritten ledger.
    prior_booked_spend_usd: float = 0.0
    # Segment number for a resumed run (from core.run.metadata.
    # resume_run); 1 for a first run.
    resume_segment: int = 1
    # Extra run dirs whose review journals feed prior finding-grade
    # claims (/agentic per-finding analyses) into review context
    # (--prior-journal, repeatable). Covers journals not yet merged
    # into the project index.
    prior_journal_dirs: list[Path] | None = None
    # Explicit ``--hypothesis-seeds`` files (repeatable): external
    # hypothesis-seed intake (core.audit.hypothesis_intake). A
    # co-located sibling-hypotheses.json in the run dir is discovered
    # without this. Hint-tier only — seeds never mint findings.
    hypothesis_seed_paths: list[Path] | None = None
    # --seed-rereview (default OFF — operator consent): seeds naming
    # already-covered checklist functions are scheduled for a fresh
    # review through the --pin hoist instead of recording as
    # no_matching_gap misses. See OrchestratorConfig.seed_rereview.
    seed_rereview: bool = False
    # Per-function cap on prior finding-grade claims in review context
    # (--prior-claims; 0 disables) and the per-claim body excerpt.
    prior_claims_per_function: int = 3
    prior_claim_excerpt_chars: int = 600

    def __post_init__(self) -> None:
        if type(self.unit_model_call_limit) is not int or self.unit_model_call_limit <= 0:
            raise ValueError("unit_model_call_limit must be a positive integer")
        if (self.study_job_call_limit is not None
                and (type(self.study_job_call_limit) is not int or self.study_job_call_limit < 1)):
            raise ValueError("study_job_call_limit must be a positive integer or None")

    source_claim_material_policy: str = "source-claim-material-v1"



def _resolve_dynamic(opts: AuditPipelineOpts) -> bool:
    """Resolve ``dynamic_validation``: explicit per-run choice wins;
    else the active project's ``dynamic`` trust marker (with the
    trust banner); else off. Best-effort — a project-substrate error
    must never break the audit."""
    try:
        from core.project.trust import resolve_dynamic_validation
        return resolve_dynamic_validation(
            opts.dynamic_validation, target_path=opts.target_path,
            run_dir=opts.out_dir,
        )
    except Exception:  # noqa: BLE001 — fail-closed to off
        return bool(opts.dynamic_validation)


def _resolve_repo_trust(opts: AuditPipelineOpts) -> bool:
    """Resolve the repo-trust assertion: explicit programmatic choice
    wins; else the active project's ``config`` trust marker (with the
    trust banner); else off.  Best-effort — a project-substrate error
    must never break the audit (fails closed to untrusted)."""
    try:
        from core.project.trust import resolve_repo_trust
        return resolve_repo_trust(
            opts.repo_trusted, target_path=opts.target_path,
            run_dir=opts.out_dir,
        )
    except Exception:  # noqa: BLE001 — fail-closed to off
        return bool(opts.repo_trusted)


def _resolve_journal_checkpoint(opts: AuditPipelineOpts) -> bool:
    """Resolve the mid-run journal checkpoint: explicit per-run
    choice wins; else the active project's ``journal-checkpoint``
    setting (``off`` disables); else the default ON. Best-effort —
    a project-substrate error must never break the audit (fails
    toward the default, which is the pre-existing safe behaviour of
    checkpointing spend-safe tiers only)."""
    if opts.journal_checkpoint is not None:
        return bool(opts.journal_checkpoint)
    try:
        from core.project.trust import active_project_journal_checkpoint
        setting = active_project_journal_checkpoint(run_dir=opts.out_dir)
    except Exception:  # noqa: BLE001 — settings read never blocks a run
        return True
    if setting == "off":
        logger.info(
            "journal checkpoint: disabled by the project "
            "'journal-checkpoint' setting (per-run flags override)",
        )
        return False
    return True


def _make_llm_client(opts: AuditPipelineOpts):
    """Build the budget-capped LLM client both entry points share.

    Returns ``(client, models, primary_model)``.
    """
    from core.llm.config import LLMConfig
    # Transcript seam: identical to LLMClient(...) with no session
    # active.
    from core.llm.transcript import build_llm_client

    models = opts.models or ["default"]
    primary_model = models[0] if models[0] != "default" else None
    max_cost = opts.max_cost_usd if opts.max_cost_usd is not None else float("inf")

    if primary_model:
        client = build_llm_client(pinned_model=primary_model)
        client.config.max_cost_per_scan = max_cost
        resolved = getattr(client.config.primary_model, "model_name", None)
        if resolved and resolved != primary_model:
            models = [resolved] + models[1:]
            primary_model = resolved
    else:
        llm_cfg = LLMConfig(max_cost_per_scan=max_cost)
        client = build_llm_client(config=llm_cfg)
    # Non-dollar governor caps (off unless set). ``max_seconds`` is also
    # consumed by the orchestrator loop gate; setting it on the client
    # additionally bounds the generate()/generate_structured() path.
    if opts.max_seconds is not None:
        client.config.max_seconds_per_scan = opts.max_seconds
    if opts.max_calls is not None:
        client.config.max_calls_per_scan = opts.max_calls
    if opts.max_tokens is not None:
        client.config.max_tokens_per_scan = opts.max_tokens
    from core.llm.client import LLMClient
    if isinstance(client, LLMClient) and opts.out_dir:
        from core.run.metadata import RUN_METADATA_FILE
        metadata = Path(opts.out_dir) / RUN_METADATA_FILE
        resumed = opts.same_run_reuse or opts.resume_segment > 1
        # Corpus/library callers without lifecycle metadata retain their
        # existing process-local accounting; durable recovery is unavailable.
        if metadata.exists() or metadata.is_symlink() or resumed:
            from core.llm.budget_errors import LLMCallAdmissionRefused
            protocol = getattr(client.primary_provider, "_prepared_wire_admission_protocol", None)
            if type(protocol) is not int or protocol != 1:
                raise LLMCallAdmissionRefused(
                    "audit processing unsupported/not_run: the selected provider does not "
                    "support prepared request admission; no audit model request was sent"
                )
            from .attempt_reservations import AttemptReservations
            store = AttemptReservations(opts.out_dir, resume=resumed,
                prior_known_usd=opts.prior_booked_spend_usd)
            client.bind_attempt_reservations(store, prior_known_usd=opts.prior_booked_spend_usd)
            client.enable_prepared_admission()
    _ensure_dispatcher_route(client, models, run_dir=opts.out_dir)
    return client, models, primary_model


def _ensure_dispatcher_route(
    client, models: list[str], run_dir: Path | None = None,
) -> None:
    """Self-serve an in-process dispatcher for dispatcher-only models.

    Bedrock is dispatcher-only (this process holds the AWS
    credentials; the SDK client itself never does).  Pipeline runs get
    the dispatcher from ``raptor.py``'s launcher, but the audit
    entry points (``raptor-audit run``, the corpus runner) call the
    LLM in-process — without a route every Bedrock-routed review dies
    with 'requires the RAPTOR LLM dispatcher' and the client silently
    falls back to the claudecode transport.  Same gate and lifecycle
    as the ``raptor-llm-ask`` self-serve.

    Scans the resolved primary + fallbacks AND every ``--model`` panel
    member (multi-model runs dispatch per-name via
    ``config_for_model``).  Best-effort: a dispatcher start failure
    must not kill the audit — the provider surfaces its own error.
    """
    import os

    if os.environ.get("RAPTOR_LLM_SOCKET"):
        return
    candidates = [client.config.primary_model]
    candidates.extend(client.config.fallback_models or [])
    for name in models:
        if name == "default":
            continue
        try:
            candidates.append(client.config.config_for_model(name))
        except Exception:  # unresolvable name surfaces later
            logger.debug("config_for_model(%r) failed", name, exc_info=True)
    try:
        from core.llm.dispatcher.lifecycle import (
            ensure_route_for_model_configs,
        )
        # run_dir places the dispatcher's L5 audit JSONL inside the
        # audit run's own output directory (in-memory only when the
        # dir doesn't exist yet).
        ensure_route_for_model_configs(
            candidates, label="raptor-audit", run_dir=run_dir,
        )
    except Exception:  # provider errors surface downstream
        logger.warning(
            "could not start in-process LLM dispatcher for "
            "Bedrock-routed models", exc_info=True,
        )


def _build_orchestrator_config(
    opts: AuditPipelineOpts,
    client: Any,
    models: list[str],
    mode: ReviewMode,
):
    """Thread AuditPipelineOpts into an OrchestratorConfig.

    Single source of truth for the opts → config mapping — a new
    OrchestratorConfig field only needs wiring here.
    """
    from core.audit.orchestrator import OrchestratorConfig

    if (type(opts.source_claim_material_policy) is not str
            or opts.source_claim_material_policy not in ('source-claim-material-v1', 'unresolved-v1')):
        raise ValueError('source_claim_material_policy must be source-claim-material-v1 or unresolved-v1')
    if type(opts.unit_model_call_limit) is not int or opts.unit_model_call_limit <= 0:
        raise ValueError("unit_model_call_limit must be a positive integer")
    if (opts.study_job_call_limit is not None
            and (type(opts.study_job_call_limit) is not int or opts.study_job_call_limit < 1)):
        raise ValueError("study_job_call_limit must be a positive integer or None")

    from .integer_abi import resolve_integer_abi, select_integer_abi
    opts.integer_abi = select_integer_abi(opts.integer_abi, target_path=opts.target_path)
    abi = resolve_integer_abi(opts.integer_abi)
    from .integer_abi_context import compare_integer_abi
    abi_context = compare_integer_abi(opts.integer_abi, target_path=opts.target_path)
    if abi_context is not None and abi_context["status"] == "contradictory":
        logger.warning("Selected integer ABI contradicts known binary platform fields %s; "
                       "results under this override are conditional, not actual-binary guarantees",
                       ", ".join(abi_context["contradicted_fields"]))
    if abi is None:
        logger.info("Target integer ABI unknown: source overflow/array SMT is inconclusive")
    elif abi.source == "host-assumption":
        logger.warning(
            "Target integer ABI unspecified; assuming host C integer layout: %s "
            "(int=%s, long=%s bits). Integer results apply under this assumption. "
            "Override with --integer-abi; use --integer-abi unknown to disable.",
            abi.name, abi.int_bits, abi.long_bits,
        )
    elif abi.source == "binary-platform":
        logger.info("Target integer ABI: %s (binary platform ABI; "
                    "compiler-specific settings are not inferred)", abi.name)
    else:
        logger.info("Target integer ABI: %s (explicit target assertion)", abi.name)
    return OrchestratorConfig(
        # Built-in native CLI model route always requires genuine typed
        # lifecycle/accounting binding before the orchestrator's cold probe.
        _knowledge_checkpoint_requirement="required",
        # Native source reviews use the implemented ordinary request policy.
        # Full completion/publication dependencies remain unsupported.
        _knowledge_checkpoint_policy="bc63-core-v1",
        source_claim_material_policy=opts.source_claim_material_policy,
        target_path=opts.target_path,
        out_dir=opts.out_dir,
        budget=opts.budget,
        scope=opts.scope,
        scope_floor=opts.scope_floor,
        pins=opts.pins,
        strategy_filter=opts.strategy_filter,
        integer_abi=opts.integer_abi if abi is not None else None,
        integer_abi_context=abi_context,
        models=models,
        multi_model=len(models) > 1,
        adversarial=opts.adversarial,
        rank_gaps=opts.rank_gaps,
        max_cost_usd=opts.max_cost_usd,
        max_seconds=opts.max_seconds,
        review_passes=opts.review_passes,
        subsystem_depth=opts.subsystem_depth,
        **({"batch_sloc_threshold": opts.batch_sloc_threshold}  # type: ignore[arg-type]
           if opts.batch_sloc_threshold is not None else {}),
        include_kinds=opts.include_kinds,
        max_propagation_depth=opts.max_propagation_depth,
        validate=opts.validate,
        no_binary_oracle=opts.no_binary_oracle,
        binary_native_initial_only=opts.binary_native_initial_only,
        binary_verdicts=opts.binary_verdicts,
        inventory=opts.inventory,
        codeql_db_path=opts.codeql_db_path,
        codeql_db_paths=opts.codeql_db_paths,
        codeql_db_future=opts.codeql_db_future,
        threat_model=opts.threat_model,
        annotations_dir=opts.annotations_dir,
        functions=opts.functions,
        joern_overrides=opts.joern_overrides,
        joern_server=opts.joern_server,
        study_root=opts.study_root,
        study_libraries=opts.study_libraries,
        no_study_libraries=opts.no_study_libraries,
        study_job_call_limit=opts.study_job_call_limit,
        unit_model_call_limit=opts.unit_model_call_limit,
        study_concept_seeding=opts.study_concept_seeding,
        mode=mode,
        max_workers=opts.max_workers,
        dynamic_validation=_resolve_dynamic(opts),
        automatic_witnesses=opts.automatic_witnesses,
        repo_trusted=_resolve_repo_trust(opts),
        verdict_reuse=opts.verdict_reuse,
        cross_entry=opts.cross_entry,
        cross_entry_max_calls=opts.cross_entry_max_calls,
        cross_entry_max_files=opts.cross_entry_max_files,
        cross_entry_root=opts.cross_entry_root,
        cross_entry_include_dirs=opts.cross_entry_include_dirs,
        cross_entry_drain_index=opts.cross_entry_drain_index,
        cross_entry_max_slices=opts.cross_entry_max_slices,
        cross_entry_source_chars=opts.cross_entry_source_chars,
        cross_entry_input_tokens=opts.cross_entry_input_tokens,
        cross_entry_index_batch_files=opts.cross_entry_index_batch_files,
        edges=opts.edges,
        open_discovery=opts.open_discovery,
        discovery_budget_fraction=opts.discovery_budget_fraction,
        journal_checkpoint=_resolve_journal_checkpoint(opts),
        force=opts.force,
        prefilter_skip=opts.prefilter_skip,
        triage=opts.triage,
        vendored_triage=opts.vendored_triage,
        environment_breaker=opts.environment_breaker,
        profile=opts.profile,
        iris=opts.iris,
        sage_recall=opts.sage_recall,
        library_replay=opts.library_replay,
        cross_run_import=opts.cross_run_import,
        domain_model_import=opts.domain_model_import,
        annotations_read=opts.annotations_read,
        pre_scan=opts.pre_scan,
        caller_contract_context=opts.caller_contract_context,
        caller_contract_demotion=opts.caller_contract_demotion,
        schedule=opts.schedule,
        on_demand_synthesis=opts.on_demand_synthesis,
        immediate_verify=opts.immediate_verify,
        probe_determine_value=opts.probe_determine_value,
        **({"deepen_reserve_fraction": opts.deepen_reserve_fraction}  # type: ignore[arg-type]
           if opts.deepen_reserve_fraction is not None else {}),
        **({"review_reserve_fraction": opts.review_reserve_fraction}  # type: ignore[arg-type]
           if opts.review_reserve_fraction is not None else {}),
        same_run_reuse=opts.same_run_reuse,
        prior_cost_breakdown=opts.prior_cost_breakdown,
        prior_booked_spend_usd=opts.prior_booked_spend_usd,
        resume_segment=opts.resume_segment,
        prior_journal_dirs=opts.prior_journal_dirs,
        hypothesis_seed_paths=opts.hypothesis_seed_paths,
        seed_rereview=opts.seed_rereview,
        prior_claims_per_function=opts.prior_claims_per_function,
        prior_claim_excerpt_chars=opts.prior_claim_excerpt_chars,
        llm_budget_client=client,
        llm_client=client,
    )


def validate_native_binary_selection(target_path, backend_path, *, review_passes,
        models, resume_segment=1, same_run_reuse=False, prior_journal_dirs=None, initial_only=False):
    """Validate explicit DATA selection before client/factory/lifecycle work.

    No receipt is issued here. Only the original fresh importer may establish
    correspondence, measured view identity and native input custody.
    """
    if backend_path is None:
        if initial_only is not False:
            raise ValueError("initial-only binary mode requires selected backend")
        return None
    if initial_only is not True:
        raise ValueError("native binary backend requires explicit initial-only mode")
    if type(backend_path) is not str or not Path(backend_path).is_absolute():
        raise ValueError("native binary backend requires an explicit absolute path")
    backend = Path(backend_path).resolve(strict=True)
    target = Path(target_path).resolve(strict=True)
    if not backend.is_file() or not target.is_file() or target.suffix.lower() == '.gpr':
        raise ValueError("native binary selection requires raw binary and installed backend files")
    from core.source import open_regular
    stream = open_regular(target, 'rb')
    if stream is None:
        raise ValueError("native binary selection requires raw binary and installed backend files")
    with stream:
        magic = stream.read(4)
    if not (magic == b'\x7fELF' or magic[:2] == b'MZ' or magic in (
            b'\xfe\xed\xfa\xce', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xcf',
            b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca')):
        raise ValueError("native binary selection does not accept a project/cache/live input")
    if (type(review_passes) is not int or review_passes != 1
            or models is not None and (type(models) not in (list, tuple) or len(models) > 1)
            or type(resume_segment) is not int or resume_segment != 1
            or same_run_reuse is not False or prior_journal_dirs):
        raise ValueError("native binary first slice excludes panel, resume and imported journal modes")
    return str(backend)


def run_audit_pipeline(opts: AuditPipelineOpts):
    """Run the audit orchestrator and return its result.

    Sets up the LLM client, builds the OrchestratorConfig, and calls
    ``run_orchestrator``.  Returns the ``OrchestratorResult``.
    """
    from core.llm.log_quiet import quiet_noisy_loggers

    quiet_noisy_loggers()

    selected_binary_backend = validate_native_binary_selection(
        opts.target_path, opts.binary_native_backend_path,
        review_passes=opts.review_passes, models=opts.models,
        resume_segment=opts.resume_segment, same_run_reuse=opts.same_run_reuse,
        prior_journal_dirs=opts.prior_journal_dirs,
        initial_only=opts.binary_native_initial_only)
    if selected_binary_backend is not None:
        # Require original maintained CLI persistence before client/factory.
        from core.audit.resume import load_run_config
        persisted = load_run_config(opts.out_dir)
        if (type(persisted) is not dict
                or persisted.get('binary_native_backend_path') != selected_binary_backend
                or persisted.get('binary_native_initial_only') is not True
                or type(persisted.get('target_path')) is not str
                or Path(persisted['target_path']).resolve() != Path(opts.target_path).resolve()):
            raise ValueError('native binary persisted selection unavailable')

    if selected_binary_backend is not None:
        from packages.ghidra.binary_pipeline import original_native_inventory_operation
        with original_native_inventory_operation(
                opts, backend_path=selected_binary_backend) as operation:
            return _run_audit_pipeline_selected(opts, selected_binary_backend, operation)
    return _run_audit_pipeline_selected(opts, selected_binary_backend, None)


def _run_audit_pipeline_selected(opts, selected_binary_backend, native_operation):
    """Continue one validated operation; its producer remains lazy."""
    from core.audit.llm_review import make_review_fn
    from core.audit.orchestrator import run_orchestrator

    _maybe_auto_siblings(opts)

    client, models, primary_model = _make_llm_client(opts)

    config = _build_orchestrator_config(opts, client, models, opts.mode)
    review_fn = make_review_fn(
        client, task_type="audit", model_name=primary_model,
        original_review_passes=config.review_passes,
        mode=opts.mode, out_dir=opts.out_dir,
    )
    if len(models) == 1 and 2 <= config.review_passes <= 16:
        config.review_fns_by_model = {models[0]:review_fn}
    if selected_binary_backend is not None:
        # Explicit persisted first slice: real initial review + guarded final
        # postloop/report only. No clean/refine/deepen/auxiliary generation is
        # silently treated as native-supported by the binary input variant.
        for feature in ('clean_check','deepen_suspicious','prefilter','triage',
                'pre_scan','iris','library_replay','enable_session_context',
                'propagate_constraints','open_discovery','rank_gaps',
                'sweep_validate_findings','immediate_verify','automatic_witnesses',
                'dynamic_validation','sage_recall','verdict_reuse','cross_run_import',
                'on_demand_synthesis','edges'):
            setattr(config,feature,False)
        config.max_refinements=0
        config.critique_interval=0
        config.cross_entry='off'
        config.no_binary_oracle=True
        config.blind_first_pass=True
        config.force=True
    if config.integer_abi_context is not None and config.out_dir is not None:
        from .record import append_audit_log
        Path(config.out_dir).mkdir(parents=True, exist_ok=True)
        append_audit_log(config.out_dir, {"action": "integer_abi_context",
                         "role": "conditional_assumption_not_verification_evidence",
                         "context": config.integer_abi_context})
    config.pre_export_hooks = [dampen_pileup_pre_export]

    if len(models) > 1:
        # Cross-model panel: one review_fn per configured model so the
        # multi-model dispatch actually invokes each model. Without
        # this map every panel member ran the models[0]-pinned
        # review_fn — the other configured models were never called.
        config.review_fns_by_model = {
            m: make_review_fn(
                client, task_type="audit",
                model_name=(m if m != "default" else None),
                mode=opts.mode, out_dir=opts.out_dir,
            )
            for m in models
        }

    if selected_binary_backend is not None:
        if (config._knowledge_checkpoint_requirement != 'required'
                or config._knowledge_checkpoint_policy != 'bc63-core-v1'
                or config.review_passes != 1 or config.review_fns_by_model):
            raise ValueError('native binary ordinary policy unavailable')
        from packages.ghidra.binary_pipeline import _run_native_binary_audit_in_operation
        result=_run_native_binary_audit_in_operation(
            config, review_fn, native_operation, on_progress=opts.on_progress)
        result.processing_limitations.append(
            'native_binary_initial_only: initial assessment and guarded final report only; '
            'refinement, clean-check, deepen, auxiliary generations, Full and panel unsupported')
    else:
        result = run_orchestrator(config, review_fn, on_progress=opts.on_progress)
    from .review_failures import conclude_reviews
    conclude_reviews(opts.out_dir, result, resumed=opts.same_run_reuse or opts.resume_segment > 1)
    return result


def _maybe_auto_siblings(opts: AuditPipelineOpts) -> None:
    """Auto-siblings pass for binary targets, before the review loop.

    Gate: the flag (``--no-auto-siblings`` clears it) AND a binary
    inventory (``target_kind == 'binary'`` — the checklist builder's
    stamp). Source targets never reach the pass: no discovery, no
    receipt, byte-identical behaviour. Callers that pass no inventory
    (the corpus runner) are likewise untouched. Both ``run`` and
    ``resume`` flow through here — a segment whose predecessor
    already captured seeds reuses them (the pass is idempotent).
    Best-effort belt: the pass never blocks the audit.
    """
    if not opts.auto_siblings:
        return
    inv = opts.inventory
    if not (isinstance(inv, dict) and inv.get("target_kind") == "binary"):
        return
    try:
        from core.audit.auto_siblings import run_auto_siblings
        run_auto_siblings(opts.out_dir, opts.target_path)
    except Exception:  # noqa: BLE001 — enrichment, never a gate
        logger.warning(
            "auto-siblings pass failed — the audit proceeds unseeded",
            exc_info=True,
        )


# Max-alarm merge order. "dark" (claims present, no tool channel could
# verify) sits between dormant and suspicious: it must survive a merge
# against clean/dormant — leaving it unranked gave it the error rank
# (0), so a clean sibling silently flattened the unresolved signal —
# but it never outranks an actual LLM-guess (suspicious) or a
# tool-gated finding.
STATUS_RANK = {
    "error": 0, "clean": 1, "dormant": 2, "dark": 3,
    "suspicious": 4, "finding": 5,
}
_STATUS_RANK = STATUS_RANK
NON_MECHANICAL = ("prefilter:", "llm-claimed:")
_NON_MECHANICAL = NON_MECHANICAL


# ---------------------------------------------------------------------------
# Dual-mode accessor — works on ReviewOutcome objects and plain dicts
# ---------------------------------------------------------------------------


def _is_verification_evidence(ev: str) -> bool:
    """True when evidence is strong enough to prevent a suspicious→clean demotion.

    Thin delegate: verification-grade admission lives in ONE place —
    :func:`core.audit.evidence_grade.is_verification_evidence`.
    """
    from core.audit.evidence_grade import is_verification_evidence
    return is_verification_evidence(ev)


# ---------------------------------------------------------------------------

def _get(item, attr, dict_key=None, default: str=""):
    """Read a field from an object (attribute) or a dict (key)."""
    if isinstance(item, dict):
        return item.get(dict_key or attr, default)
    val = getattr(item, attr, default)
    if val is None:
        return default
    return val


def _set(item, attr, dict_key=None, value=None) -> None:
    """Write a field to an object or dict."""
    if isinstance(item, dict):
        item[dict_key or attr] = value
    else:
        setattr(item, attr, value)


def _get_status(item):
    if isinstance(item, dict):
        return item.get("actual", item.get("status", ""))
    return getattr(item, "status", "")


def _set_status(item, status) -> None:
    if isinstance(item, dict):
        item["actual"] = status
    else:
        item.status = status


def _get_file(item):
    if isinstance(item, dict):
        fid = item.get("function_id", "")
        return fid.rsplit(":", 1)[0] if ":" in fid else item.get("file", "")
    return getattr(item, "file", "")


def _get_evidence(item):
    if isinstance(item, dict):
        return item.get("evidence_tool", "") or item.get("evidence", "")
    return getattr(item, "evidence_tool", "") or ""


def _get_hypothesis(item):
    if isinstance(item, dict):
        return item.get("hypothesis", "") or ""
    return getattr(item, "hypothesis", "") or ""


def _get_bug_class_rr(item):
    if isinstance(item, dict):
        return item.get("bug_class", "") or ""
    rr = getattr(item, "review_result", None) or {}
    return rr.get("bug_class", "") or ""



# -- #4: file-level over-alert dampening ----------------------------------

HYPOTHESIS_CLASS_KW = {
    "arithmetic": ("overflow", "underflow", "integer", "wraparound", "truncat"),
    "bounds": ("bounds", "oob", "out-of-bound", "buffer", "off-by-one"),
    "null_deref": ("null", "nullptr", "nil deref", "null pointer"),
    "concurrency": ("race", "toctou", "concurrent", "deadlock", "mutex", "atomic"),
    "memory_safety": ("free", "use-after", "double-free", "dangling", "uninitiali"),
    "injection": ("inject", "sql", "xss", "command inject", "format string"),
    "auth": ("auth", "permission", "privilege", "bypass", "acl", "access control"),
    "resource_leak": ("leak", "resource", "handle", "descriptor"),
    "type_confusion": ("type confus", "cast", "downcast"),
    "crypto": ("crypto", "random", "weak key", "iv reuse"),
    "information_disclosure": ("disclosure", "information leak", "expose"),
}
_HYPOTHESIS_CLASS_KW = HYPOTHESIS_CLASS_KW


def extract_bug_class(item) -> str:
    """Extract a bug-class label from review result or hypothesis.

    Works on both ReviewOutcome objects and plain dicts.
    """
    bc = _get_bug_class_rr(item)
    if bc and bc != "other":
        return bc
    hyp = _get_hypothesis(item).lower()
    for cls, keywords in HYPOTHESIS_CLASS_KW.items():
        if any(kw in hyp for kw in keywords):
            return cls
    return "other"

_extract_bug_class = extract_bug_class


FILE_CLASS_THRESHOLD = 3
FILE_AGNOSTIC_THRESHOLD = 4
FILE_AGNOSTIC_KEEP = 2
FILE_HEAVY_THRESHOLD = 6
FILE_HEAVY_KEEP = 1
_FILE_CLASS_THRESHOLD = FILE_CLASS_THRESHOLD
_FILE_AGNOSTIC_THRESHOLD = FILE_AGNOSTIC_THRESHOLD
_FILE_AGNOSTIC_KEEP = FILE_AGNOSTIC_KEEP
_FILE_HEAVY_THRESHOLD = FILE_HEAVY_THRESHOLD
_FILE_HEAVY_KEEP = FILE_HEAVY_KEEP


NEAR_DUP_JACCARD = 0.6
DAMPENING_MARKER = "[file-dampening]"
DAMPENING_LOG = "dampening-log.jsonl"


def _hypothesis_tokens(item) -> frozenset:
    import re

    return frozenset(re.findall(r"[a-z0-9_]+", _get_hypothesis(item).lower()))


def _near_duplicate(a: frozenset, b: frozenset) -> bool:
    """Token-Jaccard near-duplicate check between two hypotheses."""
    if not a or not b:
        return False
    union = len(a | b)
    return union > 0 and (len(a & b) / union) >= NEAR_DUP_JACCARD


def _get_function(item):
    if isinstance(item, dict):
        fid = item.get("function_id", "")
        if ":" in fid:
            return fid.rsplit(":", 1)[1]
        return item.get("function", "")
    return getattr(item, "function", "")


def _mark_dampened(item, info: dict) -> None:
    """Stamp a body marker + structured record on a dampened outcome."""
    hyp = _get_hypothesis(item)
    if DAMPENING_MARKER not in hyp:
        _set(item, "hypothesis", value=(hyp + " " + DAMPENING_MARKER).strip())
    if isinstance(item, dict):
        item["file_dampening"] = info
        return
    rr = getattr(item, "review_result", None)
    if isinstance(rr, dict):
        rr["file_dampening"] = info
    else:
        # Outcome objects vary (dicts, dataclasses, mocks); slotted or
        # frozen ones reject the attribute — dampening info is optional.
        with contextlib.suppress(AttributeError):
            item.review_result = {"file_dampening": info}


def dampen_file_pileup(outcomes, records: list | None = None) -> int:
    """Soften evidence-free pile-up findings — never demote to clean.

    Works on both ReviewOutcome objects and plain dicts.

    Vulnerability density is heavy-tailed: the one legacy file with six
    genuine issues is where audits earn their keep, so demotion is at
    most one step (finding→suspicious) and ``suspicious`` outcomes are
    never silenced to ``clean``.

    Two tiers:
    1. Near-duplicate collapse: >=3 evidence-free suspicious/finding
       outcomes in the same file whose hypotheses are near-duplicates
       (token Jaccard >= NEAR_DUP_JACCARD) -> keep strongest, demote
       finding-status rest to suspicious. Suspicious members keep
       their status but are marked as collapsed into the survivor.
    2. File-level cap: >=4 evidence-free findings in the same file ->
       keep top 2 (top 1 at >=6 heavy pile-up), demote the excess
       finding→suspicious.

    Tool-backed findings are never demoted. Every affected outcome
    gets a ``[file-dampening]`` hypothesis/body marker plus a
    structured ``file_dampening`` record, and — when ``records`` is
    supplied — an audit-trail row appended to it.

    Returns the number of status DEMOTIONS (marker-only collapses of
    suspicious siblings are recorded but not counted).
    """
    from collections import defaultdict

    if records is None:
        records = []

    def _has_mechanical(i):
        ev = _get_evidence(outcomes[i])
        return ev and not ev.startswith(NON_MECHANICAL)

    tokens: dict[int, frozenset] = {}

    def _rank_key(i):
        return (
            STATUS_RANK.get(_get_status(outcomes[i]), 0),
            len(tokens.get(i, ())),
            len(_get_hypothesis(outcomes[i])),
        )

    def _dampen(idx, tier, group_size, kept_idx) -> int:
        cur = _get_status(outcomes[idx])
        new = "suspicious" if cur == "finding" else cur
        info = {
            "tier": tier,
            "from_status": cur,
            "to_status": new,
            "group_size": group_size,
            "kept_function": _get_function(outcomes[kept_idx]),
        }
        if new != cur:
            _set_status(outcomes[idx], new)
        _mark_dampened(outcomes[idx], info)
        records.append(
            {
                "file": _get_file(outcomes[idx]),
                "function": _get_function(outcomes[idx]),
                "hypothesis": _get_hypothesis(outcomes[idx]),
                **info,
            }
        )
        return 1 if new != cur else 0

    # Evidence-free suspicious/finding outcomes per file.
    file_groups: dict[str, list[int]] = defaultdict(list)
    for i, o in enumerate(outcomes):
        if _get_status(o) in POSITIVE_STATUSES and not _has_mechanical(i):
            file_groups[_get_file(o)].append(i)
            tokens[i] = _hypothesis_tokens(o)

    already_dampened: set[int] = set()
    dampened = 0

    # --- Tier 1: near-duplicate hypothesis collapse ---
    for indices in file_groups.values():
        # Greedy clustering: an outcome joins the first cluster with a
        # near-duplicate member.
        clusters: list[list[int]] = []
        for i in indices:
            for cluster in clusters:
                if any(_near_duplicate(tokens[i], tokens[j]) for j in cluster):
                    cluster.append(i)
                    break
            else:
                clusters.append([i])

        for cluster in clusters:
            if len(cluster) < FILE_CLASS_THRESHOLD:
                continue
            ranked = sorted(cluster, key=_rank_key, reverse=True)
            for idx in ranked[1:]:
                dampened += _dampen(
                    idx, "near_duplicate", len(cluster), ranked[0],
                )
                already_dampened.add(idx)

    # --- Tier 2: file-level cap on evidence-free findings ---
    for indices in file_groups.values():
        if len(indices) < FILE_AGNOSTIC_THRESHOLD:
            continue
        ranked = sorted(indices, key=_rank_key, reverse=True)
        heavy = len(indices) >= FILE_HEAVY_THRESHOLD
        keep = FILE_HEAVY_KEEP if heavy else FILE_AGNOSTIC_KEEP
        tier = "file_cap_heavy" if heavy else "file_cap"
        for idx in ranked[keep:]:
            if idx in already_dampened:
                continue
            if _get_status(outcomes[idx]) != "finding":
                continue
            dampened += _dampen(idx, tier, len(indices), ranked[0])
            already_dampened.add(idx)

    return dampened

_dampen_file_pileup = dampen_file_pileup


def dampen_pileup_pre_export(result, config) -> None:
    """Pre-export hook: dampen pile-ups and write the audit trail.

    Runs inside the orchestrator BEFORE the journal correction pass
    and the graded findings export, so journal, export and summary
    counters all agree on the dampened statuses. One JSONL row per
    affected finding lands in ``<out_dir>/dampening-log.jsonl``.
    """
    from core.json import append_jsonl

    records: list[dict] = []
    dampened = dampen_file_pileup(result.outcomes, records=records)

    out_dir = getattr(config, "out_dir", None)
    if records and out_dir:
        try:
            # Hardened append (same trail contract as
            # suppressions.jsonl): O_NOFOLLOW refuses a symlink planted
            # at the trail path — the bare open("a") this replaced
            # followed it, redirecting the append to an arbitrary file.
            path = Path(out_dir) / DAMPENING_LOG
            for rec in records:
                append_jsonl(path, rec, sort_keys=True)
        except Exception:
            logger.debug("dampening audit log write failed", exc_info=True)

    if dampened:
        logger.info(
            "file-level dampening: demoted %d pile-up findings "
            "(%d marked; see %s)",
            dampened, len(records), DAMPENING_LOG,
        )
        result.findings = sum(
            1 for o in result.outcomes if o.status == "finding"
        )
        result.suspicious = sum(
            1 for o in result.outcomes if o.status == "suspicious"
        )


# -- Counter-hypothesis direction -------------------------------------------
# Consumed by core/audit/llm_review's clean-counter escalation gate (the
# prose fallback when the structured counter_direction field is absent).

# Refutation-direction markers: the counter-hypothesis argues AGAINST
# the vulnerability (supports clean), not for it. Direction matters —
# a refuting counter is stuffed with vulnerability vocabulary
# ("refcount", "use-after-free", "TOCTOU") because it names the
# mechanisms it defeats, which fooled the vocabulary-only escalation
# heuristic (live corpus case: a review that refuted an SMT
# check-early-release signal and every fresh mechanism was
# re-escalated to suspicious off its own refuting counter).
COUNTER_REFUTATION_KW = (
    "was refuted", "were refuted", "is refuted", "are refuted",
    "has been refuted", "have been refuted",
    "refuted with", "refuted by",
    "not a vulnerability", "not a security concern",
    "not a security issue", "not a security bug",
    "no security impact", "not security-relevant",
    "not security relevant", "not exploitable",
    "cannot be exploited", "defeating it as a security",
    "quality wart",
)


def counter_refutes_vulnerability(counter: str) -> bool:
    """True when the counter-hypothesis argues the vulnerability is NOT
    real (refutation direction), rather than arguing the verdict
    under-calls a real one."""
    lower = (counter or "").lower()
    return any(kw in lower for kw in COUNTER_REFUTATION_KW)
