"""Cross-run verdict reuse — import prior journal verdicts at $0.

When a prior run's journal entry for a function still matches the
function's current source (hash-verified by the gap fold, see
``gaps._fold_project_index``), the prior verdict is imported into THIS
run as a ``reused`` outcome instead of being silently suppressed:

* the run's journal gets a fresh entry (``reused=true``,
  ``reused_from_run=<original run>``, cost $0), so every run carries a
  complete record of the project state it asserted;
* the run summary counts them distinctly ("N reused from prior runs");
* reused findings / suspicious verdicts re-enter mechanical sweeps
  validation — a reused finding must re-earn tool backing with a live
  receipt, never inherit TOOL_BACKED status from a dead one. Until a
  live tool re-confirms, its evidence is ``journal:recall:<run>``
  (graded as non-tool evidence) and its ``tools_dispatched`` set is
  empty, so ``compute_tier()`` caps it at LLM_ONLY.

Eligibility is decided at fold time (hash match + not
context-reduced + no model/strategy change — ``gaps._reuse_ineligibility``);
this module only materialises the already-screened candidates.
"""

from __future__ import annotations

import logging
from typing import Any
from core.coverage.journal import left_out_reason
from core.schema_constants import POSITIVE_STATUSES


logger = logging.getLogger(__name__)


def outcome_from_entry(entry: Any) -> Any:
    """Build a ``reused`` ReviewOutcome from a prior journal entry.

    Evidence conservatism: the outcome's ``evidence_tool`` is
    ``journal:recall:<origin run>`` — the prior entry's tool receipts
    are recorded in ``review_result["prior_evidence_tools"]`` for the
    operator but deliberately NOT replayed as live evidence.
    """
    from .orchestrator import ReviewOutcome

    from core.coverage.ordinary_commit import require_no_reuse
    from .ordinary_verdict_reuse import allow_original_import_projection
    if not allow_original_import_projection(entry):
        require_no_reuse(entry)  # Only the actual one-use maintained import projects G DATA.
    origin = getattr(entry, "reused_from_run", None) or entry.run_id
    hypotheses = [
        h for h in (entry.hypotheses or [])
        if isinstance(h, dict) and h.get("mechanism")
    ]
    hypothesis = hypotheses[0]["mechanism"] if hypotheses else ""

    body = entry.body or ""
    if not body and getattr(entry, "body_offload", None):
        # Offload stub: DELIBERATELY not hydrated. The re-emitted
        # reused row is re-journaled per resume segment, so restoring
        # the prose here would re-inflate the journal the slim tier
        # just shrank, every segment — and the candidates can come
        # from the project index, which has no route back to the
        # producing run's sidecar. The verdict, cwe, and evidence
        # provenance stay inline on the stub; the outcome's
        # HYPOTHESES (and the hypothesis line above) come back empty
        # too — offloaded alongside the body, prose-hint tier only on
        # the function-grade clean/dormant rows the slim tiers touch
        # — so the marker names both. (Claim bodies always travel
        # inline.) The marker must point where the prose actually
        # lives: a run-side slim stub (journal compact --slim-clean)
        # names its sidecar file; an index write-boundary stub
        # carries an EMPTY sidecar name — no sidecar file is ever
        # written for it, the full row stays in the producing run's
        # own journal — so pointing operators at
        # review-journal-bodies.jsonl would send them hunting a file
        # that does not exist.
        pointer = entry.body_offload
        sidecar = (pointer.get("sidecar")
                   if isinstance(pointer, dict) else None)
        if sidecar:
            body = (
                "[body and hypotheses offloaded: "
                "review-journal-bodies.jsonl — journal compact "
                "--slim-clean]"
            )
        else:
            where = (
                f"the journal of run {origin}" if origin
                else "the producing run's journal"
            )
            body = (
                "[body and hypotheses offloaded at the index write "
                f"boundary — the full row stays in {where}]"
            )

    review_result: dict[str, Any] = {
        "status": entry.verdict,
        "reused": True,
        "reused_from_run": origin,
    }
    from .review_claims import read_history

    history = read_history(entry.review_claims)
    from .source_review_only import limited, retain
    if limited(entry.review_claims):
        history = retain(history, entry.review_claims)
    if history is not None:
        review_result["review_claims"] = history
    if entry.cwe:
        review_result["cwe"] = entry.cwe
    if entry.evidence_tools:
        review_result["prior_evidence_tools"] = list(entry.evidence_tools)

    note = (f"[reused: verdict imported from run {origin}; "
            "source hash unchanged]\n\n")
    outcome = ReviewOutcome(
        file=entry.file,
        function=entry.function,
        status=entry.verdict,
        # A verdict that was reused before already starts with the note.
        body=body if body.startswith(note) else note + body,
        hypothesis=hypothesis,
        hypotheses=hypotheses or None,
        # Nobody reviewed a function that was only left out. The row keeps the
        # stamp of that check, also when it is taken over again and again.
        evidence_tool=("+".join(entry.evidence_tools) if left_out_reason(entry) and entry.evidence_tools
                       else f"journal:recall:{origin}"),
        cost_usd=0.0,
        model=entry.model or "",
        duration_s=0.0,
        review_result=review_result,
    )
    outcome.line = entry.line_start or 0
    outcome.reused = True
    outcome.reused_from_run = origin
    from .source_anchor import SOURCE_ANCHOR_PREFIX
    if isinstance(entry.source_hash, str) and entry.source_hash.startswith(SOURCE_ANCHOR_PREFIX):
        outcome.reused_source_anchor = entry.source_hash
    # The basis travels with the verdict, so the reused row's own
    # re-journal never launders it into a fresh "verdict"; a clean from
    # a pre-field row carries "unknown" (which the fold refuses), never
    # the collector's "verdict" default.
    if entry.verdict == "clean":
        from core.coverage.journal import CLEAN_BASIS_UNKNOWN
        outcome.clean_basis = (
            getattr(entry, "clean_basis", None) or CLEAN_BASIS_UNKNOWN
        )
    return outcome


def import_reused_verdicts(
    candidates: dict[str, Any],
    config: Any,
    result: Any,
    *,
    collector: Any = None,
    sarif_cache: Any = None,
    evidence_index: Any = None,
    joern_server: Any = None,
    reviewed_outcomes: Any = None,
    same_run: bool = False,
    acknowledged_imports: dict | None = None,
) -> int:
    """Materialise reuse candidates as outcomes on this run.

    Returns the number of verdicts imported. Best-effort per entry —
    one malformed candidate must not cost the rest.

    ``same_run=True`` is the resume path (``raptor-audit resume``):
    the candidates ARE this run's own journal entries (hash-verified
    by the same-run fold), so the own-journal idempotence guard is
    skipped — re-importing them is the point. Each import appends a
    fresh ``reused=true`` journal row; ``latest_entries`` keeps one
    verdict per function, so counts stay coherent across segments.
    """
    if not candidates:
        return 0

    from .orchestrator import (
        _commit_outcome,
        _proactive_validate,
        _sweep_validate,
        _tally_outcome,
    )

    # Idempotence guard: skip anything this run's own journal already
    # carries. Bypassed for same-run resume, whose candidates are by
    # construction in this run's journal.
    already: set = set()
    if not same_run:
        try:
            from .journal import reviewed_set
            if getattr(config, "out_dir", None):
                already = reviewed_set(config.out_dir)
        except Exception:
            logger.debug(
                "verdict reuse: journal pre-read failed", exc_info=True,
            )

    imported = 0
    resweep_confirmed = 0
    resweep_demoted = 0
    resweep_unconfirmed = 0
    by_status: dict[str, int] = {}

    for key in sorted(candidates):
        entry = candidates[key]
        if key in already:
            continue
        import_capability = None
        import_span = None
        import_ack = None
        try:
            from core.coverage.ordinary_commit import has_descriptor
            if has_descriptor(entry):
                from .ordinary_verdict_reuse import (
                    consume_original_fold_candidate, construct_original_import_outcome,
                    original_import_span,
                )
                import_capability = consume_original_fold_candidate(entry, key, config)
                outcome = construct_original_import_outcome(import_capability)
                import_span = original_import_span(import_capability)
            else:
                outcome = outcome_from_entry(entry)
        except Exception as exc:
            from .ordinary_primary_publication import _protected
            if has_descriptor(entry) and _protected(exc):
                raise
            logger.debug(
                "verdict reuse: could not build outcome for %s",
                key, exc_info=True,
            )
            continue

        # Mechanical re-confirmation: reused findings re-enter the
        # sweeps chain (cheap, no LLM). A finding the tools no longer
        # confirm is demoted by the sweep's own rules; one they do
        # confirm re-earns a live receipt (fresh evidence_tool +
        # tools_dispatched), restoring tool-backed grading honestly.
        if outcome.status == "finding" and config.sweep_validate_findings:
            pre_status = outcome.status
            try:
                outcome = _sweep_validate(
                    outcome,
                    config,
                    sarif_cache,
                    tier_counters=result.tier_counters,
                    evidence_index=evidence_index,
                    joern_server=joern_server,
                )
            except Exception as exc:
                from .ordinary_primary_publication import _protected
                if import_capability is not None and _protected(exc):
                    raise
                logger.debug(
                    "verdict reuse: sweep validation failed for %s",
                    key, exc_info=True,
                )
            with result.counter_lock():
                if outcome.status == "finding":
                    result.sweep_validated += 1
                    # "Confirmed" only when a tool actually stamped a
                    # live receipt — a sweep that raised or found
                    # nothing leaves the finding reused-but-
                    # unconfirmed (kept at the LLM_ONLY tier cap per
                    # the module doctrine above), and reporting that
                    # as a mechanical re-confirmation forged the run
                    # summary's receipt claim.
                    from .evidence_grade import is_tool_evidence
                    if is_tool_evidence(outcome.evidence_tool or ""):
                        resweep_confirmed += 1
                    else:
                        resweep_unconfirmed += 1
                else:
                    result.sweep_demoted += 1
                    resweep_demoted += 1
            if outcome.status != pre_status:
                logger.info(
                    "verdict reuse: %s demoted %s → %s by mechanical "
                    "re-validation", key, pre_status, outcome.status,
                )

        if outcome.status in POSITIVE_STATUSES:
            try:
                outcome = _proactive_validate(
                    outcome,
                    config,
                    evidence_index,
                    tier_counters=result.tier_counters,
                    dispatched_tools=outcome.tools_dispatched,
                    joern_server=joern_server,
                )
            except Exception as exc:
                from .ordinary_primary_publication import _protected
                if import_capability is not None and _protected(exc):
                    raise
                logger.debug(
                    "verdict reuse: proactive validation failed for %s",
                    key, exc_info=True,
                )

        gap = {
            "file": entry.file,
            "name": entry.function,
            "line_start": import_span[0] if import_span is not None else (entry.line_start or 0),
            "line_end": import_span[1] if import_span is not None else entry.line_end,
            "strategies": list(entry.strategies or []),
        }
        try:
            if import_capability is not None:
                from .ordinary_verdict_reuse import publish_original_import
                import_ack = publish_original_import(import_capability, outcome, gap, config)
            elif collector is not None:
                collector.submit(outcome, gap)
            else:
                _commit_outcome(config, outcome, gap)
        except Exception as exc:
            from .ordinary_primary_publication import _protected
            if has_descriptor(entry) and _protected(exc):
                raise
            logger.warning(
                "verdict reuse: commit failed for %s", key, exc_info=True,
            )
            if import_capability is not None:
                continue  # A G import earns no tally without its actual durable ACK.

        if import_capability is not None and acknowledged_imports is not None:
            # DATA output from the actual successful original durable producer.
            # A failed import never reaches this point or suppresses a gap.
            acknowledged_imports[key] = import_ack
        _tally_outcome(result, outcome, reused=True)
        if reviewed_outcomes is not None:
            reviewed_outcomes[key] = outcome
        by_status[outcome.status] = by_status.get(outcome.status, 0) + 1
        imported += 1

    if imported:
        breakdown = ", ".join(
            f"{n} {s}" for s, n in sorted(by_status.items())
        )
        origin_label = (
            "this run's prior segments" if same_run else "prior runs"
        )
        line = (
            f"verdict reuse: {imported} imported from "
            f"{origin_label} ({breakdown})"
        )
        if resweep_confirmed or resweep_demoted or resweep_unconfirmed:
            line += (
                f"; findings mechanically re-validated: "
                f"{resweep_confirmed} confirmed, {resweep_demoted} demoted"
            )
            if resweep_unconfirmed:
                line += (
                    f", {resweep_unconfirmed} reused without live"
                    f" re-confirmation (LLM-only tier cap)"
                )
        logger.info(line)

    return imported
