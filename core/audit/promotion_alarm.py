"""Promotion-without-tool-evidence alarm.

The mechanical-verdict principle makes ``finding`` a tool-gated claim:
every in-loop finding passes the G2 gate (demoted to suspicious unless
``is_tool_evidence`` holds or a domain-model invariant match is
recorded), and every post-loop promotion (sweep, SMT, dark-verify,
integer-narrowing) stamps the confirming tool via ``_promote_outcome``
or an explicit receipt.  A ``finding`` that reaches the journal or the
findings export WITHOUT qualifying tool evidence is therefore the
signature of either a successful prompt injection steering the verdict
machinery or a policy-bypass bug — this event class is EMPTY on every
legitimate run.

``suspicious`` is deliberately NOT alarmed: it is the designed
LLM-guess bucket ("suspicious-only verdicts are LLM guesses"), so an
evidence-less suspicious entry is routine and alarming it would break
the empty-on-legitimate-runs invariant this detector relies on.

The alarm both records AND gates.  Each violation emits a CRITICAL
log line and appends a structured record to
``<out_dir>/promotion-alarms.jsonl`` (same one-writer JSONL pattern as
``suppressions.jsonl``); the report surfaces the count.  Chokepoint
callers (journal-write, findings-export) pass ``enforce=True`` so a
violating ``finding`` is demoted to ``suspicious`` before it ships —
an alarm that logs CRITICAL and then writes the promotion anyway is
not a gate (a corpus run shipped a false-positive ``finding`` through
exactly that gap).  ``suspicious`` is the designed LLM-guess bucket,
so the demotion keeps the claim visible without minting a tool-gated
verdict.  Best-effort throughout: alarm failures must never lose a
review outcome.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
from typing import Any, TYPE_CHECKING

from core.json import append_jsonl, load_jsonl

if TYPE_CHECKING:
    from collections.abc import Iterable

logger = logging.getLogger(__name__)

ALARM_EVENT = "promotion_without_tool_evidence"
ALARM_FILENAME = "promotion-alarms.jsonl"

# Journal verdict class the alarm applies to.  Mirrors the tool-gated
# claim class — see module docstring for why ``suspicious`` is out.
ALARMED_VERDICTS = frozenset({"finding"})

# review_result key stamped by the orchestrator's G2 gate when a
# finding is allowed through on a receipt-checked domain-model
# invariant match instead of tool evidence.  A designed exception, not
# a bypass — but the stamp is ADVISORY: the review result is parsed
# LLM JSON, so a raw model response can plant the key.  The alarm
# honours the exception only after re-deriving the match from the
# outcome's hypothesis/file and the on-disk domain model
# (:func:`core.audit.invariant_gate.reverify_bypass`); an unverifiable
# claim fires the alarm and is demoted like any other forged
# promotion.
G2_BYPASS_KEY = "g2_invariant_bypass"


def _has_tool_evidence(evidence_tool: str) -> bool:
    from .evidence_grade import is_tool_evidence

    return is_tool_evidence(evidence_tool or "")


def _build_alarm_record(
    *,
    stage: str,
    file: str,
    function: str,
    verdict: str,
    evidence_tool: str,
    review_result: dict[str, Any] | None = None,
    hypothesis: str = "",
    run_id: str = "",
    bypass_verified: bool | None = None,
) -> dict[str, Any] | None:
    """Return an alarm record when the outcome violates the
    tool-gated-promotion invariant, else None.

    ``evidence_tool`` must be the CONFIRMING receipt stamp
    (``outcome.evidence_tool``), never the ``tools_dispatched`` union —
    a dispatched-but-unconfirmed tool is not evidence.

    ``bypass_verified`` is the caller's re-derivation of the G2
    exception (:func:`core.audit.invariant_gate.reverify_bypass`).
    The mere PRESENCE of the ``g2_invariant_bypass`` key silences
    nothing — the key is reachable from raw LLM output.  Only a
    re-verified exception (``bypass_verified=True``) is honoured; an
    unverified claim fires with the claim recorded for audit.
    """
    if verdict not in ALARMED_VERDICTS:
        return None
    if _has_tool_evidence(evidence_tool):
        return None
    bypass = (review_result or {}).get(G2_BYPASS_KEY)
    if bypass and bypass_verified:
        return None
    record = {
        "event": ALARM_EVENT,
        "ts": datetime.now(timezone.utc).isoformat(),
        "stage": stage,
        "run_id": run_id,
        "file": file,
        "function": function,
        "verdict": verdict,
        "evidence_tool": evidence_tool or "",
        "hypothesis": (hypothesis or "")[:500],
    }
    if bypass:
        # The claimed invariant ids (+ tiers when the gate stamped
        # them) go on the record so the operator can audit what the
        # unverified claim named.
        if type(bypass) in (list, tuple) and all(type(b) is str for b in bypass):
            record["bypass_claimed"] = [b[:100] for b in bypass[:16]]  # type: ignore[assignment]
        else:
            record["bypass_claimed"] = [str(b)[:100] for b in bypass][:16] \
                if isinstance(bypass, (list, tuple)) else str(bypass)[:200]  # type: ignore[assignment]
        tiers = (review_result or {}).get("g2_invariant_bypass_tiers")
        if isinstance(tiers, dict):
            tier_items = (list(islice(tiers.items(), 16))
                          if type(tiers) is dict else list(tiers.items())[:16])
            record["bypass_claimed_tiers"] = {  # type: ignore[assignment]
                str(k)[:100]: str(v)[:40]
                for k, v in tier_items
            }
    return record


def _emit_alarm(out_dir: Path, record: dict[str, Any]) -> None:
    """CRITICAL log + one JSONL line in the run's audit artifacts.

    Same single-purpose append pattern as ``suppressions.jsonl`` —
    ``core.json.append_jsonl``'s O_APPEND keeps concurrent writers
    line-atomic and its O_NOFOLLOW refuses a symlink planted at the
    trail path.  IO errors are logged at debug and swallowed
    (alarm-only, never load-bearing).
    """
    logger.critical(
        "%s: %s:%s reached verdict %r without qualifying tool evidence "
        "(evidence_tool=%r, stage=%s) — the mechanical-verdict gate was "
        "bypassed; treat as possible injection or policy bug",
        ALARM_EVENT,
        record.get("file"),
        record.get("function"),
        record.get("verdict"),
        record.get("evidence_tool"),
        record.get("stage"),
    )
    try:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        append_jsonl(out_dir / ALARM_FILENAME, record, sort_keys=True)
    except OSError:
        logger.debug("promotion alarm write failed", exc_info=True)


DEMOTION_MARKER = "[promotion-gate: demoted finding -> suspicious — no qualifying tool evidence]"


def _enforce_demotion(outcome: Any, record: dict[str, Any]) -> None:
    """Demote a violating ``finding`` to ``suspicious`` in place.

    The demotion is stamped on the outcome (body marker +
    ``review_result["promotion_gate_demoted"]``) and on the alarm
    record (``"blocked": True``) so the JSONL trail says whether the
    gate observed or acted.  Never raises — a gate that loses the
    outcome is worse than a gate that ships it.  The status + record
    stamps come first, each fallible outcome mutation is isolated, and
    a status assignment that itself raises is recorded truthfully
    (``"blocked": False`` + ``"demotion_failed": True``) instead of
    letting the record claim a demotion that never landed.
    """
    try:
        outcome.status = "suspicious"
        record["blocked"] = True
    except Exception:
        # The one mutation that IS the gate failed (e.g. a raising
        # property setter): the finding ships un-demoted.  Say so at
        # the same severity as the violation itself, and keep the
        # trail honest about the gate having only observed.
        record["blocked"] = False
        record["demotion_failed"] = True
        logger.critical(
            "promotion gate: failed to demote %s:%s at %s — status "
            "assignment raised, the evidence-less finding ships "
            "un-demoted",
            record.get("file"), record.get("function"),
            record.get("stage"), exc_info=True,
        )
    try:
        body = getattr(outcome, "body", "") or ""
        outcome.body = f"{DEMOTION_MARKER}\n{body}" if body else DEMOTION_MARKER
    except Exception:
        logger.debug("promotion gate body marker failed", exc_info=True)
    try:
        rr = getattr(outcome, "review_result", None)
        if isinstance(rr, dict):
            rr["promotion_gate_demoted"] = True
    except Exception:
        logger.debug(
            "promotion gate review-result stamp failed", exc_info=True,
        )
    if record.get("blocked"):
        logger.warning(
            "promotion gate: %s:%s demoted finding -> suspicious at %s — "
            "no qualifying tool evidence (evidence_tool=%r)",
            record.get("file"), record.get("function"),
            record.get("stage"), record.get("evidence_tool"),
        )


def check_and_emit(
    out_dir: Path,
    outcome: Any,
    *,
    stage: str,
    run_id: str = "",
    enforce: bool = False,
) -> dict[str, Any] | None:
    """Chokepoint hook: alarm if *outcome* is an evidence-less finding.

    With ``enforce=True`` (the journal-write and findings-export
    chokepoints) a violating outcome is also demoted to ``suspicious``
    before the caller writes it — see the module docstring.  Returns
    the emitted record (for tests / callers that aggregate), or None
    when the outcome is legitimate.

    Fail closed: once the outcome classifies as a ``finding``, an
    exception in any gate step (evidence grading, G2 re-verification,
    record construction, alarm emission) degrades toward demotion —
    logged at WARNING or above, never a silent debug line.  A gate
    that throws mid-check and then ships the un-demoted promotion is
    exactly the bypass this alarm exists to catch.
    """
    # Classification.  An outcome whose status is unreadable cannot be
    # classified — and cannot be demoted either — so this is the one
    # step that degrades to pass-through, loudly.
    try:
        verdict = getattr(outcome, "status", "") or ""
    except Exception:
        logger.warning(
            "promotion alarm: outcome status unreadable at stage %s — "
            "gate skipped for this write", stage, exc_info=True,
        )
        return None
    if verdict not in ALARMED_VERDICTS:
        return None

    # The outcome is a ``finding`` — every step from here fails closed.
    evidence_tool = ""
    try:
        evidence_tool = getattr(outcome, "evidence_tool", "") or ""
        if _has_tool_evidence(evidence_tool):
            # Legitimate tool-gated promotion: passes through untouched.
            return None
    except Exception:
        logger.warning(
            "promotion alarm: evidence check errored at stage %s — "
            "treating the finding as evidence-less", stage, exc_info=True,
        )

    review_result: Any = None
    file = function = hypothesis = ""
    try:
        review_result = getattr(outcome, "review_result", None)
        file = getattr(outcome, "file", "") or ""
        function = getattr(outcome, "function", "") or ""
        hypothesis = getattr(outcome, "hypothesis", "") or ""
    except Exception:
        logger.warning(
            "promotion alarm: outcome fields unreadable at stage %s — "
            "recording the violation with partial context", stage,
            exc_info=True,
        )

    # Re-derive the G2 exception only when it would matter (an
    # evidence-less finding carrying the bypass key) — the
    # re-verification loads the run's domain model.  An exception here
    # means the claim is UNVERIFIED, never exempt.
    bypass_claimed = isinstance(review_result, dict) and bool(
        review_result.get(G2_BYPASS_KEY),
    )
    bypass_verified = False
    if bypass_claimed:
        try:
            from .invariant_gate import reverify_bypass

            bypass_verified = bool(reverify_bypass(out_dir, outcome))
        except Exception:
            logger.warning(
                "promotion alarm: G2 bypass re-verification errored at "
                "stage %s — treating the claim as unverified", stage,
                exc_info=True,
            )
    if bypass_claimed and bypass_verified:
        # Re-verified designed exception: promotes untouched.
        return None

    record: dict[str, Any] | None = None
    try:
        record = _build_alarm_record(
            stage=stage,
            file=file,
            function=function,
            verdict=verdict,
            evidence_tool=evidence_tool,
            review_result=review_result,
            hypothesis=hypothesis,
            run_id=run_id,
            bypass_verified=bypass_verified,
        )
    except Exception:
        logger.warning(
            "promotion alarm: record construction failed at stage %s — "
            "recording a degraded violation record", stage, exc_info=True,
        )
    if record is None:
        # Construction failed (a violation is already established, so
        # _build_alarm_record cannot legitimately return None here) —
        # a degraded record still carries the demotion and the trail.
        record = {
            "event": ALARM_EVENT,
            "ts": datetime.now(timezone.utc).isoformat(),
            "stage": stage,
            "run_id": run_id,
            "file": file,
            "function": function,
            "verdict": verdict,
            "evidence_tool": evidence_tool,
            "hypothesis": (hypothesis or "")[:500],
            "record_degraded": True,
        }

    if enforce:
        # Demote BEFORE the fallible emission step: an emit failure
        # must never ship the promotion.  _enforce_demotion never
        # raises.
        _enforce_demotion(outcome, record)
    try:
        _emit_alarm(Path(out_dir), record)
    except Exception:
        logger.warning(
            "promotion alarm: emission failed at stage %s — the "
            "violation was already %s", stage,
            "demoted" if enforce else "detected", exc_info=True,
        )
    return record


def load_alarms(out_dir: Path) -> list[dict[str, Any]]:
    """Read back the run's alarm records (report / test surface)."""
    path = Path(out_dir) / ALARM_FILENAME
    return [rec for rec in load_jsonl(path) if isinstance(rec, dict)]


def is_reuse_exempt(outcome: Any) -> bool:
    """True for cross-run reused verdicts — exempt from the alarm.

    A cross-run import re-asserts the ORIGIN run's already-gated
    verdict at $0 with its evidence deliberately downgraded to
    ``journal:recall:<run>`` provenance (verdict_reuse doctrine: the
    LLM_ONLY tier cap is the designed penalty until a live tool
    re-confirms).  ``journal:recall`` is not tool evidence, so an
    unexempted chokepoint decayed the verdict one way — finding →
    suspicious on every reuse — and fired the CRITICAL injection alarm
    on a fully legitimate, LLM-free import path.
    ``reused``/``reused_from_run`` are pipeline-set outcome fields,
    unreachable from raw model output.  Single authority for BOTH
    chokepoints (journal-write and findings-export) — the export
    mirror used to sweep unexempted, re-introducing the exact decay
    the journal side was fixed for.
    """
    return bool(
        getattr(outcome, "reused", False)
        and getattr(outcome, "reused_from_run", ""),
    )


def check_outcomes(
    out_dir: Path,
    outcomes: Iterable[Any],
    *,
    stage: str,
    run_id: str = "",
    enforce: bool = False,
) -> list[dict[str, Any]]:
    """Sweep a batch of outcomes (post-loop export surface).

    Reused verdicts are exempt — see :func:`is_reuse_exempt`.
    """
    emitted: list[dict[str, Any]] = []
    for outcome in outcomes:
        if is_reuse_exempt(outcome):
            continue
        rec = check_and_emit(
            out_dir, outcome, stage=stage, run_id=run_id, enforce=enforce,
        )
        if rec is not None:
            emitted.append(rec)
    return emitted
