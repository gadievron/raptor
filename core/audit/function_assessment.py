"""Shadow assessment policy over live review decisions, never new proof authority.

This comparison does not select public verdicts or interpret checker receipts.
Conditional claim support remains a separate statement with its own assumptions.
"""
from __future__ import annotations

from core.schema_constants import AuditStatus as _AuditStatus
_AUDIT_STATUS_FINDING = _AuditStatus.FINDING.value
_AUDIT_STATUS_SUSPICIOUS = _AuditStatus.SUSPICIOUS.value
_AUDIT_STATUS_DARK = _AuditStatus.DARK.value


from collections import Counter
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path

from core.json import dumps_canonical

from .assessment_basis import read_assessment_basis
from .knowledge_requests import KnowledgeOrigin
from .review_claims import read_history

POLICY_VERSION = "function-assessment-shadow-v1"
MAX_ROWS = 1024


@dataclass(frozen=True)
class CompletedAssessment:
    """Transient decision captured by the actual completed review wrapper."""
    origin: KnowledgeOrigin
    attempt_id: str
    status: str
    material_digest: str


def _material(outcome) -> str | None:
    hypothesis = outcome.hypothesis
    hypotheses = outcome.hypotheses
    if (not isinstance(hypothesis, str) or len(hypothesis) > 16384
            or hypotheses is not None and (not isinstance(hypotheses, list) or len(hypotheses) > 64)):
        return None
    try:
        text = dumps_canonical({"hypothesis": hypothesis, "hypotheses": hypotheses})
        return sha256(text.encode()).hexdigest() if len(text.encode()) <= 65536 else None
    except (TypeError, ValueError, UnicodeError):
        return None


def _same_origin(value, origin):
    try:
        return dumps_canonical(value) == dumps_canonical(asdict(origin))
    except (TypeError, ValueError, UnicodeError):
        return False


def capture_completed_assessment(outcome, *, origin, attempt_id) -> CompletedAssessment | None:
    """Call only at the observed review-return seam; never decode from JSON."""
    if type(origin) is not KnowledgeOrigin or type(attempt_id) is not str:
        return None
    review = outcome.review_result
    if not isinstance(review, dict) or review.get("status") != outcome.status:
        return None
    history = read_history(review.get("review_claims"))
    basis = read_assessment_basis(history, pass_id=origin.pass_id, status=outcome.status)
    if (basis is None or basis["basis"] != "model_judgment"
            or basis["attempt_id"] != attempt_id or not _same_origin(basis["origin"], origin)):
        return None
    material = _material(outcome)
    if material is None:
        return None
    return CompletedAssessment(origin, attempt_id, outcome.status, material)


def _unavailable(outcome, reason):
    return {"file": outcome.file, "function": outcome.function, "line": outcome.line,
            "legacy_status": outcome.status, "proposed_status": None,
            "basis": "unavailable", "assurance": "unavailable", "reason": reason,
            "comparison": "unavailable", "authoritative": False}


def _compare(outcome, target_root):
    from .source_review_only import limited, _limited_reason
    if limited(outcome):
        reason = _limited_reason(outcome)
        return _unavailable(outcome, "source_review_only_semantics_unknown" if reason == "source_review_only" else reason), None
    from .review_input_scope import ReviewInputScope
    scope = getattr(outcome, "review_input_scope", None)
    row = _unavailable(outcome, "live_source_scope_unavailable")
    if type(scope) is not ReviewInputScope:
        return row, None
    history = read_history((outcome.review_result or {}).get("review_claims"))
    if (history is None or not scope.matches(file=outcome.file, function=outcome.function,
                                 line_start=outcome.line, source_inputs=history.get("source_inputs"))):
        return {**row, "reason": "review_history_or_occurrence_unavailable"}, None
    if not scope.current(target_root):
        return {**row, "reason": "review_source_changed"}, None
    # Keep existing exact refutation policy; no generic negative event, model
    # objection or tool silence is interpreted as a clean assessment here.
    clean_basis = getattr(outcome, "clean_basis", None)
    if outcome.status == "clean" and clean_basis is None:
        return {**row, "reason": "clean_basis_unavailable"}, None
    if outcome.status == "clean" and clean_basis == "gate_resolved":
        from .orchestrator import _refutations_match_current_source
        if _refutations_match_current_source(outcome, target_path=target_root):
            return {**row, "proposed_status": "clean", "basis": "enumerated_claims_refuted",
                    "assurance": "existing_scoped_refutation", "reason": "exact_current_refutations",
                    "comparison": "same", "limitation": "Enumerated claims only; not proof of whole-function safety."}, scope
        return {**row, "reason": "current_scoped_refutations_unavailable"}, None
    decision = scope.assessment
    if (type(decision) is not CompletedAssessment or decision.origin != scope.origin
            or decision.material_digest != _material(outcome)):
        return {**row, "reason": "completed_reviewer_decision_unavailable_or_changed"}, None
    basis = read_assessment_basis(history, pass_id=scope.origin.pass_id, status=decision.status)
    if (basis is None or basis["basis"] != "model_judgment"
            or basis["attempt_id"] != decision.attempt_id
            or not _same_origin(basis["origin"], scope.origin)):
        return {**row, "reason": "single_completed_reviewer_decision_unavailable"}, None
    # Existing stronger findings keep their policy. This first mapping does
    # not certify their assurance or demote them using a weaker model opinion.
    if outcome.status == "finding":
        return {**row, "reason": "stronger_finding_policy_not_migrated"}, None
    proposed = None
    if decision.status in {_AUDIT_STATUS_FINDING, _AUDIT_STATUS_SUSPICIOUS} and outcome.status in {_AUDIT_STATUS_SUSPICIOUS, _AUDIT_STATUS_DARK}:
        if outcome.hypothesis.strip() or any(isinstance(item, dict) and
                isinstance(item.get("mechanism"), str) and item["mechanism"].strip()
                for item in outcome.hypotheses or []):
            proposed = "suspicious"
    elif decision.status == "clean" and outcome.status == "clean":
        proposed = "clean"
    elif decision.status == "dark" and outcome.status == "dark":
        proposed = "dark"
    if proposed is None:
        return {**row, "reason": "current_concern_not_covered_by_completed_decision"}, None
    return {**row, "proposed_status": proposed, "basis": "model_judgment",
            "claim_intake_complete": history.get("complete") is True,
            "claim_intake_omissions": list(history["omissions"]),
            "assurance": "reasoned_review_only", "reason": "current_completed_review_judgment",
            "comparison": "same" if proposed == outcome.status else "different",
            "review_status": decision.status, "pass_id": decision.origin.pass_id,
            "attempt_id": decision.attempt_id,
            "limitation": "A reasoned assessment is not mechanical proof, scoped refutation or whole-function safety."}, scope


def compare_function_assessments(outcomes, *, target_root: Path) -> dict:
    """Compare final publication outcomes without mutating them or dispatching.

    No persisted record, conditional claim, receipt string or old contributor
    can restore a live reviewer decision. Duplicate occurrences remain unknown.
    """
    selected = list(outcomes[:MAX_ROWS])
    counts = Counter((outcome.file, outcome.function, outcome.line) for outcome in outcomes)
    rows, scopes = [], []
    for outcome in selected:
        key = outcome.file, outcome.function, outcome.line
        if counts[key] != 1:
            row, scope = _unavailable(outcome, "ambiguous_publication_occurrence"), None
        else:
            row, scope = _compare(outcome, target_root)
        rows.append(row)
        scopes.append(scope)
    # A later comparison callback/read must not refresh an earlier decision.
    for index, scope in enumerate(scopes):
        if scope is not None and not scope.current(target_root):
            rows[index] = _unavailable(selected[index], "review_source_changed_during_comparison")
    return {"schema_version": 1, "policy_version": POLICY_VERSION, "mode": "shadow",
            "authoritative": False, "assessments": rows, "omitted": max(0, len(outcomes) - MAX_ROWS),
            "limitations": ["Public verdicts, confidence and finding counts are unchanged.",
                            "Conditional implications stay on their own claims and retain every assumption.",
                            "This policy does not grant finding, G2, refutation or deployment authority.",
                            "Historical and mixed reviewer decisions are not reconstructed."]}
