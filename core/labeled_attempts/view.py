"""Oracle-polymorphic read projection over :class:`LabeledAttempt` records.

Absorbs the legacy ``core.verified_outcome`` API (``VerifiedOutcome``,
``Oracle``, ``OutcomeStatus``, ``collect_outcomes``,
``rank_outcomes_for_finding``, ``exemplar_block_for_finding``,
``render_verified_exemplars``, ``render_outcome_summary``,
``from_witness``, ``from_barrier_synthesis``) so consumer code can stay
unchanged after the canonicalisation.

Projection sources, in priority order:

  1. :class:`LabeledAttempt` records discovered via the project / global
     pools — the canonical append substrate. Each record's
     ``sandbox_evidence`` / ``codeql_evidence`` / ``web_evidence`` is
     mapped into a :class:`VerifiedOutcome` with per-oracle outcome
     interpretation (sandbox success → VERIFIED, codeql success → REFUTED,
     web success → VERIFIED).
  2. :class:`~core.witness.types.Witness` records discovered via the
     witness store — legacy backend that still produces raw bytes
     evidence. Each is projected via ``from_witness``.
  3. CodeQL barrier-synthesis records — projected via
     ``from_barrier_synthesis`` (duck-typed; the dataflow package owns
     the actual call site).

The asymmetry the verified-outcome polymorphism buys (sandbox
oracle verifies exploitability; CodeQL oracle refutes the finding) is
resolved once here, in one place — consumers see a uniform ``status``
field regardless of which evidence shape produced the record.
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, TYPE_CHECKING

from core.security.log_sanitisation import escape_nonprintable
from core.security.prompt_envelope import neutralize_tag_forgery


_log = logging.getLogger(__name__)

if TYPE_CHECKING:  # type-only — keep this module import-cheap
    from .types import LabeledAttempt
    from collections.abc import Iterable
    from core.dataflow.barrier_synth import BarrierProposal, SynthResult
    from core.witness.types import Witness


__all__ = [
    "VERIFIED_OUTCOMES_FILENAME",
    "ExemplarSlot",
    "Oracle",
    "OutcomeStatus",
    "ScoredOutcome",
    "VerifiedOutcome",
    "collect_outcomes",
    "exemplar_block_for_finding",
    "exemplar_slot_for_finding",
    "from_barrier_synthesis",
    "from_labeled_attempt",
    "from_witness",
    "rank_outcomes_for_finding",
    "render_outcome_summary",
    "render_retrieved_exemplars",
    "render_verified_exemplars",
]


# ---------------------------------------------------------------------------
# VerifiedOutcome — the consumer-facing view dataclass.
# ---------------------------------------------------------------------------


class Oracle(str, Enum):
    """Which mechanism adjudicated the outcome.

    ``str`` subclass so it serialises as a plain string in JSON output
    without a custom encoder.
    """

    SANDBOX = "sandbox"   # compile + run in core.sandbox -> WitnessOutcome
    FUZZER = "fuzzer"     # AFL++ crash -- execution-verified trigger
    CODEQL = "codeql"     # isBarrier adjudication / trust-witness soundness
    WEB = "web"           # /web live-target dynamic confirmation
    MANUAL = "manual"     # operator-supplied
    CONSENSUS = "consensus"  # independent-source agreement (e.g. /cve-diff
    #                          OSV + NVD fix-pointer consensus)
    RUNTIME = "runtime"   # live-environment behavioural checks (e.g.
    #                       /cve-env's verify DAG against the launched
    #                       container: version assertion + functional smoke)


class OutcomeStatus(str, Enum):
    """What the oracle established about the finding.

    Deliberately oracle-neutral. Note the asymmetry the polymorphism buys:
    a sandbox oracle *verifies exploitability* (the bug fires), while a
    CodeQL/trust oracle most often *refutes* a finding (a sound barrier
    proves it a false positive). Both are oracle-verified outcomes; they
    just land on different statuses.
    """

    VERIFIED = "verified"          # finding confirmed (bug fires / payload confirmed)
    REFUTED = "refuted"            # finding shown NOT to hold (e.g. sound FP)
    INCONCLUSIVE = "inconclusive"  # oracle ran but produced no decisive signal


@dataclass
class VerifiedOutcome:
    """One oracle's verdict on one finding, with oracle-tagged evidence.

    ``evidence`` is an opaque, oracle-specific blob — the schema does not
    try to unify it; per-oracle adapters above build the appropriate
    contents.  ``cwe_id`` / ``file`` are denormalised so retrieval/ranking
    doesn't have to re-join against the underlying record store.

    ``reproducible`` records whether the verdict can be re-derived:
    sandbox + CodeQL are deterministic/replayable (True); live-target web
    confirmation is point-in-time (False) so downstream consumers don't
    over-claim.
    """

    finding_id: str
    oracle: Oracle
    status: OutcomeStatus
    reproducible: bool
    evidence: dict[str, Any] = field(default_factory=dict)

    cwe_id: str | None = None
    file: str | None = None
    produced_by: str | None = None
    authorization: str | None = None
    timestamp: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc),
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "oracle": self.oracle.value,
            "status": self.status.value,
            "reproducible": self.reproducible,
            "evidence": dict(self.evidence),
            "cwe_id": self.cwe_id,
            "file": self.file,
            "produced_by": self.produced_by,
            "authorization": self.authorization,
            "timestamp": self.timestamp.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VerifiedOutcome:
        """Inverse of :meth:`to_dict`. Tolerant of extra keys so future
        schema additions don't break old persisted records."""
        ts_raw = data.get("timestamp")
        if isinstance(ts_raw, str):
            ts = datetime.fromisoformat(ts_raw)
        elif isinstance(ts_raw, datetime):
            ts = ts_raw
        else:
            ts = datetime.now(timezone.utc)
        return cls(
            finding_id=data["finding_id"],
            oracle=Oracle(data["oracle"]),
            status=OutcomeStatus(data["status"]),
            reproducible=bool(data.get("reproducible", False)),
            evidence=dict(data.get("evidence") or {}),
            cwe_id=data.get("cwe_id"),
            file=data.get("file"),
            produced_by=data.get("produced_by"),
            authorization=data.get("authorization"),
            timestamp=ts,
        )


# ---------------------------------------------------------------------------
# Adapters — producer record → VerifiedOutcome.
# ---------------------------------------------------------------------------


# ``outcome_detail`` fields copied onto a projected outcome's evidence. The
# mitigation pair travels with ``signal`` so a SIGABRT raised by a C library
# protection is not read as a plain crash.
_OUTCOME_DETAIL_EVIDENCE_KEYS = (
    "signal", "sanitizer", "stack_hash", "mitigation", "mitigation_effect",
)

_LA_SUCCESS_OUTCOMES: frozenset[str] = frozenset({
    # WitnessOutcome string values that indicate the trigger fired.
    "sanitizer_report", "exit_signal", "flag_captured",
})


def _sandbox_status_from_observed(observed: str, outcome: str) -> OutcomeStatus:
    """Map a labeled_attempt's outcome + observed_outcome to a status.

    ``outcome="success"`` + a triggering observed_outcome → VERIFIED.
    ``outcome="success"`` with no triggering observed_outcome is treated
    as INCONCLUSIVE — success-of-attempt without firing evidence is
    weaker than evidence-backed verification.
    """
    if outcome == "success" and observed in _LA_SUCCESS_OUTCOMES:
        return OutcomeStatus.VERIFIED
    return OutcomeStatus.INCONCLUSIVE


def from_labeled_attempt(la: LabeledAttempt) -> VerifiedOutcome | None:
    """Project a :class:`LabeledAttempt` onto a :class:`VerifiedOutcome`.

    Per-oracle outcome interpretation:

      * ``sandbox_evidence`` + ``outcome="success"`` + triggering
        observed_outcome → VERIFIED. Reproducible.
      * ``codeql_evidence`` + ``is_sound=True`` + ``outcome="success"``
        → REFUTED (a sound barrier proves the flagged finding a false
        positive; an ``uncertain`` outcome stays INCONCLUSIVE even
        when ``is_sound=True``). Reproducible.
      * ``web_evidence`` + ``outcome="success"`` → VERIFIED. NOT
        reproducible (live-HTTP point-in-time).
      * ``web_evidence`` + ``outcome="reasoned_failure"`` +
        ``response_evidence.refuted_by_control`` → REFUTED (the web
        oracle's benign-control experiment showed the signal is page
        noise).
      * Anything else → INCONCLUSIVE.

    Returns ``None`` for records that carry no oracle evidence at all
    (defensive; ``LabeledAttempt.__post_init__`` already enforces ≥1).
    """
    if la.sandbox_evidence is not None:
        se = la.sandbox_evidence
        evidence: dict = {
            "observed_outcome": se.observed_outcome,
            "bytes_hash": se.bytes_hash,
            "bytes_len": se.bytes_len,
        }
        for k in _OUTCOME_DETAIL_EVIDENCE_KEYS:
            v = (se.outcome_detail or {}).get(k)
            if v is not None:
                evidence[k] = v
        if se.target_binary_hash:
            evidence["target_binary_hash"] = se.target_binary_hash
        if se.commit_sha:
            evidence["commit_sha"] = se.commit_sha
        if se.mitigations_active:
            evidence["mitigations_active"] = list(se.mitigations_active)

        return VerifiedOutcome(
            finding_id=la.finding_id,
            oracle=Oracle.SANDBOX,
            status=_sandbox_status_from_observed(
                se.observed_outcome, la.outcome,
            ),
            reproducible=True,
            evidence=evidence,
            cwe_id=la.cwe or None,
            file=(se.outcome_detail or {}).get("file_path"),
            produced_by=la.producing_model or None,
            timestamp=_parse_ts(la.timestamp),
        )

    if la.codeql_evidence is not None:
        cq = la.codeql_evidence
        # Gate REFUTED on BOTH ``is_sound`` (the technical evidence) and
        # the producer's attempt-level outcome (e.g. ``"success"``). An
        # ``uncertain`` outcome with ``is_sound=True`` means the producer
        # itself didn't commit to the result — don't over-claim REFUTED
        # on its behalf. Matches the sandbox-side gate that requires both
        # outcome and observed_outcome.
        sound = bool(cq.is_sound) and la.outcome == "success"
        return VerifiedOutcome(
            finding_id=la.finding_id,
            oracle=Oracle.CODEQL,
            status=(
                OutcomeStatus.REFUTED if sound
                else OutcomeStatus.INCONCLUSIVE
            ),
            reproducible=True,
            evidence={
                "mechanism": "isBarrier",
                "sink_class": cq.sink_class,
                "after_count": cq.after_count,
                "before_count": cq.before_count,
                # The record's stored technical field, verbatim — the
                # projection must not overwrite recorded evidence. The
                # outcome-gated verdict rides under its own key so
                # consumers can tell "technically sound but outcome-
                # uncertain" from "not sound".
                "is_sound": bool(cq.is_sound),
                "outcome_sound": sound,
                "database_path": cq.database_path,
            },
            cwe_id=la.cwe or None,
            file=None,
            produced_by=la.producing_model or None,
            timestamp=_parse_ts(la.timestamp),
        )

    if la.web_evidence is not None:
        we = la.web_evidence
        # REFUTED requires BOTH the producer committing to a reasoned
        # failure AND the evidence carrying a positive control
        # refutation (the web oracle's benign-control legs showed the
        # signal is page noise). A mere failed replay never sets the
        # flag, so flakiness stays INCONCLUSIVE — matching the CodeQL
        # branch's rule that REFUTED needs technical evidence, not
        # just a non-success outcome.
        refuted = (
            la.outcome == "reasoned_failure"
            and bool((we.response_evidence or {}).get("refuted_by_control"))
        )
        if la.outcome == "success":
            web_status = OutcomeStatus.VERIFIED
        elif refuted:
            web_status = OutcomeStatus.REFUTED
        else:
            web_status = OutcomeStatus.INCONCLUSIVE
        return VerifiedOutcome(
            finding_id=la.finding_id,
            oracle=Oracle.WEB,
            status=web_status,
            reproducible=False,  # live-HTTP point-in-time
            evidence={
                "target_url": we.target_url,
                "evidence_type": we.evidence_type,
                "http_request": dict(we.http_request),
                "response_evidence": dict(we.response_evidence),
            },
            cwe_id=la.cwe or None,
            file=None,
            produced_by=la.producing_model or None,
            timestamp=_parse_ts(la.timestamp),
        )

    return None


def _parse_ts(timestamp: str) -> datetime:
    """LabeledAttempt timestamps are ISO-8601 strings (enforced in
    __post_init__). Defensive parse so this projection never fails on a
    malformed record from an older schema version.

    Bad input falls through to ``datetime.min`` (not ``now()``): the
    rank function sorts by recency, and silently freshening a corrupt
    record's timestamp would let it cut in front of legitimate ones.
    Record returns at minimum-time get sorted to the back, where they
    belong.
    """
    if not timestamp:
        return datetime.min.replace(tzinfo=timezone.utc)
    try:
        return datetime.fromisoformat(timestamp)
    except (TypeError, ValueError):
        return datetime.min.replace(tzinfo=timezone.utc)


# --- Witness adapter (verbatim from the legacy verified_outcome) -----------


def _witness_oracle(source: Any) -> Oracle:
    # Import lazily to keep this module's import cost low.
    from core.witness.types import WitnessSource
    if source is WitnessSource.FUZZ:
        return Oracle.FUZZER
    if source is WitnessSource.MANUAL:
        return Oracle.MANUAL
    return Oracle.SANDBOX


def _witness_status(observed: Any) -> OutcomeStatus:
    from core.witness.types import WitnessOutcome
    triggered = {
        WitnessOutcome.SANITIZER_REPORT,
        WitnessOutcome.EXIT_SIGNAL,
        WitnessOutcome.FLAG_CAPTURED,
    }
    if observed in triggered:
        return OutcomeStatus.VERIFIED
    return OutcomeStatus.INCONCLUSIVE


def from_witness(witness: Witness) -> VerifiedOutcome:
    """Project a :class:`~core.witness.types.Witness` onto a
    :class:`VerifiedOutcome`. Carries a reference (``witness_bytes_hash``)
    to the raw bytes; the witness store remains the backend of record.
    """
    from core.witness.types import WitnessSource

    detail = (
        witness.outcome_detail
        if isinstance(witness.outcome_detail, dict)
        else {}
    )
    evidence: dict = {
        "witness_bytes_hash": witness.bytes_hash,
        "observed_outcome": witness.observed_outcome.value,
        "source": witness.source.value,
        "bytes_len": witness.bytes_len,
    }
    for k in _OUTCOME_DETAIL_EVIDENCE_KEYS:
        if k in detail:
            evidence[k] = detail[k]
    if witness.target_binary_hash:
        evidence["target_binary_hash"] = witness.target_binary_hash
    # Mechanical-provenance flag: set ONLY from the store's MAC
    # verification of the manifest (never copied from
    # ``outcome_detail``, which the record's author controls).
    # Threat-status flips gate on it — see
    # ``core.threat_model.link_verified_outcomes``.
    if getattr(witness, "provenance_verified", False):
        evidence["provenance_verified"] = True
    # Store authentication proves record provenance, not that generated code
    # exercised the declared target. Refuse legacy positive LLM artifact rows
    # as well as new ones; descriptive flags or hashes cannot restore authority.
    status = _witness_status(witness.observed_outcome)
    if witness.source is WitnessSource.LLM_EMIT_RUN:
        status = OutcomeStatus.INCONCLUSIVE
        evidence["target_verification"] = "unverified"
        evidence["target_verification_reason"] = "generated_artifact_not_target_receipt"
    return VerifiedOutcome(
        finding_id=str(detail.get("finding_id") or ""),
        oracle=_witness_oracle(witness.source),
        status=status,
        reproducible=witness.source is not WitnessSource.LLM_EMIT_RUN,
        evidence=evidence,
        cwe_id=detail.get("cwe_id"),
        file=detail.get("file_path"),
        produced_by=witness.produced_by,
        timestamp=witness.timestamp,
    )


# --- Barrier-synthesis adapter (verbatim from the legacy verified_outcome) -


_SINK_CLASS_CWE = {
    "cmdi": "CWE-78",
    "sqli": "CWE-89",
    "pathtrav": "CWE-22",
    "xss": "CWE-79",
}


def from_barrier_synthesis(
    proposal: BarrierProposal,
    result: SynthResult,
    *,
    produced_by: str | None = None,
    timestamp: datetime | None = None,
) -> VerifiedOutcome:
    """Project a CodeQL ``isBarrier`` adjudication onto a VerifiedOutcome.

    Where the sandbox oracle emits VERIFIED (the bug fires), the CodeQL
    oracle emits REFUTED on success (sound barrier proves false positive).

    ``BarrierProposal`` / ``SynthResult`` carry no provenance fields, so
    the call site supplies ``produced_by`` / ``timestamp`` explicitly.
    An absent timestamp lands at ``datetime.min`` (the same no-freshening
    rule as :func:`_parse_ts`): unknown-age records sort to the back of
    recency rankings instead of cutting in front of dated ones.
    """
    sound = bool(result.is_sound)
    return VerifiedOutcome(
        finding_id=str(proposal.finding_id or ""),
        oracle=Oracle.CODEQL,
        status=OutcomeStatus.REFUTED if sound else OutcomeStatus.INCONCLUSIVE,
        reproducible=True,
        evidence={
            "mechanism": "isBarrier",
            "sink_class": proposal.sink_class,
            "after_count": result.after_count,
            "before_count": result.before_count,
            "suppressed_fp": bool(result.suppressed_fp),
            "preserved_tp": bool(result.preserved_tp),
        },
        cwe_id=_SINK_CLASS_CWE.get(proposal.sink_class),
        file=None,
        produced_by=produced_by,
        timestamp=timestamp if timestamp is not None else _parse_ts(""),
    )


# ---------------------------------------------------------------------------
# Collect — discover records from all backends and project to VerifiedOutcomes.
# ---------------------------------------------------------------------------


# Run-local VerifiedOutcome sidecar: one ``VerifiedOutcome.to_dict()``
# JSON object per line, appended by producers whose oracle evidence
# doesn't fit the LabeledAttempt shapes (source 3 in collect_outcomes).
VERIFIED_OUTCOMES_FILENAME = "verified-outcomes.jsonl"

# Byte budgets for reading one run-local trail. The trail sits in the
# sandbox-writable run dir and collect_outcomes multiplies the read
# across EVERY project sibling run dir, reachable from prompt
# assembly — an unbudgeted read materialised hundreds of MB of
# outcome objects per planted trail. Real rows are ~1 KiB; 16 MiB
# per trail / 64 KiB per line are generous ceilings, and over-budget
# trails degrade to empty per load_jsonl's contract (a warning, no
# buffering).
_MAX_OUTCOMES_TRAIL_BYTES = 16 * 1024 * 1024
_MAX_OUTCOMES_LINE_BYTES = 64 * 1024


def collect_outcomes(
    output_dir: Path | None,
    *,
    project_root: Path | None = None,
) -> list[VerifiedOutcome]:
    """Collect every visible verified outcome from every backend.

    Sources (best-effort, never raises):

      * :class:`LabeledAttempt` records — read from the project pool (when
        ``project_root`` resolves) plus the global pool.
      * :class:`~core.witness.types.Witness` records — discovered via
        ``core.witness.discover_witness_stores`` (legacy path; preserves
        the previous ``verified_outcome.collect`` behaviour for callers
        that haven't moved their producers).

    Barrier-synthesis records are still emitted by their own pipeline and
    projected via ``from_barrier_synthesis`` at the call site (no store
    discovery needed).
    """
    outcomes: list[VerifiedOutcome] = []

    # 1. LabeledAttempt records — canonical substrate. Each pool is
    # read under its own try block so a failure in one (e.g. bundled
    # corpus when ``RAPTOR_DIR`` is unset in a subprocess test, global
    # pool with permission denied, or an unreadable record on disk)
    # doesn't block the others. The outer wrapping ``try`` is the
    # last-resort safety net so a substrate failure can never block
    # witness discovery below.
    try:
        from .store import (
            _iter_records_in_dir,
            bundled_corpus_path,
            global_pool_path,
            project_pool_path,
        )

        def _safe_records(resolve):
            """Resolve pool path then iterate; swallow per-pool errors."""
            try:
                pool = resolve()
            except Exception:
                _log.debug("pool resolve failed", exc_info=True)
                return
            try:
                yield from _iter_records_in_dir(pool)
            except Exception:
                _log.debug("pool iteration failed for %s", pool, exc_info=True)
                return

        for la in _safe_records(bundled_corpus_path):
            vo = from_labeled_attempt(la)
            if vo is not None:
                outcomes.append(vo)
        if project_root is not None:
            for la in _safe_records(lambda: project_pool_path(project_root)):
                vo = from_labeled_attempt(la)
                if vo is not None:
                    outcomes.append(vo)
        # A run output directory may carry its own per-run pool
        # (producers like the /web oracle write to
        # <out_dir>/labeled_attempts). Read it unless it IS the
        # project pool already read above.
        if output_dir is not None and (
            project_root is None
            or Path(output_dir).resolve() != Path(project_root).resolve()
        ):
            for la in _safe_records(lambda: project_pool_path(output_dir)):
                vo = from_labeled_attempt(la)
                if vo is not None:
                    outcomes.append(vo)
        for la in _safe_records(global_pool_path):
            vo = from_labeled_attempt(la)
            if vo is not None:
                outcomes.append(vo)
    except Exception:
        # Substrate failure must not block witness discovery.
        pass

    # 2. Witness records — legacy backend, unchanged.
    try:
        from core.witness import (
            discover_witness_stores,
            iter_visible_witnesses,
        )
        stores = discover_witness_stores(output_dir, project_root=project_root)
        for _root, w in iter_visible_witnesses(stores):
            outcomes.append(from_witness(w))
    except Exception as exc:
        _log.debug("legacy witness discovery failed: %s", exc)

    # 3. Run-local VerifiedOutcome records — producers whose oracle
    # evidence doesn't fit the LabeledAttempt shapes (e.g. /cve-diff's
    # OSV+NVD fix-pointer consensus) append ``to_dict()`` lines to
    # VERIFIED_OUTCOMES_FILENAME in their run dir. ``load_jsonl`` is
    # the shared hardened trail reader with the same best-effort
    # contract this loop always had: missing/unreadable/symlinked
    # files load as empty, malformed lines are skipped, never fatal.
    from core.json import load_jsonl
    from core.labeled_attempts.trail_provenance import (
        TRAIL_PROVENANCE_KEY,
        verify_outcome_record,
    )

    for run_dir in _verified_outcome_dirs(output_dir, project_root):
        path = run_dir / VERIFIED_OUTCOMES_FILENAME
        for rec in load_jsonl(
            path,
            max_total_bytes=_MAX_OUTCOMES_TRAIL_BYTES,
            max_line_bytes=_MAX_OUTCOMES_LINE_BYTES,
        ):
            if not isinstance(rec, dict):
                continue
            try:
                vo = VerifiedOutcome.from_dict(rec)
            except Exception:
                _log.debug(
                    "skipping malformed verified-outcome record in %s",
                    path, exc_info=True,
                )
                continue
            # The mechanical-provenance flag is minted by the witness
            # path above from MAC verification; a run-local JSONL line
            # is an unauthenticated disk artifact and must not be able
            # to assert it into the threat model's flip gate.
            vo.evidence.pop("provenance_verified", None)
            # Trail records are stamped by their producers with this
            # install's per-purpose MAC (trail_provenance). A record
            # whose token does not verify — unstamped, foreign, or
            # content-edited — must not be able to assert a decisive
            # verdict: demote to INCONCLUSIVE (the same demotion shape
            # ``from_witness`` applies to unverified LLM-emitted
            # witnesses), keeping it out of the Confirmed view and out
            # of VERIFIED-ranked retrieval while staying visible.
            if (vo.status is not OutcomeStatus.INCONCLUSIVE
                    and not verify_outcome_record(rec)):
                vo.evidence["trail_verification"] = "unverified"
                # Why the token failed, for rendering only: "missing"
                # (no token at all — the shape every record written
                # before outcome authentication existed has, and also
                # the cheapest shape to plant) vs "invalid" (a token is
                # present but the content or key changed under it).
                # Presentation-tier: both demote identically; the
                # marker never weakens the fail-closed direction.
                vo.evidence["trail_stamp"] = (
                    "invalid" if rec.get(TRAIL_PROVENANCE_KEY)
                    else "missing")
                vo.evidence["claimed_status"] = vo.status.value
                vo.status = OutcomeStatus.INCONCLUSIVE
            outcomes.append(vo)

    return outcomes


def _verified_outcome_dirs(
    output_dir: Path | None,
    project_root: Path | None,
) -> list[Path]:
    """Candidate directories for run-local verified-outcome files: the
    run itself plus (cross-run view) the project's sibling run dirs.

    Dot/underscore-prefixed children are infrastructure, not run dirs
    (``Project._list_run_dirs`` applies the same filter): in particular
    ``_imported-quarantine/`` holds archive-shipped privileged
    artifacts that import deliberately withheld from consumers, so a
    trail file under it must never feed the verified-outcomes view."""
    dirs: list[Path] = []
    # Dedup on resolved identity: ``output_dir`` often arrives as an
    # unresolved spelling (relative, symlinked, or carrying ".."),
    # while ``iterdir`` yields the direct-child spelling — raw Path
    # equality then admits the same run dir twice and every one of its
    # trail records double-counts in the view.
    seen: set[Path] = set()

    def _add(candidate: Path) -> None:
        try:
            key = candidate.resolve()
        except OSError:
            key = candidate
        if key not in seen:
            seen.add(key)
            dirs.append(candidate)

    if output_dir is not None:
        _add(Path(output_dir))
    if project_root is not None:
        try:
            for child in sorted(Path(project_root).iterdir()):
                if child.name.startswith((".", "_")):
                    continue
                if child.is_dir():
                    _add(child)
        except OSError:
            pass
    return dirs


# ---------------------------------------------------------------------------
# Rank — score outcomes against a finding.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScoredOutcome:
    """A verified outcome scored against a particular finding."""

    outcome: VerifiedOutcome
    score: int
    reason: str


def _cwe_key(raw: Any) -> str:
    """Canonical CWE comparison key — the same normaliser the rest of
    the package uses (``store._canon_cwe``, which retrieval's CWE match
    builds on), so records stored with a non-canonical spelling
    (``"cwe416"``) still score against a canonical finding
    (``"CWE-416"``). Empty/None → ``""`` (never matches: the callers
    require both sides truthy)."""
    if not raw:
        return ""
    from .store import _canon_cwe
    return _canon_cwe(str(raw))


def _score_outcome(
    outcome: VerifiedOutcome, finding: dict[str, Any],
) -> tuple[int, str]:
    finding_id = finding.get("id")
    finding_cwe = finding.get("cwe_id") or finding.get("cwe")
    finding_file = finding.get("file") or finding.get("file_path")

    cwe_match = bool(
        finding_cwe and outcome.cwe_id
        and _cwe_key(outcome.cwe_id) == _cwe_key(finding_cwe)
    )

    if finding_id and outcome.finding_id and outcome.finding_id == finding_id:
        return 10, "exact finding-id match"
    if cwe_match and finding_file and outcome.file == finding_file:
        return 7, "cwe + file match"
    if finding_file and outcome.file == finding_file:
        return 4, "file match"
    if cwe_match:
        return 2, "cwe match"
    return 0, "no structured signal"


def rank_outcomes_for_finding(
    outcomes: Iterable[VerifiedOutcome],
    finding: dict[str, Any],
    *,
    top_k: int = 3,
    statuses: tuple[OutcomeStatus, ...] = (OutcomeStatus.VERIFIED,),
) -> list[ScoredOutcome]:
    """Return the ``top_k`` outcomes most relevant to ``finding``.

    Filters to ``statuses`` first (default: only VERIFIED — exemplar
    retrieval wants successful outcomes to prime on). Drops score-0.
    Ties broken by reproducible-first, then recency.
    """
    scored: list[ScoredOutcome] = []
    for o in outcomes:
        if statuses and o.status not in statuses:
            continue
        score, reason = _score_outcome(o, finding)
        if score == 0:
            continue
        scored.append(ScoredOutcome(outcome=o, score=score, reason=reason))

    scored.sort(
        key=lambda s: (
            -s.score,
            0 if s.outcome.reproducible else 1,
            -s.outcome.timestamp.timestamp(),
            str(s.outcome.evidence.get("witness_bytes_hash", "")),
        ),
    )
    return scored[:top_k]


# ---------------------------------------------------------------------------
# Exemplar block — prompt-side markdown rendering.
# ---------------------------------------------------------------------------


def _safe_prompt(value: Any, *, cap: int = 120) -> str:
    """Defang an untrusted-derived field for inclusion in an LLM prompt."""
    text = escape_nonprintable(
        neutralize_tag_forgery(str(value)), preserve_newlines=False,
    )
    return text if len(text) <= cap else text[:cap] + "…"


_HEADER = "## RAPTOR-verified exemplars"
_INTRO = (
    "Findings like this one that RAPTOR has *previously confirmed* by "
    "execution / adjudication. Use them to calibrate how this bug-class "
    "manifests and is confirmed here — not as patterns to match."
)


def _render_one(scored: ScoredOutcome) -> str:
    o = scored.outcome
    label = _safe_prompt(o.finding_id) if o.finding_id else "(unlinked)"
    where = " in ".join(
        _safe_prompt(p) for p in (o.cwe_id, o.file) if p
    ) or "unknown location"
    evidence_bits = []
    obs = o.evidence.get("observed_outcome")
    if obs:
        evidence_bits.append(_safe_prompt(obs))
    evidence_bits.extend(f"{k}={_safe_prompt(o.evidence[k])}" for k in ("signal", "sanitizer", "mitigation_effect") if o.evidence.get(k))
    evidence = ", ".join(evidence_bits) or "no detail"
    repro = (
        "reproducible" if o.reproducible
        else "point-in-time (not replayable)"
    )
    return (
        f"**{label} — {where}** (match: {scored.reason})\n"
        f"Confirmed by `{o.oracle.value}` → {o.status.value}; "
        f"evidence: {evidence}; {repro}."
    )


def _cap_block_bytes(block: str, *, max_bytes: int) -> str:
    """Hard byte-cap for a rendered exemplar block.

    The entry-dropping loops stop at one entry, so a single oversized
    entry (a ~2000-char code fence plus summaries can near-quadruple
    the default 4096-byte budget) used to escape ``max_bytes``
    entirely. Truncate on the byte budget with an explicit elision
    marker; if the cut lands inside a code fence, close the fence
    first so the marker is not swallowed by it.
    """
    if len(block.encode("utf-8")) <= max_bytes:
        return block
    marker = "\n… (exemplar block truncated to byte budget)\n"
    fence_close = "\n" + _CODE_FENCE
    reserve = len(marker.encode("utf-8")) + len(fence_close.encode("utf-8"))
    budget = max(max_bytes - reserve, 0)
    text = block.encode("utf-8")[:budget].decode("utf-8", errors="ignore")
    if text.count(_CODE_FENCE) % 2 == 1:
        text += fence_close
    capped = text + marker
    # Only reachable when max_bytes is smaller than the marker itself;
    # honour the contract even then.
    if len(capped.encode("utf-8")) > max_bytes:
        capped = capped.encode("utf-8")[:max_bytes].decode(
            "utf-8", errors="ignore",
        )
    return capped


def render_verified_exemplars(
    finding: dict[str, Any],
    outcomes: Iterable[VerifiedOutcome],
    *,
    top_k: int = 3,
    statuses: tuple[OutcomeStatus, ...] = (OutcomeStatus.VERIFIED,),
    max_bytes: int = 4096,
) -> str:
    """Render the finding's nearest verified outcomes as a prompt block.

    Returns ``""`` when nothing relevant matches; callers can concatenate
    unconditionally.
    """
    ranked = rank_outcomes_for_finding(
        outcomes, finding, top_k=top_k, statuses=statuses,
    )
    if not ranked:
        return ""

    header = [_HEADER, "", _INTRO, ""]
    entries: list[str] = [_render_one(s) for s in ranked]

    while True:
        block = "\n\n".join(
            ["\n".join(header).rstrip()] + entries
        ).rstrip() + "\n"
        if len(block.encode("utf-8")) <= max_bytes:
            return block
        if len(entries) == 1:
            # Nothing left to drop; hard-cap the bytes instead.
            return _cap_block_bytes(block, max_bytes=max_bytes)
        entries.pop()


def exemplar_block_for_finding(
    finding: dict[str, Any],
    *,
    outcomes: Iterable[VerifiedOutcome] | None = None,
    output_dir: Any = None,
    use_active_project: bool = True,
    top_k: int = 3,
    statuses: tuple[OutcomeStatus, ...] = (OutcomeStatus.VERIFIED,),
    max_bytes: int = 4096,
) -> str:
    """Collect (if needed) and render the verified-exemplar block for one
    finding, in a single best-effort call.

    Two modes:

      * **Cached** — pass a pre-collected ``outcomes``; collect once per
        run via :func:`collect_outcomes`, then call this per finding.
      * **Convenience** — leave ``outcomes`` ``None`` and this collects
        from ``output_dir`` plus, when ``use_active_project``, the active
        project's sibling runs.

    Returns ``""`` on any failure or empty match.
    """
    try:
        resolved = outcomes
        if resolved is None:
            project_root = None
            if use_active_project:
                try:
                    from core.run.output import _resolve_active_project
                    active = _resolve_active_project()
                    if active:
                        project_root = Path(active[0])
                except Exception:
                    project_root = None
            resolved = collect_outcomes(output_dir, project_root=project_root)
        return render_verified_exemplars(
            finding, resolved,
            top_k=top_k, statuses=statuses, max_bytes=max_bytes,
        )
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Retrieved-exemplar slot — L3 retrieval rendered for the few-shot slot,
# with the legacy VerifiedOutcome block as fallback.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExemplarSlot:
    """One consumer's few-shot exemplar slot: the rendered block plus the
    ids of the L3-retrieved exemplars that populated it.

    ``exemplar_ids`` is empty when the legacy :class:`VerifiedOutcome`
    fallback served the block (or the block is empty) — consumers record
    the ids in their run evidence so A/B feedback can attribute exemplar
    contribution (the write side is ``LabeledAttempt.exemplars_used``).
    """

    block: str = ""
    exemplar_ids: tuple[str, ...] = ()


# Exemplar exploit code rides a fenced block inside the prompt; cap it so
# one oversized candidate can't crowd out the finding's own context.
_MAX_EXEMPLAR_CODE_CHARS = 2000
# Four-backtick fence so a three-backtick run inside the code cannot
# close it; runs of >= 4 backticks in the code are collapsed below.
_CODE_FENCE = "````"
_BACKTICK_RUN_RE = re.compile(r"`{4,}")

_RETRIEVED_INTRO = (
    "Past attempts on this bug class that RAPTOR *confirmed by "
    "execution*. Each names the bug, shows the code that produced the "
    "decisive outcome, and notes the evidence and environment. "
    "Reproducer-tier entries show how to REACH the bug, not how to "
    "weaponize it — treat those as starting points, not finished work. "
    "Use these to calibrate; do not pattern-match."
)


def _safe_code(code: str, *, cap: int = _MAX_EXEMPLAR_CODE_CHARS) -> str:
    """Defang exemplar code for a fenced prompt block: tag forgery
    neutralised, non-printables escaped (newlines kept — it's code),
    fence-breakout backtick runs collapsed, length capped."""
    text = escape_nonprintable(
        neutralize_tag_forgery(str(code)), preserve_newlines=True,
    )
    if len(text) > cap:
        text = text[:cap] + "\n… (truncated)"
    return _BACKTICK_RUN_RE.sub("```", text)


def _render_retrieved_one(exemplar: Any) -> str:
    tier_note = (
        "verified exploit" if exemplar.tier == "exploit"
        else "reproducer — reaches the bug; weaponization not shown"
    )
    header = (
        f"**{_safe_prompt(exemplar.exemplar_id)} — "
        f"{_safe_prompt(exemplar.finding_summary)}** ({tier_note})"
    )
    detail = f"Evidence: {_safe_prompt(exemplar.evidence, cap=200)}."
    if exemplar.environment:
        detail += f" Environment: {_safe_prompt(exemplar.environment, cap=200)}."
    lines = [header, detail]
    if exemplar.distilled_summary:
        lines.append(
            "Approach: " + _safe_prompt(exemplar.distilled_summary, cap=400)
        )
    if exemplar.exploit_code:
        lines.append(
            _CODE_FENCE + "\n" + _safe_code(exemplar.exploit_code)
            + "\n" + _CODE_FENCE
        )
    return "\n".join(lines)


def render_retrieved_exemplars(
    exemplars: Iterable[Any],
    *,
    max_bytes: int = 4096,
) -> str:
    """Render L3-retrieved exemplars (``retrieval.RetrievedExemplar``)
    as the few-shot prompt block.

    Same block contract as :func:`render_verified_exemplars`: the
    ``## RAPTOR-verified exemplars`` heading, ``""`` when there is
    nothing to render (callers concatenate unconditionally), and a
    ``max_bytes`` cap enforced by dropping trailing entries.
    """
    items = list(exemplars)
    if not items:
        return ""

    header = [_HEADER, "", _RETRIEVED_INTRO, ""]
    entries = [_render_retrieved_one(e) for e in items]

    while True:
        block = "\n\n".join(
            ["\n".join(header).rstrip()] + entries
        ).rstrip() + "\n"
        if len(block.encode("utf-8")) <= max_bytes:
            return block
        if len(entries) == 1:
            # Nothing left to drop; hard-cap the bytes instead.
            return _cap_block_bytes(block, max_bytes=max_bytes)
        entries.pop()


def exemplar_slot_for_finding(
    finding: dict[str, Any],
    *,
    outcomes: Iterable[VerifiedOutcome] | None = None,
    output_dir: Any = None,
    use_active_project: bool = True,
    top_k: int = 3,
    statuses: tuple[OutcomeStatus, ...] = (OutcomeStatus.VERIFIED,),
    max_bytes: int = 4096,
) -> ExemplarSlot:
    """Serve one finding's few-shot exemplar slot, best-effort.

    L3 retrieval first (:func:`~core.labeled_attempts.retrieval.
    retrieve_exemplars` — recency decay, code-hash dedup, per-finding
    diversity), rendered via :func:`render_retrieved_exemplars`. When
    retrieval yields nothing (no CWE on the finding, empty pool,
    substrate failure), falls back to the legacy
    :func:`exemplar_block_for_finding` path so behaviour with an empty
    pool is unchanged. Never raises; returns an empty slot on failure.

    ``exemplar_ids`` is populated only on the retrieval path — the
    fallback's :class:`VerifiedOutcome` records have no exemplar ids.
    """
    cwe = None
    try:
        cwe = finding.get("cwe_id") or finding.get("cwe")
    except Exception:
        cwe = None
    if cwe:
        try:
            from .retrieval import retrieve_exemplars
            project_root = None
            if use_active_project:
                try:
                    from core.run.output import _resolve_active_project
                    active = _resolve_active_project()
                    if active:
                        project_root = Path(active[0])
                except Exception:
                    project_root = None
            exemplars = retrieve_exemplars(
                cwe=str(cwe), project_dir=project_root, k=top_k,
            )
            if exemplars:
                block = render_retrieved_exemplars(
                    exemplars, max_bytes=max_bytes,
                )
                if block:
                    ids = tuple(e.exemplar_id for e in exemplars)
                    # exemplar_id is signature-hex + ISO timestamp
                    # (both validated at record construction) — safe
                    # to log verbatim. The log line is the feedback
                    # record for consumers with no persisted evidence
                    # of their own (hunt / trace dispatch).
                    _log.info(
                        "exemplar slot served by L3 retrieval "
                        "(cwe=%s): %s",
                        _safe_terminal(cwe), ", ".join(ids),
                    )
                    return ExemplarSlot(block=block, exemplar_ids=ids)
        except Exception:
            _log.debug(
                "L3 exemplar retrieval failed; using legacy fallback",
                exc_info=True,
            )
    block = exemplar_block_for_finding(
        finding,
        outcomes=outcomes,
        output_dir=output_dir,
        use_active_project=use_active_project,
        top_k=top_k,
        statuses=statuses,
        max_bytes=max_bytes,
    )
    return ExemplarSlot(block=block, exemplar_ids=())


# ---------------------------------------------------------------------------
# Summary — operator-facing rendering (terminal / report output).
# ---------------------------------------------------------------------------


def _safe_terminal(value, *, cap: int = 200) -> str:
    """Defang an untrusted-derived field for terminal output."""
    text = escape_nonprintable(str(value), preserve_newlines=False)
    return text if len(text) <= cap else text[:cap] + "…"


_STATUS_LABEL = {
    OutcomeStatus.VERIFIED: "Verified",
    OutcomeStatus.REFUTED: "Refuted",
    OutcomeStatus.INCONCLUSIVE: "Inconclusive",
}


def render_outcome_summary(outcomes: Iterable[VerifiedOutcome]) -> str:
    """Render a grouped operator-facing summary: total, an oracle ×
    status table, and a list of the confirmed (Verified) findings.
    """
    items: list[VerifiedOutcome] = list(outcomes)
    if not items:
        return "No verified outcomes found.\n"

    lines: list[str] = [f"Verified outcomes: {len(items)} total", ""]

    by = Counter((o.oracle, o.status) for o in items)
    lines.append("By oracle x status:")
    for oracle in Oracle:
        cells = [
            (st, by[(oracle, st)])
            for st in OutcomeStatus
            if by[(oracle, st)]
        ]
        if not cells:
            continue
        cell_str = "  ".join(
            f"{_STATUS_LABEL[st]}={n}" for st, n in cells
        )
        lines.append(f"  {oracle.value:<8} {cell_str}")

    # Records demoted for carrying NO authentication token are the
    # upgrade-visible shape: everything verified before outcome
    # authentication existed reads Inconclusive until re-validated.
    # Count only — an unstamped record is indistinguishable from a
    # planted one, so the note names both readings and never restores
    # trust.
    unstamped = sum(
        1 for o in items
        if o.evidence.get("trail_verification") == "unverified"
        and o.evidence.get("trail_stamp") == "missing"
    )
    if unstamped:
        lines += ["", (
            f"Note: {unstamped} record(s) carry no outcome-authentication "
            "stamp (written before this install stamped outcomes, or by "
            "another install) and are counted as Inconclusive, not "
            "Verified — re-run validation to re-earn verified status."
        )]

    verified = [o for o in items if o.status is OutcomeStatus.VERIFIED]
    if verified:
        lines += ["", f"Confirmed ({len(verified)}):"]
        for o in verified:
            fid = _safe_terminal(o.finding_id) if o.finding_id else "(unlinked)"
            cwe = _safe_terminal(o.cwe_id) if o.cwe_id else "?"
            where = _safe_terminal(o.file) if o.file else "?"
            obs = o.evidence.get("observed_outcome", "")
            repro = "reproducible" if o.reproducible else "point-in-time"
            detail = (
                f"{o.oracle.value}: {_safe_terminal(obs)}; {repro}"
                if obs else f"{o.oracle.value}; {repro}"
            )
            if o.evidence.get("operator_described"):
                # --describe builds: verified against an operator
                # assertion, not a CVE record — a weaker oracle the
                # reader must see, not infer from a DESC- id.
                detail += "; operator-described"
            lines.append(f"  - {fid}  {cwe}  {where}  [{detail}]")

    return "\n".join(lines).rstrip() + "\n"
