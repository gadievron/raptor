"""Record tool-confirmed audit findings on the verified-outcomes trail.

/audit's execution-backed confirmations (dark-verify sanitizer
violations, sandboxed dynamic crashes, differential relation
violations, frida attributed-execution receipts) were visible in the
graded findings export and the scorecard's tool-evidence events — but
never entered the verified-outcomes view, so "what has RAPTOR
confirmed" omitted the audit pipeline's tool-proven findings entirely.

This module is the smallest consumption: at findings export, each
finding whose ``discovery.confirmed_by`` carries an EXECUTED confirming
receipt (the executed subset of the orchestrator's
``_CONFIRMED_EVIDENCE`` vocabulary) gets one stamped
:class:`VerifiedOutcome` line on the run-local trail (source 3 of
``core.labeled_attempts.view.collect_outcomes``). Derivation only —
receipts already earned by the tool chokepoints are restated with their
oracle; nothing here mints a confirmation. ``validate:*`` receipts are
deliberately excluded: those verdicts originate in /validate, which has
its own producer, and restating them would double-count.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

#: Executed confirming receipts -> (oracle name, reproducible).
#: Sandboxed executions (dark-verify witnesses, dynamic crashes,
#: differential member runs) are deterministic/replayable; frida
#: receipts are attributed live-process observations — point-in-time,
#: so downstream consumers must not over-claim replayability.
_EXECUTED_RECEIPTS: dict[str, tuple[str, bool]] = {
    "dark_verify:sanitizer-violation": ("sandbox", True),
    "dynamic:crash": ("sandbox", True),
    "differential:confirmed": ("sandbox", True),
    "differential:relation-violation": ("sandbox", True),
    "frida:token-at-sink": ("runtime", False),
    "frida:sanitizer-crash": ("runtime", False),
    "frida:exec-load": ("runtime", False),
}

#: Bound on trail rows appended per export (defence against a
#: pathological findings list; a real run confirms far fewer).
_MAX_TRAIL_ROWS = 200


def record_confirmed_outcomes(
    export: dict[str, Any], out_dir: Path,
) -> int:
    """Append one stamped trail row per execution-confirmed finding.

    Idempotent: a finding that has a signed audit row gets no second one. A
    finding is left out if its row cannot be signed, so that a later export of
    the run can still add it. Best-effort by contract — the export write must never
    fail because the trail could not be updated. Returns the number of
    rows appended.
    """
    try:
        return _record(export, Path(out_dir))
    except Exception as error:  # noqa: BLE001 — trail is derived, never fatal
        logger.warning("the findings that this audit confirmed were not all added to its list of "
                       "verified outcomes, because: %s. The findings export has them", error)
        logger.debug("verified-outcome trail append failed", exc_info=True)
        return 0


def _record(export: dict[str, Any], out_dir: Path) -> int:
    from core.json import append_jsonl, load_jsonl
    from core.labeled_attempts.trail_provenance import (
        TRAIL_PROVENANCE_KEY,
        stamp_outcome_record,
        verify_outcome_record,
    )
    from core.labeled_attempts.view import (
        VERIFIED_OUTCOMES_FILENAME,
        Oracle,
        OutcomeStatus,
        VerifiedOutcome,
    )

    findings = export.get("findings")
    if not isinstance(findings, list) or not findings:
        return 0

    trail = out_dir / VERIFIED_OUTCOMES_FILENAME
    existing = {
        rec.get("finding_id")
        for rec in load_jsonl(trail)
        if isinstance(rec, dict) and rec.get("produced_by") == "audit"
        and verify_outcome_record(rec)
    }

    appended = 0
    for finding in findings:
        if appended >= _MAX_TRAIL_ROWS:
            break
        if not isinstance(finding, dict):
            continue
        if finding.get("status") != "finding":
            # Only promoted findings: a suspicious/dark row's receipt
            # did not carry its claim to a confirmed verdict.
            continue
        fid = finding.get("id")
        if not isinstance(fid, str) or not fid or fid in existing:
            continue
        discovery = finding.get("discovery")
        confirmed_by = (discovery.get("confirmed_by")
                        if isinstance(discovery, dict) else None)
        if not isinstance(confirmed_by, list):
            continue
        receipts = [r for r in confirmed_by if r in _EXECUTED_RECEIPTS]
        if not receipts:
            continue
        oracle_name, reproducible = _EXECUTED_RECEIPTS[receipts[0]]
        file_val = finding.get("file")
        vuln_type = finding.get("vuln_type")
        outcome = VerifiedOutcome(
            finding_id=fid,
            oracle=(Oracle.RUNTIME if oracle_name == "runtime"
                    else Oracle.SANDBOX),
            status=OutcomeStatus.VERIFIED,
            reproducible=reproducible,
            evidence={
                "confirming_receipts": receipts,
                "verification_tier": str(
                    finding.get("verification_tier") or ""),
                "vuln_type": (vuln_type
                              if isinstance(vuln_type, str) else ""),
            },
            file=file_val if isinstance(file_val, str) and file_val
            else None,
            produced_by="audit",
        )
        record = outcome.to_dict()
        # Authorship stamp: the trail reader demotes unstamped records
        # to inconclusive (the run dir is writable by less-trusted
        # code).
        stamp_outcome_record(record)
        if TRAIL_PROVENANCE_KEY not in record:
            raise ValueError("the key that signs them cannot be used")
        append_jsonl(trail, record)
        existing.add(fid)
        appended += 1
    return appended
