"""Scorecard feed for environment builds.

The sidecar resolution and never-raise record live in
:func:`core.llm.scorecard.feed.record_adjudicated_event`; this module
owns only the build decision classes and their adjudication. The
sibling feed is ``cve_diff/infra/scorecard.py`` (discovery-side policy
over the same recorder).

Records one ``TOOL_EVIDENCE`` observation per adjudicated build onto
the ``(model, "cve-env:build")`` cell of RAPTOR's model scorecard
(``core/llm/scorecard``). Adjudication is mechanical: the verify DAG
(container status / version-assertion exec_check / functional smoke /
payload probes) is the oracle —

  * verify passed (``success`` / ``verified_partial``) → ``correct``
  * verify ran and refuted the build (``verify_failed``) → ``incorrect``
  * everything else (unresolvable, budget/turn caps, interruption,
    rate limiting, launched-without-verify, errors) → NO record —
    those are infrastructure or no-oracle outcomes, and recording them
    would poison the reliability cells (the cve-diff precedent).

The feed is invoked only by the RAPTOR shim (``libexec/raptor-cve-env``)
after a build run — ``bin/cve-env`` (the operator facade) and the bench
never write the operator's scorecard sidecar as a side effect.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from core.llm.scorecard.feed import record_adjudicated_event

if TYPE_CHECKING:  # pragma: no cover — type-only import
    from core.llm.scorecard.scorecard import ModelScorecard

DECISION_CLASS = "cve-env:build"
#: Operator-described (--describe) builds are a WEAKER oracle than
#: CVE-pinned ones (the verify plan asserts only what the operator
#: described) — a separate decision class keeps their reliability
#: stats from inflating or diluting the CVE-build cell.
DECISION_CLASS_DESCRIBED = "cve-env:build-described"

# status → outcome. Absent statuses record nothing.
_ADJUDICATION: dict[str, str] = {
    "success": "correct",
    "verified_partial": "correct",
    "success_partial": "correct",   # legacy alias
    "verify_failed": "incorrect",
    "no_verify_pass": "incorrect",  # legacy alias
}


def record_build_outcome(
    model_id: str,
    cve_id: str,
    status: str,
    *,
    scorecard: ModelScorecard | None = None,
) -> bool:
    """Record one adjudicated build. Never raises.

    Returns True when an event was recorded; False on skip (no model,
    non-verdict status) or scorecard I/O trouble — telemetry must never
    change a run's result.
    """
    outcome = _ADJUDICATION.get(status)
    if outcome is None:
        return False
    decision_class = (DECISION_CLASS_DESCRIBED
                      if cve_id.startswith("DESC-")
                      else DECISION_CLASS)
    return record_adjudicated_event(
        decision_class, model_id, outcome, scorecard=scorecard, context=cve_id,
    )
