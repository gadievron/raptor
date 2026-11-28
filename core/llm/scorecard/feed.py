"""Shared recorder for package-level evidence feeds.

``cve_diff/infra/scorecard.py`` and ``cve_env/infra/scorecard.py``
each carried a copy of the same two pieces — the default-sidecar
resolution and the never-raise ``TOOL_EVIDENCE`` record — around their
(rightly different) adjudication policies. The copies are single-homed
here; the packages keep only their decision classes and adjudication
maps.

Contract:

* Adjudication happens in the CALLER (mechanical, never model-graded);
  this recorder only writes an already-adjudicated outcome.
* Telemetry must never change a run's result: this function never
  raises, returning False on skip (no model) or scorecard I/O trouble.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover — type-only import
    from .scorecard import ModelScorecard

logger = logging.getLogger(__name__)


def record_adjudicated_event(
    decision_class: str,
    model_id: str,
    outcome: str,
    *,
    scorecard: ModelScorecard | None = None,
    context: str = "",
) -> bool:
    """Record one adjudicated ``TOOL_EVIDENCE`` observation onto the
    ``(model_id, decision_class)`` cell. Never raises.

    ``outcome`` is ``"correct"`` / ``"incorrect"`` as decided by the
    caller's mechanical oracle. When no ``scorecard`` is passed, the
    shared sidecar is resolved through
    :func:`core.llm.scorecard.paths.default_scorecard_path`
    (``RAPTOR_SCORECARD_PATH`` override first) — an inline copy of that
    convention is exactly the drift ``paths.py`` exists to prevent.
    ``context`` only labels the debug log on failure (e.g. a CVE id).

    Returns True when an event was recorded; False on skip (no model)
    or scorecard I/O trouble — the caller's result must never depend on
    telemetry succeeding.
    """
    if not model_id:
        return False
    try:
        from .paths import default_scorecard_path
        from .scorecard import EventType, ModelScorecard

        sc = (scorecard if scorecard is not None
              else ModelScorecard(default_scorecard_path()))
        sc.record_event(decision_class, model_id, EventType.TOOL_EVIDENCE, outcome)  # type: ignore[arg-type]
        return True
    except Exception:  # noqa: BLE001 — telemetry must never break the run
        logger.debug(
            "scorecard: %s outcome record failed for %s",
            decision_class, context, exc_info=True,
        )
        return False
