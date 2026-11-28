"""Scorecard feed for the discovery agent.

The sidecar resolution and never-raise record live in
:func:`core.llm.scorecard.feed.record_adjudicated_event`; this module
owns only the discovery decision class and its adjudication. The
sibling feed is ``cve_env/infra/scorecard.py`` (build-side policy over
the same recorder).

Records one ``TOOL_EVIDENCE`` observation per adjudicated discovery
pick onto the ``(model, "cve-diff:discovery")`` cell of RAPTOR's
model scorecard (``core/llm/scorecard``). Adjudication is mechanical,
not model-graded: stages 2-5 of the pipeline (acquire → resolve →
diff → shape check) verify the submitted ``(repo, sha)`` by actually
cloning and diffing it —

  * the pick survives extraction        → ``correct``
  * the pick is refuted by those stages → ``incorrect``

Transient failures (network, rate limits) are NOT recorded — only
verdict-shaped refutations (see ``Pipeline.run``'s classification),
so infrastructure noise never poisons the reliability cells.

The feed is opt-in from the entry points (``Pipeline.scorecard_enabled``)
so library callers, the bench, and unit tests never write to the
operator's scorecard sidecar as a side effect.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from core.llm.scorecard.feed import record_adjudicated_event

if TYPE_CHECKING:  # pragma: no cover — type-only import
    from core.llm.scorecard.scorecard import ModelScorecard

DECISION_CLASS = "cve-diff:discovery"


def record_discovery_outcome(
    model_id: str,
    cve_id: str,
    *,
    verified: bool,
    scorecard: ModelScorecard | None = None,
) -> bool:
    """Record one adjudicated discovery pick. Never raises.

    Returns True when an event was recorded, False on skip (no model)
    or scorecard I/O trouble — the pipeline result must never depend
    on telemetry succeeding.
    """
    return record_adjudicated_event(
        DECISION_CLASS,
        model_id,
        "correct" if verified else "incorrect",
        scorecard=scorecard,
        context=cve_id,
    )
