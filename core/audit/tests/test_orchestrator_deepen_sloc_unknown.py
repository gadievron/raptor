"""A span-unknown suspicious function is not stranded below the SLOC floor.

The deepen selection computed ``sloc`` as a raw ``line_end -
line_start`` subtraction: a checklist row with ``line_end=None`` and a
real ``line_start`` (span merely unknown) produced a NEGATIVE sloc and
stranded the function as ``below_sloc_floor``. Span-unknown rows now
read sloc 0 = unmeasured, which passes the gate (fail toward
reviewing, not suppressing).
"""

from __future__ import annotations

import time
from typing import Any

import core.audit.orchestrator as _orch
from core.audit.orchestrator import (
    OrchestratorConfig,
    OrchestratorResult,
    ReviewOutcome,
    _deepen_suspicious,
)

MARKER = "[deepen stranded:"


def test_span_unknown_function_reaches_deepen(monkeypatch, tmp_path):
    outcome = ReviewOutcome(
        file="a.c",
        function="big",
        status="suspicious",
        body="review prose",
        hypothesis="hyp",
        review_result={"body": "review prose"},
    )
    checklist = {
        "files": [
            {
                "path": "a.c",
                "functions": [
                    {"name": "big", "line_start": 840, "line_end": None},
                ],
            },
        ],
    }
    result = OrchestratorResult(outcomes=[outcome], suspicious=1)
    config = OrchestratorConfig(
        target_path=tmp_path,
        out_dir=tmp_path,
        sweep_validate_findings=False,
        deepen_suspicious=True,
        enable_session_context=False,
        blind_first_pass=False,
    )
    monkeypatch.setattr(
        _orch, "_build_context",
        lambda cfg, gap, *a, **kw: {
            "file": gap["file"], "function": gap["name"],
        },
    )
    monkeypatch.setattr(_orch, "_check_budget", lambda *a, **kw: False)
    calls: list[str] = []

    def review(ctx: dict[str, Any], cfg: Any) -> ReviewOutcome:
        calls.append(ctx["function"])
        return ReviewOutcome(
            file=ctx["file"],
            function=ctx["function"],
            status="suspicious",
            body="review prose",
            hypothesis="hyp",
            review_result={"body": "review prose"},
        )

    _deepen_suspicious(
        result, config, review, checklist,
        None, None, [], None, set(), time.time(), None,
        max_workers=1,
    )
    assert "big" in calls
    assert MARKER not in outcome.body
