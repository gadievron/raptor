"""The nightly type check runs the universe gate, not a root subset.

The job once invoked ``mypy core/ packages/`` directly, so the other
runtime roots (``engine/``, ``libexec/``, plugin hooks, repo-root
entry modules) were never type-checked anywhere. The fix routes the
step through ``check_mypy_universe.py``, which derives its targets
from ``runtime_universe`` and freezes the adopted error debt in
``mypy_universe_baseline.json``. These pins keep the workflow wired
to that gate and the baseline auditable; the gate's own detector
correctness lives in ``.github/scripts/tests/test_check_mypy_universe.py``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WORKFLOW = REPO / ".github" / "workflows" / "mypy-nightly.yml"
GATE = REPO / ".github" / "scripts" / "check_mypy_universe.py"
BASELINE = REPO / ".github" / "scripts" / "mypy_universe_baseline.json"


def test_workflow_invokes_the_universe_gate() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "python .github/scripts/check_mypy_universe.py" in text
    assert GATE.is_file()


def test_no_hand_rooted_mypy_invocation_remains() -> None:
    """A bare ``mypy <roots...>`` run step would reintroduce the
    hand-maintained root list the gate exists to retire."""
    text = WORKFLOW.read_text(encoding="utf-8")
    # ``mypy`` followed by an argument is an invocation; the bare
    # ``mypy:`` job id / YAML keys are not.
    assert not re.search(r"^\s*mypy\s+\S", text, re.MULTILINE), (
        "mypy-nightly.yml invokes mypy directly — route it through "
        "check_mypy_universe.py so the target set stays derived from "
        "runtime_universe.RUNTIME_ROOTS"
    )


def test_baseline_shape_and_provenance() -> None:
    doc = json.loads(BASELINE.read_text(encoding="utf-8"))
    note = doc.get("note")
    assert isinstance(note, str) and note.strip(), (
        "the adoption-debt baseline needs a provenance note")
    errors = doc["errors"]
    assert isinstance(errors, dict)
    for key, count in errors.items():
        assert isinstance(count, int) and count > 0, (
            f"{key}: counts must be positive integers — zero rows are "
            "dead headroom, delete them")
        assert "::" in key, f"{key}: keys are <relpath>::<error code>"


def test_baseline_keys_point_at_existing_files() -> None:
    """A deleted or renamed module must take its debt rows along —
    stale keys read as coverage while gating nothing."""
    doc = json.loads(BASELINE.read_text(encoding="utf-8"))
    stale = sorted(
        key for key in doc["errors"]
        if not (REPO / key.rsplit("::", 1)[0]).is_file()
    )
    assert not stale, (
        f"baseline rows for file(s) that no longer exist: {stale} — "
        "refresh with check_mypy_universe.py --write-baseline"
    )
