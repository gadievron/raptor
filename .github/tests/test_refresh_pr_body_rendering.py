"""The SCA refresh auto-PR bodies render upstream text inert.

Both scheduled refresh workflows embed upstream-derived text in the
PR bodies they open (typosquat candidate names, per-source refresh
logs, validation verdicts). These pins hold the embedding to the
sanitizing renderer — ``render_pr_body_block.py`` (dynamic fence,
non-printable escaping, length bound) — and keep the raw idioms
(``$(cat file)`` into the body, fixed ``echo '```'`` fences) from
coming back.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA_WF = ROOT / ".github" / "workflows" / "refresh-sca-data.yml"
CALIB_WF = ROOT / ".github" / "workflows" / "refresh-sca-calibration.yml"
RENDERER = ROOT / ".github" / "scripts" / "render_pr_body_block.py"


def _pr_step(workflow: Path) -> str:
    text = workflow.read_text(encoding="utf-8")
    m = re.search(
        r"(?ms)^      - name: Create or update PR\n(.*?)(?=^      - name: )",
        text,
    )
    assert m, f"{workflow.name} lost its 'Create or update PR' step"
    return m.group(1)


def test_renderer_exists() -> None:
    assert RENDERER.is_file(), "render_pr_body_block.py moved or removed"


def test_data_pr_body_renders_the_candidate_file_inert() -> None:
    step = _pr_step(DATA_WF)
    assert (
        'render_pr_body_block.py --file "$CAND"' in step
    ), "typosquat candidate nudge no longer routed through the renderer"
    # The raw idiom this replaced: candidate names are upstream-chosen,
    # so cat-ing the file straight into the body lets a crafted name
    # inject active markup into the review surface.
    assert '$(cat "$CAND")' not in step


def test_calibration_pr_body_renders_both_blocks_inert() -> None:
    step = _pr_step(CALIB_WF)
    for fname, fallback in [
        ("refresh.log", "(per-source status unavailable)"),
        ("validate-verdict.txt", "(validation verdict unavailable)"),
    ]:
        pat = re.compile(
            r"render_pr_body_block\.py \\\n"
            rf'\s+--file "\$RUNNER_TEMP/{re.escape(fname)}" \\\n'
            rf"\s+--fallback '{re.escape(fallback)}'"
        )
        assert pat.search(step), (
            f"{fname} is no longer rendered through the sanitizer "
            "(or its fallback text changed shape)"
        )
    # Fixed-length fences are escapable by any upstream line that
    # itself contains ``` — the renderer owns fencing now.
    assert "echo '```'" not in step


def test_raw_embedding_idioms_absent_from_both_workflows() -> None:
    """Belt-and-braces beyond the PR step: neither workflow may fence
    upstream text with a fixed ``echo '```'`` anywhere."""
    for wf in (DATA_WF, CALIB_WF):
        assert "echo '```'" not in wf.read_text(encoding="utf-8"), wf.name
