"""No red/green circle glyphs in tracked files (output-style doctrine).

Red/green status indicators are perspective-dependent (bad for
defenders is not bad for researchers), so the output-style doctrine
forbids them everywhere in operator-facing content. The generators were
brought into line, but a packaged doc kept teaching the old format —
this census keeps every tracked file clean except the doctrine texts
that quote the glyphs in order to forbid them, and the tests that
enforce the ban on specific surfaces.
"""

import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

GLYPHS = ("\N{LARGE RED CIRCLE}", "\N{LARGE GREEN CIRCLE}")

# Files allowed to contain the glyphs: doctrine texts quoting them as
# forbidden, and tests asserting their absence (glyph literals in the
# assertion). Anything else is a violation.
ALLOWED = {
    "CLAUDE.md",
    ".claude/skills/exploitability-validation/SKILL.md",
    "packages/sca/tests/test_report.py",
    "core/coverage/tests/test_store_summary.py",
    "core/audit/tests/test_progress_glyphs.py",
    ".github/tests/test_red_green_glyph_census.py",
}


def _tracked_files() -> "list[str]":
    out = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files", "-z"],
        capture_output=True, check=True,
    ).stdout
    return [p.decode("utf-8") for p in out.split(b"\0") if p]


def test_no_red_green_circles_outside_doctrine_quotes() -> None:
    violations: list[str] = []
    for rel in _tracked_files():
        if rel in ALLOWED:
            continue
        path = REPO_ROOT / rel
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary or unreadable — not a text surface
        if any(glyph in text for glyph in GLYPHS):
            violations.append(rel)
    assert violations == [], (
        "red/green circle glyphs found (output-style doctrine forbids "
        f"them in operator-facing content): {violations}"
    )
