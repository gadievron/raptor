"""Stage A's sandbox-escalation ask follows the structured-choice shape.

The INTERACTIVE PROMPTS doctrine requires every AskUserQuestion
instruction to present structured options with the first option tagged
"(Recommended)" and to name its non-interactive fallback. Stage A's
run-unsandboxed consent used to pose a bare yes/no question with no
options, so interactive sessions improvised the choice shape.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
STAGE_A = (REPO_ROOT / ".claude" / "skills" / "exploitability-validation"
           / "stage-a-oneshot.md")


def test_sandbox_escalation_ask_names_options_and_fallback() -> None:
    text = STAGE_A.read_text(encoding="utf-8")
    ask = text.index("AskUserQuestion")
    block = text[ask:ask + 2000]
    # First option is the safe default and carries the Recommended tag.
    assert "Keep the sandbox (Recommended)" in block
    # A second, explicitly-consented option exists.
    assert "Run unsandboxed" in block
    # The instruction names its non-interactive fallback.
    assert "Non-interactive fallback:" in block
