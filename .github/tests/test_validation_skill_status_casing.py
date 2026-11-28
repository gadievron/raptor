"""Status casing in the exploitability-validation skill texts.

The output-style doctrine allows snake_case statuses in JSON and
Title Case in human-readable output, never ALL-CAPS. The skill texts
teach the pipeline's wording, so an ALL-CAPS status there propagates
into every validation report. SKILL.md quotes the forbidden forms in
order to forbid them; every other file must stay clean.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / ".claude" / "skills" / "exploitability-validation"

# ALL-CAPS status spellings forbidden by the output-style doctrine.
FORBIDDEN = ("RULED OUT", "RULED_OUT", "DISPROVEN", "EXPLOITABLE_")

# SKILL.md quotes the forbidden spellings as counter-examples.
ALLOWED = {"SKILL.md"}


def test_no_all_caps_statuses_in_validation_skill_texts() -> None:
    violations: list[str] = []
    for path in sorted(SKILL_DIR.rglob("*.md")):
        if path.name in ALLOWED:
            continue
        text = path.read_text(encoding="utf-8")
        for token in FORBIDDEN:
            if token in text:
                violations.append(f"{path.name}: {token}")
    assert violations == [], (
        "ALL-CAPS status spellings found (output-style doctrine: "
        f"snake_case in JSON, Title Case in prose): {violations}"
    )
