"""Allowlist/blocklist terminology in core/dataflow's own prose.

RAPTOR's own docstrings and comments use allowlist/blocklist. (Vocab
tokens that match identifiers in SCANNED codebases — e.g. the audit
sanitizer-name lexicon — are a different surface and keep the legacy
spellings by design; none of those live in this package.)
"""

from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parents[1]

# Composed so this census does not flag itself.
LEGACY_TOKENS = tuple(colour + "list" for colour in ("white", "black"))


def test_no_legacy_list_terminology_in_package() -> None:
    violations: list[str] = []
    for path in sorted(PACKAGE_DIR.rglob("*.py")):
        text = path.read_text(encoding="utf-8").lower()
        for token in LEGACY_TOKENS:
            if token in text:
                violations.append(f"{path.relative_to(PACKAGE_DIR)}: {token}")
    assert violations == [], (
        f"use allowlist/blocklist terminology: {violations}"
    )
