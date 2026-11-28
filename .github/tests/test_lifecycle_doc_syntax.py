"""Doc-lint: run-lifecycle invocations in the skill/command markdown.

Why this test exists
--------------------
The RUN LIFECYCLE contract in CLAUDE.md is executed literally by the
model: skill and command markdown bodies are the source of truth for
the exact CLI lines the session runs (SLASH-COMMAND DISPATCH rule 3).
A doc that drifts from ``libexec/raptor-run-lifecycle``'s actual
surface — a renamed subcommand, or a ``start`` example without
``--target`` — produces broken runs that no python test catches.

Two mechanical rules, matching the script's dispatch (derived from
``main()``'s ``action == "<name>"`` chain, never a hand-frozen copy —
the frozen set had already drifted when ``interrupt`` was added; and
CLAUDE.md mandates ``--target`` on every ``start``):

* every ``raptor-run-lifecycle <word>`` reference in CLAUDE.md and
  .claude/**/*.md must use a real subcommand;
* every invocation line that starts with
  ``libexec/raptor-run-lifecycle start`` must carry ``--target``.
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

# parents[2] = .github/tests → .github → repo root. Anchor to this
# file, not $RAPTOR_DIR, so the test inspects its own worktree.
REPO = Path(__file__).resolve().parents[2]

_LIFECYCLE_SCRIPT = REPO / "libexec" / "raptor-run-lifecycle"

#: Matches the dispatch chain's ``action == "<name>"`` comparisons.
_DISPATCH_RE = re.compile(r'\baction == "([a-z][a-z-]*)"')


def _valid_subcommands() -> set[str]:
    """The script's dispatch table, read mechanically. A hand-frozen
    copy here drifted the first time a subcommand was added."""
    text = _LIFECYCLE_SCRIPT.read_text(encoding="utf-8")
    subs = set(_DISPATCH_RE.findall(text))
    assert subs >= {"start", "complete", "fail"}, (
        "raptor-run-lifecycle dispatch extraction broke (found "
        f"{sorted(subs)}) — update _DISPATCH_RE for the new dispatch shape"
    )
    return subs

# `raptor-run-lifecycle` followed on the same line by a bare word.
# Backticks, em-dashes, punctuation etc. end the match, so prose like
# "resolved by `raptor-run-lifecycle`:" is not treated as an
# invocation.
_SUBCOMMAND_RE = re.compile(r"raptor-run-lifecycle[ \t]+([a-z][a-z-]*)")


def _doc_files() -> list[Path]:
    docs = [REPO / "CLAUDE.md"]
    claude = REPO / ".claude"
    for directory, children, names in os.walk(claude):
        if Path(directory) == claude:
            # Other checkouts and their generated output are not our docs.
            children[:] = [name for name in children if name != "worktrees"]
        docs.extend(Path(directory) / name for name in names if name.endswith(".md"))
    return sorted(p for p in docs if p.is_file())


def test_doc_scan_excludes_other_worktrees(tmp_path, monkeypatch):
    monkeypatch.setitem(globals(), "REPO", tmp_path)
    root_doc = tmp_path / "CLAUDE.md"
    root_doc.write_text("checkout instructions\n")
    own_doc = tmp_path / ".claude" / "skills" / "owned" / "SKILL.md"
    own_doc.parent.mkdir(parents=True)
    own_doc.write_text("libexec/raptor-run-lifecycle start --target /src\n")
    foreign = tmp_path / ".claude" / "worktrees" / "other" / "out" / "report.md"
    foreign.parent.mkdir(parents=True)
    foreign.write_text("raptor-run-lifecycle invalid-subcommand\n")
    assert set(_doc_files()) == {root_doc, own_doc}


class LifecycleDocSyntaxTests(unittest.TestCase):
    def test_docs_exist(self):
        """Sanity — the doc set must not silently shrink to nothing."""
        self.assertGreater(len(_doc_files()), 1, msg="doc set unexpectedly empty")

    def test_subcommands_are_real(self):
        valid = _valid_subcommands()
        problems = []
        references = 0
        for doc in _doc_files():
            text = doc.read_text(encoding="utf-8", errors="replace")
            for i, line in enumerate(text.splitlines(), 1):
                for m in _SUBCOMMAND_RE.finditer(line):
                    references += 1
                    if m.group(1) not in valid:
                        problems.append(
                            f"{doc.relative_to(REPO)}:{i}: "
                            f"unknown subcommand {m.group(1)!r}"
                        )
        self.assertGreater(references, 0, msg=(
            "no raptor-run-lifecycle invocation found in any doc — the "
            "RUN LIFECYCLE contract was reworded past this lint's "
            "pattern (or the docs dropped it); update _SUBCOMMAND_RE"
        ))
        self.assertEqual(
            problems, [],
            msg=(
                "docs reference raptor-run-lifecycle subcommands the "
                "script does not dispatch (valid: "
                f"{sorted(valid)}):\n" + "\n".join(problems)
            ),
        )

    def test_start_invocations_carry_target(self):
        problems = []
        for doc in _doc_files():
            text = doc.read_text(encoding="utf-8", errors="replace")
            for i, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if not stripped.startswith("libexec/raptor-run-lifecycle start"):
                    continue
                if "--target" not in stripped:
                    problems.append(f"{doc.relative_to(REPO)}:{i}: {stripped}")
        self.assertEqual(
            problems, [],
            msg=(
                "raptor-run-lifecycle start invocations without --target "
                "(CLAUDE.md mandates it on every start):\n"
                + "\n".join(problems)
            ),
        )


if __name__ == "__main__":
    unittest.main()
