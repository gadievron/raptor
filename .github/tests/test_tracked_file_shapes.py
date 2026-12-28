"""Pure tracked-file shape, glob, mode, and workflow-source contracts."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
from contextlib import nullcontext as _path_nullcontext
from unittest.mock import patch as _path_patch
import pytest as _path_pytest

with (_path_patch.object(sys, "path", sys.path.copy())
      if __name__ != "__main__" else _path_nullcontext()):
    sys.path.insert(0, str(REPO / ".github" / "scripts"))

    from check_tracked_file_census import (  # noqa: E402
        SUBSYSTEMS,
        census_violations,
        mode_violations,
        _glob_to_regex,
    )






@_path_pytest.fixture(autouse=True)
def _scoped_helper_import_path(monkeypatch):
    """Keep lazy helper imports available without modifying borrowed path lists."""
    monkeypatch.setattr(sys, "path", sys.path.copy())
    sys.path.insert(0, str(REPO / '.github' / 'scripts'))



class TestGlobDialect:
    def _match(self, pattern: str, path: str) -> bool:
        return _glob_to_regex(pattern).fullmatch(path) is not None

    def test_star_does_not_cross_directories(self):
        assert self._match("rules/*.yaml", "rules/x.yaml")
        assert not self._match("rules/*.yaml", "rules/a/x.yaml")

    def test_doublestar_matches_zero_or_more_components(self):
        assert self._match("rules/**/*.yaml", "rules/x.yaml")
        assert self._match("rules/**/*.yaml", "rules/a/b/x.yaml")
        assert not self._match("rules/**/*.yaml", "rules/a/b/x.yml")

    def test_leading_doublestar_matches_at_root(self):
        assert self._match("**/README.md", "README.md")
        assert self._match("**/README.md", "a/b/README.md")
        assert not self._match("**/README.md", "a/xREADME.md")

    def test_literal_dots_are_escaped(self):
        # ``.`` in a pattern is a literal dot, not regex any-char —
        # otherwise "a.py" would also bless "aXpy".
        assert self._match("*.py", "a.py")
        assert not self._match("*.py", "aXpy")

    def test_trailing_doublestar_matches_any_suffix(self):
        assert self._match("tests/**", "tests/x")
        assert self._match("tests/**", "tests/a/b")
        assert not self._match("tests/**", "tests")

    def test_trailing_newline_does_not_match(self):
        # ``$``-anchored matching tolerates one string-final newline;
        # the translator must not (fullmatch semantics). The census
        # additionally rejects ANY control byte before patterns are
        # consulted — this pins the regex layer independently.
        assert not self._match("rules/**/*.yaml", "rules/x.yaml\n")
        assert not self._match("*.py", "a.py\n")

    def test_character_classes_are_rejected_loudly(self):
        # ``[ab]`` is outside the dialect; escaping it silently would
        # leave a dead pattern that matches nothing.
        with pytest.raises(ValueError):
            _glob_to_regex("rules/[ab].yaml")



def test_censused_root_set_is_pinned() -> None:
    # Deliberate-membership pin: the anti-vacuity test below iterates
    # the LIVE dict, so silently DELETING a root would leave every
    # census test green while its subsystem loses coverage. Editing
    # this list is the explicit act that removes (or adds) a censused
    # subsystem.
    assert sorted(SUBSYSTEMS) == [
        "core/audit/rules",
        "engine/coccinelle",
        "engine/codeql",
        "engine/negative_controls",
        "engine/semgrep",
    ]



class TestCensus:
    def test_planted_extensionless_stray_is_caught(self):
        # The motivating class: a one-line extensionless scratch file
        # beside a rule pack. No content gate opens it (ruff sees only
        # .py; the fixture suites glob rules/**/*.yaml), so shape is
        # the only tripwire.
        v = census_violations(["engine/semgrep/rules/scratch"])
        assert v == {
            "engine/semgrep": ["engine/semgrep/rules/scratch"],
        }

    # Violation-direction coverage for EVERY censused root — a root
    # whose shapes accidentally widen to "anything" must fail here.
    @pytest.mark.parametrize("stray", [
        "engine/semgrep/rules/notes.txt",
        "engine/coccinelle/rules/scratch",
        "engine/codeql/queries/cpp/extra.yml",  # non-manifest .yml must
                                                # not ride in as "a pack"
        "engine/codeql/tests/java/log-injection/LogInjection.actual",
        "engine/codeql/tests/java/log-injection/output.testproj/data.db",
        "engine/codeql/tests/java/extra.yml",
        "engine/codeql/tests/cpp/truncation/Truncation.actual",
        "engine/codeql/tests/cpp/truncation/output.testproj/data.db",
        "engine/codeql/tests/cpp/extra.yml",
        "engine/negative_controls/notes",
        "core/audit/rules/decompiler/scratch",
    ])
    def test_planted_stray_per_root_is_caught(self, stray):
        root = next(r for r in SUBSYSTEMS if stray.startswith(r + "/"))
        assert census_violations([stray]) == {root: [stray]}

    @pytest.mark.parametrize("name", [
        "engine/semgrep/rules/x.yaml\n",       # shape-passing but for \n
        "engine/semgrep/rules/a/.gitkeep\n",   # payload-capable placeholder
        "engine/semgrep/tests/x\x1by.py",      # ESC mid-name
        # C1 CSI (valid UTF-8, terminal-live) and a bidi override
        # (renders as a different name) — spelled as escapes so no
        # live control/format character sits in this source file.
        "engine/semgrep/rules/x\u009b.yaml",
        "engine/semgrep/rules/x\u202e.yaml",
    ], ids=[
        "trailing-newline", "placeholder-newline", "escape-byte",
        "c1-csi", "bidi-override",
    ])
    def test_control_and_format_names_are_always_violations(self, name):
        v = census_violations([name])
        (lines,) = v.values()
        (line,) = lines
        assert "(control character in file name)" in line
        # The printed form is inert: escapes, never the live character.
        for live in ("\n", "\x1b", "\u009b", "\u202e"):
            assert live not in line

    def test_legitimate_shapes_pass(self):
        assert census_violations([
            "engine/semgrep/rules/python/injection/sqli.yaml",
            "engine/semgrep/rules/registry-cache/.gitkeep",
            "engine/semgrep/tests/java/Deserialize.java",
            "engine/semgrep/tools/cache-packs.py",
            "engine/coccinelle/rules/use_after_free.cocci",
            "engine/coccinelle/source_intel/crypto/packs/openssl.json",
            "engine/coccinelle/tests/.gitignore",
            "engine/coccinelle/api_pack_renderer.py",
            "engine/codeql/queries/cpp/UseAfterMove.ql",
            "engine/codeql/queries/cpp/qlpack.yml",
            "engine/codeql/queries/java/LogInjectionFlow.qll",
            "engine/codeql/tests/java/qlpack.yml",
            "engine/codeql/tests/java/.gitignore",
            "engine/codeql/tests/java/log-injection/LogCases.java",
            "engine/codeql/tests/java/log-injection/LogInjection.ql",
            "engine/codeql/tests/java/log-injection/LogInjection.expected",
            "engine/codeql/tests/cpp/qlpack.yml",
            "engine/codeql/tests/cpp/.gitignore",
            "engine/codeql/tests/cpp/truncation/TruncationCases.c",
            "engine/codeql/tests/cpp/truncation/TruncationCases.cpp",
            "engine/codeql/tests/cpp/truncation/Truncation.ql",
            "engine/codeql/tests/cpp/truncation/Truncation.expected",
            "engine/codeql/suites/README.md",
            "engine/negative_controls/xxe.c",
            "core/audit/rules/decompiler/format-string.yaml",
        ]) == {}

    def test_paths_outside_censused_roots_are_ignored(self):
        # The gate only claims the subsystems it enumerates —
        # libexec/ shims are extensionless by design and must never
        # enter this census.
        assert census_violations([
            "libexec/raptor-run-lifecycle",
            "core/llm/client.py",
            "engine/semgrep-lookalike/scratch",  # sibling name, not the root
        ]) == {}

    def test_root_itself_needs_the_separator(self):
        # A file literally named like a censused root is not "under"
        # it (prefix match is on ``root + "/"``).
        assert census_violations(["engine/semgrepx"]) == {}



class TestModeCensus:
    def test_symlink_and_gitlink_are_violations(self):
        out = mode_violations([
            ("120000", "engine/semgrep/rules/link.yaml"),
            ("160000", "engine/codeql/queries/sub"),
        ])
        assert len(out) == 2
        assert any("symlink" in line for line in out)
        assert any("gitlink" in line for line in out)

    def test_regular_files_and_outside_paths_pass(self):
        assert mode_violations([
            ("100644", "engine/semgrep/rules/x.yaml"),
            ("100755", "engine/coccinelle/api_pack_renderer.py"),
            ("120000", "some/other/link"),  # outside the census
        ]) == []



def test_census_gate_is_wired_into_the_pr_gate() -> None:
    # PR-gate presence pin. Sweep parity is separately enforced by
    # test_ci_controls_docs (exact-set parity between lint.yml's
    # repo-invariants job and miswiring-scan.yml) — but that parity is
    # on script paths, not flags, so --require-git is pinned here for
    # BOTH invocations: without it a checkout failure mode degrades to
    # the exported-tree notice arm and CI goes green on a skipped
    # census.
    wired = "python3 .github/scripts/check_tracked_file_census.py --require-git"
    lint = (REPO / ".github/workflows/lint.yml").read_text(
        encoding="utf-8",
    )
    invariants = lint.split("\n  repo-invariants:", 1)[1]
    assert wired in invariants, (
        "tracked-file census (with --require-git) dropped from "
        "lint.yml's repo-invariants job"
    )
    sweep = (REPO / ".github/workflows/miswiring-scan.yml").read_text(
        encoding="utf-8",
    )
    assert wired in sweep, (
        "tracked-file census (with --require-git) dropped from the "
        "daily sweep"
    )



def test_codeql_offline_entry_point_is_allowed_without_widening_tools():
    assert census_violations(["engine/codeql/tools/offline.py"]) == {}
    for stray in ["engine/codeql/tools/scratch.py", "engine/codeql/tools/offline.py.bak",
                  "engine/codeql/tools/nested/offline.py"]:
        assert census_violations([stray]) == {"engine/codeql": [stray]}
