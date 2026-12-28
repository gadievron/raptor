"""Tests for .github/scripts/check_tracked_file_census.py — the
per-subsystem tracked-file shape census."""

from __future__ import annotations

import os
import shutil
import subprocess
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
        main,
    )




@_path_pytest.fixture(autouse=True)
def _scoped_helper_import_path(monkeypatch):
    """Keep lazy helper imports available without modifying borrowed path lists."""
    monkeypatch.setattr(sys, "path", sys.path.copy())
    sys.path.insert(0, str(REPO / '.github' / 'scripts'))










@pytest.fixture()
def scratch_repo(tmp_path: Path) -> Path:
    """A minimal git repo with a clean censused population. Adds to
    the INDEX only (the gate reads the index), so no commit identity
    is needed. Skips when git is unavailable — same degrade as the
    gate itself."""
    if shutil.which("git") is None:
        pytest.skip("git unavailable")
    repo = tmp_path / "repo"
    rules = repo / "engine/semgrep/rules"
    rules.mkdir(parents=True)
    (rules / "ok.yaml").write_text("rules: []\n", encoding="utf-8")
    (rules / ".gitkeep").write_text("", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    return repo


class TestScratchRepoEndToEnd:
    """Planted-file integration: the whole pipeline (git parsing, mode
    and name validation, .gitkeep emptiness) against a throwaway index
    — never the real tree."""

    def _gate(self, repo: Path, capsys) -> tuple[int, str]:
        rc = main(["--root", str(repo)])
        return rc, capsys.readouterr().out

    def test_clean_scratch_repo_passes(self, scratch_repo, capsys):
        rc, out = self._gate(scratch_repo, capsys)
        assert rc == 0 and "[file-census] clean:" in out

    def test_trailing_newline_name_fails(self, scratch_repo, capsys):
        evil = scratch_repo / "engine/semgrep/rules/evil.yaml\n"
        evil.write_text("rules: []\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(scratch_repo), "add", "-A"],
                       check=True)
        rc, out = self._gate(scratch_repo, capsys)
        assert rc == 1
        assert "control character in file name" in out
        assert "evil.yaml\\x0a" in out  # escaped, never raw

    def test_content_bearing_gitkeep_fails(self, scratch_repo, capsys):
        keep = scratch_repo / "engine/semgrep/rules/.gitkeep"
        keep.write_text("#!/bin/sh\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(scratch_repo), "add", "-A"],
                       check=True)
        rc, out = self._gate(scratch_repo, capsys)
        assert rc == 1 and "content-bearing .gitkeep" in out

    def test_tracked_symlink_fails(self, scratch_repo, capsys):
        link = scratch_repo / "engine/semgrep/rules/link.yaml"
        link.symlink_to("ok.yaml")
        subprocess.run(["git", "-C", str(scratch_repo), "add", "-A"],
                       check=True)
        rc, out = self._gate(scratch_repo, capsys)
        assert rc == 1 and "symlink" in out

    def test_gitlink_entry_fails(self, scratch_repo, capsys):
        # A submodule pointer census-blessed as "some file" is the
        # worst shape; fabricate the 160000 index entry directly.
        subprocess.run(
            ["git", "-C", str(scratch_repo), "update-index", "--add",
             "--cacheinfo",
             "160000,0123456789012345678901234567890123456789,"
             "engine/semgrep/rules/sub.yaml"],
            check=True,
        )
        rc, out = self._gate(scratch_repo, capsys)
        assert rc == 1 and "gitlink" in out

    @pytest.mark.usefixtures("raw_byte_filenames")
    def test_non_utf8_name_fails_closed_without_traceback(
        self, scratch_repo, capsys,
    ):
        raw = os.path.join(
            os.fsencode(scratch_repo), b"engine/semgrep/rules/\xffx.yaml",
        )
        with open(raw, "wb") as fh:
            fh.write(b"rules: []\n")
        subprocess.run(["git", "-C", str(scratch_repo), "add", "-A"],
                       check=True)
        # Fail-closed direction pinned: this must stay a violation —
        # an errors="replace" style "fix" that normalises the name
        # into a matchable one turns undecodable paths into a pass.
        rc, out = self._gate(scratch_repo, capsys)
        assert rc == 1 and "not valid UTF-8" in out

    def test_c1_and_bidi_names_fail_with_inert_output(
        self, scratch_repo, capsys,
    ):
        # C1 CSI (U+009B) and a bidi override (U+202E) are valid
        # UTF-8, so they survive decode and would shape-match but for
        # the categorical Cc/Cf check.
        # Escape-spelled: no live control/format char in source.
        for fname in ("evil\u009b.yaml", "evil\u202e.yaml"):
            path = scratch_repo / "engine/semgrep/rules" / fname
            path.write_text("rules: []\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(scratch_repo), "add", "-A"],
                       check=True)
        rc, out = self._gate(scratch_repo, capsys)
        assert rc == 1
        assert "evil\\x9b.yaml" in out and "evil\\u202e.yaml" in out
        # Byte-clean output (LC_ALL=C style audit): no live control
        # or format character anywhere in the report.
        assert not any(
            ch for ch in out
            if ch != "\n" and (ord(ch) < 0x20 or 0x7f <= ord(ch) <= 0x9f
                               or ch == "\u202e")
        )

    def test_poisoned_git_env_is_scrubbed(
        self, scratch_repo, tmp_path, capsys, monkeypatch,
    ):
        # Inherited GIT_INDEX_FILE=<missing> makes git census an
        # EMPTY index as clean; GIT_DIR retargets another repository.
        # Both must be scrubbed from the gate's subprocesses.
        stray = scratch_repo / "engine/semgrep/rules/scratch"
        stray.write_text("x\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(scratch_repo), "add", "-A"],
                       check=True)
        other = tmp_path / "other-repo"
        other.mkdir()
        subprocess.run(["git", "-C", str(other), "init", "-q"],
                       check=True)
        monkeypatch.setenv("GIT_INDEX_FILE",
                           str(tmp_path / "no-such-index"))
        monkeypatch.setenv("GIT_DIR", str(other / ".git"))
        rc, out = self._gate(scratch_repo, capsys)
        assert rc == 1 and "engine/semgrep/rules/scratch" in out

    def test_require_git_fails_a_zero_entry_census(
        self, tmp_path, capsys,
    ):
        if shutil.which("git") is None:
            pytest.skip("git unavailable")
        empty = tmp_path / "empty-repo"
        empty.mkdir()
        subprocess.run(["git", "-C", str(empty), "init", "-q"],
                       check=True)
        # Tracking data present but zero censused files: vacuous —
        # always wrong where --require-git is set.
        assert main(["--root", str(empty), "--require-git"]) == 1
        assert "zero tracked files" in capsys.readouterr().out
        assert main(["--root", str(empty)]) == 0  # bare mode: visible
        assert "0 tracked files" in capsys.readouterr().out

    def test_require_git_makes_the_notice_arm_fail(
        self, tmp_path, capsys,
    ):
        if shutil.which("git") is None:
            pytest.skip("git unavailable")
        # An invalid owned gitdir boundary prevents discovery of an enclosing
        # checkout when this suite's private scratch is inside the repository.
        bare = tmp_path / "not-a-repo"
        bare.mkdir()
        (bare / ".git").write_text("gitdir: missing-owned-gitdir\n")
        assert main(["--root", str(bare)]) == 0  # notice arm
        assert "notice" in capsys.readouterr().out
        assert main(["--root", str(bare), "--require-git"]) == 1
        assert "error" in capsys.readouterr().out


class TestRealTree:
    """Integration against the actual checkout (skipped without git,
    same degrade as the gate script itself)."""

    def _tracked(self) -> list[str]:
        proc = subprocess.run(
            ["git", "-C", str(REPO), "ls-files", "-z", "--",
             *sorted(SUBSYSTEMS)],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip("\0"):
            pytest.skip("not a git checkout (or git unavailable)")
        return [p for p in proc.stdout.split("\0") if p]

    def test_current_tree_is_clean(self):
        assert census_violations(self._tracked()) == {}

    def test_every_censused_root_is_populated(self):
        # Anti-vacuity: a renamed or moved subsystem root must fail
        # here, not leave the census silently covering nothing (root
        # DELETION from the dict is separately pinned by the
        # membership test above).
        tracked = self._tracked()
        empty = [
            root for root in SUBSYSTEMS
            if not any(p.startswith(root + "/") for p in tracked)
        ]
        assert empty == [], (
            f"censused root(s) with no tracked files: {empty} — "
            "update SUBSYSTEMS to the subsystem's new location"
        )

    def test_gate_main_reports_clean(self, capsys):
        assert main(["--root", str(REPO)]) == 0
        out = capsys.readouterr().out
        assert "[file-census] clean:" in out

    def test_gate_main_rejects_bad_root(self):
        assert main(["--root", str(REPO / "no-such-dir")]) == 2
