"""A git-less host skips git fixture suites instead of erroring."""
from __future__ import annotations

from pathlib import Path

import pytest

from core.testing import gitrepo
from core.testing.module_bindings import patch_module_attribute


def _hide_git(monkeypatch: pytest.MonkeyPatch) -> None:
    patch_module_attribute(
        monkeypatch, gitrepo, "shutil", "which", lambda name: None,
    )


def test_init_scratch_repo_skips_without_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _hide_git(monkeypatch)
    scratch_root = tmp_path / "scratch-input"
    scratch_root.mkdir()
    with pytest.raises(pytest.skip.Exception):
        gitrepo.init_scratch_repo(scratch_root)
    # No half-built fixture repo left behind by the refusal.
    assert list(scratch_root.iterdir()) == []


def test_git_run_skips_without_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _hide_git(monkeypatch)
    with pytest.raises(pytest.skip.Exception):
        gitrepo.git_run(tmp_path, "status")


def test_present_git_is_not_skipped(tmp_path: Path) -> None:
    gitrepo.skip_unless_git()
    repo = gitrepo.init_scratch_repo(tmp_path)
    assert (repo / ".git").is_dir()
