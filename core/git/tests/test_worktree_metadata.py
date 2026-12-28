"""Reading the ``worktree`` entry of a git folder named by a scanned target."""

import time

import pytest

from core.git import worktree_metadata


def _target(tmp_path, config):
    """A target whose ``.git`` file names a folder with this git config."""
    target, folder = tmp_path / "app", tmp_path / "meta"
    target.mkdir()
    (folder / "objects").mkdir(parents=True)
    (folder / "HEAD").write_text("ref: refs/heads/main\n")
    (folder / "config").write_text(config)
    (target / ".git").write_text(f"gitdir: {folder}\n")
    return target, folder


@pytest.mark.parametrize("line", [
    "worktree = ../app", "\tworktree=../app  ", 'worktree = "../app"', "  worktree\t=\t../app\r",
])
def test_an_entry_that_points_back_is_accepted(tmp_path, line):
    target, folder = _target(tmp_path, f"[core]\n{line}\n\tbare = false\n")
    assert worktree_metadata.git_metadata_paths(target) == [str(folder)]


@pytest.mark.parametrize("config", [
    "[core]\n\tworktree =\n../app\n",  # The next line is not the value.
    "[core]\n\tworktree = \"\"\n",
    "[core]\n\tworktree = ../other\n",
    "[core]\n\tbare = false\n",
])
def test_an_entry_that_does_not_point_back_is_refused(tmp_path, config):
    target, _folder = _target(tmp_path, config)
    assert worktree_metadata.git_metadata_paths(target) == []


@pytest.mark.parametrize("config", ["\n" * 250_000, " " * 250_000, "worktree" + " " * 250_000])
def test_a_hostile_config_is_read_quickly(tmp_path, config):
    target, _folder = _target(tmp_path, config)
    started = time.process_time()
    assert worktree_metadata.git_metadata_paths(target) == []
    assert time.process_time() - started < 2
