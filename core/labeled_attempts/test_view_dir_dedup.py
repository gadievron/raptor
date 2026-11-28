"""``_verified_outcome_dirs`` must dedup on resolved path identity.

``collect_outcomes`` compares ``output_dir`` against the project root
with ``.resolve()``, but the run-dir candidate list compared raw
``Path`` objects: an unresolved ``output_dir`` spelling (relative,
symlinked, or carrying "..") never equalled the project child yielded
by ``iterdir``, so the same run dir was listed twice and every trail
record in it double-counted.
"""

from __future__ import annotations

from pathlib import Path

from core.labeled_attempts.view import _verified_outcome_dirs


def test_unresolved_output_dir_dedups_against_project_child(
    tmp_path: Path,
) -> None:
    project = tmp_path / "proj"
    run = project / "run1"
    run.mkdir(parents=True)
    # pathlib keeps ".." components, so this spelling is != the
    # iterdir child while naming the same directory.
    unresolved = project / ".." / "proj" / "run1"

    dirs = _verified_outcome_dirs(unresolved, project)

    assert len(dirs) == 1
    assert dirs[0].resolve() == run.resolve()
    # The caller's spelling is preserved (first occurrence wins).
    assert dirs[0] == unresolved


def test_symlinked_output_dir_dedups_against_project_child(
    tmp_path: Path,
) -> None:
    project = tmp_path / "proj"
    run = project / "run1"
    run.mkdir(parents=True)
    link = tmp_path / "run-link"
    link.symlink_to(run, target_is_directory=True)

    dirs = _verified_outcome_dirs(link, project)

    assert len(dirs) == 1
    assert dirs[0].resolve() == run.resolve()


def test_distinct_dirs_are_all_retained(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    for name in ("run1", "run2"):
        (project / name).mkdir(parents=True)
    outside = tmp_path / "elsewhere"
    outside.mkdir()

    dirs = _verified_outcome_dirs(outside, project)

    assert {d.resolve() for d in dirs} == {
        outside.resolve(),
        (project / "run1").resolve(),
        (project / "run2").resolve(),
    }
