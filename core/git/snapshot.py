"""Commit a private copy of a non-git target so scanners can read it as a repo."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess

from core.git import safe_git_command

__all__ = ["commit_snapshot"]

# Never let the target's attributes run a filter, whatever git-lfs is set to.
_SNAPSHOT_OVERRIDES = (
    "-c", "filter.lfs.clean=true",
    "-c", "filter.lfs.smudge=true",
    "-c", "filter.lfs.process=true",
    "-c", "user.name=raptor",
    "-c", "user.email=raptor@local",
)


def commit_snapshot(repo: Path, env: dict[str, str]) -> subprocess.CompletedProcess:
    """Run init, add and commit in *repo*; return the first failure or the last run.

    *env* must derive from ``RaptorConfig.get_safe_env()``. Git sees only this
    copy and system directories, so it also runs beside a models config.
    """
    from core.sandbox import run

    # Only a repository that "init" makes here is sure to name no hooks.
    new = not os.path.lexists(repo / ".git")
    for timeout, arguments in (
            (30, ("init",)), (60, ("add", ".")),
            (60, ("commit", "--allow-empty", "-m", "RAPTOR scan snapshot"))):
        result = run(
            safe_git_command(*_SNAPSHOT_OVERRIDES, *arguments, hooks_checked=new),
            block_network=True, restrict_reads=True,
            target=str(repo), output=str(repo), cwd=str(repo),
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=timeout, env=env, env_caller_filtered=True)
        if result.returncode != 0:
            break
    return result
