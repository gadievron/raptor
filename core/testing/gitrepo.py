"""Hermetic git fixture repos for tests.

Consolidates the ``_git()`` / ``_init_repo()`` helper pairs test
suites re-spelled in at least five dialects — with real drift: some
copies inherited the operator's global gitconfig (flaky on hosts with
``init.defaultBranch``, ``commit.gpgsign=true``, or hooks), some
pinned identity via env vars, some via ``git config`` writes into the
repo, and only a few pinned the default branch name.

This is the union of the hermetic behaviours:

* ``HOME`` redirected + ``GIT_CONFIG_GLOBAL``/``GIT_CONFIG_SYSTEM``
  pointed at ``/dev/null`` — no operator config can leak in;
* identity supplied per-invocation via ``-c user.name/user.email``
  (no repo-state mutation, works for every subcommand);
* ``-c commit.gpgsign=false`` — hosts with signing enabled globally
  can't hang the suite on a key prompt;
* ``git init -b main`` — deterministic default-branch name.

FIXTURE SETUP ONLY (RAPTOR-authored content): production code paths
touching untrusted repos go through ``core.git`` hardening, never
through this module.
"""

from __future__ import annotations

import errno
import os
import shutil
import subprocess
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

DEFAULT_BRANCH = "main"


def skip_unless_git() -> None:
    """``pytest.skip`` the calling test when no git binary is on PATH.

    The repo-wide convention for a git-less host is a skip, not an
    error (e.g. the pinned-clone suite's ``skipif``-no-git guard).
    Called from the fixture entry points below so every consumer
    suite inherits the skip without re-spelling the probe.  Imports
    pytest lazily: this module must stay importable outside a test
    run.
    """
    if shutil.which("git") is None:
        import pytest

        pytest.skip("git binary not available on PATH")

_IDENTITY_FLAGS = (
    "-c", "user.name=fixture",
    "-c", "user.email=fixture@example.invalid",
    "-c", "commit.gpgsign=false",
)


def _hermetic_env(home: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
    }


def git_run(repo: Path, *args: str) -> str:
    """Run one hermetic git command in *repo*; return stripped stdout.

    ``check=True`` — fixture setup must fail loudly, not produce a
    half-built repo the test then mis-diagnoses.  A missing git
    binary is the one non-failure: that skips (repo convention for
    git-less hosts).
    """
    skip_unless_git()
    proc = subprocess.run(
        ["git", "-C", str(repo), *_IDENTITY_FLAGS, *args],
        check=True,
        capture_output=True,
        text=True,
        env=_hermetic_env(repo.parent),
    )
    return proc.stdout.strip()


def init_scratch_repo(tmp_path: Path, name: str = "repo") -> Path:
    """Create ``tmp_path/name`` and ``git init`` it hermetically with
    a deterministic default branch. Returns the repo path; commit
    fixture content with :func:`git_run`.
    """
    skip_unless_git()
    repo = tmp_path / name
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "init", "-q", "-b", DEFAULT_BRANCH, str(repo)],
        check=True,
        capture_output=True,
        env=_hermetic_env(tmp_path),
    )
    return repo



def supports_non_utf8_filenames(directory: Path) -> bool:
    """Probe filename representability without changing parser-test coverage."""
    if os.name != "posix":
        return False
    with TemporaryDirectory(prefix="git-name-probe-", dir=directory) as owned:
        name = os.path.join(owned, os.fsdecode(b"raw-\xff"))
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except UnicodeEncodeError:
            return False
        except OSError as error:
            if error.errno == errno.EILSEQ:
                return False
            raise
        else:
            os.close(fd)
            return True


__all__ = ["DEFAULT_BRANCH", "git_run", "init_scratch_repo", "supports_non_utf8_filenames"]
