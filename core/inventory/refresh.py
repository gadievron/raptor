"""Bring the function list of a run up to date with the source.

A run in a project uses the project's list through a link, so the list can be
older than the source. The builder reads every file again, keeps the entries of
unchanged files, and writes through the link.
"""
from __future__ import annotations

import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

_BUILDER = Path(__file__).resolve().parents[2] / "libexec" / "raptor-build-checklist"


class ChecklistRefreshFailed(RuntimeError):
    """*reason* is short and safe to record; *detail* is the builder's own text."""

    def __init__(self, reason: str, detail: str = "", *, timed_out: bool = False) -> None:
        super().__init__(reason)
        self.reason, self.detail, self.timed_out = reason, detail, timed_out


def refresh_checklist(target: Path, run_dir: Path, *, timeout_s: float,
                      scope: Sequence[str] | None = None,
                      env: Mapping[str, str] | None = None) -> str:
    """Make the list, or make it again for changed, new and deleted files.

    Returns the builder's output. The list is not read here: checking its
    signature would load a signing key into the calling process. A caller whose
    list covers only some folders passes them as *scope*.
    """
    command = [str(_BUILDER), str(target), str(run_dir), *(f"--scope={entry}" for entry in scope or ())]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout_s,
                              env=None if env is None else dict(env), check=False)
    except subprocess.TimeoutExpired as exc:
        raise ChecklistRefreshFailed("checklist build timed out", timed_out=True) from exc
    except OSError as exc:
        raise ChecklistRefreshFailed("checklist build failed", str(exc)) from exc
    if done.returncode:
        raise ChecklistRefreshFailed("checklist build failed", done.stderr.strip())
    return done.stdout
