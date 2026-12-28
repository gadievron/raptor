"""Find the git folder that a read-restricted git child needs beside its target."""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from pathlib import Path

from core.sandbox.python_paths import _home_roots
from core.security.capped_read import read_capped_text
from core.security.log_sanitisation import escape_nonprintable

logger = logging.getLogger(__name__)

_MAX_LINK_BYTES = 4096
_MAX_CONFIG_BYTES = 256 * 1024
_WORKTREE_RE = re.compile(r"^[ \t]*worktree[ \t]*=(.*)$", re.MULTILINE)


def _read_text(path: Path, limit: int) -> str:
    return read_capped_text(path, limit) or ""


@lru_cache(maxsize=256)
def _warn_once(message: str) -> None:
    """One audit runs git many times; say each thing about a target once."""
    logger.warning("%s", message)


def _linked_git_folder(target: Path) -> Path | None:
    """The verified git folder of a linked worktree or submodule at ``target``.

    There ``.git`` is a file naming a folder outside the target. A hostile
    target can write any name in it, so the named folder must itself point
    back at this target, which only git writes there.
    """
    link = target / ".git"
    if link.is_symlink() or not link.is_file():
        return None
    text = _read_text(link, _MAX_LINK_BYTES)
    if not text.startswith("gitdir:"):
        return None
    try:
        gitdir = (target / text[len("gitdir:"):].strip()).resolve()
        back = _read_text(gitdir / "gitdir", _MAX_LINK_BYTES).strip()
        if back and gitdir.parent.name == "worktrees":
            owned = (gitdir / back).resolve() == link.resolve()
            granted = gitdir.parent.parent
        else:
            worktree = _WORKTREE_RE.search(_read_text(gitdir / "config", _MAX_CONFIG_BYTES))
            named = worktree[1].strip().strip('"') if worktree else ""
            owned = bool(named) and (gitdir / named).resolve() == target.resolve()
            granted = gitdir
        usable = (owned and (granted / "HEAD").is_file()
                  and (granted / "objects").is_dir() and not any(
                      granted == home or granted in home.parents for home in _home_roots()))
    except (OSError, RuntimeError, ValueError):
        usable = False
    if not usable:
        _warn_once(
            f"The git folder named by {escape_nonprintable(str(link))} does not "
            "point back at it; commit history and signature checks are skipped")
        return None
    return granted


def git_metadata_paths(target: Path) -> list[str]:
    """The folder outside ``target`` that holds its git metadata, if any."""
    folder = _linked_git_folder(target)
    if folder is None or folder.is_relative_to(target.resolve()):
        return []  # Readable already; a grant could be swapped for a link.
    return [str(folder)]


def _own_object_folder(target: Path) -> Path | None:
    folder = target / ".git"
    if folder.is_symlink():
        return None
    linked = folder if folder.is_dir() else _linked_git_folder(target)
    return linked / "objects" if linked else None


def git_read_paths(target: Path) -> list[str]:
    """Every folder outside *target* that a read-only git child needs.

    Says what cannot be granted, because git then reports less history.
    """
    name = escape_nonprintable(str(target))
    if (target / ".git").is_symlink():
        _warn_once(
            f"{name}/.git is a link; the restricted git cannot follow it out of "
            "the target, so commit history may be missing")
    objects = _own_object_folder(target)
    if objects and (objects / "info" / "alternates").is_file():
        # The target names that repository, so it is not granted on its word.
        _warn_once(
            f"{name} borrows git objects from another repository, which cannot be "
            "read here; commit history may be missing. Run `git repack -a -d` and "
            "remove objects/info/alternates to include it")
    return git_metadata_paths(target)
