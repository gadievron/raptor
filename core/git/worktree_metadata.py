"""Find the git folder that a read-restricted git child needs beside its target."""

from __future__ import annotations

import logging
import re
from pathlib import Path

from core.sandbox.python_paths import _home_roots
from core.security.capped_read import read_capped_text
from core.security.log_sanitisation import escape_nonprintable

logger = logging.getLogger(__name__)

_MAX_LINK_BYTES = 4096
_MAX_CONFIG_BYTES = 256 * 1024
_WORKTREE_RE = re.compile(r"^\s*worktree\s*=\s*(.+?)\s*$", re.MULTILINE)


def _read_text(path: Path, limit: int) -> str:
    return read_capped_text(path, limit) or ""


def git_metadata_paths(target: Path) -> list[str]:
    """The git folder of a linked worktree or submodule at ``target``.

    There ``.git`` is a file naming a folder outside the target. A hostile
    target can write any name in it, so the named folder must itself point
    back at this target, which only git writes there.
    """
    link = target / ".git"
    if link.is_symlink() or not link.is_file():
        return []
    text = _read_text(link, _MAX_LINK_BYTES)
    if not text.startswith("gitdir:"):
        return []
    try:
        gitdir = (target / text[len("gitdir:"):].strip()).resolve()
        back = _read_text(gitdir / "gitdir", _MAX_LINK_BYTES).strip()
        if back and gitdir.parent.name == "worktrees":
            owned = (gitdir / back).resolve() == link.resolve()
            granted = gitdir.parent.parent
        else:
            worktree = _WORKTREE_RE.search(_read_text(gitdir / "config", _MAX_CONFIG_BYTES))
            owned = bool(worktree) and (
                gitdir / worktree[1].strip('"')).resolve() == target.resolve()
            granted = gitdir
        usable = (owned and (granted / "HEAD").is_file()
                  and (granted / "objects").is_dir() and not any(
                      granted == home or granted in home.parents for home in _home_roots()))
    except (OSError, RuntimeError, ValueError):
        usable = False
    if not usable:
        logger.warning(
            "The git folder named by %s does not point back at it; commit "
            "history and signature checks are skipped",
            escape_nonprintable(str(link)))
        return []
    return [str(granted)]


def borrows_objects(target: Path) -> bool:
    """Whether the clone needs another repository that is not granted.

    The target names that repository, so it is not granted on its word.
    """
    return any((Path(folder) / "objects" / "info" / "alternates").is_file()
               for folder in [target / ".git", *git_metadata_paths(target)])
