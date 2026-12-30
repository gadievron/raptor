"""What a CodeQL database was built from: the content of the whole source tree.

A cached database may be used again only for the same content. Every file counts,
also files that Git ignores or does not know and files of submodules, because
CodeQL reads the folder and not the Git index. Git is not asked: its index can
say "unchanged" for a file that was edited. Git's own data in ``.git`` does not
count, but source files in there do, because CodeQL reads them too.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Iterator
from pathlib import Path

from core.logging import get_logger
from core.security.log_sanitisation import sanitise_for_terminal

logger = get_logger()

_CHUNK = 1024 * 1024
#: A file changed this shortly before it was read can change again without a
#: new timestamp, so its digest is not remembered.
_RECENT_NS = 5_000_000_000

#: Names in ``.git`` that look like source files. Git's own files have no ending,
#: a numeric one (a tag such as ``v1.2``) or one of the listed ones.
_SOURCE_IN_GIT = re.compile(
    r"\.(?!(?:lock|sample|pack|idx|rev|bitmap|graph|midx|mtimes|keep|promisor|tmp)$)[A-Za-z][^.]*$")

_Signature = tuple[int, int, int, int, int]
_REMEMBERED_LOCK = threading.Lock()
_REMEMBERED: dict[str, tuple[_Signature, str]] = {}
_REPORTED: set[tuple[str, str]] = set()


class SourceUnreadable(Exception):
    """Part of the tree could not be read, so its content is not known."""


def _signature(info: os.stat_result) -> _Signature:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _file_digest(path: str) -> str:
    """SHA-256 of a regular file; read once per process while it is unchanged."""
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW)
    with open(descriptor, "rb", buffering=0) as handle:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise SourceUnreadable(path)
        signature = _signature(before)
        with _REMEMBERED_LOCK:
            known = _REMEMBERED.get(path)
        if known is not None and known[0] == signature:
            return known[1]
        started = time.time_ns()
        hasher = hashlib.sha256()
        while chunk := handle.read(_CHUNK):
            hasher.update(chunk)
        if _signature(os.fstat(descriptor)) != signature:
            raise SourceUnreadable(path)
    digest = hasher.hexdigest()
    if max(before.st_mtime_ns, before.st_ctime_ns) < started - _RECENT_NS:
        with _REMEMBERED_LOCK:
            _REMEMBERED[path] = (signature, digest)
    return digest


def _link_facts(path: str, root: str, skip: str | None) -> str:
    """A link's text and, for a file that is not covered itself, its content."""
    text = os.readlink(path)
    target = os.path.realpath(path)
    if not os.path.lexists(target):
        return f"link {text!r}"
    if os.path.commonpath((root, target)) == root:
        inside = os.path.relpath(target, root).split(os.sep)
        if ".git" not in inside and (skip is None or os.path.commonpath((skip, target)) != skip):
            return f"link {text!r}"
    if not os.path.isfile(target):
        # A folder or device outside the tree: its content is not covered here.
        raise SourceUnreadable(path)
    return f"link {text!r} {_file_digest(target)}"


def _entries(root: str, skip: str | None) -> Iterator[tuple[str, str]]:
    folders = [(root, False)]
    while folders:
        folder, in_git = folders.pop()
        with os.scandir(folder) as found:
            entries = list(found)
        for entry in entries:
            if entry.path == skip:
                continue
            in_git_now = in_git or entry.name == ".git"
            if entry.is_dir(follow_symlinks=False):
                folders.append((entry.path, in_git_now))
                if in_git_now:
                    continue
            elif in_git and not _SOURCE_IN_GIT.search(entry.name, 1):
                continue
            elif entry.name == ".git" and not entry.is_symlink():
                continue  # Names the folder of a submodule or a worktree.
            name = os.path.relpath(entry.path, root)
            if entry.is_symlink():
                yield name, _link_facts(entry.path, root, skip)
            elif entry.is_dir(follow_symlinks=False):
                yield name, "folder"
            elif entry.is_file(follow_symlinks=False):
                runs = bool(entry.stat(follow_symlinks=False).st_mode & 0o111)
                yield name, f"file {runs:d} {_file_digest(entry.path)}"
            else:
                yield name, "special"


def source_manifest(repo_path: Path, skip: Path | None = None) -> dict[str, str] | None:
    """Every path below *repo_path* with its content digest, without Git's data.

    *skip* is RAPTOR's own database folder, in case it lies inside the tree.
    ``None`` if any part could not be read or changed while it was read.
    """
    root = os.path.realpath(repo_path)
    try:
        return dict(_entries(root, os.path.realpath(skip) if skip is not None else None))
    except (OSError, ValueError, SourceUnreadable) as exc:
        where = getattr(exc, "filename", None) or (exc.args[0] if exc.args else "")
        with _REMEMBERED_LOCK:
            first = (root, str(where)) not in _REPORTED
            _REPORTED.add((root, str(where)))
        if first:
            logger.warning("No saved CodeQL database is used: the content of the project could "
                           "not be read completely (%s: %s)", type(exc).__name__,
                           sanitise_for_terminal(str(where), max_len=200))
        return None


def manifest_digest(repo_path: Path, manifest: dict[str, str] | None) -> str:
    """The cache key for *manifest*; a new one on every call if it is unknown."""
    if manifest is None:
        return secrets.token_hex(16)
    hasher = hashlib.sha256(b"raptor-codeql-source-2\0")
    hasher.update(os.fsencode(os.path.realpath(repo_path)))
    for name in sorted(manifest):
        hasher.update(b"\0" + os.fsencode(name) + b"\0" + os.fsencode(manifest[name]))
    return hasher.hexdigest()[:32]


def changed_since(repo_path: Path, before: dict[str, str] | None, *,
                  new_files_allowed: bool, skip: Path | None = None) -> bool:
    """Whether the tree no longer has the content of *before*.

    A project's own build adds files; those alone do not count if
    *new_files_allowed*.
    """
    after = source_manifest(repo_path, skip)
    if before is None or after is None:
        return True
    if new_files_allowed:
        return any(after.get(name) != facts for name, facts in before.items())
    return after != before


def saved_for_other_source(database: Path, repo_path: Path) -> bool:
    """Whether *database* lies in RAPTOR's cache and may not fit the source now.

    For a later run that finds the path of a database in the records of an
    earlier one. A database elsewhere is the operator's own choice.
    """
    from core.config import RaptorConfig
    root = os.path.realpath(RaptorConfig.get_codeql_db_dir())
    slot, name = os.path.split(os.path.realpath(database))
    if os.path.dirname(slot) != root:
        return False
    source = source_manifest(repo_path, Path(root))
    # A database under any other name was made for one run only.
    return (source is None or os.path.basename(slot) != manifest_digest(repo_path, source)
            or name.startswith("."))
