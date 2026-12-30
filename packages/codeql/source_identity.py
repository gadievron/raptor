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

from core.json import load_json
from core.logging import get_logger
from core.run.metadata import RUN_METADATA_FILE
from core.run.waiting_notice import say_source_is_read
from core.security.log_sanitisation import sanitise_for_terminal

logger = get_logger()

_CHUNK = 1024 * 1024
#: A file changed this shortly before it was read can change again without a
#: new timestamp, so its digest is not remembered.
_RECENT_NS = 5_000_000_000
#: A larger project is not compared; it gets a new database for every scan.
_MAX_BYTES = 20 * 1024 ** 3
_MAX_ENTRIES = 2_000_000
#: After this many seconds the user is told what takes the time.
_SLOW_S = 5.0

#: Names in ``.git`` that look like source files. Git's own files have no ending,
#: a numeric one (a tag such as ``v1.2``) or one of the listed ones.
_SOURCE_IN_GIT = re.compile(
    r"\.(?!(?:lock|sample|pack|idx|rev|bitmap|graph|midx|mtimes|keep|promisor|tmp)$)[A-Za-z][^.]*$")

#: Files that name a branch, tag or other commit, and the history of those. A
#: branch may be called ``fix.py``, so their names do not tell.
_COMMIT_ID = rb"(?:[0-9a-f]{40}|[0-9a-f]{64})"
_GIT_REFERENCE = re.compile(rb"ref: |" + _COMMIT_ID + rb"(?:\n?\Z| " + _COMMIT_ID + rb" )")

#: What RAPTOR writes into its results folder. Source files there still count.
_RESULT_FILE = re.compile(
    r"^\.?[^.]*$|\.(?:json|jsonl|sarif|log|md|txt|html|csv|svg|pdf|mmd|ya?ml|lock|tmp|sig"
    r"|db|bqrs|ql|qls|qll)$")

_Signature = tuple[int, int, int, int, int]
_REMEMBERED_LOCK = threading.Lock()
_REMEMBERED: dict[str, tuple[_Signature, str]] = {}
_REPORTED: set[tuple[str, str]] = set()


class SourceUnreadable(Exception):
    """Part of the tree could not be read, so its content is not known."""


class SourceTooLarge(SourceUnreadable):
    """The tree is larger than what is read for a comparison."""


class SourceManifest(dict[str, str]):
    """Every path with its content. *marks* also tells a file that was changed
    and changed back: its size, inode and times."""

    def __init__(self) -> None:
        super().__init__()
        self.marks: dict[str, _Signature] = {}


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


def _is_git_reference(path: str, root: str) -> bool:
    parts = os.path.relpath(path, root).split(os.sep)
    inside = parts[parts.index(".git") + 1:-1]
    if "refs" not in inside and "logs" not in inside:
        return False
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW)
    with open(descriptor, "rb", buffering=0) as handle:
        return _GIT_REFERENCE.match(handle.read(200)) is not None


def _results_folder(root: str, out_dir: Path | None) -> str | None:
    """The folder of the current run, if it lies inside the project."""
    if out_dir is None:
        return None
    found = folder = os.path.realpath(out_dir)
    if folder == root or os.path.commonpath((root, folder)) != root:
        return None
    # A scan that belongs to a larger run writes into a folder of that run.
    while (folder := os.path.dirname(folder)) != root:
        if os.path.lexists(os.path.join(folder, RUN_METADATA_FILE)):
            found = folder
    return found


def _entries(root: str, skip: str | None, results: str | None) -> Iterator[tuple[str, str, os.stat_result]]:
    folders = [(root, False, False)]
    while folders:
        folder, in_git, in_results = folders.pop()
        with os.scandir(folder) as found:
            entries = list(found)
        for entry in entries:
            if entry.path == skip:
                continue
            is_folder = entry.is_dir(follow_symlinks=False)
            in_git_now = in_git or entry.name == ".git"
            in_results_now = in_results or entry.path == results or (
                # Earlier runs beside this one.
                results is not None and is_folder and folder == os.path.dirname(results)
                and os.path.lexists(os.path.join(entry.path, RUN_METADATA_FILE)))
            if is_folder:
                folders.append((entry.path, in_git_now, in_results_now))
                if in_git_now or in_results_now:
                    continue
            elif in_results_now and _RESULT_FILE.search(entry.name):
                continue
            elif in_git and (not _SOURCE_IN_GIT.search(entry.name, 1)
                             or entry.is_file(follow_symlinks=False)
                             and _is_git_reference(entry.path, root)):
                continue
            elif entry.name == ".git" and not entry.is_symlink():
                continue  # Names the folder of a submodule or a worktree.
            name = os.path.relpath(entry.path, root)
            info = entry.stat(follow_symlinks=False)
            if entry.is_symlink():
                yield name, _link_facts(entry.path, root, skip), info
            elif is_folder:
                yield name, "folder", info
            elif entry.is_file(follow_symlinks=False):
                yield name, f"file {bool(info.st_mode & 0o111):d} {_file_digest(entry.path)}", info
            else:
                yield name, "special", info


def _read_manifest(root: str, skip: str | None, results: str | None) -> SourceManifest:
    manifest = SourceManifest()
    size = 0
    slow = time.monotonic() + _SLOW_S
    for name, facts, info in _entries(root, skip, results):
        if time.monotonic() > slow:
            say_source_is_read(logger.info)
        manifest[name] = facts
        if facts != "folder":
            manifest.marks[name] = _signature(info)
            size += info.st_size
        if size > _MAX_BYTES or len(manifest) > _MAX_ENTRIES:
            raise SourceTooLarge(root)
    return manifest


def source_manifest(repo_path: Path, skip: Path | None = None,
                    out_dir: Path | None = None) -> SourceManifest | None:
    """Every path below *repo_path* with its content digest, without Git's data.

    *skip* is RAPTOR's own database folder and *out_dir* the folder for the
    results of this run, in case they lie inside the tree. ``None`` if any part
    could not be read, changed while it was read, or the tree is too large.
    """
    root = os.path.realpath(repo_path)
    try:
        return _read_manifest(root, os.path.realpath(skip) if skip is not None else None,
                              _results_folder(root, out_dir))
    except (OSError, ValueError, SourceUnreadable) as exc:
        where = getattr(exc, "filename", None) or (exc.args[0] if exc.args else "")
        with _REMEMBERED_LOCK:
            first = (root, str(where)) not in _REPORTED
            _REPORTED.add((root, str(where)))
        if first and isinstance(exc, SourceTooLarge):
            logger.warning("No saved CodeQL database is used: the project has more than %d GB or "
                           "%d files, which is too much to compare. A new database is made for "
                           "every scan", _MAX_BYTES // 1024 ** 3, _MAX_ENTRIES)
        elif first:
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


def changed_since(before: SourceManifest | None, after: SourceManifest | None, *,
                  new_files_allowed: bool) -> bool:
    """Whether the tree was changed between the two readings.

    A project's own build adds files and may write a file again as it was. With
    *new_files_allowed* neither counts; without it, a file that was changed and
    changed back counts too, because it may have been read in between.
    """
    if before is None or after is None:
        return True
    if new_files_allowed:
        return any(after.get(name) != facts for name, facts in before.items())
    return after != before or after.marks != before.marks


def saved_for_other_source(database: Path, repo_path: Path, out_dir: Path | None = None) -> bool:
    """Whether RAPTOR saved *database* for later runs and it may not fit the source now.

    For a later run that finds the path of a database in the records of an
    earlier one. A database that RAPTOR did not save is the operator's choice.
    """
    from core.config import RaptorConfig
    from packages.codeql import cache_integrity, run_copies
    copy = run_copies.record_of(database)
    if copy is not None:
        if not isinstance(copy.get("saved"), str):
            return True
        database = Path(copy["saved"])
    slot, name = os.path.split(os.path.realpath(database))
    root, slot_name = os.path.split(slot)
    if name.startswith(".kept-"):
        return True  # Made for one run only.
    language = name.removesuffix("-db")
    saved = load_json(Path(slot) / f"{language}-metadata.json", max_bytes=1024 * 1024)
    if not isinstance(saved, dict):
        saved = {}
    if (saved.get("repo_hash") != slot_name
            and root != os.path.realpath(RaptorConfig.get_codeql_db_dir())):
        return False
    source = source_manifest(repo_path, Path(root), out_dir)
    if source is None or name.startswith("."):
        return True
    key = manifest_digest(repo_path, source)
    if slot_name == key:
        return False
    try:
        return not (saved.get("source_after_build") == key
                    and cache_integrity.verify_entry(f"{slot_name}/{language}", saved))
    except cache_integrity.EntryUnchecked:
        return True  # The key is busy or refused, so nothing is known.
