"""lstat-gated, bounded file IO for resolver inputs.

Resolvers read and copy manifest / lockfile paths that live inside
the SCANNED (hostile) directory. A plain ``read_bytes()`` /
``shutil.copy2()`` there follows symlinks (``gradle.lockfile ->
~/.ssh/id_ed25519`` exfiltrates operator files into run artifacts)
and opens FIFOs (a blocking ``open`` hangs the resolver worker).

These helpers gate on ``lstat`` BEFORE any open: only regular,
non-symlink files of sane size are read. The open itself uses
``O_NOFOLLOW | O_NONBLOCK`` plus an ``fstat`` re-check so a swap
between the lstat and the open (symlink or FIFO raced in) fails
closed instead of following or hanging.

The byte-mode sibling of ``packages.sca.parsers._safe_read`` (which
is text-mode with lossy decode — wrong for lockfile bytes that must
round-trip verbatim).
"""

from __future__ import annotations

import logging
import os
import stat as _stat
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

# Same bound rationale as ``parsers._safe_read``: above the largest
# legitimate lockfiles seen in the wild (~30-40 MB monorepo locks),
# well below DoS-payload magnitudes.
_MAX_RESOLVER_FILE_BYTES = 50 * 1024 * 1024


def read_regular_bytes(
    path: Path, *, max_bytes: int = _MAX_RESOLVER_FILE_BYTES,
) -> bytes | None:
    """Read ``path`` as bytes; ``None`` when it is missing, not a
    regular non-symlink file, or exceeds ``max_bytes``."""
    try:
        st = path.lstat()
    except OSError:
        return None
    if not _stat.S_ISREG(st.st_mode):
        logger.warning(
            "sca.resolvers: refusing to read %s (not a regular file: "
            "mode=0o%o) — symlinks/FIFOs from the scanned directory "
            "are not followed", path, st.st_mode,
        )
        return None
    if st.st_size > max_bytes:
        logger.warning(
            "sca.resolvers: refusing to read %s (size=%d > max=%d)",
            path, st.st_size, max_bytes,
        )
        return None
    from core.source.streams import preserving_stream_error

    try:
        # O_NOFOLLOW: a symlink raced in after the lstat fails with
        # ELOOP instead of being followed. O_NONBLOCK: a FIFO raced
        # in opens without blocking; the fstat below then rejects it.
        # O_NONBLOCK has no effect on regular-file reads.
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        logger.warning("sca.resolvers: cannot open %s: %s", path, e)
        return None
    raw_failed = False
    try:
        try:
            if not _stat.S_ISREG(os.fstat(fd).st_mode):
                logger.warning(
                    "sca.resolvers: refusing %s — replaced by a "
                    "non-regular file between stat and open", path,
                )
                return None
            pending_io: OSError | None = None
            try:
                with preserving_stream_error(os.fdopen(fd, "rb", closefd=True)) as fh:
                    fd = -1
                    try:
                        raw = fh.read(max_bytes + 1)
                    except OSError as exc:
                        pending_io = exc
                if pending_io is not None:
                    raise pending_io
            finally:
                pending_io = None
        except OSError as e:
            logger.warning("sca.resolvers: cannot read %s: %s", path, e)
            return None
    except BaseException:
        raw_failed = True
        raise
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except BaseException:
                if not raw_failed:
                    raise
    if len(raw) > max_bytes:
        logger.warning(
            "sca.resolvers: %s grew past max during read (>%d)",
            path, max_bytes,
        )
        return None
    return raw


def read_regular_text(
    path: Path, *, max_bytes: int = _MAX_RESOLVER_FILE_BYTES,
) -> str | None:
    """``read_regular_bytes`` decoded as UTF-8 (lossy on bad bytes)."""
    raw = read_regular_bytes(path, max_bytes=max_bytes)
    if raw is None:
        return None
    return raw.decode("utf-8", errors="replace")


def copy_regular_file(
    src: Path, dst: Path, *,
    max_bytes: int = _MAX_RESOLVER_FILE_BYTES,
) -> bool:
    """Copy ``src`` → ``dst`` content-only, with the same lstat gate
    and size bound as :func:`read_regular_bytes`.

    Returns False (already logged) when ``src`` was refused. ``dst``
    is a path we own (a fresh tempdir), so a plain write is fine.
    """
    raw = read_regular_bytes(src, max_bytes=max_bytes)
    if raw is None:
        return False
    dst.write_bytes(raw)
    return True


_SKIP_DIRS = frozenset({"vendor", "node_modules", ".git", "testdata", "target"})
_MAX_FILES = 10_000
_MAX_TOTAL_BYTES = 50 * 1024 * 1024


def find_manifests(project_dir: Path, name: str) -> tuple[str, ...]:
    """Relative paths of the regular files called ``name`` below
    ``project_dir``, sorted, at most ``_MAX_FILES`` and
    ``_MAX_TOTAL_BYTES`` together.

    Walks with ``os.walk(..., followlinks=False)`` — NOT ``rglob``:
    before Python 3.13 ``Path.rglob`` recurses THROUGH directory
    symlinks, so a hostile ``dir -> /`` link walked the whole host
    filesystem and a symlink cycle recursed unboundedly. Pruning in
    place keeps ``_SKIP_DIRS`` out of the traversal itself.
    """
    found: list[str] = []
    total = 0
    root = project_dir.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        if name not in filenames:
            continue
        path = os.path.join(dirpath, name)
        # Keeps symlink farms from logging one refusal per entry; the
        # copy re-checks under O_NOFOLLOW.
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if not _stat.S_ISREG(info.st_mode):
            continue
        total += info.st_size
        if len(found) >= _MAX_FILES or total > _MAX_TOTAL_BYTES:
            logger.warning(
                "sca.resolvers: more than %d files or %d bytes of %s below "
                "%s; the rest are not passed to the package manager",
                _MAX_FILES, _MAX_TOTAL_BYTES, name, project_dir)
            break
        found.append(os.path.relpath(path, root))
    return tuple(found)


def copy_manifests(project_dir: Path, dest: Path, name: str) -> None:
    """Copy every file :func:`find_manifests` returns to the same place
    below ``dest``."""
    root = project_dir.resolve()
    for rel in find_manifests(project_dir, name):
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        copy_regular_file(root / rel, target)


__all__ = [
    "copy_manifests",
    "copy_regular_file",
    "find_manifests",
    "read_regular_bytes",
    "read_regular_text",
]
