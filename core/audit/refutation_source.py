"""Bounded source identity for negative verification receipts."""

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path

from core.inventory.perlasm import generated_source as source_place
from core.paths import confine
from core.source import open_regular_beneath
from core.source.lines import join_lf_slice
from core.source.streams import preserving_stream_error


# Whole-file hashing keeps edits outside the excerpt from preserving a
# receipt. A larger cap admits generated sources at higher per-probe
# read cost; oversized files remain unverified, never prefix-hashed.
MAX_SOURCE_BYTES = 10 * 1024 * 1024
_HASH_CHUNK_BYTES = 256 * 1024
_MAX_SNAPSHOT_BYTES = 64 * 1024


@dataclass(frozen=True)
class SourceIdentity:
    sha256: str
    version: tuple[int, ...]


@dataclass(frozen=True)
class _SourceSnapshot:
    """Immutable bytes and identity from one read; no owner or proof authority."""

    data: bytes
    identity: SourceIdentity


def _version(st) -> tuple[int, ...]:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _checked_source_read(root, file, *, excerpt=None, line_start=0,
                         max_bytes=MAX_SOURCE_BYTES, retain_bytes=False):
    """Hash one confined regular file, refusing partial or unstable reads.

    The inode/change stamp also detects rewrite-and-restore between
    checks. This is a before/after guard, not an immutable build snapshot
    or a digest of included headers and other dependencies.
    """
    root, file = source_place(root, file)
    path = confine(root, file)
    if path is None:
        return None
    try:
        base = Path(root).resolve()
        stream = open_regular_beneath(base, path.relative_to(base), "rb")
        if stream is None:
            return None
        with preserving_stream_error(stream):
            before = os.fstat(stream.fileno())
            if before.st_size > max_bytes:
                return None
            # One byte beyond the stamped size detects growth without
            # allocating the entire cap for a small file or excerpt.
            read_limit = before.st_size + 1
            if not retain_bytes and excerpt is None and before.st_size > _HASH_CHUNK_BYTES:
                # Rechecks need only the digest, not decoded source. Keep the
                # read budget cumulative even if the file grows during reads.
                digest = hashlib.sha256()
                size = 0
                while size < read_limit:
                    chunk = stream.read(min(_HASH_CHUNK_BYTES, read_limit - size))
                    if not chunk:
                        break
                    size += len(chunk)
                    digest.update(chunk)
                hexdigest = digest.hexdigest()
            else:
                data = stream.read(read_limit)
                size = len(data)
                hexdigest = None
            after = os.fstat(stream.fileno())
        if size > max_bytes or size != before.st_size or _version(before) != _version(after):
            return None
    except (OSError, ValueError, RuntimeError):
        return None
    if excerpt:
        text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        snippet = excerpt.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
        start = max(0, (line_start or 1) - 1)
        window = join_lf_slice(text, start, start + len(snippet.split("\n")))  # line-model: text and snippet normalize CRLF and bare CR above
        if snippet != text.rstrip("\n") and snippet != window:
            return None  # a cached excerpt is not the source now on disk
    identity = SourceIdentity(hexdigest if hexdigest is not None else hashlib.sha256(data).hexdigest(), _version(after))
    return identity, data if retain_bytes else None


def capture_source_identity(root, file, *, excerpt=None, line_start=0) -> SourceIdentity | None:
    """Hash one confined file with the existing whole-file/excerpt contract."""
    captured = _checked_source_read(root, file, excerpt=excerpt, line_start=line_start,
                                    max_bytes=MAX_SOURCE_BYTES)
    return captured[0] if captured is not None else None


def _capture_source_snapshot(root, file, *, max_bytes=_MAX_SNAPSHOT_BYTES,
                             excerpt=None, line_start=0) -> _SourceSnapshot | None:
    """Retain full bytes and identity from one confined stable descriptor read.

    The private small-capture API never admits a prefix or a caller-expanded
    limit. It does not authenticate the caller's root/file/occurrence, establish
    current path freshness after return, or grant verification/negative authority.
    Publication consumers still need their original source owner and fresh recheck.
    """
    if type(max_bytes) is not int or not 0 < max_bytes <= _MAX_SNAPSHOT_BYTES:
        return None
    captured = _checked_source_read(root, file, excerpt=excerpt, line_start=line_start,
                                    max_bytes=max_bytes, retain_bytes=True)
    if captured is None:
        return None
    identity, data = captured
    return _SourceSnapshot(data, identity)
