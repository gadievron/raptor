"""Append-only JSONL trail helpers.

RAPTOR keeps several append-only audit trails (``suppressions.jsonl``,
``promotion-alarms.jsonl``, ``.audit-log.jsonl``, sandbox denial logs,
coverage manifests). Each used to re-implement "append one JSON line"
with inconsistent hardening: some writers used ``O_NOFOLLOW`` (the
sandbox observe log), others opened the path bare — so a symlink
planted at a predictable trail path inside a writable run dir was
followed, redirecting the append to an arbitrary file.

This module is the one hardened implementation:

- ``O_APPEND`` + a single ``os.write`` keeps concurrent writers
  line-atomic (POSIX guarantees atomic appends for writes below
  PIPE_BUF-ish sizes on regular files; every record here is small).
- ``O_NOFOLLOW`` refuses symlinked trail paths (fails with ELOOP)
  on both the write and the read side, mirroring the trust contract
  of ``core/sandbox/observe_profile._iter_records``.
- ``O_CLOEXEC`` keeps the fd out of spawned children.
- ``O_NONBLOCK`` plus a post-open ``fstat`` regularity check on the
  write side refuses a planted FIFO: an ``O_WRONLY`` open of a
  reader-less FIFO otherwise blocks the appending process forever,
  and a FIFO with a reader would silently swallow the record. Same
  discipline as the coverage journal's lock open.

``append_jsonl`` raises ``OSError`` (including ELOOP for a rejected
symlink); best-effort callers wrap it. ``load_jsonl`` is best-effort
by contract: missing/unreadable/symlinked files load as ``[]`` and
malformed lines are skipped, because a partial trailing line (writer
killed mid-append) must not lose every well-formed record before it.

Torn-tail confinement: a mid-record write failure (ENOSPC/EFBIG after
partial progress) best-effort terminates the partial line, and every
append first repairs a newline-less tail left by an earlier failed
writer — otherwise the NEXT healthy record would concatenate onto the
torn tail and both would be skipped as one malformed line on read.
"""

from __future__ import annotations

import json
import logging
import os
import stat as _stat
from collections import deque
from dataclasses import dataclass
from contextlib import nullcontext
from collections.abc import Iterator
from typing import Any, TYPE_CHECKING

from core.json.utils import _loads, _reject_non_finite
from core.source.streams import owned_fd, preserving_stream_error

if TYPE_CHECKING:
    from pathlib import Path
    from typing import BinaryIO

logger = logging.getLogger(__name__)

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def append_jsonl(
    path: str | Path,
    record: Any,
    *,
    sort_keys: bool = False,
    compact: bool = False,
    mode: int = 0o644,
) -> None:
    """Append *record* as one JSON line to the trail at *path*.

    ``sort_keys`` makes the emitted line key-stable (useful when the
    trail is diffed or hashed); ``compact`` drops whitespace after
    separators (``json.dumps(separators=(",", ":"))``).

    Raises ``OSError`` on I/O failure — notably ELOOP when *path* is a
    symlink (O_NOFOLLOW), ENXIO when it is a reader-less FIFO
    (O_NONBLOCK), and a regularity refusal when the opened fd is any
    other non-regular file — ``TypeError`` when *record* is not JSON
    serialisable, and ``ValueError`` when it contains a non-finite
    float (``allow_nan=False``): the read side skips NaN/Infinity
    lines as malformed on both backends, so letting a writer emit
    them would silently lose the record on the NEXT read. Failing
    loudly at write time is the same parity rule ``save_json``
    applies. Callers with a best-effort contract catch ``OSError``
    themselves, preserving their own logging conventions.
    """
    separators = (",", ":") if compact else None
    line = (
        json.dumps(
            record, sort_keys=sort_keys, separators=separators,
            allow_nan=False,
        ) + "\n"
    ).encode("utf-8")
    _append_jsonl_bytes(path, line, mode=mode)


def _legacy_append_jsonl_bytes(
    path: str | Path, line: bytes, *, mode: int = 0o644,
) -> None:
    """Append an already-serialized JSON line through the hardened writer.

    Internal seam for writers that must inspect the encoded line before
    appending it. Callers own serialization (including allow_nan=False
    and the trailing newline); file protections and short-write handling
    remain shared with append_jsonl.
    """
    # O_NONBLOCK: trail paths live inside run dirs a sandboxed child
    # holds (or held) write on — an append-mode open of a planted
    # reader-less FIFO would otherwise wedge the appender forever.
    # With the flag it fails fast (ENXIO); a FIFO that HAS a reader
    # opens fine, so the post-open fstat refusal below is the second
    # half of the same defence (O_NONBLOCK is a no-op on the regular
    # files every legitimate trail is).
    base_flags = (
        os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
    )
    # O_RDWR (not O_WRONLY): the torn-tail probe below has to READ the
    # trail's final byte. A pre-existing write-only trail keeps its
    # historical append path via the O_WRONLY fallback — minus the
    # probe, which needs read permission it does not have.
    _pread = getattr(os, "pread", None)
    probe_tail = _pread is not None
    try:
        fd = os.open(str(path), os.O_RDWR | base_flags, mode)
    except PermissionError:
        fd = os.open(str(path), os.O_WRONLY | base_flags, mode)
        probe_tail = False
    write_failed = False
    view = memoryview(line)
    written = 0
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode):
            raise OSError(
                f"refusing to append to {path}: not a regular file "
                "(planted FIFO/device at the trail path?)",
            )
        if probe_tail and _pread is not None and st.st_size > 0:
            # Torn-tail recovery: a writer that failed mid-record
            # (ENOSPC/EFBIG after partial progress, SIGKILL) can leave
            # a newline-less tail. Appending straight onto it would
            # merge the torn tail and THIS healthy record into one
            # malformed line the reader then skips — one old write
            # failure silently destroying a later healthy record.
            # Terminating the tail first confines the loss to the
            # already-torn line. Concurrent appenders may both repair
            # (two newlines → one blank line); readers skip blanks.
            try:
                tail = _pread(fd, 1, st.st_size - 1)
            except OSError:
                tail = b"\n"  # cannot probe — append as before
            if tail not in (b"", b"\n"):
                os.write(fd, b"\n")
        # ``os.write`` may return a SHORT count (RLIMIT_FSIZE, quota,
        # signal after partial progress). Ignoring it reported a
        # truncated record as success — and the read side deliberately
        # skips malformed lines, so the audit-trail record vanished
        # silently. Loop until every byte lands; zero progress raises
        # instead of spinning. Records are far below PIPE_BUF-ish
        # sizes, so the first write is whole-line in practice and
        # concurrent-append line-atomicity is unaffected.
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(
                    f"short write to {path}: os.write returned {n}",
                )
            written += n
    except BaseException:
        write_failed = True
        if 0 < written < len(view):
            # A partial record is already in the file. Best-effort
            # terminate it so the torn tail stays ONE malformed line
            # the reader skips, instead of poisoning the next healthy
            # append (the probe above is the recovery when this write
            # cannot land either, e.g. hard ENOSPC).
            try:
                os.write(fd, b"\n")
            except OSError:
                pass
        raise
    finally:
        try:
            os.close(fd)
        except BaseException:
            if not write_failed:
                raise


def _iter_jsonl_lines(stream: BinaryIO, remaining: int | None) -> Iterator[bytes]:
    """Read physical lines without extending an admitted byte extent."""
    if remaining is None:
        yield from stream
        return
    while remaining > 0:
        line = stream.readline(remaining)
        if not line:
            return
        remaining -= len(line)
        yield line


def _load_jsonl(
    path: str | Path,
    *,
    max_line_bytes: int | None = None,
    max_total_bytes: int | None = None,
    oversize_tail: bool = False,
    max_records: int | None = None,
    _losses: dict[str, int],
    _original_fd: int | None = None,
) -> list[Any]:
    """Read back a JSONL trail as a list of parsed records.

    Best-effort: a missing, unreadable, symlinked, or non-regular file
    (FIFO/device — refused on the OPENED fd, with ``O_NONBLOCK`` so a
    reader-less FIFO cannot block the open; same discipline as
    ``append_jsonl``) loads as ``[]``; blank and malformed lines are
    skipped so
    a truncated final line (writer killed mid-append) doesn't lose the
    well-formed records before it. Invalid UTF-8 counts as malformed
    at LINE granularity: the file is read as bytes and each line is
    decoded independently, so one corrupt byte (torn write, foreign
    writer) skips only its own line instead of raising
    ``UnicodeDecodeError`` out of the strict text-mode read and losing
    every well-formed record in the trail. Callers that only want
    objects filter with ``isinstance(rec, dict)`` on the result.

    Byte budgets (keyword-only, ``None`` = historical unbounded):

    - ``max_total_bytes``: ``fstat`` size gate on the opened fd BEFORE
      any read; an oversize trail loads as ``[]`` with a warning —
      nothing is buffered. Reads stop at the admitted initial byte extent,
      so concurrent appends cannot extend bounded read or parse work. This
      bounds the extent rather than providing an atomic file snapshot.
    - ``max_line_bytes``: an over-long line is skipped like a
      malformed one. The check runs after the line is materialised,
      so pair it with ``max_total_bytes`` for a hard memory bound.
    - ``oversize_tail``: changes the ``max_total_bytes`` overflow arm
      from refuse-whole (``[]``) to a bounded NEWEST-tail read: seek
      to ``size - max_total_bytes``, discard through the first
      newline (the seek lands mid-line), then parse normally. The
      budget still binds — at most ``max_total_bytes`` bytes are ever
      read — but a legitimately overgrown trail degrades to its
      newest records instead of vanishing. Trade-off, both
      directions: without the flag a trail one byte over budget
      silently loses EVERY record (an over-review/telemetry-blackout
      cliff a production multi-segment trail actually fell off);
      with it a hostile multi-GiB plant still costs only one
      budget's worth of read+parse work. Callers whose consumers need
      oldest-first completeness must not set it — they get the loud
      refusal instead.
    - ``max_records``: retained-record COUNT bound; the NEWEST
      records win (a byte budget alone does not bound reader memory —
      parsed-object overhead is per record, so a flood of minimal
      rows under the byte budget can still retain millions of
      objects). Too low and a legitimate dense trail loses its oldest
      records. Presence-only consumers can safely re-review; absence-sensitive
      gates must inspect structured loss and cannot infer no prior record.
      Unbounded, the tiny-row flood
      OOMs the reader through object overhead the byte budgets
      cannot see. Newest-wins (not stop-early) so last-row-per-key
      consumers keep seeing the true last row.

    A negative budget raises ``ValueError`` before the file is
    opened: budgets are caller-supplied constants, not trail data,
    so the best-effort contract does not swallow them.

    Lines parse through the shared ``core.json`` backend (orjson when
    installed — trail loops are its best-measured win). Non-finite
    constants (``NaN``/``Infinity``) make a line malformed on BOTH
    backends: orjson rejects them natively, and the stdlib branch is
    pinned to the same behaviour via ``_reject_non_finite`` so which
    records survive never depends on which backend is installed.
    (``append_jsonl`` refuses to emit them — ``allow_nan=False`` —
    so only a foreign writer can put one in a trail.)
    """
    def lost(reason, count=1):
        if count:
            _losses[reason] = _losses.get(reason, 0) + count

    # Budgets are caller-supplied constants, not trail data — a
    # negative one is a bug at the call site, raised loudly (the
    # best-effort contract covers what is ON DISK, not nonsense
    # parameters) and BEFORE the open so no fd is ever leaked to the
    # ValueError path. deque(maxlen=...) enforces the same rule for
    # ``max_records`` below, likewise before the open.
    if max_total_bytes is not None and max_total_bytes < 0:
        raise ValueError(
            f"max_total_bytes must be >= 0, got {max_total_bytes}")
    if max_line_bytes is not None and max_line_bytes < 0:
        raise ValueError(
            f"max_line_bytes must be >= 0, got {max_line_bytes}")
    # deque(maxlen): newest-wins retention for the ``max_records``
    # bound — the list/deque split keeps the unbounded path
    # allocation-identical to the historical one.
    records: list[Any] | deque[Any]
    records = deque(maxlen=max_records) if max_records is not None else []
    # Refused setup keeps its historical best-effort close policy.
    setup_refused = False

    def close_reader_fd(descriptor: int) -> None:
        try:
            os.close(descriptor)
        except OSError:
            if not setup_refused:
                raise

    # O_NONBLOCK: trail paths live inside run dirs a sandboxed child
    # can write — without it, the open of a planted reader-less FIFO
    # blocks forever. No-op on the regular files the fstat gate below
    # then requires (mirrors append_jsonl's open discipline).
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
    if _original_fd is None:
        try:
            fd = os.open(str(path), flags)
        except OSError:
            lost("open_failed")
            logger.debug("load_jsonl: cannot open %s", path, exc_info=True)
            return []
    else:
        if type(_original_fd) is not int or _original_fd < 0:
            raise ValueError("positive original JSONL descriptor required")
        fd = _original_fd
    with (owned_fd(fd, close_fd=close_reader_fd) if _original_fd is None else nullcontext(fd)):
        try:
            st = os.fstat(fd)
        except OSError:
            st = None
        if st is None or not _stat.S_ISREG(st.st_mode):
            setup_refused = True
            lost("setup_refused")
            logger.warning(
                "load_jsonl: refusing non-regular trail %s "
                "(planted FIFO/device at the trail path?)", path,
            )
            return []
        discard_first_partial_line = False
        read_budget = None
        if max_total_bytes is not None:
            size = st.st_size
            read_budget = min(size, max_total_bytes)
            if size > max_total_bytes:
                if not oversize_tail:
                    setup_refused = True
                    lost("oversize_refused")
                    logger.warning(
                        "load_jsonl: refusing oversize trail %s "
                        "(%d bytes > max_total_bytes=%d)",
                        path, size, max_total_bytes,
                    )
                    return []
                try:
                    os.lseek(fd, size - max_total_bytes, os.SEEK_SET)
                except OSError:
                    setup_refused = True
                    lost("seek_failed")
                    logger.warning(
                        "load_jsonl: oversize trail %s is not seekable — "
                        "nothing read (%d bytes > max_total_bytes=%d)",
                        path, size, max_total_bytes,
                    )
                    return []
                lost("tail_omitted_bytes", size - max_total_bytes)
                discard_first_partial_line = True
                logger.warning(
                    "load_jsonl: trail %s is over budget (%d bytes > "
                    "max_total_bytes=%d) — reading the newest %d bytes "
                    "only; older records are NOT loaded",
                    path, size, max_total_bytes, max_total_bytes,
                )
        appended_total = 0
        try:
            f = os.fdopen(fd, "rb", closefd=False)
        except OSError:
            setup_refused = True
            lost("stream_open_failed")
            logger.debug("load_jsonl: cannot read %s", path, exc_info=True)
            return records if isinstance(records, list) else list(records)
        with preserving_stream_error(f):
            try:
                read_total = 0
                oversize_lines = 0
                invalid_lines = 0
                lines = _iter_jsonl_lines(f, read_budget)
                if discard_first_partial_line:
                    # The tail seek lands mid-line; everything up to and
                    # including the first newline belongs to a record
                    # whose head is beyond the budget. Bounded: at most
                    # ``max_total_bytes`` bytes remain past the seek.
                    discarded = next(lines, b"")
                    read_total += len(discarded)
                    lost("tail_partial_bytes", len(discarded))
                # File iteration splits on ``\n`` only; ``splitlines`` on
                # each chunk restores the bare-``\r`` separators the old
                # text-mode universal-newlines read accepted (foreign
                # writers only — no RAPTOR writer emits them). CRLF and
                # plain-``\n`` chunks yield exactly one segment each.
                for raw_bytes in lines:
                    read_total += len(raw_bytes)
                    for line_bytes in raw_bytes.splitlines():
                        if (
                            max_line_bytes is not None
                            and len(line_bytes) > max_line_bytes
                        ):
                            oversize_lines += 1
                            continue
                        try:
                            raw = line_bytes.decode("utf-8")
                        except UnicodeDecodeError:
                            invalid_lines += 1
                            continue
                        line = raw.strip()
                        if not line:
                            continue
                        try:
                            records.append(
                                _loads(line, parse_constant=_reject_non_finite))
                            appended_total += 1
                        except ValueError:
                            # json.JSONDecodeError (both backends) and the
                            # non-finite rejection are ValueError subclasses.
                            lost("malformed_lines")
                            continue
                        except RecursionError:
                            # Python <= 3.13's stdlib parser is recursive,
                            # so a deeply-nested line raises RecursionError
                            # instead of a decode error — same best-effort
                            # skip, or the foreign writer's bomb line kills
                            # the whole trail.
                            lost("malformed_lines")
                            continue
            except OSError:
                lost("read_failed")
                logger.debug("load_jsonl: read failed for %s", path, exc_info=True)
            if read_budget is not None and read_total < read_budget:
                lost("short_read_bytes", read_budget - read_total)
            lost("oversize_lines", oversize_lines)
            lost("invalid_utf8_lines", invalid_lines)
            if oversize_lines:
                logger.warning(
                    "load_jsonl: skipped %d line(s) over max_line_bytes=%d in %s",
                    oversize_lines, max_line_bytes, path,
                )
            if invalid_lines:
                logger.warning(
                    "load_jsonl: skipped %d invalid-UTF-8 line(s) in %s",
                    invalid_lines, path,
                )
            evicted = appended_total - len(records)
            lost("evicted_records", evicted)
            if evicted:
                logger.warning(
                    "load_jsonl: retained only the newest %d of %d "
                    "record(s) in %s (max_records bound); older records "
                    "are NOT loaded",
                    len(records), appended_total, path,
                )
    return records if isinstance(records, list) else list(records)


def _strict_append_jsonl_bytes(
    path: str | Path, line: bytes, *, mode: int = 0o644,
    _original_destination=None,
) -> None:
    """Append an already-serialized JSON line through the hardened writer.

    Internal seam for writers that must inspect the encoded line before
    appending it. Callers own serialization (including allow_nan=False
    and the trailing newline); file protections and short-write handling
    remain shared with append_jsonl.
    """
    # O_NONBLOCK: trail paths live inside run dirs a sandboxed child
    # holds (or held) write on — an append-mode open of a planted
    # reader-less FIFO would otherwise wedge the appender forever.
    # With the flag it fails fast (ENXIO); a FIFO that HAS a reader
    # opens fine, so the post-open fstat refusal below is the second
    # half of the same defence (O_NONBLOCK is a no-op on the regular
    # files every legitimate trail is).
    base_flags = (
        os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
    )
    # O_RDWR (not O_WRONLY): the torn-tail probe below has to READ the
    # trail's final byte. A pre-existing write-only trail keeps its
    # historical append path via the O_WRONLY fallback — minus the
    # probe, which needs read permission it does not have.
    _pread = getattr(os, "pread", None)
    probe_tail = _pread is not None
    # Complete strict byte-view allocation before acquiring its destination.
    original_view = memoryview(line) if _original_destination is not None else None
    original_faults = []
    original_opened = None
    if _original_destination is None:
        try:
            fd = os.open(str(path), os.O_RDWR | base_flags, mode)
        except PermissionError:
            fd = os.open(str(path), os.O_WRONLY | base_flags, mode)
            probe_tail = False
    else:
        from core.security._journal_writer_destination import open_original_writer_destination
        # Same actual destination token is checked before even the tail read.
        # Strict acquisition refuses PermissionError; it does not retry an
        # allocator-uncertain failed open through the legacy write-only path.
        original_opened = open_original_writer_destination(
            _original_destination, str(path), os.O_RDWR | base_flags, mode,
            opener=os.open,
        )
        fd = original_opened.fd
    original_primary = None
    write_failed = False
    view = memoryview(line) if original_opened is None else original_view
    written = 0
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode):
            raise OSError(
                f"refusing to append to {path}: not a regular file "
                "(planted FIFO/device at the trail path?)",
            )
        if probe_tail and _pread is not None and st.st_size > 0:
            if _original_destination is not None:
                _original_destination.check(fd)
            # Torn-tail recovery: a writer that failed mid-record
            # (ENOSPC/EFBIG after partial progress, SIGKILL) can leave
            # a newline-less tail. Appending straight onto it would
            # merge the torn tail and THIS healthy record into one
            # malformed line the reader then skips — one old write
            # failure silently destroying a later healthy record.
            # Terminating the tail first confines the loss to the
            # already-torn line. Concurrent appenders may both repair
            # (two newlines → one blank line); readers skip blanks.
            try:
                tail = _pread(fd, 1, st.st_size - 1)
            except OSError:
                tail = b"\n"  # cannot probe — append as before
            if tail not in (b"", b"\n"):
                if _original_destination is not None:
                    _original_destination.check(fd)
                os.write(fd, b"\n")
        # ``os.write`` may return a SHORT count (RLIMIT_FSIZE, quota,
        # signal after partial progress). Ignoring it reported a
        # truncated record as success — and the read side deliberately
        # skips malformed lines, so the audit-trail record vanished
        # silently. Loop until every byte lands; zero progress raises
        # instead of spinning. Records are far below PIPE_BUF-ish
        # sizes, so the first write is whole-line in practice and
        # concurrent-append line-atomicity is unaffected.
        while written < len(view):
            if _original_destination is not None:
                _original_destination.check(fd)
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(
                    f"short write to {path}: os.write returned {n}",
                )
            written += n
    except BaseException as error:
        original_primary = error
        write_failed = True
        if 0 < written < len(view):
            # A partial record is already in the file. Best-effort
            # terminate it so the torn tail stays ONE malformed line
            # the reader skips, instead of poisoning the next healthy
            # append (the probe above is the recovery when this write
            # cannot land either, e.g. hard ENOSPC).
            try:
                if _original_destination is not None:
                    _original_destination.check(fd)
                os.write(fd, b"\n")
            except OSError:
                pass
            except BaseException as repair_error:
                if original_opened is not None:
                    original_faults.append(repair_error)
                raise
        raise
    finally:
        if original_opened is not None:
            original_opened.retire(original_primary, original_faults)
        else:
            try:
                os.close(fd)
            except BaseException:
                if not write_failed:
                    raise


def _append_jsonl_bytes(path: str | Path, line: bytes, *, mode: int = 0o644,
                        _original_destination=None) -> None:
    """Default original append; strict owner supplies original observations.

    This grants no authority. The strict actual FD is checked before tail
    reads/writes; no path approve/reopen substitutes for that check.
    """
    if _original_destination is None:
        return _legacy_append_jsonl_bytes(path, line, mode=mode)
    return _strict_append_jsonl_bytes(
        path, line, mode=mode, _original_destination=_original_destination)


@dataclass(frozen=True)
class JsonlReadDisclosure:
    """Observed intake losses, not authenticated history or atomicity."""

    loss_counts: tuple[tuple[str, int], ...] = ()

    @property
    def complete(self) -> bool:
        return not self.loss_counts


def load_jsonl(
    path: str | Path,
    *,
    max_line_bytes: int | None = None,
    max_total_bytes: int | None = None,
    oversize_tail: bool = False,
    max_records: int | None = None,
) -> list[Any]:
    """Compatibility rows-only view of the shared disclosed reader."""
    return _load_jsonl(path, max_line_bytes=max_line_bytes,
                       max_total_bytes=max_total_bytes, oversize_tail=oversize_tail,
                       max_records=max_records, _losses={})


def load_jsonl_disclosed(path, *, max_line_bytes=None, max_total_bytes=None,
                         oversize_tail=False, max_records=None,
                         original_record_out=None):
    """Rows+observed loss from ONE parse, optionally on an admitted actual FD.

    Complete is no observed omission in admitted bytes, not deletion/order,
    full history, current epoch or namespace-atomic proof. Association DATA
    cannot install an owner; actual original owning context is required.
    """
    if max_total_bytes is not None and max_total_bytes < 0:
        raise ValueError(f"max_total_bytes must be >= 0, got {max_total_bytes}")
    if max_line_bytes is not None and max_line_bytes < 0:
        raise ValueError(f"max_line_bytes must be >= 0, got {max_line_bytes}")
    if max_records is not None:
        deque(maxlen=max_records)
    losses = {}
    options = dict(max_line_bytes=max_line_bytes, max_total_bytes=max_total_bytes,
                   oversize_tail=oversize_tail, max_records=max_records, _losses=losses)
    if original_record_out is None:
        rows = _load_jsonl(path, **options)
    else:
        from core.audit._record_input import original_record_path_status, _original_record_data_fd
        # Only genuine optional absence has no descriptor. Presence then
        # openfault propagates/refuses; no uncertain allocator retry/reopen.
        info = original_record_path_status(
            path, out_dir=original_record_out, follow_symlinks=False)
        if info is None:
            rows = []
        else:
            with _original_record_data_fd(path, out_dir=original_record_out) as fd:
                rows = _load_jsonl(path, _original_fd=fd, **options)
    return rows, JsonlReadDisclosure(tuple(sorted(losses.items())))
