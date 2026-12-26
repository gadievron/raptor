"""Operation-granular project locking (``<project_dir>/.op.lock``).

Two kinds of contention share this module:

* **Mutating project-manager subcommands** (set/unset, trust/untrust,
  binary add/remove/clear, create, clean) hold the flock for the
  duration of the mutation via :func:`project_op_lock`. Contenders get
  a silent 3 s grace (mutations are sub-second), then ONE stderr-bound
  message naming the holder and a non-zero exit; ``--wait`` blocks
  indefinitely instead.

* **Run starts** hold the flock only across the contention-check +
  metadata-write window (see ``core.run.metadata.start_run``). The
  run itself is NOT represented by the flock — a flock dies with the
  process that took it, and the stub-based ``raptor-run-lifecycle
  start``/``complete`` flow spans processes. Run-in-progress is the
  run's own metadata (``status=running`` + a live recorded session
  pid), which has the crash semantics a flock can't give: a crashed
  run leaves a dead pid behind and is detectably NOT contention.

The flock is the truth. The lock file's CONTENT is diagnostic only —
holders stamp ``{pid, session_pid, operation, since}`` AFTER acquiring
so contenders can name who they're waiting on; stale content behind a
free lock is never read (contenders only read it after flock refused).

The lock file is deliberately never unlinked (same doctrine as
``project_file_lock`` / ``_metadata_lock``): unlink-after-unlock races
can split lockers across two inodes.
"""

from __future__ import annotations

import contextlib
import json
import errno
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from core.atomic_fs.fs_lock import _CONTENTION_ERRNOS, validate_lock_fd
from core.source.gated import read_text_gated

try:
    import fcntl
    _HAS_FCNTL = True
except ImportError:                                    # pragma: no cover
    _HAS_FCNTL = False

OP_LOCK_NAME = ".op.lock"

# Silent grace for mutating subcommands: a healthy mutation holds the
# lock well under a second, so a short quiet retry window avoids
# noising up scripts for the common in-and-out case.
MUTATOR_GRACE_S = 3.0

_POLL_INTERVAL_S = 0.1


class OpLockContention(RuntimeError):
    """The project op lock (or run slot) is held by another operation.

    ``str(exc)`` is the single operator-facing line; ``holder`` carries
    the parsed diagnostic fields when available.
    """

    def __init__(self, message: str, holder: dict | None = None) -> None:
        super().__init__(message)
        self.holder = holder or {}


class ProjectRunContention(OpLockContention):
    """A live run owns the project (run-start vs live-run conflict)."""


def _op_lock_path(project_dir: Path) -> Path:
    return Path(project_dir) / OP_LOCK_NAME


def _session_pid() -> int | None:
    """Best-effort session id for the holder stamp (diagnostic only)."""
    try:
        from core.run.metadata import _get_session_pid
        return _get_session_pid()
    except Exception:  # noqa: BLE001 — stamp stays useful without it
        return None


#: Byte cap for the holder stamp read. A legitimate stamp is <300
#: bytes; the lock file is writable by any principal with project-dir
#: access, so the diagnostic read must not slurp a planted payload.
_HOLDER_STAMP_MAX_BYTES = 64 * 1024


def read_holder(lock_path: Path) -> dict:
    """Parse the holder stamp. Diagnostic only — callers must consult
    it exclusively AFTER flock refused (a free lock's stale content
    must never produce a message). Bounded read: an over-cap stamp
    truncates and fails the parse — the diagnostic degrades to the
    holder-unknown message, never to an unbounded buffer."""
    try:
        data = json.loads(read_text_gated(
            lock_path, max_bytes=_HOLDER_STAMP_MAX_BYTES, follow_symlinks=False))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _describe_holder(holder: dict) -> str:
    """One operator-facing line. The stamp is FILE CONTENT (any writer
    in the project dir can forge it), so every field is terminal-
    sanitised and the pid coerced — no raw escape bytes or floods
    reach the operator's terminal via a contention message."""
    from core.security.log_sanitisation import sanitise_for_terminal
    pid = holder.get("pid")
    pid_s = str(pid) if isinstance(pid, int) and not isinstance(pid, bool) \
        else "unknown"
    op = sanitise_for_terminal(str(holder.get("operation") or "unknown"),
                               max_len=64)
    since = sanitise_for_terminal(str(holder.get("since") or "unknown"),
                                  max_len=64)
    return f"pid {pid_s}, op {op}, held since {since}"


def _stamp_holder(fd: int, operation: str) -> None:
    """Write the holder diagnostic AFTER acquiring. Failure is ignored
    — the flock, not the content, is the mutual exclusion."""
    record = {
        "pid": os.getpid(),
        "session_pid": _session_pid(),
        "operation": operation,
        "since": datetime.now(timezone.utc).isoformat(),
    }
    with contextlib.suppress(OSError, ValueError):
        payload = (json.dumps(record) + "\n").encode("utf-8")
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, payload)


def _open_op_lock(lock_path: Path) -> int:
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
                 | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        validate_lock_fd(fd, lock_path)
        return fd
    except BaseException:
        with contextlib.suppress(BaseException):
            os.close(fd)
        raise


def _try_flock_nb(fd: int) -> bool:
    """One non-blocking ``LOCK_EX`` attempt; ``False`` means contended.

    Contention is exactly fs_lock's ``_CONTENTION_ERRNOS`` — EACCES is
    the POSIX-permitted spelling some locking layers return and must
    rank as "held", same as EAGAIN/EWOULDBLOCK. Any other OSError
    (ENOLCK with lockd down, EIO) propagates: retrying it would burn
    the grace window and then misreport a broken lock as a held one,
    naming a holder that does not exist.
    """
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in _CONTENTION_ERRNOS:
            return False
        raise
    return True


def _warn_degrade_unserialised(lock_path: Path, exc: OSError) -> None:
    """The sibling locks' loud degrade line (session-ledger /
    metadata-lock idiom): a lock unavailable for a NON-contention
    reason never degrades silently."""
    reason = exc.strerror or exc.__class__.__name__
    print(
        f"warning: project op lock {lock_path} unavailable ({reason}) "
        f"— proceeding UNSERIALISED; concurrent project mutations may "
        f"race",
        file=sys.stderr,
    )


@contextlib.contextmanager
def project_op_lock(project_dir: Path, operation: str,
                    grace: float | None = None,
                    wait: bool = False, *, required: bool = False):
    """Exclusive per-project operation lock.

    Silent for ``grace`` seconds of retries (default: the module's
    ``MUTATOR_GRACE_S``, read at call time so tests can shrink it),
    then raises :class:`OpLockContention` whose message names the
    holder and suggests retry / ``--wait``. ``wait=True`` blocks
    indefinitely.
    Degrades to a no-op without fcntl or when the lock file is
    uncreatable (read-only dir, ENOSPC) — same fail direction as the
    sibling RMW locks: proceed unserialised rather than refuse. Every
    degrade past the initial open is LOUD (one stderr warning):
    contention is only ever the ``_CONTENTION_ERRNOS`` shapes — a
    non-contention flock failure (ENOLCK, EIO) is never retried or
    reported as a holder.
    ``required=True`` refuses unavailable or unstable locks and yields the
    held fd for ownership transitions that must retain its inode.
    """
    if not _HAS_FCNTL:
        if required:
            raise OSError(errno.ENOTSUP, "project operation locking is unavailable")
        yield
        return
    if grace is None:
        grace = MUTATOR_GRACE_S
    project_dir = Path(project_dir)
    lock_path = _op_lock_path(project_dir)
    try:
        project_dir.mkdir(parents=True, exist_ok=True)
        fd = _open_op_lock(lock_path)
    except OSError:
        if required:
            raise
        yield
        return
    failed = False
    try:
        acquired = False
        try:
            if wait:
                # Try quietly first; if the lock doesn't come promptly,
                # NAME the holder on stderr before blocking — an
                # unbounded silent wait (a wedged mutation holding the
                # lock hangs every run start on the project) is
                # undiagnosable without this line.
                deadline = time.monotonic() + max(grace, 0.0)
                while not acquired and time.monotonic() < deadline:
                    acquired = _try_flock_nb(fd)
                    if not acquired:
                        time.sleep(_POLL_INTERVAL_S)
                if not acquired:
                    holder = read_holder(lock_path)
                    print(
                        f"waiting for the project lock on {project_dir} "
                        f"(held by {_describe_holder(holder)}) ...",
                        file=sys.stderr)
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    acquired = True
            else:
                deadline = time.monotonic() + max(grace, 0.0)
                while True:
                    acquired = _try_flock_nb(fd)
                    if acquired or time.monotonic() >= deadline:
                        break
                    time.sleep(_POLL_INTERVAL_S)
        except OSError as exc:
            # Non-contention flock failure (ENOLCK, EIO): there is no
            # holder to wait for or name — spinning on it would burn
            # the grace window and report phantom contention. Refuse
            # when the caller must retain the lock; otherwise take the
            # module's loud unserialised degrade.
            if required:
                raise
            _warn_degrade_unserialised(lock_path, exc)
            yield
            return
        if not acquired:
            holder = read_holder(lock_path)
            msg = (
                f"project is locked by another operation "
                f"({_describe_holder(holder)}) — retry shortly or pass "
                f"--wait"
            )
            raise OpLockContention(
                msg,
                holder,
            )
        # Verify-after-lock (the _ledger_lock idiom): `delete --purge`
        # rmtrees the project dir INCLUDING a possibly-held .op.lock,
        # and a re-created same-path project then mints a fresh inode
        # — without this check the old holder and every new locker
        # sit on DIFFERENT inodes, silently splitting the mutual
        # exclusion. If the path no longer resolves to our locked
        # inode, re-open once and re-acquire on the current file.
        for _ in range(3):
            try:
                held = os.fstat(fd)
                current = os.lstat(str(lock_path))
                if (held.st_ino == current.st_ino
                        and held.st_dev == current.st_dev):
                    break
            except OSError:
                pass  # path gone (purge in flight) — re-mint below
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            retired_fd = fd
            fd = -1
            os.close(retired_fd)
            try:
                project_dir.mkdir(parents=True, exist_ok=True)
                fd = _open_op_lock(lock_path)
                reacquired = _try_flock_nb(fd)
            except OSError as exc:
                if required:
                    raise
                _warn_degrade_unserialised(lock_path, exc)
                yield
                return
            if not reacquired:
                # Another locker beat us onto the re-minted inode —
                # genuine contention (including the POSIX EACCES
                # spelling), name the holder.
                holder = read_holder(lock_path)
                raise OpLockContention(
                    f"project is locked by another operation "
                    f"({_describe_holder(holder)}) — retry shortly or "
                    f"pass --wait", holder)
        else:
            if required:
                raise OSError("project operation lock identity did not stabilize")
            # The final NB flock SUCCEEDED — this fd genuinely holds
            # the lock even though the inode identity never stabilised.
            # Release it before the unserialised yield so the yielded
            # state matches reality: a silently-held flock would block
            # the very lockers this degrade defers to for the whole
            # mutation.
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            print(
                f"warning: project op lock {lock_path} identity kept "
                f"changing (purge/recreate churn) — released the lock; "
                f"proceeding UNSERIALISED; concurrent project mutations "
                f"may race",
                file=sys.stderr,
            )
            yield
            return
        _stamp_holder(fd, operation)
        try:
            yield fd if required else None
        except BaseException:
            failed = True
            raise
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except BaseException as exc:
                if not failed and not isinstance(exc, OSError):
                    raise
    except BaseException:
        failed = True
        raise
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except BaseException as exc:
                if not failed and not isinstance(exc, OSError):
                    raise
