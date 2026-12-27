"""Op-lock errno discipline — contention vs. broken-lock OSErrors.

flock(LOCK_NB) contention is exactly fs_lock's ``_CONTENTION_ERRNOS``
(EACCES, EAGAIN, EWOULDBLOCK). These tests pin three properties of
``core.project.oplock``:

* EACCES (the POSIX-permitted contention spelling) ranks as a HELD
  lock everywhere — including the re-mint re-acquire, where it used to
  fall into the broad degrade arm and yield unlocked silently;
* non-contention OSErrors (ENOLCK with lockd down, EIO) are never
  spun on through the grace window and never misreported as a phantom
  holder — they degrade LOUDLY (or refuse, with ``required=True``);
* identity-stabilisation exhaustion releases the flock the final
  successful NB attempt actually holds before yielding "unserialised",
  so the yielded state matches reality.
"""

from __future__ import annotations

import contextlib
import errno
import io
import os
from pathlib import Path
from pkgutil import resolve_name as _mock_owner

import pytest

from core.project import oplock
from core.project.oplock import (
    OpLockContention,
    _op_lock_path,
    project_op_lock,
)
from core.testing.module_bindings import mock_module_attribute

pytestmark = pytest.mark.skipif(
    not oplock._HAS_FCNTL, reason="flock semantics require fcntl"
)

if oplock._HAS_FCNTL:
    import fcntl as _real_fcntl

_OPLOCK = "core.project.oplock"


def _flock_raising(err: int, calls: list[int] | None = None):
    """A flock stand-in that always raises OSError *err* (recording
    each attempt when *calls* is given)."""

    def _flock(fd: int, op: int) -> None:
        if calls is not None:
            calls.append(op)
        raise OSError(err, os.strerror(err))

    return _flock


def test_eacces_in_grace_poll_is_contention(tmp_path: Path) -> None:
    """EACCES from LOCK_NB is a HELD lock: the grace poll retries it
    and expiry raises OpLockContention, never a degrade."""
    pdir = tmp_path / "proj"
    with mock_module_attribute(
        _mock_owner(_OPLOCK), "fcntl", "flock",
        _flock_raising(errno.EACCES),
    ):
        with pytest.raises(OpLockContention) as excinfo:
            with project_op_lock(pdir, "contender", grace=0.2):
                pass
    assert "locked by another operation" in str(excinfo.value)


def test_non_contention_oserror_degrades_loudly_without_spinning(
        tmp_path: Path) -> None:
    """ENOLCK is not contention: no grace-window spin (exactly one
    attempt), no phantom-holder message — one loud unserialised
    degrade, then the mutation proceeds."""
    pdir = tmp_path / "proj"
    calls: list[int] = []
    err = io.StringIO()
    ran = False
    with mock_module_attribute(
        _mock_owner(_OPLOCK), "fcntl", "flock",
        _flock_raising(errno.ENOLCK, calls),
    ), contextlib.redirect_stderr(err):
        with project_op_lock(pdir, "mutate", grace=5.0):
            ran = True
    assert ran
    assert len(calls) == 1, "non-contention OSError was retried"
    assert "UNSERIALISED" in err.getvalue()
    assert "locked by another operation" not in err.getvalue()


def test_non_contention_oserror_degrades_loudly_in_wait_arm(
        tmp_path: Path) -> None:
    pdir = tmp_path / "proj"
    calls: list[int] = []
    err = io.StringIO()
    ran = False
    with mock_module_attribute(
        _mock_owner(_OPLOCK), "fcntl", "flock",
        _flock_raising(errno.EIO, calls),
    ), contextlib.redirect_stderr(err):
        with project_op_lock(pdir, "mutate", grace=5.0, wait=True):
            ran = True
    assert ran
    assert len(calls) == 1, "non-contention OSError was retried"
    assert "UNSERIALISED" in err.getvalue()


def test_non_contention_oserror_refuses_when_required(
        tmp_path: Path) -> None:
    pdir = tmp_path / "proj"
    with mock_module_attribute(
        _mock_owner(_OPLOCK), "fcntl", "flock",
        _flock_raising(errno.ENOLCK),
    ):
        with pytest.raises(OSError) as excinfo:
            with project_op_lock(pdir, "transition", grace=0.2,
                                 required=True):
                pass
    assert excinfo.value.errno == errno.ENOLCK


class _SwappedOnceLstat:
    """Report a swapped inode exactly once for the lock path, driving
    one trip through the re-mint arm (a purge landing between open and
    verify)."""

    def __init__(self, lock_path: Path) -> None:
        self._lock_path = str(lock_path)
        self._real = os.lstat
        self.tripped = False

    def __call__(self, path, *args, **kwargs):
        st = self._real(path, *args, **kwargs)
        if not self.tripped and str(path) == self._lock_path:
            self.tripped = True

            class _St:
                st_ino = st.st_ino + 1
                st_dev = st.st_dev

            return _St()
        return st


def _remint_flock(err: int):
    """Pass through to the real flock except on the SECOND
    LOCK_EX|LOCK_NB attempt — the re-mint re-acquire — which raises
    OSError *err*."""
    nb = _real_fcntl.LOCK_EX | _real_fcntl.LOCK_NB
    state = {"nb_attempts": 0}

    def _flock(fd: int, op: int) -> None:
        if op == nb:
            state["nb_attempts"] += 1
            if state["nb_attempts"] >= 2:
                raise OSError(err, os.strerror(err))
        return _real_fcntl.flock(fd, op)

    return _flock


def test_remint_eacces_is_contention(tmp_path: Path) -> None:
    """EACCES on the re-minted-inode NB flock means another locker won
    the race — OpLockContention, never a silent unlocked yield."""
    pdir = tmp_path / "proj"
    pdir.mkdir()
    swapper = _SwappedOnceLstat(_op_lock_path(pdir))
    with mock_module_attribute(
        _mock_owner(_OPLOCK), "os", "lstat", swapper,
    ), mock_module_attribute(
        _mock_owner(_OPLOCK), "fcntl", "flock",
        _remint_flock(errno.EACCES),
    ):
        with pytest.raises(OpLockContention):
            with project_op_lock(pdir, "mutate", grace=0.2):
                pass
    assert swapper.tripped


def test_remint_residual_oserror_degrades_loudly(tmp_path: Path) -> None:
    """A non-contention OSError on the re-mint re-acquire degrades
    LOUDLY (the sibling locks' line), never silently."""
    pdir = tmp_path / "proj"
    pdir.mkdir()
    swapper = _SwappedOnceLstat(_op_lock_path(pdir))
    err = io.StringIO()
    ran = False
    with mock_module_attribute(
        _mock_owner(_OPLOCK), "os", "lstat", swapper,
    ), mock_module_attribute(
        _mock_owner(_OPLOCK), "fcntl", "flock",
        _remint_flock(errno.EIO),
    ), contextlib.redirect_stderr(err):
        with project_op_lock(pdir, "mutate", grace=0.2):
            ran = True
    assert swapper.tripped
    assert ran
    assert "UNSERIALISED" in err.getvalue()


def test_remint_residual_oserror_refuses_when_required(
        tmp_path: Path) -> None:
    pdir = tmp_path / "proj"
    pdir.mkdir()
    swapper = _SwappedOnceLstat(_op_lock_path(pdir))
    with mock_module_attribute(
        _mock_owner(_OPLOCK), "os", "lstat", swapper,
    ), mock_module_attribute(
        _mock_owner(_OPLOCK), "fcntl", "flock",
        _remint_flock(errno.EIO),
    ):
        with pytest.raises(OSError) as excinfo:
            with project_op_lock(pdir, "transition", grace=0.2,
                                 required=True):
                pass
    assert excinfo.value.errno == errno.EIO


class _AlwaysSwappedLstat:
    """Report a swapped inode on EVERY verify, exhausting the
    identity-stabilisation loop."""

    def __init__(self, lock_path: Path) -> None:
        self._lock_path = str(lock_path)
        self._real = os.lstat

    def __call__(self, path, *args, **kwargs):
        st = self._real(path, *args, **kwargs)
        if str(path) == self._lock_path:
            class _St:
                st_ino = st.st_ino + 1
                st_dev = st.st_dev

            return _St()
        return st


def test_identity_exhaustion_releases_flock_and_warns(
        tmp_path: Path) -> None:
    """The exhaustion for-else yields "unserialised" — so the fd must
    not keep holding a real flock: a fresh open file description must
    be able to take the lock DURING the degraded yield, and the
    degrade must be loud."""
    pdir = tmp_path / "proj"
    pdir.mkdir()
    lock = _op_lock_path(pdir)
    err = io.StringIO()
    with mock_module_attribute(
        _mock_owner(_OPLOCK), "os", "lstat", _AlwaysSwappedLstat(lock),
    ), contextlib.redirect_stderr(err):
        with project_op_lock(pdir, "mutate", grace=0.2):
            probe = os.open(str(lock), os.O_RDWR)
            try:
                # flock exclusion is per open file description, so a
                # still-held lock on the context manager's fd would
                # refuse this NB attempt even within one process.
                _real_fcntl.flock(
                    probe, _real_fcntl.LOCK_EX | _real_fcntl.LOCK_NB)
                _real_fcntl.flock(probe, _real_fcntl.LOCK_UN)
            finally:
                os.close(probe)
    assert "UNSERIALISED" in err.getvalue()


def test_identity_exhaustion_still_refuses_when_required(
        tmp_path: Path) -> None:
    pdir = tmp_path / "proj"
    pdir.mkdir()
    lock = _op_lock_path(pdir)
    with mock_module_attribute(
        _mock_owner(_OPLOCK), "os", "lstat", _AlwaysSwappedLstat(lock),
    ):
        with pytest.raises(OSError, match="did not stabilize"):
            with project_op_lock(pdir, "transition", grace=0.2,
                                 required=True):
                pass
