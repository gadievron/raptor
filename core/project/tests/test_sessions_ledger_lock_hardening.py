"""Session-ledger lock opens are hardened (the ``_open_op_lock`` shape).

The sibling ``<pid>.run.lock`` used to be opened bare
(``O_WRONLY | O_CREAT``): a child spawned while the lock was held
inherited the fd (flock is per-open-file-description), a planted
symlink was followed, and a planted reader-less FIFO wedged the open
before any bounded-wait logic ran. These tests pin the hardened shape
— ``O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`` plus
``validate_lock_fd`` — and the preserved degrade behaviour (ledger
writes are best-effort: lock-unavailable proceeds unlocked, loudly).
"""

from __future__ import annotations

import logging
import os
import stat
import threading
from pathlib import Path

import pytest

from core.project import sessions
from core.testing.module_bindings import patch_module_attribute

fcntl = pytest.importorskip("fcntl")

#: Arbitrary ledger pid — the lock helpers only use it to build the
#: ``<pid>.run.lock`` path; no live process is consulted.
_PID = 54321


@pytest.fixture
def registry(tmp_path, monkeypatch) -> Path:
    root = tmp_path / "sessions.d"
    root.mkdir(mode=0o700)
    # Module-dict pin (restored to ABSENT afterwards) — the documented
    # test override for the lazy SESSIONS_DIR seam.
    monkeypatch.setitem(vars(sessions), "SESSIONS_DIR", root)
    return root


def test_ledger_lock_open_flag_shape(registry, monkeypatch) -> None:
    """Both ledger-lock variants open with the hardened flag shape."""
    seen: list[int] = []
    real_open = os.open

    def recording_open(path, flags, *args, **kwargs):
        if str(path).endswith(".run.lock"):
            seen.append(flags)
        return real_open(path, flags, *args, **kwargs)

    patch_module_attribute(monkeypatch, sessions, "os", "open",
                           recording_open)
    with sessions._ledger_lock(_PID):
        pass
    with sessions._ledger_lock_nb(_PID) as got:
        assert got is True
    assert len(seen) == 2
    for flags in seen:
        assert flags & os.O_ACCMODE == os.O_RDWR, \
            "O_RDWR keeps a planted FIFO open non-wedging"
        assert flags & os.O_NOFOLLOW, "symlink at the lock path followed"
        assert flags & os.O_NONBLOCK, "FIFO wedge guard missing"
        assert flags & os.O_CLOEXEC, \
            "lock fd (and its flock) would leak across exec"
        assert flags & os.O_CREAT


def test_planted_symlink_is_not_followed(registry, caplog) -> None:
    """A symlink at the lock path must neither be followed nor have
    its target created; the write degrades loudly to unlocked."""
    lock_path = registry / f"{_PID}.run.lock"
    victim = registry.parent / "victim"
    lock_path.symlink_to(victim)
    with caplog.at_level(logging.WARNING, logger=sessions.__name__):
        with sessions._ledger_lock(_PID):
            pass
        with sessions._ledger_lock_nb(_PID) as got:
            assert got is True
    assert not victim.exists(), "O_CREAT followed the planted symlink"
    assert lock_path.is_symlink()
    assert any("proceeding UNLOCKED" in rec.getMessage()
               for rec in caplog.records)


def test_planted_fifo_never_wedges_the_open(registry) -> None:
    """A reader-less FIFO at the lock path used to block the bare
    O_WRONLY open forever. Both variants must now complete (degrading
    to the unlocked best-effort path) within a generous bound."""
    lock_path = registry / f"{_PID}.run.lock"
    os.mkfifo(lock_path)
    outcome: dict[str, bool] = {}
    done = threading.Event()

    def attempt() -> None:
        with sessions._ledger_lock(_PID):
            outcome["locked_variant_ran"] = True
        with sessions._ledger_lock_nb(_PID) as got:
            outcome["nb_variant_got"] = got
        done.set()

    worker = threading.Thread(target=attempt, daemon=True)
    worker.start()
    assert done.wait(timeout=30), \
        "ledger lock open wedged on a planted reader-less FIFO"
    worker.join(timeout=10)
    assert outcome.get("locked_variant_ran") is True
    assert outcome.get("nb_variant_got") is True
    assert stat.S_ISFIFO(lock_path.lstat().st_mode)


def test_hardened_open_still_takes_the_lock(registry) -> None:
    """Happy path unchanged: the hardened open still yields a genuinely
    held exclusive flock (a second open file description is refused)."""
    lock_path = registry / f"{_PID}.run.lock"
    with sessions._ledger_lock(_PID):
        probe = os.open(str(lock_path), os.O_RDWR)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(probe)
    # Released on exit: an immediate re-take must succeed.
    probe = os.open(str(lock_path), os.O_RDWR)
    try:
        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(probe, fcntl.LOCK_UN)
    finally:
        os.close(probe)
