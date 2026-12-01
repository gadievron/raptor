"""Annotation write lock: bounded waiting, cross-uid adoption kept.

The annotation lock is the documented two-operator rendezvous — a
lock file created by ANOTHER uid is legitimately taken (0o666 mode,
read-only open), so there is deliberately no foreign-uid refusal
here. The protection against a wedged or hostile holder is the
bounded announce-once wait: expiry raises AnnotationFileError instead
of stalling the writer silently and forever.
"""

from __future__ import annotations

import errno
import os
from contextlib import ExitStack
import threading
from pathlib import Path

import pytest

from core.testing.module_bindings import patch_module_attribute
from core.testing.poll_clock import install_poll_clock

import core.atomic_fs.fs_lock as fs_lock
from core.annotations.storage import AnnotationFileError, _file_lock

pytest.importorskip("fcntl", reason="fcntl unavailable (non-POSIX)")


def test_cross_uid_lock_file_is_still_adopted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    """Two-operator contract: a foreign-uid lock file is taken, not
    refused — the annotation lock is shared across uids by design."""
    target = tmp_path / "notes.md"
    (tmp_path / "notes.md.lock").write_bytes(b"")
    real_euid = os.geteuid()
    patch_module_attribute(monkeypatch, fs_lock, "os", "geteuid", lambda: real_euid + 1)
    entered = False
    with _file_lock(target):
        entered = True
    assert entered


def test_wedged_holder_raises_after_bounded_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
):
    import fcntl
    clock = install_poll_clock(monkeypatch, fs_lock)
    monkeypatch.setattr(fs_lock, "_ACQUIRE_DEADLINE_S", 0.5,
                        raising=False)
    monkeypatch.setattr(fs_lock, "_ACQUIRE_POLL_S", 0.05,
                        raising=False)
    target = tmp_path / "notes.md"
    lock = tmp_path / "notes.md.lock"
    thread = None
    holder_fd = os.open(str(lock), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        errors: list[BaseException] = []
        done = threading.Event()

        def writer() -> None:
            try:
                with _file_lock(target):
                    pass
            except AnnotationFileError as exc:
                errors.append(exc)
            finally:
                done.set()

        thread = threading.Thread(target=writer, daemon=True)
        fcntl.flock(holder_fd, fcntl.LOCK_EX)
        with caplog.at_level("WARNING"):
            thread.start()
            assert done.wait(timeout=10), (
                "annotation writer still blocked on a wedged holder"
            )
        assert errors, "write neither raised nor was refused"
        assert "bounded wait" in str(errors[0])
        assert any("held by another process" in r.message
                   for r in caplog.records)
    finally:
        try:
            os.close(holder_fd)
        finally:
            if thread is not None and thread.ident is not None:
                thread.join(timeout=10)
                assert not thread.is_alive(), "lock waiter survived holder cleanup"

    assert clock.seconds >= 0.5
    assert len(clock.sleeps) > 1, "caller bypassed the polling wait"



@pytest.mark.skipif(not hasattr(os, "mkfifo"),
                    reason="mkfifo unavailable (non-POSIX)")
def test_fifo_at_lock_path_is_refused_loudly(tmp_path: Path):
    """A planted reader-less FIFO at the predictable lock path must be
    refused promptly — a blocking open would stall the writer forever
    BEFORE the bounded wait even starts."""
    md = tmp_path / "notes.md"
    md.write_text("x")
    os.mkfifo(tmp_path / "notes.md.lock")
    errors: list[BaseException] = []
    done = threading.Event()

    def writer() -> None:
        try:
            with _file_lock(md):
                pass
        except AnnotationFileError as exc:
            errors.append(exc)
        finally:
            done.set()

    thread = threading.Thread(target=writer, daemon=True)
    from core.testing.threads import retiring_threads

    with ExitStack() as peers:
        peer = None

        def release_reader() -> None:
            nonlocal peer
            if peer is not None or thread.ident is None:
                return
            import time
            deadline = time.monotonic() + 10
            pause = threading.Event()
            while thread.is_alive():
                try:
                    peer = os.open(tmp_path / "notes.md.lock", os.O_WRONLY | os.O_NONBLOCK)
                except OSError as exc:
                    if exc.errno not in (errno.ENXIO,):
                        raise
                    assert time.monotonic() < deadline, "FIFO reader never offered a release peer"
                    pause.wait(0.005)
                else:
                    peers.callback(os.close, peer)
                    return

        with retiring_threads([thread], release=release_reader, timeout=10):
            thread.start()
            try:
                assert done.wait(timeout=10), (
                    "writer wedged opening the planted FIFO lock path"
                )
                assert errors, "the FIFO lock path was neither refused nor hung"
                assert "not a regular file" in str(errors[0])
            finally:
                release_reader()
                thread.join(timeout=10)
