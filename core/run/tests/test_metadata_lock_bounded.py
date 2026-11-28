"""_metadata_lock: foreign-uid refusal and bounded waiting.

The `.lock` sibling lives inside the sandbox child's write grant (the
metadata FILE is masked; the sibling is not), so a pre-created
foreign-uid lock file must degrade to the loud UNSERIALISED path —
never be adopted — and a held lock must never stall a lifecycle
finaliser silently or unboundedly.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest

from core.testing.module_bindings import patch_module_attribute
from core.testing.poll_clock import install_poll_clock

import core.atomic_fs.fs_lock as fs_lock
from core.run.metadata import _HAS_FCNTL, _metadata_lock

if not _HAS_FCNTL:  # pragma: no cover — non-POSIX
    pytest.skip("fcntl unavailable (non-POSIX)", allow_module_level=True)


def test_foreign_uid_lock_sibling_degrades_unserialised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
):
    meta = tmp_path / ".raptor-run.json"
    (tmp_path / ".raptor-run.json.lock").write_bytes(b"")
    real_euid = os.geteuid()
    patch_module_attribute(monkeypatch, fs_lock, "os", "geteuid", lambda: real_euid + 1)
    entered = False
    with caplog.at_level("WARNING"):
        with _metadata_lock(meta):
            entered = True
    assert entered
    assert any(
        "UNSERIALISED" in r.message and "uid" in r.getMessage()
        for r in caplog.records
    )


def test_wedged_holder_never_blocks_finalisers_unboundedly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
):
    import fcntl
    clock = install_poll_clock(monkeypatch, fs_lock)
    monkeypatch.setattr(fs_lock, "_ACQUIRE_DEADLINE_S", 0.5,
                        raising=False)
    monkeypatch.setattr(fs_lock, "_ACQUIRE_POLL_S", 0.05,
                        raising=False)
    meta = tmp_path / ".raptor-run.json"
    lock = tmp_path / ".raptor-run.json.lock"
    thread = None
    holder_fd = os.open(str(lock), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        entered = threading.Event()

        def finaliser() -> None:
            with _metadata_lock(meta):
                entered.set()

        thread = threading.Thread(target=finaliser, daemon=True)
        fcntl.flock(holder_fd, fcntl.LOCK_EX)
        with caplog.at_level("WARNING"):
            thread.start()
            assert entered.wait(timeout=10), (
                "lifecycle finaliser still blocked on a wedged holder "
                "— no bounded deadline fired"
            )
        assert any(
            "held by another process" in r.message
            for r in caplog.records
        )
        assert any(
            "UNSERIALISED" in r.getMessage() for r in caplog.records
        )
    finally:
        try:
            os.close(holder_fd)
        finally:
            if thread is not None and thread.ident is not None:
                thread.join(timeout=10)
                assert not thread.is_alive(), "lock waiter survived holder cleanup"

    assert clock.seconds >= 0.5
    assert len(clock.sleeps) > 1, "caller bypassed the polling wait"


def test_scoped_deadline_overrides_default_for_forced_exit_paths(
    tmp_path: Path, caplog: pytest.LogCaptureFixture,
):
    """Best-effort callers (forced-exit flush hooks) scope a short
    acquire deadline; the module default — generous for ordinary
    lifecycle writes — must not apply inside the scope, or the
    "second SIGTERM exits immediately" promise stalls for a minute on
    the process's own interrupted metadata hold."""
    import fcntl

    from core.run.metadata import metadata_lock_deadline

    meta = tmp_path / ".raptor-run.json"
    lock = tmp_path / ".raptor-run.json.lock"
    holder_fd = os.open(str(lock), os.O_WRONLY | os.O_CREAT, 0o600)
    thread = None
    try:
        fcntl.flock(holder_fd, fcntl.LOCK_EX)
        entered = threading.Event()

        def forced_exit_marker() -> None:
            # 0.3s scoped deadline: real wall clock on purpose — the
            # unoverridden default is the behaviour under test.
            with metadata_lock_deadline(0.3), _metadata_lock(meta):
                entered.set()

        thread = threading.Thread(target=forced_exit_marker, daemon=True)
        with caplog.at_level("WARNING"):
            thread.start()
            # 10s: generous against scheduler stalls, far below the
            # unoverridden default — a regression back to the default
            # wait fails here instead of hanging the suite.
            assert entered.wait(timeout=10), (
                "scoped deadline did not bound the forced-exit wait"
            )
        assert any(
            "UNSERIALISED" in r.getMessage() for r in caplog.records
        )
    finally:
        try:
            os.close(holder_fd)
        finally:
            if thread is not None and thread.ident is not None:
                thread.join(timeout=10)
                assert not thread.is_alive(), (
                    "lock waiter survived holder cleanup"
                )


def test_deadline_scope_resets_on_exit(tmp_path: Path):
    from core.run.metadata import (
        _metadata_lock_deadline_s,
        metadata_lock_deadline,
    )

    assert _metadata_lock_deadline_s.get() is None
    with metadata_lock_deadline(0.5):
        assert _metadata_lock_deadline_s.get() == 0.5
    assert _metadata_lock_deadline_s.get() is None
