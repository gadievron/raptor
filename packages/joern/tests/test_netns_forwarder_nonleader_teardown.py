"""Non-leader watchdog terminal teardown.

A watchdog that lost process-group leadership cannot killpg; it must
still (a) get its terminal SIGKILL past a busy ``_waitpid_lock`` —
``main()``'s ``wait()`` can hold that lock across a long JVM reap —
and (b) mirror ``main()``'s ``finally`` (forwarder stop, socket-dir
removal) before its ``os._exit(1)`` skips it. All tests are hermetic:
fake child handles and forwarders, no real JVM, no signals delivered
(signum 0 or an already-reaped child).
"""

from __future__ import annotations

import os
import threading

from packages.joern.netns_forwarder import (
    _non_leader_terminal_teardown,
    _signal_owned_child,
)


class _FakeChild:
    """Popen-shaped handle: only the fields _signal_owned_child reads."""

    def __init__(self, returncode: int | None = None) -> None:
        self._waitpid_lock = threading.Lock()
        self.returncode = returncode
        # signum 0 in the tests below makes os.kill a pure existence
        # probe on ourselves — nothing is ever delivered.
        self.pid = os.getpid()


class _FakeForwarder:
    def __init__(self, socket_path: str | None) -> None:
        self._socket_path = socket_path
        self.stops = 0

    def stop(self) -> None:
        self.stops += 1
        if self._socket_path is not None:
            try:
                os.unlink(self._socket_path)
            except OSError:
                pass


class TestSignalOwnedChild:
    def test_default_nonblocking_loses_to_held_lock(self):
        child = _FakeChild()
        assert child._waitpid_lock.acquire()
        try:
            assert _signal_owned_child(child, 0) is False
        finally:
            child._waitpid_lock.release()

    def test_bounded_blocking_acquire_waits_out_a_busy_reap(self):
        # THE non-leader failure: every non-blocking attempt lost while
        # main()'s wait() held the lock across a slow JVM teardown, and
        # the watchdog exited leaving the JVM alive. A bounded BLOCKING
        # acquire must win once the holder releases within the horizon.
        child = _FakeChild()
        assert child._waitpid_lock.acquire()
        released = threading.Event()

        def holder() -> None:
            # Simulate main()'s wait() finishing mid-horizon. The 0.2s
            # hold only needs to be long enough that a non-blocking
            # acquire would certainly have lost at call time.
            released.wait(0.2)
            child._waitpid_lock.release()

        thread = threading.Thread(target=holder)
        thread.start()
        try:
            # Generous horizon: the assertion is "wins once released",
            # never a tight-deadline race.
            assert _signal_owned_child(child, 0, lock_timeout_s=30.0) is True
        finally:
            released.set()
            thread.join(10)
        # The lock was released again after signalling.
        assert child._waitpid_lock.acquire(blocking=False)
        child._waitpid_lock.release()

    def test_handle_without_reap_lock_is_refused(self):
        assert _signal_owned_child(object(), 0) is False


class TestNonLeaderTerminalTeardown:
    def test_stops_forwarder_and_removes_socket_dir(self, tmp_path):
        sock_dir = tmp_path / "uds"
        sock_dir.mkdir()
        socket_path = sock_dir / "fwd.sock"
        socket_path.write_bytes(b"")
        forwarder = _FakeForwarder(str(socket_path))
        _non_leader_terminal_teardown(None, forwarder, grace_s=1.0)
        assert forwarder.stops == 1
        assert not sock_dir.exists()

    def test_reaped_child_does_not_block_cleanup(self, tmp_path):
        sock_dir = tmp_path / "uds"
        sock_dir.mkdir()
        socket_path = sock_dir / "fwd.sock"
        socket_path.write_bytes(b"")
        forwarder = _FakeForwarder(str(socket_path))
        child = _FakeChild(returncode=0)  # already reaped: no kill sent
        _non_leader_terminal_teardown(child, forwarder, grace_s=1.0)
        assert forwarder.stops == 1
        assert not sock_dir.exists()

    def test_unconfirmed_kill_still_cleans_up_and_warns(self, tmp_path, capfd):
        sock_dir = tmp_path / "uds"
        sock_dir.mkdir()
        socket_path = sock_dir / "fwd.sock"
        socket_path.write_bytes(b"")
        forwarder = _FakeForwarder(str(socket_path))
        child = _FakeChild()
        # Belt-and-braces: the teardown sends a real SIGKILL on acquire;
        # pid 0 keeps a mis-acquire harmless (the pid > 1 ownership guard
        # skips the kill) while the warning assertion still catches it.
        child.pid = 0
        assert child._waitpid_lock.acquire()  # held for the whole call
        try:
            _non_leader_terminal_teardown(child, forwarder, grace_s=0.2)
        finally:
            child._waitpid_lock.release()
        assert forwarder.stops == 1
        assert not sock_dir.exists()
        assert "may survive unsupervised" in capfd.readouterr().err

    def test_forwarder_stop_failure_does_not_abort_teardown(self, tmp_path):
        sock_dir = tmp_path / "uds"
        sock_dir.mkdir()

        class _Broken:
            _socket_path = str(sock_dir / "fwd.sock")

            def stop(self) -> None:
                raise RuntimeError("listener already torn down")

        _non_leader_terminal_teardown(None, _Broken(), grace_s=1.0)
        assert not sock_dir.exists()
