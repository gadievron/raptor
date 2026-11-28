"""SIGTERM-safe teardown for the egress-proxy singleton.

``atexit`` only fires on normal interpreter exit: a SIGTERM'd RAPTOR
(CI timeout, systemd stop, operator kill) previously died without
closing the proxy's listeners or unlinking the unix-lane ``.sock``
files. ``get_proxy()`` now installs a chaining SIGTERM hook that runs
``stop(drain_timeout=0)`` and then re-delivers the signal.

SIGKILL remains uncatchable — that residual is documented on the hook.
"""

from __future__ import annotations

from contextlib import ExitStack
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from core.sandbox import proxy as proxy_mod

_RAPTOR_DIR = Path(__file__).resolve().parents[3]


@pytest.fixture
def sigterm_state():
    """Snapshot + restore the process SIGTERM disposition and the
    module's one-shot install flag."""
    prev = signal.getsignal(signal.SIGTERM)
    prev_flag = proxy_mod._sigterm_hook_installed
    with ExitStack() as cleanup:
        cleanup.callback(setattr, proxy_mod, "_sigterm_hook_installed", prev_flag)
        cleanup.callback(signal.signal, signal.SIGTERM, prev)
        proxy_mod._sigterm_hook_installed = False
        yield


class _StopRecorder:
    def __init__(self):
        self.calls = []

    def stop(self, *, drain_timeout=5.0):
        self.calls.append(drain_timeout)


class TestInstallSemantics:

    def test_hook_stops_instance_and_chains_prev_handler(
            self, sigterm_state, monkeypatch):
        chained = []
        signal.signal(signal.SIGTERM, lambda s, f: chained.append(s))
        proxy_mod._install_sigterm_cleanup()
        handler = signal.getsignal(signal.SIGTERM)
        assert callable(handler)
        recorder = _StopRecorder()
        monkeypatch.setattr(proxy_mod, "_instance", recorder)
        handler(signal.SIGTERM, None)
        assert recorder.calls == [0], (
            "hook must stop the singleton with drain_timeout=0")
        assert chained == [signal.SIGTERM], (
            "a pre-existing callable handler must be chained, not "
            "clobbered")

    def test_sig_ign_is_respected(self, sigterm_state):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        proxy_mod._install_sigterm_cleanup()
        assert signal.getsignal(signal.SIGTERM) is signal.SIG_IGN
        assert proxy_mod._sigterm_hook_installed is False

    def test_installed_once(self, sigterm_state, monkeypatch):
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        proxy_mod._install_sigterm_cleanup()
        first = signal.getsignal(signal.SIGTERM)
        proxy_mod._install_sigterm_cleanup()
        assert signal.getsignal(signal.SIGTERM) is first

    def test_off_main_thread_is_skipped(self, sigterm_state):
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        done = threading.Event()
        t = threading.Thread(
            target=lambda: (proxy_mod._install_sigterm_cleanup(),
                            done.set()),
        )
        t.start()
        t.join(timeout=5.0)
        assert done.is_set()
        assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL
        assert proxy_mod._sigterm_hook_installed is False


class TestPublicPreInstall:
    """install_sigterm_cleanup(): the launcher-facing pre-install API.

    A launcher spawning worker lanes calls it on the main thread so a
    worker-thread-first get_proxy() still has the TERM hook."""

    def test_pre_installs_without_an_instance(self, sigterm_state,
                                              monkeypatch):
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        monkeypatch.setattr(proxy_mod, "_instance", None)
        assert proxy_mod.install_sigterm_cleanup() is True
        handler = signal.getsignal(signal.SIGTERM)
        assert callable(handler)
        assert handler is not signal.SIG_DFL
        assert proxy_mod._instance is None, (
            "pre-install must not construct the proxy singleton")

    def test_idempotent_and_reports_installed(self, sigterm_state):
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        assert proxy_mod.install_sigterm_cleanup() is True
        first = signal.getsignal(signal.SIGTERM)
        assert proxy_mod.install_sigterm_cleanup() is True
        assert signal.getsignal(signal.SIGTERM) is first

    def test_off_main_thread_returns_false(self, sigterm_state):
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        results = []
        t = threading.Thread(
            target=lambda: results.append(
                proxy_mod.install_sigterm_cleanup()),
        )
        t.start()
        t.join(timeout=5.0)
        assert results == [False]
        assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL

    def test_sig_ign_returns_false(self, sigterm_state):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        assert proxy_mod.install_sigterm_cleanup() is False
        assert signal.getsignal(signal.SIGTERM) is signal.SIG_IGN

    def test_pre_installed_hook_stops_a_later_instance(
            self, sigterm_state, monkeypatch):
        # The handler binds no instance at install time: a singleton
        # created AFTER the pre-install is still torn down on TERM.
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        monkeypatch.setattr(proxy_mod, "_instance", None)
        assert proxy_mod.install_sigterm_cleanup() is True
        handler = signal.getsignal(signal.SIGTERM)
        recorder = _StopRecorder()
        monkeypatch.setattr(proxy_mod, "_instance", recorder)
        # Neutralise the re-deliver leg for the in-process call.
        monkeypatch.setattr(proxy_mod.os, "kill", lambda *a: None)
        handler(signal.SIGTERM, None)
        assert recorder.calls == [0]


class _LockedStopInstance:
    """``stop()`` blocks on a lock the signal-frame thread holds — the
    self-deadlock shape: TERM landing inside a ``with _lanes_lock:``
    region whose teardown re-acquires the same non-reentrant lock."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.stop_entered = threading.Event()
        self.stop_finished = threading.Event()

    def stop(self, *, drain_timeout: float = 5.0) -> None:
        self.stop_entered.set()
        with self.lock:
            pass
        self.stop_finished.set()


class TestSignalFrameDeadlock:

    def test_handler_returns_when_stop_needs_a_lock_the_frame_holds(
            self, sigterm_state, monkeypatch):
        """Regression: the handler used to run ``stop()`` inside the
        signal frame; with the interrupted thread holding the lane
        lock, the untimed re-acquire self-deadlocked and the
        re-deliver never ran (the process ignored TERM for good). The
        handler must now return within its bounded grace, still chain
        the previous handler, and let the deferred worker finish the
        teardown once the frame releases the lock."""
        chained = []
        signal.signal(signal.SIGTERM, lambda s, f: chained.append(s))
        proxy_mod._install_sigterm_cleanup()
        handler = signal.getsignal(signal.SIGTERM)
        assert callable(handler)
        inst = _LockedStopInstance()
        monkeypatch.setattr(proxy_mod, "_instance", inst)
        # Short grace keeps the test fast; the invariant under test is
        # "returns at all", never a timing measurement.
        monkeypatch.setattr(proxy_mod, "_SIGTERM_STOP_GRACE_S", 0.5)

        returned = threading.Event()

        def frame_holding_the_lock() -> None:
            # The handler executes ON the thread that holds the lock,
            # exactly as a real signal frame would.
            with inst.lock:
                handler(signal.SIGTERM, None)
            returned.set()

        t = threading.Thread(target=frame_holding_the_lock, daemon=True)
        t.start()
        assert returned.wait(timeout=30), (
            "SIGTERM handler deadlocked in the signal frame on the "
            "lock held by the interrupted thread")
        assert chained == [signal.SIGTERM], (
            "the re-deliver/chain leg must run even when the teardown "
            "could not finish inside the grace")
        # Once the frame released the lock, the deferred worker must
        # complete the teardown it was blocked on.
        assert inst.stop_entered.wait(timeout=10)
        assert inst.stop_finished.wait(timeout=10)
        t.join(timeout=10)


_CHILD_SCRIPT = r"""
import sys, time
from core.sandbox import proxy as proxy_mod
p = proxy_mod.get_proxy(["example.com"])
p.bind_unix(sys.argv[1])
print("READY", flush=True)
time.sleep(30)
"""


_LOCKED_CHILD_SCRIPT = r"""
import sys, time
from core.sandbox import proxy as proxy_mod
proxy_mod._SIGTERM_STOP_GRACE_S = 1.0
p = proxy_mod.get_proxy(["example.com"])
p.bind_unix(sys.argv[1])
# Simulate TERM landing inside a `with _lanes_lock:` region on the
# main thread: the lock is held by the very thread the handler will
# run on, so the teardown cannot finish until the handler returns.
p._lanes_lock.acquire()
print("READY", flush=True)
time.sleep(30)
"""


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_sigterm_still_kills_when_main_thread_holds_lanes_lock(
        short_sock_dir):
    """End-to-end regression: TERM delivered while the main thread
    holds ``_lanes_lock`` must still kill the process by TERM. The
    lane teardown is skipped in this corner (the handler's bounded
    grace expires) — the asserted invariant is death, not cleanup."""
    sock = short_sock_dir / "lane.sock"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(_RAPTOR_DIR)
    proc = subprocess.Popen(
        [sys.executable, "-c", _LOCKED_CHILD_SCRIPT, str(sock)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, text=True,
    )
    try:
        line = proc.stdout.readline()
        assert line.strip() == "READY", (
            f"child failed to start: {proc.stderr.read()}"
        )
        proc.send_signal(signal.SIGTERM)
        # Generous bound: the child's grace is 1s; the old in-frame
        # stop() deadlocked here forever and only KILL worked.
        rc = proc.wait(timeout=20)
        assert rc == -signal.SIGTERM, (
            "process must die with the default TERM disposition even "
            f"when the signal frame holds the lane lock (got rc={rc})")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_sigterm_unlinks_lane_socket(short_sock_dir):
    """End-to-end: TERM a process holding a unix lane — the socket
    file must be unlinked and the process must still die by TERM."""
    # short_sock_dir, not tmp_path: AF_UNIX paths must fit sun_path
    # (~104 bytes on macOS), which pytest's tmp_path exceeds on CI
    # runners (see the conftest fixture).
    sock = short_sock_dir / "lane.sock"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(_RAPTOR_DIR)
    proc = subprocess.Popen(
        [sys.executable, "-c", _CHILD_SCRIPT, str(sock)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, text=True,
    )
    try:
        line = proc.stdout.readline()
        assert line.strip() == "READY", (
            f"child failed to start: {proc.stderr.read()}"
        )
        assert sock.exists()
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=15)
        assert rc == -signal.SIGTERM, (
            "process must still terminate with the default TERM "
            f"disposition after cleanup (got rc={rc})")
        assert not sock.exists(), (
            "SIGTERM teardown must unlink the unix-lane socket")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
