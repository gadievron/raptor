"""Worker refusal diagnostics must remain safe even before confinement."""

import os
from pathlib import Path
import signal
import subprocess
import sys

import pytest

from packages.joern import worker_guard


def test_refusal_sanitises_terminal_text(tmp_path, monkeypatch, capsys):
    def refuse(*args, **kwargs):
        raise RuntimeError("\x1b[31mforged\nsecond line\x1b[0m")
    monkeypatch.setattr(worker_guard, "run", refuse)
    monkeypatch.setattr(sys, "argv", ["worker_guard.py", "--write", str(tmp_path), "--", "true"])
    assert worker_guard.main() == 126
    error = capsys.readouterr().err
    assert "forged" in error
    assert "\x1b" not in error
    assert error.count("\n") == 1


def test_early_parent_refusal_can_import_safe_diagnostics(tmp_path):
    reply = subprocess.run(
        [sys.executable, "-I", str(Path(worker_guard.__file__).resolve()),
         "--write", str(tmp_path), "--parent", "0", "--", "true"],
        capture_output=True, text=True, timeout=10)
    assert reply.returncode == 126
    assert "worker controller exited" in reply.stderr
    assert "ModuleNotFoundError" not in reply.stderr


@pytest.fixture
def _stubbed_confinement(tmp_path, monkeypatch):
    """Run worker_guard.run() hermetically: no Landlock/seccomp programs
    are installed, no environment mutation escapes the test."""
    if sys.platform != "linux":
        pytest.skip("stubs the Linux confinement branch")
    from core.sandbox import landlock, seccomp
    monkeypatch.setattr(landlock, "check_landlock_available", lambda: True)
    monkeypatch.setattr(landlock, "_get_landlock_abi", lambda: 4)
    monkeypatch.setattr(
        landlock, "_make_landlock_preexec", lambda *a, **k: (lambda: None))
    monkeypatch.setattr(
        seccomp, "_make_seccomp_preexec", lambda *a, **k: (lambda: None))
    # run() writes TMPDIR/HOME/_JAVA_OPTIONS and pops XDG_* in place;
    # give it a disposable environ object so nothing leaks.
    monkeypatch.setattr(os, "environ", dict(os.environ))
    return tmp_path


def test_signal_handlers_installed_before_jvm_spawn(
        _stubbed_confinement, monkeypatch):
    # A terminal signal landing in a post-spawn install window took the
    # default disposition and killed the guard WITHOUT forwarding,
    # orphaning the JVM. The forwarding handlers must exist before the
    # child does.
    events = []

    def record_signal(signum, handler):
        events.append(("install", signum))
        return signal.SIG_DFL

    class _Child:
        def __init__(self, command, **kwargs):
            events.append(("spawn",))

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(worker_guard.signal, "signal", record_signal)
    monkeypatch.setattr(worker_guard.subprocess, "Popen", _Child)
    code = worker_guard.run(
        ["true"], _stubbed_confinement, [], parent=os.getppid())
    assert code == 0
    spawn_at = events.index(("spawn",))
    installed = {s for kind, *rest in events[:spawn_at]
                 for s in rest if kind == "install"}
    assert {signal.SIGTERM, signal.SIGINT, signal.SIGHUP} <= installed


def test_signal_recorded_before_spawn_prevents_the_boot(
        _stubbed_confinement, monkeypatch):
    # Asked to die in the install-to-spawn window: honour the signal
    # exit convention without booting a JVM only to kill it.
    handlers = {}

    def deliver_on_install(signum, handler):
        handlers[signum] = handler
        if signum == signal.SIGTERM:
            handler(signum, None)
        return signal.SIG_DFL

    def no_spawn(*args, **kwargs):
        raise AssertionError("JVM spawned despite a recorded signal")

    monkeypatch.setattr(worker_guard.signal, "signal", deliver_on_install)
    monkeypatch.setattr(worker_guard.subprocess, "Popen", no_spawn)
    code = worker_guard.run(
        ["true"], _stubbed_confinement, [], parent=os.getppid())
    assert code == 128 + signal.SIGTERM
