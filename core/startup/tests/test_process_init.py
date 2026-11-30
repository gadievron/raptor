"""Tests for core.startup.process_init."""

from __future__ import annotations

import faulthandler
import os
import signal
import sys

from core.testing.standalone_cli import run_standalone_cli


def test_init_enables_faulthandler():
    from core.startup.process_init import init

    init()
    assert faulthandler.is_enabled()


def test_init_registers_sigusr1(monkeypatch):
    """SIGUSR1 handler is registered on platforms that support it."""
    from core.startup.process_init import init

    if not hasattr(signal, "SIGUSR1"):
        return

    registered = {}

    def fake_register(signum, **kwargs):
        registered["signum"] = signum
        registered.update(kwargs)

    monkeypatch.setattr(faulthandler, "register", fake_register)
    init()
    assert registered.get("signum") == signal.SIGUSR1
    assert registered.get("all_threads") is True
    assert registered.get("file") is sys.stderr


def test_init_idempotent():
    """Calling init() twice does not raise."""
    from core.startup.process_init import init

    init()
    init()
    assert faulthandler.is_enabled()


def test_auto_init_on_import():
    """Importing the module auto-enables faulthandler (the load-bearing contract)."""
    from pathlib import Path

    repo = Path(__file__).resolve().parents[3]
    rc = run_standalone_cli(
        [
            sys.executable, "-c",
            "import faulthandler; faulthandler.disable(); "
            "import core.startup.process_init; "
            "assert faulthandler.is_enabled(), 'auto-init did not fire'",
        ],
        cwd=str(repo),
        env={**__import__("os").environ, "PYTHONPATH": str(repo)},
    ).returncode
    assert rc == 0


def test_stripped_marker_restored_when_kernel_posture_verifies(monkeypatch):
    # The env marker is in-namespace-controllable state: a stripped
    # variable must not skip import hardening while the read-only
    # mounts still apply. The kernel posture, not the marker, decides.
    from core.startup import install_guard, process_init

    # Seed the name through monkeypatch FIRST: _install_protection_active()
    # writes the marker back via plain os.environ, and delenv on an ABSENT
    # name records nothing — without the seed the restored marker would
    # leak into this process and steer every later test that hands its
    # environ to a subprocess (process_init in the child then demands
    # hardened import paths an unprotected checkout cannot provide).
    monkeypatch.setenv("RAPTOR_INSTALL_PROTECTED", "leak-canary")
    monkeypatch.delenv("RAPTOR_INSTALL_PROTECTED")
    monkeypatch.setattr(install_guard, "verify_inside", lambda: None)
    assert process_init._install_protection_active() is True
    assert os.environ["RAPTOR_INSTALL_PROTECTED"] == "1"


def test_ordinary_session_never_marks_itself_protected(monkeypatch):
    from core.startup import install_guard, process_init

    monkeypatch.delenv("RAPTOR_INSTALL_PROTECTED", raising=False)

    def refuse():
        raise install_guard.ProtectionError("unprotected process state")

    monkeypatch.setattr(install_guard, "verify_inside", refuse)
    assert process_init._install_protection_active() is False
    assert "RAPTOR_INSTALL_PROTECTED" not in os.environ


def test_marker_present_skips_the_kernel_probe(monkeypatch):
    from core.startup import install_guard, process_init

    monkeypatch.setenv("RAPTOR_INSTALL_PROTECTED", "1")

    def explode():
        raise AssertionError("marker-present path must not probe the kernel")

    monkeypatch.setattr(install_guard, "verify_inside", explode)
    assert process_init._install_protection_active() is True
