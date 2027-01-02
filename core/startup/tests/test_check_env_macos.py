"""Tests for the macOS branch of core.startup.init.check_env().

Verifies that the startup banner correctly probes the seatbelt
backend on Darwin and produces an actionable warning when
sandbox-exec is unavailable. Cross-platform — patches sys.platform
so it runs on the Linux CI dev box too.
"""

from __future__ import annotations

import sys
from unittest import mock

import pytest

from core.startup import init as startup_init


import core.startup.init as _host_platform_consumer
from core.testing.module_bindings import mock_module_attribute


@pytest.fixture
def reset_seatbelt_cache(monkeypatch):
    """Pin a fresh probe result and restore the caller's cached answer."""
    from core.sandbox import state
    monkeypatch.setattr(state, "_seatbelt_available_cache", None)


def test_check_env_macos_seatbelt_available(reset_seatbelt_cache):
    """When seatbelt smoke test passes, the banner shows
    'sandbox ✓ (seatbelt)' and emits no sandbox warning."""
    with mock_module_attribute(_host_platform_consumer, 'sys', "platform", "darwin"), \
         mock.patch("core.sandbox.check_seatbelt_available",
                     return_value=True):
        parts, warnings = startup_init.check_env(set())

    # Match the sandbox STATUS part only ("sandbox ✓ (…)" / "sandbox ✗").
    # A bare substring test also caught unrelated parts that merely
    # contain "sandbox" in a path (e.g. RAPTOR_CONFIG=/…/foo-sandbox/…),
    # making the assertion depend on the checkout's directory name.
    sandbox_parts = [p for p in parts if p.startswith("sandbox ")]
    assert sandbox_parts == ["sandbox ✓ (seatbelt)"]
    sandbox_warnings = [w for w in warnings if "sandbox" in w.lower()]
    assert sandbox_warnings == []


def test_check_env_macos_seatbelt_unavailable(reset_seatbelt_cache):
    """When seatbelt smoke test fails, the banner shows 'sandbox ✗'
    and emits a macOS-specific warning naming the diagnostic
    command operators can run."""
    with mock_module_attribute(_host_platform_consumer, 'sys', "platform", "darwin"), \
         mock.patch("core.sandbox.check_seatbelt_available",
                     return_value=False):
        parts, warnings = startup_init.check_env(set())

    # Match the sandbox STATUS part only ("sandbox ✓ (…)" / "sandbox ✗").
    # A bare substring test also caught unrelated parts that merely
    # contain "sandbox" in a path (e.g. RAPTOR_CONFIG=/…/foo-sandbox/…),
    # making the assertion depend on the checkout's directory name.
    sandbox_parts = [p for p in parts if p.startswith("sandbox ")]
    assert sandbox_parts == ["sandbox ✗"]
    sandbox_warnings = [w for w in warnings if "sandbox" in w.lower()]
    assert any("sandbox-exec" in w for w in sandbox_warnings), (
        f"expected sandbox-exec diagnostic, got {sandbox_warnings!r}"
    )


@pytest.mark.parametrize("stderr, nested", [
    (b"sandbox-exec: sandbox_apply: Operation not permitted\n", True),
    (b"sandbox-exec: invalid profile\n", False)])
def test_another_sandbox_is_named_as_the_reason(reset_seatbelt_cache, monkeypatch, stderr, nested):
    import subprocess
    from core.sandbox import probes, state
    monkeypatch.setattr(state, "_inside_another_seatbelt", False)
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(probes.Path, "exists", lambda _path: True)
    monkeypatch.setattr(probes.subprocess, "run", lambda command, **_options:
                        subprocess.CompletedProcess(command, 71, b"", stderr))
    assert not probes.check_seatbelt_available()
    assert ("your own terminal" in probes.seatbelt_advice()) is nested
    monkeypatch.undo()
    monkeypatch.setattr(state, "_inside_another_seatbelt", nested)
    with mock_module_attribute(_host_platform_consumer, 'sys', "platform", "darwin"), \
         mock.patch("core.sandbox.check_seatbelt_available", return_value=False):
        _parts, warnings = startup_init.check_env(set())
    assert any("another sandbox" in line for line in warnings) is nested


def test_check_env_linux_unchanged(reset_seatbelt_cache):
    """Linux branch must remain its existing behaviour — never
    invoke check_seatbelt_available, only the Linux-layer probes.
    Regression catch for accidentally calling the macOS branch on
    Linux."""
    if sys.platform == "darwin":
        pytest.skip("Linux-only sanity check")
    with mock.patch("core.sandbox.check_seatbelt_available") as seatbelt_probe:
        startup_init.check_env(set())
    # Linux branch must NOT touch the seatbelt probe.
    assert not seatbelt_probe.called, (
        "Linux check_env unexpectedly called check_seatbelt_available"
    )
