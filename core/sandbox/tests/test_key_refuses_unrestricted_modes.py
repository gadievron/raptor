"""Beside a models config, every unrestricted launch mode is refused.

The tests listed in core/testing/credential_free_tests.json check what these
modes do, in a process that never had a credential. These tests check the
other half: with a config present the mode is refused, for the stated reason,
and the command never starts.
"""

import os
from pathlib import Path
import sys

import pytest

from core.sandbox import _spawn, context
from core.sandbox.errors import SandboxSetupError
from core.sandbox.seccomp import KeyMetadataProtectionRefused
from core.sandbox.tests.capability import (
    SYSTEM_READ_PATHS,
    requires_landlock,
    requires_mount,
    requires_userns,
)

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox backends"),
    pytest.mark.linux_native,
    requires_landlock, requires_userns, requires_mount,
]

_READS = "live key custody requires an enforced read-restricted backend"
_FALLBACK = "live key custody cannot use an unaudited fallback backend"
_VIEW = "live keys require a private filesystem view"
_ROOTFS = "protected-key rootfs range mappings are unsupported"


@pytest.fixture
def launch(tmp_path):
    """The command, its marker file, and the launch shape a key does admit."""
    config = Path(os.environ["RAPTOR_CONFIG"])
    assert config.is_file(), "these tests need the session's models config"
    work = tmp_path / "work"
    work.mkdir()
    marker = work / "command-ran"
    return ["/usr/bin/touch", str(marker)], marker, {
        "target": str(work), "output": str(work), "restrict_reads": True,
        "block_network": True, "capture_output": True, "timeout": 60}


def _backend(command, work, **overrides):
    options = {
        "target": work, "output": work, "block_network": True, "nproc_limit": 1024,
        "limits": {"memory_mb": 0, "max_file_mb": 10240, "cpu_seconds": 300},
        "writable_paths": [work], "readable_paths": SYSTEM_READ_PATHS,
        "restrict_reads": True, "allowed_tcp_ports": None, "seccomp_profile": "full",
        "seccomp_block_udp": False, "env": None, "cwd": None, "timeout": 60,
        "capture_output": True}
    return _spawn.run_sandboxed(command, **{**options, **overrides})


def test_restricted_launch_is_admitted_and_runs(launch):
    """Control: the same command does leave its marker when it is admitted."""
    command, marker, admitted = launch
    assert context.run(command, **admitted).returncode == 0
    assert marker.exists()


def test_restricted_backend_call_is_admitted_and_runs(launch):
    command, marker, admitted = launch
    assert _backend(command, admitted["target"]).returncode == 0
    assert marker.exists()


@pytest.mark.parametrize("change, reason", [
    pytest.param({"disabled": True}, _READS, id="disabled"),
    pytest.param({"profile": "none"}, _READS, id="profile-none"),
    pytest.param({"profile": "network-only"}, _READS, id="profile-network-only"),
    pytest.param({"restrict_reads": False}, _READS, id="unrestricted-reads"),
    pytest.param({"skip_mount_ns": True}, _VIEW, id="mountless"),
    pytest.param({"target": None, "output": None}, _FALLBACK, id="no-mount-view"),
])
def test_context_refuses_the_mode(launch, change, reason):
    command, marker, admitted = launch
    with pytest.raises(SandboxSetupError, match=reason):
        context.run(command, **{**admitted, **change})
    assert not marker.exists()


def test_run_trusted_is_refused(launch):
    command, marker, _ = launch
    with pytest.raises(SandboxSetupError, match=_READS):
        context.run_trusted(command, capture_output=True, timeout=60)
    assert not marker.exists()


def test_landlock_only_lane_is_refused(launch, monkeypatch):
    command, marker, admitted = launch
    monkeypatch.setattr(context, "check_net_available", lambda: False)
    monkeypatch.setattr(context, "check_mount_available", lambda: False)
    with pytest.raises(SandboxSetupError, match=_READS):
        context.run(command, **{**admitted, "block_network": False})
    assert not marker.exists()


def test_fallback_after_a_failed_spawn_is_refused(launch, monkeypatch):
    command, marker, admitted = launch
    attempts = []

    def fail(*args, **kwargs):
        attempts.append(args)
        raise OSError("forced spawn setup failure")

    monkeypatch.setattr(_spawn, "run_sandboxed", fail)
    with pytest.raises(SandboxSetupError, match=_FALLBACK):
        context.run(command, **admitted)
    assert len(attempts) == 1 and not marker.exists()


def test_rootfs_mode_is_refused(launch, tmp_path):
    command, marker, admitted = launch
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    with pytest.raises(SandboxSetupError, match=_ROOTFS):
        context.run(command, **{**admitted, "target": None, "rootfs": str(rootfs)})
    assert not marker.exists()


@pytest.mark.parametrize("change, reason", [
    pytest.param({"restrict_reads": False}, "live keys require enforced read-restricted Landlock",
                 id="unrestricted-reads"),
    pytest.param({"landlock_required": False}, "live keys require enforced read-restricted Landlock",
                 id="landlock-optional"),
    pytest.param({"skip_mount_ns": True}, _VIEW, id="mountless"),
    pytest.param({"target": None, "output": None}, _VIEW, id="no-mount-view"),
    pytest.param({"skip_pid_ns": True}, "live keys require an isolated process view",
                 id="host-process-view"),
    pytest.param({"rootfs": "/"}, _ROOTFS, id="rootfs"),
    pytest.param({"seccomp_profile": None},
                 "key metadata protection requires an enabled Linux filter", id="no-filter"),
])
def test_direct_backend_call_refuses_the_mode(launch, change, reason):
    command, marker, admitted = launch
    with pytest.raises((SandboxSetupError, KeyMetadataProtectionRefused), match=reason):
        _backend(command, admitted["target"], **change)
    assert not marker.exists()
