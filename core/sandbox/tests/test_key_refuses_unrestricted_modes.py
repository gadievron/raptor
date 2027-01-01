"""Beside a models config, every unrestricted launch mode is refused.

The tests listed in core/testing/credential_free_tests.json check what these
modes do, in a process that never had a credential. These tests check the
other half: with a config present the mode is refused, for the stated reason,
and the command never starts.
"""

import builtins
from contextlib import contextmanager
import io
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

import pytest

import core.sandbox as package
from core.sandbox import _macos_spawn, _spawn, context
from core.sandbox.errors import SandboxSetupError
from core.sandbox.seccomp import KeyMetadataProtectionRefused
from core.sandbox.tests.capability import (
    SYSTEM_READ_PATHS,
    requires_landlock,
    requires_mount,
    requires_userns,
)
from core.testing.module_bindings import patch_module_attribute
from core.testing.module_views import module_function_view

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox backends"),
    pytest.mark.linux_native,
    requires_landlock, requires_userns, requires_mount,
    pytest.mark.fresh_process(whole_file=True),
]

_READS = "live key custody requires an enforced read-restricted backend"
_FALLBACK = "live key custody cannot use an unaudited fallback backend"
_VIEW = "live keys require a private filesystem view"
_DESCRIPTOR = "cannot waive|descriptor capability is not admitted"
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


@pytest.mark.parametrize("change", [
    pytest.param({}, id="admitted-mode"),
    pytest.param({"restrict_reads": False}, id="unrestricted-reads"),
    pytest.param({"disabled": True}, id="disabled"),
])
@pytest.mark.parametrize("stream", ["stdout", "stderr"])
@pytest.mark.parametrize("mistake, error", [
    ("closed-number", TypeError), ("closed-file", ValueError), ("no-descriptor", ValueError)])
def test_bad_output_stream_keeps_its_ordinary_error(
        launch, tmp_path, monkeypatch, change, stream, mistake, error):
    """The caller's mistake is named, and the refused modes stay refused."""
    command, marker, admitted = launch

    def forbidden(*args, **kwargs):
        pytest.fail("a bad output stream must stop the call before any launch")

    monkeypatch.setattr(_spawn, "run_sandboxed", forbidden)
    handle = (tmp_path / "closed").open("w+b")
    number = handle.fileno()
    handle.close()
    supplied = {"closed-number": number, "closed-file": handle,
                "no-descriptor": io.BytesIO()}[mistake]
    options = {**admitted, **change, "capture_output": False, stream: supplied}
    target, output = options.pop("target"), options.pop("output")
    call = {name: options.pop(name) for name in ("capture_output", "timeout", stream)}
    with context.sandbox(target=target, output=output, **options) as run:
        with pytest.raises(error):
            run(command, **call)
    assert not marker.exists()


@pytest.mark.parametrize("change", [
    pytest.param({"restrict_reads": False}, id="unrestricted-reads"),
    pytest.param({"disabled": True}, id="disabled"),
])
def test_good_output_stream_does_not_admit_the_mode(launch, tmp_path, change):
    command, marker, admitted = launch
    with (tmp_path / "output").open("w+b") as handle:
        with pytest.raises(SandboxSetupError, match=_READS):
            context.run(command, **{**admitted, **change,
                                    "capture_output": False, "stdout": handle})
    assert not marker.exists()


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_terminal_output_is_refused(launch, tmp_path, stream):
    """Without a key the child gets a write-only terminal; beside one, none."""
    command, marker, admitted = launch
    master, slave = os.openpty()
    try:
        with pytest.raises(SandboxSetupError, match=_DESCRIPTOR):
            context.run(command, **{**admitted, "capture_output": False, stream: slave})
    finally:
        os.close(slave)
        os.close(master)
    assert not marker.exists()
    with (tmp_path / "output").open("w+b") as ordinary:  # Only the terminal is at fault.
        context.run(command, **{**admitted, "capture_output": False, stream: ordinary})
    assert marker.exists()


@pytest.mark.parametrize("change", [
    {"skip_mount_ns": True}, {"skip_pid_ns": True}, {"landlock_required": False},
    {"rootfs": "/"}, {"target": None, "output": None}])
@pytest.mark.parametrize("restricted", [True, False])
def test_contradictory_chromium_call_is_refused(launch, monkeypatch, change, restricted):
    command, marker, admitted = launch
    patch_module_attribute(monkeypatch, _spawn, "os", "getuid", lambda: 1001)
    with pytest.raises(ValueError, match="Chromium profile requires its own"):
        _backend(command, admitted["target"], seccomp_profile="chromium",
                 restrict_reads=restricted, **change)
    assert not marker.exists()


def test_consistent_chromium_call_still_needs_restricted_reads(launch, monkeypatch):
    command, marker, admitted = launch
    patch_module_attribute(monkeypatch, _spawn, "os", "getuid", lambda: 1001)
    with pytest.raises(SandboxSetupError, match="live keys require enforced read-restricted"):
        _backend(command, admitted["target"], seccomp_profile="chromium", restrict_reads=False)
    assert not marker.exists()


def test_persona_with_unrestricted_reads_is_refused(launch, tmp_path):
    """The persona itself is admitted; reading all of /proc and /sys is not."""
    from core.sandbox.fingerprint import build_persona

    command, marker, admitted = launch
    folder = tmp_path / "persona"
    folder.mkdir(mode=0o700)
    persona = build_persona(folder, cpu_count=4)
    with pytest.raises(SandboxSetupError, match="live keys require enforced read-restricted"):
        _backend(command, admitted["target"], persona=persona, restrict_reads=False,
                 readable_paths=None)
    assert not marker.exists()
    assert _backend(command, admitted["target"], persona=persona).returncode == 0


@pytest.mark.parametrize("place", ["/etc/hosts", "/etc/owned-missing.conf", "/../owned-escape"])
def test_overlay_is_refused(launch, tmp_path, place):
    command, marker, admitted = launch
    source = tmp_path / "overlay.conf"
    source.write_text("owned\n")
    with pytest.raises(SandboxSetupError, match="live keys cannot use unverified mount overlays"):
        _backend(command, admitted["target"], etc_overlay={place: str(source)})
    assert not marker.exists()


def test_overlay_through_the_context_is_refused(launch, tmp_path):
    command, marker, admitted = launch
    source = tmp_path / "overlay.conf"
    source.write_text("owned\n")
    with pytest.raises(SandboxSetupError, match="live keys cannot use unverified mount overlays"):
        context.run(command, **admitted, etc_overlay={"/etc/hosts": str(source)})
    assert not marker.exists()


@pytest.fixture
def descriptor(request):
    """An open descriptor of the named kind that no launch policy covers."""
    kind = request.param
    # Files need a place outside the launch's own /tmp; sockets a short path.
    place = "/tmp" if "socket" in kind else "/var/tmp"
    with tempfile.TemporaryDirectory(prefix="raptor-key-fd-", dir=place) as folder:
        opened = []
        if kind == "file":
            path = Path(folder, "victim")
            path.write_text("owned\n")
            number = os.open(path, os.O_RDONLY)
        elif kind == "folder":
            number = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        elif kind == "memory":
            number = os.memfd_create("raptor-key-fd")
        elif kind == "socketpair":
            pair = socket.socketpair()
            opened += pair
            number = os.dup(pair[0].fileno())
        else:
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            opened += [listener, client]
            listener.bind(os.path.join(folder, "peer"))
            listener.listen(1)
            client.connect(os.path.join(folder, "peer"))
            number = os.dup(client.fileno())
        try:
            yield number
        finally:
            os.close(number)
            for each in opened:
                each.close()


_KINDS = ["file", "folder", "memory", "socketpair", "pathname-socket"]


@pytest.mark.parametrize("descriptor", _KINDS, indirect=True)
@pytest.mark.parametrize("declared", [False, True])
@pytest.mark.parametrize("route", ["pass_fds", "stdin"])
def test_uncovered_descriptor_is_refused_even_when_declared(launch, descriptor, declared, route):
    command, marker, admitted = launch
    grant = {"pass_fds": [descriptor]} if route == "pass_fds" else {"stdin": descriptor}
    with pytest.raises(SandboxSetupError, match=_DESCRIPTOR):
        context.run(command, **admitted, **grant, pass_fds_declared=declared)
    assert not marker.exists()


@pytest.mark.parametrize("restricted", [False, True])
def test_simulated_macos_dispatch_is_refused(launch, restricted):
    command, _, admitted = launch
    received = []
    backend = module_function_view(_macos_spawn, bindings={
        "run_sandboxed": lambda *args, **kwargs: received.append(args)})
    parent = module_function_view(package, bindings={"_macos_spawn": backend})

    def imports(name, globals=None, locals=None, fromlist=(), level=0):
        if level == 1 and not name and "_macos_spawn" in fromlist:
            return parent
        return builtins.__import__(name, globals, locals, fromlist, level)

    private = module_function_view(context, bindings={
        "sandbox": context.sandbox.__wrapped__,
        "sys": module_function_view(sys, bindings={"platform": "darwin"}),
        "check_seatbelt_available": lambda: True,
        "check_mount_available": lambda: False,
        "check_net_available": lambda: False,
    }, import_hook=imports)
    with contextmanager(private.sandbox)(
            profile="full", target=admitted["target"], output=admitted["output"],
            restrict_reads=restricted) as run:
        with pytest.raises(SandboxSetupError, match=_READS):
            run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    assert received == []


def test_root_mapping_is_refused(launch):
    command, marker, admitted = launch
    with pytest.raises(SandboxSetupError, match="map_root is not available beside a models config"):
        context.run(command, **admitted, map_root=True)
    assert not marker.exists()


def test_admitted_launch_runs_as_an_ordinary_user(launch):
    _, _, admitted = launch
    result = context.run(["/usr/bin/id", "-u"], **admitted, map_root=False)
    assert result.returncode == 0 and result.stdout.strip() in ("1000", b"1000")
