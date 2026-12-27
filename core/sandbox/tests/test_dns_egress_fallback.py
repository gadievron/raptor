"""No recursive-DNS escape through the TCP-only Landlock fallback.

Routing tests run on any host without executing a payload. The Linux
integration test checks kernel enforcement without sending external traffic.
"""

import errno
import socket
import subprocess
import sys

import pytest

from core.sandbox import context
from core.sandbox.errors import SandboxSetupError


from core.testing.module_bindings import patch_module_attribute


@pytest.fixture
def fallback(monkeypatch):
    from core.sandbox import _spawn, probes

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(context, "check_net_available", lambda: False)
    monkeypatch.setattr(context, "check_mount_available", lambda: False)
    monkeypatch.setattr(context, "check_landlock_available", lambda: True)
    monkeypatch.setattr(context, "_get_landlock_abi", lambda: 4)
    monkeypatch.setattr(context, "check_seccomp_available", lambda: True)
    monkeypatch.setattr(_spawn, "mount_ns_available", lambda: False)
    monkeypatch.setattr(probes, "check_unshare_engages", lambda flags: (True, ""))
    built = []

    def build(*args, **kwargs):
        built.append(kwargs)
        return None

    monkeypatch.setattr(context, "_make_preexec_fn", build)
    patch_module_attribute(monkeypatch,
        context, 'subprocess', "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    return built


@pytest.mark.parametrize("ports", [None, [443]])
def test_construction_fallback_blocks_udp(fallback, ports):
    with context.sandbox(block_network=True, allowed_tcp_ports=ports):
        pass
    assert fallback[-1]["seccomp_block_udp"] is True


@pytest.mark.parametrize("waived", [False, True])
def test_missing_seccomp_refuses_full_profile(fallback, monkeypatch, waived):
    monkeypatch.setattr(context, "check_seccomp_available", lambda: False)
    if waived:
        monkeypatch.setenv("RAPTOR_ALLOW_DEGRADED_UNTRUSTED", "1")
    with pytest.raises(SandboxSetupError, match="UDP/DNS block"):
        with context.sandbox(block_network=True, profile="full"):
            pass
    assert not fallback


@pytest.mark.parametrize("ports", [None, [443]])
@pytest.mark.parametrize("waived", [False, True])
def test_network_only_refuses_tcp_only_fallback(fallback, monkeypatch, ports, waived):
    """Profile selection does not waive the requested network block."""
    if waived:
        monkeypatch.setenv("RAPTOR_ALLOW_DEGRADED_UNTRUSTED", "1")
    with pytest.raises(SandboxSetupError, match="UDP/DNS block"):
        with context.sandbox(block_network=True, profile="network-only",
                             allowed_tcp_ports=ports):
            pass
    assert not fallback



@pytest.mark.parametrize("profile", [None, "", "none", "full", "debug"])
@pytest.mark.parametrize("available", [False, True])
def test_udp_gate_requires_a_filter_capable_profile(monkeypatch, profile, available):
    monkeypatch.setattr(context, "check_seccomp_available", lambda: available)
    if profile in ("full", "debug") and available:
        context._require_degraded_udp_filter(profile)
    else:
        with pytest.raises(SandboxSetupError, match="UDP/DNS block"):
            context._require_degraded_udp_filter(profile)


def test_network_only_keeps_namespace_network_isolation(fallback, monkeypatch):
    monkeypatch.setattr(context, "check_net_available", lambda: True)
    with context.sandbox(block_network=True, profile="network-only"):
        pass
    assert fallback[-1]["seccomp_block_udp"] is False


@pytest.mark.parametrize("profile", ["full", "network-only"])
def test_explicit_network_optout_accepts_seccomp_less_fallback(fallback, profile):
    with context.sandbox(block_network=True, profile=profile, degraded_net_deny=False):
        pass
    assert fallback[-1]["seccomp_block_udp"] is False


@pytest.mark.credential_free_process
def test_network_only_unavailable_native_route_refuses_before_plain_dispatch(fallback, monkeypatch):
    from core.sandbox import _spawn
    monkeypatch.setattr(context, "check_net_available", lambda: True)
    attempts = []

    def fail_spawn(*args, **kwargs):
        attempts.append(True)
        raise OSError("owned namespace failure")

    monkeypatch.setattr(_spawn, "run_sandboxed", fail_spawn)
    with pytest.raises(SandboxSetupError, match="UDP/DNS block"):
        context.run(["true"], block_network=True, profile="network-only",
                    capture_output=True, stdin=subprocess.PIPE)
    assert not attempts  # The owned native-capability probe refuses this route.
    # Only context construction prepared a preexec; demotion refused
    # before a weaker preexec or plain subprocess could be dispatched.
    assert len(fallback) == 1


def test_explicit_network_optout_keeps_existing_semantics(fallback):
    with context.sandbox(block_network=True, degraded_net_deny=False):
        pass
    assert fallback[-1]["seccomp_block_udp"] is False


@pytest.mark.credential_free_process
@pytest.mark.parametrize("available", [True, False])
def test_runtime_demotion_rechecks_udp_filter(fallback, monkeypatch, available):
    from core.sandbox import _spawn

    monkeypatch.setattr(context, "check_net_available", lambda: True)

    def fail_spawn(*args, **kwargs):
        raise OSError("forced namespace setup failure")

    monkeypatch.setattr(_spawn, "run_sandboxed", fail_spawn)
    monkeypatch.setattr(context, "check_seccomp_available", lambda: available)
    if available:
        result = context.run(["true"], block_network=True, capture_output=True, stdin=subprocess.PIPE)
        assert result.sandbox_info["degraded_net_deny"] is True
        assert fallback[-1]["seccomp_block_udp"] is True
    else:
        with pytest.raises(SandboxSetupError, match="UDP/DNS block"):
            context.run(["true"], block_network=True, capture_output=True, stdin=subprocess.PIPE)


@pytest.mark.credential_free_process
@pytest.mark.parametrize("demote", [False, True])
def test_audit_fallback_keeps_udp_enforcing(fallback, monkeypatch, tmp_path, demote):
    from core.sandbox import _landlock_audit, _spawn, landlock, ptrace_probe, seccomp

    monkeypatch.setattr(context, "check_net_available", lambda: demote)

    def fail_spawn(*args, **kwargs):
        raise OSError("forced namespace setup failure")

    monkeypatch.setattr(_spawn, "run_sandboxed", fail_spawn)
    monkeypatch.setattr(seccomp, "check_seccomp_available", lambda: True)
    monkeypatch.setattr(ptrace_probe, "check_ptrace_available", lambda: True)
    monkeypatch.setattr(landlock, "_make_landlock_preexec", lambda *a, **kw: None)
    filters = []

    def build_filter(*args, **kwargs):
        filters.append(kwargs)
        return None

    monkeypatch.setattr(seccomp, "_make_seccomp_preexec", build_filter)
    monkeypatch.setattr(
        _landlock_audit, "run_landlock_audit",
        lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    result = context.run(
        ["true"], block_network=True, audit=True, audit_run_dir=str(tmp_path),
        capture_output=True, stdin=subprocess.PIPE,
    )
    assert result.sandbox_info["audit_engaged"] is True
    assert filters[-1]["block_udp"] is True
    assert filters[-1]["audit_mode"] is True


@pytest.mark.credential_free_process
@pytest.mark.skipif(sys.platform != "linux", reason="Linux kernel enforcement")
@pytest.mark.parametrize("flags", [0, 0x80000, 0x800])  # Linux CLOEXEC / NONBLOCK
@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
def test_live_fallback_denies_dns_datagram_creation(monkeypatch, family, flags):
    from core.sandbox.landlock import check_landlock_available, _get_landlock_abi
    from core.sandbox.seccomp import check_seccomp_available

    if not (check_landlock_available() and _get_landlock_abi() >= 4
            and check_seccomp_available()):
        pytest.skip("requires Landlock TCP policy and seccomp")
    monkeypatch.setattr(context, "check_net_available", lambda: False)
    monkeypatch.setattr(context, "check_mount_available", lambda: False)
    payload = f"""
import errno, socket
try:
    socket.socket({int(family)}, {int(socket.SOCK_DGRAM | flags)})
except OSError as exc:
    assert exc.errno == {errno.EPERM}, exc
else:
    raise AssertionError('UDP DNS channel remains open')
"""
    result = context.run(
        [sys.executable, "-c", payload], block_network=True,
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert result.sandbox_info["degraded_net_deny"] is True


@pytest.mark.credential_free_process
@pytest.mark.skipif(sys.platform != "linux", reason="Linux kernel enforcement")
def test_live_runtime_demotion_denies_dns(monkeypatch):
    """Kernel enforcement of UDP block after a runtime namespace failure."""
    from core.sandbox.landlock import check_landlock_available, _get_landlock_abi
    from core.sandbox.seccomp import check_seccomp_available

    if not (check_landlock_available() and _get_landlock_abi() >= 4
            and check_seccomp_available()):
        pytest.skip("requires Landlock TCP policy and seccomp")
    if not context.check_net_available():
        pytest.skip("requires network namespace support (the restored "
                     "run_sandboxed must succeed on the retry)")
    monkeypatch.setattr(context, "check_net_available", lambda: True)
    monkeypatch.setattr(context, "check_mount_available", lambda: True)

    from core.sandbox import _spawn
    real_run = _spawn.run_sandboxed

    def fail_first(*args, **kwargs):
        monkeypatch.setattr(_spawn, "run_sandboxed", real_run)
        raise OSError("forced namespace setup failure for demotion test")

    monkeypatch.setattr(_spawn, "run_sandboxed", fail_first)
    payload = f"""
import errno, socket
try:
    socket.socket({int(socket.AF_INET)}, {int(socket.SOCK_DGRAM)})
except OSError as exc:
    assert exc.errno == {errno.EPERM}, exc
else:
    raise AssertionError('UDP DNS channel remains open after runtime demotion')
"""
    result = context.run(
        [sys.executable, "-c", payload], block_network=True,
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert result.sandbox_info.get("degraded_net_deny") is True
