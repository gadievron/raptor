"""Warn-only rlimit degradations get a trusted out-of-band record.

The preexec's `sandbox: preexec: RLIMIT_...` warnings ride fd 2 — in
captured mode the TARGET's own stderr, which target code can forge or
suppress at will. The report pipe is the trusted twin: tag bytes are
written by the sandbox's own setup code before exec (the descriptor is
gone by exec time), and the parent decodes them into the
``sandbox_info["rlimit_degraded"]`` posture stamp.
"""
from __future__ import annotations

from contextlib import contextmanager
import errno
import os
import resource
import sys
import threading

import pytest

from core.sandbox import context, preexec
from core.testing.module_views import module_function_view

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="Linux plain-lane preexec")


def test_decode_collapses_duplicates_and_keeps_order():
    assert preexec.decode_rlimit_report(b"UAU") == [
        "cpu_seconds (RLIMIT_CPU)", "memory_mb (RLIMIT_AS)"]
    assert preexec.decode_rlimit_report(b"") == []


def test_decode_surfaces_unknown_bytes_instead_of_dropping():
    assert preexec.decode_rlimit_report(b"Z") == [
        "unrecognized rlimit-report byte 0x5a"]


def test_drain_is_nonblocking_and_bounded():
    report_r, report_w = os.pipe()
    try:
        # No data buffered and the writer still open: must return
        # immediately instead of blocking on a child that wrote nothing.
        assert preexec.drain_rlimit_report(report_r) == b""
        os.write(report_w, b"A" * (preexec._RLIMIT_REPORT_MAX_BYTES + 100))
        assert (len(preexec.drain_rlimit_report(report_r))
                == preexec._RLIMIT_REPORT_MAX_BYTES)
    finally:
        os.close(report_r)
        os.close(report_w)


def test_genuine_setrlimit_failures_write_their_tags(monkeypatch):
    """The preexec reports exactly the caps setrlimit refused.

    Exercised in a forked child (the real execution shape — and
    PR_SET_PDEATHSIG / setrlimit side effects must not land on the
    test runner). The monkeypatched ``resource.setrlimit`` is
    inherited across the fork.
    """
    real_setrlimit = resource.setrlimit
    refused = {resource.RLIMIT_CPU, resource.RLIMIT_NOFILE}

    def flaky(res: int, lim: "tuple[int, int]") -> None:
        if res in refused:
            raise OSError(errno.EPERM, "Operation not permitted")
        if res == resource.RLIMIT_CORE:
            # The fail-closed arm must succeed or the child os._exit()s.
            real_setrlimit(res, lim)

    monkeypatch.setattr(resource, "setrlimit", flaky)
    cell: dict = {"local": threading.local()}
    fn = preexec._make_preexec_fn(
        {"memory_mb": 0, "max_file_mb": 16, "cpu_seconds": 5, "nofile": 64},
        rlimit_report_cell=cell)
    report_r, report_w = os.pipe()
    child = os.fork()
    if child == 0:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, 2)
            cell["local"].fd = report_w
            fn()
            os._exit(0)
        except BaseException:
            os._exit(81)
    os.close(report_w)
    try:
        _, status = os.waitpid(child, 0)
        assert os.waitstatus_to_exitcode(status) == 0
        data = preexec.drain_rlimit_report(report_r)
    finally:
        os.close(report_r)
    assert preexec.decode_rlimit_report(data) == [
        "cpu_seconds (RLIMIT_CPU)", "nofile (RLIMIT_NOFILE)"]


def test_unarmed_cell_keeps_preexec_silent(monkeypatch):
    """No per-run fd in the slot: degradation stays warn-only (no crash)."""
    monkeypatch.setattr(
        resource, "setrlimit",
        lambda res, lim: (_ for _ in ()).throw(
            OSError(errno.EPERM, "Operation not permitted"))
        if res != resource.RLIMIT_CORE else None)
    cell: dict = {"local": threading.local()}
    fn = preexec._make_preexec_fn(
        {"memory_mb": 0, "max_file_mb": 16, "cpu_seconds": 5, "nofile": 0},
        rlimit_report_cell=cell)
    child = os.fork()
    if child == 0:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, 2)
            fn()
            os._exit(0)
        except BaseException:
            os._exit(81)
    _, status = os.waitpid(child, 0)
    assert os.waitstatus_to_exitcode(status) == 0


@contextmanager
def _plain_lane(**sandbox_kwargs):
    """A sandbox() forced onto the plain subprocess lane.

    Route isolation only (same pattern as the timeout-snapshot audit
    fixture): the spawn/mount/net probes are bound False so dispatch
    lands on the Landlock-only subprocess executors; policy, preexec
    and kernel calls are real.
    """
    private = module_function_view(context, bindings={
        "sandbox": context.sandbox.__wrapped__,
        "check_net_available": lambda: False,
        "check_mount_available": lambda: False,
        "spawn_backend_available": lambda: False,
    })
    owner = contextmanager(private.sandbox)(
        profile="full", block_network=False, **sandbox_kwargs)
    with owner as run:
        yield run


@pytest.mark.credential_free_process
def test_plain_lane_stamps_rlimit_degraded_out_of_band(monkeypatch):
    real_setrlimit = resource.setrlimit

    def flaky(res: int, lim: "tuple[int, int]") -> None:
        if res == resource.RLIMIT_CPU:
            raise OSError(errno.EPERM, "Operation not permitted")
        real_setrlimit(res, lim)

    monkeypatch.setattr(resource, "setrlimit", flaky)
    with _plain_lane() as run:
        result = run(["/bin/sh", "-c", "printf ok"],
                     capture_output=True, text=True, timeout=30)
    assert result.returncode == 0
    assert result.sandbox_info["mount_ns_active"] is False
    assert result.sandbox_info["rlimit_degraded"] == [
        "cpu_seconds (RLIMIT_CPU)"]


@pytest.mark.credential_free_process
def test_forged_stderr_warning_does_not_stamp():
    """A target printing the exact warn line (and raw tag bytes) gains
    nothing: the report descriptor closed at exec, so the stamp can
    only come from the sandbox's own setup."""
    forged = ('echo "sandbox: preexec: RLIMIT_CPU setrlimit failed '
              '(errno=1); process may exceed requested CPU-time bound" '
              ">&2; printf AUFNP >&2; printf ok")
    with _plain_lane() as run:
        result = run(["/bin/sh", "-c", forged],
                     capture_output=True, text=True, timeout=30)
    assert result.returncode == 0
    assert result.stdout == "ok"
    assert result.sandbox_info["mount_ns_active"] is False
    assert "rlimit_degraded" not in result.sandbox_info
