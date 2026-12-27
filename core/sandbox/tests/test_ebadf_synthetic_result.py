"""The plain-lane EBADF teardown-race result must be marked synthetic.

The plain subprocess dispatch absorbs OSError(EBADF) — a
concurrently-closed fd inside the Popen plumbing — by minting a
CompletedProcess(returncode=-9). That shape is indistinguishable from
a genuine SIGKILL: rc < 0 reads as signal death (mechanical crash
evidence) to observe._interpret_result and every crash oracle, yet
the target's real execution state is UNKNOWN and no output was
captured. Evidence records must reflect what actually happened, so
the synthetic result carries a distinguishing sandbox_info marker
consumers can exclude on.
"""

from __future__ import annotations

import errno
import subprocess
import sys

import pytest

from core.testing.module_bindings import patch_module_attribute

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="plain-lane dispatch under test is Linux",
)


@pytest.mark.credential_free_process
def test_ebadf_race_result_is_stamped_synthetic(monkeypatch):
    from core.sandbox import context, state

    # Operator-disabled run rides the plain subprocess dispatch — the
    # lane that owns the EBADF absorption.
    monkeypatch.setattr(state, "_cli_sandbox_profile", "none")
    monkeypatch.setattr(state, "_cli_sandbox_disabled", True)

    real_run = subprocess.run
    mark = "__ebadf_target__"

    def selective(cmd, *args, **kwargs):
        if (isinstance(cmd, (list, tuple))
                and mark in " ".join(map(str, cmd))):
            raise OSError(errno.EBADF, "Bad file descriptor")
        return real_run(cmd, *args, **kwargs)

    patch_module_attribute(monkeypatch, context, "subprocess", "run", selective)

    res = context.run(["/bin/echo", mark], capture_output=True, text=True)

    # The absorbed shape is unchanged (callers keep getting a result,
    # not a raise) ...
    assert res.returncode == -9
    # ... but it can no longer masquerade as a genuine SIGKILL.
    assert res.sandbox_info.get("synthetic_result") == (
        "ebadf-teardown-race"
    ), (
        "EBADF-fabricated rc=-9 carries no distinguishing marker — "
        "crash oracles will read it as mechanical signal-death "
        "evidence"
    )


@pytest.mark.credential_free_process
def test_genuine_result_carries_no_synthetic_marker(monkeypatch):
    from core.sandbox import context, state

    monkeypatch.setattr(state, "_cli_sandbox_profile", "none")
    monkeypatch.setattr(state, "_cli_sandbox_disabled", True)

    res = context.run(["/bin/echo", "ok"], capture_output=True, text=True)
    assert res.returncode == 0
    assert "synthetic_result" not in (res.sandbox_info or {})


class TestIsSyntheticAccessor:
    """``core.sandbox.is_synthetic`` — the capture_truncated-style
    out-of-band accessor consumers are expected to call, so no reader
    has to know the private attribute / stamp spelling."""

    def test_package_reexport(self):
        import core.sandbox as pkg
        assert callable(pkg.is_synthetic)
        assert "is_synthetic" in pkg.__all__

    def test_plain_result_is_not_synthetic(self):
        from core.sandbox import is_synthetic
        res = subprocess.CompletedProcess(["x"], returncode=-9)
        assert is_synthetic(res) is False

    def test_attribute_carrier_detected(self):
        # The handler-side form: parked on the result at fabrication
        # time, before sandbox_info exists.
        from core.sandbox import is_synthetic
        res = subprocess.CompletedProcess(["x"], returncode=-9)
        res._synthetic_ebadf = True  # type: ignore[attr-defined]
        assert is_synthetic(res) is True

    def test_sandbox_info_carrier_detected(self):
        # The epilogue-transferred form: what forensic readers keyed
        # off sandbox_info see (and what a reconstructed result would
        # carry if the private attribute were lost).
        from core.sandbox import is_synthetic
        res = subprocess.CompletedProcess(["x"], returncode=-9)
        res.sandbox_info = {  # type: ignore[attr-defined]
            "synthetic_result": "ebadf-teardown-race"}
        assert is_synthetic(res) is True

    def test_non_dict_sandbox_info_is_safe(self):
        from core.sandbox import is_synthetic
        res = subprocess.CompletedProcess(["x"], returncode=0)
        res.sandbox_info = None  # type: ignore[attr-defined]
        assert is_synthetic(res) is False

    @pytest.mark.credential_free_process
    def test_live_ebadf_result_reads_synthetic(self, monkeypatch):
        from core.sandbox import context, is_synthetic, state

        monkeypatch.setattr(state, "_cli_sandbox_profile", "none")
        monkeypatch.setattr(state, "_cli_sandbox_disabled", True)

        real_run = subprocess.run
        mark = "__ebadf_accessor_target__"

        def selective(cmd, *args, **kwargs):
            if (isinstance(cmd, (list, tuple))
                    and mark in " ".join(map(str, cmd))):
                raise OSError(errno.EBADF, "Bad file descriptor")
            return real_run(cmd, *args, **kwargs)

        patch_module_attribute(
            monkeypatch, context, "subprocess", "run", selective)

        res = context.run(["/bin/echo", mark],
                          capture_output=True, text=True)
        assert is_synthetic(res) is True

        genuine = context.run(["/bin/echo", "ok"],
                              capture_output=True, text=True)
        assert is_synthetic(genuine) is False
