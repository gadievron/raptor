"""Contract tests for ``core.build.toolchain.has_libasan``.

Hermetic — the gcc probe is stubbed, so these pass on hosts and CI
images without a compiler.
"""

from __future__ import annotations


import subprocess
from types import SimpleNamespace

import core.build.toolchain as toolchain

from core.testing.module_bindings import patch_module_attribute


def test_no_gcc_means_false(monkeypatch):
    patch_module_attribute(monkeypatch, toolchain, "shutil", "which", lambda cmd: None)
    assert toolchain.has_libasan() is False


def test_probe_success_means_true(monkeypatch):
    patch_module_attribute(monkeypatch, toolchain, "shutil", "which", lambda cmd: "/usr/bin/gcc")
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["timeout"] = kwargs.get("timeout")
        return SimpleNamespace(returncode=0)

    import core.sandbox.probe_run
    monkeypatch.setattr(core.sandbox.probe_run, "run_probe", fake_run)
    assert toolchain.has_libasan() is True
    assert "-fsanitize=address" in seen["argv"]
    assert seen["timeout"] == 10


def test_probe_failure_means_false(monkeypatch):
    patch_module_attribute(monkeypatch, toolchain, "shutil", "which", lambda cmd: "/usr/bin/gcc")
    import core.sandbox.probe_run
    monkeypatch.setattr(
        core.sandbox.probe_run, "run_probe",
        lambda *a, **k: SimpleNamespace(returncode=1),
    )
    assert toolchain.has_libasan() is False


def test_probe_timeout_fails_closed(monkeypatch):
    patch_module_attribute(monkeypatch, toolchain, "shutil", "which", lambda cmd: "/usr/bin/gcc")

    def fake_run(*a, **k):
        raise subprocess.TimeoutExpired(cmd="gcc", timeout=10)

    import core.sandbox.probe_run
    monkeypatch.setattr(core.sandbox.probe_run, "run_probe", fake_run)
    assert toolchain.has_libasan() is False
