"""The ps(1) fallbacks spawn with the sanitised allowlist env.

The non-Linux comm/ppid readers resolve ``ps`` through PATH; the spawn
must carry the allowlist env (no LD_PRELOAD/PYTHONPATH ride-through),
matching the codebase posture of pinning the environment at every
subprocess call site.
"""

from __future__ import annotations

import subprocess

import pytest

from core.run import metadata


def _capture_env(monkeypatch: pytest.MonkeyPatch, stdout: str) -> dict:
    captured: dict = {}

    def fake_check_output(cmd: list[str], **kwargs: object) -> str:
        captured["cmd"] = cmd
        captured.update(kwargs)
        return stdout

    monkeypatch.setattr(subprocess, "check_output", fake_check_output)
    monkeypatch.setenv("LD_PRELOAD", "/dev/shm/evil.so")
    monkeypatch.setenv("PYTHONPATH", "/dev/shm/evil")
    return captured


def test_read_comm_ps_uses_safe_env(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = _capture_env(monkeypatch, "claude\n")
    assert metadata._read_comm_ps(1234) == "claude"
    env = captured["env"]
    assert "LD_PRELOAD" not in env
    assert "PYTHONPATH" not in env
    assert "PATH" in env


def test_read_ppid_ps_uses_safe_env(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = _capture_env(monkeypatch, "4321\n")
    assert metadata._read_ppid_ps(1234) == 4321
    env = captured["env"]
    assert "LD_PRELOAD" not in env
    assert "PYTHONPATH" not in env
    assert "PATH" in env
