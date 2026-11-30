"""Portable process identity reads do not load configuration or inherit overrides."""

from __future__ import annotations

import subprocess
import sys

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
    # Block even a cached configuration import for the duration of this test.
    monkeypatch.setitem(sys.modules, "core.config", None)
    return captured


def test_read_comm_ps_uses_safe_env(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = _capture_env(monkeypatch, "claude\n")
    assert metadata._read_comm_ps(1234) == "claude"
    env = captured["env"]
    assert "LD_PRELOAD" not in env
    assert "PYTHONPATH" not in env
    assert env == {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    assert captured["cmd"][0] == "/bin/ps"


def test_read_ppid_ps_uses_safe_env(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = _capture_env(monkeypatch, "4321\n")
    assert metadata._read_ppid_ps(1234) == 4321
    env = captured["env"]
    assert "LD_PRELOAD" not in env
    assert "PYTHONPATH" not in env
    assert env == {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    assert captured["cmd"][0] == "/bin/ps"
