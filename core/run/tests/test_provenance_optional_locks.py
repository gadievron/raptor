"""Trusted provenance Git observations disable optional index writes."""
from pathlib import Path
import subprocess

import pytest

from core.run import provenance
from core.testing.module_bindings import mock_module_attribute


@pytest.mark.parametrize("sanitized", [{"PATH": "/usr/bin:/bin"},
    {"PATH": "/usr/bin:/bin", "GIT_OPTIONAL_LOCKS": "1"}])
def test_trusted_git_forces_no_optional_locks_after_sanitization(monkeypatch, sanitized):
    # Reproduce the actual boundary: the sanitized dictionary may have dropped
    # the launcher's flag. Neither it nor ambient variables grant write policy.
    monkeypatch.setenv("GIT_OPTIONAL_LOCKS", "1")
    monkeypatch.setenv("PROVENANCE_TEST_PRIVATE_MARKER", "must-not-leak")
    original = dict(sanitized)
    monkeypatch.setattr(provenance, "safe_subprocess_env", lambda: sanitized)
    seen = []
    def run(argv, **kwargs):
        seen.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, stdout=" M a.py\n", stderr="")
    with mock_module_attribute(provenance, "subprocess", "run", side_effect=run):
        assert provenance._git(Path("/test-owned-checkout"), "status", "--porcelain") == "M a.py"
    assert sanitized == original  # No mutation of sanitizer-owned state.
    assert len(seen) == 1
    argv, kwargs = seen[0]
    assert argv == ["git", "-c", "diff.autoRefreshIndex=false",
                    "-C", "/test-owned-checkout", "status", "--porcelain"]
    assert kwargs == {"capture_output": True, "text": True,
        "timeout": provenance._GIT_TIMEOUT_S,
        "env": {**original, "GIT_OPTIONAL_LOCKS": "0"}, "check": False}
    assert "PROVENANCE_TEST_PRIVATE_MARKER" not in kwargs["env"]


@pytest.mark.parametrize("failure", ["nonzero", "missing", "timeout", "decode"])
def test_trusted_git_readonly_policy_preserves_unavailable_results(monkeypatch, failure):
    monkeypatch.setattr(provenance, "safe_subprocess_env", lambda: {"PATH": "/usr/bin:/bin"})
    def run(argv, **kwargs):
        assert kwargs["env"]["GIT_OPTIONAL_LOCKS"] == "0"
        if failure == "missing":
            raise FileNotFoundError("controlled missing git")
        if failure == "timeout":
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        if failure == "decode":
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "controlled")
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="not a repository")
    with mock_module_attribute(provenance, "subprocess", "run", side_effect=run):
        assert provenance._git(Path("/test-owned-checkout"), "status", "--porcelain") is None


def test_sanitizer_failure_still_prevents_git_spawn(monkeypatch):
    def unavailable():
        raise OSError("controlled missing private tmpdir")
    monkeypatch.setattr(provenance, "safe_subprocess_env", unavailable)
    with mock_module_attribute(provenance, "subprocess", "run") as run:
        assert provenance._git(Path("/test-owned-checkout"), "status", "--porcelain") is None
        run.assert_not_called()
