"""Pure host-tool dispatch models; no codesign or native process runs."""
from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from packages.binary_analysis import macho


@pytest.mark.parametrize("platform", ["linux", "win32"])
def test_non_macos_does_not_dispatch_host_tool(
    monkeypatch: pytest.MonkeyPatch, platform: str,
) -> None:
    # Replace this module's binding, never the process's actual sys.platform.
    monkeypatch.setattr(macho, "sys", SimpleNamespace(platform=platform), raising=False)
    calls: list[list[str]] = []

    def fake_run(argv: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout="owned output", stderr="")

    monkeypatch.setattr(macho, "run_trusted", fake_run)
    assert macho._run_readonly_tool(["/usr/bin/codesign", "-d", "owned"]) == ""
    assert calls == []


def test_macos_retains_original_dispatch_options(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(macho, "sys", SimpleNamespace(platform="darwin"), raising=False)
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(argv: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        calls.append((argv, options))
        return subprocess.CompletedProcess(argv, 0, stdout="owned stdout", stderr="owned stderr")

    monkeypatch.setattr(macho, "run_trusted", fake_run)
    argv = ["/usr/bin/codesign", "-d", "owned"]
    assert macho._run_readonly_tool(argv) == "owned stdoutowned stderr"
    assert calls == [(argv, {"capture_output": True, "text": True, "timeout": 10, "check": False})]


@pytest.mark.parametrize("error", [OSError("owned unavailable"), subprocess.SubprocessError("owned failure")])
def test_macos_keeps_ordinary_failure_unavailable(
    monkeypatch: pytest.MonkeyPatch, error: Exception,
) -> None:
    monkeypatch.setattr(macho, "sys", SimpleNamespace(platform="darwin"), raising=False)

    def fail(argv: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        raise error

    monkeypatch.setattr(macho, "run_trusted", fail)
    assert macho._run_readonly_tool(["/usr/bin/codesign", "owned"]) == ""


def test_macos_preserves_protected_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.sandbox.errors import SandboxSetupError

    monkeypatch.setattr(macho, "sys", SimpleNamespace(platform="darwin"), raising=False)
    refusal = SandboxSetupError("owned original refusal")

    def refuse(argv: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        raise refusal

    monkeypatch.setattr(macho, "run_trusted", refuse)
    with pytest.raises(SandboxSetupError) as error:
        macho._run_readonly_tool(["/usr/bin/codesign", "owned"])
    assert error.value is refusal
