"""The checklist-build child spawned by `gaps` runs on a sanitised env.

The child (raptor-build-checklist) parses the analysis target — a
potentially hostile tree — so it must not inherit the operator's full
shell environment (LD_PRELOAD, PYTHONPATH and friends), only the
allowlist plus its CLAUDECODE trust marker.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _REPO_ROOT / "libexec" / "raptor-audit"


def _load_cli():
    loader = SourceFileLoader("raptor_audit_cli_gapsenv", str(_SCRIPT))
    spec = importlib.util.spec_from_loader("raptor_audit_cli_gapsenv", loader)
    mod = importlib.util.module_from_spec(spec)
    with patch.object(sys, "path", sys.path.copy()):
        loader.exec_module(mod)
    return mod


def test_checklist_build_child_gets_sanitised_env(tmp_path, monkeypatch):
    mod = _load_cli()
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.py").write_text("def f():\n    return 1\n")

    monkeypatch.setenv("LD_PRELOAD", "/dev/shm/evil.so")
    monkeypatch.setenv("PYTHONPATH", "/dev/shm/evil")
    captured: dict = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured.update(kwargs)
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="stub")

    monkeypatch.setattr(subprocess, "run", fake_run)
    args = SimpleNamespace(out=str(out_dir), target=str(target))
    rc = mod.cmd_gaps(args)
    assert rc == 1  # stubbed builder fails; the spawn still happened
    env = captured["env"]
    assert env["CLAUDECODE"] == "1"
    assert "LD_PRELOAD" not in env
    assert "PYTHONPATH" not in env
    assert "PATH" in env
