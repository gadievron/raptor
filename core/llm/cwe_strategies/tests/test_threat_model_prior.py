"""The threat-model CWE prior steers strategy picking.

Regression: the operator's threat model named in-scope vulnerability
classes, but ``raptor-pick-strategies`` had no threat-model input — the
scoping document changed what prompts said, never which bug-class
lenses fired. With ``--target``, the shim now loads the owning
project's model and merges CWE ids named in its
``in_scope_vuln_classes`` prose as candidate CWEs (fail-soft).
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import sys
from pathlib import Path

import pytest

from core.threat_model import ThreatModel

_SHIM = (Path(__file__).resolve().parents[4]
         / "libexec" / "raptor-pick-strategies")


@pytest.fixture
def shim(monkeypatch: pytest.MonkeyPatch):
    """Load the libexec shim as a module with hermetic state."""
    monkeypatch.setenv("_RAPTOR_TRUSTED", "1")
    monkeypatch.setattr(sys, "path", list(sys.path))
    spec = importlib.util.spec_from_loader(
        "raptor_pick_strategies_prior_under_test",
        importlib.machinery.SourceFileLoader(
            "raptor_pick_strategies_prior_under_test", str(_SHIM)),
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _model(target: Path, classes: list[str]) -> ThreatModel:
    return ThreatModel(project_name="demo", target=str(target),
                       in_scope_vuln_classes=classes)


def _run(shim, monkeypatch: pytest.MonkeyPatch, capsys,
         *args: str) -> tuple[int, str]:
    monkeypatch.setattr(
        sys, "argv", ["raptor-pick-strategies", *args])
    rc = shim.main()
    return rc, capsys.readouterr().out


def test_in_scope_classes_fire_matching_strategy(
        shim, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys) -> None:
    import core.threat_model as tm_mod
    model = _model(tmp_path, ["Command injection (CWE-78)"])
    monkeypatch.setattr(tm_mod, "load_for_target", lambda _t: model)

    rc, out = _run(shim, monkeypatch, capsys, "--target", str(tmp_path))
    assert rc == 0
    assert "## Strategy: input_handling" in out


def test_no_project_model_keeps_baseline(
        shim, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys) -> None:
    import core.threat_model as tm_mod
    monkeypatch.setattr(tm_mod, "load_for_target", lambda _t: None)

    rc, out = _run(shim, monkeypatch, capsys, "--target", str(tmp_path))
    assert rc == 0
    assert "## Strategy: general" in out
    assert "input_handling" not in out


def test_loader_failure_is_advisory_not_fatal(
        shim, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys) -> None:
    import core.threat_model as tm_mod

    def _boom(_t):
        raise RuntimeError("registry unreadable")

    monkeypatch.setattr(tm_mod, "load_for_target", _boom)
    rc, out = _run(shim, monkeypatch, capsys, "--target", str(tmp_path))
    assert rc == 0
    assert "## Strategy: general" in out


def test_explicit_cwe_and_prior_merge(
        shim, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys) -> None:
    import core.threat_model as tm_mod
    model = _model(tmp_path, ["Use-after-free (CWE-416)"])
    monkeypatch.setattr(tm_mod, "load_for_target", lambda _t: model)

    rc, out = _run(shim, monkeypatch, capsys,
                   "--cwe", "CWE-78", "--target", str(tmp_path),
                   "--max-strategies", "4")
    assert rc == 0
    assert "## Strategy: input_handling" in out
    assert "## Strategy: memory_management" in out
