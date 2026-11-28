"""``raptor-build-checklist`` applies the Ghidra diff priority boost.

Regression: the diff priority applier (``apply_diff_priority``) was
built and tested but had no production caller — a recorded
``version-diff.json`` changed nothing downstream. The checklist
builder is the join point: every checklist consumer sees the boost.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import sys
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "libexec" / "raptor-build-checklist"


@pytest.fixture(scope="module")
def script_mod() -> ModuleType:
    prior = os.environ.get("_RAPTOR_TRUSTED")
    os.environ["_RAPTOR_TRUSTED"] = "1"
    try:
        loader = importlib.machinery.SourceFileLoader(
            "raptor_build_checklist_diff_priority", str(SCRIPT),
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        with patch.object(sys, "path", sys.path.copy()):
            loader.exec_module(mod)
        return mod
    finally:
        if prior is None:
            os.environ.pop("_RAPTOR_TRUSTED", None)
        else:
            os.environ["_RAPTOR_TRUSTED"] = prior


def _build(script_mod: ModuleType, monkeypatch: pytest.MonkeyPatch,
           tmp_path: Path) -> Path:
    target = tmp_path / "src"
    target.mkdir()
    (target / "main.c").write_text(
        "int parse_input(char *p) { return p[0]; }\n",
        encoding="utf-8")
    out_dir = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["raptor-build-checklist", str(target), str(out_dir)])
    script_mod.main()
    return out_dir


def test_source_build_applies_diff_priority(
        script_mod: ModuleType, monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path, capsys) -> None:
    import packages.ghidra.diff_priority as dp

    seen: list[tuple[Path, Path]] = []

    def _fake_apply(target_path: Path, checklist_path: Path) -> int:
        seen.append((target_path, checklist_path))
        return 3

    monkeypatch.setattr(dp, "apply_diff_priority", _fake_apply)
    out_dir = _build(script_mod, monkeypatch, tmp_path)

    assert len(seen) == 1
    assert seen[0][1] == out_dir / "checklist.json"
    assert "Ghidra diff priority: 3 changed/added" in (
        capsys.readouterr().out)


def test_boost_failure_never_breaks_the_build(
        script_mod: ModuleType, monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path, capsys) -> None:
    import packages.ghidra.diff_priority as dp

    def _boom(target_path: Path, checklist_path: Path) -> int:
        raise RuntimeError("registry unreadable")

    monkeypatch.setattr(dp, "apply_diff_priority", _boom)
    out_dir = _build(script_mod, monkeypatch, tmp_path)

    captured = capsys.readouterr()
    assert (out_dir / "checklist.json").is_file()
    assert "Checklist:" in captured.out
    assert "ghidra diff priority skipped" in captured.err


def test_no_diff_is_silent(
        script_mod: ModuleType, monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path, capsys) -> None:
    import packages.ghidra.diff_priority as dp

    monkeypatch.setattr(dp, "apply_diff_priority", lambda *_a: 0)
    _build(script_mod, monkeypatch, tmp_path)
    assert "Ghidra diff priority" not in capsys.readouterr().out
