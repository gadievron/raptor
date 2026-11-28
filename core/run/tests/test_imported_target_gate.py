"""Imported-target provenance gate on default-target resolution.

Failure scenario pinned here: a shared project zip carries
``"target": "<sensitive dir>"``; after ``/project use``, a bare
no-path command would resolve its default target FROM the
archive-chosen string and ship that directory into scanners and LLM
prompts without any path ever being typed. ``resolve_default_target``
now refuses an active project whose ``target-provenance`` setting is
``imported`` until the operator confirms it; explicit target paths
always bypass (same contract as the volatile gate).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from core.project.project import ProjectManager
from core.run.output import (
    _imported_target_unconfirmed,
    resolve_default_target,
)


@pytest.fixture()
def victim_dir(tmp_path: Path) -> Path:
    victim = tmp_path / "credentials-repo"
    victim.mkdir()
    (victim / "id_rsa").write_text("not-really-a-key\n")
    return victim


def test_unconfirmed_imported_target_refused_with_banner(
    victim_dir: Path, capsys: pytest.CaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Refusal must be total — no silent fallback to the caller dir.
    monkeypatch.setenv("RAPTOR_CALLER_DIR", "/some/real/dir")
    monkeypatch.setattr(
        "core.run.output._resolve_active_project",
        lambda: ("out", "shared", str(victim_dir)))
    monkeypatch.setattr(
        "core.run.output._imported_target_unconfirmed",
        lambda name: True)
    assert resolve_default_target() is None
    err = capsys.readouterr().err
    assert "REFUSING default target" in err
    assert "imported project archive" in err
    assert "shared" in err
    assert "credentials-repo" in err
    assert "target-provenance operator" in err
    assert "explicitly" in err


def test_confirmed_target_resolves(
    victim_dir: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "core.run.output._resolve_active_project",
        lambda: ("out", "shared", str(victim_dir)))
    monkeypatch.setattr(
        "core.run.output._imported_target_unconfirmed",
        lambda name: False)
    assert resolve_default_target() == str(victim_dir)


def _registry_with_stamped_project(
    tmp_path: Path, victim_dir: Path, monkeypatch: pytest.MonkeyPatch,
) -> ProjectManager:
    projects_dir = tmp_path / "projects"
    mgr = ProjectManager(projects_dir=projects_dir)
    mgr.create("shared", str(victim_dir), output_dir=str(tmp_path / "out"))
    proj = mgr.load("shared")
    # Stamp directly, as the import pipeline does.
    proj.settings["target-provenance"] = "imported"
    mgr._save(proj)
    monkeypatch.setattr(
        "core.project.project._projects_dir", lambda: projects_dir)
    return mgr


def test_helper_reads_the_registry(
    tmp_path: Path, victim_dir: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr = _registry_with_stamped_project(tmp_path, victim_dir, monkeypatch)
    assert _imported_target_unconfirmed("shared") is True
    mgr.update_setting("shared", "target-provenance", "operator")
    assert _imported_target_unconfirmed("shared") is False
    # Unknown / unregistered names never gate (and never raise).
    assert _imported_target_unconfirmed("no-such-project") is False


def test_gate_end_to_end_against_registry(
    tmp_path: Path, victim_dir: Path, capsys: pytest.CaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Wiring test with a real registry: stamped refuses, operator
    confirmation unlocks."""
    mgr = _registry_with_stamped_project(tmp_path, victim_dir, monkeypatch)
    monkeypatch.setattr(
        "core.run.output._resolve_active_project",
        lambda: ("out", "shared", str(victim_dir)))
    assert resolve_default_target() is None
    assert "imported project archive" in capsys.readouterr().err
    mgr.update_setting("shared", "target-provenance", "operator")
    assert resolve_default_target() == str(victim_dir)
