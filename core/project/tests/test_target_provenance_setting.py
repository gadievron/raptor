"""The ``target-provenance`` setting: import stamping and vocabulary.

``/project import`` restores an UNSIGNED archive. Every other
authority-bearing artifact in the zip is demoted or quarantined, but
the archive-supplied ``target`` string is persisted verbatim — and
once the project is activated, no-path commands resolve their default
target FROM it. Pinned here:

* the import pipeline stamps ``target-provenance=imported`` on the
  registered project;
* the archive itself can neither carry nor clear the stamp (settings
  are never restored from the zip);
* the setting's vocabulary is registry-validated; junk values are
  refused at write time and dropped at parse time (schema agrees).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.project.export import export_project, import_project
from core.project.project import (
    SETTINGS_REGISTRY,
    VALID_TARGET_PROVENANCE,
    Project,
    ProjectManager,
)
from core.project.schema import _validate_project


def _import_shared_project(tmp_path: Path, metadata_extra: dict | None = None,
                           ) -> Project:
    """Export a minimal project archive and import it, returning the
    registered project. ``metadata_extra`` merges into the archived
    project.json (the attacker-authored surface)."""
    src = tmp_path / "src" / "shared"
    run = src / "scan_20260101-000000"
    run.mkdir(parents=True)
    (run / "findings.json").write_text(json.dumps({"findings": []}))
    meta = {
        "name": "shared",
        # The finding's failure scenario: an archive-chosen sensitive
        # directory the operator never typed.
        "target": str(tmp_path / "credentials-repo"),
        "output_dir": str(src),
    }
    meta.update(metadata_extra or {})
    project_json = tmp_path / "shared.json"
    project_json.write_text(json.dumps(meta))
    zip_path = tmp_path / "shared.zip"
    export_project(src, zip_path, project_json_path=project_json)
    projects_dir = tmp_path / "projects"
    import_project(zip_path, projects_dir,
                   output_base=tmp_path / "imported_out")
    project = ProjectManager(projects_dir=projects_dir).load("shared")
    assert project is not None
    return project


def test_import_stamps_imported_provenance(tmp_path: Path) -> None:
    project = _import_shared_project(tmp_path)
    assert project.get_setting("target-provenance") == "imported"


def test_archive_cannot_pre_confirm_its_own_target(tmp_path: Path) -> None:
    """A zip claiming ``target-provenance=operator`` in its metadata
    must still come out stamped ``imported`` — settings are never
    restored from the archive, and the stamp is import-side-authored."""
    project = _import_shared_project(
        tmp_path, {"settings": {"target-provenance": "operator"}})
    assert project.get_setting("target-provenance") == "imported"


def test_registry_lists_the_key() -> None:
    assert "target-provenance" in SETTINGS_REGISTRY


def test_vocabulary_round_trips_and_junk_is_refused(tmp_path: Path) -> None:
    mgr = ProjectManager(projects_dir=tmp_path / "projects")
    target = tmp_path / "code"
    target.mkdir()
    (target / "a.c").write_text("int main(void){}\n")
    mgr.create("p", str(target), output_dir=str(tmp_path / "out"))
    for value in VALID_TARGET_PROVENANCE:
        mgr.update_setting("p", "target-provenance", value)
        assert mgr.load("p").get_setting("target-provenance") == value
    proj = mgr.load("p")
    with pytest.raises(ValueError, match="target-provenance"):
        proj.set_setting("target-provenance", "archive-chosen")
    assert proj.unset_setting("target-provenance")
    assert proj.get_setting("target-provenance") is None
    assert not proj.unset_setting("target-provenance")


def test_settings_view_includes_the_key(tmp_path: Path) -> None:
    proj = Project(name="p", target="/t", output_dir="/o")
    assert "target-provenance" in proj.settings_view()
    proj.set_setting("target-provenance", "imported")
    assert proj.settings_view()["target-provenance"] == "imported"


def test_parse_drops_out_of_vocabulary_values() -> None:
    proj = Project.from_dict({
        "name": "p", "target": "/t", "output_dir": "/o",
        "settings": {"target-provenance": "zip-chosen"},
    })
    assert "target-provenance" not in proj.settings
    proj = Project.from_dict({
        "name": "p", "target": "/t", "output_dir": "/o",
        "settings": {"target-provenance": "imported"},
    })
    assert proj.settings["target-provenance"] == "imported"


def test_schema_accepts_valid_and_rejects_invalid() -> None:
    base = {"version": 4, "name": "p", "target": "/t", "output_dir": "/o"}
    for value in VALID_TARGET_PROVENANCE:
        ok, errs = _validate_project(
            {**base, "settings": {"target-provenance": value}})
        assert ok, errs
    ok, errs = _validate_project(
        {**base, "settings": {"target-provenance": "zip-chosen"}})
    assert not ok
    assert any("target-provenance" in e for e in errs)
