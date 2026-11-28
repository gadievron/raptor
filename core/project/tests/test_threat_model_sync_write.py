"""The ``threat-model sync`` markdown write lands in the project
output tree, which less-trusted code can also write. Like the save
lane (and the O_NOFOLLOW-gated read lane), the sync write must
REPLACE — never follow — a planted symlink at the destination."""

import stat
from types import SimpleNamespace

from core.json import save_json
from core.project.cli import _handle_threat_model
from core.project.project import ProjectManager
from core.threat_model import (
    blank_for_project,
    project_threat_model_paths,
    save_model,
)


def _project_with_model(tmp_path):
    proj_dir = tmp_path / "projects"
    proj_dir.mkdir()
    mgr = ProjectManager(projects_dir=proj_dir)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    project = mgr.create(
        name="sync-write",
        target=str(tmp_path / "target"),
        output_dir=str(out_dir),
    )
    save_json(proj_dir / "sync-write.json", project.to_dict())
    json_path, md_path = project_threat_model_paths(project)
    save_model(blank_for_project(project), json_path, md_path)
    return mgr, md_path


def _sync_args():
    return SimpleNamespace(
        action="sync",
        name="sync-write",
        field=None,
        value=None,
        from_context_map=None,
        context_map=None,
        json_out=False,
    )


def test_sync_replaces_planted_symlink_never_follows(tmp_path, capsys):
    mgr, md_path = _project_with_model(tmp_path)
    victim = tmp_path / "victim.rc"
    victim.write_text("precious\n", encoding="utf-8")
    md_path.unlink()
    md_path.symlink_to(victim)

    _handle_threat_model(mgr, _sync_args())
    capsys.readouterr()

    assert victim.read_text(encoding="utf-8") == "precious\n"
    assert not md_path.is_symlink()
    assert stat.S_ISREG(md_path.lstat().st_mode)
    assert "# Threat Model" in md_path.read_text(encoding="utf-8")


def test_sync_rewrites_stale_markdown(tmp_path, capsys):
    mgr, md_path = _project_with_model(tmp_path)
    md_path.write_text("stale", encoding="utf-8")

    _handle_threat_model(mgr, _sync_args())
    capsys.readouterr()

    assert md_path.read_text(encoding="utf-8") != "stale"
