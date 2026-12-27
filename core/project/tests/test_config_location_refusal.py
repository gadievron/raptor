"""Project folders may not be registered at, moved onto or moved into the config."""

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from core.project import export as archives
from core.project import project as model
from core.project.relocate import move_directory

_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".config").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("RAPTOR_CONFIG", raising=False)
    monkeypatch.setenv("RAPTOR_REGISTRY_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(model, "DEFAULT_OUTPUT_BASE", home / "raptor/out/projects")
    return home


def _with_run(home, run="raptor"):
    manager = model.ProjectManager()
    output = home / "raptor/out/projects/demo"
    manager.create("demo", str(home), output_dir=str(output))
    (output / run).mkdir()
    (output / run / "models.json").write_text("{}")
    return manager, output / run


# (folder given to the command, relative to home; "." is home itself)
_REFUSED = [".", "..", ".config", ".config/raptor", ".config/raptor/runs"]
_ALLOWED = ["raptor/out/moved", "archive", ".config/other"]


@pytest.mark.parametrize(("name", "folder"), [
    ("raptor", ".config"), (".config", "."),
    ("run", ".config/raptor"), ("run", ".config/raptor/runs")])
def test_run_is_not_moved_to_the_config_location(home, name, folder):
    """Refused by what arrives: the config's folder, one above it or inside it."""
    manager, run = _with_run(home, run=name)
    with pytest.raises(ValueError, match="models config"):
        manager.remove_run("demo", name, to_path=str(home / folder))
    assert (run / "models.json").is_file()
    assert not (home / ".config/raptor").exists()


@pytest.mark.parametrize("folder", [".", ".config"])
def test_ordinary_run_may_be_moved_beside_the_config(home, folder):
    manager, run = _with_run(home, run="scan-1")
    manager.remove_run("demo", "scan-1", to_path=str(home / folder))
    assert (home / folder / "scan-1/models.json").is_file() and not run.exists()
    assert not (home / ".config/raptor").exists()


def test_run_name_completing_the_config_path_is_refused(home, monkeypatch):
    """The folder itself is fine; the run's name would make it the config's."""
    (home / "work").mkdir()
    manager, run = _with_run(home, run="models.json")
    monkeypatch.setenv("RAPTOR_CONFIG", str(home / "work/sub/models.json"))
    with pytest.raises(ValueError, match="models config"):
        manager.remove_run("demo", "models.json", to_path=str(home / "work/sub"))
    assert run.is_dir()
    with pytest.raises(ValueError, match="models config"):
        move_directory(run, home / "work/sub")


@pytest.mark.parametrize(("run", "folder"), [(".config", "."), ("raptor", ".config")])
def test_default_location_is_refused_while_another_config_is_in_use(
        home, monkeypatch, tmp_path, run, folder):
    (home / ".config").rmdir()
    manager, source = _with_run(home, run=run)
    monkeypatch.setenv("RAPTOR_CONFIG", str(tmp_path / "elsewhere/models.json"))
    with pytest.raises(ValueError, match="models config"):
        manager.remove_run("demo", run, to_path=str(home / folder))
    assert source.is_dir() and not (home / ".config").exists()


@pytest.mark.parametrize("folder", _ALLOWED)
@pytest.mark.parametrize("config", [None, "models.json"])
def test_other_folders_below_home_still_work(home, monkeypatch, folder, config):
    if config:
        monkeypatch.setenv("RAPTOR_CONFIG", str(home / config))
    manager, run = _with_run(home, run="scan-1")
    manager.remove_run("demo", "scan-1", to_path=str(home / folder))
    assert (home / folder / "scan-1").is_dir() and not run.exists()
    manager.create("second", str(home), output_dir=str(home / folder / "project"))


@pytest.mark.parametrize("folder", _REFUSED)
def test_project_is_not_registered_at_the_config_location(home, folder):
    manager = model.ProjectManager()
    with pytest.raises(ValueError, match="models config"):
        manager.create("demo", str(home), output_dir=str(home / folder))
    assert manager.load("demo") is None
    assert not (home / ".config/raptor").exists()


def test_run_is_not_added_to_a_project_registered_there_before(home):
    manager, run = _with_run(home)
    project = manager.load("demo")
    project.output_dir = str(home / ".config")
    manager._save(project)
    outside = home / "raptor/raptor"
    run.rename(outside)
    (outside / "findings.json").write_text("[]")
    (outside / ".raptor-run.json").write_text(json.dumps(
        {"command": "scan", "status": "completed", "timestamp": "2026-01-01T00:00:00+00:00"}))
    with pytest.raises(ValueError, match="models config"):
        manager.add_directory("demo", str(outside))
    assert outside.is_dir()


def test_config_folder_is_not_moved_away(home):
    folder = home / ".config/raptor"
    folder.mkdir()
    with pytest.raises(ValueError, match="models config"):
        move_directory(folder, home / "raptor/run")
    assert folder.is_dir()


def test_rename_and_import_do_not_reach_the_config(home, monkeypatch, tmp_path):
    """The default output folder may have been pointed at ``~/.config``."""
    manager, _run = _with_run(home)
    monkeypatch.setattr(model, "DEFAULT_OUTPUT_BASE", home / ".config")
    manager.create("other", str(home))
    with pytest.raises(ValueError, match="models config"):
        manager.rename("other", "raptor")
    assert manager.load("raptor") is None and (home / ".config/other").is_dir()
    archive = tmp_path / "in.zip"
    with zipfile.ZipFile(archive, "w") as target:
        target.writestr("raptor/.project.json", json.dumps({"name": "raptor", "target": "/x"}))
        target.writestr("raptor/models.json", "{}")
    with pytest.raises(ValueError, match="models config"):
        archives.import_project(archive, manager.projects_dir, output_base=home / ".config")
    assert not (home / ".config/raptor").exists()


def test_rename_does_not_carry_the_config_away(home, monkeypatch):
    manager, _run = _with_run(home)
    config = home / "raptor/out/projects/demo/models.json"
    config.write_text("{}")
    monkeypatch.setenv("RAPTOR_CONFIG", str(config))
    with pytest.raises(ValueError, match="models config"):
        manager.rename("demo", "renamed")
    assert config.is_file() and manager.load("renamed") is None


def test_create_command_refuses_before_it_makes_anything(home, tmp_path):
    environment = {**os.environ, "_RAPTOR_TRUSTED": "1", "PYTHONPATH": str(_ROOT)}
    done = subprocess.run(
        [sys.executable, "-c", "import sys; from core.project.cli import main; main()",
         "create", "demo", "--target", str(home),
         "--output-dir", str(home / ".config/raptor")],
        cwd=_ROOT, env=environment, stdin=subprocess.DEVNULL, capture_output=True,
        text=True, timeout=100, check=False)
    assert done.returncode == 1, done.stderr
    assert "Refusing project output directory" in done.stderr
    assert not (home / ".config/raptor").exists()
