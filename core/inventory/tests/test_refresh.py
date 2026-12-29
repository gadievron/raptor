"""One function refreshes the function list of a run, also through a project's link."""
import subprocess
from types import SimpleNamespace

import pytest

from core.inventory import read_checklist, refresh
from core.inventory.refresh import ChecklistRefreshFailed, refresh_checklist


@pytest.fixture(autouse=True)
def _trusted(monkeypatch):
    monkeypatch.setenv("_RAPTOR_TRUSTED", "1")


def test_changed_new_and_deleted_files_reach_the_list_of_the_project(tmp_path):
    target, run = tmp_path / "target", tmp_path / "project" / "run"
    target.mkdir()
    run.mkdir(parents=True)
    (run / "checklist.json").symlink_to("../checklist.json")
    for name in ("kept", "edited", "gone"):
        (target / f"{name}.py").write_text(f"def {name}():\n    return 1\n")
    refresh_checklist(target, run, timeout_s=120)
    before = {row["path"]: row for row in read_checklist(run.parent)["files"]}
    (target / "edited.py").write_text("\n\ndef edited():\n    return 1\n")
    (target / "gone.py").unlink()
    (target / "new.py").write_text("def new():\n    return 1\n")
    refresh_checklist(target, run, timeout_s=120)
    after = {row["path"]: row for row in read_checklist(run.parent)["files"]}
    assert (run / "checklist.json").is_symlink()
    assert set(after) == {"kept.py", "edited.py", "new.py"}
    assert after["kept.py"] == before["kept.py"]
    assert [item["line_start"] for item in after["edited.py"]["items"] if item["name"] == "edited"] == [3]


def test_a_failure_says_what_happened(tmp_path, monkeypatch):
    with pytest.raises(ChecklistRefreshFailed) as failed:
        refresh_checklist(tmp_path / "missing", tmp_path, timeout_s=120)
    assert failed.value.reason == "checklist build failed" and "not found" in failed.value.detail

    def slow(command, **options):
        raise subprocess.TimeoutExpired(command, options["timeout"])

    monkeypatch.setattr(refresh, "subprocess", SimpleNamespace(run=slow, TimeoutExpired=subprocess.TimeoutExpired))
    with pytest.raises(ChecklistRefreshFailed) as failed:
        refresh_checklist(tmp_path, tmp_path, timeout_s=1)
    assert failed.value.timed_out
