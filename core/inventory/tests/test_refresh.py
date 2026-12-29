"""One function refreshes the function list of a run, also through a project's link."""
import os
import subprocess
from types import SimpleNamespace

import pytest

from core.inventory import read_checklist, refresh, save_checklist
from core.inventory.builder import build_inventory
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


def test_what_other_commands_added_stays(tmp_path):
    target, run = tmp_path / "target", tmp_path / "run"
    target.mkdir()
    (target / "a.py").write_text("def a():\n    return 1\n")
    listed = build_inventory(str(target), str(run))
    added = {"priority_targets": [{"entry": "a"}], "binary_oracle": {"binaries": []}, "added_later": 1}
    save_checklist(run, {**listed, **added, "limitations": ["of the old list"], "scope": ["old"]})
    (target / "a.py").write_text("def a():\n    return 2\n")
    refresh_checklist(target, run, timeout_s=120)
    after = read_checklist(run)
    assert {key: after.get(key) for key in added} == added
    assert "of the old list" not in after.get("limitations", ()) and "scope" not in after
    # A list of another target gives nothing.
    other = tmp_path / "other"
    other.mkdir()
    (other / "b.py").write_text("def b():\n    return 1\n")
    refresh_checklist(other, run, timeout_s=120)
    assert not set(added) & set(read_checklist(run))


@pytest.mark.parametrize("edited", [False, True])
@pytest.mark.parametrize("blocked", ["sub/a.py", "sub"])
def test_marks_wait_for_a_file_that_cannot_be_read_for_a_while(tmp_path, blocked, edited):
    if os.geteuid() == 0:
        pytest.skip("root can read every file")
    target, run = tmp_path / "target", tmp_path / "run"
    (target / "sub").mkdir(parents=True)
    unit = target / "sub" / "a.py"
    unit.write_text("def one():\n    return 1\n\n\ndef two():\n    return 2\n")
    (target / "b.py").write_text("def b():\n    return 1\n")
    listed = build_inventory(str(target), str(run))
    for row in listed["files"]:
        row["items"][-1]["checked_by"] = ["audit:test"]
    save_checklist(run, listed)

    def marks():
        return {(row["path"], item["name"]) for row in read_checklist(run)["files"]
                for item in row["items"] if item.get("checked_by")}

    mode = (target / blocked).stat().st_mode
    (target / blocked).chmod(0)
    try:
        for _ in range(2):
            refresh_checklist(target, run, timeout_s=120)
            assert marks() == {("b.py", "b")}
    finally:
        (target / blocked).chmod(mode)
    if edited:
        unit.write_text(unit.read_text().replace("2", "3"))
    refresh_checklist(target, run, timeout_s=120)
    assert marks() == {("b.py", "b")} | (set() if edited else {("sub/a.py", "two")})
    assert "unread_files" not in read_checklist(run)


def test_marks_of_a_deleted_file_do_not_wait(tmp_path):
    target, run = tmp_path / "target", tmp_path / "run"
    target.mkdir()
    for name in "ab":
        (target / f"{name}.py").write_text(f"def {name}():\n    return 1\n")
    listed = build_inventory(str(target), str(run))
    for row in listed["files"]:
        row["items"][0]["checked_by"] = ["audit:test"]
    save_checklist(run, listed)
    (target / "a.py").unlink()
    refresh_checklist(target, run, timeout_s=120)
    assert "unread_files" not in read_checklist(run)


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
