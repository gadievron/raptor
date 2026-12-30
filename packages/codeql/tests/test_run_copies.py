"""The copy of a saved database that belongs to one command."""

import errno
import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from core.json import load_json, save_json
from packages.codeql import run_copies
from packages.codeql.database_manager import DatabaseManager, database_content_digest

DAY = 24 * 3600


@pytest.fixture
def cache(tmp_path):
    saved = tmp_path / "cache" / "abc" / "cpp-db"
    data = saved / "db-cpp" / "default"
    data.mkdir(parents=True)
    (saved / "codeql-database.yml").write_text("primaryLanguage: cpp\n")
    (data / "data.rel").write_bytes(b"\1" * 4096)
    for folder in ("results", "log", "diagnostic", "raptor-compile-cache", "db-cpp/default/cache"):
        (saved / folder).mkdir()
        (saved / folder / "file").write_text("from an analysis")
    return saved


@pytest.fixture
def take(cache):
    with patch.object(DatabaseManager, "__init__", lambda self: None):
        manager = DatabaseManager()
    manager.db_root = cache.parent.parent
    digest = database_content_digest(cache)

    def take():
        with patch.object(manager, "load_metadata") as metadata:
            metadata.return_value.content_digest = digest
            return manager.copy_for_run(cache, "cpp")
    return take


def _folders(cache):
    return list((cache.parent.parent / run_copies.RUNS).iterdir())


def _make_old(folder, seconds):
    os.utime(folder, (time.time() - seconds,) * 2)


def test_the_copy_is_private_and_without_the_output_of_analyses(cache, take):
    copy = take()
    assert copy != cache and copy.is_dir() and cache.is_dir()
    assert stat.S_IMODE(copy.parent.stat().st_mode) == 0o700
    assert not [path for path in copy.rglob("*") if path.name == "file"]
    assert run_copies.belongs_to_this_run(run_copies.record_of(copy))
    assert run_copies.record_of(copy)["saved"] == str(cache)


def test_a_linked_folder_for_copies_is_refused(cache, take, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (cache.parent.parent / run_copies.RUNS).symlink_to(elsewhere)
    assert take() is None
    assert not list(elsewhere.iterdir())


@pytest.mark.parametrize("record_first, clock, stays", [
    (True, 1, True),        # put in place just now, its record may follow
    (True, 3600, False),
    (True, -3600, False),   # the clock was set back
    (False, 1, False),      # the record is the one of this database
])
def test_a_damaged_saved_database_makes_room(cache, take, monkeypatch, record_first, clock, stays):
    record = cache.parent / "cpp-metadata.json"

    def place():
        cache.rename(cache.with_name("elsewhere"))
        cache.with_name("elsewhere").rename(cache)
    (cache / "db-cpp" / "default" / "data.rel").write_bytes(b"\3" * 4096)
    for step in (record.touch, place) if record_first else (place, record.touch):
        step()
        time.sleep(0.05)
    now = time.time() + clock
    monkeypatch.setattr("packages.codeql.database_manager.time", SimpleNamespace(
        time=lambda: now, time_ns=time.time_ns))
    assert take() is None
    assert not _folders(cache)
    # Renamed, not deleted: another scan may still read it.
    aside = list(cache.parent.glob("cpp-db.stale.*"))
    assert cache.exists() is stays and len(aside) == (not stays)
    assert all((path / "db-cpp").is_dir() for path in aside)


def test_a_full_disk_message_names_the_space_of_other_copies(cache, take, caplog):
    other = take().parent
    (other / "cpp-db" / "db-cpp" / "big").write_bytes(b"\0" * 3 * 1024 * 1024)
    save_json(other / "owner.json", {**load_json(other / "owner.json"), "pid_namespace": "another"})
    with patch.object(run_copies.shutil, "disk_usage", return_value=SimpleNamespace(free=0)):
        assert take().is_dir()
    assert other.is_dir()
    assert f"Copies of other runs hold 3 MB in {other.parent}" in caplog.text


def test_without_space_only_one_scan_gets_the_saved_database(cache, take):
    with patch.object(run_copies.shutil, "disk_usage", return_value=SimpleNamespace(free=0)):
        own = take()
        assert own.is_dir() and not cache.exists()
        assert not (own / "results").exists() and not (own / "raptor-compile-cache").exists()
        assert take() is None
    assert _folders(cache) == [own.parent]


@pytest.mark.parametrize("problem", [errno.ENOSPC, errno.EACCES])
def test_a_copy_that_fails_half_way_leaves_nothing(cache, take, problem):
    def fail(source, target, **_options):
        Path(target).mkdir()
        (Path(target) / "half").write_text("half")
        raise shutil.Error([(source, target, str(OSError(problem, os.strerror(problem))))])
    with patch.object(run_copies.shutil, "copytree", side_effect=fail):
        own = take()
    if problem == errno.ENOSPC:
        assert own.is_dir() and not (own / "half").exists() and not cache.exists()
        assert _folders(cache) == [own.parent]
    else:
        assert own is None and cache.is_dir() and not _folders(cache)


def test_the_copy_of_a_living_command_stays_however_old_it_is(cache, take):
    folder = take().parent
    _make_old(folder, 30 * DAY)
    assert run_copies.remove_leftovers(cache.parent.parent) == []
    assert folder.is_dir()


def test_the_copy_of_a_killed_command_is_removed_by_the_next_scan(cache, take):
    folder = take().parent
    ended = subprocess.Popen([sys.executable, "-c", ""])
    ended.wait()
    save_json(folder / "owner.json", {
        **load_json(folder / "owner.json"), "pid": ended.pid, "start": "1"})
    assert run_copies.remove_leftovers(cache.parent.parent, dry_run=True) == [str(folder)]
    own = take().parent
    assert _folders(cache) == [own] and cache.is_dir()


@pytest.mark.parametrize("record", [None, "[]", "{", "{}"])
def test_a_folder_without_a_record_may_belong_to_a_scan_that_starts_now(cache, take, record):
    folder = take().parent
    (folder / "owner.json").unlink()
    if record is not None:
        (folder / "owner.json").write_text(record)
    assert run_copies.remove_leftovers(cache.parent.parent) == []
    _make_old(folder, DAY + 60)
    assert run_copies.remove_leftovers(cache.parent.parent) == [str(folder)]


@pytest.mark.skipif(sys.platform != "linux", reason="start times are read on Linux only")
def test_another_process_with_the_same_number_does_not_keep_a_copy(cache, take):
    folder = take().parent
    save_json(folder / "owner.json", {**load_json(folder / "owner.json"), "start": "1"})
    assert run_copies.remove_leftovers(cache.parent.parent) == [str(folder)]


@pytest.mark.parametrize("fact", ["machine", "pid_namespace"])
def test_a_copy_of_an_owner_that_cannot_be_checked_stays_for_a_week(cache, take, fact):
    folder = take().parent
    save_json(folder / "owner.json", {**load_json(folder / "owner.json"), fact: "another"})
    _make_old(folder, 6 * DAY)
    assert run_copies.remove_leftovers(cache.parent.parent) == []
    _make_old(folder, 8 * DAY)
    assert run_copies.remove_leftovers(cache.parent.parent) == [str(folder)]


def test_without_a_machine_id_another_boot_may_be_another_computer(cache, take):
    with patch("core.project.sessions.machine_id", return_value=None):
        folder = take().parent
        save_json(folder / "owner.json", {**load_json(folder / "owner.json"), "boot": "another"})
        _make_old(folder, 6 * DAY)
        assert run_copies.remove_leftovers(cache.parent.parent) == []
        _make_old(folder, 8 * DAY)
        assert run_copies.remove_leftovers(cache.parent.parent) == [str(folder)]


def test_a_command_removes_only_its_own_copies(cache, take):
    own, other = take().parent, take().parent
    save_json(other / "owner.json", {**load_json(other / "owner.json"), "pid": os.getppid()})
    run_copies.remove_own(cache.parent.parent)
    assert not own.exists() and other.is_dir() and cache.is_dir()


@pytest.mark.parametrize("ending", ["", "raise SystemExit(3)", "raise RuntimeError"])
def test_the_copies_go_when_the_command_ends(tmp_path, ending):
    root = tmp_path / "cache"
    subprocess.run([sys.executable, "-c", (
        "import sys; from pathlib import Path; from packages.codeql import run_copies\n"
        "folder = run_copies.new_folder(Path(sys.argv[1]), Path('saved'))\n"
        f"assert folder.is_dir()\n{ending}\n"), str(root)],
        cwd=Path(__file__).resolve().parents[3], stderr=subprocess.DEVNULL, timeout=60)
    assert list((root / run_copies.RUNS).iterdir()) == []


def test_the_copy_of_a_step_belongs_to_the_command_that_started_it(monkeypatch):
    monkeypatch.setenv(run_copies.WATCHDOG_ENV, str(os.getppid()))
    assert run_copies.owner_record()["pid"] == os.getppid()
    # Passed on by a process that is not the parent.
    monkeypatch.setenv(run_copies.WATCHDOG_ENV, "1" if os.getppid() != 1 else "2")
    assert run_copies.owner_record()["pid"] == os.getpid()


def test_a_report_of_an_earlier_command_leads_to_a_new_copy(cache, take, tmp_path, monkeypatch, caplog):
    from packages.codeql import database_manager
    removed = cache.parent.parent / run_copies.RUNS / ("0" * 32) / "cpp-db"
    entry = {"database_path": str(removed), "saved_database_path": str(cache)}
    monkeypatch.setattr(database_manager, "_COPIES_OF_REPORTS", {})
    digest = database_content_digest(cache)

    class Manager(DatabaseManager):
        def __init__(self):
            self.db_root = cache.parent.parent

        def load_metadata(self, _slot, _language):
            return SimpleNamespace(content_digest=digest)
    monkeypatch.setattr(database_manager, "DatabaseManager", Manager)
    copy = database_manager.database_of_report(entry, "cpp")
    assert copy.is_dir() and copy not in (removed, cache)
    assert database_manager.database_of_report(entry, "cpp") == copy
    # A path outside the cache is not taken from a report.
    monkeypatch.setattr(database_manager, "_COPIES_OF_REPORTS", {})
    elsewhere = tmp_path / "elsewhere" / "abc" / "cpp-db"
    shutil.copytree(cache, elsewhere)
    assert database_manager.database_of_report(
        {**entry, "saved_database_path": str(elsewhere)}, "cpp") is None
    shutil.rmtree(cache)
    assert database_manager.database_of_report(entry, "cpp") is None
    assert "is no longer there" in caplog.text
