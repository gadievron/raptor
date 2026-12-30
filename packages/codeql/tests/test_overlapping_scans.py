"""Two scans of one project at the same time, with a stand-in for CodeQL."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

import pytest

from core.config import RaptorConfig
from packages.codeql import run_copies
from packages.codeql.database_manager import DatabaseManager

pytestmark = pytest.mark.usefixtures("_owned_codeql_writer_metadata")


def _codeql(cmd, **_kwargs):
    if "database" in cmd and "create" in cmd:
        database = Path(cmd[3])
        (database / "db-python" / "default").mkdir(parents=True)
        (database / "codeql-database.yml").write_text("primaryLanguage: python\n")
        (database / "db-python" / "default" / "data.rel").write_bytes(b"\1" * 20480)
    return MagicMock(returncode=0, stdout="", stderr="Finalizing database.\n")


def _analyse(database: Path) -> Path:
    """Write what an analysis writes: results, and a changed file of the data."""
    result = database / "results" / "query.bqrs"
    result.parent.mkdir()
    result.write_text("result")
    (database / "db-python" / "default" / "data.rel").write_bytes(b"\2" * 20480)
    return result


@pytest.fixture
def scan(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("print(1)\n")
    with TemporaryDirectory(prefix="codeql-test-cache-", dir=tmp_path.parent) as cache:
        with patch.object(DatabaseManager, "__init__", lambda self: None):
            manager = DatabaseManager()
        manager.codeql_cli = "/usr/bin/codeql"
        manager.db_root = Path(cache)
        manager.get_codeql_version = lambda: "2.26.3"

        def start():
            with patch("core.sandbox.run", side_effect=_codeql), \
                    patch.object(manager, "_count_database_files", return_value=1):
                result = manager.create_database(project, "python")
            assert result.success, result.errors
            return result
        yield start


def test_a_second_scan_leaves_the_results_of_the_first_one(scan):
    scan()
    first = scan()
    result = _analyse(first.database_path)
    scan()
    assert result.read_text() == "result"


def test_an_analysis_does_not_cost_the_next_scan_a_build(scan):
    _analyse(scan().database_path)
    second = scan()
    assert second.cached
    assert not (second.database_path / "results").exists()


def test_a_scan_keeps_its_new_database_if_another_one_takes_the_saved_one(scan, monkeypatch):
    save = DatabaseManager.save_metadata

    def save_then_lose(self, metadata):
        save(self, metadata)
        self.get_database_dir(metadata.repo_hash, metadata.language).rename(self.db_root / "taken")
    monkeypatch.setattr(DatabaseManager, "save_metadata", save_then_lose)
    assert (scan().database_path / "db-python" / "default" / "data.rel").is_file()


def test_without_space_a_new_database_is_used_once_and_goes_with_the_run(scan, monkeypatch, caplog):
    with monkeypatch.context() as full:
        full.setattr(run_copies, "copy", lambda _saved, _target: False)
        first = scan()
    assert run_copies.is_run_copy(first.database_path) and first.saved_path is None
    assert "Not enough disk space for a copy" in caplog.text
    slots = [path for path in first.database_path.parents[2].iterdir() if path.name != "runs"]
    assert not [entry for slot in slots for entry in slot.iterdir()]
    second = scan()
    assert not second.cached and second.saved_path.is_dir()


def test_a_damaged_saved_database_is_replaced_once(scan, monkeypatch, caplog):
    monkeypatch.setattr(RaptorConfig, "CODEQL_DB_MISSING_METADATA_GRACE", 0)
    _analyse(scan().saved_path)  # as older versions did
    second, third = scan(), scan()
    assert not second.cached and third.cached
    assert second.saved_path == third.saved_path
    lines = [record for record in caplog.records if "is incomplete or was changed" in record.message]
    assert [record.levelname for record in lines] == ["INFO"]
