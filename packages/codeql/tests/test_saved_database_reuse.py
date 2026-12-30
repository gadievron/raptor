"""Two scans of one project: when the database of the first one is used again."""

from concurrent.futures import Executor, Future
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

import pytest

from packages.codeql import database_manager
from packages.codeql.database_manager import DatabaseManager

pytestmark = pytest.mark.usefixtures("_owned_codeql_writer_metadata")


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "main.c").write_text("int main(void) { return 0; }\n")
    (root / "Main.java").write_text("class Main {}\n")
    return root


class _OneAfterTheOther(Executor):
    """Runs each task in the thread of the test, which owns the signing key."""

    def __init__(self, max_workers=None):
        pass

    def submit(self, fn, /, *args, **kwargs):
        future = Future()
        future.set_result(fn(*args, **kwargs))
        return future


class _Scans:
    """Creates databases with a stand-in for CodeQL that runs *build*."""

    def __init__(self, manager, project):
        self.manager, self.project = manager, project
        self.started = []
        self.build = lambda language: None

    def _run(self, cmd, **_kwargs):
        if "database" in cmd and "create" in cmd:
            language = next(a for a in cmd if a.startswith("--language=")).partition("=")[2]
            self.started.append(language)
            database = Path(cmd[3])
            (database / f"db-{language}").mkdir(parents=True)
            (database / "codeql-database.yml").write_text(f"primaryLanguage: {language}\n")
            (database / f"db-{language}" / "data.rel").write_bytes(b"\1" * 20480)
            self.build(language)
        return MagicMock(returncode=0, stdout="", stderr="Finalizing database.\n")

    def __call__(self, *languages, traced=True):
        self.started.clear()
        with patch("core.sandbox.run", side_effect=self._run), \
                patch.object(database_manager, "ThreadPoolExecutor", _OneAfterTheOther), \
                patch.object(self.manager, "_count_database_files", return_value=1):
            results = self.manager.create_databases_parallel(
                self.project, dict.fromkeys(languages), max_workers=1,
                traced_languages=set(languages) if traced else None)
        assert all(result.success for result in results.values())
        return results


@pytest.fixture
def scan(tmp_path, project):
    with TemporaryDirectory(prefix="codeql-test-cache-", dir=tmp_path.parent) as cache:
        with patch.object(DatabaseManager, "__init__", lambda self: None):
            manager = DatabaseManager()
        manager.codeql_cli = "/usr/bin/codeql"
        manager.db_root = Path(cache)
        manager.get_codeql_version = lambda: "2.26.3"
        yield _Scans(manager, project)


def _object_files(project):
    return lambda language: (project / f"{language}.o").write_text("object")


def test_a_traced_build_is_not_repeated_over_its_own_output(scan, project):
    scan.build = _object_files(project)
    first = scan("cpp")["cpp"]
    second = scan("cpp")["cpp"]
    assert not scan.started
    assert second.cached and second.database_path == first.database_path
    assert second.metadata.content_digest == first.metadata.content_digest
    # The state before the build fits too.
    (project / "cpp.o").unlink()
    assert scan("cpp")["cpp"].cached
    (project / "main.c").write_text("int main(void) { return 1; }\n")
    assert not scan("cpp")["cpp"].cached


def test_an_edit_after_the_build_is_seen(scan, project):
    scan.build = _object_files(project)
    scan("cpp")
    (project / "main.c").write_text("int main(void) { return 1; }\n")
    assert not scan("cpp")["cpp"].cached


def test_builds_of_two_languages_do_not_hide_each_other(scan, project):
    scan.build = _object_files(project)
    scan("cpp", "java")
    assert sorted(scan.started) == ["cpp", "java"]
    assert all(result.cached for result in scan("cpp", "java").values())
    assert not scan.started


def test_a_build_of_another_language_later_keeps_the_first_one(scan, project):
    scan.build = _object_files(project)
    scan("cpp")
    scan("cpp", "java")
    assert scan.started == ["java"]
    scan("cpp", "java")
    assert not scan.started


def test_a_build_that_edits_the_source_is_used_once(scan, project, monkeypatch):
    lines = []
    monkeypatch.setattr(database_manager.logger, "warning",
                        lambda text, *args, **_kwargs: lines.append(text % args if args else text))
    scan.build = lambda language: (project / "main.c").write_text("int changed;\n")
    result = scan("cpp")["cpp"]
    assert result.database_path.name.startswith(".kept-")
    assert ("The source changed while the CodeQL database was made; it is used for this scan only"
            in lines)


def test_a_file_changed_and_changed_back_is_used_once(scan, project, monkeypatch):
    monkeypatch.setattr(scan.manager, "supports_buildless", lambda _language: (True, ""))
    source = project / "main.c"
    content = source.read_text()

    def edit_and_undo(_language):
        source.write_text("int other;\n")
        source.write_text(content)

    scan.build = edit_and_undo
    assert scan("cpp", traced=False)["cpp"].database_path.name.startswith(".kept-")


def test_only_a_signed_state_after_the_build_is_accepted(scan, project):
    scan.build = _object_files(project)
    first = scan("cpp")["cpp"]
    record = first.database_path.parent / "cpp-metadata.json"
    record.write_text(record.read_text().replace('"file_count": 1', '"file_count": 2'))
    assert not scan("cpp")["cpp"].cached
