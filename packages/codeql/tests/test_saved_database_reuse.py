"""Two scans of one project: when the database of the first one is used again."""

import os
import zipfile
from concurrent.futures import Executor, Future
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

import pytest

from packages.codeql import database_manager, earlier_builds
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
    assert second.cached and second.saved_path == first.saved_path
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
    assert result.saved_path is None
    assert ("The build or another program changed files of the project while the CodeQL database "
            "was made; it is used for this scan only"
            in lines)


def test_a_file_changed_and_changed_back_is_used_once(scan, project, monkeypatch):
    monkeypatch.setattr(scan.manager, "supports_buildless", lambda _language: (True, ""))
    source = project / "main.c"
    content = source.read_text()

    def edit_and_undo(_language):
        source.write_text("int other;\n")
        source.write_text(content)

    scan.build = edit_and_undo
    assert scan("cpp", traced=False)["cpp"].saved_path is None


def test_only_a_signed_state_after_the_build_is_accepted(scan, project):
    scan.build = _object_files(project)
    first = scan("cpp")["cpp"]
    record = first.saved_path.parent / "cpp-metadata.json"
    record.write_text(record.read_text().replace('"file_count": 1', '"file_count": 2'))
    assert not scan("cpp")["cpp"].cached


@pytest.fixture
def make(scan, project):
    """A build that compiles only the files without up-to-date output."""
    (project / "other.c").write_text("int other;\n")

    def build(language):
        database = next(scan.manager.db_root.glob("*/.staging-*/*-db"))
        with zipfile.ZipFile(database / "src.zip", "w") as archive:
            for source in project.glob("*.c"):
                output = source.with_suffix(".o")
                if not output.exists() or output.read_text() != source.read_text():
                    archive.write(source)
                    output.write_text(source.read_text())
    scan.build = build
    return scan


def test_a_build_over_finished_output_is_not_saved(make, project, caplog):
    make("cpp")
    (project / "main.c").write_text("int changed;\n")
    second = make("cpp")["cpp"]
    assert not second.cached and second.saved_path is None and second.database_path.is_dir()
    assert second.not_compiled == ["other.c"]
    assert "1 source file(s) are not in the new cpp database" in caplog.text
    # Still incomplete for the next one, and complete after cleaning.
    (project / "main.c").write_text("int again;\n")
    again = make("cpp")["cpp"]
    assert again.saved_path is None and again.not_compiled == ["other.c"]
    for output in project.glob("*.o"):
        output.unlink()
    assert make("cpp")["cpp"].saved_path is not None
    assert make("cpp")["cpp"].cached


def test_a_database_used_once_is_compared_with_too(make, project, monkeypatch):
    with monkeypatch.context() as full:
        full.setattr("packages.codeql.run_copies.copy", lambda _saved, _target: False)
        assert make("cpp")["cpp"].saved_path is None
    (project / "main.c").write_text("int changed;\n")
    assert make("cpp")["cpp"].saved_path is None


def test_a_deleted_file_is_not_missed(make, project):
    make("cpp")
    (project / "other.c").unlink()
    (project / "main.c").write_text("int changed;\n")
    assert make("cpp")["cpp"].not_compiled == []


@pytest.mark.parametrize(("output", "source"), [
    ("other.o", "other.c"),
    ("lib/part.lo", "lib/part.c"),
    ("obj/lib/part.o", "lib/part.c"),
    ("CMakeFiles/app.dir/src/deep.c.o", "src/deep.c"),
    ("build/lib/CMakeFiles/l.dir/part.c.o", "lib/part.c"),
    ("prog-other.o", "other.c"),
    ("src/libx_la-deep.lo", "src/deep.c"),
    ("build/app.p/src_deep.c.o", "src/deep.c"),
    ("build/app.p/my-src_two_words.c.o", "my-src/two_words.c"),
    ("top.o", "top.c"),  # test/top.c has been read
    ("obj/top.o", "top.c"),
    ("app.p/top.c.o", "top.c"),
    ("test/top.o", None),
    ("build/CMakeFiles/app.dir/test/top.c.o", None),
    ("arch/copy.o", None),  # made from copy.S
    ("firmware/blob.o", None),
    ("main.o", None),  # has been read
    ("obj/x-main.o", None),
])
def test_a_first_scan_over_finished_output(tmp_path, output, source):
    """The object file was there before the build and is as it was."""
    project = tmp_path / "built"
    names = ["main.c", "other.c", "part.c", "words.c", "src/deep.c", "lib/part.c", "my-src/two_words.c", "src/never.c",
             "top.c", "test/top.c", "copy.c", "arch/copy.S"]
    for name in names:
        (project / name).parent.mkdir(parents=True, exist_ok=True)
        (project / name).write_text("")
    found = earlier_builds.missing_files(
        tmp_path, project, "cpp", "make", _database(tmp_path / "db", project, "main.c", "part.c", "words.c", "test/top.c"),
        _files(*names, output), _files(*names, output))
    assert found == ([source] if source else [])


@pytest.mark.parametrize("outputs", [("main.o", "arch/copy.o"), ("obj/main.o", "obj/copy.o")])
def test_a_clean_build_is_complete(tmp_path, outputs):
    """copy.c is not built; copy.o comes from arch/copy.S."""
    project = tmp_path / "clean"
    (project / "arch").mkdir(parents=True)
    names = ["main.c", "copy.c", "arch/copy.S"]
    for name in names:
        (project / name).write_text("")
    assert earlier_builds.missing_files(
        tmp_path, project, "cpp", "make", _database(tmp_path / "db", project, "main.c"),
        _files(*names), _files(*names, *outputs)) == []


def _files(*names, written=0):
    files = earlier_builds.BuildFiles()
    for name in names:
        files[name] = (0, 0, 0, written, written)
    return files


def test_a_project_that_cannot_be_read_after_the_build(make, project, caplog):
    """The user is told, the database is used once, and no list is written."""
    build = make.build

    def unreadable(language):
        build(language)
        (project / "closed").mkdir(mode=0)
    make.build = unreadable
    try:
        result = make("cpp")["cpp"]
    finally:
        (project / "closed").chmod(0o700)
    assert result.success and result.build_unchecked and result.saved_path is None
    assert result.not_compiled == []
    assert "Could not check whether the build compiled all source files of the new cpp database" in caplog.text
    assert not (make.manager.db_root / earlier_builds.FOLDER).exists()
    assert "Could not promote" not in caplog.text


@pytest.mark.parametrize("too_large", [False, True])
def test_a_healthy_project_that_is_not_compared_is_complete(make, project, tmp_path, monkeypatch, caplog, too_large):
    """A link that leads outside, as Bazel makes it, or a very large project."""
    caplog.set_level("INFO")
    if too_large:
        monkeypatch.setattr("packages.codeql.source_identity._MAX_BYTES", 1)
    else:
        (tmp_path / "output").mkdir()
        (project / "bazel-out").symlink_to(tmp_path / "output")
    first = make("cpp")["cpp"]
    assert first.not_compiled == [] and not first.build_unchecked
    assert ("for example bazel-out. RAPTOR does not look for object files" in caplog.text) is not too_large
    # A gap is still seen.
    (project / "main.c").write_text("int changed;\n")
    assert make("cpp")["cpp"].not_compiled == ["other.c"]


def test_links_are_listed_but_not_followed(tmp_path):
    project, closed = tmp_path / "links", tmp_path / "closed"
    (project / "src").mkdir(parents=True)
    (closed / "inner").mkdir(parents=True)
    (project / "src" / "one.c").write_text("")
    for name, target in (("loop", "loop"), ("loop.c", "loop.c"), ("gone", "nowhere"), ("here", "."),
                         ("inside", "src"), ("out", tmp_path), ("barred", closed / "inner")):
        (project / name).symlink_to(target)
    closed.chmod(0)
    try:
        files = earlier_builds.build_files(project)
    finally:
        closed.chmod(0o700)
    assert files is not None
    assert (sorted(files), files.outside) == (["loop.c", "src/one.c"], ["barred", "out"])


def test_a_damaged_source_archive_is_not_taken_as_complete(tmp_path):
    project = tmp_path / "damaged"
    project.mkdir()
    database = _database(tmp_path / "db", project)
    (database / "src.zip").write_bytes(b"no archive")
    for language in ("cpp", "java"):
        assert earlier_builds.missing_files(tmp_path, project, language, "make", database, _files(), _files()) is None


def test_two_builds_of_one_project_at_the_same_time(make, project):
    """The other build compiles one file first, so this one passes it over."""
    build = make.build

    def meanwhile(language):
        (project / "other.o").write_text((project / "other.c").read_text())
        build(language)
    make.build = meanwhile
    result = make("cpp")["cpp"]
    assert result.not_compiled == ["other.c"] and result.saved_path is None


def _database(folder, project, *names):
    folder.mkdir(exist_ok=True)
    with zipfile.ZipFile(folder / "src.zip", "w") as archive:
        archive.writestr("usr/include/stdio.h", "")
        for name in names:
            archive.write(project / name)
    return folder


@pytest.mark.parametrize(("ending", "outputs", "later", "missing"), [
    ("c", (), (), True),  # object files are kept outside the project
    ("c", ("firmware/blob.o",), ("firmware/blob.o",), True),
    ("c", ("x1.o", "x2.o"), ("x1.o", "x2.o"), True),  # names that tell nothing
    ("c", ("obj/one.o", "obj/two.o"), ("obj/one.o", "obj/two.o"), True),
    ("c", ("app.p/src_one.c.o", "app.p/src_two.c.o"), ("app.p/src_one.c.o", "app.p/src_two.c.o"), True),
    ("c", ("prog-one.o", "prog-two.o"), ("prog-one.o", "prog-two.o"), True),
    # Object files without a fitting source, or gone into a library.
    ("c", ("one.o", "two.pic.o"), ("one.o", "two.pic.o"), True),
    ("c", ("one.o", "two.os"), ("one.o", "two.os"), True),
    ("c", ("one.o", "x2.o"), ("one.o", "x2.o"), True),
    ("c", ("one.o", "lib.a"), ("one.o", "lib.a"), True),
    # Cleaned, and two.c is no longer built.
    ("c", ("obj/one.o", "obj/two.o"), ("obj/one.o",), False),
    ("c", ("app.p/src_one.c.o", "app.p/src_two.c.o"), ("app.p/src_one.c.o",), False),
    ("c", ("libx_la-one.lo", "libx_la-two.lo", "blob.o"), ("libx_la-one.lo", "blob.o"), False),
    ("java", (), (), True),
])
def test_the_list_of_the_last_complete_build(tmp_path, ending, outputs, later, missing):
    project = tmp_path / "listed"
    project.mkdir()
    one, two, header = f"one.{ending}", f"two.{ending}", "old.h"
    for name in (one, two, header):
        (project / name).write_text("")

    def check(outputs, *names, before=(), **options):
        return earlier_builds.missing_files(tmp_path, project, "java" if ending == "java" else "cpp", "make",
                                            _database(tmp_path / "db", project, *names),
                                            _files(one, two, header, *before),
                                            _files(one, two, header, *outputs), **options)
    assert check(outputs, one, two, header) == []
    [record] = (tmp_path / earlier_builds.FOLDER).iterdir()
    os.utime(record, (1, 1))  # the age does not matter
    # The build writes one.o again; after cleaning, all but blob.o are new.
    before = [name for name in later if (missing and name != "one.o") or name == "blob.o"]
    assert check(later, one, before=before) == ([two] if missing else [])
    if missing:
        assert check(later, one, before=before) == [two]
        assert check(later, before=later) == [one, two]
        assert check((), one, new_list=True) == []  # the way out after cleaning
    assert check((), one) == []


def test_lists_go_with_their_project(tmp_path):
    project = tmp_path / "listed"
    project.mkdir()
    (project / "one.c").write_text("")
    earlier_builds.missing_files(tmp_path, project, "cpp", "", _database(tmp_path / "db", project, "one.c"),
                                 _files("one.c"), _files("one.c"))
    earlier_builds.remove_old(tmp_path)
    [record] = (tmp_path / earlier_builds.FOLDER).iterdir()
    (project / "one.c").unlink()
    project.rmdir()
    earlier_builds.remove_old(tmp_path)
    assert not record.exists()
