"""Failure diagnostics must not buffer whole extraction logs or block on pipes."""
import os
from pathlib import Path

import pytest

from packages.codeql.database_manager import DatabaseManager, _end_of_build_output


def _write_log(tmp_path, name, data):
    path = tmp_path / "log" / name
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(data)
    return path


@pytest.mark.parametrize("limit", [1, 16, 8192])
def test_only_requested_tail_is_read(tmp_path, monkeypatch, limit):
    import packages.codeql.database_manager as manager
    path = _write_log(tmp_path, "database-create-001.log", b"x" * 100_000 + b"failure\n")
    original = manager.open_regular_gated
    reads = []

    class MeasuredLog:
        def __enter__(self):
            self.log = original(path, follow_symlinks=False)
            return self

        def __exit__(self, *args):
            self.log.close()

        def seek(self, *args):
            return self.log.seek(*args)

        def read(self, size=-1):
            reads.append((self.log.tell(), size))
            assert size == limit
            return self.log.read(size)

    monkeypatch.setattr(manager, "open_regular_gated", lambda *a, **kw: MeasuredLog())
    assert DatabaseManager._salvage_creation_log(tmp_path, limit) == (b"x" * 100_000 + b"failure\n")[-limit:].decode()
    assert reads == [(path.stat().st_size - limit, limit)]


OPTIONS = '  "title" : "option",\n' * 200
FAILED = "[2026-01-01 10:00:00] [ERROR] Spawned process exited abnormally (code 2)"
TRACE = "\n" + "        com.semmle.cli2.CodeQL.main(CodeQL.java:113)\n" * 60
BUILD = ("[2026-01-01 10:00:00] [build-stdout] cc -c gone.c\n"
         "[2026-01-01 10:00:00] [build-stderr] cc1: fatal error: gone.c: No such file or directory")


def test_the_output_of_the_build_is_kept_not_the_lines_around_it():
    assert _end_of_build_output(f"{OPTIONS}{BUILD}\n{FAILED}{TRACE}") == BUILD
    many = _end_of_build_output((BUILD + "\n") * 100)
    assert many.endswith("gone.c: No such file or directory") and len(many) == 2000


def test_the_error_after_a_progress_line_is_kept():
    line = "[10:00:00] [build-stdout] 10%\r50%\rmain.c:3: error: gone"
    assert _end_of_build_output(f"{line}\n{FAILED}{TRACE}") == line


def test_a_silent_build_leaves_the_message_of_codeql():
    assert _end_of_build_output(f"{OPTIONS}{FAILED}{TRACE}") == FAILED
    assert _end_of_build_output("a" * 5000 + "last").endswith("last")


def test_a_huge_line_does_not_push_the_error_out(tmp_path):
    huge = "[2026-01-01 10:00:00] [build-stdout] " + "x" * 30_000
    text = _end_of_build_output(f"{BUILD}\n{huge}\n{FAILED}{TRACE}")
    assert text.startswith(BUILD) and " [...] " in text and len(text) < 1000
    _write_log(tmp_path, "database-create-001.log", f"{BUILD}\n{huge}{"x" * 300_000}\n{FAILED}{TRACE}".encode())
    assert _end_of_build_output(DatabaseManager._salvage_creation_log(tmp_path)) == FAILED


def test_secrets_in_the_output_of_the_build_are_taken_out():
    url = "https://someone:hidden-word@host.example/a.tar"  # nosec: made up
    long = "[10:00:00] [build-stdout] " + "x" * 145 + " fetch " + url + " " + "y" * 900
    text = _end_of_build_output(f"[10:00:00] [build-stderr] get {url}\n{long}\n{FAILED}")
    assert "get https://" in text and "hidden" not in text


def test_latest_log_and_replacement_decoding(tmp_path):
    _write_log(tmp_path, "database-create-001.log", b"old")
    _write_log(tmp_path, "database-create-002.log", b"failed: \xff")
    _write_log(tmp_path, "other.log", b"unrelated")
    assert DatabaseManager._salvage_creation_log(tmp_path) == "failed: \ufffd"


@pytest.mark.parametrize("kind", ["missing", "empty", "directory", "fifo", "symlink"])
def test_unavailable_or_nonregular_log_is_empty(tmp_path, monkeypatch, kind):
    path = tmp_path / "log" / "database-create-001.log"
    path.parent.mkdir()
    if kind == "empty":
        path.touch()
    elif kind == "directory":
        path.mkdir()
    elif kind == "fifo":
        os.mkfifo(path)
    elif kind == "symlink":
        target = tmp_path / "external"
        target.write_text("outside log")
        path.symlink_to(target)

    def unbounded_read(*args, **kwargs):
        pytest.fail("must use nonblocking regular-file tail reader")

    monkeypatch.setattr(Path, "read_bytes", unbounded_read)
    assert DatabaseManager._salvage_creation_log(tmp_path) == ""


def test_symlinked_log_dir_is_not_traversed(tmp_path):
    # The staging tree is build output: a planted log/ symlink would
    # re-root the glob into an attacker-chosen directory. The matched
    # file is fd-gated; the directory hop must refuse too.
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "database-create-001.log").write_text("outside tail")
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "log").symlink_to(elsewhere)
    assert DatabaseManager._salvage_creation_log(staging) == ""


@pytest.mark.parametrize("limit", [0, -1])
def test_nonpositive_tail_does_not_read(tmp_path, monkeypatch, limit):
    import packages.codeql.database_manager as manager
    _write_log(tmp_path, "database-create-001.log", b"failure")

    def unexpected_open(*args, **kwargs):
        pytest.fail("empty tail must not open the log")

    monkeypatch.setattr(manager, "open_regular_gated", unexpected_open)
    assert DatabaseManager._salvage_creation_log(tmp_path, limit) == ""
