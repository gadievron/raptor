"""Tests for the traced-build failure stderr tail composition.

The tail is target-controlled text (traced builds execute the repo's
build scripts), so it must be escaped. A build that could not write into
the project is recognised by its output.
Pure message-composition tests — no codeql CLI, no sandbox.
"""

import os
import sys
from pathlib import Path

import pytest

# packages/codeql/tests/test_build_stderr_tail.py -> repo root
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parents[3]))

from packages.codeql.database_manager import (
    _build_could_not_write,
    _build_stderr_tail,
)


class TestBuildStderrTail:
    def test_empty_and_none_yield_empty(self):
        assert _build_stderr_tail(None) == ""
        assert _build_stderr_tail("") == ""

    def test_escapes_control_characters(self):
        blob = "make: entering\n\x1b[31mcc1: fatal error\x1b[0m\nstop.\n"
        out = _build_stderr_tail(blob)
        assert "\x1b" not in out
        assert "\\x1b" in out
        assert "cc1: fatal error" in out

    def test_tail_is_bounded_with_elision_marker(self):
        blob = "\n".join(f"line {i}" for i in range(100))
        out = _build_stderr_tail(blob)
        body = [
            line for line in out.splitlines()
            if not line.startswith("[...")
        ]
        assert len(body) <= 10
        assert out.startswith("[... earlier build output elided ...]")
        assert "line 99" in out
        assert "line 0\n" not in out

    def test_byte_bound_applies_before_line_bound(self):
        # A single enormous line must still be clipped to ~2KB.
        blob = "x" * 100_000 + "END"
        out = _build_stderr_tail(blob)
        assert len(out) < 4096
        assert out.endswith("END")

    def test_short_output_carries_no_elision_marker(self):
        out = _build_stderr_tail("one\ntwo\n")
        assert not out.startswith("[...")
        assert out == "one\ntwo"


@pytest.fixture
def closed(tmp_path):
    """A project folder in which the user may not write."""
    folder = tmp_path / "closed" / "app"
    (folder / "sub").mkdir(parents=True)
    for part in (folder / "sub", folder):
        part.chmod(0o500)
    if os.access(folder, os.W_OK):
        pytest.skip("this user may write everywhere")
    yield folder
    for part in (folder, folder / "sub"):
        part.chmod(0o700)


@pytest.mark.parametrize(("line", "expected"), [
    ("foo.o: cannot create: Read-only file system", True),
    ("sh: 1: cannot create foo.o: Read-only file system", True),
    ("Assembler messages: Fatal error: can't create foo.o: Permission denied", True),
    ("mkdir: cannot create directory \u2018build\u2019: Permission denied", True),
    ("touch: cannot touch '{project}/sub/new/x.o': Read-only file system", True),
    ("[build-stderr] error: unable to open output file '{project}/x.o': 'Permission denied'", True),
    ("ld: cannot open output file prog: Permission denied", True),
    ("Main.java: could not write to {project}/Main.class (Permission denied)", True),
    ("mkdir: cannot create directory '/usr/share/x': Read-only file system", False),
    ("mkdir: cannot create directory '{project}2': Read-only file system", False),
    ("cp: cannot create regular file '../x': Permission denied", False),
    ("make: ./configure: Permission denied", False),  # may not be run
    ("cat: secret.txt: Permission denied", False),  # may not be read
    ("make: *** [all] Error 2", False),
    ("Read-only file system", False),
])
def test_a_build_that_could_not_write_into_the_project(closed, tmp_path, line, expected):
    def output(project):
        return f"cc -c foo.c\n{line.format(project=project)}\nmake: *** [Makefile:3: foo.o] Error 1\n"
    assert _build_could_not_write(output(closed), closed) is expected
    # The user can write into this one, so something else is the cause.
    assert not _build_could_not_write(output(tmp_path), tmp_path)


@pytest.mark.parametrize("line", [
    "OSError: [Errno 30] Read-only file system: '/usr/share/x'",
    "java.io.IOException: Read-only file system",
    "Could not write to cache: java.io.IOException: Permission denied",
    "cannot create ~/.m2/x: Permission denied",
    "mkdir: cannot create directory '/home/u/my dir': Read-only file system",
])
def test_a_build_that_could_not_write_elsewhere(tmp_path, line):
    assert not _build_could_not_write(line, tmp_path)
