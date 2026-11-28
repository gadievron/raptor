"""Unit tests for the file-mediated argv channel (core.security.argv_file).

The argv file carries untrusted-derived command lines (bug-tracker
crash commands, repo-derived program arguments) from the agent's Write
tool to the execution wrappers without ever crossing a shell command
line. These tests pin two properties:

* hostile shell metacharacters in arguments survive byte-for-byte as
  data (no splitting, quoting, or expansion is applied), and
* every malformed shape is refused with a precise reason before any
  command could be assembled from it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.security.argv_file import _MAX_ARGV_FILE_BYTES, load_argv_file


def _write(tmp_path: Path, payload: object) -> Path:
    path = tmp_path / "argv.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_happy_path_preserves_hostile_bytes_verbatim(tmp_path: Path) -> None:
    argv = [
        "./poc",
        "--input=$(rm -rf ~)",
        "`id`",
        "a;b|c&d",
        '"quoted" and \'quoted\'',
    ]
    assert load_argv_file(_write(tmp_path, argv)) == argv


def test_newline_bearing_argument_survives(tmp_path: Path) -> None:
    argv = ["prog", "line1\nline2", "tab\there"]
    assert load_argv_file(_write(tmp_path, argv)) == argv


def test_accepts_str_and_path_inputs(tmp_path: Path) -> None:
    path = _write(tmp_path, ["prog", "arg"])
    assert load_argv_file(str(path)) == ["prog", "arg"]
    assert load_argv_file(path) == ["prog", "arg"]


def test_size_cap_refuses_oversized_file(tmp_path: Path) -> None:
    # Regression for the 1 MiB bound: a file one byte over refuses, a
    # legitimately long command line under the bound loads.
    path = tmp_path / "argv.json"
    path.write_bytes(b" " * (_MAX_ARGV_FILE_BYTES + 1))
    with pytest.raises(ValueError, match="larger than"):
        load_argv_file(path)
    long_arg = "x" * 100_000
    assert load_argv_file(_write(tmp_path, ["prog", long_arg]))[1] == long_arg


def test_invalid_json_refused(tmp_path: Path) -> None:
    path = tmp_path / "argv.json"
    path.write_text("prog --flag value", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_argv_file(path)


def test_non_array_json_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="JSON array"):
        load_argv_file(_write(tmp_path, {"command": ["prog"]}))


def test_empty_array_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="empty array"):
        load_argv_file(_write(tmp_path, []))


def test_non_string_element_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="element 1"):
        load_argv_file(_write(tmp_path, ["prog", 42]))


def test_nul_byte_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="NUL"):
        load_argv_file(_write(tmp_path, ["prog", "a\x00b"]))


def test_empty_program_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="program"):
        load_argv_file(_write(tmp_path, ["", "arg"]))


def test_missing_file_raises_oserror(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        load_argv_file(tmp_path / "does-not-exist.json")
