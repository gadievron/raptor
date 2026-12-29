"""File-mediated argv channel for untrusted command lines.

Agent-facing execution wrappers (``libexec/raptor-run-sandboxed``,
``libexec/raptor-rr``) accept ``--argv-file <path>``: the child command
line as a JSON array of strings, one element per argument. The file is
produced through a non-shell channel (the agent's Write tool), so a
bug-tracker- or repo-derived command never appears on a shell command
line — where the invoking shell would expand any ``$(...)``, backtick,
``;`` or ``|`` the hostile source embedded — and reaches the wrapper as
argv data byte-for-byte.

JSON (not one-argument-per-line) is the single accepted format: it is
unambiguous for arguments containing whitespace or newlines, and no
shell-like splitting, quoting or expansion is ever applied to it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import BinaryIO

__all__ = ["load_argv_file", "load_argv_stream"]

# Upper bound on the argv file size. Why not higher: a command line is
# bounded by the kernel's ARG_MAX (commonly 2 MiB total for argv+envp),
# so a larger file could never execve anyway, and an unbounded read
# would let a hostile tree swap in a multi-gigabyte file to exhaust
# memory before validation. Why not lower: crash-reproduction commands
# legitimately carry long absolute paths and sanitizer option strings;
# a few-KiB cap would refuse real reproducers.
_MAX_ARGV_FILE_BYTES = 1 << 20


def load_argv_file(path: str | Path) -> list[str]:
    """Load a child command line (program + arguments) from *path*.

    Raises ``ValueError`` with a precise reason for any shape
    violation, and ``OSError`` when the file cannot be read.
    """
    file_path = Path(path)
    size = file_path.stat().st_size
    if size > _MAX_ARGV_FILE_BYTES:
        msg = (
            f"argv file {str(file_path)!r} is {size} bytes — larger than "
            f"the {_MAX_ARGV_FILE_BYTES}-byte limit for a command line"
        )
        raise ValueError(msg)
    return _parse(file_path.read_text(encoding="utf-8"), file_path)


def load_argv_stream(stream: BinaryIO, path: str | Path) -> list[str]:
    """As :func:`load_argv_file`, from an already opened and checked file.

    *path* only names the file in error messages; it is not opened.
    """
    payload = stream.read(_MAX_ARGV_FILE_BYTES + 1)
    if len(payload) > _MAX_ARGV_FILE_BYTES:
        msg = (
            f"argv file {str(path)!r} is larger than "
            f"the {_MAX_ARGV_FILE_BYTES}-byte limit for a command line"
        )
        raise ValueError(msg)
    return _parse(payload.decode("utf-8"), Path(path))


def _parse(raw: str, file_path: Path) -> list[str]:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        msg = (
            f"argv file {str(file_path)!r} is not valid JSON: {exc}. "
            f"Expected a JSON array of strings, one element per argument."
        )
        raise ValueError(msg) from exc
    if not isinstance(data, list):
        msg = (
            f"argv file {str(file_path)!r} must contain a JSON array of "
            f"strings, got {type(data).__name__}"
        )
        raise ValueError(msg)
    if not data:
        msg = f"argv file {str(file_path)!r} is an empty array — no program to run"
        raise ValueError(msg)
    for i, item in enumerate(data):
        if not isinstance(item, str):
            msg = (
                f"argv file {str(file_path)!r} element {i} is "
                f"{type(item).__name__}, not a string — every argument "
                f"must be a JSON string"
            )
            raise ValueError(msg)
        if "\x00" in item:
            msg = (
                f"argv file {str(file_path)!r} element {i} contains a NUL "
                f"byte — execve cannot carry it"
            )
            raise ValueError(msg)
    if not data[0]:
        msg = f"argv file {str(file_path)!r} element 0 (the program) is empty"
        raise ValueError(msg)
    return list(data)
