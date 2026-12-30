"""The part of CodeQL's error output that names the problem."""
from __future__ import annotations

import re

from core.security.log_sanitisation import escape_nonprintable

#: Java prints these notices about RAPTOR's own settings before every message.
_JAVA_NOTICE = re.compile(r"Picked up (?:_JAVA_OPTIONS|JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS):")
_READ_CHARS = 64 * 1024
_LINE_CHARS = 400


def _shorten(line: str) -> str:
    """Keep both ends: CodeQL names the problem first and its cause last."""
    if len(line) <= _LINE_CHARS:
        return line
    half = (_LINE_CHARS - 5) // 2
    return f"{line[:half]} ... {line[-half:]}"


def error_text(stderr: str | None, *, limit: int = 1000) -> str:
    """The last lines of ``stderr``, without Java's notices, safe for a terminal."""
    kept: list[str] = []
    size = 0
    for line in reversed((stderr or "")[-_READ_CHARS:].splitlines()):
        line = line.rstrip()
        if not line or _JAVA_NOTICE.match(line):
            continue
        line = escape_nonprintable(_shorten(line))
        if kept and size + len(line) > limit:
            break
        kept.append(line)
        size += len(line) + 1
    return "\n".join(reversed(kept))
