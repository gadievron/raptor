"""The launcher's screen clear is gated on stdout being a terminal.

Pre-fix, ``bin/raptor`` ran bare ``clear``, which gates on ``TERM`` —
not on a TTY — so every piped/tee'd/CI launch embedded a raw
clear-screen escape sequence (ESC[H ESC[2J) in the captured log, and
replaying such a log with ``cat`` blanked the operator's terminal.
"""

import re
from pathlib import Path

LAUNCHER = Path(__file__).resolve().parents[2] / "bin" / "raptor"


def test_clear_invocations_are_tty_gated() -> None:
    source = LAUNCHER.read_text(encoding="utf-8")
    clear_lines = [
        line
        for line in source.splitlines()
        if re.search(r"(^|[;&|]\s*|\bthen\s+)clear\b", line)
        and not line.lstrip().startswith("#")
    ]
    assert clear_lines, "expected the launcher's screen-clear line to exist"
    for line in clear_lines:
        assert "[ -t 1 ]" in line, (
            f"screen clear not gated on a TTY check: {line.strip()!r}"
        )
