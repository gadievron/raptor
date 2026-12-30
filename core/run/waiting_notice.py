"""The line that tells the user which slow tool RAPTOR waits for.

A scanner that runs as a child has its output captured, so its parent passes
this one line on to the screen while the child still runs.
"""

import io
import logging
import re
import subprocess
import threading

logger = logging.getLogger(__name__)

_NAMES = {"codeql": "CodeQL", "java": "Java", "semgrep": "Semgrep", "spatch": "Coccinelle"}
_NOTICE = re.compile(
    rf"\bWaiting for ({'|'.join(_NAMES.values())}) to answer; this machine seems busy\s*$")
#: How long to wait for the last output of a child that has ended.
_READER_JOIN_S = 10.0


def waiting_notice(program: str) -> str:
    return f"Waiting for {_NAMES.get(program, program)} to answer; this machine seems busy"


def relay_waiting_notice(line: str) -> None:
    """Show *line* of a child if it is the notice; nothing else is passed on."""
    match = _NOTICE.search(line[-200:])
    if match:
        logger.warning("Waiting for %s to answer; this machine seems busy", match.group(1))


class StderrRelay:
    """Collect a child's standard error and pass the notice on as it arrives."""

    def __init__(self, proc: subprocess.Popen) -> None:
        self._lines: list[str] = []
        self._thread: threading.Thread | None = None
        stream = proc.stderr
        if isinstance(stream, io.TextIOBase):
            # communicate() then reads the standard output only.
            proc.stderr = None
            self._thread = threading.Thread(target=self._read, args=(stream,), daemon=True)
            self._thread.start()

    def _read(self, stream: io.TextIOBase) -> None:
        try:
            with stream:
                for line in stream:
                    self._lines.append(line)
                    relay_waiting_notice(line)
        except (OSError, ValueError):
            pass  # the child was killed; keep what arrived

    def text(self, collected: str | None) -> str:
        """The whole standard error, or *collected* if this relay did not read it."""
        if self._thread is None:
            return collected or ""
        self._thread.join(_READER_JOIN_S)
        return "".join(tuple(self._lines))
