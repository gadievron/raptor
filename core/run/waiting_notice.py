"""The lines that tell the user what a scanner is doing while it runs.

A scanner that runs as a child has its output captured, so its parent passes
these few fixed lines on to the screen while the child still runs.
"""

import io
import logging
import re
import subprocess
import threading
from collections.abc import Callable

logger = logging.getLogger(__name__)

_NAMES = {"codeql": "CodeQL", "java": "Java", "semgrep": "Semgrep", "spatch": "Coccinelle"}
_NOTICE = re.compile(
    rf"\bWaiting for ({'|'.join(_NAMES.values())}) to answer; this machine seems busy\s*$")
_LANGUAGE = "cpp|csharp|go|java|javascript|kotlin|python|ruby|rust|swift|typescript"
_RELEASE = r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,2}"
#: Why a saved CodeQL database is not used.
_REBUILD_REASONS = {
    "source": "does not match the source files as they are now",
    "version": "was made by an older version of RAPTOR",
    "old": "is older than the time set for saved databases",
    "damaged": "is incomplete or was changed, often by a stopped scan",
}
#: What a scan without the build means for the result.
_WITHOUT_BUILD = ("scans without it: files that the build generates are not scanned, and some types can "
                  "be unknown, so findings may be missing")
NOT_WRITABLE_NOTICE = ("The build could not write into the project folder. Make the folder and its files writable "
                       "for your user, or scan a copy that is writable")
_BUILD_REASONS = (r"failed \(exit code -?[0-9]{1,10}\)|compiled nothing, perhaps because its output is already there"
                  r"|was stopped after [0-9]{1,7} s|gave no usable database")
_READING_SOURCE = ("Reading all source files of the project, to see if a saved CodeQL database fits. "
                   "This can take minutes for a large project")
_READING = re.compile(re.escape(_READING_SOURCE) + r"\s*$")
_OTHER_NOTICES = re.compile(
    rf"(?:The saved CodeQL database for (?:{_LANGUAGE}) "
    rf"(?:{'|'.join(map(re.escape, _REBUILD_REASONS.values()))})\. RAPTOR builds a new one"
    rf"|RAPTOR's own CodeQL queries for (?:{_LANGUAGE}) "
    r"(?:are starting; the first run prepares them and can take several minutes"
    r"|are still running \([0-9]{1,4} min\))"
    rf"|The installed CodeQL is {_RELEASE}\. RAPTOR uses (codeql/(?:{_LANGUAGE})-queries) {_RELEASE}, "
    r"which was published for it\. For newer queries, update CodeQL and then run: codeql pack download \1"
    rf"|The installed CodeQL {_RELEASE} failed with the newer codeql/(?:{_LANGUAGE})-queries {_RELEASE}\. "
    rf"(?:RAPTOR uses {_RELEASE} instead\. )?Update CodeQL to use the newer queries)\s*$")
_BUILD_NOTICE = re.compile(
    rf"(The (?:{_LANGUAGE}) build (?:{_BUILD_REASONS}), so RAPTOR {re.escape(_WITHOUT_BUILD)}"
    rf"|{re.escape(NOT_WRITABLE_NOTICE)})(\. Details: .+)?$")
#: How long to wait for the last output of a child that has ended.
_READER_JOIN_S = 10.0


def waiting_notice(program: str) -> str:
    return f"Waiting for {_NAMES.get(program, program)} to answer; this machine seems busy"


def own_queries_notice(language: str, minutes: int = 0) -> str:
    """The line before RAPTOR's own CodeQL queries, or after *minutes* of them."""
    state = (f"are still running ({minutes} min)" if minutes else
             "are starting; the first run prepares them and can take several minutes")
    return f"RAPTOR's own CodeQL queries for {language} {state}"


def older_queries_notice(cli_version: str, pack: str, release: str) -> str:
    return (f"The installed CodeQL is {cli_version}. RAPTOR uses {pack} {release}, "
            f"which was published for it. For newer queries, update CodeQL and then run: codeql pack download {pack}")


def too_new_queries_notice(cli_version: str, pack: str, downloaded: str, release: str | None) -> str:
    instead = f"RAPTOR uses {release} instead. " if release else ""
    return (f"The installed CodeQL {cli_version} failed with the newer {pack} {downloaded}. "
            f"{instead}Update CodeQL to use the newer queries")


def without_build_notice(language: str, reason: str, log_file: str = "") -> str:
    """That a traced build gave no database, and that the scan goes on without a build."""
    return (f"The {language} build {reason}, so RAPTOR {_WITHOUT_BUILD}"
            + (f". Details: {log_file}" if log_file else ""))


def rebuild_notice(language: str, reason: str) -> str:
    """Why RAPTOR builds a CodeQL database although it has saved one."""
    return f"The saved CodeQL database for {language} {_REBUILD_REASONS[reason]}. RAPTOR builds a new one"


_reading_said = threading.Event()


def say_source_is_read(show: Callable[[str], object]) -> None:
    """Tell once per process that all source files are being read."""
    if not _reading_said.is_set():
        _reading_said.set()
        show(_READING_SOURCE)


def relay_waiting_notice(line: str) -> None:
    """Show *line* of a child if it is one of the notices; nothing else is passed on."""
    match = _NOTICE.search(line[-200:])
    if match:
        logger.warning("Waiting for %s to answer; this machine seems busy", match.group(1))
    elif _READING.search(line[-400:]):
        say_source_is_read(logger.warning)
    elif match := _OTHER_NOTICES.search(line[-400:]):
        logger.warning("%s", match.group(0).rstrip())
    elif match := _BUILD_NOTICE.search(line[:6000].rstrip()):
        details = (match.group(2) or "").rstrip()
        # Allow printable ASCII and letters and numbers from other scripts.
        if len(details) > 300 or not all(" " <= c <= "~" or c.isalnum() for c in details):
            details = ""
        logger.warning("%s", match.group(1) + details)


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
