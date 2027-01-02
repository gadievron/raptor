"""Why a scanner gave no results, in words a user can act on.

/scan, /codeql and /agentic all use these, so that one fault reads the same
everywhere. Nothing here decides whether a run failed.
"""
from __future__ import annotations

import re
import signal
import stat
from pathlib import Path

from core.security.log_sanitisation import sanitise_excerpt
from core.startup import air_gap

#: ``execution_status`` in codeql_report.json for a project without a language CodeQL can analyse.
NOT_APPLICABLE = "not_applicable"
#: ``execution_status`` if the analysis found no CodeQL to run. The process that looked for it says so.
NOT_INSTALLED = "not_installed"
CODEQL_MISSING = "CodeQL is not installed"
NO_CODEQL_LANGUAGE = "no supported language in this project"

#: The next step when a scanner is missing; the same words in every place.
INSTALL_SEMGREP = "To install Semgrep: uv tool install semgrep (or pipx install semgrep)."
INSTALL_CODEQL = ("To install CodeQL: download it from https://github.com/github/codeql-cli-binaries/releases, "
                  "then put its folder on PATH or set CODEQL_CLI to the codeql program.")
_PACK_TOOL = "python3 engine/semgrep/tools/cache-packs.py"
SEE_ABOVE = "See the messages above, then run the command again."
MORE_PROCESSOR_TIME = ('In ~/.config/raptor/sandbox.json, set "cpu_seconds" to a higher value, or to 0 for no limit. '
                       "Then run the command again.")
_USED_UP = "it used up the processor time that the sandbox allows"

_PACK = re.compile(r"(?:p|category)/[a-z0-9][a-z0-9._-]*")
#: Lines that Semgrep prints after any scan, also a failed one.
_SAYS_NOTHING = re.compile(r"(not )?sending pseudonymous metrics|(\[[\d.]+\]\[WARNING\]: )?!!! You're using one or more options",
                           re.IGNORECASE)
#: How Semgrep's own message names a rule pack that the server does not have.
_PACK_NOT_FOUND = re.compile(r"Failed to download configuration from https?://\S+ HTTP 404\b")
PACK_NOT_FOUND = ("The server does not have this rule pack now. If it was renamed or removed, running the scan again will "
                  "not help; look for a newer version of RAPTOR.")
_FAILURE_WORDS = re.compile(
    r"error|fail|exception|cannot|could not|unable|not found|denied|no space|killed|invalid", re.IGNORECASE)

#: Semgrep puts this on a line of its own, before the messages of semgrep-core.
_CORE_EXIT = re.compile(r"^(?:\x1b\[[0-9;]*m)*semgrep-core exit code: (-?\d{1,3})\r?$", re.MULTILINE)


def telling_line(text: str | None) -> str:
    """The line of a program's output that says what went wrong, or ``""``."""
    lines = [line.strip() for line in (text or "").splitlines()]
    # Semgrep lists the names of its rules and rule files, which may contain any word.
    lines = [line for line in lines
             if line and not line.startswith(("- ", "running ")) and not _SAYS_NOTHING.match(line)]
    line = next((line for line in reversed(lines) if _FAILURE_WORDS.search(line)), lines[-1] if lines else "")
    return re.sub(r"^(✗ )?Fatal error: ", "", line)


def how_it_ended(code: int) -> str:
    if code == -signal.SIGXCPU:
        return f"stopped by signal {-code}: {_USED_UP}, not its time limit (cpu_seconds, see docs/sandbox.md)"
    return f"stopped by signal {-code}" if code < 0 else f"exit code {code}"


def after(ending: str) -> str:
    """The next step after a program that ended as :func:`how_it_ended` says."""
    return MORE_PROCESSOR_TIME if _USED_UP in ending else SEE_ABOVE


def semgrep_stopped(code: int | None, stderr: str | None) -> str:
    """How a signal ended Semgrep, or ``""`` if none did.

    The scan itself runs in a second program, semgrep-core. If that one is
    stopped, Semgrep ends with an ordinary exit code and names the signal only
    in its messages.
    """
    if code is not None and (code < 0 or 128 < code <= 192):  # 64 is the highest signal
        return how_it_ended(code if code < 0 else 128 - code)
    core = _CORE_EXIT.search(stderr or "") if code not in (0, 1) else None
    return how_it_ended(int(core[1])) if core and int(core[1]) < 0 else ""


def codeql_failure(report: object, code: int, stderr: str | None) -> tuple[str, str]:
    """(reason, next step) for a CodeQL analysis that ended with *code* and gave no results.

    *report* is the codeql_report.json of this run, or None if it wrote none.
    """
    if isinstance(report, dict):
        if report.get("execution_status") == NOT_APPLICABLE:
            return NO_CODEQL_LANGUAGE, ""
        if report.get("execution_status") == NOT_INSTALLED:
            return CODEQL_MISSING, INSTALL_CODEQL
        said = [str(report.get(key) or "") for key in ("missing_coverage", "failure_reason")]
        if any(said):
            return sanitise_excerpt(". ".join(filter(None, said)), max_len=400), SEE_ABOVE
    detail = telling_line(stderr)
    ending = how_it_ended(code)
    return ending + (f": {sanitise_excerpt(detail, max_len=200)}" if detail else ""), after(ending)


def semgrep_failure_reason(metrics: dict) -> str:
    """Why Semgrep's rule packs failed, as one sentence, or ``""``."""
    said = metrics.get("semgrep_failure_reason")
    if not isinstance(said, dict) or not isinstance(said.get("text"), str) or not said["text"].strip():
        return ""
    text = sanitise_excerpt(" ".join(said["text"].split()), max_len=200)
    others = said.get("other_reasons")
    more = (" The other failed rule packs give other reasons; see the logs beside it."
            if type(others) is int and others > 0 else "")
    log = sanitise_excerpt(said.get("log") or "unknown", max_len=400)
    said_by = f'Semgrep says: "{text}"' if said.get("quoted") else f"Reason: {text}"
    return f"{said_by} (log: {log}).{more}"


def after_semgrep_failure(metrics: dict) -> str:
    """The next step after the failure that :func:`semgrep_failure_reason` tells."""
    said = metrics.get("semgrep_failure_reason")
    if isinstance(said, dict) and said.get("quoted") and _PACK_NOT_FOUND.match(str(said.get("text"))):
        return PACK_NOT_FOUND
    return after(str(said.get("text")) if isinstance(said, dict) and not said.get("quoted") else "")


def packs_left_out(metrics: dict) -> list[tuple[str, str]]:
    """(sentence, next step) about the rule packs that a scan in offline mode went without."""
    packs = metrics.get("semgrep_packs_not_usable")
    if not isinstance(packs, dict):
        return []
    missing, damaged = ([name for name in packs.get(key) or () if isinstance(name, str) and _PACK.fullmatch(name)]
                        for key in ("missing", "damaged"))
    if not missing and not damaged:
        return []
    told = [f"{words}: {', '.join(names)}" for words, names in
            (("not on this machine", missing), ("damaged", damaged)) if names]
    names = ",".join(name.removeprefix("p/") for name in (*missing, *damaged))
    switched_on_by = air_gap.source()
    mode = (f"the air gap mode is on ({switched_on_by})" if switched_on_by
            else "offline mode is on (RAPTOR_SEMGREP_OFFLINE=1)")
    return [(
        f"Semgrep rule packs are left out of this scan, because {mode} "
        f"and they cannot be used ({'; '.join(told)}). What they would find is missing.",
        f"To add them: in the RAPTOR folder of a machine with internet access, run {_PACK_TOOL} fetch "
        f"--packs {names} --output semgrep-packs.zip. Copy that file to the RAPTOR folder here and run "
        f"{_PACK_TOOL} import semgrep-packs.zip --sha256 followed by the SHA256 that fetch printed. "
        "Then run the scan again.")]


def set_aside_earlier_results(folder: Path, names: tuple[str, ...]) -> None:
    """Rename RAPTOR's own result files of an earlier run in a reused output folder.

    They get the ending ``.previous``, so nothing takes them for results of this
    run and nothing is lost. Only plain files with these names; a link, or a
    file below a link, is left alone.
    """
    for name in names:
        path = folder / name
        try:
            if path.parent != folder and not stat.S_ISDIR(path.parent.lstat().st_mode):
                continue
            if stat.S_ISREG(path.lstat().st_mode):
                path.replace(path.with_name(path.name + ".previous"))
        except FileNotFoundError:
            continue


__all__ = [
    "CODEQL_MISSING",
    "INSTALL_CODEQL",
    "INSTALL_SEMGREP",
    "MORE_PROCESSOR_TIME",
    "NOT_APPLICABLE",
    "NOT_INSTALLED",
    "NO_CODEQL_LANGUAGE",
    "PACK_NOT_FOUND",
    "SEE_ABOVE",
    "after",
    "after_semgrep_failure",
    "codeql_failure",
    "set_aside_earlier_results",
    "how_it_ended",
    "packs_left_out",
    "semgrep_failure_reason",
    "telling_line",
]
