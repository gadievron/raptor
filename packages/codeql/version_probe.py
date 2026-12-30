"""One CodeQL version reader for compatibility checks and database metadata."""

import functools
import os
import re
import shutil
import subprocess

from core.logging import get_logger

from core.analysis.rule_versions import version_tuple
from core.run.scratch import scratch_dir
from core.config import RaptorConfig
from core.run.toolprobe import PATIENT_TIMEOUT_S, ToolInfo, ask_patiently, probe_patiently
from .temp_env import temporary_command

logger = get_logger()

_BANNER = "CodeQL command-line toolchain release "
_BARE_RELEASE = re.compile(r"v?[0-9]{1,6}\.[0-9]{1,6}(?:\.[0-9]{1,6})?")
_MAX_VERSION_TEXT_CHARS = 64 * 1024


class VersionUnknown(str):
    """For the operator: why RAPTOR does not know CodeQL's version."""


NO_ANSWER = VersionUnknown(
    f"CodeQL gave no answer to the version check within {PATIENT_TIMEOUT_S:.0f} s; "
    "the machine may be busy. Run again")
#: Program -> why its latest version check gave no version.
_WHY_UNKNOWN: dict[str, VersionUnknown] = {}


def why_unknown(executable: str | None) -> VersionUnknown:
    """The reason of the latest version check, without asking again."""
    return _WHY_UNKNOWN.get(os.path.realpath(executable), NO_ANSWER) if executable else NO_ANSWER


def _describe_missing_version(info: ToolInfo) -> VersionUnknown:
    if info.returncode is None:
        if info.error.startswith(subprocess.TimeoutExpired.__name__):
            return NO_ANSWER
        return VersionUnknown("CodeQL could not be started for the version check "
                              f"({info.error[:200] or 'no reason given'}). "
                              "Check the installation and run again")
    return VersionUnknown(
        "CodeQL answered the version check, but the answer was not understood "
        f"(exit code {info.returncode}). Check the installation with 'codeql version'")


def parse_version_output(stdout: str, stderr: str) -> str | None:
    """Prefer named CodeQL banners; support unambiguous bare-version wrappers."""
    banners: set[tuple[int, int, int]] = set()
    bare: set[tuple[int, int, int]] = set()
    for stream in (stdout, stderr):
        if not isinstance(stream, str) or len(stream) >= _MAX_VERSION_TEXT_CHARS:
            return None
        for line in stream.splitlines():
            line = line.strip()
            if line.startswith(_BANNER):
                release = version_tuple(line.removeprefix(_BANNER).removesuffix("."))
                if release is None:
                    return None
                banners.add(release)
        text = stream.strip()
        if _BARE_RELEASE.fullmatch(text):
            release = version_tuple(text)
            if release is not None:
                bare.add(release)
    versions = banners if banners else bare
    return ".".join(map(str, next(iter(versions)))) if len(versions) == 1 else None


def _run_in_sandbox(executable: str, command: list[str], *, timeout: float,
                    **_options) -> subprocess.CompletedProcess:
    """Start *command* with the limits of every other CodeQL run.

    It can read its own installation, write a temporary folder and use no
    network. The sandbox chooses the environment and the working folder.
    """
    from core.sandbox import SandboxSetupError, run
    from core.sandbox.python_paths import python_runtime_tool_paths
    from .tool_paths import codeql_tool_paths
    try:
        with scratch_dir("raptor-codeql-version-") as scratch:
            return run(
                command, block_network=True, output=str(scratch), restrict_reads=True,
                tool_paths=list(dict.fromkeys(
                    codeql_tool_paths(executable) + python_runtime_tool_paths())),
                cwd=str(scratch), capture_output=True, text=True, timeout=timeout)
    except SandboxSetupError as exc:
        # The sandbox could not be built, so CodeQL did not run. The version is
        # simply unknown (queries then fall back to conservative selection); the
        # same failure surfaces loudly at the real database build. It is never a
        # reason to read the version outside the sandbox. OSError is what the
        # probe and read_codeql_version already treat as "unavailable".
        raise OSError(str(exc)) from exc


def read_codeql_version(executable: str) -> str | None:
    """The CLI's version, or ``None`` if it is unknown, which is not "too old".

    An answer is remembered for this process and this exact file.
    """
    try:
        resolved = shutil.which(executable)
        if resolved is None:
            return None
        command = temporary_command([os.path.realpath(resolved), "version"], scoped=True)
        # The existing probe interface accepts a program plus argv. When a
        # temporary-directory wrapper is needed, probe that trusted wrapper
        # with the pinned CodeQL executable retained in its argument list.
        info = probe_patiently(
            command[0], args=tuple(command[1:]), executable=resolved,
            run=functools.partial(_run_in_sandbox, resolved))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        logger.warning("CodeQL version probe unavailable: %s", type(exc).__name__)
        _WHY_UNKNOWN[os.path.realpath(executable)] = VersionUnknown(
            f"CodeQL could not be started for the version check ({type(exc).__name__}). "
            "Check the installation and run again")
        return None
    if info is None:
        return None
    version = parse_version_output(info.stdout, info.stderr) if info.returncode == 0 else None
    if version is None:
        _WHY_UNKNOWN[os.path.realpath(resolved)] = _describe_missing_version(info)
    return version


def listed_languages(executable: str) -> frozenset[str] | None:
    """The languages that the CLI has an extractor for; ``None`` without a usable answer."""
    question = ("resolve", "languages")

    def ask(timeout: float) -> ToolInfo:
        try:
            done = subprocess.run([executable, *question], capture_output=True, text=True,
                                  timeout=timeout, check=False, env=RaptorConfig.get_safe_env())
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return ToolInfo(name="codeql", path=executable, args=question,
                            error=f"{type(exc).__name__}: {exc}")
        return ToolInfo(name="codeql", path=executable, args=question,
                        returncode=done.returncode, stdout=done.stdout or "", stderr=done.stderr or "")

    info = ask_patiently(executable, question, ask)
    if info is None or info.returncode != 0:
        return None
    # Lines look like: "rust (/path/to/extractor)"
    return frozenset(re.findall(r"^[ \t]*([a-z][\w+-]*)[ \t]*\(", info.stdout, re.MULTILINE)) or None


def build_free_option_refused(executable: str | None) -> bool:
    """Whether the CLI itself says that it does not know ``--build-mode=none``.

    For a CLI whose version is unknown. The question is asked in an empty folder
    and never names the scanned project, so nothing in a project can influence the
    answer. ``False`` means "known, or no answer": then use the option, and an
    old CLI refuses the real command too. Whether the CLI knows the option does
    not depend on the language, so it is asked once and for a fixed one.
    """
    if executable is None:
        return False
    option = "--build-mode=none"
    try:
        resolved = shutil.which(executable)
        if resolved is None:
            return False
        # The source folder does not exist: a CLI that knows the option stops there.
        command = temporary_command(
            [os.path.realpath(resolved), "database", "create", option,
             "--language=cpp", "--source-root=none", "db"], scoped=True)
        info = probe_patiently(
            command[0], args=tuple(command[1:]), executable=resolved,
            run=functools.partial(_run_in_sandbox, resolved),
            answered=lambda info: info.returncode in (0, 2), attempts=1)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        logger.warning("CodeQL option check unavailable: %s", type(exc).__name__)
        return False
    return _refuses(info, option)


def _refuses(info: ToolInfo | None, option: str) -> bool:
    if info is None or info.returncode != 2:
        return False
    names = {f"Unknown option: '{option}'", f"Unknown option: '{option.partition('=')[0]}'"}
    return any(line.strip() in names for line in info.stderr.splitlines())
