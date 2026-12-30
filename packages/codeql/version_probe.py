"""One CodeQL version reader for compatibility checks and database metadata."""

import functools
import os
import re
import shutil
import subprocess

from core.logging import get_logger

from core.analysis.rule_versions import version_tuple
from core.run.toolprobe import probe
from .temp_env import temporary_command

logger = get_logger()

_BANNER = "CodeQL command-line toolchain release "
_BARE_RELEASE = re.compile(r"v?[0-9]{1,6}\.[0-9]{1,6}(?:\.[0-9]{1,6})?")
_MAX_VERSION_TEXT_CHARS = 64 * 1024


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
    from core.run.scratch import scratch_dir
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
    """Read a fresh version with bounded retained text and parsing input."""
    try:
        resolved = shutil.which(executable)
        if resolved is None:
            return None
        command = temporary_command([os.path.realpath(resolved), "version"], scoped=True)
        # The existing probe interface accepts a program plus argv. When a
        # temporary-directory wrapper is needed, probe that trusted wrapper
        # with the pinned CodeQL executable retained in its argument list.
        info = probe(command[0], args=tuple(command[1:]), timeout=30,
                     run=functools.partial(_run_in_sandbox, resolved))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        logger.warning("CodeQL version probe unavailable: %s", type(exc).__name__)
        return None
    if info is None or info.returncode != 0:
        return None
    return parse_version_output(info.stdout, info.stderr)
