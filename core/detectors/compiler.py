"""Sandboxed compiler invocation followed by Python diagnostic parsing.

Callers supply the sandbox runner and trusted parser. They retain toolchain
selection, command construction, caching and evidence policy: diagnostics from
an unsuccessful compile must never become findings or refutations.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
import subprocess
from typing import Any

from core.run.scratch import scratch_dir
from core.config import RaptorConfig

from .pipeline import Detector, DetectorResult, Stage, StageResult, run_detector


class CompilerDiagnosticError(ValueError):
    """Compiler output is unavailable or cannot establish a diagnostic census."""


# Per-stream capture ceiling for the sandboxed compiler run. Diagnostics
# over a single TU stay far below this; a hostile repo that makes the
# compiler emit more (e.g. macro-expanded messages) is otherwise held
# unbounded in memory before the raw_limit slice applies.
_MAX_CAPTURE_BYTES = 64_000_000


# What a user reads when the sandbox kept only the start of the diagnostics.
DIAGNOSTICS_CUT = (
    "the compiler printed more warnings than RAPTOR can keep, so some are "
    "missing; review this file by hand"
)


class CompilerExecutionError(CompilerDiagnosticError):
    """Well-formed diagnostics report an unsuccessful compiler execution."""


class CompilerInvocationError(Exception):
    """Distinguish tool invocation failures from parser/analysis failures."""

    def __init__(self, error: Exception):
        super().__init__(str(error))
        self.error = error


@dataclass(frozen=True)
class CompilerRequest:
    command: tuple[str, ...]
    target: Path
    timeout: int
    caller_label: str
    scratch_prefix: str
    parse: Callable[[Path, str], list[dict[str, Any]]]
    scratch_root: str | None = None
    raw_limit: int = 0
    analyze: Callable[[dict[str, Any], Path], Any] | None = None
    # False when the compiler writes its diagnostics to a file: stderr then
    # holds nothing that ``parse`` reads.
    diagnostics_on_stderr: bool = True


@dataclass
class CompilerAnalysis:
    request: CompilerRequest | None
    sandbox_run: Callable[..., Any] | None
    record: dict[str, Any] | None = None
    result: Any = None
    _resources: ExitStack = field(default_factory=ExitStack, repr=False)
    _workdir: Path | None = field(default=None, repr=False)
    _returncode: int = field(default=0, repr=False)
    _stderr: str = field(default="", repr=False)
    _output_cut: bool = field(default=False, repr=False)


def _prepare(state: CompilerAnalysis) -> StageResult:
    request = state.request
    assert request is not None
    state._workdir = state._resources.enter_context(
        scratch_dir(request.scratch_prefix, dir=request.scratch_root),
    )
    return StageResult()


def _invoke(state: CompilerAnalysis) -> StageResult:
    request = state.request
    assert request is not None
    assert state._workdir is not None and state.sandbox_run is not None
    from core.sandbox._capture import capture_truncated
    try:
        proc = state.sandbox_run(
            list(request.command),
            block_network=True,
            restrict_reads=True,
            target=str(request.target),
            output=str(state._workdir),
            cwd=str(state._workdir),
            capture_output=True,
            text=True,
            timeout=request.timeout,
            caller_label=request.caller_label,
            # The launcher-owned TMPDIR can be read-only in this child.
            # Steer only this invocation into its already-owned writable
            # output; preserve the original safe env and target isolation.
            env={**RaptorConfig.get_safe_env(),
                 "TMPDIR": str(state._workdir),
                 "TEMP": str(state._workdir), "TMP": str(state._workdir)},
            env_caller_filtered=True,
            max_capture_bytes=_MAX_CAPTURE_BYTES,
        )
    except (subprocess.SubprocessError, OSError, ValueError, TypeError) as exc:
        raise CompilerInvocationError(exc) from exc

    state._returncode = proc.returncode
    state._stderr = proc.stderr or ""
    state._output_cut = request.diagnostics_on_stderr and capture_truncated(proc)[1]
    # Even a failed compile needs parsing for its diagnostic error message.
    # The parse stage records the execution failure before any consumer runs.
    return StageResult()


def _parse(state: CompilerAnalysis) -> StageResult:
    assert state._workdir is not None
    request = state.request
    assert request is not None
    try:
        diags = request.parse(state._workdir, state._stderr)
    except CompilerExecutionError:
        if state._returncode == 0:
            raise
        # A failed compile can mark its SARIF invocation unsuccessful.
        # Preserve the owned process exit; no diagnostic evidence or analysis
        # may be produced from that run.
        diags = []
    except CompilerDiagnosticError as exc:
        if state._returncode >= 0:
            if state._output_cut:
                raise CompilerDiagnosticError(DIAGNOSTICS_CUT) from exc
            raise
        # Signal death can leave empty or truncated structured output.
        # Preserve the return code so callers classify transport failure.
        diags = []
    state.record = {
        "returncode": state._returncode,
        "diags": diags,
        "raw": state._stderr[:max(0, request.raw_limit)],
    }
    if state._output_cut:
        # The diagnostics are real, but silence is not evidence.
        state.record["output_cut"] = True
    if state._returncode != 0:
        return StageResult("error", f"compiler exited {state._returncode}")
    return StageResult()


def _analyze(state: CompilerAnalysis) -> StageResult:
    assert state.record is not None and state._workdir is not None
    request = state.request
    assert request is not None
    if request.analyze is not None:
        state.result = request.analyze(state.record, state._workdir)
    return StageResult()


DETECTOR = Detector(
    "compiler-diagnostics", "1",
    (Stage("prepare", _prepare), Stage("invoke", _invoke), Stage("parse", _parse),
     Stage("analyze", _analyze)),
)


def run_compiler_analysis(
    request: CompilerRequest, sandbox_run: Callable[..., Any],
) -> DetectorResult[CompilerAnalysis]:
    """Parse while scratch is live; propagate exceptions after closing it.

    Exceptions stay uncaught so the caller's cache cannot retain a transient
    timeout or invocation failure. Ordinary nonzero exits carry an error record
    that audit can memoize without granting it evidentiary authority.
    """
    state = CompilerAnalysis(request, sandbox_run)
    try:
        with state._resources:
            return run_detector(DETECTOR, state)
    finally:
        state._stderr = ""
        state.request = None
        state.sandbox_run = None
