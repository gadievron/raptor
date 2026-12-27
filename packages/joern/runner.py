"""Joern CPG runner — build graphs, execute queries, parse results.

Follows the packages/coccinelle/runner.py pattern: subprocess-based,
sandbox-first, injectable runner for testing.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import math
import os
import re
import signal
import stat
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from core.atomic_fs import rmtree_hardened
from core.run.scratch import keepalive_register, keepalive_unregister

from core.analysis._joern_lines import (
    FLOW_RECORD_CHUNK_CHARS,
    MarkerChunkAssembler,
    parse_marker_records,
    strip_ansi,
)
from core.atomic_fs.fs_lock import (
    _CONTENTION_ERRNOS,
    _artifact_lock_path,
    artifact_lock,
    validate_lock_fd,
)

try:
    import fcntl
    _HAS_FCNTL = True
except ImportError:  # non-POSIX: artifact_lock(required=True) refuses builds there too
    _HAS_FCNTL = False

from .escaping import escape_scala_string, validate_substitution_value
from .heap_ledger import heap_admission, reservation_fds, reservation_paths
from .models import FlowStep, JoernCPG, JoernMethodSummary, JoernResult, TaintFlow
from .prereqs import _joern_parse_path, _joern_path, joern_tool_paths
from .tunables import sandbox_cpu_limits
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

logger = logging.getLogger(__name__)

_JOERN_PARSE_BIN = "joern-parse"

_QUERY_MAX_LEN = 4096

# ADVISORY defence-in-depth, not a security boundary: the check is
# purely textual, so string concatenation ("Process" + "Builder") or
# any reflection primitive outside the list slips through — and the
# validated query executes in the UNSANDBOXED joern --server JVM
# (netns hides only the network; the JVM keeps full user-privilege
# filesystem access). The real contract is that every in-tree query
# author composes from static templates whose slots go through
# escaping.validate_substitution_value (identifier/qualified-name
# only) —
# never pass composed or LLM-authored text to run_query()/query(),
# with or without validate=True.
_DANGEROUS_QUERY_PATTERNS = re.compile(
    r"java\.io\b|java\.nio\b|scala\.io\b"
    r"|java\.net\b|scala\.sys\b"
    # ProcessBuilder is matched in call/constructor form only: the
    # bare name also appears as quoted sink-name DATA in rendered
    # sweep queries (the curated Kotlin profile names the
    # java.lang.ProcessBuilder sink), and the bare-name match
    # blocked every Kotlin sweep. `"ProcessBuilder")` — a string
    # literal in a name list — has `"` after the name and passes;
    # `new ProcessBuilder(...)` / `ProcessBuilder(...)` still match.
    r"|Runtime\.exec|ProcessBuilder\s*\(|sys\.process"
    r"|Class\.forName|getDeclaredMethod|getDeclaredField"
    r"|getRuntime|loadClass|getMethod\b|getConstructor"
    r"|newInstance|MethodHandles|defineClass|setAccessible",
    re.IGNORECASE,
)

def _validate_query(query: str, *, check_length: bool = True) -> str | None:
    """Validate a query string. Returns error message or None if clean."""
    if check_length and len(query) > _QUERY_MAX_LEN:
        return f"query exceeds {_QUERY_MAX_LEN}-char cap ({len(query)})"
    m = _DANGEROUS_QUERY_PATTERNS.search(query)
    if m:
        return f"query contains blocked pattern: {m.group()}"
    return None


#: The one Scala-side escape helper for CPG text interpolated into a
#: JSON-string record context (``MARKER:{json}`` lines). Order matters:
#: backslash before quote. ``\r`` is stripped; ``\n`` and every
#: remaining C0 control char (tab included — strict ``json.loads``
#: rejects ALL raw control chars) plus U+0085/U+2028/U+2029 (Python
#: ``str.splitlines`` splits on these before any parsing) flatten to
#: single spaces so each record stays one line. Kept on ONE line so
#: the quote-escape and newline-escape stay visibly paired. Generated
#: queries embed this constant; the ``queries/*.sc`` files carry the
#: identical line (drift-guarded by tests/test_template_json_escaping).
SCALA_JSON_ESC_DEF = r'''def jsonEsc(v: String): String = v.replace("\\", "\\\\").replace("\"", "\\\"").replace("\r", "").replace("\n", " ").flatMap(c => if (c.toInt < 0x20 || c.toInt == 0x85 || c.toInt == 0x2028 || c.toInt == 0x2029) " " else c.toString)'''

#: The one Scala-side record emitter for ``JOERN_FLOW`` lines. A record
#: whose ``[...]`` payload fits ``FLOW_RECORD_CHUNK_CHARS`` emits as the
#: classic single ``JOERN_FLOW:[...]`` line; a longer record emits as
#: ordered ``JOERN_FLOW_PART:<i>/<n>/<len>:<fragment>`` lines that the
#: parser (``core.analysis._joern_lines.MarkerChunkAssembler``)
#: reassembles before JSON parsing — one overlong line used to be
#: wrapped/truncated by REPL rendering caps, every fragment then failed
#: per-line parsing, and the record was dropped. ``len`` is the
#: fragment's exact length in Unicode CODE POINTS
#: (``codePointCount``), never UTF-16 code units: the parse side is
#: Python, whose ``len()`` counts code points, so declaring units
#: would spuriously drop every chunked record carrying a non-BMP
#: character (Scala ``String.length`` counts an astral char as 2).
#: The cut steps back one unit when it would bisect a surrogate pair
#: (``isHighSurrogate`` at the boundary): a split pair becomes two
#: lone surrogates that the JVM stdout encoder replaces independently
#: (one unit AND one code point each), which passes a naive length
#: check and silently corrupts the reassembled record.
#: jsonEsc has already flattened every line-break class out of record
#: text, so fragments never split across transcript segments. Kept on
#: ONE line, mirrored byte-identically into ``queries/*.sc``
#: (drift-guarded by tests/test_flow_chunk_transport.py).
SCALA_FLOW_EMIT_DEF = (
    r'''def flowRecordLines(steps: String): List[String] = { val rec = "[" + steps + "]"; if (rec.length <= __CHUNK__) List("JOERN_FLOW:" + rec) else { val ps = List.unfold(0) { s => if (s >= rec.length) None else { val c = math.min(s + __CHUNK__, rec.length); val e = if (c < rec.length && Character.isHighSurrogate(rec.charAt(c - 1))) c - 1 else c; Some((rec.substring(s, e), e)) } }; ps.zipWithIndex.map { case (p, i) => "JOERN_FLOW_PART:" + (i + 1) + "/" + ps.size + "/" + p.codePointCount(0, p.length) + ":" + p } } }'''
    .replace("__CHUNK__", str(FLOW_RECORD_CHUNK_CHARS))
)


#: Per-thread pin for the default sandbox runner. The default seam
#: below re-resolves ``core.sandbox.run`` at every call, so a spawn
#: made from a thread that outlives its submitter (the audit joern
#: presweep) picks up whatever is globally live at SPAWN time — a
#: transient process-wide patch of ``core.sandbox.run`` (test
#: fixtures monkeypatch that seam) then silently steers a background
#: build it never targeted. Submitters resolve the runner once via
#: :func:`resolve_sandbox_runner` and pin it in the worker with
#: :func:`bound_sandbox_runner`; an explicit ``subprocess_runner``
#: argument still wins (the pin only replaces DEFAULT resolution).
_thread_bound_runner = threading.local()


def resolve_sandbox_runner() -> Callable[..., Any]:
    """Resolve the default sandbox runner NOW, in the calling thread.

    Submit-time companion to :func:`bound_sandbox_runner`: a caller
    handing joern work to a background thread resolves the runner
    while its own context is authoritative, then pins that resolution
    for the worker. Raises exactly like the default seam (fail-closed
    ``SandboxUnavailableError`` without the explicit opt-out).
    """
    return _default_sandbox_runner()


@contextlib.contextmanager
def bound_sandbox_runner(runner: Callable[..., Any]) -> Iterator[None]:
    """Pin *runner* as the CURRENT thread's default sandbox runner.

    Scoped and re-entrant: restores the previous pin (or none) on
    exit. Other threads are unaffected.
    """
    prev = getattr(_thread_bound_runner, "runner", None)
    _thread_bound_runner.runner = runner
    try:
        yield
    finally:
        _thread_bound_runner.runner = prev


def _default_sandbox_runner():
    """Return the default sandbox runner for subprocess calls.

    A thread-pinned runner (:func:`bound_sandbox_runner`) wins over
    live resolution — see ``_thread_bound_runner``.

    Fail-closed: when ``core.sandbox`` cannot be imported this raises
    ``core.run.sandbox_policy.SandboxUnavailableError`` instead of
    silently degrading to bare ``subprocess.run`` (joern parses
    untrusted source; its CPG frontends are a code-execution surface).
    Operators on hosts without sandbox support can explicitly opt in
    via ``RAPTOR_ALLOW_UNSANDBOXED_TOOLS=1`` (loud warning +
    security-event emission).
    """
    bound = getattr(_thread_bound_runner, "runner", None)
    if bound is not None:
        return bound
    try:
        from core.sandbox import run as sandbox_run
        return sandbox_run
    except ImportError as exc:
        from core.run.sandbox_policy import require_sandbox_or_optout
        require_sandbox_or_optout("joern (CPG build / query runner)", exc)

        def _unsandboxed_run(cmd, **kwargs):
            # The opt-out waives the sandbox, never environment
            # hygiene: joern parses untrusted source, and the bare
            # subprocess.run fallback handed it the operator's FULL
            # environment (tokens, GIT_* overrides). The stall-monitor
            # twin already uses the sanitised env.
            try:
                from core.config import RaptorConfig
                kwargs.setdefault("env", RaptorConfig.strip_target_exec_markers(RaptorConfig.get_safe_env()))
            except ImportError:
                pass
            output = kwargs.pop("output", None)
            if output is not None:
                kwargs.setdefault("cwd", output)
            for key in ("target", "block_network", "tool_paths", "limits", "readable_paths",
                        "restrict_reads"):
                kwargs.pop(key, None)
            return subprocess.run(cmd, **kwargs)

        _unsandboxed_run._raptor_unsandboxed = True
        return _unsandboxed_run


_STALL_CALIBRATION_FILES = 10
_STALL_MULTIPLIER = 3
_STALL_FLOOR_S = 30
# Watchdog poll cadence. Small enough that a kill lands within ~1s of
# the threshold being crossed, large enough to cost nothing.
_STALL_POLL_INTERVAL_S = 1.0


# Cumulative transcript budget per drained child stream (measured in
# characters of the text-mode pipe ≈ bytes for joern's ASCII-dominant
# output). Not smaller: a legitimate joern-parse over a large repo
# emits megabytes of diagnostics, and the language-detection scan on
# the transcript needs the real signal — a tight cap would drop it.
# Not larger: the transcript is held in parent memory for the whole
# build, and a hostile codebase can drive the CPG frontends into
# multi-GB diagnostic chatter (the per-record parse downstream is
# bounded; the raw transcript was not). Matches the semgrep output
# budget.
_MAX_STREAM_CHARS = 128 * 1024 * 1024

_STREAM_TRUNCATION_MARKER = "[raptor: stream transcript truncated]"


def _drain_stream(stream, chunks: list[str],
                  max_chars: int = _MAX_STREAM_CHARS) -> None:
    """Incrementally read a child's pipe so it can never block on a
    full OS pipe buffer; keeps partial output if the child is killed.

    Keeps at most ``max_chars`` of transcript: past the budget a
    truncation marker is recorded and subsequent lines are discarded —
    but the pipe keeps being READ, so the child still cannot block on
    a full pipe buffer."""
    if stream is None:
        return
    kept = 0
    truncated = False
    try:
        for line in stream:
            if truncated:
                continue
            kept += len(line)
            if kept > max_chars:
                truncated = True
                chunks.append("\n" + _STREAM_TRUNCATION_MARKER + "\n")
                logger.warning(
                    "child stream transcript exceeded %d chars; "
                    "discarding the rest (still draining the pipe)",
                    max_chars,
                )
                continue
            chunks.append(line)
    except (OSError, ValueError):
        pass


def _kill_build_group(proc: subprocess.Popen) -> bool:
    """Signal only an owned, unreaped parser group; retry a busy reap lock."""
    from .server import _POPEN_TYPE, _signal_owned_group
    if isinstance(proc, _POPEN_TYPE):
        return _signal_owned_group(proc, signal.SIGKILL)
    # Injected test handles have no kernel group identity to address.
    with contextlib.suppress(OSError):
        proc.kill()
        return True
    return False


class _StallMonitor:
    """Monitor joern-parse stderr for per-file progress and kill on stall.

    Measures wall clock of the first N files, then sets a stall threshold
    of max(p90 * 3, 30s). Once calibrated, a watchdog thread
    (:meth:`watch`) kills the subprocess when NO progress line has
    arrived for a full threshold window.

    The kill decision lives on a timer, not in the stderr reader loop:
    a per-line check only ever runs when the next line ARRIVES — i.e.
    after the allegedly stalled file already finished (killing a
    healthy build retroactively), and never during a genuine hang,
    where no line arrives to trigger it. A pre-calibration hang (fewer
    than N progress lines, then silence) has no threshold yet and is
    covered by the caller's overall ``proc.wait(timeout)``.
    """

    def __init__(
        self,
        proc: subprocess.Popen,
        on_progress: Callable | None = None,
    ) -> None:
        self._proc = proc
        self._on_progress = on_progress
        self._file_times: list[float] = []
        self._threshold: float | None = None
        self._last_progress = time.monotonic()
        self._total_files = 0
        self._killed = False
        self._stderr_lines: list[str] = []
        # Cumulative transcript size — same hostile-chatter bound as
        # _drain_stream (_MAX_STREAM_CHARS); progress parsing is never
        # capped, only the retained transcript.
        self._stderr_chars = 0
        # Set when the reader hits EOF / the build exits — lets the
        # watchdog stop promptly without polling the process table.
        self._done = threading.Event()

    def run(self) -> None:
        """Read stderr line by line, track file processing times."""
        try:
            if self._proc.stderr is None:
                return
            for raw_line in self._proc.stderr:
                line = raw_line.strip()
                if not line:
                    continue
                if self._stderr_chars <= _MAX_STREAM_CHARS:
                    self._stderr_chars += len(line)
                    if self._stderr_chars > _MAX_STREAM_CHARS:
                        # Transcript budget reached: record the cut,
                        # keep reading — stall detection must go on.
                        self._stderr_lines.append(
                            _STREAM_TRUNCATION_MARKER)
                    else:
                        self._stderr_lines.append(line)

                if self._is_file_progress(line):
                    now = time.monotonic()
                    elapsed = now - self._last_progress
                    self._total_files += 1

                    if self._total_files <= _STALL_CALIBRATION_FILES:
                        self._file_times.append(elapsed)
                        if self._total_files == _STALL_CALIBRATION_FILES:
                            self._calibrate()

                    # Float assignment is atomic under the GIL; the
                    # watchdog reads it without a lock.
                    self._last_progress = now
                    if self._on_progress:
                        self._on_progress(
                            f"Joern CPG: {self._total_files} files processed"
                        )
        finally:
            self._done.set()

    def watch(self) -> None:
        """Kill the build when progress stops for a threshold window.

        Runs in its own thread alongside :meth:`run`. Exits when the
        reader reaches EOF (build finished or was killed).
        """
        while not self._done.wait(_STALL_POLL_INTERVAL_S):
            threshold = self._threshold
            if threshold is None:
                continue  # still calibrating
            elapsed = time.monotonic() - self._last_progress
            if elapsed > threshold:
                logger.warning(
                    "Joern CPG build stalled after %d files "
                    "(no progress for %.1fs > %.1fs threshold)",
                    self._total_files, elapsed, threshold,
                )
                if _kill_build_group(self._proc):
                    self._killed = True
                    return

    def _calibrate(self) -> None:
        if len(self._file_times) < 2:
            self._threshold = _STALL_FLOOR_S
            return
        sorted_times = sorted(self._file_times)
        p90_idx = int(len(sorted_times) * 0.9) - 1
        p90 = sorted_times[max(0, min(p90_idx, len(sorted_times) - 1))]
        self._threshold = max(p90 * _STALL_MULTIPLIER, _STALL_FLOOR_S)
        logger.debug(
            "Joern stall threshold calibrated: p90=%.2fs, threshold=%.1fs",
            p90, self._threshold,
        )

    @staticmethod
    def _is_file_progress(line: str) -> bool:
        low = line.lower()
        return (
            "parsing" in low
            or "processing" in low
            or "analyzing" in low
            or line.endswith((".c", ".cpp", ".h", ".py", ".java", ".js"))
        )

    @property
    def was_killed(self) -> bool:
        return self._killed

    @property
    def stderr_output(self) -> str:
        return "\n".join(self._stderr_lines)


# ─── compile_commands.json → c2cpg frontend args ─────────────────────
#
# The c2cpg frontend resolves #include and macros from what it is told
# on the command line; without the build's -I/-D flags it silently
# misses build-configured code. A target's compile_commands.json (when
# the operator built the target) carries those flags — but the file
# ships with the SCANNED REPO, so its contents are untrusted: only
# -D/-U and -I tokens are extracted, values are charset-allowlisted,
# include dirs must resolve to existing directories inside the target
# root, and counts are capped. c2cpg's own --compilation-database mode
# is deliberately not used — it would hand the untrusted file to the
# frontend wholesale (file lists, arbitrary flags).
#
# c2cpg exposes only --define and --include (no -U / -std equivalents,
# verified against c2cpg --help), so -U participates in the
# config-dependent conflict rule (a name both defined and undefined
# across TUs is dropped, mirroring core/build/macro_config.py) but is
# never emitted.

_CC_DB_NAME = "compile_commands.json"
# Search order mirrors the binary-oracle auto-detect build dirs that
# plausibly hold a cmake/bear-generated database. First match wins.
_CC_SEARCH_SUBDIRS = ("", "build", "builddir", "out", "Debug", "Release")
_CC_MAX_BYTES = 32 * 1024 * 1024
# Entry budget, both directions: RAISING it tokenises more TUs per run
# (each entry is a bounded token walk; entry count is target-derived,
# so a hostile database must not buy unbounded parse time — the OUTPUT
# is already bounded by _CC_MAX_DEFINES/_CC_MAX_INCLUDES regardless).
# LOWERING it misses config flags on ordinary databases. When it
# binds, the budget is spread EVENLY across the database — index-based
# even selection that fills the budget EXACTLY — rather than taking
# the first N (cmake emits entries in directory order, so a prefix
# slice reads one subsystem's flags; a ~25k-TU kernel database would
# contribute only its first corner), and the selection ratio is
# disclosed with a warning.
_CC_MAX_ENTRIES = 2000
_CC_MAX_TOKENS_PER_ENTRY = 512
_CC_MAX_DEFINES = 64
_CC_MAX_INCLUDES = 32

_CC_DEFINE_NAME_RE = re.compile(r"^\w{1,128}$")
# No quotes, spaces, or shell metacharacters — argv is list-based so
# nothing is shell-evaluated, but a hostile value must not be able to
# smuggle option-shaped or log-forging content into the frontend argv.
_CC_DEFINE_VALUE_RE = re.compile(r"^[\w.\-+/:@,]{1,128}$")


@dataclass(frozen=True)
class FrontendArgs:
    """Sanitized c2cpg frontend flags recovered from compile_commands.json.

    ``defines`` holds ``NAME`` / ``NAME=VALUE`` strings, ``includes``
    absolute directory paths inside the target root. Both are emitted
    verbatim after joern-parse's ``--frontend-args`` separator.
    """

    defines: tuple = ()
    includes: tuple = ()

    def __bool__(self) -> bool:
        return bool(self.defines or self.includes)

    def to_argv(self) -> list:
        """joern-parse argv tail (empty when there is nothing to pass)."""
        if not self:
            return []
        argv = ["--frontend-args"]
        for d in self.defines:
            argv.extend(["--define", d])
        for i in self.includes:
            argv.extend(["--include", i])
        return argv

    def fingerprint(self) -> str:
        """Deterministic short hash for cache keying; empty when empty."""
        if not self:
            return ""
        payload = repr((self.defines, self.includes))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


_EMPTY_FRONTEND_ARGS = FrontendArgs()


def find_compile_commands(target: Path) -> Path | None:
    """First compile_commands.json under the target's build dirs, or None."""
    target = Path(target)
    candidates = [target / sub / _CC_DB_NAME if sub else target / _CC_DB_NAME
                  for sub in _CC_SEARCH_SUBDIRS]
    candidates.extend(sorted(target.glob(f"cmake-build-*/{_CC_DB_NAME}")))
    for c in candidates:
        try:
            if c.is_file():
                return c
        except OSError:
            continue
    return None


def _cc_entry_tokens(entry: dict) -> list:
    """Command tokens for one entry (``arguments`` array preferred,
    ``command`` string shlex-split) — mirrors core/build/macro_config."""
    if isinstance(entry.get("arguments"), list):
        toks = [str(a) for a in entry["arguments"]]
    else:
        cmd = entry.get("command")
        if not isinstance(cmd, str):
            return []
        try:
            toks = shlex.split(cmd)
        except ValueError:
            toks = cmd.split()
    return toks[:_CC_MAX_TOKENS_PER_ENTRY]


def _cc_resolve_include(raw: str, entry_dir: str | None,
                        target_root: Path) -> str | None:
    """Resolve one -I operand to an existing directory inside the target
    root (realpath containment — symlink escapes rejected), else None."""
    if not raw or "\x00" in raw:
        return None
    p = Path(raw)
    if not p.is_absolute():
        base = None
        if isinstance(entry_dir, str) and entry_dir:
            base = Path(entry_dir)
            if not base.is_absolute():
                base = target_root / base
        p = (base or target_root) / p
    try:
        resolved = p.resolve()
        root = target_root.resolve()
        if not resolved.is_dir():
            return None
        resolved.relative_to(root)
    except (OSError, ValueError):
        return None
    return str(resolved)


def discover_frontend_args(target: Path) -> FrontendArgs:
    """Extract sanitized -D/-I flags from the target's compile_commands.json.

    Returns empty FrontendArgs when the database is absent, malformed,
    oversized, or yields nothing that survives sanitization. Never raises.
    """
    target = Path(target)
    db = find_compile_commands(target)
    if db is None:
        return _EMPTY_FRONTEND_ARGS
    from core.json import load_json_bounded
    try:
        # Target-repo file: stat-gated before any read, decoded with
        # errors="replace" so byte-weird but parseable databases still
        # yield flags. Oversize raises JsonBudgetExceededError
        # (a ValueError) after the substrate logs the refusal.
        entries = load_json_bounded(db, max_bytes=_CC_MAX_BYTES)
    except (OSError, ValueError) as exc:
        logger.debug("compile_commands parse failed at %s: %s", db, exc)
        return _EMPTY_FRONTEND_ARGS
    if not isinstance(entries, list):
        return _EMPTY_FRONTEND_ARGS
    if len(entries) > _CC_MAX_ENTRIES:
        n = len(entries)
        # Index-based even selection: exactly the budget, spread over
        # the whole database, first entry always included. (NOT a
        # stride slice — xs[::ceil(n/cap)] under-fills at non-divisible
        # boundaries: n = cap + 1 selects only ~half the budget. Here
        # the exact steps are n/cap > 1 apart, so rounding — which
        # moves each index by < 0.5 — keeps them strictly increasing:
        # cap distinct indices, always.)
        entries = [
            entries[round(i * n / _CC_MAX_ENTRIES)]
            for i in range(_CC_MAX_ENTRIES)
        ]
        logger.warning(
            "compile_commands at %s has %d entries; sampling %d evenly "
            "across the database — macro/include config unique to "
            "unsampled TUs is not recovered",
            db, n, len(entries),
        )

    defines: dict = {}
    undefined: set = set()
    conflict: set = set()
    includes: list = []
    seen_includes: set = set()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entry_dir = entry.get("directory")
        tokens = _cc_entry_tokens(entry)
        i = 0
        n = len(tokens)
        while i < n:
            tok = tokens[i]
            name = val = inc = None
            is_undef = False
            if tok in ("-D", "-U", "-I", "-isystem") and i + 1 < n:
                i += 1
                operand = tokens[i]
                if tok == "-D":
                    name, _, val = operand.partition("=")
                elif tok == "-U":
                    name, is_undef = operand, True
                else:
                    inc = operand
            elif tok.startswith("-D") and len(tok) > 2:
                name, _, val = tok[2:].partition("=")
            elif tok.startswith("-U") and len(tok) > 2:
                name, is_undef = tok[2:], True
            elif tok.startswith("-I") and len(tok) > 2:
                inc = tok[2:]
            elif tok.startswith("-isystem") and len(tok) > 8:
                inc = tok[8:]
            i += 1

            if inc is not None:
                resolved = _cc_resolve_include(inc, entry_dir, target)
                if resolved and resolved not in seen_includes:
                    seen_includes.add(resolved)
                    includes.append(resolved)
                continue
            if name is None or not _CC_DEFINE_NAME_RE.match(name):
                continue
            if is_undef:
                if name in defines:
                    conflict.add(name)
                undefined.add(name)
                continue
            if val and not _CC_DEFINE_VALUE_RE.match(val):
                continue
            if name in undefined:
                conflict.add(name)
            defines[name] = val or ""

    # A name both defined and undefined across TUs is config-dependent
    # project-wide — drop it rather than pick a side.
    for name in conflict:
        defines.pop(name, None)

    define_strs = sorted(
        name if not val else f"{name}={val}"
        for name, val in defines.items()
    )
    if len(define_strs) > _CC_MAX_DEFINES:
        logger.info("compile_commands at %s: capping defines %d → %d",
                    db, len(define_strs), _CC_MAX_DEFINES)
        define_strs = define_strs[:_CC_MAX_DEFINES]
    if len(includes) > _CC_MAX_INCLUDES:
        logger.info("compile_commands at %s: capping includes %d → %d",
                    db, len(includes), _CC_MAX_INCLUDES)
        includes = includes[:_CC_MAX_INCLUDES]

    fa = FrontendArgs(defines=tuple(define_strs), includes=tuple(includes))
    if fa:
        logger.info(
            "joern c2cpg frontend args from %s: %d defines, %d includes",
            db, len(fa.defines), len(fa.includes),
        )
    return fa


def _failed_build_cpg(cpg_path: Path, target: Path) -> JoernCPG:
    """Failure-path result: never leave a partial cpg.bin behind.

    A timeout or stall kill can interrupt joern-parse mid-write.
    flatgraph writes its JSON schema manifest as the FINAL bytes, so a
    truncated file has no parseable tail manifest — and the load-time
    structural probes cannot vouch for such a file. Deleting the
    partial file here (plus ``build_failed`` on the handle) keeps a
    killed build from being manifested as a fresh cache entry and
    served as a permanent cache hit on every later run.
    """
    with contextlib.suppress(OSError):
        cpg_path.unlink(missing_ok=True)
    return JoernCPG(path=cpg_path, target=target, build_failed=True)


def build_cpg(
    target: Path,
    *,
    languages: set[str] | None = None,
    output_dir: Path | None = None,
    timeout: int = 600,
    subprocess_runner=None,
    on_progress: Callable | None = None,
    heap_mb: int | None = None,
    heap_is_derived: bool = False,
    frontend_args: FrontendArgs | None = None,
    exclude_dirs=(),
) -> JoernCPG:
    """Parse target directory into a Code Property Graph.

    Returns a JoernCPG handle. The CPG is written to output_dir
    (default: tempdir) as a binary file. ``heap_mb`` sets the JVM
    ``-Xms``/``-Xmx`` via the launcher's ``-J`` passthrough, matching
    the query worker's heap flags; ``None`` resolves central tuning defaults.

    ``heap_is_derived``: True when ``heap_mb`` came from the tuning
    derivation rather than an operator. The parse JVM's heap is
    admitted against the host-global ledger for exactly this call's
    duration (:mod:`packages.joern.heap_ledger`): a derived heap may
    be clamped when concurrent sessions have the budget committed;
    an explicit heap registers but is never reduced.

    ``frontend_args``: sanitized c2cpg flags. ``None`` auto-discovers
    from the target's compile_commands.json when the pinned language
    set includes the C frontend; pass ``FrontendArgs()`` to disable.

    ``exclude_dirs``: caller-declared directories (e.g. a run's
    configured output root inside the target) passed to the frontend
    as ``--exclude``. The shared directory-name rule
    (:data:`CPG_EXCLUDE_REGEX`) is always passed as
    ``--exclude-regex`` so the graph's coverage matches the content
    key's file set exactly (key/analysis parity).
    """
    if heap_mb is None:
        from .tunables import JoernTunables
        default = JoernTunables.from_tuning()
        heap_mb, heap_is_derived = default.heap_mb, default.heap_is_derived
    if heap_mb is None:
        raise RuntimeError("Joern parser requires a bounded heap")
    # joern-parse keeps its driver JVM while a frontend JVM uses the
    # forwarded Xmx. Both may reach that ceiling concurrently.
    with heap_admission(heap_mb, derived=heap_is_derived, require_capacity=True,
                        simultaneous_jvms=2) as granted_mb:
        return _build_cpg_admitted(
            target,
            languages=languages,
            output_dir=output_dir,
            timeout=timeout,
            subprocess_runner=subprocess_runner,
            on_progress=on_progress,
            heap_mb=granted_mb,
            frontend_args=frontend_args,
            exclude_dirs=exclude_dirs,
        )


def _build_cpg_admitted(
    target: Path,
    *,
    languages: set[str] | None = None,
    output_dir: Path | None = None,
    timeout: int = 600,
    subprocess_runner=None,
    on_progress: Callable | None = None,
    heap_mb: int | None = None,
    frontend_args: FrontendArgs | None = None,
    exclude_dirs=(),
) -> JoernCPG:
    """Transfer successful private builds; reclaim all failed preparations."""
    owned = None
    identity = None
    if output_dir is None:
        from .client import runtime_base
        owned = Path(tempfile.mkdtemp(prefix="raptor-joern-cpg-", dir=runtime_base())).absolute()
        output_dir = owned
    transferred = False
    cpg = None
    try:
        if owned is not None:
            info = owned.lstat()
            identity = (info.st_dev, info.st_ino)
            keepalive_register(owned)
        cpg = _build_cpg_into(
            target, languages=languages, output_dir=output_dir, timeout=timeout,
            subprocess_runner=subprocess_runner, on_progress=on_progress,
            heap_mb=heap_mb, frontend_args=frontend_args, exclude_dirs=exclude_dirs,
        )
        if owned is not None:
            cpg.owned_dir, cpg.owned_dir_identity = owned, identity
            transferred = not cpg.build_failed and cpg.exists()
        return cpg
    finally:
        if owned is not None and not transferred:
            if _cleanup_owned_cpg_root(owned, identity, preserve_error=sys.exc_info()[0] is not None):
                if cpg is not None:
                    cpg.owned_dir_identity = None


def _build_cpg_into(
    target: Path,
    *,
    languages: set[str] | None = None,
    output_dir: Path,
    timeout: int = 600,
    subprocess_runner=None,
    on_progress: Callable | None = None,
    heap_mb: int | None = None,
    frontend_args: FrontendArgs | None = None,
    exclude_dirs=(),
) -> JoernCPG:
    """:func:`build_cpg`'s body, running under an already-admitted
    heap grant (``heap_mb`` here is the GRANTED -Xmx)."""
    target = Path(target).resolve()
    if not target.is_dir():
        msg = f"target must be a directory: {target}"
        raise ValueError(msg)

    output_dir.mkdir(parents=True, exist_ok=True)
    # Absolute from here on: output_dir feeds joern-parse argv
    # (--output, -J-Djava.io.tmpdir) AND is the cwd pin for the bare
    # spawn lanes below — a caller-relative dir must keep meaning
    # "relative to the CALLER's cwd", not silently re-anchor to the
    # pinned one. (target and the --exclude/--include operands are
    # already resolved on their own paths.)
    output_dir = output_dir.resolve()

    cpg_path = output_dir / "cpg.bin"

    joern_parse = _joern_parse_path() or _JOERN_PARSE_BIN
    heap_flags: list = []
    if heap_mb is not None:
        # Ceiling only — no -Xms pin. Measured: equal Xms/Xmx bought
        # nothing (lazy commit keeps RSS at working-set size), it is
        # boot-fragile at very large values, and the c2cpg frontend
        # child (which inherits this Xmx via the driver's
        # maxMemoryParameter forwarding) never receives Xms anyway.
        heap_flags = [f"-J-Xmx{heap_mb}m"]
    # JEP 519 compact object headers (product in JDK 25): per-object
    # savings compound on the node-dense CPG the parse builds. Guarded
    # JVM-side rather than by probing `java -version` — build_cpg must
    # not spawn raw subprocesses (sandbox-purity contract), and
    # IgnoreUnrecognizedVMOptions makes pre-25 JDKs skip the unknown
    # flag instead of aborting startup. The Ignore flag only applies
    # to flags AFTER it; our own flags are static and test-pinned, so
    # its typo-masking cost is nil here.
    heap_flags.extend([
        "-J-XX:+IgnoreUnrecognizedVMOptions",
        "-J-XX:+UseCompactObjectHeaders",
    ])
    # java.io.tmpdir defaults to a hardcoded /tmp on Linux (TMPDIR is
    # ignored), and the driver's frontend-capture tempfiles (x2cpg
    # stdout/stderr) are cleaned only on clean exit — a killed parse
    # stranded them there. Confine JVM scratch to the build's own
    # output dir instead: the caller owns it (the run-scratch shape
    # is reaper-covered; a persistent cache dir keeps inert extras
    # the loader never reads), and it is the sandbox's declared
    # writable surface on the sandboxed path.
    heap_flags.append(f"-J-Djava.io.tmpdir={output_dir}")
    cmd = [joern_parse, *heap_flags, "--output", str(cpg_path), str(target)]

    if languages:
        cmd.extend(["--language", ",".join(sorted(languages))])

    if frontend_args is None and languages and "c" in languages:
        frontend_args = discover_frontend_args(target)
    if frontend_args:
        # Everything after --frontend-args is passed verbatim to the
        # frontend, so this must be the argv tail.
        cmd.extend(frontend_args.to_argv())
    else:
        cmd.append("--frontend-args")
    # Key/analysis parity: the same exclusion rule that prunes the
    # content-key walk is handed to the frontend. Without it, a
    # subtree the key skips (vendor/, dot-dirs, a declared output
    # root) would still be parsed into the graph — an edit there
    # leaves the key unchanged and every joern-backed check silently
    # evaluates stale code.
    cmd.extend(["--exclude-regex", CPG_EXCLUDE_REGEX])
    for d in sorted(_resolved_exclude_dirs(exclude_dirs)):
        cmd.extend(["--exclude", str(d)])

    extra_env: tuple[str, ...] = ()
    if languages and "csharpsrc" in languages:
        # The csharp frontend's dotnetastgen helper is a .NET binary;
        # the .NET runtime's W^X double-mapping reserves its JIT code
        # heap as a 2 TiB memfd (ftruncate(fd, 2^41)), which ANY
        # finite RLIMIT_FSIZE kills with SIGXFSZ — and the frontend
        # swallows the helper's death and exits 0 with an empty
        # graph. Disabling W^X inside the helper is the only way to
        # keep the sandbox's file-size bound (raising it above 2 TiB
        # would gut the disk-fill limit for the whole build): the
        # helper stays inside the full sandbox (namespaces, landlock,
        # seccomp, no network); only its in-process JIT-page
        # hardening is waived.
        extra_env = ("DOTNET_EnableWriteXorExecute=0",)
    cmd = _jvm_scratch_command(cmd, output_dir, extra_env=extra_env)

    runner = subprocess_runner or _default_sandbox_runner()

    start = time.monotonic()

    if on_progress is not None and subprocess_runner is None:
        if getattr(runner, "_raptor_unsandboxed", False):
            # core.sandbox is unavailable — the stall-monitor's raw
            # Popen is the same trust level as the subprocess.run
            # fallback the non-monitor branch would use.
            return _build_cpg_with_stall_monitor(
                cmd, cpg_path, target, languages, timeout, on_progress,
            )
        # The sandbox API is subprocess.run-shaped (blocking, output
        # captured after exit), so per-file stderr streaming cannot
        # pass through it. Sandboxing joern-parse on untrusted source
        # outranks stall detection: drop the monitor and fall through
        # to the sandboxed build with a coarse progress note.
        on_progress("Joern CPG build running (sandboxed; per-file progress unavailable)")

    try:
        proc = runner(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            pass_fds=reservation_fds(),
            readable_paths=reservation_paths(),
            target=str(target),
            output=str(output_dir),
            block_network=True,
            restrict_reads=True,
            tool_paths=joern_tool_paths(),
            # The sandbox's standing RLIMIT_CPU counts CPU across all
            # JVM threads and can fire long before this wall on large
            # targets — size it to the wall so the wall stays the
            # binding limit (SIGXCPU killed a kernel-scale build at
            # ~1 h inside a 4 h derived wall).
            limits=sandbox_cpu_limits(timeout),
        )
    except TypeError as exc:
        if subprocess_runner is None or "unexpected keyword argument" not in str(exc):
            logger.error("joern-parse sandbox rejected the call: %s", exc)
            return _failed_build_cpg(cpg_path, target)
        try:
            # Runner without the sandbox kwargs (injected stubs, bare
            # subprocess.run). Still pass an explicit cwd: a bare
            # runner inherits the CALLER's cwd, and any cwd-relative
            # write from the launcher/JVM (importCpg drops a
            # `workspace/` copy under the process cwd; observed once
            # as workspace/cpg.bin debris at a repo root) must land
            # in the run-owned output dir, never the directory the
            # caller happened to run from. Mirrors the sandboxed lane
            # above, whose runner defaults cwd to its `output=`.
            proc = runner(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                pass_fds=reservation_fds(),
                cwd=str(output_dir),
            )
        except subprocess.TimeoutExpired:
            logger.warning("joern-parse timed out after %ds", timeout)
            return _failed_build_cpg(cpg_path, target)
        except OSError as e:
            logger.error("joern-parse failed: %s", e)
            return _failed_build_cpg(cpg_path, target)
    except subprocess.TimeoutExpired:
        logger.warning("joern-parse timed out after %ds", timeout)
        return _failed_build_cpg(cpg_path, target)
    except OSError as e:
        logger.error("joern-parse failed: %s", e)
        return _failed_build_cpg(cpg_path, target)

    elapsed = int((time.monotonic() - start) * 1000)

    if proc.returncode != 0:
        logger.warning(
            "joern-parse returned %d: %s",
            proc.returncode,
            proc.stderr[:500] if proc.stderr else "(no stderr)",
        )

    detected_langs: set[str] = set()
    if proc.stdout:
        for line in proc.stdout.splitlines():
            if "language:" in line.lower():
                parts = line.split(":", 1)
                if len(parts) == 2:
                    detected_langs.add(parts[1].strip().lower())

    rejected = _reject_empty_cpg(cpg_path, languages or detected_langs)
    if proc.returncode == 0 and not rejected and not cpg_path.exists():
        # Some frontends lose their helper and still exit 0. That is a
        # language that was not analysed, never one without findings.
        logger.error("joern-parse produced no graph for %s",
                     ",".join(sorted(languages or detected_langs)) or "the target")

    return JoernCPG(
        path=cpg_path,
        target=target,
        languages=languages or detected_langs,
        build_time_ms=elapsed,
        build_failed=proc.returncode != 0 or not cpg_path.exists(),
    )


def _build_cpg_with_stall_monitor(
    cmd: list,
    cpg_path: Path,
    target: Path,
    languages: set[str] | None,
    timeout: int,
    on_progress: Callable,
) -> JoernCPG:
    """Build CPG with real-time stderr monitoring and adaptive stall detection.

    Only used when ``core.sandbox`` is unavailable: this path spawns
    joern-parse with a raw Popen to stream stderr, which cannot be
    routed through the run()-shaped sandbox API. When the sandbox is
    present, ``build_cpg`` keeps the sandbox and drops the monitor.
    """
    try:
        from core.config import RaptorConfig
        safe_env = RaptorConfig.strip_target_exec_markers(RaptorConfig.get_safe_env())
    except ImportError:
        safe_env = None

    start = time.monotonic()
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=safe_env,
            pass_fds=reservation_fds(),
            # Raw Popen inherits the CALLER's cwd — pin it to the
            # build's own output dir (cpg_path's parent, created by
            # build_cpg before cmd assembly) so any cwd-relative
            # write from the launcher/JVM (importCpg drops a
            # `workspace/` copy under the process cwd; observed once
            # as workspace/cpg.bin debris at a repo root) lands in a
            # run-owned directory, never the directory the caller
            # happened to run from. Mirrors the sandboxed lane and
            # the TypeError fallback in build_cpg.
            cwd=str(cpg_path.parent),
            # Own group, so the stall/timeout kills below can address
            # the wrapper-spawned JVM too (see _kill_build_group).
            start_new_session=True,
        )
    except OSError as e:
        logger.error("joern-parse failed to start: %s", e)
        return _failed_build_cpg(cpg_path, target)

    monitor = _StallMonitor(proc, on_progress=on_progress)
    monitor_thread = threading.Thread(
        target=monitor.run, daemon=True, name="joern-stall-monitor",
    )
    monitor_thread.start()
    # Timer-based kill decision — see _StallMonitor.watch: the reader
    # loop cannot detect a stall (no line arrives during one).
    watchdog_thread = threading.Thread(
        target=monitor.watch, daemon=True, name="joern-stall-watchdog",
    )
    watchdog_thread.start()

    # Drain stdout in its own thread. The monitor owns stderr; leaving
    # stdout unread until after exit let a chatty joern-parse fill the
    # ~64KB OS pipe buffer and block in write() — stderr progress then
    # stopped and the stall monitor (or the wait timeout below) killed
    # it, misreported as a joern-parse timeout/stall.
    stdout_chunks: list[str] = []
    stdout_thread = threading.Thread(
        target=_drain_stream,
        args=(proc.stdout, stdout_chunks),
        daemon=True,
        name="joern-stdout-drain",
    )
    stdout_thread.start()

    # Wait for the process without reading its pipes here -- the two
    # drain threads own them. Using proc.communicate() would race with
    # those threads (two unsynchronised consumers per pipe).
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_build_group(proc)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            for pipe in (proc.stdout, proc.stderr, proc.stdin):
                if pipe is not None and not pipe.closed:
                    pipe.close()
            # A SIGKILLed multi-GB JVM can outlive the grace above in
            # kernel-side address-space teardown. Abandoning the handle
            # here left it unobserved (a zombie, or a still-dying JVM
            # nobody waits on) for the parent's lifetime — hand it to
            # the same background reaper stop() uses for this case.
            from .server import _reap_in_background
            _reap_in_background(proc)
        logger.warning("joern-parse timed out after %ds", timeout)
        return _failed_build_cpg(cpg_path, target)

    monitor_thread.join(timeout=5)
    watchdog_thread.join(timeout=5)
    stdout_thread.join(timeout=5)

    stdout = "".join(stdout_chunks)

    elapsed = int((time.monotonic() - start) * 1000)

    if monitor.was_killed:
        logger.warning("joern-parse was killed by stall monitor")
        return _failed_build_cpg(cpg_path, target)

    if proc.returncode != 0:
        stderr_text = monitor.stderr_output
        logger.warning(
            "joern-parse returned %d: %s",
            proc.returncode,
            stderr_text[:500] if stderr_text else "(no stderr)",
        )

    detected_langs: set[str] = set()
    if stdout:
        for line in stdout.splitlines():
            if "language:" in line.lower():
                parts = line.split(":", 1)
                if len(parts) == 2:
                    detected_langs.add(parts[1].strip().lower())

    rejected = _reject_empty_cpg(cpg_path, languages or detected_langs)
    if proc.returncode == 0 and not rejected and not cpg_path.exists():
        # Some frontends lose their helper and still exit 0. That is a
        # language that was not analysed, never one without findings.
        logger.error("joern-parse produced no graph for %s",
                     ",".join(sorted(languages or detected_langs)) or "the target")

    return JoernCPG(
        path=cpg_path,
        target=target,
        languages=languages or detected_langs,
        build_time_ms=elapsed,
        build_failed=not cpg_path.exists(),
    )


def _jvm_scratch_command(
    command: list, directory: Path, extra_env: tuple[str, ...] = (),
) -> list:
    # Set the properties AFTER the generic tool environment scrub so nested
    # JVMs inherit them too. No shell evaluates these assignment arguments.
    from .server import _java_option_value
    from .prereqs import _java_path, _jdk_home
    value = _java_option_value(str(directory))
    java = _java_path()
    if sys.platform == "darwin" and java is None:
        raise RuntimeError("Joern requires a real JDK on macOS; correct JAVA_HOME or PATH")
    runtime = [f"JAVACMD={java}"] if java else []
    home = _jdk_home(java) if java else None
    if home is not None:
        runtime.append(f"JAVA_HOME={home}")
    return ["/usr/bin/env", *runtime, f"_JAVA_OPTIONS=-Djava.io.tmpdir={value} -Duser.home={value}",
            f"TMPDIR={directory}", f"HOME={directory}", *extra_env, *command]


def run_query(
    cpg: JoernCPG,
    query: str,
    *,
    timeout: int = 300,
    subprocess_runner=None,
    validate: bool = True,
    substitutions: dict[str, str] | None = None,
    heap_mb: int | None = None,
    heap_is_derived: bool = False,
) -> JoernResult:
    if heap_mb is None:
        from .tunables import JoernTunables
        default = JoernTunables.from_tuning()
        heap_mb, heap_is_derived = default.heap_mb, default.heap_is_derived
    if heap_mb is None:
        return JoernResult(query=query, errors=["Joern query requires a bounded heap"])
    try:
        with heap_admission(heap_mb, derived=heap_is_derived, require_capacity=True) as granted:
            return _run_query_admitted(cpg, query, timeout=timeout,
                subprocess_runner=subprocess_runner, validate=validate,
                substitutions=substitutions, heap_mb=granted)
    except OSError as error:
        return JoernResult(query=query, errors=[f"Joern query admission failed: {error}"])


def _run_query_admitted(
    cpg: JoernCPG,
    query: str,
    *,
    timeout: int = 300,
    subprocess_runner=None,
    validate: bool = True,
    substitutions: dict[str, str] | None = None,
    heap_mb: int | None = None,
) -> JoernResult:
    """Execute a Joern/CPGQL query against a built CPG.

    query: inline CPGQL string OR path to a .sc script file.
    validate: if True, run query validation before execution.
    substitutions: template-slot markers (e.g. ``__SINK_NAMES__``)
    mapped to replacement text, applied to the script body.
    """
    if cpg.build_failed:
        return JoernResult(query=query, errors=["CPG build failed; graph cannot provide evidence"])
    if not cpg.exists():
        return JoernResult(
            query=query,
            errors=[f"CPG not found: {cpg.path}"],
        )

    joern = _joern_path() or "joern"

    query_path = Path(query)
    try:
        is_script_file = query_path.exists() and query_path.suffix == ".sc"
    except OSError:
        is_script_file = False
    if is_script_file:
        try:
            script_body = query_path.read_text()
        except OSError as e:
            return JoernResult(query=query, errors=[f"cannot read script: {e}"])
    else:
        script_body = query
    for marker, replacement in (substitutions or {}).items():
        script_body = script_body.replace(marker, replacement)

    if validate:
        # Validate what will EXECUTE: the resolved script body with
        # substitutions applied. Pre-fix the check ran on the raw
        # ``query`` argument — for a .sc file that is the filesystem
        # PATH — and substitutions were spliced in afterwards, so
        # neither the body nor any substituted value ever met the
        # blocked-pattern check the ``validate=True`` contract
        # promises. The length cap applies to inline queries only:
        # .sc templates are in-repo, code-trust files whose bodies
        # legitimately exceed the inline cap.
        err = _validate_query(script_body, check_length=not is_script_file)
        if err:
            return JoernResult(query=query, errors=[err])

    # Per-query scratch outside the immutable cache, used as the joern
    # process cwd: importCpg copies the CPG into a `workspace/` under
    # the cwd, and the CPG dir is a cache slot SHARED across sessions
    # (build_cpg_cached) — two JVMs racing on one `<slot>/workspace/`
    # corrupt each other's imports. A private cwd per query makes the
    # workspace copy collision-free, and the whole dir is removed
    # after the run. The cache remains a read-only input.
    try:
        from .client import runtime_base
        query_dir = Path(tempfile.mkdtemp(prefix="raptor-query-", dir=runtime_base())).absolute()
    except OSError as e:
        return JoernResult(
            query=query, errors=[f"cannot create query scratch dir: {e}"])

    identity = None
    try:
        info = query_dir.lstat()
        identity = (info.st_dev, info.st_ino)
        keepalive_register(query_dir)
        from .artifacts import FrozenGraph
        try:
            frozen = FrozenGraph.copy(cpg.path, directory=query_dir, expected=cpg.content_digest)
        except (OSError, ValueError) as error:
            return JoernResult(query=query, errors=[f"cannot pin query graph: {error}"])

        # joern's CLI flag surface drifts across releases: `--script-content`
        # does not exist in 4.x, and `--import` there means "compile .sc onto
        # the classpath", not "load this CPG".  The stable interface across
        # versions is `--script` plus the importCpg predef, so wrap every
        # query in a temporary script that loads the CPG itself.
        wrapper = (
            f'importCpg("{escape_scala_string(str(frozen.path))}")\n'
            f"{script_body}\n"
        )
        wrapper_path = query_dir / "query.sc"
        try:
            wrapper_path.write_text(wrapper)
        except OSError as e:
            return JoernResult(query=query, errors=[f"cannot write query script: {e}"])

        # Point the driver JVM's java.io.tmpdir at the per-query dir (a
        # writable surface inside the sandbox grant, removed below).
        # The environment shim below also reaches nested frontend JVMs,
        # which do not inherit the driver's command-line system properties.
        cmd = [
            joern,
            f"-J-Xmx{heap_mb}m",
            f"-J-Djava.io.tmpdir={query_dir}",
            "--script", str(wrapper_path),
        ]
        cmd = _jvm_scratch_command(cmd, query_dir)

        runner = subprocess_runner or _default_sandbox_runner()

        start = time.monotonic()
        try:
            try:
                # Only per-query scratch is writable. The cached graph is
                # separately declared as a read-only tool input.
                proc = runner(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    pass_fds=reservation_fds(),
                    readable_paths=reservation_paths(),
                    # The script loads only the pinned graph copy, which
                    # lives in the scratch dir. The source is not needed.
                    target=str(query_dir),
                    output=str(query_dir),
                    cwd=str(query_dir),
                    block_network=True,
                    restrict_reads=True,
                    tool_paths=joern_tool_paths(),
                    # This single wall covers importCpg + the query solve,
                    # both multi-threaded JVM work: keep RLIMIT_CPU (which
                    # sums across threads) above wall x CPUs so the wall
                    # stays the binding limit.
                    limits=sandbox_cpu_limits(timeout),
                )
            except TypeError as exc:
                if subprocess_runner is None or "unexpected keyword argument" not in str(exc):
                    return JoernResult(query=query, errors=[f"sandbox rejected query: {exc}"])
                # Runner without the sandbox kwargs (injected stubs,
                # bare subprocess.run). Still pass an explicit cwd:
                # importCpg copies the CPG into a `workspace/` under the
                # process cwd — without this the copies landed in
                # whatever directory the CALLER happened to run from
                # (observed: a workspace/ full of CPG copies in the
                # repo root).
                proc = runner(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    pass_fds=reservation_fds(),
                    cwd=str(query_dir),
                )
        except subprocess.TimeoutExpired:
            return JoernResult(
                query=query,
                errors=[f"query timed out after {timeout}s"],
            )
        except OSError as e:
            return JoernResult(query=query, errors=[str(e)])
        elapsed = int((time.monotonic() - start) * 1000)

        flows, errors = _parse_output(proc.stdout or "")
        from .server import _has_scala_error
        if _has_scala_error((proc.stdout or "") + "\n" + (proc.stderr or "")):
            errors.append("Joern query reported a Scala compilation or runtime error")
        if proc.stderr:
            stderr_errors = _parse_errors(proc.stderr)
            errors.extend(stderr_errors)

        if proc.returncode != 0 and not errors:
            errors.append(f"joern exited with code {proc.returncode}")

        return JoernResult(
            query=query,
            flows=flows,
            raw_output=proc.stdout or "",
            errors=errors,
            elapsed_ms=elapsed,
        )

    finally:
        _cleanup_owned_cpg_root(query_dir, identity, preserve_error=sys.exc_info()[0] is not None)


def run_taint_query_result(
    cpg: JoernCPG,
    source_method: str,
    sink_call: str,
    *,
    source_param: str | None = None,
    timeout: int = 300,
    subprocess_runner=None,
    max_call_depth: int = 2,
) -> JoernResult:
    """Run a source-to-sink taint tracking query, errors included.

    Returns the full :class:`JoernResult` so callers can tell "no
    flows" (a genuine negative) apart from "query failed" (timeout,
    server crash, validation reject — says nothing about the code).
    Verdict-bearing callers must check ``result.errors`` before
    reading an empty ``result.flows`` as a refutation.
    """
    if not validate_substitution_value(source_method):
        logger.warning(
            "rejecting source_method %r: fails identifier validation",
            source_method[:80],
        )
        return JoernResult(query="", errors=[
            f"source_method fails identifier validation: "
            f"{source_method[:80]!r}",
        ])

    if not validate_substitution_value(sink_call):
        logger.warning(
            "rejecting sink_call %r: fails identifier validation",
            sink_call[:80],
        )
        return JoernResult(query="", errors=[
            f"sink_call fails identifier validation: {sink_call[:80]!r}",
        ])

    if source_param and not validate_substitution_value(source_param):
        logger.warning(
            "rejecting source_param %r: fails identifier validation",
            source_param[:80],
        )
        return JoernResult(query="", errors=[
            f"source_param fails identifier validation: "
            f"{source_param[:80]!r}",
        ])

    safe_source = escape_scala_string(source_method)
    safe_sink = escape_scala_string(sink_call)

    query = _build_taint_query(safe_source, safe_sink, source_param,
                              max_call_depth=max_call_depth)

    err = _validate_query(query)
    if err:
        logger.warning("generated taint query failed validation: %s", err)
        return JoernResult(query=query, errors=[
            f"generated taint query failed validation: {err}",
        ])

    result = run_query(
        cpg, query,
        timeout=timeout,
        subprocess_runner=subprocess_runner,
        validate=False,
    )

    if result.errors:
        logger.warning("taint query errors: %s", result.errors)

    return result


def run_taint_query(
    cpg: JoernCPG,
    source_method: str,
    sink_call: str,
    *,
    source_param: str | None = None,
    timeout: int = 300,
    subprocess_runner=None,
    max_call_depth: int = 2,
) -> list[TaintFlow]:
    """Run a source-to-sink taint tracking query.

    Returns list of TaintFlow objects — empty on no flows AND on query
    failure, so this shape suits positive-evidence callers only.
    Verdict-bearing callers that would read an empty list as a
    refutation must use :func:`run_taint_query_result` and check
    ``errors``.
    """
    return run_taint_query_result(
        cpg, source_method, sink_call,
        source_param=source_param,
        timeout=timeout,
        subprocess_runner=subprocess_runner,
        max_call_depth=max_call_depth,
    ).flows


def _build_taint_query(
    source_method: str,
    sink_call: str,
    source_param: str | None = None,
    *,
    max_call_depth: int = 2,
) -> str:
    """Build an inline CPGQL taint query string."""
    if source_param:
        safe_param = escape_scala_string(source_param)
        source_filter = (
            f'cpg.method.name("{source_method}")'
            f'.parameter.name("{safe_param}")'
        )
    else:
        source_filter = f'cpg.method.name("{source_method}").parameter'

    query = _TAINT_QUERY_TEMPLATE.replace("__SOURCE_FILTER__", source_filter)
    query = query.replace("__SINK_CALL__", sink_call)
    return query.replace("__MAX_CALL_DEPTH__", str(int(max_call_depth)))


_TAINT_QUERY_TEMPLATE = r'''import io.joern.dataflowengineoss.queryengine._
import io.joern.dataflowengineoss.language._
import io.shiftleft.semanticcpg.language._
import io.shiftleft.codepropertygraph.generated.nodes.CfgNode
import scala.util.Try

''' + SCALA_JSON_ESC_DEF + r'''

''' + SCALA_FLOW_EMIT_DEF + r'''

implicit val engineContext: EngineContext = EngineContext(config = EngineConfig(maxCallDepth = __MAX_CALL_DEPTH__))
val source = __SOURCE_FILTER__
val sink = cpg.call.name("__SINK_CALL__").argument
// .take(500) BEFORE .l bounds materialisation. Higher = more flows
// materialised and echoed per query (unbounded transport bytes);
// lower = real flows silently dropped past the cap (the JOERN_FLOW
// protocol has no truncation marker). 500 mirrors tiered_taint.sc.
val flows = sink.reachableByFlows(source).take(500).l
val flowLines = flows.flatMap { flow =>
  val steps = flow.elements.map { e =>
    val ln = e.lineNumber.getOrElse(0)
    val cd = jsonEsc(e.code.take(200))
    val (fn, fl) = e match {
      case n: CfgNode =>
        (Try(n.method.name).getOrElse(""), Try(n.method.filename).getOrElse(""))
      case _ => ("", "")
    }
    val fnEsc = jsonEsc(fn)
    val flEsc = jsonEsc(fl)
    s"""{"line":${ln},"code":"${cd}","function":"${fnEsc}","file":"${flEsc}"}"""
  }.mkString(",")
  flowRecordLines(steps)
}
flowLines.foreach(println)
"JOERN_FLOWS_START\n" + flowLines.mkString("\n") + "\nJOERN_FLOWS_END"
'''


def _build_taint_exists_query(
    source_method: str,
    sink_call: str,
    *,
    max_call_depth: int = 2,
) -> str:
    """Build a cheap existence-only taint query.

    Uses ``reachableBy`` + ``.take(1).l.nonEmpty`` instead of
    ``reachableByFlows`` (full path reconstruction).  Returns a query
    whose output contains ``JOERN_EXISTS:true`` or ``JOERN_EXISTS:false``.
    """
    source_filter = f'cpg.method.name("{source_method}").parameter'
    return (
        "import io.joern.dataflowengineoss.queryengine._\n"
        "import io.joern.dataflowengineoss.language._\n"
        "import io.shiftleft.semanticcpg.language._\n"
        "\n"
        "implicit val engineContext: EngineContext = EngineContext("
        f"config = EngineConfig(maxCallDepth = {int(max_call_depth)}))\n"
        f"val source = {source_filter}\n"
        f'val sink = cpg.call.name("{sink_call}").argument\n'
        "val exists = sink.reachableBy(source).take(1).l.nonEmpty\n"
        's"JOERN_EXISTS:${exists}"'
    )


#: Directories that never contribute analysed source: VCS/tool state
#: (any dot-dir), dependency trees, and bytecode caches. Mirrors the
#: walk-skip conventions elsewhere in the repo (compiler_sweep,
#: inventory.library_detection). This single rule drives BOTH the
#: content-key walk and the CPG build's ``--exclude-regex``
#: (:data:`CPG_EXCLUDE_REGEX`) — key and analysis coverage are
#: identical by construction, so an edit the key ignores is an edit
#: joern never analysed, and vice versa. A subtree the key skips but
#: the build parses would serve a silently stale CPG to every
#: joern-backed check.
_SKIP_DIR_NAMES = frozenset({
    "node_modules", "vendor", "third_party", "__pycache__",
})


def _dir_name_excluded(name: str) -> bool:
    """The shared directory-exclusion rule (dot-dirs + _SKIP_DIR_NAMES)."""
    return name.startswith(".") or name in _SKIP_DIR_NAMES


#: Frontend ``--exclude-regex`` equivalent of :func:`_dir_name_excluded`
#: (X2Cpg matches it against paths relative to the input dir). The
#: excluded segment must be a DIRECTORY component (trailing ``/``):
#: dot-FILES are source and stay in both the key and the graph.
CPG_EXCLUDE_REGEX = (
    r"(?:^|.*/)(?:\.[^/]+|"
    + "|".join(sorted(_SKIP_DIR_NAMES))
    + r")/.*$"
)


def _resolved_exclude_dirs(exclude_dirs) -> set:
    """Resolve caller-declared exclusion roots for prune comparison."""
    resolved = set()
    for d in exclude_dirs or ():
        try:
            resolved.add(Path(d).resolve())
        except OSError:
            continue
    return resolved


def run_output_exclude_dirs(
    out_dir: str | Path | None,
    target: str | Path | None,
) -> tuple[str, ...]:
    """Caller-declared exclusion roots for a run writing into *out_dir*.

    Returns the resolved run-output directory when it lives strictly
    inside *target* (e.g. a self-analysis run with ``out/`` under the
    analysed repo), else ``()``. Run artifacts change while the run
    executes, so an in-target output dir left in the content key flaps
    the key at every resumed segment and re-buys a full CPG rebuild —
    churn, never staleness. Only the run's OWN output dir is declared:
    a broader ancestor could swallow real source when the operator
    points the output somewhere unusual inside the tree, and exclusions
    silently remove code from every joern-backed check (key/analysis
    parity cuts both ways).
    """
    if not out_dir or not target:
        return ()
    try:
        out = Path(out_dir).resolve()
        root = Path(target).resolve()
    except OSError:
        return ()
    if root not in out.parents:
        return ()
    return (str(out),)


#: Source extensions the content key hashes — the same set the SLOC
#: estimator measures, so estimate and key describe one file set.
_CONTENT_KEY_SOURCE_EXTS = frozenset({
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp",
    ".py", ".java", ".js", ".ts", ".go", ".rs",
})

# Stat-only SLOC estimate density: source bytes per line. Measured
# large C trees run ~30-34 bytes/line, so 32 is the midpoint. A
# smaller divisor overestimates SLOC — derived CPG walls grow and a
# hung frontend costs more before the kill; a larger one
# underestimates — the derived wall can kill a legitimate build on
# dense code. The 2x slack in the timeout curve absorbs the residual
# density error either way.
_EST_SOURCE_BYTES_PER_LINE = 32


def estimate_in_scope_sloc(target: Path, *, exclude_dirs=()) -> int:
    """Cheap (stat-only, no reads) SLOC estimate of the in-scope tree.

    Walks with exactly the pruning rules of
    :func:`_target_content_hash` (shared directory-name rule plus the
    caller-declared ``exclude_dirs``), sums the sizes of files with a
    content-key source extension, and converts bytes to lines via
    :data:`_EST_SOURCE_BYTES_PER_LINE`. Feeds
    :func:`core.tuning.derive_joern_cpg_timeout_s`; 0 means "no
    measurable source" and reads as scope-size-unknown there.
    """
    excluded_roots = _resolved_exclude_dirs(exclude_dirs)
    total_bytes = 0
    for root, dirs, files in os.walk(target):
        root_path = Path(root)
        dirs[:] = [
            d for d in dirs
            if not _dir_name_excluded(d)
            and (not excluded_roots
                 or (root_path / d).resolve() not in excluded_roots)
        ]
        for name in files:
            p = root_path / name
            if p.suffix.lower() not in _CONTENT_KEY_SOURCE_EXTS:
                continue
            try:
                # lstat, deliberately: a planted symlink named like
                # source (huge.c -> an out-of-tree multi-GB file)
                # must not inflate the estimate — an inflated
                # estimate grows the derived CPG wall, so a hung
                # frontend burns longer before the kill. The symlink
                # entry itself fails S_ISREG and carries no bytes.
                st = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            total_bytes += st.st_size
    return total_bytes // _EST_SOURCE_BYTES_PER_LINE


def _target_content_hash(target: Path, *, exclude_dirs=()) -> str:
    """Content-only cache key for the target tree.

    A function of the source file SET and each file's CONTENT and
    nothing else: entries are ``relpath:sha256(content)``, sorted by
    path, so the key is invariant under mtime churn (builds,
    checkouts, tooling touches) and directory iteration order. The
    previous mtime-based key flapped at every resumed-audit segment
    start on an unchanged, git-clean tree, forcing a full CPG rebuild
    per segment.

    Exclusions are never derived from repo content: a hostile tree
    must not be able to carve itself a blind spot. Two sources only,
    both mirrored into the CPG build for key/analysis parity:

    * the shared directory-name rule (:func:`_dir_name_excluded` /
      :data:`CPG_EXCLUDE_REGEX`): dot-dirs, dependency trees,
      bytecode caches;
    * ``exclude_dirs`` — directories the CALLER declares (a run's
      configured output root living inside the target), passed to the
      build as ``--exclude``.

    Only regular files are hashed: a symlink to a character device
    (``zero.c -> /dev/zero``) or a FIFO named like source must be
    skipped, not opened — reading either blocks the orchestrator
    indefinitely.
    """
    source_exts = _CONTENT_KEY_SOURCE_EXTS
    excluded_roots = _resolved_exclude_dirs(exclude_dirs)
    entries = []
    for root, dirs, files in os.walk(target):
        root_path = Path(root)
        dirs[:] = [
            d for d in dirs
            if not _dir_name_excluded(d)
            and (not excluded_roots
                 or (root_path / d).resolve() not in excluded_roots)
        ]
        for name in files:
            p = root_path / name
            if p.suffix.lower() not in source_exts:
                continue
            try:
                st = os.stat(p)  # follows symlinks
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                # FIFOs block open(); device files read forever.
                continue
            digest = hashlib.sha256()
            try:
                with open(p, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        digest.update(chunk)
            except OSError:
                continue
            entries.append(
                (str(p.relative_to(target)), digest.hexdigest()))
    entries.sort()
    h = hashlib.sha256()
    for rel, hexdigest in entries:
        # Length-prefix the path: ':' and '\n' are legal in POSIX
        # filenames, so joining "path:digest" lines lets two distinct
        # trees serialise to identical bytes (a filename crafted to
        # embed the separator and a sibling's line). The digest is
        # fixed-width hex, so only the path needs the prefix.
        rel_b = rel.encode()
        h.update(len(rel_b).to_bytes(8, "big"))
        h.update(rel_b)
        h.update(hexdigest.encode())
    return h.hexdigest()[:16]


def target_content_hash(target: Path, *, exclude_dirs=()) -> str:
    """Public name for the content-only target tree cache key.

    Cross-package consumers (e.g. SAGE freshness gating) must bind the
    public contract, never runner privates — the private-import census
    in packages/joern/tests/test_escaping.py enforces this.
    """
    return _target_content_hash(target, exclude_dirs=exclude_dirs)


# Flatgraph serialises a JSON manifest as the final bytes of cpg.bin,
# opening with {"version" and carrying a per-kind node count table.
# Reading that tail is the cheapest possible method-count probe — no
# JVM boot. The string pool precedes the manifest, so even a source
# file containing the literal anchor cannot shadow it: rfind always
# lands on the real manifest.
_CPG_MANIFEST_ANCHOR = b'{"version"'
_CPG_MANIFEST_TAIL_BYTES = 8 * 1024 * 1024


def cpg_method_count(cpg_path: Path) -> int | None:
    """METHOD node count from the flatgraph tail manifest.

    Returns None when the file or its manifest cannot be read. Caller
    contract splits by cost of a wrong call:

    * Destructive consumers (:func:`_reject_empty_cpg`, which DELETES
      the file) must treat None as "unknown" — only a positively
      parsed zero may destroy a build.
    * Cache gates (:func:`build_cpg_cached` admission,
      :func:`load_cached_cpg` service) require a positively parsed
      count: a killed writer truncates the tail manifest, so None
      there means a graph nobody can vouch for, and the worst case of
      refusing it is a rebuild.
    """
    try:
        size = cpg_path.stat().st_size
        with Path(cpg_path).open("rb") as f:
            if size > _CPG_MANIFEST_TAIL_BYTES:
                f.seek(size - _CPG_MANIFEST_TAIL_BYTES)
            data = f.read()
    except OSError:
        return None
    start = data.rfind(_CPG_MANIFEST_ANCHOR)
    if start < 0:
        return None
    try:
        manifest = json.loads(data[start:].decode("utf-8"))
        for node in manifest.get("nodes", []):
            if node.get("nodeLabel") == "METHOD":
                return int(node.get("nnodes", 0))
    except (ValueError, UnicodeDecodeError, TypeError):
        return None
    # Schema table present but no METHOD row: unexpected shape —
    # unknown, not empty.
    return None


def _reject_empty_cpg(cpg_path: Path, languages: set[str] | None) -> bool:
    """Delete a structurally-empty CPG so callers see a parse failure.

    joern-parse can exit 0 while writing a CPG with zero METHOD nodes
    (observed: rubysrc's embedded parser gem failing to load — the
    frontend dies after the writer opened the file). Exit codes cannot
    catch this class; the manifest probe can. Only a parsed zero
    rejects; an unreadable manifest passes through.
    """
    if not cpg_path.exists():
        return False
    count = cpg_method_count(cpg_path)
    if count == 0:
        logger.error(
            "joern-parse exited successfully but the CPG at %s contains "
            "zero METHOD nodes — the %s frontend produced an empty "
            "graph (broken frontend helper, unsupported dialect, or "
            "partial write). Treating as a parse failure.",
            cpg_path,
            ",".join(sorted(languages)) if languages else "auto-detected",
        )
        with contextlib.suppress(OSError):
            cpg_path.unlink()
        return True
    if count is None:
        logger.debug("CPG manifest at %s unreadable; skipping empty check", cpg_path)
    return False


#: Unscoped CPG slot name — also the pre-slotting legacy layout, so
#: existing single-slot caches keep loading (migration: the legacy
#: slot IS the unscoped key).
_CPG_SLOT_UNSCOPED = "joern-cpg"
_CPG_SLOT_SCOPED_PREFIX = "joern-cpg-scope-"
_CPG_SLOT_TARGET_PREFIX = "joern-cpg-target-"

# Retained scoped-slot bound (keep-N by slot mtime; the unscoped slot
# is never pruned — it holds the whole-tree graph, the costliest
# rebuild, and its lifecycle predates slotting). Lower re-creates the
# single-slot thrash slotting exists to fix: two alternating scoped
# runs each re-buy a full CPG build per run. Higher lets multi-GB CPG
# slots accumulate on the project disk with no consumer.
_CPG_SCOPED_SLOTS_KEEP = 4


def _normalised_scope_excludes(scope_exclude_dirs) -> list[str]:
    """Canonical (resolved, sorted, stringified) scope-exclusion set."""
    return sorted(str(p) for p in _resolved_exclude_dirs(scope_exclude_dirs))


def cpg_cache_slot_name(scope_exclude_dirs=(), *, target=None) -> str:
    """Cache slot for a scope-exclusion set (and, unscoped, a target).

    Consumers key on their OWN scope: every distinct scoped set maps
    to its own hash-suffixed slot — a scoped build can never evict
    (or be served to) a consumer with a different scope. The unscoped
    set keys on the TARGET path when one is given: pre-fix every
    unscoped consumer shared ONE slot, so two projects analysed
    alternately each re-bought a full multi-minute CPG build per run
    (single-slot thrash), and under concurrency a handle returned for
    one target could point at a slot just promoted for another. No
    target keeps the legacy shared name (compat: legacy layouts and
    external callers that only name slots).
    """
    norm = _normalised_scope_excludes(scope_exclude_dirs)
    if norm:
        from core.json import dumps_canonical
        key = dumps_canonical([str(Path(target).resolve()) if target else None, norm])
        digest = hashlib.sha256(key.encode()).hexdigest()[:12]
        return f"{_CPG_SLOT_SCOPED_PREFIX}{digest}"
    if target is None:
        return _CPG_SLOT_UNSCOPED
    key = str(Path(target).resolve())
    digest = hashlib.sha256(key.encode()).hexdigest()[:12]
    return f"{_CPG_SLOT_TARGET_PREFIX}{digest}"


def _prune_scoped_cpg_slots(cache_dir: Path, *, active_slot: str) -> None:
    """Bound retained keyed CPG slots to :data:`_CPG_SCOPED_SLOTS_KEEP`.

    Scoped (``joern-cpg-scope-*``) and target-keyed
    (``joern-cpg-target-*``) slots are bounded as SEPARATE pools —
    a burst of scoped runs must not evict every project's whole-tree
    graph and vice versa. The unscoped legacy slot is exempt (see the
    keep constant).
    """
    _prune_cpg_slot_pool(
        cache_dir, prefix=_CPG_SLOT_SCOPED_PREFIX, active_slot=active_slot)
    _prune_cpg_slot_pool(
        cache_dir, prefix=_CPG_SLOT_TARGET_PREFIX, active_slot=active_slot)


def _prune_cpg_slot_pool(
    cache_dir: Path, *, prefix: str, active_slot: str,
) -> None:
    """Keep-N (by slot mtime, newest first) for one slot-name pool.

    The just-written slot is always kept. rmtree only a real
    directory, never a planted symlink.
    """
    try:
        slots = [
            d for d in cache_dir.iterdir()
            if d.name.startswith(prefix)
            and d.is_dir() and not d.is_symlink()
        ]
    except OSError:
        return
    if len(slots) <= _CPG_SCOPED_SLOTS_KEEP:
        return

    def _mtime(d: Path) -> float:
        try:
            return d.stat().st_mtime
        except OSError:
            return 0.0

    slots.sort(key=_mtime, reverse=True)
    active_present = any(slot.name == active_slot for slot in slots)
    other_slots = [slot for slot in slots if slot.name != active_slot]
    # The active slot consumes one place even when its preserved build
    # mtime sorts behind other slots. Skipping it only at deletion time
    # retained keep+1 graphs and could leave another multi-GiB copy.
    quota = max(0, _CPG_SCOPED_SLOTS_KEEP - int(active_present))
    for stale in other_slots[quota:]:
        probe_fd = _acquire_slot_prune_probe(stale)
        if probe_fd is None:
            logger.info(
                "keyed CPG cache slot %s is held by a live builder "
                "(or its lock could not be probed) — skipping prune",
                stale,
            )
            continue
        try:
            if rmtree_hardened(stale):
                logger.info("pruned stale keyed CPG cache slot %s", stale)
        finally:
            if probe_fd >= 0:
                os.close(probe_fd)


# Sentinel for "prune may proceed, no probe flock to release": returned
# by _acquire_slot_prune_probe where the flock substrate is absent —
# artifact_lock(required=True) refuses every build there, so no holder
# can exist to protect.
_PRUNE_PROBE_NO_LOCK = -1


def _acquire_slot_prune_probe(slot: Path) -> int | None:
    """Probe a victim slot's builder lock before pruning the slot.

    The prune runs holding only the ACTIVE slot's lock, but it rmtree's
    whole sibling slot directories — including their ``cpg.bin.lock``
    sidecars. Unlinking a sidecar a live builder currently HOLDS lets a
    later builder create a fresh lock inode at the same path and
    acquire it: two builders then share the "exclusive" miss→build→
    promote section and their ordered promotes can interleave (the
    manifest describing the other builder's bytes).

    Returns a HELD non-blocking exclusive flock fd on the victim's
    sidecar when no builder holds it — the caller keeps it held ACROSS
    the rmtree (so no builder can stabilise on the inode between probe
    and delete; an acquirer racing the delete re-opens a fresh inode
    and re-stabilises via ``sidecar_flock``'s identity check) and
    closes it afterwards. Returns :data:`_PRUNE_PROBE_NO_LOCK` when no
    flock substrate exists (close is a no-op). Returns ``None`` when
    the slot must be SKIPPED: the lock is held by a live builder, or
    absence of a holder cannot be proven (tamper-shaped lock file, the
    slot vanishing under a concurrent prune). Failing toward "skip"
    retains at most one extra slot until the next prune; failing toward
    "prune" breaks the per-slot mutual exclusion above.
    """
    if not _HAS_FCNTL:
        return _PRUNE_PROBE_NO_LOCK
    lock_path = _artifact_lock_path(slot / "cpg.bin")
    flags = (os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        fd = os.open(str(lock_path), flags, 0o600)
    except OSError:
        return None
    try:
        validate_lock_fd(fd, lock_path)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        if exc.errno not in _CONTENTION_ERRNOS:
            logger.warning(
                "keyed CPG slot prune: probe of lock %s failed (%s); "
                "skipping this slot", lock_path, exc,
            )
        return None
    return fd


# In-progress build scratch under the cache dir (SAME filesystem as
# the slots, so the promote below is an atomic os.replace). Hidden
# name: slot discovery and the scoped-slot prune iterate the cache
# dir by prefix and must never mistake scratch for a slot.
_CPG_BUILD_DIR_PREFIX = ".cpg-build-"

# Age bound for orphaned build scratch (builder crashed between
# mkdtemp and its cleanup). Generous on purpose: the longest
# legitimate build wall is the derived CPG-build cap (4 h) and a
# too-tight bound would sweep a LIVE sibling's in-progress build out
# from under it mid-write; much larger just leaves multi-GB scratch
# on the project disk longer after a crash.
_CPG_BUILD_DIR_MAX_AGE_S = 24 * 3600.0


def _sweep_stale_cpg_build_dirs(cache_dir: Path) -> None:
    """Remove crashed builders' orphaned scratch dirs (best-effort)."""
    now = time.time()
    try:
        entries = list(cache_dir.iterdir())
    except OSError:
        return
    for d in entries:
        if not d.name.startswith(_CPG_BUILD_DIR_PREFIX):
            continue
        if not d.is_dir() or d.is_symlink():
            continue
        try:
            age = now - d.stat().st_mtime
        except OSError:
            continue
        if age > _CPG_BUILD_DIR_MAX_AGE_S and rmtree_hardened(d):
            logger.info("removed stale CPG build scratch %s", d)


def _write_cpg_manifest(
    cpg_dir: Path, target: Path, content_hash: str,
    languages: set[str] | None = None, build_time_ms: int = 0,
    frontend_args_fingerprint: str = "",
    method_count: int | None = None,
    exclude_dirs=(),
    scope_exclude_dirs=(),
    requested_languages=None,
) -> None:
    """Write manifest.json alongside the cached CPG."""
    manifest = {
        "target_path": str(target),
        "content_hash": content_hash,
        "build_time_ms": build_time_ms,
        "languages": sorted(languages or []),
        "frontend_args_fingerprint": frontend_args_fingerprint,
        "method_count": method_count,
        # The exclusion contract this graph was built under. The regex
        # joins the freshness check: a graph built under a different
        # rule has different coverage, and serving it would break
        # key/analysis parity.
        "exclude_regex": CPG_EXCLUDE_REGEX,
        "exclude_dirs": sorted(str(d) for d in exclude_dirs or ()),
        # The scope contract: consumers refuse a slot whose recorded
        # scope differs from their own (see load_cached_cpg).
        "scope_exclude_dirs": _normalised_scope_excludes(scope_exclude_dirs),
    }
    manifest_path = cpg_dir / "manifest.json"
    from .artifacts import graph_digest, toolchain_identity
    manifest["schema"] = 2
    manifest["toolchain"] = toolchain_identity()
    manifest["requested_languages"] = sorted(requested_languages or ())
    manifest["graph_digest"] = graph_digest(cpg_dir / "cpg.bin")
    from core.json import save_json
    save_json(manifest_path, manifest)


def _read_cpg_manifest(cpg_dir: Path) -> dict | None:
    """Read manifest.json, returning None if missing or corrupt."""
    manifest_path = cpg_dir / "manifest.json"
    if not manifest_path.exists():
        return None
    from core.json import load_json
    return load_json(manifest_path, max_bytes=8 * 1024 * 1024)


def _load_cached_cpg_slot(
    target: Path,
    cpg_dir: Path,
    *,
    expected_frontend_fingerprint: str | None = None,
    current_content_hash: str | None = None,
    exclude_dirs=(),
    scope_exclude_dirs=(),
    expected_languages=None,
) -> JoernCPG | None:
    """Validate ONE slot directory against the consumer's contract.

    All of :func:`load_cached_cpg`'s checks applied to an explicit
    slot; the public wrapper owns slot RESOLUTION (target-keyed slot
    first, then the legacy shared slot as a read-only fallback).

    ``expected_frontend_fingerprint``: when given, the manifest's
    recorded c2cpg frontend-args fingerprint must match it — a
    compile_commands.json change then invalidates the cache. ``None``
    (read-only consumers that never rebuild) skips the check.

    ``current_content_hash``: precomputed :func:`_target_content_hash`
    of the target tree; ``None`` computes it here (with
    ``exclude_dirs`` plus ``scope_exclude_dirs``). Callers that go on
    to rebuild pass it so the freshness check and the rebuilt cache's
    manifest describe the SAME tree state.

    ``scope_exclude_dirs`` (the run's scope COMPLEMENT — semantic
    coverage exclusions, unlike the freshness-neutral run-artifact
    ``exclude_dirs``) selects the cache slot: consumers key on their
    OWN scope (:func:`cpg_cache_slot_name`), and the manifest's
    recorded scope must match it exactly — an unscoped consumer
    refuses a scoped graph and vice versa, whatever slot the file
    sits in (covers legacy single-slot layouts and slot-name
    collisions).

    Read-only consumers that pass neither hash nor ``exclude_dirs``
    reproduce the manifest's recorded exclusion contract: a graph
    built under caller-declared exclusions would otherwise hash the
    excluded run artifacts back into the key and read as permanently
    stale. Trusting the recorded list adds nothing an attacker did not
    already have — the manifest carries ``content_hash`` itself. The
    recorded SCOPE list is never trusted that way: it must equal the
    consumer's own scope, so the hash always reproduces exactly that
    set.
    """
    cpg_path = cpg_dir / "cpg.bin"
    if not cpg_path.exists():
        return None

    manifest = _read_cpg_manifest(cpg_dir)
    if manifest is None:
        return None
    from .artifacts import toolchain_identity
    if manifest.get("schema") != 2 or manifest.get("toolchain") != toolchain_identity():
        return None
    if expected_languages is not None and manifest.get("requested_languages") != sorted(expected_languages):
        return None
    graph_hash = manifest.get("graph_digest")
    if not isinstance(graph_hash, str) or re.fullmatch(r"[0-9a-f]{64}", graph_hash) is None:
        return None

    if not _same_target_path(manifest.get("target_path"), target):
        # Built for a DIFFERENT target: whatever slot the file sits
        # in (legacy shared layouts, slot-name collisions), a graph
        # of another codebase must never answer this consumer's
        # queries. A refusal, not staleness — this consumer rebuilds
        # in its own slot without touching this one.
        logger.info(
            "CPG cache at %s refused (built for a different target) "
            "— this consumer will rebuild in its own slot", cpg_dir,
        )
        return None

    own_scope = _normalised_scope_excludes(scope_exclude_dirs)
    recorded_scope = manifest.get("scope_exclude_dirs") or []
    if recorded_scope != own_scope:
        # Scope mismatch is a REFUSAL, not staleness: the graph's
        # coverage was carved for a different scope, and serving it
        # would let a scoped CPG answer an unscoped consumer's
        # queries (or the reverse) as silent false negatives.
        logger.info(
            "CPG cache at %s refused (scope contract mismatch: "
            "recorded %d scope exclusion(s), consumer has %d) — this "
            "consumer will rebuild in its own slot",
            cpg_dir, len(recorded_scope), len(own_scope),
        )
        return None

    recorded_regex = manifest.get("exclude_regex")
    if recorded_regex is not None and recorded_regex != CPG_EXCLUDE_REGEX:
        # Built under a different exclusion rule: its coverage no
        # longer matches the content key's file set (parity).
        logger.info(
            "CPG cache at %s stale (exclusion rule changed) — this "
            "cache will be rebuilt",
            cpg_dir,
        )
        return None

    if expected_frontend_fingerprint is not None:
        recorded = manifest.get("frontend_args_fingerprint", "")
        if recorded != expected_frontend_fingerprint:
            logger.info(
                "CPG cache at %s stale (frontend args %s → %s) — this "
                "cache will be rebuilt",
                cpg_dir, recorded or "(none)",
                expected_frontend_fingerprint or "(none)",
            )
            return None

    if current_content_hash:
        current_hash = current_content_hash
    else:
        # The scope set joins the key unconditionally: it was
        # verified equal to the consumer's own scope above, so this
        # never trusts the manifest for anything the caller did not
        # assert itself.
        effective_exclude = tuple(
            exclude_dirs or manifest.get("exclude_dirs") or ()
        ) + tuple(own_scope)
        current_hash = _target_content_hash(
            target, exclude_dirs=effective_exclude)
    if manifest.get("content_hash") != current_hash:
        # Name the cache path: several consumers keep separate CPG
        # caches, and a bare "will rebuild" printed next to another
        # consumer's fast cache load reads as a contradiction.
        logger.info(
            "CPG cache at %s stale (hash %s → %s) — this cache will "
            "be rebuilt",
            cpg_dir,
            manifest.get("content_hash", "?")[:8], current_hash[:8],
        )
        return None

    # Refuse structurally-broken cached CPGs (including ones written
    # before these checks existed — the probe reads the file, not the
    # manifest field, so legacy caches are covered). Zero METHOD nodes
    # is an empty graph; an unreadable tail manifest (None) means the
    # file was truncated after the cache manifest was written — the
    # write-time gate in build_cpg_cached guarantees every admitted
    # cpg.bin had a parseable count, so None here is corruption, not
    # "unknown".
    count = cpg_method_count(cpg_path)
    if count == 0 or count is None:
        logger.info(
            "CPG cache at %s is %s — refusing the cached graph; this "
            "cache will be rebuilt",
            cpg_dir,
            "empty (zero METHOD nodes)" if count == 0
            else "unreadable (no flatgraph manifest)",
        )
        return None

    # Torn-read close: every check above ran against the manifest
    # snapshot, but a concurrent builder promotes a new graph into
    # this slot as unlink-manifest → replace cpg.bin → write-manifest.
    # A reader that raced that sequence may have validated the OLD
    # manifest against the NEW cpg.bin (or a mid-promote mix). If the
    # manifest changed — or vanished — since the snapshot, report a
    # miss and let the caller re-enter. The residual race (a promote
    # landing after this re-read) can only serve a NEWER graph for the
    # same slot contract, never a differently-scoped or (once slots
    # are target-keyed) different-target one.
    if _read_cpg_manifest(cpg_dir) != manifest:
        logger.info(
            "CPG cache at %s changed under this reader (concurrent "
            "rebuild) — treating as a miss", cpg_dir,
        )
        return None

    langs = set(manifest.get("languages", []))
    # Recency bump: the scoped-slot prune orders by slot mtime, which
    # otherwise only moves at build time — a frequently-HIT old slot
    # would evict before a never-read newer one. Best-effort.
    with contextlib.suppress(OSError):
        os.utime(cpg_dir)
    logger.info("CPG cache hit for %s (cache: %s)", target, cpg_dir)
    return JoernCPG(
        path=cpg_path,
        target=target,
        languages=langs,
        build_time_ms=manifest.get("build_time_ms", 0),
        content_digest=graph_hash,
    )


def _same_target_path(recorded: object, target: Path) -> bool:
    """True when a manifest's recorded target is this consumer's."""
    if not isinstance(recorded, str) or not recorded:
        return False
    try:
        return Path(recorded).resolve() == Path(target).resolve()
    except OSError:
        return False


def load_cached_cpg(
    target: Path,
    cache_dir: Path,
    *,
    expected_frontend_fingerprint: str | None = None,
    current_content_hash: str | None = None,
    exclude_dirs=(),
    scope_exclude_dirs=(),
    expected_languages=None,
) -> JoernCPG | None:
    """Return a cached CPG if fresh, None if stale or missing.

    Slot resolution: scoped consumers key on their scope, unscoped
    consumers on their TARGET (:func:`cpg_cache_slot_name`). An
    unscoped miss falls back to READING the legacy shared slot —
    whose manifest must name this exact target — so pre-migration
    caches keep serving; new builds always land in the target-keyed
    slot. Per-slot validation (target and scope contracts, exclusion
    rules, content hash, structural probes, torn-read close) lives in
    :func:`_load_cached_cpg_slot`, whose docstring describes the
    keyword arguments.
    """
    slot = cpg_cache_slot_name(scope_exclude_dirs, target=target)
    got = _load_cached_cpg_slot(
        target, cache_dir / slot,
        expected_frontend_fingerprint=expected_frontend_fingerprint,
        current_content_hash=current_content_hash,
        exclude_dirs=exclude_dirs,
        scope_exclude_dirs=scope_exclude_dirs,
        expected_languages=expected_languages,
    )
    if got is None and slot.startswith(_CPG_SLOT_TARGET_PREFIX):
        got = _load_cached_cpg_slot(
            target, cache_dir / _CPG_SLOT_UNSCOPED,
            expected_frontend_fingerprint=expected_frontend_fingerprint,
            current_content_hash=current_content_hash,
            exclude_dirs=exclude_dirs,
            scope_exclude_dirs=scope_exclude_dirs,
            expected_languages=expected_languages,
        )
    if got is None and scope_exclude_dirs:
        legacy = cpg_cache_slot_name(scope_exclude_dirs)
        if legacy != slot:
            got = _load_cached_cpg_slot(
                target, cache_dir / legacy,
                expected_frontend_fingerprint=expected_frontend_fingerprint,
                current_content_hash=current_content_hash,
                exclude_dirs=exclude_dirs, scope_exclude_dirs=scope_exclude_dirs,
                expected_languages=expected_languages,
            )
    return got


def build_cpg_cached(
    target: Path,
    cache_dir: Path,
    *,
    languages: set[str] | None = None,
    timeout: int = 600,
    subprocess_runner=None,
    on_progress: Callable | None = None,
    heap_mb: int | None = None,
    heap_is_derived: bool = False,
    exclude_dirs=(),
    scope_exclude_dirs=(),
) -> JoernCPG:
    """Build or reuse a cached CPG for the target.

    cache_dir is typically the project directory. The CPG is stored
    in ``cache_dir/<slot>/cpg.bin`` with a manifest for freshness,
    where the slot is keyed by ``scope_exclude_dirs``, or by the
    target path for unscoped builds (:func:`cpg_cache_slot_name`;
    the legacy shared ``joern-cpg`` slot remains readable via
    :func:`load_cached_cpg`'s fallback). Frontend args discovered from
    compile_commands.json join the freshness contract: a flags change
    rebuilds even when source contents are unchanged.

    ``exclude_dirs``: caller-declared exclusion roots (a run's
    configured output directory inside the target). They are pruned
    from the content key AND passed to the build as ``--exclude`` —
    the two must always travel together (key/analysis parity).

    ``scope_exclude_dirs``: the run's scope COMPLEMENT — directories
    deliberately outside the analysed scope. Same key/analysis parity
    as ``exclude_dirs``, PLUS slot selection and the manifest scope
    contract (see :func:`load_cached_cpg`): they carve the graph's
    coverage, so they must never share a cache slot with a
    differently-scoped build.
    """
    # Auto-detected C frontends need the same compile-command contract as
    # explicitly selected ones. Discovery is harmless when no database exists.
    frontend_args = discover_frontend_args(Path(target))

    combined_excludes = tuple(exclude_dirs or ()) + tuple(
        scope_exclude_dirs or ())

    # Initial lookup identity. Refresh after exclusive admission (another
    # build may hold the slot for minutes), then verify after parsing.
    content_hash = _target_content_hash(
        target, exclude_dirs=combined_excludes)

    cached = load_cached_cpg(
        target, cache_dir,
        expected_frontend_fingerprint=frontend_args.fingerprint(),
        current_content_hash=content_hash,
        scope_exclude_dirs=scope_exclude_dirs,
        expected_languages=languages or set(),
    )
    if cached is not None:
        return cached

    cpg_dir = cache_dir / cpg_cache_slot_name(
        scope_exclude_dirs, target=target)
    cache_dir.mkdir(parents=True, exist_ok=True)
    _sweep_stale_cpg_build_dirs(cache_dir)

    # Slot lock: pre-lock, two sessions missing the same slot built
    # DIRECTLY into cpg_dir concurrently — interleaved c2cpg output
    # streams into one cpg.bin (corruption), and the loser's manifest
    # described the winner's bytes. The lock serialises the
    # miss→build→admit critical section per slot. Refuse the build if
    # exclusion is unavailable: even a loud unlocked fallback would
    # allow competing publishers to replace a graph under its readers.
    admission_started = time.monotonic()
    with artifact_lock(cpg_dir / "cpg.bin", subject="joern CPG cache slot",
                       required=True, deadline_s=timeout):
        content_hash = _target_content_hash(target, exclude_dirs=combined_excludes)
        frontend_args = discover_frontend_args(Path(target))
        # Double-checked reload: a sibling holding the lock may have
        # completed this exact build while we queued — a fresh cache
        # hit here saves a full rebuild.
        cached = load_cached_cpg(
            target, cache_dir,
            expected_frontend_fingerprint=frontend_args.fingerprint(),
            current_content_hash=content_hash,
            scope_exclude_dirs=scope_exclude_dirs,
            expected_languages=languages or set(),
        )
        if cached is not None:
            return cached

        remaining = timeout - (time.monotonic() - admission_started)
        if remaining <= 0:
            raise TimeoutError("Joern cache admission deadline expired")
        parse_timeout = max(1, math.ceil(remaining))

        # Build into private scratch on the SAME filesystem, then
        # promote atomically. Readers (load_cached_cpg holds no lock)
        # never observe a half-written cpg.bin in the slot.
        build_dir = Path(tempfile.mkdtemp(
            prefix=_CPG_BUILD_DIR_PREFIX, dir=cache_dir)).absolute()
        keep = False
        identity = None
        cpg = None
        try:
            info = build_dir.lstat()
            identity = (info.st_dev, info.st_ino)
            keepalive_register(build_dir)
            cpg = build_cpg(
                target,
                languages=languages,
                output_dir=build_dir,
                timeout=parse_timeout,
                subprocess_runner=subprocess_runner,
                on_progress=on_progress,
                heap_mb=heap_mb,
                heap_is_derived=heap_is_derived,
                frontend_args=frontend_args,
                exclude_dirs=combined_excludes,
            )

            cpg.owned_dir, cpg.owned_dir_identity = build_dir, identity

            # Cache admission gates. A manifest is a promise that
            # cpg.bin is a complete graph for content_hash, so the
            # build is promoted only when (a) the build path signalled
            # success (a timeout / stall-kill can leave a partial file
            # that would otherwise become a permanent cache hit), and
            # (b) the flatgraph tail manifest parses to a method count
            # — a fresh successful build always has one, so an
            # unreadable tail here means truncation (or a format this
            # probe cannot vouch for; that degrades to
            # rebuild-per-run, never to serving an unverifiable
            # graph).
            if not cpg.exists() or cpg.build_failed:
                return cpg
            if _target_content_hash(target, exclude_dirs=combined_excludes) != content_hash:
                logger.warning("source changed during CPG build — refusing cache publication")
                cpg.build_failed = True
                return cpg
            method_count = cpg_method_count(cpg.path)
            if method_count is None:
                logger.warning(
                    "CPG at %s has no parseable flatgraph manifest — "
                    "refusing to cache it (this run still uses the "
                    "build; the next run rebuilds)", cpg.path,
                )
                # The handle points into the scratch dir; this run
                # queries it there and cleanup_cpg removes it.
                keep = True
                return cpg

            # Ordered promote. The manifest is unlinked FIRST so a
            # reader racing the replace sees manifest-missing (a miss)
            # rather than old-manifest-describing-new-bytes; it is
            # rewritten LAST, when the bytes it vouches for are in
            # place. os.replace is atomic (same filesystem — scratch
            # lives under cache_dir for exactly this reason).
            cpg_dir.mkdir(parents=True, exist_ok=True)
            (cpg_dir / "manifest.json").unlink(missing_ok=True)
            os.replace(cpg.path, cpg_dir / "cpg.bin")
            _write_cpg_manifest(
                cpg_dir, target, content_hash,
                languages=cpg.languages,
                build_time_ms=cpg.build_time_ms,
                frontend_args_fingerprint=frontend_args.fingerprint(),
                method_count=method_count,
                exclude_dirs=exclude_dirs,
                scope_exclude_dirs=scope_exclude_dirs,
                requested_languages=languages,
            )
            _prune_scoped_cpg_slots(cache_dir, active_slot=cpg_dir.name)
            manifest = _read_cpg_manifest(cpg_dir)
            if manifest is None:
                raise RuntimeError("Joern CPG manifest unavailable after build")
            return JoernCPG(
                path=cpg_dir / "cpg.bin",
                target=cpg.target,
                languages=cpg.languages,
                build_time_ms=cpg.build_time_ms,
                content_digest=manifest["graph_digest"],
            )
        finally:
            if not keep:
                if _cleanup_owned_cpg_root(build_dir, identity, preserve_error=sys.exc_info()[0] is not None):
                    if cpg is not None:
                        cpg.owned_dir_identity = None


def _cleanup_owned_cpg_root(path: Path, identity: tuple[int, int] | None, *, preserve_error=False) -> bool:
    """Best-effort teardown of an allocation, with original-error precedence."""
    interrupted = None
    try:
        keepalive_unregister(path)
    except BaseException as exc:
        logger.warning("Joern scratch keepalive teardown failed for %s", path, exc_info=True)
        if not isinstance(exc, Exception):
            interrupted = exc
    try:
        try:
            current = path.lstat()
        except FileNotFoundError:
            return True
        if (identity is None or not stat.S_ISDIR(current.st_mode)
                or (current.st_dev, current.st_ino) != identity):
            logger.warning("Joern scratch root changed before cleanup: %s", path)
            return False
        if not rmtree_hardened(path):
            logger.warning("Joern scratch retained after failed removal: %s", path)
            return False
        return True
    except BaseException as exc:
        logger.warning("Joern scratch removal failed for %s", path, exc_info=True)
        if not isinstance(exc, Exception) and interrupted is None:
            interrupted = exc
        return False
    finally:
        if interrupted is not None and not preserve_error:
            raise interrupted


def cleanup_cpg(cpg: JoernCPG) -> None:
    """Reclaim an owned scratch tree, or selectively remove legacy outputs.

    Explicit ownership receipts cover JVM scratch even when cpg.bin was
    removed or never produced. Cached graphs carry no ownership receipt.
    Legacy handles remove the CPG binary and the ``workspace/`` copy
    ``importCpg`` leaves next to it.

    ``run_query`` executed joern with cwd = the CPG's directory, and
    importCpg copies the CPG into ``<cwd>/workspace/``. Pre-fix the
    cleanup unlinked only ``cpg.bin`` — the workspace copy survived,
    the ``rmdir`` below always failed on the non-empty dir, and the
    duplicated CPGs accumulated for the life of the host. The bare
    ``workspace/`` removal stays for that legacy layout; current
    queries run in per-query ``raptor-query-*`` scratch dirs, which
    are removed by ``run_query`` itself — the sweep here reclaims
    only the strays a hard-killed query leaves behind. The sweep is
    AGE-GATED (same threshold as the build-scratch sweep): when the
    CPG lives in a shared cache slot, a sibling session's query can
    be live in its own scratch dir at this instant — an unconditional
    sweep would delete the cwd/tmpdir out from under it mid-query."""
    if cpg.owned_dir is not None:
        if cpg.path.parent.absolute() != cpg.owned_dir.absolute():
            logger.warning("Joern graph escaped its owned scratch root: %s", cpg.path)
            return
        if _cleanup_owned_cpg_root(cpg.owned_dir, cpg.owned_dir_identity,
                                   preserve_error=sys.exc_info()[0] is not None):
            cpg.owned_dir_identity = None
        return
    try:
        cpg.path.unlink(missing_ok=True)
        parent = cpg.path.parent
        workspace = parent / "workspace"
        # rmtree only a real directory we own the layout of — never
        # follow a symlink planted at that name.
        if workspace.is_dir() and not workspace.is_symlink():
            rmtree_hardened(workspace)
        now = time.time()
        for stray in parent.glob("raptor-query-*"):
            if not stray.is_dir() or stray.is_symlink():
                continue
            try:
                age = now - stray.stat().st_mtime
            except OSError:
                continue
            if age > _CPG_BUILD_DIR_MAX_AGE_S:
                rmtree_hardened(stray)
        try:
            parent.rmdir()
        except OSError:
            pass
    except OSError as e:
        logger.warning("cleanup_cpg failed: %s", e)


# \b pins each attempt to a word start: a bare \w+ head re-scans a
# hostile identifier run from every offset — quadratic. Dropped
# starts are mid-word false tokens only.
_CALL_RE = re.compile(r"\b(\w+)\s*\(")


def _infer_function(code: str) -> str:
    m = _CALL_RE.search(code)
    return m.group(1) if m else code.strip()


def _infer_call(code: str) -> str:
    m = _CALL_RE.search(code)
    return m.group(1) if m else ""


# Bound on the first-failure excerpt carried by the aggregated
# "failed to parse flow:" entry. Lower cuts into the failure's own
# message (payload excerpts upstream are !r-escaped and 200-bounded,
# plus marker/exception text) and costs diagnosis; higher re-grows the
# very log noise the aggregation exists to bound.
_PARSE_FAILURE_HEAD_CHARS = 500


def _parse_output(stdout: str) -> tuple[list[TaintFlow], list[str]]:
    """Parse Joern stdout for JOERN_FLOW: lines.

    Returns (flows, errors).

    REPL output format drifts across joern versions: the Scala 3 REPL
    (joern 4.x) wraps values in ANSI colour codes and echoes the final
    string as ``val resN: String = \"\"\"JOERN_FLOWS_START...``, and
    each flow may appear multiple times (println + value echoes, the
    latter with escaped quotes).  ``MarkerChunkAssembler`` (delegating
    unchunked lines to ``parse_marker_line``) owns that
    transport tolerance; echo discrimination is by the echo prefix
    shape, not by escaped quotes in the payload (genuinely printed
    records deliberately contain ``\\"`` via jsonEsc).

    A genuinely printed record that fails to decode is recorded in
    ``errors`` regardless of sentinel state: the subprocess transport
    never prints the final-expression sentinels, and sentinel-gated
    error recording let dropped flows read as genuine negatives to
    refuting callers that honour the ``result.errors`` contract.
    Repeated decode failures aggregate into ONE bounded ``errors``
    entry keeping the ``failed to parse flow: `` prefix (the benign-
    noise classifier in ``core.analysis.reachability_gates`` matches
    on that substring) — a transcript-wide transport failure used to
    repeat one line per damaged fragment, unbounded.

    Oversized records arrive chunked (``JOERN_FLOW_PART:`` lines, see
    ``SCALA_FLOW_EMIT_DEF``); the assembler reassembles them before
    parsing, and lines are fed UNSTRIPPED because fragment edges can
    be legitimate spaces inside JSON string content.
    """
    flows: list[TaintFlow] = []
    errors: list[str] = []
    parse_failures: list[str] = []
    seen_flows: set[str] = set()
    assembler = MarkerChunkAssembler("JOERN_FLOW:")

    def _consume(records: list[Any]) -> None:
        for steps_data in records:
            dedupe_key = json.dumps(steps_data, sort_keys=True)
            if dedupe_key in seen_flows:
                continue
            seen_flows.add(dedupe_key)
            if isinstance(steps_data, list) and steps_data:
                steps = [
                    FlowStep.from_dict(s)
                    for s in steps_data if isinstance(s, dict)
                ]
                if steps:
                    src_fn = steps[0].function or _infer_function(steps[0].code)
                    sink_fn = _infer_call(steps[-1].code) if len(steps) > 1 else ""
                    funcs = {s.function for s in steps if s.function}
                    flow = TaintFlow(
                        source_method=src_fn,
                        source_param=steps[0].variable or steps[0].code,
                        sink_call=sink_fn,
                        sink_arg_idx=-1,
                        steps=steps,
                        is_inter_procedural=len(funcs) > 1,
                    )
                    flows.append(flow)

    for raw_line in stdout.splitlines():
        line = strip_ansi(raw_line)
        framing = line.strip()
        # Sentinel lines are framing, never content. This filter runs
        # BEFORE the assembler, so a chunk fragment whose content ends
        # exactly at a chunk boundary with the literal sentinel text is
        # eaten as framing — the resulting sequence gap is a LOUD chunk
        # error (fail-closed), never a silent wrong record; the classic
        # single-line emission always ends "]" and could not hit this.
        if framing.endswith("JOERN_FLOWS_START"):
            continue
        if framing.startswith("JOERN_FLOWS_END") or framing.endswith("JOERN_FLOWS_END"):
            continue

        records, decode_error = assembler.feed_line(line)
        if decode_error is not None:
            parse_failures.append(decode_error)
        _consume(records)
    tail = assembler.finish()
    if tail is not None:
        parse_failures.append(tail)

    if parse_failures:
        # One bounded entry for the whole transcript. The head keeps
        # the first failure verbatim (its embedded payload excerpts
        # are already !r-escaped and 200-bounded upstream); the count
        # preserves the evidence that MORE was lost. A single failure
        # keeps the exact historical message shape.
        head = parse_failures[0][:_PARSE_FAILURE_HEAD_CHARS]
        suppressed = len(parse_failures) - 1
        if suppressed:
            errors.append(
                f"failed to parse flow: {head} "
                f"(+{suppressed} more parse failure(s) suppressed)"
            )
        else:
            errors.append(f"failed to parse flow: {head}")

    return flows, errors


def _parse_dark_methods(stdout: str) -> list[str]:
    """Extract dark-method markers — methods invisible to taint analysis.

    Two marker shapes:

    * ``JOERN_DARK:<name>`` — one method per line.
    * ``JOERN_DIAG:dark_methods:<count>:<name,name,...>`` — the tiered
      taint script's diagnostic line (sample capped at 10 names, so
      the parsed list may undercount the emitted total).
    """
    dark: list[str] = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("JOERN_DARK:"):
            name = line[len("JOERN_DARK:"):].strip()
            if name:
                dark.append(name)
        elif line.startswith("JOERN_DIAG:dark_methods:"):
            payload = line[len("JOERN_DIAG:dark_methods:"):]
            _count, _, sample = payload.partition(":")
            dark.extend(
                n for n in (s.strip() for s in sample.split(",")) if n
            )
    return dark


def _parse_errors(stderr: str) -> list[str]:
    """Extract error messages from Joern stderr."""
    errors: list[str] = []
    for line in stderr.splitlines():
        line = line.strip()
        if not line:
            continue
        low = line.lower()
        if (
            any(kw in low for kw in ("error", "exception", "failed", "fatal"))
            and "deprecated" not in low
            and "warning" not in low
        ):
            errors.append(line)
    return errors


_SUMMARY_MARKER = "METHOD_SUMMARY:"


def _build_summary_batch_query(method_names: list[str]) -> str | None:
    """Build a Joern query that fetches summaries for multiple methods.

    One ``METHOD_SUMMARY:{json}`` line per method with every string
    field jsonEsc'd — the previous pipe-and-comma format carried CPG
    code snippets with zero escaping, so a ``|`` or ``,`` inside a
    snippet forged extra fields/entries. Records are println'd (the
    ``joern --script`` subprocess transport sees stdout but not the
    final expression) AND carried in the final expression's string
    echo (the server's /query-sync returns the final expression echo
    but not println output).
    """
    if not method_names:
        return None
    # fullmatch, not match — the module's own anchoring rule (see
    # escaping.validate_substitution_value): a `$` anchor alone admits
    # a trailing newline, and one admitted name with a raw newline
    # breaks the List(...) literal's compile — the WHOLE batch then
    # returns {} for one bad name.
    safe = [n for n in method_names
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n)]
    if not safe:
        return None
    names_list = ", ".join(f'"{n}"' for n in safe)
    return (
        SCALA_JSON_ESC_DEF + "\n"
        # .take(200) on the RAW element BEFORE jsonEsc — escape-then-
        # truncate can bisect an injected \" and leave a dangling
        # backslash that breaks the whole record.
        'def jsonArr(xs: List[String]): String = '
        'xs.map(x => "\\"" + jsonEsc(x.take(200)) + "\\"")'
        '.mkString("[", ",", "]")\n'
        # Explicit EngineContext, mirroring tiered_taint.sc's
        # `(tier1Ctx)` style: the server REPL session is persistent,
        # and an earlier query's top-level `implicit val engineContext`
        # (standard_sinks.sc declares one) makes bare implicit
        # resolution ambiguous with JoernConsole's own context —
        # a compile error that silently loses the whole batch.
        "val summaryCtx = "
        "io.joern.dataflowengineoss.queryengine.EngineContext()\n"
        f"val names = List({names_list})\n"
        "val summaryLines = names.map { n =>\n"
        "  val m = cpg.method.nameExact(n).headOption.getOrElse(null)\n"
        "  if (m != null) {\n"
        "    val taints = m.parameter.reachableBy(cpg.method.nameExact(n).parameter)(summaryCtx).code.l\n"
        '    val pre = m.ast.isCall.name(".*check.*|.*assert.*|.*validate.*").code.l\n'
        "    val ret = m.methodReturn.typ.name.l\n"
        '    s"""METHOD_SUMMARY:{"method":"${jsonEsc(n)}","found":true,'
        '"taints":${jsonArr(taints)},"pre":${jsonArr(pre)},'
        '"ret":${jsonArr(ret)}}"""\n'
        '  } else s"""METHOD_SUMMARY:{"method":"${jsonEsc(n)}","found":false}"""\n'
        "}\n"
        "summaryLines.foreach(println)\n"
        'summaryLines.mkString("\\n")'
    )


def parse_summary_output(raw: str) -> dict[str, JoernMethodSummary]:
    """Parse ``METHOD_SUMMARY:{json}`` lines into JoernMethodSummary objects.

    ``parse_marker_records`` owns the transport tolerance: ANSI strip,
    echo prefixes/framing, Java-escaped value-echo recovery (a
    ONE-method batch's final expression echoes as a single-line escaped
    string), and println/echo dedupe.  A genuinely printed record that
    fails to decode is logged as a warning — the return shape has no
    error slot, so the log is the record; echo duplicates stay silent.
    """
    records, errors = parse_marker_records(raw, _SUMMARY_MARKER)
    for err in errors:
        logger.warning("method summary record dropped: %s", err)
    results: dict[str, JoernMethodSummary] = {}
    for data in records:
        if not isinstance(data, dict) or not data.get("found"):
            continue
        name = data.get("method", "")
        if not isinstance(name, str) or not name:
            continue
        results[name] = JoernMethodSummary(
            method=name,
            taint_rules=[str(v) for v in data.get("taints") or [] if v],
            preconditions=[str(v) for v in data.get("pre") or [] if v],
            returns=[str(v) for v in data.get("ret") or [] if v],
        )
    return results
