"""External-tool probing — the one way to ask "is tool X here, and
which version?".

Consolidates the ``shutil.which`` + ``--version`` subprocess idiom
repeated across the tree. The copies had drifted on three axes this
module fixes once:

* **Environment**: several probes inherited the caller's full
  environment (semgrep, coccinelle, tool_readiness, the corpora
  toolchain recorder) instead of ``RaptorConfig.get_safe_env()`` —
  version probes exec real binaries, and env-injection vectors
  (``JAVA_TOOL_OPTIONS``, ``LD_PRELOAD``…) apply to them like any
  other subprocess. Probes here always use the sanitised env
  (``safe_subprocess_env``): when ``core.config`` cannot import,
  the probe gets a minimal allowlisted env — never the parent's.
* **TOCTOU**: some probes ``which()``-checked availability and then
  exec'd the BARE tool name, letting a PATH rewrite between check and
  exec swap the binary (the race packages/coccinelle/runner.py
  documents). Probes here exec the resolved absolute path.
* **Working directory**: version probes run from the filesystem root,
  stopping project/ancestor configuration discovery before tool startup.
  Relative PATH results are pinned absolute before changing directory.
* **Output access**: tools print versions to stdout or stderr
  (``java -version``!) — :attr:`ToolInfo.first_line` implements the
  common ``stdout-else-stderr`` first-line convention; the raw streams
  stay available for tool-specific parsing.

Argv is always list-based; nothing here goes near a shell.

The per-process cache exists for hot callers (per-finding probes) and
caches negative results too. It is OPT-IN per call site: callers whose
tests patch ``subprocess.run`` per-test (the norm for version()
surfaces) pass ``use_cache=False`` and stay hermetic without knowing
about this module's state. :func:`_reset_probe_cache` is the test hook.

:func:`probe_patiently` is for answers that decide WHAT is scanned or how
safely. On a busy machine a tool can need longer than a short limit, so it
waits longer, asks once more, and remembers an answer for this exact file.
"No answer" (``returncode is None``) is never the same as "too old": a caller
must not choose a less safe or less complete run because of it.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Future
from contextlib import contextmanager
import logging
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from core.security.env_sanitisation import safe_subprocess_env
from core.run.scratch import scratch_dir
from core.run.waiting_notice import waiting_notice

logger = logging.getLogger(__name__)

__all__ = ["ToolInfo", "announced_wait", "ask_patiently", "executable_identity", "probe",
           "probe_patiently", "reported_version", "run_whole_group"]

# (?<!\d) pins the match to the start of its digit run (a bare
# leading \d+ re-scans a digit run from every position — quadratic);
# the earliest match always starts at the run start, so the
# extracted version is unchanged.
_VERSION_RE = re.compile(r"(?<!\d)(\d+)\.(\d+)(?:\.(\d+))?")

#: Per-stream retention cap on probe output (see the run call for the
#: rationale). 64k chars keeps every real tool's banner intact.
_CAPTURE_RETAIN_CHARS = 64 * 1024

#: A tool that needs several seconds for its version on a busy machine must
#: still answer on a slower or busier one.
PATIENT_TIMEOUT_S = 60.0
PATIENT_ATTEMPTS = 2
#: A missing answer holds only this long: the parts of a run do not each wait
#: for a tool that hangs, and a later part asks again.
NO_ANSWER_KEPT_S = 300.0
#: After this long without an answer the user is told what RAPTOR waits for.
WAITING_NOTICE_AFTER_S = 10.0
_WAITING_SAID: set[str] = set()

_PATIENT_LOCK = threading.Lock()
_PATIENT_PENDING: "dict[tuple[object, ...], Future[ToolInfo | None]]" = {}
_PATIENT_ANSWERS: "dict[tuple[object, ...], tuple[ToolInfo, float | None]]" = {}

_CACHE_LOCK = threading.Lock()
_CACHE: dict[tuple[str, tuple[str, ...], bool], ToolInfo | None] = {}


def reported_version(value: object) -> str | None:
    """Bound an optional tool-reported label without parsing or probing it.

    Empty/missing metadata is unknown (the empty string); malformed metadata
    returns None. Printable labels up to 256 characters preserve development
    and vendor suffixes without retaining arbitrary report payloads.
    """
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > 256 or (value and not value.isprintable()):
        return None
    return value


@dataclass(frozen=True)
class ToolInfo:
    """Result of one tool probe.

    ``returncode is None`` means the probe subprocess itself failed
    (timeout / exec error) — the tool exists on PATH but did not
    answer. A missing tool is represented by :func:`probe` returning
    ``None``, not by a ``ToolInfo``.
    """

    name: str
    path: str
    args: tuple[str, ...] = ("--version",)
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    # Not part of identity/comparison; carried for diagnostics.
    error: str = field(default="", compare=False)

    @property
    def first_line(self) -> str | None:
        """First line of stdout-else-stderr (the convention most
        version probes implement by hand), or ``None`` when the tool
        produced no output."""
        out = (self.stdout or self.stderr or "").strip()
        return out.splitlines()[0] if out else None

    def version_tuple(self) -> tuple[int, ...] | None:
        """Best-effort ``(major, minor[, patch])`` ints from the first
        version-looking token in :attr:`first_line`, or ``None``."""
        line = self.first_line
        if not line:
            return None
        m = _VERSION_RE.search(line)
        if not m:
            return None
        return tuple(int(g) for g in m.groups() if g is not None)


@contextmanager
def _probe_environment(isolated_home: bool):
    env = safe_subprocess_env(strip_target_markers=True)
    # Version discovery must not populate shared interpreter bytecode caches.
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if not isolated_home:
        yield env
        return
    # Some --version commands initialize settings and logs. Keep those writes
    # inside the caller's writable scratch, never in the operator's HOME.
    with scratch_dir("raptor-toolprobe-", dir=env.get("TMPDIR"), keepalive=True) as home:
        env["HOME"] = str(home)
        for name, suffix in (("XDG_CONFIG_HOME", ".config"),
                             ("XDG_CACHE_HOME", ".cache"),
                             ("XDG_DATA_HOME", ".local/share"),
                             ("XDG_STATE_HOME", ".local/state")):
            path = Path(home) / suffix
            path.mkdir(mode=0o700, parents=True)
            env[name] = str(path)
        yield env


def run_whole_group(argv: list[str], *, timeout: float, **options) -> subprocess.CompletedProcess:
    """``subprocess.run(capture_output=True)`` that leaves no program behind.

    Tools like ``codeql`` are a script that starts the real program. When the
    time is up or the wait is interrupted, that program has to end as well.
    """
    for name in ("capture_output", "check"):
        options.pop(name, None)
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True, **options) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except BaseException:
            if process.returncode is None:  # so the number still belongs to this group
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    process.kill()
            raise
    return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def probe(
    name: str,
    *,
    args: tuple[str, ...] = ("--version",),
    timeout: float = 10,
    use_cache: bool = False,
    isolated_home: bool = False,
    run: Callable[..., subprocess.CompletedProcess] | None = None,
) -> ToolInfo | None:
    """Locate *name* on PATH and run it with *args*.

    Returns ``None`` when the tool is not on PATH. Otherwise returns a
    :class:`ToolInfo`; a probe-execution failure (timeout, exec error)
    yields ``returncode=None`` with empty streams rather than raising.

    ``isolated_home=True`` gives stateful tools a temporary HOME and XDG
    directories, removed after the probe (including timeout/error paths).

    ``run`` starts the program instead of ``subprocess.run`` and gets the same
    arguments, for a tool that needs a sandbox. Such a result is never cached.

    ``use_cache=True`` memoises per ``(name, args, isolated_home)`` — including the
    not-on-PATH result — for hot call sites; leave it off where tests
    patch ``shutil.which`` / ``subprocess.run`` per-test.
    """
    key = (name, args, isolated_home)
    use_cache = use_cache and run is None
    if use_cache:
        with _CACHE_LOCK:
            if key in _CACHE:
                return _CACHE[key]
    path = shutil.which(name)
    if path is None:
        info: ToolInfo | None = None
    else:
        try:
            path = os.path.abspath(path)
            with _probe_environment(isolated_home) as env:
                proc = (run or subprocess.run)(
                    [path, *args],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=timeout,
                    cwd=os.sep,
                    env=env,
                )
            # Retention cap: probes exec whatever PATH resolves, and a
            # hostile tool can answer --version with an arbitrarily
            # large stream — every ToolInfo consumer wants a first
            # line, not the payload. The capture itself stays
            # subprocess.run (the module's patched-run test contract);
            # the timeout limits elapsed execution, not the number of
            # captured bytes or the transient capture buffer size.
            info = ToolInfo(
                name=name, path=path, args=args,
                returncode=proc.returncode,
                stdout=(proc.stdout or "")[:_CAPTURE_RETAIN_CHARS],
                stderr=(proc.stderr or "")[:_CAPTURE_RETAIN_CHARS],
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            logger.debug("toolprobe: %s %s failed: %s", name, args, exc)
            info = ToolInfo(
                name=name, path=path, args=args,
                returncode=None,
                error=f"{type(exc).__name__}: {exc}",
            )
    if use_cache:
        with _CACHE_LOCK:
            _CACHE[key] = info
    return info


def executable_identity(executable: str | None) -> tuple[object, ...] | None:
    """The exact file behind *executable*, or ``None`` if it cannot be told."""
    try:
        path = shutil.which(executable) if executable else None
        if path is None:
            return None
        path = os.path.abspath(path)
        resolved = os.path.realpath(path)
        stat = os.stat(resolved)
    except (OSError, ValueError, TypeError):
        return None
    return (path, resolved, stat.st_dev, stat.st_ino, stat.st_size,
            stat.st_mtime_ns, stat.st_ctime_ns)


def _succeeded(info: ToolInfo) -> bool:
    return info.returncode == 0


def _why_unanswered(info: ToolInfo) -> str:
    if info.returncode is not None:
        return f"exit code {info.returncode}"
    if info.error.startswith(subprocess.TimeoutExpired.__name__):
        return "no answer in time"  # the full text repeats the whole command
    return info.error


def _say_waiting(executable: str) -> None:
    """Tell the user once for each tool."""
    name = os.path.basename(executable)
    with _PATIENT_LOCK:
        if name in _WAITING_SAID:
            return
        _WAITING_SAID.add(name)
    logger.warning("%s", waiting_notice(name))


@contextmanager
def announced_wait(executable: str):
    """Tell the user if the block takes longer than ``WAITING_NOTICE_AFTER_S``."""
    notice = threading.Timer(WAITING_NOTICE_AFTER_S, _say_waiting, (executable,))
    notice.daemon = True
    notice.start()
    try:
        yield
    finally:
        notice.cancel()


def ask_patiently(
    executable: str,
    question: tuple[object, ...],
    ask: Callable[[float], ToolInfo | None],
    *,
    answered: Callable[[ToolInfo], bool] = _succeeded,
    attempts: int = PATIENT_ATTEMPTS,
) -> ToolInfo | None:
    """Call *ask* with a generous time limit, and again if there is no answer.

    An answer is remembered for this process, this *question* and the exact
    file behind *executable*; a missing answer only for ``NO_ANSWER_KEPT_S``.
    Parallel callers share one call and its result. *answered* says whether a result answers the
    question: a tool that ran out of memory, for example, has not answered.
    A wait of more than ``WAITING_NOTICE_AFTER_S`` is announced to the user.
    """
    def attempt() -> ToolInfo | None:
        with announced_wait(executable):
            return ask_until_answered()

    def ask_until_answered() -> ToolInfo | None:
        info = None
        for number in range(1, attempts + 1):
            info = ask(PATIENT_TIMEOUT_S)
            if info is None or answered(info):
                return info
            logger.info("%s did not answer a question about its version or options (attempt %d of %d): %s",
                        os.path.basename(executable), number, attempts,
                        _why_unanswered(info))
        return info

    identity = executable_identity(executable)
    if identity is None:
        return attempt()
    key = (*identity, *question)
    with _PATIENT_LOCK:
        known = _PATIENT_ANSWERS.get(key)
        if known is not None and (known[1] is None or time.monotonic() < known[1]):
            return known[0]
        pending = _PATIENT_PENDING.get(key)
        mine = pending is None
        if pending is None:
            pending = _PATIENT_PENDING[key] = Future()
    if not mine:
        return pending.result()
    try:
        info = attempt()
    except BaseException as exc:
        with _PATIENT_LOCK:
            _PATIENT_PENDING.pop(key, None)
        pending.set_exception(exc)
        raise
    with _PATIENT_LOCK:
        if info is not None and executable_identity(executable) == identity:
            _PATIENT_ANSWERS[key] = (
                info, None if answered(info) else time.monotonic() + NO_ANSWER_KEPT_S)
        _PATIENT_PENDING.pop(key, None)
    pending.set_result(info)
    return info


def probe_patiently(
    name: str,
    *,
    args: tuple[str, ...] = ("--version",),
    isolated_home: bool = False,
    executable: str | None = None,
    run: Callable[..., subprocess.CompletedProcess] | None = None,
    answered: Callable[[ToolInfo], bool] = _succeeded,
    attempts: int = PATIENT_ATTEMPTS,
) -> ToolInfo | None:
    """:func:`probe` for an answer that decides what is scanned, or how safely.

    *executable* names the tool that answers when *name* only starts it.
    *run* starts the program, as in :func:`probe`.
    """
    return ask_patiently(
        executable or name, (name, args, isolated_home, run is not None),
        lambda timeout: probe(name, args=args, timeout=timeout,
                              isolated_home=isolated_home, run=run),
        answered=answered, attempts=attempts)


def _forget_patient_answers() -> None:
    """Also replaces a lock that a forked child may have inherited locked."""
    global _PATIENT_LOCK
    _PATIENT_LOCK = threading.Lock()
    _PATIENT_PENDING.clear()
    _PATIENT_ANSWERS.clear()
    _WAITING_SAID.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_forget_patient_answers)


def _reset_probe_cache() -> None:
    """Clear the probe cache (test hook)."""
    with _CACHE_LOCK:
        _CACHE.clear()
    _forget_patient_answers()
