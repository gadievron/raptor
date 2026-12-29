"""Wrapper for Ghidra's ``analyzeHeadless`` command."""

from __future__ import annotations

import getpass
import os
import logging
import re
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from core.sandbox._pathpin import PythonRuntimeAlias

from core.sandbox.preexec import cpu_limits_for_wall_time
from core.sandbox.settings import bind_settings
from core.sandbox.tool_folders import file_folder, input_grant, is_shared_folder, own_folder
from core.security.config_location import refuse_config_overlap
from core.security.log_sanitisation import sanitise_for_terminal
from core.run.scratch import scratch_dir

from .detect import get_project_dir, get_project_name
from .export_script_java import EXPORT_SCRIPT_JAVA
from .project_util import prepare_working_copy
from core.security.env_sanitisation import safe_subprocess_env
from core.security.log_sanitisation import escape_nonprintable

logger = logging.getLogger(__name__)


class GhidraError(Exception):
    """Raised when a Ghidra headless operation fails."""


class GhidraProjectExistsError(GhidraError):
    """A create destination is already occupied.

    Distinct from the general failure class so callers can treat it
    as terminal (operator must choose: reuse the existing .gpr
    explicitly, or remove it) instead of degrading to a fallback
    engine that would overwrite the existing project's artifacts.
    """


def _find_headless() -> str:
    """Locate ``analyzeHeadless`` on PATH.  Raises GhidraError if absent."""
    binary = shutil.which("analyzeHeadless")
    if not binary:
        raise GhidraError(
            "analyzeHeadless not found on PATH — install Ghidra and "
            "ensure analyzeHeadless is accessible"
        )
    return binary


def _selected_headless(backend_path: Path | str | None) -> str:
    """Use an explicit absolute backend when supplied; preserve legacy PATH API."""
    if backend_path is None:
        return _find_headless()
    selected = Path(backend_path)
    if not selected.is_absolute():
        raise GhidraError("selected analyzeHeadless backend must be absolute")
    resolved = selected.resolve(strict=True)
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise GhidraError("selected analyzeHeadless backend is not executable")
    return str(resolved)


def _inherited_jvm_cgroup_limits() -> tuple[int | None, int | None]:
    """Read finite cgroup-v2 ancestry constraints; missing data stays unknown."""
    root = Path("/sys/fs/cgroup")
    try:
        groups = Path("/proc/self/cgroup").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None, None
    relative = next((line[3:] for line in groups if line.startswith("0::")), None)
    if relative is None or not relative.startswith("/") or ".." in Path(relative).parts:
        logger.debug('Ghidra JVM cgroup budget unknown: missing or malformed process membership')
        return None, None
    node = root / relative.lstrip("/")
    memory = []
    cpus = []
    while True:
        for filename in ("memory.max", "cpu.max"):
            try:
                value = (node / filename).read_text(encoding="ascii").strip().split()
                if filename == "memory.max" and len(value) == 1 and value[0] != "max":
                    limit = int(value[0])
                    if limit >= 0:
                        memory.append(limit)
                elif filename == "cpu.max" and len(value) == 2 and value[0] != "max":
                    quota, period = map(int, value)
                    if quota > 0 and period > 0:
                        cpus.append(max(1, quota // period))
            except OSError:
                logger.debug('Ghidra JVM cgroup %s budget unavailable', filename)
            except ValueError:
                logger.debug('Ghidra JVM cgroup %s budget malformed', filename)
            # Missing/malformed data is unknown, not evidence of unlimited
            # resources. The inherited rlimit and declared limits still apply.
        if node == root:
            break
        node = node.parent
    return min(memory) if memory else None, min(cpus) if cpus else None


def _jvm_resource_budget() -> tuple[int | None, int]:
    """Combine inherited AS with the same prospective limits sandbox.run uses."""
    from core.sandbox.preexec import _DEFAULT_LIMITS, _load_user_limits
    from core.sandbox.job_budget import load_budget
    from core.tuning import _detect_available_cpus

    memory = []
    try:
        import resource
    except ImportError:
        pass  # Platforms without rlimits retain the remaining known constraints.
    else:
        soft, _hard = resource.getrlimit(resource.RLIMIT_AS)
        if soft != resource.RLIM_INFINITY:
            memory.append(soft)
    limits = {**_DEFAULT_LIMITS, **_load_user_limits()}
    if limits['memory_mb'] > 0:
        memory.append(limits['memory_mb'] * 1024**2)
    cpus = _detect_available_cpus()
    declared = load_budget(None)
    if declared is not None:
        controls = dict(declared.controls)
        if 'memory.max' in controls:
            memory.append(int(controls['memory.max']))
        if 'cpu.max' in controls:
            quota, period = map(int, controls['cpu.max'].split())
            cpus = min(cpus, max(1, quota // period))
    inherited_memory, inherited_cpus = _inherited_jvm_cgroup_limits()
    if inherited_memory is not None:
        memory.append(inherited_memory)
    if inherited_cpus is not None:
        cpus = min(cpus, inherited_cpus)
    return min(memory) if memory else None, cpus


def _bounded_jvm_env(env: dict, memory_bytes: int | None, available_cpus: int) -> dict:
    """Choose conservative JVM defaults without changing any OS resource limit.

    Under finite memory, use at most a quarter for the default heap and leave
    the rest for metaspace/code cache, mapped libraries, native analysis and
    thread stacks. The worker heuristic gets one CPU per 512 MiB of heap,
    subject also to one CPU per 2 GiB of total budget and actual CPU availability.
    These are conservative defaults, not a hard thread/RSS cap or a cure for
    NPROC/PID exhaustion. Valid trusted overrides retain their values.
    """
    import shlex

    mib = 1024**2
    result = dict(env)
    if type(available_cpus) is not int or available_cpus < 1:
        raise GhidraError('invalid Ghidra JVM CPU availability')
    raw_options = result.get('JAVA_TOOL_OPTIONS', '')
    if type(raw_options) is not str:
        raise GhidraError('invalid trusted Ghidra JVM options')
    try:
        options = shlex.split(raw_options)
    except ValueError as exc:
        raise GhidraError('malformed trusted Ghidra JVM options') from exc
    def size(value):
        match = re.fullmatch(r'([1-9][0-9]*)([kKmMgG]?)', value) if type(value) is str else None
        if match is None:
            raise GhidraError('invalid trusted Ghidra JVM heap setting')
        amount = int(match[1]) * {'': 1, 'k': 1024, 'm': mib, 'g': 1024**3}[match[2].lower()]
        if amount % 1024:
            raise GhidraError('trusted Ghidra JVM heap must be a multiple of 1024 bytes')
        return amount
    heap_flags = [v[4:] if v.startswith('-Xmx') else v.split('=', 1)[1]
                  for v in options if v.startswith(('-Xmx', '-XX:MaxHeapSize='))]
    if len(heap_flags) > 1:
        raise GhidraError('duplicate trusted Ghidra JVM maximum heap settings')
    configured = result.get('GHIDRA_HEADLESS_MAXMEM')
    if configured is not None and (type(configured) is not str or re.fullmatch(r'[1-9][0-9]*[kKmMgG]', configured) is None):
        raise GhidraError('invalid trusted Ghidra headless maximum memory')
    heap = size(configured) if configured is not None else None
    if heap_flags:
        option_heap = size(heap_flags[0])
        if heap is not None and heap != option_heap:
            raise GhidraError('conflicting trusted Ghidra JVM maximum heap settings')
        heap = option_heap
    if memory_bytes is not None and memory_bytes <= 0:
        raise GhidraError('no finite memory budget available for Ghidra JVM')
    if heap is None:
        heap = 4096 * mib if memory_bytes is None else min(4096 * mib, memory_bytes // (4 * mib) * mib)
        if heap < 256 * mib:
            raise GhidraError('finite memory budget too small for default Ghidra JVM heap')
    if heap <= 2 * mib:
        raise GhidraError('trusted Ghidra JVM heap must exceed 2 MiB')
    if memory_bytes is not None and heap > memory_bytes // 2:
        raise GhidraError('trusted Ghidra JVM heap exceeds half the finite memory budget')
    for value in options:
        initial = value[4:] if value.startswith('-Xms') else value.split('=', 1)[1] if value.startswith('-XX:InitialHeapSize=') else None
        if initial is not None and size(initial) > heap:
            raise GhidraError('trusted Ghidra JVM initial heap exceeds maximum heap')
    cpu_ceiling = available_cpus
    if memory_bytes is not None:
        cpu_ceiling = min(cpu_ceiling, max(1, heap // (512 * mib)), max(1, memory_bytes // (2048 * mib)))
    cpu_flags = [v.split('=', 1)[1] for v in options if v.startswith('-XX:ActiveProcessorCount=')]
    if len(cpu_flags) > 1:
        raise GhidraError('duplicate trusted Ghidra JVM processor settings')
    if cpu_flags:
        value = cpu_flags[0]
        if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= available_cpus:
            raise GhidraError('trusted Ghidra JVM processor setting exceeds available CPU allocation')
    else:
        result['JAVA_TOOL_OPTIONS'] = (result.get('JAVA_TOOL_OPTIONS', '') + f' -XX:ActiveProcessorCount={cpu_ceiling}').strip()
    # An explicit trusted CPU choice may exceed the conservative auto heuristic,
    # but never the actual affinity/quota allocation. Do not silently clamp it.
    # Existing sanitisation remains authoritative; never read ambient JAVA/GHIDRA
    # variables here. Preserve a valid trusted scalar, or encode the chosen size.
    result['GHIDRA_HEADLESS_MAXMEM'] = configured if configured is not None else f'{heap // 1024}K'
    logger.debug('Ghidra JVM resource defaults: heap=%s memory_budget=%s cpu_ceiling=%s',
                 result['GHIDRA_HEADLESS_MAXMEM'], memory_bytes, cpu_ceiling)
    return result


# Memory limit, scratch folder and home of the JVM, and the install that the
# pyghidra worker loads.
JVM_SETTINGS = ("TMPDIR", "JAVA_TOOL_OPTIONS", "GHIDRA_HEADLESS_MAXMEM",
                "GHIDRA_INSTALL_DIR")


def _safe_env() -> dict:
    """Build a sanitised environment for the analyzeHeadless subprocess.

    Defaults to at most 4 GiB heap, reduced under finite inherited or
    declared memory budgets; CPU heuristics respect memory/CPU availability.
    The base comes from the shared fail-closed helper: when
    ``RaptorConfig`` is unavailable the JVM gets a minimal
    allowlisted environment, never the full caller environment
    (which would hand API keys to a JVM that parses
    attacker-controlled data and falsify the
    ``env_caller_filtered=True`` assertion at the sandbox call).
    """
    env = safe_subprocess_env()
    memory_bytes, cpus = _jvm_resource_budget()
    return _bounded_jvm_env(env, memory_bytes, cpus)


def _install_read_paths(headless: str) -> list[str | PythonRuntimeAlias]:
    """Read-allowlist extras for the sandboxed JVM.

    With ``restrict_reads`` the sandbox allows system dirs, /tmp,
    target, and output only — the Ghidra install tree (often under
    $HOME) must be granted explicitly. Resolves through the
    ``analyzeHeadless`` symlink to the install root (the wrapper
    lives in ``<install>/support/``).
    """
    real = Path(headless).resolve()
    if real.parent.name == "support" and not is_shared_folder(real.parent.parent):
        paths: list[str | PythonRuntimeAlias] = [str(real.parent.parent)]
    else:
        # A copied/wrapper analyzeHeadless outside <install>/support/
        # — parent.parent could be $HOME (e.g. ~/bin). Grant only the
        # wrapper's own directory rather than silently widening.
        logger.warning(
            "analyzeHeadless at %s is not under a support/ dir — "
            "granting only its own files to the sandbox read set",
            real,
        )
        paths = [own_folder(real)]
    install_dir = os.environ.get("GHIDRA_INSTALL_DIR")
    if install_dir:
        candidate = Path(install_dir)
        resolved = str(candidate.resolve())
        valid = (
            candidate.is_absolute()
            and (candidate / "support" / "analyzeHeadless").is_file()
            and not is_shared_folder(resolved)
        )
        if valid and resolved not in paths:
            paths.append(resolved)
        elif not valid:
            logger.warning(
                "GHIDRA_INSTALL_DIR=%s does not look like a Ghidra "
                "install in a folder of its own (no support/analyzeHeadless, "
                "or a shared folder) — not granting it to the sandbox read "
                "set", install_dir,
            )
    return paths


def _jvm_scoped_env(work_path: Path) -> dict:
    """Sanitised env pointing every JVM home/tmp surface at *work_path*.

    Ghidra's launcher demands a writable user home (launch prefs, JDK
    detection cache). $HOME alone is not enough: the JDK derives
    user.home from the passwd entry, and inside the sandbox user
    namespace the uid maps to nobody (Debian home /nonexistent).
    JAVA_TOOL_OPTIONS reaches every JVM the launcher spawns. Ghidra
    also buffers database work in java.io.tmpdir; host /tmp is not
    granted under restrict_reads, so it is pinned inside *work_path*
    too. prepare_working_copy stamps the project OWNER to the invoking
    OS user; the sandboxed JVM's passwd-derived user.name is nobody,
    so force it back to the stamped owner or Ghidra refuses the
    project (NotOwnerException).

    CPU and heap defaults are derived separately by _bounded_jvm_env from
    the actual CPU allocation and finite memory budget, while validated
    trusted overrides retain their values. These settings bound JVM defaults,
    not OS resource limits or the number of threads a workload can create.
    *work_path* must be inside the sandbox's writable scope.
    """
    jvm_tmp = work_path / "jvm-tmp"
    jvm_tmp.mkdir(exist_ok=True)
    env = _safe_env()
    return dict(
        env,
        HOME=str(work_path),
        TMPDIR=str(jvm_tmp),
        XDG_CONFIG_HOME=str(work_path / ".config"),
        XDG_CACHE_HOME=str(work_path / ".cache"),
        XDG_STATE_HOME=str(work_path / ".local/state"),
        JAVA_TOOL_OPTIONS=(
            env.get("JAVA_TOOL_OPTIONS", "")
            + f" -Duser.home={work_path}"
            + f" -Djava.io.tmpdir={jvm_tmp}"
            + f" -Duser.name={getpass.getuser()}"
        ).strip(),
    )


def _project_process_args(
    project_name: str, program_name: Optional[str],
) -> tuple:
    """Resolve a possibly folder-qualified program name for headless.

    ``analyzeHeadless`` addresses programs in project subfolders by
    appending the folder path to the PROJECT NAME argument
    (``proj/sub/dir``); ``-process`` takes only the leaf program
    name. A bare name (no ``/``) passes through unchanged.
    """
    if not program_name:
        return project_name, ["-process"]
    stripped = program_name.strip("/")
    # Program names come from the analysed project's own database
    # (attacker-controlled): a dash-leading leaf would be parsed by
    # analyzeHeadless as its next SWITCH (-deleteProject and friends),
    # and an empty component would corrupt the project path. Refuse.
    parts = stripped.split("/")
    if any(not part or part.startswith("-") or part == ".." for part in parts):
        raise GhidraError(
            f"refusing suspicious program name: {program_name!r} "
            "(empty, dash-leading, or traversal component)"
        )
    if len(parts) == 1:
        return project_name, ["-process", stripped]
    folder = "/".join(parts[:-1])
    return f"{project_name}/{folder}", ["-process", parts[-1]]


def _refuse_hidden_path_elements(path: Path, what: str) -> None:
    """Fail fast when *path* contains a dot-prefixed element.

    Ghidra's ProjectLocator rejects any project path with a
    dot-prefixed element ("Path element starting with '.' is not
    permitted"), and the working copy analyzeHeadless opens lives
    under *path* — but the JVM-side failure is cryptic and surfaces
    only after a full launch. Refuse here with an actionable message
    instead.

    Validates the TEXTUAL absolute form (os.path.abspath — no
    symlink dereference): that is the string the JVM receives.
    resolve() would both falsely refuse a visible symlink into a
    hidden real directory (which Ghidra opens fine) and falsely pass
    a textual .hidden element whose final component symlinks to a
    visible directory (which Ghidra rejects).
    """
    hidden = [p for p in Path(os.path.abspath(str(path))).parts
              if p.startswith(".") and p not in (".", "..")]
    if hidden:
        raise GhidraError(
            f"cannot place the Ghidra {what} under {path}: path "
            f"element(s) {hidden!r} start with '.' and Ghidra "
            "refuses project paths containing hidden directories — "
            "use an output location without dot-prefixed components"
        )


def _refuse_symlinked_path(path: Path, what: str) -> Path:
    """Refuse *path* when any existing component is a symlink; return
    the normalized absolute form.

    The sandbox realpath-resolves its write grants, so a planted
    symlink at (or above) the destination redirects both this
    module's own ``mkdir`` and the JVM's whole write scope to the
    symlink's TARGET — outside the RAPTOR-owned output location the
    caller believes it granted. Textual abspath == realpath exactly
    when no component dereferences a symlink (not-yet-existing tail
    components resolve textually), same validation posture as
    ``_refuse_hidden_path_elements``. The returned abspath is what
    downstream argv/grants must use — normalization also keeps a
    relative destination from reaching analyzeHeadless's positional
    project-directory argument unanchored.
    """
    ab = os.path.abspath(str(path))
    if os.path.realpath(ab) != ab:
        raise GhidraError(
            f"cannot place the Ghidra {what} under {path}: a path "
            "component is a symlink — the sandboxed JVM's write "
            "grant would follow it outside the intended output "
            "location; use a symlink-free output path"
        )
    return Path(ab)


def _remove_created_project(project_dir: Path) -> None:
    """Attempt every artifact from this failed create, without masking it."""
    from core.build.artifacts import cleanup_build_paths
    from core.project.registry_home import refuse_registry_overlap

    for name in ("raptor.rep", "raptor.gpr", "raptor.lock", "raptor.lock~"):
        path = project_dir / name
        try:
            refuse_registry_overlap(path)
            pending = [path]
            cleanup_build_paths(pending)
            if pending:
                logger.warning("Incomplete Ghidra create artifact retained: %r", path)
        except BaseException:
            logger.warning("Failed Ghidra create cleanup incomplete: %r", path, exc_info=True)


def _jvm_exception_context(stdout: str, stderr: str) -> str:
    """Keep bounded exception lines before long Java stacks bury their root cause."""
    lines = []
    remaining = 1024
    markers = ("Exception", "Error", "Caused by:", "pthread_create",
               "unable to create", "Failed to start", "ERROR:", "FATAL:")
    for label, stream in (("stdout", stdout), ("stderr", stderr)):
        if type(stream) is not str:
            continue
        # Scan at most 128 KiB per stream, including both ends. Substring
        # checks avoid regex backtracking on hostile, very long tool output.
        windows = (stream,) if len(stream) <= 131072 else (stream[:65536], stream[-65536:])
        for window in windows:
            for candidate in window.splitlines():
                candidate = candidate[:512]
                if not any(marker in candidate for marker in markers):
                    continue
                line = f"{label}: {candidate[:256]}"
                if line in lines:
                    continue
                line = line[:max(0, remaining - 1)]
                if not line:
                    break
                lines.append(line)
                remaining -= len(line) + 1
                if remaining <= 1:
                    break
            if remaining <= 1:
                break
        if remaining <= 1:
            break
    if not lines:
        return ""
    # Bound the rendered summary too: control characters can expand on escape.
    summary = sanitise_for_terminal("\n".join(lines), max_len=4096)
    return "\n--- JVM exception summary (bounded) ---\n" + summary


def _jvm_crash_context(project_dir: Path, stdout: str, stderr: str) -> str:
    """Retain bounded named crash diagnostics before caller scratch cleanup."""
    from core.source import open_regular_beneath

    # Never follow a path supplied by process output. Only a JVM report's
    # numeric basename in the already-owned project directory is eligible.
    output = "\n".join(value[-8192:] for value in (stdout, stderr) if type(value) is str)
    tried = set()  # type: set[str]
    for match in re.finditer(r"\bhs_err_pid[0-9]{1,20}\.log\b", output):
        name = match.group(0)
        if name in tried:
            continue
        if len(tried) >= 4:
            break
        tried.add(name)
        try:
            stream = open_regular_beneath(project_dir, name, "rb")
            if stream is None:
                continue
            with stream:
                raw = stream.read(16385)
        except (OSError, ValueError):
            continue
        truncated = len(raw) > 16384
        text = escape_nonprintable(raw[:16384].decode("utf-8", errors="replace"))
        suffix = " (truncated to 16384 bytes)" if truncated else ""
        return f"\n--- JVM crash report {name}{suffix} ---\n{text}"
    return ""


def create_project_from_binary(
    binary_path: Path,
    project_dir: Path,
    *,
    timeout: int = 3600,
    backend_path: Path | str | None = None,
) -> Path:
    """Create a Ghidra project by importing a raw binary.

    Runs ``analyzeHeadless -import`` with full auto-analysis into
    *project_dir* (created if missing). The project is named
    ``raptor`` — a fixed, RAPTOR-chosen name, so the attacker-chosen
    binary filename never reaches analyzeHeadless's project-name
    argument (a dash-leading name would be parsed as a switch, same
    class as ``_project_process_args``'s refusal).

    Args:
        binary_path: The raw binary to import.
        project_dir: RAPTOR-owned directory to create the project in.
        timeout: Maximum seconds for the headless process. Default
            3600, not the 300s metadata-export cap — import runs full
            auto-analysis, which is minutes-long on large binaries.

    Returns:
        The created ``.gpr`` path.

    Raises:
        GhidraError: If Ghidra is not installed, the destination is
            already occupied, or the import fails.
    """
    _refuse_hidden_path_elements(project_dir, "project")
    project_dir = _refuse_symlinked_path(project_dir, "project")
    headless = _selected_headless(backend_path)
    binary_path = Path(binary_path).resolve()
    gpr_path = project_dir / "raptor.gpr"

    # Same posture as import_enrichments' destination check: a
    # pre-placed project would be silently trusted (and analyzeHeadless
    # refuses a conflicting program file anyway) — refuse instead of
    # guessing. The .rep directory and lock are as load-bearing as the
    # .gpr marker itself. Distinct exception type: callers must treat
    # this as terminal, never as a degrade-to-fallback condition.
    for leftover in (
        gpr_path,
        gpr_path.with_suffix(".rep"),
        project_dir / "raptor.lock",
        project_dir / "raptor.lock~",
    ):
        if leftover.exists() or leftover.is_symlink():
            raise GhidraProjectExistsError(
                f"destination already exists: {leftover} — remove it, "
                f"or import the existing project by passing "
                f"{gpr_path} directly"
            )

    project_dir.mkdir(parents=True, exist_ok=True)
    complete = False
    try:
        # JVM home/tmp inside the writable scope (see export_project for
        # the /tmp-grant rationale).
        with scratch_dir("raptor-ghidra-create-", dir=project_dir,
                         keepalive=True) as work_path:
            work_dir = str(work_path)
            env = _jvm_scoped_env(Path(work_dir))

            cmd = [
                headless,
                str(project_dir),
                "raptor",
                "-import", str(binary_path),
            ]

            logger.info("running: %s", escape_nonprintable(" ".join(cmd)))

            try:
                # Same sandbox posture as export_project: the JVM parses
                # an attacker-supplied binary (loader + auto-analysis) —
                # network denied, reads restricted to system dirs, the
                # binary's directory, the project dir, and the Ghidra
                # install; writes scoped to the project dir.
                from core.sandbox import run as _sandbox_run
                result = _sandbox_run(
                    bind_settings(cmd, env, JVM_SETTINGS, follow_links=True),
                    block_network=True,
                    **input_grant(binary_path, _install_read_paths(headless)),
                    output=str(project_dir),
                    restrict_reads=True,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    limits=cpu_limits_for_wall_time(timeout),
                    env=env,
                    # env comes from safe_subprocess_env() above —
                    # already allowlist-filtered upstream.
                    env_caller_filtered=True,
                )
            except subprocess.TimeoutExpired:
                # A killed mid-create leaves partial project files that
                # the occupied-destination refusal would blame on the
                # operator next run — remove our own debris on every
                # failure path.
                raise GhidraError(
                    f"analyzeHeadless -import timed out after {timeout}s — "
                    "auto-analysis on large binaries can need more; "
                    "consider increasing timeout"
                )
            except OSError as e:
                raise GhidraError(f"failed to run analyzeHeadless: {e}")

        if result.returncode != 0:
            # Ghidra writes primary analysis failures to stdout as well as
            # stderr. Keep bounded tails from both captured streams, escaping
            # binary-controlled terminal characters before reporting them.
            stderr_tail = escape_nonprintable((result.stderr or "")[-500:])
            stdout_tail = escape_nonprintable((result.stdout or "")[-2000:])
            message = (
                f"analyzeHeadless -import exited {result.returncode}:\n"
                f"--- stderr ---\n{stderr_tail or '(no stderr)'}\n"
                f"--- stdout ---\n{stdout_tail or '(no stdout)'}"
                + _jvm_exception_context(result.stdout, result.stderr)
                + _jvm_crash_context(project_dir, result.stdout, result.stderr)
            )
            if len(message) > 24576:
                marker = "\n[analyzeHeadless diagnostics truncated at 24576 characters]"
                message = message[:24576 - len(marker)] + marker
            raise GhidraError(message)

        if not gpr_path.is_file() or gpr_path.is_symlink():
            raise GhidraError(
                f"analyzeHeadless -import completed but no project was "
                f"created at {gpr_path}:\n"
                f"{(result.stdout or '')[-500:]}"
            )

        complete = True
        return gpr_path

    finally:
        if not complete:
            _remove_created_project(project_dir)


def export_project(
    gpr_path: Path,
    output_path: Path,
    *,
    program_name: Optional[str] = None,
    decompile: bool = False,
    timeout: int = 300,
    backend_path: Path | str | None = None,
) -> Path:
    """Export a Ghidra project to RAPTOR's JSON format.

    Runs ``analyzeHeadless`` with the Java export script against the
    specified project.  Writes the result to *output_path*.

    Args:
        gpr_path: Path to the ``.gpr`` file.
        output_path: Where to write the exported JSON.
        program_name: Specific program within the project to export.
            If None, processes the default (first) program.
        decompile: If True, decompile every function (slow).
            Default False — import metadata only.
        timeout: Maximum seconds for the headless process.

    Returns:
        The output path (same as *output_path*).

    Raises:
        GhidraError: If Ghidra is not installed or the export fails.
    """
    _refuse_hidden_path_elements(output_path.parent, "working copy")
    try:
        # Moved into place on the host, so no sandbox grant check sees it.
        refuse_config_overlap(output_path, what="Ghidra export")
    except ValueError as error:
        raise GhidraError(str(error)) from error
    headless = _selected_headless(backend_path)
    project_name_str, process_args = _project_process_args(
        get_project_name(gpr_path), program_name,
    )

    # The private work folder IS the output scope: the sandbox's
    # mount-namespace mode replaces host-/tmp extra grants with a
    # private scratch under restrict_reads, so a /tmp work dir would
    # be invisible to the JVM — only target=/output= binds survive.
    # It sits beside the export for a rename on one filesystem; the
    # rest of that folder, possibly home, is not granted.
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with scratch_dir("raptor-ghidra-work-", dir=output_path.parent,
                     keepalive=True) as work_path:

        work_gpr = prepare_working_copy(gpr_path, work_path)
        work_project_dir = str(get_project_dir(work_gpr))
        env = _jvm_scoped_env(work_path)

        script_dir = work_path / "scripts"
        script_dir.mkdir()
        (script_dir / "ExportRaptor.java").write_text(EXPORT_SCRIPT_JAVA, encoding="utf-8")

        staged = work_path / "raptor-export.json"
        script_args = [str(staged)]
        if decompile:
            script_args.append("decomp")

        cmd = [
            headless,
            work_project_dir,
            project_name_str,
            *process_args,
            "-noanalysis",
            "-scriptPath", str(script_dir),
            "-postScript", "ExportRaptor.java", *script_args,
        ]

        # The argv embeds project/program names sourced from the
        # hostile project database — scrub control bytes and bound
        # the length before they reach the operator's terminal.
        logger.info("running: %s",
                    sanitise_for_terminal(" ".join(cmd), max_len=2000))

        try:
            # Repo convention for binary-touching tools (see the
            # binary-oracle's r2/binutils invocations): the JVM
            # analyses an ATTACKER-SUPPLIED binary, so it runs
            # sandboxed — network denied, writes scoped to the
            # working copy, which also receives the export.
            from core.sandbox import run as _sandbox_run
            result = _sandbox_run(
                bind_settings(cmd, env, JVM_SETTINGS, follow_links=True),
                block_network=True,
                # The copied project and JVM HOME are writable staging, not
                # a read-only input target. A nested target would be mounted
                # read-only over the writable output ancestor. Co-locate both
                # grants at the private work folder; the original project is
                # still accessed only through its private working copy.
                target=str(work_path),
                output=str(work_path),
                # The JVM parses attacker-controlled project data —
                # deny reads outside system dirs + the working copy +
                # the Ghidra install tree ($HOME stays invisible).
                restrict_reads=True,
                readable_paths=_install_read_paths(headless),
                capture_output=True,
                text=True,
                timeout=timeout,
                limits=cpu_limits_for_wall_time(timeout),
                env=env,
                # env comes from RaptorConfig.get_safe_env() above —
                # already allowlist-filtered upstream.
                env_caller_filtered=True,
            )
        except subprocess.TimeoutExpired:
            raise GhidraError(
                f"analyzeHeadless timed out after {timeout}s — "
                f"consider increasing timeout for large projects"
            )
        except OSError as e:
            raise GhidraError(f"failed to run analyzeHeadless: {e}")

        # The JVM has exited. Take only a regular file: it could have left a
        # link to something the caller would then read.
        exported = (result.returncode == 0 and staged.is_file()
                    and not staged.is_symlink())
        if exported:
            try:
                os.replace(staged, output_path)
            except OSError as e:
                raise GhidraError(f"could not write {output_path}: {e}") from e

    if result.returncode != 0:
        stderr_tail = result.stderr[-500:] if result.stderr else "(no stderr)"
        stdout_tail = result.stdout[-1000:] if result.stdout else ""
        raise GhidraError(
            f"analyzeHeadless exited {result.returncode}:\n{stderr_tail}"
            + (f"\n--- stdout ---\n{stdout_tail}" if stdout_tail else "")
        )

    if not exported:
        raise GhidraError(
            f"analyzeHeadless completed but output file not created at "
            f"{output_path} — check Ghidra script output:\n"
            f"{result.stdout[-500:]}"
        )

    return output_path


def import_enrichments(
    gpr_path: Path,
    enrichments_path: Path,
    output_gpr: Path,
    *,
    program_name: Optional[str] = None,
    copy_prepared: bool = False,
    timeout: int = 300,
) -> Path:
    """Apply RAPTOR enrichments back to a Ghidra project.

    Copies the original project to *output_gpr* and runs
    ``analyzeHeadless`` with the import script to apply findings.

    Args:
        gpr_path: Path to the original ``.gpr`` file.
        enrichments_path: JSON file with RAPTOR findings to import.
        output_gpr: Where to write the enriched ``.gpr`` copy.
        timeout: Maximum seconds for the headless process.

    Returns:
        The output ``.gpr`` path.

    Raises:
        GhidraError: If Ghidra is not installed or the import fails.
    """
    if output_gpr.name != gpr_path.name:
        raise GhidraError(
            f"output_gpr must keep the source project name "
            f"({gpr_path.name!r}); analyzeHeadless opens the project "
            f"by its on-disk name and would not find "
            f"{output_gpr.name!r}"
        )

    dst_dir = output_gpr.parent
    dst_name = output_gpr.stem

    # Explicit contract instead of inferring from destination
    # existence (a pre-placed copy would otherwise be silently
    # trusted): the bridge sets copy_prepared=True after preparing
    # the copy itself; standalone callers get a fresh copy below and
    # a refusal if something already occupies the destination. All
    # validation runs BEFORE the tool lookup (hermetic on
    # Ghidra-less hosts) and the copy AFTER it (no stray copy when
    # analyzeHeadless is missing).
    if copy_prepared:
        if not output_gpr.exists():
            raise GhidraError(
                f"copy_prepared=True but no working copy at "
                f"{output_gpr}"
            )
    else:
        # The .gpr is only a marker file — the .rep directory holds
        # the actual project data, so a pre-placed .rep (or stale
        # lock) is just as untrustworthy as a pre-placed .gpr.
        for leftover in (
            output_gpr,
            output_gpr.with_suffix(".rep"),
            dst_dir / f"{output_gpr.stem}.lock",
        ):
            if leftover.exists():
                raise GhidraError(
                    f"destination already exists: {leftover} — "
                    "remove it or pass copy_prepared=True if it is "
                    "a working copy you just prepared"
                )

    _refuse_hidden_path_elements(dst_dir, "enriched project copy")
    headless = _find_headless()
    if not copy_prepared:
        dst_dir.mkdir(parents=True, exist_ok=True)
        prepare_working_copy(gpr_path, dst_dir)

    from .import_script_java import IMPORT_SCRIPT_JAVA
    # Script dir + JVM HOME inside the output scope (see
    # export_project for the /tmp-grant rationale).
    with scratch_dir("raptor-ghidra-import-", dir=dst_dir,
                     keepalive=True) as script_root:
        script_dir = str(script_root)
        script_path = Path(script_dir) / "ImportRaptor.java"
        script_path.write_text(IMPORT_SCRIPT_JAVA, encoding="utf-8")
        env = _jvm_scoped_env(Path(script_dir))

        proc_project, process_args = _project_process_args(
            dst_name, program_name,
        )
        cmd = [
            headless,
            str(dst_dir),
            proc_project,
            *process_args,
            "-noanalysis",
            "-scriptPath", script_dir,
            "-postScript", "ImportRaptor.java", str(enrichments_path),
        ]

        # The argv embeds project/program names sourced from the
        # hostile project database — scrub control bytes and bound
        # the length before they reach the operator's terminal.
        logger.info("running: %s",
                    sanitise_for_terminal(" ".join(cmd), max_len=2000))

        try:
            # Same sandbox posture as export_project: the JVM opens
            # attacker-influenced project data — network denied,
            # writes scoped to the destination copy + script dir.
            from core.sandbox import run as _sandbox_run
            result = _sandbox_run(
                bind_settings(cmd, env, JVM_SETTINGS, follow_links=True),
                block_network=True,
                target=str(dst_dir),
                # The destination copy is what analyzeHeadless saves
                # the enriched program into (plus its lock file) — it
                # must be the writable scope. The script dir doubles
                # as the JVM's HOME (config cache) and must be
                # writable too — the mount-namespace sandbox gives
                # children a private /tmp, so host tempdirs are not
                # implicitly writable.
                output=str(dst_dir),
                # Same read posture as export_project; the
                # enrichments JSON sits in dst_dir (bridge flow) or
                # must be readable via these scopes.
                restrict_reads=True,
                readable_paths=_install_read_paths(headless)
                + [file_folder(enrichments_path.resolve())],
                capture_output=True,
                text=True,
                timeout=timeout,
                limits=cpu_limits_for_wall_time(timeout),
                env=env,
                # env comes from RaptorConfig.get_safe_env() above —
                # already allowlist-filtered upstream.
                env_caller_filtered=True,
            )
        except subprocess.TimeoutExpired:
            raise GhidraError(
                f"analyzeHeadless import timed out after {timeout}s"
            )
        except OSError as e:
            raise GhidraError(f"failed to run analyzeHeadless: {e}")

    if result.returncode != 0:
        stderr_tail = result.stderr[-500:] if result.stderr else "(no stderr)"
        raise GhidraError(
            f"analyzeHeadless import exited {result.returncode}:\n{stderr_tail}"
        )

    # Name-keyed entries resolve inside the script, so applied counts
    # can be lower than submitted — surface the script's own tally.
    for line in (result.stdout or "").splitlines():
        if "RAPTOR import:" in line:
            logger.info("%s", line.strip())
            break

    return output_gpr
