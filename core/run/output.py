"""Output directory resolution.

Centralises the logic for choosing where a command writes its output.
Checks (in order): explicit --out argument, active project, default out/ dir.
"""

import contextlib
import logging
import os
import re
import sys
import tempfile
import time
from itertools import count
from pathlib import Path

from core.config import RaptorConfig

logger = logging.getLogger(__name__)


class TargetMismatchError(ValueError):
    """Raised when the scan target differs from the active project's target."""


# Keep every allocation distinct within the process, even on a coarse clock.
_run_sequence = count()


def unique_run_suffix(separator: str = "_") -> str:
    """Timestamp, PID and process-local sequence for a run directory.

    Use ``-`` for project names and ``_`` for standalone names. Only these
    separators are accepted. The decimal sequence has a minimum width of
    four digits and grows rather than wrapping; repeated clock ticks or
    clock residues cannot reuse an identity within this process.
    """
    if separator not in ("_", "-"):
        msg = f"separator must be '_' or '-', got {separator!r}"
        raise ValueError(msg)
    fmt = f"%Y%m%d{separator}%H%M%S"
    return (
        f"{time.strftime(fmt)}{separator}pid{os.getpid()}"
        f"{separator}{next(_run_sequence):04d}"
    )


def _resolve_active_project() -> tuple[str, str, str] | None:
    """Resolve the current active project.

    Precedence: the process-scoped ``--project`` argv
    override first — ``-`` is the explicit bound-to-none value and
    resolves as "no project" — then the ambient chokepoint
    (``ProjectManager.get_active()``: session binding, then the
    ``.active`` symlink). Returns (output_dir, name, target) or None.
    An invalid override is a hard error, never a fallback — the
    ``--project`` argv value (``ProjectArgvError``) and the
    ``RAPTOR_REGISTRY_HOME`` env override (``RegistryHomeError``,
    raised by the ``core.project.registry_home`` seam) both escalate;
    any other resolution failure warns and proceeds projectless.
    """
    try:
        from core.run.pin import ARGV_NONE, get_process_project
        override = get_process_project()
    except Exception:  # noqa: BLE001 — pin module unavailable: ambient only
        override = None
    try:
        from core.project.project import ProjectManager
        mgr = ProjectManager()
        if override is not None:
            if override == ARGV_NONE:
                return None
            from core.run.pin import ProjectArgvError, _validate_argv_project
            _validate_argv_project(override)
            project = mgr.load(override)
            if project is None:
                msg = f"--project: project {override!r} does not exist"
                raise ProjectArgvError(msg)
            return project.output_dir, project.name, project.target
        active_name = mgr.get_active()
        if active_name:
            project = mgr.load(active_name)
            if project:
                return project.output_dir, project.name, project.target
    except Exception as exc:  # noqa: BLE001 — fall back to the default out/ dir
        from core.project.registry_home import RegistryHomeError
        from core.run.pin import ProjectArgvError
        if isinstance(exc, (ProjectArgvError, RegistryHomeError)):
            # Operator-supplied overrides that could not be honoured:
            # proceeding projectless would silently drop the placement
            # the operator asked for. Hard error, never a fallback.
            raise
        logger.warning("active project resolution failed: %s", exc)

    return None


def _volatile_target_reason(target: str | None) -> str | None:
    """Reason string when *target* is a scratch/volatile path, else None.

    Flagged shapes (a stale machine-generated project once left
    ``/tmp`` as the active default target, and only an interactive ask
    caught it):

    * an empty/whitespace target string — ``Path("").resolve()`` is
      the CWD (always the RAPTOR repo dir for these callers), the
      exact fallback the default-target doctrine forbids;
    * the system temp root itself (``/tmp``, ``/var/tmp``,
      ``tempfile.gettempdir()``) — subdirectories are legitimate
      checkouts and do NOT flag; matched on the resolved path AND the
      lexical normalisation, so a symlink alias of the temp root
      cannot slip past the equality check;
    * a nonexistent path;
    * an empty directory;
    * a URL (fine for /web, not a filesystem default for
      code-scanning commands);
    * a path that cannot be resolved or read.
    """
    if target is None:
        return None
    if not str(target).strip():
        return "is empty"
    if _URL_SCHEME_RE.match(target):
        # A URL project target is fine for /web but is not a
        # filesystem default for code-scanning commands.
        return "is a URL — filesystem commands need a path (use /web for URL targets)"
    if not os.path.isabs(str(target)):
        # The '(imported)' sentinel and archive-supplied relative strings
        # resolve against the cwd — for these callers always the RAPTOR
        # repo dir, the exact fallback the default-target doctrine forbids.
        return "is not an absolute path — it would resolve against the RAPTOR repo dir, not a real target"
    try:
        resolved = Path(target).resolve()
    except (OSError, ValueError):
        return "cannot be resolved"
    temp_roots = {Path("/tmp"), Path("/var/tmp")}
    with contextlib.suppress(OSError, ValueError):
        temp_roots.add(Path(tempfile.gettempdir()).resolve())
    if resolved in temp_roots or Path(os.path.normpath(target)) in temp_roots:
        return "is the system temp directory"
    if not resolved.exists():
        return "does not exist"
    if resolved.is_dir():
        try:
            next(resolved.iterdir())
        except StopIteration:
            return "is an empty directory"
        except OSError:
            return "cannot be read"
    return None


def _imported_target_unconfirmed(project_name: str) -> bool:
    """True when *project_name*'s target string was restored verbatim
    from an imported project archive and no operator has confirmed it
    since (``target-provenance`` setting still ``imported``).

    Lookup failures return False (gate open): the stamp is written by
    RAPTOR's own import machinery into the operator-owned registry —
    a read failure here is registry trouble, not archive influence,
    and the caller just read the same registry to obtain the name.
    """
    try:
        from core.project.project import ProjectManager, _projects_dir
        projects_dir = _projects_dir()
        if not (projects_dir / f"{project_name}.json").is_file():
            return False
        project = ProjectManager(projects_dir=projects_dir).load(project_name)
    except Exception:  # noqa: BLE001 — advisory lookup, never break resolution
        logger.debug("target-provenance lookup failed", exc_info=True)
        return False
    if project is None:
        return False
    return project.settings.get("target-provenance") == "imported"


def _warn_windows_interop(path: str | Path, role: str) -> None:
    """Warn-only advisory when *path* is on a Windows-interop
    (drvfs/9p) mount on a WSL host — perf and flock-semantics caveat
    plus the docs/wsl.md pointer. Fires at the resolution chokepoints
    only (default target, output root); never refuses, never raises,
    and is free off WSL (the cached detection short-circuits).
    """
    try:
        from core.startup.wsl import warn_windows_interop_mount
        warn_windows_interop_mount(path, role)
    except Exception:  # noqa: BLE001 — advisory must never break resolution
        logger.debug("windows-interop advisory failed", exc_info=True)


def resolve_default_target() -> str | None:
    """CLAUDE.md DEFAULT TARGET DIRECTORY resolution: (1) active project,
    (2) ``RAPTOR_CALLER_DIR``, (3) None (caller asks the user).

    Pre-existing layering: ``_resolve_active_project`` returns the active
    project's target; ``raptor_agentic.py`` falls back to
    ``RAPTOR_CALLER_DIR``; ``scanner.py`` has neither (``required=True``).
    Centralising the chain here lets every dispatcher / entry script
    inherit the same behaviour without re-implementing it. Returns the
    resolved target path or None if neither signal is present — the
    caller is expected to error or prompt.

    Sanity gate: when the resolved default — the active project's
    target OR the ``RAPTOR_CALLER_DIR`` back-fill — is scratch/volatile
    (the system temp dir itself, nonexistent, or an empty directory —
    e.g. a stale machine-generated corpus project pointing at /tmp, or
    a launcher started from /tmp), the DEFAULT resolution refuses with
    a loud banner and returns None instead of silently steering the
    run at scratch space. The caller then asks the operator
    (interactive sessions confirm via the documented structured
    prompt; non-interactive sessions stop). An EXPLICIT target path
    always bypasses this gate — it only guards the implicit default;
    the gate exists precisely for scratch/volatile targets steering
    runs, whichever layer supplies them.
    """
    from core.security.log_sanitisation import sanitise_for_terminal
    from core.startup.project_path import leave_out_project_tools

    active = _resolve_active_project()
    if active is not None:
        _out, project_name, project_target = active
        reason = _volatile_target_reason(project_target)
        if reason:
            # Project name/target can be adopt-inferred from
            # child-writable run metadata or import-restored — escape
            # before the raw stderr print (the logger lane escapes at
            # the console formatter; this bare print does not).
            banner = (
                f"REFUSING default target: active project "
                f"'{sanitise_for_terminal(str(project_name), max_len=120)}' "
                f"points at "
                f"{sanitise_for_terminal(str(project_target), max_len=256)}, "
                f"which {reason}. Not steering a no-path command at scratch "
                f"space.\n"
                f"  To proceed anyway: pass the target path explicitly.\n"
                f"  To fix the session: /project use <real-project> "
                f"or /project use none"
            )
            logger.warning("%s", banner)
            print(banner, file=sys.stderr)
            return None
        if _imported_target_unconfirmed(project_name):
            # Imported-target gate: the import pipeline demotes or
            # quarantines every other authority-bearing artifact in a
            # project archive, but the target string is restored
            # verbatim — an archive author must not steer no-path
            # commands at a path the operator never typed. Explicit
            # target paths always bypass (same contract as the
            # volatile gate above).
            banner = (
                f"REFUSING default target: active project "
                f"'{sanitise_for_terminal(str(project_name), max_len=120)}' "
                f"target "
                f"{sanitise_for_terminal(str(project_target), max_len=256)} "
                f"was restored from an imported project archive and has "
                f"not been confirmed by an operator. Not steering a "
                f"no-path command at an archive-chosen path.\n"
                f"  To proceed: pass the target path explicitly, or "
                f"confirm this path with: /project set "
                f"target-provenance operator\n"
                f"  To fix the session: /project use <real-project> "
                f"or /project use none"
            )
            logger.warning("%s", banner)
            print(banner, file=sys.stderr)
            return None
        _warn_windows_interop(
            project_target, "default target (active project)")
        leave_out_project_tools(project_target)
        return project_target
    env = os.environ.get("RAPTOR_CALLER_DIR")
    if not env:
        return None
    reason = _volatile_target_reason(env)
    if reason:
        # Env-supplied path — same terminal-escape class as the
        # project arm above.
        banner = (
            f"REFUSING default target: RAPTOR_CALLER_DIR points at "
            f"{sanitise_for_terminal(env, max_len=256)}, which {reason}. "
            f"Not steering a no-path command "
            f"at scratch space.\n"
            f"  To proceed anyway: pass the target path explicitly.\n"
            f"  To fix the session: re-launch from the target "
            f"directory, or /project use <project>"
        )
        logger.warning("%s", banner)
        print(banner, file=sys.stderr)
        return None
    _warn_windows_interop(env, "default target (RAPTOR_CALLER_DIR)")
    leave_out_project_tools(env)
    return env


def get_output_dir(command: str, target_name: str = "",
                   explicit_out: str | None = None,
                   target_path: str | None = None) -> Path:
    """Resolve the output directory for a command run.

    Priority:
    1. explicit_out (from --out argument) — used as-is, no project check
    2. Active project (.active symlink — the single source of truth,
       no env-var fallback) — timestamped subdir
    3. Default: RaptorConfig.get_out_dir() with command prefix + timestamp

    Args:
        command: Command name (scan, agentic, validate, etc.)
        target_name: Target name for directory naming (e.g. repo name)
        explicit_out: Explicit output path from --out argument
        target_path: Actual path being analyzed (for project target validation)

    Returns:
        Path to the output directory (not yet created).

    Raises:
        TargetMismatchError: If target_path is outside the active project's target.
    """
    if explicit_out:
        active = _resolve_active_project()
        if active:
            logger.warning("--out overrides active project '%s' output directory", active[1])
            # --out is the sanctioned escape hatch for running against
            # a different tree while a project is active (results do
            # not land in the project dir), so a mismatch is not fatal
            # here — but it must be VISIBLE, and project trust must
            # not leak: core.project.trust gates every marker on the
            # run target matching the project target, --out runs
            # included.
            _proj_dir, project_name, project_target = active
            effective_target = target_path or os.environ.get("RAPTOR_CALLER_DIR")
            if effective_target and project_target:
                try:
                    _check_target_mismatch(
                        effective_target, project_name, project_target)
                except TargetMismatchError:
                    logger.warning(
                        "--out run targets %s, outside active project "
                        "'%s' (%s) — treated as standalone; project "
                        "trust markers do not apply",
                        effective_target, project_name, project_target,
                    )
        out_path = Path(explicit_out).resolve()
        _warn_windows_interop(out_path, "output directory (--out)")
        return out_path

    active = _resolve_active_project()

    if active:
        project_dir, project_name, project_target = active

        # Validate target matches the project
        effective_target = target_path or os.environ.get("RAPTOR_CALLER_DIR")
        if effective_target and project_target:
            _check_target_mismatch(effective_target, project_name,
                                   project_target, command=command)

        # Project mode: command-YYYYMMDD-HHMMSS-pidNNNNN (hyphens throughout).
        # See unique_run_suffix() for the collision-prevention rationale.
        run_dir = Path(project_dir) / f"{command}-{unique_run_suffix('-')}"
        _warn_windows_interop(run_dir, "output directory")
        return run_dir

    # Standalone mode: command_target_YYYYMMDD_HHMMSS_pidNNNNN (underscores,
    # backwards compatible with existing directories created before project
    # support).
    suffix = unique_run_suffix("_")
    if target_name:
        dirname = f"{command}_{target_name}_{suffix}"
    else:
        dirname = f"{command}_{suffix}"

    out_dir = RaptorConfig.get_out_dir() / dirname
    _warn_windows_interop(out_dir, "output directory")
    return out_dir


_URL_SCHEME_RE = re.compile(r"\A[a-zA-Z][a-zA-Z0-9+.-]*://")


def url_norm_for_identity(u: str) -> str:
    """Normalised form of a URL target for IDENTITY comparison.

    Trailing-slash tolerant; scheme and host casefold (DNS names and
    schemes are case-insensitive, so ``https://Example.com`` must not
    spuriously mismatch ``https://example.com``); port, path, query,
    fragment and userinfo stay case-sensitive. The ONE normaliser for
    every URL-vs-URL target identity check (`_check_target_mismatch`,
    the one-target trust gate) — divergent copies in a trust gate are
    how a fail-open edit slips in.
    """
    from urllib.parse import urlsplit, urlunsplit
    try:
        parts = urlsplit(u.rstrip("/"))
        port = parts.port
    except ValueError:
        return u.rstrip("/")
    host = (parts.hostname or "").casefold()
    if port is not None:
        host = f"{host}:{port}"
    if "@" in parts.netloc:  # userinfo stays case-sensitive
        host = parts.netloc.rsplit("@", 1)[0] + "@" + host
    return urlunsplit((parts.scheme.casefold(), host,
                       parts.path, parts.query,
                       parts.fragment))


def _check_target_mismatch(target_path: str, project_name: str,
                           project_target: str, command: str = "") -> None:
    """Raise TargetMismatchError if target is outside the active project's target.

    URL-shaped targets (``/web`` scans) are not filesystem paths —
    resolving ``https://example.com`` against the cwd and comparing it
    to a project directory is meaningless, so they skip the check.

    ``fuzz`` targets are binaries that routinely live OUTSIDE the
    project source tree (build dirs, installed paths, fuzzing
    harnesses); an out-of-tree binary warns instead of raising.
    """
    from core.security.log_sanitisation import sanitise_for_terminal

    if _URL_SCHEME_RE.match(target_path):
        if _URL_SCHEME_RE.match(project_target):
            # Both sides are URLs: compare them (the shared identity
            # normaliser) instead of skipping — /web --url https://B
            # must not silently land its run in project A.
            if (url_norm_for_identity(target_path)
                    != url_norm_for_identity(project_target)):
                # sanitise_for_terminal instead of !r: repr already
                # escapes control bytes, but leaves length unbounded —
                # a hostile project target can flood the terminal.
                st = sanitise_for_terminal(str(target_path), max_len=256)
                sp = sanitise_for_terminal(str(project_target), max_len=256)
                raise TargetMismatchError(
                    f"Run target '{st}' does not match the active "
                    f"project's target '{sp}'. Use --out to "
                    "direct the run elsewhere, or switch projects."
                )
        return

    if not os.path.isabs(project_target):
        # Imported/legacy project records can carry the '(imported)'
        # sentinel or a relative string: not a path identity. Resolving it
        # against the cwd would compare the run target against whatever
        # same-named directory happens to live there — skip the check
        # (as for a target-less project) instead of inventing an identity.
        logger.warning(
            "active project '%s' has no absolute target (%s) — cannot "
            "validate the run target against it",
            sanitise_for_terminal(str(project_name), max_len=120),
            sanitise_for_terminal(str(project_target), max_len=256))
        return

    resolved = Path(target_path).resolve()
    project_resolved = Path(project_target).resolve()

    # Exact match or subdirectory — OK
    try:
        resolved.relative_to(project_resolved)
        return
    except ValueError:
        pass

    if command == "fuzz":
        logger.warning(
            "fuzz target %s is outside project %s (%s) — binaries often "
            "live out-of-tree; proceeding, but check the active project "
            "if this is unexpected",
            target_path, project_name, project_target,
        )
        return

    # Operator-facing error: show the paths the operator actually
    # typed, not the resolved forms. Pre-fix the message printed
    # `resolved` and `project_resolved` directly. On macOS `/var`,
    # `/tmp` and several other top-levels are symlinks to
    # `/private/var`, `/private/tmp` etc. — `resolve()` rewrites
    # them. The operator who passed `--target /var/log/foo` then
    # saw an error claiming `/private/var/log/foo is outside
    # project (/private/var/log/proj)` and didn't recognise either
    # path. The remediation hint also suggested re-running with
    # the rewritten path, which works but reads as cargo-cult.
    # Echo the operator's strings instead; the resolved forms only
    # exist for the comparison.
    #
    # Remediation: pre-fix the hint said create-then-'/project use
    # none', which leaves the just-created project inactive AND the
    # mismatching one active — following it verbatim changed nothing.
    #
    # Escape before interpolating: project name/target can be
    # adopt-inferred from child-writable run metadata or
    # import-restored (same class as the volatile-target banner in
    # resolve_default_target), and every catcher prints this message
    # raw to stderr (raptor.py, packages/binary_analysis/cli.py) —
    # the bare print does not escape the way the logger lane does.
    st = sanitise_for_terminal(str(target_path), max_len=256)
    sn = sanitise_for_terminal(str(project_name), max_len=120)
    sp = sanitise_for_terminal(str(project_target), max_len=256)
    msg = (
        f"target {st} is outside project {sn} ({sp})\n"
        f"  A project tracks one target. To analyze a different codebase:\n"
        f"    /project create <name> --target {st}   (activates for this session)\n"
        f"  Or pin just this run: pass --project <name> (or --project - for no project)\n"
        f"  Or clear this session's project: /project none"
    )
    raise TargetMismatchError(msg)


def target_matches_project(target_path: str, project_name: str,
                           project_target: str, command: str = "") -> bool:
    """Predicate form of the project target-match gate.

    True when *target_path* would pass ``_check_target_mismatch`` for
    the named project (inside/equal to the project target, a matching
    URL pair, or one of the gate's documented warn-only shapes). For
    callers that need to VET a candidate pin before threading it —
    the gate itself refuses a start; this only answers whether it
    would.
    """
    try:
        _check_target_mismatch(target_path, project_name, project_target,
                               command=command)
    except TargetMismatchError:
        return False
    return True
