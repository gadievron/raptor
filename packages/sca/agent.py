#!/usr/bin/env python3
"""Subprocess-compatible SCA entry point + cross-tool launch helpers.

When invoked as a script::

    python3 packages/sca/agent.py --repo /path/to/target --out /path/to/out

Runs the full SCA analyse pipeline and writes findings.json + SARIF +
report.md into ``--out``, then prints a one-line JSON summary to stdout
so the caller can parse it.

When imported as a module, exposes two helpers used by
``raptor_agentic.py`` and other RAPTOR-side callers that want to launch
SCA as a sandboxed subprocess rather than in-process:

  - :func:`_find_sca_agent` — discover the SCA agent entry point.
    Returns the resolved path to this file (or to an external override
    set via ``RAPTOR_SCA_AGENT`` env). Pre-merge, this used to bridge
    to a separate ``raptor-sca`` repo; post-merge SCA lives in-tree.
  - :func:`run_sca_subprocess` — launch the agent under
    ``core.sandbox.run`` with egress restricted to
    :data:`packages.sca.SCA_ALLOWED_HOSTS`.

Without ``--sandbox`` the script form reads the project in its own process,
with the rights of the user. With ``--sandbox`` it starts itself through
:func:`run_sca_subprocess` and that confined child scans the project. The
launching process reads only the image names in container files, to know which
registries the child may reach.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from core.startup import air_gap

if TYPE_CHECKING:
    from collections.abc import Sequence

# Path setup for direct CLI invocation. `os.environ["RAPTOR_DIR"]`
# (no fallback) is the canonical project root marker — see CLAUDE.md
# "Python path safety"; a KeyError surfaces the configuration problem
# at startup instead of a positional walk silently rooting imports at
# the wrong tree. (The old comment's "raptor-sca repo root" predated
# the merge into RAPTOR.)
sys.path.insert(0, os.environ["RAPTOR_DIR"])

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Cross-tool launch helpers
# ---------------------------------------------------------------------------

def _find_sca_agent() -> Path | None:
    """Discover the SCA agent entry point.

    Post-merge, SCA lives in-tree — this file IS the agent. So the
    default answer is ``Path(__file__).resolve()``. The
    ``RAPTOR_SCA_AGENT`` env var still allows pointing at an external
    agent (e.g. a vendored or pinned version) for CI / custom layouts.
    Returns ``None`` only when the override path is set but invalid.
    """
    env_path = os.environ.get("RAPTOR_SCA_AGENT")
    if env_path:
        p = Path(env_path).resolve()
        if not p.is_file():
            logger.warning("RAPTOR_SCA_AGENT=%s does not exist — ignoring",
                           env_path)
            return None
        # Content discriminator: a file CAN exist at the override path
        # without being a real SCA agent — operator typos, stale
        # symlinks, sibling-project ``agent.py`` files, placeholder
        # scripts. Pre-content-check, those silently launched the
        # wrong subprocess and surfaced as opaque "no SCA findings"
        # or downstream crashes blamed on raptor-sca itself. The
        # `from packages.sca import SCA_ALLOWED_HOSTS` import is the
        # discriminator — every real agent imports it; nothing else
        # has reason to.
        # Cap the marker-check read at 256 KB. Pre-fix
        # ``read_text()`` loaded the WHOLE candidate file before
        # the marker check — if RAPTOR_SCA_AGENT picked up a giant
        # file by mistake (a vendored binary mislabeled as
        # ``agent.py``, an inadvertent log paste), we'd buffer the
        # whole thing into memory just to confirm "no, this isn't
        # the right file." The marker we're looking for
        # (``from packages.sca import SCA_ALLOWED_HOSTS``) is at
        # the top of any legitimate agent — 256 KB is two orders
        # of magnitude beyond any realistic Python module's
        # first-block imports.
        _MAX_MARKER_BYTES = 256 * 1024
        try:
            with Path(p).open(encoding="utf-8", errors="replace") as fh:
                text = fh.read(_MAX_MARKER_BYTES)
        except OSError:
            logger.warning(
                "RAPTOR_SCA_AGENT=%s could not be read — ignoring",
                env_path,
            )
            return None
        if "from packages.sca import SCA_ALLOWED_HOSTS" not in text:
            logger.warning(
                "RAPTOR_SCA_AGENT=%s does not look like a raptor-sca "
                "agent (missing SCA_ALLOWED_HOSTS import) — ignoring",
                env_path,
            )
            return None
        return p
    return Path(__file__).resolve()


def run_sca_subprocess(
    agent_path: Path,
    target: Path,
    output_dir: Path,
    *,
    agent_args: Sequence[str] = (),
    readable: Sequence[str] = (),
    profile: str | None = None,
    audit: bool = False,
    audit_verbose: bool = False,
    env: dict | None = None,
    timeout: int | None = 600,
) -> tuple:
    """Run the SCA agent as a sandboxed subprocess.

    Uses :func:`core.sandbox.run` with ``use_egress_proxy=True`` so the
    child's outbound HTTPS is funnelled through the in-process proxy
    with :data:`packages.sca.SCA_ALLOWED_HOSTS` as the hostname
    allowlist. Landlock confines writes to ``output_dir``, and reads to
    the target, the output and :mod:`packages.sca._read_scope`. The child
    keeps these limits when the command line of this process chose a profile
    without them.

    *agent_args* are the agent's own options, such as ``--offline``. Never
    pass ``--sandbox`` there: a second sandbox cannot open inside this one.
    *readable* names further files or folders for reading; *profile* and the
    audit switches are those of :func:`core.sandbox.run`.

    Returns ``(returncode, stdout, stderr)``.
    """
    from core.config import RaptorConfig
    from core.sandbox import run as sandbox_run

    # The child's view has no caller working directory to resolve against.
    target, output_dir = target.resolve(), output_dir.resolve()

    # Ensure output_dir exists before Landlock setup — the sandbox
    # registers a writable rule by opening the path as a directory fd.
    # If it doesn't exist, the rule silently fails and every write
    # inside the child gets EACCES.
    output_dir.mkdir(parents=True, exist_ok=True)

    cmd: list = [
        # The child cannot list RAPTOR's folder, only read the code in it.
        sys.executable, str(Path(__file__).resolve().parents[2] / "core" / "startup" / "code_root.py"),
        # Its only way out is the proxy started here; use that one directly. The
        # loader is told, not the agent: an override agent knows no such option.
        "--parent-proxy", str(agent_path),
        "--repo", str(target),
        "--out", str(output_dir),
        *agent_args,
    ]

    # The child's import chain (core.coverage.schema → core.logging →
    # RaptorLogger → ensure_directories) writes structured audit logs
    # to LOG_DIR. Include it in the sandbox's writable surface so the
    # child doesn't get EACCES on the first log emit.
    log_dir = RaptorConfig.LOG_DIR
    log_dir.mkdir(parents=True, exist_ok=True)

    from packages.sca import sca_cache_root as _sca_cache_root
    cache_dir = _sca_cache_root()
    cache_dir.mkdir(parents=True, exist_ok=True)

    from core.git.worktree_metadata import git_read_paths
    from packages.sca import _read_scope
    _read_scope.warn_unavailable(target)
    # An override agent is one file outside the granted code folders.
    override = [] if agent_path == Path(__file__).resolve() else [str(agent_path)]

    try:
        result = sandbox_run(
            cmd,
            # Reads beyond target and output are named one by one. Beside a
            # models config any launch that can read more is refused.
            restrict_reads=True,
            tool_paths=_read_scope.runtime_paths(),
            readable_paths=[*override, *readable, *_read_scope.home_paths(),
                            *git_read_paths(target)],
            # The agent reads no input; an inherited socket is refused too.
            stdin=subprocess.DEVNULL,
            use_egress_proxy=True,
            require_proxy_netns=True,  # 00015
            keep_limits=True,
            profile=profile,
            audit=audit,
            audit_verbose=audit_verbose,
            audit_run_dir=str(output_dir) if audit else None,
            proxy_hosts=_compose_proxy_hosts(target),
            caller_label="sca-agent",
            target=str(target),
            output=str(output_dir),
            writable_paths=[str(log_dir), str(cache_dir)],
            env=env if env is not None else RaptorConfig.get_safe_env(),
            env_caller_filtered=True,
            # ``cmd`` runs RAPTOR's OWN SCA agent — a trusted in-tree
            # dispatch, NOT untrusted target code.  Without this the
            # sandbox's TARGET_ENV_STRIP_SET strips RAPTOR_DIR and the
            # child KeyErrors at import.
            keep_trust_markers_for_dispatch=True,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        # Surface as a non-zero exit code with a structured stderr
        # message. Stdout from the partial run (if any) is
        # preserved so the caller's parsing layer can salvage what
        # landed.
        partial_stdout = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, (bytes, bytearray))
            else (exc.stdout or "")
        )
        return (
            -1,
            partial_stdout,
            f"sca-agent timed out after {timeout}s",
        )
    return result.returncode, result.stdout, result.stderr


def _compose_proxy_hosts(target: Path) -> list:
    """Re-export of :func:`packages.sca.compose_proxy_hosts` for the
    sandbox-subprocess code path.

    Kept as a thin module-level alias so existing test stubs that
    monkeypatch ``packages.sca.agent._compose_proxy_hosts`` continue
    to work. New callers should use the package-level
    ``packages.sca.compose_proxy_hosts`` directly — same impl, also
    used by the in-process ``default_client(target)`` seam so both
    code paths share one allowlist composition.
    """
    from packages.sca import compose_proxy_hosts as _impl
    return _impl(target)


# ---------------------------------------------------------------------------
# Subprocess entry point — when invoked as `python3 packages/sca/agent.py …`
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    # Escaping-console chokepoint: this is the sandboxed subprocess
    # entry (its own process). Wired via core.logging directly — the
    # cli._configure_logging helper the dispatch-table subcommands use
    # would pull the whole CLI module into the sandboxed child for no
    # gain. Without it, logging.lastResort would relay WARNING+
    # foreign text (resolver stderr, registry doc content) to the
    # parent-visible stderr with a plain formatter.
    from core.logging import configure_cli_logging
    configure_cli_logging(logging.WARNING)
    from core.sandbox import PROFILES as _SANDBOX_PROFILES
    from packages.sca.api import analyse
    ap = argparse.ArgumentParser(description="RAPTOR SCA agent")
    ap.add_argument("--repo", required=True, help="Target project root")
    ap.add_argument("--out", required=True, help="Output directory")
    ap.add_argument("--offline", action="store_true", default=air_gap.is_on())
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--sarif-dirs", nargs="*",
                    help="Sibling SARIF directories for cross-tool linking")
    # Choices from the profile registry, so that no profile is missing here.
    ap.add_argument("--sandbox", choices=sorted(_SANDBOX_PROFILES),
                    default=None,
                    help="Read the project in a sandbox with this profile, without "
                         "LLM review and triage. A profile without file limits "
                         "uses 'full'; 'none' means no sandbox (default: no "
                         "sandbox, only the network proxy)")
    ap.add_argument("--no-sandbox", action="store_true",
                    help="No sandbox, whatever --sandbox says")
    ap.add_argument("--audit", action="store_true",
                    help="With --sandbox: record accesses outside its limits")
    ap.add_argument("--audit-verbose", action="store_true",
                    help="With --audit: record every traced access")
    # ``parse_known_args`` rather than ``parse_args``: SCA is invoked
    # by raptor.py / ``/agentic --sca`` / future wrappers that pass
    # the standard RAPTOR run-lifecycle flag set (``--max-cost``,
    # ``--no-exploits``, ``--no-patches``, etc.). Pre-fix any unknown
    # flag triggered a SystemExit, breaking the wrapper invocation
    # path. Wrappers' own argparse already consumes their flags
    # before forwarding; SCA only needs to silently ignore any that
    # leak through.
    args, _unknown = ap.parse_known_args(argv)
    from core.startup.policy_file import FULL_PROFILES, full_sandbox_message
    option = ("--no-sandbox" if args.no_sandbox else
              f"--sandbox {args.sandbox}" if args.sandbox and args.sandbox not in FULL_PROFILES else
              "--audit" if args.audit else "")
    by_policy = full_sandbox_message(option) if option else ""
    if by_policy:
        ap.error(by_policy)
    from core.sandbox import session_choice
    from core.sandbox.errors import SessionChoiceRefused
    try:
        session_choice.check_profile(args.sandbox)
    except SessionChoiceRefused as exc:
        ap.error(str(exc))

    sarif_dirs = [Path(p) for p in args.sarif_dirs] if args.sarif_dirs else None
    target = Path(args.repo).resolve()
    output_dir = Path(args.out).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    if args.sandbox not in (None, "none") and not args.no_sandbox:
        return _run_confined(args, target, output_dir)
    if args.sandbox or args.no_sandbox:
        _say("No sandbox: this scan runs with all of your rights.")
    if args.audit or args.audit_verbose:
        _say("--audit has no effect without a sandbox.")

    result = analyse(
        target=target,
        output_dir=output_dir,
        offline=args.offline,
        no_cache=args.no_cache,
        sarif_dirs=sarif_dirs,
    )

    print(json.dumps(result))
    return 0 if result.get("status") == "ok" else 1


def _run_confined(args: argparse.Namespace, target: Path, output_dir: Path) -> int:
    """``--sandbox``: scan the project in a confined child, never in this process.

    The child is the one that ``/agentic`` starts. If its sandbox cannot start,
    nothing is scanned.
    """
    from core.sandbox import PROFILES, SANDBOX_ENGAGE_EXIT_CODE, SandboxSetupError
    from core.security.log_sanitisation import sanitise_for_terminal
    from packages.sca._read_scope import unavailable

    profile = args.sandbox
    if not PROFILES[profile]["use_landlock"]:
        _say(f"--sandbox {profile} has no file limits. This scan needs no wider access "
             "and uses the full profile.")
        profile = "full"
    left_out = [] if args.offline else [
        "LLM review and triage are off: model keys are not shared with the sandbox"]
    _say(f"Scanning in the {profile} sandbox: the scan can read the project and write "
         "only the output folder, RAPTOR's cache and its logs.")
    if args.audit:
        _say("--audit records accesses outside these limits and does not block all of them.")
    for note in left_out:
        _say(note + ".")
    left_out += unavailable(target)

    sarif_dirs = [str(Path(folder).resolve()) for folder in args.sarif_dirs or ()]
    try:
        code, stdout, stderr = run_sca_subprocess(
            Path(__file__).resolve(), target, output_dir,
            agent_args=[*(["--offline"] if args.offline else []),
                        *(["--no-cache"] if args.no_cache else []),
                        *(["--sarif-dirs", *sarif_dirs] if sarif_dirs else [])],
            readable=sarif_dirs, profile=profile,
            audit=args.audit, audit_verbose=args.audit_verbose, timeout=None)
    except SandboxSetupError as error:
        _say("The project was not scanned: the sandbox could not start. "
             + sanitise_for_terminal(str(error), max_len=4000, preserve_newlines=True))
        return SANDBOX_ENGAGE_EXIT_CODE

    # The project can influence this text.
    sys.stderr.write(sanitise_for_terminal(
        stderr or "", max_len=20_000, preserve_newlines=True))
    result = _last_summary(stdout or "")
    if result is None:
        lines = (stderr or "").strip().splitlines()
        result = {"status": "error", "error": sanitise_for_terminal(lines[-1], max_len=300)
                  if lines else f"the scan ended with exit code {code} and no summary"}
    result.update(sandbox=profile, left_out=left_out)
    print(json.dumps(result))
    if code != 0 or result.get("status") != "ok":
        _say("The dependency scan failed; it has no result.")
        return 1
    if left_out:
        _say("Scan finished. Left out in the sandbox: " + "; ".join(left_out) + ".")
    return 0


def _say(text: str) -> None:
    """Progress goes to stderr; stdout carries only the summary."""
    print(f"[*] {text}", file=sys.stderr, flush=True)


def _last_summary(stdout: str) -> dict | None:
    for line in reversed(stdout.strip().splitlines()):
        if line.startswith("{"):
            try:
                found = json.loads(line)
            except (ValueError, RecursionError):
                return None
            return found if isinstance(found, dict) else None
    return None


if __name__ == "__main__":
    from core.startup.config_folder import at_process_start
    at_process_start()
    sys.exit(main())
