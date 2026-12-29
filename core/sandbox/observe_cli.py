"""CLI entry point for ``raptor-sandbox-observe``.

Wraps ``sandbox(observe=True)`` so an operator can quickly answer
"what does this binary touch?" without writing Python:

  raptor-sandbox-observe -- /usr/bin/true
  raptor-sandbox-observe --json -- claude --version
  raptor-sandbox-observe --out /tmp/probe -- ./scan-target

The shim spawns the command in observe mode against a fresh
audit-run-dir (own tmpdir by default; explicit ``--out`` lets the
operator keep the JSONL for later inspection), parses the resulting
``.sandbox-observe.jsonl`` into an ``ObserveProfile``, and renders
either a human-readable summary or the full profile as JSON.

This is the user-facing companion to the programmatic API:

  from core.sandbox import sandbox, parse_observe_log, ObserveProfile
  ...

Two modes:
  * default — pretty summary on stdout, exit 0 on success.
  * ``--json`` — the ObserveProfile serialised as JSON for piping
    into jq / other tooling. The exit code still reflects the
    spawned command's exit (forwarded through).

Beside a models config or a signing key in use, the command reads only the
system folders, the run and target folders, its
own folder, and what the operator permitted for the session. A program that
looks elsewhere is recorded doing so, but does not get the file, and may
therefore take another path than it would without limits. The profile says so.

Exit codes:
  - the spawned command's exit code, or 128+signal for signal death
  - 2 for argument errors, a refused folder or refused sandbox-disable consent
  - 3 when the requested sandbox isolation could not engage, or for a tool of
    the scanned project that works only by its path
  - 64 (EX_USAGE) when the command to spawn cannot be found
  - 70 (EX_SOFTWARE) when observe-mode fails to engage (e.g. ptrace
    blocked) — operator can re-run on a host where it works.
  - 124 when the command exceeded ``--timeout`` and was killed
    (same convention as timeout(1)); any observe records captured
    before the kill are still rendered.
"""

from __future__ import annotations

import argparse
from core.json import dumps_artifact
from core.run.scratch import scratch_dir
from core.security.operator_folders import (
    FolderRefused,
    Opened,
    Use,
    authorize,
    judge_new_folder,
    nothing_to_guard,
)
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

    from core.sandbox.confined_command import ReadLimits

_USAGE_EX = 64       # EX_USAGE — bad argv
_SOFTWARE_EX = 70    # EX_SOFTWARE — observe didn't engage
_TIMEOUT_EX = 124    # command exceeded --timeout (timeout(1) convention)


def _build_parser() -> argparse.ArgumentParser:
    from core.detectors.budget import positive_seconds

    p = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  raptor-sandbox-observe -- /usr/bin/true\n"
            "  raptor-sandbox-observe --json --timeout 15 -- /usr/bin/true"
        ),
        prog="raptor-sandbox-observe",
        description=(
            "Run a command under sandbox(observe=True) and print the "
            "set of paths read / written / stat'd and connect targets "
            "the binary touched."
        ),
    )
    p.add_argument(
        "--out", metavar="DIR",
        help=(
            "Directory to use as the sandbox audit-run-dir (also where "
            ".sandbox-observe.jsonl lands). Default: a fresh tmpdir "
            "that is removed after parsing the log unless --keep is set."
        ),
    )
    p.add_argument(
        "--target", metavar="DIR",
        help=(
            "Bind-mount this directory at /target inside the sandbox. "
            "Useful when the probe binary needs read access to a project "
            "tree. Default: same as --out."
        ),
    )
    p.add_argument(
        "--keep", action="store_true",
        help=(
            "Keep the audit-run-dir after parsing (for re-inspection). "
            "Implied when --out is given."
        ),
    )
    p.add_argument(
        "--json", action="store_true", dest="json_output",
        help=(
            "Emit the full ObserveProfile as JSON on stdout instead of "
            "the human-readable summary."
        ),
    )
    p.add_argument(
        "--timeout", type=positive_seconds, default=30.0, metavar="SECONDS",
        help=(
            "Positive finite wall-clock timeout for the spawned command. Default: 30s."
        ),
    )
    p.add_argument(
        "--audit-budget", type=int, default=None, metavar="N",
        dest="audit_budget",
        help=(
            "Override the global audit-record cap (default 10000) for "
            "this run. Per-category and per-PID sub-caps scale "
            "proportionally. Raise it when the budget-truncation "
            "warning fires and the profile must capture every event."
        ),
    )
    p.add_argument(
        "cmd", nargs=argparse.REMAINDER,
        help="Command to run under observe-mode (use ``--`` to separate).",
    )
    return p


def _open_named(path: str, use: Use, source: str, stack) -> Opened:
    """Open a folder that the command line names, or refuse it.

    This command has no pre-approval, so the operator was asked about it. A
    folder needs no further permission, but those that hold credentials or
    RAPTOR's own data are never available.
    """
    try:
        opened = authorize(path, use, asked=True)
    except FolderRefused as error:
        raise FolderRefused(f"{source}: {error}") from error
    stack.callback(opened.close)
    return opened


def _resolve_run_dir(args: argparse.Namespace, stack, *,
                     limited: bool = False) -> tuple[Path, bool]:
    """Pick the run dir based on args, registering cleanup on `stack`.

    Returns (path, keep) where keep tells the caller whether to leave
    the directory in place after parsing. Always honours --keep / --out;
    a default tmpdir is removed unless either was specified.
    """
    if args.out:
        if limited:
            try:
                judge_new_folder(args.out)
            except FolderRefused as error:
                raise FolderRefused(f"--out: {error}") from error
        path = Path(args.out).resolve()
        path.mkdir(parents=True, exist_ok=True)
        return path, True
    # Shared ownership keeps long-running observations alive and reclaims
    # restricted output without masking probe failures.
    if args.keep:
        # Kept observations have a separate, deliberately unreaped prefix.
        # An explicit parent avoids dynamic reaper registration as well.
        owner = scratch_dir("raptor-observe-", dir=tempfile.gettempdir(), keep=True)
    else:
        owner = scratch_dir("raptor-observe-tmp-")
    path = stack.enter_context(owner)
    return path, bool(args.keep)


def _advise(limits: ReadLimits) -> None:
    """Name what the program could not read, and how to continue."""
    from core.security.log_sanitisation import sanitise_for_terminal
    for line in limits.advice():
        sys.stderr.write("raptor-sandbox-observe: "
                         f"{sanitise_for_terminal(line, max_len=1200)}\n")


def _format_summary(profile, *, run_dir: Path, kept: bool,
                    return_code: int | None, limited: bool = False) -> str:
    """Pretty multi-line summary for the default (non-JSON) mode.

    Counts + first-N path samples per category. Avoids dumping every
    single path because real probes can produce hundreds (claude
    enumerates many candidate config locations) and the tail is rarely
    useful at a glance.

    Every path / connect target / category name in the profile is
    ATTACKER-CHOSEN (the probed binary picked what to touch), so each
    is routed through the same terminal sanitiser the credential
    banner uses (seatbelt_audit._announce_credential_path_touch):
    ascii/replace alone keeps ESC/CR/BEL, which are ASCII — a crafted
    filename could otherwise inject terminal control sequences into
    the operator's terminal. The ``--json`` mode needs no equivalent:
    json.dumps escapes all control characters by construction.
    """
    from core.security.log_sanitisation import sanitise_for_terminal
    SAMPLE = 10
    parts = []
    parts.append(f"command exit code: {return_code}")
    if kept:
        parts.append(f"audit-run-dir kept at: {sanitise_for_terminal(str(run_dir))}")

    if limited:
        parts.append("reads were limited: a listed path may have been refused")

    # Surface authentication state before the content: an
    # unauthenticated profile (degraded audit, no per-run nonce)
    # must not be read as trusted ground truth.
    if not getattr(profile, "nonce_trusted", True):
        parts.append(
            "\n⚠️  profile UNAUTHENTICATED — the run produced no "
            "per-run nonce (audit degraded?), so records cannot be "
            "verified as tracer-written. Treat as unverified signal."
        )

    if getattr(profile, "capture_incomplete", False):
        parts.append(
            "\n⚠️  audit capture INCOMPLETE — audit records could not be fully "
            "captured or parsed; observed paths and connections may be missing."
        )

    # Surface budget truncation FIRST — if the probe hit any cap,
    # the rest of the summary is incomplete and operators need to
    # know before they reason about counts. The drops-by-category
    # detail tells them which cap to raise.
    if profile.budget_truncated:
        parts.append(
            "\n⚠️  budget truncated — AuditBudget caps fired during "
            "this run; profile is INCOMPLETE."
        )
        for cat, n in sorted(profile.dropped_by_category.items()):
            if n > 0:
                parts.append(
                    f"   dropped {n} record(s) of category "
                    f"{sanitise_for_terminal(str(cat), max_len=64)!r}"
                )
        parts.append(
            "   re-run with --audit-budget=<larger N> to capture "
            "every event."
        )

    def _section(label: str, items: list, total_label: str) -> None:
        parts.append(f"\n{label} ({len(items)}):")
        if not items:
            parts.append(f"  (none — binary did no {total_label})")
            return
        parts.extend(f"  {sanitise_for_terminal(str(p))}"
                     for p in items[:SAMPLE])
        if len(items) > SAMPLE:
            parts.append(
                f"  ... (+{len(items) - SAMPLE} more; "
                f"--json for the complete list)"
            )

    _section("paths read", profile.paths_read, "reads")
    _section("paths written", profile.paths_written, "writes")
    _section("paths stat'd (probed but not opened)",
             profile.paths_stat, "stats")

    parts.append(f"\nconnect targets ({len(profile.connect_targets)}):")
    if not profile.connect_targets:
        parts.append("  (none — binary made no connect() calls)")
    else:
        parts.extend(
            f"  {sanitise_for_terminal(str(t.ip), max_len=64)}:{t.port}"
            f" ({sanitise_for_terminal(str(t.family), max_len=32)})"
            for t in profile.connect_targets[:SAMPLE])
        if len(profile.connect_targets) > SAMPLE:
            parts.append(
                f"  ... (+{len(profile.connect_targets) - SAMPLE} more; "
                f"--json for the complete list)"
            )
    return "\n".join(parts)


def _connect_target_to_dict(target) -> dict:
    """Serialise a ConnectTarget for the ``--json`` output mode."""
    return {"ip": target.ip, "port": target.port, "family": target.family}


def _profile_to_json(profile, *, run_dir: Path, kept: bool,
                     return_code: int | None, limited: bool = False) -> str:
    """JSON output mode — full profile + meta. Stable schema for tooling."""
    payload = {
        "return_code": return_code,
        "run_dir": str(run_dir) if kept else None,
        "paths_read": list(profile.paths_read),
        "paths_written": list(profile.paths_written),
        "paths_stat": list(profile.paths_stat),
        "connect_targets": [
            _connect_target_to_dict(t) for t in profile.connect_targets
        ],
        "budget_truncated": bool(profile.budget_truncated),
        "capture_incomplete": bool(getattr(profile, "capture_incomplete", False)),
        "dropped_by_category": dict(profile.dropped_by_category),
        # False when the run produced no per-run nonce (degraded
        # audit) — downstream consumers must demote such profiles.
        "nonce_trusted": bool(getattr(profile, "nonce_trusted", True)),
    }
    if limited:
        # The listed paths are what the program tried, not what it was given.
        payload["reads_restricted"] = True
    return dumps_artifact(payload, ensure_ascii=True)


def _cli_main(argv: Sequence[str] | None = None) -> int:
    """Argparse → spawn → parse → render. Lives in this module so the
    libexec shim is a thin trust-marker + sys.exit wrapper.

    Imports `core.sandbox` at function scope so that `--help` does
    not pay the sandbox import cost (libseccomp probe, ctypes loads).
    """
    parser = _build_parser()
    args = parser.parse_args(argv)

    from core.security.log_sanitisation import sanitise_for_terminal
    from core.sandbox.errors import (
        SANDBOX_ENGAGE_EXIT_CODE,
        SandboxDisableRefusedError,
        SandboxSetupError,
    )

    cmd = list(args.cmd or [])
    # argparse.REMAINDER captures the leading "--" too; strip it so the
    # spawned subprocess gets just the command + its args.
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.error("no command supplied — use ``-- <cmd> [args...]``")
        return _USAGE_EX  # parser.error exits, but for clarity

    # Same bounds the main sandbox CLI applies (core/sandbox/cli.py).
    # No "--audit-budget requires --audit" check here — observe mode
    # forces audit mode, so the precondition holds by construction.
    if args.audit_budget is not None:
        if args.audit_budget <= 0:
            parser.error(
                f"--audit-budget must be a positive integer; got "
                f"{args.audit_budget!r}"
            )
        _AUDIT_BUDGET_MAX = 10_000_000
        if args.audit_budget > _AUDIT_BUDGET_MAX:
            parser.error(
                f"--audit-budget={args.audit_budget} exceeds the upper "
                f"clamp ({_AUDIT_BUDGET_MAX}). At ~200 bytes per record "
                f"that's ~2GB of JSONL — almost certainly a typo."
            )

    # Lazy-import the sandbox layer — argparse setup + --help should
    # not require libseccomp / ctypes probing.
    import contextlib

    from core.sandbox import (
        parse_observe_log,
    )
    from core.sandbox import (
        run as sandbox_run,
    )
    from core.sandbox.confined_command import AskedProgram, OnlyByPath, ReadLimits

    if args.audit_budget is not None:
        # Same propagation path the main CLI's apply_cli_args uses:
        # the tracer builds its AuditBudget from this state slot.
        from core.sandbox import state as _sbx_state
        _sbx_state._cli_sandbox_audit_budget = int(args.audit_budget)  # type: ignore[assignment]

    # The one decision: with nothing to guard, the command has no read limits.
    limited = not nothing_to_guard()
    limits: ReadLimits | None = None
    options: dict = {"require_no_key": True}
    with contextlib.ExitStack() as stack:
        try:
            run_dir, kept = _resolve_run_dir(args, stack, limited=limited)
            target_dir = Path(args.target).resolve() if args.target else run_dir
            if limited:
                # Judged like any other folder: it is made here, below TMPDIR.
                output = _open_named(str(run_dir), "output folder", "--out", stack)
                folders, run_dir = [output], Path(output.path)
                target_dir = run_dir
                if args.target:
                    target = _open_named(args.target, "working folder", "--target", stack)
                    folders.append(target)
                    target_dir = Path(target.path)
                limits = ReadLimits(cmd, folders, asked=True)
                stack.callback(limits.close)
                options = {**limits.options(), **limits.call_options()}
                cmd = limits.command
            else:
                program = AskedProgram.find(cmd).without_limits()
                cmd = program.command
                options.update(program.call_options())
        except OnlyByPath as exc:
            sys.stderr.write(
                f"raptor-sandbox-observe: {sanitise_for_terminal(str(exc), max_len=1200)}\n")
            return SANDBOX_ENGAGE_EXIT_CODE
        except FolderRefused as exc:
            sys.stderr.write(
                f"raptor-sandbox-observe: {sanitise_for_terminal(str(exc), max_len=1200)}\n")
            return 2
        except OSError as exc:
            sys.stderr.write(
                "raptor-sandbox-observe: cannot prepare observe directory: "
                f"{sanitise_for_terminal(str(exc))}\n"
            )
            return _SOFTWARE_EX

        # Capture the probed binary's stdout/stderr in --json mode
        # so they don't interleave with the JSON we write at the end
        # (operator-facing tooling pipes our stdout into jq / Python
        # and a stray byte from the probe corrupts the parse). In
        # human-readable mode let the binary's output pass through —
        # operators reading the summary like seeing what the probe
        # actually produced.
        timed_out = False
        # Pre-bind: the TimeoutExpired path continues with no completed
        # process, and the nonce-trust check reads getattr(result, ...).
        result = None
        return_code: int | None = None
        try:
            result = sandbox_run(
                cmd,
                target=str(target_dir),
                output=str(run_dir),
                **options,
                observe=True,
                capture_output=bool(args.json_output),
                text=False,
                timeout=args.timeout,
            )
            return_code = result.returncode
            if limits is not None and return_code != 0:
                _advise(limits)
        except SandboxSetupError as exc:
            if limits is not None:
                _advise(limits)
            # Bound each field separately so a long reason cannot hide the
            # remedy. This CLI boundary never proceeds without isolation.
            message = "; ".join(sanitise_for_terminal(part)
                                for part in (exc.reason, exc.instructions) if part)
            if isinstance(exc, SandboxDisableRefusedError):
                parser.error(message)
            sys.stderr.write(f"raptor-sandbox-observe: {message}\n")
            return SANDBOX_ENGAGE_EXIT_CODE
        except FileNotFoundError as exc:
            sys.stderr.write(f"raptor-sandbox-observe: {sanitise_for_terminal(str(exc))}\n")
            return _USAGE_EX
        except OSError as exc:
            sys.stderr.write(f"raptor-sandbox-observe: {sanitise_for_terminal(str(exc))}\n")
            return _SOFTWARE_EX
        except subprocess.TimeoutExpired:
            # A first-class CLI flag must produce a diagnostic, not a
            # Python traceback. Render whatever observe records landed
            # before the kill — a partial profile is still useful.
            timed_out = True
            sys.stderr.write(
                f"raptor-sandbox-observe: command did not finish "
                f"within --timeout {args.timeout}s and was killed; "
                f"rendering observe records captured before the "
                f"kill.\n"
            )

        # When the operator did not pass --out / --keep AND no observe
        # records landed, surface a clear error rather than silently
        # printing an empty profile. Most likely cause: ptrace blocked
        # (Yama scope 3, container cap-drop) so audit-mode degraded.
        #
        # Location trust follows the nonce: with a per-run nonce every
        # record is authenticated, so the legacy run-root fallback is
        # acceptable; WITHOUT one (degraded audit) the run-root file
        # is indistinguishable from a forgery planted by the probed
        # binary, so only the parent-owned .audit location counts —
        # both for this existence check and for the parse below
        # (current_run=True).
        from .evidence import evidence_write_path as _evidence_write_path
        from .evidence import resolve_read_path as _resolve_evidence_path
        _sbx_info = getattr(result, "sandbox_info", None) or {}
        _nonce = _sbx_info.get("observe_nonce")
        if _nonce is None:
            observe_log = _evidence_write_path(
                run_dir, ".sandbox-observe.jsonl",
            )
        else:
            observe_log = _resolve_evidence_path(
                run_dir, ".sandbox-observe.jsonl",
            )
        if not observe_log.exists():
            if timed_out:
                # The kill explains the missing log — don't pile the
                # (misleading) degraded-audit diagnostic on top.
                return _TIMEOUT_EX
            _legacy = run_dir / ".sandbox-observe.jsonl"
            _planted = (" A run-root observe log exists but is NOT "
                        "trusted without a per-run nonce (the probed "
                        "binary can write that location)."
                        if _nonce is None and _legacy.exists() else "")
            sys.stderr.write(
                f"raptor-sandbox-observe: observe log not produced — "
                f"audit-mode likely degraded silently. Check that "
                f"libseccomp is installed and ptrace is permitted on "
                f"this host (Yama scope 0 or 1; not running with "
                f"--cap-drop=SYS_PTRACE).{_planted}\n"
            )
            return _SOFTWARE_EX

        # Spoof-resistant parse: pin records to the per-run nonce when
        # the sandbox stamped one, and hand over sandbox_info so the
        # parser can refuse nonce trust on runs where the nonce was
        # not delivered through a protected channel. current_run=True:
        # a nonce-less (degraded) parse refuses the target-writable
        # legacy location and comes back nonce_trusted=False.
        profile = parse_observe_log(
            run_dir,
            expected_nonce=_nonce,
            sandbox_info=_sbx_info,
            current_run=True,
        )

        if args.json_output:
            sys.stdout.write(_profile_to_json(
                profile, run_dir=run_dir, kept=kept,
                return_code=return_code, limited=limited,
            ) + "\n")
        else:
            sys.stdout.write(_format_summary(
                profile, run_dir=run_dir, kept=kept,
                return_code=return_code, limited=limited,
            ) + "\n")

        if timed_out:
            return _TIMEOUT_EX
        # Forward the spawned command's exit code as our own — caller
        # composes naturally with shell pipelines that check $?.
        # CompletedProcess uses -N for a signal; SystemExit needs the
        # shell-facing 128+N representation. Rendered metadata stays raw.
        if return_code is not None and return_code < 0:
            return 128 - return_code
        return return_code  # type: ignore[return-value]


if __name__ == "__main__":
    from core.startup.config_folder import at_process_start
    at_process_start()
    raise SystemExit(_cli_main())
