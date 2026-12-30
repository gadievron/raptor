"""Shared CLI plumbing for binary-oracle ``--binary`` / ``--binary-auto``
/ ``--binary-edges`` flags across ``raptor_codeql.py`` + ``raptor_agentic.py``.

Adversarial review P1-D-4: both CLIs duplicated ~50 LOC of wiring and
were diverging in subtle places (print messages, target_kind resolution,
how active-project binaries were layered in, what `added` actually
counted). Pull the canonical wiring here and have both CLIs call it.

Also fixes:
  * P1-D-1 — explicit ``--binary`` paths are validated up-front (file
    must exist) rather than silently filtered deep inside the
    enrichment pass.
  * P1-D-3 — auto-detect coverage extended to ``out/``, ``dist/``,
    ``bin/``, ``Debug/``, ``Release/``, ``target/*/release``,
    ``bazel-bin``, ``builddir/`` so common Bazel / Meson / Visual
    Studio / Xcode / Rust-cross / Go / Java / generic-dist layouts
    aren't silently skipped.
  * P1-D-6 — auto-detect cap-truncation is warned loudly so the
    operator sees they need to pass ``--binary`` explicitly when
    they have more than the cap.
"""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path

from core.security.log_sanitisation import (
    escape_nonprintable,
    sanitise_for_terminal,
)

logger = logging.getLogger(__name__)


def add_binary_args(parser, *, include_edges: bool = True) -> None:
    """Attach the binary-oracle flags to an argparse parser.
    raptor_codeql.py takes the whole set from this helper;
    raptor_agentic.py declares the same flag SET inline (its --binary
    help additionally documents the agentic-only mitigation-analysis
    use). When adding a flag here, mirror it in raptor_agentic.py."""
    parser.add_argument(
        "--binary", action="append", default=None,
        help=(
            "Path to a debug binary for binary-oracle enrichment of "
            "the inventory (DWARF-joined per-function classification). "
            "Repeatable for hybrid targets (e.g. ``--target-kind=hybrid``"
            ": ``--binary lib.so --binary app``); a function is then "
            "classified ``absent`` only when EVERY declared binary "
            "lacks it. The path is validated at CLI parse time — a "
            "typo errors out rather than silently dropping the binary."
        ),
    )
    parser.add_argument(
        "--binary-auto", action="store_true",
        help=(
            "Auto-detect debug binaries under the target tree's common "
            "build dirs (build/, target/release/, cmake-build-*/, "
            "bazel-bin/, _build/, builddir/, Debug/, Release/, out/, "
            "dist/, bin/) and pass each to binary-oracle. Combined "
            "with explicit ``--binary`` values (auto-detected are "
            "appended). Stripped binaries fall back to symbol-only "
            "tier with conservative ``earns_suppression`` downgrade."
        ),
    )
    if include_edges:
        parser.add_argument(
            "--binary-edges", action="store_true",
            help=(
                "Inc 2b Tier 1 opt-in: extract direct call edges from "
                "each --binary (via r2) and annotate inventory items "
                "with binary-found callers. Affirmative reachability "
                "evidence — a function with binary-confirmed callers "
                "gets the ``binary_call_edge`` REACHABLE verdict. "
                "Slow on big binaries (~10-30s per binary). Requires "
                "--binary or --binary-auto."
            ),
        )
    parser.add_argument(
        "--no-binary-oracle", action="store_true",
        dest="no_binary_oracle",
        help=(
            "Disable binary-oracle reachability filtering for this run. "
            "Default behaviour auto-detects locally-built debug binaries "
            "(untracked by git — repo-committed binaries skipped as "
            "unverified provenance) and uses them to filter dead-code "
            "findings. Pass this flag for library-only targets with no "
            "main binary, runs where you want every finding unfiltered "
            "for review, or when a build mismatch is causing the oracle "
            "to over-suppress. Overrides --binary / --binary-auto with "
            "a warning if combined."
        ),
    )


def _validate_explicit_paths(
    paths: list[str] | None, parser=None,
) -> list[Path]:
    """Resolve operator-supplied ``--binary`` paths AND verify each
    file exists. A typo'd path currently dies silently inside the
    enrichment pass (``Path.resolve()`` doesn't require existence);
    fail-fast here so the operator sees the typo immediately."""
    if not paths:
        return []
    resolved: list[Path] = []
    for p in paths:
        rp = Path(p).expanduser().resolve()
        if not rp.is_file():
            msg = (f"--binary path does not exist or is not a file: "
                   f"{p} (resolved to {rp})")
            if parser is not None:
                parser.error(msg)
            else:
                raise FileNotFoundError(msg)
        resolved.append(rp)
    return resolved


def _filter_locally_built(
    repo: Path, candidates: list[Path],
) -> tuple[list[Path], list[Path]]:
    """Split ``candidates`` into ``(locally_built, repo_committed)``
    using git's tracking-set as the provenance signal.

    ``git ls-files --error-unmatch`` returns 0 when a path is tracked
    (i.e., the binary came with the source — could be attacker-
    controlled if the repo is untrusted, or just stale if the upstream
    last rebuilt months ago). Untracked candidates are almost
    certainly the operator's own build output: a fresh ``make`` /
    ``cargo build`` produces gitignored artifacts under ``build/`` /
    ``target/release/`` / etc.

    Why this matters: binary-oracle uses ``absent`` verdicts to
    suppress findings from /agentic analysis. A planted or stale
    binary that's missing functions silently steers RAPTOR away from
    code the attacker doesn't want analysed — the
    1952/1952 + 187/187 precision calibration was measured on
    harness-built binaries and doesn't extend to repo-committed ones.

    When the target isn't a git repo at all (extracted tarball,
    monorepo without git), provenance is unverifiable: return
    ``([], candidates)``. A repository around the target counts for
    nothing: if it ignores the target, a program that came with the
    target would read as the operator's own build. The operator can opt
    back in via ``--binary`` or ``--binary-auto`` when they know their builds
    are trustworthy.

    Implementation: ONE ``git ls-files -z --stage`` invocation builds
    both the tracked-path set and the submodule (gitlink, mode
    ``160000``) prefix list. This replaces the per-candidate
    ``--error-unmatch`` probes, which (a) cost one git spawn per
    candidate, (b) classified exit code 1 by parsing ENGLISH stderr
    substrings — locale-dependent — and (c) read a path INSIDE a
    committed submodule as untracked ("did not match"), letting a
    submodule-committed ELF pass the provenance filter as locally
    built. Anything at or under a gitlink path is repo_committed
    (fail-safe: the parent repo pinned that content). ``LC_ALL=C`` is
    pinned regardless — classification must never depend on
    translated output.

    The invocation runs under ``core.sandbox`` (network deny, target
    read view, scratch output) with the strict read-only git argv
    posture: git on a hostile clone can execute repo-controlled code
    via hooks / fsmonitor / per-repo config, so it never runs bare
    against the scanned tree. Sandbox unavailable or refusing maps to
    the same conservative ``([], candidates)`` split as not-a-repo.
    """
    if not candidates:
        return [], []
    import shutil
    import subprocess
    try:
        git = shutil.which("git")
        if not git:
            return [], candidates
        try:
            from core.sandbox._capture import capture_truncated
            from core.sandbox.context import run as sandbox_run
            from core.sandbox.errors import SandboxSetupError
        except ImportError:
            # git parses hostile repo state (per-repo config, index,
            # fsmonitor hooks) — never run it on an untrusted repo
            # without isolation; provenance stays unverifiable and
            # the conservative split fires.
            return [], candidates
        from core.git import get_safe_git_env
        from core.git.clone import safe_git_readonly_command
        from core.run.scratch import scratch_dir
        env = dict(get_safe_git_env())
        env["LC_ALL"] = "C"
        # Git must not go on to a repository around the target.
        env["GIT_CEILING_DIRECTORIES"] = str(repo.resolve().parent)
        # Shared strict read-only git posture (hooks / fsmonitor /
        # pager / transport neutralised); argv[0] swapped for the
        # resolved absolute git path — the sandbox's env scrub drops
        # home-rooted PATH entries, so a bare "git" may not resolve
        # inside it.
        cmd = safe_git_readonly_command(
            "-C", str(repo), "ls-files", "-z", "--stage")
        cmd[0] = git
        try:
            with scratch_dir("binoracle_prov_") as workdir:
                proc = sandbox_run(
                    cmd,
                    block_network=True,
                    # Git only inspects the target view. Live key custody
                    # also requires this read restriction to be explicit.
                    restrict_reads=True,
                    target=str(repo),
                    output=str(workdir),
                    cwd=str(workdir),
                    # env is the sanitised git allowlist env already —
                    # assert that to the sandbox instead of drawing
                    # the custom-env warning.
                    env=env,
                    env_caller_filtered=True,
                    capture_output=True,
                    check=False,
                    timeout=30,
                    caller_label="binary-oracle-provenance",
                )
        except subprocess.TimeoutExpired:
            logger.warning(
                "binary-oracle: Git provenance inspection timed out; "
                "auto-detected candidates remain unverified",
                exc_info=True,
            )
            return [], candidates
        except SandboxSetupError:
            # Host posture refusal (BaseException by design). For
            # this consumer the conservative split IS the fail-closed
            # direction — every candidate is dropped from suppression
            # authority, same as the not-a-repo arm — so the refusal
            # maps there instead of aborting the run for an
            # enrichment-tier feature.
            logger.warning(
                "binary-oracle: sandbox refused Git provenance inspection; "
                "auto-detected candidates remain unverified",
                exc_info=True,
            )
            return [], candidates
        if proc.returncode != 0:
            # Not a git repo, or git errored — provenance
            # unverifiable for this run; the conservative path fires.
            stderr = proc.stderr
            detail = (stderr.decode("utf-8", "replace")
                      if isinstance(stderr, bytes) else str(stderr or ""))
            logger.warning(
                "binary-oracle: Git provenance inspection exited %s: %s; "
                "auto-detected candidates remain unverified",
                proc.returncode,
                escape_nonprintable(sanitise_for_terminal(detail[:2048])),
            )
            return [], candidates
        if capture_truncated(proc)[0]:
            # A binary past the cut would look locally built.
            logger.warning(
                "binary-oracle: the list of files in Git is too long to read "
                "in full; auto-detected candidates remain unverified. Pass "
                "--binary <path> for one that you built yourself",
            )
            return [], candidates
        # -z output is raw filesystem bytes; decode with
        # surrogateescape so entries compare equal to Path-derived
        # strings for non-UTF-8 paths (os.fsdecode convention).
        listing = (proc.stdout or b"").decode("utf-8", "surrogateescape")
        tracked: set[str] = set()
        submodule_prefixes: list[str] = []
        for entry in listing.split("\0"):
            if not entry:
                continue
            meta, sep, path = entry.partition("\t")
            if not sep or not path:
                continue
            tracked.add(path)
            if meta.split(" ", 1)[0] == "160000":
                submodule_prefixes.append(path)
        locally_built: list[Path] = []
        repo_committed: list[Path] = []
        for c in candidates:
            try:
                rel = c.resolve().relative_to(repo.resolve()).as_posix()
            except ValueError:
                # Resolves outside the repo (symlinked build dir, moved
                # tree): dropped from BOTH lists — conservative, but say
                # so like the repo-committed drop does, or the operator
                # sees a binary vanish with no trace.
                # Candidate names come from walking the scanned repo
                # — attacker-chosen bytes; escape before logging.
                logger.warning(
                    "binary-oracle: %s resolves outside the repo — "
                    "excluded from auto-detect (pass --binary to use it)",
                    escape_nonprintable(str(c)),
                )
                continue
            committed = rel in tracked or any(
                rel == sm or rel.startswith(sm + "/")
                for sm in submodule_prefixes
            )
            (repo_committed if committed else locally_built).append(c)
        return locally_built, repo_committed
    except FileNotFoundError:
        # ``git`` not on PATH — provenance unverifiable.
        return [], candidates


def _autodetect_binaries(
    repo: Path, target_kind: str, *, explicit: bool = False,
) -> list[Path]:
    """Walk the target tree for debug binaries, then filter to those
    the operator built locally (untracked by git). Repo-committed
    binaries are dropped — they could be attacker-planted or stale
    pre-built artifacts that lie about what functions are present,
    silently steering binary-oracle's ``absent`` verdict to suppress
    findings the operator should see.

    ``explicit`` controls the verbosity of the nothing-found path:
    the louder message fires when the operator asked via
    ``--binary-auto``; the soft hint fires on the default-on path so
    library-only / unbuildable / tarball-extracted targets don't see
    noise on every run.
    """
    from core.analysis.binary_oracle_autodetect import (
        DEFAULT_MAX_RESULTS,
        detect_binaries,
    )

    left_out = False

    def _drop_repo_committed(paths: list[Path]) -> list[Path]:
        nonlocal left_out
        kept, dropped = _filter_locally_built(repo, paths)
        if dropped:
            left_out = True
            logger.warning(
                "binary-oracle: %d binary(s) ignored, repo-committed or of "
                "unknown origin (they could be planted or stale): %s. "
                "Pass --binary <path> to use them anyway when you know "
                "they were built fresh.",
                len(dropped),
                ", ".join(
                    escape_nonprintable(str(p)) for p in dropped[:3]
                )
                + ("..." if len(dropped) > 3 else ""),
            )
        return kept

    # The provenance gate runs INSIDE detect_binaries, before its DWARF
    # probe, so repo-committed (possibly attacker-planted) ELFs are
    # never handed to readelf at all. Safe for explicit --binary flows:
    # those never enter auto-detect (resolve_binary_paths validates
    # them separately and deliberately bypasses the git-tracked
    # filter — operator asserts trust). The post-filter below is a
    # belt-and-braces re-check of the (≤ cap) returned paths.
    detected = detect_binaries(
        repo, target_kind, path_filter=_drop_repo_committed)  # type: ignore[arg-type]
    locally_built = _drop_repo_committed(detected)
    if locally_built:
        print(
            f"binary-oracle: auto-detected {len(locally_built)} "
            f"locally-built binary(s):"
        )
        for b in locally_built:
            # Build-tree file paths are target-derived — a crafted
            # filename can carry terminal escapes; sanitise.
            print(f"  {sanitise_for_terminal(str(b))}")
        if len(locally_built) >= DEFAULT_MAX_RESULTS:
            logger.warning(
                "binary-oracle: auto-detect result cap (%d) reached — "
                "there may be additional debug binaries under this "
                "target tree that auto-detect did not return. Pass "
                "--binary explicitly to include specific binaries "
                "beyond the cap.",
                DEFAULT_MAX_RESULTS,
            )
    elif left_out:
        print(
            "binary-oracle: no binary that was found is known to be built "
            "here; running unfiltered. See the warning above, or pass "
            "--binary <path>.",
        )
    elif explicit:
        print(
            "binary-oracle: no locally-built debug binaries found "
            "under build/, target/release/, cmake-build-*/, bazel-bin/, "
            "etc. Build the target first or pass --binary explicitly.",
        )
    else:
        print(
            "binary-oracle: no locally-built debug binaries detected; "
            "running unfiltered. Build the target or pass --binary "
            "<path> for dead-code filtering (--no-binary-oracle to silence).",
        )
    return locally_built


def _project_binaries(
    repo: Path | None = None,
    run_dir: Path | None = None,
    no_suppress_out: list | None = None,
    identity_out: dict[str, tuple[int, int, int, str] | None] | None = None,
) -> tuple[list[Path], str | None]:
    """Layer in any binaries persisted on the governing project (the
    run pin's project in-run, the ambient layers otherwise). Returns
    ``(paths, project_name)``. Best-effort — a missing project /
    schema mismatch returns ``([], None)`` rather than crashing the
    run.

    CONTENT-WITNESS GATE (fd-honest): ``/project binary add`` pins
    sha256 of the bytes the operator pointed at; the store is the one
    surface where run-writable content is promoted to durable
    suppression authority (the env-build persist hint names a path
    inside the run dir's write grant). Each witnessed entry is
    re-verified here on ONE open file description — O_NOFOLLOW open
    (``core.source.open_regular``), fstat, hash that fd — never a
    by-name re-hash that races a swap between check and use. On
    success ``identity_out`` receives the fd's stat identity
    ``(st_dev, st_ino, st_size, sha256)`` so the enrichment can
    re-verify the SAME identity around its own classify pass. On
    witness mismatch or fd-honest open failure over an occupied slot
    the entry DEMOTES rather than refuses (loud warning + re-add
    hint): it still loads for hint-tier enrichment (promotions keep
    findings alive) but ``identity_out`` records ``None`` and the
    enrichment strips its absent verdicts of suppression authority —
    the trust travelled with the bytes, not the path. Entries with no
    witness (pre-v6 stores) still load but join ``no_suppress_out``
    (the env-build guessed-command channel): enrichment verdicts
    count, ``absent`` never hard-suppresses off them.

    ONE-TARGET GATE: persisted binaries are an operator
    assertion about ONE target, exactly like trust markers — which got
    this gate first while the binaries path stayed open. Without it,
    project X's binaries drove `absent` verdicts (pre-LLM
    hard-suppression of findings) for whatever tree a `--repo Y
    --out ...` run pointed at.
    """
    try:
        from core.project.project import ProjectManager
        from core.project.trust import (
            _context_project_name,
            run_target_matches_project,
        )
        mgr = ProjectManager()
        active = _context_project_name(run_dir)
        if not active:
            return [], None
        proj = mgr.load(active)
        if not proj or not getattr(proj, "binaries", None):
            return [], active
        if repo is not None and not run_target_matches_project(
                repo, run_dir):
            logger.warning(
                "binary-oracle: IGNORED %d persisted binar%s on project "
                "'%s' — this run's target (%s) is not that project's "
                "target. A binary is an assertion about ONE target.",
                len(proj.binaries),
                "y" if len(proj.binaries) == 1 else "ies",
                active, repo,
            )
            return [], active
        witnesses = getattr(proj, "binary_witnesses", None) or {}
        out: list[Path] = []
        for b in proj.binaries:
            # Open the UNRESOLVED store path: O_NOFOLLOW must judge
            # the final component the store names — resolving first
            # would walk THROUGH a planted symlink and verify
            # whatever it points at instead of refusing it.
            raw = Path(b).expanduser()
            recorded = witnesses.get(b)
            if recorded:
                from core.hash import sha256_fileobj
                from core.source import open_regular
                fh = open_regular(raw, "rb")
                if fh is None:
                    if not os.path.lexists(raw):
                        # Nothing at the slot: skip the entry (there
                        # is nothing to classify; the run continues —
                        # demote-not-refuse), but ACCOUNT for the
                        # skip. Deleting a witnessed binary is a
                        # no-race move that silently narrows the
                        # "absent from EVERY declared binary"
                        # quantifier — a function alive only in the
                        # deleted binary would combine to ``absent``
                        # over the survivors — so the missing path
                        # rides the identity channel as a ``None``
                        # pin and the enrichment strips the
                        # survivors' suppression authority.
                        p = raw.resolve()
                        logger.warning(
                            "binary-oracle: project binary %s is "
                            "missing — skipped, and the declared "
                            "witness set is narrowed: absent "
                            "verdicts from the remaining binaries "
                            "will not suppress for this run (re-add "
                            "with /project binary add once rebuilt)",
                            p)
                        if identity_out is not None:
                            identity_out[str(p)] = None
                        continue
                    # The slot is occupied but refused an fd-honest
                    # open (symlink or special file at the stored
                    # name): the witness cannot be verified against
                    # any fd, so DEMOTE — load for hint-tier
                    # enrichment only, no suppression authority.
                    p = raw.resolve()
                    logger.warning(
                        "binary-oracle: project binary %s is not an "
                        "fd-honestly openable regular file (symlink "
                        "or special file at the stored name?) — its "
                        "content witness cannot be verified, so it "
                        "is DEMOTED to enrichment-only for this run "
                        "(absent verdicts will not suppress). Re-add "
                        "with /project binary add if you moved or "
                        "rebuilt it.", p)
                    if identity_out is not None:
                        identity_out[str(p)] = None
                    out.append(p)
                    continue
                try:
                    with fh:
                        st = os.fstat(fh.fileno())
                        actual = sha256_fileobj(fh)  # type: ignore[arg-type]
                except OSError:
                    logger.warning(
                        "binary-oracle: project binary %s could not "
                        "be read for witness verification — DEMOTED "
                        "to enrichment-only for this run (absent "
                        "verdicts will not suppress)", raw)
                    p = raw.resolve()
                    if identity_out is not None:
                        identity_out[str(p)] = None
                    out.append(p)
                    continue
                p = raw.resolve()
                if actual != recorded:
                    logger.warning(
                        "binary-oracle: project binary %s content "
                        "changed since /project binary add pinned it "
                        "(sha256 mismatch) — DEMOTED to enrichment-"
                        "only for this run (absent verdicts will not "
                        "suppress). If you rebuilt it, re-add to "
                        "re-assert trust; if you did not, treat the "
                        "file as tampered.", p)
                    if identity_out is not None:
                        identity_out[str(p)] = None
                    out.append(p)
                    continue
                # Verified on this very fd: pin the fd's identity so
                # the enrichment consumes the witness on the same
                # terms (same dev/ino/size + content hash). Demotion
                # is STICKY across duplicate store entries resolving
                # to the same path: if an earlier alias already
                # demoted (planted symlink at its slot, mismatch), a
                # later verified entry must not restore the pin —
                # last-writer-wins would let alias ordering launder
                # the demotion away.
                if identity_out is not None and identity_out.get(
                        str(p), ()) is not None:
                    identity_out[str(p)] = (
                        st.st_dev, st.st_ino, st.st_size, recorded)
                out.append(p)
                continue
            p = raw.resolve()
            logger.warning(
                "binary-oracle: project binary %s has no content "
                "witness (pre-witness store entry) — loading as "
                "enrichment-only; absent verdicts will not "
                "suppress. Re-add with /project binary add to "
                "pin it.", p)
            if no_suppress_out is not None:
                no_suppress_out.append(str(p))
            out.append(p)
        return out, active
    except Exception:  # noqa: BLE001
        return [], None


def _env_build_debug_binaries(
    repo: Path, run_dir: Path | None = None,
) -> tuple[list[str], bool]:
    """Build debug binaries on demand when NOTHING else resolved.

    Consent: the project ``build`` trust marker
    (``core.project.trust.resolve_build_execution`` — the same gate as
    /validate's Stage E build-on-demand; no per-run flag on this path).
    *run_dir* pins BOTH the consent resolution and the build-command
    lookup to the run's project — privilege follows the run, so a
    mid-run ``/project use`` switch can never steer whether this path
    builds or WHAT it runs (the same thread-through the fuzzing and
    validation lanes carry; this caller was the one left resolving
    ambiently). The build command resolves operator-first
    (``core.build.resolve``); the build runs in the network-isolated
    container with debug info and ALL extracted ELF artifacts feed the
    oracle (it is multi-binary native: alive-in-any).

    Returns ``(paths, guessed)`` where ``guessed`` is True when the
    command came from detector synthesis rather than an operator
    setting — the caller then withholds suppression authority
    (operator-ratified rule: suppression follows who chose the build
    configuration). Every failure returns ``([], False)`` with the
    reason logged; the oracle degrades to no-binary as before.
    """
    try:
        from core.project.trust import resolve_build_execution
        if not resolve_build_execution(None, target_path=repo,
                                       run_dir=run_dir):
            print(
                "binary-oracle: no binaries anywhere and env "
                "build-on-demand is not authorised — set the project "
                "'build' trust marker to let the oracle build a debug "
                "binary, or pass --binary / /project binary add"
            )
            return [], False
        from core.build.resolve import resolve_build_command
        resolved = resolve_build_command(repo, run_dir=run_dir)
        if resolved is None:
            print(
                "binary-oracle: no binaries anywhere and no build "
                "command resolves (no /project set build-command, "
                "nothing detected) — oracle runs without a binary"
            )
            return [], False
        command, source, subdir = resolved
        # Fail-CLOSED naming: anything not explicitly operator-set is
        # treated as guessed (a future third source defaults untrusted).
        guessed = not source.startswith("project-setting:")
        # subdir is a repo-derived directory name — hostile bytes.
        where = f", in {sanitise_for_terminal(subdir)}/" if subdir else ""
        print(f"binary-oracle: env build-on-demand: '{command}' "
              f"({source}{where})")
        from core.env.build import containerized_build
        from core.env.spec import ToolchainSpec
        out_dir = _envbuild_out_dir()
        product = containerized_build(
            repo, command, out_dir=out_dir,
            toolchain=ToolchainSpec(debug=True),
            subdir=subdir,
        )
        if not product.ok:
            # reason/detail carry containerized build output of the
            # target's own build scripts — hostile bytes; sanitise.
            print(f"binary-oracle: env build failed "
                  f"({sanitise_for_terminal(str(product.reason))}): "
                  f"{sanitise_for_terminal(product.detail[:200])} — "
                  f"oracle runs without a binary")
            return [], False
        paths = [str(pth) for pth in product.artifacts.values()]
        note = (", GUESSED build command — absent verdicts will "
                "not suppress" if guessed else "")
        print(f"binary-oracle: env-built {len(paths)} debug binary(s) "
              f"(provenance: env-built{note})")
        for pth in paths:
            # Artifact names come out of the target's build — sanitise.
            print(f"  {sanitise_for_terminal(str(pth))}")
        print("  persist for future runs: /project binary add <path> "
              "(pins current content by sha256; copy the artifact "
              "out of the run dir first — run dirs get cleaned and "
              "are run-writable)")
        return paths, guessed
    except Exception as exc:  # noqa: BLE001 — degrade, never fail the run
        logger.debug("binary-oracle env build errored", exc_info=True)
        print(f"binary-oracle: env build errored "
              f"({type(exc).__name__}: "
              f"{sanitise_for_terminal(str(exc)[:200])}) — oracle runs "
              f"without a binary")
        return [], False


def _envbuild_out_dir() -> Path:
    """The active run dir when one exists (artifacts live with the
    run), else a private tmpdir (bench/library use)."""
    try:
        from core.sandbox.summary import get_active_run_dir
        active = get_active_run_dir()
        if active:
            return Path(active) / "env-build-oracle"
    except Exception:  # noqa: BLE001 — placement is best-effort
        pass
    import atexit
    import shutil
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="raptor-oracle-envbuild-"))
    # Artifacts must outlive the resolve call (the oracle reads them
    # later in-process) but not the process — atexit-scoped ownership,
    # which no context manager can express. SIGKILL skips atexit; the
    # prefix is listed in core.run.tmp_reaper's static tuple so the
    # next run's sweep reclaims strays.
    atexit.register(shutil.rmtree, tmp, True)
    return tmp


def _flag_build_produced(
    repo: Path, candidates: list[Path], no_suppress_out: list,
) -> None:
    """Withhold ``absent``-suppression authority from auto-detected
    *candidates* a traced build produced.

    Traced builds run repo-controlled scripts with a write grant on
    the repo tree; a binary they write (or overwrite) is git-untracked
    and would otherwise pass the locally-built provenance filter with
    full suppression authority on the next run. The persistent build
    ledger (:mod:`core.analysis.binary_build_ledger`) records the
    content hashes those builds produced; matching candidates ride the
    existing no-suppression channel — the same downgrade the stripped-
    binary and guessed-env-build paths use, so verdicts still enrich
    at hint tier but ``absent`` never hard-suppresses off them, and
    consumers need no new states. An unverifiable ledger flags EVERY
    candidate (fail-closed, never an error); an absent ledger flags
    none (no traced build captured — the honest migration window:
    binaries planted before the ledger existed are invisible to it).
    *candidates* excludes operator-declared paths — ``--binary`` /
    ``/project binary add`` keep full authority even when
    ledger-listed (operator ownership, same doctrine as the
    provenance-drop consent).
    """
    if not candidates:
        return
    from core.analysis.binary_build_ledger import (
        build_produced_candidates,
        reset_remedy,
    )
    flagged, ledger_reason = build_produced_candidates(repo, candidates)
    if not flagged:
        return
    no_suppress_out.extend(str(p) for p in flagged)
    why = (
        f"the build ledger for this target cannot be verified "
        f"({ledger_reason}), so auto-detected binaries are unproven"
        if ledger_reason else
        "their content was produced by a traced build (repo-controlled "
        "build scripts ran with a repo write grant)"
    )
    # An unverifiable ledger never heals on its own (the marker is
    # permanent by design) — name the delete-the-file reset alongside
    # the per-binary trust assertions, or the demotion looks like a
    # dead end.
    remedy = f"; or {reset_remedy(repo)}" if ledger_reason else ""
    # Candidate names come from walking the scanned repo —
    # attacker-chosen bytes; escape before logging.
    logger.warning(
        "binary-oracle: %d auto-detected binary(s) demoted — %s. "
        "Verdicts still enrich, but absent will not suppress off them. "
        "Use --binary <path> to assert trust for a run, or "
        "/project binary add <path> to persist: %s%s",
        len(flagged), why,
        ", ".join(escape_nonprintable(str(p)) for p in flagged[:3])
        + ("..." if len(flagged) > 3 else ""),
        remedy,
    )


def resolve_binary_paths(args, repo: Path, target_kind: str,
                         parser=None,
                         no_suppress_out: list | None = None,
                         declared_out: list | None = None,
                         identity_out: dict[
                             str,
                             tuple[int, int, int, str] | None,
                         ] | None = None,
                         ) -> tuple[str, ...]:
    """Compose the final tuple of binary paths from three sources:
    ``--binary`` (explicit), auto-detect, and the active project's
    persisted ``binaries``. Deduplicated, order preserved (explicit
    first, then auto, then project).

    Default behaviour (no flags): auto-detect runs and filters to
    locally-built binaries only (untracked by git; repo-committed
    binaries get dropped as unverified provenance). Explicit
    ``--binary <path>`` suppresses default auto-detect — operator
    told us exactly what they want.

    Opt-out: ``--no-binary-oracle`` returns the empty tuple — the
    inventory sees no oracle paths and skips reachability annotation
    entirely. Overrides ``--binary`` / ``--binary-auto`` if
    combined, with a stderr warning. Use when a build mismatch is
    causing the oracle to over-suppress, or for library-only /
    no-build targets.

    Always returns SOMETHING — even an empty tuple — so the caller
    can unconditionally assign to ``RaptorConfig.BINARY_ORACLE_PATHS``
    and never leak a prior run's value (adversarial review P0-117).

    ``declared_out`` — when supplied, receives the OPERATOR-declared
    subset (explicit ``--binary`` paths + project-store binaries).
    The enrichment exempts these from its source-coverage floor;
    auto-detected and env-built paths stay floor-subject.

    ``identity_out`` — when supplied, receives the per-path identity
    pins the project-store witness verification produced (see
    ``_project_binaries``): the fstat identity of the fd the witness
    hash was verified on, or ``None`` for a demoted entry. The
    enrichment re-verifies tuple pins around its classify pass and
    strips suppression authority on mismatch."""
    explicit_binary = getattr(args, "binary", None)
    explicit_auto = bool(getattr(args, "binary_auto", False))
    opted_out = bool(getattr(args, "no_binary_oracle", False))

    # Normalise the out-channels so the downgrade bookkeeping below is
    # unconditional — a caller that doesn't collect them must not also
    # disable the checks that feed them.
    if no_suppress_out is None:
        no_suppress_out = []
    if declared_out is None:
        declared_out = []

    if opted_out:
        if explicit_binary or explicit_auto:
            logger.warning(
                "binary-oracle: --no-binary-oracle overrides "
                "--binary / --binary-auto for this run; oracle "
                "filtering disabled."
            )
        return ()

    seen: dict = {}  # path → True for stable de-dupe (insertion order)

    for p in _validate_explicit_paths(explicit_binary, parser=parser):
        seen.setdefault(str(p), True)
        if declared_out is not None:
            declared_out.append(str(p))

    # Auto-detect runs when the operator explicitly asked
    # (--binary-auto) OR when no --binary was supplied (default-on).
    # Default-on uses the softer "nothing found" message.
    should_autodetect = explicit_auto or not explicit_binary
    auto_detected: list[Path] = []
    if should_autodetect:
        for p in _autodetect_binaries(
                repo, target_kind, explicit=explicit_auto):
            if str(p) not in seen:
                auto_detected.append(p)
            seen.setdefault(str(p), True)

    _out = getattr(args, "out", None)
    proj_paths, proj_name = _project_binaries(
        repo=repo, run_dir=Path(_out) if _out else None,
        no_suppress_out=no_suppress_out,
        identity_out=identity_out)
    added = 0
    for p in proj_paths:
        if not Path(p).is_file():
            # A dangling store entry (e.g. a run-dir artifact deleted
            # by /project clean) must not silently satisfy "we have
            # binaries" — that would suppress the env-build fallback
            # AND leave the oracle binary-less.
            logger.warning(
                "binary-oracle: project binary %s no longer exists — "
                "ignoring (remove with /project binary remove)", p)
            continue
        if str(p) not in seen:
            seen[str(p)] = True
            added += 1
        if declared_out is not None and str(p) not in declared_out:
            # Project-store binaries carry the same standing trust as
            # an explicit --binary (see /project binary add).
            declared_out.append(str(p))
    if proj_name and added:
        print(f"--project '{proj_name}' contributes {added} binary(s) "
              f"from /project binary store.")

    # Traced-build provenance gate: an auto-detected binary whose
    # content a traced build produced (per the persistent build
    # ledger) loses absent-suppression authority — the build trust
    # marker authorized executing the build, not evidence authority.
    # Runs AFTER the project layer so an operator assertion (explicit
    # --binary, /project binary add) wins even for ledger-listed
    # content: both land in declared_out, and declared paths are
    # exempt here.
    if auto_detected:
        _declared = set(declared_out)
        _flag_build_produced(
            repo,
            [p for p in auto_detected if str(p) not in _declared],
            no_suppress_out,
        )

    if not seen:
        # NOTHING resolved from any source: build a debug binary on
        # demand (marker-gated). Explicit --binary flows never reach
        # here; an operator opt-out (--no-binary-oracle) returned
        # earlier.
        env_paths, guessed = _env_build_debug_binaries(
            repo, run_dir=Path(_out) if _out else None)
        for p in env_paths:  # type: ignore[assignment]
            seen.setdefault(p, True)
        if guessed and env_paths and no_suppress_out is not None:
            no_suppress_out.extend(env_paths)

    return tuple(seen.keys())


def resolve_target_kind(args) -> str:
    """Same env-var / arg precedence both CLIs used. Env wins so
    ``RAPTOR_TARGET_KIND`` set in CI / scripts can override CLI."""
    from core.config import RaptorConfig
    return (os.environ.get(RaptorConfig.ENV_TARGET_KIND)
            or getattr(args, "target_kind", "auto") or "auto")


def missing_edges_notice(args) -> str:
    """What ``--binary-edges`` cannot do without radare2; empty when it can."""
    if not getattr(args, "binary_edges", False) or getattr(args, "no_binary_oracle", False):
        return ""
    if shutil.which("r2"):
        return ""
    from packages.describe.package_manager import format_install_advice
    return ("--binary-edges: the program radare2 (r2) is missing, so no calls are read "
            "from the built program; only results saved earlier can be used. "
            f"Install it with: {format_install_advice('radare2')}")


def apply_to_config(args, repo: Path, parser=None) -> tuple[str, ...]:
    """Resolve binary paths AND mutate ``RaptorConfig``. Single call
    site for both CLIs so they can't diverge."""
    from core.config import RaptorConfig
    no_suppress: list = []
    declared: list = []
    identity: dict[str, tuple[int, int, int, str] | None] = {}
    paths = resolve_binary_paths(
        args, repo, resolve_target_kind(args), parser=parser,
        no_suppress_out=no_suppress,
        declared_out=declared,
        identity_out=identity,
    )
    # ALWAYS assign — never gate on truthiness — so a prior run's
    # value cannot leak into this one in long-lived processes
    # (Claude Code, library use, chained pytest).
    RaptorConfig.BINARY_ORACLE_PATHS = paths
    RaptorConfig.BINARY_ORACLE_NO_SUPPRESS = tuple(no_suppress)
    RaptorConfig.BINARY_ORACLE_DECLARED = tuple(declared)
    RaptorConfig.BINARY_ORACLE_IDENTITY_PINS = identity
    RaptorConfig.BINARY_ORACLE_EDGES = bool(
        getattr(args, "binary_edges", False))
    return paths


__all__ = [
    "add_binary_args",
    "apply_to_config",
    "missing_edges_notice",
    "resolve_binary_paths",
    "resolve_target_kind",
]
