"""Harden mode — pin loose deps to the latest *safe* version.

Where ``update`` is reactive (driven by CVE findings, picking the
smallest fix), ``harden`` is proactive: walk every loose-pinned dep and
pin it to the highest version that

  - exists on the registry,
  - is not a pre-release / dev / yanked release,
  - has no known advisory matching it (OSV cross-check),
  - stays inside the existing range unless ``--allow-major``.

Output:
  - ``candidates.json`` — the structured plan: one entry per dep with
    ``from_version``, ``to_version``, classification, status. The schema
    is designed to host an ``impact_analysis`` block populated by the
    LLM tier (Follow-up #7) without further changes.
  - ``upgrade.patch`` (when ``--git-patch``) — git-applyable unified diff.
  - ``report.md`` — operator-facing summary.

Behaviour notes:
  - Per-ecosystem registry clients live under ``packages/sca/registries/``;
    deps from ecosystems without a client become
    ``status="registry_unsupported"`` so the schema is consistent.
  - No network calls when ``--offline``: in offline mode every dep
    becomes ``status="needs_network"``.

Library posture (``--target-kind library|hybrid`` or auto-detected from the
target's package manifests via ``resolve_library_mode``): a library's deps
are consumed by *downstream* resolvers, so exact-pinning them
over-constrains every consumer. Under the library posture harden therefore:
  - leaves an already-safe declared range alone (skip-clean);
  - emits a RANGE floor-raise (``>=target``, no ``==``) for PyPI + npm +
    PyPI Poetry; trusts NuGet/Gradle/Maven's existing min/soft-version
    rewrites (their bumps are already floor-raises);
  - refuses forms that can only produce an exact pin (inline-install,
    Debian apt) with ``status="library_floor_raise_unsupported"`` — never
    silently corridor-pins a library;
  - picks the MINIMAL safe version (not the newest) as the floor-raise
    target, to preserve the widest compatible range for consumers.
``RAPTOR_TARGET_KIND=application`` is the operator override.

What harden does NOT do (deferred):
  - LLM-classified breaking-change analysis — separate follow-up.
    Major-version candidates emit ``status="review_required"`` and are
    omitted from the patch unless ``--allow-major-without-review``.
  - Auto-migration patches (project-side fixes alongside the bump).
  - Cargo / Gem / Go / Rust registries.
"""

from __future__ import annotations

import argparse
import logging
import shlex
import subprocess
import sys
import threading
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.atomic_fs import write_text_atomically
from core.json import JsonCache, save_json
from core.logging import configure_cli_logging
from core.schema_constants import severity_rank
from core.security.log_sanitisation import sanitise_for_terminal
from core.startup import air_gap

from . import sca_cache_root, default_client
from .discovery import find_manifests
from .models import Dependency, PinStyle, canonical_cve_id, cve_ids
from .osv import OsvClient
from .parsers import parse_manifest
from .parsers._safe_read import scan_root_context
from .registries.crates import CratesClient
from .registries.debian import DebianClient
from .registries.golang import GoClient
from .registries.homebrew import HomebrewClient
from .registries.maven import MavenClient
from .registries.npm import NpmClient
from .registries.nuget import NugetClient
from .registries.packagist import PackagistClient
from .registries.pypi import PyPIClient
from .registries.rubygems import RubyGemsClient
from .update import (
    UpgradeChange,
    _crosses_major,
    _emit_git_patch,
    _materialise_changes,
    _PlanEntry,
    supports_rewrite,
)
from .versions import compare as version_compare

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Candidate schema
# ---------------------------------------------------------------------------

@dataclass
class HardenCandidate:
    """One harden plan entry per dep + manifest.

    Status values:
      - ``promoted``         — version pinned, change emitted
      - ``degraded_safety``  — no fully-clean version exists; promoted
                                the version with fewest residual
                                advisories (gated behind ``--allow-degraded``;
                                a major-crossing target ALSO needs
                                ``--allow-major`` /
                                ``--allow-major-without-review``)
      - ``downgraded_safety`` — no clean version exists at/above the pin;
                                bounded downgrade to the highest clean
                                version >= the recorded corridor floor
                                (same gating as ``degraded_safety``)
      - ``up_to_date``       — already at latest safe in range
      - ``review_required``  — bump exists but crosses a major (gated;
                                appliable only via
                                ``--allow-major-without-review``)
      - ``demoted_safety``   — the promotion-safety check found
                                supply-chain findings (recent publish,
                                suspicious install hook, platform
                                regression); NEVER auto-applied by any
                                flag — the operator resolves it by hand
      - ``skipped_loose_pin`` — ``--pin-only`` set + dep is loose
      - ``unsupported_manifest`` — registry has versions but the
                                manifest format has no rewriter (e.g.,
                                deps extracted from a Dockerfile / GHA
                                workflow / shell script)
      - ``no_versions``      — registry returned nothing (404, etc.)
      - ``registry_unsupported`` — ecosystem has no client yet
      - ``pinning_deferred`` — Debian/apt dep not pinned: either pinning
                                is off (the default — opt in with
                                ``--pin-debian``) or ``--pin-debian`` is
                                set but the base image has no determinable
                                Debian suite to pin within (so a pin would
                                risk being uninstallable)
      - ``needs_network``    — ``--offline`` and no cached versions
      - ``error``            — something else failed; see ``detail``
    """

    ecosystem: str
    name: str
    manifest: str
    pin_style: str                          # PinStyle.value, e.g. "range"
    from_version: str | None
    to_version: str | None
    crosses_major: bool
    cve_cleared: list[str] = field(default_factory=list)
    cve_remaining: list[str] = field(default_factory=list)
    candidates_considered: int = 0
    candidates_rejected_for_cve: int = 0
    # Candidate versions whose OSV lookup failed transiently this run —
    # their safety is UNKNOWN, so they are excluded from both the clean
    # pool and ``candidates_rejected_for_cve`` (which counts versions
    # with KNOWN advisories only).
    candidates_lookup_failed: int = 0
    status: str = "error"
    detail: str = ""
    # Version-selection posture. ``highest_safe`` (default, application
    # targets): pin to the newest safe version in range. ``library_minimal``
    # (library/hybrid targets): pick the LOWEST safe version above the
    # baseline — the minimal floor-raise that clears advisories — so the
    # library's compatible range stays as wide as possible for downstream
    # consumers (pinning a library's deps to latest over-constrains them).
    selection: str = "highest_safe"
    # Reserved: the LLM impact analysis (Follow-up #7) populates this.
    impact_analysis: dict[str, Any] | None = None
    # When the dep's version is owned by a *central* file (CPM
    # Directory.Packages.props or pre-CPM Directory.Build.targets/props),
    # ``manifest`` points at the csproj where the PackageReference is
    # *declared* but the patch must go to the file that owns the version.
    # Set from ``dep.source_extra['resolved_in']`` by the parser; consumed
    # by ``_apply`` when building the ``_PlanEntry`` so the rewrite is
    # routed to the right file. ``None`` for inline / non-central deps.
    resolved_in: str | None = None
    # npm alias spelling (``Dependency.alias_name``). ``name`` is the
    # installed package; the manifest keys the spec under the alias, so
    # ``_apply`` carries this onto the ``_PlanEntry`` for the rewriter.
    alias_name: str | None = None


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def _build_lookup_clients(
    http, cache: JsonCache | None, *, offline: bool, no_cache: bool,
):
    """Construct the OSV / KEV / EPSS clients for one harden run.

    The three clients need a JsonCache instance either way, so
    ``--no-cache`` is honoured by zeroing their TTLs (the scan /
    review / whatif shape), making every persisted entry stale on
    read — substituting a fresh cache object alone left the default
    24h TTLs serving day-old advisory / KEV / EPSS answers to the one
    flag whose documented purpose is bypassing them.
    """
    from core.cve import EpssClient, KevClient
    ttl = 0 if no_cache else 24 * 3600
    osv = OsvClient(http, cache or JsonCache(root=sca_cache_root()),
                    offline=offline, query_ttl=ttl, vuln_ttl=ttl)
    kev = KevClient(http, cache or JsonCache(root=sca_cache_root()),
                    offline=offline, ttl_seconds=ttl)
    epss = EpssClient(http, cache or JsonCache(root=sca_cache_root()),
                      offline=offline, ttl_seconds=ttl)
    return osv, kev, epss


def main(argv: Sequence[str]) -> int:
    args = _parse_args(argv)
    _configure_logging(args.verbose)

    # Repo-trust umbrella — same resolution as the scan path
    # (``--no-trust-repo`` > ``--trust-repo`` > project ``config``
    # marker > off, banner when the marker decides). The resolved
    # value drives the process-wide ``cc_trust`` / ``codeql_trust``
    # overrides so adjacent subsystems in the same process agree
    # with the operator's intent.
    from ._scan_args import resolve_repo_trust
    resolve_repo_trust(args)

    # --target-kind: translate into RAPTOR_TARGET_KIND so resolve_library_mode
    # (the in-process detector below) picks it up. 'auto' leaves the env
    # unset → per-target manifest detection.
    if getattr(args, "target_kind", "auto") != "auto":
        import os

        from core.config import RaptorConfig
        os.environ[RaptorConfig.ENV_TARGET_KIND] = args.target_kind

    target = Path(args.target).resolve()
    if not target.exists():
        print(f"raptor-sca fix --harden: target does not exist: {target}",
              file=sys.stderr)
        return 2
    if not target.is_dir():
        print(f"raptor-sca fix --harden: target is not a directory: {target}",
              file=sys.stderr)
        return 2

    out_dir = (Path(args.out).resolve() if args.out
               else _default_out_dir(target).resolve())
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        print(f"raptor-sca fix --harden: cannot create output dir {out_dir}: {e}",
              file=sys.stderr)
        return 2

    http = default_client(offline=args.offline)
    cache = (None if args.no_cache else
             JsonCache(root=Path(args.cache_root) if args.cache_root else sca_cache_root()))
    osv, kev, epss = _build_lookup_clients(
        http, cache, offline=args.offline, no_cache=args.no_cache,
    )
    registries = {
        "PyPI": PyPIClient(http, cache, offline=args.offline),
        "npm": NpmClient(http, cache, offline=args.offline),
        "Cargo": CratesClient(http, cache, offline=args.offline),
        "RubyGems": RubyGemsClient(http, cache, offline=args.offline),
        "Go": GoClient(http, cache, offline=args.offline),
        "Maven": MavenClient(http, cache, offline=args.offline),
        "Packagist": PackagistClient(http, cache, offline=args.offline),
        "NuGet": NugetClient(http, cache, offline=args.offline),
        "Debian": DebianClient(http, cache, offline=args.offline),
        "Homebrew": HomebrewClient(http, cache, offline=args.offline),
    }

    # Classify the target (manifest-based, reuses the same files harden
    # parses). For a library/hybrid, pinning deps to latest over-constrains
    # downstream consumers, so harden raises floors MINIMALLY instead — see
    # ``selection`` on HardenCandidate. Use resolve_library_mode (not the raw
    # detector) so the operator's RAPTOR_TARGET_KIND override — which is
    # allowlisted to survive into this subprocess — takes effect here too.
    try:
        from core.inventory.library_detection import resolve_library_mode
        _mode = resolve_library_mode("auto", str(target))
        target_kind = _mode["kind"]
        library_mode = _mode["enabled"]
        target_kind_reason = _mode["reason"]
    except Exception as exc:                              # noqa: BLE001
        logger.debug("sca.harden: target-kind detection failed (%s); "
                     "defaulting to application posture", exc)
        target_kind, library_mode, target_kind_reason = "unknown", False, ""
    if library_mode:
        logger.info("sca.harden: target classified %s — raising dependency "
                    "floors minimally to preserve ranges", target_kind)

    excluded_surfaces: list[str] = []
    candidates = plan(
        target=target,
        registries=registries,
        osv=osv,
        kev=kev,
        epss=epss,
        offline=args.offline,
        allow_major=args.allow_major,
        pin_only=args.pin_only,
        pin_debian=args.pin_debian,
        library_mode=library_mode,
        exclude=args.exclude,
        excluded_surfaces=excluded_surfaces,
    )

    # ``--ecosystems`` is a post-plan filter: candidates outside the
    # allowlist remain in candidates.json (so SBOM consumers see the
    # full picture) but never get applied or counted as actionable.
    ecosystem_allowlist: set | None = None
    if args.ecosystems:
        ecosystem_allowlist = {
            e.strip() for e in args.ecosystems.split(",") if e.strip()
        }

    # Emit candidates.json regardless of whether we apply.
    candidates_path = out_dir / "candidates.json"
    save_json(candidates_path, [asdict(c) for c in candidates])
    self_test_exit = apply_exit = None

    def report_completion(mode, *, changes=(), exit_code=0, patch_path=None):
        if args._report_options.enabled and args._report_options.output is not None:
            from .harden_reporting import complete_harden_report
            complete_harden_report(args, target=target, out_dir=out_dir, candidates=candidates,
                                   changes=changes, mode=mode, exit_code=exit_code, patch_path=patch_path,
                                   osv=osv, target_kind=target_kind, target_kind_reason=target_kind_reason,
                                   library_mode=library_mode, excluded_surfaces=excluded_surfaces,
                                   ecosystem_allowlist=ecosystem_allowlist,
                                   self_test_exit=self_test_exit, apply_exit=apply_exit)

    # --check: gate-mode for CI. Don't apply, don't emit a patch — just
    # report whether there's anything that *could* be applied with the
    # operator's current flags. Exit 0 = nothing to do, 1 = actionable.
    if args.check:
        actionable = _count_actionable(
            candidates,
            allow_major_without_review=args.allow_major_without_review,
            allow_degraded=args.allow_degraded,
            allow_major=args.allow_major,
            ecosystem_allowlist=ecosystem_allowlist,
        )
        _write_report(out_dir / "report.md", candidates, [],
                      target_kind=target_kind, target_kind_reason=target_kind_reason,
                      excluded_surfaces=excluded_surfaces)
        _print_summary(candidates, [], out_dir, target_kind=target_kind,
                       excluded_surfaces=excluded_surfaces,
                       exclude_patterns=args.exclude, target=target)
        if osv.degraded:
            # Gate contract: exit 0 asserts "project is hardened".
            # Under a degraded OSV run that assertion is unavailable
            # — some deps' safety answers are missing, so neither
            # "hardened" nor an accurate actionable count can be
            # minted. Exit 2 (the whatif degraded-refusal shape) so a
            # CI gate fails toward visibility instead of open.
            print(
                f"raptor-sca fix --harden --check: OSV lookups "
                f"degraded ({osv.failed_lookups} query slot(s) failed "
                f"transiently) — verdict unavailable; re-run when the "
                f"network/OSV recovers.",
                file=sys.stderr,
            )
            report_completion("check only", exit_code=2)
            return 2
        if actionable:
            print(f"raptor-sca fix --harden --check: {actionable} candidate(s) would be "
                  f"applied; rerun without --check to apply.")
            report_completion("check only", exit_code=1)
            return 1
        print("raptor-sca fix --harden --check: project is hardened (no actionable candidates).")
        report_completion("check only")
        return 0

    # Apply: turn each "promoted" candidate into an UpgradeChange.
    changes = _apply(candidates, target=target, out_dir=out_dir,
                     allow_major_without_review=args.allow_major_without_review,
                     allow_degraded=args.allow_degraded,
                     allow_major=args.allow_major,
                     ecosystem_allowlist=ecosystem_allowlist)
    applied = [c for c in changes if c.skipped_reason is None]
    want_patch = args.git_patch or args.apply
    patch_path: Path | None = None
    if want_patch and applied:
        # Same anchor argument as in _apply: pin cwd to ``target`` so the
        # patch's manifest-rel-paths match the layout under proposed/.
        import os
        prev = Path.cwd()
        try:
            os.chdir(target)
            res = _emit_git_patch(applied, out_dir.resolve())
        finally:
            os.chdir(prev)
        patch_path = res[0] if isinstance(res, tuple) else res

    if args.self_test:
        rc = _run_self_test(
            target=target, out_dir=out_dir, patch_path=patch_path,
            registries=registries, osv=osv, kev=kev, epss=epss,
            offline=args.offline, allow_major=args.allow_major,
            pin_only=args.pin_only, pin_debian=args.pin_debian,
            ecosystem_allowlist=ecosystem_allowlist,
            allow_major_without_review=args.allow_major_without_review,
            allow_degraded=args.allow_degraded,
            library_mode=library_mode,
            exclude=args.exclude,
        )
        self_test_exit = rc
        if rc != 0:
            report_completion("self-test failed", changes=changes, exit_code=rc, patch_path=patch_path)
            return rc

    if args.apply:
        from .patch_apply import apply_patch_to_target
        rc = apply_patch_to_target(target, patch_path,
                                    caller_label="raptor-sca fix --harden")
        apply_exit = rc
        if rc != 0:
            report_completion("apply failed", changes=changes, exit_code=rc, patch_path=patch_path)
            return rc

    _write_report(out_dir / "report.md", candidates, changes,
                  target_kind=target_kind, target_kind_reason=target_kind_reason,
                  excluded_surfaces=excluded_surfaces)
    _print_summary(candidates, changes, out_dir, target_kind=target_kind,
                   excluded_surfaces=excluded_surfaces,
                   exclude_patterns=args.exclude, target=target)
    if osv.degraded:
        # Per-candidate refusals already prevent planning/pinning any
        # version whose advisories are invisible; this banner makes the
        # run-level degradation operator-visible next to the summary.
        print(
            f"raptor-sca fix --harden: OSV lookups degraded "
            f"({osv.failed_lookups} query slot(s) failed transiently) — "
            f"affected deps were refused, not treated as clean; re-run "
            f"when the network/OSV recovers.",
            file=sys.stderr,
        )
    mode = "proposed export" if not args.apply else ("apply completed" if patch_path is not None else "no patch to apply")
    report_completion(mode, changes=changes, patch_path=patch_path)
    return 0


# ---------------------------------------------------------------------------
# Planner
# ---------------------------------------------------------------------------

def plan(
    *,
    target: Path,
    registries: dict[str, Any],
    osv: OsvClient,
    kev=None,
    epss=None,
    offline: bool,
    allow_major: bool,
    pin_only: bool = False,
    pin_debian: bool = False,
    library_mode: bool = False,
    exclude: Sequence[str] | None = None,
    excluded_surfaces: list[str] | None = None,
) -> list[HardenCandidate]:
    """Walk the target and produce one HardenCandidate per dep.

    Args:
      target: project root.
      registries: ecosystem → ``RegistryClient``. Ecosystems without a
        registered client get ``status="registry_unsupported"``.
      osv: OSV client used to filter candidate versions.
      kev: optional KEV client; if supplied, KEV-listed residuals push
        a candidate to the back of the ranking.
      epss: optional EPSS client; if supplied, residual EPSS scores
        break ties within the same severity tier.
      offline: when True, never call out — emit ``needs_network`` for any
        dep that doesn't have a cached version list.
      allow_major: when False, candidates whose latest-safe crosses a
        major boundary become ``review_required`` and are omitted from
        the patch.
      pin_only: when True, deps that aren't already exact-pinned are
        skipped (``skipped_loose_pin``) — never converts a loose
        ``>=X``-style pin to ``==Y``; only already-exact pins are
        considered for newer-exact promotions.
      pin_debian: Debian/apt pinning is off by default; when True, opt
        in to pinning apt deps to the newest version in the suite of
        the governing base image. When False, Debian deps get
        ``pinning_deferred``; deps with no resolvable suite are also
        deferred rather than pinned to a guess.
      library_mode: when True (library/hybrid target), select the minimal
        safe version above the baseline rather than the newest — a minimal
        floor-raise that clears advisories while keeping the dependency
        range wide for downstream consumers.
      exclude: operator ``--exclude`` globs (see ``_exclude`` module for
        the matching semantics). Manifests matching any pattern are
        dropped from the WRITE candidate set — no pins are proposed for
        them. Policy lives with the caller: the tool itself applies no
        default exclusion, so with no patterns the plan is fully
        inclusive (test-tree manifests hold real dev dependencies in
        ordinary repos).
      excluded_surfaces: optional out-list; when an ``--exclude``
        pattern drops a manifest, its path is appended here so the
        caller can report the exclusion instead of silently truncating.
    """
    # Enumerate INCLUSIVELY — the write path sees every manifest the
    # walker can see, and the ONLY filter is the operator's --exclude
    # globs, applied here at candidate selection (before any parsing
    # or registry traffic for the excluded trees).
    manifests = find_manifests(target, include_test_paths=True)
    if exclude:
        from ._exclude import matches_exclude
        kept = []
        for m in manifests:
            if matches_exclude(m.path, exclude, root=target):
                if excluded_surfaces is not None:
                    excluded_surfaces.append(str(m.path))
            else:
                kept.append(m)
        manifests = kept
    raw_deps: list[Dependency] = []
    # Scan-root context: the bounded readers refuse symlinked
    # manifests UNLESS the resolved target stays inside the declared
    # root (legitimate monorepo layouts) — same wrapping the pipeline
    # applies around its parse loop.
    with scan_root_context(target):
        for m in manifests:
            raw_deps.extend(parse_manifest(m))

    # Derive the project's (arch, libc) platform matrix once for the
    # whole run, from the target's committed build artifacts (Dockerfile
    # FROM / buildx platforms / CI runs-on). Threaded into the promotion-
    # safety check so a bump that drops a wheel-tag the project's declared
    # platforms require demotes to review_required — same protection the
    # ``bump`` subcommand gets. Static file-walk, no network, so it runs
    # even under ``offline``. Defaults to {(x86_64, glibc 2.17)} when the
    # repo declares no platforms (see platform_matrix.discover docs).
    try:
        from .platform_matrix import discover_platform_matrix
        platform_matrix = discover_platform_matrix(target)
    except Exception as exc:                          # noqa: BLE001
        logger.debug("sca.harden: platform-matrix discovery failed "
                     "(%s); promotion compat-check degrades to skip", exc)
        platform_matrix = None

    active_deps: list[Dependency] = []
    for dep in raw_deps:
        if dep.commented_out:
            # Commented-out lines (``# pkg==X`` in requirements.txt or
            # ``# pip install foo`` in a shell script) are documentation,
            # not active deps. The findings layer already downgrades
            # their severity to ``info`` so CI gates don't block; harden
            # mirrors that policy by refusing to propose bumps for them.
            # Pinning a commented-out hint would rewrite a comment that
            # the operator deliberately left disabled.
            continue
        active_deps.append(dep)

    # Per-run memo of the registry version fetch, keyed
    # (ecosystem, name, suite): the same dep declared in several
    # manifests would otherwise repeat the round-trip per declaration.
    # The memo is checked and populated under the lock; the fetch
    # itself runs outside it, so a concurrent same-key fetch can at
    # worst duplicate one round-trip (the clients' own disk cache
    # absorbs it) — never block unrelated fetches behind it.
    fetch_memo: dict[tuple[str, str, str | None], list[str]] = {}
    fetch_lock = threading.Lock()

    def _plan_worker(dep: Dependency) -> HardenCandidate:
        return _plan_one(dep, registries=registries, osv=osv,
                         kev=kev, epss=epss,
                         offline=offline, allow_major=allow_major,
                         pin_only=pin_only, pin_debian=pin_debian,
                         platform_matrix=platform_matrix,
                         library_mode=library_mode,
                         fetch_memo=fetch_memo, fetch_lock=fetch_lock)

    # Per-dep planning is dominated by registry / OSV round-trips and
    # each dep is independent, so thread the walk. The client objects
    # (HttpClient + JsonCache-backed registries, OSV, KEV, EPSS) are
    # the same ones ``supply_chain.registry_metadata.scan_deps``
    # already shares across its 8-worker pool, and JsonCache locks
    # internally. Below the worker count the executor's spin-up
    # overhead exceeds the sequential cost (same threshold as
    # registry_metadata). ``pool.map`` preserves dep order, so
    # candidates.json stays deterministic.
    if len(active_deps) <= 4:
        return [_plan_worker(dep) for dep in active_deps]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=8,
                            thread_name_prefix="sca-harden-plan") as pool:
        return list(pool.map(_plan_worker, active_deps))


def _supports_library_floor_raise(dep: Dependency) -> bool:
    """Whether harden can promote this dep without over-constraining a
    library's consumers (i.e. without emitting an exact ``==`` pin). True for
    every manifest whose rewriter yields a range or a minimum/soft version:

      - PyPI requirements.txt / pyproject.toml — explicit floor-raise
        (``>=target``, no ``==``); see ``_pypi_pin_preserving_bounds`` /
        ``_bump_npm_spec(floor_raise=)``.
      - npm package.json — semver (caret/tilde/range stay ranges; a bare
        exact becomes ``^target``).
      - NuGet csproj / Directory.Packages.props, Gradle libs.versions.toml,
        Maven pom.xml — these resolve by MINIMUM (NuGet/Gradle) or SOFT
        (Maven) version, so the normal bump is already a floor-raise, not an
        exact pin; the floor_raise flag is a harmless no-op for them.

    False for inline-install files (``pip install x==Y`` is exact by nature,
    no range form) and Debian apt lines — library mode refuses those rather
    than pin. Mirrors ``update._rewrite_one``'s dispatch, minus inline.

    Known scope limitations (pre-existing rewriter behaviour, not introduced
    by library mode; rare in practice):
      - Maven ``<version>[1.0,2.0)</version>`` *ranges* are collapsed to bare
        by ``_rewrite_pom_xml`` regardless of mode; library mode doesn't
        un-collapse them. Maven version ranges are uncommon.
      - Gradle catalog ``foo = {{ strictly = "X" }}`` keeps the ``strictly``
        wrapper (so it stays exact-for-downstream). The bare ``foo = "X"``
        and ``foo = {{ require = "X" }}`` shorthand forms behave as
        floor/preferred and are fine for libraries."""
    n = dep.declared_in.name
    if n in ("pyproject.toml", "package.json", "Directory.Packages.props",
             "Directory.Build.targets", "libs.versions.toml", "pom.xml"):
        return True
    if n.startswith("requirements") and n.endswith(".txt"):
        return True
    return dep.declared_in.suffix.lower() in (".csproj", ".fsproj", ".vbproj")


def _baseline_is_clean(dep: Dependency, baseline: str | None, *,
                       osv: OsvClient, kev=None, epss=None) -> bool:
    """True if the dep's declared floor version itself carries no advisory —
    i.e. the range's minimum is already safe, so a library should leave the
    (intentional) range alone. A non-concrete baseline (a RANGE spec string
    with no recorded floor) can't be assessed → return False so harden still
    acts (conservative: better to floor-raise than to silently skip a real
    vuln)."""
    if not baseline or any(c in baseline for c in "<>=!~ ,*"):
        return False
    try:
        ranked = _rank_candidates_by_safety(
            ecosystem=dep.ecosystem, name=dep.name,
            candidates=[baseline], osv=osv, kev=kev, epss=epss)
    except Exception:                                    # noqa: BLE001
        return False
    return (bool(ranked) and not ranked[0].advisory_ids
            and not ranked[0].lookup_failed)


def _plan_one(
    dep: Dependency,
    *,
    registries: dict[str, Any],
    osv: OsvClient,
    kev=None,
    epss=None,
    offline: bool,
    allow_major: bool,
    pin_only: bool = False,
    pin_debian: bool = False,
    platform_matrix=None,
    library_mode: bool = False,
    fetch_memo: dict[tuple[str, str, str | None], list[str]] | None = None,
    fetch_lock: threading.Lock | None = None,
) -> HardenCandidate:
    # The parser annotates a dep whose version is owned by a *central* file
    # (CPM Directory.Packages.props, pre-CPM Directory.Build.targets/props)
    # with ``source_extra['resolved_in']`` pointing at that file. Carry it on
    # the candidate so ``_apply`` routes the rewrite there — without it the
    # patch would target the csproj where the PackageReference is *declared*,
    # which holds no Version to update.
    resolved_in = (dep.source_extra or {}).get("resolved_in")
    cand = HardenCandidate(
        ecosystem=dep.ecosystem,
        name=dep.name,
        manifest=str(dep.declared_in),
        pin_style=dep.pin_style.value,
        from_version=dep.version,
        to_version=None,
        crosses_major=False,
        resolved_in=resolved_in,
        alias_name=dep.alias_name,
    )

    # ``--pin-only``: skip loose pins entirely (don't convert ``>=X`` to
    # ``==Y``). Only consider already-exact-pinned deps for newer-exact
    # promotions.
    if pin_only and dep.pin_style is not PinStyle.EXACT:
        cand.status = "skipped_loose_pin"
        cand.detail = (
            f"pin_style={dep.pin_style.value}; --pin-only refuses to "
            f"convert loose pins to exact"
        )
        return cand

    # Skip git/path/url deps — those have a different pinning story
    # (commit SHAs, lockfiles) outside this planner's remit.
    if dep.pin_style in (PinStyle.GIT, PinStyle.PATH):
        cand.status = "registry_unsupported"
        cand.detail = f"pin_style={dep.pin_style.value}; harden does not promote git/path deps"
        return cand

    # Skip deps whose declared-in file has no rewriter. Today that's
    # everything other than pom.xml / package.json / pyproject.toml /
    # requirements*.txt — notably inline-install sources (Dockerfile,
    # devcontainer.json, *.sh, GHA workflows). The parser extracts deps
    # from those files into the SBOM but harden can't yet rewrite them.
    if not _has_rewriter(dep.declared_in):
        cand.status = "unsupported_manifest"
        cand.detail = (
            f"no rewriter for {dep.declared_in.name!r} (source_kind="
            f"{dep.source_kind!r}); harden cannot patch this dep"
        )
        return cand

    registry = registries.get(dep.ecosystem)
    if registry is None:
        cand.status = "registry_unsupported"
        cand.detail = f"no registry client for ecosystem {dep.ecosystem!r}"
        return cand

    # Debian/apt pinning is OFF by default and opt-in via ``--pin-debian``.
    # An exact apt pin is inherently fragile — Debian keeps only the current
    # version per suite, so a ``pkg=version`` pin breaks the build once it's
    # superseded (snapshot.debian.org is the robust alternative). When the
    # operator does opt in, we pin to the newest version *in the suite of
    # the base image governing this apt line* (attributed by the parser into
    # ``source_extra["suite"]``) so the pin is actually installable there.
    # A dep with no determinable Debian suite (non-Debian base, silent tag,
    # no FROM) is skipped rather than pinned to a guessed suite.
    # (Keyed on the ecosystem string — the only way to resolve a
    # ``DebianClient`` above is ``dep.ecosystem == "Debian"``, since the
    # registries dict is ecosystem-keyed.)
    debian_suite: str | None = None
    if dep.ecosystem == "Debian":
        if not pin_debian:
            cand.status = "pinning_deferred"
            cand.detail = (
                "Debian/apt pinning is off by default; rerun with "
                "--pin-debian to opt in. Note: an exact apt pin is fragile "
                "— Debian keeps only the current version per suite, so the "
                "pin breaks once it's superseded (see snapshot.debian.org "
                "for reproducible installs)."
            )
            return cand
        debian_suite = (dep.source_extra or {}).get("suite")
        if not debian_suite:
            base = (dep.source_extra or {}).get("base_image")
            cand.status = "pinning_deferred"
            cand.detail = (
                f"--pin-debian set but no resolvable Debian suite for base "
                f"image {base!r}; refusing to guess a version (would risk an "
                f"uninstallable pin)"
            )
            return cand

    # Fetch the candidate versions. For an opted-in Debian dep, restrict to
    # the governing base image's suite so the pin is installable there;
    # everything else lists all of the ecosystem's versions.
    def _fetch() -> list[str]:
        key = (dep.ecosystem, dep.name, debian_suite)
        if fetch_memo is not None and fetch_lock is not None:
            with fetch_lock:
                if key in fetch_memo:
                    return list(fetch_memo[key])
        if debian_suite is not None:
            fetched = registry.versions_in_suite(dep.name, debian_suite)
        else:
            fetched = registry.list_versions(dep.name)
        if fetch_memo is not None and fetch_lock is not None:
            with fetch_lock:
                fetch_memo[key] = list(fetched)
        return fetched

    if offline:
        # Best-effort: try the cache via the registry client. If it
        # comes back empty, mark needs_network.
        versions = _fetch()
        if not versions:
            cand.status = "needs_network"
            return cand
    else:
        versions = _fetch()
        if not versions:
            cand.status = "no_versions"
            cand.detail = (
                f"registry returned no versions for {dep.name!r} "
                f"(404 or empty response)"
            )
            return cand

    cand.candidates_considered = len(versions)

    # Filter: drop versions <= the comparison baseline (no point
    # downgrading or picking the same version). The baseline is the dep's
    # recorded version; but a RANGE dep records the whole spec string
    # (e.g. ``>=2.0.0 <3.0.0``), which isn't a comparable version — fall
    # back to the recorded floor for those, so an explicit-range non-PyPI
    # dep can be placed (and bumped) at all. EXACT / corridor-pinned deps
    # keep their concrete version as the baseline: overriding it with the
    # floor would re-surface every version between the floor and the pin
    # as a bogus "upgrade".
    baseline = dep.version
    if dep.pin_style is PinStyle.RANGE and dep.version_floor:
        baseline = dep.version_floor
    filtered = _versions_above_installed(versions, baseline, dep.ecosystem)
    # Respect a recorded ceiling: never propose at/above it. Keeps the
    # bump inside the operator's declared corridor, catches sub-major
    # ceilings the leading-int major-gate would miss, and avoids selecting
    # a target that would produce an out-of-range corridor on rewrite
    # (e.g. ``>=2.0,==4.0,<3.0``).
    if dep.version_ceiling:
        bounded = []
        for v in filtered:
            try:
                if version_compare(dep.ecosystem, v, dep.version_ceiling) < 0:
                    bounded.append(v)
            except Exception:                   # noqa: BLE001, S112
                continue
        filtered = bounded
    if not filtered:
        cand.status = "up_to_date"
        return cand

    # Annotate each candidate with its OSV advisories + KEV/EPSS signals.
    ranked = _rank_candidates_by_safety(
        ecosystem=dep.ecosystem, name=dep.name,
        candidates=filtered, osv=osv, kev=kev, epss=epss,
    )
    # A candidate whose OSV lookup failed is "unknown", never clean —
    # its empty advisory list means "no answer", not "no advisories".
    lookup_failed_n = sum(1 for r in ranked if r.lookup_failed)
    clean = [r for r in ranked
             if not r.advisory_ids and not r.lookup_failed]
    cand.candidates_lookup_failed = lookup_failed_n
    cand.candidates_rejected_for_cve = (
        len(ranked) - len(clean) - lookup_failed_n
    )

    if clean:
        # Fully-safe path. Applications pin to the NEWEST clean version
        # (clean[0]). Libraries/hybrids instead get a minimal, range-preserving
        # FLOOR-RAISE — pinning a library's deps over-constrains downstream
        # consumers' resolvers — but only when there's a security reason and
        # only where we can emit a range (never corridor-pin a library).
        if library_mode:
            # (a) Don't narrow an intentional, already-safe range: if the
            #     declared floor is itself clean, leave the dep untouched.
            if _baseline_is_clean(dep, baseline, osv=osv, kev=kev, epss=epss):
                cand.status = "up_to_date"
                cand.detail = (
                    f"library target: declared floor {baseline} is already "
                    f"safe; range left intact (no exact pin)"
                )
                return cand
            # (b) Only PyPI requirements.txt / pyproject PEP 508 can emit a
            #     range-preserving floor-raise today. For anything else, refuse
            #     rather than corridor-pin a library's dep (that is the harm).
            if not _supports_library_floor_raise(dep):
                cand.status = "library_floor_raise_unsupported"
                cand.detail = (
                    f"library target: range-preserving floor-raise not yet "
                    f"implemented for {dep.ecosystem} / {dep.declared_in.name}; "
                    f"refusing to pin (would over-constrain consumers)"
                )
                cand.to_version = clean[-1].version
                return cand
            target_version = clean[-1].version   # minimal safe above baseline
            cand.selection = "library_minimal"
        else:
            target_version = clean[0].version
        residual_advs: list[str] = []
        target_status = "promoted"
    elif library_mode:
        # Library posture + no clean version in range: the only remaining
        # moves (bounded-downgrade / degraded promotion) pin a SPECIFIC
        # version (== ), which would over-constrain a library's consumers —
        # and a degraded pick is still vulnerable. Refuse rather than pin;
        # the operator sees the dep flagged but the library isn't made worse.
        cand.status = "library_floor_raise_unsupported"
        cand.detail = (
            "library target: no fully-safe version in the declared range; "
            "refusing to pin a library to a single (or residual-vulnerable) "
            "version. Remediate the range bounds manually or scan as an "
            "application (RAPTOR_TARGET_KIND=application)."
        )
        return cand
    else:
        # No clean version exists at/above the pin. Before settling for a
        # still-vulnerable upgrade, try a BOUNDED DOWNGRADE: the highest
        # CLEAN version in ``[floor, installed)``, where floor is the
        # recorded corridor lower bound. This clears the advisory with no
        # residual risk (the target is clean) at the cost of moving
        # backwards, so it's surfaced as ``downgraded_safety`` and gated
        # like degraded promotions (operator opt-in via --allow-degraded).
        down = _bounded_downgrade(dep, versions, osv=osv, kev=kev, epss=epss)
        if down is not None:
            target_version = down
            residual_advs = []
            target_status = "downgraded_safety"
        else:
            # Nothing clean in either direction. Best-effort: pick the
            # *least worst* candidate above by (any_in_kev, max_severity,
            # max_epss, count, idx). KEV-listed advisories are actively
            # exploited and outrank everything; CVSS severity outranks
            # EPSS; EPSS outranks raw count; idx breaks ties newest-first.
            ranked_sorted = sorted(enumerate(ranked), key=_rank_key)
            best = ranked_sorted[0][1]
            if best.lookup_failed:
                # Sorting demotes failed-lookup slots below every
                # candidate whose risk is known, so the best pick is a
                # failed slot only when EVERY candidate's lookup
                # failed: nothing here has a known safety answer.
                # Refuse to plan rather than pin a version whose
                # advisories are invisible behind a transient outage.
                cand.status = "error"
                cand.detail = (
                    f"OSV lookups degraded for all "
                    f"{len(ranked)} candidate version(s) — safety "
                    "unknown; refusing to plan. Re-run when the "
                    "network/OSV recovers."
                )
                return cand
            target_version = best.version
            residual_advs = list(best.advisory_ids)
            target_status = "degraded_safety"

    cand.to_version = target_version
    cand.cve_remaining = list(residual_advs)

    # Advisories the move actually CLEARS — what turns "promoted X→Y"
    # into an auditable security claim. Assessed on the concrete
    # current version (cache-backed OSV batch); a range spec string
    # can't be assessed.
    if dep.version and not any(c in dep.version for c in "<>=!~ ,*"):
        try:
            current = _rank_candidates_by_safety(
                ecosystem=dep.ecosystem, name=dep.name,
                candidates=[dep.version], osv=osv, kev=kev, epss=epss,
            )
        except Exception:                                # noqa: BLE001
            current = []
        if current:
            cand.cve_cleared = [
                a for a in current[0].advisory_ids
                if a not in residual_advs
            ]

    # Determine major crossing — applies to both promoted and
    # degraded_safety (a degraded promotion that crosses a major needs
    # review *and* impact analysis). The gate itself is applied AFTER
    # the promotion-safety check below: an early return here used to
    # skip that check entirely, so ``--allow-major-without-review``
    # force-applied major bumps whose recent-publish / install-hook
    # evaluation never executed — the exact scenario the check exists
    # to block, on a command named "harden".
    crosses = False
    if dep.version is not None:
        crosses = _crosses_major(dep.ecosystem, dep.version, target_version)
        cand.crosses_major = crosses

    cand.status = target_status
    if target_status == "degraded_safety":
        cand.detail = (
            f"no fully-safe version above {dep.version}; promoted "
            f"{target_version} with {len(residual_advs)} residual "
            f"advisor{'y' if len(residual_advs) == 1 else 'ies'}: "
            f"{', '.join(residual_advs)}"
        )
    elif target_status == "downgraded_safety":
        cand.detail = (
            f"no fully-safe version at/above {dep.version}; bounded "
            f"downgrade to clean {target_version} "
            f"(>= recorded floor {dep.version_floor})"
        )
    elif target_status == "promoted" and cand.selection == "library_minimal":
        cand.detail = (
            f"library target: minimal safe floor-raise to {target_version} "
            f"(smallest clean version above {dep.version or '*'}) — preserves "
            f"the dependency range for downstream consumers"
        )

    # Full safety check — the "harden" promise. Beyond OSV/KEV/EPSS,
    # consult the bump-tier supply-chain signals (recent_publish,
    # maintainer_change, install_hook_suspicious, etc.) so a
    # ``raptor-sca fix --harden`` doesn't promote to a version that
    # would *worsen* security. Without this, harden could
    # auto-promote a package to a version published 4 hours ago, or
    # one that added a malicious ``postinstall`` — which would
    # silently make the operator's tree LESS secure via a command
    # called "harden". See
    # ``project_harden_vs_bump_signal_gap.md`` for the design
    # rationale. Only the deps actually being promoted pay the
    # per-dep registry-metadata cost (~30-60s on a 200-dep project
    # once a week — acceptable for the safety promise).
    #
    # ``offline`` skips this check (the metadata fetches can't run
    # without network). There is deliberately NO ``--fast`` opt-out:
    # operators who want the pure vuln-only path have
    # ``raptor-sca fix --cve-only``; a fast-flag here would just be
    # a footgun on a command named "harden".
    # Trade-off, both directions: running this BEFORE the major gate
    # means major-crossing candidates now pay the per-dep registry-
    # metadata cost even when the operator never applies them; the
    # alternative (evaluate at apply time only) would split the safety
    # authority across two phases and reintroduce the skipped-check
    # window on any future apply path. The per-dep cost is the same
    # ~30-60s/week figure the check's design already accepts.
    # ``downgraded_safety`` is included: a downgrade target is applied
    # under ``--allow-degraded`` exactly like a degraded promotion, so
    # it gets the same suspicious-install-hook / platform-regression
    # evaluation — the write target is what matters, not the direction.
    if (target_status in (
            "promoted", "degraded_safety", "downgraded_safety")
            and not offline):
        sc_findings = _evaluate_promotion_safety(
            dep=dep, target_version=target_version,
            registries=registries,
            platform_matrix=platform_matrix,
        )
        if sc_findings:
            kinds = sorted({f.kind for f in sc_findings})
            # Distinct status: a supply-chain demotion must never be
            # force-appliable. It previously shared "review_required"
            # with the major-crossing gate, so
            # ``--allow-major-without-review`` — a flag about MAJOR
            # BUMPS — silently applied candidates the safety check
            # had demoted.
            cand.status = "demoted_safety"
            existing_detail = cand.detail or ""
            cand.detail = (
                (existing_detail + "; " if existing_detail else "")
                + f"promotion to {target_version} would emit "
                f"{len(sc_findings)} supply-chain finding(s) "
                f"({', '.join(kinds)}); operator review required"
            )
            return cand

    if crosses and not allow_major:
        if cand.status in ("degraded_safety", "downgraded_safety"):
            # Keep the safety-lane status: overwriting it to
            # ``review_required`` swapped the two opt-in gates —
            # ``--allow-major-without-review`` (a flag about major
            # BUMPS) applied a residual-advisory promotion or a
            # major-crossing DOWNGRADE without ``--allow-degraded``,
            # and the degraded/downgraded detail text was lost. The
            # recorded ``crosses_major`` makes apply require major
            # consent AS WELL (both gates, not either — see
            # ``_count_actionable`` / ``_apply``).
            cand.detail = (
                (cand.detail + "; " if cand.detail else "")
                + f"also crosses a major boundary from {dep.version} — "
                "applying requires --allow-major or "
                "--allow-major-without-review in addition to "
                "--allow-degraded"
            )
        else:
            cand.status = "review_required"
            cand.detail = (
                f"latest safe ({target_version}) crosses a major boundary "
                f"from {dep.version}; rerun with --allow-major or wait for "
                f"LLM impact analysis"
            )
    return cand


def _has_rewriter(manifest: Path) -> bool:
    """True if ``update._rewrite_one`` knows how to patch this file.

    Delegates to update's own dispatch predicate — both this check and
    the actual rewrite resolve through ``update._resolve_rewriter``, so
    a new rewriter landing there is picked up here automatically (a
    hand-mirrored copy of the dispatch table used to live here; any
    drift made harden silently mark patchable manifests
    ``unsupported_manifest``).
    """
    return supports_rewrite(manifest)


def _versions_above_installed(
    versions: list[str],
    installed: str | None,
    ecosystem: str,
) -> list[str]:
    """Filter ``versions`` to those strictly greater than ``installed``.

    If ``installed`` is None (unpinned dep), return ``versions`` unchanged
    so we can still propose the latest. Output preserves input ordering.

    Uses the per-ecosystem comparator (``version_compare``) rather than
    PyPI's only. Previously non-PyPI ecosystems short-circuited to ``0``
    (nothing ever above installed → every versioned npm/Maven/NuGet/Cargo
    dep fell through to ``up_to_date``, so ``--harden`` never bumped them).
    ``version_compare`` raises ``VersionError`` for ecosystems with no
    comparator or unparseable inputs (a RANGE dep whose ``installed`` is
    the whole spec string) — both caught below and that version skipped,
    so those keep the prior no-bump behaviour. (Debian *has* a comparator
    now but is gated out earlier in ``_plan_one`` pending a registry fix,
    so it never reaches here.)
    """
    if installed is None:
        return list(versions)
    out = []
    for v in versions:
        try:
            cmp = version_compare(ecosystem, v, installed)
        except Exception:                   # noqa: BLE001, S112
            continue
        if cmp > 0:
            out.append(v)
    return out


def _bounded_downgrade(
    dep: Dependency,
    versions: list[str],
    *,
    osv: Any, kev: Any, epss: Any,
) -> str | None:
    """Highest CLEAN version in ``[floor, installed)``, or None.

    Called when no clean version exists at/above the installed pin: the
    only safe remediation is to move *down* to the highest version that
    is (a) ``>=`` the recorded corridor floor, (b) ``<`` the installed
    pin, and (c) carries no advisories. The floor caps how far down we go
    — without it a downgrade could reintroduce other problems.

    Ecosystem-agnostic: uses the per-ecosystem comparator. Returns None
    when the floor / installed version is unknown, the ecosystem has no
    comparator, or ``installed`` isn't a comparable version (a RANGE dep
    records its spec string, not a version). In practice only an exact /
    corridor pin sitting above a recorded floor triggers a downgrade —
    today that's the PyPI corridor — but the logic is general so any
    future ecosystem producing that shape works too.
    """
    floor = dep.version_floor
    installed = dep.version
    if floor is None or installed is None:
        return None
    eco = dep.ecosystem
    pool: list[str] = []
    for v in versions:
        try:
            if (version_compare(eco, v, floor) >= 0
                    and version_compare(eco, v, installed) < 0):
                pool.append(v)
        except Exception:                   # noqa: BLE001, S112
            continue
    if not pool:
        return None
    ranked = _rank_candidates_by_safety(
        ecosystem=eco, name=dep.name,
        candidates=pool, osv=osv, kev=kev, epss=epss,
    )
    clean = [r.version for r in ranked
             if not r.advisory_ids and not r.lookup_failed]
    if not clean:
        return None
    import functools
    # Highest clean version (descending per the ecosystem's comparator).
    return max(clean, key=functools.cmp_to_key(
        lambda a, b: version_compare(eco, a, b)))  # type: ignore[arg-type]


@dataclass
class _RankedCandidate:
    """One annotated harden candidate, ready for safety ranking.

    The ranking key for picking the *least worst* version when no
    fully-clean candidate exists is, in priority order:

      1. ``any_in_kev`` — KEV-listed advisories are actively exploited
         in the wild; any presence is the strongest negative signal.
      2. ``max_severity`` — CVSS severity ordinal (none/low/.../critical).
         A single critical RCE outranks several mediums.
      3. ``max_epss`` — exploitation probability per FIRST.org. Within
         the same severity tier, rank by likelihood of being exploited.
      4. Advisory count — fewer is better.
      5. Newest — input order; tiebreaker.
    """

    version: str
    advisory_ids: list[str]
    max_severity: int        # shared ``severity_rank`` value; 0 if no advs
    any_in_kev: bool         # at least one advisory is KEV-listed
    max_epss: float          # 0.0 if no EPSS data or no advs
    # True when the candidate's OSV lookup failed transiently: the
    # advisory list above is UNKNOWN, not empty. Such a candidate is
    # never "clean" and sorts behind every candidate whose risk is
    # actually known — otherwise one OSV blip promotes (and
    # ``--apply`` pins) an advisory-invisible version.
    lookup_failed: bool = False


def _max_severity(advisories) -> int:
    """Highest severity rank across an advisory list. 0 = none.

    ``None`` (advisory has no scored severity) is treated as
    ``medium`` — conservative but not pessimistic; the ranking itself
    is the shared :func:`core.schema_constants.severity_rank`.
    """
    if not advisories:
        return 0
    out = 0
    for a in advisories:
        sev_lit = (a.severity.severity if a.severity is not None else "medium")
        out = max(out, severity_rank(sev_lit))
    return out


def _cve_aliases(advisory) -> list[str]:
    """All CVE-shaped IDs for an advisory (its osv_id + aliases)."""
    return cve_ids(advisory)


def _advisory_in_kev(advisory, kev) -> bool:
    """True if any of the advisory's CVE ids are in CISA KEV.

    Ids resolve through ``canonical_cve_id`` so distro-namespaced
    primaries (``UBUNTU-CVE-*`` with empty alias lists) join the
    CVE-keyed KEV catalog like every other enrichment consumer.
    """
    if kev is None:
        return False
    for cand in (getattr(advisory, "osv_id", None),
                 *(getattr(advisory, "aliases", None) or [])):
        canonical = canonical_cve_id(cand)
        if canonical is not None and kev.contains(canonical):
            return True
    return False


def _max_epss(advisories, scores: dict[str, float]) -> float:
    """Highest EPSS score across an advisory list; 0.0 if none."""
    out = 0.0
    for a in advisories:
        for cve in _cve_aliases(a):
            s = scores.get(cve.upper())
            if s is not None and s > out:
                out = s
    return out


def _rank_candidates_by_safety(
    *,
    ecosystem: str,
    name: str,
    candidates: list[str],
    osv: OsvClient,
    kev=None,
    epss=None,
) -> list[_RankedCandidate]:
    """Annotate each candidate with safety signals; preserve newest-first
    input order.

    Used by the planner to:
      - filter for fully-clean versions (``advisory_ids == []``); or
      - if no clean version exists, pick the *least-worst* candidate by
        ``(any_in_kev, max_severity, max_epss, count, original_index)``.
    """
    from .models import Confidence
    pseudo_deps = [Dependency(
            ecosystem=ecosystem, name=name, version=v,
            declared_in=Path("<harden>"),
            scope="main", is_lockfile=False,
            pin_style=PinStyle.EXACT, direct=True,
            purl=f"pkg:pypi/{name}@{v}" if ecosystem == "PyPI"
                else f"pkg:{ecosystem}/{name}@{v}",
            parser_confidence=Confidence("high",
                                          reason="harden synthetic"),
        ) for v in candidates]
    results = osv.query_batch(pseudo_deps)
    by_key: dict[str, list] = {r.dep_key: r.advisories for r in results}

    # Batch-resolve EPSS for every CVE alias across all candidates so we
    # do one call instead of one-per-version.
    epss_scores: dict[str, float] = {}
    if epss is not None:
        all_cves: set = set()
        for advs in by_key.values():
            for a in advs:
                all_cves.update(c.upper() for c in _cve_aliases(a))
        if all_cves:
            try:
                epss_scores = epss.scores(sorted(all_cves))
            except Exception:                   # noqa: BLE001
                epss_scores = {}

    out: list[_RankedCandidate] = []
    for d in pseudo_deps:
        advs = by_key.get(d.key(), [])
        out.append(_RankedCandidate(
            version=d.version,                          # type: ignore[arg-type]
            advisory_ids=[a.osv_id for a in advs],
            max_severity=_max_severity(advs),
            any_in_kev=any(_advisory_in_kev(a, kev) for a in advs),
            max_epss=_max_epss(advs, epss_scores),
            # A failed slot yields the same empty advisory list a
            # genuinely clean version does; carry the distinction so
            # no consumer reads "lookup failed" as "no advisories".
            lookup_failed=osv.lookup_failed(d.key()),
        ))
    return out


# ---------------------------------------------------------------------------
# Full safety check — runs the bump-tier supply-chain evaluator on
# every promotion candidate. See ``_plan_one`` for the design
# rationale (the "harden" name promises the operator a safer tree
# than the input; the vuln-only check alone doesn't deliver that).
# ---------------------------------------------------------------------------

# Supply-chain finding kinds that demote a promotion candidate to
# ``review_required``. ``platform_compat_improvement`` is the
# positive signal (target version supports MORE platforms than
# current); excluded so we don't demote on strictly-better bumps.
_DEMOTING_SUPPLY_CHAIN_KINDS = frozenset({
    "recent_publish",
    "maintainer_change",
    "maintainer_account_change",
    "install_hook_suspicious",
    "platform_compat_regression",
})


def _evaluate_promotion_safety(
    *,
    dep: Dependency,
    target_version: str,
    registries: dict[str, Any],
    platform_matrix=None,
) -> list[Any]:
    """Run ``evaluate_bump_supply_chain`` for ``dep → target_version``.

    Returns the subset of findings that should demote the candidate
    (i.e., excludes ``platform_compat_improvement`` and anything not
    in :data:`_DEMOTING_SUPPLY_CHAIN_KINDS`). Empty list = safe to
    promote.

    The evaluator's docstring already promises graceful degradation
    on missing clients ("Missing clients or unsupported ecosystems
    return an empty list"). We add a defensive ``hasattr`` guard
    because harden's tests sometimes pass minimal ``_FakeRegistry``
    stubs that don't implement ``get_metadata`` — passing those
    through would AttributeError inside the evaluator. ``None`` is
    the documented safe fallback.
    """
    if dep.version is None:
        # No baseline to diff against — supply-chain delta detectors
        # (maintainer_change, etc.) need a current version.
        return []
    try:
        from .bump.evaluator import evaluate_bump_supply_chain
    except ImportError:
        # bump subpackage genuinely missing → can't check; safest
        # response is "don't pretend to have checked".
        logger.debug(
            "sca.harden: bump.evaluator unavailable; promotion-safety "
            "check skipped for %s:%s", dep.ecosystem, dep.name,
        )
        return []
    pypi_client = registries.get("PyPI")
    npm_client = registries.get("npm")
    # Defensive: tests supply minimal stubs without ``get_metadata``.
    # Treat those the same as missing-client (evaluator returns
    # empty findings → safe-to-promote-by-default for this signal).
    if pypi_client is not None and not hasattr(pypi_client, "get_metadata"):
        pypi_client = None
    if npm_client is not None and not hasattr(npm_client, "get_metadata"):
        npm_client = None
    try:
        findings = evaluate_bump_supply_chain(
            ecosystem=dep.ecosystem,
            name=dep.name,
            current_version=dep.version,
            target_version=target_version,
            pypi_client=pypi_client,
            npm_client=npm_client,
            platform_matrix=platform_matrix,
        )
    except Exception as e:                          # noqa: BLE001
        # Evaluator should be exception-safe for production callers,
        # but in case any per-ecosystem detector raises on malformed
        # metadata, fail closed: log + return empty (the candidate
        # promotes via the OSV-only path). The alternative — demote
        # everything on any evaluator hiccup — would be louder but
        # too disruptive for routine ops.
        logger.warning(
            "sca.harden: supply-chain evaluator raised for %s:%s "
            "(%s); promotion-safety check skipped", dep.ecosystem,
            dep.name, e,
        )
        return []
    return [f for f in findings
            if f.kind in _DEMOTING_SUPPLY_CHAIN_KINDS]


# ---------------------------------------------------------------------------
# Apply: emit UpgradeChange rows for promoted candidates
# ---------------------------------------------------------------------------

def _run_self_test(
    *,
    target: Path,
    out_dir: Path,
    patch_path: Path | None,
    registries: dict[str, Any],
    osv: OsvClient,
    kev,
    epss,
    offline: bool,
    allow_major: bool,
    pin_only: bool,
    ecosystem_allowlist: set | None,
    allow_major_without_review: bool,
    allow_degraded: bool,
    pin_debian: bool = False,
    library_mode: bool = False,
    exclude: Sequence[str] | None = None,
) -> int:
    """Apply patch to a temp copy of ``target`` and re-run the planner.

    Asserts the second pass yields zero new actionable candidates: every
    promoted/degraded candidate from pass 1 should land at ``up_to_date``
    on pass 2, confirming the chosen version is genuinely the latest
    safe one (no advisories the first pass overlooked).
    """
    if patch_path is None or not patch_path.exists():
        print("raptor-sca fix --harden --self-test: no patch generated; nothing to test.")
        return 0
    if not (target / ".git").exists():
        print(f"raptor-sca fix --harden --self-test: target {target} is not a git "
              f"checkout; refusing (worktree-based isolation requires git).",
              file=sys.stderr)
        return 4
    if (target / ".git").is_file():
        # The trial writes to the Git data. Here a file of the project says
        # where that is, which is no reason to open a folder outside of it.
        print(f"raptor-sca fix --harden --self-test: {target} is a linked worktree "
              f"or submodule, whose Git data lies in another folder. The trial "
              f"cannot write there. Commit your changes, make a full copy with "
              f"`git clone {shlex.quote(str(target))} <folder>` and run the trial "
              f"in that folder. The patch is at {patch_path}.",
              file=sys.stderr)
        return 4

    import contextlib

    from core.git.worktree import failure_text, stash_command, worktree_git_command
    from core.run.scratch import scratch_dir
    from core.sandbox.context import run_untrusted
    # ``scratch_dir`` registers its prefix with the tmp reaper, so a
    # dir orphaned by SIGTERM/OOM (which skips this function's
    # ``finally``) is reclaimed by the next run's sweep.
    _scratch = contextlib.ExitStack()
    tmp_root = _scratch.enter_context(scratch_dir("raptor-sca-self-test-"))
    worktree = tmp_root / "wt"
    # The target's ``.git/config`` is attacker-controllable on an
    # untrusted clone — git evaluates ``core.fsmonitor`` /
    # ``core.sshCommand`` / ``core.gitProxy`` etc. at startup and
    # will exec arbitrary commands per their value. Even though
    # ``--self-test`` is mostly used on the operator's own tree in
    # CI, we route every git invocation through ``run_untrusted``
    # so a malicious ``.git/config`` can only escalate to "code
    # exec inside the sandbox" (block_network, restrict_reads,
    # fake_home, Landlock writes limited to ``tmp_root`` and the
    # target's ``.git/`` dir) — same containment posture as the
    # resolver runners that execute ``./mvnw`` / ``./gradlew`` etc.
    # profile="strict" on the substantive calls: a SELF-TEST that
    # silently degrades its isolation reports confidence it didn't
    # earn — better to abort (SandboxSetupError, caught by cli.py's
    # top-level handler) than to pass under weaker containment than
    # the posture this comment documents. The best-effort cleanup
    # call in ``finally`` stays on the default profile: strict's
    # abort is a BaseException, which would escape the cleanup's
    # ``except Exception`` and mask the self-test verdict.
    # Landlock's writable_paths cannot override the mount view's read-only
    # target. Bind .git itself as the writable output for metadata operations;
    # keep the source tree read-only and grant only the owned scratch alongside
    # it. The sandbox's fake HOME and diagnostic files also stay inside .git.
    target_git_dir = str(target / ".git")

    def in_target(command, text=""):
        return run_untrusted(
            command,
            target=str(target),
            output=target_git_dir,
            writable_paths=[str(tmp_root), target_git_dir],
            cwd=str(target), input=text,
            capture_output=True, text=True, timeout=30,
            caller_label="sca-harden-self-test/git-settings",
            profile="strict",
        )

    def in_worktree(command, text=""):
        return run_untrusted(
            command,
            target=str(tmp_root),
            output=str(tmp_root),
            writable_paths=[target_git_dir],
            cwd=str(worktree), input=text,
            capture_output=True, text=True, timeout=120,
            caller_label="sca-harden-self-test/git-worktree",
            profile="strict",
        )

    git = None

    def patched_worktree() -> bool:
        """Check out the current files in the worktree and patch them there."""
        # The sandbox confines git, and git itself starts none of the
        # programs that the repository's settings name.
        nonlocal git
        git = worktree_git_command(in_target)
        # ``git stash create`` materialises the working tree (including
        # uncommitted changes) into a stash *commit object* WITHOUT
        # modifying the user's stash list or working tree. Empty stdout
        # means there are no uncommitted changes; we fall back to HEAD.
        # This makes the self-test see the same state harden's planner
        # saw — critical when the user is mid-edit.
        stash = run_untrusted(
            stash_command(in_target, git, target / ".git" / "index", tmp_root / "index"),
            target=str(target),
            output=target_git_dir,
            writable_paths=[str(tmp_root), target_git_dir],
            cwd=str(target),
            capture_output=True, text=True, timeout=30,
            caller_label="sca-harden-self-test/git-stash",
            profile="strict",
        )
        # ``git stash create`` exit codes: 0 = stash commit created
        # (SHA on stdout, tree had uncommitted changes); 1 = nothing to
        # stash (clean tree — no output); >1 or signal = genuine failure
        # (writes stderr). A pristine CI checkout hits the rc=1 clean-tree
        # case, which is git's normal "nothing to stash" signal, NOT an
        # error — only an rc outside {0, 1}, or any rc that wrote to
        # stderr, is fatal. Empty stdout (clean tree) falls back to HEAD.
        if stash.returncode not in (0, 1) or stash.stderr.strip():
            print(f"raptor-sca fix --harden --self-test: `git stash create` "
                  f"failed (rc={stash.returncode}): "
                  f"{sanitise_for_terminal(stash.stderr or stash.stdout)}",
                  file=sys.stderr)
            return False
        worktree_ref = stash.stdout.strip() or "HEAD"

        # ``git worktree add`` creates a parallel working tree at that
        # ref without copying the project; fast, uses no extra disk for
        # the bulk of the tree (only the diffed files cost space).
        proc = run_untrusted(
            git("worktree", "add", "--no-checkout", "--detach", str(worktree), worktree_ref),
            target=str(target),
            output=target_git_dir,
            writable_paths=[str(tmp_root), target_git_dir],
            cwd=str(target),
            capture_output=True, text=True, timeout=120,
            caller_label="sca-harden-self-test/git-worktree-add",
            profile="strict",
        )
        if proc.returncode != 0:
            print(f"raptor-sca fix --harden --self-test: git worktree add failed: "
                  f"{sanitise_for_terminal(proc.stderr or proc.stdout)}",
                  file=sys.stderr)
            return False

        # Settings can apply to the new worktree only.
        git_there = worktree_git_command(in_worktree)
        proc = in_worktree(git_there("reset", "--hard", "--quiet"))
        if proc.returncode != 0:
            print(f"raptor-sca fix --harden --self-test: git cannot write the files: "
                  f"{sanitise_for_terminal(proc.stderr or proc.stdout)}",
                  file=sys.stderr)
            return False

        # Apply the patch inside the worktree. The patch lives at
        # ``out_dir/upgrade.patch`` which is outside both the
        # target and ``tmp_root`` (and therefore not readable
        # inside the sandbox). Read it here and feed via stdin so
        # the sandbox never needs read access to ``out_dir``.
        patch_text = patch_path.read_text(encoding="utf-8")
        proc = run_untrusted(
            git_there("apply", "-"),
            target=str(tmp_root),
            output=str(tmp_root),
            writable_paths=[target_git_dir],
            cwd=str(worktree),
            input=patch_text,
            capture_output=True, text=True, timeout=60,
            caller_label="sca-harden-self-test/git-apply",
            profile="strict",
        )
        if proc.returncode != 0:
            print(f"raptor-sca fix --harden --self-test: patch application failed: "
                  f"{sanitise_for_terminal(proc.stderr or proc.stdout)}",
                  file=sys.stderr)
            return False
        return True

    try:
        try:
            patched = patched_worktree()
        except (OSError, subprocess.SubprocessError) as error:
            print(f"raptor-sca fix --harden --self-test: {failure_text(error)}",
                  file=sys.stderr)
            patched = False
        if not patched:
            return 6

        # Re-plan against the post-state. Same flags as pass 1 — notably
        # ``pin_debian``, so apt pins are re-validated as up_to_date rather
        # than silently deferred (which would make the self-test pass
        # vacuously without confirming the pin landed).
        # ``exclude`` mirrors pass 1: if the operator's --exclude
        # globs kept e.g. fixture manifests out of the patch, the
        # re-plan must drop them too — otherwise their (deliberately
        # old) pins would show up as "still actionable" and fail the
        # self-test spuriously.
        post_candidates = plan(
            target=worktree,
            registries=registries, osv=osv, kev=kev, epss=epss,
            offline=offline, allow_major=allow_major, pin_only=pin_only,
            pin_debian=pin_debian, library_mode=library_mode,
            exclude=exclude,
        )
        post_actionable = _count_actionable(
            post_candidates,
            allow_major_without_review=allow_major_without_review,
            allow_degraded=allow_degraded,
            allow_major=allow_major,
            ecosystem_allowlist=ecosystem_allowlist,
        )

        post_path = out_dir / "candidates.post-apply.json"
        save_json(post_path, [asdict(c) for c in post_candidates])
        print(f"raptor-sca fix --harden --self-test: post-apply candidates → {post_path}")

        if post_actionable > 0:
            print(f"raptor-sca fix --harden --self-test: Regression — {post_actionable} "
                  f"candidate(s) still actionable after apply. The chosen "
                  f"versions may have advisories the planner missed, or "
                  f"the rewriter didn't pin every dep. Inspect "
                  f"{post_path}.", file=sys.stderr)
            return 7

        print("raptor-sca fix --harden --self-test: Pass — applying the patch closes "
              "every actionable candidate.")
        return 0
    finally:
        # Tear down the worktree; ignore failures since we may be cleaning
        # up after a partial setup.
        if git is not None and worktree.exists():
            # Cleanup is best-effort; rmtree below removes the
            # files regardless of whether git's bookkeeping
            # got tidied. Spawn/timeout failures are the legitimate
            # loss modes here; a bad argument is a wiring bug and
            # must propagate.
            try:
                run_untrusted(
                    git("worktree", "remove", "--force", str(worktree)),
                    target=str(target),
                    output=target_git_dir,
                    writable_paths=[str(tmp_root), target_git_dir],
                    cwd=str(target),
                    capture_output=True, text=True, timeout=60,
                    caller_label="sca-harden-self-test/git-worktree-remove",
                )
            except (OSError, subprocess.SubprocessError) as e:
                logger.debug(
                    "harden self-test: git worktree remove failed for "
                    "%s (leak candidate): %s", worktree, e,
                )
        _scratch.close()



def _rank_key(kv: tuple[int, Any]) -> tuple[int, int, int, float, int, int]:
    """Least-worst candidate ordering: (lookup_failed, any_in_kev,
    max_severity, max_epss, advisory count, original idx). A candidate
    whose OSV lookup failed sorts behind EVERYTHING — its risk is
    unknown, and unknown must never look better than a known residual
    advisory. Then: KEV-listed advisories are actively exploited and
    outrank everything; CVSS severity outranks EPSS; EPSS outranks raw
    count; idx breaks ties newest-first.

    Named (not an inline lambda) so the ranking-semantics tests sort
    with the PRODUCTION key — a local test copy silently kept passing
    when this ordering drifted.
    """
    idx, c = kv
    return (int(c.lookup_failed), int(c.any_in_kev), c.max_severity,
            c.max_epss, len(c.advisory_ids), idx)


def _safety_lane_appliable(
    c: HardenCandidate, *,
    allow_degraded: bool,
    allow_major: bool,
    allow_major_without_review: bool,
) -> bool:
    """Gate for ``degraded_safety`` / ``downgraded_safety`` candidates.

    ``--allow-degraded`` is the lane's own opt-in; a candidate that
    ALSO crosses a major boundary additionally needs major consent
    (``--allow-major`` or ``--allow-major-without-review``) — BOTH
    gates, never either. Trade-off, both directions: requiring only
    the degraded flag would let a major-crossing downgrade in without
    any major consent; letting the major flag alone through re-opens
    the gate-swap where a flag about major bumps applied
    residual-advisory / downgrade targets.
    """
    if c.status not in ("degraded_safety", "downgraded_safety"):
        return False
    if not allow_degraded:
        return False
    if c.crosses_major and not (allow_major or allow_major_without_review):
        return False
    return True


def _count_actionable(
    candidates: list[HardenCandidate],
    *,
    allow_major_without_review: bool,
    allow_degraded: bool,
    allow_major: bool = False,
    ecosystem_allowlist: set | None = None,
) -> int:
    """Number of candidates that *would* be applied at current flag levels.

    Used by ``--check`` to decide its exit code. Mirrors the gating in
    ``_apply``: ``promoted`` always counts; ``review_required`` only if
    the operator's flags would let it through; ``degraded_safety`` /
    ``downgraded_safety`` only if the operator opted in (plus major
    consent when the target also crosses a major boundary).
    ``ecosystem_allowlist`` (from ``--ecosystems``) further filters by
    ecosystem.
    """
    total = 0
    for c in candidates:
        if (ecosystem_allowlist is not None
                and c.ecosystem not in ecosystem_allowlist):
            continue
        if (c.status == "promoted"
                or (c.status == "review_required"
                    and allow_major_without_review)
                or _safety_lane_appliable(
                    c, allow_degraded=allow_degraded,
                    allow_major=allow_major,
                    allow_major_without_review=allow_major_without_review)):
            total += 1
    return total


def _apply(
    candidates: list[HardenCandidate],
    *,
    target: Path,
    out_dir: Path,
    allow_major_without_review: bool,
    allow_degraded: bool,
    allow_major: bool = False,
    ecosystem_allowlist: set | None = None,
) -> list[UpgradeChange]:
    """Build _PlanEntry for every applicable candidate and run the same
    materialiser ``update`` uses. Returns the list of ``UpgradeChange``
    rows; ``skipped_reason`` is set on entries the rewriter couldn't
    apply.
    """
    plans: dict[tuple[str, str, str], _PlanEntry] = {}
    for cand in candidates:
        if (ecosystem_allowlist is not None
                and cand.ecosystem not in ecosystem_allowlist):
            continue
        if (cand.status == "promoted"
                or (cand.status == "review_required"
                    and allow_major_without_review and cand.to_version)
                or (cand.to_version and _safety_lane_appliable(
                    cand, allow_degraded=allow_degraded,
                    allow_major=allow_major,
                    allow_major_without_review=allow_major_without_review))):
            pass
        else:
            continue
        if cand.to_version is None:
            continue
        # ``from_version`` may be None for unpinned inline installs
        # (``pip install foo`` with no ==X). Pass empty string so the
        # rewriters that don't need ``installed`` (requirements.txt,
        # inline-install) still work; the ones that do (pom.xml,
        # package.json) refuse with a clear reason.
        installed = cand.from_version or ""
        # Route the rewrite to the file that OWNS the version. For CPM /
        # pre-CPM central-version deps the parser set ``resolved_in`` to the
        # central file (Directory.Packages.props / Directory.Build.targets /
        # Directory.Build.props); fall back to ``manifest`` (the csproj where
        # the dep is declared) for inline / non-central deps.
        write_path = Path(cand.resolved_in) if cand.resolved_in else Path(cand.manifest)
        # Dedup key by (eco, name, write_path) — two csprojs both inheriting
        # the same central version collapse to one patch on the central file.
        key = (cand.ecosystem, cand.name, str(write_path))
        plans[key] = _PlanEntry(
            ecosystem=cand.ecosystem,
            name=cand.name,
            installed=installed,
            target=cand.to_version,
            manifest=write_path,
            advisory_ids=[],
            # Library posture: the rewriter raises the floor to a range
            # (``>=target``) instead of corridor-pinning ``==target``.
            floor_raise=(cand.selection == "library_minimal"),
            alias_name=cand.alias_name,
        )
    if not plans:
        return []
    proposed_root = (out_dir / "proposed").resolve()
    proposed_root.mkdir(parents=True, exist_ok=True)

    # ``_materialise_changes`` uses ``Path.cwd()`` to anchor manifest
    # paths inside ``proposed/``. When harden is invoked from outside
    # the target (the usual case — caller is the SCA worktree), that
    # collapses multiple manifests with the same name onto the same
    # proposed file. Run the materialiser with cwd pinned to ``target``
    # so the anchoring matches.
    import os
    prev = Path.cwd()
    try:
        os.chdir(target)
        return _materialise_changes(
            plans, findings_rows=[],
            proposed_root=proposed_root, pin_only=False,
        )
    finally:
        os.chdir(prev)


# ---------------------------------------------------------------------------
# CLI plumbing
# ---------------------------------------------------------------------------

def _parse_args(argv: Sequence[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="raptor-sca fix --harden",
        description=("Pin loose deps to the latest *safe* version. "
                     "Mechanical mode — pairs with the LLM impact "
                     "analyser (Follow-up #7) when that lands."),
    )
    p.add_argument("target", help="path to the project to harden")
    p.add_argument("--out", help="output dir (default: ./out/sca-harden-<ts>/)")
    p.add_argument(
        "--target-kind",
        choices=("auto", "library", "hybrid", "application"),
        default="auto",
        help=(
            "Classify the target so harden's pinning posture matches it. "
            "'auto' (default) sniffs package manifests; 'library' / 'hybrid' "
            "raise floors to ranges (>=X) instead of pinning (==X), preserve "
            "already-safe ranges, and refuse forms that would force an exact "
            "pin; 'application' pins to the newest safe version. Sets "
            "RAPTOR_TARGET_KIND so the in-process inventory detector honours "
            "the operator's intent."
        ),
    )
    p.add_argument("--allow-major", action="store_true",
                   help="emit candidates that cross a major-version boundary")
    p.add_argument("--allow-major-without-review", action="store_true",
                   help="apply major bumps without LLM review (dangerous)")
    p.add_argument("--allow-degraded", action="store_true",
                   help="apply candidates where no fully-safe version "
                        "exists (picks fewest/lowest-severity residuals)")
    p.add_argument("--check", action="store_true",
                   help="exit 0 if no actionable candidates remain, "
                        "exit 1 otherwise. Suitable for CI gates. Doesn't "
                        "emit a patch.")
    p.add_argument("--trust-repo", action="store_true",
                   help="Set the process-wide ``cc_trust`` / "
                        "``codeql_trust`` overrides. "
                        "NO behaviour change in fix --harden itself — "
                        "harden's defenses (sandbox + egress proxy + "
                        "atomic write + supply-chain signal gate) are "
                        "not trust-gated. Provided for cross-subcommand "
                        "consistency; the overrides ARE consulted by "
                        "adjacent subsystems (``/agentic`` LLM dispatch, "
                        "CodeQL build trust) when they run in the same "
                        "process. The active project's ``config`` trust "
                        "marker implies this flag.")
    p.add_argument("--no-trust-repo", action="store_true",
                   help="Force repo-untrusted for this run, overriding "
                        "both ``--trust-repo`` and the active project's "
                        "``config`` trust marker (explicit negative "
                        "wins).")
    p.add_argument("--ecosystems",
                   help="comma-separated allowlist of ecosystems to "
                        "consider (e.g. ``PyPI,npm``). Candidates from "
                        "other ecosystems are still listed in "
                        "candidates.json but never patched. Useful for "
                        "incremental rollout.")
    p.add_argument("--apply", action="store_true",
                   help="apply the patch to the target directory directly "
                        "via ``git apply`` after generating it. Implies "
                        "--git-patch. Refuses if the target isn't a git "
                        "checkout (no rollback path).")
    p.add_argument("--self-test", action="store_true",
                   help="apply the patch to a temp copy of the target, "
                        "re-run the planner, and assert that the second "
                        "pass yields no new actionable candidates. "
                        "Confirms the rewriter actually pinned to a safe "
                        "version (no advisories the first pass missed). "
                        "Doesn't touch the original target.")
    p.add_argument("--pin-only", action="store_true",
                   help="only promote deps that are *already* exact-pinned "
                        "(``==X.Y.Z``); don't tighten loose pins. "
                        "Conservative; mirrors `update --pin-only`.")
    p.add_argument("--pin-debian", action="store_true",
                   help="opt in to pinning Debian/apt packages (off by "
                        "default). Pins to the newest version in the suite "
                        "of the base image governing each apt-get line "
                        "(from the Dockerfile FROM); skips deps whose base "
                        "isn't a determinable Debian suite. Note: an exact "
                        "apt pin is fragile — Debian keeps only the current "
                        "version per suite, so the pin breaks once it's "
                        "superseded; snapshot.debian.org is the robust "
                        "alternative for reproducible apt installs.")
    p.add_argument("--git-patch", action="store_true",
                   help="emit upgrade.patch alongside candidates.json")
    p.add_argument("--exclude", action="append", metavar="GLOB",
                   default=None,
                   help="glob of paths to exclude from the WRITE set "
                        "(no pins proposed for matching manifests); "
                        "repeatable. Matched against the target-"
                        "relative path; * spans /, and a leading **/ "
                        "also matches at the target root. Typical use: "
                        "protecting test-fixture manifests whose "
                        "deliberately-old pins are test assertions "
                        "(--exclude '**/tests/**' --exclude "
                        "'**/fixtures/**'). Scanning is unaffected — "
                        "findings in excluded trees stay reported.")
    p.add_argument("--offline", action="store_true", default=air_gap.is_on(),
                   help="don't call registries / OSV; cache only")
    p.add_argument("--no-cache", action="store_true",
                   help="bypass disk cache")
    p.add_argument("--cache-root",
                   help="override default ~/.raptor/cache/sca cache root")
    p.add_argument("--no-llm", action="store_true",
                   help="(accepted for orthogonality with `fix`; "
                        "this mode does not consult an LLM)")
    p.add_argument("-v", "--verbose", action="count", default=0)
    from core.reporting.options import add_report_arguments, options_from_args
    add_report_arguments(p)
    args = p.parse_args(argv)
    args._report_options = options_from_args(args, p)
    if args.report_format and args.report_output is None:
        p.error("--report-format requires --report-output for this command")
    return args


def _configure_logging(verbose: int) -> None:
    level = logging.WARNING - 10 * min(verbose, 2)
    # Escaping console formatter — see core.logging.configure_cli_logging.
    configure_cli_logging(level)


def _default_out_dir(target: Path) -> Path:
    from core.run.output import unique_run_suffix
    return Path("out") / f"sca-harden-{target.name}-{unique_run_suffix('-')}"


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def _md_pkg(c: HardenCandidate) -> str:
    """eco:name for markdown — the name is an attacker-authored
    manifest key; every renderer fragment shares one neutraliser."""
    return _neut(f"{c.ecosystem}:{c.name}", limit=120)


def _md_code(value: object) -> str:
    from ._md import inline_code
    return inline_code(value, limit=120)


def _neut(value: object, limit: int = 300) -> str:
    from ._md import neutralize_inline
    return neutralize_inline(value, limit=limit)


def _write_report(
    path: Path,
    candidates: list[HardenCandidate],
    changes: list[UpgradeChange],
    *,
    target_kind: str = "unknown",
    target_kind_reason: str = "",
    excluded_surfaces: list[str] | None = None,
) -> None:
    by_status: dict[str, list[HardenCandidate]] = {}
    for c in candidates:
        by_status.setdefault(c.status, []).append(c)

    lines = ["# raptor-sca fix --harden report", ""]
    lines.append(f"_Generated: "
                 f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC_")
    lines.append("")
    if target_kind in ("library", "hybrid"):
        why = f" ({target_kind_reason})" if target_kind_reason else ""
        lines.append(
            f"> **Detected as a {target_kind} target**{why}. Dependency floors "
            "are raised to the *minimal* safe version as a **range** "
            "(`>=X`), not pinned (`==X`) — exact-pinning a library's deps "
            "over-constrains downstream consumers' resolvers. Already-safe "
            "ranges are left untouched, and ecosystems/forms that can't yet "
            "express a range-preserving floor-raise are skipped rather than "
            "pinned (see the `library_floor_raise_unsupported` rows).")
        lines.append(">")
        lines.append(
            "> **Wrong call?** If this is actually an application, override "
            "with `RAPTOR_TARGET_KIND=application raptor-sca fix --harden …` "
            "to pin dependencies to the newest safe version instead.")
        lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Status | Count |")
    lines.append("|---|---|")
    lines.extend(f"| {status} | {len(by_status[status])} |" for status in (
        "promoted", "degraded_safety", "downgraded_safety",
        "review_required", "demoted_safety", "up_to_date",
        "skipped_loose_pin", "unsupported_manifest",
        "library_floor_raise_unsupported",
        "pinning_deferred",
        "no_versions", "registry_unsupported",
        "needs_network", "error",
    ) if status in by_status)
    lines.append("")
    if excluded_surfaces:
        n = len(excluded_surfaces)
        lines.append(
            f"{n} surface(s) excluded from write by --exclude patterns."
        )
        lines.append("")

    if "promoted" in by_status:
        lines.append("## Promoted (applied)")
        lines.append("")
        for c in by_status["promoted"]:
            cleared = (
                " — clears "
                + ", ".join(_neut(a, limit=60) for a in c.cve_cleared)
                if c.cve_cleared else ""
            )
            lines.append(
                f"- **{_md_pkg(c)}** "
                f"{_md_code(c.from_version or '*')} → "
                f"{_md_code(c.to_version)} "
                f"in {_md_code(c.manifest)}{cleared}"
            )
        lines.append("")

    if "review_required" in by_status:
        lines.append("## Review required (major bump — LLM impact analysis pending)")
        lines.append("")
        lines.extend(f"- **{_md_pkg(c)}** "
                f"{_md_code(c.from_version or '*')} → {_md_code(c.to_version)} "
                f"in {_md_code(c.manifest)} — {_neut(c.detail)}"
                for c in by_status["review_required"])
        lines.append("")

    if "demoted_safety" in by_status:
        lines.append(
            "## Demoted by promotion-safety signals (never auto-applied)")
        lines.append("")
        lines.extend(f"- **{_md_pkg(c)}** "
                f"{_md_code(c.from_version or '*')} → {_md_code(c.to_version)} "
                f"in {_md_code(c.manifest)} — {_neut(c.detail)}"
                for c in by_status["demoted_safety"])
        lines.append("")

    if "library_floor_raise_unsupported" in by_status:
        lines.append("## Library floor-raise unsupported (refused, not pinned)")
        lines.append("")
        lines.append("Library mode refused to pin these — either the manifest "
                     "form can only emit an exact pin (inline installs, "
                     "Debian apt lines) or no fully-safe version exists in "
                     "the declared range. Address them by widening the range "
                     "manually, switching the dep to a range-capable manifest, "
                     "or scanning as an application "
                     "(`RAPTOR_TARGET_KIND=application`).")
        lines.append("")
        for c in by_status["library_floor_raise_unsupported"]:
            tgt = (f"would-be → {_md_code(c.to_version)}"
                   if c.to_version else "no safe target")
            lines.append(
                f"- **{_md_pkg(c)}** {_md_code(c.from_version or '*')} "
                f"({tgt}) in {_md_code(c.manifest)} — {_neut(c.detail)}"
            )
        lines.append("")

    if "degraded_safety" in by_status:
        lines.append("## Degraded safety (no fully-clean version exists)")
        lines.append("")
        lines.append("These dependencies have no advisory-free version. "
                     "Harden picked the *least-worst* candidate by "
                     "(max-severity, advisory-count). Apply with "
                     "`--allow-degraded` if the residual advisories are "
                     "acceptable for the project.")
        lines.append("")
        for c in by_status["degraded_safety"]:
            residuals = ", ".join(
                _neut(a, limit=60) for a in c.cve_remaining)
            lines.append(
                f"- **{_md_pkg(c)}** "
                f"{_md_code(c.from_version or '*')} → "
                f"{_md_code(c.to_version)} "
                f"in {_md_code(c.manifest)} — residuals: {residuals}"
            )
        lines.append("")

    if "downgraded_safety" in by_status:
        lines.append("## Downgraded safety (bounded downgrade to clean version)")
        lines.append("")
        lines.append("No fully-safe version exists at or above the current pin. "
                     "Harden performed a bounded downgrade to the highest clean "
                     "version within the recorded floor corridor. Apply with "
                     "`--allow-degraded` if the version regression is acceptable.")
        lines.append("")
        lines.extend(f"- **{_md_pkg(c)}** "
                f"{_md_code(c.from_version or '*')} → {_md_code(c.to_version)} "
                f"in {_md_code(c.manifest)} — {_neut(c.detail)}"
                for c in by_status["downgraded_safety"])
        lines.append("")

    # Atomic like the sibling JSON artifacts — a crash mid-write must
    # not leave a truncated report.
    write_text_atomically(path, "\n".join(lines))


def _print_summary(
    candidates: list[HardenCandidate],
    _changes: list[UpgradeChange],
    out_dir: Path,
    *,
    target_kind: str = "unknown",
    excluded_surfaces: list[str] | None = None,
    exclude_patterns: Sequence[str] | None = None,
    target: Path | None = None,
) -> None:
    by_status: dict[str, int] = {}
    for c in candidates:
        by_status[c.status] = by_status.get(c.status, 0) + 1
    if excluded_surfaces:
        print(f"raptor-sca fix: {len(excluded_surfaces)} surface(s) "
              f"excluded from write by --exclude patterns")
    if not exclude_patterns and target is not None:
        # Informational guardrail (NOT a skip): fixture manifests in
        # test trees often pin deliberately-old versions as test
        # assertions. When no --exclude policy was given and the plan
        # is about to write into such paths, say so once — the
        # operator may want ``--exclude '**/tests/**'`` etc.
        from ._test_paths import is_test_resident
        flagged = {
            c.manifest for c in candidates
            if c.status == "promoted"
            and is_test_resident(Path(c.manifest), target)
        }
        if flagged:
            print(f"raptor-sca fix: note — {len(flagged)} write "
                  f"target(s) under test/fixture paths (tests/, "
                  f"testdata/, fixtures/, ...); if those pins are "
                  f"test assertions, protect them with --exclude")
    if target_kind in ("library", "hybrid"):
        print(f"raptor-sca fix: target detected as a {target_kind} — raising "
              f"dependency floors to safe ranges (>=X), not exact pins (==X). "
              f"Override: RAPTOR_TARGET_KIND=application")
    print(f"raptor-sca fix: {len(candidates)} deps analysed, "
          f"{by_status.get('promoted', 0)} promoted, "
          f"{by_status.get('degraded_safety', 0)} degraded, "
          f"{by_status.get('review_required', 0)} need review")
    if target_kind in ("library", "hybrid"):
        # Library-posture-specific counters: how many were left alone because
        # the declared range is already safe (skip-clean) and how many were
        # refused (would have needed an exact pin).
        clean_left = sum(1 for c in candidates
                         if c.status == "up_to_date"
                         and "library target" in (c.detail or ""))
        refused = by_status.get("library_floor_raise_unsupported", 0)
        if clean_left or refused:
            print(f"raptor-sca fix (library): {clean_left} already-safe range(s) "
                  f"left intact, {refused} refused (would force an exact pin)")
    print(f"raptor-sca fix: candidates.json   {out_dir / 'candidates.json'}")
    print(f"raptor-sca fix: report.md         {out_dir / 'report.md'}")


if __name__ == "__main__":
    from core.startup.config_folder import at_process_start
    at_process_start()
    sys.exit(main(sys.argv[1:]))
