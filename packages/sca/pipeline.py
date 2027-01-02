"""End-to-end orchestration for ``raptor-sca``.

Runs the mechanical pipeline:

    discover → parse → join → (canonicalise) ─┬─ OSV
                                              ├─ KEV
                                              ├─ EPSS
                                              └─ build VulnFindings
              hygiene (mechanical only) ──────┘
                                              │
                                              ▼
                                  findings.json + report.md

Public entry: ``run_sca(target, output_dir, options)`` returns a
``RunResult`` with counts and the paths of the artefacts written.
"""

from __future__ import annotations

import contextlib
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, TYPE_CHECKING

from core.cve import EpssClient, KevClient
from core.json import JsonCache
from core.progress import HackerProgressBar
from core.reporting.options import ReportOptions

from . import sca_cache_root, default_client
from . import suppressions as _suppressions
from .discovery import find_manifests
from .rows import FindingRow
from .findings import build_vuln_findings, write_findings_json
from .hygiene import evaluate as evaluate_hygiene
from .join import join as join_deps
from .kinds import EPSS_MISSING, KEV_MISSING
from .models import (
    Dependency,
    Manifest,
    VulnFinding,
)
from .osv import OsvClient
from .parsers import capture_parse_failures, parse_manifest
from .parsers._safe_read import scan_root_context
from .reachability import scan as scan_reachability
from .sarif import write_sarif
from .sbom import write_sbom_json
from .supply_chain import evaluate as evaluate_supply_chain

if TYPE_CHECKING:
    from core.http import HttpClient
    from core.binary import CapabilityFingerprint
    from collections.abc import Iterable, Sequence

try:                                       # pragma: no cover — env-dependent
    from core.coverage.record import write_record as _coverage_write_record
    _HAS_COVERAGE = True
except ImportError:
    _HAS_COVERAGE = False

logger = logging.getLogger(__name__)

# Repo-shipped license policy file (see ``packages.sca.license.
# load_policy``). Named here so the trust gate can detect its
# presence without loading it.
_LICENSE_POLICY_FILENAME = ".raptor-sca-license-policy.yml"


def _registry_metadata_client(
    cls: type, *, http: Any, cache: JsonCache | None, options: RunOptions,
) -> Any:
    """Single owner of registry-METADATA client construction.

    ``--no-cache`` zeroes the TTL here: freshness is these clients'
    whole reason to exist (recent_publish / maintainer_change /
    yanked_version / transitive-drop / LLM registry views / parent-POM
    fetch), and hand-constructed clients silently served day-old
    registry metadata to the one flag whose documented purpose is
    bypassing the cache. Without ``--no-cache`` each client keeps its
    own default TTL. The closure test over this module pins that no
    registry client is constructed outside this helper.
    """
    kwargs: dict[str, Any] = {"offline": options.offline}
    if options.no_cache:
        kwargs["ttl_seconds"] = 0
    return cls(http, cache, **kwargs)


# ---------------------------------------------------------------------------
# Options + result
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RunOptions:
    """Knobs controlling a ``raptor-sca`` run.

    ``offline`` and ``no_cache`` compose: ``--offline --no-cache`` will
    refuse the network *and* refuse stale cache, so the run reports
    only what it can derive without external data.
    """

    offline: bool = False
    no_cache: bool = False
    cache_root: Path | None = None
    enable_kev: bool = True
    enable_epss: bool = True
    enable_license_policy: bool = True   # license enrichment + policy
                                          # eval. Disabled implicitly when
                                          # ``offline`` is set; explicit
                                          # disable via this flag.
    emit_spdx_sbom: bool = False          # write sbom.spdx.json alongside
                                           # the CycloneDX SBOM. SPDX 2.3
                                           # is mandated by some compliance
                                           # programmes (NTIA, FedRAMP).
    emit_html_report: bool = False        # write report.html alongside
                                           # report.md. Off by default —
                                           # most tooling reads
                                           # findings.json. Operators
                                           # uploading to CI dashboards /
                                           # compliance docs opt in.
    report_options: ReportOptions = field(default_factory=ReportOptions)
    enable_reachability: bool = True
    sbom_source_root: Path | None = None
    enable_supply_chain: bool = True
    enable_suppressions: bool = True
    trust_repo: bool = False             # honour repo-shipped config
                                          # (suppression overlay, license
                                          # policy file). Resolved at the
                                          # CLI layer: --no-trust-repo >
                                          # --trust-repo > the project
                                          # ``config`` trust marker > off.
                                          # Off means files shipped in the
                                          # scanned tree are reported but
                                          # not applied — an untrusted
                                          # target must not be able to
                                          # suppress its own findings.
    include_commented: bool = False     # surface commented `# pkg==X`
                                         # lines as info-severity findings
    enable_inline_installs: bool = True  # extract pip/apt/yum/dnf/apk
                                         # installs from Dockerfile,
                                         # devcontainer.json, shell scripts
                                         # and GHA workflows
    enable_dockerfile_from: bool = True  # scan each Dockerfile FROM
                                         # image's OS package db (Debian /
                                         # Alpine / Red Hat) and feed
                                         # the rows through OSV. Requires
                                         # network — auto-skipped under
                                         # ``--offline``. Disable via
                                         # ``--no-dockerfile-from``.
    enable_image_drift: bool = False     # fingerprint each FROM / yaml
                                         # image:'s main binary, compare
                                         # vs stored baseline, emit
                                         # image_capability_drift findings
                                         # on bytes-changed-with-different-
                                         # capabilities. Off by default
                                         # (requires r2pipe or stdlib ELF
                                         # parser; network egress to pull
                                         # layers; per-cache-root baseline
                                         # store). Auto-skipped under
                                         # ``--offline``.
    use_offline_db: bool = False         # route ``--offline`` lookups
                                         # through OsvOfflineDB when set
    offline_db_path: Path | None = None  # location of the sqlite3 DB;
                                         # defaults to ``<cache>/osv.sqlite``
    enable_transitive_expansion: bool = False  # cascade resolver for
                                                # manifests without a
                                                # sibling lockfile.
                                                # ``False`` is the
                                                # in-process / test default
                                                # — engaging the resolver
                                                # spins up the sandbox + a
                                                # real subprocess; tests
                                                # that drive run_sca
                                                # directly opt in
                                                # explicitly. The CLI's
                                                # default-on shape lives
                                                # in cli.py via the
                                                # inverted ``--no-resolve-
                                                # transitive`` flag.
    allow_sdist_builds: bool = False            # escape hatch for the pip
                                                # resolver's metadata-only
                                                # policy: skip
                                                # ``PIP_ONLY_BINARY=:all:``
                                                # so sdist-only manifests
                                                # resolve at the cost of
                                                # running package build
                                                # backends in the sandbox.
                                                # ``--allow-sdist-builds``.
    fallback_registry_metadata: bool = False   # mode (c) — when (b)
                                                # can't run, optionally
                                                # walk registry metadata
                                                # to approximate the
                                                # transitive set.
                                                # Default off because
                                                # approximate findings
                                                # add operator triage
                                                # cost; opt in via
                                                # ``--fallback-registry-metadata``.
    enable_llm_review: bool = True              # LLM behavioural review of
                                                # install hooks, version
                                                # diffs, maintainer trust.
                                                # ``--skip-review`` disables.
    enable_triage: bool = True                  # LLM triage ranking.
                                                # ``--skip-triage`` disables.
    review_maintainers: bool = False            # Force maintainer-trust
                                                # review for all direct deps.
    review_slopsquats: bool = False             # Run LLM verdict on every
                                                # ``slopsquat_suspect`` finding
                                                # so an operator gets a narrative
                                                # ``probably_slopsquat`` /
                                                # ``probably_legit`` /
                                                # ``inconclusive`` verdict on
                                                # heuristic-flagged names.
                                                # Off by default — the mechanical
                                                # heuristic + co-occurrence
                                                # escalation usually produces a
                                                # clear-enough signal.
                                                # ``--review-slopsquats``.
    enable_llm_inline_installs: bool = False    # LLM pass over inline
                                                # install files to catch
                                                # missed deps.
                                                # ``--llm-inline-installs``.
    enable_impact_analysis: bool = False        # LLM upgrade-impact
                                                # analysis for version bumps.
                                                # ``--impact-analysis``.
    enable_progress: bool = True                 # multi-stage TTY
                                                # progress display via
                                                # ``HackerProgressBar``.
                                                # Auto-disables on non-
                                                # TTY stderr (pipes / CI
                                                # logs / file redirect).
                                                # ``--no-progress``
                                                # forces off explicitly.
    sbom_input: Path | None = None            # CycloneDX/SPDX JSON to
                                                # import as the dep list
                                                # in place of discovery
                                                # + parser dispatch.
                                                # ``--sbom <path>``.


@dataclass
class RunResult:
    """Summary of a completed ``raptor-sca`` run."""

    target: Path
    output_dir: Path
    findings_path: Path
    report_path: Path
    sbom_path: Path
    sarif_path: Path
    deps_analysed: int
    vuln_findings: int
    hygiene_findings: int
    supply_chain_findings: int
    suppressed_findings: int
    in_kev: int
    cache_hits: int
    cache_misses: int
    # Per-(ecosystem, project_dir) status for transitive-dep expansion.
    # Empty when expansion was disabled or no manifests qualified.
    # The summary prints a one-line digest; the report's report.md
    # gets the full breakdown.
    transitive_statuses: list = field(default_factory=list)
    transitive_added: int = 0
    llm_reviews_run: int = 0
    llm_reviews_failed: int = 0
    triage_run: bool = False
    llm_cost: float = 0.0
    license_findings: int = 0
    # Swallowed parser warnings — pom.xml malformed, Pipfile.lock
    # truncated, etc. Surfaced in report.md so operators don't
    # mistake an empty result for a clean project. Empty when no
    # parser failed.
    parse_failures: list = field(default_factory=list)
    scan_summary: dict = field(default_factory=dict)
    # Per-finding-ecosystem distribution of the vuln findings
    # (suppressed included — it partitions the same list
    # ``vuln_findings`` counts, so the values always sum to it).
    # Computed in-process so consumers never have to re-read
    # findings.json: any size-capped re-read degrades to "no
    # findings" on large legitimate artifacts (hundreds of MB on
    # big projects), which is indistinguishable from a genuinely
    # empty result.
    eco_breakdown: dict[str, int] = field(default_factory=dict)
    report_outputs: dict[str, str] = field(default_factory=dict)
    sbom_summary: dict = field(default_factory=dict)


def _suppression_entry_label(entry: _suppressions.SuppressionEntry) -> str:
    """Human-readable identity of a suppression entry for the per-run
    hit-count log line — the most specific match key the entry set."""
    if entry.finding_id:
        return entry.finding_id
    if entry.advisory_id:
        return entry.advisory_id
    return (f"{entry.ecosystem or '*'}:{entry.name or '*'}"
            f"@{entry.version or '*'}")


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def _missing_enrichment(kev: KevClient | None, epss: EpssClient | None) -> list[dict]:
    """Scan-health entries for data without which "not listed" means unknown."""
    missing: list[dict] = []
    if kev is not None and not kev.has_catalog():
        missing.append({"kind": KEV_MISSING, "detail": (
            "CISA's list of vulnerabilities that are exploited in attacks (KEV) could not be read, so this scan "
            "does not know which findings are on it. Run the scan once with access to the internet; the list is "
            "then stored.")})
    if epss is not None and epss.unresolved:
        number = len(epss.unresolved)
        missing.append({"kind": EPSS_MISSING, "evidence": {"cves": number}, "detail": (
            f"The likelihood of an attack (EPSS) could not be read for {number} "
            f"CVE{'' if number == 1 else 's'}. An empty EPSS field means unknown there, not unlikely.")})
    return missing


def run_sca(
    target: Path,
    output_dir: Path,
    options: RunOptions | None = None,
    *,
    http: HttpClient | None = None,
    cache: JsonCache | None = None,
) -> RunResult:
    """Run SCA while pinning the disk cache against concurrent cleanup."""
    from contextlib import ExitStack

    from core.startup.project_path import leave_out_project_tools

    from .cache_budget import cache_session

    leave_out_project_tools(target)
    options = options or RunOptions()
    if options.sbom_source_root is not None and (options.sbom_input is None or not options.sbom_source_root.is_dir()):
        raise ValueError("SBOM source association requires an SBOM and an existing directory")
    default_root = sca_cache_root()
    # Persistent reachability inventories currently use the default root
    # even when metadata is redirected with --cache-root. Pin both stores.
    roots = {default_root, options.cache_root or default_root}
    with ExitStack() as stack:
        for root in sorted(roots):
            stack.enter_context(cache_session(
                root, maintain=cache is None and not options.offline,
            ))
        # Explicit injected caches remain caller-managed (no pruning).
        from contextvars import copy_context
        try:
            return copy_context().run(_run_sca, target, output_dir, options, http=http, cache=cache, resource_stack=stack)
        except Exception as error:
            from .scan_observability import failure_summary
            try:
                from core.json import save_json
                save_json(output_dir / "scan-summary.json", failure_summary(error), stream=True)
            except Exception:
                # A secondary artifact failure must preserve the analysis error.
                logger.warning("SCA failure summary could not be saved", exc_info=True)
            raise


def _load_keys(options: RunOptions) -> None:
    """Load what the run signs with before it starts a package manager. A key
    first used after one may be refused, and with it the next sandboxed tool."""
    from core.sage import rowmac
    rowmac.prepare_for_run()
    if not (options.enable_llm_review or options.enable_llm_inline_installs):
        return
    from packages.llm_analysis import detect_llm_availability
    if detect_llm_availability().external_llm:
        from core.run.agentic_keys import prepare_models
        prepare_models()


def _run_sca(
    target: Path,
    output_dir: Path,
    options: RunOptions | None = None,
    *,
    http: HttpClient | None = None,
    cache: JsonCache | None = None,
    resource_stack=None,
) -> RunResult:
    """Execute the mechanical SCA pipeline end-to-end.

    Parameters are explicit rather than read from ``argparse`` so the
    CLI layer is a thin wrapper and tests can drive the pipeline
    directly with stubbed HTTP and isolated caches.
    """
    options = options or RunOptions()
    report_options = (options.report_options or ReportOptions()).validate()
    if options.emit_html_report:
        if not report_options.enabled:
            raise ValueError("HTML reporting conflicts with disabled report output")
        report_options = replace(report_options, formats=tuple(dict.fromkeys([*report_options.formats, "html"]))).validate()
    target = target.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    if cache is None:
        cache = JsonCache(root=options.cache_root or sca_cache_root())
    if http is None:
        # Pass the target so default_client can augment the
        # allowlist with Dockerfile-derived container-registry
        # hosts (B9 base-image scanning needs e.g. docker.io,
        # ghcr.io which aren't in the static SCA_ALLOWED_HOSTS).
        http = default_client(target=target, offline=options.offline)

    # Apply --no-cache by zeroing TTLs at every client level. This
    # avoids special-casing every caller; a TTL of 0 forces a refetch
    # while still letting fresh in-process state be reused. The
    # registry-METADATA clients get the same treatment through
    # ``_registry_metadata_client`` (the single construction owner).
    osv_query_ttl = 0 if options.no_cache else 24 * 3600
    osv_vuln_ttl = 0 if options.no_cache else 24 * 3600
    kev_ttl = 0 if options.no_cache else 24 * 3600
    epss_ttl = 0 if options.no_cache else 24 * 3600

    # Multi-stage TTY progress display. Auto-disables on non-TTY
    # stderr (pipes / CI logs / file redirect); ``--no-progress``
    # forces off explicitly.
    from .scan_observability import MeasuredProgress
    progress = MeasuredProgress(HackerProgressBar(
        target=str(target), disabled=(None if options.enable_progress else True),
    ))

    # 1. Discover + parse + join. Compatibility setters are context-local;
    # run_sca owns an isolated context and worker dispatch copies it.
    progress.stage("discovery")
    from .parsers import requirements as _req_parser
    _req_parser.set_include_commented(options.include_commented)

    # Pip-resolver sdist escape hatch — module-level setter for the
    # same reason as the parser opts above (the resolver registry
    # holds an import-time singleton).
    from .resolvers import pip as _pip_resolver
    _pip_resolver.set_allow_sdist_builds(options.allow_sdist_builds)

    # Install the Maven POM inheritance resolver. Closes the Spring
    # Boot / multi-module-monorepo gap: child POMs with versions
    # only declared in a parent (or BOM-import) would otherwise
    # surface with ``version=None`` and miss every CVE downstream.
    # Phase 1 (local relativePath) runs even when offline; Phases
    # 2 (network parent) and 3 (BOM imports) need the Maven client.
    from .parsers import pom_inheritance as _pom_inh
    from .registries.maven import MavenClient as _MvnC
    _maven_for_pom = _registry_metadata_client(
        _MvnC, http=http, cache=cache, options=options)
    previous_pom_resolver = _pom_inh.get_inheritance_resolver()
    _pom_inh.set_inheritance_resolver(
        _pom_inh.PomInheritanceResolver(
            _maven_for_pom, offline=options.offline,
            # Confine local-parent file reads to the scan target.
            # Defends against hostile ``<relativePath>/etc/passwd``
            # and symlink-into-outside-the-project attacks.
            scan_root=target,
        ),
    )
    imported_bom = None
    try:
        if options.sbom_input is not None:
            # Bypass discovery + parser dispatch: import the SBOM
            # directly. Useful when the build already emitted one
            # (cargo auditable, Maven cyclonedx-plugin, etc.) and
            # we want to scan the exact resolved deps the build
            # produced rather than re-parse the manifests.
            from .sbom_import import read_sbom
            imported_bom = read_sbom(options.sbom_input)
            raw_deps = imported_bom.dependencies
            from core.run.gaps import record_analysis_gap
            for warning in imported_bom.coverage_gaps:
                record_analysis_gap(output_dir, file_path=str(options.sbom_input),
                                    reason="sbom_projection_gap", tool="sca", detail=warning)
            for notice in imported_bom.notices:
                logger.warning("sca.pipeline: SBOM: %s", notice)
            manifests = []   # no manifests when SBOM-imported
            parse_failures: list = []
        else:
            manifests = find_manifests(target)
            if not options.enable_inline_installs:
                manifests = [
                    m for m in manifests if m.ecosystem != "Inline"
                ]
            raw_deps = []
            # scan_root_context: lets bounded parser reads accept
            # symlinked manifests whose resolved target stays inside
            # the target tree (monorepo shared-manifest layouts)
            # while still refusing links that escape it.
            with capture_parse_failures() as parse_failures, \
                    scan_root_context(target):
                for m in manifests:
                    raw_deps.extend(parse_manifest(m))
            # Durable analysis-gap trail: every parse failure is a
            # file whose dependency set dropped out of SCA. The
            # report section shows them for this run; the JSONL
            # record makes the gap visible to run summaries and
            # cross-run tooling.
            from core.run.gaps import record_analysis_gap
            for failure in parse_failures:
                record_analysis_gap(
                    output_dir,
                    file_path=str(failure.path),
                    reason="parse_error",
                    tool="sca",
                    detail=failure.reason,
                )
    finally:
        # Clear the resolver so test runs of subsequent scans (or
        # libraries that import pom.parse directly after pipeline)
        # don't carry the previous run's cache + client.
        _pom_inh.set_inheritance_resolver(previous_pom_resolver)
    if options.sbom_input is not None:
        progress.done(
            f"imported {len(raw_deps)} deps from "
            f"{options.sbom_input.name}"
        )
    else:
        progress.done(
            f"{len(manifests)} manifests · {len(raw_deps)} deps"
        )

    # 1a. Transitive expansion — for manifests without a sibling
    #     lockfile, run the matching cascade resolver in the sandbox
    #     (mode b) to produce a real lockfile and ingest its
    #     transitive set. ``--no-resolve-transitive`` disables b;
    #     ``--fallback-registry-metadata`` enables c (registry-walk
    #     approximation) when b can't run. The new transitives merge
    #     into raw_deps before join so they get OSV-queried alongside
    #     direct deps.
    transitive_statuses: list = []
    inventory, inventory_tried = None, False
    if (options.enable_transitive_expansion
            or options.fallback_registry_metadata) and not options.offline:
        # Cascade expansion spawns sandbox subprocesses running
        # ``npm install --dry-run`` / ``pip-compile`` — those reach
        # registries over the network even when the SCA scan was
        # asked to be offline. The HttpClient-level offline gate
        # doesn't reach into a child process. Skip the whole
        # stage when ``--offline`` is set; the run reports only
        # deps from manifests + lockfiles already on disk.
        # (Surfaced by Tier-6 E2E: ``socket.connect`` interceptor
        # caught registry.npmjs.org / pypi.org despite ``--offline``;
        # this stage was the source.)
        _load_keys(options)
        if (options.enable_reachability and options.enable_transitive_expansion
                and any(not m.is_lockfile for m in manifests)):
            # The function-level check needs the signed function list. Its key
            # must be loaded before the first sandboxed tool, so build the
            # list before a package manager runs; afterwards it is refused.
            from .reachability import build_shared_inventory, list_key_allows_launches
            if list_key_allows_launches():
                inventory_tried = True
                inventory = build_shared_inventory(target)
            else:
                logger.warning(
                    "sca.pipeline: the key of the function list or its folder "
                    "is not private; the function-level check will be skipped")
        progress.stage("cascade")
        from .transitive import expand_missing_transitives
        new_transitives, transitive_statuses = expand_missing_transitives(
            manifests, raw_deps,
            http=http, cache=cache,
            enable_resolver=options.enable_transitive_expansion,
            enable_metadata_fallback=options.fallback_registry_metadata,
        )
        if new_transitives:
            logger.info(
                "sca.pipeline: transitive expansion added %d dep(s) "
                "across %d ecosystem(s)",
                len(new_transitives),
                len({d.ecosystem for d in new_transitives}),
            )
            raw_deps.extend(new_transitives)
        ecos = len({d.ecosystem for d in new_transitives})
        progress.done(
            f"+{len(new_transitives)} transitive across {ecos} eco"
            if new_transitives else "no new transitives"
        )

    # 1b. LLM inline-install review — ask the LLM to find deps the
    #     mechanical parser missed in Dockerfiles, shell scripts, GHA
    #     workflows. Opt-in via ``--llm-inline-installs``.
    if options.enable_llm_inline_installs and not options.offline and options.sbom_input is None:
        llm_inline_deps = _run_llm_inline_review(
            manifests=manifests, raw_deps=raw_deps, target=target,
        )
        if llm_inline_deps:
            logger.info(
                "sca.pipeline: LLM inline-install review found %d "
                "additional dep(s)", len(llm_inline_deps),
            )
            raw_deps.extend(llm_inline_deps)

    # 1c. Dockerfile FROM base-image scanning. For each Dockerfile
    #     in the target, resolve every FROM image through an OCI
    #     registry and pull installed packages from
    #     ``var/lib/dpkg/status`` / ``lib/apk/db/installed`` /
    #     ``var/lib/rpm/rpmdb.sqlite``. The resulting Debian /
    #     Alpine / Red Hat package rows feed into the same OSV
    #     pipeline as the rest. Skipped under ``--offline`` because
    #     it requires network access to the registry.
    if options.enable_dockerfile_from and not options.offline and options.sbom_input is None:
        from core.oci.client import OciRegistryClient

        from .dockerfile_from import scan_image_sources
        oci_client = OciRegistryClient(http=http)
        # Cross-run cache for base-image SBOMs. Per-digest entries
        # are stored ``TTL_FOREVER`` since digests are content-
        # addressed; ``--no-cache`` zeroes TTLs upstream so a fresh
        # run still re-fetches.
        if options.no_cache:
            dockerfile_cache = None
        else:
            dockerfile_cache = JsonCache(
                root=(options.cache_root or sca_cache_root()) / "dockerfile_from",
            )
        try:
            base_image_deps = scan_image_sources(
                target, client=oci_client, cache=dockerfile_cache,
            )
        except Exception:
            logger.warning(
                "sca.pipeline: image-source SBOM scanning failed",
                exc_info=True,
            )
            base_image_deps = []
        if base_image_deps:
            logger.info(
                "sca.pipeline: Dockerfile FROM scanning found %d "
                "base-image package(s)", len(base_image_deps),
            )
            raw_deps.extend(base_image_deps)

        # Capability-drift detection — opt-in. Fingerprints each
        # image ref's main binary, compares vs the per-cache-root
        # baseline. Emits a supply-chain finding when bytes
        # changed AND capabilities differ (the legitimate-rebuild
        # case is suppressed; only meaningful drift surfaces).
        # The findings get folded into ``supply_chain_findings``
        # below alongside the other supply-chain heuristics.
        image_drift_findings = []
        image_fingerprints: dict[str, CapabilityFingerprint] = {}
        if options.enable_image_drift:
            try:
                from .image_drift import detect_image_drift
                fingerprint_store = (
                    options.cache_root or sca_cache_root()
                ) / "fingerprints"
                image_drift_findings = detect_image_drift(
                    target,
                    oci_client=oci_client,
                    fingerprint_store_dir=fingerprint_store,
                    out_fingerprints=image_fingerprints,
                )
                if image_drift_findings:
                    logger.info(
                        "sca.pipeline: image-capability drift "
                        "detected on %d ref(s)",
                        len(image_drift_findings),
                    )
            except Exception:
                logger.warning(
                    "sca.pipeline: image-drift detection failed",
                    exc_info=True,
                )
    else:
        image_drift_findings = []
        image_fingerprints = {}

    joined = join_deps(raw_deps)
    logger.info("sca.pipeline: %d manifests, %d deps after join",
                len(manifests), len(joined))

    # 2. Hygiene (mechanical, no network).
    progress.stage("hygiene")
    hygiene_findings = evaluate_hygiene(manifests, joined, root=target)
    progress.done(f"{len(hygiene_findings)} findings")

    # 2a. Supply-chain mechanical heuristics (install hooks, typosquat,
    #     project-tree artefacts).
    supply_chain_findings = []
    if options.enable_supply_chain:
        progress.stage("supply-chain")
        # Construct registry clients for the metadata-driven detectors
        # (recent_publish / maintainer_change / maintainer_account_change /
        # gha_action_outdated). Same offline + cache config as the OSV path.
        from .registries.github_actions import GitHubActionsClient
        from .registries.npm import NpmClient
        from .registries.pypi import PyPIClient
        sc_pypi = _registry_metadata_client(
            PyPIClient, http=http, cache=cache, options=options)
        sc_npm = _registry_metadata_client(
            NpmClient, http=http, cache=cache, options=options)
        sc_gha = _registry_metadata_client(
            GitHubActionsClient, http=http, cache=cache, options=options)
        supply_chain_findings = evaluate_supply_chain(
            options.sbom_source_root or target, manifests, joined,
            source_checks=options.sbom_input is None or options.sbom_source_root is not None,
            pypi_client=sc_pypi,
            npm_client=sc_npm,
            github_actions_client=sc_gha,
            cache=cache,
        )
        progress.done(f"{len(supply_chain_findings)} findings")

    # Image-drift findings (from inside the dockerfile_from block
    # above) fold into supply_chain_findings even when the
    # other supply-chain heuristics are disabled — they're an
    # independent opt-in signal and the operator explicitly
    # enabled them.
    if image_drift_findings:
        supply_chain_findings.extend(image_drift_findings)

    if options.enable_supply_chain:

        # 2a.0 — yanked-version detection. Cross-ecosystem; flags
        # exact-pinned deps whose registry marks them yanked.
        from .supply_chain.yanked_versions import scan_pinned_versions
        progress.stage("yanked-versions")
        from .registries.crates import CratesClient as _CratesYC
        from .registries.npm import NpmClient as _NpmYC
        from .registries.pypi import PyPIClient as _PypiYC
        from .registries.rubygems import RubyGemsClient as _GemYC
        yanked_findings = scan_pinned_versions(
            joined,
            pypi_client=_registry_metadata_client(
                _PypiYC, http=http, cache=cache, options=options),
            npm_client=_registry_metadata_client(
                _NpmYC, http=http, cache=cache, options=options),
            cargo_client=_registry_metadata_client(
                _CratesYC, http=http, cache=cache, options=options),
            rubygems_client=_registry_metadata_client(
                _GemYC, http=http, cache=cache, options=options),
        )
        hygiene_findings.extend(yanked_findings)
        progress.done(f"{len(yanked_findings)} yanked-version finding(s)")

        # 2a.i — wheel-platform compat hygiene check. Lives here
        # rather than under ``hygiene`` because it needs the PyPI
        # client; hygiene proper is mechanical/offline. Emits
        # ``HygieneFinding`` records of kind ``platform_compat``
        # for PyPI exact-pinned deps whose wheels can't install
        # on one of the project's discovered platforms (e.g.
        # the canonical z3-solver==4.16.0.0 bite on aarch64 +
        # glibc 2.36 devcontainers).
        from .wheel_compat.scan import evaluate_platform_compat
        progress.stage("platform-compat")
        platform_compat_findings = evaluate_platform_compat(
            joined, target=target, pypi_client=sc_pypi,
        )
        hygiene_findings.extend(platform_compat_findings)
        progress.done(
            f"{len(platform_compat_findings)} wheel-compat findings"
        )

    # 2b. License-policy: enrich (network-dependent) + evaluate
    #     (mechanical). Enrichment fetches from PyPI / npm registry
    #     metadata; evaluation classifies against operator policy
    #     (or DEFAULT_POLICY when no .raptor-sca-license-policy.yml
    #     ships in the target).
    #
    #     Enrichment respects ``--offline`` (no network). Evaluation
    #     always runs — it operates on whatever declared_license
    #     values exist (manifest-supplied + cache-backed).
    license_findings: list = []
    if options.enable_license_policy:
        progress.stage("license")
        from .license import (
            DEFAULT_POLICY,
            enrich_licenses,
            load_policy,
        )
        from .license import (
            evaluate as evaluate_license,
        )
        # The policy file ships in the scanned tree, so it is only
        # honoured on repo-trusted runs — otherwise a hostile target
        # could relax the operator's license gate for itself.
        license_policy_file = target / _LICENSE_POLICY_FILENAME
        if license_policy_file.is_file() and not options.trust_repo:
            logger.warning(
                "sca.pipeline: license policy file present but not "
                "trusted — %s ignored; set the project `config` trust "
                "marker or pass --trust-repo",
                _LICENSE_POLICY_FILENAME,
            )
            policy = DEFAULT_POLICY
        else:
            try:
                policy = load_policy(target)
            except Exception:
                logger.warning(
                    "sca.pipeline: license policy load failed, using default",
                    exc_info=True,
                )
                policy = DEFAULT_POLICY
        # SPDX input is an evidence snapshot: NONE/NOASSERTION must not be
        # replaced with registry metadata or a different licence conclusion.
        # Enrichment fetches from PyPI / npm registries for other inputs.
        # ``--no-cache`` passes cache=None (the harden shape): the
        # license fetchers hardcode their read TTLs internally, so a
        # zeroed-TTL cache can't be threaded through them — a cache-
        # less run forces the refetch the flag documents.
        if not options.offline and (imported_bom is None or imported_bom.format != "SPDX"):
            try:
                enriched = enrich_licenses(
                    joined, http=http,
                    cache=None if options.no_cache else cache,
                    offline=options.offline,
                )
                if enriched:
                    logger.info(
                        "sca.pipeline: license enrichment populated %d dep(s)",
                        enriched,
                    )
            except Exception:
                logger.warning(
                    "sca.pipeline: license enrichment failed; "
                    "evaluation will rely on existing declared_license",
                    exc_info=True,
                )
        license_inventory = joined + (imported_bom.license_dependencies if imported_bom else [])
        license_findings = evaluate_license(license_inventory, policy)
        progress.done(f"{len(license_findings)} findings")

    # 3. Canonical dep set: lockfile-preferred, deduped per (eco, name, ver).
    canonical = select_canonical_for_osv(joined)

    # 4. OSV lookup.
    offline_db = None
    if options.use_offline_db:
        from .osv_offline import OsvOfflineDB
        if options.offline_db_path is not None:
            db_path = options.offline_db_path
        elif options.cache_root is not None:
            db_path = options.cache_root / "osv.sqlite"
        else:
            db_path = sca_cache_root() / "osv.sqlite"
        offline_db = OsvOfflineDB(db_path, http=http)
        if resource_stack is not None:
            resource_stack.callback(offline_db.close)
        # Refresh per-ecosystem zips for the ecosystems we discovered.
        # Warn-and-degrade on refresh failure: the DB is shared across
        # processes, and an unguarded crash here (e.g. a concurrent
        # refresh still holding the write lock past the busy timeout)
        # aborted the WHOLE scan. Degrading to the possibly-stale DB /
        # per-query cache loses freshness, not the run.
        ecosystems_in_use = {d.ecosystem for d in canonical}
        try:
            offline_db.ensure_fresh(ecosystems_in_use)
        except Exception:                       # noqa: BLE001
            logger.warning(
                "sca.pipeline: offline-DB refresh failed — continuing "
                "with existing cached advisories (possibly stale)",
                exc_info=True,
            )

    progress.stage("osv", total=len(canonical))
    osv_client = OsvClient(
        http, cache,
        offline=options.offline,
        query_ttl=osv_query_ttl, vuln_ttl=osv_vuln_ttl,
        offline_db=offline_db,
    )
    osv_results = osv_client.query_batch(canonical)
    progress.tick(done=len(canonical))
    if osv_client.coverage_gaps:
        from core.run.gaps import record_analysis_gap
        # Aggregate systematic context errors rather than flooding the run's
        # bounded gap trail once per installed package.
        by_reason: dict[str, list[str]] = {}
        for key, reason in osv_client.coverage_gaps.items():
            by_reason.setdefault(reason, []).append(key)
        for reason, keys in by_reason.items():
            record_analysis_gap(output_dir, file_path=str(options.sbom_input or target),
                                reason="distro_advisory_context", tool="sca",
                                detail=f"{reason}; {len(keys)} package(s); sample: {', '.join(keys[:5])}")
    affected = sum(1 for r in osv_results if r.advisories)
    scan_health: list[dict] = []
    if osv_client.degraded:
        # Transient OSV failures — those slots returned no advisories
        # and were deliberately left uncached (a retry next run gets a
        # fresh answer). Surface the degradation: operator warning now,
        # plus a machine-readable scan-health row in findings.json so
        # CI consumers can see the scan's advisory coverage was
        # incomplete. No new exit-code path: the thresholds gate acts
        # on specific finding classes, and inventing a failure exit for
        # a degraded-but-completed scan would break existing gate
        # semantics — pipelines that want to hard-fail on degradation
        # can key on the ``sca:scan_health:osv_lookup_degraded`` row.
        sample = ", ".join(osv_client.failed_dep_keys[:5])
        detail = (
            f"OSV lookups could not complete for "
            f"{osv_client.failed_lookups} query slot(s) out of "
            f"{len(canonical)} deps; advisories for those deps may be "
            f"missing from this run. Failed lookups were not cached "
            f"and will retry on the next run; missing distro context must "
            f"be supplied before those queries can succeed. Sample: {sample}"
        )
        logger.warning("sca.pipeline: %s", detail)
        scan_health.append({
            "kind": "osv_lookup_degraded",
            "detail": detail,
            "evidence": {
                "failed_lookups": osv_client.failed_lookups,
                "total_deps": len(canonical),
                "failed_dep_keys_sample": list(osv_client.failed_dep_keys),
            },
        })
    from .scan_observability import query_accounting
    query_coverage = query_accounting(canonical, osv_client, osv_results)
    incomplete_transitives = [status for status in transitive_statuses if status.incomplete]
    if incomplete_transitives:
        scan_health.append({"kind": "transitive_coverage_incomplete", "detail":
                            "Native dependency coverage is unavailable or approximate: " + "; ".join(
                                f"{status.ecosystem}: {status.reason or status.method}" for status in incomplete_transitives)})
    if query_coverage["unavailable"]:
        scan_health.append({"kind": "advisory_coverage_incomplete",
                            "detail": f"{query_coverage['unavailable']} of {query_coverage['total']} packages lack positive advisory-query coverage.",
                            "evidence": query_coverage})
    from .sbom_inventory.advisory_coverage import MAX_QUERY_RECORDS
    if len(canonical) > MAX_QUERY_RECORDS:
        scan_health.append({"kind": "advisory_receipt_truncated", "detail": "Advisory-query receipt exceeds its record budget; some checks cannot be independently verified."})
    if parse_failures:
        scan_health.append({"kind": "manifest_parse_failed", "detail": f"{len(parse_failures)} manifest(s) could not be parsed."})
    if imported_bom is not None:
        external_gaps = [gap for gap in imported_bom.coverage_gaps if "external" in gap.lower()]
        if external_gaps:
            scan_health.append({"kind": "sbom_projection_incomplete", "detail": "; ".join(external_gaps)})
    progress.done(
        f"{affected}/{len(canonical)} deps with advisories"
        + (f" · {osv_client.failed_lookups} lookup(s) failed"
           if osv_client.degraded else "")
    )

    # 5. KEV / EPSS / Vulnrichment enrichment (best-effort; degrades on failure).
    kev: KevClient | None = None
    epss: EpssClient | None = None
    if options.enable_kev:
        kev = KevClient(http, cache, offline=options.offline,
                        ttl_seconds=kev_ttl)
    if options.enable_epss:
        epss = EpssClient(http, cache, offline=options.offline,
                          ttl_seconds=epss_ttl)
    # CISA Vulnrichment SSVC closes the cold-start eco gap: ~60% of
    # Cargo / NuGet / Packagist CVEs get an exploitation signal
    # (active / poc / none) that KEV / EPSS / EDB / MSF / PoC miss.
    # Same caller-injected http+cache pattern as KEV/EPSS.
    # Enabled alongside KEV by the same operator intent ("show me
    # what's been weaponised"); separate ``enable_vulnrichment`` knob
    # is not surfaced yet — wired here for now, can expose if an
    # operator needs the off-switch.
    from core.cve.vulnrichment import VulnrichmentClient
    vulnrichment: VulnrichmentClient | None = None
    if options.enable_kev:
        vulnrichment = VulnrichmentClient(
            http, cache, offline=options.offline,
            # Vulnrichment is shipped via raw.githubusercontent.com
            # one-CVE-at-a-time; the client's default 7-day TTL
            # matches the SSVC update cadence (CISA refreshes daily,
            # but per-CVE drift within a week is rare). --no-cache
            # still forces a refetch like every other feed client.
            **({"ttl_seconds": 0} if options.no_cache else {}),
        )

    # 6. Reachability — skip if disabled or when no advisories were
    #    found (saves a tree walk on clean projects). Pass http +
    #    cache + the set of CVE-bearing dep keys so the orchestrator
    #    can engage tier-3 wheel-metadata fetch for PyPI deps that
    #    came up not_reachable from the static curated map / PEP 503
    #    heuristic — but only for the specific deps that have an
    #    advisory matched against them.
    reachability_map = None
    if (options.enable_reachability and (options.sbom_input is None or options.sbom_source_root is not None)
            and any(r.advisories for r in osv_results)):
        progress.stage("reach")
        cve_dep_keys = {
            r.dep_key for r in osv_results if r.advisories
        }
        reachability_map = scan_reachability(
            options.sbom_source_root or target, canonical,
            http=http, cache=cache, cve_dep_keys=cve_dep_keys,
            osv_results=osv_results, inventory=inventory,
            inventory_tried=inventory_tried,
        )
        # Augment with /understand context-map when present — promotes
        # ``imported`` to ``likely_called`` for deps imported at sink
        # sites and bumps confidence on entry-point / boundary matches.
        from .understand_bridge import annotate_all, load_context_map
        ctx = load_context_map(options.sbom_source_root or target, run_dir=output_dir)
        if ctx is not None:
            reachability_map = annotate_all(reachability_map, ctx)
            logger.info("sca.pipeline: /understand context-map "
                         "augmented %d reachability verdicts",
                         len(reachability_map))
        try:
            from .understand_bridge import annotate_graph_reachability
            reachability_map = annotate_graph_reachability(
                reachability_map, canonical, options.sbom_source_root or target, output_dir)
        except Exception:  # noqa: BLE001 — optional memory must not break SCA
            logger.warning("SCA graph context unavailable", exc_info=True)
        progress.done(f"{len(reachability_map)} verdicts")

    # 7. Build VulnFindings.
    progress.stage("findings")
    vuln_findings = build_vuln_findings(
        canonical, osv_results, kev=kev, epss=epss,
        reachability=reachability_map,
        vulnrichment=vulnrichment,
    )
    scan_health.extend(_missing_enrichment(kev if vuln_findings else None, epss))

    # 7a-bis. Annotate each finding with exploit-existence
    # signals from the calibration corpus (KEV + Exploit-DB
    # entry IDs + Metasploit module paths). Augments the binary
    # ``in_kev`` flag with concrete references operators can
    # follow up on. Best-effort: a missing corpus dir leaves
    # findings with empty ``ExploitEvidence``.
    #
    # IMPORTANT ordering: findings are scored in step 7 BEFORE
    # this annotation runs, so the score sees exploit_evidence=None
    # and skips the EDB/MSF/PoC branch in compute_risk_estimate.
    # We re-compute raptor_risk_estimate for any finding whose
    # newly-attached evidence WOULD change the score (non-KEV
    # finding with at least one signal — KEV-listed findings
    # already got their boost in step 7 and are unchanged).
    try:
        from .exploit_evidence import annotate_findings as _annotate
        evidence_count = _annotate(vuln_findings)
        if evidence_count:
            from .risk import compute_risk_estimate as _score
            for f in vuln_findings:
                if (f.exploit_evidence is not None
                        and f.exploit_evidence.has_any
                        and not f.in_kev):
                    f.raptor_risk_estimate, f.risk_components = _score(
                        f, f.dependency,
                    )
            logger.info(
                "sca.pipeline: exploit-evidence corpus matched %d "
                "finding(s)", evidence_count,
            )
    except Exception:
        logger.warning(
            "sca.pipeline: exploit-evidence annotation failed; "
            "findings won't carry EDB / MSF references",
            exc_info=True,
        )

    # Surface KEV / critical findings as flashes so the operator
    # sees a live tickertape of the high-priority hits during the
    # rest of the run.
    kev_count = sum(1 for f in vuln_findings
                     if f.in_kev and not f.suppressed)
    for f in vuln_findings:
        if f.in_kev and not f.suppressed:
            # Prefer a CVE alias for operator readability; fall
            # back to the OSV id when no CVE alias is published.
            adv_id = "?"
            if f.advisories:
                first = f.advisories[0]
                cve = next((a for a in first.aliases
                             if a.startswith("CVE-")), None)
                adv_id = cve or first.osv_id
            progress.flash(
                "KEV",
                f"{adv_id} {f.dependency.name}@{f.dependency.version}",
            )
    progress.done(f"{len(vuln_findings)} vuln · {kev_count} KEV")

    # 7.5. Transitive-drop detector — for each finding on a
    # cascade-sourced transitive dep, check whether bumping its
    # parent direct dep would drop the transitive entirely (or
    # move it behind an extras gate). The canonical case:
    # instructor 1.14.5 pins diskcache unconditionally;
    # instructor 1.15.1 makes it ``[diskcache]``-extra-only.
    # Surface as supply-chain findings so the bump suggestion
    # rides alongside the underlying CVE.
    if (options.enable_supply_chain and not options.offline):
        from .registries.crates import CratesClient as _CratesC
        from .registries.maven import MavenClient as _MvnC
        from .registries.npm import NpmClient as _NpmC
        from .registries.nuget import NugetClient as _NgC
        from .registries.packagist import PackagistClient as _PackC
        from .registries.pypi import PyPIClient as _PypiC
        from .registries.rubygems import RubyGemsClient as _GemC
        from .transitive_drop import detect_droppable_transitives
        progress.stage("transitive-drop")
        drop_findings = detect_droppable_transitives(
            joined,
            vuln_findings=vuln_findings,
            supply_chain_findings=supply_chain_findings,
            hygiene_findings=hygiene_findings,
            pypi_client=_registry_metadata_client(
                _PypiC, http=http, cache=cache, options=options),
            npm_client=_registry_metadata_client(
                _NpmC, http=http, cache=cache, options=options),
            cargo_client=_registry_metadata_client(
                _CratesC, http=http, cache=cache, options=options),
            composer_client=_registry_metadata_client(
                _PackC, http=http, cache=cache, options=options),
            rubygems_client=_registry_metadata_client(
                _GemC, http=http, cache=cache, options=options),
            maven_client=_registry_metadata_client(
                _MvnC, http=http, cache=cache, options=options),
            nuget_client=_registry_metadata_client(
                _NgC, http=http, cache=cache, options=options),
        )
        from .transitive_drop.adapter import to_supply_chain_findings
        td_sc = to_supply_chain_findings(drop_findings)
        supply_chain_findings.extend(td_sc)
        progress.done(
            f"{len(drop_findings)} parent-bump remediation(s)"
        )

    # 7a. Apply operator suppression overlay (`.raptor-sca-suppress.yml`).
    #     The overlay ships in the scanned tree, so it is only honoured
    #     on repo-trusted runs — otherwise a hostile target could ship
    #     an overlay that suppresses its own findings.
    suppressed_total = 0
    if options.enable_suppressions:
        overlay_path = target / _suppressions.SUPPRESS_FILENAME
        # Trust gate BEFORE the read — "ignored when untrusted" must
        # mean "never read": loading first handed a hostile repo the
        # full read+parse of an arbitrary committed file with zero
        # trust granted (mirror of the license-policy lane above).
        # ``is_symlink() or exists()`` so a dangling-symlink overlay
        # still triggers the notice instead of silently vanishing.
        entries: list[_suppressions.SuppressionEntry] = []
        if ((overlay_path.is_symlink() or overlay_path.exists())
                and not options.trust_repo):
            logger.warning(
                "sca.pipeline: suppression overlay present but not "
                "trusted — %s ignored (not read); set the project "
                "`config` trust marker or pass --trust-repo",
                _suppressions.SUPPRESS_FILENAME,
            )
            progress.flash(
                "SUPPRESS", "untrusted overlay ignored (not read)",
            )
        else:
            # Scan-root context: a TRUSTED run honours an overlay
            # symlink whose resolved target stays inside the tree
            # (monorepo shared-config layouts) — same containment
            # discipline the manifest readers use; out-of-tree
            # targets stay refused by the no-follow reader.
            with scan_root_context(target):
                entries = _suppressions.load(overlay_path)
        if entries:
            finding_sets = (vuln_findings, hygiene_findings,
                             supply_chain_findings, license_findings)
            # Apply entry-by-entry so the per-entry hit count is
            # loggable. ``apply_to_findings`` skips already-suppressed
            # findings, so iterating preserves the first-match-wins
            # semantics of the single batched call.
            for entry in entries:
                hit = sum(_suppressions.apply_to_findings(fs, [entry])
                          for fs in finding_sets)
                suppressed_total += hit
                logger.info(
                    "sca.pipeline: suppression entry %s suppressed "
                    "%d finding(s)", _suppression_entry_label(entry), hit,
                )
            logger.info(
                "sca.pipeline: %d finding(s) suppressed by %s",
                suppressed_total, _suppressions.SUPPRESS_FILENAME,
            )

    # 8. LLM behavioural review + triage (best-effort; degrades to
    #    mechanical-only when no LLM is available).
    llm_reviews_run = 0
    llm_reviews_failed = 0
    triage_run = False
    llm_cost = 0.0

    if options.enable_llm_review and not options.offline:
        progress.stage("llm-review")
        llm_reviews_run, llm_reviews_failed, llm_cost = _run_llm_stages(
            supply_chain_findings=supply_chain_findings,
            vuln_findings=vuln_findings,
            hygiene_findings=hygiene_findings,
            canonical=canonical,
            http=http,
            options=options,
            output_dir=output_dir,
            target=target,
        )
        progress.done(
            f"{llm_reviews_run} runs · ${llm_cost:.2f}"
            + (f" · {llm_reviews_failed} failed"
                if llm_reviews_failed else "")
        )

    if options.enable_triage and not options.offline:
        progress.stage("triage")
        triage_run, triage_cost = _run_triage(
            vuln_findings=vuln_findings,
            hygiene_findings=hygiene_findings,
            supply_chain_findings=supply_chain_findings,
            output_dir=output_dir,
        )
        llm_cost += triage_cost
        progress.done(f"${triage_cost:.2f}")

    # 8b. LLM upgrade-impact analysis — for vuln findings with a known
    #     fixed_version, classify whether the bump will break the project.
    if options.enable_impact_analysis and not options.offline:
        progress.stage("impact-analysis")
        impact_cost = _run_upgrade_impact(
            vuln_findings=vuln_findings,
            canonical=canonical,
            target=target,
            output_dir=output_dir,
        )
        llm_cost += impact_cost
        progress.done(f"${impact_cost:.2f}")

    # 9. Write artefacts.
    progress.stage("emit")
    # Project-level license: what the root manifest declares for the
    # scanned project itself. Belongs on the SBOM metadata/root
    # component and the report header — never on dep rows (those get
    # registry-enriched licenses or stay None).
    from .license import detect_project_license
    project_license = detect_project_license(options.sbom_source_root or target) if options.sbom_input is None or options.sbom_source_root is not None else None
    findings_path = output_dir / "findings.json"
    report_path = output_dir / "report.md"
    write_findings_json(
        findings_path,
        vuln_findings=vuln_findings,
        hygiene_findings=hygiene_findings,
        supply_chain_findings=supply_chain_findings,
        license_findings=license_findings,
        scan_health=scan_health,
    )
    try:
        from core.understand_graph import ingest_sca_evidence
        ingest_sca_evidence(output_dir, str(target))
    except Exception:  # noqa: BLE001 — JSON output remains authoritative
        logger.warning("SCA graph enrichment skipped", exc_info=True)
    sbom_path = output_dir / "sbom.cdx.json"
    write_sbom_json(
        sbom_path,
        deps=joined,
        vuln_findings=vuln_findings,
        target_name=target.name,
        image_fingerprints=image_fingerprints or None,
        project_license=project_license,
        source_bom=imported_bom if imported_bom is not None and imported_bom.format == "CycloneDX" else None,
    )

    # SPDX input always keeps its full inventory in SPDX output. CycloneDX
    # remains the scan/VEX projection; it cannot represent all SPDX evidence.
    spdx_source = imported_bom if imported_bom is not None and imported_bom.format == "SPDX" else None
    if spdx_source is not None:
        from core.run.gaps import record_analysis_gap
        record_analysis_gap(output_dir, file_path=str(options.sbom_input),
                            reason="sbom_format_projection", tool="sca",
                            detail="CycloneDX output contains the scan projection; full imported inventory and evidence remain in sbom.spdx.json")
    if options.emit_spdx_sbom or spdx_source is not None:
        if imported_bom is not None and spdx_source is None:
            record_analysis_gap(output_dir, file_path=str(options.sbom_input),
                                reason="sbom_format_projection", tool="sca",
                                detail="SPDX output contains the scan projection; full imported inventory and evidence remain in CycloneDX output")
        from .sbom_spdx import write_sbom_spdx_json
        write_sbom_spdx_json(
            output_dir / "sbom.spdx.json",
            deps=joined,
            target_name=target.name,
            project_license=project_license,
            source_bom=spdx_source,
        )

    # Bind positive query coverage to the exact emitted artifacts. Verification
    # must distinguish a checked empty result from missing or failed lookups.
    from .sbom_inventory.advisory_coverage import write_coverage
    coverage_artifacts = {"findings.json": findings_path, "sbom.cdx.json": sbom_path}
    if options.emit_spdx_sbom or spdx_source is not None:
        coverage_artifacts["sbom.spdx.json"] = output_dir / "sbom.spdx.json"
    receipt = write_coverage(output_dir / "advisory-coverage.json", canonical, osv_client,
                   osv_results, coverage_artifacts)

    # Iterate persisted, suppression-overlaid rows without buffering JSON text
    # or the complete findings array alongside the in-memory domain models.
    from .finding_stream import FindingsFile
    from .kinds import MAX_SELF_FINDINGS_BYTES
    rows = FindingsFile(findings_path, max_bytes=MAX_SELF_FINDINGS_BYTES)
    sarif_path = output_dir / "findings.sarif"
    write_sarif(sarif_path, target=target, rows=rows)

    # One structured builder owns every report format; existing finding/SARIF
    # and SBOM serializers remain domain-owned and unchanged.
    reporting = None
    sbom_summary = {}
    try:
        from .reporting import build_sca_document
        from core.reporting.service import complete_reporting
        report_context, report_document = build_sca_document(
            rows=rows, target=target, output_dir=output_dir, deps_analysed=len(joined),
            parse_failures=parse_failures, project_license=project_license,
            cache_hits=cache.hits, cache_misses=cache.misses,
            cache_evictions=cache.memo_evictions,
        )
        report_context.artifacts.extend({"path": str(path)} for path in [
            *coverage_artifacts.values(), output_dir / "advisory-coverage.json", output_dir / "scan-summary.json", sarif_path,
            *([options.sbom_input] if options.sbom_input is not None else []),
        ])
        try:
            from .sbom_inventory.reporting import attach_sca_inventory
            inventory_path = output_dir / "sbom.spdx.json" if spdx_source is not None else sbom_path
            attach_sca_inventory(report_context, report_document, inventory_path)
            sbom_capture = report_context.extensions["raptor.sbom"]
            sbom_summary = {**sbom_capture["summary"], "notice_verification": sbom_capture["notice_verification"]}
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            report_context.diagnostics.append("SBOM reporting capture unavailable (" + type(exc).__name__ + "); native SBOM retained")
            report_document.snapshot_id = report_context.snapshot_id
            report_document.diagnostics = list(report_context.diagnostics)
        reporting = complete_reporting(report_context, output_dir, stem="report", options=report_options,
                                       document=report_document)
        if reporting.publication and reporting.publication.outputs:
            report_path = Path(reporting.publication.outputs.get("markdown") or next(iter(reporting.publication.outputs.values())))
    except (OSError, ValueError, TypeError) as exc:
        logger.warning("SCA report capture unavailable (%s); analysis artifacts retained", type(exc).__name__)

    # 9. Best-effort coverage record: files examined = manifests +
    #    reachability evidence (sources that genuinely informed verdicts).
    _maybe_write_coverage(
        output_dir, target, manifests,
        vuln_findings=vuln_findings,
        supply_chain_findings=supply_chain_findings,
        options=options,
    )
    total = (len(vuln_findings) + len(hygiene_findings)
              + len(supply_chain_findings) + len(license_findings))
    progress.done("findings.json · sbom · sarif · " + ("reports" if report_options.enabled else "full reports disabled"))
    # Surface cache hits/misses so a run shows dedup working at a glance —
    # a project scanned after others that share deps (or a warm cross-run
    # cache) reports mostly hits; a host that keeps missing stands out.
    progress.end(f"{len(vuln_findings)} vuln · {kev_count} KEV "
                  f"· {total} findings total "
                  f"· cache {cache.hits} hit/{cache.misses} miss")

    if offline_db is not None and resource_stack is None:
        offline_db.close()

    from .scan_observability import completion_summary
    from core.json import save_json
    scan_summary = completion_summary(coverage=query_coverage, parse_failures=parse_failures,
                                      health=scan_health, progress=progress, receipt=receipt)
    scan_summary["scope_exclusions"] = imported_bom.coverage_gaps if imported_bom else []
    save_json(output_dir / "scan-summary.json", scan_summary, stream=True)

    eco_breakdown: dict[str, int] = {}
    for f in vuln_findings:
        eco = f.dependency.ecosystem or "?"
        eco_breakdown[eco] = eco_breakdown.get(eco, 0) + 1

    return RunResult(
        target=target,
        output_dir=output_dir,
        findings_path=findings_path,
        report_path=report_path,
        sbom_path=sbom_path,
        sarif_path=sarif_path,
        deps_analysed=len(joined),
        vuln_findings=len(vuln_findings),
        eco_breakdown=eco_breakdown,
        hygiene_findings=len(hygiene_findings),
        supply_chain_findings=len(supply_chain_findings),
        license_findings=len(license_findings),
        suppressed_findings=suppressed_total,
        transitive_statuses=transitive_statuses,
        transitive_added=sum(s.deps_added for s in transitive_statuses),
        in_kev=sum(1 for f in vuln_findings
                   if f.in_kev and not f.suppressed),
        cache_hits=cache.hits,
        cache_misses=cache.misses,
        llm_reviews_run=llm_reviews_run,
        llm_reviews_failed=llm_reviews_failed,
        triage_run=triage_run,
        llm_cost=llm_cost,
        parse_failures=list(parse_failures),
        scan_summary=scan_summary,
        report_outputs=reporting.publication.outputs if reporting and reporting.publication else {},
        sbom_summary=sbom_summary,
    )


# ---------------------------------------------------------------------------
# LLM stages
# ---------------------------------------------------------------------------

def _run_llm_stages(
    *,
    supply_chain_findings,
    vuln_findings,
    hygiene_findings,
    canonical,
    http,
    options,
    output_dir,
    target,
) -> tuple:
    """Run LLM review stages.  Returns (reviews_run, reviews_failed, cost)."""
    from .llm import get_llm_client

    client = get_llm_client()
    if client is None:
        logger.info("sca.pipeline: LLM unavailable — skipping review stages")
        return (0, 0, 0.0)

    reviews_run = 0
    reviews_failed = 0
    cost = 0.0

    # Install-hook review: enrich existing mechanical findings.
    try:
        from .llm.install_hook_review import review_install_hooks
        before = len([f for f in supply_chain_findings
                      if f.evidence.get("llm_verdict")])
        review_install_hooks(client, supply_chain_findings)
        after = len([f for f in supply_chain_findings
                     if f.evidence.get("llm_verdict")])
        enriched = after - before
        reviews_run += enriched
        logger.info("sca.pipeline: LLM install-hook review enriched %d finding(s)",
                     enriched)
    except Exception:
        reviews_failed += 1
        logger.warning("sca.pipeline: install-hook LLM review failed",
                        exc_info=True)

    # Maintainer-trust review: for deps with maintainer-churn findings
    # or when --review-maintainers is set.
    try:
        _run_maintainer_review(
            client, supply_chain_findings, canonical, http, options,
        )
    except Exception:
        reviews_failed += 1
        logger.warning("sca.pipeline: maintainer-trust LLM review failed",
                        exc_info=True)

    # Slopsquat verdict: opt-in via --review-slopsquats. Attaches
    # an LLM verdict to every ``slopsquat_suspect`` finding (no
    # finding mutation otherwise — the mechanical heuristic +
    # co-occurrence escalation drove the severity).
    if options.review_slopsquats:
        try:
            _run_slopsquat_review(
                client, supply_chain_findings, canonical, http, options,
                target=target,
            )
        except Exception:
            reviews_failed += 1
            logger.warning("sca.pipeline: slopsquat LLM review failed",
                            exc_info=True)

    # Version-diff review: compare against previous run's dep versions.
    try:
        vd_count = _run_version_diff_review(
            client, canonical, supply_chain_findings, http, output_dir,
        )
        reviews_run += vd_count
    except (PermissionError, FileNotFoundError, OSError) as e:
        # OS-level failures during prior-run lookup aren't LLM
        # failures — log distinctly so operators don't think the
        # model errored.
        logger.warning(
            "sca.pipeline: version-diff stage skipped — couldn't "
            "scan output_dir parent for prior runs: %s", e,
        )
    except Exception:
        reviews_failed += 1
        logger.warning("sca.pipeline: version-diff LLM review failed",
                        exc_info=True)

    # Binary-in-tests review: judge whether test binaries are plausible.
    try:
        from .llm.binary_in_tests_review import review_binary_in_tests
        bin_before = len([f for f in supply_chain_findings
                          if f.evidence.get("llm_binary_verdict")])
        review_binary_in_tests(client, supply_chain_findings, target)
        bin_after = len([f for f in supply_chain_findings
                         if f.evidence.get("llm_binary_verdict")])
        reviews_run += (bin_after - bin_before)
    except Exception:
        reviews_failed += 1
        logger.warning("sca.pipeline: binary-in-tests LLM review failed",
                        exc_info=True)

    # Cost accounting from the client.
    try:
        cost = client.total_cost
    except Exception as e:  # noqa: BLE001
        logger.debug("cost tracking failed: %s", e)

    # SAGE: store supply-chain outcomes for cross-run learning
    try:
        from core.sage.hooks import store_sca_outcomes

        sca_outcomes = []
        for f in supply_chain_findings:
            if not f.evidence.get("llm_verdict"):
                continue
            if f.evidence.get("sage_short_circuit"):
                # This verdict came FROM SAGE recall, not from a fresh
                # review — re-storing it as a new malicious_confirmed
                # fact would corroborate the row with itself, making
                # the recalled verdict durable and self-reinforcing.
                # The originating row already exists; skip the re-store.
                continue
            sca_outcomes.append({
                "package_name": f.dependency.name,
                "ecosystem": f.dependency.ecosystem,
                "version": f.dependency.version or "",
                "kind": f.kind,
                "verdict": (
                    "malicious_confirmed"
                    if f.evidence.get("llm_verdict") == "malicious"
                    else "suspect"
                ),
                "severity": str(getattr(f.severity, "value", f.severity)),
                "detail": f.detail[:200],
                "llm_summary": f.evidence.get("llm_summary", ""),
            })
        if sca_outcomes:
            store_sca_outcomes(repo_path=str(target), outcomes=sca_outcomes)
    except Exception:
        logger.debug("sca.pipeline: SAGE store skipped", exc_info=True)

    return (reviews_run, reviews_failed, cost)


def _run_maintainer_review(client, supply_chain_findings, canonical, http, options) -> None:
    """Run maintainer-trust LLM review on flagged deps."""
    from .llm.maintainer_trust import assess_maintainer_trust

    # Identify deps that triggered maintainer-related mechanical findings.
    flagged_keys = set()
    for f in supply_chain_findings:
        if f.kind in ("maintainer_change", "maintainer_account_change",
                       "recent_publish", "version_publish",
                       "low_bus_factor"):
            flagged_keys.add(f.dependency.key())

    if not flagged_keys and not options.review_maintainers:
        return

    # When --review-maintainers, review all direct deps.
    deps_to_review = [dep for dep in canonical if dep.direct and (options.review_maintainers
                            or dep.key() in flagged_keys)]

    if not deps_to_review:
        return

    # Build metadata from registry clients.
    from core.json import JsonCache

    from . import sca_cache_root
    from .registries.npm import NpmClient
    from .registries.pypi import PyPIClient

    # ``options.offline`` propagates to every client so the
    # maintainer-review path stops at the cache without falling
    # through to live PyPI / npm requests. Pre-fix this site was
    # the largest --offline leak surfaced by Tier-6 E2E.
    # ``cache_root`` also honoured so the operator's ``--cache-root``
    # override reaches this path (was previously hardcoded to
    # the default cache root).
    cache = JsonCache(
        root=options.cache_root or sca_cache_root(),
    )
    pypi = _registry_metadata_client(
        PyPIClient, http=http, cache=cache, options=options)
    npm = _registry_metadata_client(
        NpmClient, http=http, cache=cache, options=options)

    from .llm.registry_view import build_registry_view

    for dep in deps_to_review[:20]:
        meta = {}
        try:
            # Raw registry documents (PyPI JSON / npm packument) carry
            # none of the keys the renderer contract reads — project
            # them through the seam constructor so the trust prompt
            # actually sees maintainers / publish history / repo.
            if dep.ecosystem == "PyPI":
                meta = build_registry_view(
                    dep.ecosystem, pypi.get_metadata(dep.name),
                )
            elif dep.ecosystem == "npm":
                meta = build_registry_view(
                    dep.ecosystem, npm.get_metadata(dep.name),
                )
            else:
                continue
        except Exception as e:  # noqa: BLE001
            logger.debug("registry metadata fetch failed for %s: %s", dep.name, e)
            continue

        verdict = assess_maintainer_trust(client, dep, meta)
        if verdict is None:
            continue

        # Attach trust assessment to the finding's evidence.
        for f in supply_chain_findings:
            if f.dependency.key() == dep.key():
                f.evidence["llm_trust_level"] = verdict.trust_level
                f.evidence["llm_trust_summary"] = verdict.summary
                f.evidence["llm_trust_concerns"] = list(verdict.concerns)

    logger.info("sca.pipeline: LLM maintainer-trust reviewed %d dep(s)",
                 len(deps_to_review))


def _run_slopsquat_review(
    client, supply_chain_findings, _canonical, http, options, target=None,
) -> None:
    """Run LLM slopsquat verdict on every ``slopsquat_suspect``
    finding. Attaches the verdict to the finding's evidence;
    severity is left alone (the mechanical heuristic +
    co-occurrence escalation set it already)."""
    from .llm.slopsquat_verdict import assess_slopsquat

    suspect_findings = [
        f for f in supply_chain_findings
        if f.kind == "slopsquat_suspect"
    ]
    if not suspect_findings:
        return

    # SAGE: recall prior SCA verdicts — short-circuit confirmed packages
    sage_confirmed = set()
    if target:
        # Best-effort recall — SAGE being absent must never block the
        # slopsquat review. recall_context_for_sca self-catches all
        # transport/service failures (returns []), so only a partial
        # install's import can legitimately fail here; anything else
        # is a wiring bug and must propagate.
        with contextlib.suppress(ImportError):
            from core.sage.hooks import (
                parse_verified_sca_fields,
                recall_context_for_sca,
            )
            dep_names = [f.dependency.name for f in suspect_findings[:10]]
            ecosystems = list({f.dependency.ecosystem for f in suspect_findings
                              if f.dependency.ecosystem})
            prior = recall_context_for_sca(
                repo_path=str(target),
                ecosystems=ecosystems,
                dep_names=dep_names,
            )
            # Short-circuit on the AUTHENTICATED decision fields only —
            # never on substring matches over the row prose. The prose
            # carries LLM summary text (prompt-injectable via hostile
            # package metadata) and detail strings that legitimately
            # name the imitated package: a validly MAC'd suspect row
            # whose summary says "malicious_confirmed <victim>" must
            # not mint a 0.98 confirmed verdict for the victim.
            confirmed_keys = set()
            for row in prior:
                fields = parse_verified_sca_fields(row)
                if fields and fields.get("verdict") == "malicious_confirmed":
                    confirmed_keys.add(
                        (fields.get("eco", ""), fields.get("name", "")),
                    )
            for f in suspect_findings:
                dep = f.dependency
                # Mirror store-time _sanitise_delim ('|' stripped) so
                # equality compares like with like.
                key = (
                    str(dep.ecosystem or "").replace("|", ""),
                    str(dep.name or "").replace("|", ""),
                )
                if key in confirmed_keys:
                    # Keyed on (ecosystem, name): two same-named
                    # suspects in different ecosystems must not share
                    # a confirmation.
                    sage_confirmed.add(key)

    # Build registry-client lookups for the deps we want to
    # review. Same offline-honouring pattern as
    # ``_run_maintainer_review``.
    from core.json import JsonCache

    from . import sca_cache_root
    from .registries.npm import NpmClient
    from .registries.pypi import PyPIClient

    cache = JsonCache(
        root=options.cache_root or sca_cache_root(),
    )
    pypi = _registry_metadata_client(
        PyPIClient, http=http, cache=cache, options=options)
    npm = _registry_metadata_client(
        NpmClient, http=http, cache=cache, options=options)

    # Cap at 20 to bound LLM cost — the same cap
    # ``_run_maintainer_review`` uses. An operator seeing >20
    # slopsquat suspects has bigger problems than getting the
    # LLM verdict on the trailing rows.
    reviewed = 0
    sage_short_circuited = 0
    for f in suspect_findings[:20]:
        dep = f.dependency

        # SAGE short-circuit: skip LLM if this package is already
        # confirmed malicious from a prior run. Same (eco, name) key
        # shape (and '|' strip) as the recall stage above.
        _sc_key = (
            str(dep.ecosystem or "").replace("|", ""),
            str(dep.name or "").replace("|", ""),
        )
        if _sc_key in sage_confirmed:
            existing_evidence = dict(f.evidence)
            existing_evidence["llm_verdict"] = "malicious"
            existing_evidence["llm_confidence"] = 0.98
            existing_evidence["llm_summary"] = (
                "Previously confirmed malicious (recalled from SAGE memory)."
            )
            existing_evidence["sage_short_circuit"] = True
            f.evidence = existing_evidence
            reviewed += 1
            sage_short_circuited += 1
            continue

        meta: dict[str, Any] = {}
        try:
            # Project the raw registry document through the renderer-
            # contract constructor (see the maintainer-trust stage).
            from .llm.registry_view import build_registry_view

            if dep.ecosystem == "PyPI":
                meta = build_registry_view(
                    dep.ecosystem, pypi.get_metadata(dep.name),
                )
            elif dep.ecosystem == "npm":
                meta = build_registry_view(
                    dep.ecosystem, npm.get_metadata(dep.name),
                )
            else:
                # Other ecosystems don't have client metadata
                # wired today — skip the LLM call rather than
                # invoke without registry context.
                continue
        except Exception as e:  # noqa: BLE001
            logger.debug("registry metadata fetch failed for %s: %s", dep.name, e)
            continue

        reasons = list(f.evidence.get("reasons") or [])
        score = float(f.evidence.get("score") or 0.0)
        suspected_root = f.evidence.get("suspected_root")
        verdict = assess_slopsquat(
            client, dep, reasons, score, suspected_root, meta,
        )
        if verdict is None:
            continue

        # Attach verdict to the finding's evidence. The verdict
        # is INFORMATIONAL — we don't downgrade or upgrade
        # severity based on it (the heuristic + registry
        # co-occurrence already decided that). The operator
        # gets the narrative pointer for manual triage.
        existing_evidence = dict(f.evidence)
        existing_evidence["llm_verdict"] = verdict.verdict
        existing_evidence["llm_confidence"] = verdict.confidence
        existing_evidence["llm_summary"] = verdict.summary
        existing_evidence["llm_concerns"] = list(verdict.concerns)
        f.evidence = existing_evidence
        reviewed += 1

    if sage_short_circuited:
        logger.info(
            "sca.pipeline: SAGE short-circuited %d suspect(s) from prior memory",
            sage_short_circuited,
        )
    logger.info(
        "sca.pipeline: LLM slopsquat-verdict reviewed %d suspect(s)",
        reviewed,
    )


def _run_version_diff_review(client, canonical, supply_chain_findings, http, output_dir):
    """Run LLM version-diff review on deps that changed since the last run.

    Looks for a ``previous-deps.json`` in the output directory's sibling
    (project-aware) or skips gracefully.  Returns count of enriched findings.
    """

    from .llm.version_diff_review import review_version_diff

    prev_path = _find_previous_deps(output_dir)
    if prev_path is None:
        logger.debug("sca.pipeline: no previous deps found — skipping version-diff review")
        return 0

    prev_deps: dict[tuple[str, str], str] = {}
    try:
        from core.json import load_json as _load_json

        from .kinds import MAX_FINDINGS_BYTES as _MAX_FINDINGS
        # Byte-budgeted: ``output_dir`` can be pointed at another
        # run's (or any) directory, so the previous-deps read must not
        # be an unbounded-slurp primitive.
        rows = _load_json(prev_path, strict=True, max_bytes=_MAX_FINDINGS)
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            # findings.json nests ecosystem/name/version under the
            # "sca" extension block (see findings._vuln_finding_to_row);
            # top-level keys are tolerated for older/foreign row shapes.
            sca_block = row.get("sca")
            src = sca_block if isinstance(sca_block, dict) else row
            name = src.get("name") or row.get("name") or ""
            if not name:
                continue
            ecosystem = src.get("ecosystem") or row.get("ecosystem") or ""
            version = src.get("version") or row.get("version") or ""
            prev_deps[(ecosystem, name)] = version
    except Exception:
        logger.debug("sca.pipeline: failed to parse previous deps", exc_info=True)
        return 0

    if not prev_deps:
        return 0

    count = 0
    for dep in canonical[:30]:
        key = (dep.ecosystem, dep.name)
        old_version = prev_deps.get(key)
        if old_version is None or old_version == (dep.version or ""):
            continue

        old_dep = Dependency(
            name=dep.name,
            ecosystem=dep.ecosystem,
            version=old_version,
            declared_in=dep.declared_in,
            scope=dep.scope,
            is_lockfile=dep.is_lockfile,
            pin_style=dep.pin_style,
            direct=dep.direct,
            purl=dep.purl,
            parser_confidence=dep.parser_confidence,
            source_kind=dep.source_kind,
        )

        reviewed = review_version_diff(client, old_dep, dep, http)
        if reviewed is None:
            continue
        verdict, sink_changes = reviewed

        for f in supply_chain_findings:
            if f.dependency.key() == dep.key():
                f.evidence["llm_version_diff_verdict"] = verdict.verdict
                f.evidence["llm_version_diff_summary"] = verdict.summary
                if verdict.anomalies:
                    f.evidence["llm_version_diff_anomalies"] = [
                        a.model_dump() for a in verdict.anomalies
                    ]
                if sink_changes:
                    f.evidence["version_diff_sink_changes"] = sink_changes
        count += 1

    logger.info("sca.pipeline: LLM version-diff reviewed %d dep(s)", count)
    return count


def _find_previous_deps(output_dir: Path) -> Path | None:
    """Locate the most recent sibling run's findings.json to extract
    dep versions.

    Tolerates ``PermissionError`` on individual sibling dirs — when
    ``output_dir`` lives under a shared root like ``/tmp/`` (operator
    passed ``--out /tmp/sca-...``), other dirs in the parent (e.g.
    root-owned ``systemd-private-...`` dirs) can't be stat'd by the
    SCA process, and a single un-readable sibling shouldn't abort
    the whole version-diff stage.
    """
    parent = output_dir.parent  # e.g., projects/<name>/runs/ or out/
    try:
        if not parent.is_dir():
            return None
    except PermissionError:
        return None
    candidates = []
    try:
        siblings = list(parent.iterdir())
    except PermissionError:
        return None
    own_target = None
    try:
        from core.run.metadata import load_run_metadata
        _meta = load_run_metadata(output_dir)
        own_target = (_meta or {}).get("target_path")             if isinstance(_meta, dict) else None
    except Exception:  # noqa: BLE001 — gate degrades to legacy
        own_target = None
    for sibling in siblings:
        if sibling == output_dir:
            continue
        try:
            if not sibling.is_dir():
                continue
            # Recorded-target + in-flight gates: the pre-fix
            # newest-mtime pick fed another target's (or a neighbour
            # session's HALF-WRITTEN) dependency list into the LLM
            # version-diff as "previous versions".
            try:
                from core.run.metadata import load_run_metadata
                smeta = load_run_metadata(sibling)
                if isinstance(smeta, dict):
                    if smeta.get("status") == "running":
                        continue
                    rec = smeta.get("target_path")
                    if own_target and rec and                             Path(rec).resolve() != Path(own_target).resolve():
                        continue
            except Exception:  # noqa: BLE001 — admit (legacy dirs)
                pass
            findings = sibling / "findings.json"
            if findings.exists():
                candidates.append(findings)
        except PermissionError:
            # Unreadable sibling (e.g. root-owned tmp dir) —
            # silently skip; logged at debug for diagnostics.
            logger.debug(
                "sca.pipeline: skipping unreadable sibling %s",
                sibling,
            )
            continue
    if not candidates:
        return None
    # Most recent by mtime — same PermissionError tolerance.
    def _mtime(p: Path) -> float:
        try:
            return p.stat().st_mtime
        except PermissionError:
            return 0.0
    candidates.sort(key=_mtime, reverse=True)
    return candidates[0]


def _run_triage(
    *,
    vuln_findings,
    hygiene_findings,
    supply_chain_findings,
    output_dir,
) -> tuple:
    """Run LLM triage.  Returns (ran: bool, cost: float)."""
    import json as _json_mod

    from .llm import get_llm_client
    from .llm.triage import triage_findings

    all_findings = vuln_findings + hygiene_findings + supply_chain_findings
    if not all_findings:
        return (False, 0.0)

    client = get_llm_client()
    if client is None:
        return (False, 0.0)

    from .findings import (
        _hygiene_finding_to_row,
        _supply_chain_finding_to_row,
        _vuln_finding_to_row,
    )
    rows = [_vuln_finding_to_row(f) for f in vuln_findings]
    rows.extend(_hygiene_finding_to_row(f) for f in hygiene_findings)
    rows.extend(_supply_chain_finding_to_row(f) for f in supply_chain_findings)

    parsed = [fr for fr in map(FindingRow.from_row, rows) if fr is not None]
    sca_rows = [fr.raw for fr in parsed if fr.is_sca]
    cross_rows = [fr.raw for fr in parsed if not fr.is_sca]

    result = triage_findings(client, sca_rows, cross_rows or None)
    if result is None:
        return (False, 0.0)

    # Write triage output.
    from ._atomic import atomic_write_text
    triage_path = output_dir / "triage.json"
    atomic_write_text(
        triage_path,
        _json_mod.dumps(result.model_dump(), indent=2, default=str),
    )
    logger.info("sca.pipeline: LLM triage ranked %d finding(s) → %s",
                 len(result.items), triage_path)

    cost = 0.0
    try:
        cost = client.total_cost
    except Exception as e:  # noqa: BLE001
        logger.debug("cost tracking failed: %s", e)

    return (True, cost)


# ---------------------------------------------------------------------------
# LLM inline-install review
# ---------------------------------------------------------------------------

_INLINE_SOURCE_KINDS = {"dockerfile", "devcontainer", "shell_script", "gha_workflow"}


def _run_llm_inline_review(
    *,
    manifests: list[Manifest],
    raw_deps: list[Dependency],
    target: Path,
) -> list[Dependency]:
    """Ask the LLM to find deps the mechanical parser missed in inline files.

    Returns new deps (``parser_confidence="low"``, ``source_kind="llm_inline_review"``).
    """
    from .llm import get_llm_client
    from .llm.inline_install_review import review_inline_installs

    client = get_llm_client()
    if client is None:
        logger.info("sca.pipeline: LLM unavailable — skipping inline-install review")
        return []

    inline_manifests = [m for m in manifests if m.ecosystem == "Inline"]
    if not inline_manifests:
        return []

    deps_by_file: dict[Path, list[Dependency]] = defaultdict(list)
    for d in raw_deps:
        if d.source_kind in _INLINE_SOURCE_KINDS:
            deps_by_file[d.declared_in].append(d)

    all_new: list[Dependency] = []
    for m in inline_manifests[:30]:
        # Bounded no-follow read — inline manifests come from the
        # scanned tree and this content is fed to the LLM reviewer;
        # a bare read_text was an unbounded-memory (and prompt-size)
        # primitive per file, up to the 30-file cap.
        from .parsers._safe_read import read_bounded as _read_bounded
        content = _read_bounded(m.path, follow_symlinks=False)
        if content is None:
            continue        # read_bounded logged the refusal
        if not content.strip():
            continue

        source_kind = _classify_inline_source(m.path)
        mechanical = deps_by_file.get(m.path, [])
        new = review_inline_installs(
            client, m.path, content, mechanical, source_kind,
        )
        all_new.extend(new)

    return all_new


# ---------------------------------------------------------------------------
# LLM upgrade-impact analysis
# ---------------------------------------------------------------------------

def _run_upgrade_impact(
    *,
    vuln_findings: list[VulnFinding],
    canonical: list[Dependency],
    target: Path,
    output_dir: Path,
) -> float:
    """Assess upgrade impact for vuln findings that have a known fix version.

    Writes ``upgrade-impact.json`` to the output directory.
    Returns LLM cost.
    """
    import json as _json_mod

    from .llm import get_llm_client
    from .llm.upgrade_impact_review import assess_upgrade_impact

    client = get_llm_client()
    if client is None:
        logger.info("sca.pipeline: LLM unavailable — skipping upgrade-impact")
        return 0.0

    dep_by_key = {d.key(): d for d in canonical}
    results = []
    # A dep with N advisories yields N findings for the same upgrade —
    # assess each (ecosystem, name, old, new) pair once and reuse the
    # verdict instead of repeating the full-tree grep + paid LLM call.
    assessed: dict[tuple[str, str, str, str], Any] = {}

    for vf in vuln_findings:
        if vf.suppressed:
            continue
        if not vf.fixed_version:
            continue
        dep = dep_by_key.get(vf.dependency.key())
        if dep is None:
            continue
        new_version = vf.fixed_version
        upgrade_key = (
            dep.ecosystem, dep.name, dep.version or "", new_version,
        )
        if upgrade_key in assessed:
            continue
        verdict = assess_upgrade_impact(
            client, dep, new_version, target,
        )
        assessed[upgrade_key] = verdict
        if verdict is None:
            continue
        results.append({
            "dep_key": vf.dependency.key(),
            "old_version": dep.version,
            "new_version": new_version,
            "verdict": verdict.verdict,
            "confidence": verdict.confidence,
            "breaking_changes": [bc.model_dump() for bc in verdict.breaking_changes],
            "summary": verdict.summary,
        })

    if results:
        from ._atomic import atomic_write_text
        atomic_write_text(
            output_dir / "upgrade-impact.json",
            _json_mod.dumps(results, indent=2),
        )
        logger.info("sca.pipeline: LLM upgrade-impact assessed %d dep(s)",
                     len(results))

    cost = 0.0
    try:
        cost = client.total_cost
    except Exception as e:  # noqa: BLE001
        logger.debug("cost tracking failed: %s", e)
    return cost


def _classify_inline_source(path: Path) -> str:
    """Map a file path to the inline source_kind expected by the LLM reviewer.

    Delegates to the same file-shape predicates the inline-install parser
    registry dispatches on, so classification always agrees with the
    parser that produced the manifest. A loose substring match here once
    diverged: ``deploy-dockerfile.sh`` classified as ``dockerfile`` even
    though the ``.sh`` parser had parsed it.
    """
    from .parsers.inline_installs import (
        _is_devcontainer_json,
        _is_dockerfile,
        _is_gha_workflow,
        _is_shell_script,
    )
    if _is_dockerfile(path):
        return "dockerfile"
    if _is_devcontainer_json(path):
        return "devcontainer"
    if _is_shell_script(path):
        return "shell_script"
    if _is_gha_workflow(path):
        return "gha_workflow"
    return "shell_script"


# ---------------------------------------------------------------------------
# Canonicalisation
# ---------------------------------------------------------------------------

def _maybe_write_coverage(
    output_dir: Path,
    target: Path,
    manifests: list[Manifest],
    *,
    vuln_findings: list[VulnFinding],
    supply_chain_findings: Sequence = (),
    options: RunOptions | None = None,
) -> None:
    """Emit ``coverage-sca.json`` listing every file that materially
    influenced the run. Best-effort: missing core.coverage module is fine.
    """
    if not _HAS_COVERAGE:
        return
    from datetime import datetime, timezone

    files: set[str] = set()
    for m in manifests:
        files.add(_relpath(m.path, target))
    for f in vuln_findings:
        for evidence in f.reachability.evidence:
            head = evidence.split(":", 1)[0].split(" ", 1)[0]
            if head:
                files.add(head)
    for sc in supply_chain_findings:
        ev = sc.evidence if hasattr(sc, "evidence") else {}
        for key in ("file", "path", "pth_path"):
            val = ev.get(key) if isinstance(ev, dict) else None
            if isinstance(val, str) and val:
                files.add(_relpath(Path(val), target) if "/" in val else val)
    if not files:
        return

    rules: list[str] = ["osv", "hygiene"]
    if options:
        if options.enable_kev:
            rules.append("kev")
        if options.enable_epss:
            rules.append("epss")
        if options.enable_reachability:
            rules.append("reachability")
        if options.enable_supply_chain:
            rules.append("supply_chain")
        if options.enable_llm_review:
            rules.append("llm_review")
        if options.enable_triage:
            rules.append("llm_triage")

    record: dict[str, Any] = {
        "tool": "sca",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "files_examined": sorted(files),
        "rules_applied": sorted(rules),
    }
    try:
        _coverage_write_record(output_dir, record, tool_name="sca")
    except Exception:
        logger.debug(
            "sca.pipeline: coverage record write failed", exc_info=True,
        )


def _relpath(path: Path, target: Path) -> str:
    try:
        return str(path.relative_to(target))
    except ValueError:
        return str(path)


_PLACEHOLDER_VERSION_RE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?")


def _is_placeholder_version(version: str) -> bool:
    """True when a declared version still contains an unexpanded
    variable reference (``${FOO_VERSION}`` / ``$FOO_VERSION`` from a
    Dockerfile RUN line or shell script) rather than a concrete
    version string."""
    return bool(_PLACEHOLDER_VERSION_RE.search(version))


def select_canonical_for_osv(
    deps: Iterable[Dependency],
) -> list[Dependency]:
    """Pick the most authoritative dep row per ``(ecosystem, name, version)``.

    Rules:
    - Lockfile rows are preferred over manifest rows: the resolved
      version is what's actually installed.
    - When multiple lockfile rows exist with *different* versions for
      the same ``(ecosystem, name)`` (e.g., npm hoists multiple copies),
      keep both — they're independent installs.
    - When only manifest rows exist for a name, keep every *distinct*
      declared version (best-effort; loose pins may produce false
      positives, callers should treat those as candidates). Two
      manifests declaring different versions are independent claims —
      dropping one would silently skip its OSV query and could hide a
      vulnerable declared version.
    - Exception: a manifest "version" that is an unexpanded variable
      reference (``black==${BLACK_VERSION}`` scanned literally from a
      Dockerfile RUN line) is not a distinct declaration — when any
      concrete version exists for the name, the placeholder row is the
      same declaration seen pre-expansion and is dropped. Only when
      every row is a placeholder does one survive, so the dep still
      surfaces at all.
    - When no row carries a version but one carries a corridor bound
      (``version_floor`` / ``version_ceiling`` from a range pin like
      ``pkg<2.0``), keep the first such row — the OSV client resolves
      corridor deps via a whole-package query plus an
      admissible-range filter.
    - Remaining versionless rows are dropped — with neither a
      concrete version nor a corridor there is nothing to match
      advisories against.

    Output preserves first-seen order for stable test output.
    """
    by_name: dict[tuple[str, str], list[Dependency]] = defaultdict(list)
    order: list[tuple[str, str]] = []
    for d in deps:
        key = (d.ecosystem, d.name)
        if key not in by_name:
            order.append(key)
        by_name[key].append(d)

    out: list[Dependency] = []
    kept_by_version: dict[tuple[str, str, str], Dependency] = {}

    def _keep(triple: tuple[str, str, str], r: Dependency) -> None:
        kept = kept_by_version.get(triple)
        if kept is not None:
            if kept.source_kind == r.source_kind == "sbom_import":
                # Keep the most exposed scan context while the retained BOM
                # preserves every occurrence and its original graph edges.
                kept.direct = kept.direct or r.direct
                depths = [depth for depth in (kept.transitive_depth, r.transitive_depth)
                          if depth is not None]
                kept.transitive_depth = 0 if kept.direct else min(depths, default=None)
                rank = {"main": 0, "peer": 0, "build": 1, "optional": 1,
                        "dev": 1, "test": 1, "excluded": 2}
                if rank.get(r.scope, 1) < rank.get(kept.scope, 1):
                    kept.scope = r.scope
            # Collapsed duplicate. Don't lose the npm-alias spelling to
            # first-seen order: a manifest declaring the package both
            # plain and aliased ("lodash" + "my-lodash": "npm:lodash@…")
            # must keep the alias on the canonical row, or the fix
            # path can't rewrite the aliased declaration.
            if kept.alias_name is None and r.alias_name is not None:
                kept.alias_name = r.alias_name
            return
        kept_by_version[triple] = r
        out.append(r)

    for key in order:
        rows = by_name[key]
        lockfile_versions = [r for r in rows
                             if r.is_lockfile and r.version is not None]
        if lockfile_versions:
            for r in lockfile_versions:
                _keep((key[0], key[1], r.version or ""), r)
            continue
        manifest_versions = [r for r in rows
                             if not r.is_lockfile and r.version is not None]
        if manifest_versions:
            resolved = [r for r in manifest_versions
                        if not _is_placeholder_version(r.version or "")]
            keep = resolved if resolved else manifest_versions[:1]
            for r in keep:
                _keep((key[0], key[1], r.version or ""), r)
            continue
        corridor_rows = [
            r for r in rows
            if r.version_floor is not None or r.version_ceiling is not None
        ]
        if corridor_rows:
            _keep((key[0], key[1], ""), corridor_rows[0])
    return out


__all__ = ["RunOptions", "RunResult", "run_sca", "select_canonical_for_osv"]
