"""Module-level reachability — orchestrator + per-language scanners.

Public entry: ``scan(target, deps)`` returns a ``Dict[dep_key,
Reachability]`` where ``dep_key`` is ``Dependency.key()``. The pipeline
threads this map into ``findings.build_vuln_findings`` so each
``VulnFinding`` carries a verdict + evidence lines.

Python (AST-based), npm (regex sweep), Cargo, Go, Maven, RubyGems,
NuGet, Composer all covered. Ecosystems without a handler return
``not_evaluated`` so the reporter can be honest about the gap.

**Tier-3 escalation (PyPI only):** when the caller passes ``http``
plus a set of ``cve_dep_keys`` (deps that have at least one
matching OSV advisory), every PyPI dep that came up
``not_reachable`` after tiers 1 and 2 gets a second resolution pass
with on-demand wheel-metadata fetch enabled
(:mod:`packages.sca.python_modules`). Cost is bounded by a
forever-cache keyed on (name, version) and gated to CVE-bearing
deps so clean projects pay nothing extra.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from pathlib import Path
from typing import Any
from collections.abc import Callable, Iterable

from ..models import (
    Confidence,
    Dependency,
    REACHABILITY_ORDER,
    Reachability,
)
from . import cargo as _cargo
from . import composer as _composer
from . import gemfile as _gemfile
from . import gomod as _gomod
from . import maven as _maven
from . import nodejs as _nodejs
from . import nuget as _nuget
from . import python as _python
from ._shared import UNRESOLVED_ENTRY

logger = logging.getLogger(__name__)


def _verdict_rank(r: Reachability) -> int:
    """Strength rank for verdict comparison — lower is stronger
    (``REACHABILITY_ORDER`` is reachable-tier first). Unknown verdicts
    sort weakest."""
    try:
        return REACHABILITY_ORDER.index(r.verdict)
    except ValueError:
        return len(REACHABILITY_ORDER)


# Per-ecosystem scanner: returns the raw module → evidence map.
_Scanner = Callable[
    [Path],
    dict[str, list[tuple[Path, int, bool]]],
]
# Per-ecosystem resolver: dep name + scan → Reachability.
_Resolver = Callable[
    [str, dict[str, list[tuple[Path, int, bool]]], Path | None],
    Reachability,
]

_HANDLERS: dict[str, tuple[_Scanner, _Resolver]] = {
    "PyPI": (_python.scan_imports,
             lambda name, scan, target=None:  # type: ignore[misc]
                 _python.resolve_dep(name, scan, target=target)),
    "npm":  (_nodejs.scan_imports,
             lambda name, scan, target=None:  # type: ignore[misc]
                 _nodejs.resolve_dep(name, scan, target=target)),
    "Cargo": (_cargo.scan_imports,
              lambda name, scan, target=None:  # type: ignore[misc]
                  _cargo.resolve_dep(name, scan, target=target)),
    "Go": (_gomod.scan_imports,
           lambda name, scan, target=None:  # type: ignore[misc]
               _gomod.resolve_dep(name, scan, target=target)),
    "RubyGems": (_gemfile.scan_imports,
                  lambda name, scan, target=None:  # type: ignore[misc]
                      _gemfile.resolve_dep(name, scan, target=target)),
    "NuGet": (_nuget.scan_imports,
              lambda name, scan, target=None:  # type: ignore[misc]
                  _nuget.resolve_dep(name, scan, target=target)),
    "Packagist": (_composer.scan_imports,
                   lambda name, scan, target=None:  # type: ignore[misc]
                       _composer.resolve_dep(name, scan, target=target)),
    "Maven": (_maven.scan_imports,
              lambda name, scan, target=None:  # type: ignore[misc]
                  _maven.resolve_dep(name, scan, target=target)),
}


def scan(
    target: Path, deps: Iterable[Dependency],
    *,
    http: Any | None = None,
    cache: Any | None = None,
    cve_dep_keys: set[str] | None = None,
    osv_results: list[Any] | None = None,
    inventory: Any | None = None,
    inventory_tried: bool = False,
) -> dict[str, Reachability]:
    """Build per-dep ``Reachability`` for every dep we can analyse.

    *inventory* is one the caller has already built with
    :func:`build_shared_inventory`; without it, it is built when a tier needs it.
    *inventory_tried* says that this build has failed, so it is not repeated.

    When ``http`` and ``cve_dep_keys`` are both provided, PyPI deps
    in ``cve_dep_keys`` that come up ``not_reachable`` from the first
    pass get a second pass with on-demand wheel-metadata fetch
    enabled. This is the design's Tier-3 escalation: only deps that
    matter (have a CVE) AND that the curated map + PEP 503 fallback
    couldn't resolve pay the per-dep network cost. Other ecosystems
    are unchanged — their resolvers don't know about wheel fetch.
    """
    deps_list = list(deps)
    out: dict[str, Reachability] = {}

    # Per-scan walk memo: the unified walker exists so the
    # per-ecosystem scanners within THIS scan share one traversal —
    # it has no mtime axis, so entries outliving the scan serve
    # stale file lists to long-lived processes re-scanning a target.
    from ._walker import reset_walk_cache
    reset_walk_cache()

    by_eco: dict[str, list[Dependency]] = defaultdict(list)
    for d in deps_list:
        by_eco[d.ecosystem].append(d)

    # Cache the per-ecosystem ``scan_imports`` result so the Tier-3
    # escalation pass (below) doesn't re-walk the source tree.
    eco_scans: dict[str, dict[str, list[tuple[Path, int, bool]]]] = {}

    for eco, eco_deps in by_eco.items():
        handler = _HANDLERS.get(eco)
        if handler is None:
            for d in eco_deps:
                out[d.key()] = Reachability(
                    verdict="not_evaluated",
                    confidence=Confidence(
                        "low",
                        reason=f"reachability not implemented for {eco}",
                    ),
                    evidence=[],
                )
            continue
        scanner, resolver = handler
        try:
            # Pass ``cache`` through when the scanner accepts it (the
            # Python scanner does; others may not). Inspect rather
            # than try/except so we don't swallow real errors.
            import inspect
            sig = inspect.signature(scanner)
            scan_kwargs = {"cache": cache} if "cache" in sig.parameters else {}
            scan_result = scanner(target, **scan_kwargs)
        except Exception:                   # noqa: BLE001
            logger.warning(
                "sca.reachability: %s scanner failed; deps marked "
                "not_evaluated", eco, exc_info=True,
            )
            for d in eco_deps:
                out[d.key()] = Reachability(
                    verdict="not_evaluated",
                    confidence=Confidence(
                        "low",
                        reason=f"{eco} reachability scan errored",
                    ),
                    evidence=[],
                )
            continue
        eco_scans[eco] = scan_result
        # Dedup by dep name within ecosystem so multiple version rows
        # for the same dep share one resolve call — except the
        # Go-with-advisory-symbols branch below, which keys by
        # ``d.key()`` because ``advisory_symbols`` is per-version.
        seen: dict[str, Reachability] = {}
        # Pre-build advisory symbol map for Go function-level reachability.
        go_symbols = _build_go_symbol_map(osv_results) if eco == "Go" else {}
        for d in eco_deps:
            if eco == "Go" and d.key() in go_symbols:
                cache_key = d.key()
                if cache_key not in seen:
                    seen[cache_key] = _gomod.resolve_dep(
                        d.name, scan_result, target=target,
                        advisory_symbols=go_symbols[d.key()],
                    )
                out[d.key()] = seen[cache_key]
            else:
                # An npm-aliased dep is imported by its ALIAS spelling
                # (``require("my-lodash")`` for ``"my-lodash":
                # "npm:lodash@^4"``) — but the canonical row can cover
                # BOTH a plain and an aliased declaration of the same
                # package, so resolve every spelling source code could
                # reference and keep the strongest verdict. Alias-only
                # resolution deterministically demoted a plainly-
                # imported dual-declared package to not_reachable.
                candidates = [d.name]
                if d.alias_name and d.alias_name != d.name:
                    candidates.insert(0, d.alias_name)
                best: Reachability | None = None
                for nm in candidates:
                    if nm not in seen:
                        seen[nm] = resolver(nm, scan_result, target)
                    r = seen[nm]
                    if best is None or (_verdict_rank(r)
                                        < _verdict_rank(best)):
                        best = r
                assert best is not None  # candidates is never empty
                out[d.key()] = best

    # Tier-3 escalation. Only PyPI today; other ecosystems' resolvers
    # don't yet support wheel-style on-demand metadata. Gated on:
    #   - caller supplied ``http`` (production path) — tests that
    #     don't want network calls just don't pass it,
    #   - ``cve_dep_keys`` is set — at least one OSV advisory matched,
    #   - the dep is in that set,
    #   - the first-pass verdict was ``not_reachable`` (the only
    #     verdict the wheel fetch can possibly upgrade).
    if http is not None and cve_dep_keys:
        py_scan = eco_scans.get("PyPI")
        if py_scan is not None:
            _escalate_pypi_not_reachable(
                deps_list, out, py_scan, target,
                cve_dep_keys=cve_dep_keys, http=http, cache=cache,
            )

    # Free the per-ecosystem scan_result mappings — the function-level
    # tiers don't consult them (they build their own inventory + index).
    # On Grafana ~30 MB total; cheap drop, but every MB before the
    # function-level index build helps on memory-constrained hosts.
    eco_scans.clear()

    # Function-level reachability tier. Inventory-based resolver
    # from ``core.analysis.reachability`` consumes per-language
    # call_graph data emitted by the inventory builder (Python AST
    # + JS / TS tree-sitter). Gated per-ecosystem on the presence
    # of advisory-shipped affected-function data — when no dep in
    # an ecosystem has any, that ecosystem's tier is a no-op (no
    # inventory build, no resolver imports). Runs after tier-3
    # wheel-fetch so it operates on the most upgraded verdict set.
    #
    # Inventory is built ONCE per run when at least one ecosystem
    # tier has work to do; subsequent tiers reuse it via the
    # ``inventory`` kwarg.
    if osv_results:
        # ``build_shared_inventory`` returns None ONLY when the build
        # failed (failure is memoised within this scan). Each tier is
        # gated on a non-None inventory: passing None through would
        # trigger every tier's own tempdir rebuild fallback — up to
        # 8 redundant ~21s builds (istio-scale) of a builder that
        # just failed, with 8 warning stacks. The per-tier fallback
        # stays for direct callers.
        shared_inventory = inventory
        inventory_attempted = inventory_tried or inventory is not None

        def get_inventory():
            nonlocal shared_inventory, inventory_attempted
            if not inventory_attempted:
                inventory_attempted = True
                shared_inventory = build_shared_inventory(target)
            return shared_inventory

        from .python_function_level import (
            build_pypi_symbol_map,
            refine_pypi_verdicts,
        )
        pypi_symbols = build_pypi_symbol_map(osv_results)
        if pypi_symbols and get_inventory() is not None:
            refine_pypi_verdicts(
                deps_list, out,
                target=target,
                pypi_symbol_map=pypi_symbols,
                inventory=shared_inventory,
            )

        from .npm_function_level import (
            build_npm_symbol_map,
            refine_npm_verdicts,
        )
        npm_symbols = build_npm_symbol_map(osv_results)
        if npm_symbols and get_inventory() is not None:
            refine_npm_verdicts(
                deps_list, out,
                target=target,
                npm_symbol_map=npm_symbols,
                inventory=shared_inventory,
            )

        from .go_function_level import (
            build_go_symbol_map,
            refine_go_verdicts,
        )
        go_symbols = build_go_symbol_map(osv_results)
        if go_symbols and get_inventory() is not None:
            refine_go_verdicts(
                deps_list, out,
                target=target,
                go_symbol_map=go_symbols,
                inventory=shared_inventory,
            )

        from .java_function_level import (
            build_maven_symbol_map,
            refine_maven_verdicts,
        )
        maven_symbols = build_maven_symbol_map(osv_results)
        if maven_symbols and get_inventory() is not None:
            refine_maven_verdicts(
                deps_list, out,
                target=target,
                maven_symbol_map=maven_symbols,
                inventory=shared_inventory,
            )

        from .cargo_function_level import (
            build_cargo_symbol_map,
            refine_cargo_verdicts,
        )
        cargo_symbols = build_cargo_symbol_map(osv_results)
        if cargo_symbols and get_inventory() is not None:
            refine_cargo_verdicts(
                deps_list, out,
                target=target,
                cargo_symbol_map=cargo_symbols,
                inventory=shared_inventory,
            )

        from .rubygems_function_level import (
            build_rubygems_symbol_map,
            refine_rubygems_verdicts,
        )
        rubygems_symbols = build_rubygems_symbol_map(osv_results)
        if rubygems_symbols and get_inventory() is not None:
            refine_rubygems_verdicts(
                deps_list, out,
                target=target,
                rubygems_symbol_map=rubygems_symbols,
                inventory=shared_inventory,
            )

        from .nuget_function_level import (
            build_nuget_symbol_map,
            refine_nuget_verdicts,
        )
        nuget_symbols = build_nuget_symbol_map(osv_results)
        if nuget_symbols and get_inventory() is not None:
            refine_nuget_verdicts(
                deps_list, out,
                target=target,
                nuget_symbol_map=nuget_symbols,
                inventory=shared_inventory,
            )

        from .packagist_function_level import (
            build_packagist_symbol_map,
            refine_packagist_verdicts,
        )
        packagist_symbols = build_packagist_symbol_map(osv_results)
        if packagist_symbols and get_inventory() is not None:
            refine_packagist_verdicts(
                deps_list, out,
                target=target,
                packagist_symbol_map=packagist_symbols,
                inventory=shared_inventory,
            )

    return out


def list_key_allows_launches() -> bool:
    """Whether loading the function list's key now cannot stop later launches.

    A loaded key that is not private makes the sandbox refuse every launch, and
    then no package manager could run. This approves no key: the loader repeats
    every check.
    """
    import os
    import stat

    from core.inventory.checklist_frame_mac import _key_path

    path = _key_path()
    me = os.geteuid()
    try:
        folder = os.lstat(path.parent)
        if (not stat.S_ISDIR(folder.st_mode) or folder.st_uid != me
                or folder.st_mode & 0o077):
            return False
        key = os.lstat(path)
    except FileNotFoundError:
        return True  # The loader creates what is missing, private.
    except OSError:
        return False
    return (stat.S_ISREG(key.st_mode) and key.st_uid == me
            and not key.st_mode & 0o077 and key.st_nlink == 1)


def build_shared_inventory(target: Path) -> Any:
    """Build the inventory once and share across function-level
    tiers. The caller owns per-scan success/failure memoisation, so
    concurrent scans and later retries never share failed-build state.

    Uses a STABLE per-target cache dir under ``~/.raptor/cache/sca/
    inventory/<target-hash>/`` rather than a tempdir. ``build_inventory``
    already does SHA-256-keyed incremental work — when an unchanged
    file's hash matches its checklist.json record, the parsed entry
    is reused without re-parsing. With a tempdir the checklist
    vanished after every scan; with persistence, re-scans of an
    unchanged tree drop the inventory build from ~21s (istio) to
    sub-second.

    The cache key is a SHA-256 prefix of the absolute target path —
    distinct projects don't share state. Operators wanting to force
    a refresh run ``raptor-sca clean-cache`` (or just delete the
    inventory subdir; ``checklist.json`` regenerates from scratch
    on a missing file).
    """
    try:
        from core.inventory.builder import build_inventory
        cache_dir = _inventory_cache_dir(target)
        cache_dir.mkdir(parents=True, exist_ok=True)
        return build_inventory(str(target), str(cache_dir))
    except Exception:                                # noqa: BLE001
        logger.warning(
            "sca.reachability: inventory build failed; "
            "function-level tiers will skip",
            exc_info=True,
        )
        return None


def _inventory_cache_dir(target: Path) -> Path:
    """Return the persistent cache directory for ``target``'s
    inventory checklist. Keyed on a SHA-256 prefix of the absolute
    target path so distinct projects get distinct cache dirs.
    """
    import hashlib
    from packages.sca import sca_cache_root
    target_abs = str(target.resolve())
    target_hash = hashlib.sha256(
        target_abs.encode("utf-8"),
    ).hexdigest()[:16]
    return sca_cache_root() / "inventory" / target_hash


def _build_go_symbol_map(
    osv_results: list[Any] | None,
) -> dict[str, list[str]]:
    """Extract advisory symbols for Go deps from OSV results.

    Returns ``{dep_key: [symbol_name, ...]}`` from
    ``advisory.ecosystem_specific.imports[].symbols``.

    OSV feed data is hostile-input tier: elements are validated
    per-entry. A junk (non-string) element degrades to the shared
    ``UNRESOLVED_ENTRY`` marker — visible in the map and counted,
    but its NUL prefix can never satisfy the downstream
    identifier-boundary grep, and it can never crash the symbol
    sweep (``re.escape`` on a non-string TypeError'd the whole
    reachability stage). A non-list ``symbols`` container is
    junk-shaped in one piece (a bare string would iterate
    CHAR-BY-CHAR, turning one advisory into single-letter grep
    probes that upgrade verdicts from garbage) and degrades to one
    marker. Empty strings name no function and are excluded — the
    same contract as the function-tier builders.
    """
    if not osv_results:
        return {}
    out: dict[str, list[str]] = {}
    for r in osv_results:
        if not hasattr(r, "advisories"):
            continue
        for adv in r.advisories:
            es = adv.ecosystem_specific
            if not isinstance(es, dict):
                continue
            imports = es.get("imports", [])
            if not isinstance(imports, list):
                continue
            for imp in imports:
                if not isinstance(imp, dict):
                    continue
                syms = imp.get("symbols", [])
                cleaned: list[str]
                if isinstance(syms, list):
                    cleaned = [
                        s if isinstance(s, str) else UNRESOLVED_ENTRY
                        for s in syms
                        if not (isinstance(s, str) and not s)
                    ]
                elif syms:
                    cleaned = [UNRESOLVED_ENTRY]
                else:
                    cleaned = []
                if cleaned:
                    out.setdefault(r.dep_key, []).extend(cleaned)
    for key in out:
        out[key] = list(dict.fromkeys(out[key]))
    return out


def _escalate_pypi_not_reachable(
    deps: list[Dependency],
    out: dict[str, Reachability],
    py_scan: dict[str, list[tuple[Path, int, bool]]],
    target: Path,
    *,
    cve_dep_keys: set[str],
    http: Any,
    cache: Any | None,
) -> None:
    """Re-resolve PyPI ``not_reachable`` deps via on-demand wheel
    metadata when they have CVEs. Mutates ``out`` in place.

    Verdict translation: when tier-3 was attempted but didn't upgrade
    the verdict to ``imported`` / ``likely_called`` (resolve_modules
    returned None for ANY reason — sdist-only release, wheel >cap,
    server didn't honour Range, parse error, registry hiccup — OR
    the wheel's modules didn't match anything in the project scan),
    the result is downgraded from ``not_reachable`` (medium-confidence
    "we looked, no import found") to ``not_evaluated`` ("we tried
    everything, can't tell"). Per design §856: pathological wheels
    abort gracefully → ``not_evaluated``. Generalised here to every
    tier-3 failure mode — they all share the "we engaged escalation
    and it didn't help" semantic, and the risk-score multiplier
    difference (``not_reachable high → 0.335×`` vs ``not_evaluated
    → 0.85×``) makes the verdict materially affect ranking.
    """
    seen: dict[tuple, Reachability] = {}
    for d in deps:
        if d.ecosystem != "PyPI":
            continue
        if d.key() not in cve_dep_keys:
            continue
        if d.version is None:
            continue
        current = out.get(d.key())
        if current is None or current.verdict != "not_reachable":
            continue
        if (d.name, d.version) in seen:
            out[d.key()] = seen[(d.name, d.version)]
            continue
        logger.info(
            "sca.reachability: tier-3 escalation for %s==%s "
            "(CVE-bearing, not_reachable from tiers 1+2)",
            d.name, d.version,
        )
        try:
            new_verdict = _python.resolve_dep(
                d.name, py_scan, target=target,
                version=d.version, http=http, cache=cache,
            )
        except Exception:                   # noqa: BLE001
            logger.debug(
                "sca.reachability: tier-3 fetch failed for %s==%s",
                d.name, d.version, exc_info=True,
            )
            new_verdict = _not_evaluated_after_tier3(d)
        else:
            if new_verdict.verdict == "not_reachable":
                # Tier-3 ran (resolve_dep didn't raise) but didn't
                # find a module mapping that matches the scan.
                # Downgrade verdict honestly.
                new_verdict = _not_evaluated_after_tier3(d)
        seen[(d.name, d.version)] = new_verdict
        out[d.key()] = new_verdict


def _not_evaluated_after_tier3(d: Dependency) -> Reachability:
    return Reachability(
        verdict="not_evaluated",
        confidence=Confidence(
            "low",
            reason=(
                f"tier-3 wheel-metadata fetch attempted for {d.name}"
                f"=={d.version} but no module mapping resolved "
                f"against project scan"
            ),
        ),
        evidence=[],
    )


from .guard_quality import analyze_call_site_guards  # noqa: E402

__all__ = ["analyze_call_site_guards", "build_shared_inventory", "list_key_allows_launches", "scan"]
