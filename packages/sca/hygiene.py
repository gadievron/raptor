"""Mechanical hygiene findings — security-relevant integrity checks.

Five kinds, all derived from manifests + lockfiles already parsed:

| Kind                            | Trigger                                                |
|---------------------------------|--------------------------------------------------------|
| ``lockfile_missing``            | An ecosystem with manifests has no lockfile alongside  |
| ``lockfile_drift``              | Manifest pins ``==1.2.3`` but lockfile resolves 1.2.4  |
| ``unpinned_dependency``         | Manifest entry has no version or wildcard              |
| ``loose_pin``                   | Manifest entry uses caret/tilde/range pinning          |
| ``cross_manifest_inconsistency``| Same dep declared at two different versions across     |
|                                 | manifests in *different* workspaces                    |

Why these are *security* findings, not just dev nags:
- Without a lockfile, a vulnerable upgrade (or a malicious one — the
  recent ``ua-parser-js`` / ``coa`` style attacks) silently flows to
  every install. The user thinks their pinned manifest is safe; pip /
  npm / yarn re-resolve every time.
- Lockfile drift means the lockfile no longer reflects what the manifest
  says — CI builds will work, but new dev machines pull a different
  closure. CVE matching against either side is unreliable.
- Loose pinning hides the same problem behind a different door.

Pure-quality issues (duplicate_versions, dead_dependency, path/git deps
without security implications) live in SBOM metadata, not findings —
operators can review the full set in the report appendix without
triaging false-positive findings.
"""

from __future__ import annotations

import logging
import re
from collections import defaultdict

from .kinds import HYGIENE_PREFIX
from .parsers import _safe_read
from .models import (
    Confidence,
    Dependency,
    HygieneFinding,
    Manifest,
    PinStyle,
)
from .versions import VersionError, compare as version_compare
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path

logger = logging.getLogger(__name__)

# Per-ecosystem expectation: at least one of these lockfiles should sit
# alongside a manifest. Empty tuple = no expectation (Maven / Cargo /
# Go projects without dependency-locking are normal).
_EXPECTED_LOCKFILES: dict[str, tuple[str, ...]] = {
    # npm's shrinkwrap lockfile is named ``npm-shrinkwrap.json`` —
    # there is no bare ``shrinkwrap.json`` in the npm toolchain.
    "npm": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml",
            "npm-shrinkwrap.json"),
    "PyPI": ("Pipfile.lock", "poetry.lock", "uv.lock",
             "requirements.txt", "requirements.lock"),
    "Cargo": ("Cargo.lock",),
    "Go": ("go.sum",),
    "RubyGems": ("Gemfile.lock",),
    "NuGet": ("packages.lock.json",),
    "Packagist": ("composer.lock",),
    # Maven (via gradle.lockfile or no lockfile at all): no expectation.
}

# Leading indent and the post ``-r`` gap are HORIZONTAL-only
# ([^\S\n]): under MULTILINE the ``^\s*`` spelling re-scans a run of
# blank lines from every line start inside it — quadratic on a
# hostile requirements manifest (and ``-r\s+`` silently captured its
# argument from a LATER line).
_R_INCLUDE_RE = re.compile(
    r"^[^\S\n]*-r[^\S\n]+(.+?)[^\S\n]*$", re.MULTILINE,
)

# Pin styles considered "loose" — the dep can update silently.
_LOOSE_PINS: set[PinStyle] = {PinStyle.CARET, PinStyle.TILDE, PinStyle.RANGE}

# Pin styles that count as "unpinned" — version isn't constrained at all.
_UNPINNED: set[PinStyle] = {PinStyle.WILDCARD, PinStyle.UNKNOWN}


def evaluate(
    manifests: Iterable[Manifest],
    deps: Iterable[Dependency],
    *,
    root: Path | None = None,
) -> list[HygieneFinding]:
    """Run every hygiene check; return one finding list."""
    manifests_list = list(manifests)
    deps_list = list(deps)
    out: list[HygieneFinding] = []
    out.extend(check_lockfile_missing(manifests_list, deps_list,
                                       root=root))
    drift = check_lockfile_drift(deps_list)
    out.extend(drift)
    # A confirmed mismatch takes precedence over a loose range warning.
    mismatched = {id(f.dependency) for f in drift}
    out.extend(check_unpinned(deps_list))
    out.extend(f for f in check_loose_pin(deps_list)
               if id(f.dependency) not in mismatched)
    out.extend(check_cross_manifest_inconsistency(deps_list))
    return out


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------

def _included_dir_has_lockfile(
    manifest_path: Path,
    expected: tuple[str, ...],
    lockfile_dirs: set[tuple[str, Path]],
    ecosystem: str,
    root: Path | None = None,
) -> bool:
    """Check whether a pip ``-r`` include points to a directory that has
    a lockfile sibling.  Resolves at most one level of ``-r`` to avoid
    runaway chains in adversarial manifests.

    ``root`` (the scanned target) bounds where an include may point:
    the traversal "defence" here used to be a no-op (both arms of an
    if/else were byte-identical), so a hostile ``-r ../../../...``
    steered the lockfile probe anywhere on the host. Monorepo-style
    ``-r ../common/requirements.txt`` includes must keep working, so
    the rule is CONTAINMENT (resolved path stays under ``root``), not
    a blanket ``..`` refusal. ``None`` (direct/legacy callers) keeps
    the historic unbounded behaviour.
    """
    # Bounded read: a planted multi-hundred-MB requirements file must
    # not buy unbounded memory + scan time (the package's scanned-tree
    # reads route through this cap — pinned by the walker- and
    # root-module bounded-read audits in test_walker_reads_bounded).
    text = _safe_read.read_bounded(manifest_path)
    if text is None:
        return False
    for m in _R_INCLUDE_RE.finditer(text):
        rel = m.group(1)
        included = (manifest_path.parent / rel).resolve()
        if root is not None:
            try:
                included.relative_to(root.resolve())
            except ValueError:
                # Escapes the scanned target (traversal or absolute
                # include, symlinks resolved) — never probe there.
                continue
        inc_dir = included.parent if included.is_file() else included
        if (ecosystem, inc_dir) in lockfile_dirs:
            return True
        if any((inc_dir / lf).is_file() for lf in expected):
            return True
    return False


def check_lockfile_missing(
    manifests: list[Manifest],
    deps: list[Dependency],
    root: Path | None = None,
) -> list[HygieneFinding]:
    """Surface any manifest whose ecosystem expects a sibling lockfile."""
    out: list[HygieneFinding] = []
    # Index lockfile presence per (ecosystem, parent dir).
    lockfile_dirs: set[tuple[str, Path]] = set()
    for m in manifests:
        if m.is_lockfile:
            lockfile_dirs.add((m.ecosystem, m.path.parent))

    for m in manifests:
        if m.is_lockfile:
            continue
        expected = _EXPECTED_LOCKFILES.get(m.ecosystem, ())
        if not expected:
            continue
        if (m.ecosystem, m.path.parent) in lockfile_dirs:
            continue
        # Some lockfile names (e.g. requirements.txt) are parsed with
        # is_lockfile=False — check physical presence as a fallback.
        if any((m.path.parent / lf).is_file() for lf in expected):
            continue
        # Follow pip ``-r`` includes: if this requirements file
        # references another via ``-r <path>``, check the included
        # file's directory for lockfile siblings too.
        if m.ecosystem == "PyPI" and _included_dir_has_lockfile(
            m.path, expected, lockfile_dirs, m.ecosystem, root=root,
        ):
            continue
        # Use the first manifest dep for the finding's dep slot, to keep
        # the finding shape uniform. If no deps were parsed, synthesise
        # a placeholder bound to the manifest itself.
        host = _first_dep_for(deps, m) or _placeholder_dep(m)
        out.append(_finding(
            kind="lockfile_missing",
            dep=host,
            detail=(
                f"{m.ecosystem} manifest at {m.path} has no sibling lockfile; "
                f"expected one of: {', '.join(expected)}"
            ),
            severity="medium",
            confidence=Confidence(
                "high",
                reason="manifest exists but lockfile siblings absent",
            ),
        ))
    return out


def check_lockfile_drift(
    deps: list[Dependency],
) -> list[HygieneFinding]:
    """Check exact pins and Cargo partial equalities against sibling locks."""
    out: list[HygieneFinding] = []
    groups: dict[tuple[str, Path, str], list[Dependency]] = defaultdict(list)
    for d in deps:
        if d.source_kind == "cascade_resolver":
            continue
        key = (d.ecosystem, d.declared_in.parent, d.name)
        groups[key].append(d)

    for rows in groups.values():
        manifests = [row for row in rows if not row.is_lockfile]
        locks = [row for row in rows if row.is_lockfile]
        if not manifests or not locks:
            continue
        manifest, lockfile = manifests[0], locks[0]
        eco = manifest.ecosystem
        if (manifest.pin_style is PinStyle.EXACT and manifest.version and lockfile.version
                and not _versions_equal(eco, manifest.version, lockfile.version)):
            out.append(_finding(
                kind="lockfile_drift",
                dep=manifest,
                detail=(
                    f"manifest pins {manifest.version} but lockfile resolves "
                    f"{lockfile.version}"
                ),
                severity="high",
                confidence=Confidence(
                    "high",
                    reason="manifest exact version differs from lockfile resolution",
                ),
            ))
        if eco == "Cargo":
            out.extend(_cargo_partial_drift(manifests, locks))
    return out


def _cargo_partial_drift(
    manifests: list[Dependency], locks: list[Dependency],
) -> list[HygieneFinding]:
    """Match each Cargo alias independently against all sibling resolutions."""
    partials = [d for d in manifests if d.pin_style is PinStyle.RANGE
                and (d.source_extra or {}).get("cargo_partial_eq")]
    if not partials:
        return []
    # Only stable releases satisfy a numeric partial equality. Index both
    # prefix lengths once, ignoring build metadata even if it contains '-'.
    compatible: set[str] = set()
    for lock in locks:
        if not lock.version:
            return []
        release = lock.version.partition("+")[0]
        core, _, prerelease = release.partition("-")
        parts = core.split(".", 2)
        if len(parts) != 3 or not all(part.isascii() and part.isdigit() for part in parts):
            return []
        if not prerelease:
            compatible.update((parts[0], f"{parts[0]}.{parts[1]}"))
    out: list[HygieneFinding] = []
    for manifest in partials:
        if manifest.version and manifest.version not in compatible:
            out.append(_finding(
                kind="lockfile_drift",
                dep=manifest,
                detail=f"no locked version of {manifest.name} satisfies ={manifest.version}",
                severity="high",
                confidence=Confidence(
                    "high", reason="Cargo partial equality excludes every locked version",
                ),
            ))
    return out


def check_unpinned(deps: list[Dependency]) -> list[HygieneFinding]:
    """Manifest entries with no version constraint.

    Maven ``version is None`` is exempt: the standard Maven idiom
    is to let a parent POM's ``<dependencyManagement>`` block do
    the pinning, so child poms intentionally omit ``<version>``.
    Spring Boot / Quarkus / micronaut-parent / etc. all rely on
    this. Pre-fix this detector flagged 1468 such entries at
    medium severity on a Spring Boot 1.5 project — a 100%-false-
    positive cascade that drowned the actual findings.

    A genuinely-unpinned Maven entry (no version, no parent
    dependencyManagement) is also exempt here because Maven would
    fail the build before SCA ever ran — we're not the right
    layer to catch a malformed pom.xml.
    """
    out: list[HygieneFinding] = []
    for d in deps:
        if d.is_lockfile:
            continue
        # Maven exception: see docstring.
        if d.ecosystem == "Maven" and d.version is None:
            continue
        if d.pin_style in _UNPINNED or (
            d.version is None
            and d.pin_style not in {PinStyle.GIT, PinStyle.PATH}
        ):
            out.append(_finding(
                kind="unpinned_dependency",
                dep=d,
                detail=(
                    f"{d.name} declared without a version pin "
                    f"(pin_style={d.pin_style.value})"
                ),
                severity="medium",
                confidence=Confidence(
                    "high",
                    reason="parser observed wildcard / no version",
                ),
            ))
    return out


def check_loose_pin(deps: list[Dependency]) -> list[HygieneFinding]:
    """Manifest entries with caret / tilde / range pinning."""
    out: list[HygieneFinding] = []
    for d in deps:
        if d.is_lockfile:
            continue
        if d.pin_style in _LOOSE_PINS:
            out.append(_finding(
                kind="loose_pin",
                dep=d,
                detail=(
                    f"{d.name} uses loose pinning ({d.pin_style.value} "
                    f"{d.version or '*'}); range may admit new vulns silently"
                ),
                severity="low",
                confidence=Confidence(
                    "high",
                    reason="parser observed caret/tilde/range pinning",
                ),
            ))
    return out


def check_cross_manifest_inconsistency(
    deps: list[Dependency],
) -> list[HygieneFinding]:
    """Same dep declared at different versions in different workspaces.

    A workspace, for this check, is the parent directory of the manifest.
    Same-workspace duplicates are not flagged — that's the join layer's
    territory.
    """
    out: list[HygieneFinding] = []
    # Bucket by (ecosystem, name, manifest_role, scope). Two deps in
    # different roles or different scopes are EXPECTED to disagree:
    # an `optional` extras manifest can pin a different version than
    # the `main` one; `dev` deps need not match runtime deps. Without
    # this partitioning, comparing requirements.txt against
    # requirements-all-optional.txt floods the report with false
    # positives that aren't actually inconsistencies — those manifests
    # serve different purposes.
    by_key: dict[tuple[str, str, str, str], list[Dependency]] = defaultdict(list)
    for d in deps:
        if d.is_lockfile:
            continue
        if d.version is None:
            continue
        role = _manifest_role(d.declared_in)
        scope = d.scope or "main"
        by_key[(d.ecosystem, d.name, role, scope)].append(d)

    for (eco, name, role, scope), rows in by_key.items():
        unique_versions = {r.version for r in rows if r.version}
        if len(unique_versions) <= 1:
            continue
        # Cluster by workspace; only flag when *different workspaces*
        # disagree (same workspace declaring two different versions is
        # unusual but not a workspace-crossing problem).
        workspaces = {r.declared_in.parent for r in rows}
        if len(workspaces) <= 1:
            continue
        host = rows[0]
        # Mention role in detail when not "main" so operators can see
        # at a glance why this group is being compared.
        role_suffix = f" [{role} role]" if role != "main" else ""
        out.append(_finding(
            kind="cross_manifest_inconsistency",
            dep=host,
            detail=(
                f"{eco}:{name} declared at versions {sorted(unique_versions)} "
                f"across {len(workspaces)} workspaces{role_suffix}"
            ),
            severity="medium",
            confidence=Confidence(
                "medium",
                reason="multi-workspace divergence",
            ),
        ))
    return out


def _manifest_role(path: Path) -> str:
    """Classify a manifest by filename so cross-manifest comparison
    only fires within the same role.

    Returns one of: ``main``, ``dev``, ``test``, ``optional``.

    Heuristics — filename-based, deliberate over-inclusion of "main":
      * filename containing ``dev`` → ``dev`` (e.g. ``requirements-dev.txt``,
        ``dev-requirements.txt``)
      * filename containing ``test`` → ``test``
      * ``requirements-*.txt`` (any other suffix) and filenames
        containing ``optional`` / ``extras`` / ``all`` →
        ``optional``
      * everything else → ``main``

    Pyproject.toml-sourced deps don't dispatch through this — their
    ``scope`` field is already populated by the parser (``main`` for
    ``[project.dependencies]``, ``optional`` for
    ``[project.optional-dependencies.*]``, ``dev`` for
    ``[tool.poetry.group.dev.dependencies]``). Both are partitioned
    so cross-role + cross-scope divergence is allowed."""
    name = path.name.lower()
    if re.search(r"\bdev\b", name):
        return "dev"
    if re.search(r"\btest\b", name):
        return "test"
    # ``\ball\b`` (word-bounded) instead of the glued ``all-``
    # spelling: ``requirements-all.txt`` never matched the token (its
    # ``all`` is followed by ``.``), while substring matching without
    # boundaries would over-match (``install``). Noise-direction
    # only — misclassification here changes comparison grouping, not
    # findings.
    if (any(tok in name for tok in ("optional", "extras"))
            or re.search(r"\ball\b", name)):
        return "optional"
    if name.startswith("requirements-") and name.endswith(".txt"):
        return "optional"
    return "main"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _versions_equal(ecosystem: str, a: str, b: str) -> bool:
    if a == b:
        return True
    try:
        return version_compare(ecosystem, a, b) == 0
    except VersionError:
        # Unknown ecosystem comparator; fall back to literal compare.
        return a == b


def _first_dep_for(
    deps: list[Dependency], manifest: Manifest,
) -> Dependency | None:
    for d in deps:
        if d.declared_in == manifest.path:
            return d
    return None


def _placeholder_dep(manifest: Manifest) -> Dependency:
    """Synthesise a Dependency to host a hygiene finding when a manifest
    has no parsed deps (empty package.json, etc.). The placeholder is
    *internal* — it's only used to attach a finding's ``dependency``
    slot and never makes it into SBOM or OSV calls.
    """
    return Dependency(
        ecosystem=manifest.ecosystem,
        name="<manifest>",
        version=None,
        declared_in=manifest.path,
        scope="main",
        is_lockfile=manifest.is_lockfile,
        pin_style=PinStyle.UNKNOWN,
        direct=True,
        purl="",
        parser_confidence=Confidence(
            "low", reason="placeholder for hygiene finding host",
        ),
    )


def _finding(
    *,
    kind,
    dep: Dependency,
    detail: str,
    severity,
    confidence: Confidence,
) -> HygieneFinding:
    suffix = ""
    if dep.ecosystem == "Cargo" and kind in ("lockfile_drift", "loose_pin"):
        extra = dep.source_extra or {}
        if extra.get("cargo_partial_eq") and extra.get("cargo_rename"):
            suffix = f":{extra['cargo_rename']}"
    return HygieneFinding(
        finding_id=f"{HYGIENE_PREFIX}{kind}:{dep.ecosystem}:{dep.name}:"
                    f"{dep.declared_in}{suffix}",
        kind=kind,
        dependency=dep,
        detail=detail,
        severity=severity,
        confidence=confidence,
    )


__all__ = ["evaluate"]
