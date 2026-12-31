"""pnpm-workspace.yaml catalog resolution.

pnpm 9 added the ``catalog:`` mechanism: a workspace can declare
shared version pins in ``pnpm-workspace.yaml`` and reference them
from each member ``package.json`` as ``"react": "catalog:"`` or
``"react": "catalog:react17"``.

Without resolving the catalog, the spec ``"catalog:"`` is opaque:
SCA can't classify the pin style, can't query OSV, can't emit a
useful purl.

This module discovers the project's ``pnpm-workspace.yaml`` (by
walking up from a given ``package.json`` path), parses its
``catalog`` (default) and ``catalogs.<name>`` sections, and exposes
a tiny resolver that maps a ``catalog:[<name>]`` spec to its
declared version range.

YAML parsing degrades gracefully when ``yaml`` (PyYAML) isn't
available — returns an empty resolver, the spec stays unresolved
in the consumer, the operator sees an UNKNOWN-pin row in their
report.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ._base import PARSE_ESCAPE_ERRORS, iter_walk_up

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


# Per-root cache: ``{repo_root: {catalog_name_or_default:
# {package: version_spec}}}``. ``""`` is the default catalog.
# Consulted across parser invocations within the same process so
# every package.json in a workspace pays the YAML parse once.
_CATALOG_CACHE: dict[Path, dict[str, dict[str, str]]] = {}

def find_workspace_root(start: Path) -> Path | None:
    """Walk up from ``start`` looking for ``pnpm-workspace.yaml``.

    ``start`` is typically the directory containing a member
    ``package.json``. Returns the directory containing the YAML, or
    None if no such ancestor exists. Bounded by the active scan root
    (when declared), the nearest ``.git`` repo boundary, and a
    defence-in-depth depth cap — a ``pnpm-workspace.yaml`` outside
    the scanned tree must never steer version resolution.
    """
    for cur in iter_walk_up(start):
        if (cur / "pnpm-workspace.yaml").is_file():
            return cur
    return None


def get_catalogs(root: Path) -> dict[str, dict[str, str]]:
    """Return ``{catalog_name: {package: version_spec}}`` for the
    workspace rooted at ``root``. Empty dict on missing or
    malformed YAML.
    """
    root = root.resolve()
    cached = _CATALOG_CACHE.get(root)
    if cached is not None:
        return cached
    catalogs = _parse_catalogs(root / "pnpm-workspace.yaml")
    _CATALOG_CACHE[root] = catalogs
    return catalogs


def resolve_catalog_spec(
    spec: str, package_name: str, catalogs: dict[str, dict[str, str]],
) -> str | None:
    """Resolve a ``catalog:[<name>]`` spec to its declared version.

    ``spec`` is the full string, e.g. ``"catalog:"`` (default
    catalog) or ``"catalog:react17"`` (named catalog).
    ``package_name`` is the dependency's name — pnpm catalogs are
    keyed by package name within each catalog.

    Returns the version-spec string from the catalog (e.g.
    ``"^18.2.0"``), or None if the catalog or package isn't
    declared.
    """
    if not spec.startswith("catalog:"):
        return None
    name = spec[len("catalog:"):].strip()
    cat_key = "" if (not name or name == "default") else name
    return (catalogs.get(cat_key) or {}).get(package_name)


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _parse_catalogs(path: Path) -> dict[str, dict[str, str]]:
    """Read the YAML and return the catalog map.

    Schema (pnpm 9):

      .. code-block:: yaml

         catalog:
           react: ^18.2.0
           lodash: 4.17.21
         catalogs:
           react17:
             react: ^17.0.0
             react-dom: ^17.0.0

    Either ``catalog`` or ``catalogs.default`` supplies the default
    catalog under ``""``. If both are declared, leave the default
    unresolved and retain the other named catalogs.
    """
    from . import _safe_read

    # Missing file stays a silent empty result (documented contract
    # of get_catalogs); everything else goes through the bound.
    if not path.is_file():
        return {}
    # pnpm-workspace.yaml comes from the scanned — attacker-
    # controlled — repository: bound the read (stat gate BEFORE any
    # buffering) and refuse symlinked paths, like every other
    # target-manifest read in this package.
    text = _safe_read.read_bounded(path, follow_symlinks=False)
    if text is None:
        return {}

    try:
        import yaml  # type: ignore[import-untyped]
        from .._yaml_fast import safe_load
    except ImportError:
        logger.debug(
            "sca.parsers._pnpm_catalog: PyYAML not installed; "
            "catalog references stay unresolved",
        )
        return {}

    try:
        data = safe_load(text)
    except (yaml.YAMLError, *PARSE_ESCAPE_ERRORS) as e:  # hostile-input escape classes
        # ``<kind> parse failed for`` — the leading kind token is what
        # the parse-failure collector's regex requires; without it the
        # failure never reaches the report's parse_failures.
        logger.warning(
            "sca.parsers._pnpm_catalog: YAML parse failed for %s: %s",
            path, e,
        )
        return {}

    if not isinstance(data, dict):
        return {}

    out: dict[str, dict[str, str]] = {}
    named = data.get("catalogs")
    default = data.get("catalog")
    if isinstance(named, dict) and "default" in named:
        default = None if "catalog" in data else named["default"]
    if isinstance(default, dict):
        out[""] = {
            k: v for k, v in default.items()
            if isinstance(k, str) and isinstance(v, str)
        }
    if isinstance(named, dict):
        for cat_name, entries in named.items():
            if cat_name in ("", "default"):
                continue
            if not isinstance(cat_name, str) or not isinstance(entries, dict):
                continue
            out[cat_name] = {
                k: v for k, v in entries.items()
                if isinstance(k, str) and isinstance(v, str)
            }
    return out


def reset_cache() -> None:
    """Drop the per-process catalog cache. Called from the discovery
    entry point at the start of each scan — same contract as the CPM
    and Gradle-catalog caches — so a stale catalog from a previous
    run on a different target (or the same reused path with a changed
    ``pnpm-workspace.yaml``) can't resolve this scan's ``catalog:``
    specs. Within a single scan the cache is intentionally retained."""
    _CATALOG_CACHE.clear()


def _clear_cache() -> None:
    """Test helper — clear the per-root catalog cache."""
    reset_cache()


# ---------------------------------------------------------------------------
# npm / Yarn workspaces — ``workspaces`` field detection
# ---------------------------------------------------------------------------
#
# npm 7+, Yarn classic, and Yarn Berry all use the same shape: a top-
# level ``package.json`` declares ``"workspaces": ["packages/*"]``
# (array form) or ``"workspaces": {"packages": ["packages/*"]}`` (Yarn
# nohoist form). Each entry is a glob — usually ``packages/*`` or
# ``apps/*`` — that resolves to one or more directories each containing
# their own ``package.json``.
#
# This is distinct from pnpm's ``pnpm-workspace.yaml``: same conceptual
# model, different declaration mechanism. The two coexist in some
# projects (pnpm + an npm-shaped ``workspaces`` field for tooling
# compat).
#
# Why we care: a workspace member's ``Dependency`` rows should carry
# ``workspace_root`` pointing at the monorepo root, so hygiene checks
# (divergent versions across workspaces, cross-workspace dep
# coordination) cluster correctly. Without this, ``hygiene.py``'s
# divergent-version grouping uses ``declared_in.parent`` which fragments
# nested monorepos.


def find_npm_workspace_root(start: Path) -> Path | None:
    """Walk up from ``start`` looking for an ancestor ``package.json``
    with a ``workspaces`` field whose globs match the directory
    containing ``start``.

    ``start`` is typically the path to a member ``package.json``.
    Returns the directory containing the ROOT ``package.json`` (i.e.
    the monorepo root), or ``None`` if no ancestor declares this path
    as a workspace member.

    Stops at the filesystem root. Defensive against unreadable / non-
    JSON / non-object package.json files (treats them as "no
    workspaces declared here, keep walking").

    Returns ``None`` for a package.json that IS the workspace root —
    callers wanting to distinguish "this is a member" from "this is
    the root" check ``find_npm_workspace_root(p) != p.parent.resolve()``.

    Bounded like :func:`find_workspace_root`: the walk stops at the
    active scan root / nearest ``.git`` / depth cap so operator
    ``package.json`` files ABOVE the scanned tree are never read or
    adopted as workspace roots.
    """
    target = start.resolve()
    if target.is_file():
        target = target.parent

    # ``include_start=False``: only ancestors are eligible, but the
    # start level is still bound-checked — a member that IS the scan
    # / repo root has no eligible ancestor.
    for walk in iter_walk_up(start, include_start=False):
        parent_pkg = walk / "package.json"
        if parent_pkg.is_file():
            patterns = _read_workspaces_field(parent_pkg)
            if patterns and _target_matches_any(target, walk, patterns):
                return walk
    return None


def _read_workspaces_field(pkg_json: Path) -> list | None:
    """Return the ``workspaces`` list from a package.json, normalising
    the Yarn nohoist object form. ``None`` on missing field /
    unreadable / non-JSON / wrong-type."""
    import json as _json

    from . import _safe_read
    text = _safe_read.read_bounded(pkg_json, follow_symlinks=False)
    if text is None:
        # ``read_bounded`` already logged the underlying reason
        # (oversize, unreadable, symlink escape, non-regular file).
        return None
    try:
        data = _json.loads(text)
    except (_json.JSONDecodeError, *PARSE_ESCAPE_ERRORS):  # type: ignore[misc]  # hostile-input escape classes
        return None
    if not isinstance(data, dict):
        return None
    raw = data.get("workspaces")
    if isinstance(raw, list):
        return [p for p in raw if isinstance(p, str)]
    if isinstance(raw, dict):
        # Yarn nohoist form: ``{"packages": [...], "nohoist": [...]}``.
        # Only the ``packages`` list contributes member globs; nohoist
        # patterns gate hoisting behaviour and aren't workspace
        # declarations.
        pkgs = raw.get("packages")
        if isinstance(pkgs, list):
            return [p for p in pkgs if isinstance(p, str)]
    return None


def _target_matches_any(
    target: Path, root: Path, patterns: list,
) -> bool:
    """Return True iff ``target`` (a directory) matches any of
    ``patterns`` interpreted as workspace globs relative to ``root``.

    Supports the workspace-glob shapes npm / Yarn accept:
      * ``packages/foo`` — exact directory
      * ``packages/*`` — single-level glob
      * ``packages/**`` — recursive glob (Yarn Berry; some npm
        versions)
      * ``!packages/legacy`` — negation (skipped: anything matching
        a negation is NOT a member)

    Negations are processed AFTER inclusions: a target included by an
    earlier pattern can be excluded by a later ``!`` pattern. Same
    semantics as npm / Yarn's resolution.
    """
    try:
        rel = target.resolve().relative_to(root.resolve())
    except ValueError:
        # target isn't under root — not a workspace member.
        return False
    rel_str = rel.as_posix()
    if not rel_str or rel_str == ".":
        # Root package.json's directory itself isn't a "member" of
        # its own workspaces.
        return False

    matched = False
    for pat in patterns:
        if not isinstance(pat, str) or not pat:
            continue
        if pat.startswith("!"):
            negation = pat[1:]
            if _glob_match(rel_str, negation):
                matched = False
        elif _glob_match(rel_str, pat):
            matched = True
    return matched


def _glob_match(rel: str, pattern: str) -> bool:
    """Match one directory per component, except ** consumes zero or more."""
    import fnmatch

    parts = rel.rstrip("/").split("/")
    # Keep the possible matched prefix lengths in ascending order. A
    # globstar can extend the shortest such prefix to any later boundary.
    lengths: list[int] | range = [0]
    for component in pattern.rstrip("/").split("/"):
        if component == "**":
            lengths = range(lengths[0], len(parts) + 1)
        else:
            lengths = [
                i + 1 for i in lengths
                if i < len(parts) and fnmatch.fnmatchcase(parts[i], component)
            ]
            if not lengths:
                return False
    return lengths[-1] == len(parts)


__all__ = [
    "find_npm_workspace_root",
    "find_workspace_root",
    "get_catalogs",
    "resolve_catalog_spec",
]
