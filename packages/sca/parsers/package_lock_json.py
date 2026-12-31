"""npm package-lock.json parser — handles lockfileVersion 1, 2, and 3.

Three on-disk shapes share one filename:

- **v1** (npm <7): a recursive ``"dependencies"`` tree where each node
  holds ``version``, ``resolved``, ``integrity``, ``dev``, ``optional``,
  and a child ``"dependencies"`` for transitive deps.

- **v2** (npm 7-8): keeps the v1 ``"dependencies"`` tree for backward
  compatibility *and* adds a flat ``"packages"`` map keyed by the
  install path (``""`` is the project root, ``"node_modules/foo"`` is a
  dep). Both views describe the same set of deps; we read ``packages``
  because it carries dev/peer/optional flags directly per-row.

- **v3** (npm 9+): ``"packages"`` is the only canonical view; the legacy
  ``"dependencies"`` tree is gone.

Strategy: prefer ``"packages"`` whenever present; fall back to the v1
tree only if ``"packages"`` is absent.

Direct vs transitive: the root entry (``""``) lists which top-level deps
the user declared via ``dependencies`` / ``devDependencies`` /
``peerDependencies`` / ``optionalDependencies``. We use that to flip
``direct=True`` for matching node_modules entries.
"""

from __future__ import annotations

import json as _json
import logging
from typing import Any, TYPE_CHECKING

from ..models import Confidence, Dependency, PinStyle
from ._base import PARSE_ESCAPE_ERRORS, build_purl, lockfile_confidence
from . import _safe_read, register
from ._npm_alias import split_npm_alias

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

ECOSYSTEM = "npm"

# Root-package keys → scope.
_ROOT_KEY_SCOPE: tuple[tuple[str, str], ...] = (
    ("dependencies", "main"),
    ("devDependencies", "dev"),
    ("peerDependencies", "peer"),
    ("optionalDependencies", "optional"),
)


def parse(path: Path) -> list[Dependency]:
    text = _safe_read.read_bounded(path, follow_symlinks=False)
    if text is None:
        # ``read_bounded`` already logged the underlying reason
        # (oversize, unreadable, symlink escape, non-regular file).
        return []
    try:
        data = _json.loads(text.removeprefix("\ufeff"))
    except (_json.JSONDecodeError, *PARSE_ESCAPE_ERRORS) as e:  # type: ignore[misc]  # hostile-input escape classes
        logger.warning(
            "sca.parsers.package_lock: JSON parse failed for %s: %s", path, e
        )
        return []
    if not isinstance(data, dict):
        return []

    if isinstance(data.get("packages"), dict):
        return _parse_v2_or_v3(data, path)
    if isinstance(data.get("dependencies"), dict):
        return _parse_v1(data, path)
    return []


# ---------------------------------------------------------------------------
# v2 / v3 — flat "packages" map
# ---------------------------------------------------------------------------

def _parse_v2_or_v3(data: dict[str, Any], path: Path) -> list[Dependency]:
    packages = data["packages"]
    root_entry = packages.get("", {})
    direct_names = _direct_names_from_root(root_entry)
    alias_targets = _alias_targets_from_root(root_entry)

    deps: list[Dependency] = []
    for key, entry in packages.items():
        if key == "":
            # Project root — already harvested for direct-name set.
            continue
        if not isinstance(entry, dict):
            continue
        # ``link: true`` entries are workspace symlinks; the actual
        # package row is reachable via ``resolved`` and recorded
        # elsewhere — skip.
        if entry.get("link") is True:
            continue
        # ``path_name`` is the install-folder name — for an aliased
        # install (``"my-lodash": "npm:lodash@^4"``) that's the ALIAS;
        # the installed package comes from the entry's explicit
        # ``name`` field (npm writes it whenever it differs from the
        # folder), with the root manifest's alias-target map as the
        # fallback for lockfiles that omit it. The fallback applies to
        # TOP-LEVEL installs only: the root echo describes depth-1
        # folders, and a nested ``node_modules/a/node_modules/ms`` is
        # the REAL ms even when the root aliases the name ``ms`` to
        # something else — renaming it would both invent findings for
        # a package that isn't installed and hide the real one's
        # advisories.
        path_name = _name_from_packages_key(key)
        if path_name is None:
            continue
        depth1 = key.count("node_modules/") == 1
        explicit = entry.get("name")
        name = (explicit if isinstance(explicit, str) and explicit
                else (alias_targets.get(path_name) if depth1 else None)
                or path_name)
        alias = path_name if path_name != name else None
        version = entry.get("version") if isinstance(entry.get("version"), str) else None
        scope = _scope_from_packages_entry(entry)

        pin_style, version_for_record = _classify_packages_entry(entry, version)
        # The root's dependency buckets list DECLARED names — the
        # alias spelling for aliased deps — so directness matches on
        # the install-folder name, not the installed package.
        is_direct = (key.count("node_modules/") == 1
                     and path_name in direct_names)

        deps.append(Dependency(
            ecosystem=ECOSYSTEM,
            name=name,
            version=version_for_record,
            declared_in=path,
            scope=scope,
            is_lockfile=True,
            pin_style=pin_style,
            direct=is_direct,
            purl=build_purl("npm", name, version_for_record),
            parser_confidence=_confidence(pin_style, version_for_record),
            alias_name=alias,
        ))
    return deps


def _direct_names_from_root(root_entry: dict[str, Any]) -> set[str]:
    if not isinstance(root_entry, dict):
        return set()
    names: set[str] = set()
    for key, _scope in _ROOT_KEY_SCOPE:
        block = root_entry.get(key)
        if isinstance(block, dict):
            names.update(k for k in block if isinstance(k, str))
    return names


def _name_from_packages_key(key: str) -> str | None:
    """Extract the install-folder name from a packages-map key.

    npm uses install-path keys like ``"node_modules/foo"`` or
    ``"node_modules/@scope/bar"``. Nested ``node_modules`` (a deep
    transitive copy) yields keys like ``"node_modules/a/node_modules/b"``;
    the relevant name is the rightmost ``node_modules/...`` segment.
    For an aliased install this is the ALIAS spelling — callers
    resolve the installed package separately.
    """
    marker = "node_modules/"
    idx = key.rfind(marker)
    if idx == -1:
        return None
    return key[idx + len(marker):]


def _alias_targets_from_root(root_entry: dict[str, Any]) -> dict[str, str]:
    """Map declared alias → installed package from the root manifest
    echo (``"my-lodash": "npm:lodash@^4.17.21"``). Fallback for
    lockfile rows that omit the explicit ``name`` field."""
    if not isinstance(root_entry, dict):
        return {}
    targets: dict[str, str] = {}
    for key, _scope in _ROOT_KEY_SCOPE:
        block = root_entry.get(key)
        if not isinstance(block, dict):
            continue
        for declared, spec in block.items():
            if not (isinstance(declared, str) and isinstance(spec, str)):
                continue
            split = split_npm_alias(spec)
            if split is not None and split[0] != declared:
                targets[declared] = split[0]
    return targets


def _scope_from_packages_entry(entry: dict[str, Any]) -> str:
    if entry.get("dev") is True:
        return "dev"
    if entry.get("peer") is True:
        return "peer"
    if entry.get("optional") is True:
        return "optional"
    if entry.get("devOptional") is True:
        # Both dev-only on one path and optional on another — most
        # conservative bucket is "dev" so it doesn't appear in main scans.
        return "dev"
    return "main"


def _classify_packages_entry(
    entry: dict[str, Any], version: str | None
) -> tuple[PinStyle, str | None]:
    """Classify pin style for a v2/v3 entry."""
    resolved = entry.get("resolved")
    if isinstance(resolved, str):
        if resolved.startswith(("git+", "git:", "git@")):
            return PinStyle.GIT, version
        if resolved.startswith("file:"):
            return PinStyle.PATH, version
        if resolved.startswith(("http://", "https://")):
            # HTTP tarball — version field is still authoritative.
            return PinStyle.EXACT if version else PinStyle.WILDCARD, version
    if version is None:
        return PinStyle.WILDCARD, None
    return PinStyle.EXACT, version


# ---------------------------------------------------------------------------
# v1 — recursive "dependencies" tree
# ---------------------------------------------------------------------------

def _parse_v1(data: dict[str, Any], path: Path) -> list[Dependency]:
    out: list[Dependency] = []
    direct_names: set[str] = set()

    # The v1 root carries "dependencies" only — no separate dev/peer
    # arrays. Per-entry "dev" / "optional" flags drive scope.
    root_deps = data.get("dependencies", {})
    if isinstance(root_deps, dict):
        for name in root_deps:
            if isinstance(name, str):
                direct_names.add(name)
        _walk_v1(root_deps, path, depth=0, direct_names=direct_names, out=out)
    return out


def _walk_v1(
    deps_block: dict[str, Any],
    path: Path,
    *,
    depth: int,
    direct_names: set[str],
    out: list[Dependency],
) -> None:
    if depth > 64:
        # Pathological depth; npm-real trees rarely exceed 30. Stop
        # recursion to bound work.
        return
    for declared, entry in deps_block.items():
        if not isinstance(declared, str) or not isinstance(entry, dict):
            continue
        version = entry.get("version") if isinstance(entry.get("version"), str) else None
        # v1 records an aliased install as
        # ``"my-lodash": {"version": "npm:lodash@4.17.21"}`` — the
        # installed package and its real version live INSIDE the
        # version string. Record the real package (advisory lookups
        # key on ``name``; the alias spelling previously became the
        # name and the ``npm:…`` string the version, hiding the
        # installed package's advisories) and keep the alias for
        # display / fix-materialisation.
        name = declared
        alias: str | None = None
        if version is not None:
            split = split_npm_alias(version)
            if split is not None:
                name = split[0]
                version = split[1] or None
                alias = declared if name != declared else None
        scope = "main"
        if entry.get("dev") is True:
            scope = "dev"
        elif entry.get("optional") is True:
            scope = "optional"

        pin_style: PinStyle
        if isinstance(entry.get("resolved"), str):
            r = entry["resolved"]
            if r.startswith(("git+", "git:", "git@")):
                pin_style = PinStyle.GIT
            elif r.startswith("file:"):
                pin_style = PinStyle.PATH
            else:
                pin_style = PinStyle.EXACT if version else PinStyle.WILDCARD
        else:
            pin_style = PinStyle.EXACT if version else PinStyle.WILDCARD

        out.append(Dependency(
            ecosystem=ECOSYSTEM,
            name=name,
            version=version,
            declared_in=path,
            scope=scope,
            is_lockfile=True,
            pin_style=pin_style,
            # The v1 tree is keyed by DECLARED names, so directness
            # matches on the declared spelling (the alias, if any).
            direct=(depth == 0 and declared in direct_names),
            purl=build_purl("npm", name, version),
            parser_confidence=_confidence(pin_style, version),
            alias_name=alias,
        ))

        nested = entry.get("dependencies")
        if isinstance(nested, dict):
            _walk_v1(
                nested, path,
                depth=depth + 1,
                direct_names=direct_names,
                out=out,
            )


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _confidence(pin_style: PinStyle, version: str | None) -> Confidence:
    return lockfile_confidence(
        pin_style, version,
        git_reason="package-lock.json git source",
        path_reason="package-lock.json file/url source",
        unversioned_reason="package-lock.json entry without version",
        resolved_reason="package-lock.json resolved entry",
    )


# ``npm-shrinkwrap.json`` is byte-identical to package-lock.json in
# format; npm has only ever emitted that name (the bare
# ``shrinkwrap.json`` spelling previously registered here never
# matched a real file).
register(filenames=["package-lock.json", "npm-shrinkwrap.json"])(parse)
