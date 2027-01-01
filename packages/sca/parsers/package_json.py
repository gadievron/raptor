"""npm package.json parser.

Handles ``dependencies``, ``devDependencies``, ``peerDependencies``,
``optionalDependencies`` (and ``bundleDependencies``, treated as direct
deps with main scope). Lockfiles (``package-lock.json``, ``yarn.lock``,
``pnpm-lock.yaml``) are parsed elsewhere; this module is the manifest-
only view.

Scope mapping:
- ``dependencies``        → main
- ``devDependencies``     → dev
- ``peerDependencies``    → peer
- ``optionalDependencies``→ optional
- ``bundleDependencies``  → main (explicit names or all ``dependencies``
                            when true)

Pin-style classification covers npm's range grammar; anything we can't
classify drops to ``unknown`` rather than guessing.

npm aliases (``"my-lodash": "npm:lodash@^4.17.21"``): the dep row
records the REAL (installed) package as ``name`` — advisory lookups,
purls, and cross-run identity key on what actually ships — with the
manifest's alias spelling preserved in ``alias_name``. All npm-family
parsers (package.json, package-lock.json, yarn.lock, pnpm-lock.yaml)
follow the same rule.

Modern monorepo / workspace specs:

- ``workspace:^1.0.0``, ``workspace:*``, ``workspace:~`` (pnpm /
  Yarn Berry) — the dep is an internal workspace package, not a
  registry entry. Recorded with ``pin_style=PATH`` and
  ``version=None`` so OSV doesn't query it.
- ``catalog:`` and ``catalog:<name>`` (pnpm 9) — references a
  shared version pin in ``pnpm-workspace.yaml``. The parser walks
  up to find that file (cached per-root), resolves the catalog
  entry, and substitutes the actual version spec before
  classification. Unresolved catalogs (no YAML, no entry, PyYAML
  unavailable) are recorded with ``pin_style=UNKNOWN`` and a
  diagnostic ``parser_confidence`` reason.

Project-wide pins (``resolutions``, ``overrides``):

- ``resolutions`` (Yarn classic + Berry) — pin a transitive dep
  to a specific version, project-wide. The pin overrides whatever
  the dep tree would otherwise resolve to.
- ``overrides`` (npm 7+) — same mechanism, npm's name for it.

Both fields are read and emitted as Dependency rows with
``source_kind="override"`` and ``direct=True``; parser confidence
follows the spec shape like any other row (high for a structured
version, medium for git/path/wildcard specs, low for unrecognised
ones). Operators care about these because they're explicit
security pins. CVE matching against the pinned version means
operators see whether their pin actually clears the advisory.

Nested ``overrides`` (``"overrides": {"foo": {"bar": "1.0"}}``,
which means "pin bar to 1.0 within foo's tree") are flattened
naively: each leaf produces one row. The rows lose the "only
within X's tree" qualifier, but for advisory-matching purposes
this over-reports rather than under-reports — the operator sees
all pins.

Lifecycle scripts (``preinstall``, ``install``, ``postinstall``,
``prepare``, ``prepublish``) are not recorded as Dependency rows here.
The supply-chain heuristic layer reads the same file directly to flag
suspicious lifecycle hooks; recording them twice would make dedup harder.
"""

from __future__ import annotations

import json as _json
import logging
import re
from pathlib import Path

from ..models import Confidence, Dependency, PinStyle
from ._base import PARSE_ESCAPE_ERRORS, build_purl, manifest_confidence
from ..versions import semver
from . import _safe_read, register
from ._npm_alias import split_npm_alias as _split_npm_alias

logger = logging.getLogger(__name__)

ECOSYSTEM = "npm"

# (package.json key, scope value)
_DEP_BUCKETS = (
    ("dependencies", "main"),
    ("devDependencies", "dev"),
    ("peerDependencies", "peer"),
    ("optionalDependencies", "optional"),
)

# Comparator characters that indicate a multi-bound range, e.g.
# ">=1.0.0 <2.0.0" or "1.0.0 - 2.0.0". Used after ruling out caret/tilde.
# Range markers: single comparator/union chars plus the spaced-hyphen
# range form — all substring-tested uniformly (a tuple, not a set
# union of chars and a string, which only worked by the accident of
# set iteration feeding a substring check).
_RANGE_MARKERS = ("<", ">", "=", "|", " - ")
# A git object name is hex, 7-40 chars — but an ALL-DIGIT string of
# that length is far likelier a bare version ("1234567" as a datelike
# or build number) than a commit that happens to spell only digits;
# require at least one hex LETTER before classifying as a git pin.
_HEX_SHA = re.compile(r"^(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}$", re.IGNORECASE)
# npm x-ranges omit a minor or patch component or use a wildcard in
# its place. Match whole components so suffixes like "-beta.x" stay exact.
_COMPONENT = r"(?:0|[1-9][0-9]*)"
_PARTIAL_VERSION = re.compile(
    rf"v?{_COMPONENT}(?:\.(?:{_COMPONENT}|[xX*])(?:\.[xX*])?)?"
)
_BARE_VERSION = re.compile(r"^v?\d+(?:\.\d+){0,2}(?:[-+].+)?$")


def parse(path: Path) -> list[Dependency]:
    data = _load(path)
    if data is None:
        return []

    deps: list[Dependency] = []
    optional = data.get("optionalDependencies")
    for key, scope in _DEP_BUCKETS:
        block = data.get(key)
        if not isinstance(block, dict):
            continue
        for name, raw_spec in block.items():
            # npm applies optional precedence to the literal key before
            # alias resolution. Ignore non-string specs as _build_dep does.
            if (
                key == "dependencies"
                and isinstance(optional, dict)
                and isinstance(optional.get(name), str)
            ):
                continue
            d = _build_dep(name, raw_spec, scope, path)
            if d is not None:
                deps.append(d)

    # npm prefers the canonical spelling even when explicitly disabled.
    bundle = data.get("bundleDependencies", data.get("bundledDependencies"))
    if bundle is True:
        declared = data.get("dependencies")
        bundle = list(declared) if isinstance(declared, dict) else []
    if isinstance(bundle, list):
        for name in bundle:
            if not isinstance(name, str):
                continue
            d = _build_dep(name, "*", "main", path)
            if d is not None:
                # Mark explicitly so a downstream consumer can spot
                # bundling without re-reading the manifest.
                d.parser_confidence = Confidence(
                    "high",
                    reason="bundleDependencies entry; version unspecified",
                )
                deps.append(d)

    # ``resolutions`` (Yarn classic + Berry) and ``overrides`` (npm 7+) —
    # project-wide pins of transitive deps. Both fields are emitted as
    # ``source_kind="override"`` so the report can group them, and
    # advisory matching fires against the pinned version (operators
    # care: "did my pin actually clear the CVE?").
    for key in ("overrides", "resolutions"):
        block = data.get(key)
        if isinstance(block, dict):
            for name, spec in _flatten_overrides(block):
                d = _build_dep(name, spec, "main", path)
                if d is not None:
                    d.source_kind = "override"
                    deps.append(d)

    # ``workspaces`` linkage. If this package.json is the ROOT of an
    # npm/Yarn workspace, stamp ``workspace_root`` on every dep with
    # the root dir. If this package.json is a MEMBER of a workspace
    # declared by an ancestor, stamp ``workspace_root`` with that
    # ancestor's dir. Either way, the substrate downstream
    # (hygiene checks, divergent-version detection) gets a stable
    # identity for grouping.
    #
    # pnpm-workspace.yaml takes precedence when both exist (rare
    # but legal — projects migrating between tooling sometimes carry
    # both for compat). The pnpm root is the canonical workspace
    # root for that toolchain; the npm-shaped ``workspaces`` field
    # is usually present for ecosystem-tool compatibility, not for
    # an actual second workspace structure.
    if deps:
        from ._pnpm_catalog import (
            find_npm_workspace_root,
            find_workspace_root as find_pnpm_workspace_root,
        )
        ws_root = (
            find_pnpm_workspace_root(path)
            or find_npm_workspace_root(path)
        )
        if ws_root is None:
            # Maybe this IS the root: it has its own ``workspaces``
            # field declaring members under itself. Stamp with
            # ``path.parent`` so its deps cluster with the
            # workspace's other members.
            ws_field = data.get("workspaces")
            has_ws_field = (
                isinstance(ws_field, list)
                or (isinstance(ws_field, dict)
                    and isinstance(ws_field.get("packages"), list))
            )
            if has_ws_field:
                ws_root = path.parent.resolve()
        if ws_root is not None:
            for d in deps:
                d.workspace_root = ws_root

    return deps


def extract_project_license(path: Path) -> str | None:
    """License the manifest declares for the PROJECT ITSELF.

    A manifest-level license describes the project, not its deps —
    it feeds the SBOM metadata/root component, never ``Dependency.
    declared_license`` (dep licenses come from registry enrichment,
    or stay None for the policy's ``on_unknown`` path).
    """
    data = _load(path)
    if data is None:
        return None
    return _extract_license(data)


def _load(path: Path) -> dict[str, object] | None:
    """Read + JSON-parse a package.json; None on any failure."""
    text = _safe_read.read_bounded(path, follow_symlinks=False)
    if text is None:
        # ``read_bounded`` already logged the underlying reason
        # (oversize, unreadable, symlink escape, non-regular file).
        return None

    try:
        data = _json.loads(text.removeprefix("\ufeff"))
    except (_json.JSONDecodeError, *PARSE_ESCAPE_ERRORS) as e:  # type: ignore[misc]  # hostile-input escape classes
        logger.warning(
            "sca.parsers.package_json: JSON parse failed for %s: %s", path, e
        )
        return None
    if not isinstance(data, dict):
        # Canonical parse-failed shape so the whole-file failure lands
        # in the run report's structured parse_failures (a repo of
        # array-rooted package.json files must not read as a clean
        # "0 deps analysed").
        logger.warning(
            "sca.parsers.package_json: JSON parse failed for %s: "
            "top-level is not an object", path,
        )
        return None
    return data


def _flatten_overrides(
    block: dict[str, object],
    parent_chain: tuple[str, ...] = (),
) -> list[tuple[str, str]]:
    """Walk an ``overrides`` / ``resolutions`` block and yield
    ``(package_name, version_spec)`` pairs.

    Both flat (``"foo": "1.0"``) and nested (``"foo": {"bar": "1.0"}``,
    "pin bar to 1.0 within foo's tree") shapes are supported.
    Nested entries lose their tree-scoping context — every leaf
    becomes one row. This over-reports rather than under-reports
    for advisory-matching purposes; the operator sees all pins.

    Yarn Berry's ``"foo@npm:^1.0": "1.0.5"`` descriptor-keyed shape
    is normalised by stripping everything after the first ``@``
    that comes after position 0 (``foo@npm:^1.0`` → ``foo``).
    Scoped packages (``@scope/pkg@npm:^1.0``) keep the leading
    ``@``.
    """
    out: list[tuple[str, str]] = []
    for raw_name, value in block.items():
        if not isinstance(raw_name, str):
            continue
        name = _strip_descriptor(raw_name)
        if not name:
            continue
        if isinstance(value, str):
            out.append((name, value))
        elif isinstance(value, dict):
            # Yarn Berry's "." key inside a nested override is the
            # tree-root version pin (most common case).
            root_pin = value.get(".")
            if isinstance(root_pin, str):
                out.append((name, root_pin))
            out.extend(_flatten_overrides(
                {k: v for k, v in value.items() if k != "."},
                parent_chain=parent_chain + (name,),
            ))
    return out


def _strip_descriptor(spec_key: str) -> str:
    """Normalise an ``overrides`` / ``resolutions`` key into a plain
    package name.

    ``foo`` → ``foo``
    ``foo@npm:^1.0`` → ``foo``
    ``@scope/pkg`` → ``@scope/pkg``
    ``@scope/pkg@npm:^1.0`` → ``@scope/pkg``

    Yarn's parent/child resolution shape: ``parent/child`` (no
    leading ``@``) means "pin ``child`` only when ``parent``
    transitively pulls it in". The package name to record is the
    CHILD — the parent is only a position filter. Surfaced by the
    May 2026 200-project sweep when Grafana's package.json had
    ``"ngtemplate-loader/loader-utils": "^2.0.0"`` and the parser
    used the whole ``parent/child`` string as the package name,
    producing a URL-encoded ``parent%2Fchild`` registry lookup
    that npm returned 405 on.

    ``ngtemplate-loader/loader-utils`` → ``loader-utils``

    The key is parsed as a ``/``-separated chain of package
    segments (a segment is ``name`` or ``@scope/name``; ``**``
    globs are position wildcards) and the LAST package in the
    chain is the pin target. Segment-aware parsing matters for
    scoped parents and deep chains — the previous single-split
    logic returned the whole key for ``@scope/parent/child``
    (garbage registry lookup) and ``b/c`` for ``a/b/c``.
    """
    parts = spec_key.split("/")
    packages: list[str] = []
    i = 0
    while i < len(parts):
        seg = parts[i]
        if seg.startswith("@") and i + 1 < len(parts):
            # Scope marker — the package is ``@scope/name``.
            packages.append(seg + "/" + parts[i + 1])
            i += 2
            continue
        packages.append(seg)
        i += 1
    # Last non-glob package in the chain is the pinned one.
    name = ""
    for cand in reversed(packages):
        if cand and cand != "**":
            name = cand
            break
    if not name:
        return ""
    # Strip a trailing ``@selector`` descriptor. For scoped names the
    # leading ``@`` is the scope marker, so search after the slash.
    search_from = name.find("/") + 1 if name.startswith("@") else 0
    sep = name.find("@", max(search_from, 1))
    if sep > 0:
        name = name[:sep]
    return name


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------

def _extract_license(data: dict[str, object]) -> str | None:
    """Read the ``license`` / ``licenses`` field from a package.json.

    Handles all three shapes seen in real-world manifests:
    - ``"license": "MIT"``                              (SPDX string, current)
    - ``"license": {"type": "MIT", ...}``               (legacy single-object)
    - ``"licenses": [{"type": "MIT"}, {"type": "ISC"}]`` (deprecated array)
    """
    raw = data.get("license")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    if isinstance(raw, dict):
        t = raw.get("type") or raw.get("name")
        if isinstance(t, str) and t.strip():
            return t.strip()
    arr = data.get("licenses")
    if isinstance(arr, list):
        names = []
        for item in arr:
            if isinstance(item, dict):
                t = item.get("type") or item.get("name")
                if isinstance(t, str) and t.strip():
                    names.append(t.strip())
            elif isinstance(item, str) and item.strip():
                names.append(item.strip())
        if names:
            # Multiple licenses: surface the lot as a SPDX-OR expression
            # so downstream consumers don't lose information.
            return " OR ".join(names) if len(names) > 1 else names[0]
    return None


def _build_dep(
    name: str,
    raw_spec: object,
    scope: str,
    path: Path,
) -> Dependency | None:
    if not isinstance(name, str) or not name:
        return None
    if not isinstance(raw_spec, str):
        # Some lockfile-merged manifests inline objects; we treat those
        # as opaque and skip rather than emit a half-row.
        return None
    spec = raw_spec.strip()

    # ``catalog:`` reference (pnpm 9). Resolve via pnpm-workspace.yaml
    # if findable; otherwise emit an UNKNOWN-pin row so the operator
    # at least sees the dep name.
    catalog_unresolved = False
    if spec.startswith("catalog:"):
        from ._pnpm_catalog import (
            find_workspace_root,
            get_catalogs,
            resolve_catalog_spec,
        )
        root = find_workspace_root(path)
        if root is not None:
            catalogs = get_catalogs(root)
            resolved = resolve_catalog_spec(spec, name, catalogs)
            if resolved is not None:
                spec = resolved.strip()
            else:
                catalog_unresolved = True
        else:
            catalog_unresolved = True
        if catalog_unresolved:
            return Dependency(
                ecosystem=ECOSYSTEM,
                name=name, version=None, declared_in=path, scope=scope,
                is_lockfile=False, pin_style=PinStyle.UNKNOWN,
                direct=True,
                purl=build_purl("npm", name, None),
                parser_confidence=Confidence(
                    "low",
                    reason=(
                        f"pnpm catalog reference {raw_spec!r} could "
                        f"not be resolved (no pnpm-workspace.yaml or "
                        f"no matching catalog entry)"
                    ),
                ),
            )

    pin_style, version, npm_alias_target = _classify(spec)
    # npm alias (``"my-lodash": "npm:lodash@^4.17.21"``): the REAL
    # (installed) package is the canonical name — OSV queries key on
    # ``Dependency.name``, so recording the alias spelling hid the
    # installed package's advisories (a lockfile-less project with an
    # aliased manifest entry queried the alias name and missed every
    # advisory). The manifest's literal spelling is preserved in
    # ``alias_name`` for display and fix-materialisation.
    real_name = npm_alias_target or name
    alias_name = name if npm_alias_target and npm_alias_target != name else None
    # Record the semver corridor (caret/tilde/range -> floor & ceiling) so
    # harden can place a ranged dep relative to its floor and keep a bump
    # inside the ceiling. For an alias the corridor comes from the range
    # AFTER the alias target. Exact / git specs yield (None, None).
    corridor_spec = spec
    if npm_alias_target:
        alias_split = _split_npm_alias(spec)
        corridor_spec = alias_split[1] if alias_split else ""
    elif spec.startswith("npm:"):
        # Bare protocol form (``npm:^2.1.3``) — the range follows the
        # prefix directly.
        corridor_spec = spec[len("npm:"):]
    version_floor, version_ceiling = semver.bounds(corridor_spec)

    return Dependency(
        ecosystem=ECOSYSTEM,
        name=real_name,
        version=version,
        declared_in=path,
        scope=scope,
        is_lockfile=False,
        pin_style=pin_style,
        direct=True,
        purl=build_purl("npm", real_name, version),
        parser_confidence=_confidence(pin_style, version),
        alias_name=alias_name,
        version_floor=version_floor,
        version_ceiling=version_ceiling,
    )


def _classify(spec: str) -> tuple[PinStyle, str | None, str | None]:
    """Return (pin_style, version_for_record, npm_alias_target_or_None).

    For an alias like ``"npm:lodash@^4.17.0"``, the alias target is
    returned so the dep records the actual installed package; the spec
    governing the pin style is the right-hand side.
    """
    if not spec:
        return PinStyle.WILDCARD, None, None

    # npm: alias → recurse on the right-hand side.
    if spec.startswith("npm:"):
        split = _split_npm_alias(spec)
        if split is None:
            rest = spec[len("npm:"):]
            if rest.startswith("@"):
                # Malformed scope-shaped target (``npm:@scope`` with
                # no name) — not a range either; don't let the scope
                # marker leak into the version/purl.
                return PinStyle.UNKNOWN, None, None
            # ``npm:<range>`` protocol form — classify the range for
            # the declared name itself.
            # A bare numeric protocol token like npm:2048 historically
            # records a version of the declared package.
            if rest.isascii() and rest.isdecimal():
                return PinStyle.EXACT, rest, None
            pin, ver, _ = _classify(rest)
            return pin, ver, None
        target, inner_spec = split
        pin, ver, _ = _classify(inner_spec)
        return pin, ver, target

    # ``workspace:`` references (pnpm + Yarn Berry) — internal
    # workspace package, not a registry entry. Marked as PATH so OSV
    # lookups skip it. Forms: ``workspace:^1.0``, ``workspace:*``,
    # ``workspace:~``, ``workspace:./pkgs/foo``.
    if spec.startswith("workspace:"):
        return PinStyle.PATH, None, None

    # Wildcards.
    if spec in ("*", "x", "X", "latest", ""):
        return PinStyle.WILDCARD, None, None

    # Git references (git+https://, git+ssh://, git://, github:owner/repo,
    # bitbucket:..., gitlab:..., gist:...).
    if (
        spec.startswith(("git+", "git:", "git@", "github:", "bitbucket:", "gitlab:", "gist:")) or ("://" in spec and spec.split("://", 1)[0].endswith("git"))
    ):
        # Try to extract a #ref or #semver: spec for the version field.
        version: str | None = None
        if "#" in spec:
            tag = spec.split("#", 1)[1]
            version = tag[len("semver:"):] if tag.startswith("semver:") else tag
        return PinStyle.GIT, version, None

    # Local paths.
    if spec.startswith(("file:", "./", "../", "/", "~/")):
        return PinStyle.PATH, None, None

    # Tarball URLs.
    if spec.startswith(("http://", "https://")):
        # Tarball; treat as path-like for pinning purposes (resolved by
        # URL, not by version range).
        return PinStyle.PATH, None, None

    # Caret / tilde.
    if spec.startswith("^"):
        return PinStyle.CARET, spec[1:].strip() or None, None
    if spec.startswith("~"):
        return PinStyle.TILDE, spec[1:].strip() or None, None

    # Multi-bound or comparator-based range.
    if any(marker in spec for marker in _RANGE_MARKERS):
        return PinStyle.RANGE, spec, None

    # Bare version: treat as exact unless it's a SHA (which npm allows
    # for resolved git installs without a prefix — rare in package.json).
    if _HEX_SHA.match(spec):
        return PinStyle.GIT, spec, None

    # Preserve the existing treatment of all-digit SHA-shaped build
    # numbers (e.g. 1234567) as exact versions.
    if _PARTIAL_VERSION.fullmatch(spec) and not (
        spec.isdecimal() and 7 <= len(spec) <= 40
    ):
        return PinStyle.WILDCARD, None, None

    if _BARE_VERSION.match(spec):
        return PinStyle.EXACT, spec, None

    return PinStyle.UNKNOWN, spec, None


def _confidence(pin_style: PinStyle, version: str | None) -> Confidence:
    return manifest_confidence(
        pin_style, version,
        unrecognised_reason="package.json spec unrecognised",
        git_path_reason=(
            "package.json points to git/path source; version best-effort"
        ),
        unpinned_reason="package.json wildcard version",
        pinned_reason="package.json structured field",
    )



register(filenames=["package.json"])(parse)
