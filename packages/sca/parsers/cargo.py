"""Cargo (Rust) parser.

Handles ``Cargo.toml`` (manifest) and ``Cargo.lock`` (resolved versions).

Cargo manifests are TOML; lockfiles are TOML too. Cargo's version
grammar is semver with caret as the default — ``"1.0"`` means
``^1.0``, not ``=1.0``. Pin-style classification reflects this:

  - ``"=1.2.3"``                       → EXACT
  - ``"^1.2.3"``, ``"1.2.3"``          → CARET (default)
  - ``"~1.2.3"``                       → TILDE
  - ``"=1"``, ``"=1.2"``, ``">=1.2, <2.0"`` → RANGE
  - ``"*"``                            → WILDCARD
  - ``{ git = "..." }``                → GIT
  - ``{ path = "..." }``               → PATH
  - ``{ workspace = true }``           → unknown (skipped — workspace
                                         inheritance handled at parse time)

Scopes:
  - ``[dependencies]``                  → "main"
  - ``[dev-dependencies]``              → "dev"
  - ``[build-dependencies]``            → "build"
  - ``[target.<cfg>.dependencies]``     → "main" (cfg qualifier dropped;
                                         the dep is still in the tree
                                         on matching platforms)
"""

from __future__ import annotations

import logging
import re
from typing import Any, NamedTuple, TYPE_CHECKING

from ..models import Confidence, Dependency, PinStyle
from ._base import build_purl
from . import _safe_read, register

if TYPE_CHECKING:
    from pathlib import Path

try:
    import tomllib                # Python 3.11+
except ImportError:               # pragma: no cover
    import tomli as tomllib       # type: ignore[no-redef]

logger = logging.getLogger(__name__)


ECOSYSTEM = "Cargo"
_PURL_TYPE = "cargo"

# Maps the TOML scope key → SCA scope value.
_SCOPE_MAP = {
    "dependencies": "main",
    "dev-dependencies": "dev",
    "build-dependencies": "build",
}


@register(filenames=["Cargo.toml"])
def parse_manifest(path: Path) -> list[Dependency]:
    """Parse a ``Cargo.toml`` and emit one Dependency per declared dep.

    Workspace-only manifests (``[workspace]`` section without
    ``[package]``) emit no deps from the manifest itself; their member
    crates are discovered separately. ``workspace = true`` inheritances
    are emitted with version=None and pin_style=UNKNOWN — the resolved
    version comes from the lockfile.
    """
    try:
        data = _load_toml(path)
    except Exception as e:                   # noqa: BLE001
        logger.warning(
            "sca.parsers.cargo: TOML parse failed for %s: %s", path, e)
        return []

    out: list[Dependency] = []
    seen_keys: set[str] = set()

    def add_tables(tables: dict) -> None:
        for scope_key, scope in _SCOPE_MAP.items():
            block = tables.get(scope_key)
            if not isinstance(block, dict):
                continue
            for name, spec in block.items():
                dep = _build_dep(name, spec, scope=scope, declared_in=path)
                if dep is None:
                    continue
                # A package key omits the local name, scope and target.
                # Keep every rename separate from ordinary declarations.
                if dep.name == name:
                    if dep.key() in seen_keys:
                        continue
                    seen_keys.add(dep.key())
                out.append(dep)

    add_tables(data)
    targets = data.get("target")
    if isinstance(targets, dict):
        for target_block in targets.values():
            if isinstance(target_block, dict):
                add_tables(target_block)

    return out


@register(filenames=["Cargo.lock"])
def parse_lockfile(path: Path) -> list[Dependency]:
    """Parse a ``Cargo.lock`` and emit one Dependency per resolved entry.

    The lockfile is the source of truth for resolved versions; the
    direct-vs-transitive distinction comes from cross-referencing the
    lockfile's dependency graph with the manifest's direct deps.
    Cargo.lock alone can't tell us "direct" — we set ``direct=False``
    here and let the join layer (``packages/sca/join.py``) flip the bit
    when a manifest entry is found for the same name.
    """
    try:
        data = _load_toml(path)
    except Exception as e:                   # noqa: BLE001
        logger.warning(
            "sca.parsers.cargo: TOML parse failed for %s: %s", path, e)
        return []

    packages = data.get("package") or []
    if not isinstance(packages, list):
        return []

    out: list[Dependency] = []
    seen_keys: set[tuple[str, str | None]] = set()
    for entry in packages:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        version = entry.get("version")
        if not (isinstance(name, str) and isinstance(version, str)):
            continue
        source = entry.get("source") if isinstance(
            entry.get("source"), str) else None
        pin_style = _lockfile_pin_style(source)
        purl = build_purl(_PURL_TYPE, name, version)
        dep = Dependency(
            ecosystem=ECOSYSTEM,
            name=name,
            version=version,
            declared_in=path,
            scope="main",
            is_lockfile=True,
            pin_style=pin_style,
            direct=False,                    # join layer flips when matched
            purl=purl,
            parser_confidence=Confidence(
                "high",
                reason="Cargo.lock TOML — deterministic structure",
            ),
            source_kind="lockfile",
        )
        # Cargo can resolve the same name and version from multiple sources.
        lock_key = (dep.key(), source)
        if lock_key in seen_keys:
            continue
        seen_keys.add(lock_key)
        out.append(dep)
    return out


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------

def _load_toml(path: Path) -> dict:
    text = _safe_read.read_bounded(path, follow_symlinks=False)
    if text is None:
        # ``read_bounded`` already logged the underlying reason;
        # keep this loader's raise contract for its callers' handlers.
        msg = f"bounded read refused {path}"
        raise OSError(msg)
    return tomllib.loads(text)


def _build_dep(
    name: str,
    spec: Any,
    *,
    scope: str,
    declared_in: Path,
) -> Dependency | None:
    """Translate a Cargo dep spec — string OR table — into a Dependency."""
    version: str | None = None
    pin_style = PinStyle.UNKNOWN
    version_floor = version_ceiling = None
    git_url: str | None = None
    path_ref: str | None = None
    is_workspace_inherit = False
    # Feature-flag awareness: ``optional = true`` + ``features = [...]``.
    # An ``optional = true`` dep is feature-gated — operators only get
    # it installed if a ``[features]`` entry references it. CVEs in
    # such deps may not apply unless the gating feature is active.
    is_optional = False
    declared_features: list | None = None

    git_url: str | None = None  # type: ignore[no-redef]
    path_ref: str | None = None  # type: ignore[no-redef]
    if isinstance(spec, str):
        pin_style, version, version_floor, version_ceiling = _classify_version_spec(spec)
    elif isinstance(spec, dict):
        if spec.get("workspace") is True:
            is_workspace_inherit = True
            pin_style = PinStyle.UNKNOWN
        elif "git" in spec:
            raw_git = spec.get("git")
            if isinstance(raw_git, str):
                git_url = raw_git
            pin_style = PinStyle.GIT
            v = spec.get("version")
            if isinstance(v, str):
                version = v
        elif "path" in spec:
            raw_path = spec.get("path")
            if isinstance(raw_path, str):
                path_ref = raw_path
            pin_style = PinStyle.PATH
            v = spec.get("version")
            if isinstance(v, str):
                version = v
        else:
            v = spec.get("version")
            if isinstance(v, str):
                pin_style, version, version_floor, version_ceiling = _classify_version_spec(v)
        if spec.get("optional") is True:
            is_optional = True
        feats = spec.get("features")
        if isinstance(feats, list):
            declared_features = list(feats)
    else:
        return None

    source_extra: dict[str, Any] = {}
    if isinstance(spec, dict) and not is_workspace_inherit:
        package = spec.get("package")
        if isinstance(package, str) and package.strip() and package != name:
            source_extra["cargo_rename"] = name
            name = package
    # The bare operand alone cannot distinguish =1.2 from >=1.2.
    requirement = spec if isinstance(spec, str) else spec.get("version")
    if (pin_style is PinStyle.RANGE and isinstance(requirement, str)
            and requirement.lstrip().startswith("=") and "," not in requirement):
        source_extra["cargo_partial_eq"] = True
    if is_optional:
        source_extra["cargo_optional"] = True
    if declared_features is not None:
        source_extra["cargo_features"] = declared_features
    if git_url:
        source_extra["cargo_git"] = git_url
    if path_ref:
        source_extra["cargo_path"] = path_ref

    purl = build_purl(_PURL_TYPE, name, version)
    return Dependency(
        ecosystem=ECOSYSTEM,
        name=name,
        version=version,
        declared_in=declared_in,
        scope=scope,
        version_floor=version_floor,
        version_ceiling=version_ceiling,
        is_lockfile=False,
        pin_style=pin_style,
        direct=True,
        purl=purl,
        parser_confidence=Confidence(
            "high",
            reason=("Cargo.toml TOML — deterministic; "
                    "workspace-inherit"
                    if is_workspace_inherit
                    else "Cargo.toml TOML — deterministic"),
        ),
        source_kind="manifest",
        source_extra=source_extra or None,
    )


# Cargo version-spec parser. Cargo treats a bare ``"1.2"`` as ``^1.2``.
# We track the operator and the *bare* version so downstream OSV matching
# has something to compare against.
_VERSION_SPEC_OP_RE = re.compile(
    r"^\s*(=|\^|~|>=?|<=?)\s*(\d[^\s,]*)\s*$",
)


class _VersionSpec(NamedTuple):
    pin_style: PinStyle
    version: str | None
    floor: str | None = None
    ceiling: str | None = None


def _classify_version_spec(spec: str) -> _VersionSpec:
    """Preserve raw fallback specs, but never use an excluded bound as a version."""
    s = spec.strip()
    if not s:
        return _VersionSpec(PinStyle.UNKNOWN, spec)
    if s == "*":
        return _VersionSpec(PinStyle.WILDCARD, spec)
    # Compound (comma-separated) → range.
    if "," in s:
        return _VersionSpec(PinStyle.RANGE, spec)
    m = _VERSION_SPEC_OP_RE.match(s)
    if m:
        op, ver = m.group(1), m.group(2)
        if op == "=":
            if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", ver):
                return _VersionSpec(PinStyle.RANGE, ver)
            return _VersionSpec(PinStyle.EXACT, ver)
        if op == "^":
            return _VersionSpec(PinStyle.CARET, ver)
        if op == "~":
            return _VersionSpec(PinStyle.TILDE, ver)
        if op == ">":
            return _VersionSpec(PinStyle.RANGE, None, floor=ver)
        if op == "<":
            return _VersionSpec(PinStyle.RANGE, None, ceiling=ver)
        return _VersionSpec(PinStyle.RANGE, ver)
    # Bare ``1.2.3`` is implicit caret in Cargo.
    if re.match(r"^\d[\w.\-+]*$", s):
        return _VersionSpec(PinStyle.CARET, s)
    return _VersionSpec(PinStyle.UNKNOWN, spec)


def _lockfile_pin_style(source: str | None) -> PinStyle:
    """Resolved entries in Cargo.lock are exact versions; the *source*
    field tells us whether it came from registry / git / path."""
    if not source:
        # Local path or workspace member — no source URL.
        return PinStyle.PATH
    if source.startswith("git+"):
        return PinStyle.GIT
    return PinStyle.EXACT



__all__ = ["parse_lockfile", "parse_manifest"]
