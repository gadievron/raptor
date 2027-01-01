"""poetry.lock parser — Poetry's lockfile (TOML).

Package fields across Poetry lockfile versions:

    [[package]]
    name        = "django"
    version     = "4.2.7"
    optional    = false
    python-versions = ">=3.8"
    category    = "main"     # legacy
    groups      = ["main"]   # newer lockfiles

    [package.source]
    type       = "git" | "url" | "directory" | "file" | "legacy"
    url        = "..."
    reference  = "main"
    resolved_reference = "<sha>"

    [metadata]
    lock-version = "2.1"

Legacy ``category`` takes precedence. Otherwise, packages belonging only
to named non-main groups use dev scope, matching the manifest reader.
Missing or malformed groups and any membership in main yield main scope.
Version confidence depends on the pin and source.

Direct vs transitive cannot be derived from poetry.lock alone — every
package is listed flat. We record ``direct=False`` and let the join
pass flip rows that also appear in pyproject.toml.
"""

from __future__ import annotations

import logging
import sys
from typing import Any, TYPE_CHECKING
from urllib.parse import quote

from ..models import Confidence, Dependency, PinStyle
from ..naming import pep503_name
from ._base import PARSE_ESCAPE_ERRORS, build_purl, lockfile_confidence
from . import _safe_read, register

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

_tomllib = None
if sys.version_info >= (3, 11):
    import tomllib as _tomllib            # type: ignore[no-redef,assignment]
else:                                     # pragma: no cover — env-dependent
    try:
        import tomli as _tomllib          # type: ignore[no-redef]
    except ImportError:
        logger.warning(
            "sca.parsers.poetry_lock: 'tomli' not installed (required on "
            "Python <3.11) — poetry.lock files will be skipped."
        )

ECOSYSTEM = "PyPI"


def parse(path: Path) -> list[Dependency]:
    if _tomllib is None:
        logger.warning(
            "sca.parsers.poetry_lock: skipping %s — no TOML reader available",
            path,
        )
        return []
    text = _safe_read.read_bounded(path, follow_symlinks=False)
    if text is None:
        # ``read_bounded`` already logged the underlying reason.
        return []

    try:
        data = _tomllib.loads(text)
    except (_tomllib.TOMLDecodeError, *PARSE_ESCAPE_ERRORS) as e:  # hostile-input escape classes
        logger.warning(
            "sca.parsers.poetry_lock: TOML parse failed for %s: %s", path, e
        )
        return []

    packages = data.get("package")
    if not isinstance(packages, list):
        return []

    deps: list[Dependency] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        d = _build_dep(pkg, path)
        if d is not None:
            deps.append(d)
    return deps


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------

def _build_dep(pkg: dict[str, Any], path: Path) -> Dependency | None:
    name = pkg.get("name")
    version_text = pkg.get("version")
    if not isinstance(name, str) or not name:
        return None

    source = pkg.get("source") if isinstance(pkg.get("source"), dict) else None
    pin_style: PinStyle
    version: str | None = version_text if isinstance(version_text, str) else None
    purl_version = version
    confidence_reason: str

    if source and source.get("type") == "git":
        pin_style = PinStyle.GIT
        # Prefer the resolved (post-fetch) commit if Poetry recorded it;
        # fall back to the operator-supplied reference.
        for key in ("resolved_reference", "reference"):
            ref = source.get(key)
            if isinstance(ref, str) and ref.strip():
                version = ref
                purl_version = quote(ref, safe="")
                break
        confidence_reason = "poetry.lock git source"
    elif source and source.get("type") in ("file", "directory", "url"):
        pin_style = PinStyle.PATH
        confidence_reason = f"poetry.lock {source.get('type')} source"
    else:
        pin_style = PinStyle.EXACT if version else PinStyle.WILDCARD
        confidence_reason = "poetry.lock resolved entry"

    scope = _infer_scope(pkg)

    return Dependency(
        ecosystem=ECOSYSTEM,
        name=pep503_name(name),
        version=version,
        declared_in=path,
        scope=scope,
        is_lockfile=True,
        pin_style=pin_style,
        direct=False,
        purl=build_purl("pypi", pep503_name(name), purl_version),
        parser_confidence=_confidence(pin_style, version, confidence_reason),
    )


def _infer_scope(pkg: dict[str, Any]) -> str:
    if "category" in pkg:
        return "dev" if pkg["category"] == "dev" else "main"

    groups = pkg.get("groups")
    if not isinstance(groups, list) or not groups:
        return "main"
    for group in groups:
        if not isinstance(group, str) or group.strip().lower() in ("", "main"):
            return "main"
    return "dev"


def _confidence(
    pin_style: PinStyle,
    version: str | None,
    base_reason: str,
) -> Confidence:
    return lockfile_confidence(
        pin_style, version,
        git_reason=base_reason,
        path_reason=base_reason,
        unversioned_reason="poetry.lock entry without version",
        resolved_reason=base_reason,
    )



register(filenames=["poetry.lock"])(parse)
