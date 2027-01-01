"""Gradle build-script DSL parser (``build.gradle`` / ``build.gradle.kts``).

The Gradle DSL is Turing-complete (Groovy or Kotlin), so we deliberately
do not execute it. We regex-match the most common dependency-declaration
shapes:

  Groovy DSL:
      implementation 'group:artifact:version'
      api group: 'g', name: 'a', version: '1.2.3'
      compileOnly "group:artifact:$version"      // string interpolation
      testImplementation 'group:artifact'         // version omitted

  Kotlin DSL:
      implementation("group:artifact:1.2.3")
      api("group:artifact:1.2.3")

Configurations recognised: ``implementation``, ``api``, ``compileOnly``,
``runtimeOnly``, ``testImplementation``, ``testCompileOnly``,
``testRuntimeOnly``, ``annotationProcessor``, ``kapt``, ``ksp``.

Confidence is ``medium`` because:
  - String interpolation values (``$version``) we leave as-is in the
    version field — they're not real versions but we can't resolve
    them without executing the script. NOTE this diverges from the
    Maven posture, which refuses unresolved ``${...}`` at apply
    (nothing reference-shaped reaches dep.version/purl there): a
    ``$var`` version here IS recorded verbatim and can't OSV-match.
    Documented divergence — Gradle interpolation has no effective-POM
    equivalent to resolve against; changing to refusal would drop the
    dep row entirely rather than surface it unpinnable.
  - Conditional ``if`` / ``when`` branches mean we may emit deps that
    aren't actually included (or miss ones that are).

``settings.gradle(.kts)`` (workspace declaration) routes through the
same parser: discovery classifies it as a Maven manifest, and any
dependency-configuration declarations it carries (rare, but legal in
``buildscript`` blocks) match the same regexes. A settings script
with none simply yields zero rows — parsed, not silently dropped.
``init.gradle`` (global) and plugin-block dep declarations remain
out of scope.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import quote

from ..models import Confidence, Dependency, PinStyle
from ._base import build_purl, iter_walk_up
from . import _safe_read, register
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


ECOSYSTEM = "Maven"
_PURL_TYPE = "maven"

# Configurations that introduce a runtime / build-time dep. Each maps
# to a SCA scope value.
_CONFIG_TO_SCOPE = {
    "implementation": "main",
    "api": "main",
    "compileOnly": "main",
    "runtimeOnly": "main",
    "compile": "main",                    # deprecated but still seen
    "runtime": "main",                    # deprecated but still seen
    "kapt": "build",
    "ksp": "build",
    "annotationProcessor": "build",
    "testImplementation": "test",
    "testApi": "test",
    "testCompileOnly": "test",
    "testRuntimeOnly": "test",
    "androidTestImplementation": "test",
    "debugImplementation": "main",
    "debugApi": "main",
    "debugCompileOnly": "main",
    "debugRuntimeOnly": "main",
    "releaseImplementation": "main",
    "releaseApi": "main",
    "releaseCompileOnly": "main",
    "releaseRuntimeOnly": "main",
}


# Form 1 (single-string): ``implementation 'g:a:v'`` /
#                          ``implementation "g:a:v"`` /
#                          ``implementation("g:a:v")``  (Kotlin).
# We match the config keyword anywhere a word-boundary precedes it (not
# just line-start) so single-line forms like
# ``dependencies { implementation 'g:a:v' }`` parse too.
#
# The keyword/paren gap is ``\s*(?:\(\s*)?`` in every pattern below —
# same accepted language as the previous ``\s*\(?\s*`` but the two
# whitespace runs are separated by a mandatory ``(``, so a hostile
# keyword followed by a long space run no longer explores O(n^2)
# split points (same fix as the gemfile/nuget parsers).
_SINGLE_STRING_RE = re.compile(
    r"""\b(?P<config>[a-zA-Z]+)
        \s*(?:\(\s*)?
        (?P<quote>['"])
        (?P<coord>[A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+(?::[^'"]+)?)
        (?P=quote)
    """,
    re.VERBOSE,
)

# Form 2 (named-args, Groovy):
#   implementation group: 'g', name: 'a', version: '1.2.3'
_NAMED_ARGS_RE = re.compile(
    r"""\b(?P<config>[a-zA-Z]+)\s*(?:\(\s*)?
        group\s*:\s*(?P<gq>['"])(?P<group>[^'"]+)(?P=gq)\s*,\s*
        name\s*:\s*(?P<nq>['"])(?P<name>[^'"]+)(?P=nq)\s*
        (?:,\s*version\s*:\s*(?P<vq>['"])(?P<version>[^'"]+)(?P=vq)\s*)?
    """,
    re.VERBOSE,
)

# Form 3 (Gradle version catalog accessor):
#   implementation(libs.spring.boot.starter)        // Kotlin DSL
#   implementation libs.spring.boot.starter         // Groovy
#   testImplementation libs.junit.jupiter
# The accessor ``libs.<x>.<y>.<z>`` derives from a TOML alias
# ``x-y-z`` (Gradle replaces ``-`` / ``_`` with ``.`` when
# generating the accessor). Resolution happens at parse time
# via the catalog map. Plugin form ``alias(libs.plugins.X)``
# is handled separately — plugin coords don't go through the
# dependency-config path.
_CATALOG_ACCESSOR_RE = re.compile(
    r"""\b(?P<config>[a-zA-Z]+)\s*(?:\(\s*)?
        libs\.(?P<accessor>[A-Za-z0-9_.]+)
    """,
    re.VERBOSE,
)
_PLUGIN_ACCESSOR_RE = re.compile(
    r"""\balias\s*(?:\(\s*)?libs\.plugins\.(?P<accessor>[A-Za-z0-9_.]+)
    """,
    re.VERBOSE,
)


_SCRIPT_TOKEN = re.compile(r"""//[^\r\n]*|/\*|["'{}]""")
_GROOVY_TOKEN = re.compile(r"""\$/|[=~(,]\s*/(?![*/])|""" + _SCRIPT_TOKEN.pattern)
_BLOCK_MARKER = re.compile(r"/\*|\*/")
_BLOCK_END = re.compile(r"\*/")


def _without_comments(text: str, *, kotlin: bool) -> str:
    """Replace comments with whitespace before matching any declaration form."""
    if "//" not in text and "/*" not in text:
        return text

    block_marker = _BLOCK_MARKER if kotlin else _BLOCK_END
    script_token = _SCRIPT_TOKEN if kotlin else _GROOVY_TOKEN
    parts: list[str] = []
    start = pos = 0
    # Each template expression suspends its string until the matching
    # brace. Keep nested strings and lambda braces on the same stack.
    stack: list[str] = []
    while pos < len(text):
        if stack and stack[-1] != "}":
            quote = stack[-1]
            if text.startswith(quote, pos):
                stack.pop()
                pos += len(quote)
            elif quote[0] != "'" and text.startswith("${", pos):
                stack.append("}")
                pos += 2
            elif quote == "/$":
                # Dollar slashy literals escape a dollar or slash with $.
                pos += 2 if text.startswith(("$$", "$/"), pos) else 1
            elif quote == "/":
                pos += 2 if text.startswith("\\/", pos) else 1
            elif text[pos] == "\\" and not (kotlin and len(quote) == 3):
                pos += 2
            else:
                if len(quote) == 1 and text[pos] in "\r\n":
                    stack.pop()
                pos += 1
            continue
        match = script_token.search(text, pos)
        if match is None:
            break
        token = match.group()
        pos = match.end()
        if token == "$/":
            stack.append("/$")
            continue
        if token[0] in "=~(,":
            stack.append("/")
            continue
        if token in ("{", "}"):
            if stack:
                if token == "{":
                    stack.append("}")
                else:
                    stack.pop()
            continue
        if token == "/*":
            depth = 1
            while depth:
                marker = block_marker.search(text, pos)
                if marker is None:
                    pos = len(text)
                    break
                pos = marker.end()
                if marker.group() == "*/":
                    depth -= 1
                else:
                    depth += 1
        elif not token.startswith("//"):
            # Kotlin triple-quoted strings are raw. Groovy also allows
            # triple single quotes and honours escapes in both forms.
            triple = (not kotlin or token == '"') and text.startswith(token * 2, pos)
            if triple:
                token *= 3
                pos += 2
            stack.append(token)
            continue

        parts.append(text[start:match.start()])
        parts.append(" " * (pos - match.start()))
        start = pos

    parts.append(text[start:])
    return "".join(parts)


@register(filenames=[
    "build.gradle", "build.gradle.kts",
    # Settings scripts are classified by discovery; routing them here
    # means they're actually parsed (usually yielding zero rows)
    # instead of silently dropped with no parser at dispatch.
    "settings.gradle", "settings.gradle.kts",
])
def parse(path: Path) -> list[Dependency]:
    """Parse a Gradle build script and emit one Dependency per
    recognised dependency declaration."""
    text = _safe_read.read_bounded(path, follow_symlinks=False)
    if text is None:
        # ``read_bounded`` already logged the underlying reason.
        return []

    text = _without_comments(text, kotlin=path.suffix == ".kts")
    out: list[Dependency] = []
    seen: set = set()

    for m in _SINGLE_STRING_RE.finditer(text):
        config = m.group("config")
        scope = _CONFIG_TO_SCOPE.get(config)
        if scope is None:
            continue
        coord = m.group("coord")
        parts = coord.split(":")
        if len(parts) < 2:
            continue
        group, name = parts[0], parts[1]
        version = parts[2] if len(parts) >= 3 else None
        dep = _build_dep(group, name, version,
                          scope=scope, declared_in=path)
        if dep is None or dep.key() in seen:
            continue
        seen.add(dep.key())
        out.append(dep)

    for m in _NAMED_ARGS_RE.finditer(text):
        config = m.group("config")
        scope = _CONFIG_TO_SCOPE.get(config)
        if scope is None:
            continue
        group = m.group("group")
        name = m.group("name")
        version = m.group("version")
        dep = _build_dep(group, name, version,
                          scope=scope, declared_in=path)
        if dep is None or dep.key() in seen:
            continue
        seen.add(dep.key())
        out.append(dep)

    # Gradle version-catalog accessors. ``libs.X.Y.Z`` resolves
    # via the catalog map at ``gradle/libs.versions.toml`` (the
    # documented default location). Without this path, ~80-100%
    # of dep coverage on modern Gradle solutions is lost — they
    # increasingly route every PackageReference through the
    # catalog.
    catalog = _resolve_catalog(path)
    if catalog is not None:
        accessor_to_alias = catalog.accessor_to_alias()
        # Library accessors — ``implementation(libs.spring.boot.starter)``.
        for m in _CATALOG_ACCESSOR_RE.finditer(text):
            config = m.group("config")
            scope = _CONFIG_TO_SCOPE.get(config)
            if scope is None:
                continue
            accessor = m.group("accessor")
            alias = accessor_to_alias.get(accessor)
            if alias is None:
                continue
            lib = catalog.libraries.get(alias)
            if lib is None:
                continue
            dep = _build_dep(
                lib.group, lib.artifact, lib.version,
                scope=scope, declared_in=path,
                source_origin=(
                    "gradle_catalog_ref"
                    if lib.version_via_ref and lib.version is not None
                    else "gradle_catalog_inline"
                ),
                catalog_path=str(catalog.path),
                catalog_alias=alias,
                version_ref_name=lib.version_ref_name,
            )
            if dep is None or dep.key() in seen:
                continue
            seen.add(dep.key())
            out.append(dep)
        # Plugin accessors — ``alias(libs.plugins.kotlin.jvm)``.
        # Plugins are Maven-coordinated under ``com.gradle.plugin``
        # — we record them as Dependency rows so OSV matching can
        # detect plugin-vulns the same way it detects library-vulns.
        plugin_accessor_to_alias = {
            alias.replace("-", ".").replace("_", "."): alias
            for alias in catalog.plugins
        }
        for m in _PLUGIN_ACCESSOR_RE.finditer(text):
            accessor = m.group("accessor")
            alias = plugin_accessor_to_alias.get(accessor)
            if alias is None:
                continue
            plg = catalog.plugins.get(alias)
            if plg is None:
                continue
            # Gradle plugin IDs follow ``group.id`` convention;
            # the Maven coord is ``<plugin_id>:<plugin_id>.gradle.plugin``
            # (Gradle's "marker artifact" pattern).
            dep = _build_dep(
                plg.plugin_id,
                f"{plg.plugin_id}.gradle.plugin",
                plg.version,
                scope="build",
                declared_in=path,
                source_origin=(
                    "gradle_catalog_plugin_ref"
                    if plg.version_via_ref
                    else "gradle_catalog_plugin_inline"
                ),
                catalog_path=str(catalog.path),
                catalog_alias=alias,
                version_ref_name=plg.version_ref_name,
            )
            if dep is None or dep.key() in seen:
                continue
            seen.add(dep.key())
            out.append(dep)

    return out


def _resolve_catalog(build_script_path: Path):
    """Find + parse the Gradle version catalog for a given
    build.gradle(.kts) file.

    Walks UP from the script's directory looking for
    ``gradle/libs.versions.toml`` (the documented default). Bounds
    come from the shared :func:`iter_walk_up` walker — the active
    scan root (a catalog above the scanned target must not steer
    version resolution), the nearest ``.git`` boundary (a nested
    project must not pick up a parent repo's catalog), and the
    defence-in-depth depth cap for boundary-less scans. Returns
    ``None`` when no catalog is found in the chain.
    """
    from .gradle_version_catalog import (
        find_default_catalog, parse_libs_versions_toml,
    )

    for current in iter_walk_up(build_script_path.parent):
        candidate = find_default_catalog(current)
        if candidate is not None:
            return parse_libs_versions_toml(candidate)
    return None


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------

def _build_dep(
    group: str, name: str, version: str | None,
    *, scope: str, declared_in: Path,
    source_origin: str = "gradle_inline",
    catalog_path: str | None = None,
    catalog_alias: str | None = None,
    version_ref_name: str | None = None,
) -> Dependency | None:
    """Build a Gradle Dependency carrying source-origin metadata
    for the bumper.

    ``source_origin`` is one of:
      * ``"gradle_inline"`` — version came from the build script
        directly (single-string or named-args form).
      * ``"gradle_catalog_inline"`` — version came from a
        ``[libraries]`` entry with inline ``version="x"``.
      * ``"gradle_catalog_ref"`` — version came from a
        ``[libraries]`` entry's ``version.ref`` resolution against
        the ``[versions]`` table. Bumper targets the
        ``[versions]`` key (``version_ref_name``).
      * ``"gradle_catalog_plugin_inline"`` /
        ``"gradle_catalog_plugin_ref"`` — ditto for ``[plugins]``.

    Catalog confidence is bumped to ``high`` because catalog
    resolution is fully deterministic (TOML → version map);
    only the inline DSL forms keep the ``medium`` confidence
    from the regex-parse heuristic.
    """
    # Maven combined name is ``groupId:artifactId`` — the shape every
    # consumer joins on: OSV names Maven packages that way, the Maven
    # registry client requires it (``list_versions("group:artifact")``),
    # pom.py / gradle_lockfile.py emit it, and the manifest↔lockfile
    # join keys on ``(ecosystem, name)``. A ``group/artifact`` name
    # matches none of them and silently loses all advisory coverage.
    coord = f"{group}:{name}"
    pin_style = _classify_version(version)
    # Keep the declared constraint verbatim outside the PURL. Gradle also
    # accepts ] as an exclusive lower bound.
    purl_version = version
    if version and version.startswith(("[", "(", "]")) and "$" not in version:
        purl_version = quote(version, safe="")
    purl = build_purl(_PURL_TYPE, name, purl_version, namespace=group)
    is_catalog = source_origin.startswith("gradle_catalog")
    confidence_level = "high" if is_catalog else "medium"
    confidence_reason = (
        "Gradle version catalog — deterministic TOML resolution"
        if is_catalog else
        "Gradle DSL — heuristic regex parse "
        "(Turing-complete script not executed)"
    )
    source_extra = {"origin": source_origin}
    if catalog_path is not None:
        source_extra["catalog_path"] = catalog_path
    if catalog_alias is not None:
        source_extra["catalog_alias"] = catalog_alias
    if version_ref_name:
        source_extra["version_ref_name"] = version_ref_name

    return Dependency(
        ecosystem=ECOSYSTEM,
        name=coord,                          # Maven combined name
        version=version,
        declared_in=declared_in,
        scope=scope,
        is_lockfile=False,
        pin_style=pin_style,
        direct=True,
        purl=purl,
        parser_confidence=Confidence(
            confidence_level, reason=confidence_reason,  # type: ignore[arg-type]
        ),
        source_kind="manifest",
        source_extra=source_extra,
    )


def _classify_version(version: str | None) -> PinStyle:
    if version is None:
        return PinStyle.WILDCARD
    if "$" in version:
        # ``$version`` / ``${libs.versions.foo}`` — interpolation;
        # we can't resolve it.
        return PinStyle.UNKNOWN
    if version.startswith(("[", "(", "]")):
        # Gradle also accepts ``]`` in place of ``(`` for an exclusive lower bound.
        return PinStyle.RANGE
    if "+" in version and version.endswith("+"):
        # Gradle "dynamic version" e.g. ``1.+``
        return PinStyle.RANGE
    if version.endswith("-SNAPSHOT") or version.startswith("latest."):
        return PinStyle.RANGE
    return PinStyle.EXACT



__all__ = ["parse"]
