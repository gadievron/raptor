"""Go module parser.

Handles ``go.mod`` (manifest) and ``go.sum`` (resolved versions +
hashes).

Go's grammar is custom plain-text. The relevant sections in ``go.mod``:

  module github.com/me/myapp

  go 1.22

  require (
      github.com/foo/bar v1.2.3
      github.com/baz/qux v0.0.0-20231201120000-abcdef123456 // indirect
  )

  require github.com/single/dep v1.0.0    // single-line require also valid

  replace github.com/foo/bar => github.com/me/forked v1.2.3-mine

  exclude github.com/bad/dep v0.5.0

  retract v1.0.0    // own-module retraction; ignore

We surface ``require`` entries as Dependency rows; ``// indirect``
comments mark transitive deps. ``replace`` directives override the
target: module targets swap the dep's identity to the replacement
(version-specific ``replace orig vX => ...`` only applies when vX is
the required version), while local filesystem-path targets keep the
original module identity with ``version=None`` + PATH pin_style (the
path is recorded in ``parser_confidence.reason``). ``exclude`` is
informational; not emitted as a dep.

``go.sum`` is the lockfile equivalent — a list of
``<module> <version> h1:<hash>`` triples (and a ``/go.mod`` line for
module-graph entries). We dedupe on ``(name, version)``.
"""

from __future__ import annotations

import json
import logging
import re

from ..models import Confidence, Dependency, PinStyle
from ._base import build_purl
from . import _safe_read, register
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


ECOSYSTEM = "Go"
_PURL_TYPE = "golang"

# A Go pseudo-version: ``v0.0.0-20210101120000-abcdef123456`` or
# ``v1.2.3-0.20210101120000-abcdef123456`` (vX.Y.Z-pre.0.<ts>-<sha>).
_PSEUDO_VERSION_RE = re.compile(
    r"^v\d+\.\d+\.\d+(?:-[\w.]+)?-\d{14}-[0-9a-f]{12}$"
)


def _unquote_module_token(token: str) -> str:
    """Remove a single pair of double quotes from a plain module or version token."""
    if len(token) >= 2 and token[0] == token[-1] == '"':
        return token[1:-1]
    return token


@register(filenames=["go.mod"])
def parse_manifest(path: Path) -> list[Dependency]:
    """Parse a ``go.mod`` and emit one Dependency per ``require`` entry.

    ``// indirect`` comments mark transitive deps (set ``direct=False``).
    Apply at most one ``replace`` per requirement. A matching version-specific
    directive takes precedence over a catch-all regardless of their order.
    A module target supplies the effective name and version. A local path
    keeps the original module name with ``version=None`` and ``PinStyle.PATH``.
    """
    text = _safe_read.read_bounded(path, follow_symlinks=False)
    if text is None:
        # ``read_bounded`` already logged the underlying reason.
        return []

    requires = _parse_require_block(text)
    replaces = _parse_replace_block(text)
    if '"' in text:
        # Match both module and local replacements by their decoded source.
        replaces = {
            (_unquote_module_token(source), _unquote_module_token(ver) if ver is not None else None): target
            for (source, ver), target in replaces.items()
        }

    out: list[Dependency] = []
    seen_keys: set = set()
    for name, version, indirect in requires:
        name = _unquote_module_token(name)
        version = _unquote_module_token(version)
        # Apply replace directives: if the original module is being
        # replaced (version-specific replace wins over the catch-all
        # form; a versioned replace only applies to that version),
        # emit only the replacement.
        replacement = _lookup_replacement(replaces, name, version)
        if replacement is not None:
            new_name, new_version = replacement
            if _is_local_path_target(new_name):
                # Local-path replacement: the module is built from a
                # directory in (or near) the tree. The path is NOT a
                # module name — keep the original identity but drop
                # the version (the registry code isn't what's built),
                # so no OSV query fires against the unused upstream.
                dep = _build_dep(
                    name=name, version=None,
                    direct=not indirect, declared_in=path,
                    replaced_from=None, local_replacement=new_name,
                )
            else:
                dep = _build_dep(
                    name=new_name, version=new_version,
                    direct=not indirect, declared_in=path,
                    replaced_from=name,
                )
        else:
            dep = _build_dep(
                name=name, version=version,
                direct=not indirect, declared_in=path,
                replaced_from=None,
            )
        if dep is None or dep.key() in seen_keys:
            continue
        seen_keys.add(dep.key())
        out.append(dep)
    return out


@register(filenames=["go.sum"])
def parse_lockfile(path: Path) -> list[Dependency]:
    """Parse a ``go.sum`` and emit one Dependency per (module, version).

    Each line is ``<module> <version>[/go.mod] h1:<base64-hash>``. The
    ``/go.mod`` lines duplicate module entries with the same version;
    we dedupe.
    """
    text = _safe_read.read_bounded(path, follow_symlinks=False)
    if text is None:
        # ``read_bounded`` already logged the underlying reason.
        return []

    out: list[Dependency] = []
    seen_keys: set = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        # ``module version[/go.mod] h1:hash``
        parts = line.split()
        if len(parts) < 3:
            continue
        name = parts[0]
        version = parts[1]
        # Strip ``/go.mod`` suffix on the version when present.
        version = version.removesuffix("/go.mod")
        dep = _build_dep(
            name=name, version=version,
            direct=False, declared_in=path,
            replaced_from=None, is_lockfile=True,
        )
        if dep is None or dep.key() in seen_keys:
            continue
        seen_keys.add(dep.key())
        out.append(dep)
    return out


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------

def _parse_require_block(text: str) -> list[tuple[str, str, bool]]:
    """Yield ``(name, version, indirect)`` for every ``require`` entry.

    Handles both block form (``require ( ... )``) and single-line form
    (``require <mod> <ver>``).
    """
    out: list[tuple[str, str, bool]] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].rstrip()
        stripped = line.lstrip()
        if re.match(r"^require\s*\(\s*(?://.*)?$", stripped):
            i += 1
            while i < len(lines):
                inner = lines[i].rstrip()
                inner_stripped = inner.lstrip()
                if inner_stripped.startswith(")"):
                    i += 1
                    break
                # Skip pure comments / blank lines.
                if not inner_stripped or inner_stripped.startswith("//"):
                    i += 1
                    continue
                im = re.match(r"^(\S+)\s+(\S+?)\s*(//.*)?$", inner_stripped)
                if im:
                    name = im.group(1)
                    version = im.group(2)
                    comment = im.group(3) or ""
                    out.append((name, version, _is_indirect(comment)))
                i += 1
            continue
        # Single-line require.
        m = re.match(r"^require\s+(\S+)\s+(\S+?)\s*(//.*)?$", stripped)
        if m:
            name, version, comment = m.group(1), m.group(2), m.group(3) or ""
            out.append((name, version, _is_indirect(comment)))
        i += 1
    return out


def _parse_replace_block(
    text: str,
) -> dict[tuple[str, str | None], tuple[str, str | None]]:
    """Yield ``(orig, orig_version|None) → (target, target_version|None)``
    for every ``replace`` line.

    Both single and block form. The original version is captured (not
    discarded): ``replace foo v1.2.3 => bar v9.9.9`` only applies to
    ``foo`` at ``v1.2.3`` per go.mod semantics — the pre-fix regex
    swallowed it with a non-capturing group and applied the replacement
    to every required version of ``foo``.

    ``replace foo => ../local`` records the filesystem path as the
    target with ``target_version=None``; the caller detects the
    path shape and keeps the ORIGINAL module identity (a path is
    not a module name — emitting a dep literally named ``../local``
    produced bogus purls / OSV keys).
    """
    out: dict[tuple[str, str | None], tuple[str, str | None]] = {}

    directive_re = re.compile(
        r"^(\S+)(?:\s+(\S+))?\s*=>\s*(\S+)(?:\s+(\S+))?\s*(?://.*)?$"
    )

    def _record(directive: str) -> None:
        source, _, target = directive.partition("=>")
        target = target.lstrip()
        if not target.startswith('"'):
            match = directive_re.match(directive)
            if match:
                out[(match[1], match[2])] = (match[3], match[4])
            return

        # Read the complete string before looking for a trailing comment.
        # JSON handles the common Go path escapes, including escaped quotes.
        try:
            local_path, end = json.JSONDecoder().raw_decode(target)
        except json.JSONDecodeError:
            return
        tail = target[end:].lstrip()
        if tail and not tail.startswith("//"):
            return
        original = source.split()
        if len(original) in (1, 2) and _is_local_path_target(local_path):
            orig_version = original[1] if len(original) == 2 else None
            out[(original[0], orig_version)] = (local_path, None)

    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].rstrip()
        stripped = line.lstrip()
        if re.match(r"^replace\s*\(\s*(?://.*)?$", stripped):
            i += 1
            while i < len(lines):
                inner = lines[i].rstrip()
                inner_stripped = inner.lstrip()
                if inner_stripped.startswith(")"):
                    i += 1
                    break
                if not inner_stripped or inner_stripped.startswith("//"):
                    i += 1
                    continue
                _record(inner_stripped)
                i += 1
            continue
        m = re.match(r"^replace\s+(.*)$", stripped)
        if m:
            _record(m.group(1))
        i += 1
    return out


def _is_local_path_target(target: str) -> bool:
    """Match Go's modfile.IsDirectoryPath on any host platform."""
    return (
        target in (".", "..")
        or target.startswith(("./", "../", "/", ".\\", "..\\", "\\"))
        or (len(target) >= 2 and target[1] == ":" and target[0].isascii() and target[0].isalpha())
    )


def _lookup_replacement(
    replaces: dict[tuple[str, str | None], tuple[str, str | None]],
    name: str,
    version: str | None,
) -> tuple[str, str | None] | None:
    """Version-specific replace wins over the catch-all form."""
    hit = replaces.get((name, version))
    if hit is not None:
        return hit
    return replaces.get((name, None))


def _is_indirect(comment: str) -> bool:
    """Match Go's modfile.isIndirect, allowing a note after 'indirect;'."""
    fields = comment.removeprefix("//").split(maxsplit=1)
    return fields == ["indirect"] or (len(fields) == 2 and fields[0] == "indirect;")


def _build_dep(
    *,
    name: str,
    version: str | None,
    direct: bool,
    declared_in: Path,
    replaced_from: str | None,
    is_lockfile: bool = False,
    local_replacement: str | None = None,
) -> Dependency | None:
    if not name:
        return None
    pin_style = _classify_pin_style(version)
    purl = build_purl(_PURL_TYPE, name, version)
    reason = "go.mod plain-text grammar"
    if is_lockfile:
        reason = "go.sum plain-text — deterministic"
    if replaced_from:
        reason = f"replace directive: {replaced_from} → {name}"
    if local_replacement:
        reason = (f"replace directive: {name} → local path "
                  f"{local_replacement}")
    return Dependency(
        ecosystem=ECOSYSTEM,
        name=name,
        version=version,
        declared_in=declared_in,
        scope="main",
        is_lockfile=is_lockfile,
        pin_style=pin_style,
        direct=direct,
        purl=purl,
        parser_confidence=Confidence("high", reason=reason),
        source_kind="lockfile" if is_lockfile else "manifest",
    )


def _classify_pin_style(version: str | None) -> PinStyle:
    if version is None:
        # Path replacement (no version) — treat as PATH.
        return PinStyle.PATH
    if _PSEUDO_VERSION_RE.match(version):
        # Pseudo-versions ARE exact (they encode commit + timestamp).
        return PinStyle.GIT
    if version.startswith("v") and re.match(r"^v\d+(\.\d+){0,2}$", version):
        return PinStyle.EXACT
    if re.match(r"^v\d+(\.\d+){0,2}(?:-[\w.]+)?$", version):
        return PinStyle.EXACT
    return PinStyle.UNKNOWN



__all__ = ["parse_lockfile", "parse_manifest"]
