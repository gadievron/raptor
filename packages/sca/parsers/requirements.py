"""PEP 508 requirements*.txt parser (pip-style).

Handles the pip-extended PEP 508 grammar:
- ``pkg``, ``pkg==1.2.3``, ``pkg[extra1,extra2]``, ``pkg; python_version>='3.10'``
- ``-r other.txt`` / ``-c constraints.txt`` (recursive include, depth-capped)
- ``-e .`` / ``-e git+https://...`` (editable installs)
- Bare URLs (``git+https://``, ``https://.../*.tar.gz``, ``./local``)
- Inline ``# comments`` and ``--hash=...``
- Backslash line continuations

Ignored (intentionally — these are pip behaviour, not deps):
- ``--index-url``, ``--extra-index-url``, ``--find-links``, ``-f``
- ``--no-deps``, ``--pre``, ``--use-feature``, ``--trusted-host``
- ``--require-hashes`` and ``--hash`` directives

Recursion safety:
- Visited-set keyed by resolved absolute path → no cycles.
- Depth cap (``_MAX_INCLUDE_DEPTH``) → bounded work on adversarial files.
- Include containment: absolute ``-r``/``-c`` targets are refused, and
  relative targets whose RESOLVED path escapes the scan root are refused
  with a warning. Same threat shape (hostile manifest steering reads at
  arbitrary files) and same idiom as ``pom_inheritance.py`` / ``sln.py``.
  When no ``scan_root`` is supplied (registry dispatch passes only the
  path), the bound comes from the active ``scan_root_context`` (the
  pipeline declares it around the parse loop); with neither, it falls
  back to the manifest's own directory. Nested includes inherit the
  same bound.
"""

from __future__ import annotations

from contextvars import ContextVar

import logging
import re
from pathlib import Path
from typing import Any

from ..models import Confidence, Dependency, PinStyle
from ..naming import pep503_name
from ._base import build_purl, manifest_confidence
from . import _safe_read, register

logger = logging.getLogger(__name__)

try:
    from packaging.requirements import InvalidRequirement, Requirement
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version
    _AVAILABLE = True
except ImportError:                       # pragma: no cover — env-dependent
    InvalidRequirement = Exception        # type: ignore[assignment,misc]
    Requirement = None                    # type: ignore[assignment,misc]
    SpecifierSet = None                   # type: ignore[assignment,misc]
    Version = None                        # type: ignore[assignment,misc]
    _AVAILABLE = False
    logger.warning(
        "sca.parsers.requirements: 'packaging' not installed — requirements*.txt "
        "files will be skipped. `uv pip install packaging` to enable Python SCA."
    )

ECOSYSTEM = "PyPI"

# Bounded depth for -r / -c chains. Real projects nest 1-3 levels; >5 is
# almost certainly accidental or hostile.
_MAX_INCLUDE_DEPTH = 8

_MAX_SPEC_LEN = 4096

# pip option flags we silently skip (no dep semantics).
_PIP_OPTION_PREFIXES = (
    "--index-url",
    "-i", "--extra-index-url",
    "--find-links", "-f",
    "--no-deps",
    "--pre",
    "--use-feature",
    "--trusted-host",
    "--require-hashes",
    "--hash",
    "--no-binary",
    "--only-binary",
    "--prefer-binary",
    "--use-pep517",
    "--no-use-pep517",
    "--config-settings",
    "--global-option",
    "--no-build-isolation",
    "--proxy",
    "--cert",
    "--client-cert",
    "--no-cache-dir",
    "--platform",
    "--python-version",
    "--implementation",
    "--abi",
    # --editable is NOT listed here; --editable=<spec> is handled
    # alongside -e / --editable <spec> in the parse loop below.
)

# Lines that begin with this hash form are pure comments — anywhere else
# in a line, '#' is only a comment outside a URL fragment (which we
# handle conservatively below).
_COMMENT_LINE_RE = re.compile(r"^\s*#")

# Module-level toggle for ``--include-commented`` mode. Off by default
# so the analyse path doesn't surface low-signal information findings on
# every operator's commented-out optional-install hints. When set, the
# parser also yields ``# pkg==X`` lines as ``Dependency`` rows tagged
# ``commented_out=True``; the findings layer downgrades severity to
# ``info`` and the rewriter preserves the leading ``#``.
_INCLUDE_COMMENTED: ContextVar[bool] = ContextVar("sca_include_commented", default=False)


def set_include_commented(value: bool) -> None:
    """Toggle commented-line scanning. The pipeline calls this once at
    run start; not safe to flip mid-run (isolated by the pipeline context)."""
    _INCLUDE_COMMENTED.set(bool(value))

# URL schemes treated as GIT for pin classification.
_GIT_URL_PREFIXES = ("git+", "git:", "git@")
_VCS_PREFIXES = _GIT_URL_PREFIXES + ("hg+", "svn+", "bzr+")


def parse(
    path: Path, *, scan_root: Path | None = None,
) -> list[Dependency]:
    """Entry point — parse the file plus any -r/-c includes.

    ``scan_root`` is the scan-target root. When provided, every
    ``-r``/``-c`` include must resolve under it. When omitted (the
    registry dispatch passes only the path), the bound comes from
    the pipeline's active ``scan_root_context``; with neither, it
    falls back to the manifest's OWN directory. A manifest at the
    repo root must never bound includes at the repo's parent — that
    hands a hostile ``-r ../<operator-file>`` line everything beside
    the checkout. Deep ``-r ../base.txt`` layouts stay supported
    whenever a scan root is known (production always declares one).
    """
    if not _AVAILABLE:
        logger.warning(
            "sca.parsers.requirements: skipping %s — 'packaging' not installed",
            path,
        )
        return []
    try:
        top = path.resolve(strict=False)
    except OSError as e:
        logger.warning(
            "sca.parsers.requirements: cannot resolve %s: %s", path, e
        )
        return []
    include_bound: Path | None = None
    if scan_root is not None:
        try:
            include_bound = scan_root.resolve()
        except OSError:
            include_bound = None
    if include_bound is None:
        include_bound = _safe_read.active_scan_root()
    if include_bound is None:
        include_bound = top.parent
    visited: set[Path] = set()
    return _parse_file(
        path, depth=0, visited=visited, include_bound=include_bound,
    )


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------

def _parse_file(
    path: Path, depth: int, visited: set[Path], include_bound: Path,
) -> list[Dependency]:
    if depth > _MAX_INCLUDE_DEPTH:
        logger.warning(
            "sca.parsers.requirements: include depth cap hit at %s; "
            "stopping recursion.",
            path,
        )
        return []
    try:
        resolved = path.resolve(strict=False)
    except OSError as e:
        logger.warning(
            "sca.parsers.requirements: cannot resolve %s: %s", path, e
        )
        return []
    if resolved in visited:
        return []
    visited.add(resolved)

    # Read the DISCOVERED path, not its resolve() target — resolving
    # first would hand ``read_bounded`` a plain regular file and the
    # ``follow_symlinks=False`` symlink refusal could never fire (a
    # ``requirements.txt -> /outside/tree`` link would be read and its
    # rows fed to the report). ``resolved`` stays the visited-set key,
    # ``declared_in`` value, and include-parent base.
    text = _safe_read.read_bounded(path, follow_symlinks=False)
    if text is None:
        # ``read_bounded`` already logged the underlying reason.
        return []

    deps: list[Dependency] = []
    for raw_line in _logical_lines(text):
        commented = False
        stripped = raw_line.strip()
        if _COMMENT_LINE_RE.match(stripped):
            if not _INCLUDE_COMMENTED.get():
                continue
            # Try parsing the body of the comment as a requirement. Strip
            # one or more leading ``#`` and following whitespace; if
            # what's left doesn't parse as a PEP 508 line, the parser
            # silently drops it (so ``# pip install foo`` and ``# this
            # is just a note`` don't pollute findings).
            raw_body = stripped.lstrip("#").lstrip()
            body = _strip_comment(raw_body)
            if not body:
                continue
            # Preserve the inline comment for round-trip rewriting.
            inline_note = raw_body[len(body):].lstrip()
            if inline_note.startswith("#"):
                inline_note = inline_note[1:].lstrip()
            else:
                inline_note = ""
            line = body
            commented = True
        else:
            inline_note = ""
            line = _strip_comment(raw_line).strip()
            if not line:
                continue
        if line.startswith((
            "-r ", "-r\t", "-c ", "-c\t",
            "--requirement ", "--requirement\t", "--requirement=",
            "--constraint ", "--constraint\t", "--constraint=",
        )):
            if commented:
                continue
            include_path = _include_path(
                line, resolved.parent, include_bound=include_bound,
                declared_in=resolved,
            )
            if include_path is None:
                continue
            # Nested includes inherit the same containment bound.
            deps.extend(_parse_file(
                include_path, depth + 1, visited,
                include_bound=include_bound,
            ))
            continue
        if _is_pip_option(line):
            continue

        editable = False
        if line.startswith(("-e ", "-e\t", "--editable ", "--editable\t")):
            editable = True
            line = line.split(maxsplit=1)[1].strip()
        elif line.startswith("--editable="):
            editable = True
            line = line.split("=", 1)[1].strip()

        # Strip trailing inline directives that pip permits on a
        # requirement line (currently just ``--hash=...``). Anything
        # before the first such token is the actual requirement spec.
        line = _strip_inline_directives(line)
        if not line:
            continue

        d = _parse_requirement_line(
            line, declared_in=resolved, editable=editable,
            commented=commented,
            inline_comment=inline_note or None,
        )
        if d is not None:
            deps.append(d)
    return deps


def _logical_lines(text: str) -> list[str]:
    """Join backslash-continued lines into single logical lines."""
    out: list[str] = []
    buf: list[str] = []
    for raw in text.splitlines():
        if _COMMENT_LINE_RE.match(raw):
            # Like pip, end any continuation here and keep the comment
            # separate from the preceding token, even without a space.
            if buf:
                buf.append(" ")
        elif raw.endswith("\\"):
            buf.append(raw[:-1])
            continue
        buf.append(raw)
        out.append("".join(buf))
        buf = []
    if buf:
        out.append("".join(buf))
    return out


def _strip_comment(line: str) -> str:
    """Drop ``# comment`` while preserving ``#`` inside URL fragments.

    pip treats ``#`` as a comment unless it appears after a URL's ``#egg=``
    fragment. Since both ``packaging.requirements.Requirement`` and the
    fallback URL handler do their own URL parsing, we only strip ``#``
    that's clearly a comment: preceded by whitespace or at start-of-line.
    """
    if _COMMENT_LINE_RE.match(line):
        return ""
    # Find first '#' preceded by whitespace.
    out_chars: list[str] = []
    prev_was_space = True   # treat start-of-line as preceding whitespace
    for ch in line:
        if ch == "#" and prev_was_space:
            break
        out_chars.append(ch)
        prev_was_space = ch.isspace()
    return "".join(out_chars).rstrip()


def _strip_inline_directives(line: str) -> str:
    """Drop trailing per-requirement options from a line.

    pip allows per-requirement options after the spec —
    ``django==4.2.7 --hash=sha256:abcd``, ``--global-option``,
    ``--config-settings`` — none of which PEP 508 accepts, so
    ``Requirement()`` raises and the dep would be silently dropped.
    Anything from the first ``--``-prefixed token onward is removed
    (nothing in the PEP 508 grammar — names, extras, specifiers,
    URLs after ``@``, ``;`` markers — starts a whitespace-delimited
    token with ``--``).
    """
    # Tokenise on whitespace; truncate at the first option token.
    tokens = line.split()
    out: list[str] = []
    for tok in tokens:
        if tok.startswith("--"):
            break
        out.append(tok)
    return " ".join(out)


def _is_pip_option(line: str) -> bool:
    head = line.split(maxsplit=1)[0] if line.split() else ""
    if head.startswith("--"):
        return any(line.startswith(p) for p in _PIP_OPTION_PREFIXES)
    return head in ("-i", "-f")


def _include_path(
    line: str, parent_dir: Path, *,
    include_bound: Path, declared_in: Path,
) -> Path | None:
    """Extract the path argument from ``-r``/``--requirement``/``-c`` lines.

    Containment: absolute include targets are refused outright, and
    relative targets are resolved and required to live under
    ``include_bound`` — a hostile manifest must not steer the parser
    at files outside the scan target (``-r ../../../etc/passwd``).
    Refusals log at warning level so the operator sees the layout
    was rejected rather than silently missing deps.
    """
    parts = line.split(maxsplit=1)
    if len(parts) == 1 and "=" in parts[0]:
        _, _, candidate = parts[0].partition("=")
        candidate = candidate.strip()
    elif len(parts) != 2:
        return None
    else:
        candidate = parts[1].strip()
    # Drop trailing inline options if any (rare; pip accepts e.g. --hash
    # only for top-level requirements, not includes — we still split on
    # whitespace to be safe).
    parts_ws = candidate.split()
    if not parts_ws:
        return None
    candidate = parts_ws[0]
    p = Path(candidate)
    if p.is_absolute():
        logger.warning(
            "sca.parsers.requirements: refusing absolute include %r "
            "in %s (path traversal defence)",
            candidate, declared_in,
        )
        return None
    p = parent_dir / p
    # SECURITY: confine to the scan root. ``Path.resolve()`` follows
    # symlinks, so a symlinked include target pointing outside the
    # project is also caught — the resolved real path won't be under
    # the bound.
    try:
        resolved = p.resolve(strict=False)
    except OSError as e:
        logger.warning(
            "sca.parsers.requirements: cannot resolve include %r "
            "in %s: %s",
            candidate, declared_in, e,
        )
        return None
    try:
        resolved.relative_to(include_bound)
    except ValueError:
        logger.warning(
            "sca.parsers.requirements: refusing include %r in %s — "
            "resolves to %s, outside the scan root %s "
            "(path traversal defence)",
            candidate, declared_in, resolved, include_bound,
        )
        return None
    return p


def _parse_requirement_line(
    line: str,
    *,
    declared_in: Path,
    editable: bool,
    commented: bool = False,
    inline_comment: str | None = None,
) -> Dependency | None:
    """Parse one non-include requirement line; return None if unparseable."""
    if (editable and line == ".") or _looks_like_url_only(line):
        if commented:
            # `# https://ollama.ai` is documentation, not a dep. Without an
            # `#egg=name` we'd synthesise a fake `<url:...>` entry that
            # adds noise (and may leak internal URLs into reports).
            return None
        d = _from_url_spec(line, declared_in, editable=editable)
        if d is not None:
            d.commented_out = commented
        return d

    if len(line) > _MAX_SPEC_LEN:
        logger.debug(
            "sca.parsers.requirements: spec too long (%d bytes) in %s, skipping",
            len(line), declared_in,
        )
        return None
    try:
        req = Requirement(line)
    except (InvalidRequirement, ValueError) as e:
        logger.debug(
            "sca.parsers.requirements: invalid requirement %r in %s: %s",
            line, declared_in, e,
        )
        return None

    # Commented lines without a version specifier are almost always section
    # headers (`# Core`, `# Testing`, `# Linting`), not dep declarations.
    # Only emit commented entries that carry an explicit version pin —
    # otherwise the report fills up with false-positive `unpinned` finds.
    if commented and not list(req.specifier) and not req.url:
        return None

    pin_style, version = _classify_specifier(req.specifier, req.url)
    version_floor, version_ceiling = _spec_bounds(req.specifier)
    name = req.name
    if req.url:
        if req.url.startswith(_VCS_PREFIXES):
            pin_style = PinStyle.GIT
        elif req.url.startswith(("file:", "./", "../", "/", "~/")):
            pin_style = PinStyle.PATH
        else:
            pin_style = PinStyle.PATH

    return Dependency(
        ecosystem=ECOSYSTEM,
        name=pep503_name(name),
        version=version,
        declared_in=declared_in,
        scope="main",
        is_lockfile=False,
        pin_style=pin_style,
        direct=True,
        purl=build_purl("pypi", pep503_name(name), version),
        parser_confidence=_confidence(pin_style, version, editable),
        version_floor=version_floor,
        version_ceiling=version_ceiling,
        commented_out=commented,
        inline_comment=inline_comment,
    )


def _looks_like_url_only(line: str) -> bool:
    """True if line is a bare VCS/HTTP/file spec without a pkg-name prefix."""
    head = line.split(" ", 1)[0]
    if head.startswith(_VCS_PREFIXES):
        return True
    return head.startswith(
        ("http://", "https://", "file:", "./", "../", "/", "~/")
    )


def _from_url_spec(
    spec: str, declared_in: Path, *, editable: bool
) -> Dependency | None:
    """Best-effort row for a bare URL/path requirement.

    The dependency name is recovered from ``#egg=name`` if present; otherwise
    we synthesise a placeholder so dedup still works.
    """
    name: str | None = None
    version: str | None = None
    if "#egg=" in spec:
        name_source = "name from #egg="
        egg = spec.split("#egg=", 1)[1].split("&", 1)[0]
        if "==" in egg:
            name, version = egg.split("==", 1)
        else:
            name = egg
    else:
        name_source = "placeholder name"
        # Fall back to the URL stem; not a real package name but at least
        # disambiguates dedup keys.
        name = f"<url:{Path(spec).name or spec}>"

    pin_style = PinStyle.GIT if spec.startswith(_VCS_PREFIXES) else PinStyle.PATH

    return Dependency(
        ecosystem=ECOSYSTEM,
        name=pep503_name(name),
        version=version,
        declared_in=declared_in,
        scope="main",
        is_lockfile=False,
        pin_style=pin_style,
        direct=True,
        purl=build_purl("pypi", pep503_name(name), version),
        parser_confidence=Confidence(
            "medium",
            reason=f"requirements.txt URL/path requirement; {name_source}",
        ),
    )


def _classify_specifier(
    spec: SpecifierSet,
    url: str | None,
) -> tuple[PinStyle, str | None]:
    if url:
        # Resolved by the caller.
        return PinStyle.UNKNOWN, None
    items = list(spec)
    if not items:
        return PinStyle.WILDCARD, None
    # An ``==`` / ``===`` clause pins the version exactly even when it
    # sits alongside range bounds: ``>=2.0,==2.7.0,<3.0`` resolves to
    # exactly 2.7.0. The sibling bounds are a deliberate record of the
    # safe corridor — floor for downgrades, ceiling for upgrades — that
    # harden preserves across runs. The *effective* version is the
    # ``==`` operand, so classify the whole spec as EXACT.
    exact = next(
        (s for s in items if s.operator in ("==", "===")), None)
    if exact is not None:
        return PinStyle.EXACT, exact.version
    if len(items) == 1:
        only = items[0]
        op = only.operator
        ver = only.version
        if op == "~=":
            return PinStyle.TILDE, ver
        if op in (">=", "<="):
            # Inclusive single bound — the operand is admissible and is
            # the conservative version guess (``>=X`` matches the
            # metadata-walk lower-bound convention; ``<=X`` is what a
            # resolver maximising within the bound would install).
            return PinStyle.RANGE, ver
        # >, <, != — the operand is EXCLUDED by the spec. Recording it
        # as the installed version produced findings for precisely the
        # one version that is guaranteed NOT installed (``pkg!=1.5``
        # flagged 1.5's CVEs). No concrete version — ``>`` / ``<``
        # still record a bound via ``_spec_bounds``, so the OSV client
        # matches them through the corridor path (whole-package query
        # + admissible-range filter on ``version_floor`` /
        # ``version_ceiling``). A bare ``!=`` records no bound at all
        # and stays skipped — with neither corridor edge nor version
        # there is nothing to match advisories against.
        return PinStyle.RANGE, None
    return PinStyle.RANGE, None


def _spec_bounds(spec) -> tuple[str | None, str | None]:
    """Return ``(floor, ceiling)`` from a ``SpecifierSet``: the tightest
    lower (``>=`` / ``>``) and upper (``<`` / ``<=``) version bounds, or
    None when absent.

    harden records these so a future bounded *downgrade* knows how far
    down is acceptable (floor) and an upgrade knows its ceiling. ``==``
    and ``!=`` clauses pin or exclude — they don't bound the corridor —
    and ``~=`` is treated the same way: although PEP 440 gives it an
    implied upper bound (``~=1.4.2`` means ``>=1.4.2, <1.5``), we do
    not derive that ceiling here; only explicit ``>=`` / ``>`` / ``<``
    / ``<=`` clauses count.
    """
    if spec is None or Version is None:
        return None, None

    def _parse(v: str):
        try:
            return Version(v)
        except Exception:                   # noqa: BLE001
            return None

    # Unparseable bound versions are DROPPED, not coerced: the old
    # ``Version("0")`` fallback made an unparseable operand sort as the
    # lowest version, so it could win ``min(uppers)`` (a bogus ceiling)
    # or lose ``max(lowers)`` silently — either way the recorded
    # corridor was wrong.
    lowers: list[tuple[Any, str]] = []
    uppers: list[tuple[Any, str]] = []
    for s in spec:
        parsed = _parse(s.version)
        if parsed is None:
            continue
        if s.operator in (">=", ">"):
            lowers.append((parsed, s.version))
        elif s.operator in ("<", "<="):
            uppers.append((parsed, s.version))
    floor = max(lowers)[1] if lowers else None
    ceiling = min(uppers)[1] if uppers else None
    return floor, ceiling


def _confidence(
    pin_style: PinStyle, version: str | None, editable: bool
) -> Confidence:
    if editable:
        # Editable installs precede the shared ladder: the pin style
        # is meaningless when the source is a live working tree.
        return Confidence(
            "medium",
            reason="requirements.txt editable install; version unresolved",
        )
    return manifest_confidence(
        pin_style, version,
        unrecognised_reason="requirements.txt spec unrecognised",
        git_path_reason=(
            "requirements.txt git/path source; version best-effort"
        ),
        unpinned_reason="requirements.txt unpinned entry",
        pinned_reason="requirements.txt structured spec",
    )



def _is_requirements_file(path: Path) -> bool:
    name = path.name
    return name.startswith("requirements") and name.endswith(".txt")


register(predicate=_is_requirements_file)(parse)
