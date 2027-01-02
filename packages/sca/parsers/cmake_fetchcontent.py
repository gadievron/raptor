"""CMake ``FetchContent_Declare`` parser.

Modern CMake projects pull external deps via the ``FetchContent``
module — direct git-clone or URL-download at configure time, not
through a package registry. The deps are real (compiled into the
binary, may have CVEs) but invisible to the existing C/C++
parsers (vcpkg / Conan / .gitmodules) because none of them are
the source of record.

Output: one :class:`Dependency` per ``FetchContent_Declare`` block
with a synthesised purl. When the ``GIT_REPOSITORY`` is on
github.com, the purl uses ``pkg:github/<owner>/<repo>@<ref>`` so
GHSA matching works; otherwise ``pkg:generic/...`` (no OSV
matching today).

## Recognised forms

Standard FetchContent_Declare with GIT_REPOSITORY:

    FetchContent_Declare(
      googletest
      GIT_REPOSITORY https://github.com/google/googletest.git
      GIT_TAG        release-1.12.1
    )

URL-based:

    FetchContent_Declare(
      json
      URL https://github.com/nlohmann/json/archive/v3.11.3.tar.gz
      URL_HASH SHA256=...
    )

## Out of scope

  * Variable expansion (``${...}``) — pass through verbatim;
    consumer can ARG-resolve.
  * ``ExternalProject_Add`` (the older mechanism) — different
    syntax, more rarely seen in modern projects. Add later if
    needed.
  * ``find_package`` system deps — those resolve to system /
    Conan / vcpkg packages, handled by other parsers.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from collections.abc import Iterator
from urllib.parse import quote

from ..models import Confidence, Dependency, PinStyle
from . import _safe_read, register

logger = logging.getLogger(__name__)


# Match the ``FetchContent_Declare(<name> ... )`` shape, capturing
# the entire arg block. Permissive whitespace handling — CMake is
# free-form; the args are "<key> <value>" pairs (case-insensitive
# keys, values may be unquoted).
# Consume each separator and the name once. None can give back a
# character needed by the next field, and the argument block ends
# at the first closing parenthesis. Only the arguments are bounded.
_MAX_ARGS = 4000
_FETCHCONTENT_RE = re.compile(
    r"FetchContent_Declare\s*+\(\s*+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_-]*+)\s++"
    rf"(?P<args>[^)]{{0,{_MAX_ARGS}}}+)"
    r"\)",
    re.IGNORECASE | re.DOTALL,
)

# github.com/<owner>/<repo>(.git)? URL → pkg:github/<owner>/<repo>
_GITHUB_RE = re.compile(
    r"https?://github\.com/(?P<owner>[A-Za-z0-9._-]+)/"
    r"(?P<repo>[A-Za-z0-9._-]+?)(?:\.git)?/?$"
)

# Extract a tag-shaped string from a URL like
# ``.../archive/v3.11.3.tar.gz`` or ``.../<owner>/<repo>/-/archive/v1.tar.gz``.
# Best-effort; unrecognised URL shapes return None.
_URL_REF_RE = re.compile(
    r"/archive/(?:refs/tags/)?(?P<ref>[^/]+?)\.(?:tar\.gz|tar\.xz|tar\.bz2|zip)"
)


@register(filenames=["CMakeLists.txt"])
def parse_cmake_lists(path: Path) -> list[Dependency]:
    """Parse a ``CMakeLists.txt`` for ``FetchContent_Declare`` blocks.

    Returns one Dependency per declaration; the project's own
    sources (the ``add_executable`` / ``add_library`` rules)
    are out of scope — we only emit pulled-in external deps.
    """
    text = _safe_read.read_bounded(path, follow_symlinks=False)
    if text is None:
        # ``read_bounded`` already logged the underlying reason.
        return []

    out: list[Dependency] = []
    for name, args_text in _iter_declarations(text):
        dep = _build_dep(name, args_text, declared_in=path)
        if dep is not None:
            out.append(dep)
    return out


_COMMENT_OR_LITERAL = re.compile(r'\\[\s\S]|"|#?\[(=*)\[|#[^\r\n]*')


def _quoted_end(text: str, start: int) -> int:
    """Skip a complete quoted argument, leaving unmatched quotes as plain text."""
    pos = start
    while pos < len(text):
        if text[pos] == '"':
            return pos + 1
        pos += 2 if text[pos] == "\\" else 1
    return start


def _mask_comments(text: str, *, mask_brackets: bool = False) -> str:
    """Hide comments without moving offsets or changing quoted arguments."""
    parts: list[str] = []
    start = pos = 0
    escaped_end = -1
    while match := _COMMENT_OR_LITERAL.search(text, pos):
        pos = match.end()
        if text[match.start()] == "\\":
            escaped_end = pos
            continue
        if text[match.start()] == '"':
            pos = _quoted_end(text, pos)
            continue
        if match[1] is not None:
            # Brackets within an unquoted word are ordinary characters.
            start_arg = match.start()
            if text[start_arg] == "[" and start_arg:
                previous = text[start_arg - 1]
                if start_arg == escaped_end or (not previous.isspace() and previous not in "()"):
                    continue
            # Bracket comments and bracket arguments may span lines.
            close = "]" + match[1] + "]"
            end = text.find(close, pos)
            pos = len(text) if end < 0 else end + len(close)
            if mask_brackets and text[match.start()] == "[":
                # A literal may contain a closing parenthesis or a declaration.
                # Keep its width and a non-space marker for the argument limit.
                parts.append(text[start:match.start()])
                parts.append("[" * (pos - match.start()))
                start = pos
                continue
        if text[match.start()] == "#":
            parts.append(text[start:match.start()])
            parts.append(" " * (pos - match.start()))
            start = pos
    parts.append(text[start:])
    return "".join(parts)


def _iter_declarations(text: str) -> Iterator[tuple[str, str]]:
    """Yield ``(name, args_block)`` per matching declaration."""
    masked = _mask_comments(text, mask_brackets=True)
    for m in _FETCHCONTENT_RE.finditer(masked):
        # The separator after the name can absorb a masked leading comment.
        # Only original whitespace may fall outside the argument limit.
        cutoff = m.end("args") - _MAX_ARGS
        if cutoff > m.end("name") and not text[m.end("name"):cutoff].isspace():
            continue
        args = m.group("args")
        if "[" in args:
            args = _mask_comments(text[m.start("args"):m.end("args")])
        yield m.group("name"), args


def _build_dep(
    name: str, args_text: str, *, declared_in: Path,
) -> Dependency | None:
    """Map a parsed declaration to a Dependency row.

    The ``args_text`` is the inside of the parentheses minus the
    leading name. Each arg pair is ``KEY VALUE`` where KEY is one
    of GIT_REPOSITORY / GIT_TAG / URL / URL_HASH / SOURCE_DIR /
    BINARY_DIR / etc.
    """
    kv = _parse_kv(args_text)
    git_repo = kv.get("GIT_REPOSITORY")
    git_tag = kv.get("GIT_TAG")
    url = kv.get("URL")

    ecosystem: str
    canonical_name: str
    version: str | None
    pin_style: PinStyle
    purl: str

    if git_repo:
        gh = _GITHUB_RE.match(git_repo)
        if gh:
            owner, repo = gh.group("owner"), gh.group("repo")
            ecosystem = "GitHub"
            canonical_name = f"{owner}/{repo}"
            purl = f"pkg:github/{owner}/{repo}"
            version = git_tag
            pin_style = (
                PinStyle.GIT if version else PinStyle.WILDCARD
            )
        else:
            ecosystem = "CMake-FetchContent"
            canonical_name = name
            purl = f"pkg:generic/{name}"
            version = git_tag
            pin_style = (
                PinStyle.GIT if version else PinStyle.WILDCARD
            )
        if version:
            purl = f"{purl}@{quote(version, safe='')}"
    elif url:
        ref = None
        m = _URL_REF_RE.search(url)
        if m:
            ref = m.group("ref")
        gh = _GITHUB_RE.match(url.split("/archive/", 1)[0])
        if gh:
            owner, repo = gh.group("owner"), gh.group("repo")
            ecosystem = "GitHub"
            canonical_name = f"{owner}/{repo}"
            purl = f"pkg:github/{owner}/{repo}"
            version = ref
            pin_style = (
                PinStyle.EXACT if ref else PinStyle.WILDCARD
            )
        else:
            ecosystem = "CMake-FetchContent"
            canonical_name = name
            purl = f"pkg:generic/{name}"
            version = ref
            pin_style = (
                PinStyle.EXACT if ref else PinStyle.WILDCARD
            )
        if version:
            purl = f"{purl}@{version}"
    else:
        # Neither GIT_REPOSITORY nor URL — couldn't classify.
        return None

    return Dependency(
        ecosystem=ecosystem,
        name=canonical_name,
        version=version,
        declared_in=declared_in,
        scope="main",
        is_lockfile=False,
        pin_style=pin_style,
        direct=True,
        purl=purl,
        parser_confidence=Confidence(
            "medium",
            reason=(
                "extracted from CMake FetchContent_Declare; OSV "
                "matching only fires for github.com-hosted deps"
            ),
        ),
        source_kind="cmake",
    )


def _parse_kv(args_text: str) -> dict:
    """Convert a ``KEY1 VALUE1 KEY2 VALUE2 ...`` block into a dict.

    CMake arg keys are upper-snake-case identifiers. Values are
    everything until the next key. Quoting (``"..."``) is
    respected for values. Declaration matching already masked comments.
    """
    # CMake keys we recognise — keeps the parser narrow + safe.
    KEYS = {
        "GIT_REPOSITORY", "GIT_TAG", "GIT_SHALLOW", "GIT_PROGRESS",
        "GIT_SUBMODULES", "URL", "URL_HASH", "URL_MD5",
        "DOWNLOAD_NAME", "SOURCE_DIR", "BINARY_DIR", "PATCH_COMMAND",
        "CONFIGURE_COMMAND", "BUILD_COMMAND", "INSTALL_COMMAND",
        "OVERRIDE_FIND_PACKAGE", "FIND_PACKAGE_ARGS", "EXCLUDE_FROM_ALL",
        "SYSTEM",
    }
    tokens = _tokenise(args_text)
    out = {}
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.upper() in KEYS:
            key = tok.upper()
            # Collect everything up to the next known key.
            j = i + 1
            value_parts: list[str] = []
            while j < len(tokens):
                part = tokens[j]
                # CMake keywords are uppercase. Keep a literal first value
                # such as GIT_TAG [[url]], while still accepting lowercase
                # option names after a value or a flag.
                first_value = not value_parts and key in {"GIT_TAG", "GIT_REPOSITORY", "URL"}
                if (part if first_value else part.upper()) in KEYS:
                    break
                value_parts.append(part)
                j += 1
            out[key] = " ".join(value_parts).strip()
            i = j
        else:
            i += 1
    return out


def _tokenise(text: str) -> list[str]:
    """Split arguments while retaining quoted and bracket values as single tokens."""
    tokens: list[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if c == "[" and (opening := _COMMENT_OR_LITERAL.match(text, i)):
            close = "]" + opening[1] + "]"
            end = text.find(close, opening.end())
            if end < 0:
                return []
            value = text[opening.end():end].replace("\r\n", "\n")
            tokens.append(value.removeprefix("\n"))
            i = end + len(close)
            continue
        if c == '"':
            j = text.find('"', i + 1)
            if j == -1:
                # unterminated quote — take to end
                tokens.append(text[i + 1:])
                break
            tokens.append(text[i + 1:j])
            i = j + 1
        else:
            word: list[str] = []
            while i < len(text) and not text[i].isspace():
                if text[i] == "\\" and i + 1 < len(text):
                    # An escaped separator cannot start a bracket argument.
                    if text[i + 1].isspace() or text[i + 1] == "\\":
                        i += 1
                word.append(text[i])
                i += 1
            tokens.append("".join(word))
    return tokens


__all__ = ["parse_cmake_lists"]
