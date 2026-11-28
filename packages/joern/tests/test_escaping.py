"""Contract tests for packages.joern.escaping.

These pin the anti-injection chokepoint's exact semantics: consumers
across core/audit, core/orchestration, and packages/joern interpolate
values into Scala/CPGQL query text through this pair, so any behaviour
drift here silently weakens escaping for all of them.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import ClassVar

from packages.joern.escaping import (
    escape_scala_string,
    validate_substitution_value,
)

# ── validate_substitution_value: the gate ───────────────────────────


class TestValidateSubstitutionValue:
    def test_simple_identifier(self):
        assert validate_substitution_value("parse_header")

    def test_qualified_name(self):
        assert validate_substitution_value("os.system")

    def test_deep_qualified(self):
        assert validate_substitution_value("java.lang.Runtime")

    def test_empty_rejected(self):
        assert not validate_substitution_value("")

    def test_injection_rejected(self):
        assert not validate_substitution_value('"); system("id')

    def test_spaces_rejected(self):
        assert not validate_substitution_value("ignore instructions")

    def test_semicolon_rejected(self):
        assert not validate_substitution_value("foo; bar")

    def test_leading_dot_rejected(self):
        assert not validate_substitution_value(".hidden")

    def test_trailing_dot_rejected(self):
        assert not validate_substitution_value("trailing.")

    def test_doubled_dot_rejected(self):
        assert not validate_substitution_value("a..b")

    def test_underscore_leading(self):
        assert validate_substitution_value("_internal")

    def test_numbers_in_name(self):
        assert validate_substitution_value("parse2")

    def test_backslash_rejected(self):
        assert not validate_substitution_value("a\\b")

    def test_tab_rejected(self):
        assert not validate_substitution_value("a\tb")

    def test_interpolation_marker_rejected(self):
        assert not validate_substitution_value("${x}")

    def test_non_ascii_rejected(self):
        # The allowlist is ASCII identifier segments only.
        assert not validate_substitution_value("café")

    INJECTION_PAYLOADS: ClassVar[list[str]] = [
        '"); Runtime.getRuntime().exec("id"); //',
        "foo\nval x = 1",
        'a"b',
        "os.system; import java.io._",
        "__import__('os').system('id')",
        "${Runtime.getRuntime().exec('id')}",
        '\\"); system(\\"id',
    ]

    def test_injection_shaped_inputs_rejected(self):
        for payload in self.INJECTION_PAYLOADS:
            assert not validate_substitution_value(payload), (
                f"should have rejected: {payload!r}"
            )


class TestValidateSubstitutionValueFullmatch:
    def test_trailing_newline_rejected(self):
        # A $-anchored match() admits "foo\n"; fullmatch must not.
        assert not validate_substitution_value("parse_header\n")

    def test_trailing_newline_qualified_rejected(self):
        assert not validate_substitution_value("os.system\n")

    def test_embedded_newline_rejected(self):
        assert not validate_substitution_value("foo\nbar")

    def test_carriage_return_rejected(self):
        assert not validate_substitution_value("foo\rbar")


# ── escape_scala_string: the belt ───────────────────────────────────


class TestEscapeScalaString:
    def test_backslash(self):
        assert escape_scala_string("a\\b") == "a\\\\b"

    def test_quote(self):
        assert escape_scala_string('a"b') == 'a\\"b'

    def test_newline(self):
        assert escape_scala_string("a\nb") == "a\\nb"

    def test_carriage_return(self):
        assert escape_scala_string("a\rb") == "a\\rb"

    def test_crlf(self):
        assert escape_scala_string("a\r\nb") == "a\\r\\nb"

    def test_clean_passthrough(self):
        assert escape_scala_string("clean") == "clean"

    def test_backslash_escaped_before_quote(self):
        # Order contract: backslash first, so the quote's escape
        # backslash is not itself re-escaped.
        assert escape_scala_string('\\"') == '\\\\\\"'

    def test_tab_passes_through(self):
        # Tab cannot terminate a Scala literal; the gate (not the
        # escape) is what rejects control characters in identifiers.
        assert escape_scala_string("a\tb") == "a\tb"

    def test_no_unescaped_quote_survives(self):
        for value in ('"', 'a"b"c', '\\"', '"""'):
            escaped = escape_scala_string(value)
            assert '"' not in escaped.replace('\\"', ""), (
                f"unescaped quote survives for {value!r}: {escaped!r}"
            )


# ── census: no cross-boundary private imports from runner ──────────

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SCAN_DIRS = ("core", "packages", "libexec", "plugins", "engine")
_RUNNER_IMPORT_RE = re.compile(
    r"from\s+packages\.joern\.runner\s+import\s+"
    r"(?:\(([^)]*)\)|([^\n]*))"
)

#: Ratchet, not allowance: pre-existing private imports grandfathered
#: when the escaping pair was promoted. This set may only SHRINK — a
#: new private cross-package import fails the census; promote the name
#: to a public module (as packages.joern.escaping did) instead.
_GRANDFATHERED: frozenset[tuple[str, str]] = frozenset({
    ("core/audit/joern_backend.py", "_normalised_scope_excludes"),
    ("core/audit/joern_backend.py", "_target_content_hash"),
})


def _is_runtime_file(path: Path) -> bool:
    if path.name.startswith("test_") or path.name == "conftest.py":
        return False
    return "tests" not in path.parts


def test_no_private_runner_imports_outside_joern_package():
    """No runtime file outside packages/joern imports ``_``-prefixed
    names from ``packages.joern.runner`` — the escaping/validation
    chokepoint is public (``packages.joern.escaping``) precisely so
    cross-package consumers never couple to runner privates."""
    joern_pkg = _REPO_ROOT / "packages" / "joern"
    offenders: list[str] = []
    for top in _SCAN_DIRS:
        root = _REPO_ROOT / top
        if not root.is_dir():
            continue
        for path in root.rglob("*.py"):
            if path.is_relative_to(joern_pkg) or not _is_runtime_file(path):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if "packages.joern.runner" not in text:
                continue
            rel = str(path.relative_to(_REPO_ROOT))
            for m in _RUNNER_IMPORT_RE.finditer(text):
                names = (m.group(1) or m.group(2) or "")
                private = [
                    n for n in re.split(r"[,\s]+", names)
                    if n.startswith("_")
                    and (rel, n) not in _GRANDFATHERED
                ]
                if private:
                    offenders.append(f"{rel}: {private}")
    assert not offenders, (
        "private packages.joern.runner imports outside the package "
        f"(use packages.joern.escaping): {offenders}"
    )
