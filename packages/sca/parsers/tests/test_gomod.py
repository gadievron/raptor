"""Tests for the Go module parser (go.mod + go.sum)."""

from __future__ import annotations

from pathlib import Path

import pytest

from packages.sca.models import PinStyle
from packages.sca.parsers.gomod import parse_lockfile, parse_manifest


def _write(tmp_path: Path, body: str, name: str) -> Path:
    p = tmp_path / name
    p.write_text(body, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# go.mod — manifest
# ---------------------------------------------------------------------------

def test_block_require(tmp_path: Path) -> None:
    body = """\
module github.com/me/myapp

go 1.22

require (
    github.com/foo/bar v1.2.3
    github.com/baz/qux v0.5.0
)
"""
    p = _write(tmp_path, body, "go.mod")
    by_name = {d.name: d for d in parse_manifest(p)}
    assert by_name["github.com/foo/bar"].version == "v1.2.3"
    assert by_name["github.com/foo/bar"].pin_style is PinStyle.EXACT
    assert by_name["github.com/foo/bar"].direct is True
    assert by_name["github.com/baz/qux"].version == "v0.5.0"


def test_indirect_marks_transitive(tmp_path: Path) -> None:
    body = """\
require (
    github.com/foo/bar v1.2.3
    github.com/baz/qux v0.5.0 // indirect
)
"""
    p = _write(tmp_path, body, "go.mod")
    by_name = {d.name: d for d in parse_manifest(p)}
    assert by_name["github.com/foo/bar"].direct is True
    assert by_name["github.com/baz/qux"].direct is False


@pytest.mark.parametrize(
    ("suffix", "expected_direct"),
    [
        (" // indirect", False),
        ("//indirect", False),
        (" //\tindirect;\tvia another module", False),
        (" // indirect;", True),
        (" // indirect;note", True),
        (" // indirect dependency", True),
        (" // previously indirect", True),
        (" // indirectly", True),
        (" // Indirect", True),
        (" //", True),
    ],
)
def test_require_comment_semantics(
    tmp_path: Path, suffix: str, expected_direct: bool,
) -> None:
    body = f"""\
require example.com/single v1.2.3{suffix}
require (
    example.com/block v1.2.3{suffix}
)
"""
    deps = parse_manifest(_write(tmp_path, body, "go.mod"))
    assert [(d.name, d.version, d.direct) for d in deps] == [
        ("example.com/single", "v1.2.3", expected_direct),
        ("example.com/block", "v1.2.3", expected_direct),
    ]


def test_single_line_require(tmp_path: Path) -> None:
    body = """\
require github.com/single/dep v1.0.0
"""
    p = _write(tmp_path, body, "go.mod")
    deps = parse_manifest(p)
    assert len(deps) == 1
    assert deps[0].name == "github.com/single/dep"
    assert deps[0].version == "v1.0.0"


def test_pseudo_version_classified_as_git(tmp_path: Path) -> None:
    """``v0.0.0-20210101120000-abcdef123456`` — pseudo-version pins to a
    specific commit; treat as GIT pin."""
    body = """\
require github.com/foo/bar v0.0.0-20210101120000-abcdef123456
"""
    p = _write(tmp_path, body, "go.mod")
    deps = parse_manifest(p)
    assert len(deps) == 1
    assert deps[0].pin_style is PinStyle.GIT


def test_replace_to_other_module(tmp_path: Path) -> None:
    body = """\
require github.com/foo/bar v1.2.3

replace github.com/foo/bar => github.com/me/forked v1.2.3-mine
"""
    p = _write(tmp_path, body, "go.mod")
    deps = parse_manifest(p)
    assert len(deps) == 1
    # Original is dropped; replacement is the surfaced dep.
    assert deps[0].name == "github.com/me/forked"
    assert deps[0].version == "v1.2.3-mine"


def test_replace_to_local_path(tmp_path: Path) -> None:
    body = """\
require github.com/foo/bar v1.2.3

replace github.com/foo/bar => ../local
"""
    p = _write(tmp_path, body, "go.mod")
    deps = parse_manifest(p)
    assert len(deps) == 1
    assert deps[0].pin_style is PinStyle.PATH
    assert deps[0].version is None
    # The dep keeps the module identity — a filesystem path is not a
    # module name (a dep literally named "../local" produced bogus
    # purls / OSV keys).
    assert deps[0].name == "github.com/foo/bar"
    assert deps[0].purl == "pkg:golang/github.com/foo/bar"
    assert "local path ../local" in (deps[0].parser_confidence.reason or "")


@pytest.mark.parametrize(
    ("directive", "local_path"),
    [
        ('replace example.com/lib => "../local copy" // development', "../local copy"),
        ('replace example.com/lib => "C:/local copy"', "C:/local copy"),
        (r'replace example.com/lib => "d:\\local copy"', r"d:\local copy"),
        (r'replace example.com/lib => "..\\my fork"', r"..\my fork"),
        ('replace example.com/lib => c:/local', "c:/local"),
        ('replace example.com/lib => "/local copies/lib"', "/local copies/lib"),
        (
            'replace (\n    example.com/lib v1.2.3 => "./my local fork" // pinned\n)',
            "./my local fork",
        ),
    ],
)
def test_local_replacement_path_forms(
    tmp_path: Path, directive: str, local_path: str
) -> None:
    body = f"require example.com/lib v1.2.3 // indirect\n{directive}\n"
    (dep,) = parse_manifest(_write(tmp_path, body, "go.mod"))
    assert dep.name == "example.com/lib"
    assert dep.version is None
    assert dep.pin_style is PinStyle.PATH
    assert dep.purl == "pkg:golang/example.com/lib"
    assert dep.direct is False
    assert dep.parser_confidence.reason == (
        f"replace directive: example.com/lib → local path {local_path}"
    )


def test_quoted_local_replacement_version_mismatch(tmp_path: Path) -> None:
    body = """\
require example.com/lib v1.2.4
replace example.com/lib v1.2.3 => "../local copy"
"""
    (dep,) = parse_manifest(_write(tmp_path, body, "go.mod"))
    assert dep.name == "example.com/lib"
    assert dep.version == "v1.2.4"
    assert dep.pin_style is PinStyle.EXACT


def test_versioned_replace_only_applies_to_that_version(
    tmp_path: Path,
) -> None:
    """``replace foo v1.2.3 => bar v9.9.9`` applies only when v1.2.3 is
    required — the pre-fix parser discarded the original version and
    replaced every required version of foo."""
    body = """\
require github.com/foo/bar v2.0.0

replace github.com/foo/bar v1.2.3 => github.com/me/forked v9.9.9
"""
    p = _write(tmp_path, body, "go.mod")
    deps = parse_manifest(p)
    assert len(deps) == 1
    assert deps[0].name == "github.com/foo/bar"
    assert deps[0].version == "v2.0.0"


def test_versioned_replace_matches_required_version(tmp_path: Path) -> None:
    body = """\
require github.com/foo/bar v1.2.3

replace github.com/foo/bar v1.2.3 => github.com/me/forked v9.9.9
"""
    p = _write(tmp_path, body, "go.mod")
    deps = parse_manifest(p)
    assert len(deps) == 1
    assert deps[0].name == "github.com/me/forked"
    assert deps[0].version == "v9.9.9"


@pytest.mark.parametrize(
    "specific_first", [True, False], ids=["specific-first", "catch-all-first"]
)
@pytest.mark.parametrize(
    ("required", "expected_name", "expected_version"),
    [
        ("v1.2.3", "example.com/specific", "v1.4.0"),
        ("v1.2.4", "example.com/fallback", "v1.5.0"),
    ],
)
def test_replace_precedence(
    tmp_path: Path,
    specific_first: bool,
    required: str,
    expected_name: str,
    expected_version: str,
) -> None:
    specific = "replace example.com/lib v1.2.3 => example.com/specific v1.4.0"
    catch_all = "replace example.com/lib => example.com/fallback v1.5.0"
    first, second = (specific, catch_all) if specific_first else (catch_all, specific)
    body = f"require example.com/lib {required} // indirect\n{first}\n{second}\n"

    deps = parse_manifest(_write(tmp_path, body, "go.mod"))
    assert len(deps) == 1
    assert deps[0].name == expected_name
    assert deps[0].version == expected_version
    assert deps[0].direct is False


def test_replace_with_trailing_comment(tmp_path: Path) -> None:
    body = """\
require github.com/foo/bar v1.2.3

replace github.com/foo/bar => github.com/me/forked v2.0.0 // pinned fork
"""
    p = _write(tmp_path, body, "go.mod")
    deps = parse_manifest(p)
    assert len(deps) == 1
    assert deps[0].name == "github.com/me/forked"
    assert deps[0].version == "v2.0.0"


def test_block_replace(tmp_path: Path) -> None:
    body = """\
require github.com/foo/bar v1.2.3

replace (
    github.com/foo/bar => github.com/me/forked v1.2.3-mine
)
"""
    p = _write(tmp_path, body, "go.mod")
    deps = parse_manifest(p)
    assert len(deps) == 1
    assert deps[0].name == "github.com/me/forked"


def test_empty_or_malformed_returns_empty(tmp_path: Path) -> None:
    p = _write(tmp_path, "", "go.mod")
    assert parse_manifest(p) == []


# ---------------------------------------------------------------------------
# go.sum — lockfile
# ---------------------------------------------------------------------------

def test_lockfile_basic(tmp_path: Path) -> None:
    body = """\
github.com/foo/bar v1.2.3 h1:abc123
github.com/foo/bar v1.2.3/go.mod h1:def456
github.com/baz/qux v0.5.0 h1:ghi789
github.com/baz/qux v0.5.0/go.mod h1:jkl012
"""
    p = _write(tmp_path, body, "go.sum")
    deps = parse_lockfile(p)
    by_name = {d.name: d for d in deps}
    # Two distinct modules; ``/go.mod`` lines deduped.
    assert len(deps) == 2
    assert by_name["github.com/foo/bar"].version == "v1.2.3"
    assert by_name["github.com/foo/bar"].is_lockfile is True


def test_lockfile_skips_malformed(tmp_path: Path) -> None:
    body = """\
github.com/foo/bar v1.2.3 h1:abc

malformed line
github.com/baz/qux v0.5.0 h1:def
"""
    p = _write(tmp_path, body, "go.sum")
    deps = parse_lockfile(p)
    assert len(deps) == 2


# ---------------------------------------------------------------------------
# Discovery → parser dispatch
# ---------------------------------------------------------------------------

def test_dispatch_via_discovery(tmp_path: Path) -> None:
    from packages.sca.discovery import find_manifests
    from packages.sca.parsers import parse_manifest as dispatch

    repo = tmp_path / "go-proj"
    repo.mkdir()
    (repo / "go.mod").write_text(
        "module example\n\nrequire github.com/foo/bar v1.0.0\n",
        encoding="utf-8",
    )
    manifests = find_manifests(repo)
    gm = next(m for m in manifests if m.path.name == "go.mod")
    assert gm.ecosystem == "Go"
    deps = dispatch(gm)
    assert deps and deps[0].name == "github.com/foo/bar"


@pytest.mark.parametrize(
    "entry",
    [
        'require "example.com/lib" v1.2.3',
        'require (\n    example.com/lib "v1.2.3"\n)',
        'require "example.com/lib" "v1.2.3"',
    ],
)
def test_quoted_require_identity(tmp_path: Path, entry: str) -> None:
    deps = parse_manifest(_write(tmp_path, entry + "\n", "go.mod"))
    assert len(deps) == 1
    assert deps[0].name == "example.com/lib"
    assert deps[0].version == "v1.2.3"
    assert deps[0].purl == "pkg:golang/example.com/lib@v1.2.3"
    assert deps[0].pin_style is PinStyle.EXACT


def test_quoted_require_matches_versioned_replace(tmp_path: Path) -> None:
    body = """\
require (
    "example.com/lib" "v1.2.3" // indirect
)
replace example.com/lib v1.2.3 => example.com/fork v1.4.0
"""
    deps = parse_manifest(_write(tmp_path, body, "go.mod"))
    assert len(deps) == 1
    assert deps[0].name == "example.com/fork"
    assert deps[0].version == "v1.4.0"
    assert deps[0].direct is False


@pytest.mark.parametrize(
    ("requirement", "source"),
    [
        ('"example.com/lib" v1.2.3', '"example.com/lib"'),
        ('example.com/lib v1.2.3', '"example.com/lib" "v1.2.3"'),
        ('"example.com/lib" "v1.2.3"', 'example.com/lib "v1.2.3"'),
    ],
)
def test_quoted_replace_source_matches_requirement(
    tmp_path: Path, requirement: str, source: str,
) -> None:
    body = f"require {requirement}\nreplace {source} => example.com/fork v1.4.0\n"
    dep, = parse_manifest(_write(tmp_path, body, "go.mod"))
    assert dep.name == "example.com/fork"
    assert dep.version == "v1.4.0"
    assert dep.purl == "pkg:golang/example.com/fork@v1.4.0"


def test_quoted_replace_source_matches_local_path(tmp_path: Path) -> None:
    body = """\
require example.com/lib v1.2.3
replace (
    "example.com/lib" "v1.2.3" => ../local
)
"""
    dep, = parse_manifest(_write(tmp_path, body, "go.mod"))
    assert dep.name == "example.com/lib"
    assert dep.version is None
    assert dep.pin_style is PinStyle.PATH
